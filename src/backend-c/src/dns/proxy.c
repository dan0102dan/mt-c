/* DNS MITM proxy transport — epoll event-driven (platform layer uses Linux
 * pktinfo/accept4). See include/magitrickle/dnsproxy.h for the model. */
#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "magitrickle/dnsproxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>

#include "magitrickle/log.h"

#define TCP_MAX_MSG 65535

/* ---- small connected-socket pool for the single upstream ---- */

typedef struct sock_pool {
    int *fds;
    size_t len;
    size_t allocated;
    size_t cap; /* configured maximum, not eager allocation size */
} sock_pool_t;

typedef struct exchange exchange_t;

struct mt_dnsproxy {
    mt_dnsproxy_config_t cfg;
    mt_loop_t *loop;
    mt_dnsproxy_msg_cb cb;
    void *cb_ud;
    mt_dnsproxy_local_cb local_resolver;
    void *local_ud;
    mt_dns_query_log_t *query_log; /* borrowed; only touched by the loop */

    int udp_fd;
    int tcp_fd;
    int family; /* AF_INET / AF_INET6 */

    struct sockaddr_storage upstream_sa;
    socklen_t upstream_sa_len;

    sock_pool_t udp_pool;
    exchange_t *exchanges;

    _Atomic uint64_t inflight;
    _Atomic uint64_t dropped;
};

static void pool_init(sock_pool_t *p, size_t cap)
{
    /* A user can configure up to UINT32_MAX idle sockets. Reserving that
     * many slots at startup is unnecessary and can exhaust virtual memory. */
    p->fds = NULL;
    p->len = 0;
    p->allocated = 0;
    p->cap = cap;
}

static void pool_clear(sock_pool_t *p)
{
    for (size_t i = 0; i < p->len; i++) {
        close(p->fds[i]);
    }
    free(p->fds);
    p->fds = NULL;
    p->len = 0;
    p->allocated = 0;
}

static int pool_get(sock_pool_t *p)
{
    if (p->len > 0) {
        return p->fds[--p->len];
    }
    return -1;
}

static void pool_put(sock_pool_t *p, int fd)
{
    if (p->len >= p->cap) { close(fd); return; }
    if (p->len == p->allocated) {
        size_t new_cap = p->allocated ? p->allocated * 2 : 8;
        if (new_cap < p->allocated || new_cap > p->cap) { new_cap = p->cap; }
        if (new_cap > SIZE_MAX / sizeof(*p->fds)) { close(fd); return; }
        int *fds = realloc(p->fds, new_cap * sizeof(*p->fds));
        /* Pooling is optional. On memory pressure close the socket and let
         * the next exchange establish a fresh connection. */
        if (!fds) { close(fd); return; }
        p->fds = fds;
        p->allocated = new_cap;
    }
    p->fds[p->len++] = fd;
}

/* ---- address helpers ---- */

static int parse_listen(const char *addr, uint16_t port, int *family,
                        struct sockaddr_storage *sa, socklen_t *sa_len)
{
    char buf[128];
    snprintf(buf, sizeof(buf), "%s", addr != NULL ? addr : "0.0.0.0");
    /* strip [ ] around IPv6 */
    char *host = buf;
    size_t n = strlen(host);
    if (n >= 2 && host[0] == '[' && host[n - 1] == ']') {
        host[n - 1] = '\0';
        host++;
    }

    memset(sa, 0, sizeof(*sa));
    if (strchr(host, ':') != NULL) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)sa;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        if (host[0] == '\0') {
            s6->sin6_addr = in6addr_any;
        } else if (inet_pton(AF_INET6, host, &s6->sin6_addr) != 1) {
            return -1;
        }
        *family = AF_INET6;
        *sa_len = sizeof(*s6);
        return 0;
    }
    struct sockaddr_in *s4 = (struct sockaddr_in *)sa;
    s4->sin_family = AF_INET;
    s4->sin_port = htons(port);
    if (inet_pton(AF_INET, host, &s4->sin_addr) != 1) {
        return -1;
    }
    *family = AF_INET;
    *sa_len = sizeof(*s4);
    return 0;
}

/* ---- per-request exchange ---- */

struct exchange {
    exchange_t *next;
    mt_dnsproxy_t *p;
    bool is_tcp;
    int upstream_fd;
    int timer_id;
    bool connecting; /* TCP upstream connect in progress */

    /* raw request to forward */
    uint8_t *req;
    size_t req_len;
    size_t req_sent;

    /* UDP reply addressing */
    struct sockaddr_storage client;
    socklen_t client_len;
    int ifindex;
    int dst_family;
    struct in_addr dst4;
    struct in6_addr dst6;
    bool have_dst;
    struct timespec diagnostic_start;
    bool have_diagnostic_start;

    /* TCP client */
    int client_fd;
    size_t req_got; /* bytes of the client's request read so far (TCP) */

    /* upstream response read state */
    uint8_t len_buf[2];
    size_t len_got;
    size_t resp_expected;
    uint8_t *resp;
    size_t resp_got;

    /* TCP client write state */
    uint8_t *out;
    size_t out_len;
    size_t out_sent;
};

static void exchange_free(exchange_t *ex)
{
    free(ex->req);
    free(ex->resp);
    free(ex->out);
    free(ex);
}

/* Re-register an fd with a new event mask AND callback. mt_loop_mod_fd only
 * changes the mask, so switching from the connect/write handler to the read
 * handler needs a del+add (the fd stays open). Returns false on failure. */
static bool rearm_fd(mt_loop_t *loop, int fd, uint32_t events, mt_fd_cb cb,
                     void *ud)
{
    (void)mt_loop_del_fd(loop, fd);
    return mt_loop_add_fd(loop, fd, events, cb, ud) == MT_OK;
}

/* Release an already-unlinked exchange: remove watches and close fds. */
static void exchange_release(exchange_t *ex, bool pool_upstream)
{
    mt_dnsproxy_t *p = ex->p;
    if (ex->timer_id > 0) {
        mt_loop_del_timer(p->loop, ex->timer_id);
        ex->timer_id = 0;
    }
    if (ex->upstream_fd >= 0) {
        mt_loop_del_fd(p->loop, ex->upstream_fd);
        if (pool_upstream && !ex->is_tcp) {
            pool_put(&p->udp_pool, ex->upstream_fd);
        } else {
            close(ex->upstream_fd);
        }
        ex->upstream_fd = -1;
    }
    if (ex->client_fd >= 0) {
        mt_loop_del_fd(p->loop, ex->client_fd);
        close(ex->client_fd);
        ex->client_fd = -1;
    }
    atomic_fetch_sub(&p->inflight, 1);
    exchange_free(ex);
}

static void exchange_finish(exchange_t *ex, bool pool_upstream)
{
    exchange_t **link = &ex->p->exchanges;
    while (*link && *link != ex) { link = &(*link)->next; }
    if (*link) { *link = ex->next; }
    exchange_release(ex, pool_upstream);
}

/* Send a UDP reply to the client with the original destination as source. */
static bool udp_reply(mt_dnsproxy_t *p, exchange_t *ex, const uint8_t *data,
                      size_t len)
{
    struct msghdr msg;
    struct iovec iov;
    union {
        char v4[CMSG_SPACE(sizeof(struct in_pktinfo))];
        char v6[CMSG_SPACE(sizeof(struct in6_pktinfo))];
    } cbuf;
    memset(&msg, 0, sizeof(msg));
    memset(&cbuf, 0, sizeof(cbuf));

    /* sendmsg does not modify the payload; the const cast is safe.
     * NOLINTNEXTLINE(performance-no-int-to-ptr) */
    memcpy(&iov.iov_base, &data, sizeof(iov.iov_base));
    iov.iov_len = len;
    msg.msg_name = &ex->client;
    msg.msg_namelen = ex->client_len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (ex->have_dst) {
        if (ex->dst_family == AF_INET) {
            msg.msg_control = cbuf.v4;
            msg.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = IPPROTO_IP;
            cm->cmsg_type = IP_PKTINFO;
            cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
            struct in_pktinfo pi;
            memset(&pi, 0, sizeof(pi));
            pi.ipi_spec_dst = ex->dst4;
            pi.ipi_ifindex = ex->ifindex;
            memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
        } else {
            msg.msg_control = cbuf.v6;
            msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = IPPROTO_IPV6;
            cm->cmsg_type = IPV6_PKTINFO;
            cm->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
            struct in6_pktinfo pi;
            memset(&pi, 0, sizeof(pi));
            pi.ipi6_addr = ex->dst6;
            pi.ipi6_ifindex = (unsigned)ex->ifindex;
            memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
        }
    }
    ssize_t rc = sendmsg(p->udp_fd, &msg, 0);
    if (rc < 0) {
        MT_DEBUG("udp reply failed: %s", strerror(errno));
    }
    return rc >= 0 && (size_t)rc == len;
}

/* Diagnostics are best-effort: no logging path may change a DNS packet or
 * the forwarding decision. Formatting is skipped below each event's level. */
static const char *dns_rcode_name(unsigned code)
{
    switch (code) {
    case 0: return "NOERROR";
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return "OTHER";
    }
}

static const char *dns_client_address(const exchange_t *ex, char *buf, size_t len)
{
    const void *addr = NULL;
    int family = ex->client.ss_family;
    if (family == AF_INET) {
        addr = &((const struct sockaddr_in *)&ex->client)->sin_addr;
    } else if (family == AF_INET6) {
        addr = &((const struct sockaddr_in6 *)&ex->client)->sin6_addr;
    }
    if (!addr || !inet_ntop(family, addr, buf, (socklen_t)len)) {
        snprintf(buf, len, "unknown");
    }
    return buf;
}

static long long dns_diagnostic_elapsed_ms(const exchange_t *ex)
{
    if (!ex->have_diagnostic_start) return -1;
    struct timespec end;
    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) return -1;
    int64_t seconds = (int64_t)end.tv_sec - (int64_t)ex->diagnostic_start.tv_sec;
    int64_t nanos = (int64_t)end.tv_nsec - (int64_t)ex->diagnostic_start.tv_nsec;
    int64_t elapsed = seconds * 1000 + nanos / 1000000;
    return elapsed < 0 ? -1 : (long long)elapsed;
}

static void dns_log_response(const exchange_t *ex, const mt_dns_msg_t *msg,
                             size_t bytes, bool from_hosts)
{
    if (mt_log_level() > (from_hosts ? MT_LOG_INFO : MT_LOG_DEBUG)) return;
    char name[4 * MT_DNS_MAX_NAME + 2] = "unknown";
    char client[INET6_ADDRSTRLEN];
    unsigned qtype = 0;
    if (msg->n_questions) {
        const mt_dns_question_t *q = &msg->questions[0];
        qtype = q->qtype;
        if (mt_dns_name_to_string(q->name, q->name_len, name, sizeof(name)) != MT_OK) {
            snprintf(name, sizeof(name), "invalid");
        }
    }
    unsigned rcode = msg->flags & 0x0fu;
    if (from_hosts) {
        MT_INFO("dns local response: source=hosts upstream_query=false domain=%s "
                "qtype=%u id=%u rcode=%s(%u) answers=%zu client=%s transport=%s "
                "truncated=%s delivery=%s",
                name, qtype, msg->id, dns_rcode_name(rcode), rcode,
                msg->n_answers, dns_client_address(ex, client, sizeof(client)),
                ex->is_tcp ? "tcp" : "udp",
                msg->flags & MT_DNS_FLAG_TC ? "true" : "false",
                ex->is_tcp ? "queued" : "sent");
        return;
    }
    MT_DEBUG("dns upstream response: domain=%s qtype=%u id=%u "
             "rcode=%s(%u) answers=%zu client=%s upstream=%s:%u "
             "transport=%s bytes=%zu elapsed_ms=%lld",
             name, qtype, msg->id, dns_rcode_name(rcode), rcode,
             msg->n_answers, dns_client_address(ex, client, sizeof(client)),
             ex->p->cfg.upstream_addr, ex->p->cfg.upstream_port,
             ex->is_tcp ? "tcp" : "udp", bytes, dns_diagnostic_elapsed_ms(ex));
}

/* Common: process an upstream response (parse, hook, deliver). */
static void deliver_response(exchange_t *ex, const uint8_t *resp,
                             size_t resp_len)
{
    mt_dnsproxy_t *p = ex->p;
    const char *network = ex->is_tcp ? "tcp" : "udp";

    mt_dns_msg_t *msg = NULL;
    if (mt_dns_msg_parse(resp, resp_len, &msg) != MT_OK) {
        /* Go drops on response parse failure (ResponseHook always set). */
        MT_WARN("dns upstream response discarded: reason=malformed transport=%s "
                "upstream=%s:%u bytes=%zu",
                network, p->cfg.upstream_addr, p->cfg.upstream_port, resp_len);
        exchange_finish(ex, false);
        return;
    }
    dns_log_response(ex, msg, resp_len, false);
    if (p->cb != NULL) {
        p->cb(msg, NULL, network, p->cb_ud);
    }

    const uint8_t *out = resp;
    size_t out_len = resp_len;
    uint8_t *packed = NULL;
    if (!p->cfg.disable_drop_aaaa) {
        size_t answers_before = msg->n_answers;
        mt_dns_msg_strip_aaaa(msg);
        /* UDP can retain an unchanged upstream representation. TCP keeps its
         * existing packing path; header-only messages retain the codec's
         * historic normalization of section counts (D-86). */
        if (ex->is_tcp || msg->n_answers != answers_before ||
            resp_len == MT_DNS_HEADER_LEN) {
            if (mt_dns_msg_pack(msg, &packed, &out_len) != MT_OK) {
                mt_dns_msg_free(msg);
                exchange_finish(ex, false);
                return;
            }
            out = packed;
        }
    }

    if (ex->is_tcp) {
        /* frame: 2-byte length + message; queue for writing to client */
        ex->out = malloc(out_len + 2);
        if (ex->out == NULL) {
            free(packed);
            mt_dns_msg_free(msg);
            exchange_finish(ex, false);
            return;
        }
        ex->out[0] = (uint8_t)(out_len >> 8);
        ex->out[1] = (uint8_t)out_len;
        memcpy(ex->out + 2, out, out_len);
        ex->out_len = out_len + 2;
        ex->out_sent = 0;
        /* upstream done; switch loop interest to client writable */
        mt_loop_del_fd(p->loop, ex->upstream_fd);
        close(ex->upstream_fd);
        ex->upstream_fd = -1;
        mt_loop_mod_fd(p->loop, ex->client_fd, EPOLLOUT);
        free(packed);
        mt_dns_msg_free(msg);
        return;
    }

    udp_reply(p, ex, out, out_len);
    free(packed);
    mt_dns_msg_free(msg);
    exchange_finish(ex, true); /* return udp upstream socket to pool */
}

static void on_timeout(mt_loop_t *loop, void *ud)
{
    (void)loop;
    exchange_t *ex = ud;
    ex->timer_id = 0; /* already fired */
    if (mt_log_level() <= MT_LOG_DEBUG) {
        char client[INET6_ADDRSTRLEN];
        MT_DEBUG("dns exchange timeout: client=%s upstream=%s:%u transport=%s "
                 "request_bytes=%zu sent=%zu response_bytes=%zu elapsed_ms=%lld",
                 dns_client_address(ex, client, sizeof(client)),
                 ex->p->cfg.upstream_addr, ex->p->cfg.upstream_port,
                 ex->is_tcp ? "tcp" : "udp", ex->req_len, ex->req_sent,
                 ex->resp_got, dns_diagnostic_elapsed_ms(ex));
    }
    exchange_finish(ex, false);
}

/* upstream socket readable */
static void on_upstream(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    exchange_t *ex = ud;

    if (events & (EPOLLERR | EPOLLHUP)) {
        exchange_finish(ex, false);
        return;
    }

    if (ex->is_tcp && ex->connecting) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
            err != 0) {
            exchange_finish(ex, false);
            return;
        }
        ex->connecting = false;
        mt_loop_mod_fd(loop, fd, EPOLLOUT); /* proceed to send */
        return;
    }

    if (!ex->is_tcp) {
        /* UDP: single datagram response */
        uint8_t buf[MT_DNS_MAX_MSG];
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        deliver_response(ex, buf, (size_t)n);
        return;
    }

    /* TCP upstream: read 2-byte length then body */
    while (ex->len_got < 2) {
        ssize_t n = recv(fd, ex->len_buf + ex->len_got, 2 - ex->len_got, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->len_got += (size_t)n;
    }
    if (ex->resp == NULL) {
        ex->resp_expected =
            (size_t)ex->len_buf[0] << 8 | (size_t)ex->len_buf[1];
        if (ex->resp_expected == 0 || ex->resp_expected > TCP_MAX_MSG) {
            exchange_finish(ex, false);
            return;
        }
        ex->resp = malloc(ex->resp_expected);
        if (ex->resp == NULL) {
            exchange_finish(ex, false);
            return;
        }
    }
    while (ex->resp_got < ex->resp_expected) {
        ssize_t n = recv(fd, ex->resp + ex->resp_got,
                         ex->resp_expected - ex->resp_got, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->resp_got += (size_t)n;
    }
    deliver_response(ex, ex->resp, ex->resp_got);
}

/* upstream writable: send the (framed) request */
static void on_upstream_writable(mt_loop_t *loop, int fd, uint32_t events,
                                 void *ud)
{
    exchange_t *ex = ud;
    if (events & (EPOLLERR | EPOLLHUP)) {
        exchange_finish(ex, false);
        return;
    }
    if (ex->is_tcp && ex->connecting) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
            err != 0) {
            exchange_finish(ex, false);
            return;
        }
        ex->connecting = false;
    }
    while (ex->req_sent < ex->req_len) {
        ssize_t n = send(fd, ex->req + ex->req_sent,
                         ex->req_len - ex->req_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->req_sent += (size_t)n;
    }
    /* request fully sent; switch to reading the response (new callback) */
    if (!rearm_fd(loop, fd, EPOLLIN, on_upstream, ex)) {
        exchange_finish(ex, false);
    }
}

/* TCP client writable: flush the framed response, then close. */
static void on_client_writable(mt_loop_t *loop, int fd, uint32_t events,
                               void *ud)
{
    (void)loop;
    (void)fd;
    exchange_t *ex = ud;
    if (events & (EPOLLERR | EPOLLHUP)) {
        exchange_finish(ex, false);
        return;
    }
    while (ex->out_sent < ex->out_len) {
        ssize_t n = send(ex->client_fd, ex->out + ex->out_sent,
                         ex->out_len - ex->out_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->out_sent += (size_t)n;
    }
    exchange_finish(ex, false); /* one query per connection: close */
}

/* Start an upstream exchange for already-captured request bytes. Consumes
 * ex on failure. */
static void start_upstream(mt_dnsproxy_t *p, exchange_t *ex)
{
    /* Reset the response-read state. For TCP, on_tcp_client_read already
     * used len_buf/len_got to read the client's request length prefix, so
     * these must be cleared before they are reused for the upstream reply. */
    ex->len_got = 0;
    ex->resp_expected = 0;
    ex->resp_got = 0;

    if (ex->is_tcp) {
        /* TCP upstream framing: prepend the 2-byte length prefix. The raw
         * message has already been parsed / fake-PTR-checked, so reframing
         * ex->req in place now is safe. */
        uint8_t *framed = malloc(ex->req_len + 2);
        if (framed == NULL) {
            exchange_finish(ex, false);
            return;
        }
        framed[0] = (uint8_t)(ex->req_len >> 8);
        framed[1] = (uint8_t)ex->req_len;
        memcpy(framed + 2, ex->req, ex->req_len);
        free(ex->req);
        ex->req = framed;
        ex->req_len += 2;
        ex->req_sent = 0;

        int fd = socket(p->family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                        0);
        if (fd < 0) {
            exchange_finish(ex, false);
            return;
        }
        ex->upstream_fd = fd;
        int rc = connect(fd, (struct sockaddr *)&p->upstream_sa,
                         p->upstream_sa_len);
        if (rc < 0 && errno != EINPROGRESS) {
            exchange_finish(ex, false);
            return;
        }
        ex->connecting = (rc < 0);
        if (mt_loop_add_fd(p->loop, fd, EPOLLOUT, on_upstream_writable, ex) !=
            MT_OK) {
            exchange_finish(ex, false);
            return;
        }
    } else {
        int fd = pool_get(&p->udp_pool);
        if (fd < 0) {
            fd = socket(p->family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                        0);
            if (fd < 0) {
                exchange_finish(ex, false);
                return;
            }
            if (connect(fd, (struct sockaddr *)&p->upstream_sa,
                        p->upstream_sa_len) != 0) {
                close(fd);
                exchange_finish(ex, false);
                return;
            }
        }
        ex->upstream_fd = fd;
        /* UDP: send immediately, then wait for the reply */
        ssize_t n = send(fd, ex->req, ex->req_len, MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            exchange_finish(ex, false);
            return;
        }
        ex->req_sent = (n > 0) ? (size_t)n : 0;
        uint32_t ev = (ex->req_sent < ex->req_len) ? EPOLLOUT : EPOLLIN;
        mt_fd_cb cb = (ev == EPOLLOUT) ? on_upstream_writable : on_upstream;
        if (mt_loop_add_fd(p->loop, fd, ev, cb, ex) != MT_OK) {
            exchange_finish(ex, false);
            return;
        }
    }

    /* TCP already has a processing deadline, including local PTR replies.
     * UDP arms its processing deadline here. */
    if (ex->timer_id == 0) {
        mt_err_t err;
        if (ex->is_tcp) {
            err = mt_loop_add_timer(p->loop, p->cfg.timeout_ms, 0,
                                     on_timeout, ex, &ex->timer_id);
        } else {
            err = mt_loop_add_reusable_timer(p->loop, p->cfg.timeout_ms, 0,
                                              on_timeout, ex, &ex->timer_id);
        }
        if (err != MT_OK) {
            exchange_finish(ex, false);
        }
    }
}

typedef enum request_disp {
    REQ_DROP = 0,     /* consumed: caller must finish/free */
    REQ_REPLIED_ASYNC, /* TCP local reply queued: keep ex, wait for write */
    REQ_FORWARD,      /* send upstream */
} request_disp_t;

static size_t local_udp_limit(const mt_dns_msg_t *request)
{
    for (size_t i = 0; i < request->n_additional; i++) {
        const mt_dns_rr_t *opt = &request->additional[i];
        if (opt->rtype == MT_DNS_TYPE_OPT && !(opt->ttl & UINT32_C(0x00ff0000))) {
            return opt->rclass < 512 ? 512 : opt->rclass;
        }
    }
    return 512;
}

/* Configured A/AAAA are delivered directly: upstream AAAA filtering does not
 * delete the address the user explicitly supplied. Oversized UDP replies
 * advertise truncation so the client can retry the complete set over TCP. */
static request_disp_t deliver_local_response(mt_dnsproxy_t *p, exchange_t *ex,
                                             const mt_dns_msg_t *request,
                                             const mt_dns_msg_t *answer)
{
    uint8_t *packed = NULL;
    size_t length = 0;
    mt_err_t err = mt_dns_msg_pack(answer, &packed, &length);
    if (err != MT_OK || length > MT_DNS_MAX_MSG) { free(packed); return REQ_DROP; }
    mt_dns_msg_t truncated;
    const mt_dns_msg_t *delivered = answer;
    if (!ex->is_tcp && length > local_udp_limit(request)) {
        free(packed);
        packed = NULL;
        truncated = *answer;
        truncated.flags |= MT_DNS_FLAG_TC;
        truncated.n_answers = 0;
        truncated.n_authority = 0;
        delivered = &truncated;
        if (mt_dns_msg_pack(delivered, &packed, &length) != MT_OK) { return REQ_DROP; }
    }
    if (ex->is_tcp) {
        ex->out = malloc(length + 2);
        if (!ex->out) { free(packed); return REQ_DROP; }
        ex->out[0] = (uint8_t)(length >> 8);
        ex->out[1] = (uint8_t)length;
        memcpy(ex->out + 2, packed, length);
        ex->out_len = length + 2;
        ex->out_sent = 0;
        free(packed);
        if (mt_loop_mod_fd(p->loop, ex->client_fd, EPOLLOUT) != MT_OK) { return REQ_DROP; }
        if (p->cb) { p->cb(delivered, NULL, "tcp", p->cb_ud); }
        dns_log_response(ex, delivered, length, true);
        return REQ_REPLIED_ASYNC;
    }
    if (p->cb) { p->cb(delivered, NULL, "udp", p->cb_ud); }
    if (udp_reply(p, ex, packed, length)) {
        dns_log_response(ex, delivered, length, true);
    }
    free(packed);
    return REQ_DROP; /* UDP reply is synchronous; caller releases exchange. */
}

/* Decide: configured Hosts/fake-PTR reply, drop (malformed), or forward. */
static request_disp_t handle_request_common(mt_dnsproxy_t *p, exchange_t *ex)
{
    if (mt_log_level() <= MT_LOG_DEBUG) {
        ex->have_diagnostic_start =
            clock_gettime(CLOCK_MONOTONIC, &ex->diagnostic_start) == 0;
    }
    /* Go parses the request (hooks set) and drops on parse failure. */
    mt_dns_msg_t *req_msg = NULL;
    if (mt_dns_msg_parse(ex->req, ex->req_len, &req_msg) != MT_OK) {
        return REQ_DROP;
    }
    if (mt_dns_query_log_enabled(p->query_log) && req_msg->n_questions > 0) {
        const uint8_t *addr = NULL;
        size_t addr_len = 0;
        if (ex->client.ss_family == AF_INET) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)&ex->client;
            addr = (const uint8_t *)&sa->sin_addr;
            addr_len = 4;
        } else if (ex->client.ss_family == AF_INET6) {
            const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)&ex->client;
            addr = (const uint8_t *)&sa->sin6_addr;
            addr_len = 16;
        }
        struct timespec ts = {0};
        (void)clock_gettime(CLOCK_REALTIME, &ts);
        int64_t seen_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        for (size_t i = 0; i < req_msg->n_questions; i++) {
            const mt_dns_question_t *q = &req_msg->questions[i];
            (void)mt_dns_query_log_append_wire(p->query_log, addr, addr_len,
                q->name, q->name_len, q->qtype, ex->is_tcp, seen_ms);
        }
    }
    bool single_ptr = req_msg->n_questions == 1 &&
                      req_msg->questions[0].qtype == MT_DNS_TYPE_PTR;
    if (p->local_resolver) {
        mt_dns_msg_t *answer = NULL;
        mt_err_t local = p->local_resolver(req_msg, &answer, p->local_ud);
        if (local != MT_ERR_NOENT) {
            request_disp_t result = local == MT_OK && answer
                ? deliver_local_response(p, ex, req_msg, answer) : REQ_DROP;
            mt_dns_msg_free(answer);
            mt_dns_msg_free(req_msg);
            return result;
        }
        mt_dns_msg_free(answer);
    }
    mt_dns_msg_free(req_msg);

    if (!p->cfg.disable_fake_ptr && single_ptr) {
        uint8_t *resp = NULL;
        size_t rlen = 0;
        if (mt_dns_make_fake_ptr_response(ex->req, ex->req_len, &resp,
                                          &rlen) != MT_OK) {
            return REQ_DROP;
        }
        if (ex->is_tcp) {
            ex->out = malloc(rlen + 2);
            if (ex->out == NULL) {
                free(resp);
                return REQ_DROP;
            }
            ex->out[0] = (uint8_t)(rlen >> 8);
            ex->out[1] = (uint8_t)rlen;
            memcpy(ex->out + 2, resp, rlen);
            ex->out_len = rlen + 2;
            free(resp);
            mt_loop_mod_fd(p->loop, ex->client_fd, EPOLLOUT);
            return REQ_REPLIED_ASYNC;
        }
        udp_reply(p, ex, resp, rlen);
        free(resp);
        return REQ_DROP; /* UDP reply is synchronous; free ex */
    }
    return REQ_FORWARD;
}

/* ---- UDP listener ---- */

static void on_udp_readable(mt_loop_t *loop, int fd, uint32_t events,
                            void *ud)
{
    (void)loop;
    mt_dnsproxy_t *p = ud;
    if (events & (EPOLLERR | EPOLLHUP)) {
        return;
    }

    for (;;) {
        uint8_t buf[MT_DNS_MAX_MSG];
        struct sockaddr_storage client;
        struct iovec iov = {buf, sizeof(buf)};
        union {
            char v4[CMSG_SPACE(sizeof(struct in_pktinfo))];
            char v6[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        } cbuf;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &client;
        msg.msg_namelen = sizeof(client);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = &cbuf;
        msg.msg_controllen = sizeof(cbuf);

        ssize_t n = recvmsg(fd, &msg, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            if (errno == EINTR) {
                continue;
            }
            return;
        }

        /* backpressure: bounded in-flight budget */
        uint64_t cur = atomic_load(&p->inflight);
        if (cur >= p->cfg.max_concurrent) {
            atomic_fetch_add(&p->dropped, 1);
            continue;
        }

        exchange_t *ex = calloc(1, sizeof(*ex));
        if (ex == NULL) {
            continue;
        }
        ex->p = p;
        ex->is_tcp = false;
        ex->upstream_fd = -1;
        ex->client_fd = -1;
        ex->timer_id = 0;
        ex->client_len = msg.msg_namelen;
        memcpy(&ex->client, &client, sizeof(client));
        ex->req = malloc((size_t)n);
        if (ex->req == NULL) {
            free(ex);
            continue;
        }
        memcpy(ex->req, buf, (size_t)n);
        ex->req_len = (size_t)n;

        /* capture original destination for the source-address reply */
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == IPPROTO_IP &&
                cm->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo pi;
                memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
                ex->dst_family = AF_INET;
                ex->dst4 = pi.ipi_addr;
                ex->ifindex = pi.ipi_ifindex;
                ex->have_dst = true;
            } else if (cm->cmsg_level == IPPROTO_IPV6 &&
                       cm->cmsg_type == IPV6_PKTINFO) {
                struct in6_pktinfo pi;
                memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
                ex->dst_family = AF_INET6;
                ex->dst6 = pi.ipi6_addr;
                ex->ifindex = (int)pi.ipi6_ifindex;
                ex->have_dst = true;
            }
        }

        ex->next = p->exchanges;
        p->exchanges = ex;
        atomic_fetch_add(&p->inflight, 1);
        /* UDP: fake-PTR replies synchronously, so only DROP/FORWARD occur */
        if (handle_request_common(p, ex) != REQ_FORWARD) {
            exchange_finish(ex, false);
            continue;
        }
        start_upstream(p, ex);
    }
}

/* ---- TCP listener ---- */

static void on_tcp_client_read(mt_loop_t *loop, int fd, uint32_t events,
                               void *ud)
{
    (void)loop;
    exchange_t *ex = ud;

    if (events & (EPOLLERR | EPOLLHUP)) {
        exchange_finish(ex, false);
        return;
    }

    /* read length prefix + body (one query per connection) */
    while (ex->len_got < 2) {
        ssize_t n = recv(fd, ex->len_buf + ex->len_got, 2 - ex->len_got, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->len_got += (size_t)n;
    }
    if (ex->req == NULL) {
        size_t want = (size_t)ex->len_buf[0] << 8 | (size_t)ex->len_buf[1];
        if (want == 0 || want > TCP_MAX_MSG) {
            exchange_finish(ex, false);
            return;
        }
        ex->req = malloc(want);
        if (ex->req == NULL) {
            exchange_finish(ex, false);
            return;
        }
        ex->req_len = want;
        ex->req_got = 0;
    }
    while (ex->req_got < ex->req_len) {
        ssize_t n = recv(fd, ex->req + ex->req_got, ex->req_len - ex->req_got,
                         0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            exchange_finish(ex, false);
            return;
        }
        ex->req_got += (size_t)n;
    }

    /* Match Go's separate request-read and processing deadlines. */
    (void)mt_loop_del_timer(ex->p->loop, ex->timer_id);
    ex->timer_id = 0;
    if (mt_loop_add_timer(ex->p->loop, ex->p->cfg.timeout_ms, 0,
                          on_timeout, ex, &ex->timer_id) != MT_OK) {
        exchange_finish(ex, false);
        return;
    }

    /* full request read; stop reading from the client */
    mt_loop_del_fd(ex->p->loop, ex->client_fd);
    /* re-register the client fd only when we have a response to write; keep
     * the fd open. Mark it un-registered by re-adding on write. */
    if (mt_loop_add_fd(ex->p->loop, ex->client_fd, 0, on_client_writable,
                       ex) != MT_OK) {
        exchange_finish(ex, false);
        return;
    }

    request_disp_t disp = handle_request_common(ex->p, ex);
    if (disp == REQ_DROP) {
        exchange_finish(ex, false);
        return;
    }
    if (disp == REQ_REPLIED_ASYNC) {
        return; /* client-writable callback will flush + close */
    }
    start_upstream(ex->p, ex);
}

static void on_tcp_accept(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    mt_dnsproxy_t *p = ud;
    if (events & (EPOLLERR | EPOLLHUP)) {
        return;
    }
    for (;;) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        int cfd = accept4(fd, (struct sockaddr *)&peer, &peer_len,
                          SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return;
            }
            return;
        }
        /* backpressure: bounded in-flight budget */
        if (atomic_load(&p->inflight) >= p->cfg.max_concurrent) {
            atomic_fetch_add(&p->dropped, 1);
            close(cfd);
            continue;
        }
        exchange_t *ex = calloc(1, sizeof(*ex));
        if (ex == NULL) {
            close(cfd);
            continue;
        }
        ex->p = p;
        ex->is_tcp = true;
        ex->upstream_fd = -1;
        ex->client_fd = cfd;
        ex->client = peer;
        ex->client_len = peer_len;
        ex->next = p->exchanges;
        p->exchanges = ex;
        atomic_fetch_add(&p->inflight, 1);
        if (mt_loop_add_fd(p->loop, cfd, EPOLLIN, on_tcp_client_read, ex) !=
            MT_OK) {
            exchange_finish(ex, false);
            continue;
        }
        /* A peer that never finishes its length prefix/body must not
         * retain a shared UDP/TCP concurrency slot indefinitely. */
        if (mt_loop_add_timer(p->loop, p->cfg.timeout_ms, 0, on_timeout, ex,
                              &ex->timer_id) != MT_OK) {
            exchange_finish(ex, false);
        }
    }
}

/* ---- public API ---- */

mt_err_t mt_dnsproxy_resolve_upstream(const char *address, uint16_t port,
                                     mt_dns_upstream_t *out)
{
    char host[256];
    if (!address || !*address || strlen(address) >= sizeof(host) || !out) {
        return MT_ERR_INVAL;
    }
    snprintf(host, sizeof(host), "%s", address);
    size_t host_len = strlen(host);
    if (host_len >= 2 && host[0] == '[' && host[host_len - 1] == ']') {
        host[host_len - 1] = '\0';
        memmove(host, host + 1, host_len - 1);
    }
    char service[6];
    snprintf(service, sizeof(service), "%u", port);
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (getaddrinfo(host, service, &hints, &addresses) != 0 || !addresses) {
        return MT_ERR_INVAL;
    }
    if (addresses->ai_addrlen > sizeof(out->address)) {
        freeaddrinfo(addresses);
        return MT_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    memcpy(&out->address, addresses->ai_addr, addresses->ai_addrlen);
    out->length = addresses->ai_addrlen;
    freeaddrinfo(addresses);
    return MT_OK;
}

mt_err_t mt_dnsproxy_create_resolved(const mt_dnsproxy_config_t *cfg, mt_loop_t *loop,
                                     mt_dnsproxy_msg_cb cb, void *cb_ud,
                                     const mt_dns_upstream_t *upstream,
                                     mt_dnsproxy_t **out)
{
    if (!upstream || !upstream->length || upstream->length > sizeof(upstream->address) ||
        (upstream->address.ss_family != AF_INET && upstream->address.ss_family != AF_INET6)) {
        return MT_ERR_INVAL;
    }
    mt_dnsproxy_t *p = calloc(1, sizeof(*p));
    if (!p) { return MT_ERR_NOMEM; }
    p->cfg = *cfg;
    p->loop = loop;
    p->cb = cb;
    p->cb_ud = cb_ud;
    p->udp_fd = -1;
    p->tcp_fd = -1;
    int fam_listen;
    struct sockaddr_storage listen_sa;
    socklen_t listen_len;
    if (parse_listen(cfg->listen_addr, cfg->listen_port, &fam_listen,
                     &listen_sa, &listen_len) != 0) {
        free(p); return MT_ERR_INVAL;
    }
    p->upstream_sa = upstream->address;
    p->upstream_sa_len = upstream->length;
    p->family = upstream->address.ss_family;
    p->cfg.listen_addr = strdup(cfg->listen_addr ? cfg->listen_addr : "0.0.0.0");
    p->cfg.upstream_addr = strdup(cfg->upstream_addr);
    pool_init(&p->udp_pool, cfg->max_idle_conns);
    if (!p->cfg.listen_addr || !p->cfg.upstream_addr) {
        mt_dnsproxy_destroy(p); return MT_ERR_NOMEM;
    }
    *out = p;
    return MT_OK;
}

mt_err_t mt_dnsproxy_create(const mt_dnsproxy_config_t *cfg, mt_loop_t *loop,
                            mt_dnsproxy_msg_cb cb, void *cb_ud,
                            mt_dnsproxy_t **out)
{
    mt_dns_upstream_t upstream;
    mt_err_t err = mt_dnsproxy_resolve_upstream(cfg->upstream_addr, cfg->upstream_port, &upstream);
    return err == MT_OK ? mt_dnsproxy_create_resolved(cfg, loop, cb, cb_ud, &upstream, out) : err;
}

mt_err_t mt_dnsproxy_start(mt_dnsproxy_t *p)
{
    struct sockaddr_storage listen_sa;
    socklen_t listen_len;
    int fam;
    if (parse_listen(p->cfg.listen_addr, p->cfg.listen_port, &fam, &listen_sa,
                     &listen_len) != 0) {
        return MT_ERR_INVAL;
    }

    /* Port 0 must bind UDP and TCP to the same ephemeral number. A port
     * selected by UDP can already be in use by TCP; retry only that case.
     * An explicitly configured port must continue to fail on a conflict. */
    const bool ephemeral = p->cfg.listen_port == 0;
    const unsigned attempts = ephemeral ? 32 : 1;
    int one = 1;
    for (unsigned attempt = 0; attempt < attempts; attempt++) {
        struct sockaddr_storage bound_sa = listen_sa;
        socklen_t bound_len = listen_len;

        int ufd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (ufd < 0) { return mt_err_from_errno(errno); }
        setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (fam == AF_INET6) {
            int zero = 0;
            setsockopt(ufd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
            setsockopt(ufd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one));
            setsockopt(ufd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
        } else {
            setsockopt(ufd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
        }
        if (bind(ufd, (struct sockaddr *)&listen_sa, listen_len) != 0) {
            mt_err_t e = mt_err_from_errno(errno);
            close(ufd);
            return e;
        }

        if (ephemeral) {
            bound_len = sizeof(bound_sa);
            if (getsockname(ufd, (struct sockaddr *)&bound_sa, &bound_len) != 0) {
                mt_err_t e = mt_err_from_errno(errno);
                close(ufd);
                return e;
            }
        }

        int tfd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (tfd < 0) {
            mt_err_t e = mt_err_from_errno(errno);
            close(ufd);
            return e;
        }
        setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (fam == AF_INET6) {
            int zero = 0;
            setsockopt(tfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        }
        if (bind(tfd, (struct sockaddr *)&bound_sa, bound_len) != 0 ||
            listen(tfd, 128) != 0) {
            int saved_errno = errno;
            close(tfd);
            close(ufd);
            if (ephemeral && saved_errno == EADDRINUSE) { continue; }
            return mt_err_from_errno(saved_errno);
        }

        p->udp_fd = ufd;
        p->tcp_fd = tfd;
        if (ephemeral) {
            p->cfg.listen_port = fam == AF_INET ?
                ntohs(((struct sockaddr_in *)&bound_sa)->sin_port) :
                ntohs(((struct sockaddr_in6 *)&bound_sa)->sin6_port);
        }
        mt_err_t err = mt_loop_add_fd(p->loop, ufd, EPOLLIN, on_udp_readable, p);
        if (err != MT_OK) { return err; }
        err = mt_loop_add_fd(p->loop, tfd, EPOLLIN, on_tcp_accept, p);
        if (err != MT_OK) { return err; }
        MT_INFO("DNS proxy listening on %s:%u (udp+tcp), upstream %s:%u",
                p->cfg.listen_addr, p->cfg.listen_port, p->cfg.upstream_addr,
                p->cfg.upstream_port);
        return MT_OK;
    }
    return mt_err_from_errno(EADDRINUSE);
}

uint16_t mt_dnsproxy_listen_port(const mt_dnsproxy_t *p) { return p ? p->cfg.listen_port : 0; }

void mt_dnsproxy_set_query_log(mt_dnsproxy_t *p, mt_dns_query_log_t *log)
{
    if (p) { p->query_log = log; }
}

void mt_dnsproxy_set_local_resolver(mt_dnsproxy_t *p,
                                    mt_dnsproxy_local_cb resolver, void *ud)
{
    if (p) { p->local_resolver = resolver; p->local_ud = ud; }
}

void mt_dnsproxy_destroy(mt_dnsproxy_t *p)
{
    if (p == NULL) {
        return;
    }
    while (p->exchanges) {
        exchange_t *ex = p->exchanges;
        p->exchanges = ex->next;
        exchange_release(ex, false);
    }
    if (p->udp_fd >= 0) {
        mt_loop_del_fd(p->loop, p->udp_fd);
        close(p->udp_fd);
    }
    if (p->tcp_fd >= 0) {
        mt_loop_del_fd(p->loop, p->tcp_fd);
        close(p->tcp_fd);
    }
    pool_clear(&p->udp_pool);
    free((void *)p->cfg.listen_addr);
    free((void *)p->cfg.upstream_addr);
    free(p);
}

uint64_t mt_dnsproxy_dropped(const mt_dnsproxy_t *p)
{
    return atomic_load(&p->dropped);
}

uint64_t mt_dnsproxy_inflight(const mt_dnsproxy_t *p)
{
    return atomic_load(&p->inflight);
}

void mt_dnsproxy_set_disable_flags(mt_dnsproxy_t *p, bool disable_fake_ptr,
                                   bool disable_drop_aaaa)
{
    p->cfg.disable_fake_ptr = disable_fake_ptr;
    p->cfg.disable_drop_aaaa = disable_drop_aaaa;
}
