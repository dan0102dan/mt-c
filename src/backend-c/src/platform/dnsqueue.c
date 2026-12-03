/* Linux NFQUEUE transport using the project's existing libmnl dependency.
 * Wire layout: Linux UAPI nfnetlink_queue.h; libmnl's public-domain
 * examples/netfilter/nf-queue.c. No libnetfilter_queue dependency.
 * See docs/c-rewrite/experimental-nfqueue.md for scope and failure bounds.
 */
#include "magitrickle/dnsqueue.h"
#include "magitrickle/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libmnl/libmnl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <time.h>

/* Old target sysroots can expose pre-3.10 UAPI headers even though the
 * runtime is newer. These stable wire values do not relax the runtime gate. */
#ifndef NFQA_CFG_F_FAIL_OPEN
#define NFQA_CFG_F_FAIL_OPEN (1U << 0)
#define NFQA_CFG_MASK 4
#define NFQA_CFG_FLAGS 5
#endif
#ifndef NFQA_CFG_F_GSO
#define NFQA_CFG_F_GSO (1U << 2)
#endif
#define MT_NFQA_CAP_LEN 13U

#define MT_DNSQUEUE_MAXLEN 1024U
#define MT_DNSQUEUE_RECV_SIZE (65536U + 4096U)
#define MT_DNSQUEUE_IO_BUDGET 64U
#define MT_DNSQUEUE_DEADLINE_MS 1000U

struct mt_dnsqueue {
    mt_dnsqueue_config_t cfg;
    mt_loop_t *loop;
    struct mnl_socket *nl;
    int fd;
    bool watched;
    uint32_t portid;
    uint32_t seq;
    uint8_t *recvbuf;
    /* A blocked verdict is retried on EPOLLOUT. Reads pause while pending;
     * the fixed ring only has to hold the already received datagram. */
    uint32_t pending[MT_DNSQUEUE_MAXLEN];
    size_t pending_head;
    size_t pending_count;
    int verdict_timer;
    mt_dnsproxy_msg_cb cb;
    void *ud;
    mt_dnsqueue_error_cb error_cb;
    void *error_ud;
    mt_dns_query_log_t *query_log;
    mt_dnsqueue_stats_t stats;
};

static uint16_t be16(const uint8_t *p)
{ return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{ return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return -1; }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool supported_release(const char *release)
{
    char *end = NULL;
    errno = 0;
    unsigned long major = strtoul(release, &end, 10);
    if (errno || end == release || *end != '.') { return false; }
    const char *minor_text = end + 1;
    unsigned long minor = strtoul(minor_text, &end, 10);
    if (errno || end == minor_text) { return false; }
    return major > 3 || (major == 3 && minor >= 10);
}

/* No struct casts onto untrusted packet bytes; safe on unaligned BE mips.
 * Checksums are deliberately not checked: GSO/checksum-offloaded packets
 * can carry unfinished checksums, and the original packet is never changed. */
static bool observe_packet(mt_dnsqueue_t *q, const uint8_t *p, size_t len)
{
    if (!p || len == 0) { return false; }
    size_t off, total, addr_len;
    const uint8_t *addr;
    uint8_t next;
    int family;
    if ((p[0] >> 4) == 4) {
        if (len < 20) { return false; }
        off = (size_t)(p[0] & 15U) * 4;
        total = be16(p + 2);
        if (off < 20 || total < off || total > len || (be16(p + 6) & 0x3fffU)) {
            return false;
        }
        next = p[9]; addr = p + 16; addr_len = 4; family = AF_INET;
    } else if ((p[0] >> 4) == 6) {
        if (len < 40 || be16(p + 4) == 0) { return false; } /* No jumbograms. */
        total = 40U + be16(p + 4);
        if (total > len) { return false; }
        off = 40; next = p[6]; addr = p + 24; addr_len = 16; family = AF_INET6;
        /* Bound extension walking. Fragment/ESP/unknown headers pass through
         * unobserved, including IPv6 atomic fragments; there is no reassembly. */
        for (unsigned ext = 0; next != IPPROTO_UDP; ext++) {
            if (ext == 8 || off + 2 > total) { return false; }
            size_t n;
            if (next == 0 || next == 43 || next == 60) { n = ((size_t)p[off + 1] + 1) * 8; }
            else if (next == 51) { n = ((size_t)p[off + 1] + 2) * 4; }
            else { return false; }
            if (n > total - off) { return false; }
            next = p[off]; off += n;
        }
    } else { return false; }
    if (next != IPPROTO_UDP || total - off < 8 || be16(p + off) != 53) { return false; }
    size_t udp_len = be16(p + off + 4);
    if (udp_len < 8 + MT_DNS_HEADER_LEN || udp_len > total - off) { return false; }
    const uint8_t *dns = p + off + 8;
    if (!(be16(dns + 2) & MT_DNS_FLAG_QR)) { return false; }
    mt_dns_msg_t *msg = NULL;
    if (mt_dns_msg_parse(dns, udp_len - 8, &msg) != MT_OK) { return false; }
    if (mt_dns_query_log_enabled(q->query_log)) {
        struct timespec ts = {0};
        (void)clock_gettime(CLOCK_REALTIME, &ts);
        int64_t seen_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        for (size_t i = 0; i < msg->n_questions; i++) {
            const mt_dns_question_t *question = &msg->questions[i];
            (void)mt_dns_query_log_append_wire(q->query_log, addr, addr_len,
                question->name, question->name_len, question->qtype, false, seen_ms);
        }
    }
    char client[INET6_ADDRSTRLEN] = "unknown";
    (void)inet_ntop(family, addr, client, sizeof(client));
    if (q->cb) { q->cb(msg, client, "udp", q->ud); }
    MT_DEBUG("NFQUEUE DNS response observed: id=%u client=%s answers=%zu",
             msg->id, client, msg->n_answers);
    mt_dns_msg_free(msg);
    return true;
}

static struct nlmsghdr *queue_header(void *buf, uint16_t command,
    uint16_t queue_num, uint16_t flags, uint32_t seq)
{
    struct nlmsghdr *h = mnl_nlmsg_put_header(buf);
    h->nlmsg_type = (uint16_t)((NFNL_SUBSYS_QUEUE << 8) | command);
    h->nlmsg_flags = flags;
    h->nlmsg_seq = seq;
    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(h, sizeof(*nfg));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_num);
    return h;
}

static mt_err_t send_verdict(mt_dnsqueue_t *q, uint32_t id)
{
    union { struct nlmsghdr align; uint8_t bytes[64]; } buf;
    struct nlmsghdr *h = queue_header(buf.bytes, NFQNL_MSG_VERDICT,
        q->cfg.queue_num, NLM_F_REQUEST, 0);
    struct nfqnl_msg_verdict_hdr verdict = { .verdict = htonl(NF_ACCEPT), .id = htonl(id) };
    mnl_attr_put(h, NFQA_VERDICT_HDR, sizeof(verdict), &verdict);
    ssize_t n;
    do { n = mnl_socket_sendto(q->nl, h, h->nlmsg_len); } while (n < 0 && errno == EINTR);
    if (n < 0) { return mt_err_from_errno(errno); }
    if ((size_t)n != h->nlmsg_len) { return MT_ERR_IO; }
    q->stats.accepted++;
    return MT_OK;
}

static mt_err_t accept_packet(mt_dnsqueue_t *q, uint32_t id)
{
    if (q->pending_count == 0) {
        mt_err_t err = send_verdict(q, id);
        if (err != MT_ERR_AGAIN) { return err; }
    }
    if (q->pending_count == MT_DNSQUEUE_MAXLEN) { return MT_ERR_LIMIT; }
    size_t tail = (q->pending_head + q->pending_count) % MT_DNSQUEUE_MAXLEN;
    q->pending[tail] = id;
    q->pending_count++;
    return MT_OK;
}

static mt_err_t flush_verdicts(mt_dnsqueue_t *q)
{
    while (q->pending_count) {
        mt_err_t err = send_verdict(q, q->pending[q->pending_head]);
        if (err != MT_OK) { return err; }
        q->pending_head = (q->pending_head + 1) % MT_DNSQUEUE_MAXLEN;
        q->pending_count--;
    }
    return MT_OK;
}

/* A malformed optional/payload attribute never withholds a known ID's
 * verdict. Missing IDs and broken netlink envelopes are fatal because an
 * unidentifiable queued packet could otherwise wait forever. */
static mt_err_t packet_message(mt_dnsqueue_t *q, const uint8_t *buf, size_t len,
                               bool observe)
{
    if (len < sizeof(struct nlmsghdr) + sizeof(struct nfgenmsg)) { return MT_ERR_PROTO; }
    struct nfgenmsg nfg;
    memcpy(&nfg, buf + sizeof(struct nlmsghdr), sizeof(nfg));
    if (ntohs(nfg.res_id) != q->cfg.queue_num) { return MT_ERR_PROTO; }
    bool valid = nfg.version == NFNETLINK_V0;
    bool have_id = false, have_cap = false, have_payload = false;
    uint32_t id = 0, cap_len = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    size_t off = sizeof(struct nlmsghdr) + sizeof(nfg);
    while (off < len) {
        struct nlattr a;
        if (len - off < sizeof(a)) { valid = false; break; }
        memcpy(&a, buf + off, sizeof(a));
        if (a.nla_len < sizeof(a) || a.nla_len > len - off) { valid = false; break; }
        const uint8_t *value = buf + off + sizeof(a);
        size_t value_len = a.nla_len - sizeof(a);
        unsigned type = a.nla_type & 0x3fffU;
        if (type == NFQA_PACKET_HDR) {
            if (have_id || value_len != sizeof(struct nfqnl_msg_packet_hdr)) { valid = false; }
            if (!have_id && value_len >= sizeof(struct nfqnl_msg_packet_hdr)) {
                id = be32(value); have_id = true;
            }
        } else if (type == NFQA_PAYLOAD) {
            if (have_payload) { valid = false; }
            payload = value; payload_len = value_len; have_payload = true;
        } else if (type == MT_NFQA_CAP_LEN) {
            if (have_cap || value_len != 4) { valid = false; }
            else { cap_len = be32(value); have_cap = true; }
        }
        size_t aligned = ((size_t)a.nla_len + 3U) & ~(size_t)3U;
        /* Kernel NFQA_PAYLOAD can be the unpadded final attribute. The
         * alignment gap is required only before another attribute. */
        if (aligned > len - off) {
            if (a.nla_len != len - off) { valid = false; }
            break;
        }
        off += aligned;
    }
    if (!have_id) { return MT_ERR_PROTO; }
    q->stats.packets++;
    if (observe && valid && have_payload && (!have_cap || cap_len == payload_len) &&
        observe_packet(q, payload, payload_len)) { q->stats.observed++; }
    else { q->stats.ignored++; }
    return accept_packet(q, id);
}

static mt_err_t dispatch_datagram(mt_dnsqueue_t *q, const uint8_t *buf, size_t len,
    bool observe, uint32_t ack_seq, bool *acked)
{
    size_t off = 0;
    while (off < len) {
        struct nlmsghdr h;
        if (len - off < sizeof(h)) { return MT_ERR_PROTO; }
        memcpy(&h, buf + off, sizeof(h));
        if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > len - off ||
            (h.nlmsg_pid != 0 && h.nlmsg_pid != q->portid)) { return MT_ERR_PROTO; }
        const uint8_t *p = buf + off;
        mt_err_t err = MT_OK;
        if (h.nlmsg_type == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET)) {
            err = packet_message(q, p, h.nlmsg_len, observe);
        } else if (h.nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr e;
            if (h.nlmsg_len < sizeof(h) + sizeof(e)) { return MT_ERR_PROTO; }
            memcpy(&e, p + sizeof(h), sizeof(e));
            if (e.error > 0) { return MT_ERR_PROTO; }
            if (e.error < 0) {
                /* Kernel errno is negative and bounded, never negate INT_MIN. */
                if (e.error < -4095) { return MT_ERR_PROTO; }
                MT_ERROR("NFQUEUE kernel error: %s", strerror(-e.error));
                err = mt_err_from_errno(-e.error);
            } else if (ack_seq && h.nlmsg_seq == ack_seq && acked) { *acked = true; }
        } else if (h.nlmsg_type == NLMSG_OVERRUN) {
            q->stats.receive_overflows++;
        } else if (h.nlmsg_type != NLMSG_NOOP) { return MT_ERR_PROTO; }
        if (err != MT_OK) { return err; }
        size_t aligned = ((size_t)h.nlmsg_len + 3U) & ~(size_t)3U;
        /* Netlink's last message may end at nlmsg_len, without tail padding. */
        if (aligned > len - off) { return h.nlmsg_len == len - off ? MT_OK : MT_ERR_PROTO; }
        off += aligned;
    }
    return MT_OK;
}

static mt_err_t receive_datagram(mt_dnsqueue_t *q, size_t *len)
{
    struct sockaddr_nl peer;
    memset(&peer, 0, sizeof(peer));
    struct iovec iov = { .iov_base = q->recvbuf, .iov_len = MT_DNSQUEUE_RECV_SIZE };
    struct msghdr msg = { .msg_name = &peer, .msg_namelen = sizeof(peer),
                         .msg_iov = &iov, .msg_iovlen = 1 };
    ssize_t n;
    do { n = recvmsg(q->fd, &msg, MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (errno == ENOBUFS) {
            q->stats.receive_overflows++;
            if (q->stats.receive_overflows == 1) {
                MT_WARN("NFQUEUE receive buffer overflow: DNS responses may have been lost or missed");
            }
            return MT_ERR_LIMIT;
        }
        return mt_err_from_errno(errno);
    }
    if (n == 0) { return MT_ERR_CLOSED; }
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        msg.msg_namelen != sizeof(peer) || peer.nl_family != AF_NETLINK ||
        peer.nl_pid != 0 || peer.nl_groups != 0) { return MT_ERR_PROTO; }
    *len = (size_t)n;
    return MT_OK;
}

static void close_socket(mt_dnsqueue_t *q)
{
    if (q->verdict_timer) {
        (void)mt_loop_del_timer(q->loop, q->verdict_timer); q->verdict_timer = 0;
    }
    if (q->watched) { (void)mt_loop_del_fd(q->loop, q->fd); q->watched = false; }
    if (q->nl) { (void)mnl_socket_close(q->nl); q->nl = NULL; }
    q->fd = -1; q->pending_count = 0; q->pending_head = 0;
    q->stats.running = false;
}

static void runtime_failure(mt_dnsqueue_t *q, mt_err_t err)
{
    q->stats.errors++;
    MT_ERROR("NFQUEUE observation stopped: %s; queued packets may be lost, subsequent packets use queue-bypass",
             mt_err_str(err));
    close_socket(q);
    if (q->error_cb) { q->error_cb(err, q->error_ud); }
}

static void verdict_timeout(mt_loop_t *loop, void *ud)
{
    (void)loop;
    mt_dnsqueue_t *q = ud;
    q->verdict_timer = 0;
    runtime_failure(q, MT_ERR_TIMEOUT);
}

static mt_err_t update_watch(mt_dnsqueue_t *q)
{
    if (q->pending_count) {
        if (!q->verdict_timer) {
            mt_err_t err = mt_loop_add_timer(q->loop, MT_DNSQUEUE_DEADLINE_MS, 0,
                verdict_timeout, q, &q->verdict_timer);
            if (err != MT_OK) { return err; }
        }
    } else if (q->verdict_timer) {
        (void)mt_loop_del_timer(q->loop, q->verdict_timer); q->verdict_timer = 0;
    }
    return mt_loop_mod_fd(q->loop, q->fd, q->pending_count ? EPOLLOUT : EPOLLIN);
}

static void queue_ready(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop; (void)fd;
    mt_dnsqueue_t *q = ud;
    mt_err_t err = MT_OK;
    if (q->pending_count) {
        err = flush_verdicts(q);
        if (err != MT_OK && err != MT_ERR_AGAIN) { runtime_failure(q, err); return; }
    }
    if (!q->pending_count && (events & (EPOLLIN | EPOLLERR))) {
        for (unsigned budget = 0; budget < MT_DNSQUEUE_IO_BUDGET; budget++) {
            size_t len = 0;
            err = receive_datagram(q, &len);
            if (err == MT_ERR_AGAIN) { break; }
            if (err == MT_ERR_LIMIT) { continue; } /* Kernel receive overflow. */
            if (err == MT_OK) { err = dispatch_datagram(q, q->recvbuf, len, true, 0, NULL); }
            if (err != MT_OK) { runtime_failure(q, err); return; }
            if (q->pending_count) { break; }
        }
    }
    if (events & EPOLLHUP) { runtime_failure(q, MT_ERR_CLOSED); return; }
    err = update_watch(q);
    if (err != MT_OK) { runtime_failure(q, err); }
}

static mt_err_t wait_io(mt_dnsqueue_t *q, short events, int64_t deadline)
{
    int64_t now = monotonic_ms();
    if (now < 0) { return MT_ERR_IO; }
    if (now >= deadline) { return MT_ERR_TIMEOUT; }
    struct pollfd pfd = { .fd = q->fd, .events = events };
    int ret = poll(&pfd, 1, (int)(deadline - now));
    if (ret < 0) { return errno == EINTR ? MT_ERR_AGAIN : mt_err_from_errno(errno); }
    if (ret == 0) { return MT_ERR_TIMEOUT; }
    if (pfd.revents & (POLLHUP | POLLNVAL)) { return MT_ERR_CLOSED; }
    return MT_OK;
}

static mt_err_t bind_queue(mt_dnsqueue_t *q)
{
    union { struct nlmsghdr align; uint8_t bytes[128]; } buf;
    struct nlmsghdr *h = queue_header(buf.bytes, NFQNL_MSG_CONFIG, q->cfg.queue_num,
        NLM_F_REQUEST | NLM_F_ACK, ++q->seq);
    struct nfqnl_msg_config_cmd cmd = { .command = NFQNL_CFG_CMD_BIND, .pf = htons(AF_INET) };
    struct nfqnl_msg_config_params params = { .copy_range = htonl(0xffff), .copy_mode = NFQNL_COPY_PACKET };
    /* One config request, with all settings acknowledged before installing
     * interception rules. Older kernels may create the queue before rejecting
     * flags; start's failure path closes the socket and removes that instance.
     * Never PF_UNBIND: that could disrupt another process on old kernels. */
    mnl_attr_put(h, NFQA_CFG_CMD, sizeof(cmd), &cmd);
    mnl_attr_put(h, NFQA_CFG_PARAMS, sizeof(params), &params);
    mnl_attr_put_u32(h, NFQA_CFG_QUEUE_MAXLEN, htonl(MT_DNSQUEUE_MAXLEN));
    mnl_attr_put_u32(h, NFQA_CFG_MASK, htonl(NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_GSO));
    mnl_attr_put_u32(h, NFQA_CFG_FLAGS, htonl(NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_GSO));
    int64_t now = monotonic_ms();
    if (now < 0) { return MT_ERR_IO; }
    int64_t deadline = now + MT_DNSQUEUE_DEADLINE_MS;
    for (;;) {
        ssize_t n = mnl_socket_sendto(q->nl, h, h->nlmsg_len);
        if (n >= 0) { if ((size_t)n != h->nlmsg_len) { return MT_ERR_IO; } break; }
        if (errno != EAGAIN && errno != EINTR) { return mt_err_from_errno(errno); }
        mt_err_t err = wait_io(q, POLLOUT, deadline);
        if (err != MT_OK && err != MT_ERR_AGAIN) { return err; }
    }
    bool acked = false;
    while (!acked || q->pending_count) {
        mt_err_t err = flush_verdicts(q);
        if (err != MT_OK && err != MT_ERR_AGAIN) { return err; }
        if (acked && !q->pending_count) { break; }
        err = wait_io(q, (short)(POLLIN | (q->pending_count ? POLLOUT : 0)), deadline);
        if (err == MT_ERR_AGAIN) { continue; }
        if (err != MT_OK) { return err; }
        size_t len = 0;
        err = receive_datagram(q, &len);
        if (err == MT_ERR_AGAIN || err == MT_ERR_LIMIT) { continue; }
        if (err != MT_OK) { return err; }
        err = dispatch_datagram(q, q->recvbuf, len, false, q->seq, &acked);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

mt_err_t mt_dnsqueue_create(const mt_dnsqueue_config_t *cfg, mt_loop_t *loop,
    mt_dnsproxy_msg_cb cb, void *ud, mt_dnsqueue_t **out)
{
    if (!out) { return MT_ERR_INVAL; }
    *out = NULL;
    if (!cfg || !loop) { return MT_ERR_INVAL; }
    mt_dnsqueue_t *q = calloc(1, sizeof(*q));
    if (!q) { return MT_ERR_NOMEM; }
    q->recvbuf = malloc(MT_DNSQUEUE_RECV_SIZE);
    if (!q->recvbuf) { free(q); return MT_ERR_NOMEM; }
    q->cfg = *cfg; q->loop = loop; q->cb = cb; q->ud = ud; q->fd = -1;
    *out = q;
    return MT_OK;
}

mt_err_t mt_dnsqueue_start(mt_dnsqueue_t *q)
{
    if (!q) { return MT_ERR_INVAL; }
    if (q->nl || q->stats.running) { return MT_ERR_STATE; }
    struct utsname kernel;
    if (uname(&kernel) != 0) { return mt_err_from_errno(errno); }
    if (!supported_release(kernel.release)) {
        MT_ERROR("experimental NFQUEUE requires Linux >= 3.10 with fail-open/GSO; running %s", kernel.release);
        return MT_ERR_STATE;
    }
    q->nl = mnl_socket_open(NETLINK_NETFILTER);
    if (!q->nl) {
        int e = errno;
        MT_ERROR("failed to open NFQUEUE socket: %s", strerror(e));
        return mt_err_from_errno(e);
    }
    q->fd = mnl_socket_get_fd(q->nl);
    mt_err_t err = MT_OK;
    if (fcntl(q->fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(q->fd, F_SETFL, O_NONBLOCK) < 0 ||
        mnl_socket_bind(q->nl, 0, MNL_SOCKET_AUTOPID) < 0) { err = mt_err_from_errno(errno); }
    if (err == MT_OK) {
        q->portid = mnl_socket_get_portid(q->nl);
        int rcvbuf = 256 * 1024;
        if (setsockopt(q->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0) {
            MT_WARN("could not enlarge NFQUEUE receive buffer: %s", strerror(errno));
        }
        err = bind_queue(q);
    }
    if (err == MT_OK) {
        err = mt_loop_add_fd(q->loop, q->fd, EPOLLIN, queue_ready, q);
        q->watched = err == MT_OK;
    }
    if (err != MT_OK) {
        MT_ERROR("failed to bind/configure NFQUEUE %u with fail-open/GSO: %s", q->cfg.queue_num, mt_err_str(err));
        close_socket(q);
        return err;
    }
    q->stats.running = true;
    return MT_OK;
}

mt_err_t mt_dnsqueue_stop(mt_dnsqueue_t *q)
{
    if (!q || !q->nl) { return MT_OK; }
    if (q->watched) { (void)mt_loop_del_fd(q->loop, q->fd); q->watched = false; }
    if (q->verdict_timer) {
        (void)mt_loop_del_timer(q->loop, q->verdict_timer); q->verdict_timer = 0;
    }
    int64_t now = monotonic_ms();
    int64_t deadline = now + MT_DNSQUEUE_DEADLINE_MS;
    mt_err_t result = now < 0 ? MT_ERR_IO : MT_OK;
    /* Rules are already removed: the kernel queue is bounded at MAXLEN.
     * Retain a deadline as a guard against a failed rule removal/flood. */
    while (result == MT_OK) {
        mt_err_t err = flush_verdicts(q);
        if (err == MT_ERR_AGAIN) {
            err = wait_io(q, POLLOUT, deadline);
            if (err == MT_OK || err == MT_ERR_AGAIN) { continue; }
        }
        if (err != MT_OK) { result = err; break; }
        size_t len = 0;
        err = receive_datagram(q, &len);
        if (err == MT_ERR_AGAIN) { break; }
        if (err != MT_ERR_LIMIT) {
            if (err == MT_OK) { err = dispatch_datagram(q, q->recvbuf, len, false, 0, NULL); }
            if (err != MT_OK) { result = err; break; }
        }
        now = monotonic_ms();
        if (now < 0) { result = MT_ERR_IO; break; }
        if (now >= deadline) { result = MT_ERR_TIMEOUT; break; }
    }
    if (result != MT_OK) {
        q->stats.errors++;
        MT_WARN("NFQUEUE shutdown drain failed: %s; remaining queued packets may be lost", mt_err_str(result));
    }
    close_socket(q);
    return result;
}

void mt_dnsqueue_destroy(mt_dnsqueue_t *q)
{
    if (!q) { return; }
    (void)mt_dnsqueue_stop(q);
    free(q->recvbuf); free(q);
}

void mt_dnsqueue_set_query_log(mt_dnsqueue_t *q, mt_dns_query_log_t *log)
{ if (q) { q->query_log = log; } }

void mt_dnsqueue_set_error_callback(mt_dnsqueue_t *q, mt_dnsqueue_error_cb cb, void *ud)
{ if (q) { q->error_cb = cb; q->error_ud = ud; } }

void mt_dnsqueue_stats(const mt_dnsqueue_t *q, mt_dnsqueue_stats_t *out)
{
    if (!out) { return; }
    if (q) { *out = q->stats; }
    else { memset(out, 0, sizeof(*out)); }
}
