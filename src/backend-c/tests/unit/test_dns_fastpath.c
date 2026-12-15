/* Include the actual transport response/request handlers. Socket delivery is
 * captured; all parsing, filtering, framing and cleanup use production code. */
/* On 32-bit glibc, sendmsg can be redirected to __sendmsg64. Intercept
 * the source call after including the system declaration on either ABI. */
#define _GNU_SOURCE
#include <sys/socket.h>
static ssize_t capture_sendmsg(int fd, const struct msghdr *msg, int flags);
#undef sendmsg
#define sendmsg capture_sendmsg
#include "../../src/dns/proxy.c"
#undef sendmsg
#include "greatest.h"

mt_err_t __real_mt_dns_msg_pack(const mt_dns_msg_t *msg, uint8_t **out, size_t *len);
mt_err_t __real_mt_dns_msg_parse(const uint8_t *data, size_t len, mt_dns_msg_t **out);
mt_err_t __wrap_mt_dns_msg_pack(const mt_dns_msg_t *msg, uint8_t **out, size_t *len);
mt_err_t __wrap_mt_dns_msg_parse(const uint8_t *data, size_t len, mt_dns_msg_t **out);
mt_err_t __real_mt_loop_add_timer(mt_loop_t *loop, uint64_t initial_ms,
                                 uint64_t interval_ms, mt_timer_cb cb,
                                 void *ud, int *out_id);
mt_err_t __real_mt_loop_add_reusable_timer(mt_loop_t *loop, uint64_t initial_ms,
                                          uint64_t interval_ms, mt_timer_cb cb,
                                          void *ud, int *out_id);
mt_err_t __wrap_mt_loop_add_timer(mt_loop_t *loop, uint64_t initial_ms,
                                 uint64_t interval_ms, mt_timer_cb cb,
                                 void *ud, int *out_id);
mt_err_t __wrap_mt_loop_add_reusable_timer(mt_loop_t *loop, uint64_t initial_ms,
                                          uint64_t interval_ms, mt_timer_cb cb,
                                          void *ud, int *out_id);

/* Force backpressure at a known byte offset, independent of socket buffer
 * size. Other writes (including those in the fixtures) reach the kernel. */
ssize_t __real_send(int fd, const void *data, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags);
void *__real_malloc(size_t len);
void *__wrap_malloc(size_t len);
static bool block_send, fail_copy;
static volatile bool fail_next_malloc; /* linker wrapper changes it inside malloc */
static size_t first_send_bytes;
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    if (block_send) {
        block_send = false;
        fail_next_malloc = fail_copy;
        errno = EAGAIN;
        return -1;
    }
    if (first_send_bytes && first_send_bytes < len) {
        len = first_send_bytes;
        first_send_bytes = 0;
        block_send = true;
    }
    return __real_send(fd, data, len, flags);
}
void *__wrap_malloc(size_t len)
{
    if (fail_next_malloc) { fail_next_malloc = false; return NULL; }
    return __real_malloc(len);
}

static unsigned packs, parses, callbacks, original_aaaa;
static unsigned ordinary_timers, reusable_timers;
static unsigned fail_ordinary_at, fail_reusable_at;
static bool fail_pack;
static uint8_t delivered[MT_DNS_MAX_MSG + 2];
static size_t delivered_len;
mt_err_t __wrap_mt_dns_msg_pack(const mt_dns_msg_t *msg, uint8_t **out, size_t *len)
{
    packs++;
    if (fail_pack) { return MT_ERR_NOMEM; }
    return __real_mt_dns_msg_pack(msg, out, len);
}
mt_err_t __wrap_mt_dns_msg_parse(const uint8_t *data, size_t len, mt_dns_msg_t **out)
{ parses++; return __real_mt_dns_msg_parse(data, len, out); }
mt_err_t __wrap_mt_loop_add_timer(mt_loop_t *loop, uint64_t initial_ms,
                                 uint64_t interval_ms, mt_timer_cb cb,
                                 void *ud, int *out_id)
{
    ordinary_timers++;
    if (ordinary_timers == fail_ordinary_at) { return MT_ERR_NOMEM; }
    return __real_mt_loop_add_timer(loop, initial_ms, interval_ms, cb, ud, out_id);
}
mt_err_t __wrap_mt_loop_add_reusable_timer(mt_loop_t *loop, uint64_t initial_ms,
                                          uint64_t interval_ms, mt_timer_cb cb,
                                          void *ud, int *out_id)
{
    reusable_timers++;
    if (reusable_timers == fail_reusable_at) { return MT_ERR_NOMEM; }
    return __real_mt_loop_add_reusable_timer(loop, initial_ms, interval_ms, cb,
                                            ud, out_id);
}
static ssize_t capture_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    (void)fd; (void)flags;
    if (msg->msg_iovlen != 1 || msg->msg_iov[0].iov_len > sizeof(delivered)) { abort(); }
    delivered_len = msg->msg_iov[0].iov_len;
    memcpy(delivered, msg->msg_iov[0].iov_base, delivered_len);
    return (ssize_t)delivered_len;
}
static void response_hook(const mt_dns_msg_t *msg, const char *client,
                           const char *network, void *ud)
{
    (void)client; (void)network; (void)ud; callbacks++;
    for (size_t i = 0; i < msg->n_answers; i++) {
        if (msg->answers[i].rtype == MT_DNS_TYPE_AAAA) { original_aaaa++; }
    }
}
static void reset(void)
{
    packs = parses = callbacks = original_aaaa = 0;
    ordinary_timers = reusable_timers = fail_ordinary_at = fail_reusable_at = 0;
    delivered_len = 0; fail_pack = false;
    block_send = fail_copy = fail_next_malloc = false;
    first_send_bytes = 0;
}
static size_t response(uint8_t *buf, bool aaaa, bool additional, bool trailing)
{
    static const uint8_t a[] = {
        0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0,
        1,'a',4,'t','e','s','t',0, 0,1,0,1,
        0xc0,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1
    };
    memcpy(buf, a, sizeof(a)); size_t n = sizeof(a);
    if (aaaa) {
        static const uint8_t v6[] = {0xc0,12,0,28,0,1,0,0,0,60,0,16,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
        memcpy(buf + n, v6, sizeof(v6)); n += sizeof(v6);
        if (additional) { buf[11] = 1; } else { buf[7] = 2; }
    }
    if (trailing) { buf[n++] = 0xde; buf[n++] = 0xad; }
    return n;
}
static exchange_t *exchange(mt_dnsproxy_t *p, bool tcp)
{
    exchange_t *ex = calloc(1, sizeof(*ex)); if (!ex) { abort(); }
    ex->is_tcp = tcp; ex->upstream_fd = ex->client_fd = -1;
    exchange_link(p, ex);
    return ex;
}

static int watch_client(exchange_t *ex)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) { abort(); }
    ex->client_fd = pair[0];
    if (mt_loop_add_fd(ex->p->loop, pair[0], 0, on_tcp_client, ex) != MT_OK) { abort(); }
    return pair[1];
}
static int run_response(const uint8_t *buf, size_t len, bool tcp, bool disabled,
                        bool expect_drop, unsigned expected_packs)
{
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop, .cb = response_hook, .udp_fd = -1};
    p.cfg.disable_drop_aaaa = disabled;
    exchange_t *ex = exchange(&p, tcp);
    int peer = tcp ? watch_client(ex) : -1;
    deliver_response(ex, buf, len);
    if (tcp) { close(peer); }
    ASSERT_EQ(expected_packs, packs); ASSERT_EQ(1u, parses);
    if (tcp && !expect_drop) {
        ASSERT(p.exchanges == ex); ASSERT(ex->out_len >= 2);
        ASSERT_EQ(ex->out_len - 2, ((size_t)ex->out[0] << 8) | ex->out[1]);
        delivered_len = ex->out_len - 2; memcpy(delivered, ex->out + 2, delivered_len);
        exchange_finish(ex, false);
    }
    ASSERT(p.exchanges == NULL); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
    if (expect_drop) { ASSERT_EQ(0u, delivered_len); }
    else { ASSERT(delivered_len >= MT_DNS_HEADER_LEN); }
    mt_loop_destroy(loop); return GREATEST_TEST_RES_PASS;
}
static greatest_test_res assert_baseline_pack(const uint8_t *buf, size_t len)
{
    mt_dns_msg_t *parsed = NULL;
    ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(buf, len, &parsed));
    uint8_t *packed = NULL;
    size_t packed_len = 0;
    ASSERT_EQ(MT_OK, __real_mt_dns_msg_pack(parsed, &packed, &packed_len));
    ASSERT_EQ(packed_len, delivered_len);
    ASSERT_EQ(0, memcmp(packed, delivered, packed_len));
    free(packed); mt_dns_msg_free(parsed);
    PASS();
}
TEST unchanged_udp_is_verbatim_and_tcp_retains_baseline_filtering_pack(void)
{
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        for (unsigned disabled = 0; disabled < 2; disabled++) {
            for (unsigned trailing = 0; trailing < 2; trailing++) {
                uint8_t buf[128]; size_t n = response(buf, false, false, trailing != 0);
                bool normalized = tcp && !disabled;
                reset(); fail_pack = !normalized;
                ASSERT_EQ(GREATEST_TEST_RES_PASS,
                    run_response(buf, n, tcp != 0, disabled != 0, false, normalized ? 1u : 0u));
                ASSERT_EQ(1u, callbacks);
                if (normalized) {
                    CHECK_CALL(assert_baseline_pack(buf, n));
                    ASSERT(delivered_len <= n); /* preserve compression when repacking */
                } else {
                    ASSERT_EQ(n, delivered_len); ASSERT_EQ(0, memcmp(buf, delivered, n));
                }
            }
        }
    }
    PASS();
}
TEST answer_filter_keeps_original_hook_and_additional_records(void)
{
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        for (unsigned disabled = 0; disabled < 2; disabled++) {
            for (unsigned additional = 0; additional < 2; additional++) {
                uint8_t buf[128]; size_t n = response(buf, true, additional != 0, false);
                reset(); bool modified = !disabled && !additional;
                bool normalized = !disabled && (tcp || !additional);
                ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(buf, n, tcp != 0, disabled != 0, false, normalized ? 1u : 0u));
                ASSERT_EQ(1u, callbacks); ASSERT_EQ(additional ? 0u : 1u, original_aaaa);
                mt_dns_msg_t *parsed = NULL;
                ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(delivered, delivered_len, &parsed));
                ASSERT_EQ(additional || modified ? 1u : 2u, parsed->n_answers);
                ASSERT_EQ(additional ? 1u : 0u, parsed->n_additional);
                ASSERT_EQ(60u, parsed->answers[0].ttl); ASSERT_EQ(1u, parsed->answers[0].rclass);
                if (!modified && normalized) { CHECK_CALL(assert_baseline_pack(buf, n)); }
                if (!normalized) { ASSERT_EQ(n, delivered_len); ASSERT_EQ(0, memcmp(buf, delivered, n)); }
                mt_dns_msg_free(parsed);
            }
        }
    }
    PASS();
}
TEST compressed_cname_multi_a_and_authority_preserve_transport_policy(void)
{
    /* CNAME target at offset 40, authority NS target at offset 93. Both
     * answer owners and the additional AAAA owner use compression pointers. */
    static const uint8_t buf[] = {
        0x12,0x34,0x81,0x80,0,1,0,3,0,1,0,1,
        5,'a','l','i','a','s',4,'t','e','s','t',0,0,1,0,1,
        0xc0,12,0,5,0,1,0,0,0,60,0,9,6,'t','a','r','g','e','t',0xc0,18,
        0xc0,40,0,1,0,1,0,0,0,30,0,4,192,0,2,1,
        0xc0,40,0,1,0,1,0,0,0,15,0,4,192,0,2,2,
        0xc0,18,0,2,0,1,0,0,0,90,0,5,2,'n','s',0xc0,18,
        0xc0,93,0,28,0,1,0,0,0,90,0,16,
        0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
    };
    for (unsigned tcp = 0; tcp < 2; tcp++) {
      for (unsigned disabled = 0; disabled < 2; disabled++) {
        bool normalized = tcp && !disabled;
        reset(); fail_pack = !normalized;
        ASSERT_EQ(GREATEST_TEST_RES_PASS,
            run_response(buf, sizeof(buf), tcp != 0, disabled != 0, false, normalized ? 1u : 0u));
        ASSERT_EQ(1u, callbacks); ASSERT_EQ(0u, original_aaaa);
        if (normalized) {
            CHECK_CALL(assert_baseline_pack(buf, sizeof(buf)));
        } else {
            ASSERT_EQ(sizeof(buf), delivered_len);
            ASSERT_EQ(0, memcmp(buf, delivered, sizeof(buf)));
        }
        mt_dns_msg_t *parsed = NULL;
        ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(delivered, delivered_len, &parsed));
        ASSERT_EQ(3u, parsed->n_answers); ASSERT_EQ(1u, parsed->n_authority);
        ASSERT_EQ(1u, parsed->n_additional);
        ASSERT_EQ(MT_DNS_TYPE_CNAME, parsed->answers[0].rtype);
        ASSERT_EQ(MT_DNS_TYPE_A, parsed->answers[1].rtype);
        ASSERT_EQ(MT_DNS_TYPE_A, parsed->answers[2].rtype);
        ASSERT_EQ(MT_DNS_TYPE_NS, parsed->authority[0].rtype);
        ASSERT_EQ(MT_DNS_TYPE_AAAA, parsed->additional[0].rtype);
        ASSERT_EQ(30u, parsed->answers[1].ttl); ASSERT_EQ(15u, parsed->answers[2].ttl);
        ASSERT_EQ(1u, parsed->answers[1].rdata[3]); ASSERT_EQ(2u, parsed->answers[2].rdata[3]);
        mt_dns_msg_free(parsed);
      }
    }
    PASS();
}

static size_t repeated_answer_response(uint8_t *buf, size_t answer_count,
                                       bool add_aaaa)
{
    size_t p = 0;
    const uint16_t count = (uint16_t)(answer_count + (add_aaaa ? 1u : 0u));
    uint8_t header[] = {0x12,0x34,0x81,0x80,0,1,
                        (uint8_t)(count >> 8), (uint8_t)count,0,0,0,0};
    memcpy(buf + p, header, sizeof(header)); p += sizeof(header);
    static const uint8_t qname[] = {
        18,'l','o','n','g','-','s','e','r','v','i','c','e','-','l','a','b','e','l',
        7,'e','x','a','m','p','l','e',3,'c','o','m',0
    };
    memcpy(buf + p, qname, sizeof(qname)); p += sizeof(qname);
    buf[p++] = 0; buf[p++] = 1; buf[p++] = 0; buf[p++] = 1;
    static const uint8_t answer[] = {
        0xc0,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1
    };
    for (size_t i = 0; i < answer_count; i++) {
        memcpy(buf + p, answer, sizeof(answer));
        buf[p + 15] = (uint8_t)(i + 1);
        p += sizeof(answer);
    }
    if (add_aaaa) {
        static const uint8_t v6[] = {
            0xc0,12,0,28,0,1,0,0,0,60,0,16,0x20,1,0x0d,0xb8,
            0,0,0,0,0,0,0,0,0,0,0,1
        };
        memcpy(buf + p, v6, sizeof(v6)); p += sizeof(v6);
    }
    return p;
}
TEST compressed_large_replies_survive_real_udp_filter_and_tcp_repacking(void)
{
    uint8_t *buf = malloc(33000);
    ASSERT(buf != NULL);
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        const size_t count = tcp ? 2000 : 20;
        size_t n = repeated_answer_response(buf, count, tcp == 0);
        ASSERT(n < 33000);
        reset();
        ASSERT_EQ(GREATEST_TEST_RES_PASS,
                  run_response(buf, n, tcp != 0, false, false, 1));
        ASSERT_EQ(1u, callbacks);
        ASSERT_EQ(tcp ? 0u : 1u, original_aaaa);
        if (!tcp) { ASSERT(delivered_len <= 512); }
        mt_dns_msg_t *parsed = NULL;
        ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(delivered, delivered_len, &parsed));
        ASSERT_EQ(count, parsed->n_answers);
        ASSERT_EQ(MT_DNS_TYPE_A, parsed->answers[count - 1].rtype);
        ASSERT_EQ((uint8_t)count, parsed->answers[count - 1].rdata[3]);
        mt_dns_msg_free(parsed);
    }
    free(buf);
    PASS();
}

TEST malformed_and_pack_failure_drop_and_release_exchange(void)
{
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        uint8_t buf[128]; size_t n = response(buf, true, false, false);
        reset(); fail_pack = true;
        ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(buf, n, tcp != 0, false, true, 1));
        ASSERT_EQ(1u, callbacks); ASSERT_EQ(1u, original_aaaa);
        reset();
        ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(buf, n - 1, tcp != 0, false, true, 0));
        ASSERT_EQ(0u, callbacks);
        reset(); buf[12] = 0xc0; buf[13] = 12; /* compression cycle */
        ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(buf, n, tcp != 0, false, true, 0));
        ASSERT_EQ(0u, callbacks);
    }
    uint8_t a[128]; size_t n = response(a, false, false, false);
    reset(); fail_pack = true;
    ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(a, n, true, false, true, 1));
    ASSERT_EQ(1u, callbacks); ASSERT_EQ(0u, original_aaaa);
    PASS();
}
TEST header_only_response_retains_historical_normalization(void)
{
    uint8_t buf[12] = {0x12,0x34,0x81,0x80,0,1,0,1,0,1,0,1};
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        reset(); ASSERT_EQ(GREATEST_TEST_RES_PASS, run_response(buf, sizeof(buf), tcp != 0, false, false, 1));
        ASSERT_EQ(12u, delivered_len);
        for (size_t i = 4; i < 12; i++) { ASSERT_EQ(0u, delivered[i]); }
    }
    PASS();
}
static int bound_endpoint(int type, struct sockaddr_in *address)
{
    int fd = socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { return -1; }
    memset(address, 0, sizeof(*address));
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = (socklen_t)sizeof(*address);
    if (bind(fd, (struct sockaddr *)address, len) != 0 ||
        getsockname(fd, (struct sockaddr *)address, &len) != 0 ||
        (type == SOCK_STREAM && listen(fd, 4) != 0)) {
        close(fd); return -1;
    }
    return fd;
}
static void set_upstream(mt_dnsproxy_t *p, const struct sockaddr_in *address)
{
    p->family = AF_INET;
    memcpy(&p->upstream_sa, address, sizeof(*address));
    p->upstream_sa_len = (socklen_t)sizeof(*address);
    p->cfg.timeout_ms = 60000;
    p->cfg.max_concurrent = 8;
}
TEST upstream_deadline_selects_reuse_only_for_udp_and_releases_on_failure(void)
{
    static const uint8_t query[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',0,0,1,0,1};
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        for (unsigned fail = 0; fail < 2; fail++) {
            struct sockaddr_in address;
            int upstream = bound_endpoint(tcp ? SOCK_STREAM : SOCK_DGRAM, &address);
            ASSERT(upstream >= 0);
            mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
            mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1};
            set_upstream(&p, &address);
            exchange_t *ex = exchange(&p, tcp != 0);
            ex->req_len = sizeof(query);
            if (tcp) {
                ex->req_len += 2;
                ex->req = malloc(ex->req_len); ASSERT(ex->req != NULL);
                ex->req[0] = 0; ex->req[1] = (uint8_t)sizeof(query);
                memcpy(ex->req + 2, query, sizeof(query));
            }
            reset();
            if (fail) {
                if (tcp) { fail_ordinary_at = 1; } else { fail_reusable_at = 1; }
            }
            if (tcp) { start_tcp_upstream(ex); }
            else { start_udp_upstream(ex, query); }
            ASSERT_EQ(tcp ? 1u : 0u, ordinary_timers);
            ASSERT_EQ(tcp ? 0u : 1u, reusable_timers);
            if (!fail) {
                ASSERT(p.exchanges == ex); ASSERT(ex->timer_id > 0);
                ASSERT(ex->upstream_fd >= 0);
                exchange_finish(ex, false);
            }
            ASSERT(p.exchanges == NULL); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
            close(upstream); mt_loop_destroy(loop);
        }
    }
    PASS();
}
static greatest_test_res check_tcp_deadlines(bool ptr, unsigned fail_at)
{
    struct sockaddr_in upstream_address, client_address;
    int upstream = bound_endpoint(SOCK_STREAM, &upstream_address);
    int listener = bound_endpoint(SOCK_STREAM, &client_address);
    ASSERT(upstream >= 0); ASSERT(listener >= 0);
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT(client >= 0);
    ASSERT_EQ(0, connect(client, (struct sockaddr *)&client_address,
                         (socklen_t)sizeof(client_address)));
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1};
    set_upstream(&p, &upstream_address);
    reset(); fail_ordinary_at = fail_at;
    on_tcp_accept(loop, listener, EPOLLIN, &p);
    ASSERT_EQ(1u, ordinary_timers); ASSERT_EQ(0u, reusable_timers);
    if (fail_at == 1) {
        ASSERT(p.exchanges == NULL); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
    } else {
        exchange_t *ex = p.exchanges; ASSERT(ex != NULL);
        ASSERT(ex->timer_id > 0); int read_timer = ex->timer_id;
        uint8_t frame[] = {0,19,0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',0,0,1,0,1};
        if (ptr) { frame[18] = MT_DNS_TYPE_PTR; }
        ASSERT_EQ(1, send(client, frame, 1, MSG_NOSIGNAL));
        on_tcp_client(loop, ex->client_fd, EPOLLIN, ex);
        ASSERT(p.exchanges == ex); ASSERT_EQ(read_timer, ex->timer_id);
        ASSERT_EQ(1u, ordinary_timers); ASSERT_EQ(0u, reusable_timers);
        /* Split the body too. The complete frame must stay in this same
         * allocation through the nonblocking connect and upstream write. */
        ASSERT_EQ(3, send(client, frame + 1, 3, MSG_NOSIGNAL));
        on_tcp_client(loop, ex->client_fd, EPOLLIN, ex);
        ASSERT(p.exchanges == ex); ASSERT_EQ(read_timer, ex->timer_id);
        ASSERT_EQ(2u, ex->req_got); ASSERT_EQ(sizeof(frame) - 2, ex->req_len);
        uint8_t *original = ex->req;
        ASSERT(original && !memcmp(original, frame, 4));
        ASSERT_EQ((ssize_t)(sizeof(frame) - 4),
                  send(client, frame + 4, sizeof(frame) - 4, MSG_NOSIGNAL));
        on_tcp_client(loop, ex->client_fd, EPOLLIN, ex);
        ASSERT_EQ(2u, ordinary_timers); ASSERT_EQ(0u, reusable_timers);
        if (fail_at == 2) {
            ASSERT(p.exchanges == NULL);
        } else {
            ASSERT(p.exchanges == ex); ASSERT(ex->timer_id != read_timer);
            ASSERT(ex->timer_id > 0);
            if (ptr) {
                ASSERT(ex->out_len > 2); ASSERT_EQ(-1, ex->upstream_fd);
                ASSERT(ex->req == NULL);
            } else {
                ASSERT(ex->upstream_fd >= 0); ASSERT_EQ(0u, ex->out_len);
                ASSERT(ex->req == original); ASSERT_EQ(sizeof(frame), ex->req_len);
                ASSERT_EQ(0, memcmp(ex->req, frame, sizeof(frame)));
                /* No second request while the first awaits the upstream. */
                on_tcp_client(loop, ex->client_fd, EPOLLIN, ex);
                ASSERT_EQ(1u, parses);
            }
            exchange_finish(ex, false);
        }
        ASSERT(p.exchanges == NULL); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
    }
    close(client); close(listener); close(upstream); mt_loop_destroy(loop);
    PASS();
}
TEST tcp_accept_partial_read_and_processing_keep_ordinary_deadlines(void)
{
    CHECK_CALL(check_tcp_deadlines(false, 0));
    CHECK_CALL(check_tcp_deadlines(true, 0));
    PASS();
}
TEST tcp_read_and_processing_deadline_failures_release_exchange(void)
{
    CHECK_CALL(check_tcp_deadlines(false, 1));
    CHECK_CALL(check_tcp_deadlines(false, 2));
    PASS();
}

TEST active_exchanges_can_finish_out_of_order(void)
{
    mt_dnsproxy_t *p = calloc(1, sizeof(*p)); ASSERT(p);
    p->udp_fd = p->tcp_fd = -1;
    exchange_t *oldest = exchange(p, true);
    exchange_t *mid = exchange(p, false);
    exchange_t *newer = exchange(p, false);
    exchange_t *head = exchange(p, true);
    exchange_finish(mid, false);
    ASSERT_EQ(3u, mt_dnsproxy_inflight(p));
    ASSERT(head->next == newer && newer->next == oldest && oldest->prev == newer);
    exchange_finish(oldest, false);
    ASSERT(!newer->next && newer->prev == head);
    exchange_finish(head, false);
    ASSERT(p->exchanges == newer && !newer->prev);
    ASSERT_EQ(1u, mt_dnsproxy_inflight(p));
    mt_dnsproxy_destroy(p);
    PASS();
}

TEST failed_client_watch_update_releases_upstream_reply(void)
{
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1};
    exchange_t *ex = exchange(&p, true); /* no registered client */
    uint8_t wire[512];
    size_t len = response(wire, false, false, false);
    reset();
    deliver_response(ex, wire, len);
    ASSERT(!p.exchanges); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
    mt_loop_destroy(loop);
    PASS();
}

TEST udp_request_is_copied_only_when_send_would_block(void)
{
    for (int mode = 0; mode < 3; mode++) {
        struct sockaddr_in address;
        int upstream = bound_endpoint(SOCK_DGRAM, &address);
        ASSERT(upstream >= 0);
        mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1};
        set_upstream(&p, &address);
        exchange_t *ex = exchange(&p, false);
        uint8_t buf[] = {1, 2, 3, 4};
        const uint8_t expected[] = {1, 2, 3, 4};
        ex->req_len = sizeof(buf);
        reset();
        block_send = mode != 0;
        fail_copy = mode == 2;
        start_udp_upstream(ex, buf);
        memset(buf, 0, sizeof(buf)); /* listener reuses the receive buffer */
        if (fail_copy) {
            ASSERT(!fail_next_malloc); ASSERT(!p.exchanges);
        } else {
            ASSERT(p.exchanges == ex);
            if (mode == 1) {
                ASSERT(ex->req && !memcmp(ex->req, expected, sizeof(buf)));
                ASSERT_EQ(0u, ex->req_sent);
                on_upstream(loop, ex->upstream_fd, EPOLLOUT, ex);
            }
            ASSERT(p.exchanges == ex); ASSERT(ex->req == NULL);
            ASSERT_EQ(sizeof(buf), ex->req_sent);
            ASSERT_EQ((ssize_t)sizeof(buf), recv(upstream, buf, sizeof(buf), 0));
            ASSERT_EQ(0, memcmp(buf, expected, sizeof(buf)));
            exchange_finish(ex, false);
        }
        ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
        close(upstream); mt_loop_destroy(loop);
    }
    PASS();
}

TEST tcp_partial_writes_release_buffers_and_keep_framing(void)
{
    int client[2], server[2];
    ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, client));
    ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, server));
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1, .cb = response_hook};
    p.cfg.disable_drop_aaaa = true;
    exchange_t *ex = exchange(&p, true);
    ex->client_fd = client[0]; ex->upstream_fd = server[0];
    ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, client[0], 0, on_tcp_client, ex));
    ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, server[0], EPOLLOUT, on_upstream, ex));

    static const uint8_t request[] = {0,19,0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',0,0,1,0,1};
    ex->req_len = sizeof(request);
    ex->req = malloc(ex->req_len); ASSERT(ex->req);
    memcpy(ex->req, request, sizeof(request));
    reset();
    first_send_bytes = 3;
    on_upstream(loop, server[0], EPOLLOUT, ex);
    ASSERT(p.exchanges == ex); ASSERT(ex->req); ASSERT_EQ(3u, ex->req_sent);
    on_upstream(loop, server[0], EPOLLOUT, ex);
    ASSERT(p.exchanges == ex); ASSERT(!ex->req); ASSERT_EQ(sizeof(request), ex->req_sent);
    uint8_t frame[512], received[512];
    ASSERT_EQ((ssize_t)sizeof(request), recv(server[1], received, sizeof(received), 0));
    ASSERT_EQ(0, memcmp(request, received, sizeof(request)));

    size_t len = response(frame + 2, false, false, false);
    frame[0] = (uint8_t)(len >> 8); frame[1] = (uint8_t)len;
    ASSERT_EQ(4, send(server[1], frame, 4, MSG_NOSIGNAL));
    on_upstream(loop, server[0], EPOLLIN, ex);
    ASSERT(ex->resp && !ex->out); ASSERT_EQ(2u, ex->resp_got);
    uint8_t *original = ex->resp;
    ASSERT_EQ((ssize_t)(len - 2), send(server[1], frame + 4, len - 2, MSG_NOSIGNAL));
    on_upstream(loop, server[0], EPOLLIN, ex);
    ASSERT(p.exchanges == ex); ASSERT_EQ(1u, callbacks);
    ASSERT(!ex->resp && ex->out == original); ASSERT_EQ(len + 2, ex->out_len);

    first_send_bytes = 1;
    on_tcp_client(loop, client[0], EPOLLOUT, ex);
    ASSERT(p.exchanges == ex); ASSERT_EQ(1u, ex->out_sent);
    on_tcp_client(loop, client[0], EPOLLOUT, ex);
    ASSERT(!p.exchanges); ASSERT_EQ(0u, mt_dnsproxy_inflight(&p));
    ASSERT_EQ((ssize_t)(len + 2), recv(client[1], received, sizeof(received), 0));
    ASSERT_EQ(0, memcmp(frame, received, len + 2));
    ASSERT_EQ(0, recv(client[1], received, sizeof(received), 0));
    close(client[1]); close(server[1]); mt_loop_destroy(loop);
    PASS();
}

TEST parsed_request_decides_ptr_without_a_second_detection_parse(void)
{
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop};
    uint8_t query[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',0,0,1,0,1};
    exchange_t ex = {.p = &p, .req = query, .req_len = sizeof(query),
                     .is_tcp = true, .client_fd = -1, .upstream_fd = -1};
    reset(); ASSERT_EQ(REQ_FORWARD, handle_request_common(&ex, ex.req, ex.req_len)); ASSERT_EQ(1u, parses);
    query[16] = 12; p.cfg.disable_fake_ptr = true;
    reset(); ASSERT_EQ(REQ_FORWARD, handle_request_common(&ex, ex.req, ex.req_len)); ASSERT_EQ(1u, parses);
    int peer = watch_client(&ex);
    p.cfg.disable_fake_ptr = false; reset();
    ASSERT_EQ(REQ_REPLIED_ASYNC, handle_request_common(&ex, ex.req, ex.req_len));
    mt_dns_msg_t *ptr = NULL; ASSERT(ex.out_len > 2);
    ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(ex.out + 2, ex.out_len - 2, &ptr));
    ASSERT_EQ(3u, ptr->flags & 15u); ASSERT(ptr->flags & MT_DNS_FLAG_RA);
    ASSERT_EQ(1u, ptr->n_questions); ASSERT_EQ(12u, ptr->questions[0].qtype);
    free(ex.out); ex.out = NULL; mt_dns_msg_free(ptr);
    ASSERT_EQ(MT_OK, mt_loop_del_fd(loop, ex.client_fd));
    close(ex.client_fd); close(peer);
    ex.req_len--; reset(); ASSERT_EQ(REQ_DROP, handle_request_common(&ex, ex.req, ex.req_len));
    ASSERT_EQ(1u, parses); mt_loop_destroy(loop); PASS();
}
TEST ptr_eligibility_preserves_qr_class_and_question_count(void)
{
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t p = {.loop = loop, .udp_fd = -1};
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        for (unsigned qr = 0; qr < 2; qr++) {
            for (unsigned non_in = 0; non_in < 2; non_in++) {
                uint8_t query[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',0,0,12,0,1};
                query[2] = qr ? 0x81 : 1;
                query[18] = non_in ? 3 : 1;
                exchange_t ex = {.p = &p, .req = query, .req_len = sizeof(query),
                                 .is_tcp = tcp != 0, .client_fd = -1, .upstream_fd = -1};
                int peer = tcp ? watch_client(&ex) : -1;
                reset();
                ASSERT_EQ(tcp ? REQ_REPLIED_ASYNC : REQ_DROP, handle_request_common(&ex, ex.req, ex.req_len));
                ASSERT_EQ(1u, parses);
                ASSERT_EQ(0u, ordinary_timers); ASSERT_EQ(0u, reusable_timers);
                const uint8_t *wire = tcp ? ex.out + 2 : delivered;
                size_t len = tcp ? ex.out_len - 2 : delivered_len;
                mt_dns_msg_t *ptr = NULL;
                ASSERT_EQ(MT_OK, __real_mt_dns_msg_parse(wire, len, &ptr));
                ASSERT_EQ(MT_DNS_FLAG_QR | MT_DNS_FLAG_RA | MT_DNS_RCODE_NXDOMAIN, ptr->flags);
                ASSERT_EQ(1u, ptr->n_questions); ASSERT_EQ(MT_DNS_TYPE_PTR, ptr->questions[0].qtype);
                ASSERT_EQ(non_in ? 3u : 1u, ptr->questions[0].qclass);
                mt_dns_msg_free(ptr); free(ex.out);
                if (tcp) {
                    ASSERT_EQ(MT_OK, mt_loop_del_fd(loop, ex.client_fd));
                    close(ex.client_fd); close(peer);
                }
            }
        }
        uint8_t query[26] = {0x12,0x34,1,0,0,2,0,0,0,0,0,0,1,'a',0,0,12,0,1};
        memcpy(query + 19, query + 12, 7);
        exchange_t ex = {.p = &p, .req = query, .req_len = sizeof(query),
                         .is_tcp = tcp != 0, .client_fd = -1, .upstream_fd = -1};
        reset(); ASSERT_EQ(REQ_FORWARD, handle_request_common(&ex, ex.req, ex.req_len));
        ASSERT_EQ(1u, parses); ASSERT(ex.out == NULL); ASSERT_EQ(0u, delivered_len);
        query[5] = 1; ex.req_len = 12;
        reset(); ASSERT_EQ(REQ_FORWARD, handle_request_common(&ex, ex.req, ex.req_len));
        ASSERT_EQ(1u, parses); ASSERT(ex.out == NULL); ASSERT_EQ(0u, delivered_len);
        ex.req_len = 18; /* incomplete QCLASS still drops, before PTR handling */
        reset(); ASSERT_EQ(REQ_DROP, handle_request_common(&ex, ex.req, ex.req_len));
        ASSERT_EQ(1u, parses); ASSERT(ex.out == NULL); ASSERT_EQ(0u, delivered_len);
    }
    mt_loop_destroy(loop); PASS();
}
TEST idle_socket_pool_grows_only_on_demand_for_large_limit(void)
{
    sock_pool_t p = {0};
    pool_init(&p, UINT32_MAX);
    ASSERT(p.fds == NULL);
    ASSERT_EQ(0u, p.allocated);
    int sockets[9];
    for (size_t i = 0; i < 9; i++) {
        sockets[i] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        ASSERT(sockets[i] >= 0);
        pool_put(&p, sockets[i]);
    }
    ASSERT_EQ(9u, p.len);
    ASSERT(p.allocated >= 9u && p.allocated < 32u);
    for (size_t i = 9; i > 0; i--) {
        ASSERT_EQ(sockets[i - 1], pool_get(&p));
        close(sockets[i - 1]);
    }
    pool_clear(&p);
    ASSERT_EQ(0u, p.allocated);
    pool_init(&p, 0);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT(fd >= 0);
    pool_put(&p, fd);
    ASSERT_EQ(0u, p.len);
    ASSERT(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    pool_clear(&p);
    PASS();
}

/* Prime an idle upstream with a local socket pair. The next request uses
 * the normal client parser, processing deadline and transport callbacks. */
static int idle_peer(mt_dnsproxy_t *p)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) < 0) { abort(); }
    tcp_peer_t *peer = calloc(1, sizeof(*peer));
    if (!peer) { abort(); }
    exchange_t *ex = exchange(p, true);
    peer->proxy = p;
    peer->active = ex;
    ex->peer = peer;
    ex->upstream_fd = sv[0];
    if (mt_loop_add_fd(p->loop, sv[0], EPOLLIN, on_tcp_peer, peer) != MT_OK) { abort(); }
    release_upstream(ex, true);
    exchange_finish(ex, false);
    return sv[1];
}

static mt_dnsproxy_t *peer_proxy(mt_loop_t *loop)
{
    mt_dnsproxy_t *p = calloc(1, sizeof(*p));
    if (!p) { abort(); }
    p->loop = loop;
    p->udp_fd = p->tcp_fd = -1;
    p->cfg.max_idle_conns = 1;
    p->cfg.timeout_ms = 60000;
    p->cfg.disable_drop_aaaa = true;
    p->cb = response_hook;
    return p;
}

static const uint8_t peer_query[] = {
    0,24,0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1
};

static int request_on_idle_peer(mt_dnsproxy_t *p)
{
    exchange_t *ex = exchange(p, true);
    int client = watch_client(ex);
    if (send(client, peer_query, sizeof(peer_query), MSG_NOSIGNAL) != (ssize_t)sizeof(peer_query)) {
        abort();
    }
    on_tcp_client(p->loop, ex->client_fd, EPOLLIN, ex);
    return client;
}

TEST tcp_reuses_only_matching_complete_replies_and_never_crosses_clients(void)
{
    for (unsigned kind = 0; kind < 9; kind++) {
        reset();
        mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        mt_dnsproxy_t *p = peer_proxy(loop);
        int server = idle_peer(p);
        tcp_peer_t *peer = p->idle_tcp;
        ASSERT(peer && !peer->active);
        int client = request_on_idle_peer(p);
        exchange_t *ex = p->exchanges;
        ASSERT(ex && ex->peer == peer && peer->active == ex && peer->reused);
        ASSERT(!p->idle_tcp && !p->n_idle_tcp);
        int fd = ex->upstream_fd;
        first_send_bytes = 2;
        on_tcp_peer(loop, fd, EPOLLOUT, peer);
        ASSERT_EQ(2u, ex->req_sent);
        on_tcp_peer(loop, fd, EPOLLOUT, peer);
        ASSERT(ex->req);
        uint8_t wire[512], buf[512];
        ASSERT_EQ((ssize_t)sizeof(peer_query), recv(server, buf, sizeof(buf), 0));
        ASSERT_EQ(0, memcmp(buf, peer_query, sizeof(peer_query)));
        size_t n = response(wire + 2, false, false, false);
        if (kind == 1) { wire[15] = 'A'; } /* DNS case variation */
        if (kind == 2) { wire[3]++; }      /* different transaction */
        if (kind == 3) { wire[15] = 'b'; } /* different question */
        if (kind == 4) { wire[23] = MT_DNS_TYPE_AAAA; }
        if (kind == 5) { n = MT_DNS_HEADER_LEN; wire[5] = 0x85; } /* REFUSED */
        if (kind == 6) { wire[25] = 3; } /* different class */
        if (kind == 7) { wire[4] |= 0x08; } /* different opcode */
        if (kind == 8) { wire[4] &= 0x7f; } /* request instead of response */
        wire[0] = 0; wire[1] = (uint8_t)n;
        ASSERT_EQ((ssize_t)(n + 2), send(server, wire, n + 2, MSG_NOSIGNAL));
        on_tcp_peer(loop, fd, EPOLLIN, peer);
        if (kind == 0 || kind == 1 || kind == 5) {
            ASSERT_EQ(1u, callbacks);
            ASSERT(p->exchanges == ex && !ex->peer && !ex->req && ex->upstream_fd == -1);
            ASSERT_EQ(kind == 5 ? 0u : 1u, p->n_idle_tcp);
            on_tcp_client(loop, ex->client_fd, EPOLLOUT, ex);
            ASSERT_EQ((ssize_t)(n + 2), recv(client, buf, sizeof(buf), 0));
            ASSERT_EQ(0, memcmp(buf, wire, n + 2));
        } else {
            ASSERT_EQ(0u, callbacks);
            ASSERT_EQ(0u, p->n_idle_tcp);
        }
        ASSERT_EQ(0, recv(client, buf, sizeof(buf), MSG_DONTWAIT));
        ASSERT_EQ(0u, mt_dnsproxy_inflight(p));
        ASSERT_EQ(1u, ordinary_timers); ASSERT_EQ(0u, reusable_timers);
        mt_dnsproxy_destroy(p);
        ASSERT_EQ(0, recv(server, buf, sizeof(buf), MSG_DONTWAIT));
        close(server); close(client); mt_loop_destroy(loop);
    }
    PASS();
}

TEST tcp_replaces_stale_connection_before_writing(void)
{
    for (unsigned kind = 0; kind < 4; kind++) {
        reset();
        struct sockaddr_in address;
        int upstream = bound_endpoint(SOCK_STREAM, &address);
        ASSERT(upstream >= 0);
        mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        mt_dnsproxy_t *p = peer_proxy(loop);
        set_upstream(p, &address);
        int server = idle_peer(p);
        int client = request_on_idle_peer(p);
        exchange_t *ex = p->exchanges;
        ASSERT(ex && ex->peer && ex->peer->reused);
        int deadline = ex->timer_id;
        if (kind == 0) { ASSERT_EQ(0, shutdown(server, SHUT_WR)); }
        if (kind == 1) { ASSERT_EQ(1, send(server, "x", 1, MSG_NOSIGNAL)); }
        if (kind == 3) {
            first_send_bytes = 2;
            on_tcp_peer(loop, ex->upstream_fd, EPOLLOUT, ex->peer);
            ASSERT_EQ(2u, ex->req_sent);
        }
        on_tcp_peer(loop, ex->upstream_fd, kind >= 2 ? EPOLLHUP : EPOLLOUT, ex->peer);
        if (kind < 3) {
            ASSERT(p->exchanges == ex && ex->peer && !ex->peer->reused);
            ASSERT_EQ(0u, ex->req_sent);
            ASSERT_EQ(deadline, ex->timer_id);
            ASSERT_EQ(1u, ordinary_timers);
            int fresh = accept(upstream, NULL, NULL);
            ASSERT(fresh >= 0); close(fresh);
        } else {
            ASSERT(!p->exchanges);
            ASSERT_EQ(-1, accept(upstream, NULL, NULL));
        }
        ASSERT_EQ(0u, p->n_idle_tcp);
        mt_dnsproxy_destroy(p);
        close(client); close(server); close(upstream); mt_loop_destroy(loop);
    }
    PASS();
}

TEST tcp_retries_eof_at_frame_boundary_only_once(void)
{
    for (unsigned prefix = 0; prefix < 3; prefix++) {
        reset();
        struct sockaddr_in address;
        int upstream = bound_endpoint(SOCK_STREAM, &address);
        ASSERT(upstream >= 0);
        mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        mt_dnsproxy_t *p = peer_proxy(loop);
        set_upstream(p, &address);
        int server = idle_peer(p);
        int client = request_on_idle_peer(p);
        exchange_t *ex = p->exchanges;
        ASSERT(ex && ex->peer && ex->peer->reused);
        int deadline = ex->timer_id;
        on_tcp_peer(loop, ex->upstream_fd, EPOLLOUT, ex->peer);
        uint8_t buf[512];
        ASSERT_EQ((ssize_t)sizeof(peer_query), recv(server, buf, sizeof(buf), 0));
        ASSERT_EQ(0, memcmp(buf, peer_query, sizeof(peer_query)));
        if (prefix) { ASSERT_EQ((ssize_t)prefix, send(server, buf, prefix, MSG_NOSIGNAL)); }
        ASSERT_EQ(0, shutdown(server, SHUT_WR));
        on_tcp_peer(loop, ex->upstream_fd, EPOLLIN, ex->peer);
        if (!prefix) {
            ASSERT(p->exchanges == ex && ex->peer && !ex->peer->reused);
            ASSERT_EQ(0u, ex->req_sent);
            ASSERT_EQ(deadline, ex->timer_id);
            int fresh = accept(upstream, NULL, NULL);
            ASSERT(fresh >= 0);
            on_tcp_peer(loop, ex->upstream_fd, EPOLLOUT, ex->peer);
            ASSERT_EQ((ssize_t)sizeof(peer_query), recv(fresh, buf, sizeof(buf), 0));
            ASSERT_EQ(0, memcmp(buf, peer_query, sizeof(peer_query)));
            ASSERT_EQ(0, shutdown(fresh, SHUT_WR));
            on_tcp_peer(loop, ex->upstream_fd, EPOLLIN, ex->peer);
            close(fresh);
        }
        ASSERT_EQ(1u, ordinary_timers);
        ASSERT_EQ(0u, callbacks);
        ASSERT(!p->exchanges && !p->idle_tcp);
        ASSERT_EQ(-1, accept(upstream, NULL, NULL));
        mt_dnsproxy_destroy(p);
        close(client); close(server); close(upstream); mt_loop_destroy(loop);
    }
    PASS();
}

TEST tcp_idle_limit_eviction_and_shutdown(void)
{
    mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t *p = peer_proxy(loop);
    p->cfg.max_idle_conns = 2;
    int first = idle_peer(p), second = idle_peer(p), third = idle_peer(p);
    ASSERT_EQ(2u, p->n_idle_tcp);
    uint8_t byte;
    ASSERT_EQ(0, recv(third, &byte, 1, 0));
    tcp_peer_t *tail = p->idle_tcp->next;
    ASSERT(tail && tail->prev == p->idle_tcp);
    on_tcp_peer(loop, tail->fd, EPOLLIN, tail);
    ASSERT_EQ(1u, p->n_idle_tcp);
    ASSERT(!p->idle_tcp->next && !p->idle_tcp->prev);
    ASSERT_EQ(0, recv(first, &byte, 1, 0));
    int fourth = idle_peer(p);
    ASSERT_EQ(2u, p->n_idle_tcp);
    mt_dnsproxy_destroy(p);
    ASSERT_EQ(0, recv(second, &byte, 1, 0));
    ASSERT_EQ(0, recv(fourth, &byte, 1, 0));
    close(first); close(second); close(third); close(fourth);
    mt_loop_destroy(loop);
    PASS();
}

TEST tcp_reuse_watch_failure_timeout_and_shutdown_drop_active_peer(void)
{
    for (unsigned kind = 0; kind < 3; kind++) {
        reset();
        mt_loop_t *loop = NULL; ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        mt_dnsproxy_t *p = peer_proxy(loop);
        p->cfg.max_idle_conns = 2;
        int idle = idle_peer(p), server = idle_peer(p);
        if (kind == 0) {
            ASSERT_EQ(MT_OK, mt_loop_del_fd(loop, p->idle_tcp->fd));
        }
        int client = request_on_idle_peer(p);
        ASSERT_EQ(1u, p->n_idle_tcp);
        if (kind != 0) {
            exchange_t *ex = p->exchanges;
            ASSERT(ex && ex->peer && ex->peer->reused);
            if (kind == 1) {
                ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, ex->timer_id));
                on_timeout(loop, ex);
            }
        }
        ASSERT_EQ(kind == 2 ? 1u : 0u, mt_dnsproxy_inflight(p));
        mt_dnsproxy_destroy(p);
        ASSERT_EQ(0u, callbacks);
        uint8_t byte;
        ASSERT_EQ(0, recv(server, &byte, 1, MSG_DONTWAIT));
        ASSERT_EQ(0, recv(idle, &byte, 1, MSG_DONTWAIT));
        ASSERT_EQ(0, recv(client, &byte, 1, MSG_DONTWAIT));
        close(client); close(server); close(idle);
        mt_loop_destroy(loop);
    }
    PASS();
}

TEST tcp_pool_excludes_nonstandard_requests_and_falls_back_on_oom(void)
{
    reset();
    mt_dnsproxy_t p = {0};
    uint8_t frame[sizeof(peer_query) + 11] = {0};
    memcpy(frame, peer_query, sizeof(peer_query));
    mt_dns_question_t q = {.name_len = 8, .qtype = MT_DNS_TYPE_A, .qclass = 1};
    memcpy(q.name, peer_query + 14, q.name_len);
    mt_dns_rr_t extra = {.rtype = MT_DNS_TYPE_OPT, .name_len = 1};
    mt_dns_msg_t m = {.questions = &q, .n_questions = 1};
    exchange_t ex = {.is_tcp = true, .p = &p, .upstream_fd = -1,
                     .req = frame, .req_len = sizeof(peer_query) - 2};
    prepare_tcp_peer(&ex, &m); ASSERT(!ex.peer);
    p.cfg.max_idle_conns = UINT32_MAX;
    fail_next_malloc = true; prepare_tcp_peer(&ex, &m);
    ASSERT(!fail_next_malloc && !ex.peer);
    m.flags = 5u << 11; prepare_tcp_peer(&ex, &m); ASSERT(!ex.peer);
    m.flags = 0; q.qtype = 252; prepare_tcp_peer(&ex, &m); ASSERT(!ex.peer);
    q.qtype = MT_DNS_TYPE_AAAA;
    ex.req_len += 11; prepare_tcp_peer(&ex, &m); ASSERT(!ex.peer);
    m.additional = &extra; m.n_additional = 1;
    extra.rdata_len = 4; prepare_tcp_peer(&ex, &m); ASSERT(!ex.peer);
    extra.rdata_len = 0; prepare_tcp_peer(&ex, &m);
    ASSERT(ex.peer && !ex.peer->reused);
    release_upstream(&ex, false);
    ASSERT(!ex.peer && !p.idle_tcp);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(tcp_reuses_only_matching_complete_replies_and_never_crosses_clients);
    RUN_TEST(tcp_replaces_stale_connection_before_writing);
    RUN_TEST(tcp_retries_eof_at_frame_boundary_only_once);
    RUN_TEST(tcp_idle_limit_eviction_and_shutdown);
    RUN_TEST(tcp_reuse_watch_failure_timeout_and_shutdown_drop_active_peer);
    RUN_TEST(tcp_pool_excludes_nonstandard_requests_and_falls_back_on_oom);
    RUN_TEST(idle_socket_pool_grows_only_on_demand_for_large_limit);
    RUN_TEST(unchanged_udp_is_verbatim_and_tcp_retains_baseline_filtering_pack);
    RUN_TEST(answer_filter_keeps_original_hook_and_additional_records);
    RUN_TEST(compressed_cname_multi_a_and_authority_preserve_transport_policy);
    RUN_TEST(compressed_large_replies_survive_real_udp_filter_and_tcp_repacking);
    RUN_TEST(malformed_and_pack_failure_drop_and_release_exchange);
    RUN_TEST(header_only_response_retains_historical_normalization);
    RUN_TEST(upstream_deadline_selects_reuse_only_for_udp_and_releases_on_failure);
    RUN_TEST(tcp_accept_partial_read_and_processing_keep_ordinary_deadlines);
    RUN_TEST(tcp_read_and_processing_deadline_failures_release_exchange);
    RUN_TEST(active_exchanges_can_finish_out_of_order);
    RUN_TEST(failed_client_watch_update_releases_upstream_reply);
    RUN_TEST(udp_request_is_copied_only_when_send_would_block);
    RUN_TEST(tcp_partial_writes_release_buffers_and_keep_framing);
    RUN_TEST(parsed_request_decides_ptr_without_a_second_detection_parse);
    RUN_TEST(ptr_eligibility_preserves_qr_class_and_question_count);
    GREATEST_MAIN_END();
}
