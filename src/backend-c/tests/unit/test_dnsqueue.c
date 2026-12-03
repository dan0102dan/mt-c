/* Include production parsing/lifecycle. Linker wrappers replace only the
 * privileged netlink boundary; the loop, buffers, wire codec and verdict
 * construction remain the production implementations. */
#include "../../src/platform/dnsqueue.c"
#include "greatest.h"
#include <unistd.h>

struct mnl_socket *__wrap_mnl_socket_open(int bus);
int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid);
int __wrap_mnl_socket_get_fd(const struct mnl_socket *nl);
unsigned int __wrap_mnl_socket_get_portid(const struct mnl_socket *nl);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len);
int __wrap_mnl_socket_close(struct mnl_socket *nl);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);
int __wrap_uname(struct utsname *out);

static int fake_pair[2] = {-1, -1};
static int fake_token;
static struct mnl_socket *fake_socket(void) { return (struct mnl_socket *)(void *)&fake_token; }
static unsigned opened, closed, configurations, callbacks, verdict_count, error_callbacks;
static unsigned verdict_callbacks[2048];
static uint32_t verdict_ids[2048];
static int config_error, send_error, send_failures, receive_error, receive_failures;
static bool omit_ack, wrong_ack;
static char kernel_release[64] = "6.8.0-test";
static uint8_t last_config[256];
static size_t last_config_len;
static uint16_t last_dns_id;
static size_t last_answers;
static unsigned aaaa_answers;
static char last_client[INET6_ADDRSTRLEN];
static mt_loop_t *error_loop;

struct mnl_socket *__wrap_mnl_socket_open(int bus)
{
    if (bus != NETLINK_NETFILTER || socketpair(AF_UNIX, SOCK_DGRAM, 0, fake_pair) != 0) { abort(); }
    opened++; return fake_socket();
}
int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid)
{ if (nl != fake_socket() || groups || pid != MNL_SOCKET_AUTOPID) { abort(); } return 0; }
int __wrap_mnl_socket_get_fd(const struct mnl_socket *nl)
{ if (nl != fake_socket()) { abort(); } return fake_pair[0]; }
unsigned int __wrap_mnl_socket_get_portid(const struct mnl_socket *nl)
{ if (nl != fake_socket()) { abort(); } return 123; }
int __wrap_mnl_socket_close(struct mnl_socket *nl)
{
    if (nl != fake_socket()) { abort(); }
    close(fake_pair[0]); close(fake_pair[1]); fake_pair[0] = fake_pair[1] = -1;
    closed++; return 0;
}
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len)
{
    if (nl != fake_socket()) { abort(); }
    const struct nlmsghdr *h = buf;
    if (h->nlmsg_type == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG)) {
        configurations++;
        if (len > sizeof(last_config)) { abort(); }
        memcpy(last_config, buf, len); last_config_len = len;
        if (!omit_ack) {
            union { struct nlmsghdr align; uint8_t bytes[128]; } ack;
            struct nlmsghdr *a = mnl_nlmsg_put_header(ack.bytes);
            a->nlmsg_type = NLMSG_ERROR; a->nlmsg_seq = h->nlmsg_seq + (wrong_ack ? 1U : 0U);
            a->nlmsg_pid = 123;
            struct nlmsgerr *e = mnl_nlmsg_put_extra_header(a, sizeof(*e));
            e->error = -config_error; e->msg = *h;
            if (send(fake_pair[1], ack.bytes, a->nlmsg_len, 0) != (ssize_t)a->nlmsg_len) { abort(); }
        }
    } else if (h->nlmsg_type == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT)) {
        if (send_failures > 0) { send_failures--; errno = send_error; return -1; }
        struct nfgenmsg *nfg = mnl_nlmsg_get_payload(h);
        const uint8_t *attr = (const uint8_t *)nfg + sizeof(*nfg);
        struct nlattr a; memcpy(&a, attr, sizeof(a));
        if (ntohs(nfg->res_id) != 3553 || a.nla_type != NFQA_VERDICT_HDR ||
            a.nla_len != sizeof(a) + sizeof(struct nfqnl_msg_verdict_hdr) ||
            h->nlmsg_flags != NLM_F_REQUEST || h->nlmsg_len != 32 ||
            be32(attr + sizeof(a)) != NF_ACCEPT || verdict_count >= 2048) { abort(); }
        /* There is exactly one verdict attr, never a replacement packet. */
        verdict_ids[verdict_count] = be32(attr + sizeof(a) + 4);
        verdict_callbacks[verdict_count] = callbacks;
        verdict_count++;
    } else { abort(); }
    return (ssize_t)len;
}
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    if (fd != fake_pair[0]) { return __real_recvmsg(fd, msg, flags); }
    if (receive_failures > 0) { receive_failures--; errno = receive_error; return -1; }
    ssize_t n = __real_recvmsg(fd, msg, flags);
    if (n >= 0) {
        struct sockaddr_nl *peer = msg->msg_name;
        memset(peer, 0, sizeof(*peer)); peer->nl_family = AF_NETLINK;
        msg->msg_namelen = sizeof(*peer);
    }
    return n;
}
int __wrap_uname(struct utsname *out)
{ memset(out, 0, sizeof(*out)); memcpy(out->release, kernel_release, strlen(kernel_release) + 1); return 0; }

static void reset(void)
{
    opened = closed = configurations = callbacks = verdict_count = error_callbacks = 0;
    config_error = send_error = send_failures = receive_error = receive_failures = 0;
    last_dns_id = 0; last_answers = 0; aaaa_answers = 0; last_client[0] = 0;
    omit_ack = wrong_ack = false; error_loop = NULL;
    memcpy(kernel_release, "6.8.0-test", sizeof("6.8.0-test"));
}
static void response(const mt_dns_msg_t *msg, const char *client, const char *network, void *ud)
{
    (void)ud;
    if (strcmp(network, "udp")) { abort(); }
    callbacks++; last_dns_id = msg->id; last_answers = msg->n_answers;
    memcpy(last_client, client, strlen(client) + 1);
    for (size_t i = 0; i < msg->n_answers; i++) {
        if (msg->answers[i].rtype == MT_DNS_TYPE_AAAA) { aaaa_answers++; }
    }
}
static void failed(mt_err_t err, void *ud)
{
    mt_dnsqueue_t *q = ud;
    if (err == MT_OK || q->nl || q->stats.running) { abort(); }
    error_callbacks++;
    if (error_loop) { mt_loop_stop(error_loop); }
}
static mt_dnsqueue_t *new_queue(mt_loop_t **loop)
{
    mt_dnsqueue_t *q = NULL;
    mt_dnsqueue_config_t cfg = {.queue_num = 3553};
    if (mt_loop_create(loop) != MT_OK || mt_dnsqueue_create(&cfg, *loop, response, NULL, &q) != MT_OK) { abort(); }
    mt_dnsqueue_set_error_callback(q, failed, q);
    return q;
}
static void delete_queue(mt_dnsqueue_t *q, mt_loop_t *loop)
{ mt_dnsqueue_destroy(q); mt_loop_destroy(loop); }

static const uint8_t dns_answer[] = {
    0x12,0x34,0x81,0x80,0,1,0,2,0,0,0,0,
    1,'a',4,'t','e','s','t',0, 0,1,0,1,
    0xc0,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1,
    0xc0,12,0,28,0,1,0,0,0,60,0,16,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
};
static void put16(uint8_t *p, size_t n) { p[0] = (uint8_t)(n >> 8); p[1] = (uint8_t)n; }
static size_t ip_packet(uint8_t *p, bool ipv6, bool option)
{
    memset(p, 0, 256);
    size_t off = ipv6 ? 40 : 20;
    if (ipv6) {
        p[0] = 0x60; p[6] = option ? 0 : IPPROTO_UDP; p[7] = 64;
        p[24] = 0x20; p[25] = 1; p[26] = 0xd; p[27] = 0xb8; p[39] = 2;
        if (option) { p[40] = IPPROTO_UDP; off += 8; }
    } else {
        p[0] = option ? 0x46 : 0x45; p[9] = IPPROTO_UDP;
        p[16] = 192; p[17] = 0; p[18] = 2; p[19] = 2;
        if (option) { off += 4; }
    }
    put16(p + off, 53); put16(p + off + 2, 20053);
    put16(p + off + 4, 8 + sizeof(dns_answer));
    memcpy(p + off + 8, dns_answer, sizeof(dns_answer));
    size_t len = off + 8 + sizeof(dns_answer);
    put16(p + (ipv6 ? 4 : 2), ipv6 ? len - 40 : len);
    return len;
}
static struct nlmsghdr *packet(uint8_t *buf, uint32_t id, const uint8_t *payload, size_t len)
{
    struct nlmsghdr *h = queue_header(buf, NFQNL_MSG_PACKET, 3553, 0, 0);
    struct nfqnl_msg_packet_hdr ph = {.packet_id = htonl(id), .hw_protocol = htons(0x0800), .hook = 4};
    mnl_attr_put(h, NFQA_PACKET_HDR, sizeof(ph), &ph);
    if (payload) { mnl_attr_put(h, NFQA_PAYLOAD, len, payload); }
    return h;
}
static mt_err_t dispatch(mt_dnsqueue_t *q, uint8_t *buf, size_t len)
{ return dispatch_datagram(q, buf, len, true, 0, NULL); }

TEST startup_acks_atomic_fail_open_config_and_closes_cleanly(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q)); ASSERT_EQ(MT_ERR_STATE, mt_dnsqueue_start(q));
    ASSERT_EQ(1U, configurations); ASSERT(q->stats.running);
    const struct nlmsghdr *h = (const struct nlmsghdr *)last_config;
    ASSERT_EQ(NLM_F_REQUEST | NLM_F_ACK, h->nlmsg_flags);
    unsigned seen = 0;
    size_t off = sizeof(*h) + sizeof(struct nfgenmsg);
    while (off < last_config_len) {
        struct nlattr a; memcpy(&a, last_config + off, sizeof(a));
        const uint8_t *v = last_config + off + sizeof(a);
        if (a.nla_type == NFQA_CFG_CMD) { ASSERT_EQ(NFQNL_CFG_CMD_BIND, v[0]); seen |= 1; }
        else if (a.nla_type == NFQA_CFG_PARAMS) { ASSERT_EQ(65535U, be32(v)); ASSERT_EQ(NFQNL_COPY_PACKET, v[4]); seen |= 2; }
        else if (a.nla_type == NFQA_CFG_QUEUE_MAXLEN) { ASSERT_EQ(1024U, be32(v)); seen |= 4; }
        else if (a.nla_type == NFQA_CFG_FLAGS || a.nla_type == NFQA_CFG_MASK) {
            ASSERT_EQ((unsigned)(NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_GSO), be32(v));
            seen |= a.nla_type == NFQA_CFG_FLAGS ? 8U : 16U;
        } else { FAIL(); }
        off += ((size_t)a.nla_len + 3U) & ~(size_t)3U;
    }
    ASSERT_EQ(31U, seen);
    ASSERT_EQ(MT_OK, mt_dnsqueue_stop(q)); ASSERT_EQ(MT_OK, mt_dnsqueue_stop(q));
    ASSERT_EQ(1U, closed); ASSERT_FALSE(q->stats.running);
    delete_queue(q, loop); ASSERT_EQ(1U, closed);
    PASS();
}

TEST old_kernels_and_rejected_flags_do_not_start(void)
{
    for (unsigned which = 0; which < 3; which++) {
        reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
        if (which == 0) { memcpy(kernel_release, "3.4.113", sizeof("3.4.113")); }
        else { config_error = which == 1 ? EOPNOTSUPP : EBUSY; }
        ASSERT(mt_dnsqueue_start(q) != MT_OK); ASSERT_FALSE(q->stats.running); ASSERT(q->nl == NULL);
        ASSERT_EQ(which == 0 ? 0U : 1U, opened); ASSERT_EQ(opened, closed);
        delete_queue(q, loop);
    }
    ASSERT_FALSE(supported_release("3.9.9")); ASSERT(supported_release("3.10.0"));
    ASSERT(supported_release("6.12.0-vendor")); ASSERT_FALSE(supported_release("invalid"));
    PASS();
}

TEST missing_or_wrong_sequence_ack_is_not_success(void)
{
    for (unsigned which = 0; which < 2; which++) {
        reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
        omit_ack = which == 0; wrong_ack = which == 1;
        ASSERT_EQ(MT_ERR_TIMEOUT, mt_dnsqueue_start(q)); ASSERT_EQ(1U, closed);
        ASSERT_FALSE(q->stats.running); delete_queue(q, loop);
    }
    PASS();
}

TEST ipv4_ipv6_extensions_observed_before_verdict_unchanged(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    for (unsigned which = 0; which < 4; which++) {
        uint8_t payload[256], saved[256], buf[512];
        size_t n = ip_packet(payload, (which & 1U) != 0, (which & 2U) != 0);
        memcpy(saved, payload, n);
        struct nlmsghdr *h = packet(buf, 0x10203040U + which, payload, n);
        ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len));
        ASSERT_EQ(which + 1, callbacks); ASSERT_EQ(callbacks, verdict_callbacks[which]);
        ASSERT_EQ(0x10203040U + which, verdict_ids[which]);
        ASSERT_STR_EQ((which & 1U) ? "2001:db8::2" : "192.0.2.2", last_client);
        ASSERT_EQ(0x1234, last_dns_id); ASSERT_EQ(2U, last_answers);
        ASSERT_EQ(callbacks, aaaa_answers); ASSERT_EQ(0, memcmp(saved, payload, n));
    }
    ASSERT_EQ(4U, q->stats.observed); ASSERT_EQ(4U, q->stats.accepted);
    delete_queue(q, loop); PASS();
}

TEST unsupported_or_malformed_packets_are_still_accepted(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    for (unsigned which = 0; which < 16; which++) {
        uint8_t payload[256], buf[512];
        bool v6 = which == 12 || which == 13;
        size_t n = ip_packet(payload, v6, false);
        switch (which) {
        case 0: n = 0; break;
        case 1: n = 19; break;
        case 2: payload[0] = 0x44; break;
        case 3: put16(payload + 2, n + 1); break;
        case 4: payload[6] = 0x20; break; /* MF. */
        case 5: payload[7] = 1; break; /* Non-first fragment. */
        case 6: payload[9] = IPPROTO_TCP; break;
        case 7: put16(payload + 20, 54); break;
        case 8: put16(payload + 24, 7); break;
        case 9: put16(payload + 24, n); break;
        case 10: payload[30] &= 0x7f; break; /* Query. */
        case 11: payload[34] = 255; break; /* Impossible answer count. */
        case 12: payload[6] = 44; break; /* IPv6 fragment. */
        case 13: put16(payload + 4, 0); break; /* Jumbo unsupported. */
        case 14: payload[0] = 0x70; break;
        case 15: n--; break;
        }
        struct nlmsghdr *h = packet(buf, which, payload, n);
        ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len));
        ASSERT_EQ(which, verdict_ids[which]);
    }
    ASSERT_EQ(0U, callbacks); ASSERT_EQ(16U, verdict_count); ASSERT_EQ(16U, q->stats.ignored);
    delete_queue(q, loop); PASS();
}

TEST cap_len_and_bad_attributes_never_block_a_known_id(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *h = packet(buf, 0, payload, n);
    mnl_attr_put_u32(h, MT_NFQA_CAP_LEN, htonl((uint32_t)n + 1));
    ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len)); ASSERT_EQ(0U, callbacks);
    h = packet(buf, 1, payload, n);
    mnl_attr_put_u32(h, MT_NFQA_CAP_LEN, htonl((uint32_t)n));
    mnl_attr_put_u32(h, NFQA_SKB_INFO, htonl(NFQA_SKB_CSUMNOTREADY | NFQA_SKB_GSO));
    ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len)); ASSERT_EQ(1U, callbacks);
    h = packet(buf, 2, NULL, 0);
    struct nlattr bad = {.nla_len = 2, .nla_type = NFQA_PAYLOAD};
    memcpy(buf + h->nlmsg_len, &bad, sizeof(bad)); h->nlmsg_len += sizeof(bad);
    ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len)); ASSERT_EQ(1U, callbacks);
    h = packet(buf, 3, NULL, 0);
    ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len));
    ASSERT_EQ(4U, verdict_count); ASSERT_EQ(0U, verdict_ids[0]);
    ASSERT_EQ(3U, q->stats.ignored);
    delete_queue(q, loop); PASS();
}

TEST malformed_envelope_or_missing_id_fails_without_fabricated_verdict(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *h = queue_header(buf, NFQNL_MSG_PACKET, 3553, 0, 0);
    mnl_attr_put(h, NFQA_PAYLOAD, n, payload);
    ASSERT_EQ(MT_ERR_PROTO, dispatch(q, buf, h->nlmsg_len));
    h = packet(buf, 99, payload, n); h->nlmsg_len += 1;
    ASSERT_EQ(MT_ERR_PROTO, dispatch(q, buf, h->nlmsg_len - 1));
    h = packet(buf, 99, payload, n);
    struct nfgenmsg *nfg = mnl_nlmsg_get_payload(h); nfg->res_id = htons(1234);
    ASSERT_EQ(MT_ERR_PROTO, dispatch(q, buf, h->nlmsg_len));
    ASSERT_EQ(0U, verdict_count); ASSERT_EQ(0U, callbacks);
    delete_queue(q, loop); PASS();
}

TEST multi_message_and_unaligned_datagrams_keep_all_verdicts(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[1024], unaligned[1025]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *a = packet(buf, 123, payload, n); size_t first_len = a->nlmsg_len;
    struct nlmsghdr *b = packet(buf + first_len, 456, NULL, 0); size_t len = first_len + b->nlmsg_len;
    memcpy(unaligned + 1, buf, len);
    ASSERT_EQ(MT_OK, dispatch(q, unaligned + 1, len));
    ASSERT_EQ(2U, verdict_count); ASSERT_EQ(1U, callbacks);
    ASSERT_EQ(123U, verdict_ids[0]); ASSERT_EQ(456U, verdict_ids[1]);
    delete_queue(q, loop); PASS();
}

TEST final_payload_and_netlink_message_need_no_tail_padding(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    unsigned seen = 0;
    for (unsigned v6 = 0; v6 < 2; v6++) for (unsigned extra = 1; extra < 4; extra++) {
        uint8_t payload[256], buf[512];
        size_t n = ip_packet(payload, v6 != 0, false);
        size_t udp = v6 ? 40 : 20, dns = udp + 8;
        /* Grow the first question label by 1/2/3 bytes. DNS compression
         * still points to offset 12, and all three wire lengths are valid. */
        memmove(payload + dns + 14 + extra, payload + dns + 14, sizeof(dns_answer) - 14);
        memset(payload + dns + 14, 'b', extra); payload[dns + 12] += (uint8_t)extra;
        n += extra;
        put16(payload + udp + 4, 8 + sizeof(dns_answer) + extra);
        put16(payload + (v6 ? 4 : 2), v6 ? n - 40 : n);
        struct nlmsghdr *h = packet(buf, 100 + seen, payload, n);
        /* Linux appends NFQA_PAYLOAD with skb_put/nfqnl_zcopy and uses the
         * resulting skb length directly; its final attribute and message
         * can both end before their aligned length (including Linux 3.10). */
        h->nlmsg_len -= (uint32_t)((4 - (n & 3U)) & 3U);
        ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
        queue_ready(loop, q->fd, EPOLLIN, q);
        ASSERT(q->stats.running); ASSERT_EQ(0U, error_callbacks);
        ASSERT_EQ(seen + 1, callbacks); ASSERT_EQ(seen + 1, verdict_count);
        ASSERT_EQ(100 + seen, verdict_ids[seen]); ASSERT_EQ(callbacks, verdict_callbacks[seen]);
        seen++;
    }
    ASSERT_EQ(6U, q->stats.observed); ASSERT_EQ(6U, q->stats.accepted);
    delete_queue(q, loop); PASS();
}

TEST blocked_verdict_retries_without_repeating_observation(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *h = packet(buf, 123, payload, n);
    send_error = EAGAIN; send_failures = 1;
    ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
    queue_ready(loop, q->fd, EPOLLIN, q);
    ASSERT_EQ(1U, q->pending_count); ASSERT(q->verdict_timer > 0);
    ASSERT_EQ(0U, verdict_count); ASSERT_EQ(1U, callbacks);
    queue_ready(loop, q->fd, EPOLLOUT, q);
    ASSERT_EQ(0U, q->pending_count); ASSERT_EQ(0, q->verdict_timer);
    ASSERT_EQ(1U, verdict_count); ASSERT_EQ(1U, callbacks); ASSERT_EQ(123U, verdict_ids[0]);
    delete_queue(q, loop); PASS();
}

TEST receive_overflow_continues_and_fatal_send_closes_for_bypass(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *h = packet(buf, 1, payload, n);
    ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
    receive_error = ENOBUFS; receive_failures = 1;
    queue_ready(loop, q->fd, EPOLLIN | EPOLLERR, q);
    ASSERT_EQ(1U, q->stats.receive_overflows); ASSERT_EQ(1U, callbacks); ASSERT(q->stats.running);
    h = packet(buf, 2, payload, n);
    ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
    send_error = EPIPE; send_failures = 1;
    queue_ready(loop, q->fd, EPOLLIN, q);
    ASSERT_FALSE(q->stats.running); ASSERT_EQ(1U, closed); ASSERT_EQ(1U, error_callbacks);
    ASSERT_EQ(1U, q->stats.errors); delete_queue(q, loop); PASS();
}

TEST blocked_verdict_deadline_closes_queue_instead_of_waiting_forever(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q)); error_loop = loop;
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    struct nlmsghdr *h = packet(buf, 1, payload, n);
    ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
    send_error = EAGAIN; send_failures = 1000000000;
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_FALSE(q->stats.running); ASSERT_EQ(1U, error_callbacks); ASSERT_EQ(1U, closed);
    ASSERT_EQ(0U, verdict_count); ASSERT_EQ(1U, callbacks);
    delete_queue(q, loop); PASS();
}

TEST shutdown_drains_unobserved_packets_and_remains_idempotent(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, false, false);
    for (unsigned i = 0; i < 3; i++) {
        struct nlmsghdr *h = packet(buf, 10 + i, payload, n);
        ASSERT_EQ((ssize_t)h->nlmsg_len, send(fake_pair[1], buf, h->nlmsg_len, 0));
    }
    ASSERT_EQ(MT_OK, mt_dnsqueue_stop(q));
    ASSERT_EQ(3U, verdict_count); ASSERT_EQ(0U, callbacks); ASSERT_EQ(1U, closed);
    ASSERT_EQ(3U, q->stats.accepted); ASSERT_EQ(0U, q->stats.observed);
    ASSERT_EQ(MT_OK, mt_dnsqueue_stop(q)); delete_queue(q, loop); ASSERT_EQ(1U, closed);
    PASS();
}

TEST question_history_uses_observed_client_address(void)
{
    reset(); mt_loop_t *loop; mt_dnsqueue_t *q = new_queue(&loop);
    ASSERT_EQ(MT_OK, mt_dnsqueue_start(q));
    mt_dns_query_log_t *log = mt_dns_query_log_create(); ASSERT(log != NULL);
    ASSERT(mt_dns_query_log_set_enabled(log, true)); mt_dnsqueue_set_query_log(q, log);
    uint8_t payload[256], buf[512]; size_t n = ip_packet(payload, true, false);
    struct nlmsghdr *h = packet(buf, 1, payload, n);
    ASSERT_EQ(MT_OK, dispatch(q, buf, h->nlmsg_len));
    mt_dns_query_entry_t entry; ASSERT(mt_dns_query_log_get(log, 0, &entry));
    ASSERT_STR_EQ("2001:db8::2", entry.client); ASSERT_STR_EQ("a.test", entry.domain);
    ASSERT_EQ(MT_DNS_TYPE_A, entry.qtype); ASSERT_FALSE(entry.tcp);
    mt_dnsqueue_set_query_log(q, NULL); mt_dns_query_log_destroy(log);
    delete_queue(q, loop); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    mt_log_set_level(MT_LOG_DISABLED);
    GREATEST_MAIN_BEGIN();
    RUN_TEST(startup_acks_atomic_fail_open_config_and_closes_cleanly);
    RUN_TEST(old_kernels_and_rejected_flags_do_not_start);
    RUN_TEST(missing_or_wrong_sequence_ack_is_not_success);
    RUN_TEST(ipv4_ipv6_extensions_observed_before_verdict_unchanged);
    RUN_TEST(unsupported_or_malformed_packets_are_still_accepted);
    RUN_TEST(cap_len_and_bad_attributes_never_block_a_known_id);
    RUN_TEST(malformed_envelope_or_missing_id_fails_without_fabricated_verdict);
    RUN_TEST(multi_message_and_unaligned_datagrams_keep_all_verdicts);
    RUN_TEST(final_payload_and_netlink_message_need_no_tail_padding);
    RUN_TEST(blocked_verdict_retries_without_repeating_observation);
    RUN_TEST(receive_overflow_continues_and_fatal_send_closes_for_bypass);
    RUN_TEST(blocked_verdict_deadline_closes_queue_instead_of_waiting_forever);
    RUN_TEST(shutdown_drains_unobserved_packets_and_remains_idempotent);
    RUN_TEST(question_history_uses_observed_client_address);
    GREATEST_MAIN_END();
}
