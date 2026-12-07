#define _GNU_SOURCE
#include "greatest.h"
#include "magitrickle/dns_observer.h"
#include "magitrickle/dns_observe.h"
#include "magitrickle/dns_resolvers.h"
#include "magitrickle/log.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    uint8_t bytes[80];
    size_t length;
    unsigned ifindex, packet_type;
    bool truncated, no_timestamp, truncated_control, short_timestamp;
    struct timespec timestamp;
} fake_packet_t;
static struct {
    mt_log_level_t level;
    unsigned sockets, closes, filters, drop_filters, binds, fd_adds, fd_deletes;
    unsigned timers, timer_deletes, discovers, validates, stats_reads, reads;
    unsigned fail_socket, fail_filter, fail_stats, fail_timestamp, drops, stream_remaining;
    unsigned clock_calls, clock_jump_at;
    bool provider_valid, filter_before_bind;
    uint64_t now_us;
    uint64_t clock_tick_us;
    int64_t realtime_offset_us, clock_jump_us;
    mt_fd_cb fd_cb;
    mt_timer_cb timer_cb;
    void *fd_ud, *timer_ud;
    fake_packet_t queue[64];
    size_t count, next;
    char last_log[2048];
} mock;

static int fake_socket(int domain, int type, int protocol);
static int fake_close(int fd);
static int fake_bind(int fd, const struct sockaddr *address, socklen_t size);
static int fake_setsockopt(int fd, int level, int option, const void *value, socklen_t size);
static int fake_getsockopt(int fd, int level, int option, void *value, socklen_t *size);
static ssize_t fake_recvmsg(int fd, struct msghdr *message, int flags);
static unsigned fake_if_nametoindex(const char *name);
static int fake_clock_gettime(clockid_t clock, struct timespec *out);
static mt_err_t fake_loop_add_fd(mt_loop_t *loop, int fd, uint32_t events, mt_fd_cb cb, void *ud);
static mt_err_t fake_loop_del_fd(mt_loop_t *loop, int fd);
static mt_err_t fake_loop_add_timer(mt_loop_t *loop, uint64_t initial, uint64_t interval,
                                    mt_timer_cb cb, void *ud, int *id);
static mt_err_t fake_loop_del_timer(mt_loop_t *loop, int id);
static bool fake_discover(mt_dns_resolvers_t *map, const char *root);
static const mt_dns_resolver_t *fake_lookup(const mt_dns_resolvers_t *map,
    const uint8_t *address, uint8_t length, uint16_t port);
static bool fake_validate(mt_dns_resolvers_t *map, const mt_dns_resolver_t *entry, const char *root);
static mt_log_level_t fake_log_level(void);
static void fake_log(mt_log_level_t level, const char *format, ...) MT_PRINTF(2, 3);

#define socket fake_socket
#define close fake_close
#define bind fake_bind
#define setsockopt fake_setsockopt
#define getsockopt fake_getsockopt
#define recvmsg fake_recvmsg
#define if_nametoindex fake_if_nametoindex
#define clock_gettime fake_clock_gettime
#define mt_loop_add_fd fake_loop_add_fd
#define mt_loop_del_fd fake_loop_del_fd
#define mt_loop_add_timer fake_loop_add_timer
#define mt_loop_del_timer fake_loop_del_timer
#define mt_dns_resolvers_discover fake_discover
#define mt_dns_resolvers_lookup fake_lookup
#define mt_dns_resolvers_validate_entry fake_validate
#define mt_log_level fake_log_level
#define mt_log fake_log
#include "../../src/platform/dns_observer.c"
#undef socket
#undef close
#undef bind
#undef setsockopt
#undef getsockopt
#undef recvmsg
#undef if_nametoindex
#undef clock_gettime
#undef mt_loop_add_fd
#undef mt_loop_del_fd
#undef mt_loop_add_timer
#undef mt_loop_del_timer
#undef mt_dns_resolvers_discover
#undef mt_dns_resolvers_lookup
#undef mt_dns_resolvers_validate_entry
#undef mt_log_level
#undef mt_log

static void put16(uint8_t *p, uint16_t value) { p[0] = (uint8_t)(value >> 8); p[1] = (uint8_t)value; }
static void make_packet(fake_packet_t *p, bool response, uint16_t id)
{
    memset(p, 0, sizeof(*p));
    p->length = 47; p->ifindex = 1; p->packet_type = PACKET_HOST;
    int64_t timestamp = (int64_t)mock.now_us + mock.realtime_offset_us;
    p->timestamp.tv_sec = (time_t)(timestamp / 1000000);
    p->timestamp.tv_nsec = (long)((timestamp % 1000000) * 1000);
    p->bytes[0] = 0x45; put16(p->bytes + 2, (uint16_t)p->length); p->bytes[8] = 64;
    p->bytes[9] = IPPROTO_UDP;
    p->bytes[12] = p->bytes[16] = 127; p->bytes[15] = p->bytes[19] = 1;
    put16(p->bytes + 20, response ? 5053 : 53000);
    put16(p->bytes + 22, response ? 53000 : 5053);
    put16(p->bytes + 24, 27);
    put16(p->bytes + 28, id); put16(p->bytes + 30, response ? 0x8180 : 0x0100);
    put16(p->bytes + 32, 1);
    p->bytes[40] = 1; p->bytes[41] = 'a'; p->bytes[42] = 0;
    put16(p->bytes + 43, 1); put16(p->bytes + 45, 1);
}
static void enqueue(bool response, uint16_t id)
{
    if (mock.next == mock.count) { mock.next = mock.count = 0; }
    make_packet(&mock.queue[mock.count++], response, id);
}
static mt_loop_t *fake_loop(void) { return (mt_loop_t *)(uintptr_t)1; }
static void reset(void)
{
    memset(&mock, 0, sizeof(mock));
    mock.level = MT_LOG_DEBUG; mock.now_us = UINT64_C(1000000); mock.provider_valid = true;
    mock.realtime_offset_us = INT64_C(1000000000); mock.clock_tick_us = 100;
}
static int fake_socket(int domain, int type, int protocol)
{
    mock.sockets++;
    if (domain != AF_PACKET || !(type & SOCK_NONBLOCK) || !(type & SOCK_CLOEXEC) || protocol) {
        errno = EINVAL; return -1;
    }
    if (mock.fail_socket) { errno = EPERM; return -1; }
    return 90 + (int)mock.sockets;
}
static int fake_close(int fd) { (void)fd; mock.closes++; return 0; }
static int fake_bind(int fd, const struct sockaddr *address, socklen_t size)
{
    (void)fd;
    const struct sockaddr_ll *ll = (const struct sockaddr_ll *)address;
    if (size != sizeof(*ll) || ll->sll_protocol != htons(ETH_P_ALL) || ll->sll_ifindex != 1) {
        errno = EINVAL; return -1;
    }
    mock.filter_before_bind = mock.filters > mock.binds;
    mock.binds++; return 0;
}
static int fake_setsockopt(int fd, int level, int option, const void *value, socklen_t size)
{
    (void)fd; (void)level; (void)size;
    if (option == SO_ATTACH_FILTER) {
        const struct sock_fprog *p = value;
        mock.filters++;
        if (p->len == 1 && p->filter[0].code == (BPF_RET | BPF_K) && !p->filter[0].k) { mock.drop_filters++; }
        if (mock.fail_filter) { errno = EINVAL; return -1; }
    }
    if (option == SO_TIMESTAMPNS && mock.fail_timestamp) { errno = EINVAL; return -1; }
    return 0;
}
static int fake_getsockopt(int fd, int level, int option, void *value, socklen_t *size)
{
    (void)fd; (void)level;
    if (option == SO_RCVBUF) { *(int *)value = 16384; *size = sizeof(int); return 0; }
    if (option == PACKET_STATISTICS) {
        mock.stats_reads++;
        if (mock.fail_stats) { errno = EINVAL; return -1; }
        struct tpacket_stats *stats = value;
        memset(stats, 0, sizeof(*stats)); stats->tp_drops = mock.drops;
        mock.drops = 0; *size = sizeof(*stats); return 0;
    }
    errno = EINVAL; return -1;
}
static ssize_t fake_recvmsg(int fd, struct msghdr *message, int flags)
{
    (void)fd; (void)flags;
    mock.reads++;
    fake_packet_t stream;
    const fake_packet_t *packet;
    if (mock.next < mock.count) { packet = &mock.queue[mock.next++]; }
    else if (mock.stream_remaining) {
        make_packet(&stream, false, (uint16_t)mock.stream_remaining--); packet = &stream;
    } else { errno = EAGAIN; return -1; }
    size_t size = packet->length < message->msg_iov[0].iov_len ? packet->length : message->msg_iov[0].iov_len;
    memcpy(message->msg_iov[0].iov_base, packet->bytes, size);
    struct sockaddr_ll *address = message->msg_name;
    memset(address, 0, sizeof(*address));
    address->sll_family = AF_PACKET; address->sll_ifindex = (int)packet->ifindex;
    address->sll_pkttype = (unsigned char)packet->packet_type;
    message->msg_namelen = sizeof(*address);
    if (packet->truncated) { message->msg_flags |= MSG_TRUNC; }
    if (packet->truncated_control) { message->msg_flags |= MSG_CTRUNC; }
    if (packet->no_timestamp) { message->msg_controllen = 0; }
    else if (message->msg_controllen >= CMSG_SPACE(sizeof(struct timespec))) {
        struct cmsghdr *header = CMSG_FIRSTHDR(message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SO_TIMESTAMPNS;
        header->cmsg_len = CMSG_LEN(sizeof(struct timespec));
        if (packet->short_timestamp) { header->cmsg_len--; }
        memcpy(CMSG_DATA(header), &packet->timestamp, sizeof(packet->timestamp));
        message->msg_controllen = CMSG_SPACE(sizeof(struct timespec));
    } else { message->msg_flags |= MSG_CTRUNC; }
    return (ssize_t)packet->length;
}
static unsigned fake_if_nametoindex(const char *name) { return !strcmp(name, "lo") ? 1U : 0U; }
static int fake_clock_gettime(clockid_t clock, struct timespec *out)
{
    mock.now_us += mock.clock_tick_us;
    mock.clock_calls++;
    if (mock.clock_jump_at && mock.clock_calls == mock.clock_jump_at) {
        mock.realtime_offset_us += mock.clock_jump_us;
    }
    int64_t now = (int64_t)mock.now_us + (clock == CLOCK_REALTIME ? mock.realtime_offset_us : 0);
    out->tv_sec = (time_t)(now / 1000000);
    out->tv_nsec = (long)((now % 1000000) * 1000);
    return 0;
}
static mt_err_t fake_loop_add_fd(mt_loop_t *loop, int fd, uint32_t events, mt_fd_cb cb, void *ud)
{
    (void)loop; (void)fd; (void)events;
    mock.fd_adds++; mock.fd_cb = cb; mock.fd_ud = ud; return MT_OK;
}
static mt_err_t fake_loop_del_fd(mt_loop_t *loop, int fd)
{
    (void)loop; (void)fd; mock.fd_deletes++; return MT_OK;
}
static mt_err_t fake_loop_add_timer(mt_loop_t *loop, uint64_t initial, uint64_t interval,
                                    mt_timer_cb cb, void *ud, int *id)
{
    (void)loop;
    if (initial != 1000 || interval) { return MT_ERR_INVAL; }
    mock.timers++; mock.timer_cb = cb; mock.timer_ud = ud; *id = (int)mock.timers; return MT_OK;
}
static mt_err_t fake_loop_del_timer(mt_loop_t *loop, int id)
{
    (void)loop; (void)id; mock.timer_deletes++; return MT_OK;
}
static bool fake_discover(mt_dns_resolvers_t *map, const char *root)
{
    (void)root; mock.discovers++; memset(map, 0, sizeof(*map));
    map->complete = true; map->count = 1;
    mt_dns_resolver_t *entry = &map->entries[0];
    entry->address_len = 4; entry->address[0] = 127; entry->address[3] = 1;
    entry->port = 5053; entry->kind = MT_DNS_RESOLVER_DOH; entry->active = true;
    strcpy(entry->label, "https://dns.example/dns-query"); return true;
}
static const mt_dns_resolver_t *fake_lookup(const mt_dns_resolvers_t *map,
    const uint8_t *address, uint8_t length, uint16_t port)
{
    const mt_dns_resolver_t *entry = &map->entries[0];
    return map->count && entry->address_len == length && entry->port == port &&
        !memcmp(entry->address, address, length) ? entry : NULL;
}
static bool fake_validate(mt_dns_resolvers_t *map, const mt_dns_resolver_t *entry, const char *root)
{
    (void)map; (void)entry; (void)root; mock.validates++; return mock.provider_valid;
}
static mt_log_level_t fake_log_level(void) { return mock.level; }
static void fake_log(mt_log_level_t level, const char *format, ...)
{
    (void)level; va_list args; va_start(args, format);
    (void)vsnprintf(mock.last_log, sizeof(mock.last_log), format, args); va_end(args);
}
static void dispatch(mt_dns_observer_t *s) { mock.fd_cb(fake_loop(), s->fd, EPOLLIN, mock.fd_ud); }

/* Tiny interpreter for exactly the cBPF instruction set emitted by the
 * collector. It verifies offsets/branches independently of CAP_NET_RAW. */
static uint32_t run_filter(const struct sock_filter *code, size_t count,
                            const uint8_t *packet, size_t length,
                            unsigned ifindex, unsigned type)
{
    uint32_t a = 0, x = 0;
    for (size_t pc = 0, steps = 0; pc < count && steps < count; pc++, steps++) {
        const struct sock_filter *instruction = &code[pc];
        uint32_t k = instruction->k;
        switch (instruction->code) {
        case BPF_LD | BPF_W | BPF_ABS:
            if (k == (uint32_t)(SKF_AD_OFF + SKF_AD_IFINDEX)) { a = ifindex; }
            else if (k == (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)) { a = type; }
            else if (k == (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL)) {
                if (!length) { return 0; }
                a = (packet[0] >> 4) == 6 ? ETH_P_IPV6 : ETH_P_IP;
            }
            else { return 0; }
            break;
        case BPF_LD | BPF_B | BPF_ABS:
            if (k >= length) { return 0; } a = packet[k]; break;
        case BPF_LD | BPF_H | BPF_ABS:
            if ((size_t)k + 2 > length) { return 0; }
            a = ((uint32_t)packet[k] << 8) | packet[k + 1]; break;
        case BPF_LD | BPF_H | BPF_IND:
            if ((size_t)k + x + 2 > length) { return 0; }
            a = ((uint32_t)packet[k + x] << 8) | packet[k + x + 1]; break;
        case BPF_LDX | BPF_B | BPF_MSH:
            if (k >= length) { return 0; } x = (uint32_t)(packet[k] & 15U) * 4U; break;
        case BPF_LDX | BPF_IMM: x = k; break;
        case BPF_ALU | BPF_AND | BPF_K: a &= k; break;
        case BPF_JMP | BPF_JEQ | BPF_K: pc += a == k ? instruction->jt : instruction->jf; break;
        case BPF_JMP | BPF_JSET | BPF_K: pc += (a & k) ? instruction->jt : instruction->jf; break;
        case BPF_JMP | BPF_JA: pc += k; break;
        case BPF_RET | BPF_K: return k;
        default: return 0;
        }
    }
    return 0;
}

TEST disabled_is_inert_and_activation_is_bounded(void)
{
    reset(); mock.level = MT_LOG_INFO;
    mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s)); ASSERT(!s);
    ASSERT_EQ(0U, mock.sockets); ASSERT_EQ(0U, mock.discovers); ASSERT_EQ(0U, mock.timers);
    mt_dns_observer_stats_t stats; mt_dns_observer_stats(s, &stats); ASSERT_EQ(0U, stats.allocated_bytes);
    mock.level = MT_LOG_DEBUG;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s)); ASSERT(s);
    mt_dns_observer_stats(s, &stats);
    ASSERT(stats.active); ASSERT(!stats.paused); ASSERT(mock.filter_before_bind);
    ASSERT(stats.allocated_bytes <= 64U * 1024U);
    ASSERT_EQ(8192U, stats.requested_socket_bytes); ASSERT_EQ(16384U, stats.actual_socket_bytes);
    ASSERT_EQ(0U, mock.timers); ASSERT_EQ(1U, mock.discovers);
    mt_dns_observer_destroy(s);
    ASSERT_EQ(1U, mock.closes); ASSERT_EQ(1U, mock.fd_deletes); ASSERT_EQ(0U, mock.timer_deletes);
    PASS();
}

TEST kernel_filter_selects_dns_and_deduplicates_loopback(void)
{
    struct sock_filter code[OBSERVER_FILTER_MAX]; uint16_t ports[] = {5053, 40500};
    size_t count = observer_filter(1, ports, 2, code); ASSERT(count > 0);
    fake_packet_t p; make_packet(&p, false, 1);
    ASSERT(run_filter(code, count, p.bytes, p.length, 1, PACKET_HOST));
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 1, PACKET_OUTGOING));
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 2, PACKET_OUTGOING));
    put16(p.bytes + 22, 53);
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 2, PACKET_OUTGOING));
    ASSERT(run_filter(code, count, p.bytes, p.length, 1, PACKET_HOST));
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 2, PACKET_MULTICAST));
    put16(p.bytes + 6, 0x2000);
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 2, PACKET_OUTGOING));
    put16(p.bytes + 6, 0); p.bytes[9] = IPPROTO_TCP;
    ASSERT_EQ(0U, run_filter(code, count, p.bytes, p.length, 2, PACKET_OUTGOING));
    uint8_t ip6[60] = {0x60}; ip6[6] = IPPROTO_UDP; put16(ip6 + 40, 53000); put16(ip6 + 42, 40500);
    ASSERT(run_filter(code, count, ip6, sizeof(ip6), 1, PACKET_HOST));
    ASSERT_EQ(0U, run_filter(code, count, ip6, sizeof(ip6), 2, PACKET_HOST));
    put16(ip6 + 40, 53); ASSERT_EQ(0U, run_filter(code, count, ip6, sizeof(ip6), 2, PACKET_HOST));
    ASSERT(run_filter(code, count, ip6, sizeof(ip6), 1, PACKET_HOST));
    ip6[6] = IPPROTO_FRAGMENT;
    ASSERT_EQ(0U, run_filter(code, count, ip6, sizeof(ip6), 2, PACKET_HOST));
    ASSERT_EQ(0U, run_filter(code, count, ip6, 1, 2, PACKET_HOST));
    PASS();
}

TEST paired_hops_are_observed_without_winner_or_stale_provider_claims(void)
{
    reset(); mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 9); enqueue(false, 9); mock.queue[1].packet_type = PACKET_OUTGOING;
    enqueue(true, 9); dispatch(s);
    ASSERT_EQ(UINT64_C(1), s->stats.replies); ASSERT_EQ(UINT64_C(1), s->stats.logs);
    ASSERT(strstr(mock.last_log, "from=127.0.0.1:53000 upstream_peer=127.0.0.1:5053"));
    ASSERT(strstr(mock.last_log, "resolver_hint=https://dns.example/dns-query encryption=doh"));
    ASSERT(strstr(mock.last_log, "attempts=1 rcode=0 truncated=false"));
    ASSERT(!strstr(mock.last_log, " selected="));
    mock.provider_valid = false;
    enqueue(false, 10); enqueue(true, 10); dispatch(s);
    ASSERT(!strstr(mock.last_log, " resolver_hint=")); ASSERT(!strstr(mock.last_log, " encryption="));
    ASSERT(!strstr(mock.last_log, " selected="));
    ASSERT(strstr(mock.last_log, "upstream_peer=127.0.0.1:5053 observed_elapsed_us="));
    ASSERT(strstr(mock.last_log, "attempts=1 rcode=0 truncated=false"));
    ASSERT_EQ(UINT64_C(2), s->stats.logs); ASSERT_EQ(2U, mock.validates);
    enqueue(true, 10); dispatch(s); ASSERT_EQ(UINT64_C(2), s->stats.logs);
    mt_dns_observer_destroy(s); PASS();
}

TEST unmapped_peers_omit_resolver_fields_but_keep_zero_and_false_values(void)
{
    reset(); mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 11); put16(mock.queue[0].bytes + 22, 53);
    enqueue(true, 11); put16(mock.queue[1].bytes + 20, 53);
    dispatch(s);
    ASSERT_EQ(UINT64_C(1), s->stats.replies); ASSERT_EQ(UINT64_C(1), s->stats.logs);
    ASSERT_EQ(0U, mock.validates);
    ASSERT_STR_EQ("dns upstream observed: domain=a qtype=1 from=127.0.0.1:53000 "
                  "upstream_peer=127.0.0.1:53 observed_elapsed_us=0 attempts=1 rcode=0 truncated=false",
                  mock.last_log);
    mt_dns_observer_destroy(s); PASS();
}

TEST validated_dot_labels_are_retained_in_full(void)
{
    reset(); mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    mt_dns_resolver_t *resolver = &s->resolvers.entries[0];
    resolver->kind = MT_DNS_RESOLVER_DOT;
    memset(resolver->label, 'd', sizeof(resolver->label));
    memcpy(resolver->label, "tls://", sizeof("tls://") - 1);
    memcpy(resolver->label + sizeof(resolver->label) - sizeof(".example:853"),
           ".example:853", sizeof(".example:853"));
    enqueue(false, 12); enqueue(true, 12); dispatch(s);
    ASSERT_EQ(UINT64_C(1), s->stats.logs); ASSERT_EQ(1U, mock.validates);
    ASSERT(strstr(mock.last_log, resolver->label));
    ASSERT(strstr(mock.last_log, ".example:853 encryption=dot observed_elapsed_us=0 "));
    ASSERT(!strstr(mock.last_log, " selected="));
    mt_dns_observer_destroy(s); PASS();
}

TEST queued_packets_keep_kernel_arrival_duration(void)
{
    reset(); mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 19);
    mock.now_us += 100000;
    enqueue(true, 19);
    /* The callback drains both packets half a second after the answer. Its
     * receive-time spacing must not replace the actual 100 ms exchange. */
    mock.now_us += 500000;
    dispatch(s);
    ASSERT_EQ(UINT64_C(1), s->stats.replies);
    ASSERT(strstr(mock.last_log, "observed_elapsed_us=100000 "));
    ASSERT_EQ(0U, mock.timers);
    mt_dns_observer_destroy(s); PASS();
}

TEST missing_or_malformed_timestamps_never_fall_back_to_receive_time(void)
{
    for (unsigned scenario = 0; scenario < 6; scenario++) {
        reset(); mt_dns_observer_t *s = NULL;
        ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
        enqueue(false, 20); dispatch(s);
        enqueue(true, 20);
        fake_packet_t *p = &mock.queue[0];
        if (scenario == 0) { p->no_timestamp = true; }
        if (scenario == 1) { p->truncated_control = true; }
        if (scenario == 2) { p->short_timestamp = true; }
        if (scenario == 3) { p->timestamp.tv_nsec = -1; }
        if (scenario == 4) { p->timestamp.tv_nsec = 1000000000L; }
        if (scenario == 5) { p->timestamp.tv_sec += 60; }
        dispatch(s);
        ASSERT_EQ(UINT64_C(0), s->stats.replies);
        mt_dns_observe_stats_t tracked; mt_dns_observe_stats(s->tracker, &tracked);
        ASSERT_EQ(0U, tracked.pending);
        enqueue(true, 20); dispatch(s);
        ASSERT_EQ(UINT64_C(0), s->stats.replies);
        ASSERT(s->stats.active); ASSERT_EQ(0U, mock.timers);
        mt_dns_observer_destroy(s);
    }
    PASS();
}

TEST realtime_steps_before_and_during_batch_discard_pending_timing(void)
{
    for (unsigned scenario = 0; scenario < 4; scenario++) {
        reset(); mt_dns_observer_t *s = NULL;
        ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
        enqueue(false, 21); dispatch(s);
        if (scenario < 2) {
            mock.realtime_offset_us += scenario ? -100000 : 100000;
        } else {
            mock.clock_jump_at = mock.clock_calls + 5;
            mock.clock_jump_us = scenario == 2 ? 100000 : -100000;
        }
        enqueue(true, 21); dispatch(s);
        ASSERT_EQ(UINT64_C(0), s->stats.replies);
        ASSERT(s->stats.paused); ASSERT(!s->stats.active);
        ASSERT_EQ(1U, mock.timers);
        mt_dns_observe_stats_t tracked; mt_dns_observe_stats(s->tracker, &tracked);
        ASSERT_EQ(0U, tracked.pending);
        mt_dns_observer_destroy(s);
    }
    PASS();
}

TEST slow_clock_sampling_and_missing_socket_timestamp_support_stop_observation(void)
{
    reset(); mt_dns_observer_t *s = NULL;
    ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 22); dispatch(s);
    mock.clock_tick_us = 10000;
    enqueue(true, 22); dispatch(s);
    ASSERT_EQ(UINT64_C(0), s->stats.replies); ASSERT(s->stats.paused);
    mt_dns_observer_destroy(s);
    reset(); mock.fail_timestamp = 1;
    ASSERT(mt_dns_observer_create(fake_loop(), &s) != MT_OK); ASSERT(!s);
    ASSERT_EQ(1U, mock.closes); ASSERT_EQ(0U, mock.binds); ASSERT_EQ(0U, mock.timers);
    PASS();
}

TEST direction_filter_rejects_lan_queries_and_client_replies(void)
{
    reset(); mt_dns_observer_t *s = NULL; ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    fake_packet_t raw; make_packet(&raw, false, 7); put16(raw.bytes + 22, 53);
    mt_dns_observe_packet_t packet; ASSERT(mt_dns_observe_parse(raw.bytes, raw.length, &packet));
    struct sockaddr_ll address = {.sll_ifindex = 2, .sll_pkttype = PACKET_HOST};
    ASSERT(!observer_direction(s, &address, &packet));
    address.sll_pkttype = PACKET_OUTGOING; ASSERT(!observer_direction(s, &address, &packet));
    packet.flags |= MT_DNS_FLAG_QR; packet.src_port = 53; packet.dst_port = 53000;
    ASSERT(!observer_direction(s, &address, &packet));
    address.sll_pkttype = PACKET_HOST; ASSERT(!observer_direction(s, &address, &packet));
    address.sll_ifindex = 1; ASSERT(observer_direction(s, &address, &packet));
    mt_dns_observer_destroy(s); PASS();
}

TEST packet_budget_pauses_and_resumes_without_polling_or_old_transactions(void)
{
    reset(); mt_dns_observer_t *s = NULL; ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    mock.stream_remaining = MT_DNS_OBSERVER_PACKET_LIMIT + 100U;
    dispatch(s); ASSERT_EQ(MT_DNS_OBSERVER_RX_BUDGET, mock.reads); ASSERT_EQ(1U, mock.stats_reads);
    while (s->stats.active) { dispatch(s); }
    ASSERT_EQ(UINT64_C(1), s->stats.pauses); ASSERT(s->stats.paused);
    ASSERT_EQ(1U, mock.drop_filters); ASSERT_EQ(1U, mock.timers); ASSERT_EQ(1U, mock.closes);
    mt_dns_observe_stats_t tracked; mt_dns_observe_stats(s->tracker, &tracked); ASSERT_EQ(0U, tracked.pending);
    mock.stream_remaining = 0; mock.timer_cb(fake_loop(), mock.timer_ud);
    ASSERT(s->stats.active); ASSERT(!s->stats.paused); ASSERT_EQ(2U, mock.sockets);
    ASSERT_EQ(1U, mock.discovers); ASSERT_EQ(1U, mock.timers);
    mt_dns_observer_destroy(s); ASSERT_EQ(2U, mock.closes); PASS();
}

TEST kernel_loss_discards_batch_and_destroy_cancels_pause(void)
{
    reset(); mt_dns_observer_t *s = NULL; ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 11); dispatch(s);
    enqueue(true, 11); mock.drops = 3; dispatch(s);
    ASSERT_EQ(UINT64_C(3), s->stats.kernel_drops); ASSERT_EQ(UINT64_C(0), s->stats.replies);
    ASSERT(s->stats.paused); ASSERT_EQ(0U, mock.validates);
    mt_dns_observer_destroy(s); ASSERT_EQ(1U, mock.timer_deletes); PASS();
}

TEST truncation_clears_pending_and_never_emits_incomplete_timing(void)
{
    reset(); mt_dns_observer_t *s = NULL; ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    enqueue(false, 12); dispatch(s);
    enqueue(false, 12); mock.queue[0].truncated = true; enqueue(true, 12); dispatch(s);
    ASSERT_EQ(UINT64_C(0), s->stats.replies);
    enqueue(true, 12); dispatch(s); ASSERT_EQ(UINT64_C(0), s->stats.replies);
    ASSERT(s->stats.active); ASSERT_EQ(0U, mock.timers);
    mt_dns_observer_destroy(s); PASS();
}

TEST log_budget_also_bounds_provider_validation(void)
{
    reset(); mt_dns_observer_t *s = NULL; ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    for (uint16_t id = 0; id < 80; id++) { enqueue(false, id); enqueue(true, id); dispatch(s); }
    ASSERT_EQ(UINT64_C(80), s->stats.replies);
    ASSERT_EQ((uint64_t)MT_DNS_OBSERVER_LOG_LIMIT, s->stats.logs);
    ASSERT_EQ(MT_DNS_OBSERVER_LOG_LIMIT, mock.validates);
    ASSERT_EQ(0U, mock.timers); ASSERT(s->stats.active);
    mt_dns_observer_destroy(s); PASS();
}

TEST setup_failure_releases_resources_and_runtime_errors_stop_capture(void)
{
    reset(); mt_dns_observer_t *s = NULL; mock.fail_socket = 1;
    ASSERT(mt_dns_observer_create(fake_loop(), &s) != MT_OK); ASSERT(!s); ASSERT_EQ(0U, mock.closes);
    reset(); mock.fail_filter = 1;
    ASSERT(mt_dns_observer_create(fake_loop(), &s) != MT_OK); ASSERT(!s);
    ASSERT_EQ(1U, mock.closes); ASSERT_EQ(0U, mock.fd_adds); ASSERT_EQ(0U, mock.timers);
    reset(); ASSERT_EQ(MT_OK, mt_dns_observer_create(fake_loop(), &s));
    mock.fail_stats = 1; enqueue(false, 2); dispatch(s);
    ASSERT(!s->stats.active); ASSERT_EQ(0U, mock.timers);
    mt_dns_observer_destroy(s); ASSERT_EQ(1U, mock.closes); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(disabled_is_inert_and_activation_is_bounded);
    RUN_TEST(kernel_filter_selects_dns_and_deduplicates_loopback);
    RUN_TEST(paired_hops_are_observed_without_winner_or_stale_provider_claims);
    RUN_TEST(unmapped_peers_omit_resolver_fields_but_keep_zero_and_false_values);
    RUN_TEST(validated_dot_labels_are_retained_in_full);
    RUN_TEST(queued_packets_keep_kernel_arrival_duration);
    RUN_TEST(missing_or_malformed_timestamps_never_fall_back_to_receive_time);
    RUN_TEST(realtime_steps_before_and_during_batch_discard_pending_timing);
    RUN_TEST(slow_clock_sampling_and_missing_socket_timestamp_support_stop_observation);
    RUN_TEST(direction_filter_rejects_lan_queries_and_client_replies);
    RUN_TEST(packet_budget_pauses_and_resumes_without_polling_or_old_transactions);
    RUN_TEST(kernel_loss_discards_batch_and_destroy_cancels_pause);
    RUN_TEST(truncation_clears_pending_and_never_emits_incomplete_timing);
    RUN_TEST(log_budget_also_bounds_provider_validation);
    RUN_TEST(setup_failure_releases_resources_and_runtime_errors_stop_capture);
    GREATEST_MAIN_END();
}
