#define _GNU_SOURCE
#include "magitrickle/dns_observer.h"
#include "magitrickle/dns_observe.h"
#include "magitrickle/dns_resolvers.h"
#include "magitrickle/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define OBSERVER_FILTER_MAX 96U
#define OBSERVER_WINDOW_US UINT64_C(1000000)
#define OBSERVER_CLOCK_SAMPLE_US UINT64_C(1000)
#define OBSERVER_CLOCK_STEP_US UINT64_C(5000)

typedef struct {
    mt_dns_observe_packet_t packet;
    uint64_t at_us;
    unsigned ifindex;
} observer_packet_t;

struct mt_dns_observer {
    mt_loop_t *loop;
    mt_dns_observe_t *tracker;
    mt_dns_resolvers_t resolvers;
    observer_packet_t batch[MT_DNS_OBSERVER_RX_BUDGET];
    uint8_t receive[MT_DNS_OBSERVER_CAPTURE_BYTES];
    uint16_t ports[MT_DNS_RESOLVERS_MAX];
    size_t port_count;
    unsigned loopback;
    int fd, timer;
    bool registered;
    int64_t clock_offset_us;
    uint64_t window_us;
    unsigned window_packets, window_logs;
    mt_dns_observer_stats_t stats;
};

enum filter_label { FL_TYPE, FL_IP, FL_IPV4, FL_IPV6, FL_PORTS,
                    FL_DROP, FL_ACCEPT, FL_COUNT, FL_NEXT = 255 };
typedef struct {
    struct sock_filter code[OBSERVER_FILTER_MAX];
    uint8_t yes[OBSERVER_FILTER_MAX], no[OBSERVER_FILTER_MAX];
    size_t label[FL_COUNT], count;
} filter_builder_t;

static void filter_add(filter_builder_t *b, unsigned short code, uint32_t k,
                        enum filter_label yes, enum filter_label no)
{
    size_t i = b->count++;
    b->code[i] = (struct sock_filter){.code = code, .k = k};
    b->yes[i] = (uint8_t)yes;
    b->no[i] = (uint8_t)no;
}

/* SOCK_DGRAM packet sockets begin at L3. No libpcap-generated assumptions
 * about Ethernet headers or byte order: BPF halfword loads are network order.
 * IPv6 extension headers are deliberately excluded from live capture; the
 * pure parser handles them, but this bounded filter does not chase them. */
static size_t observer_filter(unsigned loopback, const uint16_t *ports,
                               size_t count, struct sock_filter *out)
{
    if (count > MT_DNS_RESOLVERS_MAX) { return 0; }
    filter_builder_t b = {0};
#define STMT(code_, k_) filter_add(&b, (code_), (k_), FL_NEXT, FL_NEXT)
#define JUMP(code_, k_, yes_, no_) filter_add(&b, (code_), (k_), (yes_), (no_))
#define LABEL(label_) (b.label[(label_)] = b.count)
    STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_IFINDEX));
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, loopback, FL_TYPE, FL_DROP);
    LABEL(FL_TYPE);
    STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE));
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_HOST, FL_IP, FL_DROP);
    LABEL(FL_IP);
    STMT(BPF_LD | BPF_B | BPF_ABS, 0);
    STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0U);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40U, FL_IPV4, FL_NEXT);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x60U, FL_IPV6, FL_DROP);
    LABEL(FL_IPV4);
    STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL));
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, FL_NEXT, FL_DROP);
    STMT(BPF_LD | BPF_B | BPF_ABS, 9);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, FL_NEXT, FL_DROP);
    STMT(BPF_LD | BPF_H | BPF_ABS, 6);
    JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x3fffU, FL_DROP, FL_NEXT);
    STMT(BPF_LDX | BPF_B | BPF_MSH, 0);
    JUMP(BPF_JMP | BPF_JA, 0, FL_PORTS, FL_NEXT);
    LABEL(FL_IPV6);
    STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL));
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, FL_NEXT, FL_DROP);
    STMT(BPF_LD | BPF_B | BPF_ABS, 6);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, FL_NEXT, FL_DROP);
    STMT(BPF_LDX | BPF_IMM, 40);
    LABEL(FL_PORTS);
    STMT(BPF_LD | BPF_H | BPF_IND, 0);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, 53, FL_ACCEPT, FL_NEXT);
    STMT(BPF_LD | BPF_H | BPF_IND, 2);
    JUMP(BPF_JMP | BPF_JEQ | BPF_K, 53, FL_ACCEPT, FL_NEXT);
    STMT(BPF_LD | BPF_H | BPF_IND, 0);
    for (size_t i = 0; i < count; i++) {
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, ports[i], FL_ACCEPT, FL_NEXT);
    }
    STMT(BPF_LD | BPF_H | BPF_IND, 2);
    for (size_t i = 0; i < count; i++) {
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, ports[i], FL_ACCEPT, FL_NEXT);
    }
    LABEL(FL_DROP); STMT(BPF_RET | BPF_K, 0);
    LABEL(FL_ACCEPT); STMT(BPF_RET | BPF_K, MT_DNS_OBSERVER_CAPTURE_BYTES);
#undef STMT
#undef JUMP
#undef LABEL
    for (size_t i = 0; i < b.count; i++) {
        if (b.yes[i] != FL_NEXT) {
            size_t distance = b.label[b.yes[i]] - i - 1;
            if (b.code[i].code == (BPF_JMP | BPF_JA)) {
                b.code[i].k = (uint32_t)distance;
            } else {
                if (distance > UINT8_MAX) { return 0; }
                b.code[i].jt = (uint8_t)distance;
            }
        }
        if (b.no[i] != FL_NEXT) {
            size_t distance = b.label[b.no[i]] - i - 1;
            if (distance > UINT8_MAX) { return 0; }
            b.code[i].jf = (uint8_t)distance;
        }
    }
    memcpy(out, b.code, b.count * sizeof(*out));
    return b.count;
}

typedef struct {
    uint64_t monotonic_us;
    int64_t offset_us;
} observer_clock_t;

static bool observer_timespec_us(const struct timespec *time, uint64_t *out)
{
    if (time->tv_sec < 0 || time->tv_nsec < 0 || time->tv_nsec >= 1000000000L ||
        (uint64_t)time->tv_sec > (uint64_t)INT64_MAX / UINT64_C(1000000)) { return false; }
    uint64_t value = (uint64_t)time->tv_sec * UINT64_C(1000000) + (uint64_t)time->tv_nsec / 1000U;
    if (value > (uint64_t)INT64_MAX) { return false; }
    *out = value;
    return true;
}

/* SO_TIMESTAMPNS records kernel arrival in CLOCK_REALTIME. Keep a stable
 * conversion to monotonic time, sampled before capture starts. Bracketing the
 * realtime read bounds sampling error; clock steps discard the socket queue
 * and pending transactions rather than fabricating a short/long DNS duration.
 * Sampling happens per callback, not per packet. */
static bool observer_clock_sample(observer_clock_t *out)
{
    struct timespec before, real, after;
    uint64_t first, wall, last;
    if (clock_gettime(CLOCK_MONOTONIC, &before) || clock_gettime(CLOCK_REALTIME, &real) ||
        clock_gettime(CLOCK_MONOTONIC, &after) ||
        !observer_timespec_us(&before, &first) || !observer_timespec_us(&real, &wall) ||
        !observer_timespec_us(&after, &last) || last < first ||
        last - first > OBSERVER_CLOCK_SAMPLE_US) { return false; }
    out->monotonic_us = first + (last - first) / 2;
    out->offset_us = (int64_t)wall - (int64_t)out->monotonic_us;
    return true;
}

static bool observer_clock_changed(int64_t a, int64_t b)
{
    uint64_t delta = a >= b ? (uint64_t)a - (uint64_t)b : (uint64_t)b - (uint64_t)a;
    return delta > OBSERVER_CLOCK_STEP_US;
}

static bool observer_timestamp(const struct msghdr *message, int64_t offset,
                                uint64_t *out)
{
    if ((message->msg_flags & MSG_CTRUNC) || !message->msg_control) { return false; }
    bool found = false;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(message); header;
         header = CMSG_NXTHDR((struct msghdr *)message, header)) {
        size_t remaining = message->msg_controllen -
            (size_t)((const unsigned char *)header - (const unsigned char *)message->msg_control);
        if (header->cmsg_len < CMSG_LEN(0) || header->cmsg_len > remaining) { return false; }
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SO_TIMESTAMPNS) { continue; }
        if (found || header->cmsg_len != CMSG_LEN(sizeof(struct timespec))) { return false; }
        struct timespec timestamp;
        memcpy(&timestamp, CMSG_DATA(header), sizeof(timestamp));
        uint64_t real_us;
        if (!observer_timespec_us(&timestamp, &real_us)) { return false; }
        if (offset >= 0) {
            if (real_us < (uint64_t)offset) { return false; }
            *out = real_us - (uint64_t)offset;
        } else {
            uint64_t magnitude = UINT64_C(0) - (uint64_t)offset;
            if (real_us > UINT64_MAX - magnitude) { return false; }
            *out = real_us + magnitude;
        }
        found = true;
    }
    return found;
}

static void observer_close(mt_dns_observer_t *s)
{
    if (s->registered) {
        (void)mt_loop_del_fd(s->loop, s->fd);
        s->registered = false;
    }
    if (s->fd >= 0) { close(s->fd); s->fd = -1; }
    s->stats.active = false;
    s->stats.actual_socket_bytes = 0;
}

static void observer_ready(mt_loop_t *loop, int fd, uint32_t events, void *ud);

static mt_err_t observer_open(mt_dns_observer_t *s)
{
    observer_clock_t clock;
    if (!observer_clock_sample(&clock)) { return MT_ERR_SYS; }
    s->clock_offset_us = clock.offset_us;
    /* Protocol zero leaves reception disabled until the filter and bounds are
     * in place, so opening diagnostics never briefly captures every packet. */
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { return mt_err_from_errno(errno); }
    s->fd = fd;
    int receive_bytes = (int)MT_DNS_OBSERVER_SOCKET_BYTES;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_bytes, sizeof(receive_bytes))) {
        mt_err_t error = mt_err_from_errno(errno); observer_close(s); return error;
    }
    socklen_t size = sizeof(receive_bytes);
    if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_bytes, &size) || receive_bytes < 0) {
        mt_err_t error = mt_err_from_errno(errno); observer_close(s); return error;
    }
    s->stats.actual_socket_bytes = (unsigned)receive_bytes;
    int timestamp = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &timestamp, sizeof(timestamp))) {
        mt_err_t error = mt_err_from_errno(errno); observer_close(s); return error;
    }
    struct sock_filter code[OBSERVER_FILTER_MAX];
    size_t count = observer_filter(s->loopback, s->ports, s->port_count, code);
    if (!count) { observer_close(s); return MT_ERR_LIMIT; }
    struct sock_fprog program = {.len = (unsigned short)count, .filter = code};
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program))) {
        mt_err_t error = mt_err_from_errno(errno); observer_close(s); return error;
    }
    struct sockaddr_ll address = {.sll_family = AF_PACKET,
                                  .sll_protocol = htons(ETH_P_ALL),
                                  .sll_ifindex = (int)s->loopback};
    if (bind(fd, (struct sockaddr *)&address, sizeof(address))) {
        mt_err_t error = mt_err_from_errno(errno); observer_close(s); return error;
    }
    mt_err_t error = mt_loop_add_fd(s->loop, fd, EPOLLIN, observer_ready, s);
    if (error != MT_OK) { observer_close(s); return error; }
    s->registered = true;
    s->stats.active = true;
    return MT_OK;
}

static void observer_resume(mt_loop_t *loop, void *ud)
{
    (void)loop;
    mt_dns_observer_t *s = ud;
    s->timer = 0;
    s->stats.paused = false;
    if (mt_log_level() > MT_LOG_DEBUG) { return; }
    mt_dns_observe_clear(s->tracker);
    s->window_us = 0;
    s->window_packets = s->window_logs = 0;
    mt_err_t error = observer_open(s);
    if (error != MT_OK) {
        MT_DEBUG("dns upstream observer stopped: error=%s", mt_err_str(error));
    }
}

static void observer_pause(mt_dns_observer_t *s, const char *reason)
{
    /* Fail closed for observation only. Replacing the socket on resume frees
     * queued packets, so no transaction can straddle loss or the pause. */
    struct sock_filter drop = {.code = BPF_RET | BPF_K, .k = 0};
    struct sock_fprog program = {.len = 1, .filter = &drop};
    if (s->fd >= 0) {
        (void)setsockopt(s->fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program));
    }
    observer_close(s);
    mt_dns_observe_clear(s->tracker);
    s->stats.pauses++;
    if (mt_loop_add_timer(s->loop, 1000, 0, observer_resume, s, &s->timer) == MT_OK) {
        s->stats.paused = true;
    }
    MT_DEBUG("dns upstream observer paused: reason=%s resume_ms=%u "
             "kernel_drops=%" PRIu64 " pauses=%" PRIu64,
             reason, s->stats.paused ? 1000U : 0U, s->stats.kernel_drops, s->stats.pauses);
}

static bool observer_port(const mt_dns_observer_t *s, uint16_t port, bool loopback)
{
    if (port == 53) { return true; }
    if (!loopback) { return false; }
    for (size_t i = 0; i < s->port_count; i++) {
        if (s->ports[i] == port) { return true; }
    }
    return false;
}

static bool observer_direction(const mt_dns_observer_t *s,
                                const struct sockaddr_ll *address,
                                const mt_dns_observe_packet_t *packet)
{
    if (address->sll_ifindex <= 0 || (unsigned)address->sll_ifindex != s->loopback ||
        address->sll_pkttype != PACKET_HOST) { return false; }
    bool response = (packet->flags & MT_DNS_FLAG_QR) != 0;
    return observer_port(s, response ? packet->src_port : packet->dst_port, true);
}

static bool observer_endpoint(const mt_dns_observe_packet_t *packet,
                               bool response, char *out, size_t size)
{
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(packet->family, response ? packet->src : packet->dst, ip, sizeof(ip))) {
        return false;
    }
    uint16_t port = response ? packet->src_port : packet->dst_port;
    int n = snprintf(out, size, packet->family == AF_INET6 ? "[%s]:%u" : "%s:%u", ip, port);
    return n >= 0 && (size_t)n < size;
}

static void observer_log(mt_dns_observer_t *s, const mt_dns_observe_result_t *result)
{
    if (s->window_logs >= MT_DNS_OBSERVER_LOG_LIMIT || mt_log_level() > MT_LOG_DEBUG) {
        s->stats.skipped++;
        return;
    }
    s->window_logs++;
    const mt_dns_observe_packet_t *packet = &result->response;
    char domain[MT_DNS_MAX_NAME * 4 + 1], peer[INET6_ADDRSTRLEN + 10], from[sizeof(peer)];
    if (mt_dns_name_to_string(packet->name, packet->name_len, domain, sizeof(domain)) != MT_OK ||
        !observer_endpoint(packet, true, peer, sizeof(peer)) ||
        !observer_endpoint(packet, false, from, sizeof(from))) { s->stats.skipped++; return; }
    size_t length = strlen(domain);
    if (length > 1 && domain[length - 1] == '.') { domain[length - 1] = 0; }
    const char *hint = "", *encryption = "";
    const mt_dns_resolver_t *resolver = mt_dns_resolvers_lookup(&s->resolvers,
        packet->src, packet->family == AF_INET ? 4 : 16, packet->src_port);
    /* This is a live-validated configuration hint. A provider mapping cannot
     * establish which answer a caching resolver returned to its client. */
    if (resolver && mt_dns_resolvers_validate_entry(&s->resolvers, resolver, NULL)) {
        hint = resolver->label;
        encryption = resolver->kind == MT_DNS_RESOLVER_DOH ? "doh" : "dot";
    }
    MT_DEBUG("dns upstream observed: domain=%s qtype=%u from=%s upstream_peer=%s"
             "%s%s%s%s observed_elapsed_us=%" PRIu64
             " attempts=%u rcode=%u truncated=%s",
             domain, packet->qtype, from, peer,
             *hint ? " resolver_hint=" : "", hint,
             *encryption ? " encryption=" : "", encryption,
             result->elapsed_us, result->attempts, packet->flags & 15U,
             (packet->flags & MT_DNS_FLAG_TC) ? "true" : "false");
    s->stats.logs++;
}

static void observer_ready(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    mt_dns_observer_t *s = ud;
    if (mt_log_level() > MT_LOG_DEBUG || (events & (EPOLLERR | EPOLLHUP))) {
        observer_close(s); mt_dns_observe_clear(s->tracker); return;
    }
    observer_clock_t before, after;
    if (!observer_clock_sample(&before) || observer_clock_changed(s->clock_offset_us, before.offset_us)) {
        observer_pause(s, "clock-change"); return;
    }
    size_t count = 0;
    bool incomplete = false;
    for (unsigned i = 0; i < MT_DNS_OBSERVER_RX_BUDGET; i++) {
        struct sockaddr_ll address = {0};
        union {
            struct cmsghdr alignment;
            unsigned char bytes[CMSG_SPACE(sizeof(struct timespec))];
        } control;
        struct iovec vector = {.iov_base = s->receive, .iov_len = sizeof(s->receive)};
        struct msghdr message = {.msg_name = &address, .msg_namelen = sizeof(address),
                                 .msg_iov = &vector, .msg_iovlen = 1,
                                 .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
        ssize_t received = recvmsg(fd, &message, MSG_DONTWAIT | MSG_TRUNC);
        if (received < 0) {
            if (errno == EINTR) { continue; }
            if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
            observer_close(s); mt_dns_observe_clear(s->tracker); return;
        }
        s->stats.packets++;
        uint64_t now = before.monotonic_us;
        if (!s->window_us || now < s->window_us || now - s->window_us >= OBSERVER_WINDOW_US) {
            s->window_us = now; s->window_packets = s->window_logs = 0;
        }
        if (++s->window_packets > MT_DNS_OBSERVER_PACKET_LIMIT) {
            s->stats.skipped += count + 1; observer_pause(s, "packet-limit"); return;
        }
        if ((message.msg_flags & MSG_TRUNC) || (size_t)received > sizeof(s->receive)) {
            incomplete = true; s->stats.skipped++; continue;
        }
        observer_packet_t *entry = &s->batch[count];
        if (message.msg_controllen > sizeof(control.bytes) ||
            !observer_timestamp(&message, s->clock_offset_us, &entry->at_us)) {
            incomplete = true; s->stats.skipped++; continue;
        }
        if (message.msg_namelen < sizeof(address) ||
            !mt_dns_observe_parse(s->receive, (size_t)received, &entry->packet) ||
            !observer_direction(s, &address, &entry->packet)) { s->stats.skipped++; continue; }
        entry->ifindex = (unsigned)address.sll_ifindex;
        count++;
    }
    if (!observer_clock_sample(&after) || after.monotonic_us < before.monotonic_us ||
        observer_clock_changed(s->clock_offset_us, after.offset_us)) {
        s->stats.skipped += count; observer_pause(s, "clock-change"); return;
    }
    for (size_t i = 0; i < count; i++) {
        /* Reject timestamps from an earlier clock epoch or invalid ancillary
         * data; no receive-time fallback is accurate for queued packets. */
        if (s->batch[i].at_us > after.monotonic_us + OBSERVER_CLOCK_SAMPLE_US) { incomplete = true; }
    }
    /* One check after reading the batch, before logging any of its matches.
     * PACKET_STATISTICS resets kernel counters. Any loss invalidates all
     * outstanding transactions; the socket is replaced after a short pause. */
    struct tpacket_stats stats = {0};
    socklen_t size = sizeof(stats);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &size)) {
        observer_close(s); mt_dns_observe_clear(s->tracker); return;
    }
    if (stats.tp_drops) {
        s->stats.kernel_drops += stats.tp_drops;
        s->stats.skipped += count;
        observer_pause(s, "kernel-loss"); return;
    }
    if (incomplete) {
        s->stats.skipped += count;
        mt_dns_observe_clear(s->tracker);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        observer_packet_t *entry = &s->batch[i];
        mt_dns_observe_result_t result;
        if (mt_dns_observe_feed(s->tracker, &entry->packet, entry->ifindex, entry->at_us, &result)) {
            s->stats.replies++;
            observer_log(s, &result);
        }
    }
}

mt_err_t mt_dns_observer_create(mt_loop_t *loop, mt_dns_observer_t **out)
{
    if (!out || !loop) { return MT_ERR_INVAL; }
    *out = NULL;
    if (mt_log_level() > MT_LOG_DEBUG) { return MT_OK; }
    mt_dns_observer_t *s = calloc(1, sizeof(*s));
    if (!s) { return MT_ERR_NOMEM; }
    s->loop = loop; s->fd = -1;
    s->tracker = mt_dns_observe_create();
    if (!s->tracker) { free(s); return MT_ERR_NOMEM; }
    s->loopback = if_nametoindex("lo");
    if (!s->loopback) { mt_dns_observer_destroy(s); return MT_ERR_NOENT; }
    (void)mt_dns_resolvers_discover(&s->resolvers, NULL);
    for (size_t i = 0; i < s->resolvers.count; i++) {
        uint16_t port = s->resolvers.entries[i].port;
        if (!port || port == 53) { continue; }
        bool seen = false;
        for (size_t j = 0; j < s->port_count; j++) { if (s->ports[j] == port) { seen = true; break; } }
        if (!seen && s->port_count < MT_DNS_RESOLVERS_MAX) { s->ports[s->port_count++] = port; }
    }
    s->stats.allocated_bytes = sizeof(*s) + mt_dns_observe_memory_bytes();
    s->stats.requested_socket_bytes = MT_DNS_OBSERVER_SOCKET_BYTES;
    mt_err_t error = observer_open(s);
    if (error != MT_OK) { mt_dns_observer_destroy(s); return error; }
    *out = s;
    MT_DEBUG("dns upstream observer started: memory_bytes=%zu socket_bytes=%u "
             "packets_per_second=%u logs_per_second=%u provider_refresh=on-enable",
             s->stats.allocated_bytes, s->stats.actual_socket_bytes,
             MT_DNS_OBSERVER_PACKET_LIMIT, MT_DNS_OBSERVER_LOG_LIMIT);
    return MT_OK;
}

void mt_dns_observer_destroy(mt_dns_observer_t *s)
{
    if (!s) { return; }
    MT_DEBUG("dns upstream observer stopped: packets=%" PRIu64 " replies=%" PRIu64
             " logs=%" PRIu64 " skipped=%" PRIu64 " kernel_drops=%" PRIu64 " pauses=%" PRIu64,
             s->stats.packets, s->stats.replies, s->stats.logs, s->stats.skipped,
             s->stats.kernel_drops, s->stats.pauses);
    if (s->timer) { (void)mt_loop_del_timer(s->loop, s->timer); s->timer = 0; }
    observer_close(s);
    mt_dns_observe_destroy(s->tracker);
    free(s);
}

void mt_dns_observer_stats(const mt_dns_observer_t *s, mt_dns_observer_stats_t *out)
{
    if (out) { *out = s ? s->stats : (mt_dns_observer_stats_t){0}; }
}
