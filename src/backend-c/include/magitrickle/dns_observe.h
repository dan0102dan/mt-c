/* Bounded, allocation-free DNS hop correlation for optional diagnostics.
 * This observes replies from an endpoint; it never identifies which reply
 * an intermediate resolver selected, nor infers a cache hit from silence. */
#ifndef MAGITRICKLE_DNS_OBSERVE_H
#define MAGITRICKLE_DNS_OBSERVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "magitrickle/dnswire.h"

#define MT_DNS_OBSERVE_CAPACITY 128U
#define MT_DNS_OBSERVE_TIMEOUT_US UINT64_C(10000000)

typedef struct mt_dns_observe_packet {
    int family; /* AF_INET / AF_INET6. Unused address bytes are zero. */
    uint8_t src[16], dst[16];
    uint16_t src_port, dst_port;
    uint16_t id, qtype, qclass, flags;
    /* Decompressed wire name; only ASCII A..Z label bytes fold to lowercase. */
    uint8_t name[MT_DNS_MAX_NAME];
    size_t name_len;
} mt_dns_observe_packet_t;

typedef struct mt_dns_observe_result {
    mt_dns_observe_packet_t response;
    uint64_t elapsed_us; /* Since the first observed query, including retries. */
    uint32_t attempts;   /* Observed sends with the same tuple/id/question. */
} mt_dns_observe_result_t;

typedef struct mt_dns_observe mt_dns_observe_t;
typedef struct mt_dns_observe_stats {
    size_t pending;
    uint64_t queries, responses, matched, retries, evicted, expired;
} mt_dns_observe_stats_t;

/* Complete IPv4/IPv6 UDP packet starting at its IP header. Rejects fragments,
 * unsupported extensions, incomplete IP/UDP data and non-single-question DNS.
 * Parses only the DNS header/question: answer RRs are deliberately not read.
 * No heap allocation. Output is valid only on success. */
bool mt_dns_observe_parse(const uint8_t *packet, size_t length,
                          mt_dns_observe_packet_t *out);

/* One fixed allocation; failures affect diagnostics only. No dependency on
 * sockets, clocks, threads or the daemon's DNS/routing state. */
mt_dns_observe_t *mt_dns_observe_create(void);
void mt_dns_observe_destroy(mt_dns_observe_t *observer);
size_t mt_dns_observe_memory_bytes(void);
/* Discard pending requests after capture loss/restart; retain counters. */
void mt_dns_observe_clear(mt_dns_observe_t *observer);
/* Loop-local. The caller suppresses duplicate packet directions before feed.
 * ifindex is part of the hop identity; now_us uses a monotonic clock. A clock
 * regression clears pending requests. Exactly four slots are inspected.
 * True returns a matched response; false also covers tracked requests and
 * unmatched/expired replies. No packet data is retained by pointer. */
bool mt_dns_observe_feed(mt_dns_observe_t *observer,
                         const mt_dns_observe_packet_t *packet,
                         unsigned ifindex, uint64_t now_us,
                         mt_dns_observe_result_t *out);
void mt_dns_observe_stats(const mt_dns_observe_t *observer,
                          mt_dns_observe_stats_t *out);

#endif
