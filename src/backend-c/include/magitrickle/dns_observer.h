/* Optional passive Linux loopback DNS diagnostics. This owns a packet socket
 * only while DEBUG/TRACE logging is requested, bound exclusively to lo. It
 * never changes the DNS/firewall path. Timings use kernel arrival timestamps;
 * missing timestamps or detected wall-clock changes discard observations. */
#ifndef MAGITRICKLE_DNS_OBSERVER_H
#define MAGITRICKLE_DNS_OBSERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "magitrickle/loop.h"

#define MT_DNS_OBSERVER_RX_BUDGET 16U
#define MT_DNS_OBSERVER_PACKET_LIMIT 2048U
#define MT_DNS_OBSERVER_LOG_LIMIT 32U
#define MT_DNS_OBSERVER_SOCKET_BYTES 8192U
#define MT_DNS_OBSERVER_CAPTURE_BYTES 2048U

typedef struct mt_dns_observer mt_dns_observer_t;
typedef struct mt_dns_observer_stats {
    size_t allocated_bytes;
    unsigned requested_socket_bytes, actual_socket_bytes;
    uint64_t packets, replies, logs, skipped, kernel_drops, pauses;
    bool active, paused;
} mt_dns_observer_stats_t;

/* Loop-thread only. Creates and starts observation at DEBUG/TRACE. At INFO or
 * above succeeds with *out=NULL without allocation, discovery or socket work.
 * A failure affects diagnostics only; callers should keep ordinary DNS running.
 * Discovery is an activation snapshot, refreshed only by destroy/create. */
mt_err_t mt_dns_observer_create(mt_loop_t *loop, mt_dns_observer_t **out);
void mt_dns_observer_destroy(mt_dns_observer_t *observer);
void mt_dns_observer_stats(const mt_dns_observer_t *observer,
                           mt_dns_observer_stats_t *out);

#endif
