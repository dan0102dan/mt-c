/* Experimental, passive DNS response observation over Linux NFQUEUE.
 *
 * The proxy remains the default. This backend never binds a DNS port,
 * changes a packet, fakes PTR, strips AAAA, or reassembles TCP/fragments.
 * Only complete IPv4/IPv6 UDP responses from port 53 reach the existing
 * response callback; every received packet ID is accepted, including
 * unsupported/malformed/truncated packets. The callback runs on the loop
 * before the verdict, so routing can be populated before delivery.
 *
 * Linux >= 3.10, CAP_NET_ADMIN, nfnetlink_queue and NFQUEUE are required.
 * FAIL_OPEN and GSO must be acknowledged; no automatic proxy fallback.
 * The caller installs queue-bypass rules AFTER start succeeds and removes
 * them BEFORE stop/destroy. Stop drains received packets without callbacks.
 * A crash/transport failure can lose packets already waiting in the kernel;
 * queue-bypass only protects subsequent packets without a listener.
 */
#ifndef MAGITRICKLE_DNSQUEUE_H
#define MAGITRICKLE_DNSQUEUE_H

#include <stdbool.h>
#include <stdint.h>
#include "magitrickle/dnsproxy.h"

typedef struct mt_dnsqueue mt_dnsqueue_t;
typedef struct mt_dnsqueue_config {
    uint16_t queue_num; /* 0 is a valid queue number. */
} mt_dnsqueue_config_t;

typedef struct mt_dnsqueue_stats {
    bool running;
    uint64_t packets;
    uint64_t observed;
    uint64_t ignored;
    uint64_t accepted; /* Verdicts successfully sent, not kernel delivery ACKs. */
    uint64_t receive_overflows; /* ENOBUFS notifications, not a packet count. */
    uint64_t errors;
} mt_dnsqueue_stats_t;

/* Called once on fatal runtime failure, after the socket has been closed.
 * The callback may stop the loop; it must not destroy the queue itself. */
typedef void (*mt_dnsqueue_error_cb)(mt_err_t err, void *ud);

mt_err_t mt_dnsqueue_create(const mt_dnsqueue_config_t *cfg, mt_loop_t *loop,
    mt_dnsproxy_msg_cb cb, void *ud, mt_dnsqueue_t **out);
/* Bounded synchronous setup; call before installing interception rules. */
mt_err_t mt_dnsqueue_start(mt_dnsqueue_t *q);
/* Loop-thread only, after removing interception rules. Idempotent. */
mt_err_t mt_dnsqueue_stop(mt_dnsqueue_t *q);
void mt_dnsqueue_destroy(mt_dnsqueue_t *q);
void mt_dnsqueue_set_query_log(mt_dnsqueue_t *q, mt_dns_query_log_t *log);
void mt_dnsqueue_set_error_callback(mt_dnsqueue_t *q,
    mt_dnsqueue_error_cb cb, void *ud);
/* Loop-thread only; no atomic/shared cache mutation is introduced. */
void mt_dnsqueue_stats(const mt_dnsqueue_t *q, mt_dnsqueue_stats_t *out);

#endif
