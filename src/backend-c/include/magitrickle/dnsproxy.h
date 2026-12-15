/* DNS MITM proxy transport (compatibility-contract §4).
 *
 * Concurrency model: runs entirely on the caller's mt_loop (epoll), no
 * per-request threads. UDP is a single non-blocking socket read in a loop;
 * each datagram is forwarded to upstream over a pooled non-blocking socket
 * whose readiness re-enters the loop; the reply is written back with the
 * original destination as source address (IP_PKTINFO / IPV6_PKTINFO), same
 * as the Go backend. TCP accepts connections, reads exactly one length-
 * prefixed query per connection, forwards, writes the length-prefixed
 * answer, and closes the client connection. The separate upstream TCP
 * pool can reuse an idle stream for a single ordinary IN address, CNAME
 * or PTR lookup. Only one query is outstanding on each stream. Idle
 * sockets remain watched for EOF, errors or unsolicited data. Both
 * pools grow on demand up to max_idle_conns each.
 *
 * Backpressure: a bounded in-flight budget (max_concurrent) caps
 * outstanding upstream exchanges; when full, new datagrams are dropped
 * (UDP clients retry) and TCP accepts are paused — mirroring the Go
 * semaphore's effect (no unbounded queue, client silence on overload).
 *
 * Hooks mirror dns.go: request hook may answer a single-PTR query locally
 * (fake PTR), response hook strips AAAA and invokes the message callback
 * for cache/ipset population. An optional local resolver adds explicit Hosts
 * answers, which retain their configured AAAA records and use that same
 * callback before delivery.
 */
#ifndef MAGITRICKLE_DNSPROXY_H
#define MAGITRICKLE_DNSPROXY_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "magitrickle/dns_query_log.h"
#include "magitrickle/dnswire.h"
#include "magitrickle/err.h"
#include "magitrickle/loop.h"

typedef struct mt_dnsproxy mt_dnsproxy_t;

typedef struct mt_dnsproxy_config {
    const char *listen_addr;   /* e.g. "[::]" or "0.0.0.0" */
    uint16_t listen_port;      /* 3553 */
    const char *upstream_addr; /* "127.0.0.1" */
    uint16_t upstream_port;    /* 53 */
    uint32_t timeout_ms;       /* per-request upstream deadline */
    uint32_t max_concurrent;   /* in-flight budget (semaphore equivalent) */
    uint32_t max_idle_conns;   /* idle upstream sockets kept per transport */
    bool disable_fake_ptr;
    bool disable_drop_aaaa;
} mt_dnsproxy_config_t;

/* Resolution may block in libc. Settings preparation performs it on a worker
 * while the old DNS loop is still serving requests, then reuses this result. */
typedef struct mt_dns_upstream {
    struct sockaddr_storage address;
    socklen_t length;
} mt_dns_upstream_t;
mt_err_t mt_dnsproxy_resolve_upstream(const char *address, uint16_t port,
                                     mt_dns_upstream_t *out);

/* Called for every successfully parsed upstream response (network is
 * "udp"/"tcp", client addr string for logging). The proxy owns msg; the
 * callback must not free or retain it. Phase 4 wires cache + matching. */
typedef void (*mt_dnsproxy_msg_cb)(const mt_dns_msg_t *msg,
                                   const char *client_addr,
                                   const char *network, void *ud);

/* Optional loop-thread-only lookup before forwarding. MT_ERR_NOENT means
 * continue upstream; MT_OK transfers an owned reply to the proxy. Other
 * errors drop this request, never bypass a configured override upstream. */
typedef mt_err_t (*mt_dnsproxy_local_cb)(const mt_dns_msg_t *request,
                                         mt_dns_msg_t **reply, void *ud);
void mt_dnsproxy_set_local_resolver(mt_dnsproxy_t *p,
                                    mt_dnsproxy_local_cb resolver, void *ud);

mt_err_t mt_dnsproxy_create(const mt_dnsproxy_config_t *cfg, mt_loop_t *loop,
                            mt_dnsproxy_msg_cb cb, void *cb_ud,
                            mt_dnsproxy_t **out);
mt_err_t mt_dnsproxy_create_resolved(const mt_dnsproxy_config_t *cfg, mt_loop_t *loop,
                                     mt_dnsproxy_msg_cb cb, void *cb_ud,
                                     const mt_dns_upstream_t *upstream,
                                     mt_dnsproxy_t **out);
void mt_dnsproxy_destroy(mt_dnsproxy_t *p);

/* Borrowed pointer. Both proxy and journal are owned by the daemon and
 * accessed on the same event-loop thread. */
void mt_dnsproxy_set_query_log(mt_dnsproxy_t *p, mt_dns_query_log_t *log);

/* Bind + register listeners on the loop. */
mt_err_t mt_dnsproxy_start(mt_dnsproxy_t *p);
uint16_t mt_dnsproxy_listen_port(const mt_dnsproxy_t *p);

/* Observability. */
uint64_t mt_dnsproxy_dropped(const mt_dnsproxy_t *p);
uint64_t mt_dnsproxy_inflight(const mt_dnsproxy_t *p);

/* Updates the two flags Go's dns.go reads fresh from a.config on every
 * request/response (DisableFakePTR/DisableDropAAAA), unlike every other
 * mt_dnsproxy_config_t field (host/port/upstream/timeouts), which are
 * captured once at mt_dnsproxy_create time with no live-reconfiguration
 * path in either backend. Used by the SIGHUP config reload (main.c) to
 * match Go's LoadConfig taking live effect for exactly these two knobs
 * without restarting the listener -- see decisions.md. */
void mt_dnsproxy_set_disable_flags(mt_dnsproxy_t *p, bool disable_fake_ptr,
                                   bool disable_drop_aaaa);

#endif /* MAGITRICKLE_DNSPROXY_H */
