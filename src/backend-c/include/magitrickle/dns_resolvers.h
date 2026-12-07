/* Best-effort identity hints for local encrypted-DNS proxies. Discovery and
 * verification belong to the diagnostic observer, never the DNS routing path. */
#ifndef MAGITRICKLE_DNS_RESOLVERS_H
#define MAGITRICKLE_DNS_RESOLVERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MT_DNS_RESOLVERS_MAX 16u
#define MT_DNS_RESOLVER_LABEL_MAX 256u
#define MT_DNS_RESOLVER_PATH_MAX 256u
#define MT_DNS_RESOLVERS_PID_LIMIT 1024u
#define MT_DNS_RESOLVERS_READ_LIMIT (1024u * 1024u)
#define MT_DNS_RESOLVER_CONFIG_LIMIT 16384u

typedef enum {
    MT_DNS_RESOLVER_UNKNOWN = 0,
    MT_DNS_RESOLVER_DOH,
    MT_DNS_RESOLVER_DOT
} mt_dns_resolver_kind_t;

typedef struct {
    uint8_t address[16];
    uint8_t address_len; /* 4 or 16; only explicit loopback listeners. */
    uint16_t port;       /* Host byte order. */
    mt_dns_resolver_kind_t kind;
    char label[MT_DNS_RESOLVER_LABEL_MAX];
    uint8_t process_index;
    bool ambiguous;
    bool active;
} mt_dns_resolver_t;

/* Fixed storage for validation; callers should treat these fields as opaque. */
typedef struct {
    uint32_t pid;
    uint64_t starttime;
    uint64_t argv_hash;
    uint64_t config_dev, config_ino, config_size;
    int64_t config_mtime, config_ctime;
    int64_t config_mtime_nsec, config_ctime_nsec;
    char config_path[MT_DNS_RESOLVER_PATH_MAX];
    bool active;
} mt_dns_resolver_process_t;

typedef struct {
    mt_dns_resolver_t entries[MT_DNS_RESOLVERS_MAX];
    size_t count;
    mt_dns_resolver_process_t processes[MT_DNS_RESOLVERS_MAX];
    size_t process_count;
    bool complete;
} mt_dns_resolvers_t;

/* NULL proc_root selects /proc. A custom root exists for isolated fixtures.
 * Bounded scan; no subprocesses, network access, timers or background work.
 * Incomplete discovery preserves endpoints but suppresses provider labels. */
bool mt_dns_resolvers_discover(mt_dns_resolvers_t *map, const char *proc_root);

/* No I/O. Returned pointers remain valid until the next discovery. */
const mt_dns_resolver_t *mt_dns_resolvers_lookup(const mt_dns_resolvers_t *map,
    const uint8_t *address, uint8_t address_len, uint16_t port);

/* Validate only the selected process immediately before emitting a rate-limited
 * diagnostic. A changed PID/argv/config invalidates all its entries. A true
 * result is still a process/config snapshot, not proof of the selected answer
 * or of what configuration the process has loaded. Never call per packet. */
bool mt_dns_resolvers_validate_entry(mt_dns_resolvers_t *map,
    const mt_dns_resolver_t *entry, const char *proc_root);

/* Optional bounded validation of the snapshot; no rescan or automatic refresh.
 * Call only in response to diagnostic work, not from an idle polling timer. */
void mt_dns_resolvers_validate(mt_dns_resolvers_t *map, const char *proc_root);

#endif
