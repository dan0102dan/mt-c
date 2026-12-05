#ifndef MAGITRICKLE_HOSTS_H
#define MAGITRICKLE_HOSTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include "magitrickle/dnswire.h"
#include "magitrickle/err.h"
#include "magitrickle/id.h"

/* Owned data, separate from routing rules. Manual rules support domain,
 * namespace, wildcard and regex; subscription records remain exact names. */
typedef struct mt_hosts_rule {
    mt_id_t id;
    char *address; /* One IPv4 or IPv6 literal, inferred from its syntax. */
    char *type; /* NULL uses the ordinary domain default. */
    char *rule;
    bool enable;
} mt_hosts_rule_t;

typedef struct mt_hosts_group {
    mt_id_t id;
    char *name;
    char *color;
    bool enable;
    uint16_t priority;
    mt_hosts_rule_t **rules;
    size_t n_rules;
} mt_hosts_group_t;

typedef struct mt_hosts_record {
    mt_id_t id;
    char *rule;
    char *address;
    bool enable;
} mt_hosts_record_t;

typedef struct mt_hosts_override {
    char *rule;
    char *address;
    bool enable;
} mt_hosts_override_t;

typedef struct mt_hosts_subscription {
    mt_id_t id;
    char *name;
    char *url;
    char *fetch_iface; /* Optional literal download device; empty uses system routing. */
    bool enable;
    uint16_t priority;
    uint32_t interval;
    uint32_t last_update;
    uint32_t last_check; /* runtime only */
    uint64_t revision; /* rejects completions from replaced subscriptions */
    bool sync_pending;
    mt_hosts_record_t **rules;
    size_t n_rules;
    mt_hosts_override_t **overrides;
    size_t n_overrides;
    bool overrides_present;
} mt_hosts_subscription_t;

typedef struct mt_hosts_config {
    mt_hosts_group_t **groups;
    size_t n_groups;
    mt_hosts_subscription_t **subscriptions;
    size_t n_subscriptions;
    bool present;
} mt_hosts_config_t;

#define MT_HOSTS_MAX_RECORDS ((size_t)100000)
#define MT_HOSTS_MAX_LINE_BYTES ((size_t)4096)
#define MT_HOSTS_MAX_PATTERN_BYTES ((size_t)4096)

/* Model ownership and cloning, implemented in config/hosts_models.c. */
void mt_hosts_rule_free(mt_hosts_rule_t *rule);
void mt_hosts_group_free(mt_hosts_group_t *group);
void mt_hosts_record_free(mt_hosts_record_t *record);
void mt_hosts_records_free(mt_hosts_record_t **records, size_t count);
void mt_hosts_subscription_free(mt_hosts_subscription_t *subscription);
void mt_hosts_config_clear(mt_hosts_config_t *config);
mt_err_t mt_hosts_config_clone(mt_hosts_config_t *out, const mt_hosts_config_t *source);

/* Core normalization + hosts parser. Both normalize functions replace an owned
 * string only on success. Empty addresses accepted only when allow_empty=true. */
mt_err_t mt_hosts_normalize_domain(char **domain);
/* Normalizes and validates a manual pattern, including PCRE compilation.
 * Regex preserves case/escapes; other types use ASCII case folding. */
mt_err_t mt_hosts_normalize_rule(const char *type, char **rule);
mt_err_t mt_hosts_normalize_address(char **address, int family, bool allow_empty);
/* Atomic on malformed data/resource failure; ignores blank/comment lines.
 * Expands aliases, preserves multiple addresses, removes duplicate pairs. */
mt_err_t mt_hosts_parse(const char *text, mt_hosts_record_t ***records,
                       size_t *count, const atomic_bool *cancel);

typedef struct mt_hosts_snapshot mt_hosts_snapshot_t;
/* Manual rules precede subscriptions for a whole domain. Higher numeric group
 * priority wins; ties prefer Domain, then the longest matching Namespace, then
 * wildcard/regex. Equal matches retain group order; fallback patterns retain
 * first occurrence order within a group. All enabled rows for the winning
 * group/type/pattern supply their distinct addresses. A missing family for
 * that winner produces NOERROR/NODATA; broader rules never fill it in. */
mt_err_t mt_hosts_snapshot_build(const mt_hosts_config_t *config,
                                mt_hosts_snapshot_t **out);
void mt_hosts_snapshot_free(mt_hosts_snapshot_t *snapshot);
/* Returns MT_ERR_NOENT for unmatched/non-A/AAAA queries. Owned reply on success. */
mt_err_t mt_hosts_answer(const mt_hosts_snapshot_t *snapshot,
                        const mt_dns_msg_t *request, mt_dns_msg_t **reply);
bool mt_hosts_config_active(const mt_hosts_config_t *config);

#endif
