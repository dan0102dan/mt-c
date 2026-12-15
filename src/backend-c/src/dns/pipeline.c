#include "magitrickle/dnspipeline.h"

#include <stdlib.h>
#include <string.h>

#include "magitrickle/log.h"

struct mt_dns_pipeline {
    mt_cache_t *cache; /* not owned */
    uint32_t additional_ttl;
    mt_match_sink_cb sink;
    void *sink_ud;
    mt_ruleset_snapshot_t *snapshot; /* owned; loop-thread only (D-17) */
};

/* Bound both stack use and quadratic duplicate comparisons independently of
 * DNS packet size or group count. Strings/addresses passed by record handlers
 * are borrowed, so buffered actions must own those bytes until flush. */
#define ACTION_BATCH_CAP 32
#define ACTION_NAME_CAP 4096
typedef struct action_batch {
    struct {
        mt_match_action_t action;
        uint8_t addr[16];
    } entries[ACTION_BATCH_CAP];
    char names[ACTION_NAME_CAP];
    size_t count, names_used;
} action_batch_t;

static bool same_address(const mt_match_action_t *a, const uint8_t *a_addr,
                         const mt_match_action_t *b, const uint8_t *b_addr)
{
    return mt_id_equal(a->group_id, b->group_id) &&
           a->addr_len == b->addr_len &&
           memcmp(a_addr, b_addr, a->addr_len) == 0;
}

static void flush_actions(mt_dns_pipeline_t *p, action_batch_t *batch)
{
    for (size_t i = 0; i < batch->count; i++) {
        mt_match_action_t *action = &batch->entries[i].action;
        bool superseded = false;
        for (size_t j = i + 1; j < batch->count; j++) {
            if (same_address(action, batch->entries[i].addr,
                             &batch->entries[j].action, batch->entries[j].addr)) {
                /* Pass the retry budget to the next occurrence. The last
                 * write then has the full count without a second scan. */
                batch->entries[j].action.attempts += action->attempts;
                superseded = true;
                break;
            }
        }
        if (superseded) { continue; }
        action->addr = batch->entries[i].addr;
        p->sink(action, p->sink_ud);
    }
    batch->count = 0;
    batch->names_used = 0;
}

static void emit_action(mt_dns_pipeline_t *p, action_batch_t *batch,
                        const mt_match_action_t *action)
{
    if (batch == NULL) { p->sink(action, p->sink_ud); return; }
    size_t domain_len = strlen(action->record_domain) + 1;
    size_t matched_len = strlen(action->matched_name) + 1;
    size_t needed = domain_len + matched_len;
    if (batch->count == ACTION_BATCH_CAP ||
        needed > sizeof(batch->names) - batch->names_used) {
        flush_actions(p, batch);
    }
    if (needed > sizeof(batch->names)) {
        /* No truncation/drop if presentation names ever exceed this arena. */
        p->sink(action, p->sink_ud);
        return;
    }
    size_t idx = batch->count++;
    batch->entries[idx].action = *action;
    memcpy(batch->entries[idx].addr, action->addr, action->addr_len);
    char *name = batch->names + batch->names_used;
    memcpy(name, action->record_domain, domain_len);
    batch->entries[idx].action.record_domain = name;
    memcpy(name + domain_len, action->matched_name, matched_len);
    batch->entries[idx].action.matched_name = name + domain_len;
    batch->names_used += needed;
}

mt_dns_pipeline_t *mt_dns_pipeline_create(mt_cache_t *cache,
                                          uint32_t additional_ttl_seconds,
                                          mt_match_sink_cb sink,
                                          void *sink_ud)
{
    mt_dns_pipeline_t *p = calloc(1, sizeof(*p));
    if (p == NULL) {
        return NULL;
    }
    p->cache = cache;
    p->additional_ttl = additional_ttl_seconds;
    p->sink = sink;
    p->sink_ud = sink_ud;
    return p;
}

void mt_dns_pipeline_destroy(mt_dns_pipeline_t *p)
{
    if (p == NULL) {
        return;
    }
    mt_ruleset_snapshot_free(p->snapshot);
    free(p);
}

void mt_dns_pipeline_set_snapshot(mt_dns_pipeline_t *p,
                                  mt_ruleset_snapshot_t *snap)
{
    mt_ruleset_snapshot_t *old = p->snapshot;
    p->snapshot = snap;
    mt_ruleset_snapshot_free(old);
}

void mt_dns_pipeline_set_additional_ttl(mt_dns_pipeline_t *p,
                                        uint32_t additional_ttl_seconds)
{
    p->additional_ttl = additional_ttl_seconds;
}

/* Drops exactly one trailing '.' — mt_dns_name_to_string always produces
 * a fully-qualified presentation name (root included), matching Go's
 * trimFQDN(name) on the wire-derived string. */
static void trim_fqdn(char *name)
{
    size_t len = strlen(name);
    if (len > 0 && name[len - 1] == '.') {
        name[len - 1] = '\0';
    }
}

/* Does any name in the list match the group's matcher? Returns the first
 * matching name (for the log-only "matched_name" field) or NULL. */
static const char *first_match(mt_matcher_t *m, const mt_cache_names_t *names)
{
    for (size_t i = 0; i < names->n; i++) {
        if (mt_matcher_match(m, names->items[i])) {
            return names->items[i];
        }
    }
    return NULL;
}

/* A large additional TTL is valid in YAML and in the General form.
 * Saturate instead of wrapping the effective lifetime back toward zero. */
static uint32_t effective_ttl(uint32_t original, uint32_t additional)
{
    return original > UINT32_MAX - additional ? UINT32_MAX : original + additional;
}

/* Consecutive A/AAAA records often have the same owner. An address
 * insertion changes neither the aliases nor the group's first match.
 * Keep hits and misses for this message only. Larger snapshots use the
 * per-record path without allocating another array. */
typedef struct answer_owner {
    const mt_dns_rr_t *previous;
    const char *matches[32];
    char domain[1100];
} answer_owner_t;

static bool read_owner(answer_owner_t *owner, const mt_dns_rr_t *rr)
{
    owner->previous = NULL;
    if (mt_dns_name_to_string(rr->name, rr->name_len, owner->domain,
                              sizeof(owner->domain)) != MT_OK) {
        return false;
    }
    trim_fqdn(owner->domain);
    return true;
}

static void handle_address_record(mt_dns_pipeline_t *p, const mt_dns_rr_t *rr,
                                  uint8_t addr_len, const char *kind, int64_t now,
                                  action_batch_t *batch, answer_owner_t *owner)
{
    if (rr->rdata_len != addr_len) {
        owner->previous = NULL;
        MT_WARN("unprocessable %s response (rdata len %zu)", kind,
                rr->rdata_len);
        return;
    }
    const mt_dns_rr_t *prev = owner->previous;
    bool reuse = prev && prev->name_len == rr->name_len &&
                 memcmp(prev->name, rr->name, rr->name_len) == 0;
    if (!reuse && !read_owner(owner, rr)) { return; }

    uint32_t ttl = effective_ttl(rr->ttl, p->additional_ttl);
    mt_cache_add_address(p->cache, owner->domain, rr->rdata, addr_len, ttl, now);

    if (!p->sink || !p->snapshot || !p->snapshot->n_groups) { return; }
    mt_cache_names_t names;
    if (!reuse && mt_cache_view_aliases(p->cache, owner->domain, &names) != MT_OK) { return; }

    bool remember = !reuse && batch &&
                    p->snapshot->n_groups <= sizeof(owner->matches) / sizeof(owner->matches[0]);
    for (size_t i = 0; i < p->snapshot->n_groups; i++) {
        mt_group_snapshot_t *g = p->snapshot->groups[i];
        const char *matched = reuse ? owner->matches[i] : first_match(g->matcher, &names);
        if (remember) { owner->matches[i] = matched; }
        if (matched == NULL) {
            continue;
        }
        mt_match_action_t action = {
            .group_id = g->id,
            .group_name = g->name,
            .addr = rr->rdata,
            .addr_len = addr_len,
            .ttl_seconds = ttl,
            .attempts = 1,
            .record_domain = owner->domain,
            .matched_name = matched,
            .record_kind = kind,
        };
        emit_action(p, batch, &action);
    }
    if (!reuse) { mt_cache_release_names(&names); }
    if (remember) { owner->previous = rr; }
}

static void handle_cname_record(mt_dns_pipeline_t *p, const mt_dns_rr_t *rr,
                                const char *domain, int64_t now, action_batch_t *batch)
{
    char target[1100];
    if (mt_dns_name_to_string(rr->rdata, rr->rdata_len, target,
                              sizeof(target)) != MT_OK) {
        return;
    }
    trim_fqdn(target);

    uint32_t ttl = effective_ttl(rr->ttl, p->additional_ttl);
    mt_cache_add_alias(p->cache, domain, target, ttl, now);

    if (!p->sink || !p->snapshot || !p->snapshot->n_groups) { return; }
    mt_cache_addresses_t addrs = mt_cache_view_addresses(p->cache, domain, now);
    if (!addrs.n) { return; }
    mt_cache_names_t aliases;
    if (mt_cache_view_aliases(p->cache, domain, &aliases) != MT_OK) { return; }

    for (size_t i = 0; i < p->snapshot->n_groups; i++) {
        mt_group_snapshot_t *g = p->snapshot->groups[i];
        const char *matched = first_match(g->matcher, &aliases);
        if (matched == NULL) {
            continue;
        }
        for (size_t j = 0; j < addrs.n; j++) {
            int64_t remaining = addrs.items[j].deadline - now;
            if (remaining <= 0) {
                continue;
            }
            mt_match_action_t action = {
                .group_id = g->id,
                .group_name = g->name,
                .addr = addrs.items[j].addr,
                .addr_len = addrs.items[j].addr_len,
                .ttl_seconds = (uint32_t)remaining,
                .attempts = 1,
                .record_domain = domain,
                .matched_name = matched,
                .record_kind = "CNAME",
            };
            emit_action(p, batch, &action);
        }
    }
    mt_cache_release_names(&aliases);
}

void mt_dns_pipeline_handle_message(mt_dns_pipeline_t *p,
                                    const mt_dns_msg_t *msg, int64_t now)
{
    unsigned rcode = msg->flags & 0x000fu;
    if (rcode != 0) {
        /* NXDOMAIN is an expected negative DNS answer, not a routing
         * malfunction. The transport has already logged its context. */
        if (rcode != MT_DNS_RCODE_NXDOMAIN) {
            MT_WARN("DNS answer not eligible for routing: rcode=%u", rcode);
        }
        return;
    }
    action_batch_t batch;
    batch.count = 0;
    batch.names_used = 0;
    answer_owner_t owner;
    owner.previous = NULL;
    /* Single-answer responses have no repeated record writes to coalesce. */
    action_batch_t *pending = msg->n_answers > 1 && p->sink != NULL ? &batch : NULL;
    for (size_t i = 0; i < msg->n_answers; i++) {
        const mt_dns_rr_t *rr = &msg->answers[i];
        switch (rr->rtype) {
        case MT_DNS_TYPE_A:
            handle_address_record(p, rr, 4, "A", now, pending, &owner);
            break;
        case MT_DNS_TYPE_AAAA:
            handle_address_record(p, rr, 16, "AAAA", now, pending, &owner);
            break;
        case MT_DNS_TYPE_CNAME:
            /* Even a same-owner CNAME can change the reverse alias order. */
            if (read_owner(&owner, rr)) {
                handle_cname_record(p, rr, owner.domain, now, pending);
            }
            break;
        default:
            owner.previous = NULL;
            break;
        }
    }
    if (pending != NULL) { flush_actions(p, pending); }
}
