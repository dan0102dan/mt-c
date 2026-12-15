/* See ruleset.h. Port of rule_set.go. */
#include "magitrickle/ruleset.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "magitrickle/log.h"
#include "magitrickle/lookup.h"
#include "magitrickle/match.h"
#include "magitrickle/profiles.h"

struct mt_ruleset {
    const mt_group_t *group;
    mt_ruleset_deps_t deps;
    bool enabled; /* runtime flag, mirrors Go's RuleSet.enabled atomic.Bool */
    mt_ipset_t *ipset;
    mt_ipset_to_link_t *ipset_to_link;
};

static bool configured_enabled(const mt_ruleset_t *rs) {
    return rs->group->enable;
}

/* ---- growable new-subnet lists (sync() scratch state) ------------------- */

typedef struct new4_list {
    mt_ipset_entry4_t *items;
    size_t n;
    size_t cap;
    mt_lookup_t index;
} new4_list_t;

typedef struct new6_list {
    mt_ipset_entry6_t *items;
    size_t n;
    size_t cap;
    mt_lookup_t index;
} new6_list_t;

/* improve_only==false: unconditional overwrite (subnet/subnet6 static rules,
 * always permanent -- matches Go's unconditional `newList[subnet] = nil`).
 * improve_only==true: only overwrite when the existing entry has a TTL and
 * the new TTL is strictly greater (matches the domain-rule loop's
 * `!exists || (oldTTL != nil && ttl > *oldTTL)` check in rule_set.go). */
static mt_err_t new4_upsert(new4_list_t *l, mt_ipv4_subnet_t key, bool has_ttl, uint32_t ttl,
                            bool improve_only) {
    /* Explicit address+prefix bytes; never hash structure padding. */
    unsigned char bytes[5];
    memcpy(bytes, key.addr, 4); bytes[4] = key.cidr;
    size_t i;
    if (mt_lookup_get(&l->index, bytes, sizeof(bytes), &i)) {
        if (!l->items || i >= l->n) { return MT_ERR_STATE; }
        if (improve_only) {
            bool should_overwrite = l->items[i].has_timeout && has_ttl && ttl > l->items[i].timeout;
            if (!should_overwrite) { return MT_OK; }
        }
        l->items[i].has_timeout = has_ttl;
        l->items[i].timeout = ttl;
        return MT_OK;
    }
    if (l->n == l->cap) {
        if (l->cap > SIZE_MAX / 2 / sizeof(*l->items)) { return MT_ERR_NOMEM; }
        size_t ncap = l->cap ? l->cap * 2 : 16;
        mt_ipset_entry4_t *p = realloc(l->items, ncap * sizeof(*p));
        if (!p) { return MT_ERR_NOMEM; }
        l->items = p;
        l->cap = ncap;
    }
    mt_err_t err = mt_lookup_put(&l->index, bytes, sizeof(bytes), l->n, NULL);
    if (err != MT_OK) { return err; }
    l->items[l->n].subnet = key;
    l->items[l->n].has_timeout = has_ttl;
    l->items[l->n].timeout = ttl;
    l->n++;
    return MT_OK;
}

static mt_err_t new6_upsert(new6_list_t *l, mt_ipv6_subnet_t key, bool has_ttl, uint32_t ttl,
                            bool improve_only) {
    /* Explicit address+prefix bytes; never hash structure padding. */
    unsigned char bytes[17];
    memcpy(bytes, key.addr, 16); bytes[16] = key.cidr;
    size_t i;
    if (mt_lookup_get(&l->index, bytes, sizeof(bytes), &i)) {
        if (!l->items || i >= l->n) { return MT_ERR_STATE; }
        if (improve_only) {
            bool should_overwrite = l->items[i].has_timeout && has_ttl && ttl > l->items[i].timeout;
            if (!should_overwrite) { return MT_OK; }
        }
        l->items[i].has_timeout = has_ttl;
        l->items[i].timeout = ttl;
        return MT_OK;
    }
    if (l->n == l->cap) {
        if (l->cap > SIZE_MAX / 2 / sizeof(*l->items)) { return MT_ERR_NOMEM; }
        size_t ncap = l->cap ? l->cap * 2 : 16;
        mt_ipset_entry6_t *p = realloc(l->items, ncap * sizeof(*p));
        if (!p) { return MT_ERR_NOMEM; }
        l->items = p;
        l->cap = ncap;
    }
    mt_err_t err = mt_lookup_put(&l->index, bytes, sizeof(bytes), l->n, NULL);
    if (err != MT_OK) { return err; }
    l->items[l->n].subnet = key;
    l->items[l->n].has_timeout = has_ttl;
    l->items[l->n].timeout = ttl;
    l->n++;
    return MT_OK;
}

/* ---- subnet/subnet6 rule text parsing ("a.b.c.d[/n]") -------------------- */

/* Parses either "ip/cidr" or a bare "ip" (implicit /32), matching Go's
 * net.ParseCIDR-then-net.ParseIP fallback in rule_set.go's sync(). Returns
 * false when the rule text isn't a valid IPv4 CIDR/address (Go: `continue`,
 * i.e. this rule contributes nothing). */
static bool parse_ipv4_rule(const char *rule, mt_ipv4_subnet_t *out) {
    char buf[256];
    if (snprintf(buf, sizeof(buf), "%s", rule) >= (int)sizeof(buf)) { return false; }

    char *slash = strchr(buf, '/');
    long ones = 32;
    if (slash != NULL) {
        *slash = '\0';
        char *end = NULL;
        ones = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end != '\0' || ones < 0 || ones > 32) { return false; }
    }

    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) { return false; }

    uint32_t ipval = ntohl(a.s_addr);
    uint32_t mask = (ones == 0) ? 0u : (uint32_t)(0xFFFFFFFFu << (32 - ones));
    uint32_t masked = ipval & mask;

    out->addr[0] = (uint8_t)(masked >> 24);
    out->addr[1] = (uint8_t)(masked >> 16);
    out->addr[2] = (uint8_t)(masked >> 8);
    out->addr[3] = (uint8_t)masked;
    out->cidr = (uint8_t)ones;
    return true;
}

static bool parse_ipv6_rule(const char *rule, mt_ipv6_subnet_t *out) {
    char buf[256];
    if (snprintf(buf, sizeof(buf), "%s", rule) >= (int)sizeof(buf)) { return false; }

    char *slash = strchr(buf, '/');
    long ones = 128;
    if (slash != NULL) {
        *slash = '\0';
        char *end = NULL;
        ones = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end != '\0' || ones < 0 || ones > 128) { return false; }
    }

    struct in6_addr a;
    if (inet_pton(AF_INET6, buf, &a) != 1) { return false; }

    uint8_t full_bytes = (uint8_t)(ones / 8);
    uint8_t rem_bits = (uint8_t)(ones % 8);
    for (int i = 0; i < 16; i++) {
        if (i < full_bytes) {
            out->addr[i] = a.s6_addr[i];
        } else if (i == full_bytes && rem_bits > 0) {
            uint8_t mask = (uint8_t)(0xFFu << (8 - rem_bits));
            out->addr[i] = (uint8_t)(a.s6_addr[i] & mask);
        } else {
            out->addr[i] = 0;
        }
    }
    out->cidr = (uint8_t)ones;
    return true;
}

/* ---- construction / lifecycle -------------------------------------------- */

mt_ruleset_t *mt_ruleset_new(const mt_group_t *group, const mt_ruleset_deps_t *deps) {
    mt_ruleset_t *rs = calloc(1, sizeof(*rs));
    if (!rs) { return NULL; }
    rs->group = group;
    rs->deps = *deps;
    return rs;
}

void mt_ruleset_free(mt_ruleset_t *rs) {
    if (!rs) { return; }
    mt_ipset_to_link_free(rs->ipset_to_link);
    mt_ipset_free(rs->ipset);
    free(rs);
}

const mt_group_t *mt_ruleset_group(const mt_ruleset_t *rs) {
    return rs->group;
}

mt_group_t *mt_ruleset_group_mut(mt_ruleset_t *rs) {
    return (mt_group_t *)rs->group;
}

bool mt_ruleset_runtime_enabled(const mt_ruleset_t *rs) {
    return rs->enabled;
}

/* ---- enable / disable ----------------------------------------------------- */

static mt_err_t ruleset_enable_locked(mt_ruleset_t *rs) {
    if (rs->enabled) { return MT_OK; }
    rs->enabled = true;
    if (!configured_enabled(rs)) { return MT_OK; }

    char id_buf[MT_ID_STR_LEN];
    mt_id_format(rs->group->id, id_buf);
    char ipset_name[128];
    char chain_name[128];
    snprintf(ipset_name, sizeof(ipset_name), "%s%s", rs->deps.ipset_prefix, id_buf);
    snprintf(chain_name, sizeof(chain_name), "%s%s", rs->deps.chain_prefix, id_buf);

    mt_ipset_nl_t *nl = mt_ipset_nl_real_new();
    if (!nl) { return MT_ERR_NOMEM; }
    mt_ipset_t *ipset = mt_ipset_new(nl, ipset_name);
    if (!ipset) { return MT_ERR_NOMEM; } /* mt_ipset_new frees nl on failure */

    const char *iface = rs->group->iface != NULL ? rs->group->iface : "";
    mt_ipset_to_link_t *link = mt_ipset_to_link_new(chain_name, iface, ipset, rs->deps.ipt4,
                                                    rs->deps.ipt6, rs->deps.rtnl,
                                                    rs->deps.start_idx);
    if (!link) {
        mt_ipset_free(ipset);
        return MT_ERR_NOMEM;
    }
#ifdef MT_ENTWARE_KN
    mt_ipset_to_link_set_policy(link, rs->deps.policy);
    mt_ipset_to_link_set_interface_states(link, rs->deps.interface_states);
#endif
    mt_ipset_to_link_set_priority(link, mt_group_routing_order(rs->group));

    mt_err_t err = MT_OK;
    if (rs->group->profile && *rs->group->profile) {
        const mt_profile_t *profile = mt_profile_find(rs->deps.config, rs->group->profile);
        err = profile ? mt_ipset_to_link_set_interfaces(link,
                              (const char *const *)profile->interfaces, profile->n_interfaces) : MT_ERR_NOENT;
    }
    if (err == MT_OK) { err = mt_ipset_to_link_clear_if_disabled(link); }
    if (err != MT_OK) {
        mt_ipset_to_link_free(link);
        mt_ipset_free(ipset);
        return err;
    }

    err = mt_ipset_enable(ipset);
    if (err != MT_OK) {
        mt_ipset_to_link_free(link);
        mt_ipset_free(ipset);
        return err;
    }
    rs->ipset = ipset;

    err = mt_ipset_to_link_enable(link);
    if (err != MT_OK) {
        /* Matches Go: g.ipset is left assigned here (only g.ipsetToLink
         * stays unset on this failure path) -- the caller's disable() will
         * clean up rs->ipset. mt_ipset_to_link_enable() already rolls back
         * any partial iptables/rule/route state it created itself. */
        mt_ipset_to_link_free(link);
        return err;
    }
    rs->ipset_to_link = link;
    return MT_OK;
}

mt_err_t mt_ruleset_enable(mt_ruleset_t *rs) {
    mt_err_t err = ruleset_enable_locked(rs);
    if (err != MT_OK) {
        mt_ruleset_disable(rs);
        return err;
    }
    return MT_OK;
}

mt_err_t mt_ruleset_disable(mt_ruleset_t *rs) {
    if (!rs->enabled) { return MT_OK; }
    rs->enabled = false;
    if (!configured_enabled(rs)) { return MT_OK; }

    mt_err_t e1 = MT_OK;
    mt_err_t e2 = MT_OK;
    if (rs->ipset_to_link) {
        e1 = mt_ipset_to_link_disable(rs->ipset_to_link);
        mt_ipset_to_link_free(rs->ipset_to_link);
        rs->ipset_to_link = NULL;
    }
    if (rs->ipset) {
        e2 = mt_ipset_disable(rs->ipset);
        mt_ipset_free(rs->ipset);
        rs->ipset = NULL;
    }
    return e1 != MT_OK ? e1 : e2;
}

mt_err_t mt_ruleset_prepare_iptables(mt_ruleset_t *rs) {
    if (!rs->enabled) { return MT_OK; }
    if (!configured_enabled(rs)) { return MT_OK; }
    if (!rs->ipset_to_link) { return MT_OK; }
    mt_ipset_to_link_set_priority(rs->ipset_to_link, mt_group_routing_order(rs->group));
    return mt_ipset_to_link_prepare_iptables(rs->ipset_to_link);
}

/* ---- direct add (DNS hot path) -------------------------------------------- */

mt_err_t mt_ruleset_add_ipv4(mt_ruleset_t *rs, mt_ipv4_subnet_t subnet, const uint32_t *ttl) {
    if (!rs->enabled) { return MT_OK; }
    if (!configured_enabled(rs)) { return MT_OK; }
    return mt_ipset_add4(rs->ipset, subnet, ttl);
}

mt_err_t mt_ruleset_add_ipv6(mt_ruleset_t *rs, mt_ipv6_subnet_t subnet, const uint32_t *ttl) {
    if (!rs->enabled) { return MT_OK; }
    if (!configured_enabled(rs)) { return MT_OK; }
    return mt_ipset_add6(rs->ipset, subnet, ttl);
}

mt_err_t mt_ruleset_contains_address(mt_ruleset_t *rs, const uint8_t *addr,
                                     uint8_t addr_len, bool *out) {
    if (!out) { return MT_ERR_INVAL; }
    *out = false;
    if (!rs || !addr || (addr_len != 4 && addr_len != 16)) { return MT_ERR_INVAL; }
    if (!rs->enabled || !configured_enabled(rs)) { return MT_OK; }
    if (addr_len == 4 ? !rs->deps.ipt4 : !rs->deps.ipt6) { return MT_OK; }
    if (!rs->ipset) { return MT_ERR_STATE; }
    return mt_ipset_test_address(rs->ipset, addr, addr_len, out);
}

const char *mt_ruleset_active_interface(const mt_ruleset_t *rs, int family) {
    if (!rs || !rs->enabled || !configured_enabled(rs)) { return NULL; }
    return mt_ipset_to_link_active_interface(rs->ipset_to_link, family);
}

/* ---- link/addr hooks ------------------------------------------------------ */

mt_err_t mt_ruleset_on_link_up(mt_ruleset_t *rs) {
    if (!rs->enabled) { return MT_OK; }
    if (!configured_enabled(rs)) { return MT_OK; }
    if (!rs->ipset_to_link) { return MT_OK; }
    return mt_ipset_to_link_on_link_up(rs->ipset_to_link);
}

mt_err_t mt_ruleset_on_addr_change(mt_ruleset_t *rs) {
    return mt_ruleset_on_link_up(rs);
}

/* ---- sync ------------------------------------------------------------------ */

static mt_err_t sync_collect_addresses(mt_cache_t *cache, const char *name, int64_t now,
                                       new4_list_t *new4, new6_list_t *new6) {
    mt_cache_addresses_t addrs = mt_cache_view_addresses(cache, name, now);
    mt_err_t err = MT_OK;
    for (size_t a = 0; a < addrs.n; a++) {
        const mt_cache_addr_t *addr = &addrs.items[a];
        if (addr->deadline <= now) { continue; }
        int64_t remain = addr->deadline - now;
        uint32_t ttl = (uint32_t)remain;
        if (addr->addr_len == 4) {
            mt_ipv4_subnet_t subnet = {.cidr = 0};
            memcpy(subnet.addr, addr->addr, 4);
            err = new4_upsert(new4, subnet, true, ttl, true);
        } else if (addr->addr_len == 16) {
            mt_ipv6_subnet_t subnet = {.cidr = 0};
            memcpy(subnet.addr, addr->addr, 16);
            err = new6_upsert(new6, subnet, true, ttl, true);
        }
        if (err != MT_OK) { break; }
    }
    return err;
}

/* Limit the extra index to a block of rules, not an entire subscription.
 * Storage also depends on the lengths and kinds of these rules. Each block
 * scans the cache once. Exact rules use the cache's own hash table. */
#define SYNC_MATCH_RULES 4096u

static mt_err_t sync_flush_matches(mt_matcher_t **matcher, const mt_cache_names_t *known,
                                   mt_cache_t *cache, int64_t now,
                                   new4_list_t *new4, new6_list_t *new6) {
    if (!*matcher) { return MT_OK; }
    mt_err_t err = MT_OK;
    for (size_t k = 0; k < known->n && err == MT_OK; k++) {
        if (mt_matcher_match(*matcher, known->items[k])) {
            err = sync_collect_addresses(cache, known->items[k], now, new4, new6);
        }
    }
    mt_matcher_free(*matcher);
    *matcher = NULL;
    return err;
}

static void sync_build_new_lists(mt_ruleset_t *rs, mt_cache_t *cache, int64_t now,
                                 new4_list_t *new4, new6_list_t *new6, mt_err_t *err) {
    mt_cache_names_t names = {0};
    *err = MT_OK;

    const mt_group_t *g = rs->group;
    mt_matcher_t *matcher = NULL;
    size_t n_indexed = 0;
    for (size_t i = 0; i < g->n_rules && *err == MT_OK; i++) {
        const mt_rule_t *rule = g->rules[i];
        if (!rule->enable) { continue; }

        bool subnet4 = strcmp(rule->type, MT_RULE_SUBNET) == 0;
        bool subnet6 = strcmp(rule->type, MT_RULE_SUBNET6) == 0;
        /* The aggregate trie strips a leading dot from a namespace pattern;
         * the legacy single-rule suffix matcher does not. Preserve sync's
         * existing semantics for those patterns instead of changing matching. */
        bool legacy_namespace = strcmp(rule->type, MT_RULE_NAMESPACE) == 0 &&
                                rule->rule[0] == '.';
        if (subnet4 || subnet6 || legacy_namespace || n_indexed == SYNC_MATCH_RULES) {
            /* Static /32 and /128 keys differ from DNS's implicit-host cidr=0
             * in these lists, though the kernel treats them as the same host.
             * Flush before static rules to retain their relative write order.
             * Within a dynamic block, TTL=max is commutative. */
            *err = sync_flush_matches(&matcher, &names, cache, now, new4, new6);
            n_indexed = 0;
            if (*err != MT_OK) { break; }
        }

        if (subnet4) {
            mt_ipv4_subnet_t subnet;
            if (!parse_ipv4_rule(rule->rule, &subnet)) { continue; }
            if (subnet.cidr == 0) {
                /* TODO: matches Go's dirty hack for a full 0.0.0.0/0 rule,
                 * splitting into two /1 halves; see decisions.md. */
                mt_ipv4_subnet_t a = {.addr = {0x00, 0, 0, 0}, .cidr = 1};
                mt_ipv4_subnet_t b = {.addr = {0x80, 0, 0, 0}, .cidr = 1};
                *err = new4_upsert(new4, a, false, 0, false);
                if (*err == MT_OK) { *err = new4_upsert(new4, b, false, 0, false); }
            } else {
                *err = new4_upsert(new4, subnet, false, 0, false);
            }
            continue;
        }

        if (subnet6) {
            mt_ipv6_subnet_t subnet;
            if (!parse_ipv6_rule(rule->rule, &subnet)) { continue; }
            if (subnet.cidr == 0) {
                mt_ipv6_subnet_t a = {0};
                a.cidr = 1;
                mt_ipv6_subnet_t b = {0};
                b.addr[0] = 0x80;
                b.cidr = 1;
                *err = new6_upsert(new6, a, false, 0, false);
                if (*err == MT_OK) { *err = new6_upsert(new6, b, false, 0, false); }
            } else {
                *err = new6_upsert(new6, subnet, false, 0, false);
            }
            continue;
        }

        /* Exact matching and the cache use the same case-sensitive names.
         * A direct lookup follows CNAMEs with the normal TTL checks. Like
         * other dynamic matches this may commute within a block, but never
         * across a static subnet (flushed above). */
        if (strcmp(rule->type, MT_RULE_DOMAIN) == 0) {
            if (mt_cache_domain_count(cache)) {
                *err = sync_collect_addresses(cache, rule->rule, now, new4, new6);
            }
            continue;
        }

        /* Only pattern rules need a full list. The loop thread keeps
         * borrowed names stable across matcher blocks. */
        if (!names.items) {
            *err = mt_cache_view_domains(cache, &names);
            if (*err != MT_OK) { break; }
        }
        if (names.n == 0) { continue; }
        if (legacy_namespace) {
            mt_rule_matcher_t *rm = mt_rule_matcher_new(rule->type, rule->rule);
            if (!rm) {
                *err = MT_ERR_NOMEM;
                break;
            }
            for (size_t k = 0; k < names.n && *err == MT_OK; k++) {
                if (mt_rule_matcher_match(rm, names.items[k])) {
                    *err = sync_collect_addresses(cache, names.items[k], now, new4, new6);
                }
            }
            mt_rule_matcher_free(rm);
            continue;
        }
        if (!matcher) {
            matcher = mt_matcher_new();
            if (!matcher) { *err = MT_ERR_NOMEM; break; }
        }
        *err = mt_matcher_add(matcher, rule->type, rule->rule);
        n_indexed++;
    }

    if (*err == MT_OK) {
        *err = sync_flush_matches(&matcher, &names, cache, now, new4, new6);
    }
    mt_matcher_free(matcher);
    mt_cache_release_names(&names);
}

/* The construction indexes have been released. Compact in place, keeping
 * first-insertion order (including implicit versus explicit host CIDRs).
 * The ipset layer borrows both lists for the duration of replace. */
static mt_err_t sync_replace(mt_ruleset_t *rs, new4_list_t *new4,
                             new6_list_t *new6, uint64_t elapsed) {
    size_t n4 = 0, n6 = 0;
    for (size_t i = 0; i < new4->n; i++) {
        mt_ipset_entry4_t entry = new4->items[i];
        if (entry.has_timeout && entry.timeout <= elapsed) { continue; }
        if (entry.has_timeout) { entry.timeout -= (uint32_t)elapsed; }
        new4->items[n4++] = entry;
    }
    for (size_t i = 0; i < new6->n; i++) {
        mt_ipset_entry6_t entry = new6->items[i];
        if (entry.has_timeout && entry.timeout <= elapsed) { continue; }
        if (entry.has_timeout) { entry.timeout -= (uint32_t)elapsed; }
        new6->items[n6++] = entry;
    }
    return mt_ipset_replace(rs->ipset, new4->items, n4, new6->items, n6);
}

mt_err_t mt_ruleset_sync(mt_ruleset_t *rs, mt_cache_t *cache, int64_t now) {
    if (!rs->enabled) { return MT_OK; }
    if (!configured_enabled(rs)) { return MT_OK; }

    new4_list_t new4 = {0};
    new6_list_t new6 = {0};
    mt_err_t err = MT_OK;

    struct timespec begin, finish;
    if (clock_gettime(CLOCK_MONOTONIC, &begin) != 0) { return MT_ERR_IO; }
    sync_build_new_lists(rs, cache, now, &new4, &new6, &err);
    /* The ipset layer builds its own index with normalized host CIDRs.
     * Release the construction indexes before allocating the next pair. */
    mt_lookup_clear(&new4.index);
    mt_lookup_clear(&new6.index);
    if (err == MT_OK && clock_gettime(CLOCK_MONOTONIC, &finish) != 0) { err = MT_ERR_IO; }
    if (err == MT_OK) {
        uint64_t elapsed = finish.tv_sec > begin.tv_sec ? (uint64_t)(finish.tv_sec - begin.tv_sec) : 0;
        err = sync_replace(rs, &new4, &new6, elapsed);
    }

    free(new4.items);
    free(new6.items);
    return err;
}

mt_err_t mt_ruleset_reconfigure_profile(mt_ruleset_t *rs)
{
    if (!rs->group->profile || !*rs->group->profile) { return MT_OK; }
    const mt_profile_t *p = mt_profile_find(rs->deps.config, rs->group->profile);
    if (!p) { return MT_ERR_NOENT; }
    if (!rs->enabled || !rs->ipset_to_link) { return MT_OK; }
    return mt_ipset_to_link_set_interfaces(rs->ipset_to_link,
                                           (const char *const *)p->interfaces, p->n_interfaces);
}

bool mt_ruleset_uses_interface(const mt_ruleset_t *rs, const char *name)
{
    if (!rs || !name) { return false; }
    if (rs->ipset_to_link) { return mt_ipset_to_link_uses_interface(rs->ipset_to_link, name); }
    if (rs->group->profile && *rs->group->profile) {
        return mt_profile_has_interface(mt_profile_find(rs->deps.config, rs->group->profile), name);
    }
    return rs->group->iface && strcmp(rs->group->iface, name) == 0;
}

#ifdef MT_ENTWARE_KN
void mt_ruleset_set_interface_states(mt_ruleset_t *rs, const mt_kn_ifstate_t *state)
{
    if (!rs) { return; }
    rs->deps.interface_states = state;
    mt_ipset_to_link_set_interface_states(rs->ipset_to_link, state);
}
#endif

bool mt_ruleset_same_route(const mt_ruleset_t *rs, const mt_group_t *group) {
    const mt_group_t *old = rs->group;
    return mt_id_equal(old->id, group->id) && old->enable == group->enable &&
           mt_group_routing_order(old) == mt_group_routing_order(group) &&
           strcmp(old->iface ? old->iface : "", group->iface ? group->iface : "") == 0 &&
           strcmp(old->profile ? old->profile : "", group->profile ? group->profile : "") == 0;
}

mt_err_t mt_ruleset_rebind_group(mt_ruleset_t *rs, const mt_group_t *group) {
    if (!mt_ruleset_same_route(rs, group)) { return MT_ERR_INVAL; }
    rs->group = group;
    return MT_OK;
}
