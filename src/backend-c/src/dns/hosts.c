/* Domain/address overrides. Models are validated before publication; the DNS
 * loop sees only privately built exact indexes and compiled manual patterns. */
#include "magitrickle/hosts.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/id_pool.h"
#include "magitrickle/lookup.h"
#include "magitrickle/match.h"

#define HOSTS_MAX_BYTES ((size_t)8 * 1024 * 1024)
#define HOSTS_MAX_ADDRESSES ((size_t)1024)
#define HOSTS_TTL UINT32_C(60)

static bool ascii_space(unsigned char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
           ch == '\v' || ch == '\f';
}

static void trimmed_span(const char *value, const char **start, size_t *length)
{
    const char *begin = value ? value : "";
    while (ascii_space((unsigned char)*begin)) { begin++; }
    size_t n = strlen(begin);
    while (n && ascii_space((unsigned char)begin[n - 1])) { n--; }
    *start = begin;
    *length = n;
}

static bool host_char(unsigned char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-';
}

/* Literal Hosts entries and namespace suffixes use canonical hostnames.
 * Query subjects for patterns must also permit non-hostname DNS labels. */
static mt_err_t canonical_domain(const char *input, char out[254])
{
    const char *text;
    size_t n;
    trimmed_span(input, &text, &n);
    if (n && text[n - 1] == '.') { n--; }
    if (!n || n > 253) { return MT_ERR_INVAL; }
    size_t label = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)text[i];
        if (ch == '.') {
            if (!label || label > 63 || text[i - 1] == '-') { return MT_ERR_INVAL; }
            label = 0;
        } else {
            if (!host_char(ch) || (!label && ch == '-') || ++label > 63) {
                return MT_ERR_INVAL;
            }
        }
        out[i] = ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : (char)ch;
    }
    if (!label || text[n - 1] == '-') { return MT_ERR_INVAL; }
    out[n] = '\0';
    return MT_OK;
}

mt_err_t mt_hosts_normalize_domain(char **domain)
{
    if (!domain || !*domain) { return MT_ERR_INVAL; }
    char canonical[254];
    mt_err_t err = canonical_domain(*domain, canonical);
    if (err != MT_OK) { return err; }
    char *copy = strdup(canonical);
    if (!copy) { return MT_ERR_NOMEM; }
    free(*domain);
    *domain = copy;
    return MT_OK;
}

static mt_err_t normalize_rule(const char *type, char **rule, bool validate_regex)
{
    if (!rule || !*rule) { return MT_ERR_INVAL; }
    if (!type) { type = MT_RULE_DOMAIN; }
    if (!strcmp(type, MT_RULE_DOMAIN) || !strcmp(type, MT_RULE_NAMESPACE)) {
        if (strlen(*rule) > 255) { return MT_ERR_INVAL; }
        return mt_hosts_normalize_domain(rule);
    }
    bool wildcard = !strcmp(type, MT_RULE_WILDCARD);
    if (!wildcard && strcmp(type, MT_RULE_REGEX)) { return MT_ERR_INVAL; }
    if (strlen(*rule) > MT_HOSTS_MAX_PATTERN_BYTES) { return MT_ERR_INVAL; }
    const char *text;
    size_t length;
    trimmed_span(*rule, &text, &length);
    if (!length) { return MT_ERR_INVAL; }
    /* Same accepted user syntax as the existing routing wildcard editor.
     * Matching itself stays in the shared matcher (no second glob engine). */
    if (wildcard) {
        if (text[0] == '.' || text[length - 1] == '.') { return MT_ERR_INVAL; }
        for (size_t i = 0; i < length; i++) {
            unsigned char ch = (unsigned char)text[i];
            if (!host_char(ch) && ch != '.' && ch != '*' && ch != '?') { return MT_ERR_INVAL; }
            if (i && (ch == '.' || ch == '*') && text[i - 1] == (char)ch) { return MT_ERR_INVAL; }
        }
    }
    char *copy = strndup(text, length);
    if (!copy) { return MT_ERR_NOMEM; }
    if (wildcard) {
        for (size_t i = 0; i < length; i++) {
            if (copy[i] >= 'A' && copy[i] <= 'Z') { copy[i] = (char)(copy[i] - 'A' + 'a'); }
        }
    } else if (validate_regex) {
        mt_rule_matcher_t *matcher = mt_rule_matcher_new(type, copy);
        mt_err_t err = !matcher ? MT_ERR_NOMEM : mt_rule_matcher_ok(matcher) ? MT_OK : MT_ERR_INVAL;
        mt_rule_matcher_free(matcher);
        if (err != MT_OK) { free(copy); return err; }
    }
    free(*rule);
    *rule = copy;
    return MT_OK;
}

mt_err_t mt_hosts_normalize_rule(const char *type, char **rule)
{
    return normalize_rule(type, rule, true);
}

static mt_err_t canonical_address(const char *input, int family, bool allow_empty,
                                   char out[INET6_ADDRSTRLEN])
{
    if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6) {
        return MT_ERR_INVAL;
    }
    const char *text;
    size_t n;
    trimmed_span(input, &text, &n);
    if (!n) {
        if (!allow_empty) { return MT_ERR_INVAL; }
        out[0] = '\0';
        return MT_OK;
    }
    if (n >= INET6_ADDRSTRLEN) { return MT_ERR_INVAL; }
    char literal[INET6_ADDRSTRLEN];
    memcpy(literal, text, n);
    literal[n] = '\0';
    uint8_t bytes[16];
    int selected = family;
    if (family == AF_UNSPEC) {
        if (inet_pton(AF_INET, literal, bytes) == 1) { selected = AF_INET; }
        else if (inet_pton(AF_INET6, literal, bytes) == 1) { selected = AF_INET6; }
        else { return MT_ERR_INVAL; }
    } else if (inet_pton(family, literal, bytes) != 1) { return MT_ERR_INVAL; }
    return inet_ntop(selected, bytes, out, INET6_ADDRSTRLEN) ? MT_OK : MT_ERR_INVAL;
}

mt_err_t mt_hosts_normalize_address(char **address, int family, bool allow_empty)
{
    if (!address) { return MT_ERR_INVAL; }
    char canonical[INET6_ADDRSTRLEN];
    mt_err_t err = canonical_address(*address, family, allow_empty, canonical);
    if (err != MT_OK) { return err; }
    char *copy = strdup(canonical);
    if (!copy) { return MT_ERR_NOMEM; }
    free(*address);
    *address = copy;
    return MT_OK;
}

static char *next_word(char **cursor)
{
    char *begin = *cursor;
    while (*begin && ascii_space((unsigned char)*begin)) { begin++; }
    if (!*begin) { *cursor = begin; return NULL; }
    char *end = begin;
    while (*end && !ascii_space((unsigned char)*end)) { end++; }
    if (*end) { *end++ = '\0'; }
    *cursor = end;
    return begin;
}

typedef struct parse_state {
    mt_hosts_record_t **records;
    size_t count, capacity;
    mt_lookup_t seen, ids;
    mt_id_pool_t pool;
} parse_state_t;

static mt_err_t append_record(parse_state_t *state, const char *domain, const char *address)
{
    char key[254 + INET6_ADDRSTRLEN + 1];
    size_t dn = strlen(domain), an = strlen(address);
    memcpy(key, domain, dn);
    key[dn] = '|';
    memcpy(key + dn + 1, address, an);
    if (mt_lookup_get(&state->seen, key, dn + 1 + an, NULL)) { return MT_OK; }
    if (state->count >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    mt_hosts_record_t *record = calloc(1, sizeof(*record));
    if (!record) { return MT_ERR_NOMEM; }
    record->rule = strdup(domain);
    record->address = strdup(address);
    record->enable = true;
    mt_err_t err = record->rule && record->address ? MT_OK : MT_ERR_NOMEM;
    if (err == MT_OK) { err = mt_id_pool_unique(&state->ids, &state->pool, &record->id); }
    if (err == MT_OK && state->count == state->capacity) {
        size_t next = state->capacity ? state->capacity * 2 : 32;
        mt_hosts_record_t **grown = realloc(state->records, next * sizeof(*grown));
        if (!grown) { err = MT_ERR_NOMEM; }
        else { state->records = grown; state->capacity = next; }
    }
    if (err == MT_OK) {
        err = mt_lookup_put(&state->seen, key, dn + 1 + an, state->count, NULL);
    }
    if (err != MT_OK) { mt_hosts_record_free(record); return err; }
    state->records[state->count++] = record;
    return MT_OK;
}

mt_err_t mt_hosts_parse(const char *text, mt_hosts_record_t ***records,
                       size_t *count, const atomic_bool *cancel)
{
    if (!records || !count) { return MT_ERR_INVAL; }
    *records = NULL;
    *count = 0;
    if (!text) { return MT_ERR_INVAL; }
    size_t length = strnlen(text, HOSTS_MAX_BYTES + 1);
    if (length > HOSTS_MAX_BYTES) { return MT_ERR_LIMIT; }
    if (cancel && atomic_load(cancel)) { return MT_ERR_CANCELED; }
    if (length >= 3 && memcmp(text, "\xef\xbb\xbf", 3) == 0) { text += 3; }
    char *copy = strdup(text);
    if (!copy) { return MT_ERR_NOMEM; }
    parse_state_t state = {0};
    mt_err_t err = MT_OK;
    for (char *line = copy; line && *line && err == MT_OK;) {
        if (cancel && atomic_load(cancel)) { err = MT_ERR_CANCELED; break; }
        char *end = strpbrk(line, "\r\n"), *next = NULL;
        if (end) {
            next = end + 1;
            if (*end == '\r' && *next == '\n') { next++; }
            *end = '\0';
        }
        if (strlen(line) > MT_HOSTS_MAX_LINE_BYTES) { err = MT_ERR_LIMIT; break; }
        char *comment = strchr(line, '#');
        if (comment) { *comment = '\0'; }
        char *cursor = line, *ip = next_word(&cursor);
        if (ip) {
            char address[INET6_ADDRSTRLEN];
            err = canonical_address(ip, AF_UNSPEC, false, address);
            char *name = next_word(&cursor);
            if (!name && err == MT_OK) { err = MT_ERR_INVAL; }
            while (name && err == MT_OK) {
                char domain[254];
                err = canonical_domain(name, domain);
                if (err == MT_OK) { err = append_record(&state, domain, address); }
                name = next_word(&cursor);
            }
        }
        line = next;
    }
    if (err == MT_OK && cancel && atomic_load(cancel)) { err = MT_ERR_CANCELED; }
    free(copy);
    mt_lookup_clear(&state.seen);
    mt_lookup_clear(&state.ids);
    if (err != MT_OK) { mt_hosts_records_free(state.records, state.count); return err; }
    *records = state.records;
    *count = state.count;
    return MT_OK;
}

typedef struct hosts_address {
    uint8_t bytes[16];
    uint8_t length;
} hosts_address_t;

typedef struct hosts_domain {
    hosts_address_t *addresses;
    size_t count, capacity;
    size_t source;
    uint16_t priority;
    bool manual;
} hosts_domain_t;

typedef struct hosts_pattern {
    mt_rule_matcher_t *matcher;
    bool raw_subject;
} hosts_pattern_t;

typedef struct hosts_pattern_set {
    /* Each address owns its matching rules. Namespaces retain the routing matcher's suffix index. Wildcards and
     * regexes retain their actual checked, compiled single-rule objects. */
    mt_matcher_t *namespaces;
    hosts_pattern_t *patterns;
    size_t count, capacity;
} hosts_pattern_set_t;

typedef struct hosts_pattern_group {
    hosts_pattern_set_t *sets; /* Same indexes as result.addresses. */
    size_t sets_capacity;
    mt_lookup_t by_address;
    hosts_domain_t result;
} hosts_pattern_group_t;

struct mt_hosts_snapshot {
    mt_lookup_t names;
    hosts_domain_t *domains;
    size_t count, capacity, addresses;
    hosts_pattern_group_t *groups;
    size_t n_groups, group_capacity;
};

void mt_hosts_snapshot_free(mt_hosts_snapshot_t *snapshot)
{
    if (!snapshot) { return; }
    for (size_t i = 0; i < snapshot->count; i++) { free(snapshot->domains[i].addresses); }
    free(snapshot->domains);
    for (size_t i = 0; i < snapshot->n_groups; i++) {
        hosts_pattern_group_t *group = &snapshot->groups[i];
        for (size_t j = 0; j < group->result.count; j++) {
            hosts_pattern_set_t *set = &group->sets[j];
            mt_matcher_free(set->namespaces);
            for (size_t k = 0; k < set->count; k++) { mt_rule_matcher_free(set->patterns[k].matcher); }
            free(set->patterns);
        }
        free(group->sets);
        mt_lookup_clear(&group->by_address);
        free(group->result.addresses);
    }
    free(snapshot->groups);
    mt_lookup_clear(&snapshot->names);
    free(snapshot);
}

static mt_err_t select_domain(mt_hosts_snapshot_t *snapshot, const char *name,
                              bool manual, size_t source, uint16_t priority,
                              hosts_domain_t **selected)
{
    *selected = NULL;
    char domain[254];
    mt_err_t err = canonical_domain(name, domain);
    if (err != MT_OK) { return err; }
    size_t index;
    if (mt_lookup_get(&snapshot->names, domain, strlen(domain), &index)) {
        if (!snapshot->domains || index >= snapshot->count) { return MT_ERR_STATE; }
        hosts_domain_t *entry = &snapshot->domains[index];
        if (entry->manual && !manual) { return MT_OK; }
        bool same = entry->manual == manual && entry->source == source;
        bool replace = (manual && !entry->manual) ||
            (entry->manual == manual && priority > entry->priority);
        if (!same && !replace) { return MT_OK; }
        if (replace) {
            snapshot->addresses -= entry->count;
            entry->count = 0;
            entry->manual = manual;
            entry->source = source;
            entry->priority = priority;
        }
        *selected = entry;
        return MT_OK;
    }
    if (snapshot->count >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    if (snapshot->count == snapshot->capacity) {
        size_t next = snapshot->capacity ? snapshot->capacity * 2 : 32;
        hosts_domain_t *grown = realloc(snapshot->domains, next * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        snapshot->domains = grown;
        snapshot->capacity = next;
    }
    index = snapshot->count;
    err = mt_lookup_put(&snapshot->names, domain, strlen(domain), index, NULL);
    if (err != MT_OK) { return err; }
    snapshot->domains[index] = (hosts_domain_t){
        .manual = manual, .source = source, .priority = priority,
    };
    snapshot->count++;
    *selected = &snapshot->domains[index];
    return MT_OK;
}

static mt_err_t add_address(mt_hosts_snapshot_t *snapshot, hosts_domain_t *entry,
                            const char *literal, int family)
{
    if (!literal || !literal[0]) { return MT_ERR_INVAL; }
    char canonical[INET6_ADDRSTRLEN];
    mt_err_t err = canonical_address(literal, family, false, canonical);
    if (err != MT_OK) { return err; }
    hosts_address_t address = {0};
    if (inet_pton(AF_INET, canonical, address.bytes) == 1) { address.length = 4; }
    else if (inet_pton(AF_INET6, canonical, address.bytes) == 1) { address.length = 16; }
    else { return MT_ERR_INVAL; }
    for (size_t i = 0; i < entry->count; i++) {
        if (entry->addresses[i].length == address.length &&
            memcmp(entry->addresses[i].bytes, address.bytes, address.length) == 0) {
            return MT_OK;
        }
    }
    if (entry->count >= HOSTS_MAX_ADDRESSES || snapshot->addresses >= MT_HOSTS_MAX_RECORDS) {
        return MT_ERR_LIMIT;
    }
    if (entry->count == entry->capacity) {
        size_t next = entry->capacity ? entry->capacity * 2 : 2;
        hosts_address_t *grown = realloc(entry->addresses, next * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        entry->addresses = grown;
        entry->capacity = next;
    }
    entry->addresses[entry->count++] = address;
    snapshot->addresses++;
    return MT_OK;
}

static mt_err_t add_pattern_group(mt_hosts_snapshot_t *snapshot,
                                  const mt_hosts_group_t *source, size_t index,
                                  hosts_pattern_group_t **out)
{
    if (snapshot->n_groups >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    if (snapshot->n_groups == snapshot->group_capacity) {
        size_t next = snapshot->group_capacity ? snapshot->group_capacity * 2 : 8;
        hosts_pattern_group_t *grown = realloc(snapshot->groups, next * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        snapshot->groups = grown;
        snapshot->group_capacity = next;
    }
    hosts_pattern_group_t *group = &snapshot->groups[snapshot->n_groups++];
    *group = (hosts_pattern_group_t){.result = {
        .manual = true, .source = index, .priority = source->priority,
    }};
    *out = group;
    return MT_OK;
}

static mt_err_t add_pattern(hosts_pattern_set_t *group, const char *type,
                            const char *pattern)
{
    if (!pattern) { return MT_ERR_INVAL; }
    char *normalized = strdup(pattern);
    if (!normalized) { return MT_ERR_NOMEM; }
    /* Compile regex only once here and retain the same checked object. The
     * permissive routing aggregate add API intentionally accepts bad regex,
     * so using it here could publish a silently inactive override on failure. */
    mt_err_t err = normalize_rule(type, &normalized, false);
    if (err == MT_OK && !strcmp(type, MT_RULE_NAMESPACE)) {
        if (!group->namespaces) { group->namespaces = mt_matcher_new(); }
        err = group->namespaces ? mt_matcher_add(group->namespaces, type, normalized) : MT_ERR_NOMEM;
    } else if (err == MT_OK) {
        mt_rule_matcher_t *matcher = mt_rule_matcher_new(type, normalized);
        if (!matcher) { err = MT_ERR_NOMEM; }
        else if (!mt_rule_matcher_ok(matcher)) { err = MT_ERR_INVAL; }
        if (err == MT_OK && group->count == group->capacity) {
            size_t next = group->capacity ? group->capacity * 2 : 8;
            hosts_pattern_t *grown = realloc(group->patterns, next * sizeof(*grown));
            if (!grown) { err = MT_ERR_NOMEM; }
            else { group->patterns = grown; group->capacity = next; }
        }
        if (err == MT_OK) {
            group->patterns[group->count++] = (hosts_pattern_t){
                .matcher = matcher, .raw_subject = !strcmp(type, MT_RULE_REGEX),
            };
        } else { mt_rule_matcher_free(matcher); }
    }
    free(normalized);
    return err;
}

/* A distinct IP appears once even when several of its patterns match. This
 * keeps the shared namespace index and compiled wildcard/regex matchers while
 * associating every matcher with the address actually configured on its row. */
static mt_err_t add_pattern_address(mt_hosts_snapshot_t *snapshot,
                                    hosts_pattern_group_t *group,
                                    const mt_hosts_rule_t *rule)
{
    char canonical[INET6_ADDRSTRLEN];
    mt_err_t err = canonical_address(rule->address, AF_UNSPEC, false, canonical);
    if (err != MT_OK) { return err; }
    hosts_address_t address = {0};
    if (inet_pton(AF_INET, canonical, address.bytes) == 1) { address.length = 4; }
    else if (inet_pton(AF_INET6, canonical, address.bytes) == 1) { address.length = 16; }
    else { return MT_ERR_INVAL; }
    size_t index;
    if (!mt_lookup_get(&group->by_address, address.bytes, address.length, &index)) {
        index = group->result.count;
        if (index == group->sets_capacity) {
            size_t next = group->sets_capacity ? group->sets_capacity * 2 : 8;
            hosts_pattern_set_t *grown = realloc(group->sets, next * sizeof(*grown));
            if (!grown) { return MT_ERR_NOMEM; }
            memset(grown + group->sets_capacity, 0, (next - group->sets_capacity) * sizeof(*grown));
            group->sets = grown;
            group->sets_capacity = next;
        }
        err = add_address(snapshot, &group->result, canonical, AF_UNSPEC);
        if (err == MT_OK) {
            err = mt_lookup_put(&group->by_address, address.bytes, address.length, index, NULL);
        }
        if (err != MT_OK) { return err; }
    }
    /* The lookup stores indexes into two parallel arrays. Validate that
     * association before forming a pointer, including the existing-IP path. */
    if (!group->sets || index >= group->sets_capacity || index >= group->result.count) {
        return MT_ERR_STATE;
    }
    return add_pattern(&group->sets[index], rule->type, rule->rule);
}

/* Since arbitrary regular expressions can overlap, use a safe upper bound:
 * each exact name plus every distinct pattern IP in its group must fit the
 * 1024-address answer limit. Unrelated exact names are not combined. Checking
 * before publication avoids a silently truncated or failing DNS answer later. */
static mt_err_t check_pattern_union(const hosts_pattern_group_t *group,
                                    const hosts_domain_t *exact)
{
    size_t total = group->result.count;
    if (total + exact->count <= HOSTS_MAX_ADDRESSES) { return MT_OK; }
    for (size_t i = 0; i < exact->count; i++) {
        const hosts_address_t *address = &exact->addresses[i];
        if (!mt_lookup_get(&group->by_address, address->bytes, address->length, NULL) &&
            ++total > HOSTS_MAX_ADDRESSES) { return MT_ERR_LIMIT; }
    }
    return MT_OK;
}

static int pattern_group_order(const void *left, const void *right)
{
    const hosts_domain_t *a = &((const hosts_pattern_group_t *)left)->result;
    const hosts_domain_t *b = &((const hosts_pattern_group_t *)right)->result;
    if (a->priority != b->priority) { return a->priority > b->priority ? -1 : 1; }
    return a->source < b->source ? -1 : a->source > b->source ? 1 : 0;
}

mt_err_t mt_hosts_snapshot_build(const mt_hosts_config_t *config,
                                mt_hosts_snapshot_t **out)
{
    if (!out || !config) { return MT_ERR_INVAL; }
    *out = NULL;
    if ((config->n_groups && !config->groups) || (config->n_subscriptions && !config->subscriptions)) {
        return MT_ERR_INVAL;
    }
    if (config->n_groups > MT_HOSTS_MAX_RECORDS || config->n_subscriptions > MT_HOSTS_MAX_RECORDS) {
        return MT_ERR_LIMIT;
    }
    mt_hosts_snapshot_t *snapshot = calloc(1, sizeof(*snapshot));
    if (!snapshot) { return MT_ERR_NOMEM; }
    size_t *patterns_by_source = config->n_groups ? calloc(config->n_groups, sizeof(*patterns_by_source)) : NULL;
    if (config->n_groups && !patterns_by_source) { mt_hosts_snapshot_free(snapshot); return MT_ERR_NOMEM; }
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < config->n_groups && err == MT_OK; i++) {
        const mt_hosts_group_t *group = config->groups[i];
        if (!group || !group->enable) { continue; }
        if ((group->n_rules && !group->rules) || group->n_rules > MT_HOSTS_MAX_RECORDS) {
            err = MT_ERR_INVAL; break;
        }
        hosts_pattern_group_t *patterns = NULL;
        for (size_t j = 0; j < group->n_rules && err == MT_OK; j++) {
            const mt_hosts_rule_t *rule = group->rules[j];
            if (!rule || !rule->enable) { continue; }
            const char *type = rule->type ? rule->type : MT_RULE_DOMAIN;
            if (strcmp(type, MT_RULE_DOMAIN)) {
                if (!patterns) {
                    err = add_pattern_group(snapshot, group, i, &patterns);
                    if (err == MT_OK) { patterns_by_source[i] = snapshot->n_groups; }
                }
                if (err == MT_OK) { err = add_pattern_address(snapshot, patterns, rule); }
                continue;
            }
            hosts_domain_t *entry = NULL;
            err = select_domain(snapshot, rule->rule, true, i, group->priority, &entry);
            if (err == MT_OK && entry) {
                err = add_address(snapshot, entry, rule->address, AF_UNSPEC);
            }
        }
    }
    for (size_t i = 0; i < snapshot->count && err == MT_OK; i++) {
        const hosts_domain_t *entry = &snapshot->domains[i];
        size_t pattern = patterns_by_source[entry->source];
        if (pattern) { err = check_pattern_union(&snapshot->groups[pattern - 1], entry); }
    }
    free(patterns_by_source);
    for (size_t i = 0; i < config->n_subscriptions && err == MT_OK; i++) {
        const mt_hosts_subscription_t *sub = config->subscriptions[i];
        if (!sub || !sub->enable) { continue; }
        if ((sub->n_rules && !sub->rules) || sub->n_rules > MT_HOSTS_MAX_RECORDS) {
            err = MT_ERR_INVAL; break;
        }
        for (size_t j = 0; j < sub->n_rules && err == MT_OK; j++) {
            const mt_hosts_record_t *record = sub->rules[j];
            if (!record || !record->enable) { continue; }
            hosts_domain_t *entry = NULL;
            err = select_domain(snapshot, record->rule, false, i, sub->priority, &entry);
            if (err == MT_OK && entry) { err = add_address(snapshot, entry, record->address, AF_UNSPEC); }
        }
    }
    if (err != MT_OK) { mt_hosts_snapshot_free(snapshot); return err; }
    if (snapshot->n_groups > 1) {
        qsort(snapshot->groups, snapshot->n_groups, sizeof(*snapshot->groups), pattern_group_order);
    }
    *out = snapshot;
    return MT_OK;
}

bool mt_hosts_config_active(const mt_hosts_config_t *config)
{
    if (!config) { return false; }
    for (size_t i = 0; i < config->n_groups; i++) {
        if (config->groups[i] && config->groups[i]->enable) { return true; }
    }
    for (size_t i = 0; i < config->n_subscriptions; i++) {
        if (config->subscriptions[i] && config->subscriptions[i]->enable) { return true; }
    }
    return false;
}

/* Bounded on-stack set: merging exact and pattern addresses is linear in the
 * number of hits, with no DNS-path heap work before constructing the reply. */
typedef struct answer_addresses {
    hosts_address_t values[HOSTS_MAX_ADDRESSES];
    uint16_t slots[HOSTS_MAX_ADDRESSES * 2]; /* value index + 1, zero means empty */
    size_t count;
} answer_addresses_t;

static mt_err_t answer_address_add(answer_addresses_t *set, const hosts_address_t *address)
{
    uint32_t hash = UINT32_C(2166136261);
    for (size_t i = 0; i < address->length; i++) {
        hash = (hash ^ address->bytes[i]) * UINT32_C(16777619);
    }
    size_t slot = hash % (HOSTS_MAX_ADDRESSES * 2);
    while (set->slots[slot]) {
        const hosts_address_t *existing = &set->values[set->slots[slot] - 1];
        if (existing->length == address->length &&
            !memcmp(existing->bytes, address->bytes, address->length)) { return MT_OK; }
        slot = (slot + 1) % (HOSTS_MAX_ADDRESSES * 2);
    }
    if (set->count >= HOSTS_MAX_ADDRESSES) { return MT_ERR_LIMIT; }
    set->values[set->count++] = *address;
    set->slots[slot] = (uint16_t)set->count;
    return MT_OK;
}

static bool pattern_set_matches(const hosts_pattern_set_t *set,
                                 const char *presented, const char *folded)
{
    if (set->namespaces && mt_matcher_match(set->namespaces, folded)) { return true; }
    for (size_t i = 0; i < set->count; i++) {
        const hosts_pattern_t *pattern = &set->patterns[i];
        if (mt_rule_matcher_match(pattern->matcher, pattern->raw_subject ? presented : folded)) {
            return true;
        }
    }
    return false;
}

mt_err_t mt_hosts_answer(const mt_hosts_snapshot_t *snapshot,
                        const mt_dns_msg_t *request, mt_dns_msg_t **reply)
{
    if (!reply || !request) { return MT_ERR_INVAL; }
    *reply = NULL;
    /* Only ordinary, single-question IN queries are local overrides. */
    if (!snapshot || (!snapshot->count && !snapshot->n_groups) ||
        request->n_questions != 1 || !request->questions ||
        (request->flags & UINT16_C(0xf800)) != 0) { return MT_ERR_NOENT; }
    const mt_dns_question_t *question = &request->questions[0];
    if (question->qclass != 1 || (question->qtype != MT_DNS_TYPE_A &&
        question->qtype != MT_DNS_TYPE_AAAA)) { return MT_ERR_NOENT; }
    char presented[4 * MT_DNS_MAX_NAME + 2], folded[sizeof(presented)];
    if (mt_dns_name_to_string(question->name, question->name_len, presented,
                             sizeof(presented)) != MT_OK) { return MT_ERR_NOENT; }
    /* Use the same presentation subject as routing, without the terminal DNS
     * root dot. Do not reject underscore/escaped labels before pattern lookup.
     * Hosts names/globs are case folded; regex keeps original case, including
     * support for PCRE inline flags such as (?-i). No query-time allocations. */
    size_t length = strlen(presented);
    if (length && presented[length - 1] == '.') { presented[--length] = '\0'; }
    for (size_t i = 0; i <= length; i++) {
        unsigned char ch = (unsigned char)presented[i];
        folded[i] = ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : (char)ch;
    }
    const hosts_domain_t *entry = NULL;
    size_t index;
    if (mt_lookup_get(&snapshot->names, folded, length, &index)) {
        if (!snapshot->domains || index >= snapshot->count) { return MT_ERR_STATE; }
        entry = &snapshot->domains[index];
    }
    answer_addresses_t matched;
    matched.count = 0;
    /* Exact-only configurations need no scratch-set initialization. Values
     * are written on insertion; only the hash slots need clearing. */
    if (snapshot->n_groups) { memset(matched.slots, 0, sizeof(matched.slots)); }
    hosts_domain_t combined = {0};
    for (size_t i = 0; i < snapshot->n_groups; i++) {
        const hosts_pattern_group_t *group = &snapshot->groups[i];
        const hosts_domain_t *candidate = &group->result;
        /* Equal source must still be visited: its patterns add addresses to
         * the same group's exact hit. Lower-ranked groups cannot contribute. */
        if (entry && entry->manual && (candidate->priority < entry->priority ||
            (candidate->priority == entry->priority && candidate->source > entry->source))) { break; }
        bool same = entry && entry->manual && candidate->source == entry->source;
        if (same) {
            for (size_t j = 0; j < entry->count; j++) {
                mt_err_t err = answer_address_add(&matched, &entry->addresses[j]);
                if (err != MT_OK) { return err; }
            }
        }
        bool matches = same;
        for (size_t j = 0; j < candidate->count; j++) {
            if (!pattern_set_matches(&group->sets[j], presented, folded)) { continue; }
            matches = true;
            mt_err_t err = answer_address_add(&matched, &candidate->addresses[j]);
            if (err != MT_OK) { return err; }
        }
        if (matches) {
            combined = *candidate;
            combined.addresses = matched.values;
            combined.count = matched.count;
            entry = &combined;
            break;
        }
    }
    if (!entry) { return MT_ERR_NOENT; }
    size_t count = 0;
    uint8_t wanted = question->qtype == MT_DNS_TYPE_A ? 4 : 16;
    for (size_t i = 0; i < entry->count; i++) {
        if (entry->addresses[i].length == wanted) { count++; }
    }
    mt_dns_msg_t *answer = calloc(1, sizeof(*answer));
    if (!answer) { return MT_ERR_NOMEM; }
    answer->id = request->id;
    /* Preserve RD/CD only. Locally configured data is never DNSSEC-validated. */
    answer->flags = MT_DNS_FLAG_QR | MT_DNS_FLAG_RA | (request->flags & UINT16_C(0x0110));
    answer->questions = malloc(sizeof(*answer->questions));
    if (!answer->questions) { mt_dns_msg_free(answer); return MT_ERR_NOMEM; }
    answer->questions[0] = *question;
    answer->n_questions = 1;
    if (count) {
        answer->answers = calloc(count, sizeof(*answer->answers));
        if (!answer->answers) { mt_dns_msg_free(answer); return MT_ERR_NOMEM; }
    }
    for (size_t i = 0; i < entry->count; i++) {
        const hosts_address_t *address = &entry->addresses[i];
        if (address->length != wanted) { continue; }
        mt_dns_rr_t *rr = &answer->answers[answer->n_answers++];
        memcpy(rr->name, question->name, question->name_len);
        rr->name_len = question->name_len;
        rr->rtype = question->qtype;
        rr->rclass = 1;
        rr->ttl = HOSTS_TTL;
        rr->rdata_len = wanted;
        rr->rdata = malloc(wanted);
        if (!rr->rdata) { mt_dns_msg_free(answer); return MT_ERR_NOMEM; }
        memcpy(rr->rdata, address->bytes, wanted);
    }
    /* A minimal OPT echoes supported EDNS version 0 without copied cookies,
     * padding, DNSSEC proof claims, or arbitrary request-side option data. */
    for (size_t i = 0; i < request->n_additional; i++) {
        const mt_dns_rr_t *opt = &request->additional[i];
        if (opt->rtype != MT_DNS_TYPE_OPT || (opt->ttl & UINT32_C(0x00ff0000))) { continue; }
        answer->additional = calloc(1, sizeof(*answer->additional));
        if (!answer->additional) { mt_dns_msg_free(answer); return MT_ERR_NOMEM; }
        answer->n_additional = 1;
        answer->additional[0].name_len = 1;
        answer->additional[0].rtype = MT_DNS_TYPE_OPT;
        answer->additional[0].rclass = opt->rclass < 512 ? 512 : opt->rclass;
        break;
    }
    *reply = answer;
    return MT_OK;
}
