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

typedef enum hosts_match_kind {
    HOSTS_MATCH_PATTERN,
    HOSTS_MATCH_NAMESPACE,
    HOSTS_MATCH_DOMAIN,
} hosts_match_kind_t;

typedef struct hosts_domain {
    hosts_address_t *addresses;
    size_t count, capacity;
    size_t source, specificity;
    uint16_t priority;
    hosts_match_kind_t kind;
    bool manual;
} hosts_domain_t;

typedef struct hosts_pattern {
    mt_rule_matcher_t *matcher;
    hosts_domain_t result;
    bool raw_subject;
} hosts_pattern_t;

typedef struct hosts_pattern_group {
    mt_lookup_t names; /* type + canonical pattern -> entry index */
    hosts_pattern_t *patterns;
    size_t count, capacity, source;
    uint16_t priority;
} hosts_pattern_group_t;

struct mt_hosts_snapshot {
    mt_lookup_t names, namespaces;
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
        for (size_t j = 0; j < group->count; j++) {
            mt_rule_matcher_free(group->patterns[j].matcher);
            free(group->patterns[j].result.addresses);
        }
        free(group->patterns);
        mt_lookup_clear(&group->names);
    }
    free(snapshot->groups);
    mt_lookup_clear(&snapshot->names);
    mt_lookup_clear(&snapshot->namespaces);
    free(snapshot);
}

static mt_err_t select_domain(mt_hosts_snapshot_t *snapshot, const char *name,
                              bool is_namespace, bool manual, size_t source,
                              uint16_t priority, hosts_domain_t **selected)
{
    *selected = NULL;
    if (is_namespace && (!name || strlen(name) > 255)) { return MT_ERR_INVAL; }
    char domain[254];
    mt_err_t err = canonical_domain(name, domain);
    if (err != MT_OK) { return err; }
    mt_lookup_t *names = is_namespace ? &snapshot->namespaces : &snapshot->names;
    size_t index;
    if (mt_lookup_get(names, domain, strlen(domain), &index)) {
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
    err = mt_lookup_put(names, domain, strlen(domain), index, NULL);
    if (err != MT_OK) { return err; }
    snapshot->domains[index] = (hosts_domain_t){
        .manual = manual, .source = source, .priority = priority,
        .kind = is_namespace ? HOSTS_MATCH_NAMESPACE : HOSTS_MATCH_DOMAIN,
        .specificity = is_namespace ? strlen(domain) : 0,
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
    *group = (hosts_pattern_group_t){.source = index, .priority = source->priority};
    *out = group;
    return MT_OK;
}

/* Rows with the same type and canonical pattern share one compiled matcher and
 * one address set. Entries retain first-occurrence order for incomparable
 * wildcard/regex matches; later rows add IPs without changing that order. */
static mt_err_t add_pattern(mt_hosts_snapshot_t *snapshot,
                            hosts_pattern_group_t *group,
                            const mt_hosts_rule_t *rule)
{
    if (!rule->rule || !rule->type ||
        (strcmp(rule->type, MT_RULE_WILDCARD) && strcmp(rule->type, MT_RULE_REGEX))) {
        return MT_ERR_INVAL;
    }
    char *normalized = strdup(rule->rule);
    if (!normalized) { return MT_ERR_NOMEM; }
    const char *type = rule->type;
    mt_err_t err = normalize_rule(type, &normalized, false);
    if (err != MT_OK) { free(normalized); return err; }
    char key[MT_HOSTS_MAX_PATTERN_BYTES + sizeof(MT_RULE_WILDCARD)];
    size_t type_len = strlen(type) + 1, pattern_len = strlen(normalized);
    memcpy(key, type, type_len); memcpy(key + type_len, normalized, pattern_len);
    size_t index;
    if (!mt_lookup_get(&group->names, key, type_len + pattern_len, &index)) {
        mt_rule_matcher_t *matcher = mt_rule_matcher_new(type, normalized);
        if (!matcher) { err = MT_ERR_NOMEM; }
        else if (!mt_rule_matcher_ok(matcher)) { err = MT_ERR_INVAL; }
        if (err == MT_OK && group->count >= MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; }
        if (err == MT_OK && group->count == group->capacity) {
            size_t next = group->capacity ? group->capacity * 2 : 8;
            hosts_pattern_t *grown = realloc(group->patterns, next * sizeof(*grown));
            if (!grown) { err = MT_ERR_NOMEM; }
            else { group->patterns = grown; group->capacity = next; }
        }
        index = group->count;
        if (err == MT_OK) {
            err = mt_lookup_put(&group->names, key, type_len + pattern_len, index, NULL);
        }
        if (err == MT_OK) {
            group->patterns[group->count++] = (hosts_pattern_t){
                .matcher = matcher, .raw_subject = !strcmp(type, MT_RULE_REGEX),
                .result = {.manual = true, .source = group->source,
                           .priority = group->priority, .kind = HOSTS_MATCH_PATTERN},
            };
        } else { mt_rule_matcher_free(matcher); }
    }
    free(normalized);
    if (err != MT_OK) { return err; }
    /* The opaque lookup supplies an array index, so verify the association
     * before pointer arithmetic on both new and existing-pattern paths. */
    if (!group->patterns || index >= group->count || index >= group->capacity) {
        return MT_ERR_STATE;
    }
    return add_address(snapshot, &group->patterns[index].result, rule->address, AF_UNSPEC);
}

static int pattern_group_order(const void *left, const void *right)
{
    const hosts_pattern_group_t *a = left, *b = right;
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
            bool is_namespace = !strcmp(type, MT_RULE_NAMESPACE);
            if (strcmp(type, MT_RULE_DOMAIN) && !is_namespace) {
                if (!patterns) { err = add_pattern_group(snapshot, group, i, &patterns); }
                if (err == MT_OK) { err = add_pattern(snapshot, patterns, rule); }
                continue;
            }
            hosts_domain_t *entry = NULL;
            err = select_domain(snapshot, rule->rule, is_namespace, true, i, group->priority, &entry);
            if (err == MT_OK && entry) {
                err = add_address(snapshot, entry, rule->address, AF_UNSPEC);
            }
        }
    }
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
            err = select_domain(snapshot, record->rule, false, false, i, sub->priority, &entry);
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

/* Numeric priority remains explicit. Within a priority, exact names outrank
 * namespaces; the longest matching namespace is the most specific suffix.
 * Equal matches keep source order. Wildcard/regex specificity is not guessed. */
static bool better_match(const hosts_domain_t *candidate, const hosts_domain_t *current)
{
    if (!current) { return true; }
    if (candidate->manual != current->manual) { return candidate->manual; }
    if (candidate->priority != current->priority) { return candidate->priority > current->priority; }
    if (candidate->kind != current->kind) { return candidate->kind > current->kind; }
    if (candidate->specificity != current->specificity) { return candidate->specificity > current->specificity; }
    return candidate->source < current->source;
}

static const char *next_namespace_suffix(const char *name)
{
    for (const char *cursor = name; *cursor; cursor++) {
        /* The DNS presentation escapes literal dots and backslashes inside
         * labels. Skip escape pairs rather than treating them as separators. */
        if (*cursor == '\\' && cursor[1]) { cursor++; continue; }
        if (*cursor == '.') { return cursor + 1; }
    }
    return NULL;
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
    for (size_t i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)presented[i];
        folded[i] = ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : (char)ch;
    }
    folded[length] = '\0';
    const hosts_domain_t *entry = NULL;
    size_t index;
    if (mt_lookup_get(&snapshot->names, folded, length, &index)) {
        if (!snapshot->domains || index >= snapshot->count) { return MT_ERR_STATE; }
        entry = &snapshot->domains[index];
    }
    /* Probe only full names and dot-boundary suffixes. This is the namespace
     * matcher's apex/descendant semantics with a result-bearing hash index;
     * lookup is bounded by DNS name length, never the number of exact rules. */
    if (snapshot->namespaces.len) {
        for (const char *suffix = folded; suffix && *suffix; suffix = next_namespace_suffix(suffix)) {
            if (mt_lookup_get(&snapshot->namespaces, suffix, strlen(suffix), &index)) {
                if (!snapshot->domains || index >= snapshot->count) { return MT_ERR_STATE; }
                const hosts_domain_t *candidate = &snapshot->domains[index];
                if (better_match(candidate, entry)) { entry = candidate; }
            }
        }
    }
    for (size_t i = 0; i < snapshot->n_groups; i++) {
        const hosts_pattern_group_t *group = &snapshot->groups[i];
        /* Groups are sorted by priority and collection order. At the same
         * priority a concrete Domain/Namespace always outranks a fallback. */
        if (entry && entry->manual && (group->priority < entry->priority ||
            (group->priority == entry->priority && entry->kind != HOSTS_MATCH_PATTERN))) { break; }
        bool found = false;
        for (size_t j = 0; j < group->count; j++) {
            const hosts_pattern_t *pattern = &group->patterns[j];
            if (!mt_rule_matcher_match(pattern->matcher, pattern->raw_subject ? presented : folded)) { continue; }
            if (better_match(&pattern->result, entry)) { entry = &pattern->result; }
            found = true;
            break;
        }
        if (found) { break; } /* First matching fallback pattern owns the RRset. */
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
