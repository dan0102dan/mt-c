#define PCRE2_CODE_UNIT_WIDTH 8

#include "magitrickle/match.h"
#include "magitrickle/domain_hash.h"
#include "magitrickle/lookup.h"

#include <pcre2.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/log.h"

/* PCRE2 hardening limits (decisions.md D-07). */
#define MT_REGEX_MATCH_LIMIT 1000000
#define MT_REGEX_DEPTH_LIMIT 10000

typedef enum rule_kind {
    RK_DOMAIN,
    RK_NAMESPACE,
    RK_WILDCARD,
    RK_KEYWORD, /* literal between two boundary stars */
    RK_REGEX,
    RK_NEVER, /* subnet/subnet6/unknown: IsMatch == false */
} rule_kind_t;

typedef struct compiled_rule {
    rule_kind_t kind;
    bool compile_ok;
    bool imported;
    uint16_t after_star; /* offset after a single '*' between literals, else 0 */
    size_t rule_len;
    union {
        char *rule;
        pcre2_code *re; /* RK_REGEX only, NULL if compile failed */
    };
} compiled_rule_t;

/* One workspace per independent matcher. The event loop tests a group's
 * patterns serially. PCRE2 can keep backtracking frames in match_data
 * between calls, so retaining one per pattern wastes memory even on misses. */
typedef struct regex_workspace {
    pcre2_match_data *data;
    pcre2_match_context *context;
} regex_workspace_t;

struct mt_rule_matcher {
    compiled_rule_t compiled;
    regex_workspace_t regex;
};

static rule_kind_t kind_of(const char *type)
{
    if (strcmp(type, MT_RULE_DOMAIN) == 0) {
        return RK_DOMAIN;
    }
    if (strcmp(type, MT_RULE_NAMESPACE) == 0) {
        return RK_NAMESPACE;
    }
    if (strcmp(type, MT_RULE_WILDCARD) == 0) {
        return RK_WILDCARD;
    }
    if (strcmp(type, MT_RULE_REGEX) == 0) {
        return RK_REGEX;
    }
    return RK_NEVER;
}

/* DNS names are ASCII (IDNs use A-labels). Do not use locale-dependent
 * tolower(), allocate in the query path, or route literal keywords via PCRE2. */
static unsigned char fold_ascii(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool literal_matches(const char *pattern, const char *domain, size_t len, bool imported)
{
    if (!imported) { return memcmp(pattern, domain, len) == 0; }
    for (size_t i = 0; i < len; i++) {
        if ((unsigned char)pattern[i] != fold_ascii((unsigned char)domain[i])) { return false; }
    }
    return true;
}

/* Imported wildcard dialect: literal dots, ASCII case folding and '*'/'?'
 * operators; backslash escapes literal metacharacters in source keywords.
 * The internal @mtc: marker selects this path; ordinary wildcard rules remain
 * case-sensitive and treat backslashes literally. No new configured rule type. */
static bool domain_wildcard_match(const char *pattern, const char *domain)
{
    const char *star = NULL, *retry = NULL;
    while (*domain) {
        if (*pattern == '*') {
            star = pattern++;
            retry = domain;
        } else if (*pattern == '?' ||
                   (unsigned char)*pattern == fold_ascii((unsigned char)*domain)) {
            pattern++;
            domain++;
        } else if (*pattern == '\\' && pattern[1] != '\0' &&
                   (unsigned char)pattern[1] == fold_ascii((unsigned char)*domain)) {
            pattern += 2;
            domain++;
        } else if (star) {
            pattern = star + 1;
            domain = ++retry;
        } else {
            return false;
        }
    }
    while (*pattern == '*') { pattern++; }
    return *pattern == '\0';
}

static void regex_workspace_clear(regex_workspace_t *w)
{
    pcre2_match_data_free(w->data);
    pcre2_match_context_free(w->context);
}

static mt_err_t compile_rule(compiled_rule_t *m, rule_kind_t kind, const char *rule,
                             regex_workspace_t *w)
{
    *m = (compiled_rule_t){.kind = kind, .compile_ok = true};
    if (kind == RK_REGEX) {
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        m->re = pcre2_compile((PCRE2_SPTR)rule, PCRE2_ZERO_TERMINATED,
                              PCRE2_CASELESS | PCRE2_UTF | PCRE2_UCP,
                              &errcode, &erroff, NULL);
        if (!m->re) {
            if (errcode == PCRE2_ERROR_HEAP_FAILED) { return MT_ERR_NOMEM; }
            PCRE2_UCHAR msg[128];
            pcre2_get_error_message(errcode, msg, sizeof(msg));
            MT_ERROR("regex compile failed: %s (pattern %s at %zu)",
                     (char *)msg, rule, (size_t)erroff);
            m->compile_ok = false;
        } else if (!w->data) {
            /* We only need a boolean. One pair holds the whole match;
             * PCRE2 still evaluates captures and backreferences internally. */
            w->data = pcre2_match_data_create(1, NULL);
            w->context = pcre2_match_context_create(NULL);
            if (!w->data || !w->context) {
                regex_workspace_clear(w);
                *w = (regex_workspace_t){0};
                pcre2_code_free(m->re);
                return MT_ERR_NOMEM;
            }
            pcre2_set_match_limit(w->context, MT_REGEX_MATCH_LIMIT);
            pcre2_set_depth_limit(w->context, MT_REGEX_DEPTH_LIMIT);
        }
        return MT_OK;
    }
    if (kind == RK_NEVER) { return MT_OK; }
    if (kind == RK_WILDCARD && strncmp(rule, "@mtc:", 5) == 0) {
        m->imported = true;
        rule += 5;
    }
    m->rule_len = strlen(rule);
    if (kind == RK_WILDCARD && m->rule_len <= UINT16_MAX) {
        const char *star = strchr(rule, '*');
        if (star && !strchr(rule, '?') && (!m->imported || !strchr(rule, '\\'))) {
            const char *second = strchr(star + 1, '*');
            if (!second) {
                m->after_star = (uint16_t)(star + 1 - rule);
            } else if (star == rule && second[1] == '\0' && m->rule_len > 2) {
                /* DOMAIN-KEYWORD and plain *literal* rules need only
                 * the bytes between their two boundary stars. */
                m->kind = RK_KEYWORD;
                rule++;
                m->rule_len -= 2;
            }
        }
    }
    m->rule = malloc(m->rule_len + 1);
    if (!m->rule) { return MT_ERR_NOMEM; }
    if (m->imported) {
        m->compile_ok = m->rule_len > 0;
        for (size_t i = 0; i < m->rule_len; i++) {
            m->rule[i] = (char)fold_ascii((unsigned char)rule[i]);
        }
    } else {
        memcpy(m->rule, rule, m->rule_len);
    }
    m->rule[m->rule_len] = '\0';
    return MT_OK;
}

static void compiled_rule_clear(compiled_rule_t *m)
{
    if (m->kind == RK_REGEX) { pcre2_code_free(m->re); }
    else { free(m->rule); }
}

mt_rule_matcher_t *mt_rule_matcher_new(const char *type, const char *rule)
{
    mt_rule_matcher_t *m = calloc(1, sizeof(*m));
    if (!m) { return NULL; }
    if (compile_rule(&m->compiled, kind_of(type), rule, &m->regex) != MT_OK) {
        free(m);
        return NULL;
    }
    return m;
}

void mt_rule_matcher_free(mt_rule_matcher_t *m)
{
    if (!m) { return; }
    regex_workspace_clear(&m->regex);
    compiled_rule_clear(&m->compiled);
    free(m);
}

bool mt_rule_matcher_ok(const mt_rule_matcher_t *m)
{
    return m->compiled.compile_ok;
}

static bool namespace_match(const char *rule, size_t rule_len,
                            const char *domain, size_t domain_len)
{
    /* Go: domainName == rule || (domainLen >= ruleLen+1 &&
     *     domainName[domainLen-ruleLen-1] == '.' && suffix == rule) */
    if (domain_len == rule_len && memcmp(domain, rule, rule_len) == 0) {
        return true;
    }
    if (domain_len < rule_len + 1) {
        return false;
    }
    return domain[domain_len - rule_len - 1] == '.' &&
           memcmp(domain + domain_len - rule_len, rule, rule_len) == 0;
}

/* Fold a normal presentation name only once per group lookup. Unusually
 * long escaped names use bounded comparisons without allocating a copy. */
#define KEYWORD_BUFFER 256u
static bool keyword_match(const compiled_rule_t *m, const char *domain,
                          size_t len, char *folded)
{
    if (len < m->rule_len) { return false; }
    if (!m->imported) { return strstr(domain, m->rule) != NULL; }
    if (len < KEYWORD_BUFFER) {
        /* A nonempty keyword cannot match the empty name, so the first
         * byte is a sufficient indication that we already folded it. */
        if (!folded[0]) {
            for (size_t i = 0; i < len; i++) {
                folded[i] = (char)fold_ascii((unsigned char)domain[i]);
            }
            folded[len] = '\0';
        }
        return strstr(folded, m->rule) != NULL;
    }
    for (size_t i = 0; i <= len - m->rule_len; i++) {
        if (literal_matches(m->rule, domain + i, m->rule_len, true)) { return true; }
    }
    return false;
}

static bool rule_matches(const compiled_rule_t *m, regex_workspace_t *w,
                         const char *domain, size_t domain_len, char *folded)
{
    switch (m->kind) {
    case RK_DOMAIN:
        return domain_len == m->rule_len &&
               memcmp(domain, m->rule, domain_len) == 0;
    case RK_NAMESPACE:
        return namespace_match(m->rule, m->rule_len, domain, domain_len);
    case RK_KEYWORD:
        return keyword_match(m, domain, domain_len, folded);
    case RK_WILDCARD:
        /* The only possible split is fixed by the two literal lengths.
         * The star may span labels or be empty, but the ends cannot overlap. */
        if (m->after_star) {
            size_t suffix = m->rule_len - m->after_star;
            return domain_len >= m->rule_len - 1 &&
                   literal_matches(m->rule + m->after_star, domain + domain_len - suffix,
                                   suffix, m->imported) &&
                   literal_matches(m->rule, domain, m->after_star - 1, m->imported);
        }
        if (m->imported) {
            return m->compile_ok && domain_wildcard_match(m->rule, domain);
        }
        return mt_wildcard_match(m->rule, domain);
    case RK_REGEX: {
        if (m->re == NULL) {
            return false;
        }
        int rc = pcre2_match(m->re, (PCRE2_SPTR)domain, domain_len, 0, 0,
                             w->data, w->context);
        return rc >= 0; /* zero is a match with omitted capture offsets */
    }
    case RK_NEVER:
        return false;
    }
    return false;
}

static bool scan_rules(const compiled_rule_t *rules, size_t count, regex_workspace_t *w,
                       const char *domain)
{
    size_t len = strlen(domain);
    char folded[KEYWORD_BUFFER];
    folded[0] = '\0';
    for (size_t i = 0; i < count; i++) {
        if (rule_matches(&rules[i], w, domain, len, folded)) { return true; }
    }
    return false;
}

bool mt_rule_matcher_match(mt_rule_matcher_t *m, const char *domain)
{
    return scan_rules(&m->compiled, 1, &m->regex, domain);
}

/* ---------------- per-group index ---------------- */

/* exact-domain open-addressing hash set (FNV-1a) */
typedef struct exact_set {
    char **slots;
    size_t cap; /* power of two */
    size_t len;
} exact_set_t;

static mt_err_t exact_set_insert(exact_set_t *set, const char *s);

static mt_err_t exact_set_grow(exact_set_t *set)
{
    size_t new_cap = set->cap == 0 ? 16 : set->cap * 2;
    char **old_slots = set->slots;
    size_t old_cap = set->cap;

    set->slots = calloc(new_cap, sizeof(char *));
    if (set->slots == NULL) {
        set->slots = old_slots;
        return MT_ERR_NOMEM;
    }
    set->cap = new_cap;
    set->len = 0;
    for (size_t i = 0; i < old_cap; i++) {
        if (old_slots[i] != NULL) {
            /* re-insert existing pointer (no re-dup) */
            size_t idx = mt_domain_hash(old_slots[i]) & (set->cap - 1);
            while (set->slots[idx] != NULL) {
                idx = (idx + 1) & (set->cap - 1);
            }
            set->slots[idx] = old_slots[i];
            set->len++;
        }
    }
    free(old_slots);
    return MT_OK;
}

static mt_err_t exact_set_insert(exact_set_t *set, const char *s)
{
    if (set->cap == 0 || set->len * 4 >= set->cap * 3) {
        mt_err_t err = exact_set_grow(set);
        if (err != MT_OK) {
            return err;
        }
    }
    size_t idx = mt_domain_hash(s) & (set->cap - 1);
    while (set->slots[idx] != NULL) {
        if (strcmp(set->slots[idx], s) == 0) {
            return MT_OK; /* dedup */
        }
        idx = (idx + 1) & (set->cap - 1);
    }
    set->slots[idx] = strdup(s);
    if (set->slots[idx] == NULL) {
        return MT_ERR_NOMEM;
    }
    set->len++;
    return MT_OK;
}

static bool exact_set_contains(const exact_set_t *set, const char *s)
{
    if (set->cap == 0) {
        return false;
    }
    size_t idx = mt_domain_hash(s) & (set->cap - 1);
    while (set->slots[idx] != NULL) {
        if (strcmp(set->slots[idx], s) == 0) {
            return true;
        }
        idx = (idx + 1) & (set->cap - 1);
    }
    return false;
}

static void exact_set_clear(exact_set_t *set)
{
    for (size_t i = 0; i < set->cap; i++) {
        free(set->slots[i]);
    }
    free(set->slots);
    memset(set, 0, sizeof(*set));
}

/* Reversed-label namespace trie. Node 0 is the implicit root. Edges are
 * indexed by (parent ID, label bytes) in one open-addressing table. IDs and
 * label offsets survive realloc; no pointer into these arrays escapes.
 *
 * Each label is owned once, with no per-node allocations or per-parent
 * hash tables. Slots contain IDs, never fingerprints: parent, length AND
 * every label byte are checked, including on hash collisions. */
typedef struct ns_node {
    uint32_t parent;
    uint32_t offset;
    uint32_t length;
    uint32_t first_child, next_sibling;
    uint8_t child_count; /* exact through 8; 9 means use the hash index */
    bool terminal;
} ns_node_t;

typedef struct ns_trie {
    ns_node_t *nodes;
    char *labels;
    uint32_t *slots;
    size_t n_nodes, cap_nodes;
    size_t n_labels, cap_labels;
    size_t cap_slots;
    uint32_t first_child; /* implicit root */
    uint8_t child_count;
    bool has_empty_rule;
} ns_trie_t;

static uint32_t ns_hash(uint32_t parent, const char *label, size_t len)
{
    uint32_t hash = UINT32_C(2166136261) ^ parent;
    for (size_t i = 0; i < len; i++) {
        hash ^= (unsigned char)label[i];
        hash *= UINT32_C(16777619);
    }
    hash ^= hash >> 16;
    hash *= UINT32_C(0x7feb352d);
    hash ^= hash >> 15;
    return hash;
}

static size_t ns_slot(const ns_trie_t *t, uint32_t parent,
                       const char *label, size_t len, uint32_t hash)
{
    size_t slot = (size_t)hash & (t->cap_slots - 1);
    while (t->slots[slot] != 0) {
        const ns_node_t *node = &t->nodes[t->slots[slot] - 1];
        if (node->parent == parent && node->length == len &&
            (len == 0 || memcmp(t->labels + node->offset, label, len) == 0)) {
            break;
        }
        slot = (slot + 1) & (t->cap_slots - 1);
    }
    return slot;
}

/* Most suffix paths have only one child. Follow the packed sibling list
 * for small fanouts, avoiding a hash computation/probe for each DNS label.
 * Every edge is also indexed, so crossing the 8-child threshold is atomic
 * and needs no separate migration/allocation. */
static uint32_t ns_find(const ns_trie_t *t, uint32_t parent,
                        const char *label, size_t len)
{
    uint8_t count = parent ? t->nodes[parent - 1].child_count : t->child_count;
    if (count <= 8) {
        uint32_t child = parent ? t->nodes[parent - 1].first_child : t->first_child;
        while (child != 0) {
            const ns_node_t *node = &t->nodes[child - 1];
            if (node->length == len &&
                (len == 0 || memcmp(t->labels + node->offset, label, len) == 0)) {
                return child;
            }
            child = node->next_sibling;
        }
        return 0;
    }
    return t->slots[ns_slot(t, parent, label, len, ns_hash(parent, label, len))];
}

static mt_err_t ns_grow_slots(ns_trie_t *t)
{
    if (t->cap_slots > SIZE_MAX / 2 / sizeof(*t->slots)) {
        return MT_ERR_NOMEM;
    }
    size_t cap = t->cap_slots ? t->cap_slots * 2 : 8;
    uint32_t *slots = calloc(cap, sizeof(*slots));
    if (slots == NULL) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < t->n_nodes; i++) {
        const ns_node_t *node = &t->nodes[i];
        const char *label = node->length ? t->labels + node->offset : "";
        size_t slot = (size_t)ns_hash(node->parent, label, node->length) & (cap - 1);
        while (slots[slot] != 0) { slot = (slot + 1) & (cap - 1); }
        slots[slot] = (uint32_t)i + 1;
    }
    free(t->slots);
    t->slots = slots;
    t->cap_slots = cap;
    return MT_OK;
}

/* Checked geometric growth, including on 32-bit router targets. */
static size_t checked_capacity(size_t current, size_t needed, size_t limit, size_t initial)
{
    if (needed > limit) { return 0; }
    size_t cap = current ? current : initial;
    if (cap > limit) { cap = limit; }
    while (cap < needed) { cap = cap > limit / 2 ? limit : cap * 2; }
    return cap;
}

static mt_err_t ns_child(ns_trie_t *t, uint32_t parent,
                         const char *label, size_t len, uint32_t *out)
{
    uint32_t id = ns_find(t, parent, label, len);
    if (id != 0) { *out = id; return MT_OK; }
    /* Exhaustion is an error, never truncation, eviction, or a false success.
     * Limits describe the representation, not a small configured rule cap. */
    if (t->n_nodes >= UINT32_MAX || len > UINT32_MAX - t->n_labels) {
        return MT_ERR_NOMEM;
    }
    if (t->cap_slots == 0 || t->n_nodes >= t->cap_slots / 2) {
        mt_err_t err = ns_grow_slots(t);
        if (err != MT_OK) { return err; }
    }
    if (t->n_nodes == t->cap_nodes) {
        size_t limit = SIZE_MAX / sizeof(*t->nodes);
        if (limit > UINT32_MAX) { limit = UINT32_MAX; }
        size_t cap = checked_capacity(t->cap_nodes, t->n_nodes + 1, limit, 4);
        if (cap == 0) { return MT_ERR_NOMEM; }
        ns_node_t *nodes = realloc(t->nodes, cap * sizeof(*nodes));
        if (nodes == NULL) { return MT_ERR_NOMEM; }
        t->nodes = nodes;
        t->cap_nodes = cap;
    }
    size_t needed = t->n_labels + len;
    if (needed > t->cap_labels) {
        size_t cap = checked_capacity(t->cap_labels, needed, UINT32_MAX, 32);
        if (cap == 0) { return MT_ERR_NOMEM; }
        char *labels = realloc(t->labels, cap);
        if (labels == NULL) { return MT_ERR_NOMEM; }
        t->labels = labels;
        t->cap_labels = cap;
    }
    /* Publish an edge only after its storage is ready. A failed insertion
     * may leave nonterminal prefixes/capacity, but cannot create a match or
     * remove any previously accepted rule. Retrying the insertion is safe. */
    size_t slot = ns_slot(t, parent, label, len, ns_hash(parent, label, len));
    uint32_t *first = parent ? &t->nodes[parent - 1].first_child : &t->first_child;
    uint8_t *count = parent ? &t->nodes[parent - 1].child_count : &t->child_count;
    ns_node_t *node = &t->nodes[t->n_nodes];
    *node = (ns_node_t){.parent = parent, .offset = (uint32_t)t->n_labels,
                        .length = (uint32_t)len, .next_sibling = *first};
    if (len != 0) { memcpy(t->labels + t->n_labels, label, len); }
    t->n_labels = needed;
    t->n_nodes++;
    *out = (uint32_t)t->n_nodes;
    t->slots[slot] = *out;
    *first = *out;
    if (*count <= 8) { (*count)++; }
    return MT_OK;
}

static void ns_trie_clear(ns_trie_t *t)
{
    free(t->nodes);
    free(t->labels);
    free(t->slots);
    memset(t, 0, sizeof(*t));
}

static mt_err_t ns_trie_insert(ns_trie_t *t, const char *rule)
{
    size_t len = strlen(rule);
    if (len == 0) {
        t->has_empty_rule = true;
        return MT_OK;
    }
    uint32_t node = 0;
    const char *end = rule + len;
    while (end > rule) {
        const char *start = end;
        while (start > rule && start[-1] != '.') { start--; }
        mt_err_t err = ns_child(t, node, start, (size_t)(end - start), &node);
        if (err != MT_OK) { return err; }
        end = start > rule ? start - 1 : rule;
    }
    t->nodes[node - 1].terminal = true;
    return MT_OK;
}

static bool ns_trie_match(const ns_trie_t *t, const char *domain)
{
    size_t len = strlen(domain);
    if (t->has_empty_rule && (len == 0 || domain[len - 1] == '.')) { return true; }
    if (t->cap_slots == 0) { return false; }
    uint32_t node = 0;
    const char *end = domain + len;
    while (end > domain) {
        const char *start = end;
        while (start > domain && start[-1] != '.') { start--; }
        size_t label_len = (size_t)(end - start);
        node = ns_find(t, node, start, label_len);
        if (node == 0) { return false; }
        if (t->nodes[node - 1].terminal) { return true; }
        end = start > domain ? start - 1 : domain;
    }
    return false;
}

struct mt_matcher {
    exact_set_t exact;
    ns_trie_t ns;
    compiled_rule_t *scan; /* imported keyword/glob, ordinary wildcard, regex */
    size_t n_scan, cap_scan;
    regex_workspace_t regex;
};

mt_matcher_t *mt_matcher_new(void)
{
    return calloc(1, sizeof(mt_matcher_t));
}

void mt_matcher_free(mt_matcher_t *m)
{
    if (m == NULL) {
        return;
    }
    exact_set_clear(&m->exact);
    ns_trie_clear(&m->ns);
    regex_workspace_clear(&m->regex);
    for (size_t i = 0; i < m->n_scan; i++) {
        compiled_rule_clear(&m->scan[i]);
    }
    free(m->scan);
    free(m);
}

mt_err_t mt_matcher_add(mt_matcher_t *m, const char *type, const char *rule)
{
    rule_kind_t kind = kind_of(type);
    if (kind == RK_DOMAIN) { return exact_set_insert(&m->exact, rule); }
    if (kind == RK_NAMESPACE) { return ns_trie_insert(&m->ns, rule); }
    if (kind == RK_NEVER) { return MT_OK; } /* subnet rules bypass DNS */
    if (m->n_scan == m->cap_scan) {
        size_t cap = checked_capacity(m->cap_scan, m->n_scan + 1,
                                      SIZE_MAX / sizeof(*m->scan), 4);
        if (!cap) { return MT_ERR_NOMEM; }
        compiled_rule_t *grown = realloc(m->scan, cap * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        m->scan = grown;
        m->cap_scan = cap;
    }
    mt_err_t err = compile_rule(&m->scan[m->n_scan], kind, rule, &m->regex);
    if (err == MT_OK) { m->n_scan++; }
    return err;
}

bool mt_matcher_match(mt_matcher_t *m, const char *domain)
{
    if (exact_set_contains(&m->exact, domain)) {
        return true;
    }
    if ((m->ns.cap_slots || m->ns.has_empty_rule) && ns_trie_match(&m->ns, domain)) {
        return true;
    }
    return m->n_scan && scan_rules(m->scan, m->n_scan, &m->regex, domain);
}
