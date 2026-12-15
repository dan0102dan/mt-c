/* DNS records cache. See dns_cache.h for the traversal and TTL contract. */
#include "magitrickle/dns_cache.h"
#include "magitrickle/domain_hash.h"

#include <stdlib.h>
#include <string.h>

#define DOM_BUCKETS 4096u
#define REV_MIN_BUCKETS 256u
#define REV_MAX_BUCKETS 16384u

/* ---- domain table: domain -> (addresses[], alias, alias_deadline) ---- */

typedef struct domain_node {
    struct domain_node *next;
    /* Capacity one means a single inline address without a CNAME.
     * Otherwise the list has zero or at least two slots and can coexist
     * with an alias. Both forms keep the domain string at the same address. */
    size_t cap_addrs;
    union {
        mt_cache_addr_t single;
        struct {
            mt_cache_addr_t *addrs;
            size_t n_addrs;
            struct rev_node *alias; /* target owns its name */
            size_t alias_index; /* index in alias->domains */
            int64_t alias_deadline;
        };
    };
    char domain[];
} domain_node_t;

/* ---- reverse table: alias -> [domains pointing at it] ---- */

typedef struct rev_node {
    /* Borrow the sources. A target with one source needs no array. */
    union {
        domain_node_t *single;
        domain_node_t **domains;
    };
    size_t n_domains;
    size_t cap_domains;
    struct rev_node *next;
    char alias[];
} rev_node_t;

struct mt_cache {
    domain_node_t *dom_buckets[DOM_BUCKETS];
    rev_node_t *local_rev[REV_MIN_BUCKETS];
    rev_node_t **rev_buckets;
    size_t rev_cap;
    domain_node_t *last_address; /* owned by dom_buckets until cleanup */
    size_t n_domains;
    size_t n_targets;
    size_t max_domains;
    uint64_t dropped;
};

mt_cache_t *mt_cache_create(size_t max_domains)
{
    mt_cache_t *c = calloc(1, sizeof(*c));
    if (c == NULL) {
        return NULL;
    }
    c->rev_buckets = c->local_rev;
    c->rev_cap = REV_MIN_BUCKETS;
    c->max_domains =
        max_domains > 0 ? max_domains : MT_CACHE_DEFAULT_MAX_DOMAINS;
    return c;
}

static void domain_node_free(domain_node_t *n)
{
    if (n->cap_addrs != 1) { free(n->addrs); }
    free(n);
}

static void rev_node_free(rev_node_t *n)
{
    if (n->cap_domains > 1) { free(n->domains); }
    free(n);
}

static domain_node_t **rev_sources(rev_node_t *target)
{
    return target->cap_domains == 1 ? &target->single : target->domains;
}

void mt_cache_destroy(mt_cache_t *c)
{
    if (c == NULL) {
        return;
    }
    for (size_t i = 0; i < DOM_BUCKETS; i++) {
        domain_node_t *n = c->dom_buckets[i];
        while (n != NULL) {
            domain_node_t *next = n->next;
            domain_node_free(n);
            n = next;
        }
    }
    for (size_t i = 0; i < c->rev_cap; i++) {
        rev_node_t *n = c->rev_buckets[i];
        while (n != NULL) {
            rev_node_t *next = n->next;
            rev_node_free(n);
            n = next;
        }
    }
    if (c->rev_buckets != c->local_rev) { free(c->rev_buckets); }
    free(c);
}

static domain_node_t *dom_find(const mt_cache_t *c, const char *domain, size_t h)
{
    for (domain_node_t *n = c->dom_buckets[h]; n != NULL; n = n->next) {
        if (strcmp(n->domain, domain) == 0) {
            return n;
        }
    }
    return NULL;
}

/* The caller counts drops on capacity or allocation failure. */
static domain_node_t *dom_find_or_create(mt_cache_t *c, const char *domain)
{
    size_t h = mt_domain_hash(domain) % DOM_BUCKETS;
    domain_node_t *n = dom_find(c, domain, h);
    if (n != NULL) {
        return n;
    }
    if (c->n_domains >= c->max_domains) {
        return NULL;
    }
    size_t len = strlen(domain) + 1;
    if (len > SIZE_MAX - sizeof(*n)) { return NULL; }
    n = calloc(1, sizeof(*n) + len);
    if (!n) { return NULL; }
    memcpy(n->domain, domain, len);
    n->next = c->dom_buckets[h];
    c->dom_buckets[h] = n;
    c->n_domains++;
    return n;
}

/* Undo creation of an empty source when adding a CNAME failed. */
static void dom_remove_if_empty(mt_cache_t *c, domain_node_t *n)
{
    if (n->cap_addrs != 0 || n->alias != NULL) {
        return;
    }
    size_t h = mt_domain_hash(n->domain) % DOM_BUCKETS;
    domain_node_t **pp = &c->dom_buckets[h];
    while (*pp != NULL) {
        if (*pp == n) {
            *pp = n->next;
            domain_node_free(n);
            c->n_domains--;
            return;
        }
        pp = &(*pp)->next;
    }
}

static rev_node_t *rev_find(const mt_cache_t *c, const char *alias, size_t h)
{
    for (rev_node_t *n = c->rev_buckets[h]; n; n = n->next) {
        if (strcmp(n->alias, alias) == 0) { return n; }
    }
    return NULL;
}

/* Only rehash target nodes. Each target retains its source order and
 * all pointers held by forward edges stay valid. Resizing is optional. */
static void rev_resize(mt_cache_t *c, size_t cap)
{
    rev_node_t **buckets = cap == REV_MIN_BUCKETS ? c->local_rev : calloc(cap, sizeof(*buckets));
    if (!buckets) { return; }
    for (size_t i = 0; i < c->rev_cap; i++) {
        rev_node_t *target = c->rev_buckets[i];
        c->rev_buckets[i] = NULL;
        while (target) {
            rev_node_t *next = target->next;
            size_t slot = mt_domain_hash(target->alias) & (cap - 1);
            target->next = buckets[slot];
            buckets[slot] = target;
            target = next;
        }
    }
    if (c->rev_buckets != c->local_rev) { free(c->rev_buckets); }
    c->rev_buckets = buckets;
    c->rev_cap = cap;
}

/* Reserve the new edge before unlinking the old one. A failed growth must
 * leave both directions intact and must not publish an empty reverse node. */
static rev_node_t *rev_prepare(mt_cache_t *c, const char *alias)
{
    size_t h = mt_domain_hash(alias) & (c->rev_cap - 1);
    rev_node_t *target = rev_find(c, alias, h);
    if (!target) {
        size_t len = strlen(alias) + 1;
        if (len > SIZE_MAX - sizeof(*target)) { return NULL; }
        target = calloc(1, sizeof(*target) + len);
        if (!target) { return NULL; }
        memcpy(target->alias, alias, len);
        target->cap_domains = 1;
        target->next = c->rev_buckets[h];
        c->rev_buckets[h] = target;
        c->n_targets++;
        /* Grow in powers of four. On allocation failure the new edge
         * still fits in its original chain. Retry once per 256 targets. */
        if (c->rev_cap < REV_MAX_BUCKETS && c->n_targets >= 4 * c->rev_cap &&
            c->n_targets % REV_MIN_BUCKETS == 0) {
            rev_resize(c, 4 * c->rev_cap);
        }
    } else if (target->n_domains == target->cap_domains) {
        size_t cap = target->cap_domains;
        if (cap > SIZE_MAX / 2 / sizeof(*target->domains)) { return NULL; }
        domain_node_t **old = cap == 1 ? NULL : target->domains;
        domain_node_t **grown = realloc(old, 2 * cap * sizeof(*grown));
        if (!grown) { return NULL; }
        if (cap == 1) { grown[0] = target->single; }
        target->domains = grown;
        target->cap_domains = 2 * cap;
    }
    return target;
}

/* Preserve the original swap-with-last order, including on TTL refresh:
 * matched_name depends on the order of equally close reverse aliases. */
static void rev_move_last(rev_node_t *target, size_t index)
{
    domain_node_t **domains = rev_sources(target);
    domain_node_t *last = domains[target->n_domains - 1];
    domains[index] = last;
    last->alias_index = index;
}

static void rev_remove(mt_cache_t *c, domain_node_t *source)
{
    rev_node_t *target = source->alias;
    rev_move_last(target, source->alias_index);
    source->alias = NULL;
    if (--target->n_domains == 0) {
        size_t h = mt_domain_hash(target->alias) & (c->rev_cap - 1);
        rev_node_t **pp = &c->rev_buckets[h];
        while (*pp != target) { pp = &(*pp)->next; }
        *pp = target->next;
        c->n_targets--;
        rev_node_free(target);
    } else if (target->n_domains == 1) {
        domain_node_t *single = target->domains[0];
        free(target->domains);
        target->single = single;
        target->cap_domains = 1;
    } else if (target->cap_domains > 8 && target->n_domains <= target->cap_domains / 4) {
        size_t cap = 2 * target->n_domains;
        domain_node_t **smaller = realloc(target->domains, cap * sizeof(*smaller));
        if (smaller) {
            target->domains = smaller;
            target->cap_domains = cap;
        }
    }
}

/* Move an inline address into a list before attaching a second IP or
 * a CNAME. Leave the inline representation untouched on allocation failure. */
static bool grow_addresses(domain_node_t *n)
{
    if (n->cap_addrs > SIZE_MAX / 2 / sizeof(*n->addrs)) { return false; }
    size_t cap = n->cap_addrs > 1 ? n->cap_addrs * 2 : 2;
    bool single = n->cap_addrs == 1;
    mt_cache_addr_t *grown = realloc(single ? NULL : n->addrs, cap * sizeof(*grown));
    if (!grown) { return false; }
    if (single) {
        grown[0] = n->single;
        n->n_addrs = 1;
        n->alias = NULL;
    }
    n->addrs = grown;
    n->cap_addrs = cap;
    return true;
}

void mt_cache_add_address(mt_cache_t *c, const char *domain,
                          const uint8_t *addr, uint8_t addr_len,
                          uint32_t ttl_seconds, int64_t now)
{
    domain_node_t *n = c->last_address;
    if (!n || strcmp(n->domain, domain) != 0) {
        n = dom_find_or_create(c, domain);
        if (!n) { c->dropped++; return; }
        c->last_address = n;
    }
    int64_t deadline = now + (int64_t)ttl_seconds;
    mt_cache_addr_t *items = n->cap_addrs == 1 ? &n->single : n->addrs;
    size_t count = n->cap_addrs == 1 ? 1 : n->n_addrs;
    for (size_t i = 0; i < count; i++) {
        if (items[i].addr_len == addr_len && memcmp(items[i].addr, addr, addr_len) == 0) {
            items[i].deadline = deadline;
            return;
        }
    }
    mt_cache_addr_t *slot;
    if (!n->cap_addrs && !n->alias) {
        n->cap_addrs = 1;
        slot = &n->single;
    } else {
        if (count == n->cap_addrs && !grow_addresses(n)) { c->dropped++; return; }
        slot = &n->addrs[n->n_addrs++];
    }
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->addr, addr, addr_len);
    slot->addr_len = addr_len;
    slot->deadline = deadline;
}

void mt_cache_add_alias(mt_cache_t *c, const char *domain, const char *alias,
                        uint32_t ttl_seconds, int64_t now)
{
    if (strcmp(domain, alias) == 0) {
        return; /* self-alias ignored, like Go */
    }
    domain_node_t *n = dom_find_or_create(c, domain);
    if (!n || (n->cap_addrs == 1 && !grow_addresses(n))) {
        c->dropped++;
        return;
    }
    rev_node_t *target = n->alias;
    if (target && strcmp(target->alias, alias) == 0) {
        /* Equivalent to removing and appending, without reallocating. */
        rev_move_last(target, n->alias_index);
        n->alias_index = target->n_domains - 1;
    } else {
        target = rev_prepare(c, alias);
        if (!target) {
            dom_remove_if_empty(c, n);
            c->dropped++;
            return;
        }
        if (n->alias) { rev_remove(c, n); }
        n->alias = target;
        n->alias_index = target->n_domains++;
    }
    rev_sources(target)[n->alias_index] = n;
    n->alias_deadline = now + (int64_t)ttl_seconds;
}

mt_cache_addresses_t mt_cache_view_addresses(const mt_cache_t *c,
                                             const char *domain, int64_t now)
{
    const domain_node_t *seen[64];
    size_t depth = 0;
    while (depth < sizeof(seen) / sizeof(seen[0])) {
        const domain_node_t *n = dom_find(c, domain, mt_domain_hash(domain) % DOM_BUCKETS);
        if (!n) { break; }
        if (n->cap_addrs == 1) {
            if (n->single.deadline <= now) { break; }
            return (mt_cache_addresses_t){&n->single, 1};
        }
        for (size_t i = 0; i < n->n_addrs; i++) {
            if (n->addrs[i].deadline > now) {
                return (mt_cache_addresses_t){n->addrs + i, n->n_addrs - i};
            }
        }
        if (!n->alias || n->alias_deadline <= now) { break; }
        for (size_t i = 0; i < depth; i++) {
            if (seen[i] == n) { return (mt_cache_addresses_t){0}; }
        }
        seen[depth++] = n;
        domain = n->alias->alias;
    }
    return (mt_cache_addresses_t){0};
}

mt_err_t mt_cache_get_addresses(mt_cache_t *c, const char *domain,
                                int64_t now, mt_cache_addr_t **out,
                                size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    mt_cache_addresses_t view = mt_cache_view_addresses(c, domain, now);
    if (!view.n) { return MT_OK; }
    mt_cache_addr_t *valid = malloc(view.n * sizeof(*valid));
    if (!valid) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < view.n; i++) {
        if (view.items[i].deadline > now) { valid[(*out_n)++] = view.items[i]; }
    }
    *out = valid;
    return MT_OK;
}

void mt_cache_release_names(mt_cache_names_t *names)
{
    if (names->items != names->local) { free(names->items); }
    names->items = NULL;
    names->n = 0;
}

static mt_err_t reserve_names(mt_cache_names_t *names, size_t capacity)
{
    if (capacity > SIZE_MAX / sizeof(*names->items)) { return MT_ERR_NOMEM; }
    bool local = names->items == names->local;
    const char **items = realloc(local ? NULL : names->items, capacity * sizeof(*items));
    if (!items) { return MT_ERR_NOMEM; }
    if (local) { memcpy(items, names->local, names->n * sizeof(*items)); }
    names->items = items;
    return MT_OK;
}

mt_err_t mt_cache_view_aliases(const mt_cache_t *c, const char *domain,
                               mt_cache_names_t *out)
{
    out->items = out->local;
    out->items[0] = domain;
    out->n = 1;
    if (!c->n_targets) { return MT_OK; }

    /* Each source has at most one forward target, hence only one parent
     * in this BFS. The only possible revisit is the starting name on a
     * cycle. No visited set or linear scan of previously queued names. */
    size_t cap = sizeof(out->local) / sizeof(out->local[0]);
    for (size_t head = 0; head < out->n; head++) {
        const char *cur = out->items[head];
        rev_node_t *target = rev_find(c, cur, mt_domain_hash(cur) & (c->rev_cap - 1));
        if (!target) { continue; }
        domain_node_t **domains = rev_sources(target);
        for (size_t i = 0; i < target->n_domains; i++) {
            const char *name = domains[i]->domain;
            if (strcmp(name, domain) == 0) { continue; }
            if (out->n == cap) {
                cap *= 2;
                if (reserve_names(out, cap) != MT_OK) {
                    mt_cache_release_names(out);
                    return MT_ERR_NOMEM;
                }
            }
            out->items[out->n++] = name;
        }
    }
    return MT_OK;
}

mt_err_t mt_cache_view_domains(const mt_cache_t *c, mt_cache_names_t *out)
{
    out->items = out->local;
    out->n = 0;
    if (!c->n_domains) { return MT_OK; }
    if (c->n_domains > sizeof(out->local) / sizeof(out->local[0])) {
        mt_err_t err = reserve_names(out, c->n_domains);
        if (err != MT_OK) { return err; }
    }
    for (size_t i = 0; i < DOM_BUCKETS; i++) {
        for (domain_node_t *n = c->dom_buckets[i]; n; n = n->next) {
            out->items[out->n++] = n->domain;
        }
    }
    return MT_OK;
}

static mt_err_t copy_names(mt_cache_names_t *view, char ***out, size_t *out_n)
{
    char **copies = view->n ? calloc(view->n, sizeof(*copies)) : NULL;
    if (view->n && !copies) {
        mt_cache_release_names(view);
        return MT_ERR_NOMEM;
    }
    for (size_t i = 0; i < view->n; i++) {
        copies[i] = strdup(view->items[i]);
        if (!copies[i]) {
            mt_cache_free_strings(copies, i);
            mt_cache_release_names(view);
            return MT_ERR_NOMEM;
        }
    }
    *out = copies;
    *out_n = view->n;
    mt_cache_release_names(view);
    return MT_OK;
}

mt_err_t mt_cache_get_aliases(mt_cache_t *c, const char *domain, char ***out,
                              size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    mt_cache_names_t names;
    mt_err_t err = mt_cache_view_aliases(c, domain, &names);
    return err == MT_OK ? copy_names(&names, out, out_n) : err;
}

mt_err_t mt_cache_list_known_domains(mt_cache_t *c, char ***out,
                                     size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    mt_cache_names_t names;
    mt_err_t err = mt_cache_view_domains(c, &names);
    return err == MT_OK ? copy_names(&names, out, out_n) : err;
}

void mt_cache_free_strings(char **strs, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(strs[i]);
    }
    free(strs);
}

/* Return true when no address or alias remains live. */
static bool domain_expired(mt_cache_t *c, domain_node_t *n, int64_t now)
{
    if (n->cap_addrs == 1) { return n->single.deadline <= now; }
    if (n->alias && n->alias_deadline <= now) { rev_remove(c, n); }
    size_t kept = 0;
    for (size_t i = 0; i < n->n_addrs; i++) {
        if (n->addrs[i].deadline > now) {
            if (kept != i) { n->addrs[kept] = n->addrs[i]; }
            kept++;
        }
    }
    n->n_addrs = kept;
    /* A long-lived CNAME or one renewed IP must not pin a large array. */
    if (kept == 0) {
        if (!n->alias) { return true; }
        free(n->addrs);
        n->addrs = NULL;
        n->cap_addrs = 0;
    } else if (kept == 1 && !n->alias) {
        mt_cache_addr_t *old = n->addrs;
        n->single = old[0];
        n->cap_addrs = 1;
        free(old);
    } else if (n->cap_addrs > 8 && kept <= n->cap_addrs / 4) {
        mt_cache_addr_t *smaller = realloc(n->addrs, 2 * kept * sizeof(*smaller));
        if (smaller) {
            n->addrs = smaller;
            n->cap_addrs = 2 * kept;
        }
    }
    return false;
}

void mt_cache_cleanup(mt_cache_t *c, int64_t now)
{
    c->last_address = NULL;
    for (size_t b = 0; b < DOM_BUCKETS; b++) {
        domain_node_t **link = &c->dom_buckets[b];
        while (*link) {
            domain_node_t *n = *link;
            if (domain_expired(c, n, now)) {
                *link = n->next;
                domain_node_free(n);
                c->n_domains--;
            } else {
                link = &n->next;
            }
        }
    }
    size_t cap = c->rev_cap;
    while (cap > REV_MIN_BUCKETS && c->n_targets < cap / 2) { cap /= 4; }
    if (cap != c->rev_cap) { rev_resize(c, cap); }
}

size_t mt_cache_domain_count(const mt_cache_t *c)
{
    return c->n_domains;
}

uint64_t mt_cache_dropped(const mt_cache_t *c)
{
    return c->dropped;
}
