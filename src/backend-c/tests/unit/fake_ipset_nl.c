/* See fake_ipset_nl.h. */
#include "fake_ipset_nl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

typedef struct fake_entry {
    uint8_t ip[16];
    uint8_t iplen;
    uint8_t cidr;
    bool has_timeout;
    uint32_t timeout;
} fake_entry_t;

typedef struct fake_set {
    char name[64];
    bool exists;
    mt_ipset_params_t params;
    fake_entry_t *entries;
    size_t n, cap;
} fake_set_t;

struct mt_fake_ipset_nl {
    mt_ipset_nl_t base;
    fake_set_t *sets;
    size_t n_sets, cap_sets;
    fake_ipset_call_t *calls;
    size_t n_calls, cap_calls;
    struct { bool active; fake_ipset_call_kind_t kind; size_t skip; mt_err_t err; } faults[16];
    void (*observer)(mt_fake_ipset_nl_t *, const fake_ipset_call_t *, void *);
    void *observer_ud;
};

static fake_set_t *find_set(mt_fake_ipset_nl_t *f, const char *name) {
    for (size_t i = 0; i < f->n_sets; i++) {
        if (strcmp(f->sets[i].name, name) == 0) { return &f->sets[i]; }
    }
    return NULL;
}

static fake_set_t *find_or_create_set(mt_fake_ipset_nl_t *f, const char *name) {
    fake_set_t *s = find_set(f, name);
    if (s) { return s; }
    if (f->n_sets + 1 > f->cap_sets) {
        size_t newcap = f->cap_sets == 0 ? 4 : f->cap_sets * 2;
        fake_set_t *tmp = realloc(f->sets, newcap * sizeof(*tmp));
        if (!tmp) { return NULL; }
        f->sets = tmp;
        f->cap_sets = newcap;
    }
    fake_set_t *ns = &f->sets[f->n_sets];
    memset(ns, 0, sizeof(*ns));
    snprintf(ns->name, sizeof(ns->name), "%s", name);
    f->n_sets++;
    return ns;
}

static void log_call(mt_fake_ipset_nl_t *f, const fake_ipset_call_t *call) {
    if (f->n_calls + 1 > f->cap_calls) {
        size_t newcap = f->cap_calls == 0 ? 16 : f->cap_calls * 2;
        fake_ipset_call_t *tmp = realloc(f->calls, newcap * sizeof(*tmp));
        if (!tmp) { return; }
        f->calls = tmp;
        f->cap_calls = newcap;
    }
    f->calls[f->n_calls++] = *call;
    if (f->observer) { f->observer(f, call, f->observer_ud); }
}

static bool consume_failure(mt_fake_ipset_nl_t *f, fake_ipset_call_kind_t kind, mt_err_t *out) {
    bool failed = false;
    for (size_t i = 0; i < 16; i++) {
        if (!f->faults[i].active || f->faults[i].kind != kind) { continue; }
        if (f->faults[i].skip) { f->faults[i].skip--; }
        else if (!failed) {
            f->faults[i].active = false; *out = f->faults[i].err; failed = true;
        }
    }
    if (failed) { return true; }
    return false;
}

static mt_err_t fake_create(mt_ipset_nl_t *self, const char *name, int family,
                            uint32_t default_timeout) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_CREATE;
    snprintf(call.name, sizeof(call.name), "%s", name);
    call.has_timeout = true;
    call.timeout = default_timeout;
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_CREATE, &forced)) { return forced; }

    fake_set_t *s = find_or_create_set(f, name);
    if (!s) { return MT_ERR_NOMEM; }
    s->exists = true;
    s->params = (mt_ipset_params_t){.type = "hash:net", .family = (uint8_t)family,
                                   .default_timeout = default_timeout, .hashsize = 1024, .maxelem = 65536};
    s->n = 0;
    return MT_OK;
}

static mt_err_t fake_destroy(mt_ipset_nl_t *self, const char *name) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_DESTROY;
    snprintf(call.name, sizeof(call.name), "%s", name);
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_DESTROY, &forced)) { return forced; }

    fake_set_t *s = find_set(f, name);
    if (s) {
        s->exists = false;
        s->n = 0;
    }
    return MT_OK; /* "didn't exist" is also MT_OK, matching Go's os.IsNotExist swallow */
}

static mt_err_t fake_add(mt_ipset_nl_t *self, const char *name, const uint8_t *ip, uint8_t iplen,
                         uint8_t cidr, bool has_timeout, uint32_t timeout, bool replace) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_ADD;
    snprintf(call.name, sizeof(call.name), "%s", name);
    memcpy(call.ip, ip, iplen);
    call.iplen = iplen;
    call.cidr = cidr;
    call.has_timeout = has_timeout;
    call.timeout = timeout;
    call.replace = replace;
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_ADD, &forced)) { return forced; }

    fake_set_t *s = find_or_create_set(f, name);
    if (!s) { return MT_ERR_NOMEM; }

    if (!cidr) { cidr = (uint8_t)(iplen * 8u); }
    for (size_t i = 0; i < s->n; i++) {
        if (s->entries[i].iplen == iplen && s->entries[i].cidr == cidr &&
            memcmp(s->entries[i].ip, ip, iplen) == 0) {
            if (!replace) { return MT_ERR_EXIST; }
            s->entries[i].has_timeout = has_timeout;
            s->entries[i].timeout = timeout;
            return MT_OK;
        }
    }

    if (s->n + 1 > s->cap) {
        size_t newcap = s->cap == 0 ? 8 : s->cap * 2;
        fake_entry_t *tmp = realloc(s->entries, newcap * sizeof(*tmp));
        if (!tmp) { return MT_ERR_NOMEM; }
        s->entries = tmp;
        s->cap = newcap;
    }
    fake_entry_t *e = &s->entries[s->n++];
    memset(e, 0, sizeof(*e));
    memcpy(e->ip, ip, iplen);
    e->iplen = iplen;
    e->cidr = cidr;
    e->has_timeout = has_timeout;
    e->timeout = timeout;
    return MT_OK;
}

static mt_err_t fake_del(mt_ipset_nl_t *self, const char *name, const uint8_t *ip, uint8_t iplen,
                         uint8_t cidr) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_DEL;
    snprintf(call.name, sizeof(call.name), "%s", name);
    memcpy(call.ip, ip, iplen);
    call.iplen = iplen;
    call.cidr = cidr;
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_DEL, &forced)) { return forced; }

    fake_set_t *s = find_set(f, name);
    if (!s) { return MT_OK; } /* "entry not present" swallowed, matches Go IPSET_ERR_EXIST swallow */

    if (!cidr) { cidr = (uint8_t)(iplen * 8u); }
    for (size_t i = 0; i < s->n; i++) {
        if (s->entries[i].iplen == iplen && s->entries[i].cidr == cidr &&
            memcmp(s->entries[i].ip, ip, iplen) == 0) {
            for (size_t k = i; k + 1 < s->n; k++) { s->entries[k] = s->entries[k + 1]; }
            s->n--;
            return MT_OK;
        }
    }
    return MT_OK;
}

static mt_err_t fake_test(mt_ipset_nl_t *self, const char *name, const uint8_t *ip,
                          uint8_t iplen, bool *out) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    *out = false;
    fake_ipset_call_t call = {.kind = FAKE_IPSET_CALL_TEST, .iplen = iplen};
    snprintf(call.name, sizeof(call.name), "%s", name);
    memcpy(call.ip, ip, iplen);
    log_call(f, &call);
    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_TEST, &forced)) { return forced; }
    fake_set_t *s = find_set(f, name);
    if (!s || !s->exists) { return MT_ERR_NOENT; }
    for (size_t i = 0; i < s->n; i++) {
        const fake_entry_t *entry = &s->entries[i];
        if (entry->iplen != iplen || entry->cidr > iplen * 8u) { continue; }
        unsigned bytes = entry->cidr / 8u, bits = entry->cidr % 8u;
        if (memcmp(entry->ip, ip, bytes)) { continue; }
        if (bits && ((entry->ip[bytes] ^ ip[bytes]) & (uint8_t)(0xffu << (8u - bits)))) {
            continue;
        }
        *out = true;
        break;
    }
    return MT_OK;
}

static mt_err_t fake_list4(mt_ipset_nl_t *self, const char *name, mt_ipset_entry4_t **out,
                           size_t *out_n) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_LIST;
    snprintf(call.name, sizeof(call.name), "%s", name);
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_LIST, &forced)) { return forced; }

    *out = NULL;
    *out_n = 0;
    fake_set_t *s = find_set(f, name);
    if (!s || !s->exists || s->n == 0) { return MT_OK; }

    mt_ipset_entry4_t *arr = calloc(s->n, sizeof(*arr));
    if (!arr) { return MT_ERR_NOMEM; }
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) {
        if (s->entries[i].iplen != 4) { continue; }
        memcpy(arr[n].subnet.addr, s->entries[i].ip, 4);
        arr[n].subnet.cidr = s->entries[i].cidr;
        arr[n].has_timeout = s->entries[i].has_timeout;
        arr[n].timeout = s->entries[i].timeout;
        n++;
    }
    *out = arr;
    *out_n = n;
    return MT_OK;
}

static mt_err_t fake_list6(mt_ipset_nl_t *self, const char *name, mt_ipset_entry6_t **out,
                           size_t *out_n) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {0};
    call.kind = FAKE_IPSET_CALL_LIST;
    snprintf(call.name, sizeof(call.name), "%s", name);
    log_call(f, &call);

    mt_err_t forced;
    if (consume_failure(f, FAKE_IPSET_CALL_LIST, &forced)) { return forced; }

    *out = NULL;
    *out_n = 0;
    fake_set_t *s = find_set(f, name);
    if (!s || !s->exists || s->n == 0) { return MT_OK; }

    mt_ipset_entry6_t *arr = calloc(s->n, sizeof(*arr));
    if (!arr) { return MT_ERR_NOMEM; }
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) {
        if (s->entries[i].iplen != 16) { continue; }
        memcpy(arr[n].subnet.addr, s->entries[i].ip, 16);
        arr[n].subnet.cidr = s->entries[i].cidr;
        arr[n].has_timeout = s->entries[i].has_timeout;
        arr[n].timeout = s->entries[i].timeout;
        n++;
    }
    *out = arr;
    *out_n = n;
    return MT_OK;
}

static mt_err_t fake_describe(mt_ipset_nl_t *self, const char *name, mt_ipset_params_t *out) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {.kind = FAKE_IPSET_CALL_DESCRIBE};
    snprintf(call.name, sizeof(call.name), "%s", name); log_call(f, &call);
    mt_err_t err;
    if (consume_failure(f, call.kind, &err)) { return err; }
    fake_set_t *s = find_set(f, name);
    if (!s || !s->exists) { return MT_ERR_NOENT; }
    *out = s->params;
    return MT_OK;
}

static mt_err_t fake_create_exclusive(mt_ipset_nl_t *self, const char *name,
                                      const mt_ipset_params_t *params) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {.kind = FAKE_IPSET_CALL_CREATE_EXCLUSIVE, .params = *params};
    snprintf(call.name, sizeof(call.name), "%s", name); log_call(f, &call);
    mt_err_t err;
    if (consume_failure(f, call.kind, &err)) { return err; }
    if (strlen(name) >= MT_IPSET_NAME_SIZE) { return MT_ERR_INVAL; }
    fake_set_t *s = find_or_create_set(f, name);
    if (!s) { return MT_ERR_NOMEM; }
    if (s->exists) { return MT_ERR_EXIST; }
    s->exists = true; s->n = 0; s->params = *params;
    return MT_OK;
}

static mt_err_t fake_swap(mt_ipset_nl_t *self, const char *name, const char *other) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    fake_ipset_call_t call = {.kind = FAKE_IPSET_CALL_SWAP};
    snprintf(call.name, sizeof(call.name), "%s", name);
    snprintf(call.other, sizeof(call.other), "%s", other); log_call(f, &call);
    mt_err_t err;
    if (consume_failure(f, call.kind, &err)) { return err; }
    fake_set_t *a = find_set(f, name), *b = find_set(f, other);
    if (!a || !b || !a->exists || !b->exists) { return MT_ERR_NOENT; }
    if (a->params.family != b->params.family || strcmp(a->params.type, b->params.type) ||
        a->params.revision != b->params.revision) { return MT_ERR_INVAL; }
    fake_entry_t *entries = a->entries; size_t n = a->n, cap = a->cap;
    mt_ipset_params_t params = a->params;
    a->entries = b->entries; a->n = b->n; a->cap = b->cap; a->params = b->params;
    b->entries = entries; b->n = n; b->cap = cap; b->params = params;
    return MT_OK;
}

static void fake_destroy_self(mt_ipset_nl_t *self) {
    mt_fake_ipset_nl_t *f = (mt_fake_ipset_nl_t *)self;
    if (!f) { return; }
    for (size_t i = 0; i < f->n_sets; i++) { free(f->sets[i].entries); }
    free(f->sets);
    free(f->calls);
    free(f);
}

static const mt_ipset_nl_ops_t k_fake_ops = {
    .create = fake_create,
    .destroy = fake_destroy,
    .add = fake_add,
    .del = fake_del,
    .test = fake_test,
    .list4 = fake_list4,
    .list6 = fake_list6,
    .describe = fake_describe,
    .create_exclusive = fake_create_exclusive,
    .swap = fake_swap,
    .destroy_self = fake_destroy_self,
};

mt_fake_ipset_nl_t *mt_fake_ipset_nl_new(void) {
    mt_fake_ipset_nl_t *f = calloc(1, sizeof(*f));
    if (!f) { return NULL; }
    f->base.ops = &k_fake_ops;
    return f;
}

mt_ipset_nl_t *mt_fake_ipset_nl_as_transport(mt_fake_ipset_nl_t *f) {
    return &f->base;
}

const fake_ipset_call_t *mt_fake_ipset_nl_calls(const mt_fake_ipset_nl_t *f, size_t *out_n) {
    *out_n = f->n_calls;
    return f->calls;
}

bool mt_fake_ipset_nl_set_exists(const mt_fake_ipset_nl_t *f, const char *name) {
    for (size_t i = 0; i < f->n_sets; i++) {
        if (strcmp(f->sets[i].name, name) == 0) { return f->sets[i].exists; }
    }
    return false;
}

size_t mt_fake_ipset_nl_entry_count(const mt_fake_ipset_nl_t *f, const char *name) {
    for (size_t i = 0; i < f->n_sets; i++) {
        if (strcmp(f->sets[i].name, name) == 0) { return f->sets[i].n; }
    }
    return 0;
}

void mt_fake_ipset_nl_fail_next(mt_fake_ipset_nl_t *f, fake_ipset_call_kind_t kind, mt_err_t err) {
    mt_fake_ipset_nl_fail_after(f, kind, 0, err);
}

void mt_fake_ipset_nl_fail_after(mt_fake_ipset_nl_t *f, fake_ipset_call_kind_t kind,
                                 size_t skip, mt_err_t err) {
    for (size_t i = 0; i < 16; i++) {
        if (f->faults[i].active) { continue; }
        f->faults[i].active = true; f->faults[i].kind = kind;
        f->faults[i].skip = skip; f->faults[i].err = err; return;
    }
    abort(); /* test bug: exhausted fault queue */
}

void mt_fake_ipset_nl_observe(mt_fake_ipset_nl_t *f,
    void (*observer)(mt_fake_ipset_nl_t *, const fake_ipset_call_t *, void *), void *ud) {
    f->observer = observer; f->observer_ud = ud;
}

size_t mt_fake_ipset_nl_set_count(const mt_fake_ipset_nl_t *f) {
    size_t n = 0;
    for (size_t i = 0; i < f->n_sets; i++) { if (f->sets[i].exists) { n++; } }
    return n;
}

mt_err_t mt_fake_ipset_nl_set_params(mt_fake_ipset_nl_t *f, const char *name,
                                      const mt_ipset_params_t *params) {
    fake_set_t *s = find_set(f, name);
    if (!s || !s->exists) { return MT_ERR_NOENT; }
    s->params = *params; return MT_OK;
}
