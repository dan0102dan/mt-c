/* High-level IPSet wrapper — port of utils/netfilterTools/ipset.go's
 * IPSet type (Enable/Disable/Add/Del/List gating). Go guards every method
 * with atomic.Bool + sync.Mutex because multiple goroutines can share one
 * *IPSet; this port has no internal locking, matching the single-thread
 * (or single owning worker thread) model established for the whole
 * netfilter layer in Phase 5 (decisions.md D-17/D-19/D-20).
 */
#include "magitrickle/ipset.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "magitrickle/log.h"
#include "magitrickle/lookup.h"
#include "magitrickle/rand.h"

#define MT_IPSET_DEFAULT_TIMEOUT 300u /* matches Go's ipsetCreate: 300s */

struct mt_ipset {
    mt_ipset_nl_t *nl;
    char *name4; /* name + "_4" */
    char *name6; /* name + "_6" */
    bool enabled;
    /* Nonempty names are proof of our successful exclusive CREATE, never
     * inferred from a prefix. Retain them when cleanup/rollback fails. */
    char staging4[MT_IPSET_NAME_SIZE], staging6[MT_IPSET_NAME_SIZE];
    bool rollback4;

};

static mt_err_t cleanup_staging(mt_ipset_t *r) {
    mt_err_t err = MT_OK;
    char *names[] = {r->staging4, r->staging6};
    for (size_t i = 0; i < 2; i++) {
        if (!names[i][0] || (i == 0 && r->rollback4)) { continue; }
        mt_err_t e = r->nl->ops->destroy(r->nl, names[i]);
        if (e == MT_OK) { names[i][0] = '\0'; }
        else {
            MT_WARN("ipset staging cleanup %s failed: %s", names[i], mt_err_str(e));
            if (err == MT_OK) { err = e; }
        }
    }
    return err;
}

static mt_err_t recover_staging(mt_ipset_t *r) {
    if (r->rollback4) {
        mt_err_t err = r->nl->ops->swap(r->nl, r->name4, r->staging4);
        if (err != MT_OK) {
            MT_ERROR("ipset rollback %s from %s failed: %s", r->name4, r->staging4, mt_err_str(err));
            return MT_ERR_STATE;
        }
        r->rollback4 = false;
    }
    return cleanup_staging(r);
}

static char *concat(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    char *out = malloc(la + lb + 1);
    if (!out) { return NULL; }
    memcpy(out, a, la);
    memcpy(out + la, b, lb);
    out[la + lb] = '\0';
    return out;
}

mt_ipset_t *mt_ipset_new(mt_ipset_nl_t *nl, const char *name) {
    if (!nl || !name || strlen(name) + 2 >= MT_IPSET_NAME_SIZE) {
        mt_ipset_nl_free(nl); return NULL;
    }
    mt_ipset_t *r = calloc(1, sizeof(*r));
    if (!r) { mt_ipset_nl_free(nl); return NULL; }
    r->nl = nl;
    r->name4 = concat(name, "_4");
    r->name6 = concat(name, "_6");
    if (!r->name4 || !r->name6) {
        free(r->name4);
        free(r->name6);
        mt_ipset_nl_free(nl);
        free(r);
        return NULL;
    }
    return r;
}

void mt_ipset_free(mt_ipset_t *r) {
    if (!r) { return; }
    (void)recover_staging(r);
    free(r->name4);
    free(r->name6);
    mt_ipset_nl_free(r->nl);
    free(r);
}

bool mt_ipset_enabled(const mt_ipset_t *r) {
    return r->enabled;
}

const char *mt_ipset_name4(const mt_ipset_t *r) {
    return r->name4;
}

const char *mt_ipset_name6(const mt_ipset_t *r) {
    return r->name6;
}

static mt_err_t ipset_destroy_both(mt_ipset_t *r) {
    mt_err_t e4 = r->nl->ops->destroy(r->nl, r->name4);
    mt_err_t e6 = r->nl->ops->destroy(r->nl, r->name6);
    if (e4 != MT_OK) { return e4; }
    return e6;
}

static mt_err_t ipset_create_both(mt_ipset_t *r) {
    mt_err_t err = r->nl->ops->create(r->nl, r->name4, AF_INET, MT_IPSET_DEFAULT_TIMEOUT);
    if (err != MT_OK) { return err; }
    return r->nl->ops->create(r->nl, r->name6, AF_INET6, MT_IPSET_DEFAULT_TIMEOUT);
}

mt_err_t mt_ipset_enable(mt_ipset_t *r) {
    if (r->enabled) { return MT_OK; }

    mt_err_t err = ipset_destroy_both(r);
    if (err == MT_OK) { err = ipset_create_both(r); }

    if (err != MT_OK) {
        /* Matches Go's Enable(): err := r.enable(); if err != nil {
         * r.disable() } -- a best-effort destroy cleans up any partially
         * created set (e.g. "_4" succeeded, "_6" failed) rather than
         * leaking it. */
        ipset_destroy_both(r);
        return err;
    }

    r->enabled = true;
    return MT_OK;
}

mt_err_t mt_ipset_disable(mt_ipset_t *r) {
    if (!r->enabled) { return MT_OK; }
    r->enabled = false;
    r->rollback4 = false; /* deliberate teardown no longer needs old contents */
    mt_err_t err = ipset_destroy_both(r);
    mt_err_t staging_err = cleanup_staging(r);
    return err != MT_OK ? err : staging_err;
}

mt_err_t mt_ipset_add4(mt_ipset_t *r, mt_ipv4_subnet_t subnet, const uint32_t *timeout) {
    if (!r->enabled) { return MT_OK; }
    if (r->rollback4 && recover_staging(r) != MT_OK) { return MT_ERR_AGAIN; }
    uint32_t tv = timeout ? *timeout : 0;
    return r->nl->ops->add(r->nl, r->name4, subnet.addr, 4, subnet.cidr, true, tv, true);
}

mt_err_t mt_ipset_add6(mt_ipset_t *r, mt_ipv6_subnet_t subnet, const uint32_t *timeout) {
    if (!r->enabled) { return MT_OK; }
    if (r->rollback4 && recover_staging(r) != MT_OK) { return MT_ERR_AGAIN; }
    uint32_t tv = timeout ? *timeout : 0;
    return r->nl->ops->add(r->nl, r->name6, subnet.addr, 16, subnet.cidr, true, tv, true);
}

mt_err_t mt_ipset_del4(mt_ipset_t *r, mt_ipv4_subnet_t subnet) {
    if (!r->enabled) { return MT_OK; }
    if (r->rollback4 && recover_staging(r) != MT_OK) { return MT_ERR_AGAIN; }
    return r->nl->ops->del(r->nl, r->name4, subnet.addr, 4, subnet.cidr);
}

mt_err_t mt_ipset_del6(mt_ipset_t *r, mt_ipv6_subnet_t subnet) {
    if (!r->enabled) { return MT_OK; }
    if (r->rollback4 && recover_staging(r) != MT_OK) { return MT_ERR_AGAIN; }
    return r->nl->ops->del(r->nl, r->name6, subnet.addr, 16, subnet.cidr);
}

mt_err_t mt_ipset_test_address(mt_ipset_t *r, const uint8_t *ip, uint8_t iplen, bool *out) {
    if (!out) { return MT_ERR_INVAL; }
    *out = false;
    if (!r || !ip || (iplen != 4 && iplen != 16)) { return MT_ERR_INVAL; }
    if (!r->enabled) { return MT_OK; }
    if (!r->nl->ops->test) { return MT_ERR_STATE; }
    /* Observe the current public set even during pending refresh recovery;
     * diagnostics must never perform recover_staging's mutating operations. */
    return r->nl->ops->test(r->nl, iplen == 4 ? r->name4 : r->name6, ip, iplen, out);
}

mt_err_t mt_ipset_list4(mt_ipset_t *r, mt_ipset_entry4_t **out, size_t *out_n) {
    if (!r->enabled) {
        *out = NULL;
        *out_n = 0;
        return MT_OK;
    }
    return r->nl->ops->list4(r->nl, r->name4, out, out_n);
}

mt_err_t mt_ipset_list6(mt_ipset_t *r, mt_ipset_entry6_t **out, size_t *out_n) {
    if (!r->enabled) {
        *out = NULL;
        *out_n = 0;
        return MT_OK;
    }
    return r->nl->ops->list6(r->nl, r->name6, out, out_n);
}

/* ---- full-content refresh ------------------------------------------------ */

typedef struct refresh_entry {
    uint8_t address[16], cidr;
    /* Zero is permanent; otherwise absolute CLOCK_MONOTONIC seconds. */
    uint64_t deadline;
} refresh_entry_t;

typedef struct refresh_family {
    refresh_entry_t *entries;
    size_t n, capacity;
    uint8_t iplen;
    mt_lookup_t index;
    bool changed;
} refresh_family_t;

static bool monotonic_seconds(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return false; }
    *out = (uint64_t)ts.tv_sec;
    return true;
}

static void refresh_key(uint8_t *key, const uint8_t *address, uint8_t iplen, uint8_t cidr) {
    /* Kernel LIST returns /32 or /128 even when ADD omitted the CIDR. Mask
     * network addresses identically, without host-endian integer casts. */
    if (!cidr) { cidr = (uint8_t)(iplen * 8u); }
    memcpy(key, address, iplen);
    for (uint8_t i = 0; i < iplen; i++) {
        unsigned offset = (unsigned)i * 8u;
        if (offset >= cidr) { key[i] = 0; }
        else if (offset + 8u > cidr) { key[i] &= (uint8_t)(0xffu << (offset + 8u - cidr)); }
    }
    key[iplen] = cidr;
}

static mt_err_t refresh_put(refresh_family_t *f, const uint8_t *address, uint8_t cidr,
                             bool timed, uint32_t timeout, uint64_t now) {
    if (cidr > (unsigned)f->iplen * 8u) { return MT_ERR_INVAL; }
    uint8_t key[17]; refresh_key(key, address, f->iplen, cidr);
    size_t pos;
    if (!mt_lookup_get(&f->index, key, (size_t)f->iplen + 1, &pos)) {
        if (f->n >= f->capacity) { return MT_ERR_STATE; }
        pos = f->n;
        mt_err_t err = mt_lookup_put(&f->index, key, (size_t)f->iplen + 1, pos, NULL);
        if (err != MT_OK) { return err; }
        f->n++;
    }
    if (!f->entries || pos >= f->n || pos >= f->capacity) { return MT_ERR_STATE; }
    refresh_entry_t *e = &f->entries[pos];
    memcpy(e->address, key, f->iplen); e->cidr = key[f->iplen];
    /* Last desired alias wins, as successive ADD replace operations would. */
    e->deadline = timed && timeout ? now + timeout : 0;
    return MT_OK;
}

static mt_err_t refresh_keep(refresh_family_t *f, const uint8_t *address, uint8_t cidr,
                           bool timed, uint32_t timeout, uint64_t now, size_t *kept) {
    uint8_t key[17]; refresh_key(key, address, f->iplen, cidr);
    size_t pos;
    if (!mt_lookup_get(&f->index, key, (size_t)f->iplen + 1, &pos)) {
        f->changed = true; return MT_OK;
    }
    if (!f->entries || pos >= f->n || pos >= f->capacity) { return MT_ERR_STATE; }
    (*kept)++;
    refresh_entry_t *e = &f->entries[pos];
    uint64_t old = timed && timeout ? now + timeout : 0;
    if (old && (!e->deadline || e->deadline > old)) { f->changed = true; }
    else if (!old || (e->deadline && old > e->deadline)) { e->deadline = old; }
    return MT_OK;
}

static mt_err_t refresh_compare(mt_ipset_t *r, refresh_family_t *f) {
    size_t n = 0, kept = 0;
    mt_err_t err;
    uint64_t now;
    if (!monotonic_seconds(&now)) { return MT_ERR_IO; }
    if (f->iplen == 4) {
        mt_ipset_entry4_t *old = NULL;
        err = r->nl->ops->list4(r->nl, r->name4, &old, &n);
        if (err == MT_OK) {
            for (size_t i = 0; i < n && err == MT_OK; i++) {
                err = refresh_keep(f, old[i].subnet.addr, old[i].subnet.cidr,
                                     old[i].has_timeout, old[i].timeout, now, &kept);
            }
        }
        free(old);
    } else {
        mt_ipset_entry6_t *old = NULL;
        err = r->nl->ops->list6(r->nl, r->name6, &old, &n);
        if (err == MT_OK) {
            for (size_t i = 0; i < n && err == MT_OK; i++) {
                err = refresh_keep(f, old[i].subnet.addr, old[i].subnet.cidr,
                                     old[i].has_timeout, old[i].timeout, now, &kept);
            }
        }
        free(old);
    }
    if (kept != f->n) { f->changed = true; }
    return err;
}

static mt_err_t create_staging(mt_ipset_t *r, const char *live, char *owned, uint8_t iplen) {
    mt_ipset_params_t params;
    mt_err_t err = r->nl->ops->describe(r->nl, live, &params);
    if (err != MT_OK) { return err; }
    if (params.family != (iplen == 4 ? AF_INET : AF_INET6)) { return MT_ERR_STATE; }
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        uint8_t nonce[12]; char name[MT_IPSET_NAME_SIZE] = {0};
        err = mt_random_bytes(nonce, sizeof(nonce));
        if (err != MT_OK) { return err; }
        memcpy(name, "mts_", 4);
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(nonce); i++) {
            name[4 + i * 2] = hex[nonce[i] >> 4]; name[5 + i * 2] = hex[nonce[i] & 15];
        }
        name[28] = '_'; name[29] = iplen == 4 ? '4' : '6'; name[30] = '\0';
        err = r->nl->ops->create_exclusive(r->nl, name, &params);
        if (err == MT_ERR_EXIST) { continue; }
        if (err == MT_OK) { memcpy(owned, name, sizeof(name)); }
        return err;
    }
    return MT_ERR_EXIST;
}

static mt_err_t fill_staging(mt_ipset_t *r, const refresh_family_t *f, const char *name) {
    for (size_t i = 0; i < f->n; i++) {
        const refresh_entry_t *e = &f->entries[i];
        uint64_t now;
        if (!monotonic_seconds(&now)) { return MT_ERR_IO; }
        if (e->deadline && e->deadline <= now) { continue; }
        uint32_t ttl = e->deadline ? (uint32_t)(e->deadline - now) : 0;
        mt_err_t err = r->nl->ops->add(r->nl, name, e->address, f->iplen, e->cidr, true, ttl, true);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

mt_err_t mt_ipset_replace(mt_ipset_t *r, const mt_ipset_entry4_t *entries4, size_t n4,
                           const mt_ipset_entry6_t *entries6, size_t n6) {
    if (!r || (n4 && !entries4) || (n6 && !entries6)) { return MT_ERR_INVAL; }
    if (!r->enabled) { return MT_OK; }
    if (!r->nl->ops->describe || !r->nl->ops->create_exclusive || !r->nl->ops->swap) {
        return MT_ERR_STATE;
    }
    mt_err_t err = recover_staging(r);
    if (err != MT_OK) { return err; }
    refresh_family_t v4 = {.iplen = 4, .capacity = n4}, v6 = {.iplen = 16, .capacity = n6};
    uint64_t now;
    if (!monotonic_seconds(&now)) { return MT_ERR_IO; }
    v4.entries = n4 ? calloc(n4, sizeof(*v4.entries)) : NULL;
    v6.entries = n6 ? calloc(n6, sizeof(*v6.entries)) : NULL;
    if ((n4 && !v4.entries) || (n6 && !v6.entries)) { err = MT_ERR_NOMEM; goto done; }
    /* Each list is already unique except possibly for implicit host CIDRs.
     * Avoid a second live table during growth of the normalized index. */
    err = mt_lookup_reserve(&v4.index, n4);
    if (err == MT_OK) { err = mt_lookup_reserve(&v6.index, n6); }
    for (size_t i = 0; i < n4 && err == MT_OK; i++) {
        err = refresh_put(&v4, entries4[i].subnet.addr, entries4[i].subnet.cidr,
                           entries4[i].has_timeout, entries4[i].timeout, now);
    }
    for (size_t i = 0; i < n6 && err == MT_OK; i++) {
        err = refresh_put(&v6, entries6[i].subnet.addr, entries6[i].subnet.cidr,
                           entries6[i].has_timeout, entries6[i].timeout, now);
    }
    if (err == MT_OK) { err = refresh_compare(r, &v4); }
    if (err == MT_OK) { err = refresh_compare(r, &v6); }
    if (err == MT_OK && v4.changed) { err = create_staging(r, r->name4, r->staging4, 4); }
    if (err == MT_OK && v6.changed) { err = create_staging(r, r->name6, r->staging6, 16); }
    if (err == MT_OK && v4.changed) { err = fill_staging(r, &v4, r->staging4); }
    if (err == MT_OK && v6.changed) { err = fill_staging(r, &v6, r->staging6); }
    /* No live mutation above this line, including when the second family
     * cannot be described/created/filled. */
    if (err == MT_OK && v4.changed) {
        err = r->nl->ops->swap(r->nl, r->name4, r->staging4);
        r->rollback4 = err == MT_OK;
    }
    if (err == MT_OK && v6.changed) { err = r->nl->ops->swap(r->nl, r->name6, r->staging6); }
    if (err == MT_OK) { r->rollback4 = false; }
    else if (r->rollback4) {
        mt_err_t rollback = r->nl->ops->swap(r->nl, r->name4, r->staging4);
        if (rollback == MT_OK) { r->rollback4 = false; }
        else {
            MT_ERROR("ipset %s: IPv6 swap failed and IPv4 rollback failed: %s; old data in %s",
                       r->name4, mt_err_str(rollback), r->staging4);
            err = MT_ERR_STATE;
        }
    }
done:
    /* A cleanup failure after a successful swap is not an apply failure:
     * the requested contents already serve traffic. Retry exact owned names
     * before another refresh; do not make a caller roll back its model. */
    (void)cleanup_staging(r);
    mt_lookup_clear(&v4.index); mt_lookup_clear(&v6.index);
    free(v4.entries); free(v6.entries);
    return err;
}
