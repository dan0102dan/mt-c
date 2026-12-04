/* Exercise the production refresh state machine with a deterministic clock,
 * plus an opt-in real-kernel test run in a fresh netns by check-netfilter. */
#include "greatest.h"
#include "fake_ipset_nl.h"
#include "magitrickle/rand.h"

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static bool controlled_clock = true;
static time_t clock_seconds = 1000;
static int refresh_clock_gettime(clockid_t id, struct timespec *out) {
    if (!controlled_clock) { return clock_gettime(id, out); }
    out->tv_sec = clock_seconds; out->tv_nsec = 0; return 0;
}
#define clock_gettime refresh_clock_gettime
#include "../../src/netfilter/ipset.c"
#undef clock_gettime

static mt_ipset_entry4_t entry4(uint8_t last, uint32_t ttl) {
    mt_ipset_entry4_t e = {.subnet = {.addr = {192, 0, 2, last}, .cidr = 32},
                           .has_timeout = ttl != 0, .timeout = ttl};
    return e;
}
static mt_ipset_entry6_t entry6(uint8_t last, uint32_t ttl) {
    mt_ipset_entry6_t e = {.subnet = {.addr = {0x20, 1, 0x0d, 0xb8}, .cidr = 128},
                           .has_timeout = ttl != 0, .timeout = ttl};
    e.subnet.addr[15] = last; return e;
}

static mt_ipset_t *setup(mt_fake_ipset_nl_t **out) {
    clock_seconds = 1000;
    *out = mt_fake_ipset_nl_new();
    if (!*out) { return NULL; }
    mt_ipset_t *set = mt_ipset_new(mt_fake_ipset_nl_as_transport(*out), "live");
    if (!set || mt_ipset_enable(set) != MT_OK) { mt_ipset_free(set); return NULL; }
    mt_ipset_entry4_t old4 = entry4(1, 90); mt_ipset_entry6_t old6 = entry6(1, 120);
    if (mt_ipset_add4(set, old4.subnet, &old4.timeout) != MT_OK ||
        mt_ipset_add6(set, old6.subnet, &old6.timeout) != MT_OK) { mt_ipset_free(set); return NULL; }
    return set;
}

static int expect_live(mt_ipset_t *set, uint8_t last4, uint8_t last6) {
    mt_ipset_entry4_t *a = NULL; mt_ipset_entry6_t *b = NULL; size_t na = 0, nb = 0;
    ASSERT_EQ(MT_OK, mt_ipset_list4(set, &a, &na)); ASSERT_EQ(MT_OK, mt_ipset_list6(set, &b, &nb));
    ASSERT_EQ(1u, na); ASSERT_EQ(1u, nb);
    ASSERT_EQ(last4, a[0].subnet.addr[3]); ASSERT_EQ(last6, b[0].subnet.addr[15]);
    free(a); free(b); PASS();
}

typedef struct watch_fill { bool bad, saw_swap; size_t adds, swaps; } watch_fill_t;
static void observe_fill(mt_fake_ipset_nl_t *f, const fake_ipset_call_t *call, void *ud) {
    watch_fill_t *w = ud;
    if (call->kind == FAKE_IPSET_CALL_ADD) {
        w->adds++;
        if (!strncmp(call->name, "live", 4) || w->saw_swap ||
            mt_fake_ipset_nl_entry_count(f, "live_4") != 1 ||
            mt_fake_ipset_nl_entry_count(f, "live_6") != 1) { w->bad = true; }
    } else if (call->kind == FAKE_IPSET_CALL_SWAP) {
        w->saw_swap = true; w->swaps++;
        if (w->adds != 5) { w->bad = true; }
    } else if (call->kind == FAKE_IPSET_CALL_CREATE_EXCLUSIVE) {
        if (strlen(call->name) >= MT_IPSET_NAME_SIZE || strcmp(call->params.type, "hash:net") ||
            call->params.default_timeout != 300 || call->params.maxelem != 12345 ||
            call->params.hashsize != 2048) { w->bad = true; }
    }
}

TEST complete_fill_precedes_both_swaps_and_preserves_creation_params(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_params_t p = {.type = "hash:net", .family = AF_INET, .default_timeout = 300,
                            .hashsize = 2048, .maxelem = 12345};
    ASSERT_EQ(MT_OK, mt_fake_ipset_nl_set_params(f, "live_4", &p));
    p.family = AF_INET6; ASSERT_EQ(MT_OK, mt_fake_ipset_nl_set_params(f, "live_6", &p));
    mt_ipset_entry4_t a[] = {entry4(2, 60), entry4(3, 0), entry4(4, 100)};
    mt_ipset_entry6_t b[] = {entry6(2, 70), entry6(3, 0)};
    watch_fill_t w = {0}; mt_fake_ipset_nl_observe(f, observe_fill, &w);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, a, 3, b, 2));
    mt_fake_ipset_nl_observe(f, NULL, NULL);
    ASSERT_FALSE(w.bad); ASSERT_EQ(5u, w.adds); ASSERT_EQ(2u, w.swaps);
    ASSERT_EQ(3u, mt_fake_ipset_nl_entry_count(f, "live_4"));
    ASSERT_EQ(2u, mt_fake_ipset_nl_entry_count(f, "live_6"));
    ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f));
    ASSERT_EQ(MT_OK, set->nl->ops->describe(set->nl, "live_6", &p));
    ASSERT_EQ(AF_INET6, p.family); ASSERT_EQ(12345u, p.maxelem); ASSERT_EQ(2048u, p.hashsize);
    mt_ipset_free(set); PASS();
}

TEST every_precommit_failure_leaves_both_live_sets_unchanged(void) {
    const struct { fake_ipset_call_kind_t kind; size_t skip; } failures[] = {
        {FAKE_IPSET_CALL_LIST, 0}, {FAKE_IPSET_CALL_LIST, 1},
        {FAKE_IPSET_CALL_DESCRIBE, 0}, {FAKE_IPSET_CALL_DESCRIBE, 1},
        {FAKE_IPSET_CALL_CREATE_EXCLUSIVE, 0}, {FAKE_IPSET_CALL_CREATE_EXCLUSIVE, 1},
        {FAKE_IPSET_CALL_ADD, 0}, {FAKE_IPSET_CALL_ADD, 1},
        {FAKE_IPSET_CALL_ADD, 2}, {FAKE_IPSET_CALL_ADD, 3}, {FAKE_IPSET_CALL_SWAP, 0},
    };
    for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); i++) {
        mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
        mt_ipset_entry4_t a[] = {entry4(2, 60), entry4(3, 0)};
        mt_ipset_entry6_t b[] = {entry6(2, 70), entry6(3, 0)};
        mt_fake_ipset_nl_fail_after(f, failures[i].kind, failures[i].skip, MT_ERR_IO);
        ASSERT_EQ(MT_ERR_IO, mt_ipset_replace(set, a, 2, b, 2));
        CHECK_CALL(expect_live(set, 1, 1)); ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f));
        mt_ipset_free(set);
    }
    PASS();
}

TEST failed_second_swap_rolls_back_first(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_entry4_t a = entry4(2, 60); mt_ipset_entry6_t b = entry6(2, 70);
    mt_fake_ipset_nl_fail_after(f, FAKE_IPSET_CALL_SWAP, 1, MT_ERR_IO);
    ASSERT_EQ(MT_ERR_IO, mt_ipset_replace(set, &a, 1, &b, 1));
    CHECK_CALL(expect_live(set, 1, 1)); ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f));
    size_t n; const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n); size_t swaps = 0;
    for (size_t i = 0; i < n; i++) { if (calls[i].kind == FAKE_IPSET_CALL_SWAP) { swaps++; } }
    ASSERT_EQ(3u, swaps);
    mt_ipset_free(set); PASS();
}

TEST failed_rollback_keeps_old_copy_and_recovers_before_dns_write(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_entry4_t a = entry4(2, 60); mt_ipset_entry6_t b = entry6(2, 70);
    mt_fake_ipset_nl_fail_after(f, FAKE_IPSET_CALL_SWAP, 1, MT_ERR_IO);
    mt_fake_ipset_nl_fail_after(f, FAKE_IPSET_CALL_SWAP, 2, MT_ERR_IO);
    ASSERT_EQ(MT_ERR_STATE, mt_ipset_replace(set, &a, 1, &b, 1));
    CHECK_CALL(expect_live(set, 2, 1)); ASSERT_EQ(3u, mt_fake_ipset_nl_set_count(f));
    ASSERT(set->rollback4); ASSERT(set->staging4[0]);
    mt_fake_ipset_nl_fail_next(f, FAKE_IPSET_CALL_SWAP, MT_ERR_IO);
    ASSERT_EQ(MT_ERR_AGAIN, mt_ipset_add4(set, entry4(1, 0).subnet, NULL));
    ASSERT_EQ(MT_OK, mt_ipset_add4(set, entry4(1, 0).subnet, NULL));
    CHECK_CALL(expect_live(set, 1, 1)); ASSERT_FALSE(set->rollback4);
    ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f));
    mt_ipset_free(set); PASS();
}

TEST cleanup_failure_is_retried_without_reverting_successful_apply(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_entry4_t a = entry4(2, 60); mt_ipset_entry6_t b = entry6(2, 70);
    mt_fake_ipset_nl_fail_next(f, FAKE_IPSET_CALL_DESTROY, MT_ERR_IO);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1));
    CHECK_CALL(expect_live(set, 2, 2)); ASSERT_EQ(3u, mt_fake_ipset_nl_set_count(f));
    char pending[MT_IPSET_NAME_SIZE]; memcpy(pending, set->staging4, sizeof(pending));
    ASSERT(pending[0]);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1));
    ASSERT_FALSE(mt_fake_ipset_nl_set_exists(f, pending));
    ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f));
    mt_ipset_free(set); PASS();
}

typedef struct collision_state { bool installed; char name[64]; } collision_state_t;
static void install_collision(mt_fake_ipset_nl_t *f, const fake_ipset_call_t *call, void *ud) {
    collision_state_t *c = ud;
    if (call->kind != FAKE_IPSET_CALL_CREATE_EXCLUSIVE || c->installed) { return; }
    c->installed = true; memcpy(c->name, call->name, sizeof(c->name));
    mt_ipset_nl_t *nl = mt_fake_ipset_nl_as_transport(f);
    (void)nl->ops->create(nl, call->name, AF_INET, 300);
    mt_ipset_entry4_t sentinel = entry4(99, 0);
    (void)nl->ops->add(nl, call->name, sentinel.subnet.addr, 4, 32, true, 0, true);
}
TEST exclusive_collision_never_adopts_or_destroys_foreign_set(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_entry4_t a = entry4(2, 60); mt_ipset_entry6_t b = entry6(2, 70);
    collision_state_t c = {0}; mt_fake_ipset_nl_observe(f, install_collision, &c);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1));
    mt_fake_ipset_nl_observe(f, NULL, NULL);
    ASSERT(c.installed); ASSERT_EQ(1u, mt_fake_ipset_nl_entry_count(f, c.name));
    size_t n; const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n);
    for (size_t i = 0; i < n; i++) {
        if (calls[i].kind == FAKE_IPSET_CALL_DESTROY || calls[i].kind == FAKE_IPSET_CALL_SWAP) {
            ASSERT(strcmp(calls[i].name, c.name)); ASSERT(strcmp(calls[i].other, c.name));
        }
    }
    ASSERT_EQ(MT_OK, mt_ipset_disable(set)); ASSERT(mt_fake_ipset_nl_set_exists(f, c.name));
    mt_ipset_free(set); PASS();
}

static void advance_before_fill(mt_fake_ipset_nl_t *f, const fake_ipset_call_t *call, void *ud) {
    (void)f; (void)ud;
    if (call->kind == FAKE_IPSET_CALL_CREATE_EXCLUSIVE) { clock_seconds += 2; }
}
TEST staging_uses_remaining_ttl_and_never_turns_expired_dns_into_permanent(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    mt_ipset_entry4_t a[] = {entry4(2, 2), entry4(3, 10), entry4(4, 0)};
    mt_ipset_entry6_t b = entry6(1, 30); /* unchanged old family */
    mt_fake_ipset_nl_observe(f, advance_before_fill, NULL);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, a, 3, &b, 1));
    mt_fake_ipset_nl_observe(f, NULL, NULL);
    mt_ipset_entry4_t *out; size_t n;
    ASSERT_EQ(MT_OK, mt_ipset_list4(set, &out, &n)); ASSERT_EQ(2u, n);
    ASSERT_EQ(3u, out[0].subnet.addr[3]); ASSERT_EQ(8u, out[0].timeout);
    ASSERT_EQ(4u, out[1].subnet.addr[3]); ASSERT_EQ(0u, out[1].timeout);
    free(out); mt_ipset_free(set); PASS();
}

TEST retained_permanent_and_longer_ttls_need_no_staging(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    ASSERT_EQ(MT_OK, mt_ipset_add4(set, entry4(1, 0).subnet, NULL));
    mt_ipset_entry4_t a = entry4(1, 60); a.subnet.cidr = 0; /* implicit host = /32 */
    mt_ipset_entry6_t b = entry6(1, 30); b.subnet.cidr = 0;
    size_t before; (void)mt_fake_ipset_nl_calls(f, &before);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1));
    size_t n; const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n);
    ASSERT_EQ(before + 2, n);
    for (size_t i = before; i < n; i++) { ASSERT_EQ(FAKE_IPSET_CALL_LIST, calls[i].kind); }
    mt_ipset_free(set); PASS();
}

TEST zero_monotonic_time_is_valid_and_names_respect_kernel_bound(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    clock_seconds = 0;
    mt_ipset_entry4_t a = entry4(2, 60); mt_ipset_entry6_t b = entry6(2, 70);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1)); CHECK_CALL(expect_live(set, 2, 2));
    size_t n; const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n);
    for (size_t i = 0; i < n; i++) {
        if (calls[i].kind == FAKE_IPSET_CALL_CREATE_EXCLUSIVE) { ASSERT_EQ(30u, strlen(calls[i].name)); }
    }
    mt_ipset_free(set); clock_seconds = 1000;
    f = mt_fake_ipset_nl_new(); ASSERT(f);
    char name[MT_IPSET_NAME_SIZE]; memset(name, 'x', sizeof(name)); name[29] = '\0';
    set = mt_ipset_new(mt_fake_ipset_nl_as_transport(f), name); ASSERT(set);
    ASSERT_EQ(31u, strlen(mt_ipset_name4(set))); mt_ipset_free(set);
    f = mt_fake_ipset_nl_new(); ASSERT(f); name[29] = 'x'; name[30] = '\0';
    ASSERT(mt_ipset_new(mt_fake_ipset_nl_as_transport(f), name) == NULL);
    PASS();
}

TEST empty_refresh_replaces_both_sets_without_destroying_live_names(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, NULL, 0, NULL, 0));
    ASSERT(mt_fake_ipset_nl_set_exists(f, "live_4")); ASSERT(mt_fake_ipset_nl_set_exists(f, "live_6"));
    ASSERT_EQ(0u, mt_fake_ipset_nl_entry_count(f, "live_4"));
    ASSERT_EQ(0u, mt_fake_ipset_nl_entry_count(f, "live_6"));
    ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f)); mt_ipset_free(set); PASS();
}

TEST large_refresh_counts_bound_live_changes_to_two_swaps(void) {
    mt_fake_ipset_nl_t *f; mt_ipset_t *set = setup(&f); ASSERT(set);
    enum { count = 1000 };
    mt_ipset_entry4_t *a = calloc(count, sizeof(*a)); ASSERT(a);
    for (size_t i = 0; i < count; i++) {
        a[i].subnet = (mt_ipv4_subnet_t){.addr = {198, 18, (uint8_t)(i >> 8), (uint8_t)i}, .cidr = 32};
    }
    mt_ipset_entry6_t b = entry6(2, 0); size_t before;
    (void)mt_fake_ipset_nl_calls(f, &before);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, a, count, &b, 1));
    size_t n, adds = 0, swaps = 0, creates = 0, deletes = 0;
    const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n);
    for (size_t i = before; i < n; i++) {
        adds += calls[i].kind == FAKE_IPSET_CALL_ADD;
        swaps += calls[i].kind == FAKE_IPSET_CALL_SWAP;
        creates += calls[i].kind == FAKE_IPSET_CALL_CREATE_EXCLUSIVE;
        deletes += calls[i].kind == FAKE_IPSET_CALL_DEL;
    }
    ASSERT_EQ(count + 1u, adds); ASSERT_EQ(2u, swaps); ASSERT_EQ(2u, creates); ASSERT_EQ(0u, deletes);
    free(a); mt_ipset_free(set); PASS();
}

/* CI explicitly runs this binary under sudo unshare --net. The environment
 * switch never converts an unavailable kernel into a successful test. */
TEST real_kernel_referenced_sets_ttl_and_failed_fill(void) {
    if (!getenv("MT_TEST_REAL_IPSET")) { SKIPm("run with MT_TEST_REAL_IPSET=1 inside a fresh network namespace"); }
    controlled_clock = false;
    mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
    mt_ipset_t *set = mt_ipset_new(nl, "mt_swap_it"); ASSERT(set);
    ASSERT_EQ(MT_OK, mt_ipset_enable(set));
    mt_ipset_entry4_t a = entry4(1, 0); mt_ipset_entry6_t b = entry6(1, 0);
    ASSERT_EQ(MT_OK, mt_ipset_add4(set, a.subnet, NULL));
    ASSERT_EQ(MT_OK, mt_ipset_add6(set, b.subnet, NULL));
    ASSERT_EQ(0, system("iptables -t mangle -A OUTPUT -m set --match-set mt_swap_it_4 dst -j MARK --set-mark 7"));
    ASSERT_EQ(0, system("ip6tables -t mangle -A OUTPUT -m set --match-set mt_swap_it_6 dst -j MARK --set-mark 7"));
    mt_ipset_params_t original, after;
    ASSERT_EQ(MT_OK, nl->ops->describe(nl, "mt_swap_it_4", &original));
    a = entry4(2, 60); b = entry6(2, 90);
    ASSERT_EQ(MT_OK, mt_ipset_replace(set, &a, 1, &b, 1));
    CHECK_CALL(expect_live(set, 2, 2));
    ASSERT_EQ(MT_OK, nl->ops->describe(nl, "mt_swap_it_4", &after));
    ASSERT_EQ(original.family, after.family); ASSERT_EQ(original.revision, after.revision);
    ASSERT_STR_EQ(original.type, after.type); ASSERT_EQ(original.maxelem, after.maxelem);
    ASSERT_EQ(original.default_timeout, after.default_timeout); ASSERT_EQ(original.hashsize, after.hashsize);
    mt_ipset_entry4_t *out; size_t n;
    ASSERT_EQ(MT_OK, mt_ipset_list4(set, &out, &n)); ASSERT_EQ(1u, n);
    ASSERT(out[0].has_timeout && out[0].timeout > 0 && out[0].timeout <= 60); free(out);
    ASSERT_EQ(0, system("ipset test mt_swap_it_4 192.0.2.2 && ipset test mt_swap_it_6 2001:db8::2"));
    ASSERT_EQ(0, system("iptables -t mangle -D OUTPUT -m set --match-set mt_swap_it_4 dst -j MARK --set-mark 7"));
    ASSERT_EQ(0, system("ip6tables -t mangle -D OUTPUT -m set --match-set mt_swap_it_6 dst -j MARK --set-mark 7"));
    ASSERT_EQ(MT_OK, mt_ipset_disable(set));
    /* A real kernel maxelem rejection occurs after one staging ADD succeeds. */
    original.maxelem = 1;
    ASSERT_EQ(MT_OK, nl->ops->create_exclusive(nl, "mt_swap_it_4", &original));
    original.family = AF_INET6;
    ASSERT_EQ(MT_OK, nl->ops->create_exclusive(nl, "mt_swap_it_6", &original));
    set->enabled = true;
    a = entry4(1, 0); b = entry6(1, 0);
    ASSERT_EQ(MT_OK, mt_ipset_add4(set, a.subnet, NULL));
    ASSERT_EQ(MT_OK, mt_ipset_add6(set, b.subnet, NULL));
    mt_ipset_entry4_t too_many[] = {entry4(2, 0), entry4(3, 0)};
    ASSERT(mt_ipset_replace(set, too_many, 2, &b, 1) != MT_OK);
    CHECK_CALL(expect_live(set, 1, 1));
    ASSERT(!set->staging4[0] && !set->staging6[0]);
    ASSERT_EQ(MT_OK, mt_ipset_disable(set)); mt_ipset_free(set);
    controlled_clock = true; PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(complete_fill_precedes_both_swaps_and_preserves_creation_params);
    RUN_TEST(every_precommit_failure_leaves_both_live_sets_unchanged);
    RUN_TEST(failed_second_swap_rolls_back_first);
    RUN_TEST(failed_rollback_keeps_old_copy_and_recovers_before_dns_write);
    RUN_TEST(cleanup_failure_is_retried_without_reverting_successful_apply);
    RUN_TEST(exclusive_collision_never_adopts_or_destroys_foreign_set);
    RUN_TEST(staging_uses_remaining_ttl_and_never_turns_expired_dns_into_permanent);
    RUN_TEST(retained_permanent_and_longer_ttls_need_no_staging);
    RUN_TEST(zero_monotonic_time_is_valid_and_names_respect_kernel_bound);
    RUN_TEST(empty_refresh_replaces_both_sets_without_destroying_live_names);
    RUN_TEST(large_refresh_counts_bound_live_changes_to_two_swaps);
    RUN_TEST(real_kernel_referenced_sets_ttl_and_failed_fill);
    GREATEST_MAIN_END();
}
