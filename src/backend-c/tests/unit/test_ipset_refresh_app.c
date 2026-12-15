/* Public application paths with actual ruleset sync and fake kernel sets.
 * Include the owning units only to attach an already-enabled route fixture;
 * no route operation is mocked into a success. Content-only refresh must never
 * create/destroy that live route in the first place. */
#include "greatest.h"
#include "fake_ipset_nl.h"
#include "magitrickle/app.h"
#include "magitrickle/subparse.h"
#include "magitrickle/sub_runtime.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/netfilter/ruleset.c"
static bool fail_snapshot;
static unsigned published_snapshots;
static mt_ruleset_snapshot_t *observed_snapshot_build(const mt_config_t *cfg) {
    return fail_snapshot ? NULL : mt_ruleset_snapshot_build(cfg);
}
static void observed_publish(mt_dns_pipeline_t *pipeline, mt_ruleset_snapshot_t *snapshot) {
    published_snapshots++;
    mt_dns_pipeline_set_snapshot(pipeline, snapshot);
}
static unsigned runtime_builds;
static mt_group_t *observed_runtime_build(const mt_subscription_t *sub) {
    runtime_builds++;
    return mt_sub_runtime_group(sub);
}
#define mt_sub_runtime_group observed_runtime_build
#define mt_ruleset_snapshot_build observed_snapshot_build
#define mt_dns_pipeline_set_snapshot observed_publish
#include "../../src/api/app.c"
#undef mt_dns_pipeline_set_snapshot
#undef mt_ruleset_snapshot_build
#undef mt_sub_runtime_group

typedef struct fixture {
    mt_config_t cfg;
    mt_cache_t *cache;
    mt_app_t *app;
    mt_fake_ipset_nl_t *group, *sub, *unchanged;
} fixture_t;

static mt_group_t *group_model(uint8_t last) {
    mt_group_t *g = mt_group_new();
    if (!g) { return NULL; }
    (void)mt_id_parse("aabbccdd", &g->id); g->enable = true;
    g->name = strdup("Group"); g->iface = strdup("blackhole");
    const char *types[] = {MT_RULE_SUBNET, MT_RULE_SUBNET6};
    for (size_t i = 0; i < 2; i++) {
        mt_rule_t *r = mt_rule_new(); if (!r) { mt_group_free(g); return NULL; }
        r->enable = true; r->type = strdup(types[i]);
        char pattern[64];
        snprintf(pattern, sizeof(pattern), i ? "2001:db8::%u/128" : "192.0.2.%u/32", last);
        r->rule = strdup(pattern); r->id.b[3] = (uint8_t)(i + 1);
        if (!r->type || !r->rule || mt_group_add_rule(g, r) != MT_OK) {
            mt_rule_free(r); mt_group_free(g); return NULL;
        }
    }
    return g;
}

static mt_subscription_t *subscription_model(const char *id, uint8_t last) {
    mt_subscription_t *s = mt_subscription_new(); if (!s) { return NULL; }
    (void)mt_id_parse(id, &s->id); s->enable = true;
    s->name = strdup("Subscription"); s->iface = strdup("blackhole");
    s->url = strdup("https://example.test/list");
    char text[128]; snprintf(text, sizeof(text), "IP-CIDR,192.0.2.%u/32\nIP-CIDR6,2001:db8::%u/128\n", last, last);
    if (mt_sub_parse_rules(text, &s->rules, &s->n_rules) != MT_OK) { mt_subscription_free(s); return NULL; }
    return s;
}

static mt_fake_ipset_nl_t *attach_set(mt_ruleset_t *rs, const char *name, mt_cache_t *cache) {
    mt_fake_ipset_nl_t *f = mt_fake_ipset_nl_new(); if (!f) { return NULL; }
    rs->ipset = mt_ipset_new(mt_fake_ipset_nl_as_transport(f), name);
    if (!rs->ipset || mt_ipset_enable(rs->ipset) != MT_OK) { return NULL; }
    rs->enabled = true;
    if (mt_ruleset_sync(rs, cache, 1000) != MT_OK) { return NULL; }
    return f;
}

static bool fixture_init_extra(fixture_t *f, mt_subscription_t *extra) {
    memset(f, 0, sizeof(*f));
    if (mt_config_init_defaults(&f->cfg) != MT_OK) { return false; }
    mt_group_t *g = group_model(1);
    mt_subscription_t *s = subscription_model("11223344", 1), *other = subscription_model("55667788", 9);
    if (!g || !s || !other) { return false; }
    if (mt_config_add_group(&f->cfg, g) != MT_OK || mt_config_add_subscription(&f->cfg, s) != MT_OK ||
        mt_config_add_subscription(&f->cfg, other) != MT_OK) { return false; }
    if (extra && mt_config_add_subscription(&f->cfg, extra) != MT_OK) { return false; }
    f->cache = mt_cache_create(0); if (!f->cache) { return false; }
    mt_app_deps_t deps = {.cfg = &f->cfg, .cache = f->cache};
    f->app = mt_app_create(&deps); if (!f->app) { return false; }
    f->group = attach_set(mt_app_user_group_at(f->app, 0), "group", f->cache);
    f->sub = attach_set(mt_app_subscription_ruleset_at(f->app, 0), "sub", f->cache);
    f->unchanged = attach_set(mt_app_subscription_ruleset_at(f->app, 1), "other", f->cache);
    mt_app_set_running(f->app, true);
    return f->group && f->sub && f->unchanged;
}
static bool fixture_init(fixture_t *f) { return fixture_init_extra(f, NULL); }

static void fixture_clear(fixture_t *f) {
    mt_app_destroy(f->app); mt_cache_destroy(f->cache); mt_config_clear(&f->cfg);
}

static int expect_address(mt_ruleset_t *rs, uint8_t last) {
    mt_ipset_entry4_t *a; mt_ipset_entry6_t *b; size_t na, nb;
    ASSERT_EQ(MT_OK, mt_ipset_list4(rs->ipset, &a, &na));
    ASSERT_EQ(MT_OK, mt_ipset_list6(rs->ipset, &b, &nb));
    ASSERT_EQ(1u, na); ASSERT_EQ(1u, nb);
    ASSERT_EQ(last, a[0].subnet.addr[3]); ASSERT_EQ(last, b[0].subnet.addr[15]);
    free(a); free(b); PASS();
}
static int no_live_teardown(mt_fake_ipset_nl_t *f, size_t before, const char *name) {
    size_t n; const fake_ipset_call_t *calls = mt_fake_ipset_nl_calls(f, &n);
    for (size_t i = before; i < n; i++) {
        ASSERT(calls[i].kind != FAKE_IPSET_CALL_CREATE);
        if (calls[i].kind == FAKE_IPSET_CALL_DESTROY) { ASSERT(strncmp(calls[i].name, name, strlen(name))); }
    }
    PASS();
}

TEST bulk_group_contents_keep_live_ruleset_and_route(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_ruleset_t *original = mt_app_user_group_at(f.app, 0);
    size_t before; (void)mt_fake_ipset_nl_calls(f.group, &before);
    mt_group_t **groups = calloc(1, sizeof(*groups)); ASSERT(groups); groups[0] = group_model(2); ASSERT(groups[0]);
    ASSERT_EQ(MT_OK, mt_app_replace_groups(f.app, groups, 1));
    ASSERT(original == mt_app_user_group_at(f.app, 0)); ASSERT(mt_ruleset_group(original) == f.cfg.groups[0]);
    CHECK_CALL(expect_address(original, 2)); CHECK_CALL(no_live_teardown(f.group, before, "group"));
    fixture_clear(&f); PASS();
}

TEST failed_group_fill_keeps_old_model_and_sets(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_group_t *old = f.cfg.groups[0]; mt_ruleset_t *rs = mt_app_user_group_at(f.app, 0);
    mt_group_t **groups = calloc(1, sizeof(*groups)); ASSERT(groups); groups[0] = group_model(2); ASSERT(groups[0]);
    mt_fake_ipset_nl_fail_after(f.group, FAKE_IPSET_CALL_ADD, 1, MT_ERR_IO);
    ASSERT_EQ(MT_ERR_IO, mt_app_replace_groups(f.app, groups, 1));
    ASSERT(old == f.cfg.groups[0]); ASSERT(mt_ruleset_group(rs) == old);
    CHECK_CALL(expect_address(rs, 1)); ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f.group));
    fixture_clear(&f); PASS();
}

TEST fetched_subscription_changes_only_its_contents_and_keeps_unrelated_set(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_ruleset_t *old = mt_app_subscription_ruleset_at(f.app, 0);
    mt_ruleset_t *other = mt_app_subscription_ruleset_at(f.app, 1);
    const mt_group_t *other_model = mt_ruleset_group(other);
    runtime_builds = 0;
    size_t before, unchanged_before; (void)mt_fake_ipset_nl_calls(f.sub, &before);
    (void)mt_fake_ipset_nl_calls(f.unchanged, &unchanged_before);
    mt_sub_rule_t **fresh; size_t n;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("IP-CIDR,192.0.2.2/32\nIP-CIDR6,2001:db8::2/128\n", &fresh, &n));
    bool changed = false;
    ASSERT_EQ(MT_OK, apply_subscription_rules(f.app, f.cfg.subscriptions[0]->id, 2000,
                                              f.cfg.subscriptions[0]->url, fresh, n, &changed));
    ASSERT(changed); ASSERT(old == mt_app_subscription_ruleset_at(f.app, 0));
    ASSERT(other == mt_app_subscription_ruleset_at(f.app, 1));
    ASSERT(other_model == mt_ruleset_group(other));
    ASSERT_EQ(1u, runtime_builds);
    CHECK_CALL(expect_address(old, 2)); CHECK_CALL(no_live_teardown(f.sub, before, "sub"));
    size_t after; (void)mt_fake_ipset_nl_calls(f.unchanged, &after); ASSERT_EQ(unchanged_before, after);
    ASSERT_EQ(2000u, f.cfg.subscriptions[0]->last_update);
    fixture_clear(&f); PASS();
}

TEST failed_subscription_fill_preserves_live_model_and_old_rules(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_ruleset_t *rs = mt_app_subscription_ruleset_at(f.app, 0);
    const mt_group_t *model = mt_ruleset_group(rs);
    mt_sub_rule_t **old_rules = f.cfg.subscriptions[0]->rules;
    mt_sub_rule_t **fresh; size_t n;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("IP-CIDR,192.0.2.2/32\nIP-CIDR6,2001:db8::2/128\n", &fresh, &n));
    mt_fake_ipset_nl_fail_after(f.sub, FAKE_IPSET_CALL_ADD, 1, MT_ERR_IO);
    bool changed;
    ASSERT_EQ(MT_ERR_IO, apply_subscription_rules(f.app, f.cfg.subscriptions[0]->id, 2000,
                                                  f.cfg.subscriptions[0]->url, fresh, n, &changed));
    ASSERT(old_rules == f.cfg.subscriptions[0]->rules); ASSERT(model == mt_ruleset_group(rs));
    ASSERT_EQ(0u, f.cfg.subscriptions[0]->last_update); CHECK_CALL(expect_address(rs, 1));
    ASSERT_EQ(2u, mt_fake_ipset_nl_set_count(f.sub));
    fixture_clear(&f); PASS();
}

TEST batch_retry_preserves_the_unchanged_middle_subscription(void) {
    fixture_t f;
    mt_subscription_t *extra = subscription_model("99aaccee", 5); ASSERT(extra);
    ASSERT(fixture_init_extra(&f, extra));
    mt_ruleset_t *first = mt_app_subscription_ruleset_at(f.app, 0);
    mt_ruleset_t *middle = mt_app_subscription_ruleset_at(f.app, 1);
    mt_ruleset_t *last = mt_app_subscription_ruleset_at(f.app, 2);
    mt_fake_ipset_nl_t *third = attach_set(last, "third", f.cache); ASSERT(third);
    const mt_group_t *unchanged = mt_ruleset_group(middle);
    size_t before, after;
    (void)mt_fake_ipset_nl_calls(f.unchanged, &before);
    /* Stage two edits as a batch. Force rollback after the first swap. */
    mt_subscription_free(f.cfg.subscriptions[0]);
    mt_subscription_free(f.cfg.subscriptions[2]);
    f.cfg.subscriptions[0] = subscription_model("11223344", 2);
    f.cfg.subscriptions[2] = subscription_model("99aaccee", 6);
    ASSERT(f.cfg.subscriptions[0] && f.cfg.subscriptions[2]);
    mt_fake_ipset_nl_fail_after(third, FAKE_IPSET_CALL_ADD, 1, MT_ERR_IO);
    ASSERT_EQ(MT_ERR_IO, rebuild_subscription_rulesets(f.app, NULL));
    CHECK_CALL(expect_address(first, 1));
    CHECK_CALL(expect_address(last, 5));
    ASSERT_EQ(MT_OK, rebuild_subscription_rulesets(f.app, NULL));
    CHECK_CALL(expect_address(first, 2));
    CHECK_CALL(expect_address(last, 6));
    ASSERT(unchanged == mt_ruleset_group(middle));
    (void)mt_fake_ipset_nl_calls(f.unchanged, &after); ASSERT_EQ(before, after);
    CHECK_CALL(expect_address(middle, 9));
    fixture_clear(&f); PASS();
}

TEST subscription_snapshot_failure_happens_before_kernel_or_model_apply(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_ruleset_t *rs = mt_app_subscription_ruleset_at(f.app, 0);
    const mt_group_t *model = mt_ruleset_group(rs); mt_sub_rule_t **old_rules = f.cfg.subscriptions[0]->rules;
    mt_dns_pipeline_t *pipeline = mt_dns_pipeline_create(f.cache, 0, NULL, NULL); ASSERT(pipeline);
    f.app->pipeline = pipeline; ASSERT_EQ(MT_OK, mt_app_republish_dns_snapshot(f.app)); published_snapshots = 0;
    mt_sub_rule_t **fresh; size_t n, before, after;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("IP-CIDR,192.0.2.2/32\nIP-CIDR6,2001:db8::2/128\n", &fresh, &n));
    (void)mt_fake_ipset_nl_calls(f.sub, &before);
    bool changed; fail_snapshot = true;
    ASSERT_EQ(MT_ERR_NOMEM, apply_subscription_rules(f.app, f.cfg.subscriptions[0]->id, 2000,
                                                     f.cfg.subscriptions[0]->url, fresh, n, &changed));
    fail_snapshot = false;
    (void)mt_fake_ipset_nl_calls(f.sub, &after); ASSERT_EQ(before, after);
    ASSERT_EQ(0u, published_snapshots); ASSERT(model == mt_ruleset_group(rs));
    ASSERT(old_rules == f.cfg.subscriptions[0]->rules); CHECK_CALL(expect_address(rs, 1));
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("IP-CIDR,192.0.2.2/32\nIP-CIDR6,2001:db8::2/128\n", &fresh, &n));
    ASSERT_EQ(MT_OK, apply_subscription_rules(f.app, f.cfg.subscriptions[0]->id, 2000,
                                              f.cfg.subscriptions[0]->url, fresh, n, &changed));
    ASSERT_EQ(1u, published_snapshots); CHECK_CALL(expect_address(rs, 2));
    f.app->pipeline = NULL; mt_dns_pipeline_destroy(pipeline); fixture_clear(&f); PASS();
}

typedef struct reader_probe { mt_app_t *app; bool excluded; unsigned observed; } reader_probe_t;
static void *probe_model_reader(void *ud) {
    reader_probe_t *probe = ud;
    int rc = pthread_mutex_trylock(&probe->app->nf_mu);
    probe->excluded = rc == EBUSY;
    if (rc == 0) { pthread_mutex_unlock(&probe->app->nf_mu); }
    return NULL;
}
static void observe_model_lock(mt_fake_ipset_nl_t *f, const fake_ipset_call_t *call, void *ud) {
    (void)f;
    reader_probe_t *probe = ud;
    if (call->kind != FAKE_IPSET_CALL_ADD) { return; }
    pthread_t thread;
    if (pthread_create(&thread, NULL, probe_model_reader, probe) != 0) { probe->excluded = false; return; }
    pthread_join(thread, NULL);
    probe->observed++;
}

TEST content_apply_holds_app_mutex_and_publishes_only_after_success(void) {
    fixture_t f; ASSERT(fixture_init(&f));
    mt_ruleset_t *rs = mt_app_user_group_at(f.app, 0); mt_group_t *live = f.cfg.groups[0];
    mt_dns_pipeline_t *pipeline = mt_dns_pipeline_create(f.cache, 0, NULL, NULL); ASSERT(pipeline);
    f.app->pipeline = pipeline;
    ASSERT_EQ(MT_OK, mt_app_republish_dns_snapshot(f.app)); published_snapshots = 0;
    pthread_mutexattr_t attr; ASSERT_EQ(0, pthread_mutexattr_init(&attr));
    ASSERT_EQ(0, pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE));
    ASSERT_EQ(0, pthread_mutex_init(&f.app->nf_mu, &attr)); pthread_mutexattr_destroy(&attr);
    f.app->nf_mu_ready = true;
    size_t before, after; (void)mt_fake_ipset_nl_calls(f.group, &before);
    fail_snapshot = true;
    ASSERT_EQ(MT_ERR_NOMEM, mt_app_replace_group_contents(f.app, rs, group_model(2)));
    fail_snapshot = false;
    (void)mt_fake_ipset_nl_calls(f.group, &after); ASSERT_EQ(before, after);
    ASSERT_EQ(0u, published_snapshots);
    mt_fake_ipset_nl_fail_after(f.group, FAKE_IPSET_CALL_ADD, 1, MT_ERR_IO);
    reader_probe_t probe = {.app = f.app}; mt_fake_ipset_nl_observe(f.group, observe_model_lock, &probe);
    ASSERT_EQ(MT_ERR_IO, mt_app_replace_group_contents(f.app, rs, group_model(2)));
    ASSERT(probe.excluded); ASSERT_EQ(2u, probe.observed); ASSERT_EQ(0u, published_snapshots);
    ASSERT(live == f.cfg.groups[0] && live == mt_ruleset_group(rs)); CHECK_CALL(expect_address(rs, 1));
    mt_group_t *candidate = group_model(2); ASSERT(candidate);
    ASSERT_EQ(MT_OK, mt_strset(&candidate->name, "New label"));
    ASSERT_EQ(MT_OK, mt_app_replace_group_contents(f.app, rs, candidate));
    ASSERT_EQ(1u, published_snapshots); ASSERT_STR_EQ("New label", live->name);
    ASSERT(live == f.cfg.groups[0] && live == mt_ruleset_group(rs)); CHECK_CALL(expect_address(rs, 2));
    ASSERT(probe.excluded); ASSERT_EQ(4u, probe.observed);
    mt_fake_ipset_nl_observe(f.group, NULL, NULL);
    f.app->nf_mu_ready = false; pthread_mutex_destroy(&f.app->nf_mu);
    f.app->pipeline = NULL; mt_dns_pipeline_destroy(pipeline);
    fixture_clear(&f); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(subscription_snapshot_failure_happens_before_kernel_or_model_apply);
    RUN_TEST(content_apply_holds_app_mutex_and_publishes_only_after_success);
    RUN_TEST(bulk_group_contents_keep_live_ruleset_and_route);
    RUN_TEST(failed_group_fill_keeps_old_model_and_sets);
    RUN_TEST(fetched_subscription_changes_only_its_contents_and_keeps_unrelated_set);
    RUN_TEST(failed_subscription_fill_preserves_live_model_and_old_rules);
    RUN_TEST(batch_retry_preserves_the_unchanged_middle_subscription);
    GREATEST_MAIN_END();
}
