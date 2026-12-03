#include "greatest.h"
#include "fake_iptables.h"
#include "magitrickle/app.h"
#include "magitrickle/dns_queue_rules.h"

#include <string.h>

static mt_ipt_t *engine(mt_ipt_proto_t proto, mt_fake_ipt_t **fake) {
    *fake = mt_fake_ipt_new(proto);
    if (!*fake) { return NULL; }
    (void)mt_fake_ipt_set_initial_rules(*fake, "mangle", "POSTROUTING", NULL, NULL, 0);
    return mt_ipt_new(mt_fake_ipt_as_executable(*fake));
}

static bool rule_is(const mt_ipt_rule_t *r, const char *const *parts, size_t count) {
    if (!r || r->n_parts != count) { return false; }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(r->parts[i], parts[i])) { return false; }
    }
    return true;
}

TEST installs_udp_reply_observer_for_both_families(void) {
    mt_fake_ipt_t *f4, *f6;
    mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
    mt_ipt_t *i6 = engine(MT_IPT_PROTO_IPV6, &f6);
    ASSERT(i4 && i6);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("TEST_", 0, i4, i6);
    ASSERT(q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    mt_fake_ipt_t *fakes[] = {f4, f6};
    const char *loopback[] = {"-o", "lo", "-j", "RETURN"};
    const char *queue[] = {"-p", "udp", "--sport", "53", "-j", "NFQUEUE",
                          "--queue-num", "0", "--queue-bypass"};
    const char *jump[] = {"-j", "TEST_DNSQ"};
    for (size_t i = 0; i < 2; i++) {
        mt_ipt_rule_t *const *rules; size_t n;
        ASSERT(mt_fake_ipt_get_rules(fakes[i], "mangle", "TEST_DNSQ", &rules, &n));
        ASSERT_EQ(2, n);
        ASSERT(rule_is(rules[0], loopback, 4));
        ASSERT(rule_is(rules[1], queue, 9));
        ASSERT(mt_fake_ipt_get_rules(fakes[i], "mangle", "POSTROUTING", &rules, &n));
        ASSERT_EQ(1, n);
        ASSERT(rule_is(rules[0], jump, 2));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(fakes[i], "nat", "TEST_DNSOR"));
    }
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "TEST_DNSQ"));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "TEST_DNSQ"));
    mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6);
    PASS();
}

TEST observer_moves_after_foreign_rules_and_deduplicates(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake);
    ASSERT(ipt);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 65535, ipt, NULL);
    ASSERT(q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    const char *a[] = {"-j", "MARK", "--set-mark", "17"};
    const char *b[] = {"-m", "mark", "--mark", "17", "-j", "RETURN"};
    const char *jump[] = {"-j", "MT_DNSQ"};
    const char *const *changed[] = {jump, a, jump, b};
    size_t lengths[] = {2, 4, 2, 6};
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(fake, "mangle", "POSTROUTING", changed, lengths, 4));
    for (size_t pass = 0; pass < 3; pass++) {
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_prepare_iptables(q));
        ASSERT_EQ(MT_OK, mt_ipt_commit(ipt));
        mt_ipt_rule_t *const *rules; size_t n;
        ASSERT(mt_fake_ipt_get_rules(fake, "mangle", "POSTROUTING", &rules, &n));
        ASSERT_EQ(3, n);
        ASSERT(rule_is(rules[0], a, 4)); ASSERT(rule_is(rules[1], b, 6));
        ASSERT(rule_is(rules[2], jump, 2));
    }
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    mt_ipt_rule_t *const *remaining; size_t n;
    ASSERT(mt_fake_ipt_get_rules(fake, "mangle", "POSTROUTING", &remaining, &n));
    ASSERT_EQ(2, n); ASSERT(rule_is(remaining[0], a, 4)); ASSERT(rule_is(remaining[1], b, 6));
    mt_dns_queue_rules_free(q); mt_ipt_free(ipt);
    PASS();
}

TEST drop_policy_refuses_enable_and_reverts_first_family(void) {
    mt_fake_ipt_t *f4, *f6;
    mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
    mt_ipt_t *i6 = engine(MT_IPT_PROTO_IPV6, &f6);
    ASSERT(i4 && i6);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", false));
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, i4, i6);
    ASSERT(q);
    ASSERT_EQ(MT_ERR_STATE, mt_dns_queue_rules_enable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "MT_DNSQ"));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "MT_DNSQ"));
    mt_ipt_rules_snapshot_t *snapshot;
    ASSERT_EQ(MT_OK, mt_ipt_get_current_rules(i6, &snapshot));
    const mt_ipt_table_rules_t *table = mt_ipt_rules_snapshot_find_table(snapshot, "mangle");
    ASSERT(table);
    ASSERT_FALSE(mt_ipt_table_rules_find_chain(table, "POSTROUTING")->accepts_by_default);
    mt_ipt_rules_snapshot_free(snapshot);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", true));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", false));
    ASSERT_EQ(MT_ERR_STATE, mt_ipt_commit(i6));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6);
    PASS();
}

TEST firmware_reconciliation_restores_enabled_queue(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake);
    ASSERT(ipt);
    mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache, .ipt4 = ipt};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, ipt, NULL); ASSERT(q);
    mt_app_set_dns_queue_rules(app, q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    mt_fake_ipt_reset(fake);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(fake, "mangle", "POSTROUTING", NULL, NULL, 0));
    ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
    ASSERT(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    mt_app_destroy(app); mt_dns_queue_rules_free(q); mt_ipt_free(ipt);
    mt_cache_destroy(cache); mt_config_clear(&cfg);
    PASS();
}

struct policy_notice {
    unsigned calls;
    mt_err_t error;
    mt_fake_ipt_t *fake;
    bool observer_present;
};
static void policy_notice(mt_err_t error, void *ud) {
    struct policy_notice *notice = ud;
    notice->calls++; notice->error = error;
    notice->observer_present = mt_fake_ipt_chain_exists(notice->fake, "mangle", "MT_DNSQ");
}

TEST changed_policy_notifies_without_recursive_engine_mutation(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake); ASSERT(ipt);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, ipt, NULL); ASSERT(q);
    struct policy_notice notice = {.fake = fake};
    mt_dns_queue_rules_set_error_callback(q, policy_notice, &notice);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q)); ASSERT_EQ(0U, notice.calls);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(fake, "mangle", "POSTROUTING", false));
    ASSERT_EQ(MT_ERR_STATE, mt_ipt_commit(ipt));
    ASSERT_EQ(1U, notice.calls); ASSERT_EQ(MT_ERR_STATE, notice.error); ASSERT(notice.observer_present);
    /* The daemon responds to that notification outside the commit by removing
     * rules before closing the listener. Cleanup must work with DROP policy. */
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    ASSERT_EQ(1U, notice.calls);
    mt_dns_queue_rules_free(q); mt_ipt_free(ipt); PASS();
}

SUITE(dns_queue_rules) {
    RUN_TEST(installs_udp_reply_observer_for_both_families);
    RUN_TEST(observer_moves_after_foreign_rules_and_deduplicates);
    RUN_TEST(drop_policy_refuses_enable_and_reverts_first_family);
    RUN_TEST(firmware_reconciliation_restores_enabled_queue);
    RUN_TEST(changed_policy_notifies_without_recursive_engine_mutation);
}
GREATEST_MAIN_DEFS();
int main(int argc, char **argv) { GREATEST_MAIN_BEGIN(); RUN_SUITE(dns_queue_rules); GREATEST_MAIN_END(); }
