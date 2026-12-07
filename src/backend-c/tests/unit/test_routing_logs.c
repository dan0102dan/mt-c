/* Exercise the production response callback and matcher against recorded
 * kernel-set membership. Only the app registry and route handles are wrapped;
 * priority selection and logging are not reimplemented by the fixture. */
#include "greatest.h"
#include "fake_ipset_nl.h"
#include <assert.h>
#include <unistd.h>

int mt_routing_logs_test_main(int argc, char **argv);
#define main mt_routing_logs_test_main
#include "../../src/main/main.c"
#undef main

typedef struct test_route {
    mt_group_t *group;
    mt_ipset_t *set;
    mt_fake_ipset_nl_t *kernel;
    bool running;
    const char *active4, *active6;
} test_route_t;
typedef struct fixture {
    struct daemon daemon;
    mt_config_t cfg;
    test_route_t routes[4];
    size_t count, queries;
    mt_id_t queried[128];
    unsigned writes, minimum_writes;
    bool queried_before_writes;
    FILE *logs;
    char text[16384];
} fixture_t;
static fixture_t *current;

size_t __wrap_mt_app_user_group_count(const mt_app_t *app);
mt_ruleset_t *__wrap_mt_app_user_group_at(const mt_app_t *app, size_t idx);
size_t __wrap_mt_app_subscription_ruleset_count(const mt_app_t *app);
mt_ruleset_t *__wrap_mt_app_subscription_ruleset_at(const mt_app_t *app, size_t idx);
mt_ruleset_t *__wrap_mt_app_find_group_by_id(mt_app_t *app, mt_id_t id);
mt_ruleset_t *__wrap_mt_app_find_subscription_ruleset_by_id(mt_app_t *app, mt_id_t id);
const mt_group_t *__wrap_mt_ruleset_group(const mt_ruleset_t *rs);
bool __wrap_mt_ruleset_runtime_enabled(const mt_ruleset_t *rs);
const char *__wrap_mt_ruleset_active_interface(const mt_ruleset_t *rs, int family);
mt_err_t __wrap_mt_ruleset_contains_address(mt_ruleset_t *rs, const uint8_t *addr,
                                           uint8_t addr_len, bool *out);
mt_err_t __wrap_mt_ruleset_add_ipv4(mt_ruleset_t *rs, mt_ipv4_subnet_t subnet,
                                  const uint32_t *ttl);
mt_err_t __wrap_mt_ruleset_add_ipv6(mt_ruleset_t *rs, mt_ipv6_subnet_t subnet,
                                  const uint32_t *ttl);

static size_t route_count(const mt_app_t *app, bool subscription)
{
    const fixture_t *f = (const fixture_t *)app;
    size_t n = 0;
    for (size_t i = 0; i < f->count; i++)
        if (f->routes[i].group->from_subscription == subscription) { n++; }
    return n;
}
static mt_ruleset_t *route_at(const mt_app_t *app, size_t idx, bool subscription)
{
    fixture_t *f = (fixture_t *)app;
    for (size_t i = 0; i < f->count; i++) {
        if (f->routes[i].group->from_subscription != subscription) { continue; }
        if (!idx--) { return (mt_ruleset_t *)&f->routes[i]; }
    }
    return NULL;
}
static mt_ruleset_t *route_find(mt_app_t *app, mt_id_t id, bool subscription)
{
    fixture_t *f = (fixture_t *)app;
    for (size_t i = 0; i < f->count; i++) {
        mt_group_t *g = f->routes[i].group;
        if (g->from_subscription == subscription && mt_id_equal(g->id, id))
            return (mt_ruleset_t *)&f->routes[i];
    }
    return NULL;
}
size_t __wrap_mt_app_user_group_count(const mt_app_t *app) { return route_count(app, false); }
mt_ruleset_t *__wrap_mt_app_user_group_at(const mt_app_t *app, size_t idx)
{ return route_at(app, idx, false); }
size_t __wrap_mt_app_subscription_ruleset_count(const mt_app_t *app)
{ return route_count(app, true); }
mt_ruleset_t *__wrap_mt_app_subscription_ruleset_at(const mt_app_t *app, size_t idx)
{ return route_at(app, idx, true); }
mt_ruleset_t *__wrap_mt_app_find_group_by_id(mt_app_t *app, mt_id_t id)
{ return route_find(app, id, false); }
mt_ruleset_t *__wrap_mt_app_find_subscription_ruleset_by_id(mt_app_t *app, mt_id_t id)
{ return route_find(app, id, true); }
const mt_group_t *__wrap_mt_ruleset_group(const mt_ruleset_t *rs)
{ return ((const test_route_t *)rs)->group; }
bool __wrap_mt_ruleset_runtime_enabled(const mt_ruleset_t *rs)
{ return ((const test_route_t *)rs)->running; }
const char *__wrap_mt_ruleset_active_interface(const mt_ruleset_t *rs, int family)
{
    const test_route_t *r = (const test_route_t *)rs;
    return family == AF_INET ? r->active4 : r->active6;
}
mt_err_t __wrap_mt_ruleset_contains_address(mt_ruleset_t *rs, const uint8_t *addr,
                                           uint8_t addr_len, bool *out)
{
    test_route_t *r = (test_route_t *)rs;
    assert(current->queries < sizeof(current->queried) / sizeof(current->queried[0]));
    current->queried[current->queries++] = r->group->id;
    if (current->writes < current->minimum_writes) { current->queried_before_writes = true; }
    return mt_ipset_test_address(r->set, addr, addr_len, out);
}
mt_err_t __wrap_mt_ruleset_add_ipv4(mt_ruleset_t *rs, mt_ipv4_subnet_t subnet,
                                  const uint32_t *ttl)
{
    test_route_t *r = (test_route_t *)rs;
    current->writes++;
    return mt_ipset_add4(r->set, subnet, ttl);
}
mt_err_t __wrap_mt_ruleset_add_ipv6(mt_ruleset_t *rs, mt_ipv6_subnet_t subnet,
                                  const uint32_t *ttl)
{
    test_route_t *r = (test_route_t *)rs;
    current->writes++;
    return mt_ipset_add6(r->set, subnet, ttl);
}

static void fixture_init(fixture_t *f)
{
    memset(f, 0, sizeof(*f));
    current = f;
    f->daemon.cfg = &f->cfg;
    f->daemon.app = (mt_app_t *)f;
    f->daemon.cache = mt_cache_create(0); assert(f->daemon.cache);
    f->daemon.pipeline = mt_dns_pipeline_create(f->daemon.cache, 3600, on_match, &f->daemon);
    assert(f->daemon.pipeline);
    f->logs = tmpfile(); assert(f->logs);
    mt_log_set_fd(fileno(f->logs)); mt_log_set_level(MT_LOG_INFO);
}
static void fixture_clear(fixture_t *f)
{
    mt_log_set_level(MT_LOG_ERROR); mt_log_set_fd(STDOUT_FILENO);
    fclose(f->logs);
    mt_dns_pipeline_destroy(f->daemon.pipeline); mt_cache_destroy(f->daemon.cache);
    for (size_t i = 0; i < f->count; i++) { mt_ipset_free(f->routes[i].set); }
    mt_config_clear(&f->cfg);
    current = NULL;
}
static void add_rule(mt_group_t *g, const char *type, const char *pattern)
{
    mt_rule_t *rule = mt_rule_new(); assert(rule);
    rule->enable = true; rule->type = strdup(type); rule->rule = strdup(pattern);
    rule->id.b[3] = (uint8_t)(g->n_rules + 1);
    assert(rule->type && rule->rule && mt_group_add_rule(g, rule) == MT_OK);
}
static test_route_t *add_route(fixture_t *f, const char *id, const char *name,
                              uint16_t priority, bool subscription, const char *pattern)
{
    assert(f->count < sizeof(f->routes) / sizeof(f->routes[0]));
    test_route_t *r = &f->routes[f->count++];
    r->group = mt_group_new(); assert(r->group);
    assert(mt_id_parse(id, &r->group->id) == MT_OK);
    r->group->enable = true; r->group->priority = priority;
    r->group->from_subscription = subscription;
    r->group->name = strdup(name); r->group->iface = strdup("configured-primary");
    assert(r->group->name && r->group->iface);
    if (pattern) { add_rule(r->group, MT_RULE_NAMESPACE, pattern); }
    assert(mt_config_add_group(&f->cfg, r->group) == MT_OK);
    r->running = true; r->active4 = r->active6 = "nwg1";
    r->kernel = mt_fake_ipset_nl_new(); assert(r->kernel);
    r->set = mt_ipset_new(mt_fake_ipset_nl_as_transport(r->kernel), id); assert(r->set);
    assert(mt_ipset_enable(r->set) == MT_OK);
    return r;
}
static void seed(test_route_t *r, const char *address)
{
    mt_ipv4_subnet_t v4 = {.cidr = 32};
    mt_ipv6_subnet_t v6 = {.cidr = 128};
    if (inet_pton(AF_INET, address, v4.addr) == 1) {
        assert(mt_ipset_add4(r->set, v4, NULL) == MT_OK);
    } else {
        assert(inet_pton(AF_INET6, address, v6.addr) == 1);
        assert(mt_ipset_add6(r->set, v6, NULL) == MT_OK);
    }
}
static size_t wire_name(uint8_t *out, const char *name)
{
    size_t pos = 0;
    while (*name) {
        const char *dot = strchr(name, '.'); size_t len = dot ? (size_t)(dot - name) : strlen(name);
        assert(len && len <= 63 && pos + len + 2 <= MT_DNS_MAX_NAME);
        out[pos++] = (uint8_t)len; memcpy(out + pos, name, len); pos += len;
        name += len; if (*name == '.') { name++; }
    }
    out[pos++] = 0; return pos;
}
static void dispatch_records(fixture_t *f, mt_dns_rr_t *answers, size_t count)
{
    mt_dns_msg_t msg = {.answers = answers, .n_answers = count};
    mt_ruleset_snapshot_t *snapshot = mt_ruleset_snapshot_build(&f->cfg); assert(snapshot);
    mt_dns_pipeline_set_snapshot(f->daemon.pipeline, snapshot);
    on_response(&msg, "192.0.2.10", "udp", &f->daemon);
}
static void dispatch(fixture_t *f, const char *domain, const char *address)
{
    uint8_t data[16]; int family = strchr(address, ':') ? AF_INET6 : AF_INET;
    assert(inet_pton(family, address, data) == 1);
    mt_dns_rr_t rr = {.rtype = family == AF_INET ? MT_DNS_TYPE_A : MT_DNS_TYPE_AAAA,
        .rclass = 1, .ttl = 60, .rdata = data, .rdata_len = family == AF_INET ? 4u : 16u};
    rr.name_len = wire_name(rr.name, domain);
    dispatch_records(f, &rr, 1);
}
static const char *read_logs(fixture_t *f)
{
    rewind(f->logs);
    size_t n = fread(f->text, 1, sizeof(f->text) - 1, f->logs); f->text[n] = 0;
    assert(!ferror(f->logs) && n < sizeof(f->text) - 1);
    return f->text;
}
static void reset_capture(fixture_t *f)
{
    assert(ftruncate(fileno(f->logs), 0) == 0); rewind(f->logs);
    f->queries = 0; f->writes = 0; f->queried_before_writes = false;
}
static size_t occurrences(const char *text, const char *needle)
{
    size_t count = 0;
    while ((text = strstr(text, needle)) != NULL) { count++; text += strlen(needle); }
    return count;
}

TEST higher_priority_hosts_address_uses_the_direct_group_in_both_families(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000002", "Telegram", 300, false, "telegram.org");
    test_route_t *direct = add_route(&f, "00000001", "Telegram Direct", 400, false, NULL);
    direct->active4 = direct->active6 = "eth2.2";
    add_rule(direct->group, MT_RULE_SUBNET, "149.154.167.220");
    add_rule(direct->group, MT_RULE_SUBNET6, "2001:db8::220");
    seed(direct, "149.154.167.220"); seed(direct, "2001:db8::220");
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    dispatch(&f, "zws2-1.web.telegram.org", "2001:db8::220");
    const char *logs = read_logs(&f);
    ASSERT_EQ(2u, occurrences(logs, "routing priority selected:"));
    ASSERT(strstr(logs, "kind=A addresses=149.154.167.220 domain=web.telegram.org"));
    ASSERT(strstr(logs, "kind=AAAA addresses=2001:db8::220 domain=zws2-1.web.telegram.org"));
    ASSERT_EQ(2u, occurrences(logs, "group=Telegram Direct priority=400"));
    ASSERT_EQ(2u, occurrences(logs, "interface=eth2.2"));
    ASSERT(!strstr(logs, " profile="));
    ASSERT(!strstr(logs, "interface=nwg1")); ASSERT(!strstr(logs, "routing address applied"));
    ASSERT_EQ(2u, f.writes); ASSERT_EQ(2u, f.queries);
    ASSERT(mt_id_equal(direct->group->id, f.queried[0]));
    fixture_clear(&f); PASS();
}

TEST every_dns_match_is_written_before_the_winner_is_logged(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *low = add_route(&f, "00000001", "Lower", 300, false, "telegram.org");
    test_route_t *high = add_route(&f, "00000002", "Higher", 400, false, "telegram.org");
    f.minimum_writes = 2;
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT_EQ(2u, f.writes); ASSERT(!f.queried_before_writes); ASSERT_EQ(1u, f.queries);
    ASSERT_EQ(1u, mt_fake_ipset_nl_entry_count(low->kernel, mt_ipset_name4(low->set)));
    ASSERT_EQ(1u, mt_fake_ipset_nl_entry_count(high->kernel, mt_ipset_name4(high->set)));
    ASSERT(strstr(read_logs(&f), "group=Higher priority=400"));
    ASSERT_EQ(1u, occurrences(f.text, "routing priority selected:"));
    ASSERT(!strstr(f.text, "routing set updated"));
    fixture_clear(&f); PASS();
}

TEST membership_from_an_earlier_unrelated_domain_still_wins(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    test_route_t *high = add_route(&f, "00000002", "Other service", 400, false, "other.example");
    dispatch(&f, "other.example", "149.154.167.220"); reset_capture(&f);
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT_EQ(1u, f.writes); ASSERT_EQ(1u, f.queries);
    ASSERT(strstr(read_logs(&f), "group=Other service priority=400"));
    ASSERT(mt_id_equal(high->group->id, f.queried[0]));
    fixture_clear(&f); PASS();
}

TEST priority_source_and_id_ties_follow_the_packet_order(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *sub = add_route(&f, "ffffffff", "Subscription", 300, true, NULL);
    test_route_t *group = add_route(&f, "00000001", "Group", 300, false, NULL);
    seed(sub, "149.154.167.220"); seed(group, "149.154.167.220");
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "group=Group priority=300 source=group"));
    ASSERT_EQ(1u, f.queries); ASSERT(mt_id_equal(group->group->id, f.queried[0]));
    reset_capture(&f); sub->group->priority = 301;
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "group=Subscription priority=301 source=subscription"));
    reset_capture(&f); sub->group->priority = 300; sub->group->from_subscription = false;
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "group=Subscription priority=300 source=group"));
    ASSERT_EQ(1u, f.queries); ASSERT(mt_id_equal(sub->group->id, f.queried[0]));
    fixture_clear(&f); PASS();
}

TEST disabled_or_absent_sets_do_not_override_an_enabled_match(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *high = add_route(&f, "00000002", "Disabled", 400, false, NULL);
    test_route_t *low = add_route(&f, "00000001", "Enabled", 300, false, "telegram.org");
    seed(high, "149.154.167.220"); high->group->enable = false;
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "group=Enabled priority=300")); ASSERT_EQ(1u, f.queries);
    reset_capture(&f); high->group->enable = true; high->running = false;
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "group=Enabled priority=300")); ASSERT_EQ(1u, f.queries);
    reset_capture(&f); high->running = true;
    dispatch(&f, "unmatched.example", "192.0.2.99");
    ASSERT(!strstr(read_logs(&f), "routing priority selected:")); ASSERT_EQ(2u, f.queries);
    ASSERT_EQ(0u, f.writes); ASSERT(low->running);
    fixture_clear(&f); PASS();
}

TEST a_failed_membership_query_never_announces_a_lower_priority_winner(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *high = add_route(&f, "00000002", "Unavailable", 400, false, NULL);
    add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    mt_fake_ipset_nl_fail_next(high->kernel, FAKE_IPSET_CALL_TEST, MT_ERR_IO);
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT(strstr(read_logs(&f), "routing priority unavailable:"));
    ASSERT(!strstr(f.text, "routing priority selected:"));
    ASSERT_EQ(1u, f.queries); ASSERT_EQ(1u, f.writes);
    fixture_clear(&f); PASS();
}

TEST info_disabled_skips_diagnostic_reads_but_keeps_routing_writes(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *r = add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    mt_log_set_level(MT_LOG_WARN);
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    ASSERT_EQ(0u, f.queries); ASSERT_EQ(1u, f.writes);
    ASSERT_EQ(1u, mt_fake_ipset_nl_entry_count(r->kernel, mt_ipset_name4(r->set)));
    ASSERT_STR_EQ("", read_logs(&f));
    fixture_clear(&f); PASS();
}

TEST cname_only_replies_use_cached_addresses_and_negative_answers_skip_selection(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    test_route_t *direct = add_route(&f, "00000002", "Direct", 400, false, NULL);
    direct->active4 = "eth2.2"; seed(direct, "149.154.167.220");
    const uint8_t ip[] = {149, 154, 167, 220};
    mt_cache_add_address(f.daemon.cache, "origin.example", ip, 4, 3600, now_unix());
    uint8_t target[MT_DNS_MAX_NAME];
    mt_dns_rr_t cname = {.rtype = MT_DNS_TYPE_CNAME, .rclass = 1, .ttl = 60,
                        .rdata = target, .rdata_len = wire_name(target, "origin.example")};
    cname.name_len = wire_name(cname.name, "web.telegram.org");
    mt_dns_msg_t msg = {.answers = &cname, .n_answers = 1};
    mt_ruleset_snapshot_t *snapshot = mt_ruleset_snapshot_build(&f.cfg); assert(snapshot);
    mt_dns_pipeline_set_snapshot(f.daemon.pipeline, snapshot);
    on_response(&msg, "192.0.2.10", "tcp", &f.daemon);
    ASSERT(strstr(read_logs(&f), "kind=CNAME addresses=149.154.167.220 domain=web.telegram.org"));
    ASSERT(strstr(f.text, "group=Direct priority=400 source=group interface=eth2.2"));
    ASSERT_EQ(1u, f.writes); ASSERT_EQ(1u, f.queries);
    reset_capture(&f); msg.flags = MT_DNS_RCODE_NXDOMAIN;
    on_response(&msg, "192.0.2.10", "tcp", &f.daemon);
    ASSERT_EQ(0u, f.queries); ASSERT_EQ(0u, f.writes); ASSERT_STR_EQ("", read_logs(&f));
    fixture_clear(&f); PASS();
}

TEST selected_profile_interfaces_are_family_specific_and_blackhole_does_not_fall_through(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Lower", 300, false, "telegram.org");
    test_route_t *high = add_route(&f, "00000002", "Profile", 400, false, "telegram.org");
    high->group->profile = strdup("failover"); assert(high->group->profile);
    high->active4 = "eth2.2"; high->active6 = "blackhole";
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    dispatch(&f, "web.telegram.org", "2001:db8::220");
    const char *logs = read_logs(&f);
    ASSERT_EQ(2u, occurrences(logs, "group=Profile priority=400"));
    ASSERT(strstr(logs, "interface=eth2.2 profile=failover"));
    ASSERT(strstr(logs, "interface=blackhole profile=failover"));
    ASSERT(!strstr(logs, "configured-primary")); ASSERT(!strstr(logs, "group=Lower"));
    fixture_clear(&f); PASS();
}

TEST routing_logs_omit_only_absent_optional_metadata(void)
{
    fixture_t f; fixture_init(&f); mt_log_set_level(MT_LOG_DEBUG);
    test_route_t *r = add_route(&f, "00000001", "unknown", 0, false, "telegram.org");
    r->active4 = NULL;
    const char *values[] = {NULL, "", " \t\r\n\v\f", "unknown", "undefined", "null",
                            "0", "false", " named profile "};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        free(r->group->iface); free(r->group->profile);
        r->group->iface = values[i] ? strdup(values[i]) : NULL;
        r->group->profile = values[i] ? strdup(values[i]) : NULL;
        assert(!values[i] || (r->group->iface && r->group->profile));
        reset_capture(&f); dispatch(&f, "web.telegram.org", "149.154.167.220");
        const char *logs = read_logs(&f);
        ASSERT_EQ(1u, f.writes); ASSERT_EQ(1u, f.queries);
        ASSERT_EQ(1u, occurrences(logs, " DBG routing set updated:"));
        ASSERT_EQ(1u, occurrences(logs, " INF routing priority selected:"));
        ASSERT(strstr(logs, "group=unknown priority=0 source=group interface=unavailable"));
        if (i < 3) {
            ASSERT(!strstr(logs, " configured_interface=")); ASSERT(!strstr(logs, " profile="));
        } else {
            char expected[128];
            snprintf(expected, sizeof(expected), " configured_interface=%s", values[i]);
            ASSERT_EQ(1u, occurrences(logs, expected));
            snprintf(expected, sizeof(expected), " profile=%s", values[i]);
            ASSERT_EQ(2u, occurrences(logs, expected));
        }
    }
    fixture_clear(&f); PASS();
}

TEST failed_routing_writes_omit_absent_metadata_and_keep_profile_names(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *r = add_route(&f, "00000001", "unknown", 300, false, "telegram.org");
    free(r->group->iface); r->group->iface = strdup(" \t"); assert(r->group->iface);
    const char *profiles[] = {NULL, "", " \t\r\n\v\f", "failover", "unknown"};
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++) {
        free(r->group->profile);
        r->group->profile = profiles[i] ? strdup(profiles[i]) : NULL;
        assert(!profiles[i] || r->group->profile);
        reset_capture(&f);
        mt_fake_ipset_nl_fail_next(r->kernel, FAKE_IPSET_CALL_ADD, MT_ERR_IO);
        dispatch(&f, "web.telegram.org", "149.154.167.220");
        const char *logs = read_logs(&f);
        ASSERT_EQ(1u, f.writes); ASSERT_EQ(1u, f.queries);
        ASSERT_EQ(1u, occurrences(logs, " ERR routing set update failed:"));
        ASSERT(!strstr(logs, "routing priority selected:"));
        ASSERT(!strstr(logs, " configured_interface="));
        ASSERT(strstr(logs, "group=unknown"));
        ASSERT(strstr(logs, "ttl=3660 attempts=1 error="));
        if (i < 3) {
            ASSERT(!strstr(logs, " profile="));
        } else {
            char expected[128]; snprintf(expected, sizeof(expected), " profile=%s ", profiles[i]);
            ASSERT(strstr(logs, expected));
        }
    }
    fixture_clear(&f); PASS();
}

TEST routing_logs_preserve_oversized_optional_profiles(void)
{
    fixture_t f; fixture_init(&f); mt_log_set_level(MT_LOG_DEBUG);
    test_route_t *r = add_route(&f, "00000001", "Profile", 300, false, "telegram.org");
    r->group->profile = malloc(5000); assert(r->group->profile);
    memset(r->group->profile, 'p', 5000);
    memcpy(r->group->profile + 5000 - sizeof("PROFILE-END"), "PROFILE-END", sizeof("PROFILE-END"));
    dispatch(&f, "web.telegram.org", "149.154.167.220");
    const char *logs = read_logs(&f);
    ASSERT_EQ(1u, f.writes); ASSERT_EQ(1u, f.queries);
    ASSERT_EQ(2u, occurrences(logs, r->group->profile));
    ASSERT(strstr(logs, "PROFILE-END ttl=3660 attempts=1\n"));
    ASSERT(strstr(logs, "PROFILE-END\n"));
    ASSERT(strstr(logs, "configured_interface=configured-primary"));
    fixture_clear(&f); PASS();
}

TEST cname_and_address_records_reuse_membership_without_losing_their_context(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    uint8_t target[MT_DNS_MAX_NAME];
    uint8_t addresses[][4] = {{149, 154, 167, 220}, {149, 154, 167, 221}};
    mt_dns_rr_t answers[3] = {{.rtype = MT_DNS_TYPE_CNAME, .rclass = 1, .ttl = 60,
        .rdata = target, .rdata_len = wire_name(target, "origin.example")}};
    answers[0].name_len = wire_name(answers[0].name, "web.telegram.org");
    for (size_t i = 1; i < 3; i++) {
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1, .ttl = 60,
            .rdata = addresses[i - 1], .rdata_len = 4};
        answers[i].name_len = wire_name(answers[i].name, "origin.example");
    }
    f.minimum_writes = 2;
    dispatch_records(&f, answers, 3);
    ASSERT_EQ(2u, f.writes); ASSERT_EQ(2u, f.queries); ASSERT(!f.queried_before_writes);
    const char *logs = read_logs(&f);
    ASSERT_EQ(2u, occurrences(logs, "routing priority selected:"));
    ASSERT(strstr(logs, "kind=CNAME addresses=149.154.167.220,149.154.167.221 domain=web.telegram.org"));
    ASSERT(strstr(logs, "kind=A addresses=149.154.167.220,149.154.167.221 domain=origin.example"));
    fixture_clear(&f); PASS();
}

TEST repeated_records_share_one_lookup_and_keep_coalesced_writes_and_final_ttl(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *r = add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    uint8_t ip[] = {149, 154, 167, 220};
    mt_dns_rr_t answers[65];
    for (size_t i = 0; i < 65; i++) {
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1,
            .ttl = 65u - (uint32_t)i, .rdata = ip, .rdata_len = sizeof(ip)};
        char domain[64]; snprintf(domain, sizeof(domain), "item%zu.telegram.org", i);
        answers[i].name_len = wire_name(answers[i].name, domain);
    }
    f.minimum_writes = 3;
    dispatch_records(&f, answers, 65);
    ASSERT_EQ(3u, f.writes); ASSERT_EQ(1u, f.queries); ASSERT(!f.queried_before_writes);
    const char *logs = read_logs(&f);
    ASSERT_EQ(65u, occurrences(logs, "routing priority selected:"));
    ASSERT(strstr(logs, "domain=item0.telegram.org "));
    ASSERT(strstr(logs, "domain=item64.telegram.org "));
    mt_ipset_entry4_t *entries = NULL; size_t count = 0;
    ASSERT_EQ(MT_OK, mt_ipset_list4(r->set, &entries, &count));
    ASSERT_EQ(1u, count); ASSERT(entries[0].has_timeout); ASSERT_EQ(3601u, entries[0].timeout);
    free(entries);
    fixture_clear(&f); PASS();
}

TEST evicted_address_is_queried_again_without_dropping_later_records(void)
{
    fixture_t f; fixture_init(&f);
    test_route_t *r = add_route(&f, "00000001", "Telegram", 300, false, "telegram.org");
    uint8_t addresses[33][4]; mt_dns_rr_t answers[34];
    for (size_t i = 0; i < 33; i++) {
        memcpy(addresses[i], (const uint8_t[]){192, 0, 2, (uint8_t)(i + 1)}, 4);
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1, .ttl = 60,
            .rdata = addresses[i], .rdata_len = 4};
        char domain[64]; snprintf(domain, sizeof(domain), "item%zu.telegram.org", i);
        answers[i].name_len = wire_name(answers[i].name, domain);
    }
    answers[33] = answers[0];
    answers[33].name_len = wire_name(answers[33].name, "repeat.telegram.org");
    dispatch_records(&f, answers, 34);
    ASSERT_EQ(34u, f.queries);
    ASSERT_EQ(33u, mt_fake_ipset_nl_entry_count(r->kernel, mt_ipset_name4(r->set)));
    ASSERT_EQ(34u, occurrences(read_logs(&f), "routing priority selected:"));
    ASSERT(strstr(f.text, "addresses=192.0.2.1 domain=repeat.telegram.org"));
    fixture_clear(&f); PASS();
}

TEST response_summaries_keep_the_selected_groups_and_configured_writes_distinct(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Domain group", 300, false, "google.com");
    test_route_t *direct = add_route(&f, "00000002", "Direct", 400, false, NULL);
    direct->active4 = "eth2.2";
    seed(direct, "192.0.2.1"); seed(direct, "192.0.2.2");
    uint8_t addresses[8][4]; mt_dns_rr_t answers[8];
    for (size_t i = 0; i < 8; i++) {
        memcpy(addresses[i], (const uint8_t[]){192, 0, 2, (uint8_t)(i + 1)}, 4);
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1, .ttl = 60,
            .rdata = addresses[i], .rdata_len = 4};
        answers[i].name_len = wire_name(answers[i].name, "www.google.com");
    }
    f.minimum_writes = 8;
    dispatch_records(&f, answers, 8);
    ASSERT_EQ(8u, f.writes); ASSERT_EQ(14u, f.queries); ASSERT(!f.queried_before_writes);
    const char *logs = read_logs(&f);
    ASSERT_EQ(2u, occurrences(logs, "routing priority selected:"));
    ASSERT(strstr(logs, "kind=A addresses=192.0.2.1,192.0.2.2 domain=www.google.com group=Direct priority=400 source=group interface=eth2.2"));
    ASSERT(strstr(logs, "addresses=192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8 domain=www.google.com group=Domain group priority=300 source=group interface=nwg1"));
    ASSERT(!strstr(logs, "routing set updated:")); ASSERT(!strstr(logs, "configured-primary"));

    reset_capture(&f); mt_log_set_level(MT_LOG_DEBUG);
    dispatch_records(&f, answers, 8);
    logs = read_logs(&f);
    ASSERT_EQ(1u, occurrences(logs, " DBG routing set updated:"));
    ASSERT(strstr(logs, "addresses=192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8 domain=www.google.com matched=www.google.com group=Domain group configured_interface=configured-primary"));
    ASSERT_EQ(2u, occurrences(logs, " INF routing priority selected:"));
    ASSERT_EQ(8u, f.writes); ASSERT_EQ(14u, f.queries); ASSERT(!f.queried_before_writes);
    fixture_clear(&f); PASS();
}

TEST a_failed_priority_lookup_is_not_included_in_the_successful_address_list(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Domain group", 300, false, "google.com");
    test_route_t *direct = add_route(&f, "00000002", "Direct", 400, false, NULL);
    direct->active4 = "eth2.2";
    seed(direct, "192.0.2.1"); seed(direct, "192.0.2.2"); seed(direct, "192.0.2.3");
    mt_fake_ipset_nl_fail_next(direct->kernel, FAKE_IPSET_CALL_TEST, MT_ERR_IO);
    uint8_t addresses[3][4] = {{192,0,2,1},{192,0,2,2},{192,0,2,3}};
    mt_dns_rr_t answers[3];
    for (size_t i = 0; i < 3; i++) {
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1, .ttl = 60,
            .rdata = addresses[i], .rdata_len = 4};
        answers[i].name_len = wire_name(answers[i].name, "www.google.com");
    }
    dispatch_records(&f, answers, 3);
    const char *logs = read_logs(&f);
    ASSERT_EQ(3u, f.writes); ASSERT_EQ(3u, f.queries);
    ASSERT_EQ(1u, occurrences(logs, " WRN routing priority unavailable:"));
    ASSERT(strstr(logs, "kind=A address=192.0.2.1 domain=www.google.com"));
    ASSERT_EQ(1u, occurrences(logs, " INF routing priority selected:"));
    ASSERT(strstr(logs, "kind=A addresses=192.0.2.2,192.0.2.3 domain=www.google.com group=Direct"));
    ASSERT(!strstr(logs, "addresses=192.0.2.1")); ASSERT(!strstr(logs, "group=Domain group"));
    fixture_clear(&f); PASS();
}

TEST priority_summary_chunks_preserve_all_addresses(void)
{
    fixture_t f; fixture_init(&f);
    add_route(&f, "00000001", "Domain group", 300, false, "google.com");
    uint8_t addresses[65][4]; mt_dns_rr_t answers[65];
    for (size_t i = 0; i < 65; i++) {
        memcpy(addresses[i], (const uint8_t[]){192, 0, 2, (uint8_t)(i + 1)}, 4);
        answers[i] = (mt_dns_rr_t){.rtype = MT_DNS_TYPE_A, .rclass = 1, .ttl = 60,
            .rdata = addresses[i], .rdata_len = 4};
        answers[i].name_len = wire_name(answers[i].name, "www.google.com");
    }
    dispatch_records(&f, answers, 65);
    const char *logs = read_logs(&f);
    ASSERT_EQ(65u, f.writes); ASSERT_EQ(65u, f.queries);
    ASSERT_EQ(3u, occurrences(logs, " INF routing priority selected:"));
    for (size_t i = 0; i < 65; i++) {
        char address[32];
        snprintf(address, sizeof(address), "192.0.2.%zu%c", i + 1,
                 (i % 32 == 31 || i == 64) ? ' ' : ',');
        ASSERT_EQ(1u, occurrences(logs, address));
    }
    fixture_clear(&f); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(higher_priority_hosts_address_uses_the_direct_group_in_both_families);
    RUN_TEST(every_dns_match_is_written_before_the_winner_is_logged);
    RUN_TEST(membership_from_an_earlier_unrelated_domain_still_wins);
    RUN_TEST(priority_source_and_id_ties_follow_the_packet_order);
    RUN_TEST(disabled_or_absent_sets_do_not_override_an_enabled_match);
    RUN_TEST(a_failed_membership_query_never_announces_a_lower_priority_winner);
    RUN_TEST(info_disabled_skips_diagnostic_reads_but_keeps_routing_writes);
    RUN_TEST(cname_only_replies_use_cached_addresses_and_negative_answers_skip_selection);
    RUN_TEST(selected_profile_interfaces_are_family_specific_and_blackhole_does_not_fall_through);
    RUN_TEST(routing_logs_omit_only_absent_optional_metadata);
    RUN_TEST(failed_routing_writes_omit_absent_metadata_and_keep_profile_names);
    RUN_TEST(routing_logs_preserve_oversized_optional_profiles);
    RUN_TEST(cname_and_address_records_reuse_membership_without_losing_their_context);
    RUN_TEST(repeated_records_share_one_lookup_and_keep_coalesced_writes_and_final_ttl);
    RUN_TEST(evicted_address_is_queried_again_without_dropping_later_records);
    RUN_TEST(response_summaries_keep_the_selected_groups_and_configured_writes_distinct);
    RUN_TEST(a_failed_priority_lookup_is_not_included_in_the_successful_address_list);
    RUN_TEST(priority_summary_chunks_preserve_all_addresses);
    GREATEST_MAIN_END();
}
