#include "greatest.h"
#include <stdlib.h>
#include <string.h>
#include "magitrickle/hosts_json.h"
#include "magitrickle/hosts_app.h"
#include "magitrickle/yamlio.h"

static const char *config =
    "configVersion: 0.8\ngroups: []\nsubscriptions: []\nhosts:\n"
    "  groups:\n"
    "  - id: aabbccdd\n    name: Telegram\n    color: '#AABBCC'\n    enable: true\n"
    "    rules: [{id: '00000001', type: domain, rule: 'My.Telegram.Org.', address: 149.154.167.220, enable: true},"
    " {id: '00000004', type: domain, rule: 'My.Telegram.Org.', address: '2001:0DB8::1', enable: true}]\n"
    "  subscriptions:\n"
    "  - id: '11223344'\n    name: Hosts\n    url: https://example.test/hosts\n    enable: true\n"
    "    interval: 86400\n    last_update: 100\n    fetch_interface: lo\n"
    "    rules: [{id: '00000002', rule: discord.com, address: 162.159.138.232, enable: false},"
    " {id: '00000003', rule: discord.com, address: '2001:db8::2', enable: true}]\n"
    "    overrides: [{rule: discord.com, address: 162.159.138.232, enable: false}]\n";

TEST hosts_yaml_json_roundtrip_and_snapshot(void) {
    mt_config_t a = {0}, b = {0};
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&a)); ASSERT_EQ(MT_OK, mt_config_init_defaults(&b));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&a, config, strlen(config)));
    ASSERT(a.hosts.present); ASSERT_EQ(1u, a.hosts.n_groups); ASSERT_EQ(1u, a.hosts.n_subscriptions);
    ASSERT_STR_EQ("my.telegram.org", a.hosts.groups[0]->rules[0]->rule);
    ASSERT_EQ(2u, a.hosts.groups[0]->n_rules);
    ASSERT_STR_EQ("149.154.167.220", a.hosts.groups[0]->rules[0]->address);
    ASSERT_STR_EQ("2001:db8::1", a.hosts.groups[0]->rules[1]->address);
    ASSERT_STR_EQ("#aabbcc", a.hosts.groups[0]->color);
    ASSERT_EQ(MT_GROUP_DEFAULT_PRIORITY, a.hosts.groups[0]->priority);
    ASSERT_EQ(MT_SUBSCRIPTION_DEFAULT_PRIORITY, a.hosts.subscriptions[0]->priority);
    ASSERT_STR_EQ("lo", a.hosts.subscriptions[0]->fetch_iface);
    char *text = NULL; size_t size = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&a, "0.8", &text, &size));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&b, text, size));
    ASSERT_EQ(2u, b.hosts.subscriptions[0]->n_rules);
    ASSERT(!b.hosts.subscriptions[0]->rules[0]->enable);
    ASSERT_EQ(1u, b.hosts.subscriptions[0]->n_overrides);
    ASSERT_EQ(100u, b.hosts.subscriptions[0]->last_update);
    ASSERT_STR_EQ("lo", b.hosts.subscriptions[0]->fetch_iface);
    cJSON *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_config_save_json(&b, "0.8", &snapshot));
    ASSERT(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(snapshot, "hosts")));
    const cJSON *hosts = cJSON_GetObjectItemCaseSensitive(snapshot, "hosts");
    const cJSON *sub = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(hosts, "subscriptions"), 0);
    ASSERT_STR_EQ("lo", cJSON_GetObjectItemCaseSensitive(sub, "fetch_interface")->valuestring);
    ASSERT(!cJSON_HasObjectItem(sub, "fetchInterface"));
    cJSON *api = mt_hosts_subscription_json(b.hosts.subscriptions[0], false); ASSERT(api);
    ASSERT_STR_EQ("lo", cJSON_GetObjectItemCaseSensitive(api, "fetchInterface")->valuestring);
    ASSERT(!cJSON_HasObjectItem(api, "fetch_interface")); cJSON_Delete(api);
    mt_hosts_config_t clone = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_clone(&clone, &b.hosts));
    ASSERT_STR_EQ("lo", clone.subscriptions[0]->fetch_iface);
    ASSERT(clone.subscriptions[0]->fetch_iface != b.hosts.subscriptions[0]->fetch_iface);
    mt_hosts_config_clear(&clone);
    cJSON_Delete(snapshot); free(text); mt_config_clear(&a); mt_config_clear(&b); PASS();
}

TEST subscription_download_interface_uses_shared_validation_and_system_default(void) {
    const struct { const char *value, *expected; } accepted[] = {
        {NULL, NULL}, {"null", NULL}, {"\"\"", NULL}, {"\"lo\"", "lo"},
        {"\"wg-test.1\"", "wg-test.1"}, {"\"mt-missing0\"", "mt-missing0"},
    };
    for (unsigned persisted = 0; persisted < 2; persisted++) {
        const char *key = persisted ? "fetch_interface" : "fetchInterface";
        for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
            char text[512];
            snprintf(text, sizeof(text), "{\"subscriptions\":[{\"name\":\"Feed\",\"url\":\"https://example.test/hosts\"%s%s%s%s}]}",
                accepted[i].value ? ",\"" : "", accepted[i].value ? key : "",
                accepted[i].value ? "\":" : "", accepted[i].value ? accepted[i].value : "");
            cJSON *json = cJSON_Parse(text); ASSERT(json); mt_hosts_config_t cfg = {0};
            ASSERT_EQ(MT_OK, mt_hosts_config_parse_json(json, &cfg, persisted != 0, NULL, 0));
            const mt_hosts_subscription_t *sub = cfg.subscriptions[0];
            if (accepted[i].expected) { ASSERT_STR_EQ(accepted[i].expected, sub->fetch_iface); }
            else { ASSERT(sub->fetch_iface == NULL); }
            cJSON *canonical = mt_hosts_subscription_json(sub, persisted != 0); ASSERT(canonical);
            ASSERT_EQ(accepted[i].expected != NULL, cJSON_HasObjectItem(canonical, key) != 0);
            cJSON_Delete(canonical); cJSON_Delete(json); mt_hosts_config_clear(&cfg);
        }
        const char *invalid[] = {"123", "true", "[]", "{}", "\"blackhole\"", "\"host!lo\"",
            "\"lo eth0\"", "\"abcdefghijklmnop\"", "\".\"", "\"..\""};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            char text[512]; snprintf(text, sizeof(text),
                "{\"subscriptions\":[{\"name\":\"Feed\",\"url\":\"https://example.test/hosts\",\"%s\":%s}]}", key, invalid[i]);
            cJSON *json = cJSON_Parse(text); ASSERT(json); mt_hosts_config_t cfg = {0};
            ASSERT_EQ(MT_ERR_INVAL, mt_hosts_config_parse_json(json, &cfg, persisted != 0, NULL, 0));
            ASSERT_EQ(0u, cfg.n_subscriptions); cJSON_Delete(json);
        }
    }
    const char *defaults[] = {"null", "~", "''"};
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        char text[512]; snprintf(text, sizeof(text), "configVersion: 0.8\nhosts:\n  subscriptions:\n"
            "  - {name: Feed, url: 'https://example.test/hosts', fetch_interface: %s}\n", defaults[i]);
        mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
        ASSERT(cfg.hosts.subscriptions[0]->fetch_iface == NULL);
        char *yaml = NULL; size_t length = 0;
        ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &yaml, &length));
        ASSERT(strstr(yaml, "fetch_interface") == NULL);
        free(yaml); mt_config_clear(&cfg);
    }
    PASS();
}

TEST manual_duplicate_identity_includes_type_pattern_and_address(void) {
    const char *text = "{\"groups\":[{\"id\":\"aabbccdd\",\"name\":\"Multiple\",\"rules\":["
        "{\"id\":\"00000001\",\"rule\":\"EXAMPLE.TEST.\",\"address\":\"192.0.2.1\"},"
        "{\"id\":\"00000002\",\"rule\":\"example.test\",\"address\":\"192.0.2.2\"},"
        "{\"id\":\"00000003\",\"rule\":\"example.test\",\"address\":\"2001:0DB8::1\"},"
        "{\"id\":\"00000004\",\"type\":\"namespace\",\"rule\":\"example.test\",\"address\":\"192.0.2.1\"}]}]}";
    cJSON *input = cJSON_Parse(text); ASSERT(input); mt_hosts_config_t cfg = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_parse_json(input, &cfg, false, NULL, 0));
    ASSERT_EQ(4u, cfg.groups[0]->n_rules); ASSERT_STR_EQ("2001:db8::1", cfg.groups[0]->rules[2]->address);
    mt_hosts_config_clear(&cfg);
    cJSON *group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(input, "groups"), 0);
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(group, "rules");
    cJSON *duplicate = cJSON_Duplicate(cJSON_GetArrayItem(rules, 2), true); ASSERT(duplicate);
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(duplicate, "id", cJSON_CreateString("00000005")));
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(duplicate, "address", cJSON_CreateString("2001:db8:0:0:0:0:0:1")));
    ASSERT(cJSON_AddItemToArray(rules, duplicate));
    ASSERT_EQ(MT_ERR_EXIST, mt_hosts_config_parse_json(input, &cfg, false, NULL, 0));
    ASSERT_EQ(0u, cfg.n_groups); cJSON_Delete(input); PASS();
}

TEST manual_rule_requires_its_own_valid_address(void) {
    const char *values[] = {"", ",\"address\":\"\"", ",\"address\":\"bad\"", ",\"address\":null",
        ",\"address\":123", ",\"address\":\"192.0.2.1, 2001:db8::1\""};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        char text[512]; snprintf(text, sizeof(text), "{\"groups\":[{\"name\":\"Addresses\","
            "\"rules\":[{\"rule\":\"example.test\"%s}]}]}", values[i]);
        cJSON *input = cJSON_Parse(text); ASSERT(input); mt_hosts_config_t cfg = {0};
        ASSERT_EQ(MT_ERR_INVAL, mt_hosts_config_parse_json(input, &cfg, false, NULL, 0));
        ASSERT_EQ(0u, cfg.n_groups); cJSON_Delete(input);
    }
    PASS();
}

TEST omitted_hosts_are_preserved_and_explicit_empty_hosts_clear(void) {
    mt_config_t c = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&c));
    const char *old = "configVersion: 0.8\ngroups: []\nsubscriptions: []\n";
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, old, strlen(old)));
    ASSERT(!c.hosts.present);
    char *text = NULL; size_t size = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&c, "0.8", &text, &size));
    ASSERT(strstr(text, "hosts:") == NULL); free(text);
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, config, strlen(config)));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, old, strlen(old)));
    ASSERT_EQ(1u, c.hosts.n_groups);
    const char *clear = "configVersion: 0.8\nhosts: {groups: [], subscriptions: []}\n";
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, clear, strlen(clear)));
    ASSERT(c.hosts.present); ASSERT_EQ(0u, c.hosts.n_groups); ASSERT_EQ(0u, c.hosts.n_subscriptions);
    mt_config_clear(&c); PASS();
}

TEST typed_manual_rules_survive_json_yaml_clone_and_domain_default(void) {
    const char *text = "configVersion: 0.8\nhosts:\n  groups:\n"
        "  - id: aabbccdd\n    name: Patterns\n    enable: true\n    rules:\n"
        "    - {id: '00000001', rule: ' EXAMPLE.TEST. ', address: 192.0.2.1, enable: true}\n"
        "    - {id: '00000002', type: namespace, rule: ' EXAMPLE.TEST. ', address: 192.0.2.2, enable: true}\n"
        "    - {id: '00000003', type: wildcard, rule: ' *.EXAMPLE.TEST ', address: 192.0.2.3, enable: true}\n"
        "    - {id: '00000004', type: regex, rule: ' (?-i)^UP\\D\\.example\\.test$ ', address: '2001:db8::1', enable: false}\n";
    mt_config_t a = {0}, b = {0}; mt_hosts_config_t clone = {0};
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&a)); ASSERT_EQ(MT_OK, mt_config_init_defaults(&b));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&a, text, strlen(text)));
    ASSERT_EQ(4u, a.hosts.groups[0]->n_rules);
    ASSERT_STR_EQ("domain", a.hosts.groups[0]->rules[0]->type);
    ASSERT_STR_EQ("example.test", a.hosts.groups[0]->rules[0]->rule);
    ASSERT_STR_EQ("namespace", a.hosts.groups[0]->rules[1]->type);
    ASSERT_STR_EQ("example.test", a.hosts.groups[0]->rules[1]->rule);
    ASSERT_STR_EQ("*.example.test", a.hosts.groups[0]->rules[2]->rule);
    ASSERT_STR_EQ("(?-i)^UP\\D\\.example\\.test$", a.hosts.groups[0]->rules[3]->rule);
    ASSERT_EQ(MT_OK, mt_hosts_config_clone(&clone, &a.hosts));
    char *yaml = NULL; size_t length = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&a, "0.8", &yaml, &length));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&b, yaml, length));
    cJSON *expected = mt_hosts_config_json(&a.hosts, true);
    cJSON *roundtrip = mt_hosts_config_json(&b.hosts, true);
    cJSON *cloned = mt_hosts_config_json(&clone, true);
    ASSERT(expected && roundtrip && cloned);
    ASSERT(cJSON_Compare(expected, roundtrip, true)); ASSERT(cJSON_Compare(expected, cloned, true));
    cJSON_Delete(expected); cJSON_Delete(roundtrip); cJSON_Delete(cloned);
    free(yaml); mt_hosts_config_clear(&clone); mt_config_clear(&a); mt_config_clear(&b); PASS();
}

TEST manual_pattern_validation_is_type_specific_and_bounded(void) {
    const struct { const char *type, *pattern; mt_err_t expected; } cases[] = {
        {"namespace", ".example.test", MT_ERR_INVAL},
        {"namespace", "_service.example.test", MT_ERR_INVAL},
        {"wildcard", "*.example.test.", MT_ERR_INVAL},
        {"wildcard", "**.example.test", MT_ERR_INVAL},
        {"wildcard", "a..example.test", MT_ERR_INVAL},
        {"wildcard", "@mtc:*.example.test", MT_ERR_INVAL},
        {"wildcard", "a\\*.example.test", MT_ERR_INVAL},
        {"regex", "[", MT_ERR_INVAL},
        {"regex", " \t\r\n ", MT_ERR_INVAL},
        {"regex", "(?-i)^UP\\D\\S\\P{N}\\.$", MT_OK},
        {"subnet", "192.0.2.0/24", MT_ERR_INVAL},
        {"Regex", "example", MT_ERR_INVAL},
        {"", "example.test", MT_ERR_INVAL},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *pattern = strdup(cases[i].pattern); ASSERT(pattern);
        ASSERT_EQ(cases[i].expected, mt_hosts_normalize_rule(cases[i].type, &pattern));
        /* Failed validation never changes the owned caller value; regex
         * escapes and final punctuation remain byte-for-byte unchanged. */
        ASSERT_STR_EQ(cases[i].pattern, pattern); free(pattern);
    }
    const char *types[] = {"wildcard", "regex"};
    for (size_t i = 0; i < 2; i++) {
        char *pattern = malloc(MT_HOSTS_MAX_PATTERN_BYTES + 2); ASSERT(pattern);
        memset(pattern, 'a', MT_HOSTS_MAX_PATTERN_BYTES + 1);
        pattern[MT_HOSTS_MAX_PATTERN_BYTES + 1] = '\0';
        ASSERT_EQ(MT_ERR_INVAL, mt_hosts_normalize_rule(types[i], &pattern));
        pattern[MT_HOSTS_MAX_PATTERN_BYTES] = '\0';
        ASSERT_EQ(MT_OK, mt_hosts_normalize_rule(types[i], &pattern));
        ASSERT_EQ(MT_HOSTS_MAX_PATTERN_BYTES, strlen(pattern)); free(pattern);
    }
    PASS();
}

TEST invalid_hosts_cannot_replace_previous_hosts(void) {
    const char *invalid[] = {
        "{groups: [{id: aabbccdd, name: X, rules: [{rule: example.test, address: bad}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{rule: example.test, address: '2001:db8::zz'}]}]}",
        "{groups: [{id: aabbccdd, name: X, priority: 0}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', rule: '*.example.test', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', type: regex, rule: '[', address: '192.0.2.1', enable: false}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', type: namespace, rule: '.example.test', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', type: subnet, rule: '192.0.2.0/24', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', type: wildcard, rule: '*.EXAMPLE.test', address: '192.0.2.1'}, {id: '00000002', type: wildcard, rule: '*.example.test', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '00000001', type: namespace, rule: 'EXAMPLE.test.', address: '192.0.2.1'}, {id: '00000002', type: namespace, rule: 'example.test', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, enable: 'true'}]}",
        "{groups: [], groups: []}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: aabbccdd, rule: 'example.test', address: '192.0.2.1'}]}]}",
        "{groups: [{id: aabbccdd, name: X, rules: [{id: '01020304', rule: 'example.test', address: '192.0.2.1'}]}, {id: '01020304', name: Y}]}",
        "{subscriptions: [{id: aabbccdd, name: X, url: 'https://example.test/hosts', rules: [{id: aabbccdd, rule: 'example.test', address: '192.0.2.1'}]}]}",
        "{subscriptions: [{id: aabbccdd, name: X, url: 'file:///tmp/hosts'}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: blackhole}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: 'lo eth0'}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: 'abcdefghijklmnop'}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: [lo]}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: \"lo\\0bad\"}]}",
        "{subscriptions: [{name: X, url: 'https://example.test/hosts', fetch_interface: lo, fetch_interface: eth0}]}",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        mt_config_t c = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&c));
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, config, strlen(config)));
        char text[2048]; snprintf(text, sizeof(text), "configVersion: 0.8\nhosts: %s\n", invalid[i]);
        ASSERT(mt_config_load_buffer(&c, text, strlen(text)) != MT_OK);
        ASSERT_EQ(1u, c.hosts.n_groups); ASSERT_STR_EQ("Telegram", c.hosts.groups[0]->name);
        ASSERT_STR_EQ("lo", c.hosts.subscriptions[0]->fetch_iface);
        mt_config_clear(&c);
    }
    PASS();
}

TEST nfqueue_rejects_active_hosts_even_empty_enabled_sources(void) {
    const char *text = "configVersion: 0.8\napp: {dnsProxy: {mode: nfqueue}}\n"
        "hosts: {subscriptions: [{id: aabbccdd, name: Feed, enable: true, url: 'https://example.test/hosts', rules: []}]}\n";
    mt_config_t c = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&c));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_load_buffer(&c, text, strlen(text)));
    ASSERT_EQ(0u, c.hosts.n_subscriptions); mt_config_clear(&c); PASS();
}

TEST override_survives_removal_reappearance_and_keeps_row_identity(void) {
    mt_config_t c = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&c));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, config, strlen(config)));
    mt_hosts_subscription_t *s = c.hosts.subscriptions[0];
    mt_id_t id = s->rules[0]->id;
    mt_hosts_record_t **rows = NULL; size_t n = 0;
    ASSERT_EQ(MT_OK, mt_hosts_parse("162.159.138.232 DISCORD.COM.\n162.159.137.232 discord.com\n", &rows, &n, NULL));
    ASSERT_EQ(MT_OK, mt_hosts_sub_refresh(s, rows, n));
    ASSERT(mt_id_equal(id, s->rules[0]->id)); ASSERT(!s->rules[0]->enable); ASSERT(s->rules[1]->enable);
    ASSERT_EQ(MT_OK, mt_hosts_sub_refresh(s, NULL, 0));
    ASSERT_EQ(MT_OK, mt_hosts_parse("162.159.138.232 discord.com\n", &rows, &n, NULL));
    ASSERT_EQ(MT_OK, mt_hosts_sub_refresh(s, rows, n)); ASSERT(!s->rules[0]->enable);
    mt_config_clear(&c); PASS();
}

TEST refreshed_new_rows_cannot_steal_surviving_row_ids(void) {
    mt_config_t c = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&c));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&c, config, strlen(config)));
    mt_hosts_subscription_t *s = c.hosts.subscriptions[0];
    mt_id_t surviving = s->rules[0]->id;
    mt_hosts_record_t **rows = NULL; size_t n = 0;
    /* A newly parsed row can randomly have an old row's ID. The later
     * surviving row must keep its identity, regardless of source order. */
    ASSERT_EQ(MT_OK, mt_hosts_parse("192.0.2.1 new.example.test\n162.159.138.232 discord.com\n", &rows, &n, NULL));
    ASSERT_EQ(2u, n); rows[0]->id = surviving;
    ASSERT_EQ(MT_OK, mt_hosts_sub_refresh(s, rows, n));
    ASSERT(mt_id_equal(surviving, s->rules[1]->id));
    ASSERT(!mt_id_equal(s->rules[0]->id, s->rules[1]->id));
    ASSERT(!s->rules[1]->enable);
    mt_config_clear(&c); PASS();
}

TEST hosts_github_view_urls_fetch_raw_without_changing_other_urls(void) {
    const char *pairs[][2] = {
        {"https://github.com/Flowseal/zapret-discord-youtube/blob/main/.service/hosts", "https://github.com/Flowseal/zapret-discord-youtube/raw/main/.service/hosts"},
        {"https://github.com/owner/repo/blob/topic/branch/path/hosts", "https://github.com/owner/repo/raw/topic/branch/path/hosts"},
        {"https://github.com/owner/repo/raw/main/hosts", "https://github.com/owner/repo/raw/main/hosts"},
        {"https://example.test/owner/repo/blob/main/hosts", "https://example.test/owner/repo/blob/main/hosts"},
        {"https://github.com.example.test/owner/repo/blob/main/hosts", "https://github.com.example.test/owner/repo/blob/main/hosts"},
        {"https://github.com/owner/repo/blob/", "https://github.com/owner/repo/blob/"},
        {"https://github.com/owner/repo?next=/blob/main/hosts", "https://github.com/owner/repo?next=/blob/main/hosts"},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        char *url = NULL; ASSERT_EQ(MT_OK, mt_sub_fetch_hosts_url(pairs[i][0], &url));
        ASSERT_STR_EQ(pairs[i][1], url); free(url);
    }
    PASS();
}

TEST sync_reserves_other_sources_and_parents_in_the_editor_namespace(void) {
    const char *text = "{\"subscriptions\":["
        "{\"id\":\"11223344\",\"name\":\"First\",\"url\":\"https://example.test/hosts\",\"rules\":["
        "{\"id\":\"00000001\",\"rule\":\"example.test\",\"address\":\"192.0.2.1\",\"enable\":false}]},"
        "{\"id\":\"55667788\",\"name\":\"Other\",\"url\":\"https://example.test/hosts2\",\"rules\":["
        "{\"id\":\"00000002\",\"rule\":\"other.test\",\"address\":\"192.0.2.2\"}]}]}";
    cJSON *json = cJSON_Parse(text); ASSERT(json); mt_hosts_config_t c = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_parse_json(json, &c, true, NULL, 0)); cJSON_Delete(json);
    mt_hosts_record_t **rows = NULL; size_t count = 0;
    ASSERT_EQ(MT_OK, mt_hosts_parse("192.0.2.3 new.test\n192.0.2.4 another.test\n192.0.2.1 example.test\n", &rows, &count, NULL));
    ASSERT_EQ(3u, count);
    rows[0]->id = c.subscriptions[1]->id;
    rows[1]->id = c.subscriptions[1]->rules[0]->id;
    mt_id_t survivor = c.subscriptions[0]->rules[0]->id;
    ASSERT_EQ(MT_OK, mt_hosts_sub_refresh_reserved(c.subscriptions[0], rows, count, &c));
    ASSERT(mt_id_equal(survivor, c.subscriptions[0]->rules[2]->id));
    ASSERT(!c.subscriptions[0]->rules[2]->enable);
    ASSERT_EQ(MT_OK, mt_hosts_config_check_limits(&c));
    mt_hosts_config_clear(&c); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(hosts_yaml_json_roundtrip_and_snapshot);
    RUN_TEST(subscription_download_interface_uses_shared_validation_and_system_default);
    RUN_TEST(manual_duplicate_identity_includes_type_pattern_and_address);
    RUN_TEST(manual_rule_requires_its_own_valid_address);
    RUN_TEST(omitted_hosts_are_preserved_and_explicit_empty_hosts_clear);
    RUN_TEST(typed_manual_rules_survive_json_yaml_clone_and_domain_default);
    RUN_TEST(manual_pattern_validation_is_type_specific_and_bounded);
    RUN_TEST(invalid_hosts_cannot_replace_previous_hosts);
    RUN_TEST(nfqueue_rejects_active_hosts_even_empty_enabled_sources);
    RUN_TEST(override_survives_removal_reappearance_and_keeps_row_identity);
    RUN_TEST(refreshed_new_rows_cannot_steal_surviving_row_ids);
    RUN_TEST(hosts_github_view_urls_fetch_raw_without_changing_other_urls);
    RUN_TEST(sync_reserves_other_sources_and_parents_in_the_editor_namespace);
    GREATEST_MAIN_END();
}
