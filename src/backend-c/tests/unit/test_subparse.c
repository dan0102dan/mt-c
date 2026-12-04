/* Ports the corpus from src/backend/subscriptions/{parse,validate}_test.go */
#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/subparse.h"

TEST type_detection(void)
{
    ASSERT_STR_EQ("namespace", mt_sub_detect_type("example.com"));
    ASSERT_STR_EQ("namespace", mt_sub_detect_type("sub.example.net"));
    ASSERT_STR_EQ("subnet", mt_sub_detect_type("10.0.0.0/8"));
    ASSERT_STR_EQ("subnet", mt_sub_detect_type("192.168.1.1"));
    ASSERT_STR_EQ("subnet6", mt_sub_detect_type("fd00::/8"));
    ASSERT_STR_EQ("subnet6", mt_sub_detect_type("2001:db8::1"));
    ASSERT_STR_EQ("wildcard", mt_sub_detect_type("*.example.com"));
    /* regex checked before wildcard: strings valid as regex win */
    ASSERT_STR_EQ("regex", mt_sub_detect_type("^example\\.com$"));
    /* invalid octet -> not subnet; dots make it a valid domain? no:
     * "300.1.2.3" chars are digits+dots and no leading/trailing dot,
     * so it is a valid domain -> namespace (Go behaviour) */
    ASSERT_STR_EQ("namespace", mt_sub_detect_type("300.1.2.3"));
    PASS();
}

TEST parse_dedup_and_comments(void)
{
    const char *list =
        "# comment\n"
        "example.com\n"
        "example.com\n"
        "  spaced.example.com  \n"
        "\n"
        "a.com,b.com\r\nc.com";
    mt_sub_rule_t **rules = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(list, &rules, &n));
    ASSERT_EQ(5u, (unsigned)n);
    ASSERT_STR_EQ("example.com", rules[0]->rule);
    ASSERT_STR_EQ("spaced.example.com", rules[1]->rule);
    ASSERT_STR_EQ("a.com", rules[2]->rule);
    ASSERT_STR_EQ("b.com", rules[3]->rule);
    ASSERT_STR_EQ("c.com", rules[4]->rule);
    for (size_t i = 0; i < n; i++) {
        ASSERT(rules[i]->enable);
        ASSERT_FALSE(mt_id_is_zero(rules[i]->id));
        mt_sub_rule_free(rules[i]);
    }
    free(rules);
    PASS();
}

TEST mixed_subscription_refresh_keeps_bare_domains(void)
{
    const char list[] =
        "cluster.wtf\n"
        "#\n"
        "elevenmusic.io\n"
        "#\n"
        "xda-developers.com\n"
        "xdaimages.com\n"
        "#\n"
        "notion.so\n"
        "notion.com\n"
        "notionusercontent.com\n"
        "#\n"
        "linuxiac.com\n"
        "linuxiac.b-cdn.net\n"
        "#cdn.shortpixel.ai\n"
        "#\n"
        "devart.com";
    const char *expected[] = {
        "cluster.wtf", "elevenmusic.io", "xda-developers.com", "xdaimages.com",
        "notion.so", "notion.com", "notionusercontent.com", "linuxiac.com",
        "linuxiac.b-cdn.net", "devart.com",
    };
    mt_sub_rule_t **old = NULL, **fresh = NULL;
    size_t n_old = 0, n_fresh = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(list, &old, &n_old));
    ASSERT_EQ(10u, (unsigned)n_old);
    for (size_t i = 0; i < n_old; i++) {
        ASSERT_STR_EQ(expected[i], old[i]->rule);
        ASSERT_STR_EQ(MT_RULE_NAMESPACE, old[i]->type);
    }

    /* Refreshing a formerly untyped source must preserve user overrides. */
    old[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_strset(&old[0]->type, MT_RULE_DOMAIN));
    const char *added[] = {
        "DOMAIN, flathub.org", "#DOMAIN,flathub.org", "##DOMAIN,flathub.org",
    };
    for (size_t variant = 0; variant < sizeof(added) / sizeof(added[0]); variant++) {
        char mixed[sizeof(list) + 64];
        snprintf(mixed, sizeof(mixed), "%s\n%s", list, added[variant]);
        ASSERT_EQ(MT_OK, mt_sub_refresh_rules(mixed, old, n_old, &fresh, &n_fresh));
        ASSERT_EQ(n_old + (variant == 0 ? 1u : 0u), n_fresh);
        for (size_t i = 0; i < n_old; i++) {
            ASSERT_STR_EQ(expected[i], fresh[i]->rule);
            ASSERT_STR_EQ(old[i]->type, fresh[i]->type);
            ASSERT(mt_id_equal(old[i]->id, fresh[i]->id));
            ASSERT_EQ(old[i]->enable, fresh[i]->enable);
        }
        if (variant == 0) {
            ASSERT_STR_EQ("DOMAIN,flathub.org", fresh[10]->rule);
            ASSERT_STR_EQ("flathub.org", mt_sub_rule_pattern(fresh[10]->rule));
            ASSERT_STR_EQ(MT_RULE_DOMAIN, fresh[10]->type);
            ASSERT(fresh[10]->enable);
        }
        mt_sub_rules_free(fresh, n_fresh);
    }
    mt_sub_rules_free(old, n_old);
    PASS();
}

TEST comments_are_skipped_before_comma_tokenization(void)
{
    const char *separators[] = {"\n", "\r\n", "\r"};
    for (size_t separator = 0; separator < sizeof(separators) / sizeof(separators[0]); separator++) {
        const char *nl = separators[separator];
        for (unsigned mixed = 0; mixed < 2; mixed++) {
            char text[1024];
            snprintf(text, sizeof(text),
                     "\xef\xbb\xbf#DOMAIN,hidden-one.example%s"
                     " \t##DOMAIN,hidden-two.example%s"
                     "before.example%s"
                     "#one,two,three%s"
                     ";DOMAIN,hidden-semicolon.example%s"
                     " \t//DOMAIN,hidden-slashes.example%s"
                     "middle.example,after.example%s"
                     "%s%s"
                     " \t#DOMAIN,hidden-last.example",
                     nl, nl, nl, nl, nl, nl, nl,
                     mixed ? "DOMAIN,typed.example" : "", mixed ? nl : "");
            mt_sub_rule_t **rules = NULL;
            size_t n = 0;
            ASSERT_EQ(MT_OK, mt_sub_parse_rules(text, &rules, &n));
            ASSERT_EQ(3u + mixed, n);
            ASSERT_STR_EQ("before.example", rules[0]->rule);
            ASSERT_STR_EQ("middle.example", rules[1]->rule);
            ASSERT_STR_EQ("after.example", rules[2]->rule);
            if (mixed) { ASSERT_STR_EQ("DOMAIN,typed.example", rules[3]->rule); }
            mt_sub_rules_free(rules, n);
        }
    }
    PASS();
}

TEST comments_only_return_empty_rules(void)
{
    const char *lists[] = {
        "#DOMAIN,flathub.org", "##DOMAIN,flathub.org",
        " \t#one.example,two.example,three.example",
        "\xef\xbb\xbf#DOMAIN,one.example\r\n\t##DOMAIN,two.example\r#three,four\n#",
    };
    for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
        mt_sub_rule_t **rules = NULL;
        size_t n = 99;
        ASSERT_EQ(MT_OK, mt_sub_parse_rules(lists[i], &rules, &n));
        ASSERT(rules == NULL);
        ASSERT_EQ(0u, n);
    }
    PASS();
}

TEST mixed_formats_keep_order_identity_and_overrides(void)
{
    const char *first = "A.example, a.example,*.wild.example.net\n";
    const char *second =
        "192.0.2.0/24,2001:db8::/32\n"
        "^regex\\.example$\n"
        "foo[.]com\n"
        "A.example,tail.example\n";
    const char *typed = "DOMAIN, a.example\n";
    const char *expected[] = {
        "A.example", "a.example", "*.wild.example.net", "192.0.2.0/24",
        "2001:db8::/32", "^regex\\.example$", "foo[.]com", "tail.example",
    };
    const char *types[] = {
        MT_RULE_NAMESPACE, MT_RULE_NAMESPACE, MT_RULE_WILDCARD, MT_RULE_SUBNET,
        MT_RULE_SUBNET6, MT_RULE_REGEX, MT_RULE_REGEX, MT_RULE_NAMESPACE,
    };
    char source[1024];
    snprintf(source, sizeof(source), "%s%s", first, second);
    mt_sub_rule_t **old = NULL;
    size_t n_old = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(source, &old, &n_old));
    ASSERT_EQ(sizeof(expected) / sizeof(expected[0]), n_old);
    for (size_t i = 0; i < n_old; i++) {
        ASSERT_STR_EQ(expected[i], old[i]->rule);
        ASSERT_STR_EQ(types[i], old[i]->type);
    }
    old[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_strset(&old[0]->type, MT_RULE_DOMAIN));

    const size_t typed_positions[] = {0, 3, 8};
    for (size_t placement = 0; placement < 3; placement++) {
        snprintf(source, sizeof(source), "%s%s%s%s%s",
                 placement == 0 ? typed : "", first,
                 placement == 1 ? typed : "", second,
                 placement == 2 ? typed : "");
        mt_sub_rule_t **fresh = NULL;
        size_t n_fresh = 0;
        ASSERT_EQ(MT_OK, mt_sub_refresh_rules(source, old, n_old, &fresh, &n_fresh));
        ASSERT_EQ(n_old + 1, n_fresh);
        size_t original = 0;
        for (size_t i = 0; i < n_fresh; i++) {
            if (i == typed_positions[placement]) {
                ASSERT_STR_EQ("DOMAIN,a.example", fresh[i]->rule);
                ASSERT_STR_EQ(MT_RULE_DOMAIN, fresh[i]->type);
                ASSERT(fresh[i]->enable);
            } else {
                ASSERT_STR_EQ(expected[original], fresh[i]->rule);
                ASSERT_STR_EQ(old[original]->type, fresh[i]->type);
                ASSERT(mt_id_equal(old[original]->id, fresh[i]->id));
                ASSERT_EQ(old[original]->enable, fresh[i]->enable);
                original++;
            }
        }
        ASSERT_EQ(n_old, original);
        mt_sub_rules_free(fresh, n_fresh);
    }
    mt_sub_rules_free(old, n_old);
    PASS();
}

TEST hash_inside_typed_payload_is_literal(void)
{
    mt_sub_rule_t **rules = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(
        "#DOMAIN-REGEX,^hidden#value$\n"
        "DOMAIN-REGEX,^foo#bar$\n"
        "DOMAIN-KEYWORD,#tag", &rules, &n));
    ASSERT_EQ(2u, n);
    ASSERT_STR_EQ("DOMAIN-REGEX,^foo#bar$", rules[0]->rule);
    ASSERT_STR_EQ(MT_RULE_REGEX, rules[0]->type);
    ASSERT_STR_EQ("DOMAIN-KEYWORD,#tag", rules[1]->rule);
    ASSERT_STR_EQ(MT_RULE_WILDCARD, rules[1]->type);
    mt_sub_rules_free(rules, n);
    PASS();
}

TEST mixed_source_keeps_ambiguous_records_whole(void)
{
    mt_sub_rule_t **rules = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("printer,router", &rules, &n));
    ASSERT_EQ(2u, n);
    ASSERT_STR_EQ("printer", rules[0]->rule);
    ASSERT_STR_EQ("router", rules[1]->rule);
    mt_sub_rules_free(rules, n);

    const char *body =
        ",, a.example,b.example\n"
        "*.wild.example,wild-tail.example\n"
        "192.0.2.0/24,ip4-tail.example\n"
        "2001:db8::/32,ip6-tail.example\n"
        "UNKNOWN-TYPE,hidden.example\n"
        "printer,router\n"
        "^regex\\.example$\n"
        "foo[.]com\n"
        "plain?mark\n"
        "rules:\npayload:\nsome words\nfoo[\n";
    const char *expected[] = {
        "a.example", "b.example", "*.wild.example", "wild-tail.example",
        "192.0.2.0/24", "ip4-tail.example", "2001:db8::/32", "ip6-tail.example",
        "^regex\\.example$", "foo[.]com", "plain?mark",
    };
    const char *types[] = {
        MT_RULE_NAMESPACE, MT_RULE_NAMESPACE, MT_RULE_WILDCARD, MT_RULE_NAMESPACE,
        MT_RULE_SUBNET, MT_RULE_NAMESPACE, MT_RULE_SUBNET6, MT_RULE_NAMESPACE,
        MT_RULE_REGEX, MT_RULE_REGEX, MT_RULE_REGEX,
    };
    const size_t count = sizeof(expected) / sizeof(expected[0]);
    const char *typed = "DOMAIN,typed.example\n";
    for (unsigned typed_first = 0; typed_first < 2; typed_first++) {
        char source[1024];
        snprintf(source, sizeof(source), "%s%s%s", typed_first ? typed : "", body,
                 typed_first ? "" : typed);
        ASSERT_EQ(MT_OK, mt_sub_parse_rules(source, &rules, &n));
        ASSERT_EQ(count + 1, n);
        for (size_t i = 0; i < count; i++) {
            size_t index = i + typed_first;
            ASSERT_STR_EQ(expected[i], rules[index]->rule);
            ASSERT_STR_EQ(types[i], rules[index]->type);
        }
        size_t index = typed_first ? 0 : count;
        ASSERT_STR_EQ("DOMAIN,typed.example", rules[index]->rule);
        ASSERT_STR_EQ(MT_RULE_DOMAIN, rules[index]->type);
        mt_sub_rules_free(rules, n);
    }
    PASS();
}

TEST long_comments_do_not_consume_rule_limits(void)
{
    const size_t comment_size = MT_SUB_MAX_LINE_BYTES + 1;
    const char *prefix = " \t#DOMAIN,";
    const size_t offset = strlen(prefix);
    const size_t capacity = offset + comment_size + 128;
    char *source = malloc(capacity);
    ASSERT(source != NULL);
    memcpy(source, prefix, offset);
    memset(source + offset, 'a', comment_size);
    for (unsigned mixed = 0; mixed < 2; mixed++) {
        snprintf(source + offset + comment_size, capacity - offset - comment_size,
                 ",hidden.example\nkept.example%s",
                 mixed ? "\nDOMAIN,typed.example" : "");
        mt_sub_rule_t **rules = NULL;
        size_t n = 0;
        ASSERT_EQ(MT_OK, mt_sub_parse_rules(source, &rules, &n));
        ASSERT_EQ(1u + mixed, n);
        ASSERT_STR_EQ("kept.example", rules[0]->rule);
        if (mixed) { ASSERT_STR_EQ("DOMAIN,typed.example", rules[1]->rule); }
        mt_sub_rules_free(rules, n);
    }
    free(source);
    PASS();
}

TEST comma_lists_apply_length_limits_to_individual_rules(void)
{
    const size_t count = 512;
    const size_t capacity = count * 32 + 64;
    char *source = malloc(capacity);
    ASSERT(source != NULL);
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        int written = snprintf(source + used, capacity - used, "%sr%zu.example", i ? "," : "", i);
        ASSERT(written > 0 && (size_t)written < capacity - used);
        used += (size_t)written;
    }
    ASSERT(used > MT_SUB_MAX_LINE_BYTES);
    for (unsigned mixed = 0; mixed < 2; mixed++) {
        snprintf(source + used, capacity - used, "%s", mixed ? "\nDOMAIN,typed.example" : "");
        mt_sub_rule_t **rules = NULL;
        size_t n = 0;
        ASSERT_EQ(MT_OK, mt_sub_parse_rules(source, &rules, &n));
        ASSERT_EQ(count + mixed, n);
        for (size_t i = 0; i < count; i++) {
            char expected[32];
            snprintf(expected, sizeof(expected), "r%zu.example", i);
            ASSERT_STR_EQ(expected, rules[i]->rule);
            ASSERT_STR_EQ(MT_RULE_NAMESPACE, rules[i]->type);
        }
        if (mixed) { ASSERT_STR_EQ("DOMAIN,typed.example", rules[count]->rule); }
        mt_sub_rules_free(rules, n);
    }
    free(source);

    const char *prefix = "kept.example,";
    const size_t offset = strlen(prefix);
    source = malloc(offset + MT_SUB_MAX_LINE_BYTES + 128);
    ASSERT(source != NULL);
    memcpy(source, prefix, offset);
    memset(source + offset, 'x', MT_SUB_MAX_LINE_BYTES + 1);
    for (unsigned mixed = 0; mixed < 2; mixed++) {
        snprintf(source + offset + MT_SUB_MAX_LINE_BYTES + 1, 127,
                 ",after.example%s", mixed ? "\nDOMAIN,typed.example" : "");
        mt_sub_rule_t **rules = NULL;
        size_t n = 99;
        ASSERT_EQ(MT_ERR_LIMIT, mt_sub_parse_rules(source, &rules, &n));
        ASSERT(rules == NULL);
        ASSERT_EQ(0u, n);
    }
    free(source);
    PASS();
}

TEST mixed_subscription_preserves_record_boundaries(void)
{
    const char *list =
        "\xef\xbb\xbf# comment\r\n"
        "DOMAIN,Example.com\r\n"
        "  example.com  \r\n"
        "GEOIP,CN\r\n"
        "UNKNOWN-TYPE,8.8.8.8/24\r\n"
        "DOMAIN,invalid..com\r\n"
        "AND,((DOMAIN,ignored.com),(NETWORK,UDP))\r\n"
        "DOMAIN\r\n"
        "rules:\r\n"
        "; ignored.com\r\n"
        "// ignored.com\r\n"
        "*.wild.example.net\r\n"
        "192.0.2.0/24\r\n"
        "2001:db8::/32\r\n"
        "DOMAIN-REGEX,^a[0-9]{1,3}\\.example\\.com$\r\n"
        "example.com\r\n"
        "after.example";
    const char *expected[] = {
        "DOMAIN,example.com", "example.com", "*.wild.example.net", "192.0.2.0/24",
        "2001:db8::/32", "DOMAIN-REGEX,^a[0-9]{1,3}\\.example\\.com$", "after.example",
    };
    const char *types[] = {
        MT_RULE_DOMAIN, MT_RULE_NAMESPACE, MT_RULE_WILDCARD, MT_RULE_SUBNET,
        MT_RULE_SUBNET6, MT_RULE_REGEX, MT_RULE_NAMESPACE,
    };
    mt_sub_rule_t **rules = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(list, &rules, &n));
    ASSERT_EQ(sizeof(expected) / sizeof(expected[0]), n);
    for (size_t i = 0; i < n; i++) {
        ASSERT_STR_EQ(expected[i], rules[i]->rule);
        ASSERT_STR_EQ(types[i], rules[i]->type);
    }
    mt_sub_rules_free(rules, n);
    PASS();
}

TEST refresh_preserves_existing_overrides(void)
{
    /* TestRefreshRulesPreservesExistingOverrides port */
    mt_sub_rule_t *ex0 = mt_sub_rule_new();
    mt_sub_rule_t *ex1 = mt_sub_rule_new();
    ASSERT(ex0 != NULL && ex1 != NULL);
    ex0->id = (mt_id_t){{0xaa, 0xbb, 0xcc, 0xdd}};
    mt_strset(&ex0->rule, "example.com");
    mt_strset(&ex0->type, "domain");
    ex0->enable = false;
    ex1->id = (mt_id_t){{0x11, 0x22, 0x33, 0x44}};
    mt_strset(&ex1->rule, "*.example.org");
    mt_strset(&ex1->type, "wildcard");
    ex1->enable = true;
    mt_sub_rule_t *existing[] = {ex0, ex1};

    mt_sub_rule_t **out = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_sub_refresh_rules("example.com\nsub.example.net\n",
                                          existing, 2, &out, &n));
    ASSERT_EQ(2u, (unsigned)n);
    ASSERT_STR_EQ("example.com", out[0]->rule);
    ASSERT(mt_id_equal(out[0]->id, ex0->id));
    ASSERT_STR_EQ("domain", out[0]->type);
    ASSERT_FALSE(out[0]->enable);
    ASSERT_STR_EQ("sub.example.net", out[1]->rule);
    ASSERT_FALSE(mt_id_is_zero(out[1]->id));
    ASSERT(out[1]->enable);

    mt_sub_rule_free(ex0);
    mt_sub_rule_free(ex1);
    for (size_t i = 0; i < n; i++) {
        mt_sub_rule_free(out[i]);
    }
    free(out);
    PASS();
}

TEST same_rules_ignores_order(void)
{
    mt_sub_rule_t *l0 = mt_sub_rule_new(), *l1 = mt_sub_rule_new();
    mt_sub_rule_t *r0 = mt_sub_rule_new(), *r1 = mt_sub_rule_new();
    l0->id = (mt_id_t){{1, 2, 3, 4}};
    mt_strset(&l0->rule, "example.com");
    mt_strset(&l0->type, "domain");
    l0->enable = true;
    l1->id = (mt_id_t){{5, 6, 7, 8}};
    mt_strset(&l1->rule, "*.example.org");
    mt_strset(&l1->type, "wildcard");
    l1->enable = false;
    r0->id = l1->id;
    mt_strset(&r0->rule, "*.example.org");
    mt_strset(&r0->type, "wildcard");
    r0->enable = false;
    r1->id = l0->id;
    mt_strset(&r1->rule, "example.com");
    mt_strset(&r1->type, "domain");
    r1->enable = true;

    mt_sub_rule_t *left[] = {l0, l1};
    mt_sub_rule_t *right[] = {r0, r1};
    ASSERT(mt_sub_same_rules(left, 2, right, 2));

    /* flip enable -> not same */
    r1->enable = false;
    ASSERT_FALSE(mt_sub_same_rules(left, 2, right, 2));

    mt_sub_rule_free(l0);
    mt_sub_rule_free(l1);
    mt_sub_rule_free(r0);
    mt_sub_rule_free(r1);
    PASS();
}

TEST is_due_logic(void)
{
    mt_subscription_t *s = mt_subscription_new();
    ASSERT(s != NULL);
    mt_strset(&s->url, "https://example.com/list.txt");
    s->enable = true;
    s->interval = 3600;
    s->last_update = 0;
    s->last_check = 0;
    ASSERT(mt_sub_is_due(s, 1000000)); /* never checked -> due */
    s->last_check = 999000;
    ASSERT_FALSE(mt_sub_is_due(s, 1000000)); /* 1000s ago < 3600 */
    ASSERT(mt_sub_is_due(s, 999000 + 3600));
    s->enable = false;
    ASSERT_FALSE(mt_sub_is_due(s, 999000 + 7200));
    s->enable = true;
    s->interval = 0;
    ASSERT_FALSE(mt_sub_is_due(s, 999000 + 7200));
    mt_subscription_free(s);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(type_detection);
    RUN_TEST(parse_dedup_and_comments);
    RUN_TEST(mixed_subscription_refresh_keeps_bare_domains);
    RUN_TEST(comments_are_skipped_before_comma_tokenization);
    RUN_TEST(comments_only_return_empty_rules);
    RUN_TEST(mixed_formats_keep_order_identity_and_overrides);
    RUN_TEST(hash_inside_typed_payload_is_literal);
    RUN_TEST(mixed_source_keeps_ambiguous_records_whole);
    RUN_TEST(long_comments_do_not_consume_rule_limits);
    RUN_TEST(comma_lists_apply_length_limits_to_individual_rules);
    RUN_TEST(mixed_subscription_preserves_record_boundaries);
    RUN_TEST(refresh_preserves_existing_overrides);
    RUN_TEST(same_rules_ignores_order);
    RUN_TEST(is_due_logic);
    GREATEST_MAIN_END();
}
