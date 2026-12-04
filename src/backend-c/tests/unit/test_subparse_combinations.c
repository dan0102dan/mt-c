/* Deterministic combinations of independent subscription fragments. The
 * expected rules are fixture data, never inferred by the parser under test. */
#include "greatest.h"

#include <stdio.h>
#include <string.h>

#include "magitrickle/subparse.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

typedef struct expected_rule {
    const char *rule;
    const char *type;
} expected_rule_t;

typedef struct fragment {
    const char *name;
    const char *source; /* Physical lines use LF here; the builder varies it. */
    const expected_rule_t *expected;
    size_t n_expected;
} fragment_t;

static const expected_rule_t bare_names[] = {
    {"shared.example", MT_RULE_NAMESPACE},
    {"Shared.Example", MT_RULE_NAMESPACE},
    {"printer", MT_RULE_NAMESPACE},
};

static const expected_rule_t bare_patterns[] = {
    {"*.wild.example", MT_RULE_WILDCARD},
    {"plain?mark", MT_RULE_REGEX},
    {"^bare\\.example$", MT_RULE_REGEX},
    {"foo[.]com", MT_RULE_REGEX},
    {"(api|cdn)\\.example$", MT_RULE_REGEX},
};

static const expected_rule_t bare_ips[] = {
    {"192.0.2.1", MT_RULE_SUBNET},
    {"198.51.100.0/24", MT_RULE_SUBNET},
    {"2001:DB8::1", MT_RULE_SUBNET6},
    {"2001:db8:1::/48", MT_RULE_SUBNET6},
};

static const expected_rule_t csv_domains[] = {
    {"shared.example", MT_RULE_NAMESPACE},
    {"csv.example", MT_RULE_NAMESPACE},
    {"Shared.Example", MT_RULE_NAMESPACE},
};

static const expected_rule_t csv_patterns_ips[] = {
    {"*.wild.example", MT_RULE_WILDCARD},
    {"wild-tail.example", MT_RULE_NAMESPACE},
    {"192.0.2.1", MT_RULE_SUBNET},
    {"ip4-tail.example", MT_RULE_NAMESPACE},
    {"2001:DB8::1", MT_RULE_SUBNET6},
    {"ip6-tail.example", MT_RULE_NAMESPACE},
    {"*keyword*", MT_RULE_WILDCARD},
    {"word-tail.example", MT_RULE_NAMESPACE},
};

static const expected_rule_t typed_names[] = {
    {"DOMAIN,shared.example", MT_RULE_DOMAIN},
    {"DOMAIN-SUFFIX,shared.example", MT_RULE_NAMESPACE},
};

static const expected_rule_t typed_patterns[] = {
    {"DOMAIN-KEYWORD,needle", MT_RULE_WILDCARD},
    {"DOMAIN-WILDCARD,*.wild.example", MT_RULE_WILDCARD},
    {"DOMAIN-KEYWORD,#tag", MT_RULE_WILDCARD},
    {"DOMAIN-KEYWORD,a*b?c", MT_RULE_WILDCARD},
};

static const expected_rule_t typed_ips[] = {
    {"IP-CIDR,192.0.2.0/24", MT_RULE_SUBNET},
    {"IP-CIDR6,2001:db8::/32", MT_RULE_SUBNET6},
    {"IP-CIDR6,2001:db8:1::/48", MT_RULE_SUBNET6},
    {"IP-CIDR,198.51.100.5", MT_RULE_SUBNET},
};

static const expected_rule_t typed_regexes[] = {
    {"DOMAIN-REGEX,^n[0-9]{1,3}\\.example$", MT_RULE_REGEX},
    {"DOMAIN-REGEX,^[a,b]\\.example$", MT_RULE_REGEX},
    {"DOMAIN-REGEX,^first,Second#tag$", MT_RULE_REGEX},
    {"DOMAIN-REGEX,Some words", MT_RULE_REGEX},
};

static const fragment_t fragments[] = {
    {"bare-names", "shared.example\nShared.Example\nprinter\nshared.example\n",
     bare_names, COUNT(bare_names)},
    {"bare-patterns", "*.wild.example\nplain?mark\n^bare\\.example$\n"
                      "foo[.]com\n(api|cdn)\\.example$\n",
     bare_patterns, COUNT(bare_patterns)},
    {"bare-ips", "192.0.2.1\n198.51.100.0/24\n2001:DB8::1\n2001:db8:1::/48\n",
     bare_ips, COUNT(bare_ips)},
    {"csv-domains", " , , shared.example ,csv.example,,\nShared.Example,shared.example\n",
     csv_domains, COUNT(csv_domains)},
    {"csv-patterns-ips", "*.wild.example,wild-tail.example\n"
                         "192.0.2.1,ip4-tail.example\n"
                         "2001:DB8::1,ip6-tail.example\n"
                         "*keyword*,word-tail.example\n",
     csv_patterns_ips, COUNT(csv_patterns_ips)},
    {"typed-names-aliases", " domain ,SHARED.EXAMPLE.,proxy\n"
                           "DOMAIN-SUFFIX, Shared.Example.,direct\n"
                           "HOST,shared.example,another-policy\n"
                           "hOsT-sUfFiX,SHARED.EXAMPLE\n",
     typed_names, COUNT(typed_names)},
    {"typed-patterns-alias", "DOMAIN-KEYWORD,Needle\nHOST-KEYWORD,NEEDLE,proxy\n"
                            "DOMAIN-WILDCARD,*.WILD.EXAMPLE,proxy\n"
                            "DOMAIN-KEYWORD,#tag\nDOMAIN-KEYWORD,A*B?C\n",
     typed_patterns, COUNT(typed_patterns)},
    {"typed-ips-flags-alias", "IP-CIDR,192.0.2.0/24,no-resolve\n"
                             "IP-CIDR6,2001:DB8::/32,proxy,no-resolve\n"
                             "IP6-CIDR,2001:db8::/32\n"
                             "IP-CIDR,2001:db8:1::/48,policy\n"
                             "IP-CIDR,198.51.100.5,proxy\n",
     typed_ips, COUNT(typed_ips)},
    {"typed-regex-commas", "DOMAIN-REGEX,^n[0-9]{1,3}\\.example$\n"
                          "domain-regex,^[a,b]\\.example$\n"
                          "DOMAIN-REGEX,^first,Second#tag$\n"
                          "DOMAIN-REGEX,Some words\n",
     typed_regexes, COUNT(typed_regexes)},
    {"unsupported", "GEOIP,CN\nPROCESS-NAME,hidden.exe\n"
                    "AND,((DOMAIN,hidden.example),(NETWORK,UDP))\n"
                    "RULE-SET,other.example,proxy\nDOMAIN\n", NULL, 0},
    {"malformed-ambiguous", "UNKNOWN-TYPE,hidden.example\nprinter,router\n"
                            "DOMAIN,invalid..example\nDOMAIN,,proxy\n"
                            "DOMAIN-WILDCARD,[ab].example\nDOMAIN-KEYWORD,\n"
                            "IP-CIDR,192.0.2.0/24,src\nIP-CIDR6,2001:db8::/129\n"
                            "DOMAIN,valid.example,no-resolve\n"
                            "DOMAIN,valid.example,proxy,extra\nDOMAIN-REGEX,[\n"
                            "rules:\npayload:\nsome words\nfoo[\n", NULL, 0},
    {"comments", "#DOMAIN,hidden.example\n##DOMAIN,hidden.example\n"
                 " \t#DOMAIN,hidden.example,proxy\n#shared.example,commented.example\n"
                 ";DOMAIN,hidden.example\n //DOMAIN,hidden.example\n\n \t\n", NULL, 0},
};

static const expected_rule_t anchor_expected[] = {
    {"DOMAIN,shared.example", MT_RULE_DOMAIN},
};

static const fragment_t anchor = {
    "typed-anchor", "DOMAIN,shared.example\n", anchor_expected, COUNT(anchor_expected),
};

typedef struct source_case {
    char source[8192];
    size_t used;
    expected_rule_t expected[64];
    size_t n_expected;
} source_case_t;

/* Kept alive until Greatest reports an assertion failure after helper return. */
static char case_name[256];

static bool append_bytes(source_case_t *test, const char *text, size_t length)
{
    if (length >= sizeof(test->source) - test->used) { return false; }
    memcpy(test->source + test->used, text, length);
    test->used += length;
    test->source[test->used] = '\0';
    return true;
}

static bool append_fragment(source_case_t *test, const fragment_t *fragment,
                            const char *separator)
{
    for (const char *p = fragment->source; *p; p++) {
        if (*p == '\n') {
            if (!append_bytes(test, separator, strlen(separator))) { return false; }
        } else if (!append_bytes(test, p, 1)) { return false; }
    }
    /* Combine explicit expectations, retaining the first exact identity.
     * There is no tokenization, validation or type inference in this oracle. */
    for (size_t i = 0; i < fragment->n_expected; i++) {
        const expected_rule_t *expected = &fragment->expected[i];
        size_t j = 0;
        for (; j < test->n_expected; j++) {
            if (strcmp(test->expected[j].rule, expected->rule) == 0) { break; }
        }
        if (j != test->n_expected) {
            if (strcmp(test->expected[j].type, expected->type) != 0) { return false; }
            continue;
        }
        if (test->n_expected == COUNT(test->expected)) { return false; }
        test->expected[test->n_expected++] = *expected;
    }
    return true;
}

static bool compose_case(source_case_t *test, const fragment_t *first,
                         const fragment_t *second, const fragment_t *insert,
                         unsigned placement, const char *separator,
                         bool bom, bool final_newline)
{
    test->used = 0;
    test->n_expected = 0;
    test->source[0] = '\0';
    if (bom && !append_bytes(test, "\xef\xbb\xbf", 3)) { return false; }
    if (placement == 0 && !append_fragment(test, insert, separator)) { return false; }
    if (!append_fragment(test, first, separator)) { return false; }
    if (placement == 1 && !append_fragment(test, insert, separator)) { return false; }
    if (!append_fragment(test, second, separator)) { return false; }
    if (placement == 2 && !append_fragment(test, insert, separator)) { return false; }
    if (!final_newline) {
        size_t length = strlen(separator);
        if (test->used < length ||
            memcmp(test->source + test->used - length, separator, length) != 0) {
            return false;
        }
        test->used -= length;
        test->source[test->used] = '\0';
    }
    return true;
}

static bool matches_expectation(const source_case_t *test)
{
    mt_sub_rule_t **rules = NULL;
    size_t n = 0;
    mt_err_t err = mt_sub_parse_rules(test->source, &rules, &n);
    bool matches = err == MT_OK && n == test->n_expected;
    for (size_t i = 0; matches && i < n; i++) {
        const mt_sub_rule_t *rule = rules[i];
        matches = rule && rule->rule && rule->type && rule->enable &&
                  !mt_id_is_zero(rule->id) &&
                  strcmp(rule->rule, test->expected[i].rule) == 0 &&
                  strcmp(rule->type, test->expected[i].type) == 0;
        for (size_t j = 0; matches && j < i; j++) {
            matches = !mt_id_equal(rule->id, rules[j]->id);
        }
    }
    if (!matches) {
        fprintf(stderr, "\n%s: err=%d, expected=%zu, actual=%zu\nsource:\n%s\n",
                case_name, (int)err, test->n_expected, n, test->source);
        for (size_t i = 0; i < test->n_expected; i++) {
            fprintf(stderr, "expected[%zu]: %s | %s\n", i,
                    test->expected[i].rule, test->expected[i].type);
        }
        for (size_t i = 0; i < n; i++) {
            const mt_sub_rule_t *rule = rules[i];
            fprintf(stderr, "actual[%zu]: %s | %s\n", i,
                    rule && rule->rule ? rule->rule : "<null>",
                    rule && rule->type ? rule->type : "<null>");
        }
    }
    mt_sub_rules_free(rules, n);
    return matches;
}

TEST ordered_fragment_pairs_with_all_text_layouts(void)
{
    const char *separators[] = {"\n", "\r\n", "\r"};
    size_t combinations = 0;
    for (size_t left = 0; left < COUNT(fragments); left++) {
        for (size_t right = 0; right < COUNT(fragments); right++) {
            for (size_t separator = 0; separator < COUNT(separators); separator++) {
                for (unsigned layout = 0; layout < 4; layout++) {
                    for (unsigned placement = 0; placement < 3; placement++) {
                        snprintf(case_name, sizeof(case_name),
                                 "%s + %s, separator=%zu, layout=%u, anchor=%u",
                                 fragments[left].name, fragments[right].name,
                                 separator, layout, placement);
                        source_case_t test;
                        ASSERTm(case_name, compose_case(&test, &fragments[left],
                                &fragments[right], &anchor, placement, separators[separator],
                                (layout & 1u) != 0, (layout & 2u) != 0));
                        ASSERTm(case_name, matches_expectation(&test));
                        combinations++;
                    }
                }
            }
        }
    }
    /* 12 x 12 ordered pairs x 3 separators x 2 BOM x 2 ending x 3 positions. */
    ASSERT_EQ(5184u, combinations);
    PASS();
}

TEST commented_records_never_activate_the_mixed_guard(void)
{
    const char *comments[] = {
        "#DOMAIN,hidden.example\n", "##DOMAIN,hidden.example\n",
        " \t#DOMAIN,hidden.example,proxy\n", "#GEOIP,CN\n",
        "#DOMAIN-REGEX,^x{1,3}$\n", ";DOMAIN,hidden.example\n",
        " \t//DOMAIN,hidden.example\n", "#one,two,three\n",
    };
    const expected_rule_t first_expected[] = {
        {"printer", MT_RULE_NAMESPACE}, {"router", MT_RULE_NAMESPACE},
    };
    const expected_rule_t second_expected[] = {
        {"MY-SITE", MT_RULE_NAMESPACE}, {"example.com", MT_RULE_NAMESPACE},
    };
    const fragment_t first = {
        "single-labels", "printer,router\n", first_expected, COUNT(first_expected),
    };
    const fragment_t second = {
        "unknown-looking-name", "MY-SITE,example.com\n",
        second_expected, COUNT(second_expected),
    };
    const char *separators[] = {"\n", "\r\n", "\r"};
    size_t combinations = 0;
    for (size_t comment = 0; comment < COUNT(comments); comment++) {
        const fragment_t ignored = {"comment", comments[comment], NULL, 0};
        for (size_t separator = 0; separator < COUNT(separators); separator++) {
            for (unsigned layout = 0; layout < 4; layout++) {
                for (unsigned placement = 0; placement < 3; placement++) {
                    snprintf(case_name, sizeof(case_name),
                             "comment=%zu, separator=%zu, layout=%u, position=%u",
                             comment, separator, layout, placement);
                    source_case_t test;
                    ASSERTm(case_name, compose_case(&test, &first, &second, &ignored,
                            placement, separators[separator],
                            (layout & 1u) != 0, (layout & 2u) != 0));
                    ASSERTm(case_name, matches_expectation(&test));
                    combinations++;
                }
            }
        }
    }
    ASSERT_EQ(288u, combinations);
    PASS();
}

TEST unsupported_or_malformed_records_activate_the_guard_alone(void)
{
    const char *records[] = {
        "GEOIP,CN\n", "PROCESS-NAME,hidden.exe\n",
        "AND,((DOMAIN,hidden.example),(NETWORK,UDP))\n", "DOMAIN,\n",
        "DOMAIN,invalid..example\n", "IP-CIDR,192.0.2.0/24,src\n",
        "DOMAIN-WILDCARD,[ab].example\n", "DOMAIN-REGEX,[\n",
    };
    const fragment_t first = {"ambiguous-csv", "printer,router\n", NULL, 0};
    const expected_rule_t second_expected[] = {
        {"shared.example", MT_RULE_NAMESPACE}, {"tail.example", MT_RULE_NAMESPACE},
    };
    const fragment_t second = {
        "ordinary-csv", "shared.example,tail.example\n",
        second_expected, COUNT(second_expected),
    };
    const char *separators[] = {"\n", "\r\n", "\r"};
    size_t combinations = 0;
    for (size_t record = 0; record < COUNT(records); record++) {
        const fragment_t ignored = {"skipped-record", records[record], NULL, 0};
        for (size_t separator = 0; separator < COUNT(separators); separator++) {
            for (unsigned layout = 0; layout < 4; layout++) {
                for (unsigned placement = 0; placement < 3; placement++) {
                    snprintf(case_name, sizeof(case_name),
                             "skipped=%zu, separator=%zu, layout=%u, position=%u",
                             record, separator, layout, placement);
                    source_case_t test;
                    ASSERTm(case_name, compose_case(&test, &first, &second, &ignored,
                            placement, separators[separator],
                            (layout & 1u) != 0, (layout & 2u) != 0));
                    ASSERTm(case_name, matches_expectation(&test));
                    combinations++;
                }
            }
        }
    }
    ASSERT_EQ(288u, combinations);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(ordered_fragment_pairs_with_all_text_layouts);
    RUN_TEST(commented_records_never_activate_the_mixed_guard);
    RUN_TEST(unsupported_or_malformed_records_activate_the_guard_alone);
    GREATEST_MAIN_END();
}
