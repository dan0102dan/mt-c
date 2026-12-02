/* Historical rule corpus plus regressions for intentional wildcard fixes.
 * The frozen compatibility corpus runs in tests/differential. */
#include "greatest.h"

#include "magitrickle/match.h"

#include <string.h>

static bool m1(const char *type, const char *rule, const char *domain)
{
    mt_rule_matcher_t *m = mt_rule_matcher_new(type, rule);
    if (m == NULL) {
        return false;
    }
    bool ok = mt_rule_matcher_match(m, domain);
    mt_rule_matcher_free(m);
    return ok;
}

TEST domain_exact(void)
{
    ASSERT(m1("domain", "example.com", "example.com"));
    ASSERT_FALSE(m1("domain", "example.com", "noexample.com"));
    ASSERT_FALSE(m1("domain", "example.com", "sub.example.com"));
    ASSERT_FALSE(m1("domain", "example.com", "example.com.ru"));
    ASSERT_FALSE(m1("domain", "example.com", ""));
    PASS();
}

TEST namespace_suffix(void)
{
    ASSERT(m1("namespace", "example.com", "example.com"));
    ASSERT(m1("namespace", "example.com", "sub.example.com"));
    ASSERT(m1("namespace", "example.com", "deep.sub.example.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "noexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "notexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "example.com.ru"));
    ASSERT_FALSE(m1("namespace", "example.com", "fakeexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", ""));
    ASSERT_FALSE(m1("namespace", "example.com", "com"));
    ASSERT(m1("namespace", "example.com", ".example.com"));
    /* short namespace */
    ASSERT(m1("namespace", "ru", "ru"));
    ASSERT(m1("namespace", "ru", "example.ru"));
    ASSERT(m1("namespace", "ru", "sub.example.ru"));
    ASSERT_FALSE(m1("namespace", "ru", "ru.com"));
    ASSERT_FALSE(m1("namespace", "ru", ""));
    ASSERT_FALSE(m1("namespace", "ru", "r"));
    PASS();
}

TEST wildcard_go_corpus(void)
{
    ASSERT(m1("wildcard", "ex*le.com", "example.com"));
    ASSERT(m1("wildcard", "ex*le.com", "exle.com"));
    ASSERT_FALSE(m1("wildcard", "ex*le.com", "noexample.com"));
    ASSERT(m1("wildcard", "*.example.com", "sub.example.com"));
    ASSERT_FALSE(m1("wildcard", "*.example.com", "example.com"));
    ASSERT(m1("wildcard", "*example*", "example.com"));
    ASSERT(m1("wildcard", "*example*", "myexamplesite.ru"));
    ASSERT(m1("wildcard", "test*.com", "test123.com"));
    ASSERT(m1("wildcard", "test??.com", "test12.com"));
    ASSERT_FALSE(m1("wildcard", "test??.com", "test123.com"));
    ASSERT_FALSE(m1("wildcard", "test.com", "test12.com"));
    PASS();
}

TEST wildcard_literal_dots_and_exact_questions(void)
{
    static const struct { const char *pattern, *name; bool expected; } cases[] = {
        {"*.google.com", "maps.google.com", true},
        {"*.google.com", "a.b.google.com", true},
        {"*.google.com", ".google.com", true}, /* '*' can be empty */
        {"*.google.com", "google.com", false},
        {"*.google.com", "evilgoogle.com", false},
        {"*.google.com", "xgooglexcom", false},
        {"api.example.com", "apixexample-com", false},
        {"test.com", "testXcom", false},
        {"a.b", "a.b", true},
        {"a.b", "aXb", false},
        {"a.b", "ab", false},
        {"?", "", false},
        {"?", "a", true},
        {"?", ".", true},
        {"?", "ab", false},
        {"??", "a", false},
        {"??", "ab", true},
        {"a?", "a", false},
        {"a?", "ab", true},
        {"a?b", "ab", false},
        {"a?b", "axb", true},
        {"api?.x.com", "api.x.com", false},
        {"api?.x.com", "api1.x.com", true},
        {"api?.x.com", "api12.x.com", false},
        {"foo*bar?baz", "foobarbaz", false},
        {"foo*bar?baz", "fooXXbarYbaz", true},
        {"foo*bar?baz", "foobarbarXbaz", true},
        {"a*b*c", "abc", true},
        {"a*b*c", "aXbYbZc", true},
        {"a*b*c", "aXbYcZ", false},
        {"a**b", "ab", true},
        {"a**b", "axxb", true},
        {"a**b", "ac", false},
        {"*?*", "", false},
        {"*?*", "a", true},
        {"?*?", "a", false},
        {"?*?", "ab", true},
        {"*a?", "a", false},
        {"*a?", "aaab", true},
        {"", "", true},
        {"", "a", false},
        {"*", "", true},
        {"**", "", true},
        {"*", "anything.at.all", true},
        {"[ab]", "a", false}, /* no regex or bracket syntax */
        {"[ab]", "[ab]", true},
        {"a\\.b", "a.b", false}, /* backslash is literal, not an escape */
        {"a\\.b", "a\\.b", true},
        {"\\*", "*", false},
        {"\\*", "\\anything", true},
        {"*EXAMPLE*", "example.com", false},
        {"*EXAMPLE*", "api.EXAMPLE.com", true},
        {"?", "\xc3\xa9", false}, /* match bytes, not Unicode code points */
        {"??", "\xc3\xa9", true},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ASSERT_EQ(cases[i].expected, mt_wildcard_match(cases[i].pattern, cases[i].name));
        ASSERT_EQ(cases[i].expected, m1("wildcard", cases[i].pattern, cases[i].name));
        mt_matcher_t *index = mt_matcher_new();
        ASSERT(index != NULL);
        ASSERT_EQ(MT_OK, mt_matcher_add(index, "wildcard", cases[i].pattern));
        bool found = mt_matcher_match(index, cases[i].name);
        mt_matcher_free(index);
        ASSERT_EQ(cases[i].expected, found);
    }
    PASS();
}

/* Independent prefix-DP oracle for all short strings, not another copy of
 * production's greedy retry logic. It catches interactions of repeated '*',
 * mandatory '?', literal dots, and suffix backtracking. */
static bool wildcard_reference(const char *pattern, const char *name)
{
    bool matched[5][5] = {{true}};
    size_t np = strlen(pattern), nn = strlen(name);
    for (size_t p = 1; p <= np; p++) {
        for (size_t n = 0; n <= nn; n++) {
            if (pattern[p - 1] == '*') {
                matched[p][n] = matched[p - 1][n] || (n > 0 && matched[p][n - 1]);
            } else {
                matched[p][n] = n > 0 && matched[p - 1][n - 1] &&
                    (pattern[p - 1] == '?' || pattern[p - 1] == name[n - 1]);
            }
        }
    }
    return matched[np][nn];
}

static void short_word(size_t code, const char *alphabet, char word[5])
{
    size_t n = 0, base = strlen(alphabet);
    while (code > 0) {
        word[n++] = alphabet[(code - 1) % base];
        code = (code - 1) / base;
    }
    word[n] = '\0';
}

TEST wildcard_exhaustive_short_patterns(void)
{
    /* Lengths 0..4: (1+5+25+125+625) patterns × (1+3+9+27+81) names. */
    for (size_t p = 0; p < 781; p++) {
        char pattern[5];
        short_word(p, "ab.*?", pattern);
        for (size_t n = 0; n < 121; n++) {
            char name[5];
            short_word(n, "ab.", name);
            ASSERT_EQ(wildcard_reference(pattern, name), mt_wildcard_match(pattern, name));
        }
    }
    PASS();
}

TEST regex_pcre2(void)
{
    ASSERT(m1("regex", "^ex[apm]{3}le.com$", "example.com"));
    ASSERT(m1("regex", "^ex[apm]{3}le.com$", "exapple.com"));
    ASSERT_FALSE(m1("regex", "^ex[apm]{3}le.com$", "noexample.com"));
    ASSERT(m1("regex", "example", "example.com"));       /* substring */
    ASSERT_FALSE(m1("regex", "^example$", "example.com"));
    ASSERT(m1("regex", "(?i)EXAMPLE", "example.com"));
    ASSERT(m1("regex", "\\d+\\.example", "123.example"));
    /* case-insensitive by default (IgnoreCase) */
    ASSERT(m1("regex", "EXAMPLE", "example.com"));
    PASS();
}

TEST invalid_regex_never_matches(void)
{
    mt_rule_matcher_t *m = mt_rule_matcher_new("regex", "[invalid(regex");
    ASSERT(m != NULL);
    ASSERT_FALSE(mt_rule_matcher_ok(m));
    ASSERT_FALSE(mt_rule_matcher_match(m, "anything"));
    mt_rule_matcher_free(m);
    PASS();
}

TEST subnet_types_never_match(void)
{
    ASSERT_FALSE(m1("subnet", "10.0.0.0/8", "example.com"));
    ASSERT_FALSE(m1("subnet6", "fd00::/8", "example.com"));
    ASSERT_FALSE(m1("unknown", "example.com", "example.com"));
    PASS();
}

TEST group_index_matches_like_rules(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m != NULL);
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "domain", "exact.example.com"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "namespace", "ns.example.org"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "wildcard", "*.wild.net"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "regex", "^r[0-9]+\\.example\\.io$"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "subnet", "10.0.0.0/8"));

    ASSERT(mt_matcher_match(m, "exact.example.com"));
    ASSERT_FALSE(mt_matcher_match(m, "sub.exact.example.com"));
    ASSERT(mt_matcher_match(m, "ns.example.org"));
    ASSERT(mt_matcher_match(m, "a.b.ns.example.org"));
    ASSERT(mt_matcher_match(m, ".ns.example.org"));
    ASSERT_FALSE(mt_matcher_match(m, "xns.example.org"));
    ASSERT(mt_matcher_match(m, "a.wild.net"));
    ASSERT_FALSE(mt_matcher_match(m, "wild.net"));
    ASSERT(mt_matcher_match(m, "r42.example.io"));
    ASSERT_FALSE(mt_matcher_match(m, "rx.example.io"));
    ASSERT_FALSE(mt_matcher_match(m, "10.0.0.1"));

    mt_matcher_free(m);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(domain_exact);
    RUN_TEST(namespace_suffix);
    RUN_TEST(wildcard_go_corpus);
    RUN_TEST(wildcard_literal_dots_and_exact_questions);
    RUN_TEST(wildcard_exhaustive_short_patterns);
    RUN_TEST(regex_pcre2);
    RUN_TEST(invalid_regex_never_matches);
    RUN_TEST(subnet_types_never_match);
    RUN_TEST(group_index_matches_like_rules);
    GREATEST_MAIN_END();
}
