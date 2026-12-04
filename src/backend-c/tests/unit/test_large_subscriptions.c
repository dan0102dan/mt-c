#include "greatest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "magitrickle/lookup.h"
#include "magitrickle/subparse.h"
#include "magitrickle/rand.h"

mt_err_t __real_mt_random_bytes(uint8_t *buf, size_t len);
mt_err_t __wrap_mt_random_bytes(uint8_t *buf, size_t len);
static unsigned entropy_calls;
static int entropy_mode;
static atomic_bool *cancel_during_entropy;
static unsigned cancel_after_entropy_calls;
mt_err_t __wrap_mt_random_bytes(uint8_t *buf, size_t len) {
    entropy_calls++;
    if (cancel_during_entropy && entropy_calls == cancel_after_entropy_calls) {
        atomic_store(cancel_during_entropy, true);
    }
    if (entropy_mode == 1) { return MT_ERR_SYS; }
    if (entropy_mode == 2) { memset(buf, 0, len); return MT_OK; }
    return __real_mt_random_bytes(buf, len);
}

static char *list_of(size_t count, bool duplicates) {
    size_t cap = count * (duplicates ? 64u : 32u) + 1;
    char *list = malloc(cap);
    if (!list) { return NULL; }
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        int n = snprintf(list + used, cap - used, "10.%zu.%zu.1/32\r\n", i / 256, i % 256);
        if (n < 0 || (size_t)n >= cap - used) { free(list); return NULL; }
        used += (size_t)n;
        if (duplicates) {
            n = snprintf(list + used, cap - used, "10.%zu.%zu.1/32\n", i / 256, i % 256);
            if (n < 0 || (size_t)n >= cap - used) { free(list); return NULL; }
            used += (size_t)n;
        }
    }
    list[used] = '\0';
    return list;
}

TEST fifty_thousand_rules_parse_refresh_and_compare(void) {
    const size_t count = 50000;
    char *list = list_of(count, true); ASSERT(list);
    mt_sub_rule_t **rules = NULL; size_t n = 0;
    entropy_calls = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(list, &rules, &n)); ASSERT_EQ(count, n);
    ASSERT(entropy_calls <= 256u); /* batches, not 50000 entropy device opens */
    ASSERT_STR_EQ("10.0.0.1/32", rules[0]->rule);
    ASSERT_STR_EQ("10.195.79.1/32", rules[count - 1]->rule);
    mt_lookup_t ids = {0};
    for (size_t i = 0; i < n; i++) {
        ASSERT(!mt_id_is_zero(rules[i]->id));
        bool inserted = false;
        ASSERT_EQ(MT_OK, mt_lookup_put(&ids, rules[i]->id.b, 4, i, &inserted));
        ASSERT(inserted); ASSERT(rules[i]->enable); ASSERT_STR_EQ("subnet", rules[i]->type);
    }
    mt_lookup_clear(&ids);
    rules[2]->enable = false;
    ASSERT_EQ(MT_OK, mt_strset(&rules[2]->type, "regex"));
    mt_sub_rule_t **refreshed = NULL; size_t nr = 0;
    ASSERT_EQ(MT_OK, mt_sub_refresh_rules(list, rules, n, &refreshed, &nr));
    ASSERT_EQ(n, nr); ASSERT(mt_sub_same_rules(rules, n, refreshed, nr));
    for (size_t i = 0; i < n; i++) { ASSERT(mt_id_equal(rules[i]->id, refreshed[i]->id)); }
    ASSERT(!refreshed[2]->enable); ASSERT_STR_EQ("regex", refreshed[2]->type);
    mt_sub_rule_t *tmp = refreshed[0]; refreshed[0] = refreshed[nr - 1]; refreshed[nr - 1] = tmp;
    ASSERT(mt_sub_same_rules(rules, n, refreshed, nr));
    refreshed[2]->enable = true;
    ASSERT(!mt_sub_same_rules(rules, n, refreshed, nr));
    mt_sub_rules_free(rules, n); mt_sub_rules_free(refreshed, nr); free(list); PASS();
}

TEST parser_bounds_and_cancellation_fail_without_partial_output(void) {
    mt_sub_rule_t **rules = NULL; size_t n = 123;
    atomic_bool cancel; atomic_init(&cancel, true);
    ASSERT_EQ(MT_ERR_CANCELED, mt_sub_parse_rules_cancel("example.com", &rules, &n, &cancel));
    ASSERT(!rules); ASSERT_EQ(0u, n);
    char *long_line = malloc(MT_SUB_MAX_LINE_BYTES + 2); ASSERT(long_line);
    memset(long_line, 'a', MT_SUB_MAX_LINE_BYTES + 1); long_line[MT_SUB_MAX_LINE_BYTES + 1] = '\0';
    ASSERT_EQ(MT_ERR_LIMIT, mt_sub_parse_rules(long_line, &rules, &n));
    ASSERT(!rules); ASSERT_EQ(0u, n); free(long_line);
    char *list = list_of(MT_SUB_MAX_RULES + 1, false); ASSERT(list);
    ASSERT_EQ(MT_ERR_LIMIT, mt_sub_parse_rules(list, &rules, &n));
    ASSERT(!rules); ASSERT_EQ(0u, n); free(list); PASS();
}

TEST mixed_entry_length_boundaries_and_failed_refresh_are_atomic(void) {
    const char *prefix = "kept.example\nDOMAIN,kept.example\n";
    const struct {
        const char *head, *tail, *type;
        bool bare, policy;
        size_t canonical_growth;
    } cases[] = {
        {"kept.example,", ",after.example", "namespace", true, false, 0},
        {"DOMAIN-KEYWORD,", "\nafter.example", "wildcard", false, false, 0},
        /* Discarding an upstream policy must not bypass the physical-line limit. */
        {"DOMAIN,policy.example,", "\nafter.example", "domain", false, true, 0},
        /* Both raw lines fit, but HOST -> DOMAIN adds two canonical bytes:
         * exactly 4096 is accepted; 4097 must still abort the operation. */
        {"HOST-KEYWORD,", "\nafter.example", "wildcard", false, false, 2},
    };
    mt_sub_rule_t **old = NULL; size_t n_old = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(prefix, &old, &n_old));
    ASSERT_EQ(2u, n_old);
    old[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_strset(&old[0]->type, "regex"));
    mt_sub_rule_t *old_first = old[0], *old_second = old[1];
    char *old_pattern = old[0]->rule, *old_type = old[0]->type;
    mt_id_t first_id = old[0]->id, second_id = old[1]->id;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t head_len = strlen(cases[i].head), prefix_len = strlen(prefix);
        size_t payload_limit = MT_SUB_MAX_LINE_BYTES -
            (cases[i].bare ? 0 : head_len + cases[i].canonical_growth);
        size_t capacity = prefix_len + head_len + payload_limit + strlen(cases[i].tail) + 2;
        char *source = malloc(capacity); ASSERT(source);
        memcpy(source, prefix, prefix_len);
        memcpy(source + prefix_len, cases[i].head, head_len);
        for (size_t extra = 0; extra <= 1; extra++) {
            size_t payload_len = payload_limit + extra;
            memset(source + prefix_len + head_len, 'a', payload_len);
            strcpy(source + prefix_len + head_len + payload_len, cases[i].tail);
            mt_sub_rule_t **rules = NULL; size_t n = 99;
            mt_err_t err = mt_sub_parse_rules(source, &rules, &n);
            if (extra == 0) {
                ASSERT_EQ(MT_OK, err); ASSERT_EQ(4u, n);
                ASSERT_STR_EQ("kept.example", rules[0]->rule);
                ASSERT_STR_EQ("DOMAIN,kept.example", rules[1]->rule);
                ASSERT_STR_EQ(cases[i].type, rules[2]->type);
                if (cases[i].policy) {
                    ASSERT_STR_EQ("DOMAIN,policy.example", rules[2]->rule);
                } else {
                    ASSERT_EQ(MT_SUB_MAX_LINE_BYTES, strlen(rules[2]->rule));
                }
                ASSERT_STR_EQ("after.example", rules[3]->rule);
                mt_sub_rules_free(rules, n);
            } else {
                ASSERT_EQ(MT_ERR_LIMIT, err); ASSERT(!rules); ASSERT_EQ(0u, n);
                n = 99;
                ASSERT_EQ(MT_ERR_LIMIT, mt_sub_refresh_rules(source, old, n_old, &rules, &n));
                ASSERT(!rules); ASSERT_EQ(0u, n);
                ASSERT_EQ(2u, n_old);
                ASSERT(old[0] == old_first); ASSERT(old[1] == old_second);
                ASSERT(old[0]->rule == old_pattern); ASSERT(old[0]->type == old_type);
                ASSERT(mt_id_equal(first_id, old[0]->id));
                ASSERT(mt_id_equal(second_id, old[1]->id));
                ASSERT_STR_EQ("kept.example", old[0]->rule);
                ASSERT_STR_EQ("regex", old[0]->type); ASSERT_FALSE(old[0]->enable);
                ASSERT_STR_EQ("DOMAIN,kept.example", old[1]->rule);
                ASSERT_STR_EQ("domain", old[1]->type); ASSERT(old[1]->enable);
            }
        }
        free(source);
    }
    mt_sub_rules_free(old, n_old); PASS();
}

TEST mixed_unique_rule_limit_ignores_duplicates_and_comments(void) {
    size_t capacity = MT_SUB_MAX_RULES * 32 + MT_SUB_MAX_LINE_BYTES + 256;
    char *source = malloc(capacity); ASSERT(source);
    const char *prefix = "DOMAIN,typed.example\n";
    size_t used = strlen(prefix);
    memcpy(source, prefix, used);
    for (size_t i = 1; i < MT_SUB_MAX_RULES; i++) {
        int wrote = snprintf(source + used, capacity - used, "item%zu.example,", i);
        ASSERT(wrote > 0 && (size_t)wrote < capacity - used);
        used += (size_t)wrote;
    }
    /* At the exact cap, duplicates of both source forms still succeed.
     * The alias must canonicalize before deduplication, and skipped records
     * and comma-containing comments must not count as additional rules. */
    const char *tail = "\nHOST,TYPED.EXAMPLE\nitem1.example\nGEOIP,CN\n#DOMAIN,ignored.example,";
    size_t tail_len = strlen(tail);
    memcpy(source + used, tail, tail_len); used += tail_len;
    memset(source + used, ',', MT_SUB_MAX_LINE_BYTES + 1);
    used += MT_SUB_MAX_LINE_BYTES + 1;
    source[used++] = '\n'; source[used] = '\0';
    mt_sub_rule_t **rules = NULL; size_t n = 99;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules(source, &rules, &n));
    ASSERT_EQ(MT_SUB_MAX_RULES, n);
    ASSERT_STR_EQ("DOMAIN,typed.example", rules[0]->rule);
    ASSERT_STR_EQ("domain", rules[0]->type);
    ASSERT_STR_EQ("item1.example", rules[1]->rule);
    char last[32]; snprintf(last, sizeof(last), "item%zu.example", MT_SUB_MAX_RULES - 1);
    ASSERT_STR_EQ(last, rules[n - 1]->rule);
    ASSERT_STR_EQ("namespace", rules[n - 1]->type);
    mt_sub_rules_free(rules, n);
    strcpy(source + used, "DOMAIN,overflow.example");
    rules = NULL; n = 99;
    ASSERT_EQ(MT_ERR_LIMIT, mt_sub_parse_rules(source, &rules, &n));
    ASSERT(!rules); ASSERT_EQ(0u, n);
    free(source); PASS();
}

TEST mixed_comma_line_cancellation_interrupts_before_later_errors(void) {
    /* A second entropy refill occurs after a nonempty candidate has been
     * built. Raising cancellation there is deterministic and requires no
     * worker timing. A later oversized token distinguishes prompt cancellation
     * within the CSV line from a check only after the whole line was parsed. */
    size_t capacity = 1024 * 32 + MT_SUB_MAX_LINE_BYTES + 128;
    char *source = malloc(capacity); ASSERT(source);
    const char *prefix = "DOMAIN,typed.example\n";
    size_t used = strlen(prefix);
    memcpy(source, prefix, used);
    for (size_t i = 0; i < 1024; i++) {
        int wrote = snprintf(source + used, capacity - used, "item%zu.example,", i);
        ASSERT(wrote > 0 && (size_t)wrote < capacity - used);
        used += (size_t)wrote;
    }
    memset(source + used, 'a', MT_SUB_MAX_LINE_BYTES + 1);
    source[used + MT_SUB_MAX_LINE_BYTES + 1] = '\0';
    atomic_bool cancel; atomic_init(&cancel, false);
    mt_sub_rule_t **rules = NULL; size_t n = 99;
    entropy_calls = 0;
    cancel_after_entropy_calls = 2;
    cancel_during_entropy = &cancel;
    mt_err_t err = mt_sub_parse_rules_cancel(source, &rules, &n, &cancel);
    cancel_during_entropy = NULL;
    free(source);
    ASSERT(atomic_load(&cancel)); ASSERT_EQ(2u, entropy_calls);
    ASSERT_EQ(MT_ERR_CANCELED, err); ASSERT(!rules); ASSERT_EQ(0u, n);
    PASS();
}

TEST refresh_preserves_first_existing_and_repairs_duplicate_ids(void) {
    mt_sub_rule_t **old = NULL, **fresh = NULL; size_t n = 0, nf = 0;
    ASSERT_EQ(MT_OK, mt_sub_parse_rules("one.example\ntwo.example", &old, &n));
    old[1]->id = old[0]->id;
    ASSERT_EQ(MT_OK, mt_sub_refresh_rules("one.example\ntwo.example\nthree.example", old, n, &fresh, &nf));
    ASSERT_EQ(3u, nf); ASSERT(mt_id_equal(fresh[0]->id, old[0]->id));
    ASSERT(!mt_id_equal(fresh[0]->id, fresh[1]->id)); ASSERT(!mt_id_is_zero(fresh[1]->id));
    ASSERT(mt_id_equal(old[0]->id, old[1]->id)); /* baseline is never mutated */
    mt_sub_rules_free(fresh, nf);
    ASSERT_EQ(MT_OK, mt_strset(&old[1]->rule, "one.example")); old[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_sub_refresh_rules("one.example", old, n, &fresh, &nf));
    ASSERT_EQ(1u, nf); ASSERT(!fresh[0]->enable); ASSERT(mt_id_equal(fresh[0]->id, old[0]->id));
    mt_sub_rules_free(fresh, nf); mt_sub_rules_free(old, n); PASS();
}

TEST lookup_binary_keys_growth_and_first_value_wins(void) {
    mt_lookup_t map = {0};
    ASSERT(!mt_lookup_get(&map, NULL, 0, NULL));
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, NULL, 0, 99, NULL));
    for (uint32_t i = 0; i < 50000; i++) {
        bool inserted = false;
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &i, sizeof(i), (size_t)i + 1, &inserted)); ASSERT(inserted);
    }
    for (uint32_t i = 0; i < 50000; i++) {
        size_t value = 0; bool inserted = true;
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &i, sizeof(i), 0, &inserted)); ASSERT(!inserted);
        ASSERT(mt_lookup_get(&map, &i, sizeof(i), &value)); ASSERT_EQ((size_t)i + 1, value);
    }
    size_t value; ASSERT(mt_lookup_get(&map, NULL, 0, &value)); ASSERT_EQ(99u, value);
    mt_lookup_clear(&map); ASSERT_EQ(0u, map.len); mt_lookup_clear(&map); PASS();
}

TEST entropy_failure_and_repeated_zero_ids_terminate_cleanly(void) {
    mt_sub_rule_t **rules = NULL; size_t n = 0;
    entropy_mode = 1;
    mt_err_t failed = mt_sub_parse_rules("one.example\ntwo.example", &rules, &n);
    entropy_mode = 0;
    ASSERT_EQ(MT_ERR_SYS, failed); ASSERT(!rules); ASSERT_EQ(0u, n);
    entropy_mode = 2;
    failed = mt_sub_parse_rules("one.example", &rules, &n);
    entropy_mode = 0;
    ASSERT_EQ(MT_ERR_SYS, failed); ASSERT(!rules); ASSERT_EQ(0u, n);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(entropy_failure_and_repeated_zero_ids_terminate_cleanly);
    RUN_TEST(fifty_thousand_rules_parse_refresh_and_compare);
    RUN_TEST(parser_bounds_and_cancellation_fail_without_partial_output);
    RUN_TEST(mixed_entry_length_boundaries_and_failed_refresh_are_atomic);
    RUN_TEST(mixed_unique_rule_limit_ignores_duplicates_and_comments);
    RUN_TEST(mixed_comma_line_cancellation_interrupts_before_later_errors);
    RUN_TEST(refresh_preserves_first_existing_and_repairs_duplicate_ids);
    RUN_TEST(lookup_binary_keys_growth_and_first_value_wins);
    GREATEST_MAIN_END();
}
