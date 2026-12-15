/* Fail one cJSON allocation at a time. A response must either contain
 * the entire list or fail without retaining any unattached subtree. */
#include "greatest.h"

#include <stdlib.h>
#include "magitrickle/rules_json.h"

static size_t calls, fail_at, live;

static void *tracked_alloc(size_t bytes)
{
    if (++calls == fail_at) { return NULL; }
    void *ptr = malloc(bytes);
    if (ptr) { live++; }
    return ptr;
}

static void tracked_free(void *ptr)
{
    if (ptr) { live--; }
    free(ptr);
}

enum response { SINGLE, GROUP, GROUP_RULES, SUB, SYNC, PREVIEW, SUMMARY };

static cJSON *build(enum response mode)
{
    mt_rule_t rule = {.type = MT_RULE_DOMAIN, .rule = "x.test", .name = "name", .enable = true};
    mt_rule_t *rules[] = {&rule, &rule, &rule};
    mt_group_t group = {.rules = rules, .n_rules = 3, .profile = "p", .name = "group"};
    mt_sub_rule_t row = {.type = MT_RULE_NAMESPACE, .rule = "DOMAIN-SUFFIX,y.test"};
    mt_sub_rule_t *rows[] = {&row, &row, &row};
    mt_sub_override_t override = {.type = MT_RULE_DOMAIN, .rule = "DOMAIN-SUFFIX,y.test", .enable = 0};
    mt_sub_override_t *overrides[] = {&override};
    mt_subscription_t sub = {.rules = rows, .n_rules = 3, .name = "sub", .profile = "p",
        .fetch_iface = "wan", .overrides = overrides, .n_overrides = 1};
    /* All referenced strings above have static storage. The generated
     * identifier must own a copy independent of its formatting buffer. */
    switch (mode) {
    case SINGLE: return mt_rule_json(&rule);
    case GROUP: return mt_group_json(&group, true);
    case GROUP_RULES: return mt_group_rules_json(&group);
    case SUB: return mt_subscription_json(&sub);
    case SYNC: return mt_subscription_sync_json(&sub);
    case PREVIEW: return mt_sub_preview_json(rows, 3, false);
    case SUMMARY: return mt_sub_preview_json(rows, 3, true);
    }
    return NULL;
}

TEST all_response_builders_release_partial_trees(void)
{
    cJSON_Hooks hooks = {.malloc_fn = tracked_alloc, .free_fn = tracked_free};
    for (int mode = SINGLE; mode <= SUMMARY; mode++) {
        size_t count = 0;
        for (size_t i = 0; i == 0 || i <= count; i++) {
            calls = 0;
            fail_at = i;
            cJSON_InitHooks(&hooks);
            cJSON *out = build((enum response)mode);
            bool complete = out != NULL;
            if (!i) { count = calls; }
            cJSON_Delete(out);
            cJSON_InitHooks(NULL);
            ASSERT(count > 0);
            ASSERT_EQ(i == 0, complete);
            ASSERT_EQ((size_t)0, live);
        }
    }
    PASS();
}

TEST rejected_children_are_consumed(void)
{
    fail_at = 0;
    cJSON_Hooks hooks = {.malloc_fn = tracked_alloc, .free_fn = tracked_free};
    cJSON_InitHooks(&hooks);
    bool attached = mt_json_append(NULL, build(GROUP));
    bool added = mt_json_add_static(NULL, "subscription", build(SUB));
    cJSON_InitHooks(NULL);
    ASSERT_FALSE(attached);
    ASSERT_FALSE(added);
    ASSERT_EQ((size_t)0, live);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(all_response_builders_release_partial_trees);
    RUN_TEST(rejected_children_are_consumed);
    GREATEST_MAIN_END();
}
