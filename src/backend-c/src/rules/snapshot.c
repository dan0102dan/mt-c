#include "magitrickle/rulesnap.h"

#include <stdlib.h>
#include <string.h>

#include "magitrickle/sub_runtime.h"
#include "magitrickle/subparse.h"

static void group_snapshot_free(mt_group_snapshot_t *g)
{
    if (g == NULL) {
        return;
    }
    free(g->name);
    mt_matcher_free(g->matcher);
    free(g);
}

/* The snapshot owns the entry immediately so that all partial builds use
 * the same cleanup path. Take ownership of name even on failure. */
static mt_matcher_t *append_snapshot_entry(mt_ruleset_snapshot_t *snap, mt_id_t id,
                                            char *name)
{
    if (!name) { return NULL; }
    mt_group_snapshot_t *gs = calloc(1, sizeof(*gs));
    if (!gs) { free(name); return NULL; }
    gs->id = id;
    gs->name = name;
    gs->matcher = mt_matcher_new();
    snap->groups[snap->n_groups++] = gs;
    return gs->matcher;
}

mt_ruleset_snapshot_t *mt_ruleset_snapshot_build(const mt_config_t *cfg)
{
    mt_ruleset_snapshot_t *snap = calloc(1, sizeof(*snap));
    if (snap == NULL) {
        return NULL;
    }
    if (cfg->n_groups > SIZE_MAX - cfg->n_subscriptions) { goto fail; }
    size_t cap = cfg->n_groups + cfg->n_subscriptions;
    if (cap == 0) {
        return snap;
    }
    snap->groups = calloc(cap, sizeof(mt_group_snapshot_t *));
    if (snap->groups == NULL) {
        free(snap);
        return NULL;
    }

    for (size_t i = 0; i < cfg->n_groups; i++) {
        const mt_group_t *g = cfg->groups[i];
        if (!g->enable) {
            continue; /* disabled groups can never emit an action */
        }
        mt_matcher_t *m = append_snapshot_entry(snap, g->id, strdup(g->name ? g->name : ""));
        if (!m) { goto fail; }
        for (size_t j = 0; j < g->n_rules; j++) {
            const mt_rule_t *r = g->rules[j];
            if (r->enable && mt_matcher_add(m, r->type, r->rule) != MT_OK) { goto fail; }
        }
    }

    /* The matcher owns its pattern data. Borrow typed payloads directly
     * while building it, without cloning an entire temporary group. Only
     * wildcard inputs can require conversion to the imported dialect. */
    for (size_t i = 0; i < cfg->n_subscriptions; i++) {
        const mt_subscription_t *sub = cfg->subscriptions[i];
        if (!mt_sub_runtime_enabled(sub)) { continue; }
        mt_matcher_t *m = append_snapshot_entry(snap, sub->id, mt_sub_runtime_name(sub));
        if (!m) { goto fail; }
        for (size_t j = 0; j < sub->n_rules; j++) {
            const mt_sub_rule_t *r = sub->rules[j];
            if (!r->enable) { continue; }
            char *converted = NULL;
            const char *pattern;
            if (strcmp(r->type, MT_RULE_WILDCARD) == 0) {
                converted = mt_sub_rule_runtime_pattern(r->rule, r->type);
                pattern = converted;
            } else {
                pattern = mt_sub_rule_pattern(r->rule);
            }
            if (!pattern) { goto fail; }
            mt_err_t err = mt_matcher_add(m, r->type, pattern);
            free(converted);
            if (err != MT_OK) { goto fail; }
        }
    }
    return snap;

fail:
    mt_ruleset_snapshot_free(snap);
    return NULL;
}

void mt_ruleset_snapshot_free(mt_ruleset_snapshot_t *snap)
{
    if (snap == NULL) {
        return;
    }
    for (size_t i = 0; i < snap->n_groups; i++) {
        group_snapshot_free(snap->groups[i]);
    }
    free(snap->groups);
    free(snap);
}
