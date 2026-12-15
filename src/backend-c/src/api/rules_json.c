/* JSON for routing groups and subscription lists. Attach each child as soon
 * as it exists so a failure at any field can unwind from the root. */
#include "magitrickle/rules_json.h"

static bool add_id(cJSON *obj, mt_id_t id)
{
    char text[MT_ID_STR_LEN];
    mt_id_format(id, text);
    return mt_json_add_static(obj, "id", cJSON_CreateString(text));
}

/* Keys are literals. Large rule arrays need no second copy of their text. */
static bool add_text(cJSON *obj, const char *key, const char *value)
{
    return mt_json_add_static(obj, key, cJSON_CreateStringReference(value ? value : ""));
}

cJSON *mt_rule_json(const mt_rule_t *r)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, r->id) || !add_text(obj, "name", r->name) ||
        !add_text(obj, "type", r->type) || !add_text(obj, "rule", r->rule) ||
        !mt_json_add_static(obj, "enable", cJSON_CreateBool(r->enable))) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

static bool add_group_rules(cJSON *obj, const mt_group_t *g)
{
    cJSON *arr = cJSON_AddArrayToObject(obj, "rules");
    if (!arr) { return false; }
    for (size_t i = 0; i < g->n_rules; i++) {
        if (!mt_json_append(arr, mt_rule_json(g->rules[i]))) { return false; }
    }
    return true;
}

cJSON *mt_group_rules_json(const mt_group_t *g)
{
    cJSON *out = cJSON_CreateObject();
    if (!out || !add_group_rules(out, g)) { cJSON_Delete(out); return NULL; }
    return out;
}

cJSON *mt_group_json(const mt_group_t *g, bool with_rules)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, g->id) || !add_text(obj, "name", g->name) ||
        !add_text(obj, "color", g->color) || !add_text(obj, "interface", g->iface) ||
        (g->profile && *g->profile && !add_text(obj, "profile", g->profile)) ||
        !cJSON_AddBoolToObject(obj, "enable", g->enable) ||
        !cJSON_AddNumberToObject(obj, "priority", g->priority) ||
        (with_rules && !add_group_rules(obj, g))) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

static bool add_sub_rules(cJSON *obj, mt_sub_rule_t *const *rules, size_t n)
{
    cJSON *arr = cJSON_AddArrayToObject(obj, "rules");
    if (!arr) { return false; }
    for (size_t i = 0; i < n; i++) {
        const mt_sub_rule_t *r = rules[i];
        cJSON *row = cJSON_CreateObject();
        if (!mt_json_append(arr, row) || !add_id(row, r->id) ||
            !add_text(row, "rule", r->rule) || !add_text(row, "type", r->type) ||
            !mt_json_add_static(row, "enable", cJSON_CreateBool(r->enable))) {
            return false;
        }
    }
    return true;
}

static bool add_overrides(cJSON *obj, const mt_subscription_t *s)
{
    if (!s->n_overrides) { return true; }
    cJSON *arr = cJSON_AddArrayToObject(obj, "overrides");
    if (!arr) { return false; }
    for (size_t i = 0; i < s->n_overrides; i++) {
        const mt_sub_override_t *o = s->overrides[i];
        cJSON *row = cJSON_CreateObject();
        if (!mt_json_append(arr, row) || !add_text(row, "rule", o->rule) ||
            (o->type && !add_text(row, "type", o->type)) ||
            (o->enable >= 0 && !mt_json_add_static(row, "enable", cJSON_CreateBool(o->enable != 0)))) {
            return false;
        }
    }
    return true;
}

cJSON *mt_subscription_json(const mt_subscription_t *s)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, s->id) || !add_text(obj, "name", s->name) ||
        !add_text(obj, "interface", s->iface) ||
        (s->profile && *s->profile && !add_text(obj, "profile", s->profile)) ||
        (s->fetch_iface && *s->fetch_iface && !add_text(obj, "fetchInterface", s->fetch_iface)) ||
        !cJSON_AddBoolToObject(obj, "enable", s->enable) ||
        !cJSON_AddNumberToObject(obj, "priority", s->priority) ||
        !add_text(obj, "url", s->url) || !cJSON_AddNumberToObject(obj, "interval", s->interval) ||
        !cJSON_AddNumberToObject(obj, "lastUpdate", s->last_update) ||
        !add_sub_rules(obj, s->rules, s->n_rules) || !add_overrides(obj, s)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

cJSON *mt_subscription_sync_json(const mt_subscription_t *s)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_sub_rules(obj, s->rules, s->n_rules) ||
        !cJSON_AddNumberToObject(obj, "lastUpdate", s->last_update) ||
        !add_text(obj, "url", s->url)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

cJSON *mt_sub_preview_json(mt_sub_rule_t *const *rules, size_t n, bool summary)
{
    cJSON *out = cJSON_CreateObject();
    if (!out) { return NULL; }
    if (!summary) {
        if (!add_sub_rules(out, rules, n)) { goto fail; }
        return out;
    }
    if (!cJSON_AddNumberToObject(out, "count", (double)n)) { goto fail; }
    cJSON *types = cJSON_AddObjectToObject(out, "types");
    if (!types) { goto fail; }
    for (size_t i = 0; i < n; i++) {
        const char *type = rules[i]->type ? rules[i]->type : "";
        cJSON *count = cJSON_GetObjectItemCaseSensitive(types, type);
        if (count) { cJSON_SetNumberValue(count, count->valuedouble + 1); }
        else if (!cJSON_AddNumberToObject(types, type, 1)) { goto fail; }
    }
    return out;
fail:
    cJSON_Delete(out);
    return NULL;
}
