#include "magitrickle/hosts_json.h"
#include "magitrickle/models.h"
#include "magitrickle/lookup.h"
#include "magitrickle/rand.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mt_hosts_rule_free(mt_hosts_rule_t *r) {
    if (!r) { return; }
    free(r->address); free(r->type); free(r->rule); free(r);
}
void mt_hosts_group_free(mt_hosts_group_t *g) {
    if (!g) { return; }
    free(g->name); free(g->color);
    for (size_t i = 0; i < g->n_rules; i++) { mt_hosts_rule_free(g->rules[i]); }
    free(g->rules); free(g);
}
void mt_hosts_record_free(mt_hosts_record_t *r) {
    if (!r) { return; }
    free(r->rule); free(r->address); free(r);
}
void mt_hosts_records_free(mt_hosts_record_t **r, size_t count) {
    for (size_t i = 0; i < count; i++) { mt_hosts_record_free(r[i]); }
    free(r);
}
void mt_hosts_subscription_free(mt_hosts_subscription_t *s) {
    if (!s) { return; }
    free(s->name); free(s->url); mt_hosts_records_free(s->rules, s->n_rules);
    for (size_t i = 0; i < s->n_overrides; i++) {
        free(s->overrides[i]->rule); free(s->overrides[i]->address); free(s->overrides[i]);
    }
    free(s->overrides); free(s);
}
void mt_hosts_config_clear(mt_hosts_config_t *c) {
    if (!c) { return; }
    if (c->groups) {
        for (size_t i = 0; i < c->n_groups; i++) { mt_hosts_group_free(c->groups[i]); }
    }
    if (c->subscriptions) {
        for (size_t i = 0; i < c->n_subscriptions; i++) { mt_hosts_subscription_free(c->subscriptions[i]); }
    }
    free(c->groups); free(c->subscriptions); memset(c, 0, sizeof(*c));
}

static const cJSON *field(const cJSON *j, const char *name) {
    return cJSON_GetObjectItemCaseSensitive(j, name);
}
static mt_err_t string_value(const cJSON *j, const char *key, char **out,
                             const char *fallback, size_t limit, bool nonempty) {
    const cJSON *v = field(j, key);
    if (v && !cJSON_IsString(v)) { return MT_ERR_INVAL; }
    const char *s = v ? v->valuestring : fallback;
    if (!s || strlen(s) > limit) { return MT_ERR_INVAL; }
    if (nonempty) {
        const char *p = s;
        while (*p && isspace((unsigned char)*p)) { p++; }
        if (!*p) { return MT_ERR_INVAL; }
    }
    return mt_strset(out, s);
}
static mt_err_t boolean_value(const cJSON *j, const char *key, bool *out, bool fallback) {
    const cJSON *v = field(j, key);
    if (v && !cJSON_IsBool(v)) { return MT_ERR_INVAL; }
    *out = v ? cJSON_IsTrue(v) : fallback;
    return MT_OK;
}
static mt_err_t number_value(const cJSON *j, const char *key, uint32_t *out,
                             uint32_t fallback, uint32_t min, uint32_t max) {
    const cJSON *v = field(j, key);
    if (!v) { *out = fallback; return MT_OK; }
    if (!cJSON_IsNumber(v) || !isfinite(v->valuedouble) || v->valuedouble < min ||
        v->valuedouble > max || floor(v->valuedouble) != v->valuedouble) { return MT_ERR_INVAL; }
    *out = (uint32_t)v->valuedouble;
    return MT_OK;
}
static mt_err_t id_value(const cJSON *j, mt_id_t *id, mt_lookup_t *used, bool reserved) {
    const cJSON *v = field(j, "id");
    if (v && (!cJSON_IsString(v) || mt_id_parse(v->valuestring, id) != MT_OK)) { return MT_ERR_INVAL; }
    if (v && reserved) { return MT_OK; }
    if (!v) {
        do {
            mt_err_t err = mt_random_bytes(id->b, sizeof(id->b));
            if (err != MT_OK) { return err; }
        } while (mt_lookup_get(used, id->b, sizeof(id->b), NULL));
    }
    bool inserted = false;
    mt_err_t err = mt_lookup_put(used, id->b, sizeof(id->b), 0, &inserted);
    return err != MT_OK ? err : inserted ? MT_OK : MT_ERR_EXIST;
}
static bool object_valid(const cJSON *j) {
    if (!cJSON_IsObject(j)) { return false; }
    /* Duplicate JSON/YAML keys must not silently shadow a configured value. */
    for (const cJSON *a = j->child; a; a = a->next) {
        for (const cJSON *b = a->next; b; b = b->next) {
            if (a->string && b->string && !strcmp(a->string, b->string)) { return false; }
        }
    }
    return true;
}
static mt_err_t pair_key(const char *domain, const char *address, char key[320]) {
    int n = snprintf(key, 320, "%s|%s", domain, address);
    return n < 0 || n >= 320 ? MT_ERR_LIMIT : MT_OK;
}
static mt_err_t array_size(const cJSON *j, size_t *n) {
    if (!j) { *n = 0; return MT_OK; }
    if (!cJSON_IsArray(j)) { return MT_ERR_INVAL; }
    *n = (size_t)cJSON_GetArraySize(j);
    return *n > MT_HOSTS_MAX_RECORDS ? MT_ERR_LIMIT : MT_OK;
}

/* Reserve every supplied ID before migration allocates extra dual-stack rows.
 * A generated row must never steal an identity from a later rule or group. */
static mt_err_t reserve_json_id(const cJSON *j, mt_lookup_t *ids) {
    const cJSON *value = field(j, "id");
    if (!value) { return MT_OK; }
    mt_id_t id;
    if (!cJSON_IsString(value) || mt_id_parse(value->valuestring, &id) != MT_OK) { return MT_ERR_INVAL; }
    bool inserted = false;
    mt_err_t err = mt_lookup_put(ids, id.b, sizeof(id.b), 0, &inserted);
    return err != MT_OK ? err : inserted ? MT_OK : MT_ERR_EXIST;
}

static mt_err_t reserve_group_ids(const cJSON *groups, mt_lookup_t *ids) {
    const cJSON *group;
    cJSON_ArrayForEach(group, groups) {
        if (!object_valid(group)) { return MT_ERR_INVAL; }
        mt_err_t err = reserve_json_id(group, ids);
        if (err != MT_OK) { return err; }
        const cJSON *rows = field(group, "rules"), *row;
        size_t count = 0;
        err = array_size(rows, &count);
        if (err != MT_OK) { return err; }
        cJSON_ArrayForEach(row, rows) {
            if (!object_valid(row)) { return MT_ERR_INVAL; }
            err = reserve_json_id(row, ids);
            if (err != MT_OK) { return err; }
        }
    }
    return MT_OK;
}

static mt_err_t append_manual_rule(mt_hosts_group_t *group, mt_hosts_rule_t *rule,
                                    mt_lookup_t *pairs) {
    /* Embedded separators cannot collide with a regex containing punctuation. */
    char key[MT_HOSTS_MAX_PATTERN_BYTES + sizeof(MT_RULE_NAMESPACE) + INET6_ADDRSTRLEN + 2];
    size_t type_len = strlen(rule->type) + 1, rule_len = strlen(rule->rule) + 1;
    size_t address_len = strlen(rule->address);
    memcpy(key, rule->type, type_len);
    memcpy(key + type_len, rule->rule, rule_len);
    memcpy(key + type_len + rule_len, rule->address, address_len);
    bool inserted = false;
    mt_err_t err = mt_lookup_put(pairs, key, type_len + rule_len + address_len, 0, &inserted);
    if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    if (err == MT_OK) { group->rules[group->n_rules++] = rule; }
    else { mt_hosts_rule_free(rule); }
    return err;
}

/* Stable across repeated loads of a legacy file before it is saved. Matches
 * the frontend importer: smallest unused nonzero eight-hex-digit identity. */
static mt_err_t migrated_id(mt_lookup_t *ids, uint32_t *cursor, mt_id_t *id) {
    do {
        if (*cursor == 0) { return MT_ERR_LIMIT; }
        uint32_t value = (*cursor)++;
        id->b[0] = (uint8_t)(value >> 24); id->b[1] = (uint8_t)(value >> 16);
        id->b[2] = (uint8_t)(value >> 8); id->b[3] = (uint8_t)value;
    } while (mt_lookup_get(ids, id->b, sizeof(id->b), NULL));
    return mt_lookup_put(ids, id->b, sizeof(id->b), 0, NULL);
}

static mt_err_t parse_group(const cJSON *j, mt_hosts_group_t **out, mt_lookup_t *ids, uint32_t *migration_cursor) {
    *out = NULL;
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    mt_hosts_group_t *g = calloc(1, sizeof(*g));
    if (!g) { return MT_ERR_NOMEM; }
    uint32_t priority = 0;
    mt_err_t err = id_value(j, &g->id, ids, true);
    if (err == MT_OK) { err = string_value(j, "name", &g->name, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "color", &g->color, "#ffffff", 7, false); }
    if (err == MT_OK) {
        mt_group_t color = {.color = g->color};
        err = mt_group_normalize_color(&color); g->color = color.color;
    }
    if (err == MT_OK) { err = boolean_value(j, "enable", &g->enable, false); }
    if (err == MT_OK) { err = number_value(j, "priority", &priority, MT_GROUP_DEFAULT_PRIORITY, MT_PRIORITY_MIN, MT_PRIORITY_MAX); }
    g->priority = (uint16_t)priority;
    /* Legacy group targets are read once and expanded into independent rows.
     * Explicit row addresses never fall back, including an empty/invalid one. */
    char *ipv4 = NULL, *ipv6 = NULL;
    if (err == MT_OK) { err = string_value(j, "ipv4", &ipv4, "", 64, false); }
    if (err == MT_OK) { err = string_value(j, "ipv6", &ipv6, "", 64, false); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&ipv4, AF_INET, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&ipv6, AF_INET6, true); }
    const cJSON *rules = field(j, "rules"), *item;
    size_t count = 0;
    if (err == MT_OK) { err = array_size(rules, &count); }
    if (err == MT_OK && *ipv4 && *ipv6) {
        cJSON_ArrayForEach(item, rules) {
            if (!field(item, "address") && ++count > MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; break; }
        }
    }
    if (err == MT_OK && count && !(g->rules = calloc(count, sizeof(*g->rules)))) { err = MT_ERR_NOMEM; }
    mt_lookup_t pairs = {0};
    cJSON_ArrayForEach(item, rules) {
        if (err != MT_OK) { break; }
        mt_hosts_rule_t *r = calloc(1, sizeof(*r));
        if (!r) { err = MT_ERR_NOMEM; break; }
        if (!object_valid(item)) { mt_hosts_rule_free(r); err = MT_ERR_INVAL; break; }
        err = id_value(item, &r->id, ids, true);
        /* Read and validate the historical optional name, then retire it. */
        char *name = NULL;
        if (err == MT_OK) { err = string_value(item, "name", &name, "", 255, false); }
        free(name);
        if (err == MT_OK) { err = string_value(item, "type", &r->type, MT_RULE_DOMAIN, 9, true); }
        if (err == MT_OK) { err = string_value(item, "rule", &r->rule, NULL, MT_HOSTS_MAX_PATTERN_BYTES, true); }
        if (err == MT_OK) { err = mt_hosts_normalize_rule(r->type, &r->rule); }
        if (err == MT_OK) { err = boolean_value(item, "enable", &r->enable, false); }
        bool legacy = field(item, "address") == NULL;
        if (err == MT_OK) { err = string_value(item, "address", &r->address, *ipv4 ? ipv4 : ipv6, 64, true); }
        if (err == MT_OK) { err = mt_hosts_normalize_address(&r->address, AF_UNSPEC, false); }
        if (err != MT_OK) { mt_hosts_rule_free(r); break; }
        err = append_manual_rule(g, r, &pairs);
        if (err != MT_OK) { break; }
        if (legacy && *ipv4 && *ipv6) {
            mt_hosts_rule_t *other = calloc(1, sizeof(*other));
            if (!other) { err = MT_ERR_NOMEM; break; }
            other->enable = r->enable;
            other->type = strdup(r->type); other->rule = strdup(r->rule); other->address = strdup(ipv6);
            err = other->type && other->rule && other->address ? MT_OK : MT_ERR_NOMEM;
            if (err == MT_OK) { err = migrated_id(ids, migration_cursor, &other->id); }
            if (err != MT_OK) { mt_hosts_rule_free(other); break; }
            err = append_manual_rule(g, other, &pairs);
        }
    }
    free(ipv4); free(ipv6); mt_lookup_clear(&pairs);
    if (err != MT_OK) { mt_hosts_group_free(g); return err; }
    *out = g; return MT_OK;
}

static mt_err_t parse_record(const cJSON *j, mt_hosts_record_t **out, mt_lookup_t *ids, mt_lookup_t *pairs) {
    *out = NULL;
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    mt_hosts_record_t *r = calloc(1, sizeof(*r));
    if (!r) { return MT_ERR_NOMEM; }
    mt_err_t err = id_value(j, &r->id, ids, false);
    if (err == MT_OK) { err = string_value(j, "rule", &r->rule, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "address", &r->address, NULL, 64, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_domain(&r->rule); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&r->address, AF_UNSPEC, false); }
    if (err == MT_OK) { err = boolean_value(j, "enable", &r->enable, true); }
    char key[320]; bool inserted = false;
    if (err == MT_OK) { err = pair_key(r->rule, r->address, key); }
    if (err == MT_OK) { err = mt_lookup_put(pairs, key, strlen(key), 0, &inserted); }
    if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    if (err != MT_OK) { mt_hosts_record_free(r); return err; }
    *out = r; return MT_OK;
}

static mt_err_t parse_subscription(const cJSON *j, mt_hosts_subscription_t **out, mt_lookup_t *ids, bool persisted) {
    *out = NULL;
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    mt_hosts_subscription_t *s = calloc(1, sizeof(*s));
    if (!s) { return MT_ERR_NOMEM; }
    mt_err_t err = id_value(j, &s->id, ids, false);
    uint32_t priority = 0;
    if (err == MT_OK) { err = string_value(j, "name", &s->name, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "url", &s->url, NULL, 4096, true); }
    if (err == MT_OK && strncmp(s->url, "https://", 8) && strncmp(s->url, "http://", 7)) { err = MT_ERR_INVAL; }
    if (err == MT_OK) { err = boolean_value(j, "enable", &s->enable, false); }
    if (err == MT_OK) { err = number_value(j, "priority", &priority, MT_SUBSCRIPTION_DEFAULT_PRIORITY, MT_PRIORITY_MIN, MT_PRIORITY_MAX); }
    s->priority = (uint16_t)priority;
    if (err == MT_OK) { err = number_value(j, "interval", &s->interval, 86400, 0, UINT32_MAX); }
    if (err == MT_OK) { err = number_value(j, field(j, "last_update") ? "last_update" : "lastUpdate", &s->last_update, 0, 0, UINT32_MAX); }
    const cJSON *rules = field(j, "rules"), *item;
    size_t count = 0;
    if (err == MT_OK) { err = array_size(rules, &count); }
    if (err == MT_OK && count && !(s->rules = calloc(count, sizeof(*s->rules)))) { err = MT_ERR_NOMEM; }
    mt_lookup_t pairs = {0};
    cJSON_ArrayForEach(item, rules) {
        if (err != MT_OK) { break; }
        mt_hosts_record_t *r = NULL;
        err = parse_record(item, &r, ids, &pairs);
        if (err == MT_OK) { s->rules[s->n_rules++] = r; }
    }
    mt_lookup_clear(&pairs);
    const cJSON *overrides = field(j, "overrides");
    s->overrides_present = overrides != NULL;
    if (err == MT_OK) { err = array_size(overrides, &count); }
    if (err == MT_OK && count && !(s->overrides = calloc(count, sizeof(*s->overrides)))) { err = MT_ERR_NOMEM; }
    cJSON_ArrayForEach(item, overrides) {
        if (err != MT_OK) { break; }
        mt_hosts_override_t *o = calloc(1, sizeof(*o));
        if (!o) { err = MT_ERR_NOMEM; break; }
        s->overrides[s->n_overrides++] = o;
        if (!object_valid(item)) { err = MT_ERR_INVAL; break; }
        err = string_value(item, "rule", &o->rule, NULL, 255, true);
        if (err == MT_OK) { err = string_value(item, "address", &o->address, NULL, 64, true); }
        if (err == MT_OK) { err = mt_hosts_normalize_domain(&o->rule); }
        if (err == MT_OK) { err = mt_hosts_normalize_address(&o->address, AF_UNSPEC, false); }
        if (err == MT_OK) { err = boolean_value(item, "enable", &o->enable, false); }
    }
    if (err == MT_OK && persisted) { err = mt_hosts_sub_merge_overrides(s, NULL); }
    if (err != MT_OK) { mt_hosts_subscription_free(s); return err; }
    *out = s; return MT_OK;
}

mt_err_t mt_hosts_config_parse_json(const cJSON *j, mt_hosts_config_t *out,
                                   bool persisted, char *message, size_t size) {
    memset(out, 0, sizeof(*out));
    mt_err_t err = object_valid(j) ? MT_OK : MT_ERR_INVAL;
    const cJSON *groups = field(j, "groups"), *subs = field(j, "subscriptions"), *item;
    size_t ng = 0, ns = 0;
    if (err == MT_OK) { err = array_size(groups, &ng); }
    if (err == MT_OK) { err = array_size(subs, &ns); }
    if (err == MT_OK && ng && !(out->groups = calloc(ng, sizeof(*out->groups)))) { err = MT_ERR_NOMEM; }
    if (err == MT_OK && ns && !(out->subscriptions = calloc(ns, sizeof(*out->subscriptions)))) { err = MT_ERR_NOMEM; }
    mt_lookup_t ids = {0}; size_t records = 0; uint32_t migration_cursor = 1;
    if (err == MT_OK) { err = reserve_group_ids(groups, &ids); }
    cJSON_ArrayForEach(item, groups) {
        if (err != MT_OK) { break; }
        mt_hosts_group_t *g = NULL;
        err = parse_group(item, &g, &ids, &migration_cursor);
        if (err == MT_OK) { out->groups[out->n_groups++] = g; records += g->n_rules; }
        if (records > MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; }
    }
    mt_lookup_clear(&ids); /* Editor IDs are global within each collection. */
    cJSON_ArrayForEach(item, subs) {
        if (err != MT_OK) { break; }
        mt_hosts_subscription_t *s = NULL;
        err = parse_subscription(item, &s, &ids, persisted);
        if (err == MT_OK) { out->subscriptions[out->n_subscriptions++] = s; records += s->n_rules; }
        if (records > MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; }
    }
    mt_lookup_clear(&ids);
    if (err == MT_OK) { err = mt_hosts_config_check_limits(out); }
    if (err != MT_OK) {
        if (message && size) { snprintf(message, size, "Invalid domain addresses: check IDs, names, rule types/patterns, IPv4/IPv6 addresses and duplicate records"); }
        mt_hosts_config_clear(out); return err;
    }
    out->present = true; return MT_OK;
}

static bool add_id(cJSON *j, mt_id_t id) {
    char text[MT_ID_STR_LEN]; mt_id_format(id, text);
    return cJSON_AddStringToObject(j, "id", text) != NULL;
}
static cJSON *group_json(const mt_hosts_group_t *g) {
    cJSON *j = cJSON_CreateObject(), *rules = j ? cJSON_AddArrayToObject(j, "rules") : NULL;
    if (!rules || !add_id(j, g->id) || !cJSON_AddStringToObject(j, "name", g->name) ||
        !cJSON_AddStringToObject(j, "color", g->color) || !cJSON_AddBoolToObject(j, "enable", g->enable) ||
        !cJSON_AddNumberToObject(j, "priority", g->priority)) { cJSON_Delete(j); return NULL; }
    for (size_t i = 0; i < g->n_rules; i++) {
        const mt_hosts_rule_t *r = g->rules[i]; cJSON *row = cJSON_CreateObject();
        if (!row || !cJSON_AddItemToArray(rules, row)) { cJSON_Delete(row); goto fail; }
        if (!add_id(row, r->id) || !cJSON_AddStringToObject(row, "address", r->address) ||
            !cJSON_AddStringToObject(row, "type", r->type ? r->type : MT_RULE_DOMAIN) || !cJSON_AddStringToObject(row, "rule", r->rule) ||
            !cJSON_AddBoolToObject(row, "enable", r->enable)) { goto fail; }
    }
    return j;
fail: cJSON_Delete(j); return NULL;
}
cJSON *mt_hosts_records_json(mt_hosts_record_t *const *records, size_t count) {
    cJSON *j = cJSON_CreateArray();
    if (!j) { return NULL; }
    for (size_t i = 0; i < count; i++) {
        const mt_hosts_record_t *r = records[i]; cJSON *row = cJSON_CreateObject();
        if (!row || !cJSON_AddItemToArray(j, row)) { cJSON_Delete(row); goto fail; }
        if (!add_id(row, r->id) || !cJSON_AddStringToObject(row, "rule", r->rule) ||
            !cJSON_AddStringToObject(row, "address", r->address) || !cJSON_AddBoolToObject(row, "enable", r->enable)) { goto fail; }
    }
    return j;
fail: cJSON_Delete(j); return NULL;
}
cJSON *mt_hosts_subscription_json(const mt_hosts_subscription_t *s, bool persisted) {
    cJSON *j = cJSON_CreateObject(), *rules = mt_hosts_records_json(s->rules, s->n_rules);
    if (!j || !rules || !cJSON_AddItemToObject(j, "rules", rules)) { cJSON_Delete(j); cJSON_Delete(rules); return NULL; }
    if (!add_id(j, s->id) || !cJSON_AddStringToObject(j, "name", s->name) ||
        !cJSON_AddStringToObject(j, "url", s->url) || !cJSON_AddBoolToObject(j, "enable", s->enable) ||
        !cJSON_AddNumberToObject(j, "priority", s->priority) || !cJSON_AddNumberToObject(j, "interval", s->interval) ||
        !cJSON_AddNumberToObject(j, persisted ? "last_update" : "lastUpdate", s->last_update)) { goto fail; }
    {
        cJSON *items = cJSON_AddArrayToObject(j, "overrides");
        if (!items) { goto fail; }
        for (size_t i = 0; i < s->n_overrides; i++) {
            const mt_hosts_override_t *o = s->overrides[i]; cJSON *row = cJSON_CreateObject();
            if (!row || !cJSON_AddItemToArray(items, row)) { cJSON_Delete(row); goto fail; }
            if (!cJSON_AddStringToObject(row, "rule", o->rule) || !cJSON_AddStringToObject(row, "address", o->address) ||
                !cJSON_AddBoolToObject(row, "enable", o->enable)) { goto fail; }
        }
    }
    return j;
fail: cJSON_Delete(j); return NULL;
}
cJSON *mt_hosts_groups_json(const mt_hosts_config_t *c) {
    cJSON *j = cJSON_CreateArray();
    if (!j) { return NULL; }
    for (size_t i = 0; i < c->n_groups; i++) {
        cJSON *row = group_json(c->groups[i]);
        if (!row || !cJSON_AddItemToArray(j, row)) { cJSON_Delete(row); cJSON_Delete(j); return NULL; }
    }
    return j;
}
cJSON *mt_hosts_subscriptions_json(const mt_hosts_config_t *c, bool persisted) {
    cJSON *j = cJSON_CreateArray();
    if (!j) { return NULL; }
    for (size_t i = 0; i < c->n_subscriptions; i++) {
        cJSON *row = mt_hosts_subscription_json(c->subscriptions[i], persisted);
        if (!row || !cJSON_AddItemToArray(j, row)) { cJSON_Delete(row); cJSON_Delete(j); return NULL; }
    }
    return j;
}
cJSON *mt_hosts_config_json(const mt_hosts_config_t *c, bool persisted) {
    cJSON *j = cJSON_CreateObject(), *g = mt_hosts_groups_json(c), *s = mt_hosts_subscriptions_json(c, persisted);
    if (!j || !g || !s) { cJSON_Delete(j); cJSON_Delete(g); cJSON_Delete(s); return NULL; }
    if (!cJSON_AddItemToObject(j, "groups", g)) { cJSON_Delete(g); cJSON_Delete(s); cJSON_Delete(j); return NULL; }
    if (!cJSON_AddItemToObject(j, "subscriptions", s)) { cJSON_Delete(s); cJSON_Delete(j); return NULL; }
    return j;
}

mt_err_t mt_hosts_config_clone(mt_hosts_config_t *out, const mt_hosts_config_t *source) {
    /* Config cloning is off the DNS hot path and intentionally uses the same
     * canonical serializer/validator as snapshot export, preventing drift. */
    cJSON *j = mt_hosts_config_json(source, true);
    if (!j) { return MT_ERR_NOMEM; }
    mt_err_t err = mt_hosts_config_parse_json(j, out, true, NULL, 0); cJSON_Delete(j);
    if (err == MT_OK) {
        out->present = source->present;
        for (size_t i = 0; i < out->n_subscriptions; i++) {
            out->subscriptions[i]->revision = source->subscriptions[i]->revision;
            out->subscriptions[i]->last_check = source->subscriptions[i]->last_check;
            out->subscriptions[i]->sync_pending = source->subscriptions[i]->sync_pending;
        }
    }
    return err;
}

static mt_err_t override_set(mt_hosts_subscription_t *s, mt_lookup_t *index,
                              const char *domain, const char *address, bool enable) {
    char key[320]; mt_err_t err = pair_key(domain, address, key);
    size_t found;
    if (err != MT_OK) { return err; }
    if (mt_lookup_get(index, key, strlen(key), &found)) { s->overrides[found]->enable = enable; return MT_OK; }
    if (enable) { return MT_OK; } /* enabled is the source default, not an exception */
    if (s->n_overrides >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    mt_hosts_override_t *o = calloc(1, sizeof(*o));
    if (!o) { return MT_ERR_NOMEM; }
    err = mt_strset(&o->rule, domain);
    if (err == MT_OK) { err = mt_strset(&o->address, address); }
    mt_hosts_override_t **items = err == MT_OK ? realloc(s->overrides, (s->n_overrides + 1) * sizeof(*items)) : NULL;
    if (err == MT_OK && !items) { err = MT_ERR_NOMEM; }
    if (err != MT_OK) { free(o->rule); free(o->address); free(o); return err; }
    s->overrides = items; o->enable = enable;
    err = mt_lookup_put(index, key, strlen(key), s->n_overrides, NULL);
    if (err != MT_OK) { free(o->rule); free(o->address); free(o); return err; }
    s->overrides[s->n_overrides++] = o; return MT_OK;
}
mt_err_t mt_hosts_sub_merge_overrides(mt_hosts_subscription_t *next, const mt_hosts_subscription_t *old) {
    mt_lookup_t index = {0}; mt_err_t err = MT_OK;
    char key[320];
    for (size_t i = 0; err == MT_OK && i < next->n_overrides; i++) {
        err = pair_key(next->overrides[i]->rule, next->overrides[i]->address, key);
        bool inserted = false;
        if (err == MT_OK) { err = mt_lookup_put(&index, key, strlen(key), i, &inserted); }
        if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    }
    for (size_t i = 0; err == MT_OK && !next->overrides_present && old && i < old->n_overrides; i++) {
        const mt_hosts_override_t *o = old->overrides[i];
        err = override_set(next, &index, o->rule, o->address, o->enable);
    }
    /* Enabled is the source default. Re-enabling removes a prior exception;
     * disabled pairs remain known while temporarily absent from the source. */
    for (size_t i = 0; err == MT_OK && i < next->n_rules; i++) {
        const mt_hosts_record_t *r = next->rules[i];
        err = override_set(next, &index, r->rule, r->address, r->enable);
    }
    mt_lookup_clear(&index);
    if (err == MT_OK) {
        size_t kept = 0;
        for (size_t i = 0; i < next->n_overrides; i++) {
            mt_hosts_override_t *o = next->overrides[i];
            if (!o->enable) { next->overrides[kept++] = o; }
            else { free(o->rule); free(o->address); free(o); }
        }
        next->n_overrides = kept;
    }
    return err;
}
static mt_err_t reserve_id(mt_lookup_t *ids, mt_id_t id) {
    bool inserted = false;
    mt_err_t err = mt_lookup_put(ids, id.b, sizeof(id.b), 0, &inserted);
    return err != MT_OK ? err : inserted ? MT_OK : MT_ERR_EXIST;
}
mt_err_t mt_hosts_sub_refresh_reserved(mt_hosts_subscription_t *s, mt_hosts_record_t **rules,
                                       size_t count, const mt_hosts_config_t *existing) {
    mt_lookup_t previous = {0}, overrides = {0}, ids = {0}; mt_err_t err = MT_OK;
    char key[320];
    mt_hosts_config_t one = {.subscriptions = &s, .n_subscriptions = 1};
    if (!existing) { existing = &one; }
    for (size_t i = 0; err == MT_OK && i < existing->n_subscriptions; i++) {
        const mt_hosts_subscription_t *source = existing->subscriptions[i];
        err = reserve_id(&ids, source->id);
        for (size_t k = 0; err == MT_OK && k < source->n_rules; k++) {
            err = reserve_id(&ids, source->rules[k]->id);
        }
    }
    for (size_t i = 0; err == MT_OK && i < s->n_rules; i++) {
        err = pair_key(s->rules[i]->rule, s->rules[i]->address, key);
        if (err == MT_OK) { err = mt_lookup_put(&previous, key, strlen(key), i, NULL); }
    }
    for (size_t i = 0; err == MT_OK && i < s->n_overrides; i++) {
        err = pair_key(s->overrides[i]->rule, s->overrides[i]->address, key);
        if (err == MT_OK) { err = mt_lookup_put(&overrides, key, strlen(key), i, NULL); }
    }
    for (size_t i = 0; err == MT_OK && i < count; i++) {
        size_t found;
        err = pair_key(rules[i]->rule, rules[i]->address, key);
        if (err != MT_OK) { break; }
        if (mt_lookup_get(&previous, key, strlen(key), &found)) {
            rules[i]->id = s->rules[found]->id;
            rules[i]->enable = s->rules[found]->enable;
        }
        if (mt_lookup_get(&overrides, key, strlen(key), &found)) { rules[i]->enable = s->overrides[found]->enable; }
    }
    /* All existing collection roots/rows were reserved before assigning new
     * rows: 32-bit randomness is not a uniqueness guarantee at 100k records. */
    for (size_t i = 0; err == MT_OK && i < count; i++) {
        err = pair_key(rules[i]->rule, rules[i]->address, key);
        if (err != MT_OK || mt_lookup_get(&previous, key, strlen(key), NULL)) { continue; }
        while (mt_lookup_get(&ids, rules[i]->id.b, sizeof(rules[i]->id.b), NULL)) {
            err = mt_random_bytes(rules[i]->id.b, sizeof(rules[i]->id.b));
            if (err != MT_OK) { break; }
        }
        if (err == MT_OK) { err = mt_lookup_put(&ids, rules[i]->id.b, sizeof(rules[i]->id.b), 0, NULL); }
    }
    mt_lookup_clear(&previous); mt_lookup_clear(&overrides); mt_lookup_clear(&ids);
    if (err != MT_OK) { return err; }
    mt_hosts_records_free(s->rules, s->n_rules); s->rules = rules; s->n_rules = count;
    return MT_OK;
}

mt_err_t mt_hosts_sub_refresh(mt_hosts_subscription_t *s, mt_hosts_record_t **rules, size_t count) {
    return mt_hosts_sub_refresh_reserved(s, rules, count, NULL);
}

mt_err_t mt_hosts_config_check_limits(const mt_hosts_config_t *c) {
    if (!c || (c->n_groups && !c->groups) || (c->n_subscriptions && !c->subscriptions)) {
        return MT_ERR_INVAL;
    }
    mt_err_t err = MT_OK; size_t count = 0;
    for (size_t kind = 0; kind < 2 && err == MT_OK; kind++) {
        mt_lookup_t ids = {0};
        size_t n = kind ? c->n_subscriptions : c->n_groups;
        if (n > MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; break; }
        for (size_t i = 0; i < n; i++) {
            const mt_hosts_subscription_t *sub = kind ? c->subscriptions[i] : NULL;
            const mt_hosts_group_t *group = kind ? NULL : c->groups[i];
            if ((kind && (!sub || (sub->n_rules && !sub->rules))) ||
                (!kind && (!group || (group->n_rules && !group->rules)))) {
                err = MT_ERR_INVAL; break;
            }
            const mt_id_t *id = kind ? &sub->id : &group->id;
            size_t rules = kind ? sub->n_rules : group->n_rules;
            if (rules > MT_HOSTS_MAX_RECORDS - count) { err = MT_ERR_LIMIT; break; }
            count += rules;
            err = reserve_id(&ids, *id);
            for (size_t r = 0; err == MT_OK && r < rules; r++) {
                if ((kind && !sub->rules[r]) || (!kind && !group->rules[r])) {
                    err = MT_ERR_INVAL; break;
                }
                mt_id_t row = kind ? sub->rules[r]->id : group->rules[r]->id;
                err = reserve_id(&ids, row);
            }
            if (err != MT_OK) { break; }
        }
        mt_lookup_clear(&ids);
    }
    return err;
}
