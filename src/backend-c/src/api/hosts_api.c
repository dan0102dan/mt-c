#include "magitrickle/hosts_api.h"
#include "magitrickle/hosts_app.h"
#include "magitrickle/hosts_json.h"
#include "magitrickle/log.h"
#include "magitrickle/json.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static int hosts_status(mt_err_t err) {
    switch (err) {
    case MT_ERR_NOENT: return 404;
    case MT_ERR_INVAL: case MT_ERR_PROTO: return 400;
    case MT_ERR_EXIST: case MT_ERR_STATE: case MT_ERR_AGAIN: return 409;
    case MT_ERR_LIMIT: return 413;
    case MT_ERR_UPSTREAM: return 502;
    default: return 500;
    }
}
static const char *hosts_error(mt_err_t err) {
    if (err == MT_ERR_UPSTREAM) { return "Hosts subscription fetch failed; previous addresses are retained"; }
    if (err == MT_ERR_INVAL || err == MT_ERR_PROTO) { return "Invalid hosts file: expected an IPv4 or IPv6 address followed by exact domain names"; }
    if (err == MT_ERR_STATE) { return "Hosts subscription changed or an update is already in progress"; }
    if (err == MT_ERR_AGAIN) { return "Hosts subscriptions changed since they were loaded; reload before saving"; }
    return mt_err_str(err);
}
static cJSON *collection_json(const mt_hosts_config_t *hosts, bool subscriptions) {
    cJSON *out = cJSON_CreateObject();
    cJSON *items = subscriptions ? mt_hosts_subscriptions_json(hosts, false) : mt_hosts_groups_json(hosts);
    if (!out || !items || !cJSON_AddItemToObject(out, subscriptions ? "subscriptions" : "groups", items)) {
        cJSON_Delete(out); cJSON_Delete(items); return NULL;
    }
    return out;
}
static mt_err_t maybe_save(mt_subs_ctx_t *ctx, mt_http_req_t *req) {
    const char *save = mt_http_req_query(req, "save");
    if (!ctx->config_path || (save && !strcmp(save, "false"))) { return MT_OK; }
    return mt_app_save_config(ctx->app, ctx->config_path, ctx->config_version ? ctx->config_version : "");
}
static bool persistence_error(cJSON *out) {
    return cJSON_AddStringToObject(out, "error", "Failed to save config file; changes are active only in memory") &&
        cJSON_AddStringToObject(out, "code", "PERSISTENCE_FAILED") && cJSON_AddBoolToObject(out, "applied", true);
}

static void get_groups(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; mt_subs_ctx_t *ctx = ud;
    cJSON *out = collection_json(mt_app_hosts_config(ctx->app), false);
    if (!out) { mt_http_res_write_error(res, 500, "out of memory"); return; }
    mt_http_res_write_json(res, 200, out);
}
static void get_subscriptions(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; mt_subs_ctx_t *ctx = ud;
    cJSON *out = collection_json(mt_app_hosts_config(ctx->app), true);
    if (!out) { mt_http_res_write_error(res, 500, "out of memory"); return; }
    mt_http_res_write_json(res, 200, out);
}
static void put_collection(mt_http_req_t *req, mt_http_res_t *res, mt_subs_ctx_t *ctx, bool subscriptions) {
    size_t length; const uint8_t *body = mt_http_req_body(req, &length);
    cJSON *json = length ? mt_json_parse_document((const char *)body, length) : NULL;
    const char *key = subscriptions ? "subscriptions" : "groups";
    if (!cJSON_IsObject(json) || !cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(json, key))) {
        cJSON_Delete(json); mt_http_res_write_error(res, 400, "Expected the complete hosts collection array"); return;
    }
    mt_hosts_config_t incoming = {0};
    char message[256] = "";
    mt_err_t err = mt_hosts_config_parse_json(json, &incoming, false, message, sizeof(message));
    cJSON_Delete(json);
    for (size_t i = 0; err == MT_OK && subscriptions && i < incoming.n_subscriptions; i++) {
        mt_hosts_subscription_t *sub = incoming.subscriptions[i];
        const mt_hosts_subscription_t *previous = mt_app_hosts_subscription(ctx->app, sub->id);
        err = mt_hosts_sub_merge_overrides(sub, previous && !strcmp(previous->url, sub->url) ? previous : NULL);
        sub->overrides_present = true;
    }
    /* Allocate the complete canonical acknowledgement before changing live
     * data, including overrides retained for temporarily absent source rows. */
    cJSON *out = err == MT_OK ? collection_json(&incoming, subscriptions) : NULL;
    if (err == MT_OK && !out) { err = MT_ERR_NOMEM; }
    if (err == MT_OK) { err = mt_app_hosts_replace(ctx->app, &incoming, subscriptions); }
    mt_hosts_config_clear(&incoming);
    if (err != MT_OK) {
        cJSON_Delete(out);
        if (err == MT_ERR_STATE) {
            mt_http_res_write_error(res, 409, "Domain addresses require DNS proxy mode; NFQUEUE is passive");
        } else if (err == MT_ERR_AGAIN) {
            cJSON *conflict = cJSON_CreateObject();
            if (!conflict || !cJSON_AddStringToObject(conflict, "error", hosts_error(err)) ||
                !cJSON_AddStringToObject(conflict, "code", "SUBSCRIPTION_CHANGED")) {
                cJSON_Delete(conflict); mt_http_res_write_error(res, 500, "out of memory");
            } else { mt_http_res_write_json(res, 409, conflict); }
        } else { mt_http_res_write_error(res, hosts_status(err), *message ? message : hosts_error(err)); }
        return;
    }
    err = maybe_save(ctx, req);
    if (err != MT_OK) {
        if (!persistence_error(out)) { cJSON_Delete(out); mt_http_res_write_error(res, 500, "Changes are active only in memory; cannot construct save acknowledgement"); return; }
        mt_http_res_write_json(res, 500, out); return;
    }
    mt_http_res_write_json(res, 200, out);
}
static void put_groups(mt_http_req_t *req, mt_http_res_t *res, void *ud) { put_collection(req, res, ud, false); }
static void put_subscriptions(mt_http_req_t *req, mt_http_res_t *res, void *ud) { put_collection(req, res, ud, true); }

typedef struct hosts_pending {
    mt_subs_ctx_t *ctx;
    mt_http_deferred_t *response;
    bool save;
} hosts_pending_t;

static void preview_done(void *ud, mt_err_t err, mt_hosts_record_t **rules, size_t count) {
    hosts_pending_t *pending = ud;
    if (err != MT_OK) { mt_http_deferred_error(pending->response, hosts_status(err), hosts_error(err)); }
    else {
        cJSON *out = cJSON_CreateObject(), *array = mt_hosts_records_json(rules, count);
        if (!out || !array || !cJSON_AddItemToObject(out, "rules", array)) {
            cJSON_Delete(out); cJSON_Delete(array); mt_http_deferred_error(pending->response, 500, "out of memory");
        } else { mt_http_deferred_json(pending->response, 200, out); }
    }
    mt_hosts_records_free(rules, count); free(pending);
}

static void preview_rules(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_subs_ctx_t *ctx = ud;
    const char *url = mt_http_req_query(req, "url");
    if (!url || strlen(url) > 4096 || (strncmp(url, "http://", 7) && strncmp(url, "https://", 8))) {
        mt_http_res_write_error(res, 400, "An HTTP or HTTPS hosts URL is required"); return;
    }
    const char *iface = mt_http_req_query(req, "fetchInterface");
    if (!mt_subscription_fetch_interface_valid(iface)) {
        mt_http_res_write_error(res, 400, "fetchInterface must be a device name or empty"); return;
    }
    if (!ctx->fetcher) { mt_http_res_write_error(res, 503, "Hosts subscription worker unavailable"); return; }
    hosts_pending_t *pending = calloc(1, sizeof(*pending));
    if (!pending) { mt_http_res_write_error(res, 500, "out of memory"); return; }
    pending->ctx = ctx; pending->response = mt_http_res_defer(req, res);
    mt_err_t err = pending->response ? mt_sub_fetcher_submit_hosts(ctx->fetcher, url, iface, preview_done, pending) : MT_ERR_NOMEM;
    if (err != MT_OK) {
        mt_http_res_cancel_defer(res); free(pending);
        mt_http_res_write_error(res, err == MT_ERR_LIMIT ? 503 : hosts_status(err), hosts_error(err));
    }
}

static void sync_done(void *ud, mt_id_t id, mt_err_t err, bool changed) {
    (void)changed; hosts_pending_t *pending = ud;
    if (err != MT_OK) { mt_http_deferred_error(pending->response, hosts_status(err), hosts_error(err)); free(pending); return; }
    const mt_hosts_subscription_t *sub = mt_app_hosts_subscription(pending->ctx->app, id);
    cJSON *out = sub ? mt_hosts_subscription_json(sub, false) : NULL;
    if (!out) { mt_http_deferred_error(pending->response, 500, "Cannot construct hosts sync acknowledgement"); free(pending); return; }
    if (pending->save && pending->ctx->config_path) {
        err = mt_app_save_config(pending->ctx->app, pending->ctx->config_path,
                                pending->ctx->config_version ? pending->ctx->config_version : "");
    }
    if (err != MT_OK) {
        cJSON_Delete(out);
        out = collection_json(mt_app_hosts_config(pending->ctx->app), true);
    }
    if (err != MT_OK && (!out || !persistence_error(out))) {
        cJSON_Delete(out); mt_http_deferred_error(pending->response, 500, "Changes are active only in memory; cannot construct save acknowledgement");
    } else { mt_http_deferred_json(pending->response, err == MT_OK ? 200 : 500, out); }
    free(pending);
}

static void sync_subscription(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_subs_ctx_t *ctx = ud;
    const char *text = mt_http_req_param(req, "subscriptionID"); mt_id_t id;
    if (!text || mt_id_parse(text, &id) != MT_OK) { mt_http_res_write_error(res, 400, "Invalid subscription ID"); return; }
    size_t size; const uint8_t *body = mt_http_req_body(req, &size);
    cJSON *json = size ? mt_json_parse_document((const char *)body, size) : NULL;
    if (size && !cJSON_IsObject(json)) {
        cJSON_Delete(json); mt_http_res_write_error(res, 400, "Expected an optional fetchInterface override object"); return;
    }
    const cJSON *iface = cJSON_GetObjectItemCaseSensitive(json, "fetchInterface");
    for (const cJSON *item = json ? json->child : NULL; item; item = item->next) {
        if (item != iface) {
            cJSON_Delete(json); mt_http_res_write_error(res, 400, "Save subscription settings before requesting sync"); return;
        }
    }
    const char *override = NULL;
    if (iface && !cJSON_IsNull(iface)) {
        if (!cJSON_IsString(iface) || !mt_subscription_fetch_interface_valid(iface->valuestring)) {
            cJSON_Delete(json); mt_http_res_write_error(res, 400, "fetchInterface must be a device name or empty"); return;
        }
        override = iface->valuestring;
    }
    if (!ctx->fetcher) { cJSON_Delete(json); mt_http_res_write_error(res, 503, "Hosts subscription worker unavailable"); return; }
    hosts_pending_t *pending = calloc(1, sizeof(*pending));
    if (!pending) { cJSON_Delete(json); mt_http_res_write_error(res, 500, "out of memory"); return; }
    pending->ctx = ctx;
    const char *save = mt_http_req_query(req, "save"); pending->save = !save || strcmp(save, "false");
    pending->response = mt_http_res_defer(req, res);
    mt_err_t err = pending->response ? mt_app_hosts_sync(ctx->app, ctx->fetcher, id,
        (int64_t)time(NULL), override, sync_done, pending) : MT_ERR_NOMEM;
    cJSON_Delete(json); /* Accepted jobs own the interface before request data is released. */
    if (err != MT_OK) {
        mt_http_res_cancel_defer(res); free(pending);
        mt_http_res_write_error(res, err == MT_ERR_LIMIT ? 503 : hosts_status(err), hosts_error(err));
    }
}

void mt_hosts_register_routes(mt_httpd_t *http, mt_subs_ctx_t *ctx) {
    if (mt_httpd_route(http, "GET", "/api/v1/hosts/groups", get_groups, ctx) != MT_OK ||
        mt_httpd_route(http, "PUT", "/api/v1/hosts/groups", put_groups, ctx) != MT_OK ||
        mt_httpd_route(http, "GET", "/api/v1/hosts/subscriptions", get_subscriptions, ctx) != MT_OK ||
        mt_httpd_route(http, "PUT", "/api/v1/hosts/subscriptions", put_subscriptions, ctx) != MT_OK ||
        mt_httpd_route(http, "GET", "/api/v1/hosts/subscriptions/rules", preview_rules, ctx) != MT_OK ||
        mt_httpd_route(http, "POST", "/api/v1/hosts/subscriptions/{subscriptionID}/sync", sync_subscription, ctx) != MT_OK) {
        MT_ERROR("failed to register hosts API routes");
    }
}
