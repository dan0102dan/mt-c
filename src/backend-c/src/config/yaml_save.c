#include "magitrickle/profiles.h"
#include "magitrickle/hosts_json.h"
/* Config serializer: byte-identical to Go SaveConfig (yaml.v2 emitter).
 * Key order = Go struct order; scalar styles per encode.go stringv
 * (plain / double-quoted for would-be-non-strings / literal for \n) with
 * libyaml handling structurally-unsafe plain scalars via single quotes;
 * empty sequences in flow style ([]); durations as Go strings. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <yaml.h>

#include "magitrickle/yamlio.h"
#include "yaml_scalar.h"

typedef struct emit_buf {
    char *data;
    size_t len;
    size_t cap;
} emit_buf_t;

static int emit_buf_write(void *ext, unsigned char *buffer, size_t size)
{
    emit_buf_t *b = ext;
    if (b->len + size + 1 > b->cap) {
        size_t cap = b->cap == 0 ? 4096 : b->cap;
        while (b->len + size + 1 > cap) {
            cap *= 2;
        }
        char *grown = realloc(b->data, cap);
        if (grown == NULL) {
            return 0;
        }
        b->data = grown;
        b->cap = cap;
    }
    memcpy(b->data + b->len, buffer, size);
    b->len += size;
    b->data[b->len] = '\0';
    return 1;
}

typedef struct emitter_ctx {
    yaml_emitter_t emitter;
    bool failed;
    bool json;
    cJSON *root;
    struct { cJSON *node, *key; } stack[8];
    size_t depth;
} emitter_ctx_t;

/* Both formats walk the same schema below. JSON is built directly, never
 * serialized to YAML and reparsed. The bounded stack reflects schema depth. */
static void json_value(emitter_ctx_t *ctx, cJSON *value)
{
    if (!value || ctx->failed) { cJSON_Delete(value); ctx->failed = true; return; }
    if (!ctx->depth) {
        if (ctx->root) { cJSON_Delete(value); ctx->failed = true; }
        else { ctx->root = value; }
        return;
    }
    size_t i = ctx->depth - 1;
    cJSON *parent = ctx->stack[i].node;
    if (cJSON_IsObject(parent) && !ctx->stack[i].key) {
        if (!cJSON_IsString(value)) { cJSON_Delete(value); ctx->failed = true; }
        else { ctx->stack[i].key = value; }
        return;
    }
    bool ok = false;
    if (cJSON_IsArray(parent)) { ok = cJSON_AddItemToArray(parent, value); }
    else if (cJSON_IsObject(parent) && ctx->stack[i].key &&
             cJSON_IsString(ctx->stack[i].key) && ctx->stack[i].key->valuestring) {
        ok = cJSON_AddItemToObject(parent, ctx->stack[i].key->valuestring, value);
    }
    cJSON_Delete(ctx->stack[i].key); ctx->stack[i].key = NULL;
    if (!ok) { cJSON_Delete(value); ctx->failed = true; }
}

static void json_start(emitter_ctx_t *ctx, bool array)
{
    if (ctx->failed) { return; }
    if (ctx->depth == sizeof(ctx->stack) / sizeof(ctx->stack[0])) { ctx->failed = true; return; }
    cJSON *node = array ? cJSON_CreateArray() : cJSON_CreateObject();
    json_value(ctx, node);
    if (!ctx->failed) { ctx->stack[ctx->depth++].node = node; }
}

static void json_end(emitter_ctx_t *ctx)
{
    if (ctx->failed) { return; }
    if (!ctx->depth || ctx->stack[ctx->depth - 1].key) { ctx->failed = true; return; }
    ctx->depth--;
    ctx->stack[ctx->depth].node = NULL;
}

static void emit_event(emitter_ctx_t *ctx, yaml_event_t *ev)
{
    if (ctx->failed) {
        yaml_event_delete(ev);
        return;
    }
    if (!yaml_emitter_emit(&ctx->emitter, ev)) {
        ctx->failed = true;
    }
}

static void emit_scalar_styled(emitter_ctx_t *ctx, const char *value,
                               yaml_scalar_style_t style)
{
    if (ctx->json) { json_value(ctx, cJSON_CreateString(value)); return; }
    yaml_event_t ev;
    if (!yaml_scalar_event_initialize(&ev, NULL, NULL,
                                      (yaml_char_t *)value,
                                      (int)strlen(value), 1, 1, style)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

/* String value with yaml.v2 stringv style selection. */
static void emit_string(emitter_ctx_t *ctx, const char *value)
{
    yaml_scalar_style_t style = YAML_PLAIN_SCALAR_STYLE;
    if (strchr(value, '\n') != NULL) {
        style = YAML_LITERAL_SCALAR_STYLE;
    } else if (mt_yaml_string_needs_quote(value)) {
        style = YAML_DOUBLE_QUOTED_SCALAR_STYLE;
    }
    emit_scalar_styled(ctx, value, style);
}

static void emit_plain(emitter_ctx_t *ctx, const char *value)
{
    emit_scalar_styled(ctx, value, YAML_PLAIN_SCALAR_STYLE);
}

static void emit_bool(emitter_ctx_t *ctx, bool v)
{
    if (ctx->json) { json_value(ctx, cJSON_CreateBool(v)); return; }
    emit_plain(ctx, v ? "true" : "false");
}

static void emit_u64(emitter_ctx_t *ctx, uint64_t v)
{
    char buf[24];
    snprintf(buf, sizeof(buf), "%" PRIu64, v);
    if (ctx->json) {
        /* cJSON stores numbers as doubles. Mirror the former YAML->JSON
         * conversion: decimals with 16+ digits are strings, not rounded
         * numbers. In particular this preserves every uint64_t value. */
        json_value(ctx, strlen(buf) < 16 ? cJSON_CreateNumber((double)v)
                                         : cJSON_CreateString(buf));
        return;
    }
    emit_plain(ctx, buf);
}

static void emit_duration(emitter_ctx_t *ctx, mt_duration_t d)
{
    char buf[40];
    mt_duration_format(d, buf, sizeof(buf));
    /* Go duration strings never resolve as numbers/bools -> plain */
    emit_plain(ctx, buf);
}

static void emit_id(emitter_ctx_t *ctx, mt_id_t id)
{
    char buf[MT_ID_STR_LEN];
    mt_id_format(id, buf);
    emit_string(ctx, buf); /* "12345678"/"666e0000" must be quoted */
}

static void map_start(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_start(ctx, false); return; }
    yaml_event_t ev;
    if (!yaml_mapping_start_event_initialize(&ev, NULL, NULL, 1,
                                             YAML_BLOCK_MAPPING_STYLE)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void map_end(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_end(ctx); return; }
    yaml_event_t ev;
    if (!yaml_mapping_end_event_initialize(&ev)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void seq_start(emitter_ctx_t *ctx, bool empty)
{
    if (ctx->json) { json_start(ctx, true); return; }
    yaml_event_t ev;
    if (!yaml_sequence_start_event_initialize(
            &ev, NULL, NULL, 1,
            empty ? YAML_FLOW_SEQUENCE_STYLE : YAML_BLOCK_SEQUENCE_STYLE)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void seq_end(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_end(ctx); return; }
    yaml_event_t ev;
    if (!yaml_sequence_end_event_initialize(&ev)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void emit_rule(emitter_ctx_t *ctx, const mt_rule_t *r)
{
    map_start(ctx);
    emit_plain(ctx, "id");
    emit_id(ctx, r->id);
    emit_plain(ctx, "name");
    emit_string(ctx, r->name != NULL ? r->name : "");
    emit_plain(ctx, "type");
    emit_string(ctx, r->type != NULL ? r->type : "");
    emit_plain(ctx, "rule");
    emit_string(ctx, r->rule != NULL ? r->rule : "");
    emit_plain(ctx, "enable");
    emit_bool(ctx, r->enable);
    map_end(ctx);
}

static void emit_group(emitter_ctx_t *ctx, const mt_config_t *cfg, const mt_group_t *g)
{
    map_start(ctx);
    emit_plain(ctx, "id");
    emit_id(ctx, g->id);
    emit_plain(ctx, "name");
    emit_string(ctx, g->name != NULL ? g->name : "");
    emit_plain(ctx, "color");
    emit_string(ctx, g->color != NULL ? g->color : "");
    emit_plain(ctx, "interface");
    const char *primary = g->iface ? g->iface : "";
    (void)mt_route_primary(cfg, g->profile, g->iface, &primary); /* validated before emitting */
    emit_string(ctx, primary);
    if (g->profile && *g->profile) {
        emit_plain(ctx, "profile");
        emit_string(ctx, g->profile);
    }
    emit_plain(ctx, "enable");
    emit_bool(ctx, g->enable);
    emit_plain(ctx, "priority");
    emit_u64(ctx, g->priority);
    emit_plain(ctx, "rules");
    seq_start(ctx, g->n_rules == 0);
    for (size_t i = 0; i < g->n_rules; i++) {
        emit_rule(ctx, g->rules[i]);
    }
    seq_end(ctx);
    map_end(ctx);
}

static void emit_sub_rule(emitter_ctx_t *ctx, const mt_sub_rule_t *r)
{
    map_start(ctx);
    emit_plain(ctx, "id");
    emit_id(ctx, r->id);
    emit_plain(ctx, "rule");
    emit_string(ctx, r->rule != NULL ? r->rule : "");
    emit_plain(ctx, "type");
    emit_string(ctx, r->type != NULL ? r->type : "");
    emit_plain(ctx, "enable");
    emit_bool(ctx, r->enable);
    map_end(ctx);
}

static void emit_subscription(emitter_ctx_t *ctx, const mt_config_t *cfg, const mt_subscription_t *s)
{
    map_start(ctx);
    emit_plain(ctx, "id");
    emit_id(ctx, s->id);
    emit_plain(ctx, "name");
    emit_string(ctx, s->name != NULL ? s->name : "");
    emit_plain(ctx, "interface");
    const char *primary = s->iface ? s->iface : "";
    (void)mt_route_primary(cfg, s->profile, s->iface, &primary);
    emit_string(ctx, primary);
    if (s->profile && *s->profile) {
        emit_plain(ctx, "profile");
        emit_string(ctx, s->profile);
    }
    if (s->fetch_iface && *s->fetch_iface) {
        emit_plain(ctx, "fetch_interface");
        emit_string(ctx, s->fetch_iface);
    }
    emit_plain(ctx, "enable");
    emit_bool(ctx, s->enable);
    emit_plain(ctx, "priority");
    emit_u64(ctx, s->priority);
    emit_plain(ctx, "url");
    emit_string(ctx, s->url != NULL ? s->url : "");
    emit_plain(ctx, "interval");
    emit_u64(ctx, s->interval);
    emit_plain(ctx, "last_update");
    emit_u64(ctx, s->last_update);
    if (s->overrides_present || s->n_overrides > 0) {
        emit_plain(ctx, "overrides");
        seq_start(ctx, s->n_overrides == 0);
        for (size_t i = 0; i < s->n_overrides; i++) {
            const mt_sub_override_t *o = s->overrides[i];
            map_start(ctx);
            emit_plain(ctx, "rule"); emit_string(ctx, o->rule);
            if (o->type) { emit_plain(ctx, "type"); emit_string(ctx, o->type); }
            if (o->enable >= 0) { emit_plain(ctx, "enable"); emit_bool(ctx, o->enable != 0); }
            map_end(ctx);
        }
        seq_end(ctx);
    }
    emit_plain(ctx, "rules");
    seq_start(ctx, s->n_rules == 0);
    for (size_t i = 0; i < s->n_rules; i++) {
        emit_sub_rule(ctx, s->rules[i]);
    }
    seq_end(ctx);
    map_end(ctx);
}

static void emit_hosts_value(emitter_ctx_t *ctx, const cJSON *value)
{
    if (cJSON_IsObject(value)) {
        map_start(ctx);
        for (const cJSON *item = value->child; item; item = item->next) {
            emit_plain(ctx, item->string); emit_hosts_value(ctx, item);
        }
        map_end(ctx);
    } else if (cJSON_IsArray(value)) {
        seq_start(ctx, value->child == NULL);
        for (const cJSON *item = value->child; item; item = item->next) { emit_hosts_value(ctx, item); }
        seq_end(ctx);
    } else if (cJSON_IsString(value)) { emit_string(ctx, value->valuestring); }
    else if (cJSON_IsBool(value)) { emit_bool(ctx, cJSON_IsTrue(value)); }
    else if (cJSON_IsNumber(value)) { emit_u64(ctx, (uint64_t)value->valuedouble); }
    else { ctx->failed = true; }
}

static void emit_config(emitter_ctx_t *ctx, const mt_config_t *cfg, const char *version)
{
    const mt_app_config_t *a = &cfg->app;

    map_start(ctx);
    emit_plain(ctx, "configVersion");
    emit_string(ctx, version);

    emit_plain(ctx, "app");
    map_start(ctx);

    emit_plain(ctx, "httpWeb");
    map_start(ctx);
    emit_plain(ctx, "enabled");
    emit_bool(ctx, a->http_web.enabled);
    emit_plain(ctx, "auth");
    map_start(ctx);
    emit_plain(ctx, "enabled");
    emit_bool(ctx, a->http_web.auth.enabled);
    map_end(ctx);
    emit_plain(ctx, "host");
    map_start(ctx);
    emit_plain(ctx, "address");
    emit_string(ctx, a->http_web.host.address);
    emit_plain(ctx, "port");
    emit_u64(ctx, a->http_web.host.port);
    map_end(ctx);
    emit_plain(ctx, "skin");
    emit_string(ctx, a->http_web.skin);
    map_end(ctx);

    emit_plain(ctx, "dnsProxy");
    map_start(ctx);
    /* Preserve legacy canonical YAML for the default proxy configuration. */
    if (a->dns_proxy.mode != MT_DNS_MODE_PROXY) {
        emit_plain(ctx, "mode");
        emit_plain(ctx, "nfqueue");
    }
    if (a->dns_proxy.mode == MT_DNS_MODE_NFQUEUE ||
        a->dns_proxy.nfqueue.queue_num != MT_DNS_NFQUEUE_DEFAULT_QUEUE) {
        emit_plain(ctx, "nfqueue");
        map_start(ctx);
        emit_plain(ctx, "queueNum");
        emit_u64(ctx, a->dns_proxy.nfqueue.queue_num);
        map_end(ctx);
    }
    emit_plain(ctx, "host");
    map_start(ctx);
    emit_plain(ctx, "address");
    emit_string(ctx, a->dns_proxy.host.address);
    emit_plain(ctx, "port");
    emit_u64(ctx, a->dns_proxy.host.port);
    map_end(ctx);
    emit_plain(ctx, "upstream");
    map_start(ctx);
    emit_plain(ctx, "address");
    emit_string(ctx, a->dns_proxy.upstream.address);
    emit_plain(ctx, "port");
    emit_u64(ctx, a->dns_proxy.upstream.port);
    map_end(ctx);
    emit_plain(ctx, "disableRemap53");
    emit_bool(ctx, a->dns_proxy.disable_remap53);
    emit_plain(ctx, "disableFakePTR");
    emit_bool(ctx, a->dns_proxy.disable_fake_ptr);
    emit_plain(ctx, "disableDropAAAA");
    emit_bool(ctx, a->dns_proxy.disable_drop_aaaa);
    emit_plain(ctx, "maxIdleConns");
    emit_u64(ctx, a->dns_proxy.max_idle_conns);
    emit_plain(ctx, "maxConcurrent");
    emit_u64(ctx, a->dns_proxy.max_concurrent);
    emit_plain(ctx, "timeout");
    emit_duration(ctx, a->dns_proxy.timeout);
    map_end(ctx);

    emit_plain(ctx, "netfilter");
    map_start(ctx);
    emit_plain(ctx, "iptables");
    map_start(ctx);
    emit_plain(ctx, "chainPrefix");
    emit_string(ctx, a->netfilter.iptables.chain_prefix);
    map_end(ctx);
    emit_plain(ctx, "ipset");
    map_start(ctx);
    emit_plain(ctx, "tablePrefix");
    emit_string(ctx, a->netfilter.ipset.table_prefix);
    emit_plain(ctx, "additionalTTL");
    emit_duration(ctx, a->netfilter.ipset.additional_ttl);
    map_end(ctx);
    emit_plain(ctx, "disableIPv4");
    emit_bool(ctx, a->netfilter.disable_ipv4);
    emit_plain(ctx, "disableIPv6");
    emit_bool(ctx, a->netfilter.disable_ipv6);
    emit_plain(ctx, "startMarkTableIndex");
    emit_u64(ctx, a->netfilter.start_mark_table_index);
    map_end(ctx);

#ifdef MT_ENTWARE_KN
    emit_plain(ctx, "keeneticPolicy");
    map_start(ctx);
    emit_plain(ctx, "enabled"); emit_bool(ctx, a->keenetic_policy.enabled);
    emit_plain(ctx, "policyId"); emit_string(ctx, a->keenetic_policy.policy_id);
    emit_plain(ctx, "mode");
    emit_string(ctx, a->keenetic_policy.mode == MT_KN_POLICY_EXCLUDE ? "exclude" : "include");
    map_end(ctx);
#endif
    emit_plain(ctx, "link");
    seq_start(ctx, a->n_link == 0);
    for (size_t i = 0; i < a->n_link; i++) {
        emit_string(ctx, a->link[i]);
    }
    seq_end(ctx);
    emit_plain(ctx, "showAllInterfaces");
    emit_bool(ctx, a->show_all_interfaces);
    emit_plain(ctx, "logLevel");
    emit_string(ctx, a->log_level);
    map_end(ctx); /* app */

    if (cfg->n_profiles) {
        emit_plain(ctx, "profiles");
        seq_start(ctx, false);
        for (size_t i = 0; i < cfg->n_profiles; i++) {
            const mt_profile_t *p = cfg->profiles[i];
            map_start(ctx);
            emit_plain(ctx, "id"); emit_string(ctx, p->id);
            emit_plain(ctx, "name"); emit_string(ctx, p->name);
            emit_plain(ctx, "interfaces"); seq_start(ctx, false);
            for (size_t j = 0; j < p->n_interfaces; j++) { emit_string(ctx, p->interfaces[j]); }
            seq_end(ctx);
            emit_plain(ctx, "on_unavailable"); emit_string(ctx, MT_PROFILE_TERMINAL);
            map_end(ctx);
        }
        seq_end(ctx);
    }

    emit_plain(ctx, "groups");
    seq_start(ctx, cfg->n_groups == 0);
    for (size_t i = 0; i < cfg->n_groups; i++) {
        emit_group(ctx, cfg, cfg->groups[i]);
    }
    seq_end(ctx);

    emit_plain(ctx, "subscriptions");
    seq_start(ctx, cfg->n_subscriptions == 0);
    for (size_t i = 0; i < cfg->n_subscriptions; i++) {
        emit_subscription(ctx, cfg, cfg->subscriptions[i]);
    }
    seq_end(ctx);

    if (cfg->hosts.present || cfg->hosts.n_groups || cfg->hosts.n_subscriptions) {
        cJSON *hosts = mt_hosts_config_json(&cfg->hosts, true);
        if (!hosts) { ctx->failed = true; }
        else { emit_plain(ctx, "hosts"); emit_hosts_value(ctx, hosts); }
        cJSON_Delete(hosts);
    }

    map_end(ctx);

}

mt_err_t mt_config_save_json(const mt_config_t *cfg, const char *version, cJSON **out)
{
    if (!cfg || !version || !out) { return MT_ERR_INVAL; }
    *out = NULL;
    mt_err_t err = mt_profiles_validate(cfg, NULL, 0);
    if (err != MT_OK) { return err; }
    emitter_ctx_t ctx = {.json = true};
    emit_config(&ctx, cfg, version);
    for (size_t i = 0; i < sizeof(ctx.stack) / sizeof(ctx.stack[0]); i++) {
        cJSON_Delete(ctx.stack[i].key);
    }
    if (ctx.failed || ctx.depth || !ctx.root) { cJSON_Delete(ctx.root); return MT_ERR_NOMEM; }
    *out = ctx.root;
    return MT_OK;
}

mt_err_t mt_config_save_buffer(const mt_config_t *cfg, const char *version,
                               char **out, size_t *out_len)
{
    mt_err_t validation = mt_profiles_validate(cfg, NULL, 0);
    if (validation != MT_OK) { return validation; }
    emitter_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    emit_buf_t buf = {NULL, 0, 0};

    if (!yaml_emitter_initialize(&ctx.emitter)) {
        return MT_ERR_NOMEM;
    }
    yaml_emitter_set_output(&ctx.emitter, emit_buf_write, &buf);
    yaml_emitter_set_indent(&ctx.emitter, 2);
    yaml_emitter_set_width(&ctx.emitter, -1);
    yaml_emitter_set_unicode(&ctx.emitter, 1);

    yaml_event_t ev;
    if (!yaml_stream_start_event_initialize(&ev, YAML_UTF8_ENCODING)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    if (!yaml_document_start_event_initialize(&ev, NULL, NULL, NULL, 1)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }

    emit_config(&ctx, cfg, version);

    if (!yaml_document_end_event_initialize(&ev, 1)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    if (!yaml_stream_end_event_initialize(&ev)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    yaml_emitter_delete(&ctx.emitter);

    if (ctx.failed) {
        free(buf.data);
        return MT_ERR_SYS;
    }
    *out = buf.data != NULL ? buf.data : calloc(1, 1);
    *out_len = buf.len;
    return *out != NULL ? MT_OK : MT_ERR_NOMEM;
}

static mt_err_t write_file_atomic(const char *path, const char *data, size_t len);

mt_err_t mt_config_save_file(const mt_config_t *cfg, const char *version,
                             const char *path)
{
    char *data = NULL;
    size_t len = 0;
    mt_err_t err = mt_config_save_buffer(cfg, version, &data, &len);
    if (err != MT_OK) {
        return err;
    }

    err = write_file_atomic(path, data, len);
    free(data);
    return err;
}

static mt_err_t write_file_atomic(const char *path, const char *data, size_t len)
{
    if (!path || (!data && len)) { return MT_ERR_INVAL; }
    mt_err_t err = MT_OK;

    /* atomic write: tmp in same dir + fsync + rename + dir fsync */
    char tmp_path[4096];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return MT_ERR_INVAL;
    }

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        return mt_err_from_errno(errno);
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        err = mt_err_from_errno(errno);
        close(fd); unlink(tmp_path); return err;
    }
    size_t written = 0;
    while (written < len) {
        ssize_t rc = write(fd, data + written, len - written);
        if (rc <= 0) {
            if (rc < 0 && errno == EINTR) {
                continue;
            }
            err = rc == 0 ? MT_ERR_IO : mt_err_from_errno(errno);
            close(fd);
            unlink(tmp_path);
            return err;
        }
        written += (size_t)rc;
    }
    if (fsync(fd) != 0) {
        err = mt_err_from_errno(errno);
        close(fd);
        unlink(tmp_path);
        return err;
    }
    if (close(fd) != 0) {
        err = mt_err_from_errno(errno);
        unlink(tmp_path);
        return err;
    }

    if (rename(tmp_path, path) != 0) {
        err = mt_err_from_errno(errno);
        unlink(tmp_path);
        return err;
    }

    /* fsync the directory so the rename is durable */
    char dir_buf[4096];
    snprintf(dir_buf, sizeof(dir_buf), "%s", path);
    const char *dir = dirname(dir_buf);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return MT_OK;
}
