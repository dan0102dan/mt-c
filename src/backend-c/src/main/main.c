/* magitrickled-c — Phase 5 daemon.
 *
 * Loads the YAML config (defaults + overlay), wires up the full netfilter
 * layer (iptables chain patches + cleanup, per-group ipset/ipset-to-link via
 * mt_ruleset_t, port 53 DNAT remap, rtnetlink link/addr watcher), then starts
 * the epoll DNS MITM proxy and processes every upstream response through the
 * records cache + rule matching pipeline (dns.go's handleMessage, ported —
 * see dnspipeline.h), dispatching matches into the matched group's ipset
 * (rule_set.go's AddIPv4Subnet/AddIPv6Subnet, ported — see ruleset.h).
 *
 * Also wires up the HTTP/Unix-socket API (Phase 6): groups/rules CRUD,
 * system endpoints (interfaces/config-save/netfilter.d hook), auth
 * (crypt+JWT), and skin static file serving, all sharing one mt_app_t
 * that now owns the per-group mt_ruleset_t registry this file used to
 * manage inline. Subscription HTTP endpoints are not yet wired (task
 * #36). The Go backend remains authoritative until the migration
 * completes (docs/c-rewrite/).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "magitrickle/app.h"
#include "magitrickle/hosts_app.h"
#include "magitrickle/hosts_api.h"
#ifdef MT_ENTWARE_KN
#include "magitrickle/dns_keenetic_hook.h"
#include "magitrickle/keenetic_policy_api.h"
#include "magitrickle/keenetic_ifstate_service.h"
#endif
#include "magitrickle/auth.h"
#include "magitrickle/dns_cache.h"
#include "magitrickle/dns_query_log.h"
#include "magitrickle/dns_observer.h"
#include "magitrickle/dnspipeline.h"
#include "magitrickle/dnsproxy.h"
#include "magitrickle/dnsqueue.h"
#include "magitrickle/groups.h"
#include "magitrickle/httpd.h"
#include "magitrickle/iptables.h"
#include "magitrickle/log.h"
#include "magitrickle/loop.h"
#include "magitrickle/netfilter_cleaner.h"
#include "magitrickle/netlink_watcher.h"
#include "magitrickle/paths.h"
#include "magitrickle/port_remap.h"
#include "magitrickle/rtnl.h"
#include "magitrickle/rulesnap.h"
#include "magitrickle/ruleset.h"
#include "magitrickle/staticfiles.h"
#include "magitrickle/sub_fetch.h"
#include "magitrickle/subscriptions_api.h"
#include "magitrickle/system.h"
#include "magitrickle/version.h"
#include "magitrickle/update.h"
#include "magitrickle/yamlio.h"

/* Matches Go's cfgFileLocation = AppStateDir + "/config.yaml", so the
 * config file follows the per-platform state dir (paths.h). */
#ifndef MT_CONFIG_PATH
#define MT_CONFIG_PATH MT_APP_STATE_DIR "/config.yaml"
#endif

#define MT_CACHE_CLEANUP_INTERVAL_MS 30000
/* Matches subscriptions.go's subscriptionAutoUpdateTick = time.Minute. */
#define MT_SUBSCRIPTION_AUTO_UPDATE_INTERVAL_MS 60000

struct bound_ports { uint16_t http, dns; };

/* Diagnostic batches are local to one synchronous DNS response. Keep their
 * storage bounded independently of answer/group counts, without changing the
 * matching pipeline or delaying a kernel write. All text is owned until flush. */
#define ROUTING_LOG_CAP 32
#define ROUTING_LOG_TEXT_CAP 4096
typedef struct routing_log_entry {
    mt_id_t group_id;
    uint8_t addr_len;
    bool selected, from_subscription;
    uint16_t priority;
    uint32_t ttl;
    unsigned attempts;
    const char *kind, *domain, *matched, *group, *iface, *profile;
    char address[INET6_ADDRSTRLEN];
} routing_log_entry_t;

typedef struct routing_log_batch {
    routing_log_entry_t entries[ROUTING_LOG_CAP];
    char text[ROUTING_LOG_TEXT_CAP];
    size_t count, text_used;
} routing_log_batch_t;

struct daemon {
#ifdef MT_ENTWARE_KN
    mt_kn_policy_service_t *policy_service;
    mt_kn_ifstate_t *interface_states;
    mt_kn_ifstate_service_t *interface_service;
    /* Event bursts are bounded; overflow degrades to all profiles, never
     * direct-interface routes. Kernel events still reconcile all routes. */
    char ndm_names[64][16];
    size_t n_ndm_names;
    bool ndm_all, kernel_reconcile;
#endif
    mt_loop_t *loop;
    mt_dnsproxy_t *proxy;
    mt_dnsqueue_t *dns_queue;
    mt_dns_queue_rules_t *dns_queue_rules;
    mt_dns_query_log_t *query_log;
    mt_dns_observer_t *dns_observer;
    mt_dns_clients_t *dns_clients;
    mt_cache_t *cache;
    mt_dns_pipeline_t *pipeline;
    routing_log_batch_t *routing_logs; /* borrowed only during on_response */
    mt_ipt_t *ipt4;
    mt_ipt_t *ipt6;
    mt_rtnl_t *rtnl;
    mt_nl_watcher_t *watcher;
    int route_reconcile_timer;
    unsigned route_retry_ms;
    mt_port_remap_t *port_remap;
    mt_app_t *app;
    mt_sub_fetcher_t *fetcher;
    mt_httpd_t *http_tcp;
    mt_httpd_t *http_unix;
    mt_settings_t *settings;
    mt_dns_upstream_t upstream;
    struct bound_ports ports;
    mt_groups_ctx_t groups_ctx;
    mt_system_ctx_t system_ctx;
    mt_subs_ctx_t subs_ctx;
    mt_auth_ctx_t auth_ctx;
    mt_static_ctx_t static_ctx;
    bool shutdown_requested;
    atomic_int runtime_error; /* Queue errors also arrive on the committer. */
    const char *failure_stage;

    /* Not owned by daemon_teardown (cfg is main()'s own local, config_path
     * points at argv or MT_CONFIG_PATH) -- only here so on_signal's SIGHUP
     * handler can reach them for a config reload. */
    mt_config_t *cfg;
    const char *config_path;
};

static int64_t now_unix(void)
{
    return (int64_t)time(NULL);
}

/* Optional diagnostics borrow the loop, never the forwarding transport.
 * INFO and quieter levels own no capture socket, pending table or timer. */
static void sync_dns_observer(struct daemon *d)
{
    if (mt_log_level() > MT_LOG_DEBUG) {
        mt_dns_observer_destroy(d->dns_observer);
        d->dns_observer = NULL;
    } else if (!d->dns_observer && d->loop && (d->proxy || d->dns_queue)) {
        mt_err_t err = mt_dns_observer_create(d->loop, &d->dns_observer);
        if (err != MT_OK) {
            MT_WARN("DNS upstream diagnostics unavailable: %s; DNS forwarding continues",
                    mt_err_str(err));
        }
    }
}

/* Reverse-order teardown of everything in `struct daemon`. Every
 * destroy/free/disable below is NULL-safe and idempotent, so this can be
 * called from any partially-constructed state (d is always zero-initialized
 * at the top of main). The HTTP servers must be destroyed while the loop is
 * still alive (mt_httpd_destroy removes their fds from it). app/port_remap
 * borrow ipt4/ipt6/rtnl/cache, so they must be torn down before those; the
 * loop must outlive the watcher/proxy fds registered on it too. */
static mt_err_t daemon_teardown(struct daemon *d)
{
    mt_err_t first = MT_OK;
    mt_settings_runtime_stopped(d->settings);
    mt_settings_attach_loop(d->settings, NULL);
    mt_dns_observer_destroy(d->dns_observer);
    d->dns_observer = NULL;
    mt_update_shutdown();
#ifdef MT_ENTWARE_KN
    mt_kn_ifstate_service_destroy(d->interface_service);
    d->interface_service = NULL;
    mt_kn_policy_service_destroy(d->policy_service);
    d->policy_service = NULL;
#endif
    mt_sub_fetcher_destroy(d->fetcher);
    d->fetcher = NULL;
    /* After joining I/O workers: the committer thread reads the ruleset registry and
     * drives the iptables engines, so nothing it touches may be torn down
     * while it still runs. Stopping it also aborts a write in flight, so
     * this does not wait out a full rebuild. */
    mt_app_stop_netfilter_committer(d->app);

    /* Stop new queued traffic before draining the observer. --queue-bypass
     * still protects subsequent packets if removing rules fails. */
    first = mt_dns_queue_rules_disable(d->dns_queue_rules);
    mt_err_t queue_stop = mt_dnsqueue_stop(d->dns_queue);
    if (first == MT_OK) { first = queue_stop; }
    mt_dnsqueue_destroy(d->dns_queue);
    d->dns_queue = NULL;

    mt_httpd_destroy(d->http_tcp);
    d->http_tcp = NULL;
    mt_httpd_destroy(d->http_unix);
    d->http_unix = NULL;
    /* Streams unsubscribe before their optional label cache is destroyed. */
    mt_dns_clients_destroy(d->dns_clients);
    d->dns_clients = NULL;

    if (d->route_reconcile_timer) {
        (void)mt_loop_del_timer(d->loop, d->route_reconcile_timer);
        d->route_reconcile_timer = 0;
    }
    mt_err_t suspend = mt_app_suspend(d->app);
    if (first == MT_OK) { first = suspend; }
    mt_app_destroy(d->app);
    d->app = NULL;
    mt_dns_queue_rules_free(d->dns_queue_rules);
    d->dns_queue_rules = NULL;
#ifdef MT_ENTWARE_KN
    mt_kn_ifstate_free(d->interface_states);
    d->interface_states = NULL;
#endif

    if (d->port_remap) {
        mt_err_t err = mt_port_remap_disable(d->port_remap);
        if (first == MT_OK) { first = err; }
        mt_port_remap_free(d->port_remap);
        d->port_remap = NULL;
    }

    mt_nl_watcher_destroy(d->watcher);
    d->watcher = NULL;
    mt_dnsproxy_destroy(d->proxy);
    d->proxy = NULL;
    mt_dns_query_log_destroy(d->query_log);
    d->query_log = NULL;
    mt_dns_pipeline_destroy(d->pipeline);
    d->pipeline = NULL;
    /* DNS-derived routing entries survive a General settings cycle. */
    d->cache = NULL;
    mt_ipt_free(d->ipt4);
    d->ipt4 = NULL;
    mt_ipt_free(d->ipt6);
    d->ipt6 = NULL;
    mt_rtnl_close(d->rtnl);
    d->rtnl = NULL;
    mt_loop_destroy(d->loop);
    d->loop = NULL;
    return first;
}

static mt_ruleset_t *find_ruleset(struct daemon *d, mt_id_t id)
{
    mt_ruleset_t *rs = mt_app_find_group_by_id(d->app, id);
    if (rs != NULL) {
        return rs;
    }
    return mt_app_find_subscription_ruleset_by_id(d->app, id);
}

/* Reload stored state and live API settings together. DNS flags live in
 * the transport too; refresh them even on a partial group-apply failure,
 * matching Go's app-overlay-before-groups order. */
static void reload_config(struct daemon *d)
{
    if (!d->app) {
        MT_WARN("routing is unavailable; apply settings or restart to retry");
        return;
    }
    mt_err_t err = mt_app_reload_config(d->app, d->config_path);
    sync_dns_observer(d);
    mt_httpd_revalidate_streams(d->http_tcp);
    if (d->proxy) {
        mt_dnsproxy_set_disable_flags(d->proxy,
            d->cfg->app.dns_proxy.disable_fake_ptr,
            d->cfg->app.dns_proxy.disable_drop_aaaa);
    }
    if (err == MT_ERR_NOENT) {
        MT_INFO("reload: config file %s not found, keeping current config", d->config_path);
    } else if (err != MT_OK) {
        MT_ERROR("failed to reload config %s: %s", d->config_path, mt_err_str(err));
    } else {
        MT_INFO("config reloaded from %s", d->config_path);
    }
}

static void on_dns_queue_error(mt_err_t error, void *ud)
{
    struct daemon *d = ud;
    MT_ERROR("NFQUEUE DNS observer failed: %s; stopping service", mt_err_str(error));
    atomic_store(&d->runtime_error, (int)(error != MT_OK ? error : MT_ERR_IO));
    mt_loop_stop(d->loop);
}

static void on_signal(mt_loop_t *loop, int signo, void *ud)
{
    struct daemon *d = ud;
    if (signo == SIGHUP) {
        MT_INFO("received signal: hangup (reloading config)");
        reload_config(d);
        return;
    }
    MT_INFO("received signal: %s", strsignal(signo));
    d->shutdown_requested = true;
    mt_loop_stop(loop);
}

static void on_cache_cleanup_timer(mt_loop_t *loop, void *ud)
{
    (void)loop;
    struct daemon *d = ud;
    mt_cache_cleanup(d->cache, now_unix());
}

static void auto_update_done(void *ud, mt_id_t id, mt_err_t err, bool changed)
{
    (void)id;
    struct daemon *d = ud;
    if (err == MT_ERR_CANCELED || err == MT_ERR_STATE || err == MT_ERR_NOENT) { return; }
    if (err != MT_OK) { MT_ERROR("failed to sync subscription: %s", mt_err_str(err)); }
    if (changed) {
        mt_err_t serr = mt_app_save_config(d->app, d->config_path, MT_CONFIG_VERSION);
        if (serr != MT_OK) { MT_ERROR("failed to save config file: %s", mt_err_str(serr)); }
    }
}

/* Only enqueue network work here. Completion applies rules on this loop,
 * and stale results after an edit/reload are discarded by app.c. */
static void on_subscription_auto_update_timer(mt_loop_t *loop, void *ud)
{
    (void)loop;
    struct daemon *d = ud;
    mt_err_t err = mt_app_sync_due_subscriptions_async(d->app, d->fetcher,
                                                      now_unix(), auto_update_done, d);
    if (err != MT_OK) { MT_ERROR("failed to schedule subscription sync: %s", mt_err_str(err)); }
    err = mt_app_hosts_sync_due(d->app, d->fetcher, now_unix(), auto_update_done, d);
    if (err != MT_OK && err != MT_ERR_LIMIT) { MT_ERROR("failed to schedule hosts subscription sync: %s", mt_err_str(err)); }
}

static bool same_routing_log_context(const routing_log_entry_t *a,
                                     const routing_log_entry_t *b)
{
    return mt_id_equal(a->group_id, b->group_id) && a->addr_len == b->addr_len &&
           a->selected == b->selected && a->from_subscription == b->from_subscription &&
           a->priority == b->priority &&
           a->ttl == b->ttl && a->attempts == b->attempts &&
           strcmp(a->kind, b->kind) == 0 && strcmp(a->domain, b->domain) == 0 &&
           strcmp(a->matched, b->matched) == 0 && strcmp(a->group, b->group) == 0 &&
           strcmp(a->iface, b->iface) == 0 && strcmp(a->profile, b->profile) == 0;
}

static void write_routing_log(const routing_log_entry_t *entry, const char *addresses)
{
    const char *profile = mt_log_has_value(entry->profile) ? entry->profile : "";
    if (entry->selected) {
        MT_INFO("routing priority selected: kind=%s addresses=%s domain=%s "
                "group=%s priority=%u source=%s interface=%s%s%s",
                entry->kind, addresses, entry->domain, entry->group,
                (unsigned)entry->priority, entry->from_subscription ? "subscription" : "group",
                entry->iface, *profile ? " profile=" : "", profile);
        return;
    }
    const char *iface = mt_log_has_value(entry->iface) ? entry->iface : "";
    MT_DEBUG(
        "routing set updated: kind=%s addresses=%s domain=%s matched=%s "
        "group=%s%s%s%s%s ttl=%u attempts=%u",
        entry->kind, addresses, entry->domain, entry->matched,
        entry->group, *iface ? " configured_interface=" : "", iface,
        *profile ? " profile=" : "", profile, entry->ttl, entry->attempts);
}

static void flush_routing_logs(routing_log_batch_t *batch)
{
    bool emitted[ROUTING_LOG_CAP] = {false};
    for (size_t i = 0; i < batch->count; i++) {
        if (emitted[i]) { continue; }
        char addresses[ROUTING_LOG_CAP * INET6_ADDRSTRLEN];
        size_t used = 0;
        for (size_t j = i; j < batch->count; j++) {
            if (emitted[j] || !same_routing_log_context(&batch->entries[i], &batch->entries[j])) {
                continue;
            }
            const char *address = batch->entries[j].address;
            size_t len = strlen(address);
            if (used) { addresses[used++] = ','; }
            memcpy(addresses + used, address, len);
            used += len;
            emitted[j] = true;
        }
        addresses[used] = '\0';
        write_routing_log(&batch->entries[i], addresses);
    }
    batch->count = batch->text_used = 0;
}

static const char *copy_routing_log_text(routing_log_batch_t *batch, const char *text)
{
    size_t len = strlen(text) + 1;
    char *out = batch->text + batch->text_used;
    memcpy(out, text, len);
    batch->text_used += len;
    return out;
}

static void add_routing_log(routing_log_batch_t *batch, const routing_log_entry_t *entry)
{
    if (batch == NULL) {
        write_routing_log(entry, entry->address);
        return;
    }
    size_t needed = strlen(entry->kind) + strlen(entry->domain) + strlen(entry->matched) +
                    strlen(entry->group) + strlen(entry->iface) + strlen(entry->profile) + 6;
    if (batch->count == ROUTING_LOG_CAP || needed > sizeof(batch->text) - batch->text_used) {
        flush_routing_logs(batch);
    }
    if (needed > sizeof(batch->text)) {
        /* Preserve unusually long metadata in full instead of truncating it. */
        write_routing_log(entry, entry->address);
        return;
    }
    routing_log_entry_t *saved = &batch->entries[batch->count++];
    *saved = *entry;
    saved->kind = copy_routing_log_text(batch, entry->kind);
    saved->domain = copy_routing_log_text(batch, entry->domain);
    saved->matched = copy_routing_log_text(batch, entry->matched);
    saved->group = copy_routing_log_text(batch, entry->group);
    saved->iface = copy_routing_log_text(batch, entry->iface);
    saved->profile = copy_routing_log_text(batch, entry->profile);
}

/* Match sink: dispatches into the matched group's ipset -- port of dns.go's
 * processARecord/processAAAARecord/processCNameRecord AddIPv4Subnet/
 * AddIPv6Subnet calls. */
static void on_match(const mt_match_action_t *action, void *ud)
{
    struct daemon *d = ud;
    mt_ruleset_t *rs = find_ruleset(d, action->group_id);
    if (rs == NULL) {
        return;
    }

    uint32_t ttl = action->ttl_seconds;
    mt_err_t err = MT_OK;
    unsigned attempts = action->attempts == 0 ? 1u : action->attempts;
    unsigned performed = 0;
    for (unsigned i = 0; i < attempts; i++) {
        performed++;
        if (action->addr_len == 4) {
            mt_ipv4_subnet_t subnet = {.cidr = 0};
            memcpy(subnet.addr, action->addr, 4);
            err = mt_ruleset_add_ipv4(rs, subnet, &ttl);
        } else {
            mt_ipv6_subnet_t subnet = {.cidr = 0};
            memcpy(subnet.addr, action->addr, 16);
            err = mt_ruleset_add_ipv6(rs, subnet, &ttl);
        }
        /* Coalescing does not turn several chances to write into just one
         * on a transient kernel error. Retry only the final desired TTL. */
        if (err == MT_OK) { break; }
    }

    /* A successful set write is not the final routing winner. Avoid formatting
     * or copying its diagnostic metadata unless DEBUG is enabled. */
    if (err == MT_OK && mt_log_level() > MT_LOG_DEBUG) { return; }
    /* Diagnostic metadata is optional; tests and recovery paths may have no
     * configuration. Never dereference a synthetic ruleset for logging. */
    const mt_group_t *group = d->cfg ? mt_ruleset_group(rs) : NULL;
    routing_log_entry_t entry = {
        .group_id = action->group_id, .addr_len = action->addr_len,
        .ttl = ttl, .attempts = performed,
        .kind = action->record_kind, .domain = action->record_domain,
        .matched = action->matched_name, .group = action->group_name,
        .iface = group && group->iface ? group->iface : "",
        .profile = group && group->profile ? group->profile : "",
        .address = "unavailable",
    };
    (void)inet_ntop(action->addr_len == 4 ? AF_INET : AF_INET6,
                    action->addr, entry.address, sizeof(entry.address));
    if (err != MT_OK) {
        const char *iface = mt_log_has_value(entry.iface) ? entry.iface : "";
        const char *profile = mt_log_has_value(entry.profile) ? entry.profile : "";
        MT_ERROR(
            "routing set update failed: kind=%s address=%s domain=%s matched=%s "
            "group=%s%s%s%s%s ttl=%u attempts=%u error=%s",
            entry.kind, entry.address, entry.domain, entry.matched,
            entry.group, *iface ? " configured_interface=" : "", iface,
            *profile ? " profile=" : "", profile, ttl, performed, mt_err_str(err));
        return;
    }
    add_routing_log(d->routing_logs, &entry);
}

static int compare_routing_priority(const void *left, const void *right)
{
    const mt_ruleset_t *const *a = left;
    const mt_ruleset_t *const *b = right;
    const mt_group_t *ga = mt_ruleset_group(*a), *gb = mt_ruleset_group(*b);
    uint16_t pa = mt_group_routing_order(ga), pb = mt_group_routing_order(gb);
    if (pa != pb) { return pa > pb ? -1 : 1; }
    return memcmp(gb->id.b, ga->id.b, sizeof(ga->id.b));
}

typedef struct routing_selection {
    uint8_t addr[16], addr_len;
    mt_ruleset_t *ruleset; /* winning set, or the set whose lookup failed */
    mt_err_t error;
} routing_selection_t;

typedef struct routing_log_context {
    mt_ruleset_t **rulesets;
    size_t count;
    routing_log_batch_t *batch;
    /* CNAMEs and repeated records commonly share destinations. Reuse their
     * lookup within this response only; keep memory bounded for large replies. */
    routing_selection_t recent[32];
    size_t used, next;
} routing_log_context_t;

static const routing_selection_t *routing_selection(routing_log_context_t *ctx,
                                                     const uint8_t *addr, uint8_t addr_len)
{
    for (size_t i = 0; i < ctx->used; i++) {
        if (ctx->recent[i].addr_len == addr_len &&
            memcmp(ctx->recent[i].addr, addr, addr_len) == 0) { return &ctx->recent[i]; }
    }
    routing_selection_t *result = &ctx->recent[ctx->next];
    ctx->next = (ctx->next + 1) % (sizeof(ctx->recent) / sizeof(ctx->recent[0]));
    if (ctx->used < sizeof(ctx->recent) / sizeof(ctx->recent[0])) { ctx->used++; }
    *result = (routing_selection_t){.addr_len = addr_len};
    memcpy(result->addr, addr, addr_len);
    for (size_t i = 0; i < ctx->count; i++) {
        bool contains = false;
        mt_err_t err = mt_ruleset_contains_address(ctx->rulesets[i], addr, addr_len, &contains);
        if (err != MT_OK || contains) {
            result->ruleset = ctx->rulesets[i];
            result->error = err;
            break;
        }
    }
    return result;
}

static void log_routing_address(routing_log_context_t *ctx, const uint8_t *addr,
                                 uint8_t addr_len, const char *domain, const char *kind)
{
    int family = addr_len == 4 ? AF_INET : AF_INET6;
    const routing_selection_t *selected = routing_selection(ctx, addr, addr_len);
    if (selected->ruleset == NULL) { return; }
    char address[INET6_ADDRSTRLEN];
    if (inet_ntop(family, addr, address, sizeof(address)) == NULL) { return; }
    const mt_group_t *group = mt_ruleset_group(selected->ruleset);
    if (selected->error != MT_OK) {
        /* A failed higher-priority lookup does not establish that a
         * lower-priority set wins. Diagnostics must never guess. */
        MT_WARN("routing priority unavailable: kind=%s address=%s domain=%s "
                "group=%s priority=%u error=%s", kind, address, domain,
                group->name ? group->name : "", (unsigned)group->priority,
                mt_err_str(selected->error));
        return;
    }
    const char *iface = mt_ruleset_active_interface(selected->ruleset, family);
    routing_log_entry_t entry = {
        .group_id = group->id, .addr_len = addr_len, .selected = true,
        .from_subscription = group->from_subscription, .priority = group->priority,
        .kind = kind, .domain = domain, .matched = "",
        .group = group->name ? group->name : "", .iface = iface ? iface : "unavailable",
        .profile = group->profile ? group->profile : "",
    };
    memcpy(entry.address, address, strlen(address) + 1);
    add_routing_log(ctx->batch, &entry);
}

/* Report the managed destination-priority decision after every matching set
 * has been populated. A shared address may already belong to a higher-priority
 * set through another DNS name or a static subnet, so use kernel membership,
 * not just the matches in this response. This is not a per-packet trace of
 * policy bypasses, local destinations or unrelated firewall rules. */
static void log_routing_response(struct daemon *d, const mt_dns_msg_t *msg, int64_t now)
{
    if (mt_log_level() > MT_LOG_INFO || d->app == NULL || (msg->flags & 0x000fu) != 0) {
        return;
    }
    bool has_addresses = false;
    for (size_t i = 0; i < msg->n_answers; i++) {
        uint16_t type = msg->answers[i].rtype;
        if (type == MT_DNS_TYPE_A || type == MT_DNS_TYPE_AAAA || type == MT_DNS_TYPE_CNAME) {
            has_addresses = true;
            break;
        }
    }
    if (!has_addresses) { return; }

    size_t users = mt_app_user_group_count(d->app);
    size_t subs = mt_app_subscription_ruleset_count(d->app);
    if (users > SIZE_MAX - subs || users + subs > SIZE_MAX / sizeof(mt_ruleset_t *)) {
        MT_WARN("routing priority unavailable: %s", mt_err_str(MT_ERR_LIMIT));
        return;
    }
    size_t capacity = users + subs;
    if (capacity == 0) { return; }
    mt_ruleset_t *local[32];
    mt_ruleset_t **rulesets = capacity <= sizeof(local) / sizeof(local[0])
        ? local : malloc(capacity * sizeof(*rulesets));
    if (rulesets == NULL) {
        MT_WARN("routing priority unavailable: %s", mt_err_str(MT_ERR_NOMEM));
        return;
    }
    size_t count = 0;
    for (size_t i = 0; i < capacity; i++) {
        mt_ruleset_t *rs = i < users ? mt_app_user_group_at(d->app, i)
                                     : mt_app_subscription_ruleset_at(d->app, i - users);
        const mt_group_t *group = rs ? mt_ruleset_group(rs) : NULL;
        if (group && group->enable && mt_ruleset_runtime_enabled(rs)) {
            rulesets[count++] = rs;
        }
    }
    if (count != 0) {
        if (count > 1) { qsort(rulesets, count, sizeof(*rulesets), compare_routing_priority); }
        routing_log_context_t ctx = {.rulesets = rulesets, .count = count,
                                     .batch = d->routing_logs};
        for (size_t i = 0; i < msg->n_answers; i++) {
            const mt_dns_rr_t *rr = &msg->answers[i];
            uint8_t len = rr->rtype == MT_DNS_TYPE_A ? 4
                          : rr->rtype == MT_DNS_TYPE_AAAA ? 16 : 0;
            if ((len != 0 && rr->rdata_len != len) ||
                (len == 0 && rr->rtype != MT_DNS_TYPE_CNAME)) { continue; }
            char domain[1100];
            if (mt_dns_name_to_string(rr->name, rr->name_len, domain, sizeof(domain)) != MT_OK) {
                continue;
            }
            size_t n = strlen(domain);
            if (n != 0 && domain[n - 1] == '.') { domain[n - 1] = '\0'; }
            if (len != 0) {
                log_routing_address(&ctx, rr->rdata, len, domain,
                                    len == 4 ? "A" : "AAAA");
            } else {
                char target[1100];
                if (mt_dns_name_to_string(rr->rdata, rr->rdata_len, target, sizeof(target)) != MT_OK) {
                    continue;
                }
                mt_cache_addresses_t addresses = mt_cache_view_addresses(d->cache, domain, now);
                for (size_t j = 0; j < addresses.n; j++) {
                    const mt_cache_addr_t *item = &addresses.items[j];
                    if (item->deadline <= now) { continue; }
                    log_routing_address(&ctx, item->addr, item->addr_len, domain, "CNAME");
                }
            }
        }
    }
    if (rulesets != local) { free(rulesets); }
}

static void on_response(const mt_dns_msg_t *msg, const char *client_addr,
                        const char *network, void *ud)
{
    /* DNS-source diagnostics live in the transport; routing diagnostics need
     * all DNS writes applied before checking destination-set precedence. */
    (void)client_addr;
    (void)network;
    struct daemon *d = ud;
    routing_log_batch_t batch;
    batch.count = batch.text_used = 0;
    d->routing_logs = mt_log_level() <= MT_LOG_INFO ? &batch : NULL;
    int64_t now = now_unix();
    mt_dns_pipeline_handle_message(d->pipeline, msg, now);
    if (d->routing_logs != NULL) { flush_routing_logs(d->routing_logs); }
    log_routing_response(d, msg, now);
    if (d->routing_logs != NULL) { flush_routing_logs(d->routing_logs); }
    d->routing_logs = NULL;
}

/* Netlink events are coalesced. Only a real event, receive loss or failed
 * reconciliation schedules work; there is no periodic profile poll. */
static void on_route_reconcile_timer(mt_loop_t *loop, void *ud)
{
    struct daemon *d = ud;
    d->route_reconcile_timer = 0;
    mt_err_t err = MT_OK;
#ifdef MT_ENTWARE_KN
    if (d->kernel_reconcile) { err = mt_app_reconcile_routes(d->app, NULL); }
    else if (d->ndm_all) { err = mt_app_reconcile_profiles(d->app, NULL); }
    else {
        for (size_t i = 0; i < d->n_ndm_names; i++) {
            mt_err_t item = mt_app_reconcile_profiles(d->app, d->ndm_names[i]);
            if (err == MT_OK) { err = item; }
        }
    }
#else
    err = mt_app_reconcile_routes(d->app, NULL);
#endif
    if (err == MT_OK) {
#ifdef MT_ENTWARE_KN
        d->kernel_reconcile = d->ndm_all = false;
        d->n_ndm_names = 0;
#endif
        d->route_retry_ms = 0;
        return;
    }
    unsigned delay = d->route_retry_ms ? d->route_retry_ms : 100u;
    if (delay > 30000u) { delay = 30000u; }
    /* A busy netfilter rebuild is an expected contention event, not a
     * failed route. Keep retrying but promote it to WARN only if it has
     * lasted long enough to warrant attention. Other failures stay WARN. */
    if (err == MT_ERR_AGAIN && delay < 3200u) {
        MT_DEBUG("netlink reconciliation delayed: %s; retry in %u ms",
                 mt_err_str(err), delay);
    } else {
        MT_WARN("netlink reconciliation pending: %s; retry in %u ms",
                mt_err_str(err), delay);
    }
    d->route_retry_ms = delay >= 15000u ? 30000u : delay * 2u;
    if (mt_loop_add_timer(loop, delay, 0, on_route_reconcile_timer, d,
                          &d->route_reconcile_timer) != MT_OK) {
        MT_ERROR("cannot schedule netlink reconciliation; stopping daemon");
        mt_loop_stop(loop);
    }
}

static void arm_route_reconcile(struct daemon *d)
{
    if (d->route_reconcile_timer) { return; }
    if (mt_loop_add_timer(d->loop, 20, 0, on_route_reconcile_timer, d,
                          &d->route_reconcile_timer) != MT_OK) {
        MT_ERROR("cannot schedule netlink reconciliation; stopping daemon");
        mt_loop_stop(d->loop);
    }
}

static void schedule_route_reconcile(struct daemon *d)
{
#ifdef MT_ENTWARE_KN
    d->kernel_reconcile = true;
#endif
    arm_route_reconcile(d);
}

#ifdef MT_ENTWARE_KN
static void on_ndm_state_changed(void *ud, const char *name)
{
    struct daemon *d = ud;
    if (!d->ndm_all) {
        for (size_t i = 0; i < d->n_ndm_names; i++) {
            if (!strcmp(d->ndm_names[i], name)) { return; }
        }
        if (d->n_ndm_names == sizeof(d->ndm_names) / sizeof(*d->ndm_names)) { d->ndm_all = true; }
        else { snprintf(d->ndm_names[d->n_ndm_names++], sizeof(*d->ndm_names), "%s", name); }
    }
    arm_route_reconcile(d);
}
/* Policy gates contain exact local-address exceptions, not xt_addrtype.
 * Refresh them on topology events through the existing coalescing worker.
 * Do NOT trigger this on route changes: MT writes those during a rebuild. */
static void refresh_policy_addresses(struct daemon *d)
{
    if (!d->app || !d->cfg || !d->cfg->app.keenetic_policy.enabled) { return; }
    mt_err_t err = mt_app_force_commit_iptables(d->app);
    if (err != MT_OK) { MT_ERROR("failed to refresh policy local addresses: %s", mt_err_str(err)); }
}
#endif

static void on_link_up(const char *iface_name, bool up, void *ud)
{
    struct daemon *d = ud;
    /* The watcher logs notification attributes at TRACE. up is not a
     * transition; do not misreport repeat notifications as changes. */
    (void)iface_name;
    (void)up;
#ifdef MT_ENTWARE_KN
    refresh_policy_addresses(d);
#endif
    schedule_route_reconcile(d);
}

static void on_addr_change(const char *iface_name, void *ud)
{
    struct daemon *d = ud;
    /* Detail is logged by the watcher before the unchanged reconciliation. */
    (void)iface_name;
#ifdef MT_ENTWARE_KN
    refresh_policy_addresses(d);
#endif
    schedule_route_reconcile(d);
}

static void on_route_change(void *ud)
{
    schedule_route_reconcile(ud);
}

static void on_netlink_resync(void *ud)
{
    struct daemon *d = ud;
    MT_WARN("netlink notification lost or watcher reconnected; resynchronizing routes");
#ifdef MT_ENTWARE_KN
    mt_kn_ifstate_service_resync(d->interface_service);
    refresh_policy_addresses(d);
#endif
    schedule_route_reconcile(d);
}

/* Collects the local addresses of the configured `link` interfaces for the
 * port-53 DNAT remap -- port of start.go's netlink.LinkByName/AddrList loop.
 * A configured interface that doesn't exist is a startup error, matching
 * Go's "failed to find link %s". */
static mt_err_t collect_link_addrs(char *const *link_names, size_t n_link,
                                   mt_remap_addr_t **out, size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    if (n_link == 0) {
        return MT_OK;
    }

    for (size_t i = 0; i < n_link; i++) {
        if (if_nametoindex(link_names[i]) == 0) {
            MT_ERROR("failed to find link %s: %s", link_names[i],
                     strerror(errno));
            return mt_err_from_errno(errno);
        }
    }

    struct ifaddrs *ifap;
    if (getifaddrs(&ifap) != 0) {
        return mt_err_from_errno(errno);
    }

    size_t cap = 0;
    size_t n = 0;
    mt_remap_addr_t *arr = NULL;
    for (struct ifaddrs *p = ifap; p != NULL; p = p->ifa_next) {
        if (p->ifa_addr == NULL) {
            continue;
        }
        bool matched = false;
        for (size_t i = 0; i < n_link; i++) {
            if (strcmp(p->ifa_name, link_names[i]) == 0) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            continue;
        }

        mt_remap_addr_t a = {0};
        if (p->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in sin;
            memcpy(&sin, p->ifa_addr, sizeof(sin));
            a.family = AF_INET;
            a.iplen = 4;
            memcpy(a.ip, &sin.sin_addr, 4);
        } else if (p->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 sin6;
            memcpy(&sin6, p->ifa_addr, sizeof(sin6));
            a.family = AF_INET6;
            a.iplen = 16;
            memcpy(a.ip, &sin6.sin6_addr, 16);
        } else {
            continue;
        }

        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            mt_remap_addr_t *np = realloc(arr, ncap * sizeof(*np));
            if (!np) {
                free(arr);
                freeifaddrs(ifap);
                return MT_ERR_NOMEM;
            }
            arr = np;
            cap = ncap;
        }
        arr[n++] = a;
    }
    freeifaddrs(ifap);
    *out = arr;
    *out_n = n;
    return MT_OK;
}

/* HTTP glue callbacks -- ud is always the daemon's mt_config_t (see main()),
 * matching what auth.h/staticfiles.h expect. */
static bool auth_enabled_fn(void *ud)
{
    const mt_config_t *cfg = ud;
    return cfg->app.http_web.auth.enabled;
}

static const char *auth_state_dir_fn(void *ud)
{
    (void)ud;
    return MT_APP_STATE_DIR;
}

static const char *static_skin_fn(void *ud)
{
    const mt_config_t *cfg = ud;
    return cfg->app.http_web.skin;
}

/* Create a complete WebUI listener without disturbing DNS or any of its
 * routing machinery. The returned server is owned by the caller. */
static mt_err_t daemon_open_web(struct daemon *d, const mt_app_config_t *app,
                                uint16_t fallback_port, mt_httpd_t **out)
{
    mt_httpd_t *http = NULL;
    mt_err_t err = mt_httpd_create(d->loop, &http);
    if (err != MT_OK) { return err; }
    mt_groups_register_routes(http, &d->groups_ctx);
    mt_system_register_routes(http, &d->system_ctx);
#ifdef MT_ENTWARE_KN
    err = mt_kn_policy_register_routes(http, d->policy_service);
    if (err != MT_OK) { mt_httpd_destroy(http); return err; }
#endif
    mt_subs_register_routes(http, &d->subs_ctx);
    mt_hosts_register_routes(http, &d->subs_ctx);
    mt_httpd_route(http, "GET", "/api/v1/auth", mt_auth_status_handler, &d->auth_ctx);
    mt_httpd_route(http, "POST", "/api/v1/auth", mt_auth_login_handler, &d->auth_ctx);
    mt_httpd_set_middleware(http, mt_auth_middleware, &d->auth_ctx);
    mt_httpd_set_not_found(http, mt_static_handler, &d->static_ctx);
    err = mt_httpd_listen_tcp(http, app->http_web.host.address,
                             app->http_web.host.port ? app->http_web.host.port : fallback_port);
    if (err != MT_OK) { mt_httpd_destroy(http); return err; }
    *out = http;
    return MT_OK;
}

/* The controller calls this after the ACK handler unwound.
 * Prebind a newly enabled WebUI before changing the file. Disabling WebUI
 * happens only after persistence, without touching DNS listeners or routing. */
static mt_err_t daemon_apply_live_settings(mt_app_config_t *next, void *userdata)
{
    struct daemon *d = userdata;
    bool toggle_web = d->cfg->app.http_web.enabled != next->http_web.enabled;
    mt_httpd_t *new_web = NULL;
    mt_err_t err = MT_OK;
    if (toggle_web && next->http_web.enabled) {
        err = daemon_open_web(d, next, next->http_web.host.port, &new_web);
        if (err != MT_OK) { return err; }
    }
    mt_config_t persisted = *d->cfg; /* borrowed collections and non-live fields */
    mt_settings_overlay_live(&persisted.app, next);
    /* Legacy port 0 is projected to the actual bound port. Store that same
     * port when toggling so the accepted target revision remains accurate. */
    if (toggle_web && !persisted.app.http_web.host.port) {
        persisted.app.http_web.host.port = next->http_web.host.port;
    }
    err = mt_config_save_file(&persisted, MT_CONFIG_VERSION, d->config_path);
    if (err != MT_OK) { mt_httpd_destroy(new_web); return err; }
    char *previous_log_level = d->cfg->app.log_level;
    mt_settings_overlay_live(&d->cfg->app, next);
    if (toggle_web && !d->cfg->app.http_web.host.port) {
        d->cfg->app.http_web.host.port = next->http_web.host.port;
    }
    next->log_level = NULL; /* transfer this single owned string */
    free(previous_log_level);
    mt_log_set_level(mt_log_level_from_str(d->cfg->app.log_level));
    sync_dns_observer(d);
    if (d->proxy) {
        mt_dnsproxy_set_disable_flags(d->proxy, d->cfg->app.dns_proxy.disable_fake_ptr,
                                      d->cfg->app.dns_proxy.disable_drop_aaaa);
    }
    mt_dns_pipeline_set_additional_ttl(d->pipeline,
        (uint32_t)(d->cfg->app.netfilter.ipset.additional_ttl / MT_DURATION_SEC));
    if (toggle_web) {
        mt_httpd_t *previous_web = d->http_tcp;
        d->http_tcp = new_web;
        d->ports.http = mt_httpd_tcp_port(new_web);
        mt_settings_bound_ports(d->settings, d->ports.http, d->ports.dns);
        mt_httpd_destroy(previous_web);
    }
    mt_httpd_revalidate_streams(d->http_tcp);
    return MT_OK;
}

/* Own all route contexts in the runtime: callbacks remain valid after this
 * initializer returns, including across another settings operation. */
static mt_err_t daemon_start(struct daemon *d, mt_config_t *cfg, const char *config_path,
                              mt_settings_t *settings, mt_cache_t *cache,
                              const mt_dns_upstream_t *prepared_upstream,
                              const struct bound_ports *restore_ports)
{
    memset(d, 0, sizeof(*d));
    atomic_init(&d->runtime_error, MT_OK);
    d->cfg = cfg; d->config_path = config_path; d->settings = settings; d->cache = cache;
    mt_update_resume();
    mt_log_set_level(mt_log_level_from_str(cfg->app.log_level));
    mt_err_t err = MT_OK;
    d->failure_stage = "initialize event loop";
    if (mt_loop_create(&d->loop) != MT_OK) {
        MT_ERROR("failed to create event loop");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    mt_settings_attach_loop(settings, d->loop);

    uint32_t additional_ttl = (uint32_t)(cfg->app.netfilter.ipset.additional_ttl /
                                         MT_DURATION_SEC);
    d->failure_stage = "prepare DNS routing rules";
    d->pipeline = mt_dns_pipeline_create(d->cache, additional_ttl, on_match, d);
    if (d->pipeline == NULL) {
        MT_ERROR("failed to create DNS pipeline");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    mt_ruleset_snapshot_t *snapshot = mt_ruleset_snapshot_build(cfg);
    if (!snapshot) { return MT_ERR_NOMEM; }
    mt_dns_pipeline_set_snapshot(d->pipeline, snapshot);

    int cleanup_timer = 0;
    if (mt_loop_add_timer(d->loop, MT_CACHE_CLEANUP_INTERVAL_MS,
                          MT_CACHE_CLEANUP_INTERVAL_MS,
                          on_cache_cleanup_timer, d,
                          &cleanup_timer) != MT_OK) {
        MT_ERROR("failed to schedule cache cleanup");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    /* ---- netfilter: iptables engines, chain patches, cleanup ---------- */
    d->failure_stage = "prepare routing tables";

    if (!cfg->app.netfilter.disable_ipv4) {
        mt_ipt_executable_t *exe = mt_ipt_executable_real_new(MT_IPT_PROTO_IPV4);
        if (!exe) {
            MT_ERROR("failed to create iptables executable (ipv4)");
            return err != MT_OK ? err : MT_ERR_SYS;
        }
        d->ipt4 = mt_ipt_new(exe);
        if (!d->ipt4) {
            mt_ipt_executable_free(exe);
            MT_ERROR("netfilter helper init fail: out of memory");
            return err != MT_OK ? err : MT_ERR_SYS;
        }
    }
    if (!cfg->app.netfilter.disable_ipv6) {
        mt_ipt_executable_t *exe = mt_ipt_executable_real_new(MT_IPT_PROTO_IPV6);
        if (!exe) {
            MT_ERROR("failed to create iptables executable (ipv6)");
            return err != MT_OK ? err : MT_ERR_SYS;
        }
        d->ipt6 = mt_ipt_new(exe);
        if (!d->ipt6) {
            mt_ipt_executable_free(exe);
            MT_ERROR("netfilter helper init fail: out of memory");
            return err != MT_OK ? err : MT_ERR_SYS;
        }
    }

    err = mt_netfilter_register_base_chains(d->ipt4, d->ipt6);
    if (err != MT_OK) {
        MT_ERROR("failed to register chain patches: %s", mt_err_str(err));
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    err = mt_netfilter_clean_iptables(d->ipt4, d->ipt6,
                                      cfg->app.netfilter.iptables.chain_prefix);
    if (err != MT_OK) {
        MT_ERROR("failed to clear iptables: %s", mt_err_str(err));
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    d->rtnl = mt_rtnl_open();
    if (d->rtnl == NULL) {
        MT_ERROR("failed to open rtnetlink");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    if (mt_nl_watcher_create_with_routes(d->loop, on_link_up, d,
                                          on_addr_change, d, on_route_change, d,
                                          on_netlink_resync, d, &d->watcher) != MT_OK) {
        MT_ERROR("failed to subscribe to link/address/route updates");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    /* ---- DNS proxy ------------------------------------------------------ */
    d->failure_stage = "prepare DNS transport";

    mt_dnsproxy_config_t pcfg = {
        .listen_addr = cfg->app.dns_proxy.host.address,
        .listen_port = cfg->app.dns_proxy.host.port ? cfg->app.dns_proxy.host.port : restore_ports ? restore_ports->dns : 0,
        .upstream_addr = cfg->app.dns_proxy.upstream.address,
        .upstream_port = cfg->app.dns_proxy.upstream.port,
        .timeout_ms = (uint32_t)(cfg->app.dns_proxy.timeout / MT_DURATION_MS),
        .max_concurrent = (uint32_t)cfg->app.dns_proxy.max_concurrent,
        .max_idle_conns = (uint32_t)cfg->app.dns_proxy.max_idle_conns,
        .disable_fake_ptr = cfg->app.dns_proxy.disable_fake_ptr,
        .disable_drop_aaaa = cfg->app.dns_proxy.disable_drop_aaaa,
    };
    if (pcfg.max_concurrent == 0) {
        pcfg.max_concurrent = 100;
    }
    if (pcfg.timeout_ms == 0) {
        pcfg.timeout_ms = 5000;
    }

    d->query_log = mt_dns_query_log_create();
    if (!d->query_log) {
        /* Optional diagnostics must not turn low RAM into a DNS outage. */
        MT_WARN("DNS history unavailable (out of memory); DNS forwarding will continue");
    }
    if (cfg->app.dns_proxy.mode == MT_DNS_MODE_NFQUEUE) {
        mt_dnsqueue_config_t qcfg = {.queue_num = cfg->app.dns_proxy.nfqueue.queue_num};
        err = mt_dnsqueue_create(&qcfg, d->loop, on_response, d, &d->dns_queue);
        if (err != MT_OK) { return err; }
        mt_dnsqueue_set_query_log(d->dns_queue, d->query_log);
        mt_dnsqueue_set_error_callback(d->dns_queue, on_dns_queue_error, d);
        d->failure_stage = "start experimental NFQUEUE DNS observer (Linux >= 3.10, nfnetlink_queue required)";
        err = mt_dnsqueue_start(d->dns_queue);
        if (err != MT_OK) {
            MT_ERROR("failed to start NFQUEUE queue %u: %s; proxy mode remains available",
                     qcfg.queue_num, mt_err_str(err));
            return err;
        }
        MT_INFO("experimental NFQUEUE DNS mode, queue %u: passive UDP/53 replies; proxy PTR/AAAA options are inactive",
                qcfg.queue_num);
    } else {
        if (prepared_upstream) { d->upstream = *prepared_upstream; }
        else { err = mt_dnsproxy_resolve_upstream(pcfg.upstream_addr, pcfg.upstream_port, &d->upstream); }
        if (err == MT_OK) { err = mt_dnsproxy_create_resolved(&pcfg, d->loop, on_response, d, &d->upstream, &d->proxy); }
        if (err != MT_OK) { MT_ERROR("failed to create DNS proxy: %s", mt_err_str(err)); return err; }
        mt_dnsproxy_set_query_log(d->proxy, d->query_log);
        d->failure_stage = "bind DNS listener";
        err = mt_dnsproxy_start(d->proxy);
        if (err != MT_OK) {
            MT_ERROR("failed to start DNS proxy: %s", mt_err_str(err));
            return err;
        }
    }

    sync_dns_observer(d);

    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGHUP);
    if (mt_loop_add_signals(d->loop, &set, on_signal, d) != MT_OK) {
        MT_ERROR("failed to subscribe to signals");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    /* ---- port 53 DNAT remap ---------------------------------------------- */
    d->failure_stage = "configure DNS interception";

    if (cfg->app.dns_proxy.mode == MT_DNS_MODE_NFQUEUE) {
        d->dns_queue_rules = mt_dns_queue_rules_new(cfg->app.netfilter.iptables.chain_prefix,
            cfg->app.dns_proxy.nfqueue.queue_num, d->ipt4, d->ipt6);
        if (!d->dns_queue_rules) { return MT_ERR_INVAL; }
        mt_dns_queue_rules_set_error_callback(d->dns_queue_rules, on_dns_queue_error, d);
    } else if (!cfg->app.dns_proxy.disable_remap53) {
        mt_remap_addr_t *addrs = NULL;
        size_t n_addrs = 0;
        err = collect_link_addrs(cfg->app.link, cfg->app.n_link, &addrs, &n_addrs);
        if (err != MT_OK) {
        return err != MT_OK ? err : MT_ERR_SYS;
        }
        d->port_remap =
            mt_port_remap_new(cfg->app.netfilter.iptables.chain_prefix, 53,
                              mt_dnsproxy_listen_port(d->proxy), addrs, n_addrs, d->ipt4, d->ipt6);
        free(addrs);
        if (d->port_remap == NULL) {
            MT_ERROR("failed to override DNS: out of memory");
            return err != MT_OK ? err : MT_ERR_SYS;
        }
#ifndef MT_ENTWARE_KN
        err = mt_port_remap_enable(d->port_remap);
        if (err != MT_OK) {
            MT_ERROR("failed to override DNS: %s", mt_err_str(err));
            return err != MT_OK ? err : MT_ERR_SYS;
        }
#endif
    }

    /* ---- app layer: per-group netfilter rulesets + HTTP mutation API -------- */
    d->failure_stage = "apply routing definitions";

    mt_app_deps_t app_deps = {
        .cfg = cfg,
        .cache = d->cache,
        .pipeline = d->pipeline,
        .pipeline_prepared = true,
        .ipt4 = d->ipt4,
        .ipt6 = d->ipt6,
        .rtnl = d->rtnl,
        .start_idx = cfg->app.netfilter.start_mark_table_index,
    };
    d->app = mt_app_create(&app_deps);
    if (d->app == NULL) {
        MT_ERROR("failed to create app");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    if (d->proxy) { mt_dnsproxy_set_local_resolver(d->proxy, mt_app_hosts_answer, d->app); }
#ifdef MT_ENTWARE_KN
    d->interface_states = mt_kn_ifstate_new(on_ndm_state_changed, d);
    if (!d->interface_states) {
        MT_ERROR("failed to allocate NDM interface state");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    mt_app_set_interface_states(d->app, d->interface_states);
    /* Attach the unresolved (closed) policy scope before the first DNAT rule.
     * There must be no all-client DNS interception window on a saved boot. */
    mt_app_set_port_remap(d->app, d->port_remap);
    if (d->port_remap && (err = mt_port_remap_enable(d->port_remap)) != MT_OK) {
        MT_ERROR("failed to enable scoped DNS remap: %s", mt_err_str(err));
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    if (mt_kn_policy_service_create(d->loop, d->app, config_path, MT_CONFIG_VERSION, NULL, &d->policy_service) != MT_OK) {
        MT_ERROR("failed to create Keenetic policy service");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
#endif
    for (size_t i = 0; i < mt_app_user_group_count(d->app); i++) {
        mt_ruleset_t *rs = mt_app_user_group_at(d->app, i);
        err = mt_ruleset_enable(rs);
        if (err != MT_OK) {
            MT_ERROR("failed to enable group: %s", mt_err_str(err));
            return err != MT_OK ? err : MT_ERR_SYS;
        }
        err = mt_ruleset_sync(rs, d->cache, now_unix());
        if (err != MT_OK) {
            MT_ERROR("failed to sync group: %s", mt_err_str(err));
            return err != MT_OK ? err : MT_ERR_SYS;
        }
    }
    for (size_t i = 0; i < mt_app_subscription_ruleset_count(d->app); i++) {
        mt_ruleset_t *rs = mt_app_subscription_ruleset_at(d->app, i);
        err = mt_ruleset_enable(rs);
        if (err != MT_OK) {
            MT_ERROR("failed to enable subscription: %s", mt_err_str(err));
            return err != MT_OK ? err : MT_ERR_SYS;
        }
        err = mt_ruleset_sync(rs, d->cache, now_unix());
        if (err != MT_OK) {
            MT_ERROR("failed to sync subscription: %s", mt_err_str(err));
            return err != MT_OK ? err : MT_ERR_SYS;
        }
    }
    /* Only now mark the app "running" -- matches Go's Start() CAS
     * happening before this same enable/sync loop, so a group added later
     * via the HTTP API (mt_app_add_group) gets its own immediate
     * enable+sync, while the initial set was already brought up above. */
    mt_app_set_running(d->app, true);

    /* Signals were blocked above; worker threads inherit that mask. */
    if (mt_sub_fetcher_create(d->loop, &d->fetcher) != MT_OK) {
        MT_ERROR("failed to create subscription fetch workers");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    /* ---- subscription auto-update: 1-minute tick, fires once now too ------- */

    int sub_auto_update_timer = 0;
    if (mt_loop_add_timer(d->loop, 0, MT_SUBSCRIPTION_AUTO_UPDATE_INTERVAL_MS,
                          on_subscription_auto_update_timer, d,
                          &sub_auto_update_timer) != MT_OK) {
        MT_ERROR("failed to schedule subscription auto-update");
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    /* Signals are already blocked. Device discovery is optional, read-only,
     * and off-loop; failure falls back to addresses instead of stopping DNS. */
    if (mt_dns_clients_create(d->loop, NULL, NULL, &d->dns_clients) != MT_OK) {
        MT_WARN("device names unavailable; DNS journal will use IP addresses");
    }

    /* ---- HTTP API: Unix socket (always on) + TCP WebUI (config-gated) ------ */
    d->failure_stage = "bind local administrative API";

    d->groups_ctx = (mt_groups_ctx_t){
        .app = d->app,
        .config_path = config_path,
        .config_version = MT_CONFIG_VERSION,
    };
    d->system_ctx = (mt_system_ctx_t){
        .app = d->app,
        .settings = settings,
        .query_log = d->query_log,
        .dns_clients = d->dns_clients,
        .config_path = config_path,
        .config_version = MT_CONFIG_VERSION,
    };
    d->subs_ctx = (mt_subs_ctx_t){
        .app = d->app,
        .fetcher = d->fetcher,
        .config_path = config_path,
        .config_version = MT_CONFIG_VERSION,
    };
    d->auth_ctx = (mt_auth_ctx_t){
        .enabled = auth_enabled_fn,
        .state_dir = auth_state_dir_fn,
        .ud = cfg,
    };

    if (mt_httpd_create(d->loop, &d->http_unix) != MT_OK) {
        MT_ERROR("failed to create Unix socket server");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    mt_groups_register_routes(d->http_unix, &d->groups_ctx);
    mt_system_register_routes(d->http_unix, &d->system_ctx);
#ifdef MT_ENTWARE_KN
    if (mt_kn_policy_register_routes(d->http_unix, d->policy_service) != MT_OK) {
        MT_ERROR("failed to register Keenetic policy routes");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    if (d->dns_clients && mt_dns_keenetic_register_hook(d->http_unix, d->dns_clients) != MT_OK) {
        MT_WARN("device-name notifications unavailable; periodic refresh remains active");
    }
#endif
    mt_subs_register_routes(d->http_unix, &d->subs_ctx);
    mt_hosts_register_routes(d->http_unix, &d->subs_ctx);
    mt_httpd_route(d->http_unix, "GET", "/api/v1/auth", mt_auth_status_handler, &d->auth_ctx);
    mt_httpd_route(d->http_unix, "POST", "/api/v1/auth", mt_auth_login_handler, &d->auth_ctx);
    err = mt_httpd_listen_unix(d->http_unix, MT_SOCK_PATH);
    if (err != MT_OK) {
        MT_ERROR("failed to listen on Unix socket %s: %s", MT_SOCK_PATH, mt_err_str(err));
        return err != MT_OK ? err : MT_ERR_SYS;
    }
    MT_INFO("Unix socket API listening on %s", MT_SOCK_PATH);
#ifdef MT_ENTWARE_KN
    if (mt_kn_ifstate_service_create(d->loop, d->interface_states, MT_KN_IFSTATE_LOST_PATH,
                                      NULL, &d->interface_service) != MT_OK ||
        mt_kn_ifstate_register_hook(d->http_unix, d->interface_service) != MT_OK) {
        MT_ERROR("failed to start NDM interface notifications");
        return err != MT_OK ? err : MT_ERR_SYS;
    }
#endif

#ifdef MT_ENTWARE_KN
    d->system_ctx.interface_service = d->interface_service;
#endif

    d->static_ctx = (mt_static_ctx_t){
        .skins_dir = MT_APP_SHARE_DIR "/skins",
        .skin_name = static_skin_fn,
        .ud = cfg,
    };
    if (cfg->app.http_web.enabled) {
        d->failure_stage = "bind web interface";
        err = daemon_open_web(d, &cfg->app,
                              restore_ports ? restore_ports->http : 0, &d->http_tcp);
        if (err != MT_OK) {
            MT_ERROR("failed to listen HTTP %s:%u: %s", cfg->app.http_web.host.address,
                     cfg->app.http_web.host.port, mt_err_str(err));
            return err;
        }
        MT_INFO("HTTP WebUI listening on %s:%u", cfg->app.http_web.host.address,
                cfg->app.http_web.host.port);
    } else {
        MT_INFO("HTTP WebUI disabled by configuration");
    }

    /* Started last, once everything a rebuild reaches is up: the port
     * remap, every group's chains, and the API that can change them. On
     * builds without a committer this is a no-op and the netfilter.d hook
     * keeps committing in place. */
    mt_app_set_port_remap(d->app, d->port_remap);
    mt_app_set_dns_queue_rules(d->app, d->dns_queue_rules);
    d->failure_stage = "configure NFQUEUE DNS interception (mangle POSTROUTING must use ACCEPT policy)";
    if (d->dns_queue_rules) {
        err = mt_dns_queue_rules_enable(d->dns_queue_rules);
        if (err != MT_OK) { return err; }
    }
    d->failure_stage = "start routing reconciliation";
    err = mt_app_start_netfilter_committer(d->app);
    if (err != MT_OK) {
        MT_ERROR("failed to start netfilter committer: %s", mt_err_str(err));
        return err != MT_OK ? err : MT_ERR_SYS;
    }

    d->ports = (struct bound_ports){mt_httpd_tcp_port(d->http_tcp), mt_dnsproxy_listen_port(d->proxy)};
    mt_settings_bound_ports(settings, d->ports.http, d->ports.dns);
    mt_settings_set_live_apply(settings, daemon_apply_live_settings, d);
    mt_settings_runtime_started(settings);
    d->failure_stage = NULL;
    MT_INFO("service started");
    return MT_OK;
}

/* If routing cannot start or be restored, keep administration available for
 * diagnosis/retry. It uses the configured authentication policy and
 * exposes no model-mutating handlers backed by a missing app. */
static mt_err_t daemon_start_recovery(struct daemon *d, mt_config_t *cfg,
                                       const char *config_path, mt_settings_t *settings,
                                       mt_cache_t *cache, const mt_dns_upstream_t *upstream,
                                       const struct bound_ports *ports)
{
    memset(d, 0, sizeof(*d));
    atomic_init(&d->runtime_error, MT_OK);
    d->cfg = cfg; d->config_path = config_path; d->settings = settings; d->cache = cache;
    mt_update_resume();
    d->upstream = *upstream;
    d->ports = *ports;
    mt_settings_bound_ports(settings, ports->http, ports->dns);
    mt_err_t err = mt_loop_create(&d->loop);
    if (err != MT_OK) { return err; }
    mt_settings_attach_loop(settings, d->loop);
    d->system_ctx = (mt_system_ctx_t){
        .settings = settings, .config_path = config_path, .config_version = MT_CONFIG_VERSION,
    };
    d->auth_ctx = (mt_auth_ctx_t){.enabled = auth_enabled_fn, .state_dir = auth_state_dir_fn, .ud = cfg};
    d->static_ctx = (mt_static_ctx_t){.skins_dir = MT_APP_SHARE_DIR "/skins", .skin_name = static_skin_fn, .ud = cfg};
    sigset_t signals;
    sigemptyset(&signals); sigaddset(&signals, SIGINT); sigaddset(&signals, SIGTERM); sigaddset(&signals, SIGHUP);
    if ((err = mt_loop_add_signals(d->loop, &signals, on_signal, d)) != MT_OK) { return err; }
    if ((err = mt_httpd_create(d->loop, &d->http_unix)) != MT_OK) { return err; }
    mt_settings_register_routes(d->http_unix, settings);
    mt_update_register_routes(d->http_unix, &d->system_ctx);
    mt_httpd_route(d->http_unix, "GET", "/api/v1/auth", mt_auth_status_handler, &d->auth_ctx);
    mt_httpd_route(d->http_unix, "POST", "/api/v1/auth", mt_auth_login_handler, &d->auth_ctx);
    if ((err = mt_httpd_listen_unix(d->http_unix, MT_SOCK_PATH)) != MT_OK) { return err; }
    if (cfg->app.http_web.enabled) {
        err = mt_httpd_create(d->loop, &d->http_tcp);
        if (err == MT_OK) {
            mt_settings_register_routes(d->http_tcp, settings);
            mt_update_register_routes(d->http_tcp, &d->system_ctx);
            mt_httpd_route(d->http_tcp, "GET", "/api/v1/auth", mt_auth_status_handler, &d->auth_ctx);
            mt_httpd_route(d->http_tcp, "POST", "/api/v1/auth", mt_auth_login_handler, &d->auth_ctx);
            mt_httpd_set_middleware(d->http_tcp, mt_auth_middleware, &d->auth_ctx);
            mt_httpd_set_not_found(d->http_tcp, mt_static_handler, &d->static_ctx);
            err = mt_httpd_listen_tcp(d->http_tcp, cfg->app.http_web.host.address,
                                    cfg->app.http_web.host.port ? cfg->app.http_web.host.port : ports->http);
        }
        if (err != MT_OK) {
            MT_ERROR("failed to start recovery WebUI: %s", mt_err_str(err));
            mt_httpd_destroy(d->http_tcp); d->http_tcp = NULL;
        }
    }
    d->ports.http = mt_httpd_tcp_port(d->http_tcp);
    mt_settings_bound_ports(settings, d->ports.http, d->ports.dns);
    MT_ERROR("routing is unavailable; settings and updates remain available through the administrative API");
    return MT_OK;
}

/* A package may install successfully yet fail to start routing. Reuse the
 * administrative runtime so that its update result remains reachable. */
static mt_err_t daemon_start_initial(struct daemon *d, mt_config_t *cfg,
                                      const char *path, mt_settings_t *settings,
                                      mt_cache_t *cache)
{
    mt_err_t err = daemon_start(d, cfg, path, settings, cache, NULL, NULL);
    if (err == MT_OK) { return MT_OK; }
    char error[256];
    snprintf(error, sizeof(error), "Cannot %s (%s); routing is unavailable",
             d->failure_stage ? d->failure_stage : "start service", mt_err_str(err));
    MT_ERROR("%s", error);
    mt_dns_upstream_t upstream = d->upstream;
    struct bound_ports ports = {mt_httpd_tcp_port(d->http_tcp), mt_dnsproxy_listen_port(d->proxy)};
    mt_err_t cleanup = daemon_teardown(d);
    if (cleanup != MT_OK) { MT_ERROR("failed to clean up startup: %s", mt_err_str(cleanup)); }
    mt_settings_finish(settings, error, false);
    return daemon_start_recovery(d, cfg, path, settings, cache, &upstream, &ports);
}

/* The loop has stopped after an acknowledged and prepared request. Only the
 * app projection moves; the latest groups/subscriptions/profiles stay owned by
 * cfg through success and rollback. No worker from the old graph survives stop. */
static mt_err_t daemon_apply_settings(struct daemon *d, mt_config_t *cfg,
                                      const char *path, mt_settings_t *settings,
                                      mt_cache_t *cache)
{
    mt_app_config_t next = {0};
    mt_dns_upstream_t upstream;
    if (!mt_settings_take(settings, &next, &upstream)) { return MT_ERR_INVAL; }
    mt_app_config_t previous = cfg->app;
    mt_dns_upstream_t previous_upstream = d->upstream;
    struct bound_ports previous_ports = d->ports;
    mt_err_t err = daemon_teardown(d);
    const char *stage = "stop previous routing";
    cfg->app = next;
    if (err == MT_OK) { err = daemon_start(d, cfg, path, settings, cache, &upstream, NULL); stage = d->failure_stage; }
    if (err == MT_OK) { stage = "save configuration file"; err = mt_config_save_file(cfg, MT_CONFIG_VERSION, path); }
    if (err == MT_OK) {
        mt_app_config_clear(&previous);
        mt_settings_finish(settings, NULL, false);
        return MT_OK;
    }
    char error[256];
    snprintf(error, sizeof(error), "Cannot %s (%s); previous settings restored", stage ? stage : "apply settings", mt_err_str(err));
    mt_err_t cleanup = daemon_teardown(d);
    mt_app_config_clear(&cfg->app); cfg->app = previous;
    mt_err_t rollback = daemon_start(d, cfg, path, settings, cache,
        previous_upstream.length ? &previous_upstream : NULL, &previous_ports);
    if (rollback == MT_OK && cleanup == MT_OK) {
        mt_settings_finish(settings, error, false);
        return MT_OK;
    }
    /* A cleanup failure can leave candidate kernel resources behind even
     * when the old listeners bind. Report it, never claim atomic rollback. */
    snprintf(error, sizeof(error), "Cannot apply settings (%s); routing recovery failed (%s)",
             mt_err_str(err), mt_err_str(rollback != MT_OK ? rollback : cleanup));
    mt_settings_finish(settings, error, true);
    if (rollback == MT_OK) { return MT_OK; }
    (void)daemon_teardown(d);
    return daemon_start_recovery(d, cfg, path, settings, cache, &previous_upstream, &previous_ports);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--version")) { printf("%s\n", MT_VERSION); return 0; }
    const char *path = MT_CONFIG_PATH;
    if (argc > 2 && !strcmp(argv[1], "--config")) { path = argv[2]; }
    MT_INFO("starting MagiTrickle daemon (C) version=%s", MT_VERSION);
    mt_sub_fetch_global_init();
    mt_config_t cfg;
    mt_err_t err = mt_config_init_defaults(&cfg);
    if (err != MT_OK) { mt_sub_fetch_global_cleanup(); return 1; }
    err = mt_config_load_file(&cfg, path);
    if (err == MT_ERR_NOENT) { MT_INFO("config file %s not found, using defaults", path); }
    else if (err != MT_OK) {
        MT_ERROR("failed to load config %s: %s", path, mt_err_str(err));
        mt_config_clear(&cfg); mt_sub_fetch_global_cleanup(); return 1;
    }
    mt_cache_t *cache = mt_cache_create(0);
    mt_settings_t *settings = mt_settings_create(&cfg);
    struct daemon d = {0};
    if (!cache || !settings) { err = MT_ERR_NOMEM; }
    else { err = daemon_start_initial(&d, &cfg, path, settings, cache); }
    while (err == MT_OK) {
        err = mt_loop_run(d.loop);
        mt_err_t runtime_error = (mt_err_t)atomic_load(&d.runtime_error);
        if (runtime_error != MT_OK) { err = runtime_error; }
        if (err != MT_OK || d.shutdown_requested || !mt_settings_ready(settings)) { break; }
        err = daemon_apply_settings(&d, &cfg, path, settings, cache);
    }
    if (err != MT_OK) { MT_ERROR("service failed: %s", mt_err_str(err)); }
    (void)daemon_teardown(&d);
    mt_settings_destroy(settings);
    mt_cache_destroy(cache);
    mt_config_clear(&cfg);
    mt_sub_fetch_global_cleanup();
    MT_INFO("service stopped");
    return err == MT_OK ? 0 : 1;
}
