/* Real bounded HTTP workers call back into the same loop which serves their
 * upstream. A delayed response therefore also checks that sync is nonblocking. */
#include "greatest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/hosts_app.h"
#include "magitrickle/hosts_json.h"
#include "magitrickle/httpd.h"
#include "magitrickle/sub_fetch.h"

typedef struct fixture {
    mt_config_t cfg;
    mt_app_t *app;
    mt_loop_t *loop;
    mt_httpd_t *server;
    mt_sub_fetcher_t *fetcher;
    mt_http_deferred_t *waiting;
    char url[128];
    const char *source;
    unsigned delay_ms, requests, ticks, dns_ticks, completed, expected;
    int source_status, delayed_timer;
    mt_err_t error;
    bool changed;
} fixture_t;

static const char successful_source[] =
    "192.0.2.1 EXAMPLE.TEST.\n192.0.2.2 example.test\n2001:db8::1 example.test\n";

static void stop_timeout(mt_loop_t *loop, void *ud)
{
    (void)ud; mt_loop_stop(loop);
}

static void tick(mt_loop_t *loop, void *ud)
{
    (void)loop;
    fixture_t *f = ud;
    f->ticks++;
    mt_dns_question_t question = {
        .name = {3, 'o', 'l', 'd', 4, 't', 'e', 's', 't', 0},
        .name_len = 10, .qtype = MT_DNS_TYPE_A, .qclass = 1,
    };
    mt_dns_msg_t request = {.id = 42, .questions = &question, .n_questions = 1};
    mt_dns_msg_t *answer = NULL;
    if (mt_app_hosts_answer(&request, &answer, f->app) == MT_OK && answer &&
        answer->n_answers == 1 && answer->answers[0].rdata_len == 4 &&
        answer->answers[0].rdata[3] == 9) { f->dns_ticks++; }
    mt_dns_msg_free(answer);
}

static void delayed_reply(mt_loop_t *loop, void *ud)
{
    (void)loop;
    fixture_t *f = ud;
    mt_http_deferred_t *pending = f->waiting;
    f->waiting = NULL; f->delayed_timer = 0;
    /* The HTTP deferred helper serializes Raw verbatim. Hosts subscriptions
     * intentionally parse the response bytes independently of its MIME type. */
    mt_http_deferred_json(pending, f->source_status, cJSON_CreateRaw(f->source));
}

static void source_handler(mt_http_req_t *req, mt_http_res_t *res, void *ud)
{
    fixture_t *f = ud;
    f->requests++;
    if (!f->delay_ms) {
        mt_http_res_write(res, f->source_status, "text/plain",
                          (const uint8_t *)f->source, strlen(f->source));
        return;
    }
    if (f->waiting) { mt_http_res_write_error(res, 503, "one delayed source request expected"); return; }
    f->waiting = mt_http_res_defer(req, res);
    if (!f->waiting || mt_loop_add_timer(f->loop, f->delay_ms, 0, delayed_reply,
                                        f, &f->delayed_timer) != MT_OK) {
        mt_http_res_cancel_defer(res); f->waiting = NULL;
        mt_http_res_write_error(res, 500, "could not defer source response");
    }
}

static bool setup(fixture_t *f, unsigned delay_ms, int status, const char *source)
{
    memset(f, 0, sizeof(*f));
    f->expected = 1; f->source = source; f->source_status = status; f->delay_ms = delay_ms;
    if (mt_config_init_defaults(&f->cfg) != MT_OK) { return false; }
    mt_app_deps_t deps = {.cfg = &f->cfg};
    f->app = mt_app_create(&deps);
    if (!f->app || mt_loop_create(&f->loop) != MT_OK ||
        mt_httpd_create(f->loop, &f->server) != MT_OK ||
        mt_httpd_listen_tcp(f->server, "127.0.0.1", 0) != MT_OK ||
        mt_sub_fetcher_create(f->loop, &f->fetcher) != MT_OK) { return false; }
    snprintf(f->url, sizeof(f->url), "http://127.0.0.1:%u/hosts", mt_httpd_tcp_port(f->server));
    return mt_httpd_route(f->server, "GET", "/hosts", source_handler, f) == MT_OK &&
        mt_loop_add_timer(f->loop, 5, 5, tick, f, NULL) == MT_OK &&
        mt_loop_add_timer(f->loop, 3000, 0, stop_timeout, NULL, NULL) == MT_OK;
}

static void cleanup(fixture_t *f)
{
    mt_sub_fetcher_destroy(f->fetcher);
    if (f->waiting) {
        mt_loop_del_timer(f->loop, f->delayed_timer);
        mt_http_deferred_error(f->waiting, 503, "test stopped");
    }
    mt_httpd_destroy(f->server);
    mt_app_destroy(f->app); mt_config_clear(&f->cfg); mt_loop_destroy(f->loop);
}

static mt_err_t replace(fixture_t *f, size_t count, const char *text, uint32_t last_update)
{
    mt_hosts_config_t incoming = {0};
    if (count) {
        incoming.subscriptions = calloc(count, sizeof(*incoming.subscriptions));
        if (!incoming.subscriptions) { return MT_ERR_NOMEM; }
    }
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < count && err == MT_OK; i++) {
        mt_hosts_subscription_t *sub = calloc(1, sizeof(*sub));
        if (!sub) { err = MT_ERR_NOMEM; break; }
        incoming.subscriptions[incoming.n_subscriptions++] = sub;
        sub->id.b[3] = (uint8_t)(i + 1);
        sub->enable = true; sub->priority = MT_SUBSCRIPTION_DEFAULT_PRIORITY;
        sub->interval = 10; sub->last_update = last_update;
        err = mt_strset(&sub->name, "Async Hosts");
        if (err == MT_OK) { err = mt_strset(&sub->url, f->url); }
        if (err == MT_OK) { err = mt_hosts_parse(text, &sub->rules, &sub->n_rules, NULL); }
    }
    if (err == MT_OK) { err = mt_app_hosts_replace(f->app, &incoming, true); }
    mt_hosts_config_clear(&incoming);
    return err;
}

static void sync_done(void *ud, mt_id_t id, mt_err_t err, bool changed)
{
    (void)id;
    fixture_t *f = ud;
    if (err != MT_OK) { f->error = err; }
    f->changed = f->changed || changed;
    if (++f->completed == f->expected) { mt_loop_stop(f->loop); }
}

TEST duplicate_sync_is_rejected_while_dns_and_loop_keep_running(void)
{
    fixture_t f; ASSERT(setup(&f, 60, 200, successful_source));
    ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
    mt_id_t id = f.cfg.hosts.subscriptions[0]->id;
    ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, sync_done, &f));
    ASSERT_EQ(MT_ERR_STATE, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, sync_done, &f));
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
    ASSERT_EQ(1u, f.completed); ASSERT_EQ(1u, f.requests);
    ASSERT_EQ(MT_OK, f.error); ASSERT(f.changed);
    ASSERT(f.ticks >= 3); ASSERT(f.dns_ticks >= 3);
    const mt_hosts_subscription_t *sub = mt_app_hosts_subscription(f.app, id);
    ASSERT(sub); ASSERT(!sub->sync_pending); ASSERT_EQ(100u, sub->last_update);
    ASSERT_EQ(3u, sub->n_rules); ASSERT_STR_EQ("example.test", sub->rules[0]->rule);
    cleanup(&f); PASS();
}

TEST replace_and_remove_during_download_reject_stale_completion(void)
{
    for (unsigned remove = 0; remove < 2; remove++) {
        fixture_t f; ASSERT(setup(&f, 10, 200, successful_source));
        ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
        mt_id_t id = f.cfg.hosts.subscriptions[0]->id;
        ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, sync_done, &f));
        /* Changing a source URL replaces its cache and invalidates the old
         * download; metadata-only PUTs preserve the existing cache version. */
        if (!remove) { strcat(f.url, "?edited=1"); }
        ASSERT_EQ(MT_OK, replace(&f, remove ? 0 : 1, "192.0.2.8 edited.test\n", 50));
        ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
        ASSERT_EQ(1u, f.completed); ASSERT(!f.changed);
        ASSERT_EQ(remove ? MT_ERR_NOENT : MT_ERR_STATE, f.error);
        const mt_hosts_subscription_t *sub = mt_app_hosts_subscription(f.app, id);
        if (remove) { ASSERT(sub == NULL); ASSERT_EQ(0u, f.cfg.hosts.n_subscriptions); }
        else {
            ASSERT(sub); ASSERT(!sub->sync_pending); ASSERT_EQ(50u, sub->last_update);
            ASSERT_EQ(1u, sub->n_rules); ASSERT_STR_EQ("edited.test", sub->rules[0]->rule);
            ASSERT_STR_EQ("192.0.2.8", sub->rules[0]->address);
        }
        cleanup(&f);
    }
    PASS();
}

TEST malformed_or_unavailable_source_preserves_the_last_good_rules(void)
{
    for (unsigned offline = 0; offline < 2; offline++) {
        const char *source = offline ? "temporarily unavailable" :
            "192.0.2.1 first.test\ninvalid address line\n";
        fixture_t f; ASSERT(setup(&f, offline ? 60 : 0, offline ? 503 : 200, source));
        ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
        mt_id_t id = f.cfg.hosts.subscriptions[0]->id;
        mt_id_t rule_id = f.cfg.hosts.subscriptions[0]->rules[0]->id;
        ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, sync_done, &f));
        ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
        ASSERT_EQ(1u, f.completed); ASSERT(!f.changed);
        ASSERT_EQ(offline ? MT_ERR_UPSTREAM : MT_ERR_INVAL, f.error);
        const mt_hosts_subscription_t *sub = mt_app_hosts_subscription(f.app, id);
        ASSERT(sub); ASSERT(!sub->sync_pending); ASSERT_EQ(50u, sub->last_update);
        ASSERT_EQ(100u, sub->last_check); ASSERT_EQ(1u, sub->n_rules);
        ASSERT_STR_EQ("old.test", sub->rules[0]->rule);
        ASSERT_STR_EQ("192.0.2.9", sub->rules[0]->address);
        ASSERT(mt_id_equal(rule_id, sub->rules[0]->id));
        if (offline) { ASSERT(f.ticks >= 3); ASSERT(f.dns_ticks >= 3); }
        cleanup(&f);
    }
    PASS();
}

TEST due_scheduler_obeys_interval_and_never_duplicates_inflight_work(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source));
    ASSERT_EQ(MT_OK, replace(&f, 2, "192.0.2.9 old.test\n", 50));
    f.expected = 2;
    ASSERT_EQ(MT_OK, mt_app_hosts_sync_due(f.app, f.fetcher, 55, sync_done, &f));
    ASSERT(!f.cfg.hosts.subscriptions[0]->sync_pending);
    ASSERT(!f.cfg.hosts.subscriptions[1]->sync_pending);
    ASSERT_EQ(MT_OK, mt_app_hosts_sync_due(f.app, f.fetcher, 100, sync_done, &f));
    ASSERT(f.cfg.hosts.subscriptions[0]->sync_pending);
    ASSERT(f.cfg.hosts.subscriptions[1]->sync_pending);
    ASSERT_EQ(MT_OK, mt_app_hosts_sync_due(f.app, f.fetcher, 100, sync_done, &f));
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
    ASSERT_EQ(2u, f.completed); ASSERT_EQ(2u, f.requests); ASSERT_EQ(MT_OK, f.error);
    for (size_t i = 0; i < 2; i++) {
        ASSERT(!f.cfg.hosts.subscriptions[i]->sync_pending);
        ASSERT_EQ(100u, f.cfg.hosts.subscriptions[i]->last_update);
        ASSERT_EQ(3u, f.cfg.hosts.subscriptions[i]->n_rules);
    }
    ASSERT_EQ(MT_OK, mt_app_hosts_sync_due(f.app, f.fetcher, 105, sync_done, &f));
    ASSERT(!f.cfg.hosts.subscriptions[0]->sync_pending);
    ASSERT(!f.cfg.hosts.subscriptions[1]->sync_pending);
    cleanup(&f); PASS();
}

typedef struct same_second_sync {
    fixture_t *fixture;
    mt_hosts_config_t stale;
    unsigned completed;
} same_second_sync_t;

static void same_second_done(void *ud, mt_id_t id, mt_err_t err, bool changed)
{
    same_second_sync_t *sequence = ud;
    fixture_t *f = sequence->fixture;
    sequence->completed++;
    f->changed = changed;
    if (err == MT_OK && sequence->completed == 1) {
        err = mt_hosts_config_clone(&sequence->stale, &f->cfg.hosts);
        if (err == MT_OK) {
            f->source = "192.0.2.3 example.test\n192.0.2.2 example.test\n2001:db8::1 example.test\n";
            err = mt_app_hosts_sync(f->app, f->fetcher, id, 100, NULL, same_second_done, sequence);
            if (err == MT_OK) { return; }
        }
    }
    f->error = err;
    mt_loop_stop(f->loop);
}

TEST same_second_refresh_rejects_stale_cache_but_allows_order_and_enable_edits(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source));
    ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
    mt_id_t id = f.cfg.hosts.subscriptions[0]->id;
    same_second_sync_t sequence = {.fixture = &f};
    ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, same_second_done, &sequence));
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop)); ASSERT_EQ(MT_OK, f.error); ASSERT(f.changed);
    ASSERT_EQ(2u, sequence.completed);
    ASSERT_EQ(100u, f.cfg.hosts.subscriptions[0]->last_update);
    ASSERT_EQ(MT_ERR_AGAIN, mt_app_hosts_replace(f.app, &sequence.stale, true));
    mt_hosts_config_clear(&sequence.stale);
    ASSERT_STR_EQ("192.0.2.3", f.cfg.hosts.subscriptions[0]->rules[0]->address);
    mt_hosts_config_t changed_id = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_clone(&changed_id, &f.cfg.hosts));
    changed_id.subscriptions[0]->rules[0]->id.b[0] ^= 0x80u;
    ASSERT_EQ(MT_ERR_AGAIN, mt_app_hosts_replace(f.app, &changed_id, true));
    mt_hosts_config_clear(&changed_id);
    mt_hosts_config_t edited = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_clone(&edited, &f.cfg.hosts));
    mt_hosts_subscription_t *sub = edited.subscriptions[0];
    mt_hosts_record_t *first = sub->rules[0]; sub->rules[0] = sub->rules[2]; sub->rules[2] = first;
    sub->rules[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_app_hosts_replace(f.app, &edited, true));
    ASSERT(!f.cfg.hosts.subscriptions[0]->rules[0]->enable);
    mt_hosts_config_clear(&edited); cleanup(&f); PASS();
}

static void transport_done(void *ud, mt_err_t err, const char *body, size_t length)
{
    (void)body; (void)length;
    sync_done(ud, (mt_id_t){0}, err, false);
}

TEST queued_sync_owns_download_override_and_keeps_the_saved_interface(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source)); f.expected = 3;
    ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
    mt_hosts_subscription_t *sub = f.cfg.hosts.subscriptions[0]; mt_id_t id = sub->id;
    ASSERT_EQ(MT_OK, mt_strset(&sub->fetch_iface, "mt-missing0"));
    /* The first two workers wait for this loop's HTTP server. The Hosts job
     * remains queued until after caller-owned interface memory is released. */
    for (unsigned i = 0; i < 2; i++) {
        ASSERT_EQ(MT_OK, mt_sub_fetcher_submit(f.fetcher, f.url, NULL, transport_done, &f));
    }
    char *iface = strdup("lo"); ASSERT(iface);
    ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, iface, sync_done, &f));
    memset(iface, 'x', 2); free(iface);
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
    ASSERT_EQ(3u, f.completed); ASSERT_EQ(3u, f.requests); ASSERT_EQ(MT_OK, f.error); ASSERT(f.changed);
    sub = f.cfg.hosts.subscriptions[0];
    ASSERT_EQ(3u, sub->n_rules); ASSERT_EQ(100u, sub->last_update); ASSERT(!sub->sync_pending);
    ASSERT_STR_EQ("mt-missing0", sub->fetch_iface);
    cleanup(&f); PASS();
}

TEST scheduled_refresh_uses_each_saved_download_interface(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source)); f.expected = 2;
    ASSERT_EQ(MT_OK, replace(&f, 2, "192.0.2.9 old.test\n", 50));
    ASSERT_EQ(MT_OK, mt_strset(&f.cfg.hosts.subscriptions[0]->fetch_iface, "lo"));
    ASSERT_EQ(MT_OK, mt_strset(&f.cfg.hosts.subscriptions[1]->fetch_iface, "mt-missing0"));
    mt_id_t old_id = f.cfg.hosts.subscriptions[1]->rules[0]->id;
    ASSERT_EQ(MT_OK, mt_app_hosts_sync_due(f.app, f.fetcher, 100, sync_done, &f));
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
    ASSERT_EQ(2u, f.completed); ASSERT_EQ(1u, f.requests); ASSERT_EQ(MT_ERR_UPSTREAM, f.error);
    const mt_hosts_subscription_t *good = f.cfg.hosts.subscriptions[0], *missing = f.cfg.hosts.subscriptions[1];
    ASSERT_EQ(3u, good->n_rules); ASSERT_EQ(100u, good->last_update); ASSERT_STR_EQ("lo", good->fetch_iface);
    ASSERT_EQ(1u, missing->n_rules); ASSERT_EQ(50u, missing->last_update);
    ASSERT_STR_EQ("old.test", missing->rules[0]->rule); ASSERT_STR_EQ("192.0.2.9", missing->rules[0]->address);
    ASSERT(mt_id_equal(old_id, missing->rules[0]->id)); ASSERT_STR_EQ("mt-missing0", missing->fetch_iface);
    ASSERT_EQ(100u, good->last_check); ASSERT_EQ(100u, missing->last_check);
    ASSERT(!good->sync_pending); ASSERT(!missing->sync_pending);
    cleanup(&f); PASS();
}

TEST editing_download_interface_rejects_the_old_inflight_result(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source));
    ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
    mt_hosts_subscription_t *sub = f.cfg.hosts.subscriptions[0]; mt_id_t id = sub->id;
    ASSERT_EQ(MT_OK, mt_strset(&sub->fetch_iface, "lo"));
    ASSERT_EQ(MT_OK, mt_app_hosts_sync(f.app, f.fetcher, id, 100, NULL, sync_done, &f));
    mt_hosts_config_t incoming = {0};
    ASSERT_EQ(MT_OK, mt_hosts_config_clone(&incoming, &f.cfg.hosts));
    ASSERT_EQ(MT_OK, mt_strset(&incoming.subscriptions[0]->fetch_iface, "mt-missing0"));
    ASSERT_EQ(MT_OK, mt_app_hosts_replace(f.app, &incoming, true)); mt_hosts_config_clear(&incoming);
    ASSERT_EQ(MT_OK, mt_loop_run(f.loop));
    ASSERT_EQ(1u, f.completed); ASSERT_EQ(1u, f.requests); ASSERT_EQ(MT_ERR_STATE, f.error); ASSERT(!f.changed);
    sub = f.cfg.hosts.subscriptions[0];
    ASSERT_EQ(50u, sub->last_update); ASSERT_EQ(1u, sub->n_rules); ASSERT(!sub->sync_pending);
    ASSERT_STR_EQ("old.test", sub->rules[0]->rule); ASSERT_STR_EQ("mt-missing0", sub->fetch_iface);
    cleanup(&f); PASS();
}

TEST invalid_download_override_never_queues_or_changes_cached_rules(void)
{
    fixture_t f; ASSERT(setup(&f, 0, 200, successful_source));
    ASSERT_EQ(MT_OK, replace(&f, 1, "192.0.2.9 old.test\n", 50));
    mt_hosts_subscription_t *sub = f.cfg.hosts.subscriptions[0];
    ASSERT_EQ(MT_OK, mt_strset(&sub->fetch_iface, "lo"));
    ASSERT_EQ(MT_ERR_INVAL, mt_app_hosts_sync(f.app, f.fetcher, sub->id, 100, "blackhole", sync_done, &f));
    ASSERT_EQ(0u, f.completed); ASSERT_EQ(0u, f.requests); ASSERT(!sub->sync_pending);
    ASSERT_EQ(0u, sub->last_check); ASSERT_EQ(50u, sub->last_update);
    ASSERT_EQ(1u, sub->n_rules); ASSERT_STR_EQ("old.test", sub->rules[0]->rule); ASSERT_STR_EQ("lo", sub->fetch_iface);
    cleanup(&f); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    mt_sub_fetch_global_init();
    RUN_TEST(duplicate_sync_is_rejected_while_dns_and_loop_keep_running);
    RUN_TEST(replace_and_remove_during_download_reject_stale_completion);
    RUN_TEST(malformed_or_unavailable_source_preserves_the_last_good_rules);
    RUN_TEST(due_scheduler_obeys_interval_and_never_duplicates_inflight_work);
    RUN_TEST(same_second_refresh_rejects_stale_cache_but_allows_order_and_enable_edits);
    RUN_TEST(queued_sync_owns_download_override_and_keeps_the_saved_interface);
    RUN_TEST(scheduled_refresh_uses_each_saved_download_interface);
    RUN_TEST(editing_download_interface_rejects_the_old_inflight_result);
    RUN_TEST(invalid_download_override_never_queues_or_changes_cached_rules);
    mt_sub_fetch_global_cleanup();
    GREATEST_MAIN_END();
}
