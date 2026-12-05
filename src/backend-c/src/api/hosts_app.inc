/* Hosts mutation is loop-owned, like DNS dispatch. Build detached candidates
 * and their immutable index before publishing; no kernel rebuild is needed. */
const mt_hosts_config_t *mt_app_hosts_config(const mt_app_t *app) { return &app->cfg->hosts; }

const mt_hosts_subscription_t *mt_app_hosts_subscription(const mt_app_t *app, mt_id_t id) {
    for (size_t i = 0; i < app->cfg->hosts.n_subscriptions; i++) {
        if (mt_id_equal(app->cfg->hosts.subscriptions[i]->id, id)) { return app->cfg->hosts.subscriptions[i]; }
    }
    return NULL;
}

mt_err_t mt_app_hosts_answer(const mt_dns_msg_t *request, mt_dns_msg_t **reply, void *userdata) {
    mt_app_t *app = userdata;
    return mt_hosts_answer(app->hosts_snapshot, request, reply);
}

static mt_err_t hosts_cache_is_current(const mt_hosts_subscription_t *previous,
                                       const mt_hosts_subscription_t *incoming) {
    if (previous->last_update != incoming->last_update || previous->n_rules != incoming->n_rules) {
        return MT_ERR_AGAIN;
    }
    /* Timestamps have one-second precision. Compare the source-owned cache
     * too, while allowing editor ordering and enable-only changes. */
    mt_lookup_t ids = {0}; mt_err_t err = MT_OK;
    for (size_t i = 0; err == MT_OK && i < previous->n_rules; i++) {
        const mt_hosts_record_t *row = previous->rules[i];
        err = mt_lookup_put(&ids, row->id.b, sizeof(row->id.b), i, NULL);
    }
    for (size_t i = 0; err == MT_OK && i < incoming->n_rules; i++) {
        const mt_hosts_record_t *row = incoming->rules[i]; size_t index;
        if (!mt_lookup_get(&ids, row->id.b, sizeof(row->id.b), &index) ||
            strcmp(row->rule, previous->rules[index]->rule) ||
            strcmp(row->address, previous->rules[index]->address)) { err = MT_ERR_AGAIN; }
    }
    mt_lookup_clear(&ids); return err;
}

mt_err_t mt_app_hosts_replace(mt_app_t *app, mt_hosts_config_t *incoming, bool subscriptions) {
    mt_hosts_config_t candidate = app->cfg->hosts;
    if (subscriptions) {
        candidate.subscriptions = incoming->subscriptions; candidate.n_subscriptions = incoming->n_subscriptions;
        for (size_t i = 0; i < candidate.n_subscriptions; i++) {
            mt_hosts_subscription_t *sub = candidate.subscriptions[i];
            const mt_hosts_subscription_t *previous = mt_app_hosts_subscription(app, sub->id);
            if (previous && !strcmp(previous->url, sub->url)) {
                mt_err_t current = hosts_cache_is_current(previous, sub);
                if (current != MT_OK) { return current; }
            }
            mt_err_t err = mt_hosts_sub_merge_overrides(sub,
                previous && !strcmp(previous->url, sub->url) ? previous : NULL);
            if (err != MT_OK) { return err; }
            sub->revision = app->next_hosts_revision + i + 1;
            sub->last_check = previous && !strcmp(previous->url, sub->url) ? previous->last_check : 0;
            sub->sync_pending = false;
        }
    } else { candidate.groups = incoming->groups; candidate.n_groups = incoming->n_groups; }
    if (app->cfg->app.dns_proxy.mode == MT_DNS_MODE_NFQUEUE && mt_hosts_config_active(&candidate)) { return MT_ERR_STATE; }
    mt_hosts_snapshot_t *snapshot = NULL;
    mt_err_t err = mt_hosts_config_check_limits(&candidate);
    if (err == MT_OK) { err = mt_hosts_snapshot_build(&candidate, &snapshot); }
    if (err != MT_OK) { return err; }
    mt_hosts_config_t retired = {0};
    if (subscriptions) {
        retired.subscriptions = app->cfg->hosts.subscriptions; retired.n_subscriptions = app->cfg->hosts.n_subscriptions;
        incoming->subscriptions = NULL; incoming->n_subscriptions = 0;
        app->next_hosts_revision += candidate.n_subscriptions;
    } else {
        retired.groups = app->cfg->hosts.groups; retired.n_groups = app->cfg->hosts.n_groups;
        incoming->groups = NULL; incoming->n_groups = 0;
    }
    candidate.present = true; app->cfg->hosts = candidate;
    mt_hosts_snapshot_free(app->hosts_snapshot); app->hosts_snapshot = snapshot;
    mt_hosts_config_clear(&retired);
    return MT_OK;
}

typedef struct hosts_sync_job {
    mt_app_t *app;
    mt_id_t id;
    uint64_t revision;
    int64_t now;
    mt_app_sync_done_fn done;
    void *ud;
} hosts_sync_job_t;

static void hosts_sync_finished(void *userdata, mt_err_t err, mt_hosts_record_t **rules, size_t count) {
    hosts_sync_job_t *job = userdata;
    mt_hosts_subscription_t *current = (mt_hosts_subscription_t *)mt_app_hosts_subscription(job->app, job->id);
    bool changed = false;
    if (!current) { err = MT_ERR_NOENT; }
    else if (current->revision != job->revision) { err = MT_ERR_STATE; }
    else {
        current->sync_pending = false;
        if (err == MT_OK) {
            mt_hosts_config_t next = {0};
            /* Clone just this source; other subscriptions remain borrowed and
             * edits during the download are protected by its revision. */
            mt_hosts_config_t one = {.subscriptions = &current, .n_subscriptions = 1};
            err = mt_hosts_config_clone(&next, &one);
            mt_hosts_subscription_t *replacement = err == MT_OK ? next.subscriptions[0] : NULL;
            if (err == MT_OK) {
                err = mt_hosts_sub_refresh_reserved(replacement, rules, count, &job->app->cfg->hosts);
                if (err == MT_OK) { rules = NULL; count = 0; }
            }
            mt_hosts_snapshot_t *snapshot = NULL;
            mt_hosts_subscription_t **items = NULL;
            mt_hosts_config_t candidate = job->app->cfg->hosts;
            if (err == MT_OK) {
                items = malloc(candidate.n_subscriptions * sizeof(*items));
                if (!items) { err = MT_ERR_NOMEM; }
            }
            size_t position = 0;
            if (err == MT_OK) {
                memcpy(items, candidate.subscriptions, candidate.n_subscriptions * sizeof(*items));
                while (position < candidate.n_subscriptions && items[position] != current) { position++; }
                if (position == candidate.n_subscriptions) { err = MT_ERR_STATE; }
                else {
                    replacement->last_check = replacement->last_update = (uint32_t)job->now;
                    replacement->sync_pending = false;
                    items[position] = replacement; candidate.subscriptions = items;
                    err = mt_hosts_config_check_limits(&candidate);
                    if (err == MT_OK) { err = mt_hosts_snapshot_build(&candidate, &snapshot); }
                }
            }
            if (err == MT_OK) {
                job->app->cfg->hosts.subscriptions[position] = replacement;
                next.subscriptions[0] = NULL; next.n_subscriptions = 0;
                mt_hosts_subscription_free(current);
                mt_hosts_snapshot_free(job->app->hosts_snapshot); job->app->hosts_snapshot = snapshot; snapshot = NULL;
                changed = true;
            }
            free(items); mt_hosts_snapshot_free(snapshot); mt_hosts_config_clear(&next);
        }
    }
    mt_hosts_records_free(rules, count);
    job->done(job->ud, job->id, err, changed); free(job);
}

mt_err_t mt_app_hosts_sync(mt_app_t *app, mt_sub_fetcher_t *fetcher, mt_id_t id,
                          int64_t now, const char *fetch_iface_override,
                          mt_app_sync_done_fn done, void *ud) {
    if (!done || !fetcher || now < 0 || (uint64_t)now > UINT32_MAX) { return MT_ERR_INVAL; }
    mt_hosts_subscription_t *sub = (mt_hosts_subscription_t *)mt_app_hosts_subscription(app, id);
    if (!sub) { return MT_ERR_NOENT; }
    if (sub->sync_pending) { return MT_ERR_STATE; }
    hosts_sync_job_t *job = calloc(1, sizeof(*job));
    if (!job) { return MT_ERR_NOMEM; }
    *job = (hosts_sync_job_t){.app = app, .id = id, .revision = sub->revision, .now = now, .done = done, .ud = ud};
    const char *iface = fetch_iface_override ? fetch_iface_override : sub->fetch_iface;
    mt_err_t err = mt_sub_fetcher_submit_hosts(fetcher, sub->url, iface, hosts_sync_finished, job);
    if (err != MT_OK) { free(job); return err; }
    sub->sync_pending = true; sub->last_check = (uint32_t)now;
    return MT_OK;
}

mt_err_t mt_app_hosts_sync_due(mt_app_t *app, mt_sub_fetcher_t *fetcher,
                              int64_t now, mt_app_sync_done_fn done, void *ud) {
    size_t count = app->cfg->hosts.n_subscriptions;
    if (!count) { return MT_OK; }
    size_t start = app->next_hosts_due_index % count;
    mt_err_t result = MT_OK;
    for (size_t i = 0; i < count; i++) {
        size_t index = (start + i) % count;
        mt_hosts_subscription_t *sub = app->cfg->hosts.subscriptions[index];
        if (!sub->enable || !sub->interval || sub->sync_pending) { continue; }
        uint32_t checked = sub->last_check > sub->last_update ? sub->last_check : sub->last_update;
        if (checked && (now < checked || (uint64_t)(now - checked) < sub->interval)) { continue; }
        mt_err_t err = mt_app_hosts_sync(app, fetcher, sub->id, now, NULL, done, ud);
        if (err != MT_OK) {
            if (result == MT_OK) { result = err; }
            if (err == MT_ERR_LIMIT) { app->next_hosts_due_index = index; return err; }
        }
    }
    app->next_hosts_due_index = 0; return result;
}
