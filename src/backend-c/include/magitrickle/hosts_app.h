#ifndef MAGITRICKLE_HOSTS_APP_H
#define MAGITRICKLE_HOSTS_APP_H
#include "magitrickle/app.h"

const mt_hosts_config_t *mt_app_hosts_config(const mt_app_t *app);
const mt_hosts_subscription_t *mt_app_hosts_subscription(const mt_app_t *app, mt_id_t id);
/* Takes only the selected collection on success; caller clears incoming on all outcomes. */
mt_err_t mt_app_hosts_replace(mt_app_t *app, mt_hosts_config_t *incoming, bool subscriptions);
mt_err_t mt_app_hosts_answer(const mt_dns_msg_t *request, mt_dns_msg_t **reply, void *app);
/* NULL uses the saved download device; "" uses system routing for this request.
 * The worker captures the selected interface and never persists an override. */
mt_err_t mt_app_hosts_sync(mt_app_t *app, mt_sub_fetcher_t *fetcher, mt_id_t id,
                          int64_t now, const char *fetch_iface_override,
                          mt_app_sync_done_fn done, void *ud);
mt_err_t mt_app_hosts_sync_due(mt_app_t *app, mt_sub_fetcher_t *fetcher,
                              int64_t now, mt_app_sync_done_fn done, void *ud);
#endif
