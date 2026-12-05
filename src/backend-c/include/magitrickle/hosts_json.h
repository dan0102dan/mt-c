#ifndef MAGITRICKLE_HOSTS_JSON_H
#define MAGITRICKLE_HOSTS_JSON_H
#include <cjson/cJSON.h>
#include "magitrickle/hosts.h"

/* Detached, normalized candidates; no partial output on error. */
mt_err_t mt_hosts_config_parse_json(const cJSON *json, mt_hosts_config_t *out,
                                   bool persisted, char *message, size_t size);
cJSON *mt_hosts_config_json(const mt_hosts_config_t *config, bool persisted);
cJSON *mt_hosts_groups_json(const mt_hosts_config_t *config);
cJSON *mt_hosts_subscriptions_json(const mt_hosts_config_t *config, bool persisted);
cJSON *mt_hosts_subscription_json(const mt_hosts_subscription_t *sub, bool persisted);
cJSON *mt_hosts_records_json(mt_hosts_record_t *const *records, size_t count);
/* Preserve source exceptions on replacement and apply pair-based exceptions. */
mt_err_t mt_hosts_sub_merge_overrides(mt_hosts_subscription_t *next,
                                     const mt_hosts_subscription_t *previous);
mt_err_t mt_hosts_sub_refresh(mt_hosts_subscription_t *next,
                             mt_hosts_record_t **rules, size_t count);
/* Reserve the whole subscription editor's root/row ID namespace on refresh. */
mt_err_t mt_hosts_sub_refresh_reserved(mt_hosts_subscription_t *next,
                                      mt_hosts_record_t **rules, size_t count,
                                      const mt_hosts_config_t *existing);
mt_err_t mt_hosts_config_check_limits(const mt_hosts_config_t *config);
#endif
