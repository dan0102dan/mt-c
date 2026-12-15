#ifndef MAGITRICKLE_RULES_JSON_H
#define MAGITRICKLE_RULES_JSON_H

#include "magitrickle/json.h"
#include "magitrickle/models.h"

/* HTTP response builders return a complete tree or NULL. Rule text borrows
 * the loop-thread models until synchronous serialization and cJSON_Delete.
 * A deferred response is built only in its completion callback. */
cJSON *mt_rule_json(const mt_rule_t *r);
cJSON *mt_group_rules_json(const mt_group_t *g);
cJSON *mt_group_json(const mt_group_t *g, bool with_rules);
cJSON *mt_subscription_json(const mt_subscription_t *s);
cJSON *mt_subscription_sync_json(const mt_subscription_t *s);
cJSON *mt_sub_preview_json(mt_sub_rule_t *const *rules, size_t n, bool summary);

#endif
