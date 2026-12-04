/* Passive DNS response observation. The queue listener must be ready before
 * enable; remove these rules before draining/closing the listener. */
#ifndef MAGITRICKLE_DNS_QUEUE_RULES_H
#define MAGITRICKLE_DNS_QUEUE_RULES_H

#include <stdint.h>
#include "magitrickle/iptables.h"

typedef struct mt_dns_queue_rules mt_dns_queue_rules_t;
mt_dns_queue_rules_t *mt_dns_queue_rules_new(const char *chain_prefix, uint16_t queue_num,
                                             mt_ipt_t *ipt4, mt_ipt_t *ipt6);
void mt_dns_queue_rules_free(mt_dns_queue_rules_t *rules);
/* Optional fatal-policy notification on the committing thread. The receiver
 * must schedule teardown, not mutate the engine inside this callback. The
 * daemon stops/joins workers, removes queue rules, then drains the listener. */
typedef void (*mt_dns_queue_rules_error_cb)(mt_err_t error, void *ud);
void mt_dns_queue_rules_set_error_callback(mt_dns_queue_rules_t *rules,
    mt_dns_queue_rules_error_cb cb, void *ud);
mt_err_t mt_dns_queue_rules_enable(mt_dns_queue_rules_t *rules);
mt_err_t mt_dns_queue_rules_disable(mt_dns_queue_rules_t *rules);
/* Re-stage for the existing per-family reconciliation transaction. */
mt_err_t mt_dns_queue_rules_prepare_iptables(mt_dns_queue_rules_t *rules);

#endif
