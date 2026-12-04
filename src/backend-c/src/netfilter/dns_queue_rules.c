#include "magitrickle/dns_queue_rules.h"
#include "magitrickle/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mt_dns_queue_rules {
    char chain[29];
    uint16_t queue_num;
    mt_ipt_t *ipt4, *ipt6;
    bool enabled;
    mt_dns_queue_rules_error_cb error_cb;
    void *error_ud;
};

static void unsafe_policy(const char *table, const char *chain, void *ud) {
    mt_dns_queue_rules_t *r = ud;
    if (!r->enabled) { return; }
    MT_ERROR("NFQUEUE requires ACCEPT policy in %s/%s; observer teardown required", table, chain);
    if (r->error_cb) { r->error_cb(MT_ERR_STATE, r->error_ud); }
}

mt_dns_queue_rules_t *mt_dns_queue_rules_new(const char *prefix, uint16_t queue_num,
                                             mt_ipt_t *ipt4, mt_ipt_t *ipt6) {
    if (!prefix || !*prefix || strlen(prefix) > 24) { return NULL; }
    mt_dns_queue_rules_t *r = calloc(1, sizeof(*r));
    if (!r) { return NULL; }
    snprintf(r->chain, sizeof(r->chain), "%sDNSQ", prefix);
    r->queue_num = queue_num;
    r->ipt4 = ipt4;
    r->ipt6 = ipt6;
    mt_ipt_set_policy_violation_callback(ipt4, unsafe_policy, r);
    mt_ipt_set_policy_violation_callback(ipt6, unsafe_policy, r);
    return r;
}

void mt_dns_queue_rules_free(mt_dns_queue_rules_t *r) {
    if (!r) { return; }
    mt_ipt_set_policy_violation_callback(r->ipt4, NULL, NULL);
    mt_ipt_set_policy_violation_callback(r->ipt6, NULL, NULL);
    free(r);
}

void mt_dns_queue_rules_set_error_callback(mt_dns_queue_rules_t *r,
    mt_dns_queue_rules_error_cb cb, void *ud) {
    if (r) { r->error_cb = cb; r->error_ud = ud; }
}

static mt_err_t prepare(mt_dns_queue_rules_t *r, mt_ipt_t *ipt) {
    if (!ipt) { return MT_OK; }
    mt_err_t err = mt_ipt_register_chain_patch(ipt, "mangle", "POSTROUTING");
    if (err == MT_OK) { err = mt_ipt_register_chain_override(ipt, "mangle", r->chain); }
    if (err != MT_OK) { return err; }
    char number[6];
    snprintf(number, sizeof(number), "%u", r->queue_num);
    /* Local resolver chains must not be observed twice. Every other egress
     * includes LAN, guest networks and VPN clients; configured link[] remains
     * the proxy's interception scope, not an NFQUEUE restriction. */
    const char *loopback[] = {"-o", "lo", "-j", "RETURN"};
    err = mt_ipt_append(ipt, "mangle", r->chain, loopback, 4);
    const char *queue[] = {"-p", "udp", "--sport", "53", "-j", "NFQUEUE",
                          "--queue-num", number, "--queue-bypass"};
    if (err == MT_OK) { err = mt_ipt_append(ipt, "mangle", r->chain, queue, 9); }
    const char *jump[] = {"-j", r->chain};
    /* NF_ACCEPT continues at the next hook, not the next iptables rule. The
     * engine keeps this exact jump last and checks the same saved snapshot's
     * ACCEPT policy before emitting any restore transaction. */
    if (err == MT_OK) { err = mt_ipt_append_terminal(ipt, "mangle", "POSTROUTING", jump, 2); }
    return err;
}

mt_err_t mt_dns_queue_rules_prepare_iptables(mt_dns_queue_rules_t *r) {
    if (!r || !r->enabled) { return MT_OK; }
    mt_err_t err = prepare(r, r->ipt4);
    return err == MT_OK ? prepare(r, r->ipt6) : err;
}

static mt_err_t remove_rules(mt_dns_queue_rules_t *r, mt_ipt_t *ipt) {
    if (!ipt) { return MT_OK; }
    mt_err_t err = mt_ipt_register_chain_patch(ipt, "mangle", "POSTROUTING");
    if (err == MT_OK) { err = mt_ipt_register_chain_delete(ipt, "mangle", r->chain); }
    const char *jump[] = {"-j", r->chain};
    if (err == MT_OK) { err = mt_ipt_delete(ipt, "mangle", "POSTROUTING", jump, 2); }
    if (err == MT_OK) { err = mt_ipt_commit(ipt); }
    return err;
}

mt_err_t mt_dns_queue_rules_disable(mt_dns_queue_rules_t *r) {
    if (!r || !r->enabled) { return MT_OK; }
    /* A failed cleanup is surfaced to the daemon's rollback status. The
     * listener is still closed so --queue-bypass handles subsequent packets. */
    r->enabled = false;
    mt_err_t e4 = remove_rules(r, r->ipt4);
    mt_err_t e6 = remove_rules(r, r->ipt6);
    return e4 != MT_OK ? e4 : e6;
}

mt_err_t mt_dns_queue_rules_enable(mt_dns_queue_rules_t *r) {
    if (!r) { return MT_ERR_INVAL; }
    if (r->enabled) { return MT_OK; }
    r->enabled = true;
    mt_err_t err = mt_dns_queue_rules_prepare_iptables(r);
    if (err == MT_OK && r->ipt4) { err = mt_ipt_commit(r->ipt4); }
    if (err == MT_OK && r->ipt6) { err = mt_ipt_commit(r->ipt6); }
    if (err != MT_OK) {
        if (err == MT_ERR_STATE) {
            MT_ERROR("NFQUEUE requires an existing mangle POSTROUTING chain with ACCEPT policy");
        }
        mt_err_t cleanup = mt_dns_queue_rules_disable(r);
        if (cleanup != MT_OK) { MT_WARN("NFQUEUE rule cleanup failed: %s", mt_err_str(cleanup)); }
    }
    return err;
}
