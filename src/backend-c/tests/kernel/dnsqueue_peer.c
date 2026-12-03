/* Real-kernel NFQUEUE fixture. Driven only inside a disposable network
 * namespace by dnsqueue.py; ordinary make test never runs this helper. */
#include "magitrickle/dnsqueue.h"
#include "magitrickle/dns_queue_rules.h"
#include "magitrickle/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

struct fixture {
    mt_loop_t *loop;
    mt_dnsqueue_t *queue;
    mt_dns_queue_rules_t *rules;
    mt_ipt_t *ipt4, *ipt6;
    unsigned seen[65536];
    bool failed;
};

static void observed(const mt_dns_msg_t *msg, const char *client, const char *network, void *ud)
{
    (void)client; (void)network;
    struct fixture *f = ud; f->seen[msg->id]++;
}
static void failed(mt_err_t error, void *ud)
{
    struct fixture *f = ud;
    fprintf(stderr, "queue failed: %s\n", mt_err_str(error));
    f->failed = true; mt_loop_stop(f->loop);
}
static mt_err_t start(struct fixture *f)
{
    mt_err_t err = mt_dnsqueue_start(f->queue);
    if (err == MT_OK) { err = mt_dns_queue_rules_enable(f->rules); }
    return err;
}
static void control(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)events;
    struct fixture *f = ud;
    char command[128];
    ssize_t n = read(fd, command, sizeof(command) - 1);
    if (n <= 0) { mt_loop_stop(loop); return; }
    command[n] = 0;
    command[strcspn(command, "\r\n")] = 0;
    mt_err_t err = MT_OK;
    if (!strcmp(command, "stop")) {
        err = mt_dns_queue_rules_disable(f->rules);
        if (err == MT_OK) { err = mt_dnsqueue_stop(f->queue); }
    } else if (!strcmp(command, "start")) {
        err = start(f);
    } else if (!strcmp(command, "rebuild")) {
        err = mt_dns_queue_rules_prepare_iptables(f->rules);
        if (err == MT_OK) { err = mt_ipt_commit(f->ipt4); }
        if (err == MT_OK) { err = mt_ipt_commit(f->ipt6); }
    } else if (!strncmp(command, "seen ", 5)) {
        unsigned long id = strtoul(command + 5, NULL, 10);
        if (id > 65535) { err = MT_ERR_INVAL; }
        else { printf("seen %lu %u\n", id, f->seen[id]); fflush(stdout); return; }
    } else if (!strcmp(command, "stats")) {
        mt_dnsqueue_stats_t stats;
        mt_dnsqueue_stats(f->queue, &stats);
        printf("stats %d %llu %llu %llu\n", stats.running ? 1 : 0,
            (unsigned long long)stats.observed, (unsigned long long)stats.accepted,
            (unsigned long long)stats.errors);
        fflush(stdout); return;
    } else if (!strcmp(command, "quit")) { mt_loop_stop(loop); }
    else { err = MT_ERR_INVAL; }
    printf("%s %s\n", command, mt_err_str(err)); fflush(stdout);
    if (err != MT_OK) { f->failed = true; mt_loop_stop(loop); }
}

int main(void)
{
    mt_log_set_fd(STDERR_FILENO);
    struct fixture *f = calloc(1, sizeof(*f));
    if (!f) { return 1; }
    mt_err_t err = mt_loop_create(&f->loop);
    mt_dnsqueue_config_t cfg = {.queue_num = 3553};
    if (err == MT_OK) { err = mt_dnsqueue_create(&cfg, f->loop, observed, f, &f->queue); }
    if (err == MT_OK) {
        mt_dnsqueue_set_error_callback(f->queue, failed, f);
        f->ipt4 = mt_ipt_new(mt_ipt_executable_real_new(MT_IPT_PROTO_IPV4));
        f->ipt6 = mt_ipt_new(mt_ipt_executable_real_new(MT_IPT_PROTO_IPV6));
        f->rules = mt_dns_queue_rules_new("MT_", 3553, f->ipt4, f->ipt6);
        if (!f->ipt4 || !f->ipt6 || !f->rules) { err = MT_ERR_NOMEM; }
        mt_dns_queue_rules_set_error_callback(f->rules, failed, f);
    }
    if (err == MT_OK) { err = start(f); }
    if (err == MT_OK) { err = mt_loop_add_fd(f->loop, STDIN_FILENO, EPOLLIN, control, f); }
    if (err == MT_OK) {
        puts("ready"); fflush(stdout);
        err = mt_loop_run(f->loop);
    }
    if (err != MT_OK) { fprintf(stderr, "fixture failed: %s\n", mt_err_str(err)); }
    mt_err_t cleanup = mt_dns_queue_rules_disable(f->rules);
    mt_err_t drain = mt_dnsqueue_stop(f->queue);
    mt_dns_queue_rules_free(f->rules); mt_dnsqueue_destroy(f->queue);
    mt_ipt_free(f->ipt4); mt_ipt_free(f->ipt6); mt_loop_destroy(f->loop);
    bool bad = f->failed || err != MT_OK || cleanup != MT_OK || drain != MT_OK;
    free(f); return bad ? 1 : 0;
}
