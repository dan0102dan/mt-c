/* The optional observer must never acquire resources at INFO, change DNS
 * transport ownership, or turn a capture setup failure into a DNS outage. */
#include "greatest.h"

int mt_dns_observer_test_main(int argc, char **argv);
#define main mt_dns_observer_test_main
#include "../../src/main/main.c"
#undef main

static unsigned creates, destroys;
static bool fail_create;
static char marker;

mt_err_t __wrap_mt_dns_observer_create(mt_loop_t *loop, mt_dns_observer_t **out);
void __wrap_mt_dns_observer_destroy(mt_dns_observer_t *observer);

mt_err_t __wrap_mt_dns_observer_create(mt_loop_t *loop, mt_dns_observer_t **out)
{
    (void)loop;
    creates++;
    *out = fail_create ? NULL : (mt_dns_observer_t *)&marker;
    return fail_create ? MT_ERR_SYS : MT_OK;
}

void __wrap_mt_dns_observer_destroy(mt_dns_observer_t *observer)
{
    if (observer) { destroys++; }
}

TEST lifecycle_follows_live_log_level(void)
{
    struct daemon d = {0};
    d.loop = (mt_loop_t *)&marker;
    d.proxy = (mt_dnsproxy_t *)&marker;
    creates = destroys = 0; fail_create = false;
    mt_log_set_level(MT_LOG_INFO);
    sync_dns_observer(&d);
    ASSERT_EQ(0, creates); ASSERT_EQ(0, destroys); ASSERT(d.dns_observer == NULL);
    mt_log_set_level(MT_LOG_DEBUG);
    sync_dns_observer(&d);
    ASSERT_EQ(1, creates); ASSERT(d.dns_observer != NULL);
    mt_log_set_level(MT_LOG_TRACE);
    sync_dns_observer(&d);
    ASSERT_EQ(1, creates); ASSERT_EQ(0, destroys);
    mt_log_set_level(MT_LOG_INFO);
    sync_dns_observer(&d);
    ASSERT_EQ(1, destroys); ASSERT(d.dns_observer == NULL);
    sync_dns_observer(&d);
    ASSERT_EQ(1, creates); ASSERT_EQ(1, destroys);
    ASSERT(d.proxy == (mt_dnsproxy_t *)&marker);
    PASS();
}

TEST failed_capture_keeps_forwarding_and_can_retry(void)
{
    struct daemon d = {0};
    d.loop = (mt_loop_t *)&marker;
    d.dns_queue = (mt_dnsqueue_t *)&marker;
    creates = destroys = 0; fail_create = true;
    mt_log_set_level(MT_LOG_DEBUG);
    sync_dns_observer(&d);
    ASSERT_EQ(1, creates); ASSERT_EQ(0, destroys); ASSERT(d.dns_observer == NULL);
    ASSERT(d.dns_queue == (mt_dnsqueue_t *)&marker);
    ASSERT_EQ(MT_OK, atomic_load(&d.runtime_error));
    fail_create = false;
    sync_dns_observer(&d);
    ASSERT_EQ(2, creates); ASSERT(d.dns_observer != NULL);
    mt_log_set_level(MT_LOG_INFO);
    sync_dns_observer(&d);
    ASSERT_EQ(1, destroys);
    PASS();
}

TEST recovery_without_dns_does_not_capture(void)
{
    struct daemon d = {0};
    creates = destroys = 0;
    mt_log_set_level(MT_LOG_DEBUG);
    sync_dns_observer(&d);
    d.loop = (mt_loop_t *)&marker;
    sync_dns_observer(&d);
    ASSERT_EQ(0, creates); ASSERT_EQ(0, destroys);
    mt_log_set_level(MT_LOG_INFO);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(lifecycle_follows_live_log_level);
    RUN_TEST(failed_capture_keeps_forwarding_and_can_retry);
    RUN_TEST(recovery_without_dns_does_not_capture);
    GREATEST_MAIN_END();
}
