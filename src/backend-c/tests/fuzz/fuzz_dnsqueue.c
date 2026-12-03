/* Both raw netlink envelopes and arbitrary IP payloads reach the exact
 * production parser. The verdict boundary is the only substituted call. */
#include "../../src/platform/dnsqueue.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len);

ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len)
{
    (void)nl;
    const uint8_t *p = buf;
    if (len != 32 || be32(p + 24) != NF_ACCEPT) { abort(); }
    return (ssize_t)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mt_log_set_level(MT_LOG_DISABLED);
    mt_dnsqueue_t q = {.cfg = {.queue_num = 3553}, .fd = -1};
    (void)dispatch_datagram(&q, data, size, true, 0, NULL);
    (void)observe_packet(&q, data, size);
    return 0;
}
