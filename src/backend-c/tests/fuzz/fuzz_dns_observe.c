#include "magitrickle/dns_observe.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mt_dns_observe_packet_t packet;
    if (!mt_dns_observe_parse(data, size, &packet)) { return 0; }
    mt_dns_observe_t *tracker = mt_dns_observe_create();
    if (!tracker) { return 0; }
    mt_dns_observe_result_t result;
    packet.flags &= (uint16_t)~MT_DNS_FLAG_QR;
    (void)mt_dns_observe_feed(tracker, &packet, 1, 1, &result);
    (void)mt_dns_observe_feed(tracker, &packet, 1, 2, &result);
    uint8_t address[16];
    memcpy(address, packet.src, sizeof(address));
    memcpy(packet.src, packet.dst, sizeof(address));
    memcpy(packet.dst, address, sizeof(address));
    uint16_t port = packet.src_port;
    packet.src_port = packet.dst_port; packet.dst_port = port;
    packet.flags |= MT_DNS_FLAG_QR;
    (void)mt_dns_observe_feed(tracker, &packet, 1, 3, &result);
    mt_dns_observe_clear(tracker);
    (void)mt_dns_observe_feed(tracker, &packet, 1, UINT64_MAX, &result);
    mt_dns_observe_destroy(tracker);
    return 0;
}
