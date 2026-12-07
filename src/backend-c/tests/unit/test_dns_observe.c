#include "greatest.h"
#include "magitrickle/dns_observe.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t count, size_t size);
void *__wrap_realloc(void *ptr, size_t size);
static bool count_allocations, reject_allocations;
static size_t allocations;
void *__wrap_malloc(size_t size)
{
    if (count_allocations) { allocations++; }
    return reject_allocations ? NULL : __real_malloc(size);
}
void *__wrap_calloc(size_t count, size_t size)
{
    if (count_allocations) { allocations++; }
    return reject_allocations ? NULL : __real_calloc(count, size);
}
void *__wrap_realloc(void *ptr, size_t size)
{
    if (count_allocations) { allocations++; }
    return reject_allocations ? NULL : __real_realloc(ptr, size);
}

static void put16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8); bytes[1] = (uint8_t)value;
}

static const uint8_t mixed_name[] = {
    3, 'W', 'w', 'W', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'C', 'O', 'M', 0
};
static const uint8_t canonical_name[] = {
    3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0
};

static size_t make_packet(uint8_t *bytes, bool ipv6, bool response,
                           uint16_t id, uint16_t client_port, uint16_t server_port)
{
    size_t ip_length = ipv6 ? 40U : 20U;
    size_t dns_length = MT_DNS_HEADER_LEN + sizeof(mixed_name) + 4;
    size_t total = ip_length + 8 + dns_length;
    memset(bytes, 0, total);
    const uint8_t v4client[] = {192, 0, 2, 2}, v4server[] = {198, 51, 100, 53};
    const uint8_t v6client[] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    const uint8_t v6server[] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53};
    if (ipv6) {
        bytes[0] = 0x60; put16(bytes + 4, (uint16_t)(total - 40)); bytes[6] = IPPROTO_UDP;
        memcpy(bytes + 8, response ? v6server : v6client, 16);
        memcpy(bytes + 24, response ? v6client : v6server, 16);
    } else {
        bytes[0] = 0x45; put16(bytes + 2, (uint16_t)total); bytes[9] = IPPROTO_UDP;
        memcpy(bytes + 12, response ? v4server : v4client, 4);
        memcpy(bytes + 16, response ? v4client : v4server, 4);
    }
    uint8_t *udp = bytes + ip_length;
    put16(udp, response ? server_port : client_port);
    put16(udp + 2, response ? client_port : server_port);
    put16(udp + 4, (uint16_t)(8 + dns_length));
    uint8_t *dns = udp + 8;
    put16(dns, id); put16(dns + 2, response ? 0x8180U : 0x0100U);
    put16(dns + 4, 1);
    memcpy(dns + MT_DNS_HEADER_LEN, mixed_name, sizeof(mixed_name));
    put16(dns + MT_DNS_HEADER_LEN + sizeof(mixed_name), MT_DNS_TYPE_A);
    put16(dns + MT_DNS_HEADER_LEN + sizeof(mixed_name) + 2, 1);
    return total;
}

static mt_dns_observe_packet_t view(bool ipv6, bool response,
                                    uint16_t id, uint16_t client_port)
{
    uint8_t bytes[512];
    size_t length = make_packet(bytes, ipv6, response, id, client_port, 40500);
    mt_dns_observe_packet_t packet;
    if (!mt_dns_observe_parse(bytes, length, &packet)) { abort(); }
    return packet;
}

TEST ipv4_ipv6_unaligned_and_case_are_decoded(void)
{
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++) {
        uint8_t storage[512]; uint8_t *bytes = storage + 1;
        size_t length = make_packet(bytes, ipv6 != 0, false, 0x1234, 53000, 40508);
        mt_dns_observe_packet_t parsed;
        ASSERT(mt_dns_observe_parse(bytes, length, &parsed));
        ASSERT_EQ(ipv6 ? AF_INET6 : AF_INET, parsed.family);
        ASSERT_EQ(0x1234, parsed.id); ASSERT_EQ(53000, parsed.src_port);
        ASSERT_EQ(40508, parsed.dst_port); ASSERT_EQ(1, parsed.qtype); ASSERT_EQ(1, parsed.qclass);
        ASSERT_EQ(sizeof(canonical_name), parsed.name_len);
        ASSERT_EQ(0, memcmp(canonical_name, parsed.name, sizeof(canonical_name)));
        ASSERT(!(parsed.flags & MT_DNS_FLAG_QR));
        for (size_t i = 4; !ipv6 && i < sizeof(parsed.src); i++) {
            ASSERT_EQ(0, parsed.src[i]); ASSERT_EQ(0, parsed.dst[i]);
        }
        /* Link-layer padding after the complete IP packet is harmless. */
        bytes[length] = 0xff;
        ASSERT(mt_dns_observe_parse(bytes, length + 1, &parsed));
    }
    PASS();
}

TEST framing_rejects_short_lengths_fragments_and_unsupported_protocols(void)
{
    uint8_t good[512], bytes[512]; mt_dns_observe_packet_t parsed;
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++) {
        size_t length = make_packet(good, ipv6 != 0, false, 1, 53000, 53);
        for (size_t n = 0; n < length; n++) {
            ASSERT(!mt_dns_observe_parse(good, n, &parsed));
        }
        memcpy(bytes, good, length);
        bytes[ipv6 ? 6 : 9] = IPPROTO_TCP;
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
        size_t udp = ipv6 ? 40U : 20U;
        memcpy(bytes, good, length); put16(bytes + udp + 4, 19);
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
        memcpy(bytes, good, length); put16(bytes + udp + 4, (uint16_t)(length - udp + 1));
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
        memcpy(bytes, good, length); put16(bytes + udp + 4, (uint16_t)(length - udp - 1));
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
        memcpy(bytes, good, length); put16(bytes + udp, 0);
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    }
    size_t length = make_packet(good, false, false, 1, 53000, 53);
    const uint16_t bad_fragment[] = {0x2000, 1, 0x8000};
    for (size_t i = 0; i < sizeof(bad_fragment) / sizeof(bad_fragment[0]); i++) {
        memcpy(bytes, good, length); put16(bytes + 6, bad_fragment[i]);
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    }
    put16(good + 6, 0x4000); ASSERT(mt_dns_observe_parse(good, length, &parsed));
    good[0] = 0x44; ASSERT(!mt_dns_observe_parse(good, length, &parsed));
    good[0] = 0x4f; ASSERT(!mt_dns_observe_parse(good, length, &parsed));
    ASSERT(!mt_dns_observe_parse(NULL, 0, &parsed));
    ASSERT(!mt_dns_observe_parse(bytes, length, NULL));
    PASS();
}

TEST ipv4_options_and_bounded_ipv6_extensions(void)
{
    uint8_t bytes[512], raw[512]; mt_dns_observe_packet_t parsed;
    size_t length = make_packet(raw, false, false, 1, 53000, 53);
    memcpy(bytes, raw, 20); memset(bytes + 20, 0, 4);
    memcpy(bytes + 24, raw + 20, length - 20);
    bytes[0] = 0x46; put16(bytes + 2, (uint16_t)(length + 4));
    ASSERT(mt_dns_observe_parse(bytes, length + 4, &parsed));
    ASSERT_EQ(53000, parsed.src_port);
    length = make_packet(raw, true, false, 1, 53000, 53);
    const uint8_t extensions[] = {0, 43, 60, 51};
    for (size_t i = 0; i < sizeof(extensions); i++) {
        size_t extension_length = extensions[i] == 51 ? 12U : 8U;
        memcpy(bytes, raw, 40); memset(bytes + 40, 0, extension_length);
        memcpy(bytes + 40 + extension_length, raw + 40, length - 40);
        bytes[6] = extensions[i]; bytes[40] = IPPROTO_UDP;
        bytes[41] = extensions[i] == 51 ? 1 : 0;
        put16(bytes + 4, (uint16_t)(length - 40 + extension_length));
        ASSERT(mt_dns_observe_parse(bytes, length + extension_length, &parsed));
        bytes[41] = 255;
        ASSERT(!mt_dns_observe_parse(bytes, length + extension_length, &parsed));
    }
    /* Eight extensions are bounded but supported; nine are not. */
    for (size_t count = 8; count <= 9; count++) {
        memcpy(bytes, raw, 40); memset(bytes + 40, 0, count * 8);
        memcpy(bytes + 40 + count * 8, raw + 40, length - 40);
        bytes[6] = 0;
        for (size_t i = 0; i < count; i++) { bytes[40 + i * 8] = i + 1 == count ? IPPROTO_UDP : 0; }
        put16(bytes + 4, (uint16_t)(length - 40 + count * 8));
        ASSERT_EQ(count == 8, mt_dns_observe_parse(bytes, length + count * 8, &parsed));
    }
    memcpy(bytes, raw, length); bytes[6] = 44; /* Atomic fragment is not inferred safe. */
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    bytes[6] = 50; ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    memcpy(bytes, raw, length); put16(bytes + 4, 0);
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    PASS();
}

TEST malformed_questions_and_safe_compression(void)
{
    uint8_t bytes[512], good[512]; mt_dns_observe_packet_t parsed;
    size_t length = make_packet(good, false, false, 1, 53000, 53);
    for (uint16_t questions = 0; questions <= 2; questions += 2) {
        memcpy(bytes, good, length); put16(bytes + 28 + 4, questions);
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    }
    memcpy(bytes, good, length); put16(bytes + 28 + 2, 0x0800);
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    const uint8_t invalid_labels[] = {0x40, 0x80, 63};
    for (size_t i = 0; i < sizeof(invalid_labels); i++) {
        memcpy(bytes, good, length); bytes[40] = invalid_labels[i];
        ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    }
    memcpy(bytes, good, length); bytes[40] = 0xc0; bytes[41] = 12;
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed)); /* self-loop */
    bytes[41] = 14; bytes[42] = 0xc0; bytes[43] = 12;
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed)); /* pointer cycle */
    bytes[41] = 0; ASSERT(!mt_dns_observe_parse(bytes, length, &parsed)); /* header */
    bytes[40] = 0xff; bytes[41] = 0xff;
    ASSERT(!mt_dns_observe_parse(bytes, length, &parsed));
    /* The name appears elsewhere in a fully captured payload. Read its
     * bounded representation and resume QTYPE/QCLASS after the pointer. */
    memcpy(bytes, good, 40);
    bytes[40] = 0xc0; bytes[41] = 18;
    put16(bytes + 42, 28); put16(bytes + 44, 3);
    memcpy(bytes + 46, mixed_name, sizeof(mixed_name));
    size_t compressed_length = 46 + sizeof(mixed_name);
    put16(bytes + 2, (uint16_t)compressed_length);
    put16(bytes + 24, (uint16_t)(compressed_length - 20));
    ASSERT(mt_dns_observe_parse(bytes, compressed_length, &parsed));
    ASSERT_EQ(28, parsed.qtype); ASSERT_EQ(3, parsed.qclass);
    ASSERT_EQ(sizeof(canonical_name), parsed.name_len);
    ASSERT_EQ(0, memcmp(canonical_name, parsed.name, sizeof(canonical_name)));
    /* ASCII folding must not affect opaque high-bit label bytes. */
    bytes[47] = 0xc1;
    ASSERT(mt_dns_observe_parse(bytes, compressed_length, &parsed));
    ASSERT_EQ(0xc1, parsed.name[1]);
    PASS();
}

TEST root_and_maximum_wire_name_are_supported(void)
{
    uint8_t bytes[1024]; mt_dns_observe_packet_t parsed;
    (void)make_packet(bytes, false, false, 1, 53000, 53);
    bytes[40] = 0; put16(bytes + 41, 1); put16(bytes + 43, 1);
    put16(bytes + 2, 45); put16(bytes + 24, 25);
    ASSERT(mt_dns_observe_parse(bytes, 45, &parsed));
    ASSERT_EQ(1u, parsed.name_len); ASSERT_EQ(0, parsed.name[0]);
    size_t pos = 40;
    for (size_t i = 0; i < 4; i++) {
        size_t label = i == 3 ? 61U : 63U;
        bytes[pos++] = (uint8_t)label;
        memset(bytes + pos, 'X', label); pos += label;
    }
    bytes[pos++] = 0; put16(bytes + pos, 1); put16(bytes + pos + 2, 1); pos += 4;
    put16(bytes + 2, (uint16_t)pos); put16(bytes + 24, (uint16_t)(pos - 20));
    ASSERT(mt_dns_observe_parse(bytes, pos, &parsed)); ASSERT_EQ(255u, parsed.name_len);
    /* Extend the final label by one: no room for the root within 255 bytes. */
    bytes[40 + 3 * 64] = 62; bytes[40 + 254] = 'x'; bytes[40 + 255] = 0;
    put16(bytes + 40 + 256, 1); put16(bytes + 40 + 258, 1);
    pos++;
    put16(bytes + 2, (uint16_t)pos); put16(bytes + 24, (uint16_t)(pos - 20));
    ASSERT(!mt_dns_observe_parse(bytes, pos, &parsed));
    PASS();
}

TEST exact_hop_match_reports_response_not_winner(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++) {
        mt_dns_observe_packet_t query = view(ipv6 != 0, false, 77, 53000);
        mt_dns_observe_packet_t reply = view(ipv6 != 0, true, 77, 53000);
        reply.flags |= MT_DNS_FLAG_TC | 3U;
        mt_dns_observe_result_t result;
        ASSERT(!mt_dns_observe_feed(observer, &query, 1, 100 + ipv6 * 1000, &result));
        ASSERT(mt_dns_observe_feed(observer, &reply, 1, 400 + ipv6 * 1000, &result));
        ASSERT_EQ(300u, result.elapsed_us); ASSERT_EQ(1u, result.attempts);
        ASSERT_EQ(40500, result.response.src_port); ASSERT_EQ(53000, result.response.dst_port);
        ASSERT(result.response.flags & MT_DNS_FLAG_TC); ASSERT_EQ(3, result.response.flags & 15U);
        ASSERT_EQ(sizeof(canonical_name), result.response.name_len);
        ASSERT(!mt_dns_observe_feed(observer, &reply, 1, 500 + ipv6 * 1000, &result));
    }
    mt_dns_observe_stats_t stats; mt_dns_observe_stats(observer, &stats);
    ASSERT_EQ(0u, stats.pending); ASSERT_EQ(2u, stats.matched);
    ASSERT_EQ(2u, stats.queries); ASSERT_EQ(4u, stats.responses);
    mt_dns_observe_destroy(observer); PASS();
}

TEST all_identity_fields_separate_concurrent_queries(void)
{
    for (unsigned field = 0; field < 8; field++) {
        mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
        mt_dns_observe_packet_t query = view(false, false, 77, 53000);
        mt_dns_observe_packet_t other = query;
        mt_dns_observe_packet_t reply = view(false, true, 77, 53000);
        mt_dns_observe_packet_t other_reply = reply;
        unsigned other_ifindex = 1;
        switch (field) {
        case 0: other.src_port++; other_reply.dst_port++; break;
        case 1: other.dst_port++; other_reply.src_port++; break;
        case 2: other.src[3]++; other_reply.dst[3]++; break;
        case 3: other.dst[3]++; other_reply.src[3]++; break;
        case 4: other.qtype = 28; other_reply.qtype = 28; break;
        case 5: other.qclass = 3; other_reply.qclass = 3; break;
        case 6: other.name[1] = 'a'; other_reply.name[1] = 'a'; break;
        default: other_ifindex = 2; break;
        }
        mt_dns_observe_result_t result;
        ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1000, NULL));
        ASSERT(!mt_dns_observe_feed(observer, &other, other_ifindex, 2000, NULL));
        ASSERT(mt_dns_observe_feed(observer, &reply, 1, 3000, &result));
        ASSERT_EQ(2000u, result.elapsed_us); ASSERT_EQ(1u, result.attempts);
        ASSERT(mt_dns_observe_feed(observer, &other_reply, other_ifindex, 4000, &result));
        ASSERT_EQ(2000u, result.elapsed_us); ASSERT_EQ(1u, result.attempts);
        mt_dns_observe_destroy(observer);
    }
    PASS();
}

TEST rewritten_ids_do_not_create_cross_hop_attribution(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    mt_dns_observe_packet_t query = view(false, false, 77, 53000);
    mt_dns_observe_packet_t reply = view(false, true, 78, 53000);
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1000, NULL));
    ASSERT(!mt_dns_observe_feed(observer, &reply, 1, 2000, NULL));
    reply.id = 77;
    ASSERT(mt_dns_observe_feed(observer, &reply, 1, 3000, NULL));
    mt_dns_observe_destroy(observer); PASS();
}

TEST retransmission_counts_attempts_since_first_send(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    mt_dns_observe_packet_t query = view(false, false, 77, 53000);
    mt_dns_observe_packet_t reply = view(false, true, 77, 53000);
    for (uint64_t time = 1000; time <= 3000; time += 1000) {
        ASSERT(!mt_dns_observe_feed(observer, &query, 1, time, NULL));
    }
    mt_dns_observe_result_t result;
    ASSERT(mt_dns_observe_feed(observer, &reply, 1, 3500, &result));
    ASSERT_EQ(2500u, result.elapsed_us); ASSERT_EQ(3u, result.attempts);
    mt_dns_observe_stats_t stats; mt_dns_observe_stats(observer, &stats);
    ASSERT_EQ(2u, stats.retries); ASSERT_EQ(0u, stats.pending);
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 4000, NULL));
    ASSERT(mt_dns_observe_feed(observer, &reply, 1, 4000, &result));
    ASSERT_EQ(0u, result.elapsed_us); ASSERT_EQ(1u, result.attempts);
    mt_dns_observe_destroy(observer); PASS();
}

TEST loss_clear_timeout_and_backwards_clock_do_not_invent_matches(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    mt_dns_observe_packet_t query = view(false, false, 77, 53000);
    mt_dns_observe_packet_t reply = view(false, true, 77, 53000);
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 0, NULL));
    ASSERT(!mt_dns_observe_feed(observer, &reply, 1, MT_DNS_OBSERVE_TIMEOUT_US, NULL));
    mt_dns_observe_stats_t stats; mt_dns_observe_stats(observer, &stats);
    ASSERT_EQ(1u, stats.expired); ASSERT_EQ(0u, stats.pending);
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, MT_DNS_OBSERVE_TIMEOUT_US + 100, NULL));
    ASSERT(!mt_dns_observe_feed(observer, &reply, 1, MT_DNS_OBSERVE_TIMEOUT_US + 99, NULL));
    mt_dns_observe_stats(observer, &stats); ASSERT_EQ(0u, stats.pending);
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, MT_DNS_OBSERVE_TIMEOUT_US + 200, NULL));
    mt_dns_observe_clear(observer);
    ASSERT(!mt_dns_observe_feed(observer, &reply, 1, MT_DNS_OBSERVE_TIMEOUT_US + 300, NULL));
    mt_dns_observe_stats(observer, &stats); ASSERT_EQ(3u, stats.queries); ASSERT_EQ(0u, stats.matched);
    mt_dns_observe_destroy(observer); PASS();
}

TEST capacity_collisions_evict_without_false_matches(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    for (unsigned i = 0; i < 4096; i++) {
        mt_dns_observe_packet_t query = view(false, false, 77, (uint16_t)(10000 + i));
        ASSERT(!mt_dns_observe_feed(observer, &query, 1, i, NULL));
    }
    mt_dns_observe_stats_t stats; mt_dns_observe_stats(observer, &stats);
    ASSERT(stats.pending <= MT_DNS_OBSERVE_CAPACITY);
    ASSERT(stats.evicted >= 4096U - MT_DNS_OBSERVE_CAPACITY);
    size_t retained = stats.pending, matches = 0;
    for (unsigned i = 0; i < 4096; i++) {
        mt_dns_observe_packet_t reply = view(false, true, 77, (uint16_t)(10000 + i));
        mt_dns_observe_result_t result;
        if (mt_dns_observe_feed(observer, &reply, 1, 5000 + i, &result)) {
            matches++;
            ASSERT_EQ(5000u, result.elapsed_us); ASSERT_EQ(1u, result.attempts);
            ASSERT_EQ(10000 + i, result.response.dst_port);
        }
    }
    ASSERT_EQ(retained, matches);
    mt_dns_observe_stats(observer, &stats); ASSERT_EQ(0u, stats.pending);
    mt_dns_observe_destroy(observer); PASS();
}

TEST failure_and_hot_path_have_bounded_allocation(void)
{
    reject_allocations = true;
    mt_dns_observe_t *failed = mt_dns_observe_create();
    reject_allocations = false;
    ASSERT(failed == NULL);
    count_allocations = true; allocations = 0;
    mt_dns_observe_t *observer = mt_dns_observe_create();
    count_allocations = false;
    ASSERT(observer); ASSERT_EQ(1u, allocations);
    ASSERT(mt_dns_observe_memory_bytes() < 64U * 1024U);
    count_allocations = true; reject_allocations = true; allocations = 0;
    bool all_matched = true;
    for (unsigned i = 0; i < 20000; i++) {
        mt_dns_observe_packet_t query = view(false, false, (uint16_t)i, 53000);
        mt_dns_observe_packet_t reply = view(false, true, (uint16_t)i, 53000);
        (void)mt_dns_observe_feed(observer, &query, 1, (uint64_t)i * 10, NULL);
        if (!mt_dns_observe_feed(observer, &reply, 1, (uint64_t)i * 10 + 5, NULL)) { all_matched = false; }
        if ((i % 100) == 0) { mt_dns_observe_clear(observer); }
    }
    count_allocations = false; reject_allocations = false;
    ASSERT(all_matched); ASSERT_EQ(0u, allocations);
    mt_dns_observe_destroy(observer); mt_dns_observe_destroy(NULL);
    mt_dns_observe_clear(NULL);
    PASS();
}

TEST malformed_public_views_are_rejected(void)
{
    mt_dns_observe_t *observer = mt_dns_observe_create(); ASSERT(observer);
    mt_dns_observe_packet_t query = view(false, false, 77, 53000);
    ASSERT(!mt_dns_observe_feed(NULL, &query, 1, 1, NULL));
    ASSERT(!mt_dns_observe_feed(observer, NULL, 1, 1, NULL));
    query.name_len = sizeof(query.name) + 1;
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1, NULL));
    query.name_len = sizeof(mixed_name); query.name[0] = 0xc0;
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1, NULL));
    query = view(false, false, 77, 53000); query.name_len--;
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1, NULL));
    query = view(false, false, 77, 53000); query.family = AF_UNSPEC;
    ASSERT(!mt_dns_observe_feed(observer, &query, 1, 1, NULL));
    mt_dns_observe_stats_t stats; mt_dns_observe_stats(observer, &stats);
    ASSERT_EQ(0u, stats.queries); ASSERT_EQ(0u, stats.pending);
    mt_dns_observe_destroy(observer);
    memset(&stats, 0xff, sizeof(stats)); mt_dns_observe_stats(NULL, &stats);
    ASSERT_EQ(0u, stats.pending); mt_dns_observe_stats(NULL, NULL);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(ipv4_ipv6_unaligned_and_case_are_decoded);
    RUN_TEST(framing_rejects_short_lengths_fragments_and_unsupported_protocols);
    RUN_TEST(ipv4_options_and_bounded_ipv6_extensions);
    RUN_TEST(malformed_questions_and_safe_compression);
    RUN_TEST(root_and_maximum_wire_name_are_supported);
    RUN_TEST(exact_hop_match_reports_response_not_winner);
    RUN_TEST(all_identity_fields_separate_concurrent_queries);
    RUN_TEST(rewritten_ids_do_not_create_cross_hop_attribution);
    RUN_TEST(retransmission_counts_attempts_since_first_send);
    RUN_TEST(loss_clear_timeout_and_backwards_clock_do_not_invent_matches);
    RUN_TEST(capacity_collisions_evict_without_false_matches);
    RUN_TEST(failure_and_hot_path_have_bounded_allocation);
    RUN_TEST(malformed_public_views_are_rejected);
    GREATEST_MAIN_END();
}
