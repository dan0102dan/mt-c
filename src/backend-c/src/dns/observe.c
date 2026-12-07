#include "magitrickle/dns_observe.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#define OBSERVE_WAYS 4U
#define OBSERVE_BUCKETS (MT_DNS_OBSERVE_CAPACITY / OBSERVE_WAYS)
#define OBSERVE_POINTER_LIMIT 32U
#define OBSERVE_EXTENSION_LIMIT 8U

typedef struct observe_slot {
    mt_dns_observe_packet_t query;
    uint64_t first_us;
    uint32_t attempts;
    unsigned ifindex;
    bool occupied;
} observe_slot_t;

struct mt_dns_observe {
    observe_slot_t slots[MT_DNS_OBSERVE_CAPACITY];
    mt_dns_observe_stats_t stats;
    uint64_t last_us;
    bool have_clock;
};

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* Read only the question name; DNS answer parsing belongs to the resolver.
 * Both pointer hops and decompressed size are bounded independently. */
static bool question_name(const uint8_t *dns, size_t size,
                           mt_dns_observe_packet_t *out, size_t *end)
{
    size_t pos = MT_DNS_HEADER_LEN, written = 0;
    unsigned pointers = 0;
    bool jumped = false;
    for (;;) {
        if (pos >= size) { return false; }
        uint8_t label = dns[pos];
        if ((label & 0xc0U) == 0xc0U) {
            if (size - pos < 2 || ++pointers > OBSERVE_POINTER_LIMIT) { return false; }
            size_t target = ((size_t)(label & 0x3fU) << 8) | dns[pos + 1];
            if (target < MT_DNS_HEADER_LEN || target >= size) { return false; }
            if (!jumped) { *end = pos + 2; jumped = true; }
            pos = target;
        } else if (label & 0xc0U) {
            return false;
        } else if (label == 0) {
            if (written >= sizeof(out->name)) { return false; }
            out->name[written++] = 0;
            out->name_len = written;
            if (!jumped) { *end = pos + 1; }
            return true;
        } else {
            if ((size_t)label > size - pos - 1 ||
                written + (size_t)label + 2 > sizeof(out->name)) { return false; }
            out->name[written++] = label;
            for (size_t i = 0; i < label; i++) {
                uint8_t byte = dns[pos + i + 1];
                if (byte >= 'A' && byte <= 'Z') { byte = (uint8_t)(byte + ('a' - 'A')); }
                out->name[written++] = byte;
            }
            pos += (size_t)label + 1;
        }
    }
}

bool mt_dns_observe_parse(const uint8_t *packet, size_t length,
                          mt_dns_observe_packet_t *out)
{
    if (!packet || !out || length == 0) { return false; }
    size_t total, offset, address_length;
    const uint8_t *source, *destination;
    uint8_t next;
    int family;
    if ((packet[0] >> 4) == 4) {
        if (length < 20) { return false; }
        offset = (size_t)(packet[0] & 15U) * 4;
        total = read_be16(packet + 2);
        if (offset < 20 || total < offset || total > length ||
            (read_be16(packet + 6) & 0xbfffU)) { return false; }
        next = packet[9];
        source = packet + 12; destination = packet + 16;
        address_length = 4; family = AF_INET;
    } else if ((packet[0] >> 4) == 6) {
        if (length < 40 || read_be16(packet + 4) == 0) { return false; }
        total = 40U + read_be16(packet + 4);
        if (total > length) { return false; }
        offset = 40; next = packet[6];
        source = packet + 8; destination = packet + 24;
        address_length = 16; family = AF_INET6;
        for (unsigned ext = 0; next != IPPROTO_UDP; ext++) {
            if (ext == OBSERVE_EXTENSION_LIMIT || total - offset < 2) { return false; }
            size_t extension_length;
            if (next == 0 || next == 43 || next == 60) {
                extension_length = ((size_t)packet[offset + 1] + 1) * 8;
            } else if (next == 51) {
                extension_length = ((size_t)packet[offset + 1] + 2) * 4;
                if (extension_length < 12) { return false; }
            } else {
                /* Includes fragments (even atomic), ESP and TCP. */
                return false;
            }
            if (extension_length > total - offset) { return false; }
            next = packet[offset]; offset += extension_length;
        }
    } else { return false; }
    if (next != IPPROTO_UDP || total - offset < 8 + MT_DNS_HEADER_LEN) { return false; }
    size_t udp_length = read_be16(packet + offset + 4);
    if (udp_length < 8 + MT_DNS_HEADER_LEN || udp_length != total - offset) { return false; }
    const uint8_t *dns = packet + offset + 8;
    size_t dns_length = udp_length - 8;
    uint16_t flags = read_be16(dns + 2);
    if (read_be16(dns + 4) != 1 || (flags & 0x7800U)) { return false; }
    memset(out, 0, sizeof(*out));
    out->family = family;
    memcpy(out->src, source, address_length);
    memcpy(out->dst, destination, address_length);
    out->src_port = read_be16(packet + offset);
    out->dst_port = read_be16(packet + offset + 2);
    if (!out->src_port || !out->dst_port) { return false; }
    out->id = read_be16(dns); out->flags = flags;
    size_t question_end = 0;
    if (!question_name(dns, dns_length, out, &question_end) ||
        dns_length - question_end < 4) { return false; }
    out->qtype = read_be16(dns + question_end);
    out->qclass = read_be16(dns + question_end + 2);
    return true;
}

mt_dns_observe_t *mt_dns_observe_create(void)
{
    return calloc(1, sizeof(mt_dns_observe_t));
}

void mt_dns_observe_destroy(mt_dns_observe_t *observer)
{
    free(observer);
}

size_t mt_dns_observe_memory_bytes(void)
{
    return sizeof(mt_dns_observe_t);
}

void mt_dns_observe_clear(mt_dns_observe_t *observer)
{
    if (!observer) { return; }
    /* Names and tuples are irrelevant once occupied is false. */
    for (size_t i = 0; i < MT_DNS_OBSERVE_CAPACITY; i++) {
        observer->slots[i].occupied = false;
    }
    observer->stats.pending = 0;
    observer->have_clock = false;
}

/* Feed is public for packet replay as well as the socket collector. Validate
 * the inline name before using its length even when parse() was not called. */
static bool valid_packet(const mt_dns_observe_packet_t *packet)
{
    if (!packet || (packet->family != AF_INET && packet->family != AF_INET6) ||
        !packet->src_port || !packet->dst_port || !packet->name_len ||
        packet->name_len > sizeof(packet->name) || (packet->flags & 0x7800U)) { return false; }
    size_t pos = 0;
    while (pos < packet->name_len) {
        size_t label = packet->name[pos++];
        if (!label) { return pos == packet->name_len; }
        if (label > 63 || label >= packet->name_len - pos) { return false; }
        pos += label;
    }
    return false;
}

static uint32_t hash_bytes(uint32_t hash, const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        hash ^= bytes[i];
        hash *= UINT32_C(16777619);
    }
    return hash;
}

static uint32_t hash_number(uint32_t hash, uint32_t number)
{
    uint8_t bytes[4] = {(uint8_t)(number >> 24), (uint8_t)(number >> 16),
                       (uint8_t)(number >> 8), (uint8_t)number};
    return hash_bytes(hash, bytes, sizeof(bytes));
}

static size_t packet_bucket(const mt_dns_observe_packet_t *packet, unsigned ifindex)
{
    bool response = (packet->flags & MT_DNS_FLAG_QR) != 0;
    size_t address_length = packet->family == AF_INET ? 4U : 16U;
    /* Bucket placement needs only 32 bits. Exact identity comparisons below
     * protect correctness, without soft 64-bit multiplication on old MIPS. */
    uint32_t hash = UINT32_C(2166136261);
    hash = hash_number(hash, (uint32_t)packet->family);
    hash = hash_number(hash, ifindex);
    hash = hash_bytes(hash, response ? packet->dst : packet->src, address_length);
    hash = hash_bytes(hash, response ? packet->src : packet->dst, address_length);
    hash = hash_number(hash, response ? packet->dst_port : packet->src_port);
    hash = hash_number(hash, response ? packet->src_port : packet->dst_port);
    hash = hash_number(hash, packet->id);
    hash = hash_number(hash, packet->qtype);
    hash = hash_number(hash, packet->qclass);
    hash = hash_bytes(hash, packet->name, packet->name_len);
    /* Mix high bits so low-bit port/name patterns do not choose one bucket. */
    hash ^= hash >> 16;
    return (size_t)(hash % OBSERVE_BUCKETS) * OBSERVE_WAYS;
}

static bool same_exchange(const observe_slot_t *slot,
                           const mt_dns_observe_packet_t *packet,
                           unsigned ifindex)
{
    const mt_dns_observe_packet_t *query = &slot->query;
    bool response = (packet->flags & MT_DNS_FLAG_QR) != 0;
    size_t address_length = packet->family == AF_INET ? 4U : 16U;
    return slot->ifindex == ifindex && query->family == packet->family &&
        query->id == packet->id && query->qtype == packet->qtype &&
        query->qclass == packet->qclass && query->name_len == packet->name_len &&
        query->src_port == (response ? packet->dst_port : packet->src_port) &&
        query->dst_port == (response ? packet->src_port : packet->dst_port) &&
        memcmp(query->src, response ? packet->dst : packet->src, address_length) == 0 &&
        memcmp(query->dst, response ? packet->src : packet->dst, address_length) == 0 &&
        memcmp(query->name, packet->name, packet->name_len) == 0;
}

bool mt_dns_observe_feed(mt_dns_observe_t *observer,
                         const mt_dns_observe_packet_t *packet,
                         unsigned ifindex, uint64_t now_us,
                         mt_dns_observe_result_t *out)
{
    if (!observer || !valid_packet(packet)) { return false; }
    if (observer->have_clock && now_us < observer->last_us) { mt_dns_observe_clear(observer); }
    observer->last_us = now_us; observer->have_clock = true;
    bool response = (packet->flags & MT_DNS_FLAG_QR) != 0;
    if (response) { observer->stats.responses++; }
    else { observer->stats.queries++; }
    size_t bucket = packet_bucket(packet, ifindex);
    observe_slot_t *match = NULL, *available = NULL, *oldest = NULL;
    for (size_t i = bucket; i < bucket + OBSERVE_WAYS; i++) {
        observe_slot_t *slot = &observer->slots[i];
        if (slot->occupied && now_us - slot->first_us >= MT_DNS_OBSERVE_TIMEOUT_US) {
            slot->occupied = false;
            observer->stats.pending--; observer->stats.expired++;
        }
        if (!slot->occupied) {
            if (!available) { available = slot; }
        } else {
            if (same_exchange(slot, packet, ifindex)) { match = slot; }
            if (!oldest || slot->first_us < oldest->first_us) { oldest = slot; }
        }
    }
    if (response) {
        if (!match) { return false; }
        if (out) {
            out->response = *packet;
            out->elapsed_us = now_us - match->first_us;
            out->attempts = match->attempts;
        }
        match->occupied = false;
        observer->stats.pending--; observer->stats.matched++;
        return true;
    }
    if (match) {
        if (match->attempts < UINT32_MAX) { match->attempts++; }
        observer->stats.retries++;
        return false;
    }
    observe_slot_t *slot = available ? available : oldest;
    /* A four-way bucket always has either an empty slot or an oldest one. */
    if (!slot) { return false; }
    if (slot->occupied) { observer->stats.evicted++; }
    else { observer->stats.pending++; }
    slot->query = *packet; slot->ifindex = ifindex;
    slot->first_us = now_us; slot->attempts = 1; slot->occupied = true;
    return false;
}

void mt_dns_observe_stats(const mt_dns_observe_t *observer,
                          mt_dns_observe_stats_t *out)
{
    if (out) {
        if (observer) { *out = observer->stats; }
        else { memset(out, 0, sizeof(*out)); }
    }
}
