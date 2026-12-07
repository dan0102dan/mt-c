/* Exercise the real transport's request/reply contract without opening a
 * netlink socket. libmnl still builds and parses the actual wire messages;
 * only socket lifecycle and I/O are replaced by linker wrappers. */
#include "greatest.h"
#include "magitrickle/ipset.h"

#include <arpa/inet.h>
#include <errno.h>
#include <libmnl/libmnl.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

struct mnl_socket *__wrap_mnl_socket_open(int bus);
int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid);
int __wrap_mnl_socket_close(struct mnl_socket *nl);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *data, size_t len);
ssize_t __wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *data, size_t len);

typedef union wire_buffer {
    struct nlmsghdr alignment;
    uint8_t bytes[1024];
} wire_buffer_t;

static unsigned socket_token;
static struct {
    wire_buffer_t sent, replies[8];
    bool stale_replies[8];
    size_t sent_len, reply_count, reply_index;
    unsigned opens, binds, closes, sends, reads;
    bool invalid_socket_call;
} io;

static struct mnl_socket *fake_socket(void) {
    return (struct mnl_socket *)&socket_token;
}

struct mnl_socket *__wrap_mnl_socket_open(int bus) {
    io.opens++;
    if (bus != NETLINK_NETFILTER) { io.invalid_socket_call = true; }
    return fake_socket();
}

int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid) {
    io.binds++;
    if (nl != fake_socket() || groups != 0 || pid != MNL_SOCKET_AUTOPID) {
        io.invalid_socket_call = true;
    }
    return 0;
}

int __wrap_mnl_socket_close(struct mnl_socket *nl) {
    io.closes++;
    if (nl != fake_socket()) { io.invalid_socket_call = true; }
    return 0;
}

ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *data, size_t len) {
    io.sends++;
    if (nl != fake_socket()) { io.invalid_socket_call = true; }
    if (len < sizeof(struct nlmsghdr) || len > sizeof(io.sent.bytes)) {
        errno = EMSGSIZE;
        return -1;
    }
    memcpy(io.sent.bytes, data, len);
    io.sent_len = len;
    return (ssize_t)len;
}

ssize_t __wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *data, size_t len) {
    io.reads++;
    if (nl != fake_socket()) { io.invalid_socket_call = true; }
    if (io.reply_index >= io.reply_count) { errno = EIO; return -1; }
    struct nlmsghdr *reply = (struct nlmsghdr *)io.replies[io.reply_index].bytes;
    if (reply->nlmsg_len > len) { errno = EMSGSIZE; return -1; }
    const struct nlmsghdr *request = (const struct nlmsghdr *)io.sent.bytes;
    reply->nlmsg_seq = request->nlmsg_seq - (io.stale_replies[io.reply_index] ? 1u : 0u);
    if (reply->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *ack = mnl_nlmsg_get_payload(reply);
        ack->msg = *request;
    }
    memcpy(data, reply, reply->nlmsg_len);
    io.reply_index++;
    return (ssize_t)reply->nlmsg_len;
}

static void reset_io(void) { memset(&io, 0, sizeof(io)); }

static void queue_ack(int code) {
    struct nlmsghdr *h = mnl_nlmsg_put_header(io.replies[io.reply_count++].bytes);
    h->nlmsg_type = NLMSG_ERROR;
    struct nlmsgerr *ack = mnl_nlmsg_put_extra_header(h, sizeof(*ack));
    ack->error = -code;
}

static void queue_done_status(int status, bool interrupted) {
    struct nlmsghdr *h = mnl_nlmsg_put_header(io.replies[io.reply_count++].bytes);
    h->nlmsg_type = NLMSG_DONE;
    h->nlmsg_flags = (uint16_t)(NLM_F_MULTI | (interrupted ? NLM_F_DUMP_INTR : 0));
    memcpy(mnl_nlmsg_put_extra_header(h, sizeof(status)), &status, sizeof(status));
}

static void queue_done(void) { queue_done_status(0, false); }

static void queue_header(const mt_ipset_params_t *params) {
    struct nlmsghdr *h = mnl_nlmsg_put_header(io.replies[io.reply_count++].bytes);
    h->nlmsg_type = (uint16_t)((NFNL_SUBSYS_IPSET << 8) | IPSET_CMD_LIST);
    h->nlmsg_flags = NLM_F_MULTI;
    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(h, sizeof(*nfg));
    nfg->nfgen_family = AF_NETLINK;
    nfg->version = NFNETLINK_V0;
    mnl_attr_put_u8(h, IPSET_ATTR_PROTOCOL, 6);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME, "mt_live_4");
    mnl_attr_put_strz(h, IPSET_ATTR_TYPENAME, params->type);
    mnl_attr_put_u8(h, IPSET_ATTR_FAMILY, params->family);
    mnl_attr_put_u8(h, IPSET_ATTR_REVISION, params->revision);
    struct nlattr *data = mnl_attr_nest_start(h, IPSET_ATTR_DATA);
    mnl_attr_put_u32(h, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(params->default_timeout));
    mnl_attr_put_u32(h, IPSET_ATTR_HASHSIZE | NLA_F_NET_BYTEORDER, htonl(params->hashsize));
    mnl_attr_put_u32(h, IPSET_ATTR_MAXELEM | NLA_F_NET_BYTEORDER, htonl(params->maxelem));
    mnl_attr_nest_end(h, data);
}

typedef struct attributes { const struct nlattr *items[64]; } attributes_t;

static int collect_attr(const struct nlattr *attr, void *ud) {
    attributes_t *attrs = ud;
    unsigned type = mnl_attr_get_type(attr);
    if (type >= sizeof(attrs->items) / sizeof(attrs->items[0]) || attrs->items[type]) {
        return MNL_CB_ERROR;
    }
    attrs->items[type] = attr;
    return MNL_CB_OK;
}

static bool is_string(const struct nlattr *attr, const char *expected) {
    return attr && mnl_attr_get_payload_len(attr) == strlen(expected) + 1 &&
           memcmp(mnl_attr_get_payload(attr), expected, strlen(expected) + 1) == 0;
}

static bool is_u8(const struct nlattr *attr, uint8_t expected) {
    return attr && mnl_attr_get_payload_len(attr) == 1 && mnl_attr_get_u8(attr) == expected;
}

static bool is_network_u32(const struct nlattr *attr, uint32_t expected) {
    const uint8_t bytes[4] = {(uint8_t)(expected >> 24), (uint8_t)(expected >> 16),
                              (uint8_t)(expected >> 8), (uint8_t)expected};
    return attr && (attr->nla_type & NLA_F_NET_BYTEORDER) &&
           mnl_attr_get_payload_len(attr) == sizeof(bytes) &&
           memcmp(mnl_attr_get_payload(attr), bytes, sizeof(bytes)) == 0;
}

static bool request_header_matches(uint16_t command, uint16_t flags) {
    const struct nlmsghdr *h = (const struct nlmsghdr *)io.sent.bytes;
    if (io.sent_len < sizeof(*h) + sizeof(struct nfgenmsg)) { return false; }
    const struct nfgenmsg *nfg = mnl_nlmsg_get_payload(h);
    return h->nlmsg_len == io.sent_len && h->nlmsg_type == (uint16_t)((NFNL_SUBSYS_IPSET << 8) | command) &&
           h->nlmsg_flags == flags && h->nlmsg_seq != 0 && nfg->nfgen_family == AF_NETLINK &&
           nfg->version == NFNETLINK_V0 && nfg->res_id == 0;
}

static bool get_request_attrs(attributes_t *attrs) {
    memset(attrs, 0, sizeof(*attrs));
    return mnl_attr_parse((const struct nlmsghdr *)io.sent.bytes, sizeof(struct nfgenmsg),
                          collect_attr, attrs) >= 0;
}

static mt_ipset_params_t live_params(uint8_t family) {
    mt_ipset_params_t p = {.family = family, .revision = 0, .default_timeout = 300,
                            .hashsize = 4096, .maxelem = 123456};
    memcpy(p.type, "hash:net", sizeof("hash:net"));
    return p;
}

TEST swap_requests_ack_and_both_names(void) {
    reset_io(); queue_ack(0);
    mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
    ASSERT_EQ(MT_OK, nl->ops->swap(nl, "mt_live_4", "mts_private_4"));
    ASSERT(request_header_matches(IPSET_CMD_SWAP, NLM_F_REQUEST | NLM_F_ACK));
    attributes_t attrs; ASSERT(get_request_attrs(&attrs));
    ASSERT(is_u8(attrs.items[IPSET_ATTR_PROTOCOL], 6));
    ASSERT(is_string(attrs.items[IPSET_ATTR_SETNAME], "mt_live_4"));
    ASSERT(is_string(attrs.items[IPSET_ATTR_SETNAME2], "mts_private_4"));
    ASSERT(!attrs.items[IPSET_ATTR_DATA]);
    ASSERT_EQ(1u, io.sends); ASSERT_EQ(1u, io.reads);
    mt_ipset_nl_free(nl);
    ASSERT_EQ(1u, io.opens); ASSERT_EQ(1u, io.binds); ASSERT_EQ(1u, io.closes);
    ASSERT(!io.invalid_socket_call);
    PASS();
}

TEST exclusive_create_preserves_live_parameters_and_wire_byte_order(void) {
    const uint8_t families[] = {AF_INET, AF_INET6};
    for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
        reset_io(); queue_ack(0);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        mt_ipset_params_t p = live_params(families[i]);
        if (i == 1) { p.default_timeout = 0; }
        ASSERT_EQ(MT_OK, nl->ops->create_exclusive(nl, "mts_private_4", &p));
        ASSERT(request_header_matches(IPSET_CMD_CREATE,
                                      NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
        attributes_t attrs; ASSERT(get_request_attrs(&attrs));
        ASSERT(is_u8(attrs.items[IPSET_ATTR_PROTOCOL], 6));
        ASSERT(is_string(attrs.items[IPSET_ATTR_SETNAME], "mts_private_4"));
        ASSERT(is_string(attrs.items[IPSET_ATTR_TYPENAME], "hash:net"));
        ASSERT(is_u8(attrs.items[IPSET_ATTR_REVISION], 0));
        ASSERT(is_u8(attrs.items[IPSET_ATTR_FAMILY], families[i]));
        const struct nlattr *data = attrs.items[IPSET_ATTR_DATA];
        ASSERT(data); ASSERT(data->nla_type & NLA_F_NESTED);
        attributes_t nested = {0}; ASSERT(mnl_attr_parse_nested(data, collect_attr, &nested) >= 0);
        ASSERT(is_network_u32(nested.items[IPSET_ATTR_TIMEOUT], p.default_timeout));
        ASSERT(is_network_u32(nested.items[IPSET_ATTR_HASHSIZE], p.hashsize));
        ASSERT(is_network_u32(nested.items[IPSET_ATTR_MAXELEM], p.maxelem));
        mt_ipset_nl_free(nl); ASSERT(!io.invalid_socket_call);
    }
    PASS();
}

TEST exclusive_create_reports_both_kernel_collision_codes(void) {
    const int codes[] = {EEXIST, IPSET_ERR_EXIST, EIO};
    const mt_err_t expected[] = {MT_ERR_EXIST, MT_ERR_EXIST, MT_ERR_IO};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        reset_io(); queue_ack(codes[i]);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        mt_ipset_params_t p = live_params(AF_INET);
        ASSERT_EQ(expected[i], nl->ops->create_exclusive(nl, "mts_collision_4", &p));
        ASSERT_EQ(1u, io.sends); ASSERT_EQ(1u, io.reads);
        mt_ipset_nl_free(nl);
    }
    PASS();
}

TEST unsupported_create_parameters_never_send_a_request(void) {
    reset_io();
    mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
    for (unsigned which = 0; which < 6; which++) {
        mt_ipset_params_t p = live_params(AF_INET);
        const char *name = "mts_private_4";
        switch (which) {
        case 0: p.revision = 1; break;
        case 1: p.family = AF_UNSPEC; break;
        case 2: p.hashsize = 0; break;
        case 3: p.maxelem = 0; break;
        case 4: memcpy(p.type, "hash:ip", sizeof("hash:ip")); break;
        case 5: name = "1234567890123456789012345678901234"; break;
        }
        ASSERT_EQ(MT_ERR_INVAL, nl->ops->create_exclusive(nl, name, &p));
    }
    ASSERT_EQ(0u, io.sends); ASSERT_EQ(0u, io.reads);
    mt_ipset_nl_free(nl);
    PASS();
}

TEST describe_requests_header_only_and_consumes_dump_completion(void) {
    reset_io();
    mt_ipset_params_t p = live_params(AF_INET6), out = {0};
    queue_header(&p); queue_done(); queue_ack(0);
    mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
    ASSERT_EQ(MT_OK, nl->ops->describe(nl, "mt_live_6", &out));
    ASSERT(request_header_matches(IPSET_CMD_LIST, NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP));
    attributes_t attrs; ASSERT(get_request_attrs(&attrs));
    ASSERT(is_u8(attrs.items[IPSET_ATTR_PROTOCOL], 6));
    ASSERT(is_string(attrs.items[IPSET_ATTR_SETNAME], "mt_live_6"));
    ASSERT(is_network_u32(attrs.items[IPSET_ATTR_FLAGS], IPSET_FLAG_LIST_HEADER));
    ASSERT_STR_EQ(p.type, out.type); ASSERT_EQ(p.family, out.family);
    ASSERT_EQ(p.revision, out.revision); ASSERT_EQ(p.default_timeout, out.default_timeout);
    ASSERT_EQ(p.hashsize, out.hashsize); ASSERT_EQ(p.maxelem, out.maxelem);
    ASSERT_EQ(2u, io.reads); ASSERT_EQ(2u, io.reply_index);
    uint32_t first_seq = ((const struct nlmsghdr *)io.sent.bytes)->nlmsg_seq;
    ASSERT_EQ(MT_OK, nl->ops->swap(nl, "mt_live_6", "mts_private_6"));
    ASSERT_EQ(first_seq + 1u, ((const struct nlmsghdr *)io.sent.bytes)->nlmsg_seq);
    ASSERT_EQ(3u, io.reads); ASSERT_EQ(io.reply_count, io.reply_index);
    mt_ipset_nl_free(nl); ASSERT(!io.invalid_socket_call);
    PASS();
}

TEST describe_does_not_publish_a_partial_or_ambiguous_header(void) {
    for (unsigned which = 0; which < 3; which++) {
        reset_io();
        mt_ipset_params_t p = live_params(AF_INET), out;
        memset(&out, 0xa5, sizeof(out));
        mt_ipset_params_t before; memcpy(&before, &out, sizeof(out));
        if (which == 0) {
            queue_header(&p); queue_ack(EIO);
        } else if (which == 1) {
            queue_header(&p); queue_header(&p); queue_done();
        } else {
            queue_done();
        }
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        ASSERT_EQ(which == 0 ? MT_ERR_IO : MT_ERR_PROTO, nl->ops->describe(nl, "mt_live_4", &out));
        ASSERT_EQ(io.reply_count, io.reply_index);
        ASSERT_EQ(0, memcmp(&before, &out, sizeof(out)));
        mt_ipset_nl_free(nl);
    }
    PASS();
}

TEST describe_requires_successful_uninterrupted_dump_completion(void) {
    const int codes[] = {EIO, ENOMEM, 0};
    const mt_err_t expected[] = {MT_ERR_IO, MT_ERR_NOMEM, MT_ERR_AGAIN};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        reset_io();
        mt_ipset_params_t p = live_params(AF_INET), out, before;
        memset(&out, 0xa5, sizeof(out)); memcpy(&before, &out, sizeof(out));
        queue_header(&p); queue_done_status(-codes[i], i == 2);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        ASSERT_EQ(expected[i], nl->ops->describe(nl, "mt_live_4", &out));
        ASSERT_EQ(2u, io.reads); ASSERT_EQ(io.reply_count, io.reply_index);
        ASSERT_EQ(0, memcmp(&before, &out, sizeof(out)));
        mt_ipset_nl_free(nl);
    }
    PASS();
}

TEST dump_acknowledgement_does_not_replace_completion(void) {
    for (unsigned which = 0; which < 2; which++) {
        reset_io();
        mt_ipset_params_t p = live_params(AF_INET), out, before;
        memset(&out, 0xa5, sizeof(out)); memcpy(&before, &out, sizeof(out));
        if (which == 0) { queue_ack(0); }
        queue_header(&p);
        if (which == 1) { queue_ack(0); }
        queue_done_status(which == 0 ? 0 : -EIO, false);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        ASSERT_EQ(which == 0 ? MT_OK : MT_ERR_IO, nl->ops->describe(nl, "mt_live_4", &out));
        ASSERT_EQ(3u, io.reads); ASSERT_EQ(io.reply_count, io.reply_index);
        if (which == 0) { ASSERT_STR_EQ("hash:net", out.type); }
        else { ASSERT_EQ(0, memcmp(&before, &out, sizeof(out))); }
        mt_ipset_nl_free(nl);
    }
    PASS();
}

TEST stale_ack_and_done_cannot_complete_a_new_request(void) {
    for (unsigned which = 0; which < 2; which++) {
        reset_io();
        mt_ipset_params_t p = live_params(AF_INET), out = {0};
        if (which == 0) { queue_ack(EIO); }
        else { queue_done_status(-EIO, false); }
        io.stale_replies[io.reply_count - 1] = true;
        queue_header(&p); queue_done();
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        ASSERT_EQ(MT_OK, nl->ops->describe(nl, "mt_live_4", &out));
        ASSERT_EQ(3u, io.reads); ASSERT_EQ(io.reply_count, io.reply_index);
        ASSERT_STR_EQ("hash:net", out.type); ASSERT_EQ(p.hashsize, out.hashsize);
        mt_ipset_nl_free(nl);
    }
    PASS();
}

TEST address_test_requests_only_read_only_host_membership_in_both_families(void) {
    const uint8_t lengths[] = {4, 16};
    const uint8_t ip[16] = {0x20,1,0x0d,0xb8,0,0,0,1,0,0,0,0,0,0,0,9};
    for (size_t i = 0; i < sizeof(lengths); i++) {
        reset_io(); queue_ack(0);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        bool member = false;
        const char *name = lengths[i] == 4 ? "mt_live_4" : "mt_live_6";
        ASSERT_EQ(MT_OK, nl->ops->test(nl, name, ip, lengths[i], &member)); ASSERT(member);
        ASSERT(request_header_matches(IPSET_CMD_TEST, NLM_F_REQUEST | NLM_F_ACK));
        attributes_t attrs; ASSERT(get_request_attrs(&attrs));
        ASSERT(is_u8(attrs.items[IPSET_ATTR_PROTOCOL], 6));
        ASSERT(is_string(attrs.items[IPSET_ATTR_SETNAME], name));
        const struct nlattr *data = attrs.items[IPSET_ATTR_DATA];
        ASSERT(data && (data->nla_type & NLA_F_NESTED));
        attributes_t nested = {0}; ASSERT(mnl_attr_parse_nested(data, collect_attr, &nested) >= 0);
        ASSERT(!nested.items[IPSET_ATTR_CIDR]); ASSERT(!nested.items[IPSET_ATTR_TIMEOUT]);
        const struct nlattr *address = nested.items[IPSET_ATTR_IP];
        ASSERT(address && (address->nla_type & NLA_F_NESTED));
        attributes_t value = {0}; ASSERT(mnl_attr_parse_nested(address, collect_attr, &value) >= 0);
        unsigned type = lengths[i] == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6;
        ASSERT(value.items[type] && (value.items[type]->nla_type & NLA_F_NET_BYTEORDER));
        ASSERT_EQ(lengths[i], mnl_attr_get_payload_len(value.items[type]));
        ASSERT_EQ(0, memcmp(ip, mnl_attr_get_payload(value.items[type]), lengths[i]));
        ASSERT_EQ(1u, io.sends); ASSERT_EQ(1u, io.reads);
        mt_ipset_nl_free(nl); ASSERT(!io.invalid_socket_call);
    }
    PASS();
}

TEST address_test_preserves_nonmembership_and_kernel_or_transport_errors(void) {
    const int codes[] = {IPSET_ERR_EXIST, ENOENT, EIO, IPSET_ERR_PROTOCOL};
    const mt_err_t errors[] = {MT_OK, MT_ERR_NOENT, MT_ERR_IO, MT_ERR_SYS};
    const uint8_t ip[] = {149,154,167,220};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        reset_io(); queue_ack(codes[i]);
        mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
        bool member = true;
        ASSERT_EQ(errors[i], nl->ops->test(nl, "mt_live_4", ip, 4, &member));
        ASSERT_FALSE(member);
        mt_ipset_nl_free(nl);
    }
    reset_io();
    mt_ipset_nl_t *nl = mt_ipset_nl_real_new(); ASSERT(nl);
    bool member = true;
    ASSERT_EQ(MT_ERR_IO, nl->ops->test(nl, "mt_live_4", ip, 4, &member)); ASSERT_FALSE(member);
    ASSERT_EQ(MT_ERR_INVAL, nl->ops->test(nl, "mt_live_4", ip, 5, &member));
    ASSERT_EQ(1u, io.sends); /* The invalid request never reaches the socket. */
    mt_ipset_nl_free(nl);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(swap_requests_ack_and_both_names);
    RUN_TEST(exclusive_create_preserves_live_parameters_and_wire_byte_order);
    RUN_TEST(exclusive_create_reports_both_kernel_collision_codes);
    RUN_TEST(unsupported_create_parameters_never_send_a_request);
    RUN_TEST(describe_requests_header_only_and_consumes_dump_completion);
    RUN_TEST(describe_does_not_publish_a_partial_or_ambiguous_header);
    RUN_TEST(describe_requires_successful_uninterrupted_dump_completion);
    RUN_TEST(dump_acknowledgement_does_not_replace_completion);
    RUN_TEST(stale_ack_and_done_cannot_complete_a_new_request);
    RUN_TEST(address_test_requests_only_read_only_host_membership_in_both_families);
    RUN_TEST(address_test_preserves_nonmembership_and_kernel_or_transport_errors);
    GREATEST_MAIN_END();
}
