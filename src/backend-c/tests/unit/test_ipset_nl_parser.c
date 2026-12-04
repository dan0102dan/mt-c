#include "greatest.h"

#include <arpa/inet.h>
#include <libmnl/libmnl.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/ipset_nl_parser.h"

static void put_entry(struct nlmsghdr *nlh, const uint8_t *addr, uint8_t iplen, uint8_t cidr,
                      uint32_t timeout) {
    struct nlattr *data = mnl_attr_nest_start(nlh, IPSET_ATTR_DATA);
    struct nlattr *ip = mnl_attr_nest_start(nlh, IPSET_ATTR_IP);
    uint16_t addr_type = iplen == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6;
    /* Kernel LIST replies do not set NLA_F_NET_BYTEORDER on the address
     * child, even though ADD/DEL requests do. This matches the on-device
     * wire dump instead of reusing the request shape. */
    mnl_attr_put(nlh, addr_type, iplen, addr);
    mnl_attr_nest_end(nlh, ip);
    mnl_attr_put_u8(nlh, IPSET_ATTR_CIDR, cidr);
    mnl_attr_put_u32(nlh, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(timeout));
    mnl_attr_nest_end(nlh, data);
}

static struct nlmsghdr *list_message(uint8_t *buf, const uint8_t *addr, uint8_t iplen,
                                    uint8_t cidr, uint32_t timeout) {
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(nlh, sizeof(*nfg));
    nfg->nfgen_family = AF_NETLINK;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = 0;

    struct nlattr *adt = mnl_attr_nest_start(nlh, IPSET_ATTR_ADT);
    put_entry(nlh, addr, iplen, cidr, timeout);
    mnl_attr_nest_end(nlh, adt);
    return nlh;
}

TEST parses_nested_ipv4_entry(void) {
    uint8_t buf[512] = {0};
    const uint8_t addr[4] = {192, 0, 2, 128};
    struct nlmsghdr *nlh = list_message(buf, addr, 4, 25, 123);

    mt_ipset_entry4_t *out4 = NULL;
    mt_ipset_entry6_t *out6 = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_ipset_nl_parse_list_message(nlh, 4, &out4, &out6, &n));
    ASSERT_EQ(1u, (unsigned)n);
    ASSERT(out4 != NULL);
    ASSERT(out6 == NULL);
    ASSERT_EQ(0, memcmp(addr, out4[0].subnet.addr, sizeof(addr)));
    ASSERT_EQ(25, out4[0].subnet.cidr);
    ASSERT(out4[0].has_timeout);
    ASSERT_EQ(123u, (unsigned)out4[0].timeout);

    free(out4);
    PASS();
}

TEST parses_nested_ipv6_entry(void) {
    uint8_t buf[512] = {0};
    const uint8_t addr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                              0,    0,    0,    0,    0, 0, 0, 1};
    struct nlmsghdr *nlh = list_message(buf, addr, 16, 64, 0);

    mt_ipset_entry4_t *out4 = NULL;
    mt_ipset_entry6_t *out6 = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_ipset_nl_parse_list_message(nlh, 16, &out4, &out6, &n));
    ASSERT_EQ(1u, (unsigned)n);
    ASSERT(out4 == NULL);
    ASSERT(out6 != NULL);
    ASSERT_EQ(0, memcmp(addr, out6[0].subnet.addr, sizeof(addr)));
    ASSERT_EQ(64, out6[0].subnet.cidr);
    /* Kernel timeout zero represents a permanent entry. */
    ASSERT_FALSE(out6[0].has_timeout);
    ASSERT_EQ(0u, (unsigned)out6[0].timeout);

    free(out6);
    PASS();
}

TEST parses_every_ipv4_entry_in_a_kernel_dump(void) {
    uint8_t buf[512] = {0};
    const uint8_t addr1[4] = {192, 0, 2, 1};
    const uint8_t addr2[4] = {198, 51, 100, 2};

    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(nlh, sizeof(*nfg));
    nfg->nfgen_family = AF_NETLINK;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = 0;
    struct nlattr *adt = mnl_attr_nest_start(nlh, IPSET_ATTR_ADT);
    put_entry(nlh, addr1, 4, 32, 100);
    put_entry(nlh, addr2, 4, 24, 200);
    mnl_attr_nest_end(nlh, adt);

    mt_ipset_entry4_t *out4 = NULL;
    mt_ipset_entry6_t *out6 = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_ipset_nl_parse_list_message(nlh, 4, &out4, &out6, &n));
    ASSERT_EQ(2u, (unsigned)n);
    ASSERT(out4 != NULL);
    ASSERT(out6 == NULL);
    ASSERT_EQ(0, memcmp(addr1, out4[0].subnet.addr, sizeof(addr1)));
    ASSERT_EQ(32, out4[0].subnet.cidr);
    ASSERT_EQ(0, memcmp(addr2, out4[1].subnet.addr, sizeof(addr2)));
    ASSERT_EQ(24, out4[1].subnet.cidr);

    free(out4);
    PASS();
}

TEST ignores_invalid_or_wrong_family_rows_without_fabricating_addresses(void) {
    for (unsigned which = 0; which < 4; which++) {
        uint8_t buf[512] = {0};
        struct nlmsghdr *h = mnl_nlmsg_put_header(buf);
        (void)mnl_nlmsg_put_extra_header(h, sizeof(struct nfgenmsg));
        struct nlattr *adt = mnl_attr_nest_start(h, IPSET_ATTR_ADT);
        struct nlattr *row = mnl_attr_nest_start(h, IPSET_ATTR_DATA);
        if (which != 0) {
            struct nlattr *ip = mnl_attr_nest_start(h, IPSET_ATTR_IP);
            uint8_t bytes[16] = {192, 0, 2, 1};
            mnl_attr_put(h, which == 1 ? IPSET_ATTR_IPADDR_IPV6 : IPSET_ATTR_IPADDR_IPV4,
                         which == 1 ? 16u : which == 2 ? 3u : 4u, bytes);
            mnl_attr_nest_end(h, ip);
        }
        mnl_attr_put_u8(h, IPSET_ATTR_CIDR, which == 3 ? 33 : 32);
        mnl_attr_nest_end(h, row); mnl_attr_nest_end(h, adt);
        mt_ipset_entry4_t *a = NULL; mt_ipset_entry6_t *b = NULL; size_t n = 99;
        ASSERT_EQ(MT_OK, mt_ipset_nl_parse_list_message(h, 4, &a, &b, &n));
        ASSERT_EQ(0u, n); ASSERT(!a); ASSERT(!b);
    }
    PASS();
}

static struct nlmsghdr *header_message(uint8_t *buf, uint8_t family, uint8_t revision,
                                        bool maxelem, bool byteorder) {
    struct nlmsghdr *h = mnl_nlmsg_put_header(buf);
    (void)mnl_nlmsg_put_extra_header(h, sizeof(struct nfgenmsg));
    mnl_attr_put_strz(h, IPSET_ATTR_TYPENAME, "hash:net");
    mnl_attr_put_u8(h, IPSET_ATTR_FAMILY, family);
    mnl_attr_put_u8(h, IPSET_ATTR_REVISION, revision);
    struct nlattr *data = mnl_attr_nest_start(h, IPSET_ATTR_DATA);
    mnl_attr_put_u32(h, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(300));
    mnl_attr_put_u32(h, IPSET_ATTR_HASHSIZE | NLA_F_NET_BYTEORDER, htonl(4096));
    if (maxelem) {
        mnl_attr_put_u32(h, (uint16_t)(IPSET_ATTR_MAXELEM | (byteorder ? NLA_F_NET_BYTEORDER : 0)),
                           htonl(123456));
    }
    mnl_attr_nest_end(h, data);
    return h;
}

TEST header_clone_preserves_network_order_family_timeout_and_capacity(void) {
    const uint8_t families[] = {AF_INET, AF_INET6};
    for (size_t i = 0; i < 2; i++) {
        uint8_t buf[512] = {0}; mt_ipset_params_t p;
        struct nlmsghdr *h = header_message(buf, families[i], 0, true, true);
        ASSERT_EQ(MT_OK, mt_ipset_nl_parse_header_message(h, &p));
        ASSERT_STR_EQ("hash:net", p.type); ASSERT_EQ(families[i], p.family);
        ASSERT_EQ(0u, p.revision); ASSERT_EQ(300u, p.default_timeout);
        ASSERT_EQ(4096u, p.hashsize); ASSERT_EQ(123456u, p.maxelem);
    }
    PASS();
}

TEST incomplete_or_unsupported_header_never_uses_silent_defaults(void) {
    uint8_t buf[512] = {0}; mt_ipset_params_t p;
    ASSERT_EQ(MT_ERR_PROTO, mt_ipset_nl_parse_header_message(header_message(buf, AF_INET, 0, false, true), &p));
    memset(buf, 0, sizeof(buf));
    ASSERT_EQ(MT_ERR_PROTO, mt_ipset_nl_parse_header_message(header_message(buf, AF_INET, 0, true, false), &p));
    memset(buf, 0, sizeof(buf));
    ASSERT_EQ(MT_ERR_STATE, mt_ipset_nl_parse_header_message(header_message(buf, AF_INET, 7, true, true), &p));
    memset(buf, 0, sizeof(buf));
    ASSERT_EQ(MT_ERR_STATE, mt_ipset_nl_parse_header_message(header_message(buf, AF_UNSPEC, 0, true, true), &p));
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *h = header_message(buf, AF_INET, 0, true, true);
    mnl_attr_put_u8(h, IPSET_ATTR_FAMILY, AF_INET);
    ASSERT_EQ(MT_ERR_PROTO, mt_ipset_nl_parse_header_message(h, &p));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(header_clone_preserves_network_order_family_timeout_and_capacity);
    RUN_TEST(incomplete_or_unsupported_header_never_uses_silent_defaults);
    RUN_TEST(ignores_invalid_or_wrong_family_rows_without_fabricating_addresses);
    RUN_TEST(parses_nested_ipv4_entry);
    RUN_TEST(parses_nested_ipv6_entry);
    RUN_TEST(parses_every_ipv4_entry_in_a_kernel_dump);
    GREATEST_MAIN_END();
}
