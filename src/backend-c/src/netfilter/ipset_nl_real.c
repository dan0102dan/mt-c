/* Real ipset transport: hand-built NFNETLINK/NFNL_SUBSYS_IPSET messages
 * over libmnl (spec: no libnetfilter_ipset dependency, no shell-exec for
 * ipset -- see ipset.h for wire-format provenance and the kernel-test seam).
 */
#include "magitrickle/ipset.h"
#include "magitrickle/ipset_nl_parser.h"
#include "magitrickle/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <libmnl/libmnl.h>
#include <limits.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Pinned to match what github.com/vishvananda/netlink actually sends
 * (nl.IPSET_PROTOCOL = 6), not the current kernel UAPI header's
 * IPSET_PROTOCOL (7) -- see ipset.h. */
#define MT_IPSET_PROTOCOL 6

#define MT_IPSET_REQBUF 1024  /* set names are <=32 bytes; commands are small and fixed-shape */
#define MT_IPSET_RECVBUF 8192 /* matches libmnl's own MNL_SOCKET_BUFFER_SIZE guidance */

typedef struct nl_real {
    mt_ipset_nl_t base;
    struct mnl_socket *nl;
    uint32_t seq;
} nl_real_t;

static struct nlmsghdr *put_header(uint8_t *buf, uint16_t cmd, uint16_t flags, uint32_t seq) {
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = (uint16_t)(cmd | (NFNL_SUBSYS_IPSET << 8));
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;

    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(nlh, sizeof(*nfg));
    nfg->nfgen_family = AF_NETLINK; /* matches Go: NfgenFamily = unix.AF_NETLINK */
    nfg->version = NFNETLINK_V0;
    nfg->res_id = 0;

    mnl_attr_put_u8(nlh, IPSET_ATTR_PROTOCOL, MT_IPSET_PROTOCOL);
    return nlh;
}

static uint16_t ipset_flags(uint16_t cmd) {
    switch (cmd) {
    case IPSET_CMD_CREATE:
        return NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    case IPSET_CMD_SWAP:
    case IPSET_CMD_DESTROY:
    case IPSET_CMD_ADD:
    case IPSET_CMD_DEL:
    case IPSET_CMD_TEST:
        return NLM_F_REQUEST | NLM_F_ACK;
    case IPSET_CMD_LIST:
        return NLM_F_REQUEST | NLM_F_ACK | NLM_F_ROOT | NLM_F_MATCH;
    default:
        return NLM_F_REQUEST;
    }
}

/* Sends nlh and processes the reply stream. For ACK-style commands
 * (create/destroy/add/del) *out_code receives the ack code: 0 on
 * success, otherwise the positive magnitude of the (negative) errno the
 * kernel returned (which for ipset can be a plain errno like ENOENT, or
 * an extended IPSET_ERR_* >= IPSET_ERR_PRIVATE). For dump commands
 * (list), pass msg_cb to receive every non-error/non-done message;
 * *out_code stays 0 unless the kernel itself returned an error. */
static mt_err_t nl_execute(nl_real_t *r, struct nlmsghdr *nlh, int *out_code,
                          void (*msg_cb)(const struct nlmsghdr *, void *), void *cb_ud) {
    *out_code = 0;
    const bool dump = (nlh->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    const uint32_t seq = nlh->nlmsg_seq;
    ssize_t sent;
    do { sent = mnl_socket_sendto(r->nl, nlh, nlh->nlmsg_len); }
    while (sent < 0 && errno == EINTR);
    if (sent < 0) { return mt_err_from_errno(errno); }
    if ((size_t)sent != nlh->nlmsg_len) { return MT_ERR_IO; }

    uint8_t buf[MT_IPSET_RECVBUF];
    for (;;) {
        ssize_t ret;
        do { ret = mnl_socket_recvfrom(r->nl, buf, sizeof(buf)); }
        while (ret < 0 && errno == EINTR);
        if (ret < 0) { return mt_err_from_errno(errno); }
        if (ret == 0) { return MT_ERR_PROTO; }

        int len = (int)ret;
        struct nlmsghdr *h = (struct nlmsghdr *)buf;
        while (mnl_nlmsg_ok(h, len)) {
            /* An interrupted dump/previous ACK may still be queued. It must
             * neither complete this transaction nor contribute its rows. */
            if (h->nlmsg_seq != seq) { h = mnl_nlmsg_next(h, &len); continue; }
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) { return MT_ERR_AGAIN; }
            if (h->nlmsg_type == NLMSG_ERROR) {
                if (mnl_nlmsg_get_payload_len(h) < sizeof(struct nlmsgerr)) { return MT_ERR_PROTO; }
                const struct nlmsgerr *e = mnl_nlmsg_get_payload(h);
                if (e->error == INT_MIN) { return MT_ERR_PROTO; }
                *out_code = e->error < 0 ? -e->error : e->error;
                if (*out_code != 0 || !dump) { return MT_OK; }
                /* A success ACK acknowledges a dump request, not completion.
                 * Consume its DONE (including a late error) before publishing. */
            } else if (h->nlmsg_type == NLMSG_DONE) {
                if (!dump || mnl_nlmsg_get_payload_len(h) < sizeof(int)) { return MT_ERR_PROTO; }
                int status; memcpy(&status, mnl_nlmsg_get_payload(h), sizeof(status));
                if (status == INT_MIN) { return MT_ERR_PROTO; }
                *out_code = status < 0 ? -status : status;
                return MT_OK;
            } else if (h->nlmsg_type == NLMSG_OVERRUN) {
                return MT_ERR_IO;
            } else if (h->nlmsg_type != NLMSG_NOOP) {
                if (!dump || h->nlmsg_type != nlh->nlmsg_type) { return MT_ERR_PROTO; }
                if (msg_cb) { msg_cb(h, cb_ud); }
            }
            h = mnl_nlmsg_next(h, &len);
        }
        if (len != 0) { return MT_ERR_PROTO; }
    }
}

static mt_err_t real_create(mt_ipset_nl_t *self, const char *name, int family,
                            uint32_t default_timeout) {
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh =
        put_header(buf, IPSET_CMD_CREATE, ipset_flags(IPSET_CMD_CREATE), ++r->seq);
    mnl_attr_put_strz(nlh, IPSET_ATTR_SETNAME, name);
    mnl_attr_put_strz(nlh, IPSET_ATTR_TYPENAME, "hash:net");
    mnl_attr_put_u8(nlh, IPSET_ATTR_REVISION, 0); /* matches Go: no revision table for hash:net -> 0 */
    mnl_attr_put_u8(nlh, IPSET_ATTR_FAMILY, (uint8_t)family);

    struct nlattr *data = mnl_attr_nest_start(nlh, IPSET_ATTR_DATA);
    mnl_attr_put_u32(nlh, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(default_timeout));
    mnl_attr_nest_end(nlh, data);

    int code = 0;
    mt_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    if (code == 0) { return MT_OK; }
    return mt_err_from_errno(code);
}

/* Staging creation is exclusive: never adopt or delete a colliding set. */
static mt_err_t real_create_exclusive(mt_ipset_nl_t *self, const char *name,
                                      const mt_ipset_params_t *p) {
    if (strlen(name) >= MT_IPSET_NAME_SIZE || strcmp(p->type, "hash:net") ||
        p->revision != 0 || (p->family != AF_INET && p->family != AF_INET6) ||
        !p->hashsize || !p->maxelem) { return MT_ERR_INVAL; }
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF] = {0};
    struct nlmsghdr *h = put_header(buf, IPSET_CMD_CREATE,
                                      ipset_flags(IPSET_CMD_CREATE) | NLM_F_EXCL, ++r->seq);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME, name);
    mnl_attr_put_strz(h, IPSET_ATTR_TYPENAME, p->type);
    mnl_attr_put_u8(h, IPSET_ATTR_REVISION, p->revision);
    mnl_attr_put_u8(h, IPSET_ATTR_FAMILY, p->family);
    struct nlattr *data = mnl_attr_nest_start(h, IPSET_ATTR_DATA);
    mnl_attr_put_u32(h, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(p->default_timeout));
    mnl_attr_put_u32(h, IPSET_ATTR_HASHSIZE | NLA_F_NET_BYTEORDER, htonl(p->hashsize));
    mnl_attr_put_u32(h, IPSET_ATTR_MAXELEM | NLA_F_NET_BYTEORDER, htonl(p->maxelem));
    mnl_attr_nest_end(h, data);
    int code = 0;
    mt_err_t err = nl_execute(r, h, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    if (code == EEXIST || code == IPSET_ERR_EXIST) { return MT_ERR_EXIST; }
    return code ? mt_err_from_errno(code) : MT_OK;
}

static mt_err_t real_swap(mt_ipset_nl_t *self, const char *name, const char *other) {
    if (strlen(name) >= MT_IPSET_NAME_SIZE || strlen(other) >= MT_IPSET_NAME_SIZE) {
        return MT_ERR_INVAL;
    }
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF] = {0};
    struct nlmsghdr *h = put_header(buf, IPSET_CMD_SWAP, ipset_flags(IPSET_CMD_SWAP), ++r->seq);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME, name);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME2, other);
    int code = 0;
    mt_err_t err = nl_execute(r, h, &code, NULL, NULL);
    return err != MT_OK ? err : code ? mt_err_from_errno(code) : MT_OK;
}

typedef struct header_ctx {
    mt_ipset_params_t params;
    unsigned seen;
    mt_err_t err;
} header_ctx_t;

static int header_data_cb(const struct nlattr *attr, void *ud) {
    header_ctx_t *ctx = ud;
    uint32_t *field = NULL; unsigned bit = 0;
    switch (mnl_attr_get_type(attr)) {
    case IPSET_ATTR_TIMEOUT: field = &ctx->params.default_timeout; bit = 8; break;
    case IPSET_ATTR_HASHSIZE: field = &ctx->params.hashsize; bit = 16; break;
    case IPSET_ATTR_MAXELEM: field = &ctx->params.maxelem; bit = 32; break;
    default: return MNL_CB_OK;
    }
    if ((ctx->seen & bit) || mnl_attr_validate(attr, MNL_TYPE_U32) != 0 ||
        !(attr->nla_type & NLA_F_NET_BYTEORDER)) { return MNL_CB_ERROR; }
    *field = ntohl(mnl_attr_get_u32(attr)); ctx->seen |= bit;
    return MNL_CB_OK;
}

static int header_attr_cb(const struct nlattr *attr, void *ud) {
    header_ctx_t *ctx = ud;
    switch (mnl_attr_get_type(attr)) {
    case IPSET_ATTR_TYPENAME:
        if ((ctx->seen & 1u) || mnl_attr_validate(attr, MNL_TYPE_NUL_STRING) != 0 ||
            mnl_attr_get_payload_len(attr) > sizeof(ctx->params.type) ||
            strlen(mnl_attr_get_str(attr)) + 1 != mnl_attr_get_payload_len(attr)) { return MNL_CB_ERROR; }
        memcpy(ctx->params.type, mnl_attr_get_str(attr), mnl_attr_get_payload_len(attr));
        ctx->seen |= 1; break;
    case IPSET_ATTR_FAMILY:
        if ((ctx->seen & 2u) || mnl_attr_validate(attr, MNL_TYPE_U8) != 0) { return MNL_CB_ERROR; }
        ctx->params.family = mnl_attr_get_u8(attr); ctx->seen |= 2; break;
    case IPSET_ATTR_REVISION:
        if ((ctx->seen & 4u) || mnl_attr_validate(attr, MNL_TYPE_U8) != 0) { return MNL_CB_ERROR; }
        ctx->params.revision = mnl_attr_get_u8(attr); ctx->seen |= 4; break;
    case IPSET_ATTR_DATA:
        if ((ctx->seen & 64u) || !(attr->nla_type & NLA_F_NESTED) ||
            mnl_attr_validate(attr, MNL_TYPE_NESTED) != 0) { return MNL_CB_ERROR; }
        ctx->seen |= 64u;
        return mnl_attr_parse_nested(attr, header_data_cb, ctx);
    default: break;
    }
    return MNL_CB_OK;
}

mt_err_t mt_ipset_nl_parse_header_message(const struct nlmsghdr *h, mt_ipset_params_t *out) {
    if (!h || !out || h->nlmsg_len < sizeof(*h) + sizeof(struct nfgenmsg)) { return MT_ERR_PROTO; }
    header_ctx_t ctx = {0};
    if (mnl_attr_parse(h, sizeof(struct nfgenmsg), header_attr_cb, &ctx) < 0 || ctx.seen != 127) {
        return MT_ERR_PROTO;
    }
    /* These are exactly the sets this backend creates. Refuse an externally
     * replaced set with extensions/revision we cannot reproduce faithfully. */
    if (strcmp(ctx.params.type, "hash:net") || ctx.params.revision != 0 ||
        (ctx.params.family != AF_INET && ctx.params.family != AF_INET6) ||
        !ctx.params.hashsize || !ctx.params.maxelem) { return MT_ERR_STATE; }
    *out = ctx.params;
    return MT_OK;
}

static void header_msg_cb(const struct nlmsghdr *h, void *ud) {
    header_ctx_t *ctx = ud;
    ctx->err = mt_ipset_nl_parse_header_message(h, &ctx->params);
    ctx->seen++;
}

static mt_err_t real_describe(mt_ipset_nl_t *self, const char *name, mt_ipset_params_t *out) {
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF] = {0};
    struct nlmsghdr *h = put_header(buf, IPSET_CMD_LIST, ipset_flags(IPSET_CMD_LIST), ++r->seq);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME, name);
    mnl_attr_put_u32(h, IPSET_ATTR_FLAGS | NLA_F_NET_BYTEORDER, htonl(IPSET_FLAG_LIST_HEADER));
    header_ctx_t ctx = {0}; int code = 0;
    mt_err_t err = nl_execute(r, h, &code, header_msg_cb, &ctx);
    if (err != MT_OK) { return err; }
    if (code) { return mt_err_from_errno(code); }
    if (ctx.err != MT_OK) { return ctx.err; }
    if (ctx.seen != 1) { return MT_ERR_PROTO; }
    *out = ctx.params;
    return MT_OK;
}

static mt_err_t real_destroy(mt_ipset_nl_t *self, const char *name) {
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh =
        put_header(buf, IPSET_CMD_DESTROY, ipset_flags(IPSET_CMD_DESTROY), ++r->seq);
    mnl_attr_put_strz(nlh, IPSET_ATTR_SETNAME, name);

    int code = 0;
    mt_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    if (code == 0 || code == ENOENT) { return MT_OK; } /* matches Go's os.IsNotExist swallow */
    return mt_err_from_errno(code);
}

static mt_err_t real_add(mt_ipset_nl_t *self, const char *name, const uint8_t *ip, uint8_t iplen,
                         uint8_t cidr, bool has_timeout, uint32_t timeout, bool replace) {
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF];
    memset(buf, 0, sizeof(buf));

    uint16_t flags = ipset_flags(IPSET_CMD_ADD);
    if (!replace) { flags |= NLM_F_EXCL; }

    struct nlmsghdr *nlh = put_header(buf, IPSET_CMD_ADD, flags, ++r->seq);
    mnl_attr_put_strz(nlh, IPSET_ATTR_SETNAME, name);

    struct nlattr *data = mnl_attr_nest_start(nlh, IPSET_ATTR_DATA);
    if (has_timeout) {
        mnl_attr_put_u32(nlh, IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER, htonl(timeout));
    }
    struct nlattr *ipattr = mnl_attr_nest_start(nlh, IPSET_ATTR_IP);
    uint16_t addr_type = (uint16_t)((iplen == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6) |
                                    NLA_F_NET_BYTEORDER);
    mnl_attr_put(nlh, addr_type, iplen, ip);
    mnl_attr_nest_end(nlh, ipattr);
    if (cidr != 0) { mnl_attr_put_u8(nlh, IPSET_ATTR_CIDR, cidr); }
    mnl_attr_put_u32(nlh, IPSET_ATTR_LINENO | NLA_F_NET_BYTEORDER, htonl(0));
    mnl_attr_nest_end(nlh, data);

    int code = 0;
    mt_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    if (code == 0) { return MT_OK; }
    return mt_err_from_errno(code);
}

static mt_err_t real_del(mt_ipset_nl_t *self, const char *name, const uint8_t *ip, uint8_t iplen,
                         uint8_t cidr) {
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = put_header(buf, IPSET_CMD_DEL, ipset_flags(IPSET_CMD_DEL), ++r->seq);
    mnl_attr_put_strz(nlh, IPSET_ATTR_SETNAME, name);

    struct nlattr *data = mnl_attr_nest_start(nlh, IPSET_ATTR_DATA);
    struct nlattr *ipattr = mnl_attr_nest_start(nlh, IPSET_ATTR_IP);
    uint16_t addr_type = (uint16_t)((iplen == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6) |
                                    NLA_F_NET_BYTEORDER);
    mnl_attr_put(nlh, addr_type, iplen, ip);
    mnl_attr_nest_end(nlh, ipattr);
    if (cidr != 0) { mnl_attr_put_u8(nlh, IPSET_ATTR_CIDR, cidr); }
    mnl_attr_put_u32(nlh, IPSET_ATTR_LINENO | NLA_F_NET_BYTEORDER, htonl(0));
    mnl_attr_nest_end(nlh, data);

    int code = 0;
    mt_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    if (code == 0 || code == IPSET_ERR_EXIST) { return MT_OK; } /* matches Go's IPSET_ERR_EXIST swallow */
    return mt_err_from_errno(code);
}

static mt_err_t real_test(mt_ipset_nl_t *self, const char *name, const uint8_t *ip,
                          uint8_t iplen, bool *out) {
    if (!out) { return MT_ERR_INVAL; }
    *out = false;
    if (!name || !ip || (iplen != 4 && iplen != 16) ||
        strlen(name) >= MT_IPSET_NAME_SIZE) { return MT_ERR_INVAL; }
    nl_real_t *r = (nl_real_t *)self;
    uint8_t buf[MT_IPSET_REQBUF] = {0};
    struct nlmsghdr *h = put_header(buf, IPSET_CMD_TEST, ipset_flags(IPSET_CMD_TEST), ++r->seq);
    mnl_attr_put_strz(h, IPSET_ATTR_SETNAME, name);
    struct nlattr *data = mnl_attr_nest_start(h, IPSET_ATTR_DATA);
    struct nlattr *ipattr = mnl_attr_nest_start(h, IPSET_ATTR_IP);
    uint16_t type = (uint16_t)((iplen == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6) |
                                NLA_F_NET_BYTEORDER);
    mnl_attr_put(h, type, iplen, ip);
    mnl_attr_nest_end(h, ipattr);
    /* Omit CIDR: kernel hash:net tests all containing prefixes for a host. */
    mnl_attr_nest_end(h, data);
    int code = 0;
    mt_err_t err = nl_execute(r, h, &code, NULL, NULL);
    if (err != MT_OK) { return err; }
    /* TEST's negative membership ACK is IPSET_ERR_EXIST. ENOENT instead
     * means that the set itself disappeared and must remain a query error. */
    if (code == IPSET_ERR_EXIST) { return MT_OK; }
    if (code != 0) { return mt_err_from_errno(code); }
    *out = true;
    return MT_OK;
}

/* ---- LIST: parse the dump into (subnet, timeout) entries ---------------- */

typedef struct list_ctx {
    uint8_t iplen; /* 4 or 16 */
    mt_ipset_entry4_t *out4;
    mt_ipset_entry6_t *out6;
    size_t n, cap;
    bool oom;
} list_ctx_t;

static bool list_ctx_grow(list_ctx_t *ctx) {
    if (ctx->n + 1 <= ctx->cap) { return true; }
    size_t newcap = ctx->cap == 0 ? 16 : ctx->cap * 2;
    if (ctx->iplen == 4) {
        mt_ipset_entry4_t *tmp = realloc(ctx->out4, newcap * sizeof(*tmp));
        if (!tmp) { return false; }
        ctx->out4 = tmp;
    } else {
        mt_ipset_entry6_t *tmp = realloc(ctx->out6, newcap * sizeof(*tmp));
        if (!tmp) { return false; }
        ctx->out6 = tmp;
    }
    ctx->cap = newcap;
    return true;
}

typedef struct entry_fields {
    uint8_t address[16], iplen, cidr;
    uint32_t timeout;
    bool has_address, has_timeout;
} entry_fields_t;

static int parse_ip_attr_cb(const struct nlattr *attr, void *ud) {
    entry_fields_t *e = ud;
    uint16_t expected = e->iplen == 4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6;
    if (mnl_attr_get_type(attr) != expected) { return MNL_CB_OK; }
    if (mnl_attr_validate2(attr, MNL_TYPE_BINARY, e->iplen) != 0 ||
        mnl_attr_get_payload_len(attr) != e->iplen) { return MNL_CB_ERROR; }
    memcpy(e->address, mnl_attr_get_payload(attr), e->iplen);
    e->has_address = true;
    return MNL_CB_OK;
}

static int entry_field_cb(const struct nlattr *attr, void *ud) {
    entry_fields_t *e = ud;
    switch (mnl_attr_get_type(attr)) {
    case IPSET_ATTR_IP:
        /* get_type strips flags; the wire NESTED bit belongs to nla_type. */
        if (!(attr->nla_type & NLA_F_NESTED) ||
            mnl_attr_validate(attr, MNL_TYPE_NESTED) != 0) { return MNL_CB_ERROR; }
        return mnl_attr_parse_nested(attr, parse_ip_attr_cb, e);
    case IPSET_ATTR_CIDR:
        if (mnl_attr_validate(attr, MNL_TYPE_U8) != 0) { return MNL_CB_ERROR; }
        e->cidr = mnl_attr_get_u8(attr);
        if (e->cidr > (e->iplen == 4 ? 32u : 128u)) { return MNL_CB_ERROR; }
        break;
    case IPSET_ATTR_TIMEOUT:
        if (mnl_attr_validate(attr, MNL_TYPE_U32) != 0) { return MNL_CB_ERROR; }
        e->timeout = ntohl(mnl_attr_get_u32(attr));
        e->has_timeout = e->timeout != 0; /* zero is permanent */
        break;
    default:
        break;
    }
    return MNL_CB_OK;
}

static int list_entry_cb(const struct nlattr *attr, void *ud) {
    list_ctx_t *ctx = ud;
    if (mnl_attr_get_type(attr) != IPSET_ATTR_DATA ||
        !(attr->nla_type & NLA_F_NESTED)) { return MNL_CB_OK; }
    entry_fields_t e = {.iplen = ctx->iplen, .cidr = ctx->iplen == 4 ? 32 : 128};
    if (mnl_attr_validate(attr, MNL_TYPE_NESTED) != 0 ||
        mnl_attr_parse_nested(attr, entry_field_cb, &e) < 0 || !e.has_address) {
        return MNL_CB_OK; /* Never synthesize an all-zero address from invalid data. */
    }
    if (!list_ctx_grow(ctx)) { ctx->oom = true; return MNL_CB_ERROR; }
    if (ctx->iplen == 4) {
        mt_ipset_entry4_t *out = &ctx->out4[ctx->n++];
        memcpy(out->subnet.addr, e.address, 4); out->subnet.cidr = e.cidr;
        out->has_timeout = e.has_timeout; out->timeout = e.timeout;
    } else {
        mt_ipset_entry6_t *out = &ctx->out6[ctx->n++];
        memcpy(out->subnet.addr, e.address, 16); out->subnet.cidr = e.cidr;
        out->has_timeout = e.has_timeout; out->timeout = e.timeout;
    }
    return MNL_CB_OK;
}

static int list_attr_cb(const struct nlattr *attr, void *ud) {
    if (mnl_attr_get_type(attr) != IPSET_ATTR_ADT ||
        !(attr->nla_type & NLA_F_NESTED)) { return MNL_CB_OK; }
    if (mnl_attr_validate(attr, MNL_TYPE_NESTED) != 0) { return MNL_CB_ERROR; }
    return mnl_attr_parse_nested(attr, list_entry_cb, ud);
}

static void list_msg_cb(const struct nlmsghdr *h, void *ud) {
    list_ctx_t *ctx = ud;
    if (ctx->oom || h->nlmsg_len < sizeof(*h) + sizeof(struct nfgenmsg)) { return; }
    (void)mnl_attr_parse(h, sizeof(struct nfgenmsg), list_attr_cb, ctx);
}

mt_err_t mt_ipset_nl_parse_list_message(const struct nlmsghdr *h, uint8_t iplen,
                                        mt_ipset_entry4_t **out4, mt_ipset_entry6_t **out6,
                                        size_t *out_n) {
    if (!h || (iplen != 4 && iplen != 16) || !out4 || !out6 || !out_n) {
        return MT_ERR_INVAL;
    }

    *out4 = NULL;
    *out6 = NULL;
    *out_n = 0;

    list_ctx_t ctx = {.iplen = iplen};
    list_msg_cb(h, &ctx);
    if (ctx.oom) {
        free(ctx.out4);
        free(ctx.out6);
        return MT_ERR_NOMEM;
    }

    *out4 = ctx.out4;
    *out6 = ctx.out6;
    *out_n = ctx.n;
    return MT_OK;
}

static mt_err_t real_list(nl_real_t *r, const char *name, uint8_t iplen, mt_ipset_entry4_t **out4,
                          mt_ipset_entry6_t **out6, size_t *out_n) {
    uint8_t buf[MT_IPSET_REQBUF];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = put_header(buf, IPSET_CMD_LIST, ipset_flags(IPSET_CMD_LIST), ++r->seq);
    mnl_attr_put_strz(nlh, IPSET_ATTR_SETNAME, name);

    list_ctx_t ctx = {0};
    ctx.iplen = iplen;

    int code = 0;
    mt_err_t err = nl_execute(r, nlh, &code, list_msg_cb, &ctx);
    if (err != MT_OK) {
        free(ctx.out4);
        free(ctx.out6);
        return err;
    }
    if (ctx.oom) {
        free(ctx.out4);
        free(ctx.out6);
        return MT_ERR_NOMEM;
    }
    if (code != 0) {
        free(ctx.out4);
        free(ctx.out6);
        return mt_err_from_errno(code);
    }

    *out4 = ctx.out4;
    *out6 = ctx.out6;
    *out_n = ctx.n;
    return MT_OK;
}

static mt_err_t real_list4(mt_ipset_nl_t *self, const char *name, mt_ipset_entry4_t **out,
                           size_t *out_n) {
    nl_real_t *r = (nl_real_t *)self;
    mt_ipset_entry6_t *unused6 = NULL;
    return real_list(r, name, 4, out, &unused6, out_n);
}

static mt_err_t real_list6(mt_ipset_nl_t *self, const char *name, mt_ipset_entry6_t **out,
                           size_t *out_n) {
    nl_real_t *r = (nl_real_t *)self;
    mt_ipset_entry4_t *unused4 = NULL;
    return real_list(r, name, 16, &unused4, out, out_n);
}

static void real_destroy_self(mt_ipset_nl_t *self) {
    nl_real_t *r = (nl_real_t *)self;
    if (!r) { return; }
    if (r->nl) { mnl_socket_close(r->nl); }
    free(r);
}

static const mt_ipset_nl_ops_t k_real_ops = {
    .create = real_create,
    .destroy = real_destroy,
    .add = real_add,
    .del = real_del,
    .test = real_test,
    .list4 = real_list4,
    .list6 = real_list6,
    .describe = real_describe,
    .create_exclusive = real_create_exclusive,
    .swap = real_swap,
    .destroy_self = real_destroy_self,
};

mt_ipset_nl_t *mt_ipset_nl_real_new(void) {
    nl_real_t *r = calloc(1, sizeof(*r));
    if (!r) { return NULL; }
    r->base.ops = &k_real_ops;

    r->nl = mnl_socket_open(NETLINK_NETFILTER);
    if (!r->nl) {
        free(r);
        return NULL;
    }
    if (mnl_socket_bind(r->nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(r->nl);
        free(r);
        return NULL;
    }
    return &r->base;
}
