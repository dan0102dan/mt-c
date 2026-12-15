/* Exercise the production local-response path, including UDP/TCP framing.
 * Only UDP sendmsg is captured; parsing, lookup, packing and loop are real. */
/* On 32-bit glibc, sendmsg can be redirected to __sendmsg64. Intercept
 * the source call after including the system declaration on either ABI. */
#define _GNU_SOURCE
#include <sys/socket.h>
static ssize_t capture_sendmsg(int fd, const struct msghdr *msg, int flags);
#undef sendmsg
#define sendmsg capture_sendmsg
#include "../../src/dns/proxy.c"
#undef sendmsg
#include "greatest.h"
#include "magitrickle/hosts.h"

static uint8_t sent[MT_DNS_MAX_MSG];
static size_t sent_len, observed_answers;
static uint16_t observed_type;
static unsigned observations;
static bool fail_send;

static ssize_t capture_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    (void)fd; (void)flags;
    if (fail_send) { errno = EIO; return -1; }
    if (msg->msg_iovlen != 1 || msg->msg_iov[0].iov_len > sizeof(sent)) { abort(); }
    sent_len = msg->msg_iov[0].iov_len;
    memcpy(sent, msg->msg_iov[0].iov_base, sent_len);
    return (ssize_t)sent_len;
}

static void observe(const mt_dns_msg_t *message, const char *client,
                     const char *network, void *ud)
{
    (void)client; (void)network; (void)ud;
    observations++;
    observed_answers = message->n_answers;
    observed_type = message->n_answers ? message->answers[0].rtype : 0;
}

static mt_err_t resolve(const mt_dns_msg_t *request, mt_dns_msg_t **reply, void *ud)
{
    return mt_hosts_answer(ud, request, reply);
}

static request_disp_t request_with_logs(exchange_t *ex,
                                        char *log, size_t capacity)
{
    int fds[2];
    if (pipe(fds) != 0) { abort(); }
    mt_log_level_t previous = mt_log_level();
    mt_log_set_level(MT_LOG_INFO);
    mt_log_set_fd(fds[1]);
    request_disp_t result = handle_request_common(ex, ex->req, ex->req_len);
    mt_log_set_fd(STDOUT_FILENO);
    mt_log_set_level(previous);
    close(fds[1]);
    ssize_t length = read(fds[0], log, capacity - 1);
    close(fds[0]);
    if (length < 0) { abort(); }
    log[length] = '\0';
    return result;
}

static mt_dns_msg_t query(const char *domain, uint16_t type)
{
    mt_dns_question_t *q = calloc(1, sizeof(*q));
    if (!q) { abort(); }
    const char *label = domain;
    while (*label) {
        const char *end = strchr(label, '.');
        size_t length = end ? (size_t)(end - label) : strlen(label);
        if (!length || length > 63 || q->name_len + length + 2 > sizeof(q->name)) { abort(); }
        q->name[q->name_len++] = (uint8_t)length;
        memcpy(q->name + q->name_len, label, length); q->name_len += length;
        if (!end) { break; }
        label = end + 1;
    }
    q->name[q->name_len++] = 0;
    q->qtype = type;
    q->qclass = 1;
    return (mt_dns_msg_t){.id = 0x1234, .flags = 0x0130, .questions = q, .n_questions = 1};
}

static void release_query(mt_dns_msg_t *q)
{
    free(q->questions);
    free(q->additional);
}

static mt_err_t answer_name(mt_hosts_snapshot_t *snapshot, const char *name,
                             uint16_t type, mt_dns_msg_t **answer)
{
    mt_dns_msg_t q = query(name, type);
    mt_err_t err = mt_hosts_answer(snapshot, &q, answer);
    release_query(&q);
    return err;
}

TEST manual_priority_wins_whole_domain_and_preserves_dns_header(void)
{
    mt_hosts_rule_t r1 = {.rule = "example.test", .address = "192.0.2.1", .enable = true};
    mt_hosts_rule_t r2 = {.rule = "example.test", .address = "192.0.2.2", .enable = true};
    mt_hosts_rule_t *rules1[] = {&r1}, *rules2[] = {&r2};
    mt_hosts_group_t g1 = {.enable = true, .priority = 100, .rules = rules1, .n_rules = 1};
    mt_hosts_group_t g2 = {.enable = true, .priority = 300, .rules = rules2, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&g1, &g2};
    mt_hosts_record_t sr = {.rule = "example.test", .address = "2001:db8::1", .enable = true};
    mt_hosts_record_t *records[] = {&sr};
    mt_hosts_subscription_t sub = {.enable = true, .priority = 999, .rules = records, .n_rules = 1};
    mt_hosts_subscription_t *subs[] = {&sub};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 2, .subscriptions = subs, .n_subscriptions = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    mt_dns_msg_t *answer = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "EXAMPLE.TEST.", MT_DNS_TYPE_A, &answer));
    ASSERT_EQ(1u, answer->n_answers);
    const uint8_t wanted[] = {192, 0, 2, 2};
    ASSERT_EQ(0, memcmp(answer->answers[0].rdata, wanted, sizeof(wanted)));
    ASSERT_EQ(60u, answer->answers[0].ttl);
    ASSERT_EQ(0x1234, answer->id);
    ASSERT_EQ(0u, answer->flags & 0x0020u); /* never authenticate configured data */
    ASSERT_EQ(0x0110u, answer->flags & 0x0110u); /* RD/CD retained */
    uint8_t *packed = NULL; size_t length = 0;
    ASSERT_EQ(MT_OK, mt_dns_msg_pack(answer, &packed, &length));
    mt_dns_msg_t *roundtrip = NULL;
    ASSERT_EQ(MT_OK, mt_dns_msg_parse(packed, length, &roundtrip));
    ASSERT_EQ(1u, roundtrip->n_answers);
    ASSERT_EQ(0, memcmp(roundtrip->answers[0].rdata, wanted, sizeof(wanted)));
    free(packed); mt_dns_msg_free(roundtrip); mt_dns_msg_free(answer);
    answer = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_AAAA, &answer));
    ASSERT_EQ(0u, answer->n_answers);
    ASSERT_EQ(0u, answer->flags & 0x0fu); /* NODATA, not NXDOMAIN or upstream */
    mt_dns_msg_free(answer); answer = NULL;
    ASSERT_EQ(MT_ERR_NOENT, answer_name(snapshot, "sub.example.test", MT_DNS_TYPE_A, &answer));
    ASSERT(answer == NULL);
    ASSERT_EQ(MT_ERR_NOENT, answer_name(snapshot, "example.test", MT_DNS_TYPE_MX, &answer));
    mt_hosts_snapshot_free(snapshot);
    PASS();
}

TEST subscription_priority_selects_one_source_with_all_enabled_addresses(void)
{
    mt_hosts_record_t a = {.rule = "example.test", .address = "192.0.2.1", .enable = true};
    mt_hosts_record_t b = {.rule = "example.test", .address = "192.0.2.2", .enable = true};
    mt_hosts_record_t c = {.rule = "example.test", .address = "192.0.2.3", .enable = false};
    mt_hosts_record_t d = {.rule = "example.test", .address = "2001:db8::2", .enable = true};
    mt_hosts_record_t *first[] = {&a};
    mt_hosts_record_t *second[] = {&b, &b, &c, &d};
    mt_hosts_subscription_t s1 = {.enable = true, .priority = 100, .rules = first, .n_rules = 1};
    mt_hosts_subscription_t s2 = {.enable = true, .priority = 200, .rules = second, .n_rules = 4};
    mt_hosts_subscription_t *subs[] = {&s1, &s2};
    mt_hosts_config_t config = {.subscriptions = subs, .n_subscriptions = 2};
    mt_hosts_snapshot_t *snapshot = NULL;
    mt_dns_msg_t *answer = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_A, &answer));
    ASSERT_EQ(1u, answer->n_answers);
    ASSERT_EQ(2u, answer->answers[0].rdata[3]);
    mt_dns_msg_free(answer); answer = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_AAAA, &answer));
    ASSERT_EQ(1u, answer->n_answers);
    ASSERT_EQ(16u, answer->answers[0].rdata_len);
    ASSERT_EQ(2u, answer->answers[0].rdata[15]);
    mt_dns_msg_free(answer); mt_hosts_snapshot_free(snapshot);
    s2.priority = 100;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_A, &answer));
    ASSERT_EQ(1u, answer->answers[0].rdata[3]);
    mt_dns_msg_free(answer); mt_hosts_snapshot_free(snapshot);
    s1.enable = false;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_A, &answer));
    ASSERT_EQ(2u, answer->answers[0].rdata[3]);
    mt_dns_msg_free(answer); mt_hosts_snapshot_free(snapshot);
    PASS();
}

TEST disabled_manual_rules_fall_back_and_snapshot_owns_its_data(void)
{
    mt_hosts_rule_t r = {.rule = "example.test", .address = "192.0.2.9", .enable = false};
    mt_hosts_rule_t *rules[] = {&r};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&group};
    mt_hosts_record_t rec = {.rule = "example.test", .address = "192.0.2.1", .enable = true};
    mt_hosts_record_t *records[] = {&rec};
    mt_hosts_subscription_t sub = {.enable = true, .priority = 100, .rules = records, .n_rules = 1};
    mt_hosts_subscription_t *subs[] = {&sub};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 1, .subscriptions = subs, .n_subscriptions = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    rec.address = "192.0.2.2";
    rec.rule = "changed.test";
    mt_dns_msg_t *answer = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "example.test", MT_DNS_TYPE_A, &answer));
    ASSERT_EQ(1u, answer->answers[0].rdata[3]);
    mt_dns_msg_free(answer); mt_hosts_snapshot_free(snapshot);
    ASSERT(mt_hosts_config_active(&config));
    group.enable = false; sub.enable = false;
    ASSERT_FALSE(mt_hosts_config_active(&config));
    PASS();
}

static void unused_fd_callback(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop; (void)fd; (void)events; (void)ud;
}

static greatest_test_res transport_answer(mt_hosts_snapshot_t *snapshot,
                                           uint16_t type, bool tcp,
                                           uint16_t edns_size, bool truncated,
                                           size_t answer_count)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    mt_dnsproxy_t proxy = {.loop = loop, .cb = observe, .udp_fd = -1};
    /* The default upstream-AAAA filter must not erase local IPv6 answers. */
    proxy.cfg.disable_drop_aaaa = false;
    mt_dnsproxy_set_local_resolver(&proxy, resolve, snapshot);
    exchange_t *ex = calloc(1, sizeof(*ex)); ASSERT(ex);
    ex->is_tcp = tcp;
    ex->client_fd = ex->upstream_fd = -1;
    if (tcp) {
        struct sockaddr_in6 *client = &ex->client.v6;
        client->sin6_family = AF_INET6;
        ASSERT_EQ(1, inet_pton(AF_INET6, "2001:db8::99", &client->sin6_addr));
    } else {
        struct sockaddr_in *client = &ex->client.v4;
        client->sin_family = AF_INET;
        ASSERT_EQ(1, inet_pton(AF_INET, "192.0.2.99", &client->sin_addr));
    }
    exchange_link(&proxy, ex);
    int pair[2] = {-1, -1};
    if (tcp) {
        ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        ex->client_fd = pair[0];
        ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, pair[0], 0, unused_fd_callback, NULL));
    }
    mt_dns_msg_t request = query("example.test", type);
    if (edns_size) {
        request.additional = calloc(1, sizeof(*request.additional)); ASSERT(request.additional);
        request.n_additional = 1;
        request.additional[0].name_len = 1;
        request.additional[0].rtype = MT_DNS_TYPE_OPT;
        request.additional[0].rclass = edns_size;
    }
    uint8_t *wire = NULL;
    ASSERT_EQ(MT_OK, mt_dns_msg_pack(&request, &wire, &ex->req_len));
    ex->req = wire;
    release_query(&request);
    sent_len = observed_answers = observations = 0;
    observed_type = 0;
    char log[2048];
    request_disp_t disposition = request_with_logs(ex, log, sizeof(log));
    ASSERT_EQ(tcp ? REQ_REPLIED_ASYNC : REQ_DROP, disposition);
    ASSERT_EQ(-1, ex->upstream_fd);
    ASSERT(strstr(log, " INF dns local response: source=hosts upstream_query=false ") != NULL);
    ASSERT(strstr(log, "domain=example.test. ") != NULL);
    char expected[128];
    snprintf(expected, sizeof(expected), "qtype=%u id=4660 rcode=NOERROR(0) answers=%zu ",
             type, answer_count);
    ASSERT(strstr(log, expected) != NULL);
    ASSERT(strstr(log, tcp ? "client=2001:db8::99 transport=tcp "
                          : "client=192.0.2.99 transport=udp ") != NULL);
    ASSERT(strstr(log, truncated ? "truncated=true " : "truncated=false ") != NULL);
    ASSERT(strstr(log, tcp ? "delivery=queued\n" : "delivery=sent\n") != NULL);
    ASSERT(strchr(log, '\n') == log + strlen(log) - 1);
    ASSERT(strstr(log, "dns upstream response") == NULL);
    ASSERT_EQ(1u, observations);
    ASSERT_EQ(answer_count, observed_answers);
    if (answer_count) { ASSERT_EQ(type, observed_type); }
    if (tcp) {
        ASSERT(ex->out_len >= 2);
        sent_len = ex->out_len - 2;
        ASSERT_EQ(sent_len, ((size_t)ex->out[0] << 8) | ex->out[1]);
        memcpy(sent, ex->out + 2, sent_len);
    }
    ASSERT(sent_len >= MT_DNS_HEADER_LEN);
    if (!tcp) { ASSERT(sent_len <= (edns_size ? edns_size : 512)); }
    mt_dns_msg_t *answer = NULL;
    ASSERT_EQ(MT_OK, mt_dns_msg_parse(sent, sent_len, &answer));
    ASSERT_EQ(answer_count, answer->n_answers);
    ASSERT_EQ(truncated, (answer->flags & MT_DNS_FLAG_TC) != 0);
    ASSERT_EQ(0x1234u, answer->id);
    ASSERT_EQ(edns_size ? 1u : 0u, answer->n_additional);
    mt_dns_msg_free(answer);
    exchange_finish(ex, false);
    if (pair[1] >= 0) { close(pair[1]); }
    mt_loop_destroy(loop);
    PASS();
}

TEST local_ipv6_is_delivered_over_both_transports_and_seen_by_routing(void)
{
    mt_hosts_rule_t r = {.rule = "example.test", .address = "2001:db8::3", .enable = true};
    mt_hosts_rule_t *rules[] = {&r};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&group};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_AAAA, false, 0, false, 1));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_AAAA, true, 0, false, 1));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_A, false, 0, false, 0));
    mt_hosts_snapshot_free(snapshot);
    PASS();
}

TEST large_udp_answers_truncate_and_tcp_delivers_the_complete_rrset(void)
{
    char text[8192] = {0};
    size_t used = 0;
    for (unsigned i = 1; i <= 40; i++) {
        int length = snprintf(text + used, sizeof(text) - used, "192.0.2.%u example.test\n", i);
        ASSERT(length > 0 && (size_t)length < sizeof(text) - used);
        used += (size_t)length;
    }
    mt_hosts_subscription_t sub = {.enable = true, .priority = 100};
    ASSERT_EQ(MT_OK, mt_hosts_parse(text, &sub.rules, &sub.n_rules, NULL));
    mt_hosts_subscription_t *subs[] = {&sub};
    mt_hosts_config_t config = {.subscriptions = subs, .n_subscriptions = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_A, false, 0, true, 0));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_A, false, 1232, false, 40));
    CHECK_CALL(transport_answer(snapshot, MT_DNS_TYPE_A, true, 0, false, 40));
    mt_hosts_snapshot_free(snapshot);
    mt_hosts_records_free(sub.rules, sub.n_rules);
    PASS();
}

static mt_err_t failed_lookup(const mt_dns_msg_t *request, mt_dns_msg_t **reply, void *ud)
{
    (void)request; (void)ud;
    *reply = NULL;
    return MT_ERR_NOMEM;
}

TEST absent_and_unmatched_resolvers_keep_forwarding_but_failures_do_not_bypass(void)
{
    mt_dnsproxy_t proxy = {0};
    exchange_t ex = {.p = &proxy, .upstream_fd = -1, .client_fd = -1};
    mt_dns_msg_t request = query("unmatched.test", MT_DNS_TYPE_A);
    ASSERT_EQ(MT_OK, mt_dns_msg_pack(&request, &ex.req, &ex.req_len));
    release_query(&request);
    char log[2048];
    ASSERT_EQ(REQ_FORWARD, request_with_logs(&ex, log, sizeof(log)));
    ASSERT_EQ('\0', log[0]);
    mt_hosts_config_t config = {0};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    mt_dnsproxy_set_local_resolver(&proxy, resolve, snapshot);
    ASSERT_EQ(REQ_FORWARD, request_with_logs(&ex, log, sizeof(log)));
    ASSERT_EQ('\0', log[0]);
    mt_dnsproxy_set_local_resolver(&proxy, failed_lookup, NULL);
    ASSERT_EQ(REQ_DROP, request_with_logs(&ex, log, sizeof(log)));
    ASSERT_EQ('\0', log[0]);
    mt_dnsproxy_set_local_resolver(&proxy, NULL, NULL);
    ASSERT_EQ(REQ_FORWARD, request_with_logs(&ex, log, sizeof(log)));
    ASSERT_EQ('\0', log[0]);
    mt_hosts_snapshot_free(snapshot);
    free(ex.req);
    PASS();
}

TEST failed_local_udp_delivery_does_not_log_a_success(void)
{
    mt_hosts_rule_t rule = {.rule = "example.test", .address = "149.154.167.220", .enable = true};
    mt_hosts_rule_t *rules[] = {&rule};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&group};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    mt_dnsproxy_t proxy = {.cb = observe, .udp_fd = -1};
    mt_dnsproxy_set_local_resolver(&proxy, resolve, snapshot);
    exchange_t ex = {.p = &proxy, .upstream_fd = -1, .client_fd = -1};
    mt_dns_msg_t request = query("example.test", MT_DNS_TYPE_A);
    ASSERT_EQ(MT_OK, mt_dns_msg_pack(&request, &ex.req, &ex.req_len));
    release_query(&request);
    sent_len = observations = 0;
    fail_send = true;
    char log[2048];
    request_disp_t result = request_with_logs(&ex, log, sizeof(log));
    fail_send = false;
    ASSERT_EQ(REQ_DROP, result);
    ASSERT_EQ(-1, ex.upstream_fd);
    ASSERT_EQ(0u, sent_len);
    ASSERT_EQ(1u, observations);
    ASSERT_EQ('\0', log[0]);
    mt_hosts_snapshot_free(snapshot);
    free(ex.req);
    PASS();
}

TEST oversized_single_domain_snapshot_is_rejected_atomically(void)
{
    const size_t capacity = 65536;
    char *text = calloc(1, capacity); ASSERT(text);
    size_t used = 0;
    for (unsigned i = 0; i < 1025; i++) {
        int length = snprintf(text + used, capacity - used, "198.18.%u.%u example.test\n", i / 256, i % 256);
        ASSERT(length > 0 && (size_t)length < capacity - used);
        used += (size_t)length;
    }
    mt_hosts_subscription_t sub = {.enable = true, .priority = 100};
    ASSERT_EQ(MT_OK, mt_hosts_parse(text, &sub.rules, &sub.n_rules, NULL));
    free(text);
    mt_hosts_subscription_t *subs[] = {&sub};
    mt_hosts_config_t config = {.subscriptions = subs, .n_subscriptions = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_ERR_LIMIT, mt_hosts_snapshot_build(&config, &snapshot));
    ASSERT(snapshot == NULL);
    mt_hosts_records_free(sub.rules, sub.n_rules);
    PASS();
}

TEST manual_patterns_reuse_matching_semantics_with_dns_normalization(void)
{
    const struct { const char *type, *pattern, *name; bool matches; } cases[] = {
        {"namespace", " Example.Test. ", "EXAMPLE.TEST", true},
        {"namespace", "example.test", "a.b.example.test", true},
        {"namespace", "example.test", "_service.EXAMPLE.test", true},
        {"namespace", "example.test", "badexample.test", false},
        {"namespace", "example.test", "example.test.other", false},
        {"wildcard", " *.Example.TEST ", "API.example.test", true},
        {"wildcard", "*.example.test", "a.b.example.test", true},
        {"wildcard", "*.example.test", "_service.example.test", true},
        {"wildcard", "*.example.test", "example.test", false},
        {"wildcard", "api?.example.test", "API1.example.test", true},
        {"wildcard", "api?.example.test", "api12.example.test", false},
        {"wildcard", "*.example.test", "apiXexampleYtest", false},
        {"regex", " ^_service\\.EXAMPLE\\.test$ ", "_service.example.test", true},
        {"regex", "^_service\\.example\\.test$", "x_service.example.test", false},
        {"regex", "(?-i)^UP\\D\\.example\\.test$", "UPA.example.test", true},
        {"regex", "(?-i)^UP\\D\\.example\\.test$", "UP4.example.test", false},
        {"regex", "(?-i)^UP\\D\\.example\\.test$", "upA.example.test", false},
        {"regex", "example", "an.example.test", true}, /* unanchored PCRE */
        {"regex", "^example\\.test\\.$", "example.test", false}, /* root dot excluded */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mt_hosts_rule_t rule = {.type = (char *)cases[i].type, .rule = (char *)cases[i].pattern, .address = "192.0.2.7", .enable = true};
        mt_hosts_rule_t ipv6 = rule; ipv6.address = "2001:db8::7";
        mt_hosts_rule_t *rules[] = {&rule, &ipv6};
        mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 2};
        mt_hosts_group_t *groups[] = {&group};
        mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
        mt_hosts_snapshot_t *snapshot = NULL;
        ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        for (unsigned family = 0; family < 2; family++) {
            mt_dns_msg_t *reply = NULL;
            ASSERT_EQ(cases[i].matches ? MT_OK : MT_ERR_NOENT,
                answer_name(snapshot, cases[i].name, family ? MT_DNS_TYPE_AAAA : MT_DNS_TYPE_A, &reply));
            if (cases[i].matches) {
                ASSERT(reply); ASSERT_EQ(1u, reply->n_answers);
                ASSERT_EQ(family ? 16u : 4u, reply->answers[0].rdata_len);
                ASSERT_EQ(7u, reply->answers[0].rdata[reply->answers[0].rdata_len - 1]);
                /* The caller receives the original mixed-case wire question,
                 * not a lowercased presentation copied out of the matcher. */
                mt_dns_msg_t original = query(cases[i].name, MT_DNS_TYPE_A);
                ASSERT_EQ(original.questions[0].name_len, reply->answers[0].name_len);
                ASSERT_EQ(0, memcmp(original.questions[0].name, reply->answers[0].name, reply->answers[0].name_len));
                release_query(&original);
            } else { ASSERT(reply == NULL); }
            mt_dns_msg_free(reply);
        }
        mt_hosts_snapshot_free(snapshot);
    }
    PASS();
}

TEST manual_pattern_priority_competes_with_exact_and_never_uses_family_fallback(void)
{
    mt_hosts_rule_t exact = {.type = "domain", .rule = "api.example.test", .address = "192.0.2.1", .enable = true};
    mt_hosts_rule_t ipv6 = exact; ipv6.address = "2001:db8::1";
    mt_hosts_rule_t wildcard = {.type = "wildcard", .rule = "*.example.test", .address = "192.0.2.2", .enable = true};
    mt_hosts_rule_t suffix = {.type = "namespace", .rule = "example.test", .address = "192.0.2.3", .enable = true};
    mt_hosts_rule_t regex = {.type = "regex", .rule = "^api\\.example\\.test$", .address = "192.0.2.4", .enable = true};
    mt_hosts_rule_t *er[] = {&exact, &ipv6}, *wr[] = {&wildcard}, *nr[] = {&suffix}, *rr[] = {&regex};
    mt_hosts_group_t e = {.enable = true, .priority = 100, .rules = er, .n_rules = 2};
    mt_hosts_group_t w = {.enable = true, .priority = 900, .rules = wr, .n_rules = 1};
    mt_hosts_group_t n = {.enable = true, .priority = 200, .rules = nr, .n_rules = 1};
    mt_hosts_group_t r = {.enable = true, .priority = 100, .rules = rr, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&e, &w, &n, &r};
    mt_hosts_record_t record = {.rule = "api.example.test", .address = "2001:db8::9", .enable = true};
    mt_hosts_record_t *records[] = {&record};
    mt_hosts_subscription_t sub = {.enable = true, .priority = 999, .rules = records, .n_rules = 1};
    mt_hosts_subscription_t *subs[] = {&sub};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 4, .subscriptions = subs, .n_subscriptions = 1};
    const unsigned expected[] = {2, 1, 1, 1, 3, 4};
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        if (i == 1) { e.priority = 950; } /* exact now wins */
        if (i == 2) { e.priority = 900; } /* equal priority prefers Domain over fallback */
        if (i == 3) { groups[0] = &w; groups[1] = &e; }
        if (i == 4) { wildcard.enable = false; exact.enable = false; ipv6.enable = false; }
        if (i == 5) { n.enable = false; }
        mt_hosts_snapshot_t *snapshot = NULL;
        ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        mt_dns_msg_t *reply = NULL;
        ASSERT_EQ(MT_OK, answer_name(snapshot, "api.example.test", MT_DNS_TYPE_A, &reply));
        ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(expected[i], reply->answers[0].rdata[3]); mt_dns_msg_free(reply);
        ASSERT_EQ(MT_OK, answer_name(snapshot, "api.example.test", MT_DNS_TYPE_AAAA, &reply));
        ASSERT_EQ(expected[i] == 1 ? 1u : 0u, reply->n_answers);
        ASSERT_EQ(0u, reply->flags & 15u); mt_dns_msg_free(reply);
        mt_hosts_snapshot_free(snapshot);
    }
    regex.enable = false;
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    mt_dns_msg_t *reply = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "api.example.test", MT_DNS_TYPE_AAAA, &reply));
    ASSERT_EQ(9u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply); mt_hosts_snapshot_free(snapshot);
    PASS();
}

TEST pattern_snapshot_owns_compiled_data_and_rejects_bad_runtime_patterns(void)
{
    mt_hosts_rule_t rule = {.type = "regex", .rule = "^_service\\.example\\.test$", .address = "192.0.2.7", .enable = true};
    mt_hosts_rule_t *rules[] = {&rule};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&group};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    mt_hosts_snapshot_t *old = NULL, *rejected = NULL;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &old));
    rule.rule = "["; rule.address = "192.0.2.9";
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_snapshot_build(&config, &rejected)); ASSERT(rejected == NULL);
    mt_dns_msg_t *reply = NULL;
    ASSERT_EQ(MT_OK, answer_name(old, "_service.example.test", MT_DNS_TYPE_A, &reply));
    ASSERT_EQ(7u, reply->answers[0].rdata[3]); mt_dns_msg_free(reply);
    rule.type = "subnet"; rule.rule = "192.0.2.0/24";
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_snapshot_build(&config, &rejected)); ASSERT(rejected == NULL);
    mt_hosts_snapshot_free(old); PASS();
}

TEST discord_rows_return_all_four_addresses_and_disable_independently(void)
{
    const char *names[] = {"discord.com", "updates.discord.com", "media.discordapp.net",
        "images-ext-1.discordapp.net", "images-ext-2.discordapp.net", "cdn.discordapp.com"};
    const char *ips[] = {"162.159.138.232", "162.159.137.232", "162.159.128.233", "162.159.135.232"};
    mt_hosts_rule_t rows[24] = {0}; mt_hosts_rule_t *rules[24];
    for (size_t n = 0; n < 6; n++) {
        for (size_t ip = 0; ip < 4; ip++) {
            size_t index = n * 4 + ip;
            rows[index] = (mt_hosts_rule_t){.rule = (char *)names[n], .address = (char *)ips[ip], .enable = true};
            rules[index] = &rows[index];
        }
    }
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 24};
    mt_hosts_group_t *groups[] = {&group};
    mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    for (unsigned pass = 0; pass < 2; pass++) {
        if (pass) { rows[0].enable = false; }
        mt_hosts_snapshot_t *snapshot = NULL;
        ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        for (size_t n = 0; n < 6; n++) {
            mt_dns_msg_t *reply = NULL;
            ASSERT_EQ(MT_OK, answer_name(snapshot, names[n], MT_DNS_TYPE_A, &reply));
            size_t offset = pass && !n ? 1 : 0;
            ASSERT_EQ(4 - offset, reply->n_answers);
            for (size_t ip = offset; ip < 4; ip++) {
                uint8_t bytes[4]; ASSERT_EQ(1, inet_pton(AF_INET, ips[ip], bytes));
                ASSERT_EQ(0, memcmp(bytes, reply->answers[ip - offset].rdata, sizeof(bytes)));
            }
            mt_dns_msg_free(reply);
            ASSERT_EQ(MT_OK, answer_name(snapshot, names[n], MT_DNS_TYPE_AAAA, &reply));
            ASSERT_EQ(0u, reply->n_answers); mt_dns_msg_free(reply);
        }
        mt_hosts_snapshot_free(snapshot);
    }
    PASS();
}

static greatest_test_res expect_addresses(mt_hosts_snapshot_t *snapshot,
                                           const char *name, uint16_t type,
                                           const char *const *addresses, size_t count)
{
    mt_dns_msg_t *reply = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, name, type, &reply));
    ASSERT(reply); ASSERT_EQ(count, reply->n_answers); ASSERT_EQ(0u, reply->flags & 15u);
    for (size_t i = 0; i < count; i++) {
        uint8_t expected[16] = {0}; size_t length = type == MT_DNS_TYPE_A ? 4 : 16;
        ASSERT_EQ(1, inet_pton(type == MT_DNS_TYPE_A ? AF_INET : AF_INET6, addresses[i], expected));
        size_t matches = 0;
        for (size_t j = 0; j < count; j++) {
            if (reply->answers[j].rdata_len == length && !memcmp(reply->answers[j].rdata, expected, length)) { matches++; }
        }
        ASSERT_EQ(1u, matches);
    }
    mt_dns_msg_free(reply); PASS();
}

TEST namespace_covers_apex_arbitrary_depth_and_only_label_boundaries(void)
{
    mt_hosts_rule_t rows[] = {
        {.type = "namespace", .rule = "BLA2.COM.", .address = "192.0.2.1", .enable = true},
        {.type = "namespace", .rule = "bla2.com", .address = "2001:db8::1", .enable = true},
    };
    mt_hosts_rule_t *rules[] = {&rows[0], &rows[1]};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 2};
    mt_hosts_group_t *groups[] = {&group}; mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    const char *matching[] = {"bla2.com", "bla3.bla2.com", "bla4.bla3.bla2.com",
        "bla5.bla4.bla3.bla2.com", "sibling.bla2.com", "_service.BLA4.BLA3.BLA2.COM."};
    const char *a[] = {"192.0.2.1"}, *aaaa[] = {"2001:db8::1"};
    for (size_t i = 0; i < sizeof(matching) / sizeof(matching[0]); i++) {
        CHECK_CALL(expect_addresses(snapshot, matching[i], MT_DNS_TYPE_A, a, 1));
        CHECK_CALL(expect_addresses(snapshot, matching[i], MT_DNS_TYPE_AAAA, aaaa, 1));
    }
    /* Empty input constructs a root-name wire query; its folded presentation
     * is empty. Root and short names must terminate without matching a suffix. */
    const char *unmatched[] = {"", "x", "x.", "notbla2.com", "bla2.com.other", "bla2x.com", "com", "bla3.com"};
    for (size_t i = 0; i < sizeof(unmatched) / sizeof(unmatched[0]); i++) {
        for (unsigned family = 0; family < 2; family++) {
            mt_dns_msg_t *reply = NULL;
            ASSERT_EQ(MT_ERR_NOENT, answer_name(snapshot, unmatched[i], family ? MT_DNS_TYPE_AAAA : MT_DNS_TYPE_A, &reply));
            ASSERT(reply == NULL);
        }
    }
    for (unsigned family = 0; family < 2; family++) {
        uint16_t type = family ? MT_DNS_TYPE_AAAA : MT_DNS_TYPE_A;
        mt_dns_msg_t embedded = query("fakeXbla2.com", type), *reply = NULL;
        embedded.questions[0].name[5] = '.'; /* One label is literally fake.bla2. */
        ASSERT_EQ(MT_ERR_NOENT, mt_hosts_answer(snapshot, &embedded, &reply));
        ASSERT(reply == NULL); release_query(&embedded);
        const char escaped[] = {'.', '\\'};
        for (size_t i = 0; i < sizeof(escaped); i++) {
            mt_dns_msg_t child = query("fakeX.bla2.com", type);
            child.questions[0].name[5] = (uint8_t)escaped[i];
            ASSERT_EQ(MT_OK, mt_hosts_answer(snapshot, &child, &reply));
            ASSERT_EQ(1u, reply->n_answers);
            ASSERT_EQ(1u, reply->answers[0].rdata[reply->answers[0].rdata_len - 1]);
            mt_dns_msg_free(reply); reply = NULL; release_query(&child);
        }
    }
    mt_hosts_snapshot_free(snapshot); PASS();
}

TEST specific_namespace_and_domain_replace_broad_answers_in_any_row_order(void)
{
    mt_hosts_rule_t rows[] = {
        {.type = "namespace", .rule = "bla2.com", .address = "192.0.2.1", .enable = true},
        {.type = "namespace", .rule = "bla2.com", .address = "2001:db8::1", .enable = true},
        {.type = "namespace", .rule = "bla3.bla2.com", .address = "192.0.2.2", .enable = true},
        {.type = "namespace", .rule = "BLA3.BLA2.COM.", .address = "192.0.2.3", .enable = true},
        {.type = "namespace", .rule = "bla3.bla2.com", .address = "2001:db8::2", .enable = true},
        {.type = "domain", .rule = "bla4.bla3.bla2.com", .address = "192.0.2.4", .enable = true},
        {.type = "domain", .rule = "BLA4.BLA3.BLA2.COM.", .address = "192.0.2.5", .enable = true},
        {.type = "wildcard", .rule = "*.bla2.com", .address = "192.0.2.8", .enable = true},
        {.type = "regex", .rule = "bla2\\.com$", .address = "2001:db8::8", .enable = true},
    };
    mt_hosts_rule_t *rules[9];
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 9};
    mt_hosts_group_t *groups[] = {&group}; mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    const char *broad[] = {"192.0.2.1"}, *broad6[] = {"2001:db8::1"};
    const char *narrow[] = {"192.0.2.2", "192.0.2.3"}, *narrow6[] = {"2001:db8::2"};
    const char *exact[] = {"192.0.2.4", "192.0.2.5"};
    for (unsigned reverse = 0; reverse < 2; reverse++) {
        for (size_t i = 0; i < 9; i++) { rules[i] = &rows[reverse ? 8 - i : i]; }
        mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        CHECK_CALL(expect_addresses(snapshot, "bla3.bla2.com", MT_DNS_TYPE_A, narrow, 2));
        CHECK_CALL(expect_addresses(snapshot, "bla3.bla2.com", MT_DNS_TYPE_AAAA, narrow6, 1));
        CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, exact, 2));
        CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, NULL, 0));
        CHECK_CALL(expect_addresses(snapshot, "bla5.bla4.bla3.bla2.com", MT_DNS_TYPE_A, narrow, 2));
        CHECK_CALL(expect_addresses(snapshot, "bla5.bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, narrow6, 1));
        CHECK_CALL(expect_addresses(snapshot, "sibling.bla2.com", MT_DNS_TYPE_A, broad, 1));
        CHECK_CALL(expect_addresses(snapshot, "sibling.bla2.com", MT_DNS_TYPE_AAAA, broad6, 1));
        mt_hosts_snapshot_free(snapshot);
    }
    rows[5].enable = rows[6].enable = false;
    mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, narrow, 2));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, narrow6, 1));
    mt_hosts_snapshot_free(snapshot);
    rows[2].enable = rows[3].enable = rows[4].enable = false;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, broad, 1));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, broad6, 1));
    mt_hosts_snapshot_free(snapshot); PASS();
}

TEST equal_priority_specificity_precedes_group_order_but_explicit_priority_wins(void)
{
    mt_hosts_rule_t broad = {.type = "namespace", .rule = "bla2.com", .address = "2001:db8::1", .enable = true};
    mt_hosts_rule_t narrow = {.type = "namespace", .rule = "bla3.bla2.com", .address = "192.0.2.2", .enable = true};
    mt_hosts_rule_t exact = {.type = "domain", .rule = "bla4.bla3.bla2.com", .address = "192.0.2.3", .enable = true};
    mt_hosts_rule_t *r1[] = {&broad}, *r2[] = {&narrow}, *r3[] = {&exact};
    mt_hosts_group_t g1 = {.enable = true, .priority = 300, .rules = r1, .n_rules = 1};
    mt_hosts_group_t g2 = {.enable = true, .priority = 300, .rules = r2, .n_rules = 1};
    mt_hosts_group_t g3 = {.enable = true, .priority = 300, .rules = r3, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&g1, &g2, &g3}; mt_hosts_config_t config = {.groups = groups, .n_groups = 3};
    const char *a2[] = {"192.0.2.2"}, *a3[] = {"192.0.2.3"}, *aaaa[] = {"2001:db8::1"};
    const size_t orders[][3] = {{0,1,2}, {2,1,0}, {1,0,2}, {1,2,0}};
    mt_hosts_group_t *original[] = {&g1, &g2, &g3};
    for (size_t i = 0; i < sizeof(orders) / sizeof(orders[0]); i++) {
        for (size_t j = 0; j < 3; j++) { groups[j] = original[orders[i][j]]; }
        mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, a3, 1));
        CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, NULL, 0));
        CHECK_CALL(expect_addresses(snapshot, "deeper.bla4.bla3.bla2.com", MT_DNS_TYPE_A, a2, 1));
        CHECK_CALL(expect_addresses(snapshot, "deeper.bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, NULL, 0));
        mt_hosts_snapshot_free(snapshot);
    }
    g1.priority = 301;
    mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, NULL, 0));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, aaaa, 1));
    mt_hosts_snapshot_free(snapshot);
    g1.enable = false;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, a3, 1));
    mt_hosts_snapshot_free(snapshot); PASS();
}

TEST identical_patterns_use_one_group_and_all_its_addresses(void)
{
    mt_hosts_rule_t rows[] = {
        {.type = "namespace", .rule = "bla2.com", .address = "192.0.2.1", .enable = true},
        {.type = "namespace", .rule = "BLA2.COM.", .address = "192.0.2.2", .enable = true},
        {.type = "namespace", .rule = "bla2.com", .address = "2001:db8::1", .enable = true},
    };
    mt_hosts_rule_t other = {.type = "namespace", .rule = "bla2.com", .address = "192.0.2.3", .enable = true};
    mt_hosts_rule_t *r1[] = {&rows[0], &rows[1], &rows[2]}, *r2[] = {&other};
    mt_hosts_group_t first = {.enable = true, .priority = 300, .rules = r1, .n_rules = 3};
    mt_hosts_group_t second = {.enable = true, .priority = 300, .rules = r2, .n_rules = 1};
    mt_hosts_group_t *groups[] = {&first, &second}; mt_hosts_config_t config = {.groups = groups, .n_groups = 2};
    const char *a[] = {"192.0.2.1", "192.0.2.2"}, *other_a[] = {"192.0.2.3"}, *aaaa[] = {"2001:db8::1"};
    const char *types[] = {"namespace", "domain", "wildcard", "regex"};
    for (size_t t = 0; t < 4; t++) {
        for (size_t i = 0; i < 3; i++) { rows[i].type = (char *)types[t]; rows[i].rule = "bla2.com"; }
        other.type = (char *)types[t];
        for (unsigned reverse = 0; reverse < 2; reverse++) {
            groups[0] = reverse ? &second : &first; groups[1] = reverse ? &first : &second;
            mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
            CHECK_CALL(expect_addresses(snapshot, "bla2.com", MT_DNS_TYPE_A, reverse ? other_a : a, reverse ? 1 : 2));
            CHECK_CALL(expect_addresses(snapshot, "bla2.com", MT_DNS_TYPE_AAAA, reverse ? NULL : aaaa, reverse ? 0 : 1));
            mt_hosts_snapshot_free(snapshot);
        }
        first.priority = 301;
        mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
        CHECK_CALL(expect_addresses(snapshot, "bla2.com", MT_DNS_TYPE_A, a, 2));
        mt_hosts_snapshot_free(snapshot); first.priority = 300;
    }
    PASS();
}

TEST fallback_patterns_use_first_matching_pattern_and_keep_all_its_rows(void)
{
    mt_hosts_rule_t rows[] = {
        {.type = "wildcard", .rule = "*.bla2.com", .address = "192.0.2.1", .enable = true},
        {.type = "regex", .rule = "^bla4\\.bla3\\.bla2\\.com$", .address = "2001:db8::2", .enable = true},
        {.type = "wildcard", .rule = "*.BLA2.COM", .address = "192.0.2.3", .enable = true},
        {.type = "wildcard", .rule = "other.*", .address = "192.0.2.9", .enable = true},
    };
    mt_hosts_rule_t *rules[] = {&rows[0], &rows[1], &rows[2], &rows[3]};
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 4};
    mt_hosts_group_t *groups[] = {&group}; mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    const char *a[] = {"192.0.2.1", "192.0.2.3"}, *aaaa[] = {"2001:db8::2"};
    mt_hosts_snapshot_t *snapshot = NULL; ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, a, 2));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, NULL, 0));
    mt_hosts_snapshot_free(snapshot);
    rules[0] = &rows[1]; rules[1] = &rows[0];
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, NULL, 0));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, aaaa, 1));
    mt_hosts_snapshot_free(snapshot);
    rows[1].enable = false;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    CHECK_CALL(expect_addresses(snapshot, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, a, 2));
    mt_hosts_snapshot_free(snapshot); PASS();
}

TEST each_winning_pattern_address_bound_is_checked_before_publication(void)
{
    mt_hosts_rule_t *rows = calloc(1025, sizeof(*rows)); ASSERT(rows);
    mt_hosts_rule_t **rules = calloc(1025, sizeof(*rules)); ASSERT(rules);
    char (*ips)[32] = calloc(1025, sizeof(*ips)); ASSERT(ips);
    for (size_t i = 0; i < 1025; i++) {
        snprintf(ips[i], sizeof(ips[i]), "198.18.%u.%u", (unsigned)(i / 256), (unsigned)(i % 256));
        rows[i] = (mt_hosts_rule_t){.type = "namespace", .rule = "example.test", .address = ips[i], .enable = true};
        rules[i] = &rows[i];
    }
    mt_hosts_group_t group = {.enable = true, .priority = 300, .rules = rules, .n_rules = 1025};
    mt_hosts_group_t *groups[] = {&group}; mt_hosts_config_t config = {.groups = groups, .n_groups = 1};
    mt_hosts_snapshot_t *snapshot = NULL;
    ASSERT_EQ(MT_ERR_LIMIT, mt_hosts_snapshot_build(&config, &snapshot)); ASSERT(snapshot == NULL);
    /* A distinct winning pattern never unions its answer with the broad one. */
    rows[1024].type = "domain"; rows[1024].rule = "api.example.test";
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    const char *exact[] = {ips[1024]};
    CHECK_CALL(expect_addresses(snapshot, "api.example.test", MT_DNS_TYPE_A, exact, 1));
    mt_dns_msg_t *reply = NULL;
    ASSERT_EQ(MT_OK, answer_name(snapshot, "other.example.test", MT_DNS_TYPE_A, &reply));
    ASSERT_EQ(1024u, reply->n_answers); mt_dns_msg_free(reply); mt_hosts_snapshot_free(snapshot);
    rows[1024].enable = false;
    ASSERT_EQ(MT_OK, mt_hosts_snapshot_build(&config, &snapshot));
    ASSERT_EQ(MT_OK, answer_name(snapshot, "api.example.test", MT_DNS_TYPE_A, &reply));
    ASSERT_EQ(1024u, reply->n_answers); mt_dns_msg_free(reply); mt_hosts_snapshot_free(snapshot);
    rows[1024].enable = true;
    for (size_t i = 0; i < 1025; i++) { rows[i].type = "wildcard"; rows[i].rule = "*.example.test"; }
    ASSERT_EQ(MT_ERR_LIMIT, mt_hosts_snapshot_build(&config, &snapshot)); ASSERT(snapshot == NULL);
    /* A missing required per-row address cannot create an empty override. */
    group.n_rules = 1; rows[0].type = "domain"; rows[0].rule = "example.test"; rows[0].address = NULL;
    ASSERT_EQ(MT_ERR_INVAL, mt_hosts_snapshot_build(&config, &snapshot)); ASSERT(snapshot == NULL);
    free(ips); free(rules); free(rows); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(manual_priority_wins_whole_domain_and_preserves_dns_header);
    RUN_TEST(subscription_priority_selects_one_source_with_all_enabled_addresses);
    RUN_TEST(disabled_manual_rules_fall_back_and_snapshot_owns_its_data);
    RUN_TEST(local_ipv6_is_delivered_over_both_transports_and_seen_by_routing);
    RUN_TEST(large_udp_answers_truncate_and_tcp_delivers_the_complete_rrset);
    RUN_TEST(absent_and_unmatched_resolvers_keep_forwarding_but_failures_do_not_bypass);
    RUN_TEST(failed_local_udp_delivery_does_not_log_a_success);
    RUN_TEST(oversized_single_domain_snapshot_is_rejected_atomically);
    RUN_TEST(manual_patterns_reuse_matching_semantics_with_dns_normalization);
    RUN_TEST(manual_pattern_priority_competes_with_exact_and_never_uses_family_fallback);
    RUN_TEST(pattern_snapshot_owns_compiled_data_and_rejects_bad_runtime_patterns);
    RUN_TEST(discord_rows_return_all_four_addresses_and_disable_independently);
    RUN_TEST(namespace_covers_apex_arbitrary_depth_and_only_label_boundaries);
    RUN_TEST(specific_namespace_and_domain_replace_broad_answers_in_any_row_order);
    RUN_TEST(equal_priority_specificity_precedes_group_order_but_explicit_priority_wins);
    RUN_TEST(identical_patterns_use_one_group_and_all_its_addresses);
    RUN_TEST(fallback_patterns_use_first_matching_pattern_and_keep_all_its_rows);
    RUN_TEST(each_winning_pattern_address_bound_is_checked_before_publication);
    GREATEST_MAIN_END();
}
