/* Compare response batching with the historical per-record stream, and
 * exercise the actual daemon sink's failure budget. No kernel privileges. */
#include "greatest.h"
#include <unistd.h>
#include "magitrickle/log_history.h"

int mt_pipeline_test_main(int argc, char **argv);
#define main mt_pipeline_test_main
#include "../../src/main/main.c"
#undef main

enum { MAX_ACTIONS = 4096 };
typedef struct saved_action {
    mt_id_t group;
    uint8_t addr[16], len, attempts;
    uint32_t ttl;
    char domain[1100], matched[1100], kind[8];
} saved_action_t;
typedef struct capture {
    saved_action_t rows[MAX_ACTIONS];
    size_t n, represented;
    bool overflow;
} capture_t;
static capture_t actual, reference;
static size_t match_calls;
bool __real_mt_matcher_match(mt_matcher_t *m, const char *domain);
bool __wrap_mt_matcher_match(mt_matcher_t *m, const char *domain);
bool __wrap_mt_matcher_match(mt_matcher_t *m, const char *domain)
{
    match_calls++;
    return __real_mt_matcher_match(m, domain);
}

static void capture_action(const mt_match_action_t *a, void *ud)
{
    capture_t *c = ud;
    if (c->n == MAX_ACTIONS) { c->overflow = true; return; }
    saved_action_t *s = &c->rows[c->n++];
    s->group = a->group_id; s->len = a->addr_len;
    memcpy(s->addr, a->addr, a->addr_len);
    s->ttl = a->ttl_seconds; s->attempts = a->attempts;
    snprintf(s->domain, sizeof(s->domain), "%s", a->record_domain);
    snprintf(s->matched, sizeof(s->matched), "%s", a->matched_name);
    snprintf(s->kind, sizeof(s->kind), "%s", a->record_kind);
    c->represented += a->attempts;
}
static void reset_capture(capture_t *c)
{
    c->n = c->represented = 0; c->overflow = false;
}
static size_t make_name(uint8_t *out, const char *name)
{
    size_t pos = 0;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t n = dot ? (size_t)(dot - name) : strlen(name);
        if (!n || n > 63 || pos + n + 2 > MT_DNS_MAX_NAME) { abort(); }
        out[pos++] = (uint8_t)n;
        memcpy(out + pos, name, n); pos += n;
        name += n; if (*name == '.') { name++; }
    }
    out[pos++] = 0; return pos;
}
static mt_dns_rr_t rr(const char *name, uint16_t type, uint32_t ttl,
                       uint8_t *data, size_t len)
{
    mt_dns_rr_t r = {.rtype = type, .rclass = 1, .ttl = ttl,
                     .rdata = data, .rdata_len = len};
    r.name_len = make_name(r.name, name); return r;
}
static mt_ruleset_snapshot_t *snapshot(size_t groups, const char *pattern)
{
    mt_ruleset_snapshot_t *s = calloc(1, sizeof(*s));
    if (!s) { abort(); }
    s->groups = calloc(groups ? groups : 1, sizeof(*s->groups));
    if (!s->groups) { abort(); }
    for (size_t i = 0; i < groups; i++) {
        mt_group_snapshot_t *g = calloc(1, sizeof(*g));
        if (!g) { abort(); }
        g->id.b[3] = (uint8_t)(i + 1);
        g->name = strdup("group"); g->matcher = mt_matcher_new();
        if (!g->name || !g->matcher ||
            mt_matcher_add(g->matcher, MT_RULE_WILDCARD, pattern) != MT_OK) { abort(); }
        s->groups[s->n_groups++] = g;
    }
    return s;
}
static mt_dns_pipeline_t *pipeline(mt_cache_t **cache, capture_t *sink,
                                    size_t groups, uint32_t extra)
{
    *cache = mt_cache_create(0);
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(*cache, extra,
                                                 sink ? capture_action : NULL, sink);
    if (!*cache || !p) { abort(); }
    mt_dns_pipeline_set_snapshot(p, snapshot(groups, "*"));
    return p;
}
static void stream_records(mt_dns_pipeline_t *p, const mt_dns_msg_t *msg, int64_t now)
{
    for (size_t i = 0; i < msg->n_answers; i++) {
        mt_dns_msg_t one = *msg;
        one.answers = &msg->answers[i]; one.n_answers = 1;
        mt_dns_pipeline_handle_message(p, &one, now);
    }
}
static bool same_key(const saved_action_t *a, const saved_action_t *b)
{
    return mt_id_equal(a->group, b->group) && a->len == b->len &&
           memcmp(a->addr, b->addr, a->len) == 0;
}
static const saved_action_t *last_key(const capture_t *c, const saved_action_t *key)
{
    for (size_t i = c->n; i > 0; i--) {
        if (same_key(&c->rows[i - 1], key)) { return &c->rows[i - 1]; }
    }
    return NULL;
}
static int equivalent(void)
{
    ASSERT(!actual.overflow && !reference.overflow);
    ASSERT_EQ(reference.n, actual.represented);
    ASSERT(actual.n <= reference.n);
    for (size_t i = 0; i < reference.n; i++) {
        const saved_action_t *r = &reference.rows[i];
        if (last_key(&reference, r) != r) { continue; }
        const saved_action_t *a = last_key(&actual, r);
        ASSERT(a); ASSERT_EQ(r->ttl, a->ttl);
        ASSERT_STR_EQ(r->domain, a->domain);
        ASSERT_STR_EQ(r->matched, a->matched); ASSERT_STR_EQ(r->kind, a->kind);
    }
    for (size_t i = 0; i < actual.n; i++) {
        ASSERT(last_key(&reference, &actual.rows[i]));
        ASSERT(actual.rows[i].attempts >= 1 && actual.rows[i].attempts <= 32);
    }
    return GREATEST_TEST_RES_PASS;
}

TEST warm_cname_last_ttl_and_independent_groups(void)
{
    mt_cache_t *ca, *cr;
    mt_dns_pipeline_t *pa = pipeline(&ca, &actual, 2, 3600);
    mt_dns_pipeline_t *pr = pipeline(&cr, &reference, 2, 3600);
    uint8_t middle[256], target[256], ip[4][4] = {{192,0,2,1},{192,0,2,2},{192,0,2,3},{192,0,2,4}};
    size_t ml = make_name(middle, "middle.test"), tl = make_name(target, "target.test");
    mt_dns_rr_t records[6] = {rr("alias.test", 5, 300, middle, ml), rr("middle.test", 5, 300, target, tl)};
    for (size_t i = 0; i < 4; i++) { records[i + 2] = rr("target.test", 1, 300, ip[i], 4); }
    mt_dns_msg_t msg = {.answers = records, .n_answers = 6};
    for (size_t pass = 0; pass < 3; pass++) {
        if (pass == 1) { for (size_t i = 2; i < 6; i++) { records[i].ttl = 60; } }
        if (pass == 2) {
            mt_dns_pipeline_set_additional_ttl(pa, 0); mt_dns_pipeline_set_additional_ttl(pr, 0);
            for (size_t i = 2; i < 6; i++) { records[i].ttl = 0; }
        }
        reset_capture(&actual); reset_capture(&reference);
        mt_dns_pipeline_handle_message(pa, &msg, 1000);
        stream_records(pr, &msg, 1000);
        CHECK_CALL(equivalent());
        ASSERT_EQ(8u, actual.n);
        ASSERT_EQ(pass ? 24u : 8u, reference.n);
        for (size_t i = 0; i < actual.n; i++) {
            ASSERT_EQ(pass == 0 ? 3900u : pass == 1 ? 3660u : 0u, actual.rows[i].ttl);
        }
    }
    mt_dns_pipeline_destroy(pa); mt_dns_pipeline_destroy(pr);
    mt_cache_destroy(ca); mt_cache_destroy(cr); PASS();
}

TEST additional_ttl_saturates_instead_of_wrapping(void)
{
    mt_cache_t *cache;
    mt_dns_pipeline_t *p = pipeline(&cache, &actual, 1, UINT32_MAX);
    uint8_t ip[4] = {192, 0, 2, 30}, target[256];
    size_t target_len = make_name(target, "target.test");
    mt_dns_rr_t records[] = {
        rr("alias.test", MT_DNS_TYPE_CNAME, 30, target, target_len),
        rr("target.test", MT_DNS_TYPE_A, 30, ip, sizeof(ip)),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = 2};
    reset_capture(&actual);
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT(actual.n > 0u);
    for (size_t i = 0; i < actual.n; i++) {
        ASSERT_EQ(UINT32_MAX, actual.rows[i].ttl);
    }
    mt_dns_pipeline_set_additional_ttl(p, 4);
    reset_capture(&actual);
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT(actual.n > 0u);
    for (size_t i = 0; i < actual.n; i++) {
        ASSERT_EQ(34u, actual.rows[i].ttl);
    }
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache); PASS();
}

TEST address_runs_match_once_and_keep_record_order(void)
{
    uint8_t a[] = {192,0,2,1}, b[] = {192,0,2,2}, v6[16] = {0x20,1,0xd,0xb8};
    mt_dns_rr_t records[] = {
        rr("host.test", MT_DNS_TYPE_A, 30, a, sizeof(a)),
        rr("host.test", MT_DNS_TYPE_AAAA, 40, v6, sizeof(v6)),
        rr("host.test", MT_DNS_TYPE_A, 10, b, sizeof(b)),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = 3};
    const size_t sizes[] = {1, 32, 33};
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        mt_cache_t *cache;
        size_t n = sizes[k];
        mt_dns_pipeline_t *p = pipeline(&cache, &actual, n, 0);
        reset_capture(&actual);
        match_calls = 0;
        mt_dns_pipeline_handle_message(p, &msg, 1000);
        ASSERT_EQ(3 * n, actual.n);
        if (n <= 32) { ASSERT_EQ(n, match_calls); }
        for (size_t i = 0; i < actual.n; i++) {
            const mt_dns_rr_t *r = &records[i / n];
            ASSERT_EQ(i % n + 1, actual.rows[i].group.b[3]);
            ASSERT_EQ(r->ttl, actual.rows[i].ttl);
            ASSERT_EQ(r->rdata_len, actual.rows[i].len);
            ASSERT_MEM_EQ(r->rdata, actual.rows[i].addr, r->rdata_len);
        }
        /* Misses can be shared too. A new response must use its own snapshot. */
        mt_dns_pipeline_set_snapshot(p, snapshot(n, "absent.test"));
        reset_capture(&actual);
        match_calls = 0;
        mt_dns_pipeline_handle_message(p, &msg, 1001);
        ASSERT_EQ(0u, actual.n);
        if (n <= 32) { ASSERT_EQ(n, match_calls); }
        mt_dns_pipeline_destroy(p);
        mt_cache_destroy(cache);
    }
    PASS();
}

TEST address_runs_refresh_matches_after_alias_changes(void)
{
    mt_cache_t *cache;
    mt_dns_pipeline_t *p = pipeline(&cache, &actual, 1, 0);
    mt_dns_pipeline_set_snapshot(p, snapshot(1, "hit.test"));
    /* Exercise a heap-backed reverse view, then grow the address array. */
    for (int i = 0; i < 12; i++) {
        char name[32];
        snprintf(name, sizeof(name), "alias%d.test", i);
        mt_cache_add_alias(cache, name, "host.test", 120, 1000);
    }
    mt_cache_add_alias(cache, "hit.test", "host.test", 120, 1000);
    uint8_t ips[5][4] = {{192,0,2,1}, {192,0,2,2}, {192,0,2,3}, {192,0,2,4}, {192,0,2,5}};
    uint8_t other[256];
    size_t len = make_name(other, "other.test");
    mt_dns_rr_t records[] = {
        rr("host.test", MT_DNS_TYPE_A, 10, ips[0], 4),
        rr("host.test", MT_DNS_TYPE_A, 20, ips[1], 4),
        rr("Host.test", MT_DNS_TYPE_A, 30, ips[2], 4),
        rr("host.test", MT_DNS_TYPE_A, 40, ips[3], 4),
        rr("hit.test", MT_DNS_TYPE_CNAME, 120, other, len),
        rr("host.test", MT_DNS_TYPE_A, 50, ips[4], 4),
        rr("host.test", MT_DNS_TYPE_A, 0, ips[3], 4),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = sizeof(records) / sizeof(records[0])};
    reset_capture(&actual);
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT_EQ(3u, actual.n);
    ASSERT_EQ(1u, actual.rows[0].addr[3]);
    ASSERT_EQ(2u, actual.rows[1].addr[3]);
    ASSERT_EQ(4u, actual.rows[2].addr[3]);
    ASSERT_EQ(40u, actual.rows[2].ttl);
    for (size_t i = 0; i < actual.n; i++) {
        ASSERT_STR_EQ("hit.test", actual.rows[i].matched);
    }
    mt_cache_addr_t *live = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_cache_get_addresses(cache, "host.test", 1000, &live, &n));
    ASSERT_EQ(3u, n);
    ASSERT_EQ(5u, live[2].addr[3]);
    free(live);
    mt_dns_pipeline_destroy(p);
    mt_cache_destroy(cache);
    PASS();
}

TEST boundaries_are_lossless_and_own_transient_names(void)
{
    const size_t sizes[] = {1, 31, 32, 33, 65, 100};
    for (size_t long_names = 0; long_names < 2; long_names++) {
        for (size_t n = 0; n < sizeof(sizes) / sizeof(sizes[0]); n++) {
            mt_cache_t *ca, *cr;
            mt_dns_pipeline_t *pa = pipeline(&ca, &actual, 2, 0);
            mt_dns_pipeline_t *pr = pipeline(&cr, &reference, 2, 0);
            mt_dns_rr_t records[100]; uint8_t ip[100][16];
            for (size_t i = 0; i < sizes[n]; i++) {
                char name[256];
                if (long_names) {
                    memset(name, 'a', 202); name[50] = name[101] = name[152] = '.'; name[202] = 0;
                    name[0] = (char)('a' + (int)(i % 26));
                } else { snprintf(name, sizeof(name), "n%zu.test", i % 8); }
                memset(ip[i], 0, sizeof(ip[i])); ip[i][0] = 192; ip[i][3] = (uint8_t)(i % 40);
                size_t len = i % 3 ? 4 : 16;
                records[i] = rr(name, len == 4 ? 1 : 28, (uint32_t)(100 - i), ip[i], len);
            }
            mt_dns_msg_t msg = {.answers = records, .n_answers = sizes[n]};
            reset_capture(&actual); reset_capture(&reference);
            mt_dns_pipeline_handle_message(pa, &msg, 1000); stream_records(pr, &msg, 1000);
            CHECK_CALL(equivalent());
            mt_dns_pipeline_destroy(pa); mt_dns_pipeline_destroy(pr);
            mt_cache_destroy(ca); mt_cache_destroy(cr);
        }
    }
    PASS();
}

static uint32_t rng = 0x7b317f23u;
static uint32_t next_random(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }
TEST mixed_stream_reference_and_reload(void)
{
    mt_cache_t *ca, *cr;
    mt_dns_pipeline_t *pa = pipeline(&ca, &actual, 2, 10);
    mt_dns_pipeline_t *pr = pipeline(&cr, &reference, 2, 10);
    for (size_t round = 0; round < 150; round++) {
        if (round % 25 == 0) {
            const char *pattern = round % 50 ? "n1*" : "*";
            mt_dns_pipeline_set_snapshot(pa, snapshot(2, pattern));
            mt_dns_pipeline_set_snapshot(pr, snapshot(2, pattern));
        }
        mt_dns_rr_t records[80]; uint8_t data[80][256];
        size_t count = 2 + next_random() % 79;
        for (size_t i = 0; i < count; i++) {
            char name[32], target[32];
            snprintf(name, sizeof(name), "n%u.test", next_random() % 16);
            snprintf(target, sizeof(target), "n%u.test", next_random() % 16);
            uint32_t choice = next_random() % 6, ttl = next_random() % 121;
            memset(data[i], 0, sizeof(data[i])); data[i][0] = 192; data[i][3] = (uint8_t)(next_random() % 12);
            uint16_t type = choice == 0 ? 5 : choice == 1 ? 28 : choice == 2 ? 2 : 1;
            size_t len = type == 5 ? make_name(data[i], target) : type == 28 ? 16 : 4;
            if (choice == 5) { len = 3; } /* invalid A, ignored */
            records[i] = rr(name, type, ttl, data[i], len);
        }
        mt_dns_msg_t msg = {.answers = records, .n_answers = count,
                            .authority = records, .n_authority = count,
                            .additional = records, .n_additional = count,
                            .flags = round % 23 ? 0 : 3};
        reset_capture(&actual); reset_capture(&reference);
        int64_t now = 1000 + (int64_t)round;
        mt_dns_pipeline_handle_message(pa, &msg, now); stream_records(pr, &msg, now);
        CHECK_CALL(equivalent());
        for (unsigned d = 0; d < 16; d++) {
            char name[32]; snprintf(name, sizeof(name), "n%u.test", d);
            mt_cache_addr_t *aa = NULL, *ar = NULL; size_t na = 0, nr = 0;
            ASSERT_EQ(MT_OK, mt_cache_get_addresses(ca, name, now, &aa, &na));
            ASSERT_EQ(MT_OK, mt_cache_get_addresses(cr, name, now, &ar, &nr)); ASSERT_EQ(nr, na);
            for (size_t j = 0; j < na; j++) {
                ASSERT_EQ(ar[j].addr_len, aa[j].addr_len); ASSERT_EQ(ar[j].deadline, aa[j].deadline);
                ASSERT_EQ(0, memcmp(ar[j].addr, aa[j].addr, aa[j].addr_len));
            }
            free(aa); free(ar);
        }
    }
    mt_dns_pipeline_destroy(pa); mt_dns_pipeline_destroy(pr);
    mt_cache_destroy(ca); mt_cache_destroy(cr); PASS();
}

TEST cname_only_retains_cached_addresses_and_null_sink(void)
{
    mt_cache_t *cache;
    mt_dns_pipeline_t *p = pipeline(&cache, &actual, 1, 0);
    uint8_t ip[4] = {203,0,113,7}, target[256];
    mt_cache_add_address(cache, "target.test", ip, 4, 90, 1000);
    size_t len = make_name(target, "target.test");
    mt_dns_rr_t records[] = {rr("a.test", 5, 60, target, len), rr("b.test", 5, 60, target, len)};
    mt_dns_msg_t msg = {.answers = records, .n_answers = 2};
    reset_capture(&actual); mt_dns_pipeline_handle_message(p, &msg, 1010);
    ASSERT_EQ(1u, actual.n); ASSERT_EQ(2u, actual.represented); ASSERT_EQ(80u, actual.rows[0].ttl);
    mt_dns_pipeline_set_snapshot(p, snapshot(0, "*"));
    reset_capture(&actual); mt_dns_pipeline_handle_message(p, &msg, 1010); ASSERT_EQ(0u, actual.n);
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache);
    p = pipeline(&cache, NULL, 1, 0);
    records[0] = rr("target.test", 1, 60, ip, 4); msg.n_answers = 1;
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    mt_cache_addr_t *a = NULL; size_t count = 0;
    ASSERT_EQ(MT_OK, mt_cache_get_addresses(cache, "target.test", 1000, &a, &count));
    ASSERT_EQ(1u, count); free(a); mt_dns_pipeline_destroy(p); mt_cache_destroy(cache); PASS();
}

TEST coalesced_writes_follow_the_order_of_their_last_occurrence(void)
{
    mt_cache_t *cache;
    mt_dns_pipeline_t *p = pipeline(&cache, &actual, 1, 0);
    uint8_t a[4] = {192,0,2,1}, b[4] = {192,0,2,2}, v6[16] = {192,0,2,1};
    mt_dns_rr_t records[] = {
        rr("early.test", 1, 100, a, 4),
        rr("middle.test", 1, 20, b, 4),
        rr("last.test", 1, 0, a, 4),
        rr("v6.test", 28, 15, v6, 16),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = 4};
    reset_capture(&actual); mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT_EQ(3u, actual.n); ASSERT_EQ(4u, actual.represented);
    ASSERT_STR_EQ("middle.test", actual.rows[0].domain);
    ASSERT_EQ(20u, actual.rows[0].ttl); ASSERT_EQ(1u, actual.rows[0].attempts);
    ASSERT_STR_EQ("last.test", actual.rows[1].domain);
    ASSERT_EQ(0u, actual.rows[1].ttl); ASSERT_EQ(2u, actual.rows[1].attempts);
    ASSERT_EQ(4u, actual.rows[1].len);
    ASSERT_STR_EQ("v6.test", actual.rows[2].domain);
    ASSERT_EQ(16u, actual.rows[2].len); ASSERT_EQ(15u, actual.rows[2].ttl);
    ASSERT_EQ(1u, actual.rows[2].attempts);
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache); PASS();
}

TEST duplicate_run_preserves_the_full_attempt_budget_across_chunks(void)
{
    mt_cache_t *cache;
    mt_dns_pipeline_t *p = pipeline(&cache, &actual, 1, 0);
    uint8_t ip[4] = {192,0,2,1};
    mt_dns_rr_t records[65];
    for (size_t i = 0; i < 65; i++) {
        records[i] = rr("n.test", 1, (uint32_t)(64 - i), ip, 4);
    }
    mt_dns_msg_t msg = {.answers = records, .n_answers = 65};
    reset_capture(&actual); mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT_EQ(3u, actual.n); ASSERT_EQ(65u, actual.represented);
    ASSERT_EQ(32u, actual.rows[0].attempts); ASSERT_EQ(33u, actual.rows[0].ttl);
    ASSERT_EQ(32u, actual.rows[1].attempts); ASSERT_EQ(1u, actual.rows[1].ttl);
    ASSERT_EQ(1u, actual.rows[2].attempts); ASSERT_EQ(0u, actual.rows[2].ttl);
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache); PASS();
}

/* The retry assertions invoke main.c:on_match, not a parallel fake sink. */
static struct {
    unsigned attempted, committed, fail, fail_call;
    uint32_t ttl;
    uint8_t family;
    bool absent;
} kernel;
mt_ruleset_t *__wrap_mt_app_find_group_by_id(mt_app_t *app, mt_id_t id);
mt_ruleset_t *__wrap_mt_app_find_subscription_ruleset_by_id(mt_app_t *app, mt_id_t id);
mt_err_t __wrap_mt_ruleset_add_ipv4(mt_ruleset_t *rs, mt_ipv4_subnet_t s, const uint32_t *ttl);
mt_err_t __wrap_mt_ruleset_add_ipv6(mt_ruleset_t *rs, mt_ipv6_subnet_t s, const uint32_t *ttl);
mt_ruleset_t *__wrap_mt_app_find_group_by_id(mt_app_t *app, mt_id_t id)
{ (void)app; (void)id; return kernel.absent ? NULL : (mt_ruleset_t *)&kernel; }
mt_ruleset_t *__wrap_mt_app_find_subscription_ruleset_by_id(mt_app_t *app, mt_id_t id)
{ (void)app; (void)id; return NULL; }
static mt_err_t kernel_add(uint8_t family, const uint32_t *ttl)
{
    kernel.attempted++; kernel.family = family; kernel.ttl = *ttl;
    if (kernel.fail) { kernel.fail--; return MT_ERR_IO; }
    if (kernel.attempted == kernel.fail_call) { return MT_ERR_IO; }
    kernel.committed++; return MT_OK;
}
mt_err_t __wrap_mt_ruleset_add_ipv4(mt_ruleset_t *rs, mt_ipv4_subnet_t s, const uint32_t *ttl)
{ (void)rs; (void)s; return kernel_add(4, ttl); }
mt_err_t __wrap_mt_ruleset_add_ipv6(mt_ruleset_t *rs, mt_ipv6_subnet_t s, const uint32_t *ttl)
{ (void)rs; (void)s; return kernel_add(16, ttl); }
TEST real_sink_retries_final_value_and_future_responses(void)
{
    struct daemon d = {0}; uint8_t ip[16] = {192,0,2,1};
    mt_match_action_t action = {.addr = ip, .addr_len = 4, .ttl_seconds = 60, .attempts = 3,
        .record_domain = "a.test", .matched_name = "a.test", .record_kind = "A", .group_name = "g"};
    memset(&kernel, 0, sizeof(kernel)); kernel.fail = 2;
    on_match(&action, &d); ASSERT_EQ(3u, kernel.attempted); ASSERT_EQ(1u, kernel.committed); ASSERT_EQ(60u, kernel.ttl);
    memset(&kernel, 0, sizeof(kernel)); kernel.fail = 3;
    on_match(&action, &d); ASSERT_EQ(3u, kernel.attempted); ASSERT_EQ(0u, kernel.committed);
    on_match(&action, &d); ASSERT_EQ(4u, kernel.attempted); ASSERT_EQ(1u, kernel.committed);
    action.addr_len = 16; action.ttl_seconds = 0; action.attempts = 0;
    on_match(&action, &d); ASSERT_EQ(5u, kernel.attempted); ASSERT_EQ(2u, kernel.committed);
    ASSERT_EQ(16u, kernel.family); ASSERT_EQ(0u, kernel.ttl);
    kernel.absent = true; on_match(&action, &d); ASSERT_EQ(5u, kernel.attempted);
    memset(&kernel, 0, sizeof(kernel)); kernel.fail = 31; action.attempts = 32;
    on_match(&action, &d); ASSERT_EQ(32u, kernel.attempted); ASSERT_EQ(1u, kernel.committed);
    ASSERT_EQ(0u, kernel.ttl); ASSERT_EQ(16u, kernel.family);
    PASS();
}

static bool start_routing_capture(void)
{
    mt_log_set_level(MT_LOG_DEBUG);
    return mt_log_history_enable(false) && mt_log_history_enable(true);
}
static void stop_routing_capture(void)
{
    (void)mt_log_history_enable(false);
    mt_log_set_level(MT_LOG_ERROR);
}
static uint64_t routing_log_count(void)
{
    mt_log_history_state_t state;
    mt_log_history_state(&state);
    return state.count;
}
static bool read_routing_log(uint64_t id, char *out, size_t size)
{
    mt_log_history_state_t state;
    mt_log_history_state(&state);
    mt_log_history_piece_t piece;
    if (!mt_log_history_read(state.session, id, 0, out, size - 1, &piece) ||
        piece.length != piece.copied) { return false; }
    out[piece.copied] = '\0';
    return true;
}
static void start_daemon_pipeline(struct daemon *d, size_t groups)
{
    memset(&kernel, 0, sizeof(kernel));
    d->cache = mt_cache_create(0);
    d->pipeline = mt_dns_pipeline_create(d->cache, 0, on_match, d);
    if (!d->cache || !d->pipeline) { abort(); }
    mt_dns_pipeline_set_snapshot(d->pipeline, snapshot(groups, "*"));
}
static void stop_daemon_pipeline(struct daemon *d)
{
    mt_dns_pipeline_destroy(d->pipeline);
    mt_cache_destroy(d->cache);
    stop_routing_capture();
}

TEST routing_logs_list_addresses_once_per_response(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 1);
    uint8_t ip[8][4]; mt_dns_rr_t records[8];
    for (size_t i = 0; i < 8; i++) {
        ip[i][0] = 192; ip[i][1] = 0; ip[i][2] = 2; ip[i][3] = (uint8_t)(i + 1);
        records[i] = rr("www.google.com", 1, 3692, ip[i], 4);
    }
    mt_dns_msg_t msg = {.answers = records, .n_answers = 8};
    ASSERT(start_routing_capture());
    on_response(&msg, "192.0.2.10", "udp", &d);
    ASSERT_EQ(8u, kernel.attempted); ASSERT_EQ(8u, kernel.committed);
    ASSERT_EQ(1u, routing_log_count()); ASSERT(d.routing_logs == NULL);
    char line[2048]; ASSERT(read_routing_log(1, line, sizeof(line)));
    const char *body = strstr(line, " DBG "); ASSERT(body);
    ASSERT_STR_EQ(" DBG routing set updated: kind=A addresses=192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8 domain=www.google.com matched=www.google.com group=group ttl=3692 attempts=1\n", body);
    on_response(&msg, "192.0.2.11", "tcp", &d);
    ASSERT_EQ(16u, kernel.attempted); ASSERT_EQ(2u, routing_log_count());
    stop_daemon_pipeline(&d); PASS();
}

TEST routing_logs_keep_groups_domains_families_and_ttls_separate(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 2);
    uint8_t ip[4][4] = {{192,0,2,1},{192,0,2,2},{192,0,2,3},{192,0,2,4}};
    uint8_t v6[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
    mt_dns_rr_t records[] = {
        rr("a.test", 1, 60, ip[0], 4), rr("a.test", 1, 60, ip[1], 4),
        rr("a.test", 1, 59, ip[2], 4), rr("a.test", 28, 60, v6, 16),
        rr("b.test", 1, 60, ip[3], 4),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = 5};
    ASSERT(start_routing_capture()); on_response(&msg, "", "udp", &d);
    ASSERT_EQ(10u, kernel.attempted); ASSERT_EQ(10u, kernel.committed);
    /* Both groups deliberately have the same name; IDs still isolate them. */
    ASSERT_EQ(8u, routing_log_count());
    for (uint64_t id = 1; id <= 8; id++) {
        char line[2048]; ASSERT(read_routing_log(id, line, sizeof(line)));
        if (id <= 2) {
            ASSERT(strstr(line, "kind=A addresses=192.0.2.1,192.0.2.2 domain=a.test"));
            ASSERT(strstr(line, "ttl=60 attempts=1"));
        } else if (id <= 4) {
            ASSERT(strstr(line, "kind=A addresses=192.0.2.3 domain=a.test"));
            ASSERT(strstr(line, "ttl=59 attempts=1"));
        } else if (id <= 6) {
            ASSERT(strstr(line, "kind=AAAA addresses=2001:db8::1 domain=a.test"));
        } else {
            ASSERT(strstr(line, "kind=A addresses=192.0.2.4 domain=b.test"));
        }
    }
    stop_daemon_pipeline(&d); PASS();
}

TEST routing_logs_report_only_successes_and_the_actual_retry_count(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 1);
    uint8_t ip[4][4] = {{192,0,2,1},{192,0,2,2},{192,0,2,3},{192,0,2,4}};
    mt_dns_rr_t records[] = {
        rr("a.test", 1, 60, ip[0], 4), rr("a.test", 1, 60, ip[0], 4),
        rr("a.test", 1, 60, ip[1], 4), rr("a.test", 1, 60, ip[2], 4),
        rr("a.test", 1, 60, ip[3], 4),
    };
    mt_dns_msg_t msg = {.answers = records, .n_answers = 5};
    kernel.fail = 1; kernel.fail_call = 4;
    ASSERT(start_routing_capture()); on_response(&msg, "", "udp", &d);
    ASSERT_EQ(5u, kernel.attempted); ASSERT_EQ(3u, kernel.committed);
    ASSERT_EQ(3u, routing_log_count());
    char line[2048]; ASSERT(read_routing_log(1, line, sizeof(line)));
    ASSERT(strstr(line, " ERR routing set update failed: kind=A address=192.0.2.3 "));
    ASSERT(strstr(line, "ttl=60 attempts=1 error="));
    ASSERT(!strstr(line, " configured_interface=")); ASSERT(!strstr(line, " profile="));
    ASSERT(read_routing_log(2, line, sizeof(line)));
    ASSERT(strstr(line, "addresses=192.0.2.1 domain="));
    ASSERT(strstr(line, "ttl=60 attempts=2"));
    ASSERT(!strstr(line, " configured_interface=")); ASSERT(!strstr(line, " profile="));
    ASSERT(read_routing_log(3, line, sizeof(line)));
    ASSERT(strstr(line, "addresses=192.0.2.2,192.0.2.4 domain="));
    ASSERT(strstr(line, "ttl=60 attempts=1"));
    ASSERT(!strstr(line, " configured_interface=")); ASSERT(!strstr(line, " profile="));
    stop_daemon_pipeline(&d); PASS();
}

TEST routing_logs_group_cached_addresses_from_a_single_cname_answer(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 1);
    uint8_t ip[2][4] = {{192,0,2,1},{192,0,2,2}};
    uint8_t v6[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
    int64_t now = now_unix();
    mt_cache_add_address(d.cache, "target.test", ip[0], 4, 90, now);
    mt_cache_add_address(d.cache, "target.test", ip[1], 4, 90, now);
    mt_cache_add_address(d.cache, "target.test", v6, 16, 90, now);
    uint8_t target[256]; size_t len = make_name(target, "target.test");
    mt_dns_rr_t record = rr("alias.test", 5, 60, target, len);
    mt_dns_msg_t msg = {.answers = &record, .n_answers = 1};
    ASSERT(start_routing_capture()); on_response(&msg, "", "udp", &d);
    ASSERT_EQ(3u, kernel.attempted); ASSERT_EQ(3u, kernel.committed);
    ASSERT_EQ(2u, routing_log_count());
    char line[2048]; ASSERT(read_routing_log(1, line, sizeof(line)));
    ASSERT(strstr(line, "kind=CNAME addresses=192.0.2.1,192.0.2.2 domain=alias.test"));
    ASSERT(read_routing_log(2, line, sizeof(line)));
    ASSERT(strstr(line, "kind=CNAME addresses=2001:db8::1 domain=alias.test"));
    stop_daemon_pipeline(&d); PASS();
}

TEST routing_log_chunks_preserve_all_ipv6_addresses(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 1);
    uint8_t ip[65][16]; mt_dns_rr_t records[65];
    for (size_t i = 0; i < 65; i++) {
        memset(ip[i], 0xff, sizeof(ip[i])); ip[i][15] = (uint8_t)i;
        records[i] = rr("a.test", 28, 60, ip[i], 16);
    }
    mt_dns_msg_t msg = {.answers = records, .n_answers = 65};
    ASSERT(start_routing_capture()); on_response(&msg, "", "udp", &d);
    ASSERT_EQ(65u, kernel.attempted); ASSERT_EQ(65u, kernel.committed);
    ASSERT_EQ(3u, routing_log_count());
    for (size_t i = 0; i < 65; i++) {
        char line[4096], address[INET6_ADDRSTRLEN + 1];
        ASSERT(read_routing_log((uint64_t)(i / 32 + 1), line, sizeof(line)));
        ASSERT(inet_ntop(AF_INET6, ip[i], address, INET6_ADDRSTRLEN));
        size_t len = strlen(address);
        address[len] = (i % 32 == 31 || i == 64) ? ' ' : ',';
        address[len + 1] = '\0';
        ASSERT(strstr(line, address));
    }
    stop_daemon_pipeline(&d); PASS();
}

TEST routing_logs_preserve_owned_metadata_and_oversized_values(void)
{
    routing_log_batch_t batch = {.count = 0, .text_used = 0};
    struct daemon d = {.routing_logs = &batch};
    uint8_t ip[4] = {192,0,2,1};
    char domain[] = "original.test", matched[] = "*.test", group[] = "original group";
    mt_match_action_t action = {.addr = ip, .addr_len = 4, .ttl_seconds = 0,
        .record_domain = domain, .matched_name = matched, .record_kind = "A", .group_name = group};
    memset(&kernel, 0, sizeof(kernel)); ASSERT(start_routing_capture());
    on_match(&action, &d);
    memset(domain, 'x', sizeof(domain) - 1); memset(matched, 'x', sizeof(matched) - 1);
    memset(group, 'x', sizeof(group) - 1);
    flush_routing_logs(&batch);
    char line[8192]; ASSERT(read_routing_log(1, line, sizeof(line)));
    ASSERT(strstr(line, "domain=original.test matched=*.test group=original group "));
    ASSERT(strstr(line, "group=original group ttl=0 attempts=1\n"));
    char long_group[5000]; memset(long_group, 'g', sizeof(long_group));
    memcpy(long_group + sizeof(long_group) - 9, "THE-END!", 9);
    action.group_name = long_group;
    on_match(&action, &d); flush_routing_logs(&batch);
    ASSERT_EQ(2u, routing_log_count()); ASSERT_EQ(2u, kernel.committed);
    ASSERT(read_routing_log(2, line, sizeof(line)));
    ASSERT(strstr(line, long_group)); ASSERT(strstr(line, "THE-END! ttl=0 attempts=1\n"));
    stop_routing_capture(); PASS();
}

TEST routing_logs_respect_level_and_missing_rulesets(void)
{
    struct daemon d = {0}; start_daemon_pipeline(&d, 1);
    uint8_t ip[2][4] = {{192,0,2,1},{192,0,2,2}};
    mt_dns_rr_t records[] = {rr("a.test", 1, 60, ip[0], 4), rr("a.test", 1, 60, ip[1], 4)};
    mt_dns_msg_t msg = {.answers = records, .n_answers = 2};
    ASSERT(start_routing_capture()); mt_log_set_level(MT_LOG_INFO);
    on_response(&msg, "", "udp", &d);
    ASSERT_EQ(2u, kernel.committed); ASSERT_EQ(0u, routing_log_count());
    ASSERT(d.routing_logs == NULL);
    mt_log_set_level(MT_LOG_DEBUG); kernel.absent = true;
    on_response(&msg, "", "udp", &d);
    ASSERT_EQ(2u, kernel.attempted); ASSERT_EQ(0u, routing_log_count());
    stop_daemon_pipeline(&d); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN(); mt_log_set_level(MT_LOG_ERROR);
    RUN_TEST(warm_cname_last_ttl_and_independent_groups);
    RUN_TEST(additional_ttl_saturates_instead_of_wrapping);
    RUN_TEST(address_runs_match_once_and_keep_record_order);
    RUN_TEST(address_runs_refresh_matches_after_alias_changes);
    RUN_TEST(boundaries_are_lossless_and_own_transient_names);
    RUN_TEST(mixed_stream_reference_and_reload);
    RUN_TEST(cname_only_retains_cached_addresses_and_null_sink);
    RUN_TEST(coalesced_writes_follow_the_order_of_their_last_occurrence);
    RUN_TEST(duplicate_run_preserves_the_full_attempt_budget_across_chunks);
    RUN_TEST(real_sink_retries_final_value_and_future_responses);
    RUN_TEST(routing_logs_list_addresses_once_per_response);
    RUN_TEST(routing_logs_keep_groups_domains_families_and_ttls_separate);
    RUN_TEST(routing_logs_report_only_successes_and_the_actual_retry_count);
    RUN_TEST(routing_logs_group_cached_addresses_from_a_single_cname_answer);
    RUN_TEST(routing_log_chunks_preserve_all_ipv6_addresses);
    RUN_TEST(routing_logs_preserve_owned_metadata_and_oversized_values);
    RUN_TEST(routing_logs_respect_level_and_missing_rulesets);
    GREATEST_MAIN_END();
}
