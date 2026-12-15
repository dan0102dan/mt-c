/* Direct port of src/backend/utils/recordsCache/records_test.go. Uses an
 * injected `now` instead of wall-clock sleeps (Go's tests really sleep;
 * we don't need to burn wall time to prove the same logic). */
#include "greatest.h"

#include <string.h>

#include "magitrickle/dns_cache.h"
#include "magitrickle/dnspipeline.h"

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t count, size_t size);
char *__real_strdup(const char *s);
void *__real_realloc(void *p, size_t n);
char *__wrap_strdup(const char *s);
void *__wrap_realloc(void *p, size_t n);
static size_t alloc_until_failure;
static bool fail_one_allocation(void)
{
    return alloc_until_failure && --alloc_until_failure == 0;
}
void *__wrap_malloc(size_t size)
{ return fail_one_allocation() ? NULL : __real_malloc(size); }
void *__wrap_calloc(size_t count, size_t size)
{ return fail_one_allocation() ? NULL : __real_calloc(count, size); }
char *__wrap_strdup(const char *s)
{ return fail_one_allocation() ? NULL : __real_strdup(s); }
void *__wrap_realloc(void *p, size_t n)
{ return fail_one_allocation() ? NULL : __real_realloc(p, n); }

static const uint8_t IP1234[4] = {1, 2, 3, 4};
static const uint8_t IP5678[4] = {5, 6, 7, 8};
static const uint8_t IP9101112[4] = {9, 10, 11, 12};

static bool strs_contain(char **strs, size_t n, const char *s)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(strs[i], s) == 0) {
            return true;
        }
    }
    return false;
}

TEST loop_detection(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_alias(r, "1", "2", 60, 1000);
    mt_cache_add_alias(r, "2", "1", 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "1", 1000, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_get_addresses(r, "2", 1000, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST cname_resolution(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 60, 1000);
    mt_cache_add_alias(r, "gateway.example.com", "example.com", 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK,
              mt_cache_get_addresses(r, "gateway.example.com", 1000, &a, &n));
    ASSERT(n > 0);
    ASSERT_EQ(0, memcmp(a[0].addr, IP1234, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST plain_a_record(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 60, 1000);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1000, &a, &n);
    ASSERT(n > 0);
    ASSERT_EQ(0, memcmp(a[0].addr, IP1234, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST deprecated_expires(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 0, 1000);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    /* ttl=0 => deadline==now; "now" one second later must be expired
     * (Go: !now.After(deadline) keeps; here strict > excludes deadline
     * itself, matching deadline == insert_time meaning already expired a
     * moment later) */
    mt_cache_get_addresses(r, "example.com", 1001, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST not_existed_a(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1000, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST not_existed_cname_alias(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_alias(r, "gateway.example.com", "example.com", 60, 1000);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "gateway.example.com", 1000, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST replacing_alias_with_direct_address(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_alias(r, "gateway.example.com", "example.com", 60, 1000);
    mt_cache_add_address(r, "gateway.example.com", IP1234, 4, 60, 1000);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "gateway.example.com", 1000, &a, &n);
    ASSERT_EQ(0, memcmp(a[0].addr, IP1234, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST aliases_bfs(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "1", IP1234, 4, 60, 1000);
    mt_cache_add_alias(r, "2", "1", 60, 1000);
    mt_cache_add_alias(r, "3", "2", 60, 1000);
    mt_cache_add_alias(r, "4", "2", 60, 1000);
    mt_cache_add_alias(r, "5", "1", 60, 1000);

    char **aliases = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_cache_get_aliases(r, "1", &aliases, &n));
    ASSERT(strs_contain(aliases, n, "1"));
    ASSERT(strs_contain(aliases, n, "2"));
    ASSERT(strs_contain(aliases, n, "3"));
    ASSERT(strs_contain(aliases, n, "4"));
    ASSERT(strs_contain(aliases, n, "5"));
    mt_cache_free_strings(aliases, n);
    mt_cache_destroy(r);
    PASS();
}

TEST multiple_addresses(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 60, 1000);
    mt_cache_add_address(r, "example.com", IP5678, 4, 60, 1000);
    mt_cache_add_address(r, "example.com", IP9101112, 4, 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1000, &a, &n);
    ASSERT_EQ(3u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST address_deadline_update(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 1, 1000);
    mt_cache_add_address(r, "example.com", IP1234, 4, 60, 1000); /* refresh */

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1000, &a, &n);
    ASSERT_EQ(1u, (unsigned)n);
    free(a);

    /* 2s later: original 1s ttl would have expired, but refresh (60s) keeps
     * it valid */
    mt_cache_get_addresses(r, "example.com", 1002, &a, &n);
    ASSERT_EQ(1u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST alias_update_repoints(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "target1", IP1234, 4, 60, 1000);
    mt_cache_add_address(r, "target2", IP5678, 4, 60, 1000);

    mt_cache_add_alias(r, "alias", "target1", 60, 1000);
    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "alias", 1000, &a, &n);
    ASSERT_EQ(0, memcmp(a[0].addr, IP1234, 4));
    free(a);

    mt_cache_add_alias(r, "alias", "target2", 60, 1000);
    mt_cache_get_addresses(r, "alias", 1000, &a, &n);
    ASSERT_EQ(0, memcmp(a[0].addr, IP5678, 4));
    free(a);

    char **aliases = NULL;
    mt_cache_get_aliases(r, "target1", &aliases, &n);
    ASSERT_FALSE(strs_contain(aliases, n, "alias"));
    mt_cache_free_strings(aliases, n);

    mt_cache_get_aliases(r, "target2", &aliases, &n);
    ASSERT(strs_contain(aliases, n, "alias"));
    mt_cache_free_strings(aliases, n);

    mt_cache_destroy(r);
    PASS();
}

TEST aliases_with_expired_address_after_cleanup(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "1", IP1234, 4, 0, 1000);
    mt_cache_add_alias(r, "2", "1", 60, 1000);

    mt_cache_cleanup(r, 1001); /* expires "1"'s address */

    char **aliases = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_cache_get_aliases(r, "1", &aliases, &n));
    ASSERT(n > 0);
    mt_cache_free_strings(aliases, n);

    mt_cache_addr_t *a = NULL;
    mt_cache_get_addresses(r, "2", 1001, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST expired_alias_in_chain(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "target", IP1234, 4, 60, 1000);
    mt_cache_add_alias(r, "middle", "target", 0, 1000); /* expires immediately */
    mt_cache_add_alias(r, "start", "middle", 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "start", 1001, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST deep_cname_chain(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "level5", (const uint8_t[]){5, 5, 5, 5}, 4, 60,
                         1000);
    mt_cache_add_alias(r, "level4", "level5", 60, 1000);
    mt_cache_add_alias(r, "level3", "level4", 60, 1000);
    mt_cache_add_alias(r, "level2", "level3", 60, 1000);
    mt_cache_add_alias(r, "level1", "level2", 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "level1", 1000, &a, &n);
    ASSERT(n > 0);
    uint8_t want[4] = {5, 5, 5, 5};
    ASSERT_EQ(0, memcmp(a[0].addr, want, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST list_known_domains(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "domain1.com", IP1234, 4, 60, 1000);
    mt_cache_add_address(r, "domain2.com", IP5678, 4, 60, 1000);
    mt_cache_add_alias(r, "alias1.com", "domain1.com", 60, 1000);
    mt_cache_add_alias(r, "alias2.com", "domain2.com", 60, 1000);

    char **domains = NULL;
    size_t n = 0;
    ASSERT_EQ(MT_OK, mt_cache_list_known_domains(r, &domains, &n));
    ASSERT_EQ(4u, (unsigned)n);
    ASSERT(strs_contain(domains, n, "domain1.com"));
    ASSERT(strs_contain(domains, n, "domain2.com"));
    ASSERT(strs_contain(domains, n, "alias1.com"));
    ASSERT(strs_contain(domains, n, "alias2.com"));
    mt_cache_free_strings(domains, n);
    mt_cache_destroy(r);
    PASS();
}

TEST self_alias_ignored(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", IP1234, 4, 60, 1000);
    mt_cache_add_alias(r, "example.com", "example.com", 60, 1000);

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1000, &a, &n);
    ASSERT(n > 0);
    ASSERT_EQ(0, memcmp(a[0].addr, IP1234, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST partial_expired_addresses(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "example.com", (const uint8_t[]){1, 1, 1, 1}, 4,
                         0, 1000); /* expires immediately */
    mt_cache_add_address(r, "example.com", (const uint8_t[]){2, 2, 2, 2}, 4,
                         60, 1000); /* valid */

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "example.com", 1001, &a, &n);
    ASSERT_EQ(1u, (unsigned)n);
    uint8_t want[4] = {2, 2, 2, 2};
    ASSERT_EQ(0, memcmp(a[0].addr, want, 4));
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST cleanup_removes_only_expired(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "expired.com", IP1234, 4, 0, 1000);
    mt_cache_add_address(r, "valid.com", IP5678, 4, 60, 1000);
    mt_cache_add_alias(r, "expired-alias.com", "valid.com", 0, 1000);
    mt_cache_add_alias(r, "valid-alias.com", "valid.com", 60, 1000);
    mt_cache_add_alias(r, "valid-expired-alias.com", "expired.com", 60, 1000);

    mt_cache_cleanup(r, 1001);

    char **domains = NULL;
    size_t n = 0;
    mt_cache_list_known_domains(r, &domains, &n);
    ASSERT_FALSE(strs_contain(domains, n, "expired.com"));
    ASSERT_FALSE(strs_contain(domains, n, "expired-alias.com"));
    ASSERT(strs_contain(domains, n, "valid.com"));
    ASSERT(strs_contain(domains, n, "valid-alias.com"));
    ASSERT(strs_contain(domains, n, "valid-expired-alias.com"));
    mt_cache_free_strings(domains, n);
    mt_cache_destroy(r);
    PASS();
}

TEST get_aliases_no_reverse(void)
{
    mt_cache_t *r = mt_cache_create(0);
    mt_cache_add_address(r, "standalone.com", IP1234, 4, 60, 1000);
    char **aliases = NULL;
    size_t n = 0;
    mt_cache_get_aliases(r, "standalone.com", &aliases, &n);
    ASSERT_EQ(1u, (unsigned)n);
    ASSERT_STR_EQ("standalone.com", aliases[0]);
    mt_cache_free_strings(aliases, n);
    mt_cache_destroy(r);
    PASS();
}

TEST get_aliases_unknown_domain(void)
{
    mt_cache_t *r = mt_cache_create(0);
    char **aliases = NULL;
    size_t n = 0;
    mt_cache_get_aliases(r, "unknown.com", &aliases, &n);
    ASSERT_EQ(1u, (unsigned)n);
    ASSERT_STR_EQ("unknown.com", aliases[0]);
    mt_cache_free_strings(aliases, n);
    mt_cache_destroy(r);
    PASS();
}

TEST bounded_domain_count_drops(void)
{
    mt_cache_t *r = mt_cache_create(2);
    mt_cache_add_address(r, "a.com", IP1234, 4, 60, 1000);
    mt_cache_add_address(r, "b.com", IP1234, 4, 60, 1000);
    ASSERT_EQ(2u, (unsigned)mt_cache_domain_count(r));
    mt_cache_add_address(r, "c.com", IP1234, 4, 60, 1000); /* over cap */
    ASSERT_EQ(2u, (unsigned)mt_cache_domain_count(r));
    ASSERT_EQ(1u, (unsigned)mt_cache_dropped(r));

    mt_cache_addr_t *a = NULL;
    size_t n = 0;
    mt_cache_get_addresses(r, "c.com", 1000, &a, &n);
    ASSERT_EQ(0u, (unsigned)n);
    free(a);
    /* existing domains can still gain addresses/aliases past the cap */
    mt_cache_add_address(r, "a.com", IP5678, 4, 60, 1000);
    mt_cache_get_addresses(r, "a.com", 1000, &a, &n);
    ASSERT_EQ(2u, (unsigned)n);
    free(a);
    mt_cache_destroy(r);
    PASS();
}

TEST aliases_bfs_order_growth_cycles_and_owned_output(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_cache_add_alias(cache, "a", "root", 60, 1000);
    mt_cache_add_alias(cache, "b", "root", 60, 1000);
    mt_cache_add_alias(cache, "c", "a", 60, 1000);
    mt_cache_add_alias(cache, "root", "c", 60, 1000); /* cycle */
    for (unsigned i = 0; i < 32; i++) {
        char name[32]; snprintf(name, sizeof(name), "leaf%u", i);
        mt_cache_add_alias(cache, name, "b", 60, 1000);
    }
    char **names = NULL; size_t n = 0;
    ASSERT_EQ(MT_OK, mt_cache_get_aliases(cache, "root", &names, &n));
    ASSERT_EQ(36u, n);
    ASSERT_STR_EQ("root", names[0]); ASSERT_STR_EQ("a", names[1]);
    ASSERT_STR_EQ("b", names[2]); ASSERT_STR_EQ("c", names[3]);
    mt_cache_destroy(cache); /* caller owns every result, even after destroy */
    for (unsigned i = 0; i < 32; i++) {
        char name[32]; snprintf(name, sizeof(name), "leaf%u", i);
        ASSERT_STR_EQ(name, names[i + 4]);
    }
    mt_cache_free_strings(names, n); PASS();
}

TEST aliases_allocation_failure_cleans_partial_output(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    for (unsigned i = 0; i < 40; i++) {
        char name[32]; snprintf(name, sizeof(name), "leaf%u", i);
        mt_cache_add_alias(cache, name, "root", 60, 1000);
    }
    bool reached_success = false;
    for (size_t fail = 1; fail < 100; fail++) {
        char **names = NULL; size_t n = 123;
        alloc_until_failure = fail;
        mt_err_t err = mt_cache_get_aliases(cache, "root", &names, &n);
        alloc_until_failure = 0;
        if (err == MT_OK) {
            ASSERT_EQ(41u, n); mt_cache_free_strings(names, n); reached_success = true; break;
        }
        ASSERT_EQ(MT_ERR_NOMEM, err); ASSERT(names == NULL); ASSERT_EQ(0u, n);
        ASSERT_EQ(MT_OK, mt_cache_get_aliases(cache, "root", &names, &n));
        ASSERT_EQ(41u, n); mt_cache_free_strings(names, n);
    }
    ASSERT(reached_success); mt_cache_destroy(cache); PASS();
}

TEST failed_inserts_release_capacity_and_preserve_existing_edges(void)
{
    for (size_t fail = 1; fail <= 2; fail++) {
        mt_cache_t *cache = mt_cache_create(1); ASSERT(cache);
        alloc_until_failure = fail;
        mt_cache_add_alias(cache, "src", "dst", 120, 1000);
        alloc_until_failure = 0;
        ASSERT_EQ(0u, mt_cache_domain_count(cache));
        ASSERT_EQ(1u, mt_cache_dropped(cache));
        mt_cache_names_t view;
        ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "dst", &view));
        ASSERT_EQ(1u, view.n);
        mt_cache_release_names(&view);
        alloc_until_failure = 1; /* domain and first address share a block */
        mt_cache_add_address(cache, "failed", IP1234, 4, 60, 1000);
        alloc_until_failure = 0;
        ASSERT_EQ(0u, mt_cache_domain_count(cache));
        mt_cache_add_address(cache, "ok", IP5678, 4, 60, 1000);
        ASSERT_EQ(1u, mt_cache_domain_count(cache));
        mt_cache_destroy(cache);
    }
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_cache_add_address(cache, "old", IP1234, 4, 60, 1000);
    mt_cache_add_alias(cache, "src", "old", 10, 1000);
    mt_cache_add_alias(cache, "peer", "busy", 60, 1000);
    for (size_t i = 0; i < 2; i++) {
        const char *target = i ? "busy" : "new";
        alloc_until_failure = 1;
        mt_cache_add_alias(cache, "src", target, 120, 1000);
        alloc_until_failure = 0;
        ASSERT_EQ(1u, mt_cache_view_addresses(cache, "src", 1001).n);
        ASSERT_EQ(0u, mt_cache_view_addresses(cache, "src", 1010).n);
        mt_cache_names_t view;
        ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "old", &view));
        ASSERT_EQ(2u, view.n); ASSERT_STR_EQ("src", view.items[1]);
        mt_cache_release_names(&view);
        ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, target, &view));
        ASSERT_EQ(i ? 2u : 1u, view.n);
        mt_cache_release_names(&view);
    }
    ASSERT_EQ(2u, mt_cache_dropped(cache));
    mt_cache_destroy(cache); PASS();
}

TEST single_address_survives_promotion_failure_and_expiry(void)
{
    mt_cache_t *cache = mt_cache_create(2); ASSERT(cache);
    const uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1};
    alloc_until_failure = 2;
    mt_cache_add_address(cache, "src", v6, 16, 1, 1000);
    mt_cache_add_address(cache, "src", v6, 16, 60, 1000);
    size_t remaining = alloc_until_failure;
    alloc_until_failure = 0;
    ASSERT_EQ(1u, remaining);
    alloc_until_failure = 1;
    mt_cache_add_address(cache, "src", IP1234, 4, 60, 1000);
    ASSERT_EQ(0u, alloc_until_failure);
    for (size_t fail = 1; fail <= 2; fail++) {
        /* Fail the list allocation, then allocation of the CNAME target. */
        alloc_until_failure = fail;
        mt_cache_add_alias(cache, "src", "dst", 60, 1000);
        ASSERT_EQ(0u, alloc_until_failure);
        mt_cache_names_t names;
        ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "dst", &names));
        ASSERT_EQ(1u, names.n);
        mt_cache_release_names(&names);
        mt_cache_addresses_t a = mt_cache_view_addresses(cache, "src", 1002);
        ASSERT_EQ(1u, a.n);
        ASSERT_EQ(16, a.items[0].addr_len);
        ASSERT_EQ(0, memcmp(v6, a.items[0].addr, 16));
        ASSERT_EQ(1060, a.items[0].deadline);
    }
    ASSERT_EQ(3u, mt_cache_dropped(cache));
    mt_cache_cleanup(cache, 1002); /* back to inline */
    mt_cache_add_alias(cache, "src", "dst", 5, 1002);
    mt_cache_add_address(cache, "src", IP1234, 4, 2, 1002);
    mt_cache_add_address(cache, "src", IP5678, 4, 4, 1002);
    mt_cache_addresses_t a = mt_cache_view_addresses(cache, "src", 1002);
    ASSERT_EQ(3u, a.n);
    ASSERT_EQ(0, memcmp(v6, a.items[0].addr, 16));
    ASSERT_EQ(0, memcmp(IP1234, a.items[1].addr, 4));
    ASSERT_EQ(0, memcmp(IP5678, a.items[2].addr, 4));
    mt_cache_cleanup(cache, 1006); /* still owns a CNAME */
    mt_cache_cleanup(cache, 1007); /* one address remains */
    alloc_until_failure = 1;
    mt_cache_add_address(cache, "src", IP1234, 4, 60, 1007);
    ASSERT_EQ(0u, alloc_until_failure);
    ASSERT_EQ(4u, mt_cache_dropped(cache));
    mt_cache_cleanup(cache, 1060);
    ASSERT_EQ(0u, mt_cache_domain_count(cache));
    mt_cache_add_address(cache, "src", IP9101112, 4, 60, 1061);
    a = mt_cache_view_addresses(cache, "src", 1061);
    ASSERT_EQ(1u, a.n);
    ASSERT_EQ(0, memcmp(IP9101112, a.items[0].addr, 4));
    mt_cache_destroy(cache); PASS();
}

TEST reverse_table_keeps_edges_on_growth_and_shrink_failures(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    char src[32], dst[32];
    for (unsigned i = 0; i < 4608; i++) {
        snprintf(src, sizeof(src), "source%u", i);
        snprintf(dst, sizeof(dst), "target%u", i);
        /* Growth at 1,024 and 4,096 targets is optional. Retry later. */
        if (i == 1023 || i == 4095) { alloc_until_failure = 3; }
        mt_cache_add_alias(cache, src, dst, i == 0 ? 30 : i < 768 ? 10 : 1, 1000);
        ASSERT_EQ(0u, alloc_until_failure);
    }
    ASSERT_EQ(0u, mt_cache_dropped(cache));
    for (unsigned round = 0; round < 4; round++) {
        if (round == 1) { alloc_until_failure = 1; }
        if (round) { mt_cache_cleanup(cache, round == 3 ? 1010 : 1001); }
        ASSERT_EQ(0u, alloc_until_failure);
        size_t live = round == 0 ? 4608 : round == 3 ? 1 : 768;
        ASSERT_EQ(live, mt_cache_domain_count(cache));
        for (unsigned i = 0; i < 4608; i++) {
            snprintf(src, sizeof(src), "source%u", i);
            snprintf(dst, sizeof(dst), "target%u", i);
            mt_cache_names_t names;
            ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, dst, &names));
            ASSERT_EQ(i < live ? 2u : 1u, names.n);
            if (i < live) { ASSERT_STR_EQ(src, names.items[1]); }
            mt_cache_release_names(&names);
        }
    }
    mt_cache_cleanup(cache, 1030);
    ASSERT_EQ(0u, mt_cache_domain_count(cache));
    mt_cache_destroy(cache); PASS();
}

TEST refresh_keeps_swap_order_and_expiry_after_repoint(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_cache_add_alias(cache, "one", "root", 1, 1000);
    mt_cache_add_alias(cache, "two", "root", 1, 1000);
    mt_cache_add_alias(cache, "three", "root", 50, 1000);
    mt_cache_add_alias(cache, "root", "one", 60, 1000);
    mt_cache_add_alias(cache, "one", "root", 60, 1000);
    mt_cache_names_t names;
    ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "root", &names));
    ASSERT_EQ(4u, names.n);
    ASSERT_STR_EQ("three", names.items[1]);
    ASSERT_STR_EQ("two", names.items[2]);
    ASSERT_STR_EQ("one", names.items[3]);
    mt_cache_release_names(&names);
    mt_cache_add_alias(cache, "three", "other", 60, 1000);
    mt_cache_cleanup(cache, 1002);
    ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "root", &names));
    ASSERT_EQ(2u, names.n); ASSERT_STR_EQ("one", names.items[1]);
    mt_cache_release_names(&names);
    mt_cache_cleanup(cache, 1060);
    ASSERT_EQ(0u, mt_cache_domain_count(cache));
    mt_cache_destroy(cache); PASS();
}

TEST reverse_index_survives_shrink_failure_and_returns_to_one_source(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_cache_add_alias(cache, "keep", "target", 60, 1000);
    for (unsigned i = 1; i < 64; i++) {
        char name[32]; snprintf(name, sizeof(name), "leaf%u", i);
        mt_cache_add_alias(cache, name, "target", i <= 15 ? 10 : 1, 1000);
    }
    alloc_until_failure = 1;
    mt_cache_cleanup(cache, 1001);
    ASSERT_EQ(0u, alloc_until_failure);
    mt_cache_names_t names;
    ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "target", &names));
    ASSERT_EQ(17u, names.n);
    mt_cache_release_names(&names);
    mt_cache_cleanup(cache, 1010);
    ASSERT_EQ(1u, mt_cache_domain_count(cache));
    /* The second edge must now grow the inline slot into an array. */
    mt_cache_add_address(cache, "new", IP1234, 4, 60, 1010);
    alloc_until_failure = 1;
    mt_cache_add_alias(cache, "new", "target", 60, 1010);
    ASSERT_EQ(0u, alloc_until_failure);
    ASSERT_EQ(1u, mt_cache_dropped(cache));
    ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "target", &names));
    ASSERT_EQ(2u, names.n); ASSERT_STR_EQ("keep", names.items[1]);
    mt_cache_release_names(&names);
    mt_cache_add_alias(cache, "new", "target", 60, 1010);
    mt_cache_cleanup(cache, 1060);
    ASSERT_EQ(MT_OK, mt_cache_view_aliases(cache, "target", &names));
    ASSERT_EQ(2u, names.n); ASSERT_STR_EQ("new", names.items[1]);
    mt_cache_release_names(&names);
    mt_cache_destroy(cache); PASS();
}

TEST cleanup_compacts_large_address_sets_even_after_failed_shrink(void)
{
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    uint8_t ip[4] = {192, 0, 2, 0};
    for (unsigned i = 1; i <= 64; i++) {
        ip[3] = (uint8_t)i;
        mt_cache_add_address(cache, "src", ip, 4, i == 42 ? 90 : 1, 1000);
    }
    mt_cache_add_alias(cache, "src", "other", 120, 1000);
    alloc_until_failure = 1;
    mt_cache_cleanup(cache, 1002);
    ASSERT_EQ(0u, alloc_until_failure);
    mt_cache_cleanup(cache, 1003);
    mt_cache_addresses_t view = mt_cache_view_addresses(cache, "src", 1003);
    ASSERT_EQ(1u, view.n); ASSERT_EQ(42, view.items[0].addr[3]);
    mt_cache_cleanup(cache, 1090);
    ASSERT_EQ(1u, mt_cache_domain_count(cache));
    mt_cache_add_address(cache, "src", IP1234, 4, 60, 1091);
    ASSERT_EQ(1u, mt_cache_view_addresses(cache, "src", 1091).n);
    mt_cache_destroy(cache); PASS();
}

typedef struct action_counts {
    size_t calls, attempts;
    bool unexpected;
} action_counts_t;

static void count_action(const mt_match_action_t *action, void *ud)
{
    action_counts_t *counts = ud;
    counts->calls++;
    counts->attempts += action->attempts;
    counts->unexpected |= action->ttl_seconds != 60 || strcmp(action->matched_name, "a") ||
                          action->addr_len != 4 || action->addr[3] != 1;
}

TEST warm_pipeline_needs_no_heap_for_short_aliases(void)
{
    mt_rule_t rule = {.type = MT_RULE_DOMAIN, .rule = "a", .enable = true};
    mt_rule_t *rules[] = {&rule};
    mt_group_t group = {.enable = true, .rules = rules, .n_rules = 1};
    mt_group_t *groups[] = {&group};
    mt_config_t cfg = {.groups = groups, .n_groups = 1};
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    action_counts_t count = {0};
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(cache, 0, count_action, &count); ASSERT(p);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg); ASSERT(snap);
    mt_dns_pipeline_set_snapshot(p, snap);
    uint8_t target[] = {1, 'b', 0}, ip[] = {192, 0, 2, 1};
    mt_dns_rr_t rrs[] = {
        {.name = {1, 'a', 0}, .name_len = 3, .rtype = MT_DNS_TYPE_CNAME, .ttl = 60,
         .rdata = target, .rdata_len = sizeof(target)},
        {.name = {1, 'b', 0}, .name_len = 3, .rtype = MT_DNS_TYPE_A, .ttl = 60,
         .rdata = ip, .rdata_len = sizeof(ip)},
    };
    mt_dns_msg_t msg = {.answers = rrs, .n_answers = 2};
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    ASSERT_EQ(1u, count.calls);
    ASSERT_EQ(1u, count.attempts);
    /* An expired entry after a live entry must not reach the sink. */
    mt_cache_add_address(cache, "b", IP5678, 4, 0, 1000);
    alloc_until_failure = 1;
    mt_dns_pipeline_handle_message(p, &msg, 1000);
    size_t untouched = alloc_until_failure;
    alloc_until_failure = 0;
    ASSERT_EQ(1u, untouched);
    ASSERT_EQ(2u, count.calls);
    ASSERT_EQ(3u, count.attempts);
    ASSERT_FALSE(count.unexpected);
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache); PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(failed_inserts_release_capacity_and_preserve_existing_edges);
    RUN_TEST(single_address_survives_promotion_failure_and_expiry);
    RUN_TEST(reverse_table_keeps_edges_on_growth_and_shrink_failures);
    RUN_TEST(refresh_keeps_swap_order_and_expiry_after_repoint);
    RUN_TEST(reverse_index_survives_shrink_failure_and_returns_to_one_source);
    RUN_TEST(cleanup_compacts_large_address_sets_even_after_failed_shrink);
    RUN_TEST(warm_pipeline_needs_no_heap_for_short_aliases);
    RUN_TEST(loop_detection);
    RUN_TEST(cname_resolution);
    RUN_TEST(plain_a_record);
    RUN_TEST(deprecated_expires);
    RUN_TEST(not_existed_a);
    RUN_TEST(not_existed_cname_alias);
    RUN_TEST(replacing_alias_with_direct_address);
    RUN_TEST(aliases_bfs);
    RUN_TEST(multiple_addresses);
    RUN_TEST(address_deadline_update);
    RUN_TEST(alias_update_repoints);
    RUN_TEST(aliases_with_expired_address_after_cleanup);
    RUN_TEST(expired_alias_in_chain);
    RUN_TEST(deep_cname_chain);
    RUN_TEST(list_known_domains);
    RUN_TEST(self_alias_ignored);
    RUN_TEST(partial_expired_addresses);
    RUN_TEST(cleanup_removes_only_expired);
    RUN_TEST(get_aliases_no_reverse);
    RUN_TEST(get_aliases_unknown_domain);
    RUN_TEST(bounded_domain_count_drops);
    RUN_TEST(aliases_bfs_order_growth_cycles_and_owned_output);
    RUN_TEST(aliases_allocation_failure_cleans_partial_output);
    GREATEST_MAIN_END();
}
