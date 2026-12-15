/* Live bytes owned by the DNS cache, measured independently of process RSS.
 * Link this single-threaded fixture with cache.c only, using GNU ld --wrap.
 * The aligned prefix records the original request size on both sides of
 * realloc. Its own storage and allocator overhead are excluded. No timings. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/dns_cache.h"

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%d: %s\n", __LINE__, #expr); exit(1); } } while (0)

typedef union allocation {
    max_align_t alignment;
    size_t bytes;
} allocation_t;

static size_t live_bytes, blocks;
void *__real_realloc(void *old, size_t size);
void __real_free(void *p);
void *__wrap_realloc(void *p, size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t n, size_t size);
char *__wrap_strdup(const char *s);
void __wrap_free(void *p);

void *__wrap_realloc(void *p, size_t size)
{
    CHECK(size && size <= SIZE_MAX - sizeof(allocation_t));
    allocation_t *old = p ? (allocation_t *)p - 1 : NULL;
    size_t previous = old ? old->bytes : 0;
    if (!old) { blocks++; }
    allocation_t *next = __real_realloc(old, sizeof(*next) + size);
    CHECK(next && live_bytes >= previous);
    live_bytes = live_bytes - previous + size;
    next->bytes = size;
    return next + 1;
}

void *__wrap_malloc(size_t size) { return __wrap_realloc(NULL, size); }

void *__wrap_calloc(size_t n, size_t size)
{
    CHECK(n && size <= SIZE_MAX / n);
    return memset(__wrap_malloc(n * size), 0, n * size);
}

char *__wrap_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    return memcpy(__wrap_malloc(n), s, n);
}

void __wrap_free(void *p)
{
    if (!p) { return; }
    allocation_t *a = (allocation_t *)p - 1;
    CHECK(blocks && live_bytes >= a->bytes);
    blocks--;
    live_bytes -= a->bytes;
    __real_free(a);
}

static void sample(const mt_cache_t *cache, const char *name, unsigned batch,
                   const char *stage, size_t domains)
{
    CHECK(!cache || (mt_cache_domain_count(cache) == domains && !mt_cache_dropped(cache)));
    printf("{\"case\":\"%s\",\"batch\":%u,\"stage\":\"%s\",\"domains\":%zu,"
           "\"blocks\":%zu,\"live_bytes\":%zu}\n", name, batch, stage, domains, blocks, live_bytes);
}

static void fill(mt_cache_t *cache, unsigned batch, unsigned count, unsigned per_family,
                 bool sparse, int64_t now)
{
    for (unsigned i = 0; i < count; i++) {
        char src[48], mid[48], dst[48];
        snprintf(dst, sizeof(dst), "target%u-%05u.test", batch, sparse ? 0 : i);
        snprintf(src, sizeof(src), "alias%u-%05u.test", batch, i);
        uint32_t ttl = sparse && i ? 1 : 14;
        if (sparse) {
            mt_cache_add_alias(cache, src, dst, ttl, now);
        } else if (per_family) {
            snprintf(mid, sizeof(mid), "middle%u-%05u.test", batch, i);
            mt_cache_add_alias(cache, src, mid, ttl, now);
            mt_cache_add_alias(cache, mid, dst, ttl, now);
        }
        for (unsigned j = 0; j < (per_family ? per_family : 1); j++) {
            uint8_t ip4[4] = {10, (uint8_t)j, (uint8_t)(i >> 8), (uint8_t)i};
            mt_cache_add_address(cache, dst, ip4, 4, ttl, now);
            if (per_family) {
                uint8_t ip6[16] = {0x20, 1, 0x0d, 0xb8, [13] = (uint8_t)j,
                                   (uint8_t)(i >> 8), (uint8_t)i};
                mt_cache_add_address(cache, dst, ip6, 16, ttl, now);
            }
        }
    }
}

static void exercise(const char *name, unsigned count, unsigned per_family, bool sparse)
{
    mt_cache_t *cache = mt_cache_create(0);
    CHECK(cache && blocks == 1);
    size_t empty = live_bytes;
    size_t domains = sparse ? count + 1 : per_family ? 3 * count : count;
    sample(cache, name, 0, "empty", 0);
    for (unsigned batch = 1; batch <= 2; batch++) {
        int64_t now = 1000 + 30 * batch;
        fill(cache, batch, count, per_family, sparse, now);
        sample(cache, name, batch, "full", domains);
        mt_cache_cleanup(cache, now + 1);
        sample(cache, name, batch, "after_one_second", sparse ? 2 : domains);
        mt_cache_cleanup(cache, now + 14);
        sample(cache, name, batch, "expired", 0);
        CHECK(live_bytes == empty && blocks == 1);
    }
    mt_cache_destroy(cache);
    sample(NULL, name, 2, "destroyed", 0);
    CHECK(!live_bytes && !blocks);
}

int main(void)
{
    exercise("single", 60000, 0, false);
    exercise("dual", 18000, 1, false);
    exercise("multi", 16384, 4, false);
    exercise("sparse", 4096, 0, true);
    return 0;
}
