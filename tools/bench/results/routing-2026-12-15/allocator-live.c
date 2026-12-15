/* ASan guest measurement. Link with --wrap=mt_cache_cleanup to distinguish
 * outstanding application allocations from sanitizer heap reservations. */
#include "magitrickle/dns_cache.h"

#include <sanitizer/allocator_interface.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void __real_mt_cache_cleanup(mt_cache_t *cache, int64_t now);
void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now);

void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now)
{
    static unsigned cycle;
    cycle++;
    if (mt_cache_domain_count(cache) != 54000 || mt_cache_dropped(cache)) { abort(); }
    size_t filled = __sanitizer_get_current_allocated_bytes();
    __real_mt_cache_cleanup(cache, now);
    size_t expired = __sanitizer_get_current_allocated_bytes();
    size_t heap = __sanitizer_get_heap_size();
    if (mt_cache_domain_count(cache) != 0) { abort(); }
    char row[256];
    int n = snprintf(row, sizeof(row),
        "LIVE {\"cycle\":%u,\"filled_bytes\":%zu,\"expired_bytes\":%zu,\"heap_bytes\":%zu}\n",
        cycle, filled, expired, heap);
    if (n <= 0 || (size_t)n >= sizeof(row) ||
        write(STDERR_FILENO, row, (size_t)n) != n) { abort(); }
}
