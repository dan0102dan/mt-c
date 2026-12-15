/* glibc diagnostic for reuse of the space released on mass DNS expiry.
 * Link this wrapper only in the isolated guest. From cleanup 4 through
 * 17 alternate the order of trim and control in each two-cycle pair.
 * Cleanup 18 supplies the final refill measurement. */
#include "magitrickle/dns_cache.h"

#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

void __real_mt_cache_cleanup(mt_cache_t *cache, int64_t now);
void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now);

static uint64_t nanoseconds(clockid_t clock_id)
{
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0) { abort(); }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static long faults(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) || usage.ru_majflt) { abort(); }
    return usage.ru_minflt;
}

void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now)
{
    static unsigned cycle;
    cycle++;
    if (mt_cache_domain_count(cache) != 54000 || mt_cache_dropped(cache)) { abort(); }
    long before_faults = faults();
    uint64_t before_cpu = nanoseconds(CLOCK_PROCESS_CPUTIME_ID);
    __real_mt_cache_cleanup(cache, now);
    uint64_t after_cpu = nanoseconds(CLOCK_PROCESS_CPUTIME_ID);
    if (mt_cache_domain_count(cache) != 0) { abort(); }

    int result = -1;
    uint64_t trim_ns = 0;
    if (cycle >= 4 && cycle <= 17 && (cycle % 4 == 1 || cycle % 4 == 2)) {
        uint64_t start = nanoseconds(CLOCK_MONOTONIC);
        result = malloc_trim(0);
        trim_ns = nanoseconds(CLOCK_MONOTONIC) - start;
    }
    uint64_t end_cpu = nanoseconds(CLOCK_PROCESS_CPUTIME_ID);
    long end_faults = faults();
    char row[512];
    int n = snprintf(row, sizeof(row),
        "REFILL {\"cycle\":%u,\"trim_result\":%d,\"trim_ns\":%" PRIu64
        ",\"before_cpu_ns\":%" PRIu64 ",\"after_cpu_ns\":%" PRIu64
        ",\"end_cpu_ns\":%" PRIu64 ",\"before_faults\":%ld,\"end_faults\":%ld}\n",
        cycle, result, trim_ns, before_cpu, after_cpu, end_cpu, before_faults, end_faults);
    if (n <= 0 || (size_t)n >= sizeof(row) ||
        write(STDERR_FILENO, row, (size_t)n) != n) { abort(); }
}
