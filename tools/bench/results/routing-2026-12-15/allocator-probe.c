/* glibc host diagnostic only. Link with --wrap=mt_cache_cleanup.
 * The first seven rounds only observe. After round eight, measure how
 * much resident memory glibc can return without freeing any more objects. */
#include "magitrickle/dns_cache.h"

#include <fcntl.h>
#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void __real_mt_cache_cleanup(mt_cache_t *cache, int64_t now);
void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now);

static size_t kib(const char *text, const char *field)
{
    const char *start = strstr(text, field);
    if (!start) { abort(); }
    return (size_t)strtoull(start + strlen(field), NULL, 10);
}

static void observe(const mt_cache_t *cache, unsigned cycle, const char *stage, int trimmed)
{
    /* Use stack buffers to avoid maintaining a stdio stream for sampling. */
    struct mallinfo2 mi = mallinfo2();
    char text[4096];
    int fd = open("/proc/self/smaps_rollup", O_RDONLY);
    if (fd < 0) { abort(); }
    ssize_t size = read(fd, text, sizeof(text) - 1);
    if (size <= 0 || close(fd) != 0) { abort(); }
    text[size] = '\0';
    char row[768];
    int n = snprintf(row, sizeof(row),
        "ARENA {\"cycle\":%u,\"stage\":\"%s\",\"domains\":%zu,\"dropped\":%" PRIu64
        ",\"arena\":%zu,\"uordblks\":%zu,\"fordblks\":%zu,\"hblkhd\":%zu,"
        "\"keepcost\":%zu,\"rss_kib\":%zu,\"anonymous_kib\":%zu,"
        "\"private_dirty_kib\":%zu,\"trim_result\":%d}\n",
        cycle, stage, mt_cache_domain_count(cache), mt_cache_dropped(cache),
        mi.arena, mi.uordblks, mi.fordblks, mi.hblkhd, mi.keepcost,
        kib(text, "\nRss:"), kib(text, "\nAnonymous:"), kib(text, "\nPrivate_Dirty:"), trimmed);
    if (n <= 0 || (size_t)n >= sizeof(row) ||
        write(STDERR_FILENO, row, (size_t)n) != n) { abort(); }
}

void __wrap_mt_cache_cleanup(mt_cache_t *cache, int64_t now)
{
    static unsigned cycle;
    cycle++;
    observe(cache, cycle, "filled", -1);
    __real_mt_cache_cleanup(cache, now);
    observe(cache, cycle, "expired", -1);
    if (cycle == 8) {
        int trimmed = malloc_trim(0);
        observe(cache, cycle, "trimmed", trimmed);
    }
}
