/* Include once, in the main translation unit of a single-threaded host
 * fixture. GNU ld --wrap counts direct calls from linked objects, excluding
 * shared-library internals. Requested bytes include full realloc sizes and
 * do not represent live or retained memory. */
#ifndef MT_BENCH_ALLOCATIONS_H
#define MT_BENCH_ALLOCATIONS_H

#include <stdint.h>
#include <string.h>

static uint64_t allocation_calls, requested_bytes;

#ifdef COUNT_ALLOCATIONS
void *__real_malloc(size_t n);
void *__real_calloc(size_t count, size_t n);
void *__real_realloc(void *p, size_t n);
char *__real_strdup(const char *s);

void *__wrap_malloc(size_t n)
{
    allocation_calls++;
    requested_bytes += n;
    return __real_malloc(n);
}

void *__wrap_calloc(size_t count, size_t n)
{
    allocation_calls++;
    requested_bytes += (uint64_t)count * n;
    return __real_calloc(count, n);
}

void *__wrap_realloc(void *p, size_t n)
{
    allocation_calls++;
    requested_bytes += n;
    return __real_realloc(p, n);
}

char *__wrap_strdup(const char *s)
{
    allocation_calls++;
    requested_bytes += strlen(s) + 1;
    return __real_strdup(s);
}
#endif

#endif
