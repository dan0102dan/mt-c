/* Case-sensitive glob matching: '*' consumes zero or more bytes, '?' one
 * byte, and every other byte (including '.' and '\\') is literal. DNS names
 * use ASCII/A-labels; no locale, Unicode folding or escape syntax is added.
 */
#include "magitrickle/match.h"

#include <stddef.h>

bool mt_wildcard_match(const char *pattern, const char *s)
{
    const char *star = NULL;
    const char *retry = NULL;

    while (*s != '\0') {
        if (*pattern == '*') {
            star = pattern++;
            retry = s;
        } else if (*pattern == '?' || *pattern == *s) {
            pattern++;
            s++;
        } else if (star != NULL) {
            /* Retry the suffix with one more byte consumed by the last '*'. */
            pattern = star + 1;
            s = ++retry;
        } else {
            return false;
        }
    }
    while (*pattern == '*') { pattern++; }
    return *pattern == '\0';
}
