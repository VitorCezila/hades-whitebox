/*
 * zero_getrandom.c — LD_PRELOAD shim for the 5.6 RNG-neutralization measurement (docs/attacks.md,
 * harness plumbing; not attack analysis). It interposes libc's getrandom(3): every call returns n
 * zero bytes. A library whose masks come from libc getrandom then runs with every mask, order and
 * dummy draw at zero. At exit it prints how many calls it intercepted, so a test can tell whether
 * the library under the driver went through libc at all.
 *
 * Generic by design: it knows nothing of the runtime's internals. Example secrets only.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

static unsigned long calls;

ssize_t getrandom(void *buf, size_t n, unsigned int flags) {
    (void)flags;
    memset(buf, 0, n);
    calls++;
    return (ssize_t)n;
}

__attribute__((destructor)) static void report(void) {
    fprintf(stderr, "zero_getrandom: %lu calls intercepted\n", calls);
}
