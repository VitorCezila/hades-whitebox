/* hds_rng.c — see hds_rng.h. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* getrandom(2) declaration under -std=c99 */
#endif

#include "hds_rng.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif !defined(HADES_RNG_LIBC) && (defined(__x86_64__) || defined(__aarch64__)) && defined(__linux__)
#define HDS_RNG_INLINE_SYSCALL 1
#include <errno.h>
#else
#include <errno.h>
#include <sys/random.h>
#endif

#ifdef HDS_RNG_INLINE_SYSCALL
/* getrandom(2) by number, no libc wrapper (harden.md §6 item 6). Returns the byte count, or a
 * negative errno. */
static long sys_getrandom(void *buf, size_t n, unsigned flags) {
#if defined(__x86_64__)
    long ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(318L), "D"(buf), "S"(n), "d"((long)flags)
                         : "rcx", "r11", "memory");
    return ret;
#else /* __aarch64__ */
    register long x8 __asm__("x8") = 278L;
    register long x0 __asm__("x0") = (long)buf;
    register long x1 __asm__("x1") = (long)n;
    register long x2 __asm__("x2") = (long)flags;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#endif
}
#endif

#ifdef HADES_TEST_HOOKS
static hds_test_rng_fn test_fn = NULL;
static void *test_user = NULL;

void hds_test_set_rng(hds_test_rng_fn fn, void *user) {
    test_fn = fn;
    test_user = user;
}
#endif

static int os_fill(uint8_t *buf, size_t n) {
#if defined(_WIN32)
    while (n > 0) {
        ULONG chunk = n > 0x10000000u ? 0x10000000u : (ULONG)n;
        if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) return -1;
        buf += chunk;
        n -= chunk;
    }
    return 0;
#else
    while (n > 0) {
#ifdef HDS_RNG_INLINE_SYSCALL
        long got = sys_getrandom(buf, n, 0);
        if (got < 0) {
            if (got == -EINTR) continue;
            return -1;
        }
#else
        ssize_t got = getrandom(buf, n, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
#endif
        buf += (size_t)got;
        n -= (size_t)got;
    }
    return 0;
#endif
}

int hds_rng_fill(uint8_t *buf, size_t n) {
    int rc;
    if (n == 0) return 0;
    if (buf == NULL) return -1;
#ifdef HADES_TEST_HOOKS
    if (test_fn != NULL) {
        rc = test_fn(test_user, buf, n);
    } else
#endif
    {
        rc = os_fill(buf, n);
    }
    if (rc != 0) {
        memset(buf, 0, n);
        return -1;
    }
    return 0;
}
