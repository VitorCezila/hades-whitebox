/* hds_ai.c — see hds_ai.h. Spec: docs/harden.md §9 (step 5.9). */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "hds_ai.h"

#include <string.h>

#include "hds_domain.h"
#include "hds_engine_internal.h"
#include "hds_kw.h"
#include "hds_maes.h"
#include "hds_root.h"
#ifdef HADES_EMBEDDED
#include "hds_selfcheck.h"
#endif

#if defined(__linux__) && !defined(HADES_RNG_LIBC) && (defined(__x86_64__) || defined(__aarch64__))
#define HDS_AI_INLINE_SYSCALL 1
#elif defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define HDS_AI_TLS __thread
#define HDS_AI_NO_ASAN __attribute__((no_sanitize("address")))
#else
#define HDS_AI_TLS
#define HDS_AI_NO_ASAN
#endif

/* Value barrier: the compiler cannot reason about `v`, so the folds stay arithmetic. */
static uint8_t ai_vbarrier(uint8_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(v));
#endif
    return v;
}

/* 0x00 if d == 0, else 0xFF, without a branch (the µ formula of harden.md §7). */
static uint8_t ai_mask(unsigned d) { return ai_vbarrier((uint8_t)(0u - (((d & 0xFFu) + 0xFFu) >> 8))); }

/* ---- Debugger probe t ------------------------------------------------------------------------- */

#if defined(__linux__)
#ifdef HDS_AI_INLINE_SYSCALL
static long ai_sys3(long nr, long a, long b, long c) {
#if defined(__x86_64__)
    long ret;
    __asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return ret;
#else /* __aarch64__ */
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#endif
}
#if defined(__x86_64__)
#define AI_NR_OPENAT 257L
#define AI_NR_READ 0L
#define AI_NR_CLOSE 3L
#else
#define AI_NR_OPENAT 56L
#define AI_NR_READ 63L
#define AI_NR_CLOSE 57L
#endif
#define AI_AT_FDCWD (-100L)
#define AI_O_RDONLY_CLOEXEC 0x80000L /* O_RDONLY | O_CLOEXEC, the same value on x86_64 and arm64 */
static long ai_open(const char *path) { return ai_sys3(AI_NR_OPENAT, AI_AT_FDCWD, (long)path, AI_O_RDONLY_CLOEXEC); }
static long ai_read(long fd, uint8_t *buf, size_t n) { return ai_sys3(AI_NR_READ, fd, (long)buf, (long)n); }
static void ai_close(long fd) { (void)ai_sys3(AI_NR_CLOSE, fd, 0, 0); }
#else
static long ai_open(const char *path) { return (long)open(path, O_RDONLY | O_CLOEXEC); }
static long ai_read(long fd, uint8_t *buf, size_t n) { return (long)read((int)fd, buf, n); }
static void ai_close(long fd) { (void)close((int)fd); }
#endif

/* The status file is read up to this many bytes; TracerPid is the 8th line on every kernel we
 * target, well inside it. A truncated or missing field is a parse failure (fail-closed). */
#define AI_STATUS_MAX 1024u
static const char AI_STATUS_PATH[] = "/proc/thread-self/status";
static const char AI_FIELD[] = "\nTracerPid:";

/* 0xFF if this thread has a tracer, or if the field cannot be read (fail-closed); else 0x00. */
static uint8_t ai_debugger(void) {
    uint8_t buf[AI_STATUS_MAX + 1u];
    size_t len = 0, i, k;
    unsigned nonzero = 0, digits = 0, found = 0;
    long fd = ai_open(AI_STATUS_PATH);
    if (fd < 0) return 0xFFu;
    while (len < AI_STATUS_MAX) {
        long got = ai_read(fd, buf + len, AI_STATUS_MAX - len);
        if (got == -4L) continue; /* -EINTR on the raw path */
        if (got <= 0) break;
        len += (size_t)got;
    }
    ai_close(fd);
    buf[len] = 0;
    for (i = 0; i + (sizeof AI_FIELD - 1u) <= len; i++) {
        if (memcmp(buf + i, AI_FIELD, sizeof AI_FIELD - 1u) == 0) {
            found = 1;
            k = i + (sizeof AI_FIELD - 1u);
            while (k < len && (buf[k] == ' ' || buf[k] == '\t')) k++;
            while (k < len && buf[k] >= '0' && buf[k] <= '9') {
                nonzero |= (unsigned)(buf[k] - '0');
                digits++;
                k++;
            }
            /* the number must end inside what was read: a line break follows it */
            if (k >= len || buf[k] != '\n') digits = 0;
            break;
        }
    }
    memset(buf, 0, sizeof buf);
    /* bad = no field or no complete number; traced = a non-zero digit */
    return (uint8_t)(ai_mask(nonzero) | ai_mask((unsigned)(found == 0 || digits == 0)));
}
#else
static uint8_t ai_debugger(void) { return 0u; } /* no /proc: the Windows dev box only */
#endif

/* ---- Prologue probe p ------------------------------------------------------------------------- */

/* The guarded routines: harden.md §8b's critical routines, the masked-core key load, the root and
 * KW unwrap, and every public entry point. Their addresses are taken here, in code (so they sit in
 * the instructions M hashes), not read from a pointer table. */
static uintptr_t ai_target(unsigned i) {
    switch (i) {
    case 0: return (uintptr_t)&hds_domain_to_shares;
    case 1: return (uintptr_t)&hds_domain_to_shares_rr;
    case 2: return (uintptr_t)&hds_domain_from_shares;
    case 3: return (uintptr_t)&hds_maes_init_common;
    case 4: return (uintptr_t)&hds_maes_init;
    case 5: return (uintptr_t)&hds_maes_init_rr;
    case 6: return (uintptr_t)&hds_root_decrypt_block;
    case 7: return (uintptr_t)&hds_kw_unwrap;
    case 8: return (uintptr_t)&hds_engine_encode_via_shares;
    case 9: return (uintptr_t)&hds_engine_hds1_verify;
    case 10: return (uintptr_t)&HDS_Engine_BindDevice;
    case 11: return (uintptr_t)&HDS_Engine_NewDeviceSecret;
    case 12: return (uintptr_t)&HDS_Key_Unwrap;
    case 13: return (uintptr_t)&HDS_Key_Wrap;
    case 14: return (uintptr_t)&HDS_Key_UnwrapWith;
    case 15: return (uintptr_t)&HDS_Key_Import;
    case 16: return (uintptr_t)&HDS_Key_Export;
    case 17: return (uintptr_t)&HDS_Cipher_Encrypt;
    case 18: return (uintptr_t)&HDS_Cipher_Decrypt;
#ifdef HADES_EMBEDDED
    case 19: return (uintptr_t)&HDS_Engine_Init;
    case 20: return (uintptr_t)&HDS_Engine_Provision;
    case 21: return (uintptr_t)&hds_selfcheck_md16;
    case 22: return (uintptr_t)&hds_selfcheck_mdfull;
#endif
    default: return 0;
    }
}
#ifdef HADES_EMBEDDED
#define AI_N 23u
#else
#define AI_N 19u
#endif

static uint8_t ai_snap[AI_N][HDS_AI_PB];
static volatile int ai_armed = 0;

/* Code bytes are read through a volatile pointer: the compiler must load what is in memory now. */
HDS_AI_NO_ASAN static uint8_t ai_code_byte(uintptr_t fn, unsigned b) {
    return *(const volatile uint8_t *)(fn + b);
}

void hds_ai_arm(void) {
    unsigned i, b;
    if (ai_armed) return; /* once per process: a later allocation must not capture a hook */
    for (i = 0; i < AI_N; i++) {
        uintptr_t fn = ai_target(i);
        for (b = 0; b < HDS_AI_PB; b++) ai_snap[i][b] = ai_code_byte(fn, b);
    }
    ai_armed = 1;
}

/* 0xFF if any guarded byte differs from its snapshot (or nothing was armed), else 0x00. */
static uint8_t ai_prologues(void) {
    unsigned i, b, d = 0;
    for (i = 0; i < AI_N; i++) {
        uintptr_t fn = ai_target(i);
        for (b = 0; b < HDS_AI_PB; b++) d |= (unsigned)(uint8_t)(ai_code_byte(fn, b) ^ ai_snap[i][b]);
    }
    /* unarmed: the snapshot is zeros, so d != 0 already; ai_armed is folded too, not branched on */
    return (uint8_t)(ai_mask(d) | ai_mask((unsigned)(ai_armed == 0)));
}

/* ---- The word z ------------------------------------------------------------------------------- */

static HDS_AI_TLS uint8_t ai_z = 0;

void hds_ai_probe(void) { ai_z = ai_vbarrier((uint8_t)(ai_debugger() | ai_prologues())); }

uint8_t hds_ai_word(void) {
#ifdef HADES_AI_CTL_OFF
    return 0u; /* attack control only (hades_sealed_noai): probes ran, detection ignored */
#else
    return ai_vbarrier(ai_z);
#endif
}

#ifdef HADES_TEST_HOOKS
unsigned hds_test_ai_count(void) { return AI_N; }

void hds_test_ai_corrupt_snapshot(unsigned i) {
    unsigned b;
    if (i < AI_N) {
        ai_snap[i][0] = (uint8_t)(ai_snap[i][0] ^ 0x01u);
        return;
    }
    for (i = 0; i < AI_N; i++) {
        uintptr_t fn = ai_target(i);
        for (b = 0; b < HDS_AI_PB; b++) ai_snap[i][b] = ai_code_byte(fn, b);
    }
}

uint8_t hds_test_ai_last_raw(void) { return ai_z; }
#endif
