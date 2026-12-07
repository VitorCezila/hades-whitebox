/*
 * kwm_test.c — host tests for the masked AES-KW over a KEK context (runtime/src/hds_kwm.c,
 * docs/key-domain.md §9.1, §10 row 2.7). Links hades_runtime_testhooks (RNG override, ICV switch)
 * and the reference oracle (AES, KW — checked against RFC 3394 and CAVP in reference/).
 *
 * Usage: kwm_test <blob-dir> <vectors-dir> [--skip-icv-check]
 *
 * The KEK is loaded the way the engine loads it: its ê (TEST-ONLY encoder of maes_support.c, under
 * example data seeds d1..d3, cycled per case) goes into hds_maes_init. Key data enters wrap as
 * fresh test shares p0 ⊕ p1 and leaves unwrap as shares, which only the test combines.
 *
 * Oracles:
 *   T1 RFC 3394 §4.1 (128-bit KEK), §4.3 and §4.6 (256-bit KEK): wrap and unwrap;
 *   T2 CAVP KW_AE_128/256: 500 wraps each, C must match;
 *      CAVP KW_AD_128/256: 500 unwraps each; the 100 FAIL cases must return 1 with both shares
 *      zeroed, the rest must give P;
 *   T3 differential vs reference KW: 2 x 100 random KEKs (128, 256) x key-data lengths 16..512 B,
 *      both directions, plus a one-bit flip of C rejected;
 *   T4 identical C under two deterministic RNG streams and the OS RNG; unwrap shares differ between
 *      streams but combine to the same P;
 *   T5 argument and length errors.
 * Negative controls (ctest):
 *   --skip-icv-check: unwrap accepts any A; T2 must report accepted FAIL vectors;
 *   a build-dir copy of KW_AE_256 with one expected byte flipped must be reported.
 *
 * All keys are public (RFC 3394, NIST CAVP, a fixed splitmix64 stream). Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_domain.h"
#include "hds_kwm.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "kw_ref.h"
#include "kw_vectors.h"
#include "maes_support.h"
#include "test_support.h"

#define MAX_P 512
#define DIFF_KEKS 100

static int failures = 0;
static hds_domain domains[MAES_DOMAINS];
static uint64_t share_stream = 0x6b776d2d73686172ull; /* test-side share splits */

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static int all_zero(const uint8_t *b, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

/* Returns 1 if equal; otherwise prints the first diverging byte with `source` and returns 0. */
static int same(const char *source, const uint8_t *exp, const uint8_t *act, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (exp[i] != act[i]) {
            printf("%s: first diverging byte: index %u (expected %02x, actual %02x)\n", source,
                   (unsigned)i, exp[i], act[i]);
            return 0;
        }
    }
    return 1;
}

static void stream_bytes(uint64_t *st, uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(st);
}

/* KEK → ê under domain d → masked context. Returns 0 or -1. */
static int load_kek(hds_maes_ctx *ctx, int d, const uint8_t *kek, size_t kek_len) {
    uint8_t e[32];
    int rc;
    maes_test_encode(&domains[d], kek, kek_len, e);
    rc = hds_maes_init(ctx, &domains[d], e, kek_len);
    memset(e, 0, sizeof e);
    return rc;
}

/* P → (p0, p1) with p1 from the test stream. */
static void split(const uint8_t *p, size_t n, uint8_t *p0, uint8_t *p1) {
    size_t i;
    stream_bytes(&share_stream, p1, n);
    for (i = 0; i < n; i++) p0[i] = (uint8_t)(p[i] ^ p1[i]);
}

static void combine(const uint8_t *p0, const uint8_t *p1, size_t n, uint8_t *p) {
    size_t i;
    for (i = 0; i < n; i++) p[i] = (uint8_t)(p0[i] ^ p1[i]);
}

/* Masked wrap of clear P (test splits it). Returns hds_kwm_wrap's code. */
static int mwrap(int d, const uint8_t *kek, size_t kek_len, const uint8_t *p, size_t p_len,
                 uint8_t *c) {
    hds_maes_ctx ctx;
    uint8_t p0[MAX_P], p1[MAX_P];
    int rc = -1;
    split(p, p_len, p0, p1);
    if (load_kek(&ctx, d, kek, kek_len) == 0) rc = hds_kwm_wrap(&ctx, p0, p1, p_len, c);
    hds_maes_wipe(&ctx);
    return rc;
}

/* Masked unwrap; on 0 writes the combined P. *zeroed reports both shares all-zero. */
static int munwrap(int d, const uint8_t *kek, size_t kek_len, const uint8_t *c, size_t c_len,
                   uint8_t *p, int *zeroed) {
    hds_maes_ctx ctx;
    uint8_t p0[MAX_P], p1[MAX_P];
    int rc = -1;
    memset(p0, 0x5a, sizeof p0);
    memset(p1, 0xa5, sizeof p1);
    if (load_kek(&ctx, d, kek, kek_len) == 0) rc = hds_kwm_unwrap(&ctx, c, c_len, p0, p1);
    hds_maes_wipe(&ctx);
    if (zeroed != NULL) *zeroed = all_zero(p0, c_len - 8) && all_zero(p1, c_len - 8);
    if (rc == 0) combine(p0, p1, c_len - 8, p);
    return rc;
}

/* ---- T1: RFC 3394 §4 ---------------------------------------------------------------------- */

static const uint8_t RFC_KEK[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t RFC_KEYDATA[32] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                                        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
/* §4.1 128-bit KEK / 128-bit data; §4.3 256 / 128; §4.6 256 / 256. */
static const uint8_t RFC_CT_41[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                                      0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                                      0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};
static const uint8_t RFC_CT_43[24] = {0x64, 0xe8, 0xc3, 0xf9, 0xce, 0x0f, 0x5b, 0xa2,
                                      0x63, 0xe9, 0x77, 0x79, 0x05, 0x81, 0x8a, 0x2a,
                                      0x93, 0xc8, 0x19, 0x1e, 0x7d, 0x6e, 0x8a, 0xe7};
static const uint8_t RFC_CT_46[40] = {0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
                                      0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
                                      0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
                                      0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
                                      0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21};

static void test_rfc(const char *sec, size_t kek_len, size_t p_len, const uint8_t *ct) {
    uint8_t c[40], p[32];
    char src[64];
    int d;
    for (d = 0; d < MAES_DOMAINS; d++) {
        snprintf(src, sizeof src, "RFC 3394 %s wrap (domain d%d)", sec, d + 1);
        if (mwrap(d, RFC_KEK, kek_len, RFC_KEYDATA, p_len, c) != 0) fail(src);
        else if (!same(src, ct, c, p_len + 8)) fail(src);
        snprintf(src, sizeof src, "RFC 3394 %s unwrap (domain d%d)", sec, d + 1);
        if (munwrap(d, RFC_KEK, kek_len, ct, p_len + 8, p, NULL) != 0) fail(src);
        else if (!same(src, RFC_KEYDATA, p, p_len)) fail(src);
    }
}

/* ---- T2: CAVP ----------------------------------------------------------------------------- */

static void run_cavp(const char *dir, const char *file, int unwrap, size_t key_len,
                     size_t expected_cases, size_t expected_fail) {
    char path[4096], source[256];
    kw_case *cases;
    size_t n, i, n_fail = 0, accepted = 0, pass = 0;
    snprintf(path, sizeof path, "%s/%s", dir, file);
    if (kw_vectors_load(path, &cases, &n) != 0) {
        fail(file);
        return;
    }
    for (i = 0; i < n; i++) {
        const kw_case *v = &cases[i];
        uint8_t out[MAX_P + 8];
        int d = (int)(i % MAES_DOMAINS), rc, zeroed = 0;
        snprintf(source, sizeof source, "%s [PLAINTEXT LENGTH = %u] COUNT=%ld", file, v->pt_bits,
                 v->count);
        if (v->key_len != key_len || v->c_len > MAX_P + 8) {
            printf("%s: unexpected KEK or data length\n", source);
            failures++;
            continue;
        }
        if (!unwrap) {
            rc = mwrap(d, v->key, v->key_len, v->p, v->p_len, out);
            if (rc != 0) printf("%s: wrap returned %d\n", source, rc);
            if (rc == 0 && same(source, v->c, out, v->c_len)) pass++;
            else failures++;
            continue;
        }
        rc = munwrap(d, v->key, v->key_len, v->c, v->c_len, out, &zeroed);
        if (v->fail) {
            n_fail++;
            if (rc == 1 && zeroed) {
                pass++;
            } else if (rc == 1) {
                printf("%s: shares not zeroed after integrity failure\n", source);
                failures++;
            } else {
                printf("%s: FAIL vector was accepted\n", source);
                accepted++;
                failures++;
            }
        } else if (rc == 0 && same(source, v->p, out, v->p_len)) {
            pass++;
        } else {
            if (rc != 0) printf("%s: integrity check failed (%d)\n", source, rc);
            failures++;
        }
    }
    if (n != expected_cases || n_fail != expected_fail) {
        printf("FATAL %s: read %u cases (%u FAIL), expected %u (%u FAIL)\n", file, (unsigned)n,
               (unsigned)n_fail, (unsigned)expected_cases, (unsigned)expected_fail);
        failures++;
    }
    printf("  %s: %u cases (%u FAIL), %u pass, FAIL vectors accepted: %u\n", file, (unsigned)n,
           (unsigned)n_fail, (unsigned)pass, (unsigned)accepted);
    kw_vectors_free(cases, n);
}

/* ---- T3: differential vs reference KW ------------------------------------------------------ */

static void test_differential(void) {
    uint64_t st = 0x6b776d2d64696666ull;
    unsigned cases = 0, ok = 0, flips = 0;
    size_t ki, i;
    for (ki = 0; ki < 2; ki++) {
        size_t kek_len = ki == 0 ? 16 : 32;
        for (i = 0; i < DIFF_KEKS; i++) {
            uint8_t kek[32], p[MAX_P], c_ref[MAX_P + 8], c[MAX_P + 8], back[MAX_P];
            size_t p_len = 16 + 8 * (size_t)(splitmix64(&st) % ((MAX_P - 16) / 8 + 1));
            aes_ref_ctx ref;
            int d = (int)(i % MAES_DOMAINS), good = 1, zeroed = 0;
            size_t bit;
            if (i < 3) p_len = i == 0 ? 16 : (i == 1 ? 32 : MAX_P); /* the edges */
            stream_bytes(&st, kek, kek_len);
            stream_bytes(&st, p, p_len);
            aes_ref_init(&ref, kek, kek_len);
            cases++;
            /* Hades wrap vs reference wrap. */
            if (kw_ref_wrap(&ref, p, p_len, c_ref) != 0 || mwrap(d, kek, kek_len, p, p_len, c) != 0 ||
                memcmp(c, c_ref, p_len + 8) != 0) {
                good = 0;
            }
            /* Reference wrap → Hades unwrap (under another domain: the KEK's ê differs, P not). */
            if (munwrap((d + 1) % MAES_DOMAINS, kek, kek_len, c_ref, p_len + 8, back, NULL) != 0 ||
                memcmp(back, p, p_len) != 0) {
                good = 0;
            }
            /* One flipped bit of C must be rejected with zeroed shares. */
            bit = (size_t)(splitmix64(&st) % (8 * (p_len + 8)));
            c_ref[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            if (munwrap(d, kek, kek_len, c_ref, p_len + 8, back, &zeroed) == 1 && zeroed) flips++;
            else good = 0;
            if (good) ok++;
            else printf("T3: KEK %u-bit case %u (P %u B) diverges\n", (unsigned)(8 * kek_len),
                        (unsigned)i, (unsigned)p_len);
            memset(&ref, 0, sizeof ref);
        }
    }
    printf("  differential vs reference KW: %u/%u cases, %u bit flips rejected\n", ok, cases, flips);
    if (ok != cases || flips != cases) fail("T3: differential");
}

/* ---- T4: RNG independence ----------------------------------------------------------------- */

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    stream_bytes((uint64_t *)user, buf, n);
    return 0;
}

static void test_rng_independence(void) {
    uint64_t st = 0x6b776d2d726e6731ull;
    unsigned cases = 0, ok = 0;
    int i;
    for (i = 0; i < 20; i++) {
        size_t kek_len = (i & 1) ? 32 : 16, p_len = (i & 2) ? 40 : 24, run;
        uint8_t kek[32], p[40], c[3][48], s1[2][40];
        int good = 1;
        stream_bytes(&st, kek, kek_len);
        stream_bytes(&st, p, p_len);
        for (run = 0; run < 3; run++) {
            uint64_t sa = 0x1111111111111111ull * (run + 1);
            hds_maes_ctx ctx;
            uint8_t p0[40], p1[40], pp[40];
            if (run < 2) hds_test_set_rng(stream_rng, &sa);
            if (mwrap(i % MAES_DOMAINS, kek, kek_len, p, p_len, c[run]) != 0) good = 0;
            /* Unwrap: shares depend on the stream, P does not. */
            if (load_kek(&ctx, i % MAES_DOMAINS, kek, kek_len) != 0 ||
                hds_kwm_unwrap(&ctx, c[0], p_len + 8, p0, p1) != 0) {
                good = 0;
            } else {
                combine(p0, p1, p_len, pp);
                if (memcmp(pp, p, p_len) != 0) good = 0;
                if (run < 2) memcpy(s1[run], p1, p_len);
            }
            hds_maes_wipe(&ctx);
            hds_test_set_rng(NULL, NULL);
        }
        if (memcmp(c[0], c[1], p_len + 8) != 0 || memcmp(c[0], c[2], p_len + 8) != 0) good = 0;
        if (memcmp(s1[0], s1[1], p_len) == 0) good = 0;
        cases++;
        if (good) ok++;
    }
    printf("  RNG independence: %u/%u cases\n", ok, cases);
    if (ok != cases) fail("T4: RNG independence");
}

/* ---- T5: arguments ------------------------------------------------------------------------- */

static void test_args(void) {
    static const size_t bad_c[] = {0, 8, 16, 23, 25, 31};
    static const size_t bad_p[] = {0, 8, 15, 17};
    hds_maes_ctx ctx;
    uint8_t buf[64] = {0}, o0[64], o1[64];
    size_t i;
    int ok = 1;
    if (load_kek(&ctx, 0, RFC_KEK, 16) != 0) {
        fail("T5: load");
        return;
    }
    for (i = 0; i < sizeof bad_c / sizeof bad_c[0]; i++) {
        if (hds_kwm_unwrap(&ctx, buf, bad_c[i], o0, o1) != -1) ok = 0;
    }
    for (i = 0; i < sizeof bad_p / sizeof bad_p[0]; i++) {
        if (hds_kwm_wrap(&ctx, buf, buf, bad_p[i], o0) != -1) ok = 0;
    }
    if (hds_kwm_wrap(NULL, buf, buf, 16, o0) != -1 || hds_kwm_wrap(&ctx, NULL, buf, 16, o0) != -1 ||
        hds_kwm_wrap(&ctx, buf, NULL, 16, o0) != -1 || hds_kwm_wrap(&ctx, buf, buf, 16, NULL) != -1 ||
        hds_kwm_unwrap(NULL, buf, 24, o0, o1) != -1 || hds_kwm_unwrap(&ctx, NULL, 24, o0, o1) != -1 ||
        hds_kwm_unwrap(&ctx, buf, 24, NULL, o1) != -1 || hds_kwm_unwrap(&ctx, buf, 24, o0, NULL) != -1) {
        ok = 0;
    }
    hds_maes_wipe(&ctx);
    /* An uninitialized (wiped) context must fail, not run with a zero key. */
    if (hds_kwm_wrap(&ctx, buf, buf, 16, o0) != -1 || !all_zero(o0, 24)) ok = 0;
    printf("  arguments: %s\n", ok ? "ok" : "FAILED");
    if (!ok) fail("T5: arguments");
}

int main(int argc, char **argv) {
    char ddir[4096];
    int skip = 0, d;
    if (argc < 3 || argc > 4 || (argc == 4 && strcmp(argv[3], "--skip-icv-check") != 0)) {
        fprintf(stderr, "usage: %s <blob-dir> <vectors-dir> [--skip-icv-check]\n", argv[0]);
        return 2;
    }
    skip = argc == 4;
    snprintf(ddir, sizeof ddir, "%s/domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(ddir, d, &domains[d]) != 0) {
            printf("FATAL: cannot load example data seed domains\n");
            return 1;
        }
    }
    printf("Hades masked AES-KW over a KEK context\n");
    if (skip) {
        printf("NEGATIVE CONTROL: ICV check disabled\n");
        hds_test_kwm_skip_icv_check(1);
        run_cavp(argv[2], "KW_AD_128.txt", 1, 16, 500, 100);
        run_cavp(argv[2], "KW_AD_256.txt", 1, 32, 500, 100);
    } else {
        test_rfc("4.1", 16, 16, RFC_CT_41);
        test_rfc("4.3", 32, 16, RFC_CT_43);
        test_rfc("4.6", 32, 32, RFC_CT_46);
        run_cavp(argv[2], "KW_AE_128.txt", 0, 16, 500, 0);
        run_cavp(argv[2], "KW_AD_128.txt", 1, 16, 500, 100);
        run_cavp(argv[2], "KW_AE_256.txt", 0, 32, 500, 0);
        run_cavp(argv[2], "KW_AD_256.txt", 1, 32, 500, 100);
        test_differential();
        test_rng_independence();
        test_args();
    }
    if (failures != 0) printf("FAILED: %d check(s)\n", failures);
    else printf("PASSED\n");
    return failures != 0;
}
