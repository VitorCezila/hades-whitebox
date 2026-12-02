/*
 * kw_kat.c — known-answer tests for the reference AES Key Wrap (reference/src/kw_ref.c).
 *
 * Usage: kw_kat <vectors_dir>
 *
 * Oracles:
 *   - RFC 3394 §4.1 (128-bit KEK, 128-bit key data): wrap and unwrap;
 *   - NIST CAVP SP 800-38F KW_AE_128.txt: 500 wraps (5 plaintext lengths x 100);
 *   - NIST CAVP SP 800-38F KW_AD_128.txt: 500 unwraps, of which exactly 100 must FAIL.
 * Runs every case, does not stop at the first failure, prints the first diverging byte. Exit
 * status is non-zero on any failure or if a vector file is missing, malformed or has the wrong
 * number of cases. All keys are public RFC / NIST test keys.
 */
#include "aes_ref.h"
#include "kw_ref.h"
#include "kw_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned g_pass, g_fail;
static int g_fatal;

/* RFC 3394 §4.1 "Wrap 128 bits of Key Data with a 128-bit KEK" — published example values. */
static const uint8_t RFC_KEK[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t RFC_KEYDATA[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t RFC_CT[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                                   0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                                   0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};

/* Compares; on mismatch prints the source and the first diverging byte. */
static void check(const char *source, const uint8_t *expected, const uint8_t *actual, size_t n)
{
    size_t i;
    if (memcmp(expected, actual, n) == 0) {
        g_pass++;
        return;
    }
    g_fail++;
    for (i = 0; i < n; i++) {
        if (expected[i] != actual[i]) {
            printf("FAIL %s: first diverging byte: index %u (expected %02x, actual %02x)\n", source,
                   (unsigned)i, expected[i], actual[i]);
            return;
        }
    }
}

static void expect(int cond, const char *source, const char *what)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL %s: %s\n", source, what);
    }
}

static int all_zero(const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

static void test_rfc3394_41(void)
{
    aes_ref_ctx ctx;
    uint8_t c[24], p[16];
    aes_ref_init(&ctx, RFC_KEK, 16);
    expect(kw_ref_wrap(&ctx, RFC_KEYDATA, 16, c) == 0, "RFC 3394 4.1 wrap", "returned error");
    check("RFC 3394 4.1 wrap", RFC_CT, c, 24);
    expect(kw_ref_unwrap(&ctx, RFC_CT, 24, p) == 0, "RFC 3394 4.1 unwrap", "integrity check failed");
    check("RFC 3394 4.1 unwrap", RFC_KEYDATA, p, 16);
}

static void test_lengths(void)
{
    static const size_t bad_c[] = {0, 8, 16, 23, 25, 31};
    static const size_t bad_p[] = {0, 8, 15, 17};
    uint8_t buf[64] = {0}, out[64];
    aes_ref_ctx ctx;
    size_t i;
    aes_ref_init(&ctx, RFC_KEK, 16);
    for (i = 0; i < sizeof(bad_c) / sizeof(bad_c[0]); i++) {
        expect(kw_ref_unwrap(&ctx, buf, bad_c[i], out) == -1, "unwrap length check", "bad length accepted");
    }
    for (i = 0; i < sizeof(bad_p) / sizeof(bad_p[0]); i++) {
        expect(kw_ref_wrap(&ctx, buf, bad_p[i], out) == -1, "wrap length check", "bad length accepted");
    }
}

/* KW-AE: wrap(K, P) == C for every record. */
static void run_ae(const char *dir, const char *file, size_t expected_cases)
{
    char path[1024], source[256];
    kw_case *cases;
    size_t n, i;
    snprintf(path, sizeof(path), "%s/%s", dir, file);
    if (kw_vectors_load(path, &cases, &n) != 0) {
        g_fatal = 1;
        return;
    }
    for (i = 0; i < n; i++) {
        aes_ref_ctx ctx;
        uint8_t *out;
        if (cases[i].fail || cases[i].p == NULL) {
            printf("FATAL %s: FAIL record in a KW-AE file\n", file);
            g_fatal = 1;
            break;
        }
        out = (uint8_t *)malloc(cases[i].c_len);
        if (out == NULL) exit(2);
        snprintf(source, sizeof(source), "%s [PLAINTEXT LENGTH = %u] COUNT=%ld", file,
                 cases[i].pt_bits, cases[i].count);
        aes_ref_init(&ctx, cases[i].key, 16);
        expect(kw_ref_wrap(&ctx, cases[i].p, cases[i].p_len, out) == 0, source, "wrap returned error");
        check(source, cases[i].c, out, cases[i].c_len);
        free(out);
    }
    if (n != expected_cases) {
        printf("FATAL %s: read %u cases, expected %u\n", file, (unsigned)n, (unsigned)expected_cases);
        g_fatal = 1;
    }
    printf("  %s: %u cases\n", file, (unsigned)n);
    kw_vectors_free(cases, n);
}

/* KW-AD: unwrap(K, C) == P, or rejects C (and zeroes the output) when the record is FAIL. */
static void run_ad(const char *dir, const char *file, size_t expected_cases, size_t expected_fail)
{
    char path[1024], source[256];
    kw_case *cases;
    size_t n, i, n_fail = 0;
    snprintf(path, sizeof(path), "%s/%s", dir, file);
    if (kw_vectors_load(path, &cases, &n) != 0) {
        g_fatal = 1;
        return;
    }
    for (i = 0; i < n; i++) {
        aes_ref_ctx ctx;
        size_t plen = cases[i].c_len - 8;
        uint8_t *out = (uint8_t *)malloc(plen);
        int rc;
        if (out == NULL) exit(2);
        snprintf(source, sizeof(source), "%s [PLAINTEXT LENGTH = %u] COUNT=%ld", file,
                 cases[i].pt_bits, cases[i].count);
        aes_ref_init(&ctx, cases[i].key, 16);
        rc = kw_ref_unwrap(&ctx, cases[i].c, cases[i].c_len, out);
        if (cases[i].fail) {
            n_fail++;
            expect(rc == -1, source, "FAIL vector was accepted");
            expect(all_zero(out, plen), source, "output not zeroed after integrity failure");
        } else {
            expect(rc == 0, source, "integrity check failed");
            check(source, cases[i].p, out, plen);
        }
        free(out);
    }
    if (n != expected_cases || n_fail != expected_fail) {
        printf("FATAL %s: read %u cases (%u FAIL), expected %u (%u FAIL)\n", file, (unsigned)n,
               (unsigned)n_fail, (unsigned)expected_cases, (unsigned)expected_fail);
        g_fatal = 1;
    }
    printf("  %s: %u cases (%u FAIL)\n", file, (unsigned)n, (unsigned)n_fail);
    kw_vectors_free(cases, n);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <vectors_dir>\n", argv[0]);
        return 2;
    }
    printf("Hades reference AES-KW - known-answer tests\n");
    test_rfc3394_41();
    test_lengths();
    run_ae(argv[1], "KW_AE_128.txt", 500);
    run_ad(argv[1], "KW_AD_128.txt", 500, 100);
    printf("total: %u pass, %u fail%s\n", g_pass, g_fail, g_fatal ? " (FATAL errors above)" : "");
    return (g_fail == 0 && !g_fatal) ? 0 : 1;
}
