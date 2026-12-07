/*
 * kw_kat.c — known-answer tests for the reference AES Key Wrap (reference/src/kw_ref.c).
 *
 * Usage: kw_kat <vectors_dir>
 *
 * Oracles:
 *   - RFC 3394 §4.1 (128-bit KEK, 128-bit key data), §4.3 (256-bit KEK, 128-bit key data) and
 *     §4.6 (256-bit KEK, 256-bit key data): wrap and unwrap;
 *   - NIST CAVP SP 800-38F KW_AE_128.txt / KW_AE_256.txt: 500 wraps each (5 plaintext lengths
 *     x 100);
 *   - NIST CAVP SP 800-38F KW_AD_128.txt / KW_AD_256.txt: 500 unwraps each, of which exactly 100
 *     must FAIL.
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

/* RFC 3394 §4 published example values. The KEK is 000102..1f (its first 16 bytes for §4.1);
 * the key data is 00112233..ff, followed by 000102..0f for §4.6. */
static const uint8_t RFC_KEK[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t RFC_KEYDATA[32] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                                        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
/* §4.1 "Wrap 128 bits of Key Data with a 128-bit KEK". */
static const uint8_t RFC_CT_41[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                                      0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                                      0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};
/* §4.3 "Wrap 128 bits of Key Data with a 256-bit KEK". */
static const uint8_t RFC_CT_43[24] = {0x64, 0xe8, 0xc3, 0xf9, 0xce, 0x0f, 0x5b, 0xa2,
                                      0x63, 0xe9, 0x77, 0x79, 0x05, 0x81, 0x8a, 0x2a,
                                      0x93, 0xc8, 0x19, 0x1e, 0x7d, 0x6e, 0x8a, 0xe7};
/* §4.6 "Wrap 256 bits of Key Data with a 256-bit KEK". */
static const uint8_t RFC_CT_46[40] = {0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
                                      0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
                                      0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
                                      0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
                                      0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21};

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

static void test_rfc3394(const char *sec, size_t kek_len, size_t p_len, const uint8_t *ct)
{
    aes_ref_ctx ctx;
    uint8_t c[40], p[32];
    char src[64];
    aes_ref_init(&ctx, RFC_KEK, kek_len);
    snprintf(src, sizeof(src), "RFC 3394 %s wrap", sec);
    expect(kw_ref_wrap(&ctx, RFC_KEYDATA, p_len, c) == 0, src, "returned error");
    check(src, ct, c, p_len + 8);
    snprintf(src, sizeof(src), "RFC 3394 %s unwrap", sec);
    expect(kw_ref_unwrap(&ctx, ct, p_len + 8, p) == 0, src, "integrity check failed");
    check(src, RFC_KEYDATA, p, p_len);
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
        aes_ref_init(&ctx, cases[i].key, cases[i].key_len);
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
        aes_ref_init(&ctx, cases[i].key, cases[i].key_len);
        rc =kw_ref_unwrap(&ctx, cases[i].c, cases[i].c_len, out);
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
    test_rfc3394("4.1", 16, 16, RFC_CT_41);
    test_rfc3394("4.3", 32, 16, RFC_CT_43);
    test_rfc3394("4.6", 32, 32, RFC_CT_46);
    test_lengths();
    run_ae(argv[1], "KW_AE_128.txt", 500);
    run_ad(argv[1], "KW_AD_128.txt", 500, 100);
    run_ae(argv[1], "KW_AE_256.txt", 500);
    run_ad(argv[1], "KW_AD_256.txt", 500, 100);
    printf("total: %u pass, %u fail%s\n", g_pass, g_fail, g_fatal ? " (FATAL errors above)" : "");
    return (g_fail == 0 && !g_fatal) ? 0 : 1;
}
