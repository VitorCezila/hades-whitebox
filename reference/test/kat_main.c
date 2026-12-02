/*
 * kat_main.c — known-answer test runner for the reference AES (the correctness oracle).
 *
 * Usage: fips197_kat <vectors_dir>
 *
 * Runs every case and does not stop at the first failure. On a mismatch it prints the source, the
 * key, the input, the expected and actual output, and the first diverging byte. The exit status is
 * non-zero on any failure, or if a vector file is missing, malformed or empty.
 *
 * Covers AES-128 and AES-256 (FIPS-197 §5.2, Nk = 4 / 8).
 *
 * All keys used here are public NIST example keys (see reference/vectors/README.md).
 */
#include "aes_ref.h"
#include "fips197_appendix.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------------------------ */
/* Bookkeeping                                                                                 */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    const char *name;
    unsigned pass;
    unsigned fail;
} set_result;

#define MAX_SETS 32
static set_result g_sets[MAX_SETS];
static int g_nsets;
static int g_fatal; /* missing/malformed/empty vector file, or broken invariant */

static set_result *new_set(const char *name)
{
    if (g_nsets >= MAX_SETS) {
        fprintf(stderr, "internal error: too many sets\n");
        exit(2);
    }
    g_sets[g_nsets].name = name;
    g_sets[g_nsets].pass = 0;
    g_sets[g_nsets].fail = 0;
    return &g_sets[g_nsets++];
}

static void print_hex(const char *label, const uint8_t *b, size_t n)
{
    size_t i;
    printf("    %-10s ", label);
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

/* Compares one block; on mismatch prints the full case and the first diverging byte. */
static void check_block(set_result *set, const char *source, const char *direction,
                        const uint8_t *key, size_t key_len, const uint8_t in[16],
                        const uint8_t expected[16], const uint8_t actual[16])
{
    size_t i;
    if (memcmp(expected, actual, 16) == 0) {
        set->pass++;
        return;
    }
    set->fail++;
    printf("FAIL [%s] %s %s\n", set->name, source, direction);
    print_hex("key", key, key_len);
    print_hex("input", in, 16);
    print_hex("expected", expected, 16);
    print_hex("actual", actual, 16);
    for (i = 0; i < 16; i++) {
        if (expected[i] != actual[i]) {
            printf("    first diverging byte: index %u (expected %02x, actual %02x)\n",
                   (unsigned)i, expected[i], actual[i]);
            break;
        }
    }
}

/* ------------------------------------------------------------------------------------------ */
/* FIPS-197 appendix tests                                                                     */
/* ------------------------------------------------------------------------------------------ */

static void test_sbox_consistency(void)
{
    set_result *set = new_set("S-box: InvS[S[x]] == x");
    int x;
    for (x = 0; x < 256; x++) {
        uint8_t y = aes_ref_inv_sbox[aes_ref_sbox[x]];
        if (y == (uint8_t)x) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] x=%02x S[x]=%02x InvS[S[x]]=%02x\n", set->name, x,
                   aes_ref_sbox[x], y);
        }
    }
}

/* Checks the whole expanded key against a FIPS-197 Appendix A table. nwords = 4 * (nr + 1). */
static void test_key_expansion(const char *setname, const char *source, const uint8_t *key,
                               size_t key_len, const uint32_t *expected_w, int nr)
{
    set_result *set = new_set(setname);
    aes_ref_ctx ctx;
    int nwords = 4 * (nr + 1);
    int i;

    if (aes_ref_init(&ctx, key, key_len) != 0 || ctx.nr != nr) {
        set->fail++;
        printf("FAIL [%s] aes_ref_init rejected the key or nr != %d\n", set->name, nr);
        return;
    }
    for (i = 0; i < nwords; i++) {
        if (ctx.w[i] == expected_w[i]) {
            set->pass++;
            continue;
        }
        set->fail++;
        printf("FAIL [%s] %s\n", set->name, source);
        print_hex("key", key, key_len);
        printf("    first diverging word: w[%d] (expected %08lx, actual %08lx)\n", i,
               (unsigned long)expected_w[i], (unsigned long)ctx.w[i]);
        set->fail += (unsigned)(nwords - 1 - i); /* count the rest as not verified */
        return;
    }
}

static void test_appendix_block(const char *setname, const char *source, const uint8_t *key,
                                size_t key_len, const uint8_t pt[16], const uint8_t ct[16])
{
    set_result *set = new_set(setname);
    aes_ref_ctx ctx;
    uint8_t out[16];
    uint8_t buf[16];

    if (aes_ref_init(&ctx, key, key_len) != 0) {
        set->fail++;
        printf("FAIL [%s] aes_ref_init rejected a %u-byte key\n", setname, (unsigned)key_len);
        return;
    }
    aes_ref_encrypt_block(&ctx, pt, out);
    check_block(set, source, "ENCRYPT", key, key_len, pt, ct, out);
    aes_ref_decrypt_block(&ctx, ct, out);
    check_block(set, source, "DECRYPT", key, key_len, ct, pt, out);

    /* in == out aliasing, as promised by aes_ref.h */
    memcpy(buf, pt, 16);
    aes_ref_encrypt_block(&ctx, buf, buf);
    check_block(set, source, "ENCRYPT in-place", key, key_len, pt, ct, buf);
    aes_ref_decrypt_block(&ctx, buf, buf);
    check_block(set, source, "DECRYPT in-place", key, key_len, ct, pt, buf);
}

/* Scope check: exactly 16 and 32 are accepted (AES-192 is deliberately unsupported). */
static void test_key_lengths(void)
{
    set_result *set = new_set("init accepts only 128/256-bit keys");
    static const size_t rejected[] = {0, 1, 15, 17, 24, 31, 33, 64};
    static const size_t accepted[] = {16, 32};
    uint8_t key[64] = {0};
    aes_ref_ctx ctx;
    size_t i;
    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
        if (aes_ref_init(&ctx, key, rejected[i]) == -1) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] key_len=%u was accepted\n", set->name, (unsigned)rejected[i]);
        }
    }
    for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
        if (aes_ref_init(&ctx, key, accepted[i]) == 0 &&
            ctx.nr == (int)(accepted[i] / 4) + 6) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] key_len=%u was rejected or has the wrong nr\n", set->name,
                   (unsigned)accepted[i]);
        }
    }
}

/* ------------------------------------------------------------------------------------------ */
/* AESAVS .rsp parser                                                                          */
/* ------------------------------------------------------------------------------------------ */

static int hex_nibble(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Parses exactly 2*n hex digits into n bytes. Returns 0 on success. */
static int parse_hex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(s) != 2 * n) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char)s[2 * i]);
        int lo = hex_nibble((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void rstrip(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

enum { DIR_NONE, DIR_ENCRYPT, DIR_DECRYPT };

/* `expected` = cases per direction, from reference/vectors/README.md. An exact count means a file
 * truncated at a record boundary cannot pass. `key_len` is the file's key size in bytes; a KEY of
 * any other length is malformed. */
static void run_rsp_file(const char *dir, const char *filename, size_t key_len, unsigned expected)
{
    char path[1024];
    char line[512];
    char source[1100];
    FILE *f;
    set_result *set = new_set(filename);
    int direction = DIR_NONE;
    unsigned n_enc = 0, n_dec = 0;
    long count = -1;
    int have_key = 0, have_pt = 0, have_ct = 0;
    uint8_t key[32], pt[16], ct[16];
    unsigned lineno = 0;

    snprintf(path, sizeof(path), "%s/%s", dir, filename);
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("FATAL [%s] cannot open %s\n", filename, path);
        g_fatal = 1;
        return;
    }

    while (fgets(line, sizeof(line), f) != NULL) {
        char *eq;
        char *name;
        char *value;

        lineno++;
        rstrip(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (strcmp(line, "[ENCRYPT]") == 0) {
            direction = DIR_ENCRYPT;
            continue;
        }
        if (strcmp(line, "[DECRYPT]") == 0) {
            direction = DIR_DECRYPT;
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL || direction == DIR_NONE) {
            printf("FATAL [%s] line %u: unexpected content\n", filename, lineno);
            g_fatal = 1;
            break;
        }
        *eq = '\0';
        name = line;
        value = eq + 1;
        rstrip(name);
        while (*value == ' ') {
            value++;
        }

        if (strcmp(name, "COUNT") == 0) {
            if (have_key || have_pt || have_ct) {
                printf("FATAL [%s] line %u: incomplete record before COUNT\n", filename, lineno);
                g_fatal = 1;
                break;
            }
            count = strtol(value, NULL, 10);
            continue;
        }
        if (strcmp(name, "KEY") == 0) {
            have_key = parse_hex(value, key, key_len) == 0;
        } else if (strcmp(name, "PLAINTEXT") == 0) {
            have_pt = parse_hex(value, pt, 16) == 0;
        } else if (strcmp(name, "CIPHERTEXT") == 0) {
            have_ct = parse_hex(value, ct, 16) == 0;
        } else {
            printf("FATAL [%s] line %u: unknown field '%s'\n", filename, lineno, name);
            g_fatal = 1;
            break;
        }
        if (strcmp(name, "KEY") == 0 && !have_key) {
            printf("FATAL [%s] line %u: malformed KEY\n", filename, lineno);
            g_fatal = 1;
            break;
        }

        if (have_key && have_pt && have_ct) {
            aes_ref_ctx ctx;
            uint8_t out[16];
            snprintf(source, sizeof(source), "%s COUNT=%ld", filename, count);
            if (aes_ref_init(&ctx, key, key_len) != 0) {
                set->fail++;
                printf("FAIL [%s] %s: aes_ref_init rejected the key\n", filename, source);
            } else if (direction == DIR_ENCRYPT) {
                aes_ref_encrypt_block(&ctx, pt, out);
                check_block(set, source, "ENCRYPT", key, key_len, pt, ct, out);
                n_enc++;
            } else {
                aes_ref_decrypt_block(&ctx, ct, out);
                check_block(set, source, "DECRYPT", key, key_len, ct, pt, out);
                n_dec++;
            }
            have_key = have_pt = have_ct = 0;
            count = -1;
        }
    }
    fclose(f);

    if (!g_fatal && (have_key || have_pt || have_ct)) {
        printf("FATAL [%s] truncated record at end of file\n", filename);
        g_fatal = 1;
    }
    /* A truncated or empty file must never pass silently. */
    if (n_enc != expected || n_dec != expected) {
        printf("FATAL [%s] read %u ENCRYPT + %u DECRYPT cases, expected %u + %u\n", filename,
               n_enc, n_dec, expected, expected);
        g_fatal = 1;
    }
    printf("  %s: %u ENCRYPT + %u DECRYPT cases\n", filename, n_enc, n_dec);
}

/* ------------------------------------------------------------------------------------------ */
/* Round-trip sanity (NOT an oracle: a wrong-but-invertible cipher also passes this)           */
/* ------------------------------------------------------------------------------------------ */

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL; /* fixed seed: deterministic run */

static uint64_t xorshift64(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static void fill_random(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        b[i] = (uint8_t)(xorshift64() >> 56);
    }
}

static void test_round_trip(const char *setname, size_t key_len, unsigned iterations)
{
    set_result *set = new_set(setname);
    unsigned it;
    for (it = 0; it < iterations; it++) {
        aes_ref_ctx ctx;
        uint8_t key[32], pt[16], ct[16], back[16];
        char source[64];
        fill_random(key, key_len);
        fill_random(pt, 16);
        aes_ref_init(&ctx, key, key_len);
        aes_ref_encrypt_block(&ctx, pt, ct);
        aes_ref_decrypt_block(&ctx, ct, back);
        snprintf(source, sizeof(source), "iteration %u", it);
        check_block(set, source, "ROUND-TRIP", key, key_len, ct, pt, back);
    }
}

/* ------------------------------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    static const struct {
        const char *file;
        size_t key_len;
        unsigned cases_per_direction;
    } RSP_FILES[] = {
        {"ECBGFSbox128.rsp", 16, 7},   {"ECBKeySbox128.rsp", 16, 21},
        {"ECBVarKey128.rsp", 16, 128}, {"ECBVarTxt128.rsp", 16, 128},
        {"ECBGFSbox256.rsp", 32, 5},   {"ECBKeySbox256.rsp", 32, 16},
        {"ECBVarKey256.rsp", 32, 256}, {"ECBVarTxt256.rsp", 32, 128},
    };
    unsigned total_pass = 0, total_fail = 0;
    size_t i;
    int k;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <vectors_dir>\n", argv[0]);
        return 2;
    }

    printf("Hades reference AES-128/256 - known-answer tests\n");
    test_sbox_consistency();
    test_key_expansion("FIPS-197 A.1 key expansion (128)", "FIPS 197-upd1 A.1", FIPS197_A1_KEY,
                       16, FIPS197_A1_W, 10);
    test_key_expansion("FIPS-197 A.3 key expansion (256)", "FIPS 197-upd1 A.3", FIPS197_A3_KEY,
                       32, FIPS197_A3_W, 14);
    test_appendix_block("FIPS-197 Appendix B", "FIPS 197-upd1 Appendix B", FIPS197_A1_KEY, 16,
                        FIPS197_B_INPUT, FIPS197_B_OUTPUT);
    test_appendix_block("FIPS-197 Appendix C.1", "FIPS 197 (2001) Appendix C.1", FIPS197_C1_KEY,
                        16, FIPS197_C1_PLAINTEXT, FIPS197_C1_CIPHERTEXT);
    test_appendix_block("FIPS-197 Appendix C.3", "FIPS 197 (2001) Appendix C.3", FIPS197_C3_KEY,
                        32, FIPS197_C1_PLAINTEXT, FIPS197_C3_CIPHERTEXT);
    test_key_lengths();
    for (i = 0; i < sizeof(RSP_FILES) / sizeof(RSP_FILES[0]); i++) {
        run_rsp_file(argv[1], RSP_FILES[i].file, RSP_FILES[i].key_len,
                     RSP_FILES[i].cases_per_direction);
    }
    test_round_trip("round-trip AES-128 decrypt(encrypt(x)) == x", 16, 10000);
    test_round_trip("round-trip AES-256 decrypt(encrypt(x)) == x", 32, 10000);

    printf("\nSummary:\n");
    for (k = 0; k < g_nsets; k++) {
        printf("  %s  %5u/%-5u  %s\n", g_sets[k].fail == 0 ? "PASS" : "FAIL", g_sets[k].pass,
               g_sets[k].pass + g_sets[k].fail, g_sets[k].name);
        total_pass += g_sets[k].pass;
        total_fail += g_sets[k].fail;
    }
    printf("TOTAL: %u passed, %u failed%s\n", total_pass, total_fail,
           g_fatal ? " - FATAL: vector input problem (see above)" : "");

    return (total_fail == 0 && !g_fatal) ? 0 : 1;
}
