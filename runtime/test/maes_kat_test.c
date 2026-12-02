/*
 * maes_kat_test.c — correctness oracle for the domain encoding E and the masked AES core
 * (docs/key-domain.md §10 row 2.3). Links the PRODUCTION hades_runtime: masks come from the OS RNG.
 *
 *   1. kats.txt: the generator's ê for example keys equals this test's encoder (Kotlin vs C).
 *   2. FIPS-197 C.1 (AES-128) and C.3 (AES-256), encrypt and decrypt.
 *   3. NIST AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt 128 and 256, ENCRYPT and DECRYPT, exact counts.
 *   4. Differential vs the reference AES: 3 domains x 2 sizes x 2 directions x 50 keys x 20 blocks.
 *   5. Shares round trip ê → shares → ê.
 *   6. Negative control (in-binary): ê made under domain 1, used under domain 2, must diverge.
 * Every key goes through the test-only encoder k → ê; the core only ever sees ê. Items 2-4 run
 * under each of the three example-data-seed domains.
 *
 * Usage: maes_kat_test <domain-dir> <vectors-dir>
 */
#include <stdio.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_domain.h"
#include "hds_maes.h"
#include "maes_support.h"
#include "rsp_reader.h"
#include "test_support.h"

static int failures = 0;
static hds_domain dom[MAES_DOMAINS];

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

/* Runs one block through the core under domain d (key given in the clear, encoded here). Returns
 * 0, or -1 if the core refused. */
static int core_block(const hds_domain *d, const uint8_t *key, size_t key_len, int decrypt,
                      const uint8_t in[16], uint8_t out[16]) {
    hds_maes_ctx ctx;
    uint8_t e[32], zero[16] = {0}, o0[16], o1[16];
    int rc;
    maes_test_encode(d, key, key_len, e);
    if (hds_maes_init(&ctx, d, e, key_len) != 0) return -1;
    rc = decrypt ? hds_maes_decrypt(&ctx, in, zero, o0, o1) : hds_maes_encrypt(&ctx, in, zero, o0, o1);
    hds_maes_wipe(&ctx);
    if (rc != 0) return -1;
    hds_maes_unmask(o0, o1, out);
    return 0;
}

static int first_diff(const uint8_t *a, const uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (a[i] != b[i]) return (int)i;
    return -1;
}

/* ---- 1. Generator agreement on ê ---- */
static void test_generator_kats(const char *dir) {
    char path[4096], line[512];
    FILE *f;
    int n = 0, bad = 0;
    snprintf(path, sizeof path, "%s/kats.txt", dir);
    f = fopen(path, "r");
    if (f == NULL) {
        fail("cannot open kats.txt");
        return;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char ks[128], es[128];
        int seed, kl, el;
        uint8_t k[32], e[32], mine[32];
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (sscanf(line, "%d %127s %127s", &seed, ks, es) != 3 || seed < 1 || seed > MAES_DOMAINS ||
            (kl = maes_hex(ks, k, sizeof k)) < 0 || (el = maes_hex(es, e, sizeof e)) != kl) {
            fail("kats.txt: malformed line");
            bad++;
            continue;
        }
        maes_test_encode(&dom[seed - 1], k, (size_t)kl, mine);
        if (memcmp(mine, e, (size_t)kl) != 0) {
            printf("kats.txt line %d: C encoder disagrees with the generator\n", n);
            bad++;
        }
        n++;
    }
    fclose(f);
    if (n != 3 * 18) {
        printf("kats.txt: expected 54 lines, got %d\n", n);
        bad++;
    }
    if (bad) fail("generator ê agreement");
    printf("generator ê agreement: %d/%d\n", n - bad, n);
}

/* ---- 2. FIPS-197 C.1 / C.3 ---- */
static void test_fips(void) {
    static const uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t ct128[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                      0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    static const uint8_t ct256[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                      0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};
    uint8_t key[32], out[16];
    int d, i, ok = 0;
    for (i = 0; i < 32; i++) key[i] = (uint8_t)i; /* FIPS-197 C.1 / C.3 published example key */
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (core_block(&dom[d], key, 16, 0, pt, out) == 0 && memcmp(out, ct128, 16) == 0) ok++;
        else fail("FIPS-197 C.1 encrypt");
        if (core_block(&dom[d], key, 16, 1, ct128, out) == 0 && memcmp(out, pt, 16) == 0) ok++;
        else fail("FIPS-197 C.1 decrypt");
        if (core_block(&dom[d], key, 32, 0, pt, out) == 0 && memcmp(out, ct256, 16) == 0) ok++;
        else fail("FIPS-197 C.3 encrypt");
        if (core_block(&dom[d], key, 32, 1, ct256, out) == 0 && memcmp(out, pt, 16) == 0) ok++;
        else fail("FIPS-197 C.3 decrypt");
    }
    printf("FIPS-197 C.1/C.3 enc+dec x %d domains: %d/%d\n", MAES_DOMAINS, ok, 4 * MAES_DOMAINS);
}

/* ---- 3. AESAVS ---- */
static int run_rsp(const char *vec_dir, const char *name, size_t key_len, int expect_per_dir) {
    rsp_reader r;
    char *nm, *val;
    int tok, decrypt = -1, count = -1, have_k = 0, have_p = 0, have_c = 0, n_enc = 0, n_dec = 0;
    int pass = 0, d;
    uint8_t key[32], p[16], c[16];
    if (rsp_open(&r, vec_dir, name) != 0) {
        printf("cannot open %s/%s\n", vec_dir, name);
        failures++;
        return 0;
    }
    while ((tok = rsp_next(&r, &nm, &val)) != RSP_EOF) {
        if (tok == RSP_ERROR) break;
        if (tok == RSP_HEADER) {
            decrypt = strcmp(nm, "DECRYPT") == 0 ? 1 : strcmp(nm, "ENCRYPT") == 0 ? 0 : -1;
            continue;
        }
        if (strcmp(nm, "COUNT") == 0) {
            sscanf(val, "%d", &count);
            have_k = have_p = have_c = 0;
        } else if (strcmp(nm, "KEY") == 0) {
            have_k = maes_hex(val, key, sizeof key) == (int)key_len;
        } else if (strcmp(nm, "PLAINTEXT") == 0) {
            have_p = maes_hex(val, p, 16) == 16;
        } else if (strcmp(nm, "CIPHERTEXT") == 0) {
            have_c = maes_hex(val, c, 16) == 16;
        }
        if (have_k && have_p && have_c && decrypt >= 0) {
            const uint8_t *in = decrypt ? c : p, *exp = decrypt ? p : c;
            int ok = 1;
            for (d = 0; d < MAES_DOMAINS; d++) {
                uint8_t out[16];
                int i;
                if (core_block(&dom[d], key, key_len, decrypt, in, out) != 0) {
                    printf("%s %s COUNT=%d: core refused [d%d]\n", name, decrypt ? "DECRYPT" : "ENCRYPT", count, d + 1);
                    ok = 0;
                } else if ((i = first_diff(exp, out, 16)) >= 0) {
                    printf("%s %s COUNT=%d: first diverging byte: index %d (expected %02x, actual %02x) [d%d]\n",
                           name, decrypt ? "DECRYPT" : "ENCRYPT", count, i, exp[i], out[i], d + 1);
                    ok = 0;
                }
            }
            if (ok) pass++;
            else failures++;
            if (decrypt) n_dec++;
            else n_enc++;
            have_k = have_p = have_c = 0;
        }
    }
    rsp_close(&r);
    if (n_enc != expect_per_dir || n_dec != expect_per_dir) {
        printf("%s: expected %d ENCRYPT + %d DECRYPT cases, parsed %d + %d\n", name, expect_per_dir,
               expect_per_dir, n_enc, n_dec);
        failures++;
    }
    return pass;
}

static void test_aesavs(const char *vec_dir) {
    static const struct {
        const char *file;
        size_t key_len;
        int per_dir;
    } sets[] = {
        {"ECBGFSbox128.rsp", 16, 7},   {"ECBKeySbox128.rsp", 16, 21}, {"ECBVarKey128.rsp", 16, 128},
        {"ECBVarTxt128.rsp", 16, 128}, {"ECBGFSbox256.rsp", 32, 5},   {"ECBKeySbox256.rsp", 32, 16},
        {"ECBVarKey256.rsp", 32, 256}, {"ECBVarTxt256.rsp", 32, 128},
    };
    size_t i;
    int total = 0, pass = 0;
    for (i = 0; i < sizeof sets / sizeof sets[0]; i++) {
        int p = run_rsp(vec_dir, sets[i].file, sets[i].key_len, sets[i].per_dir);
        printf("  %s: %d/%d (enc+dec, each under %d domains)\n", sets[i].file, p, 2 * sets[i].per_dir, MAES_DOMAINS);
        pass += p;
        total += 2 * sets[i].per_dir;
    }
    printf("AESAVS ECB 128+256 enc+dec: %d/%d\n", pass, total);
}

/* ---- 4. Differential vs the reference ---- */
#define DIFF_KEYS 50
#define DIFF_BLOCKS 20

static void test_differential(void) {
    uint64_t st = 0x2003a11ce5eedull; /* fixed, reproducible test stream */
    int d, s, dir, k, b, blocks = 0, bad = 0;
    for (d = 0; d < MAES_DOMAINS; d++) {
        for (s = 0; s < 2; s++) {
            size_t key_len = s ? 32 : 16;
            for (dir = 0; dir < 2; dir++) {
                for (k = 0; k < DIFF_KEYS; k++) {
                    uint8_t key[32], e[32], zero[16] = {0};
                    aes_ref_ctx ref;
                    hds_maes_ctx ctx;
                    splitmix_block(&st, key);
                    splitmix_block(&st, key + 16);
                    aes_ref_init(&ref, key, key_len);
                    maes_test_encode(&dom[d], key, key_len, e);
                    if (hds_maes_init(&ctx, &dom[d], e, key_len) != 0) {
                        fail("differential: init refused");
                        continue;
                    }
                    for (b = 0; b < DIFF_BLOCKS; b++) {
                        uint8_t in[16], want[16], o0[16], o1[16], got[16];
                        splitmix_block(&st, in);
                        if (dir) aes_ref_decrypt_block(&ref, in, want);
                        else aes_ref_encrypt_block(&ref, in, want);
                        if ((dir ? hds_maes_decrypt(&ctx, in, zero, o0, o1) : hds_maes_encrypt(&ctx, in, zero, o0, o1)) != 0) {
                            bad++;
                            break;
                        }
                        hds_maes_unmask(o0, o1, got);
                        if (memcmp(got, want, 16) != 0) {
                            if (bad < 5)
                                printf("differential mismatch: domain d%d, AES-%d %s, key #%d, block #%d\n", d + 1,
                                       s ? 256 : 128, dir ? "dec" : "enc", k, b);
                            bad++;
                        }
                        blocks++;
                    }
                    hds_maes_wipe(&ctx);
                }
            }
        }
    }
    if (bad) fail("differential vs reference AES");
    printf("differential vs reference AES: %d/%d blocks\n", blocks - bad, blocks);
}

/* ---- 5. Shares round trip ---- */
static void test_shares_roundtrip(void) {
    uint64_t st = 0x5ba7e5ull;
    int d, i, bad = 0;
    for (d = 0; d < MAES_DOMAINS; d++) {
        for (i = 0; i < 200; i++) {
            uint8_t e[32], s0[32], s1[32], back[32];
            splitmix_block(&st, e);
            splitmix_block(&st, e + 16);
            if (hds_domain_to_shares(&dom[d], e, 32, s0, s1) != 0) {
                bad++;
                continue;
            }
            hds_domain_from_shares(&dom[d], s0, s1, 32, back);
            if (memcmp(back, e, 32) != 0) bad++;
        }
    }
    if (bad) fail("ê → shares → ê round trip");
    printf("shares round trip: %d/%d\n", 3 * 200 - bad, 3 * 200);
}

/* ---- 6. Negative control: the wrong domain must be caught ---- */
static void negative_wrong_domain(void) {
    static const uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t key[16], e[16], zero[16] = {0}, o0[16], o1[16], got[16], want[16];
    aes_ref_ctx ref;
    hds_maes_ctx ctx;
    int i;
    for (i = 0; i < 16; i++) key[i] = (uint8_t)i;
    aes_ref_init(&ref, key, 16);
    aes_ref_encrypt_block(&ref, pt, want);
    maes_test_encode(&dom[0], key, 16, e);
    if (hds_maes_init(&ctx, &dom[1], e, 16) != 0 || hds_maes_encrypt(&ctx, pt, zero, o0, o1) != 0) {
        fail("N1: core refused");
        return;
    }
    hds_maes_wipe(&ctx);
    hds_maes_unmask(o0, o1, got);
    if (memcmp(got, want, 16) == 0) fail("N1: ê from domain 1 accepted under domain 2");
    else printf("N1 wrong domain: caught\n");
}

int main(int argc, char **argv) {
    int d;
    if (argc != 3) {
        printf("usage: %s <domain-dir> <vectors-dir>\n", argv[0]);
        return 2;
    }
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(argv[1], d, &dom[d]) != 0) {
            printf("FATAL: cannot load domain %d\n", d + 1);
            return 1;
        }
    }
    test_generator_kats(argv[1]);
    test_fips();
    test_aesavs(argv[2]);
    test_differential();
    test_shares_roundtrip();
    negative_wrong_domain();
    if (failures) {
        printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("all masked-core vector checks passed\n");
    return 0;
}
