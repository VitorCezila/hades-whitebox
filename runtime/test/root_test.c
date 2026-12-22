/*
 * root_test.c — host correctness tests for the C Chow root (hds_root), against two oracles:
 *   - FIPS-197 (2001) Appendix C.1: 69c4e0d8…c55a decrypts to 00112233…eeff under key 000102…0f;
 *   - the reference AES (reference/, aes_ref_decrypt_block) on pseudo-random ciphertexts.
 *
 * Blobs come from `./gradlew :generator:exportTestBlobs` (C.1 PUBLISHED EXAMPLE KEY, example seeds
 * only). argv[1] is that directory. The stage C / seed 1 blob is also linked in as C source
 * (hades_test_blob) to cover the --emit-c hand-off.
 *
 * Every root is format v4: Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y))) (docs/harden.md §2, §7). Blob
 * c1_stage*_seed{n} carries the E of example data seed n (domain/d{n}.hdse); the harness applies
 * Ê on the way in and the TEST-ONLY Ê⁻¹ on the way out (root_v3_decrypt, maes_support.c), so the
 * oracles compare plain FIPS-197 / reference values (key-domain §10 row 2.4).
 *
 * Negative controls (each must make its check fail, proving the check can fail):
 *   N1 a flipped bit in the round-1 TyiTable entry the C.1 block reads breaks C.1;
 *   N2 every corrupted header field is rejected by hds_root_init;
 *   N3 the differential against a WRONG reference key reports a mismatch;
 *   N4 a format v1 blob (same root, no Ê) is rejected by the v4 loader;
 *   N5 the harness with the WRONG data seed's E (d2 for a d1 root) breaks C.1;
 *   N6 a format v2 blob (Ê, no G) and N7 a format v3 blob (G, no anti-DFA duplicate) are rejected.
 *
 * Scope: the C.1 key only. The multi-key differential and AESAVS DECRYPT are differential_test.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_root.h"
#include "maes_support.h"
#include "test_support.h"

extern const uint8_t hades_test_blob[];
extern const size_t hades_test_blob_len;

/* FIPS-197 (2001) Appendix C.1 — published example values, not secrets. */
static const uint8_t C1_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                   0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t C1_CT[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                  0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
static const uint8_t C1_PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

#define DIFF_BLOCKS 1000

static int failures = 0;
static hds_domain domains[MAES_DOMAINS]; /* E of example data seeds 1..3 */

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

/* Returns 1 if `root` decrypts C.1 correctly (and in place), 0 otherwise; prints the divergence. */
static int check_c1(const hds_root *root, const hds_domain *dom, const char *label) {
    uint8_t out[16], inplace[16];
    int i;
    root_v3_decrypt(root, dom, C1_CT, out);
    for (i = 0; i < 16; i++) {
        if (out[i] != C1_PT[i]) {
            printf("%s: C.1 first diverging byte: index %d (expected %02x, actual %02x)\n", label, i,
                   C1_PT[i], out[i]);
            return 0;
        }
    }
    memcpy(inplace, C1_CT, 16);
    root_v3_decrypt(root, dom, inplace, inplace);
    if (memcmp(inplace, C1_PT, 16) != 0) {
        printf("%s: in-place decryption differs\n", label);
        return 0;
    }
    return 1;
}

/*
 * Differential: DIFF_BLOCKS pseudo-random ciphertexts (fixed stream, test-only) through the root
 * and through aes_ref_decrypt_block(ref_key). Returns 1 if all match; on the first mismatch prints
 * block and byte (when `verbose`) and returns 0. Returns -1 if the reference cannot be set up, so a
 * setup error can never pass for a detected mismatch (N3).
 */
static int differential(const hds_root *root, const hds_domain *dom, const uint8_t ref_key[16],
                        int verbose, const char *label) {
    aes_ref_ctx ref;
    uint64_t state = 0x48414445535F5254ull; /* fixed: reproducible failures */
    int b, i;
    if (aes_ref_init(&ref, ref_key, 16) != 0) return -1;
    for (b = 0; b < DIFF_BLOCKS; b++) {
        uint8_t ct[16], wb[16], exp[16];
        splitmix_block(&state, ct);
        root_v3_decrypt(root, dom, ct, wb);
        aes_ref_decrypt_block(&ref, ct, exp);
        for (i = 0; i < 16; i++) {
            if (wb[i] != exp[i]) {
                if (verbose) {
                    printf("%s: differential block %d, first diverging byte %d (expected %02x, "
                           "actual %02x)\n",
                           label, b, i, exp[i], wb[i]);
                }
                return 0;
            }
        }
    }
    return 1;
}

static void test_blob_files(const char *dir) {
    static const char stages[3] = {'A', 'B', 'C'};
    int s, seed;
    for (s = 0; s < 3; s++) {
        for (seed = 1; seed <= 3; seed++) {
            char name[64];
            uint8_t *blob;
            hds_root root;
            snprintf(name, sizeof name, "c1_stage%c_seed%d.hdsr", stages[s], seed);
            blob = read_blob(dir, name);
            if (blob == NULL) {
                fail(name);
                continue;
            }
            if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 || root.stage != s + 1) {
                fail(name);
            } else if (!check_c1(&root, &domains[seed - 1], name)) {
                fail(name);
            } else if (differential(&root, &domains[seed - 1], C1_KEY, 1, name) != 1) {
                fail(name);
            } else {
                printf("ok: %s (C.1 + %d-block differential)\n", name, DIFF_BLOCKS);
            }
            free(blob);
        }
    }
}

static void test_embedded(const char *dir) {
    hds_root root;
    uint8_t *file = read_blob(dir, "c1_stageC_seed1.hdsr");
    if (hades_test_blob_len != HDS_ROOT_BLOB_LEN ||
        hds_root_init(&root, hades_test_blob, hades_test_blob_len) != 0 ||
        root.stage != HDS_ROOT_STAGE_C || !check_c1(&root, &domains[0], "embedded")) {
        fail("embedded hades_test_blob");
    } else if (file == NULL || memcmp(file, hades_test_blob, HDS_ROOT_BLOB_LEN) != 0) {
        fail("embedded hades_test_blob differs from c1_stageC_seed1.hdsr");
    } else {
        printf("ok: embedded C array (--emit-c) matches the .hdsr and decrypts C.1\n");
    }
    free(file);
}

/*
 * N1: flip one bit of the input-layer GI[0] entry the C.1 block reads. In v3 the harness feeds
 * G(C1_CT), so the input layer reads GI[b] at byte b of G(C1_CT); flipping that entry corrupts the
 * recovered A half and breaks C.1 (docs/harden.md §2).
 */
static void negative_flipped_tyi(const char *dir) {
    hds_root root;
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    uint8_t gct[8];
    size_t off;
    if (blob == NULL) {
        fail("N1: cannot load blob");
        return;
    }
    if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 ||
        !check_c1(&root, &domains[0], "N1 unfaulted")) {
        fail("N1: unfaulted blob must pass");
    } else {
        hds_root_apply_g(&root, C1_CT, gct); /* G(C1_CT): the input-layer read indices */
        off = HDS_ROOT_HEADER_LEN + HDS_ROOT_OFF_GI + 8u * (256u * 0u + gct[0]);
        blob[off] ^= 0x01;
        if (check_c1(&root, &domains[0], "N1 faulted")) {
            fail("N1: flipped input-layer bit was NOT detected");
        } else {
            printf("ok: N1 flipped input-layer GI bit is detected\n");
        }
    }
    free(blob);
}

/* N2: each corrupted header field (and wrong lengths) must be rejected. */
static void negative_header(const char *dir) {
    struct {
        size_t off;
        uint8_t val;
        const char *what;
    } cases[] = {
        {0, 'X', "magic"},          {4, 0, "version 0"},         {4, 1, "version 1"},
        {4, 2, "version 2"},        {4, 3, "version 3"},
        {5, 1, "version high byte"}, {6, 0, "stage 0"},           {6, 4, "stage 4"},
        {7, 1, "reserved byte"},    {8, 0x01, "body_len"},       {11, 0x01, "body_len high"},
        {12, 1, "reserved word"},   {15, 0x80, "reserved word high"},
    };
    hds_root root;
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    size_t i;
    int ok = 1;
    if (blob == NULL) {
        fail("N2: cannot load blob");
        return;
    }
    if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0) {
        fail("N2: pristine blob must be accepted");
        free(blob);
        return;
    }
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t saved = blob[cases[i].off];
        blob[cases[i].off] = cases[i].val;
        if (blob[cases[i].off] == saved) blob[cases[i].off] ^= 0xFF; /* ensure it changed */
        if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != -1 || root.body != NULL) {
            printf("N2: corrupted %s was accepted\n", cases[i].what);
            ok = 0;
        }
        blob[cases[i].off] = saved;
    }
    if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN - 1) != -1 ||
        hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN + 1) != -1 ||
        hds_root_init(&root, NULL, HDS_ROOT_BLOB_LEN) != -1 ||
        hds_root_init(NULL, blob, HDS_ROOT_BLOB_LEN) != -1) {
        printf("N2: wrong length / NULL was accepted\n");
        ok = 0;
    }
    if (ok) printf("ok: N2 every corrupted header field and wrong length is rejected\n");
    else fail("N2: header validation");
    free(blob);
}

/* N3: the comparator must catch a wrong reference key. */
static void negative_wrong_ref_key(const char *dir) {
    hds_root root;
    uint8_t wrong[16];
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    memcpy(wrong, C1_KEY, 16);
    wrong[0] ^= 0x01;
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0) {
        fail("N3: cannot load blob");
    } else if (differential(&root, &domains[0], wrong, 0, "N3") != 0) {
        fail("N3: differential against a wrong reference key did NOT report a mismatch (or setup failed)");
    } else {
        printf("ok: N3 differential reports a mismatch for a wrong reference key\n");
    }
    free(blob);
}

/* N4: a genuine format v1 blob (the same C.1 / seed 1 root without Ê) must be rejected. */
static void negative_v1_blob(const char *dir) {
    hds_root root;
    uint8_t *blob = read_sized_blob(dir, "c1_v1_stageC_seed1.hdsr", HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V12_LEN);
    if (blob == NULL) {
        fail("N4: cannot load c1_v1_stageC_seed1.hdsr");
        return;
    }
    if (blob[4] != 1u || blob[5] != 0u) {
        fail("N4: fixture is not a v1 blob");
    } else if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != -1 || root.body != NULL) {
        fail("N4: v1 blob was accepted by the v4 loader");
    } else {
        printf("ok: N4 v1 blob rejected by the v4 loader\n");
    }
    free(blob);
}

/*
 * N6 (docs/harden.md §11 row 5.3): a genuine format v2 blob (the same C.1 / seed 1 root with Ê but
 * no external encoding G) must be rejected by the v4 loader.
 */
static void negative_v2_blob(const char *dir) {
    hds_root root;
    uint8_t *blob = read_sized_blob(dir, "c1_v2_stageC_seed1.hdsr", HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V12_LEN);
    if (blob == NULL) {
        fail("N6: cannot load c1_v2_stageC_seed1.hdsr");
        return;
    }
    if (blob[4] != 2u || blob[5] != 0u) {
        fail("N6: fixture is not a v2 blob");
    } else if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != -1 || root.body != NULL) {
        fail("N6: v2 blob was accepted by the v4 loader");
    } else {
        printf("ok: N6 v2 blob rejected by the v4 loader\n");
    }
    free(blob);
}

/*
 * N7 (docs/harden.md §11 row 5.7): a genuine format v3 blob (the same C.1 / seed 1 root with G but
 * without the anti-DFA duplicate of rounds 7..10) must be rejected by the v4 loader.
 */
static void negative_v3_blob(const char *dir) {
    hds_root root;
    uint8_t *blob = read_sized_blob(dir, "c1_v3_stageC_seed1.hdsr", HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V3_LEN);
    if (blob == NULL) {
        fail("N7: cannot load c1_v3_stageC_seed1.hdsr");
        return;
    }
    if (blob[4] != 3u || blob[5] != 0u) {
        fail("N7: fixture is not a v3 blob");
    } else if (hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != -1 || root.body != NULL ||
               hds_root_init(&root, blob, HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V3_LEN) != -1 || root.body != NULL) {
        fail("N7: v3 blob was accepted by the v4 loader");
    } else {
        printf("ok: N7 v3 blob rejected by the v4 loader\n");
    }
    free(blob);
}

/* N5: decoding with another data seed's E must break C.1. */
static void negative_wrong_domain(const char *dir) {
    hds_root root;
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 ||
        !check_c1(&root, &domains[0], "N5 right domain")) {
        fail("N5: d1 must pass");
    } else if (check_c1(&root, &domains[1], "N5 wrong data seed")) {
        fail("N5: decoding with the wrong data seed was NOT detected");
    } else {
        printf("ok: N5 decoding with the wrong data seed is detected\n");
    }
    free(blob);
}

int main(int argc, char **argv) {
    char domain_dir[4096];
    int d;
    if (argc != 2) {
        printf("usage: %s <test-blob-dir>\n", argv[0]);
        return 2;
    }
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(domain_dir, d, &domains[d]) != 0) {
            printf("FATAL: cannot load the example data-seed domains\n");
            return 1;
        }
    }
    test_blob_files(argv[1]);
    test_embedded(argv[1]);
    negative_flipped_tyi(argv[1]);
    negative_header(argv[1]);
    negative_wrong_ref_key(argv[1]);
    negative_v1_blob(argv[1]);
    negative_v2_blob(argv[1]);
    negative_v3_blob(argv[1]);
    negative_wrong_domain(argv[1]);
    if (failures) {
        printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("all root checks passed\n");
    return 0;
}
