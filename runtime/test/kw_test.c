/*
 * kw_test.c — host correctness tests for the AES-KW unwrap over the white-box root (hds_kw).
 *
 * Usage: kw_test <blob-dir> <vectors-dir>
 *   <blob-dir>    output of `./gradlew :generator:exportTestBlobs` (c1_*, diff/, kw/, domain/)
 *   <vectors-dir> reference/vectors (NIST CAVP KW_AD_128.txt)
 *
 * Root v2 (docs/key-domain.md §4): hds_kw_unwrap writes ê = Ê(P), never P. Each blob carries the E
 * of its example data seed (domain/d{n}.hdse); the runners decode the output with the TEST-ONLY
 * Ê⁻¹ (maes_test_decode) and compare that with the published P (key-domain §10 row 2.4). T1 also
 * checks that the output buffer does not hold the clear RFC key data.
 *
 * Oracles:
 *   T1 RFC 3394 §4.1 (KEK 000102…0f = the FIPS-197 C.1 key): C.1 blobs, stages A/B/C x 3 example
 *      seeds, plus the linked --emit-c array;
 *   T2 NIST CAVP SP 800-38F KW_AD_128: all 500 cases, one stage C blob per case key (kw/). 400
 *      must unwrap to P, 100 must FAIL with the output zeroed; the counts are asserted;
 *   T3 round-trip differential: for each of the 102 random example keys of diff/, key data of
 *      16/24/32/40/64/512 bytes wrapped by the reference KW (reference/src/kw_ref.c, itself
 *      checked against RFC 3394 and CAVP) must unwrap to the same bytes, and the same ciphertext
 *      with one bit flipped must be rejected with the output zeroed;
 *   T4 bad lengths are rejected.
 * Negative controls (each must make its check fail, proving the check can fail):
 *   N1 a root with round-1 TyiTable column 0 corrupted fails RFC 3394 §4.1;
 *   N2 RFC 3394 §4.1 under a root for another key (diff/ random key #0) is rejected;
 *   N3 a wrap under random key #1 unwrapped by the root of random key #0 is detected;
 *   N4 (CMake) a build-dir copy of KW_AD_128 with one expected byte flipped must be reported;
 *   N5 (CMake) a build-dir copy that marks a valid case as FAIL must be reported as accepted;
 *   N6 RFC 3394 §4.1 output decoded with the WRONG data seed's E (d2 for a d1 root) is detected;
 *   N7 unwrapping with the wrong E (d2 for a d1 root) fails the integrity check, output zeroed.
 *
 * All keys are public test keys (RFC 3394, NIST CAVP, public-seed test DRBG). Keys are never
 * printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_kw.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "kw_vectors.h"
#include "maes_support.h"
#include "test_support.h"

extern const uint8_t hades_test_blob[];
extern const size_t hades_test_blob_len;

/* RFC 3394 §4.1 "Wrap 128 bits of Key Data with a 128-bit KEK" — published example values. */
static const uint8_t RFC_KEYDATA[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t RFC_CT[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                                   0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                                   0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};

#define KW_AD_FILE "KW_AD_128.txt"
#define KW_AD_CASES 500
#define KW_AD_FAILS 100
#define DIFF_RANDOM_KEYS 102
#define MAX_KEYDATA 512

static const size_t RT_LENS[] = {16, 24, 32, 40, 64, MAX_KEYDATA};
#define N_RT_LENS (sizeof RT_LENS / sizeof RT_LENS[0])

static int failures = 0;
static hds_domain domains[MAES_DOMAINS]; /* E of example data seeds 1..3 */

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

/* Prints the first diverging byte (never key bytes) and returns 0, or returns 1 when equal. */
static int same(const char *label, const uint8_t *expected, const uint8_t *actual, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (expected[i] != actual[i]) {
            printf("%s: first diverging byte: index %u (expected %02x, actual %02x)\n", label,
                   (unsigned)i, expected[i], actual[i]);
            return 0;
        }
    }
    return 1;
}

/* ---- Manifests ---------------------------------------------------------------------------- */

typedef struct {
    uint8_t key[16]; /* public test key; never printed */
    int dseed;       /* example data seed 1..3: E is domains[dseed - 1] */
    char file[64];
} entry;

/*
 * Reads `dir`/manifest.txt. With `kind` non-NULL the lines are
 * `<kind> <seed#> <data-seed#> <key> <file>` (diff/) and only lines of that kind are kept; with
 * NULL they are `<seed#> <data-seed#> <key> <file>` (kw/).
 * Returns the number of entries (malloc'd into *out), or -1.
 */
static int load_manifest(const char *dir, const char *kind, entry **out) {
    char path[4096], line[256];
    FILE *f;
    int n = 0, cap = 0;
    unsigned lineno = 0;
    entry *v = NULL;
    *out = NULL;
    if (snprintf(path, sizeof path, "%s/manifest.txt", dir) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("cannot open %s\n", path);
        return -1;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char k[32], keyhex[40], file[64];
        int seed, dseed, ok;
        lineno++;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (kind != NULL) {
            ok = sscanf(line, "%31s %d %d %39s %63s", k, &seed, &dseed, keyhex, file) == 5;
            if (ok && strcmp(k, kind) != 0) continue;
        } else {
            ok = sscanf(line, "%d %d %39s %63s", &seed, &dseed, keyhex, file) == 4;
        }
        if (n == cap) {
            entry *nv;
            cap = cap ? cap * 2 : 128;
            nv = (entry *)realloc(v, (size_t)cap * sizeof *v);
            if (nv == NULL) ok = 0; else v = nv;
        }
        if (!ok || seed < 1 || seed > 3 || dseed < 1 || dseed > MAES_DOMAINS ||
            parse_hex16(keyhex, v[n].key) != 0) {
            printf("%s line %u: malformed\n", path, lineno);
            fclose(f);
            free(v);
            return -1;
        }
        memcpy(v[n].file, file, sizeof file);
        v[n].dseed = dseed;
        n++;
    }
    fclose(f);
    *out = v;
    return n;
}

/* Loads e's blob and binds `root`; returns the blob (caller frees) or NULL. */
static uint8_t *load_root(const char *dir, const entry *e, hds_root *root) {
    uint8_t *blob = read_blob(dir, e->file);
    if (blob == NULL) return NULL;
    if (hds_root_init(root, blob, HDS_ROOT_BLOB_LEN) != 0 || root->stage != HDS_ROOT_STAGE_C) {
        printf("%s: rejected by hds_root_init or not stage C\n", e->file);
        free(blob);
        return NULL;
    }
    return blob;
}

/* ---- T1: RFC 3394 §4.1 -------------------------------------------------------------------- */

/*
 * 1 if `root` (unwrapping under `dom`) yields RFC 3394 §4.1 once decoded with `dec`'s Ê⁻¹, and
 * the output buffer itself is not the clear key data; 0 otherwise (prints why).
 */
static int check_rfc41_dec(const hds_root *root, const hds_domain *dom, const hds_domain *dec,
                           const char *label) {
    uint8_t out[16], plain[16];
    if (hds_kw_unwrap(root, dom, RFC_CT, sizeof RFC_CT, out) != 0) {
        printf("%s: RFC 3394 4.1 integrity check failed\n", label);
        return 0;
    }
    if (memcmp(out, RFC_KEYDATA, 16) == 0) {
        printf("%s: unwrap output holds the clear key data\n", label);
        return 0;
    }
    maes_test_decode(dec, out, 16, plain);
    return same(label, RFC_KEYDATA, plain, 16);
}

static int check_rfc41(const hds_root *root, const hds_domain *dom, const char *label) {
    return check_rfc41_dec(root, dom, dom, label);
}

static void test_rfc41(const char *dir) {
    static const char stages[3] = {'A', 'B', 'C'};
    hds_root root;
    int s, seed;
    for (s = 0; s < 3; s++) {
        for (seed = 1; seed <= 3; seed++) {
            char name[64];
            uint8_t *blob;
            snprintf(name, sizeof name, "c1_stage%c_seed%d.hdsr", stages[s], seed);
            blob = read_blob(dir, name);
            if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 ||
                root.stage != s + 1 || !check_rfc41(&root, &domains[seed - 1], name)) {
                fail(name);
            } else {
                printf("ok: RFC 3394 4.1 via %s\n", name);
            }
            free(blob);
        }
    }
    if (hades_test_blob_len != HDS_ROOT_BLOB_LEN ||
        hds_root_init(&root, hades_test_blob, hades_test_blob_len) != 0 ||
        !check_rfc41(&root, &domains[0], "embedded")) {
        fail("RFC 3394 4.1 via embedded hades_test_blob");
    } else {
        printf("ok: RFC 3394 4.1 via the embedded C array (--emit-c)\n");
    }
}

/* ---- T2: NIST CAVP KW_AD_128 ------------------------------------------------------------- */

static void test_cavp(const char *blob_dir, const char *vec_dir) {
    char kw_dir[4096], path[4096], label[160];
    entry *keys = NULL;
    kw_case *cases = NULL;
    size_t n = 0, i;
    int nkeys, pass_p = 0, pass_fail = 0, n_fail = 0, bad = 0;

    snprintf(kw_dir, sizeof kw_dir, "%s/kw", blob_dir);
    snprintf(path, sizeof path, "%s/%s", vec_dir, KW_AD_FILE);
    nkeys = load_manifest(kw_dir, NULL, &keys);
    if (nkeys != KW_AD_CASES) {
        printf("kw/manifest.txt: expected %d keys, got %d\n", KW_AD_CASES, nkeys);
        fail("T2: kw manifest");
        free(keys);
        return;
    }
    if (kw_vectors_load(path, &cases, &n) != 0) {
        fail("T2: cannot load " KW_AD_FILE);
        free(keys);
        return;
    }
    for (i = 0; i < n; i++) {
        const kw_case *c = &cases[i];
        const entry *e = NULL;
        hds_root root;
        uint8_t *blob, *out, *plain;
        size_t plen = c->c_len - 8;
        int k, rc;
        snprintf(label, sizeof label, KW_AD_FILE " [PLAINTEXT LENGTH = %u] COUNT=%ld", c->pt_bits,
                 c->count);
        for (k = 0; k < nkeys; k++) {
            if (memcmp(keys[k].key, c->key, 16) == 0) {
                e = &keys[k];
                break;
            }
        }
        if (c->fail) n_fail++;
        if (e == NULL || (blob = load_root(kw_dir, e, &root)) == NULL) {
            printf("%s: no blob for this case key\n", label);
            bad++;
            continue;
        }
        out = (uint8_t *)malloc(plen);
        plain = (uint8_t *)malloc(plen);
        if (out == NULL || plain == NULL) exit(2);
        memset(out, 0x5a, plen);
        rc = hds_kw_unwrap(&root, &domains[e->dseed - 1], c->c, c->c_len, out);
        maes_test_decode(&domains[e->dseed - 1], out, plen, plain);
        if (c->fail) {
            if (rc != -1) {
                printf("%s: FAIL vector was accepted\n", label);
                bad++;
            } else if (!all_zero(out, plen)) {
                printf("%s: output not zeroed after integrity failure\n", label);
                bad++;
            } else {
                pass_fail++;
            }
        } else if (rc != 0) {
            printf("%s: integrity check failed\n", label);
            bad++;
        } else if (!same(label, c->p, plain, plen)) {
            bad++;
        } else {
            pass_p++;
        }
        free(plain);
        free(out);
        free(blob);
    }
    if (n != KW_AD_CASES || n_fail != KW_AD_FAILS) {
        printf(KW_AD_FILE ": read %u cases (%d FAIL), expected %d (%d FAIL)\n", (unsigned)n, n_fail,
               KW_AD_CASES, KW_AD_FAILS);
        bad++;
    }
    if (bad) {
        fail("T2: CAVP " KW_AD_FILE);
    } else {
        printf("ok: CAVP " KW_AD_FILE " - %d unwrap to P, %d FAIL rejected and zeroed\n", pass_p,
               pass_fail);
    }
    kw_vectors_free(cases, n);
    free(keys);
}

/* ---- T3: round-trip differential vs the reference KW -------------------------------------- */

/*
 * Wraps `len` bytes of stream data under `wrap_key` with the reference KW, unwraps with `root`.
 * Returns 1 if the data comes back exactly and a one-bit-flipped ciphertext is rejected with the
 * output zeroed; 0 on any mismatch (printed when `verbose`); -1 on setup error.
 */
static int round_trip(const hds_root *root, const hds_domain *dom, const uint8_t wrap_key[16],
                      size_t len, uint64_t *stream, int verbose, const char *label) {
    aes_ref_ctx ref;
    uint8_t p[MAX_KEYDATA], c[MAX_KEYDATA + 8], out[MAX_KEYDATA], plain[MAX_KEYDATA];
    size_t i, bit;
    for (i = 0; i < len; i += 8) {
        uint64_t r = splitmix64(stream);
        memcpy(p + i, &r, 8);
    }
    if (aes_ref_init(&ref, wrap_key, 16) != 0 || kw_ref_wrap(&ref, p, len, c) != 0) return -1;
    if (hds_kw_unwrap(root, dom, c, len + 8, out) != 0) {
        if (verbose) printf("%s: %u-byte key data: integrity check failed\n", label, (unsigned)len);
        return 0;
    }
    maes_test_decode(dom, out, len, plain);
    if (!same(label, p, plain, len)) return 0;
    bit = (size_t)(splitmix64(stream) % (uint64_t)((len + 8) * 8));
    c[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    memset(out, 0x5a, len);
    if (hds_kw_unwrap(root, dom, c, len + 8, out) != -1 || !all_zero(out, len)) {
        if (verbose) {
            printf("%s: %u-byte key data: flipped ciphertext bit %u not rejected/zeroed\n", label,
                   (unsigned)len, (unsigned)bit);
        }
        return 0;
    }
    return 1;
}

static void test_round_trip(const char *diff_dir) {
    entry *keys = NULL;
    int nkeys = load_manifest(diff_dir, "random", &keys), k, ok = 1, blocks = 0;
    uint64_t stream = 0x48414445535F4B57ull; /* fixed: reproducible failures */
    if (nkeys != DIFF_RANDOM_KEYS) {
        printf("diff/manifest.txt: expected %d random keys, got %d\n", DIFF_RANDOM_KEYS, nkeys);
        fail("T3: diff manifest");
        free(keys);
        return;
    }
    for (k = 0; k < nkeys; k++) {
        hds_root root;
        uint8_t *blob = load_root(diff_dir, &keys[k], &root);
        size_t l;
        if (blob == NULL) {
            ok = 0;
            continue;
        }
        for (l = 0; l < N_RT_LENS; l++) {
            if (round_trip(&root, &domains[keys[k].dseed - 1], keys[k].key, RT_LENS[l], &stream, 1,
                           keys[k].file) != 1) {
                ok = 0;
            }
            blocks += (int)(6 * (RT_LENS[l] / 8));
        }
        free(blob);
    }
    if (!ok) {
        fail("T3: round-trip differential vs reference KW");
    } else {
        printf("ok: round-trip differential - %d keys x %u lengths (%d root blocks), each with a "
               "rejected bit flip\n", nkeys, (unsigned)N_RT_LENS, blocks);
    }
    free(keys);
}

/* ---- T4: lengths ------------------------------------------------------------------------- */

static void test_lengths(void) {
    static const size_t bad[] = {0, 8, 16, 23, 25, 31};
    uint8_t in[32] = {0}, out[32];
    hds_root root;
    size_t i;
    int ok = 1;
    if (hds_root_init(&root, hades_test_blob, hades_test_blob_len) != 0) {
        fail("T4: embedded blob");
        return;
    }
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        if (hds_kw_unwrap(&root, &domains[0], in, bad[i], out) != -1) {
            printf("T4: in_len=%u accepted\n", (unsigned)bad[i]);
            ok = 0;
        }
    }
    if (hds_kw_unwrap(NULL, &domains[0], RFC_CT, 24, out) != -1 ||
        hds_kw_unwrap(&root, NULL, RFC_CT, 24, out) != -1 ||
        hds_kw_unwrap(&root, &domains[0], NULL, 24, out) != -1 ||
        hds_kw_unwrap(&root, &domains[0], RFC_CT, 24, NULL) != -1) {
        printf("T4: NULL argument accepted\n");
        ok = 0;
    }
    if (ok) printf("ok: bad lengths and NULL arguments rejected\n"); else fail("T4: lengths");
}

/* ---- Negative controls -------------------------------------------------------------------- */

/* N1: flip bit 0 of every round-1 TyiTable entry of column j = 0. */
static void negative_flipped_tyi(const char *dir) {
    hds_root root;
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    unsigned x;
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 ||
        !check_rfc41(&root, &domains[0], "N1 unfaulted")) {
        fail("N1: unfaulted blob must pass");
        free(blob);
        return;
    }
    for (x = 0; x < 256; x++) blob[HDS_ROOT_HEADER_LEN + 4u * x] ^= 0x01;
    if (check_rfc41(&root, &domains[0], "N1 faulted")) {
        fail("N1: corrupted TyiTable was NOT detected");
    } else {
        printf("ok: N1 corrupted TyiTable is detected\n");
    }
    free(blob);
}

static void negative_wrong_key(const char *diff_dir) {
    entry *keys = NULL;
    hds_root root;
    uint8_t *blob;
    uint64_t stream = 0x4E33;
    int rc;
    if (load_manifest(diff_dir, "random", &keys) < 2 ||
        (blob = load_root(diff_dir, &keys[0], &root)) == NULL) {
        fail("N2/N3: cannot load random key #0");
        free(keys);
        return;
    }
    /* N2 */
    if (check_rfc41(&root, &domains[keys[0].dseed - 1], "N2 wrong-key root")) {
        fail("N2: RFC 3394 4.1 accepted by a root for another key");
    } else {
        printf("ok: N2 RFC 3394 4.1 under another key's root is rejected\n");
    }
    /* N3 */
    rc = round_trip(&root, &domains[keys[0].dseed - 1], keys[1].key, 32, &stream, 1, "N3 wrong wrap key");
    if (rc == 1) {
        fail("N3: wrap under key #1 accepted by key #0's root");
    } else if (rc < 0) {
        fail("N3: setup error");
    } else {
        printf("ok: N3 wrap under another key is detected\n");
    }
    free(blob);
    free(keys);
}

/* N6: decoding with another data seed's E; N7: unwrapping with another data seed's E. */
static void negative_wrong_domain(const char *dir) {
    hds_root root;
    uint8_t out[16];
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0 ||
        !check_rfc41(&root, &domains[0], "N6/N7 right domain")) {
        fail("N6/N7: d1 must pass");
        free(blob);
        return;
    }
    if (check_rfc41_dec(&root, &domains[0], &domains[1], "N6 wrong data seed")) {
        fail("N6: decoding with the wrong data seed was NOT detected");
    } else {
        printf("ok: N6 decoding with the wrong data seed is detected\n");
    }
    memset(out, 0x5a, sizeof out);
    if (hds_kw_unwrap(&root, &domains[1], RFC_CT, sizeof RFC_CT, out) != -1 ||
        !all_zero(out, sizeof out)) {
        fail("N7: unwrap under the wrong data seed's E was accepted or not zeroed");
    } else {
        printf("ok: N7 unwrap under the wrong data seed's E fails the integrity check\n");
    }
    free(blob);
}

int main(int argc, char **argv) {
    char diff_dir[4096], domain_dir[4096];
    int d;
    if (argc != 3) {
        fprintf(stderr, "usage: %s <blob-dir> <vectors-dir>\n", argv[0]);
        return 2;
    }
    snprintf(diff_dir, sizeof diff_dir, "%s/diff", argv[1]);
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(domain_dir, d, &domains[d]) != 0) {
            printf("FATAL: cannot load the example data-seed domains\n");
            return 1;
        }
    }
    printf("Hades AES-KW unwrap over the white-box root\n");
    test_rfc41(argv[1]);
    test_cavp(argv[1], argv[2]);
    test_round_trip(diff_dir);
    test_lengths();
    negative_flipped_tyi(argv[1]);
    negative_wrong_key(diff_dir);
    negative_wrong_domain(argv[1]);
    printf("%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
