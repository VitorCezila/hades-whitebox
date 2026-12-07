/*
 * differential_test.c — the docs/chow-math.md §11 differential for the C Chow root (hds_root):
 *
 *   whitebox(K, ct) == aes_ref_decrypt_block(K, ct)
 *
 *   1. RANDOM: 102 example keys (34 per example seed, one table generation each) × 100 fixed
 *      pseudo-random ciphertexts = 10,200 blocks against the reference AES (reference/).
 *   2. AESAVS: all 284 [DECRYPT] cases of ECB{GFSbox,KeySbox,VarKey,VarTxt}128.rsp, parsed HERE
 *      from the vendored NIST files (the expected values never pass through the JVM), one table
 *      generation per distinct key. Each must equal the published PLAINTEXT and the reference AES.
 *   (FIPS-197 C.1 is covered by root_test.c.)
 *
 * Blobs and the manifest come from `./gradlew :generator:exportTestBlobs` (diff/ subdirectory).
 * Every root is format v2 (docs/key-domain.md §4) with the E of the manifest's data seed
 * (../domain/d{n}.hdse); the harness applies Ê in and the TEST-ONLY Ê⁻¹ out (root_v2_decrypt).
 * Every key in it is a PUBLISHED AESAVS key or drawn from a public-seed test DRBG — never a real
 * key. No key byte is printed.
 *
 * Negative controls (each must make its check fail, proving the check can fail):
 *   N1 (§11 #1) a flipped bit in the round-1 TyiTable entry the first block reaches;
 *   N2 (§11 #2) a blob generated with K' in reverse order;
 *   N3 (§11 #3) a blob generated with one L paired with the wrong inverse;
 *   N4 a corrupted expected PLAINTEXT — a separate CTest over a corrupted copy of the vectors
 *      (runtime/CMakeLists.txt) that must report the divergence.
 *
 * Exact counts are enforced: a truncated export or vector file fails, never passes.
 *
 * Usage: differential_test <diff-blob-dir> <aesavs-dir>
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_root.h"
#include "maes_support.h"
#include "test_support.h"

#define MAX_ENTRIES 512
#define RANDOM_KEYS 102
#define RANDOM_KEYS_PER_SEED 34
#define BLOCKS_PER_KEY 100
#define AESAVS_KEYS 150
#define AESAVS_CASES 284

typedef struct {
    char kind[32];
    int seed;
    int dseed; /* example data seed 1..3: E is domains[dseed - 1] */
    uint8_t key[16]; /* public test key (manifest); never printed */
    char file[64];
} entry;

static entry entries[MAX_ENTRIES];
static int n_entries = 0;
static int failures = 0;
static hds_domain domains[MAES_DOMAINS];

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static int load_manifest(const char *dir) {
    char path[4096], line[256];
    FILE *f;
    unsigned lineno = 0;
    if (snprintf(path, sizeof path, "%s/manifest.txt", dir) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("cannot open %s\n", path);
        return -1;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char kind[32], keyhex[40], file[64];
        int seed, dseed;
        lineno++;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (n_entries == MAX_ENTRIES ||
            sscanf(line, "%31s %d %d %39s %63s", kind, &seed, &dseed, keyhex, file) != 5 ||
            parse_hex16(keyhex, entries[n_entries].key) != 0 || seed < 1 || seed > 3 || dseed < 1 ||
            dseed > MAES_DOMAINS) {
            printf("manifest line %u: malformed\n", lineno);
            fclose(f);
            return -1;
        }
        memcpy(entries[n_entries].kind, kind, sizeof kind);
        memcpy(entries[n_entries].file, file, sizeof file);
        entries[n_entries].seed = seed;
        entries[n_entries].dseed = dseed;
        n_entries++;
    }
    fclose(f);
    return 0;
}

static int count_kind(const char *kind, int seed) {
    int i, n = 0;
    for (i = 0; i < n_entries; i++) {
        if (strcmp(entries[i].kind, kind) == 0 && (seed == 0 || entries[i].seed == seed)) n++;
    }
    return n;
}

static const entry *find_kind(const char *kind, int nth) {
    int i;
    for (i = 0; i < n_entries; i++) {
        if (strcmp(entries[i].kind, kind) == 0 && nth-- == 0) return &entries[i];
    }
    return NULL;
}

/* Loads and binds a blob; requires stage C (the only shipped stage). Returns the buffer or NULL. */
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

static uint64_t stream_for(int key_index) {
    return 0x4844494646000000ull ^ (uint64_t)key_index; /* fixed: reproducible failures */
}

/*
 * BLOCKS_PER_KEY ciphertexts from `state` through the root and through aes_ref(key). Returns 1 if
 * all match, 0 on the first mismatch (printed when `verbose`), -1 if the reference cannot be set
 * up — so a setup error can never pass for a detected mismatch.
 */
static int differential(const hds_root *root, const hds_domain *dom, const uint8_t key[16],
                        uint64_t state, int verbose, const char *label) {
    aes_ref_ctx ref;
    int b, i;
    if (aes_ref_init(&ref, key, 16) != 0) return -1;
    for (b = 0; b < BLOCKS_PER_KEY; b++) {
        uint8_t ct[16], wb[16], exp[16];
        splitmix_block(&state, ct);
        root_v2_decrypt(root, dom, ct, wb);
        aes_ref_decrypt_block(&ref, ct, exp);
        for (i = 0; i < 16; i++) {
            if (wb[i] != exp[i]) {
                if (verbose) {
                    printf("%s: block %d, first diverging byte: index %d (expected %02x, actual "
                           "%02x)\n",
                           label, b, i, exp[i], wb[i]);
                }
                return 0;
            }
        }
    }
    return 1;
}

static int check_manifest(void) {
    int s, ok = 1;
    if (count_kind("random", 0) != RANDOM_KEYS) ok = 0;
    for (s = 1; s <= 3; s++) {
        if (count_kind("random", s) != RANDOM_KEYS_PER_SEED) ok = 0;
        if (count_kind("aesavs", s) == 0) ok = 0;
    }
    if (count_kind("aesavs", 0) != AESAVS_KEYS) ok = 0;
    if (count_kind("fault-reverse-kprime", 0) != 1 || count_kind("fault-mismatched-l", 0) != 1) ok = 0;
    if (!ok) {
        printf("manifest: expected %d random keys (%d per seed x 3), %d AESAVS keys over 3 seeds, "
               "2 fault blobs; got %d random, %d AESAVS\n",
               RANDOM_KEYS, RANDOM_KEYS_PER_SEED, AESAVS_KEYS, count_kind("random", 0),
               count_kind("aesavs", 0));
    }
    return ok;
}

static void test_random(const char *dir) {
    int k, blocks = 0;
    for (k = 0; k < RANDOM_KEYS; k++) {
        const entry *e = find_kind("random", k);
        hds_root root;
        uint8_t *blob = load_root(dir, e, &root);
        char label[96];
        snprintf(label, sizeof label, "random key #%d (seed %d, %s)", k, e->seed, e->file);
        if (blob == NULL) {
            fail(label);
            continue;
        }
        if (differential(&root, &domains[e->dseed - 1], e->key, stream_for(k), 1, label) != 1) {
            fail(label);
        } else {
            blocks += BLOCKS_PER_KEY;
        }
        free(blob);
    }
    if (blocks == RANDOM_KEYS * BLOCKS_PER_KEY) {
        printf("ok: random differential: %d keys over 3 seeds, %d/%d blocks match the reference "
               "AES\n",
               RANDOM_KEYS, blocks, RANDOM_KEYS * BLOCKS_PER_KEY);
    }
}

/* --- AESAVS --- */

static void rstrip(char *s) {
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static const entry *find_aesavs(const uint8_t key[16]) {
    int i;
    for (i = 0; i < n_entries; i++) {
        if (strcmp(entries[i].kind, "aesavs") == 0 && memcmp(entries[i].key, key, 16) == 0) {
            return &entries[i];
        }
    }
    return NULL;
}

/* Returns the number of [DECRYPT] cases run, or -1 on a malformed/unreadable file. */
static int run_rsp(const char *blob_dir, const char *vec_dir, const char *name, int *pass) {
    char path[4096], line[512];
    FILE *f;
    int decrypt = 0, n = 0;
    long count = -1;
    int have_key = 0, have_pt = 0, have_ct = 0;
    uint8_t key[16], pt[16], ct[16];
    if (snprintf(path, sizeof path, "%s/%s", vec_dir, name) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("cannot open %s\n", path);
        return -1;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char *eq, *value;
        rstrip(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        if (strcmp(line, "[ENCRYPT]") == 0 || strcmp(line, "[DECRYPT]") == 0) {
            decrypt = strcmp(line, "[DECRYPT]") == 0;
            have_key = have_pt = have_ct = 0;
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            fclose(f);
            printf("%s: unexpected content\n", name);
            return -1;
        }
        *eq = '\0';
        value = eq + 1;
        rstrip(line);
        while (*value == ' ') value++;
        if (strcmp(line, "COUNT") == 0) {
            count = strtol(value, NULL, 10);
            have_key = have_pt = have_ct = 0;
            continue;
        }
        if (strcmp(line, "KEY") == 0) have_key = parse_hex16(value, key) == 0;
        else if (strcmp(line, "PLAINTEXT") == 0) have_pt = parse_hex16(value, pt) == 0;
        else if (strcmp(line, "CIPHERTEXT") == 0) have_ct = parse_hex16(value, ct) == 0;
        if (decrypt && have_key && have_pt && have_ct) {
            const entry *e = find_aesavs(key);
            hds_root root;
            aes_ref_ctx ref;
            uint8_t wb[16], exp[16];
            uint8_t *blob;
            int i, ok = 1;
            n++;
            have_key = have_pt = have_ct = 0;
            if (e == NULL || (blob = load_root(blob_dir, e, &root)) == NULL) {
                printf("FAIL: %s DECRYPT COUNT=%ld: no blob for this key\n", name, count);
                continue;
            }
            root_v2_decrypt(&root, &domains[e->dseed - 1], ct, wb);
            free(blob);
            if (aes_ref_init(&ref, key, 16) != 0) {
                printf("FAIL: %s DECRYPT COUNT=%ld: reference setup\n", name, count);
                continue;
            }
            aes_ref_decrypt_block(&ref, ct, exp);
            for (i = 0; i < 16 && ok; i++) {
                if (wb[i] != pt[i]) {
                    printf("FAIL: %s DECRYPT COUNT=%ld: first diverging byte: index %d (expected "
                           "%02x, actual %02x)\n",
                           name, count, i, pt[i], wb[i]);
                    ok = 0;
                } else if (exp[i] != pt[i]) {
                    printf("FAIL: %s DECRYPT COUNT=%ld: reference AES disagrees with the vector at "
                           "byte %d\n",
                           name, count, i);
                    ok = 0;
                }
            }
            *pass += ok;
        }
    }
    fclose(f);
    return n;
}

static void test_aesavs(const char *blob_dir, const char *vec_dir) {
    static const struct {
        const char *file;
        int cases;
    } files[] = {
        {"ECBGFSbox128.rsp", 7},
        {"ECBKeySbox128.rsp", 21},
        {"ECBVarKey128.rsp", 128},
        {"ECBVarTxt128.rsp", 128},
    };
    int i, total = 0, pass = 0;
    for (i = 0; i < 4; i++) {
        int n = run_rsp(blob_dir, vec_dir, files[i].file, &pass);
        if (n != files[i].cases) {
            printf("%s: read %d [DECRYPT] cases, expected %d\n", files[i].file, n, files[i].cases);
            fail("AESAVS case count");
        }
        if (n > 0) total += n;
    }
    if (total != AESAVS_CASES || pass != AESAVS_CASES) {
        printf("AESAVS [DECRYPT]: %d/%d pass (expected %d)\n", pass, total, AESAVS_CASES);
        fail("AESAVS [DECRYPT]");
    } else {
        printf("ok: AESAVS [DECRYPT] via the C root: %d/%d match the published PLAINTEXT and the "
               "reference AES (%d table generations)\n",
               pass, total, AESAVS_KEYS);
    }
}

/* --- Negative controls --- */

/* N1: flip bit 0 of round-1 TyiTable entry (j = 0, x = ct[src(0)] = ct[0]) of random key #0. */
static void negative_flipped_tyi(const char *dir) {
    const entry *e = find_kind("random", 0);
    hds_root root;
    uint8_t first_ct[16];
    uint64_t state = stream_for(0);
    uint8_t *blob = load_root(dir, e, &root);
    if (blob == NULL) {
        fail("N1: cannot load blob");
        return;
    }
    splitmix_block(&state, first_ct);
    if (differential(&root, &domains[e->dseed - 1], e->key, stream_for(0), 1, "N1 unfaulted") != 1) {
        fail("N1: unfaulted blob must pass");
    } else {
        blob[HDS_ROOT_HEADER_LEN + 4u * (0u * 256u + first_ct[0])] ^= 0x01; /* root byte 0: clear */
        if (differential(&root, &domains[e->dseed - 1], e->key, stream_for(0), 0, "N1") != 0) {
            fail("N1: flipped TyiTable bit was NOT detected");
        } else {
            printf("ok: N1 flipped TyiTable bit is detected by the differential\n");
        }
    }
    free(blob);
}

/* N2/N3: a generator fault blob for random key #0 / seed 1 must fail the differential. */
static void negative_fault_blob(const char *dir, const char *kind, const char *label) {
    const entry *e = find_kind(kind, 0);
    const entry *good = find_kind("random", 0);
    hds_root root;
    uint8_t *blob;
    char msg[128];
    if (e == NULL || good == NULL || memcmp(e->key, good->key, 16) != 0 || e->seed != good->seed ||
        e->dseed != good->dseed) {
        snprintf(msg, sizeof msg, "%s: fault blob must use random key #0 / its seed", label);
        fail(msg);
        return;
    }
    blob = load_root(dir, e, &root);
    if (blob == NULL) {
        snprintf(msg, sizeof msg, "%s: cannot load %s", label, e->file);
        fail(msg);
        return;
    }
    if (differential(&root, &domains[e->dseed - 1], e->key, stream_for(0), 0, label) != 0) {
        snprintf(msg, sizeof msg, "%s: %s was NOT detected (or setup failed)", label, kind);
        fail(msg);
    } else {
        printf("ok: %s %s is detected by the differential\n", label, kind);
    }
    free(blob);
}

int main(int argc, char **argv) {
    char domain_dir[4096];
    int d;
    if (argc != 3) {
        printf("usage: %s <diff-blob-dir> <aesavs-dir>\n", argv[0]);
        return 2;
    }
    snprintf(domain_dir, sizeof domain_dir, "%s/../domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(domain_dir, d, &domains[d]) != 0) {
            printf("FATAL: cannot load the example data-seed domains\n");
            return 1;
        }
    }
    if (load_manifest(argv[1]) != 0 || !check_manifest()) {
        printf("FATAL: bad differential manifest\n");
        return 1;
    }
    test_random(argv[1]);
    test_aesavs(argv[1], argv[2]);
    negative_flipped_tyi(argv[1]); /* N1 also re-checks that key #0 passes unfaulted */
    negative_fault_blob(argv[1], "fault-reverse-kprime", "N2");
    negative_fault_blob(argv[1], "fault-mismatched-l", "N3");
    if (failures) {
        printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("all differential checks passed\n");
    return 0;
}
