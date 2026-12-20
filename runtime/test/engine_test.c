/*
 * engine_test.c — host tests for the key engine and Model A unwrap (docs/key-domain.md §6, §7,
 * §10 row 2.5). Links hades_runtime_testhooks (slot inspection) and the reference oracle.
 *
 * Usage: engine_test <blob-dir> [--no-usage-check]
 *   <blob-dir> output of `./gradlew :generator:exportTestBlobs` (c1_*, diff/, domain/)
 *
 * Oracles:
 *   T1 envelope round-trip: for each of the 102 random example root keys of diff/ and |k| = 16, 32,
 *      the reference KW (reference/src/kw_ref.c, checked against RFC 3394 and CAVP) wraps
 *      H ‖ k; HDS_Key_Unwrap must accept it, the slot must carry H's alg/usage, its ê decoded by
 *      the TEST-ONLY Ê⁻¹ must equal k, and the masked core over that ê must encrypt a block like
 *      the reference AES under k. Usage cycles through all 63 nonzero values;
 *   T2 INVALID_BLOB with no slot created and *out untouched: every single-byte bit flip of the
 *      envelope (bad A), each H field corrupted (well-formed KW, so only the H check can catch it),
 *      bad lengths, and an engine loaded with another data seed's E;
 *   T3 refs: ref 0, out-of-range index, wrong generation, released ref, double release,
 *      zeroization on release, 100,000 random refs, table full, generation exhaustion;
 *   T4 usage: for every usage U and every bit b, acquire grants iff b ∈ U;
 *   T5 argument and init errors (NULLs, stage-A root, v1 root, malformed E).
 * Negative control (key-domain §10 row 2.5):
 *   --no-usage-check disables the usage check (test hook); T4 must then report accepted denials.
 *
 * All keys are public test keys (public-seed test DRBG, splitmix64 working keys). Keys are never
 * printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_maes.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "test_support.h"

#define DIFF_RANDOM_KEYS 102
#define RANDOM_REFS 100000

static int failures = 0;
static hds_domain domains[MAES_DOMAINS];
static uint8_t domain_raw[MAES_DOMAINS][HDS_DOMAIN_FILE_LEN];

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static int all_zero(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

/* ---- Fixtures ----------------------------------------------------------------------------- */

typedef struct {
    uint8_t key[16]; /* public test root key; never printed */
    int dseed;       /* 1..3 */
    char file[64];
} entry;

/* Reads diff/manifest.txt (`<kind> <seed#> <data-seed#> <key> <file>`), keeping kind "random". */
static int load_manifest(const char *dir, entry **out) {
    char path[4096], line[256];
    FILE *f;
    int n = 0, cap = 0;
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
        int seed, dseed;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (sscanf(line, "%31s %d %d %39s %63s", k, &seed, &dseed, keyhex, file) != 5) goto bad;
        if (strcmp(k, "random") != 0) continue;
        if (n == cap) {
            entry *nv;
            cap = cap ? cap * 2 : 128;
            nv = (entry *)realloc(v, (size_t)cap * sizeof *v);
            if (nv == NULL) goto bad;
            v = nv;
        }
        if (dseed < 1 || dseed > MAES_DOMAINS || parse_hex16(keyhex, v[n].key) != 0) goto bad;
        memcpy(v[n].file, file, sizeof file);
        v[n].dseed = dseed;
        n++;
    }
    fclose(f);
    *out = v;
    return n;
bad:
    printf("%s: malformed\n", path);
    fclose(f);
    free(v);
    return -1;
}

static int load_domain_raw(const char *dir, int idx) {
    char path[4096];
    FILE *f;
    size_t n;
    if (snprintf(path, sizeof path, "%s/d%d.hdse", dir, idx + 1) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) return -1;
    n = fread(domain_raw[idx], 1, HDS_DOMAIN_FILE_LEN, f);
    fclose(f);
    return n == HDS_DOMAIN_FILE_LEN ? 0 : -1;
}

/* H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00 (key-domain §7). */
static void make_header(uint8_t h[8], size_t key_len, uint8_t usage) {
    memset(h, 0, 8);
    h[0] = 0x48;
    h[1] = 0x01;
    h[2] = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    h[3] = usage;
}

/* The backend side: c = KW_K(h ‖ k), c is 16 + key_len bytes. */
static void backend_wrap(const uint8_t root_key[16], const uint8_t h[8], const uint8_t *k,
                         size_t key_len, uint8_t *c) {
    aes_ref_ctx ctx;
    uint8_t p[40];
    memcpy(p, h, 8);
    memcpy(p + 8, k, key_len);
    aes_ref_init(&ctx, root_key, 16);
    if (kw_ref_wrap(&ctx, p, 8 + key_len, c) != 0) fail("reference kw_ref_wrap");
    memset(p, 0, sizeof p);
    memset(&ctx, 0, sizeof ctx);
}

static void random_key(uint64_t *stream, uint8_t *k, size_t n) {
    uint8_t blk[16];
    size_t i;
    for (i = 0; i < n; i += 16) {
        splitmix_block(stream, blk);
        memcpy(k + i, blk, n - i < 16 ? n - i : 16);
    }
}

/* Engine over diff/ entry `e`'s root with data seed `dseed` (normally e->dseed). */
static HDS_Engine *engine_for(const char *diff_dir, const entry *e, int dseed, uint8_t **blob) {
    HDS_Engine *eng = NULL;
    *blob = read_blob(diff_dir, e->file);
    if (*blob == NULL) return NULL;
    if (hds_engine_init_explicit(&eng, *blob, HDS_ROOT_BLOB_LEN, domain_raw[dseed - 1],
                        HDS_DOMAIN_FILE_LEN) != HDS_OK || eng == NULL) {
        printf("%s: hds_engine_init_explicit rejected a stage C root\n", e->file);
        free(*blob);
        *blob = NULL;
        return NULL;
    }
    return eng;
}

/* ---- T1: envelope round-trip -------------------------------------------------------------- */

/* 1 if the slot behind ref holds (alg, usage, Ê(k)) and ê drives the masked core like k. */
static int slot_matches(HDS_Engine *eng, HDS_KeyRef ref, const hds_domain *dom, const uint8_t *k,
                        size_t key_len, uint8_t usage, uint64_t *stream) {
    hds_slot s;
    uint8_t dec[32], pt[16], zero[16] = {0}, o0[16], o1[16], got[16], want[16];
    hds_maes_ctx mctx;
    aes_ref_ctx rctx;
    int ok = 1;
    if (hds_test_slot_peek(eng, ref, &s) != HDS_OK) return 0;
    if (s.key_len != key_len || s.usage != usage ||
        s.alg != (key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256)) {
        printf("slot metadata mismatch (alg %u, usage %02x, len %u)\n", s.alg, s.usage, s.key_len);
        ok = 0;
    }
    maes_test_decode(dom, s.e, key_len, dec);
    if (memcmp(dec, k, key_len) != 0) {
        printf("slot ê does not decode to the wrapped key\n");
        ok = 0;
    }
    if (memcmp(s.e, k, key_len) == 0) {
        printf("slot holds the clear key\n");
        ok = 0;
    }
    splitmix_block(stream, pt);
    aes_ref_init(&rctx, k, key_len);
    aes_ref_encrypt_block(&rctx, pt, want);
    if (hds_maes_init(&mctx, dom, s.e, key_len) != 0 ||
        hds_maes_encrypt(&mctx, pt, zero, o0, o1) != 0) {
        printf("masked core rejected the slot's ê\n");
        ok = 0;
    } else {
        hds_maes_unmask(o0, o1, got);
        if (memcmp(got, want, 16) != 0) {
            printf("masked core over slot ê diverges from the reference AES\n");
            ok = 0;
        }
    }
    hds_maes_wipe(&mctx);
    memset(&rctx, 0, sizeof rctx);
    memset(dec, 0, sizeof dec);
    memset(&s, 0, sizeof s);
    return ok;
}

static void test_round_trip(const char *diff_dir, const entry *keys, int nkeys) {
    uint64_t stream = 0x48414445532d3235ull; /* "HADES-25" */
    int i, l, done = 0, n = 0;
    for (i = 0; i < nkeys; i++) {
        uint8_t *blob;
        HDS_Engine *eng = engine_for(diff_dir, &keys[i], keys[i].dseed, &blob);
        if (eng == NULL) {
            fail("T1: engine init");
            continue;
        }
        for (l = 0; l < 2; l++) {
            size_t key_len = l == 0 ? 16 : 32;
            uint8_t usage = (uint8_t)(n % HDS_USAGE_ALL + 1), h[8], k[32], c[48];
            HDS_KeyRef ref = 0;
            n++;
            random_key(&stream, k, key_len);
            make_header(h, key_len, usage);
            backend_wrap(keys[i].key, h, k, key_len, c);
            if (HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) != HDS_OK) {
                printf("T1 key %d len %u: valid envelope rejected\n", i, (unsigned)key_len);
                fail("T1: envelope round-trip");
            } else if (!slot_matches(eng, ref, &domains[keys[i].dseed - 1], k, key_len, usage,
                                     &stream)) {
                printf("T1 key %d len %u: slot mismatch\n", i, (unsigned)key_len);
                fail("T1: envelope round-trip");
            } else if (HDS_Key_Release(eng, ref) != HDS_OK) {
                fail("T1: release");
            } else {
                done++;
            }
            memset(k, 0, sizeof k);
        }
        HDS_Engine_Free(eng);
        free(blob);
    }
    printf("T1 envelope round-trip vs reference KW: %d/%d envelopes (%d root keys x 2 sizes)\n",
           done, 2 * nkeys, nkeys);
    if (done != 2 * DIFF_RANDOM_KEYS) fail("T1: count");
}

/* ---- T2: INVALID_BLOB ----------------------------------------------------------------------- */

/* 1 if blob is rejected with INVALID_BLOB, no slot is created and *out is untouched. */
static int rejected(HDS_Engine *eng, const uint8_t *blob, size_t len) {
    HDS_KeyRef ref = 0xA5A5A5A5u;
    unsigned before = hds_test_slots_in_use(eng);
    HDS_Result r = HDS_Key_Unwrap(eng, blob, len, &ref);
    return r == HDS_ERR_INVALID_BLOB && ref == 0xA5A5A5A5u && hds_test_slots_in_use(eng) == before;
}

static void test_invalid(const char *diff_dir, const entry *keys) {
    static const struct {
        int pos;
        uint8_t val;
        const char *what;
    } H_BAD[] = {
        {0, 0x49, "magic"},   {0, 0x00, "magic 0"},  {1, 0x02, "version 2"},
        {1, 0x00, "version 0"}, {2, 0x00, "alg 0"},   {2, 0x03, "alg 3"},
        {2, 0xFF, "alg swapped"}, /* 0xFF = use the other size's alg */
        {3, 0x00, "usage 0"}, {3, 0x41, "usage bit 0x40"}, {3, 0x81, "usage bit 0x80"},
        {4, 0x01, "pad 4"},   {5, 0x01, "pad 5"},    {6, 0x80, "pad 6"},  {7, 0x01, "pad 7"},
    };
    static const size_t BAD_LENS[] = {0, 8, 16, 24, 31, 33, 40, 47, 56, 64};
    uint64_t stream = 0x494e56414c49442dull;
    uint8_t *blob, *blob2;
    HDS_Engine *eng = engine_for(diff_dir, &keys[0], keys[0].dseed, &blob), *wrong;
    int l, i, cases = 0, ok = 0, wrong_dseed;
    if (eng == NULL) {
        fail("T2: engine init");
        return;
    }
    for (l = 0; l < 2; l++) {
        size_t key_len = l == 0 ? 16 : 32, len = 16 + key_len, b;
        uint8_t h[8], k[32], c[48], bad[48];
        HDS_KeyRef ref;
        random_key(&stream, k, key_len);
        make_header(h, key_len, HDS_USAGE_DECRYPT);
        backend_wrap(keys[0].key, h, k, key_len, c);
        /* The unmodified envelope is accepted: the rejections below are due to the corruption. */
        if (HDS_Key_Unwrap(eng, c, len, &ref) != HDS_OK || HDS_Key_Release(eng, ref) != HDS_OK) {
            fail("T2: base envelope rejected");
        }
        for (b = 0; b < len; b++) { /* bad A: every byte, one bit each */
            memcpy(bad, c, len);
            bad[b] ^= (uint8_t)(1u << (b % 8));
            cases++;
            if (rejected(eng, bad, len)) ok++;
            else printf("T2 len %u: bit flip in byte %u accepted\n", (unsigned)len, (unsigned)b);
        }
        for (i = 0; i < (int)(sizeof H_BAD / sizeof H_BAD[0]); i++) { /* bad H, valid KW */
            uint8_t hb[8];
            memcpy(hb, h, 8);
            hb[H_BAD[i].pos] = H_BAD[i].val == 0xFF
                                   ? (uint8_t)(key_len == 16 ? HDS_ALG_AES256 : HDS_ALG_AES128)
                                   : H_BAD[i].val;
            backend_wrap(keys[0].key, hb, k, key_len, bad);
            cases++;
            if (rejected(eng, bad, len)) ok++;
            else printf("T2 len %u: bad H (%s) accepted\n", (unsigned)len, H_BAD[i].what);
        }
        if (l == 1) { /* wrong data seed: same root, another seed's E */
            wrong_dseed = keys[0].dseed % MAES_DOMAINS + 1;
            if ((wrong = engine_for(diff_dir, &keys[0], wrong_dseed, &blob2)) == NULL) {
                fail("T2: wrong-seed engine init");
            } else {
                uint8_t c16[32], h16[8];
                make_header(h16, 16, HDS_USAGE_DECRYPT);
                backend_wrap(keys[0].key, h16, k, 16, c16);
                cases += 2;
                if (rejected(wrong, c, len)) ok++;
                else printf("T2: envelope accepted under another data seed's E (256)\n");
                if (rejected(wrong, c16, 32)) ok++;
                else printf("T2: envelope accepted under another data seed's E (128)\n");
                HDS_Engine_Free(wrong);
                free(blob2);
            }
        }
        memset(k, 0, sizeof k);
    }
    {
        uint8_t junk[64];
        random_key(&stream, junk, sizeof junk);
        for (i = 0; i < (int)(sizeof BAD_LENS / sizeof BAD_LENS[0]); i++) {
            cases++;
            if (rejected(eng, junk, BAD_LENS[i])) ok++;
            else printf("T2: length %u accepted\n", (unsigned)BAD_LENS[i]);
        }
    }
    printf("T2 invalid envelopes rejected with no slot: %d/%d\n", ok, cases);
    if (ok != cases || hds_test_slots_in_use(eng) != 0) fail("T2: invalid envelopes");
    HDS_Engine_Free(eng);
    free(blob);
}

/* ---- T3: refs ------------------------------------------------------------------------------- */

static void test_refs(const char *diff_dir, const entry *keys) {
    uint64_t stream = 0x524546532d2d2d2dull;
    uint8_t *blob, h[8], k[16], c[32];
    HDS_Engine *eng = engine_for(diff_dir, &keys[0], keys[0].dseed, &blob);
    HDS_KeyRef ref, live[HDS_MAX_KEYS], extra;
    const hds_slot *sp;
    hds_slot raw;
    int i, bit, ok = 1, forged = 0, exact = 0;
    if (eng == NULL) {
        fail("T3: engine init");
        return;
    }
    random_key(&stream, k, 16);
    make_header(h, 16, HDS_USAGE_ALL);
    backend_wrap(keys[0].key, h, k, 16, c);
    memset(k, 0, sizeof k);

    if (HDS_Key_Unwrap(eng, c, 32, &ref) != HDS_OK) {
        fail("T3: unwrap");
        HDS_Engine_Free(eng);
        free(blob);
        return;
    }
    if (HDS_Key_Release(eng, 0) != HDS_ERR_BAD_HANDLE ||
        hds_engine_acquire(eng, 0, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE) {
        printf("T3: ref 0 accepted\n");
        ok = 0;
    }
    for (i = HDS_MAX_KEYS; i < 256; i++) {
        HDS_KeyRef r = (ref & ~0xFFu) | (uint32_t)i;
        if (hds_engine_acquire(eng, r, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE) {
            printf("T3: out-of-range index %d accepted\n", i);
            ok = 0;
        }
    }
    for (bit = 8; bit < 32; bit++) { /* every single-bit change of the generation */
        if (hds_engine_acquire(eng, ref ^ (1u << bit), HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE) {
            printf("T3: wrong generation (bit %d) accepted\n", bit);
            ok = 0;
        }
    }
    if (HDS_Key_Release(eng, ref) != HDS_OK || HDS_Key_Release(eng, ref) != HDS_ERR_BAD_HANDLE ||
        hds_engine_acquire(eng, ref, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE) {
        printf("T3: released ref still accepted, or double release accepted\n");
        ok = 0;
    }
    if (hds_test_slot_raw(eng, ref & 0xFFu, &raw) != 0 || raw.in_use || raw.alg || raw.usage ||
        raw.key_len || !all_zero(raw.e, sizeof raw.e) || raw.generation != (ref >> 8) + 1) {
        printf("T3: slot not zeroized on release (or generation not bumped)\n");
        ok = 0;
    }
    /* A ref carrying the free slot's CURRENT generation: only the in_use check can reject it. */
    {
        HDS_KeyRef free_ref = (((ref >> 8) + 1) << 8) | (ref & 0xFFu);
        if (hds_engine_acquire(eng, free_ref, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE ||
            HDS_Key_Release(eng, free_ref) != HDS_ERR_BAD_HANDLE) {
            printf("T3: ref to a free slot with its current generation accepted\n");
            ok = 0;
        }
    }

    /* Fill the table; the 65th unwrap fails with no state change. */
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        if (HDS_Key_Unwrap(eng, c, 32, &live[i]) != HDS_OK) {
            printf("T3: unwrap %d of %d failed\n", i + 1, HDS_MAX_KEYS);
            ok = 0;
        }
    }
    extra = 0xA5A5A5A5u;
    if (HDS_Key_Unwrap(eng, c, 32, &extra) != HDS_ERR_TABLE_FULL || extra != 0xA5A5A5A5u ||
        hds_test_slots_in_use(eng) != HDS_MAX_KEYS) {
        printf("T3: full table not reported\n");
        ok = 0;
    }

    /* Random refs against a full table: only an exact live ref may be accepted. */
    for (i = 0; i < RANDOM_REFS; i++) {
        HDS_KeyRef r = (HDS_KeyRef)splitmix64(&stream);
        int j, is_live = 0;
        for (j = 0; j < HDS_MAX_KEYS; j++) is_live |= r == live[j];
        if (hds_engine_acquire(eng, r, HDS_USAGE_DECRYPT, &sp) == HDS_OK) {
            if (is_live) exact++;
            else forged++;
        }
    }
    printf("T3 random refs: %d forged accepted, %d exact live hits of %d\n", forged, exact,
           RANDOM_REFS);
    if (forged != 0) ok = 0;

    /* Generation exhaustion: a slot at the last generation is retired after release. */
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        if (HDS_Key_Release(eng, live[i]) != HDS_OK) ok = 0;
    }
    if (hds_test_set_generation(eng, 0, HDS_REF_GEN_MAX) != 0 ||
        HDS_Key_Unwrap(eng, c, 32, &ref) != HDS_OK || (ref & 0xFFu) != 0 ||
        (ref >> 8) != HDS_REF_GEN_MAX || HDS_Key_Release(eng, ref) != HDS_OK ||
        hds_engine_acquire(eng, ref, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE ||
        hds_engine_acquire(eng, ref & 0xFFu, HDS_USAGE_DECRYPT, &sp) != HDS_ERR_BAD_HANDLE ||
        HDS_Key_Unwrap(eng, c, 32, &extra) != HDS_OK || (extra & 0xFFu) == 0 ||
        hds_test_slot_raw(eng, 0, &raw) != 0 || raw.generation != 0 || raw.in_use) {
        printf("T3: generation exhaustion did not retire the slot\n");
        ok = 0;
    }
    printf("T3 refs (ref 0, index >= %d, generation bits, release, full table, retire): %s\n",
           HDS_MAX_KEYS, ok ? "pass" : "FAIL");
    if (!ok) fail("T3: refs");
    HDS_Engine_Free(eng);
    free(blob);
}

/* ---- T4: usage ------------------------------------------------------------------------------ */

static void test_usage(const char *diff_dir, const entry *keys) {
    uint64_t stream = 0x55534147452d2d2dull;
    uint8_t *blob, h[8], k[32], c[48];
    HDS_Engine *eng = engine_for(diff_dir, &keys[1], keys[1].dseed, &blob);
    const hds_slot *sp;
    unsigned u, b;
    int denials = 0, grants = 0, denials_accepted = 0, grants_refused = 0, args = 1;
    if (eng == NULL) {
        fail("T4: engine init");
        return;
    }
    for (u = 1; u <= HDS_USAGE_ALL; u++) {
        size_t key_len = (u & 1) ? 16 : 32;
        HDS_KeyRef ref;
        random_key(&stream, k, key_len);
        make_header(h, key_len, (uint8_t)u);
        backend_wrap(keys[1].key, h, k, key_len, c);
        if (HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) != HDS_OK) {
            fail("T4: unwrap");
            continue;
        }
        for (b = 0; b < 6; b++) {
            HDS_Result r = hds_engine_acquire(eng, ref, 1u << b, &sp);
            if (u & (1u << b)) {
                grants++;
                if (r != HDS_OK) grants_refused++;
            } else {
                denials++;
                if (r != HDS_ERR_USAGE) denials_accepted++;
                /* Multi-bit request only partly held by the key (U plus one missing bit). */
                denials++;
                if (hds_engine_acquire(eng, ref, u | (1u << b), &sp) != HDS_ERR_USAGE) {
                    denials_accepted++;
                }
            }
        }
        if (hds_engine_acquire(eng, ref, u, &sp) != HDS_OK) grants_refused++;
        grants++;
        if (hds_engine_acquire(eng, ref, 0, &sp) != HDS_ERR_ARG ||
            hds_engine_acquire(eng, ref, 0x40, &sp) != HDS_ERR_ARG ||
            hds_engine_acquire(eng, ref, HDS_USAGE_DECRYPT, NULL) != HDS_ERR_ARG) {
            args = 0;
        }
        HDS_Key_Release(eng, ref);
    }
    memset(k, 0, sizeof k);
    printf("usage check: %d denials accepted, %d grants refused (%d denials, %d grants)\n",
           denials_accepted, grants_refused, denials, grants);
    if (denials_accepted != 0 || grants_refused != 0 || denials != 372 || grants != 255) {
        fail("T4: usage");
    }
    if (!args) fail("T4: required usage 0 / unknown bit / NULL slot not rejected as ARG");
    HDS_Engine_Free(eng);
    free(blob);
}

/* ---- T5: arguments and init ------------------------------------------------------------------ */

static void test_args(const char *dir, const char *diff_dir, const entry *keys) {
    uint8_t *root = read_blob(diff_dir, keys[0].file), *stage_a = read_blob(dir, "c1_stageA_seed1.hdsr"),
            *v1 = read_sized_blob(dir, "c1_v1_stageC_seed1.hdsr", HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V12_LEN);
    uint8_t dom_bad[HDS_DOMAIN_FILE_LEN], c[32] = {0};
    const uint8_t *dom = domain_raw[keys[0].dseed - 1];
    HDS_Engine *eng = (HDS_Engine *)&eng; /* non-NULL sentinel: Init must clear it */
    HDS_KeyRef ref = 0;
    int ok = 1;
    if (root == NULL || stage_a == NULL || v1 == NULL) {
        fail("T5: fixtures");
        free(root);
        free(stage_a);
        free(v1);
        return;
    }
    memcpy(dom_bad, dom, sizeof dom_bad);
    dom_bad[HDS_DOMAIN_HEADER_LEN] ^= 0x01; /* A_0 row 0: A·A⁻¹ ≠ I */

    if (hds_engine_init_explicit(NULL, root, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN) != HDS_ERR_ARG) ok = 0;
    if (hds_engine_init_explicit(&eng, NULL, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN) != HDS_ERR_ARG || eng) ok = 0;
    if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, NULL, 0) != HDS_ERR_ARG || eng) ok = 0;
    if (hds_engine_init_explicit(&eng, stage_a, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN) != HDS_ERR_INTERNAL || eng) {
        printf("T5: stage A root accepted by the engine\n");
        ok = 0;
    }
    if (hds_engine_init_explicit(&eng, v1, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN) != HDS_ERR_INTERNAL || eng) {
        printf("T5: v1 root accepted by the engine\n");
        ok = 0;
    }
    if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN - 1, dom, HDS_DOMAIN_FILE_LEN) != HDS_ERR_INTERNAL ||
        hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN - 1) != HDS_ERR_INTERNAL ||
        hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, dom_bad, HDS_DOMAIN_FILE_LEN) != HDS_ERR_INTERNAL || eng) {
        printf("T5: truncated root/E or malformed E accepted\n");
        ok = 0;
    }
    { /* HDSE v1 (retired with step 2.8): rejected as-is, and with only its version byte bumped. */
        uint8_t hv1[HDS_DOMAIN_FILE_LEN];
        char path[1024];
        size_t n = 0;
        FILE *f;
        snprintf(path, sizeof path, "%s/domain/d1_v1.hdse", dir);
        f = fopen(path, "rb");
        if (f != NULL) {
            n = fread(hv1, 1, sizeof hv1, f);
            fclose(f);
        }
        if (n != 152u) {
            printf("T5: cannot read %s as a 152-byte HDSE v1\n", path);
            ok = 0;
        } else if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, hv1, n) != HDS_ERR_INTERNAL || eng) {
            printf("T5: HDSE v1 accepted by the engine\n");
            ok = 0;
        }
        memcpy(hv1, dom, sizeof hv1);
        hv1[4] = 1u; /* a v2 body labelled v1 */
        if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, hv1, sizeof hv1) != HDS_ERR_INTERNAL || eng) {
            printf("T5: HDSE with version 1 accepted by the engine\n");
            ok = 0;
        }
    }
    if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, dom, HDS_DOMAIN_FILE_LEN) != HDS_OK || !eng) {
        printf("T5: valid init failed\n");
        ok = 0;
    } else {
        if (HDS_Key_Unwrap(NULL, c, 32, &ref) != HDS_ERR_ARG ||
            HDS_Key_Unwrap(eng, NULL, 32, &ref) != HDS_ERR_ARG ||
            HDS_Key_Unwrap(eng, c, 32, NULL) != HDS_ERR_ARG || ref != 0 ||
            HDS_Key_Release(NULL, 1) != HDS_ERR_BAD_HANDLE ||
            hds_engine_acquire(NULL, 1, HDS_USAGE_DECRYPT, NULL) != HDS_ERR_ARG) {
            printf("T5: NULL argument accepted\n");
            ok = 0;
        }
        HDS_Engine_Free(eng);
    }
    HDS_Engine_Free(NULL);
    printf("T5 argument and init errors: %s\n", ok ? "pass" : "FAIL");
    if (!ok) fail("T5: args");
    free(root);
    free(stage_a);
    free(v1);
}

int main(int argc, char **argv) {
    char diff_dir[4096], domain_dir[4096];
    entry *keys = NULL;
    int nkeys, d;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <blob-dir> [--no-usage-check]\n", argv[0]);
        return 2;
    }
    if (argc > 2 && strcmp(argv[2], "--no-usage-check") == 0) {
        printf("NEGATIVE CONTROL: usage check disabled\n");
        hds_test_disable_usage_check(1);
    }
    snprintf(diff_dir, sizeof diff_dir, "%s/diff", argv[1]);
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(domain_dir, d, &domains[d]) != 0 || load_domain_raw(domain_dir, d) != 0) {
            printf("FATAL: cannot load the example data-seed domains\n");
            return 1;
        }
    }
    nkeys = load_manifest(diff_dir, &keys);
    if (nkeys != DIFF_RANDOM_KEYS) {
        printf("FATAL: diff/manifest.txt: expected %d random keys, got %d\n", DIFF_RANDOM_KEYS, nkeys);
        free(keys);
        return 1;
    }
    test_round_trip(diff_dir, keys, nkeys);
    test_invalid(diff_dir, keys);
    test_refs(diff_dir, keys);
    test_usage(diff_dir, keys);
    test_args(argv[1], diff_dir, keys);
    free(keys);
    if (failures != 0) {
        printf("FAILED: %d check(s)\n", failures);
        return 1;
    }
    printf("PASSED\n");
    return 0;
}
