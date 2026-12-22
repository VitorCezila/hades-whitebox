/*
 * keywrap_test.c — host tests for HDS_Key_Wrap / HDS_Key_UnwrapWith (docs/key-domain.md §9.1,
 * §10 row 2.7). Links hades_runtime_testhooks (slot peek, RNG override, probe, integrity switch)
 * and the reference oracle (AES, KW, GCM — each checked against NIST vectors in reference/).
 *
 * Usage: keywrap_test <blob-dir> [--skip-integrity-check | --leak-scan [--zero-mask]]
 *
 * Every key (KEKs included) enters the engine the way the product does: the reference KW wraps
 * H ‖ k under the root key (FIPS-197 C.1 published key, c1_stageC_seed1.hdsr, example data seed 1)
 * and HDS_Key_Unwrap loads it as ê. The test never hands the engine a clear key.
 *
 * Oracles:
 *   T1 Wrap differential: 102 public test keys x (KEK, key) in {128/128, 256/128, 256/256}: the
 *      output must equal the reference kw_ref_wrap(kek, H ‖ k), H carrying the key's alg/usage;
 *   T2 UnwrapWith: reference-wrapped H ‖ k, 102 keys x all four (KEK, key) sizes incl. 128/256,
 *      usage cycling over all 63 values: slot alg/usage/len from H, ê decoded by the TEST-ONLY
 *      Ê⁻¹ equals k;
 *   T3 round-trip: Wrap → UnwrapWith in the same engine gives the same ê; GCM encrypt under the
 *      original, decrypt under the re-imported key;
 *   T4 INVALID_BLOB with no slot and *out untouched: wrong KEK, every single-bit flip of a blob
 *      (both sizes), each H field corrupted under a valid KW, bad lengths;
 *   T5 usage and arguments: key lacks EXPORT, KEK lacks WRAP (UNWRAP-only can't wrap), KEK lacks
 *      UNWRAP (WRAP-only can't unwrap), 128-bit KEK over a 256-bit key, key == kek, capacity,
 *      NULLs, stale refs, table full; outputs untouched on every error.
 *   --leak-scan (T6): the masked core's ctx at every probe point during Wrap and UnwrapWith is
 *      searched for every 4-byte window of the wrapped key k; 0 hits expected (fixed RNG stream so
 *      the run is reproducible). Buffers only: no registers or stack; not a DCA result.
 * Negative controls (key-domain §10 row 2.7 and ctest):
 *   --skip-integrity-check: UnwrapWith skips its A and H checks; the wrong-KEK test must report
 *      accepted unwraps;
 *   --leak-scan --zero-mask: a zero RNG must trip the leak scan.
 *
 * All keys are public (FIPS-197 C.1, a fixed splitmix64 stream). Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "gcm_ref.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "test_support.h"

#define DIFF_KEYS 102
#define ROUND_TRIPS 50

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */

static int failures = 0;
static HDS_Engine *eng = NULL;
static hds_domain dom; /* E of example data seed 1, for the test-only decode */

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static void stream_bytes(uint64_t *st, uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(st);
}

static void header(uint8_t h[8], size_t key_len, uint8_t usage) {
    memset(h, 0, 8);
    h[0] = 0x48;
    h[1] = 0x01;
    h[2] = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    h[3] = usage;
}

/* Reference KW of hdr ‖ k under kek (16 or 32 B) into c (16 + key_len bytes). */
static void ref_wrap(const uint8_t *kek, size_t kek_len, const uint8_t h[8], const uint8_t *k,
                     size_t key_len, uint8_t *c) {
    aes_ref_ctx ctx;
    uint8_t p[40];
    memcpy(p, h, 8);
    memcpy(p + 8, k, key_len);
    aes_ref_init(&ctx, kek, kek_len);
    if (kw_ref_wrap(&ctx, p, 8 + key_len, c) != 0) fail("reference wrap");
    memset(p, 0, sizeof p);
    memset(&ctx, 0, sizeof ctx);
}

/* Model A load (backend envelope under the root). Returns the ref or 0. */
static HDS_KeyRef load_key(const uint8_t *k, size_t key_len, uint8_t usage) {
    uint8_t h[8], c[48];
    HDS_KeyRef ref = 0;
    header(h, key_len, usage);
    ref_wrap(ROOT_KEY, 16, h, k, key_len, c);
    if (HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) != HDS_OK) ref = 0;
    return ref;
}

static void release(HDS_KeyRef ref) {
    if (HDS_Key_Release(eng, ref) != HDS_OK) fail("release");
}

/* 1 if the slot behind ref holds k (decoded by the TEST-ONLY Ê⁻¹) with the given alg/usage. */
static int slot_holds(HDS_KeyRef ref, const uint8_t *k, size_t key_len, uint8_t usage) {
    hds_slot s;
    uint8_t dk[32];
    int ok;
    if (hds_test_slot_peek(eng, ref, &s) != HDS_OK) return 0;
    maes_test_decode(&dom, s.e, key_len, dk);
    ok = s.key_len == key_len && s.usage == usage &&
         s.alg == (key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256) && memcmp(dk, k, key_len) == 0;
    memset(dk, 0, sizeof dk);
    memset(&s, 0, sizeof s);
    return ok;
}

/* ---- T1: Wrap vs the reference ------------------------------------------------------------ */

static void test_wrap_differential(void) {
    static const size_t combos[3][2] = {{16, 16}, {32, 16}, {32, 32}}; /* {kek, key} */
    uint64_t st = 0x6b772d7772617031ull;
    unsigned cases = 0, ok = 0;
    size_t i, c;
    for (i = 0; i < DIFF_KEYS; i++) {
        for (c = 0; c < 3; c++) {
            size_t kek_len = combos[c][0], key_len = combos[c][1], out_len = 48;
            uint8_t kek[32], k[32], h[8], exp[48], out[48];
            uint8_t usage = (uint8_t)(HDS_USAGE_EXPORT | (splitmix64(&st) & HDS_USAGE_ALL));
            HDS_KeyRef rk, rkek;
            stream_bytes(&st, kek, kek_len);
            stream_bytes(&st, k, key_len);
            rk = load_key(k, key_len, usage);
            rkek = load_key(kek, kek_len, HDS_USAGE_WRAP);
            header(h, key_len, usage);
            ref_wrap(kek, kek_len, h, k, key_len, exp);
            cases++;
            if (rk != 0 && rkek != 0 && HDS_Key_Wrap(eng, rk, rkek, out, &out_len) == HDS_OK &&
                out_len == 16 + key_len && memcmp(out, exp, out_len) == 0) {
                ok++;
            } else {
                printf("T1: key %u, KEK %u-bit / key %u-bit diverges\n", (unsigned)i,
                       (unsigned)(8 * kek_len), (unsigned)(8 * key_len));
            }
            if (rk != 0) release(rk);
            if (rkek != 0) release(rkek);
        }
    }
    printf("  T1 Wrap vs reference KW: %u/%u\n", ok, cases);
    if (ok != cases) fail("T1: Wrap differential");
}

/* ---- T2: UnwrapWith of reference blobs ---------------------------------------------------- */

static void test_unwrapwith(void) {
    static const size_t combos[4][2] = {{16, 16}, {16, 32}, {32, 16}, {32, 32}};
    uint64_t st = 0x6b772d756e777031ull;
    unsigned cases = 0, ok = 0, usage_i = 0;
    size_t i, c;
    for (i = 0; i < DIFF_KEYS; i++) {
        for (c = 0; c < 4; c++) {
            size_t kek_len = combos[c][0], key_len = combos[c][1];
            uint8_t kek[32], k[32], h[8], blob[48];
            uint8_t usage = (uint8_t)(usage_i++ % HDS_USAGE_ALL + 1); /* 1..63 */
            HDS_KeyRef rkek, out = 0;
            stream_bytes(&st, kek, kek_len);
            stream_bytes(&st, k, key_len);
            rkek = load_key(kek, kek_len, HDS_USAGE_UNWRAP);
            header(h, key_len, usage);
            ref_wrap(kek, kek_len, h, k, key_len, blob);
            cases++;
            if (rkek != 0 && HDS_Key_UnwrapWith(eng, rkek, blob, 16 + key_len, &out) == HDS_OK &&
                slot_holds(out, k, key_len, usage)) {
                ok++;
            } else {
                printf("T2: key %u, KEK %u-bit / key %u-bit diverges\n", (unsigned)i,
                       (unsigned)(8 * kek_len), (unsigned)(8 * key_len));
            }
            if (out != 0) release(out);
            if (rkek != 0) release(rkek);
        }
    }
    printf("  T2 UnwrapWith of reference blobs: %u/%u\n", ok, cases);
    if (ok != cases) fail("T2: UnwrapWith");
}

/* ---- T3: round-trip ----------------------------------------------------------------------- */

static void test_round_trip(void) {
    uint64_t st = 0x6b772d7274726970ull;
    unsigned ok = 0, i;
    for (i = 0; i < ROUND_TRIPS; i++) {
        size_t key_len = (i & 1) ? 32 : 16, kek_len = (i & 2) || key_len == 32 ? 32 : 16;
        size_t out_len = 48, ct_len, pt_len;
        uint8_t kek[32], k[32], blob[48], pt[40], ct[56], back[40];
        uint8_t usage = HDS_USAGE_EXPORT | HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT;
        HDS_KeyRef rk, rkek, rnew = 0;
        HDS_CipherParams p;
        hds_slot a, b;
        int good = 0;
        stream_bytes(&st, kek, kek_len);
        stream_bytes(&st, k, key_len);
        stream_bytes(&st, pt, sizeof pt);
        rk = load_key(k, key_len, usage);
        rkek = load_key(kek, kek_len, HDS_USAGE_WRAP | HDS_USAGE_UNWRAP);
        memset(&p, 0, sizeof p);
        p.mode = HDS_MODE_AES_GCM;
        ct_len = sizeof ct;
        pt_len = sizeof back;
        if (rk != 0 && rkek != 0 && HDS_Key_Wrap(eng, rk, rkek, blob, &out_len) == HDS_OK &&
            HDS_Key_UnwrapWith(eng, rkek, blob, out_len, &rnew) == HDS_OK &&
            hds_test_slot_peek(eng, rk, &a) == HDS_OK && hds_test_slot_peek(eng, rnew, &b) == HDS_OK &&
            a.key_len == b.key_len && a.usage == b.usage && memcmp(a.e, b.e, a.key_len) == 0 &&
            HDS_Cipher_Encrypt(eng, rk, &p, pt, sizeof pt, ct, &ct_len) == HDS_OK &&
            HDS_Cipher_Decrypt(eng, rnew, &p, ct, ct_len, back, &pt_len) == HDS_OK &&
            pt_len == sizeof pt && memcmp(back, pt, sizeof pt) == 0) {
            good = 1;
        }
        if (good) ok++;
        else printf("T3: round-trip %u failed\n", i);
        if (rnew != 0) release(rnew);
        if (rk != 0) release(rk);
        if (rkek != 0) release(rkek);
        memset(&a, 0, sizeof a);
        memset(&b, 0, sizeof b);
    }
    printf("  T3 Wrap -> UnwrapWith round-trip + GCM: %u/%u\n", ok, ROUND_TRIPS);
    if (ok != ROUND_TRIPS) fail("T3: round-trip");
}

/* ---- T4: rejection ------------------------------------------------------------------------ */

/* 1 if UnwrapWith rejects with INVALID_BLOB, creates no slot and leaves *out untouched. */
static int rejected(HDS_KeyRef kek, const uint8_t *blob, size_t len) {
    unsigned before = hds_test_slots_in_use(eng);
    HDS_KeyRef out = 0xDEADBEEFu;
    HDS_Result r = HDS_Key_UnwrapWith(eng, kek, blob, len, &out);
    if (r == HDS_OK) {
        HDS_Key_Release(eng, out);
        return 0;
    }
    return r == HDS_ERR_INVALID_BLOB && out == 0xDEADBEEFu && hds_test_slots_in_use(eng) == before;
}

/* Wrong KEK: the blob is wrapped under kek A, unwrapped with KEK B. Returns the accepted count. */
static unsigned wrong_kek(unsigned *total) {
    uint64_t st = 0x6b772d77726f6e67ull;
    unsigned accepted = 0, i;
    for (i = 0; i < DIFF_KEYS; i++) {
        size_t key_len = (i & 1) ? 32 : 16, kek_len = (i & 2) ? 32 : 16;
        uint8_t ka[32], kb[32], k[32], h[8], blob[48];
        HDS_KeyRef rb;
        stream_bytes(&st, ka, kek_len);
        stream_bytes(&st, kb, kek_len);
        stream_bytes(&st, k, key_len);
        header(h, key_len, HDS_USAGE_DECRYPT);
        ref_wrap(ka, kek_len, h, k, key_len, blob);
        rb = load_key(kb, kek_len, HDS_USAGE_UNWRAP);
        (*total)++;
        if (rb == 0) {
            fail("T4: load wrong KEK");
            continue;
        }
        if (!rejected(rb, blob, 16 + key_len)) accepted++;
        release(rb);
    }
    return accepted;
}

static void test_rejection(void) {
    static const size_t bad_len[] = {0, 8, 24, 31, 33, 40, 56, 64};
    uint64_t st = 0x6b772d72656a6374ull;
    uint8_t kek[32], k[32], h[8], blob[48], bad[48];
    unsigned flips = 0, flip_ok = 0, hcases = 0, hok = 0, lok = 0, total = 0, accepted;
    size_t key_len, i, b;
    HDS_KeyRef rkek;

    accepted = wrong_kek(&total);
    printf("  T4 wrong-KEK unwraps accepted: %u of %u\n", accepted, total);
    if (accepted != 0) fail("T4: wrong KEK accepted");

    stream_bytes(&st, kek, 32);
    rkek = load_key(kek, 32, HDS_USAGE_UNWRAP);
    if (rkek == 0) {
        fail("T4: load KEK");
        return;
    }
    for (key_len = 16; key_len <= 32; key_len += 16) {
        stream_bytes(&st, k, key_len);
        header(h, key_len, HDS_USAGE_DECRYPT);
        ref_wrap(kek, 32, h, k, key_len, blob);
        /* Every single-bit flip. */
        for (b = 0; b < 8 * (16 + key_len); b++) {
            memcpy(bad, blob, 16 + key_len);
            bad[b / 8] ^= (uint8_t)(1u << (b % 8));
            flips++;
            if (rejected(rkek, bad, 16 + key_len)) flip_ok++;
        }
        /* Each H field corrupted under a valid KW: only the H check can catch these. */
        for (i = 0; i < 7; i++) {
            uint8_t hb[8];
            header(hb, key_len, HDS_USAGE_DECRYPT);
            switch (i) {
            case 0: hb[0] = 0x49; break;                                    /* magic */
            case 1: hb[1] = 0x02; break;                                    /* version */
            case 2: hb[2] = key_len == 16 ? HDS_ALG_AES256 : HDS_ALG_AES128; break; /* alg vs len */
            case 3: hb[3] = 0x40; break;                                    /* unknown usage bit */
            case 4: hb[3] = 0x00; break;                                    /* usage 0 */
            case 5: hb[4] = 0x01; break;                                    /* padding */
            default: hb[7] = 0x80; break;                                   /* padding */
            }
            ref_wrap(kek, 32, hb, k, key_len, bad);
            hcases++;
            if (rejected(rkek, bad, 16 + key_len)) hok++;
        }
    }
    for (i = 0; i < sizeof bad_len / sizeof bad_len[0]; i++) {
        uint8_t buf[64] = {0};
        if (rejected(rkek, buf, bad_len[i])) lok++;
    }
    release(rkek);
    printf("  T4 bit flips rejected: %u/%u; bad H: %u/%u; bad lengths: %u/%u\n", flip_ok, flips,
           hok, hcases, lok, (unsigned)(sizeof bad_len / sizeof bad_len[0]));
    if (flip_ok != flips || hok != hcases || lok != sizeof bad_len / sizeof bad_len[0]) {
        fail("T4: rejection");
    }
}

/* ---- T5: usage and arguments ------------------------------------------------------------- */

static void expect(HDS_Result got, HDS_Result want, const char *what, int *n, int *ok) {
    (*n)++;
    if (got == want) (*ok)++;
    else printf("T5: %s (got %08x, want %08x)\n", what, (unsigned)got, (unsigned)want);
}

static void test_usage_args(void) {
    uint64_t st = 0x6b772d7573616765ull;
    uint8_t k16[16], k32[32], kek[32], h[8], blob[48], out[48];
    size_t out_len;
    int n = 0, ok = 0, untouched = 1;
    unsigned i, before, n_fill;
    HDS_KeyRef key, key256, wrap_only, unwrap_only, both, kek128, no_export, stale, r = 0;
    HDS_KeyRef fill[HDS_MAX_KEYS];

    stream_bytes(&st, k16, 16);
    stream_bytes(&st, k32, 32);
    stream_bytes(&st, kek, 32);
    key = load_key(k16, 16, HDS_USAGE_EXPORT | HDS_USAGE_DECRYPT);
    key256 = load_key(k32, 32, HDS_USAGE_EXPORT);
    no_export = load_key(k16, 16, HDS_USAGE_ALL & ~HDS_USAGE_EXPORT);
    wrap_only = load_key(kek, 32, HDS_USAGE_WRAP);
    unwrap_only = load_key(kek, 32, HDS_USAGE_UNWRAP);
    both = load_key(kek, 32, HDS_USAGE_ALL & ~HDS_USAGE_WRAP & ~HDS_USAGE_UNWRAP);
    kek128 = load_key(kek, 16, HDS_USAGE_WRAP | HDS_USAGE_UNWRAP);
    if (!key || !key256 || !no_export || !wrap_only || !unwrap_only || !both || !kek128) {
        fail("T5: load");
        return;
    }
    header(h, 16, HDS_USAGE_DECRYPT);
    ref_wrap(kek, 32, h, k16, 16, blob);

#define WRAP_EXPECT(k, w, want, what)                                     \
    do {                                                                  \
        memset(out, 0xEE, sizeof out);                                    \
        out_len = sizeof out;                                             \
        expect(HDS_Key_Wrap(eng, k, w, out, &out_len), want, what, &n, &ok); \
        if (out_len != sizeof out || out[0] != 0xEE) untouched = 0;       \
    } while (0)

    WRAP_EXPECT(no_export, wrap_only, HDS_ERR_USAGE, "key without EXPORT wrapped");
    WRAP_EXPECT(key, unwrap_only, HDS_ERR_USAGE, "UNWRAP-only KEK wrapped");
    WRAP_EXPECT(key, both, HDS_ERR_USAGE, "KEK without WRAP wrapped");
    WRAP_EXPECT(key256, kek128, HDS_ERR_USAGE, "256-bit key under 128-bit KEK");
    WRAP_EXPECT(wrap_only, wrap_only, HDS_ERR_ARG, "key == kek");
    WRAP_EXPECT(key, 0, HDS_ERR_BAD_HANDLE, "ref 0 as KEK");
    WRAP_EXPECT(0, wrap_only, HDS_ERR_BAD_HANDLE, "ref 0 as key");
    WRAP_EXPECT(key, wrap_only ^ 0x100u, HDS_ERR_BAD_HANDLE, "wrong-generation KEK");
    memset(out, 0xEE, sizeof out);
    out_len = 31;
    expect(HDS_Key_Wrap(eng, key, wrap_only, out, &out_len), HDS_ERR_ARG, "capacity 31", &n, &ok);
    if (out_len != 31 || out[0] != 0xEE) untouched = 0;
    expect(HDS_Key_Wrap(NULL, key, wrap_only, out, &out_len), HDS_ERR_ARG, "NULL engine", &n, &ok);
    expect(HDS_Key_Wrap(eng, key, wrap_only, NULL, &out_len), HDS_ERR_ARG, "NULL out", &n, &ok);
    expect(HDS_Key_Wrap(eng, key, wrap_only, out, NULL), HDS_ERR_ARG, "NULL out_len", &n, &ok);
    out_len = 32;
    expect(HDS_Key_Wrap(eng, key, wrap_only, out, &out_len), HDS_OK, "exact capacity", &n, &ok);
    if (out_len != 32) untouched = 0;

#define UNWRAP_EXPECT(w, b, len, want, what)                                   \
    do {                                                                       \
        r = 0xDEADBEEFu;                                                       \
        before = hds_test_slots_in_use(eng);                                   \
        expect(HDS_Key_UnwrapWith(eng, w, b, len, &r), want, what, &n, &ok);   \
        if (r != 0xDEADBEEFu || hds_test_slots_in_use(eng) != before) untouched = 0; \
    } while (0)

    UNWRAP_EXPECT(wrap_only, blob, 32, HDS_ERR_USAGE, "WRAP-only KEK unwrapped");
    UNWRAP_EXPECT(both, blob, 32, HDS_ERR_USAGE, "KEK without UNWRAP unwrapped");
    UNWRAP_EXPECT(0, blob, 32, HDS_ERR_BAD_HANDLE, "ref 0 as KEK");
    UNWRAP_EXPECT(unwrap_only, NULL, 32, HDS_ERR_ARG, "NULL blob");
    expect(HDS_Key_UnwrapWith(NULL, unwrap_only, blob, 32, &r), HDS_ERR_ARG, "NULL engine", &n, &ok);
    expect(HDS_Key_UnwrapWith(eng, unwrap_only, blob, 32, NULL), HDS_ERR_ARG, "NULL out", &n, &ok);

    /* Stale KEK ref after release. */
    stale = load_key(kek, 32, HDS_USAGE_WRAP | HDS_USAGE_UNWRAP);
    release(stale);
    UNWRAP_EXPECT(stale, blob, 32, HDS_ERR_BAD_HANDLE, "stale KEK unwrap");
    WRAP_EXPECT(key, stale, HDS_ERR_BAD_HANDLE, "stale KEK wrap");

    /* Table full: no slot, the valid blob is not consumed. */
    n_fill = HDS_MAX_KEYS - hds_test_slots_in_use(eng);
    for (i = 0; i < n_fill; i++) fill[i] = load_key(k16, 16, HDS_USAGE_DECRYPT);
    UNWRAP_EXPECT(unwrap_only, blob, 32, HDS_ERR_TABLE_FULL, "table full");
    for (i = 0; i < n_fill; i++) {
        if (fill[i] != 0) release(fill[i]);
    }
    /* And the valid blob still unwraps once there is room. */
    r = 0;
    expect(HDS_Key_UnwrapWith(eng, unwrap_only, blob, 32, &r), HDS_OK, "valid after table full", &n, &ok);
    if (r != 0) {
        if (!slot_holds(r, k16, 16, HDS_USAGE_DECRYPT)) fail("T5: slot after table full");
        release(r);
    }

    release(key);
    release(key256);
    release(no_export);
    release(wrap_only);
    release(unwrap_only);
    release(both);
    release(kek128);
    printf("  T5 usage/args: %d/%d, outputs untouched on error: %s\n", ok, n, untouched ? "yes" : "NO");
    if (ok != n || !untouched) fail("T5: usage/args");
#undef WRAP_EXPECT
#undef UNWRAP_EXPECT
}

/* ---- T6: leak scan ----------------------------------------------------------------------- */

static uint8_t needle_key[32];
static size_t needle_len;
static unsigned long leak_hits, probes;

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    stream_bytes((uint64_t *)user, buf, n);
    return 0;
}

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static void scan_probe(void *user, const hds_maes_ctx *ctx, const char *where) {
    const uint8_t *b = (const uint8_t *)ctx;
    size_t i, w;
    (void)user;
    (void)where;
    probes++;
    for (w = 0; w + 4 <= needle_len; w++) {
        const uint8_t *win = needle_key + w;
        for (i = 0; i + 4 <= sizeof *ctx; i++) {
            if (b[i] == win[0] && memcmp(b + i, win, 4) == 0) leak_hits++;
        }
    }
}

static int leak_scan(int zero_mask) {
    uint64_t st = 0x6b772d6c65616b31ull, rng = 0x6b772d6c65616b32ull;
    unsigned i, errors = 0;
    for (i = 0; i < 4; i++) {
        size_t key_len = (i & 1) ? 32 : 16, kek_len = (i & 2) || key_len == 32 ? 32 : 16;
        size_t out_len = 48;
        uint8_t kek[32], blob[48];
        HDS_KeyRef rk, rkek, rnew = 0;
        stream_bytes(&st, kek, kek_len);
        stream_bytes(&st, needle_key, key_len);
        needle_len = key_len;
        /* The RNG is set before the keys are loaded: since 5.6 a slot fill draws ρ (harden.md §6
         * item 5), so the zero-mask control must zero it too, or ρ stays a mask on the key shares. */
        if (zero_mask) hds_test_set_rng(zero_rng, NULL);
        else hds_test_set_rng(stream_rng, &rng);
        rk = load_key(needle_key, key_len, HDS_USAGE_EXPORT);
        rkek = load_key(kek, kek_len, HDS_USAGE_WRAP | HDS_USAGE_UNWRAP);
        hds_test_set_probe(scan_probe, NULL);
        if (rk == 0 || rkek == 0 || HDS_Key_Wrap(eng, rk, rkek, blob, &out_len) != HDS_OK ||
            HDS_Key_UnwrapWith(eng, rkek, blob, out_len, &rnew) != HDS_OK) {
            errors++;
        }
        hds_test_set_probe(NULL, NULL);
        hds_test_set_rng(NULL, NULL);
        if (rnew != 0) release(rnew);
        if (rk != 0) release(rk);
        if (rkek != 0) release(rkek);
    }
    memset(needle_key, 0, sizeof needle_key);
    printf("keywrap leak scan: %lu hits (%s), %lu probe points, 4 keys, %u errors\n", leak_hits,
           zero_mask ? "zero-mask RNG" : "fixed RNG stream", probes, errors);
    return leak_hits == 0 && errors == 0 && probes > 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    uint8_t *blob, domain[HDS_DOMAIN_FILE_LEN];
    char path[4096];
    FILE *f;
    int mode_skip = 0, mode_leak = 0, zero_mask = 0, i, rc;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <blob-dir> [--skip-integrity-check | --leak-scan [--zero-mask]]\n",
                argv[0]);
        return 2;
    }
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--skip-integrity-check") == 0) mode_skip = 1;
        else if (strcmp(argv[i], "--leak-scan") == 0) mode_leak = 1;
        else if (strcmp(argv[i], "--zero-mask") == 0) zero_mask = 1;
        else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    blob = read_blob(argv[1], "c1_stageC_seed1.hdsr");
    snprintf(path, sizeof path, "%s/domain/d1.hdse", argv[1]);
    f = fopen(path, "rb");
    if (blob == NULL || f == NULL || fread(domain, 1, sizeof domain, f) != sizeof domain ||
        hds_domain_load(&dom, domain, sizeof domain) != 0) {
        printf("FATAL: cannot load the C.1 root or example data seed 1\n");
        if (f != NULL) fclose(f);
        free(blob);
        return 1;
    }
    fclose(f);
    if (hds_engine_init_explicit(&eng, blob, HDS_ROOT_BLOB_LEN, domain, sizeof domain) != HDS_OK) {
        printf("FATAL: hds_engine_init_explicit\n");
        free(blob);
        return 1;
    }

    printf("Hades HDS_Key_Wrap / HDS_Key_UnwrapWith\n");
    if (mode_leak) {
        rc = leak_scan(zero_mask);
    } else {
        if (mode_skip) {
            unsigned total = 0, accepted;
            printf("NEGATIVE CONTROL: UnwrapWith integrity check disabled\n");
            hds_test_disable_unwrap_integrity(1);
            accepted = wrong_kek(&total);
            printf("  T4 wrong-KEK unwraps accepted: %u of %u\n", accepted, total);
            if (accepted != 0) fail("T4: wrong KEK accepted");
        } else {
            test_wrap_differential();
            test_unwrapwith();
            test_round_trip();
            test_rejection();
            test_usage_args();
        }
        rc = failures != 0;
        if (rc) printf("FAILED: %d check(s)\n", failures);
        else printf("PASSED\n");
    }
    HDS_Engine_Free(eng);
    free(blob);
    return rc;
}
