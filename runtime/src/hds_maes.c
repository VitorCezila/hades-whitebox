/*
 * hds_maes.c — see hds_maes.h. Spec: docs/key-domain.md §5, hardened by docs/harden.md §6 (5.6);
 * FIPS-197 §5.1 (Cipher), §5.2 (KeyExpansion), §5.3 (InvCipher).
 *
 * Invariant: every round-key byte and state byte is held as (s0, s1) with s0 ⊕ s1 = value.
 *
 * Shipped core (harden.md §6), per block:
 *   - the round-key shares are re-randomized; the input is split into the real state R;
 *   - T = Nr + D round slots run; a uniform D-subset is dummy (selector σ_t = 0x00) and works on a
 *     random state Q under a random key K_d. Each slot copies W ← sel(σ, R, Q), selects its round key
 *     by reading EVERY round key (no σ-dependent address), runs one round on W and writes back
 *     R ← sel(σ, W, R), Q ← sel(σ, Q, W). MixColumns always runs; the last real round drops it by a
 *     mask select. No branch depends on σ;
 *   - before SubBytes a fresh table S'[x ⊕ m_in] = S[x] ⊕ m_out is rebuilt (every
 *     HDS_MAES_TABLE_PERIOD slots), visiting x = j ⊕ t from a random t;
 *   - SubBytes remasks each byte with a fresh u_i right after the lookup, so the output masks
 *     m_out ⊕ u_i are independent across bytes (the 5.2 core left all 16 under m_out);
 *   - SubBytes and AddRoundKey visit the bytes in a fresh random order π per slot, MixColumns the
 *     columns in a fresh order of 0..3 (Fisher–Yates with rejection sampling).
 * All slot randomness comes from a per-block pool refilled from hds_rng_fill; a failed refill is
 * sticky and fails the block (outputs zeroed).
 *
 * The 5.2 core is kept only for the test-only control builds: HADES_MAES_CTL_V52 (the attack
 * "before", hades_sealed_m52) forces it, and HADES_TEST_HOOKS can select it at run time. A shipped
 * build contains no 5.2 code path.
 *
 * White-box limit (harden.md §6): every random value is loaded from memory and visible in a full
 * trace; this raises the cost of generic DCA, not of an attacker who models the implementation.
 */
#include "hds_maes.h"

#include <string.h>

#include "hds_ai.h"
#include "hds_rng.h"

#ifndef HDS_MAES_DUMMY
#define HDS_MAES_DUMMY 8 /* the largest D within the 5x budget in CI (harden.md §6) */
#endif
#ifndef HDS_MAES_TABLE_PERIOD
#define HDS_MAES_TABLE_PERIOD 1
#endif
#if HDS_MAES_DUMMY < 0 || HDS_MAES_DUMMY > HDS_MAES_MAX_DUMMY
#error "HDS_MAES_DUMMY out of range"
#endif
#if HDS_MAES_TABLE_PERIOD < 1
#error "HDS_MAES_TABLE_PERIOD must be >= 1"
#endif

#if defined(HADES_MAES_CTL_V52) || defined(HADES_TEST_HOOKS)
#define HAVE_V52 1
#else
#define HAVE_V52 0
#endif

static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};
static const uint8_t INV_SBOX[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};
/* FIPS-197 §5.2 Rcon[i] first byte, i = 1..10. */
static const uint8_t RCON[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

#ifdef HADES_TEST_HOOKS
static hds_test_probe_fn probe_fn = NULL;
static void *probe_user = NULL;

void hds_test_set_probe(hds_test_probe_fn fn, void *user) {
    probe_fn = fn;
    probe_user = user;
}
#define PROBE(ctx, where)                                     \
    do {                                                      \
        if (probe_fn != NULL) probe_fn(probe_user, ctx, where); \
    } while (0)

#if defined(HADES_MAES_CTL_V52)
#define V52_DEFAULT 1 /* hades_sealed_m52_th: the 5.2 core with the test hooks */
#else
#define V52_DEFAULT 0
#endif
static int cfg_v52 = V52_DEFAULT, cfg_dummy = HDS_MAES_DUMMY, cfg_period = HDS_MAES_TABLE_PERIOD;
static unsigned cfg_flags = 0;

int hds_test_maes_config(int v52, int dummies, int table_period, unsigned flags) {
    if (dummies < 0 || dummies > HDS_MAES_MAX_DUMMY || table_period < 1) return -1;
    cfg_v52 = v52 != 0;
    cfg_dummy = dummies;
    cfg_period = table_period;
    cfg_flags = flags;
    return 0;
}
void hds_test_maes_default(void) {
    cfg_v52 = V52_DEFAULT;
    cfg_dummy = HDS_MAES_DUMMY;
    cfg_period = HDS_MAES_TABLE_PERIOD;
    cfg_flags = 0;
}
int hds_test_maes_dummies(void) { return cfg_v52 ? 0 : cfg_dummy; }
int hds_test_maes_is_v52(void) { return cfg_v52; }
#define USE_V52 cfg_v52
#define N_DUMMY cfg_dummy
#define T_PERIOD cfg_period
#define FLAGS cfg_flags
#else
#define PROBE(ctx, where) ((void)0)
#if defined(HADES_MAES_CTL_V52)
#define USE_V52 1
#else
#define USE_V52 0
#endif
#define N_DUMMY HDS_MAES_DUMMY
#define T_PERIOD HDS_MAES_TABLE_PERIOD
#define FLAGS 0u
#endif

static void wipe(void *p, size_t n) {
#if defined(__GNUC__) || defined(__clang__)
    /* memset + a compiler barrier that makes the zeroed bytes observable: not elided, and much
     * cheaper than a volatile byte loop on the per-slot buffers. */
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
#endif
}

void hds_maes_wipe(hds_maes_ctx *ctx) {
    if (ctx != NULL) wipe(ctx, sizeof *ctx);
}

void hds_maes_unmask(const uint8_t s0[16], const uint8_t s1[16], uint8_t out[16]) {
    int i;
    for (i = 0; i < 16; i++) out[i] = (uint8_t)(s0[i] ^ s1[i]);
}

static uint8_t xt(uint8_t x) {
    return (uint8_t)((x << 1) ^ (0x1b & (uint8_t)(-(int)(x >> 7))));
}

/* 0xFF when a == b, else 0x00; no branch. */
static uint8_t eq32(uint32_t a, uint32_t b) {
    uint32_t x = a ^ b;
    return (uint8_t)(0u - (((x | (0u - x)) >> 31) ^ 1u));
}

/* m (0x00 or 0xFF) replicated over 64 bits. */
static uint64_t wide(uint8_t m) {
    return (uint64_t)0 - (uint64_t)(m & 1u);
}

/* dst = (a & m) | (b & ~m) over 16 bytes, in two 64-bit words; m is 0x00 or 0xFF. dst may alias
 * a or b. */
static void sel16(uint8_t *dst, uint8_t m, const uint8_t *a, const uint8_t *b) {
    uint64_t w = wide(m), x[2], y[2];
    memcpy(x, a, 16);
    memcpy(y, b, 16);
    x[0] = (x[0] & w) | (y[0] & ~w);
    x[1] = (x[1] & w) | (y[1] & ~w);
    memcpy(dst, x, 16);
}

/* Fresh m_in, m_out and the masked table S'[x ⊕ m_in] = base[x] ⊕ m_out (key expansion). */
static int new_table(hds_maes_ctx *ctx, const uint8_t base[256]) {
    uint8_t m[2];
    unsigned x;
    if (hds_rng_fill(m, 2) != 0) return -1;
    ctx->m_in = m[0];
    ctx->m_out = m[1];
    wipe(m, 2);
    for (x = 0; x < 256; x++) ctx->sbox[(uint8_t)(x ^ ctx->m_in)] = (uint8_t)(base[x] ^ ctx->m_out);
    return 0;
}

/* One masked S-box byte under the shared output mask: (a0, a1) → (S'[(a0 ⊕ m_in) ⊕ a1], m_out).
 * Used by the key expansion and the 5.2 control only. */
static void sub_byte(const hds_maes_ctx *ctx, uint8_t *a0, uint8_t *a1) {
    uint8_t x = (uint8_t)(*a0 ^ ctx->m_in);
    x = (uint8_t)(x ^ *a1);
    *a0 = ctx->sbox[x];
    *a1 = ctx->m_out;
}

/* ---- KeyExpansion (FIPS-197 §5.2), share-wise; each new word is refreshed with fresh randomness.
 * One table per init (a stated limit, harden.md §6 item 1). */
static int key_expansion(hds_maes_ctx *ctx, int nk) {
    int i, b, total = 4 * (ctx->nr + 1);
    uint8_t t0[4], t1[4];
    int rc = 0;
    if (new_table(ctx, SBOX) != 0) return -1;
    for (i = nk; i < total; i++) {
        memcpy(t0, ctx->rk0 + 4 * (i - 1), 4);
        memcpy(t1, ctx->rk1 + 4 * (i - 1), 4);
        if (i % nk == 0) {
            uint8_t r0 = t0[0], r1 = t1[0];
            for (b = 0; b < 3; b++) {
                t0[b] = t0[b + 1];
                t1[b] = t1[b + 1];
            }
            t0[3] = r0;
            t1[3] = r1;
            for (b = 0; b < 4; b++) sub_byte(ctx, &t0[b], &t1[b]);
            t0[0] = (uint8_t)(t0[0] ^ RCON[i / nk]);
        } else if (nk > 6 && i % nk == 4) {
            for (b = 0; b < 4; b++) sub_byte(ctx, &t0[b], &t1[b]);
        }
        if (hds_rng_fill(ctx->rnd, 4) != 0) {
            rc = -1;
            break;
        }
        for (b = 0; b < 4; b++) {
            ctx->rk0[4 * i + b] = (uint8_t)((ctx->rk0[4 * (i - nk) + b] ^ t0[b]) ^ ctx->rnd[b]);
            ctx->rk1[4 * i + b] = (uint8_t)((ctx->rk1[4 * (i - nk) + b] ^ t1[b]) ^ ctx->rnd[b]);
        }
    }
    wipe(t0, 4);
    wipe(t1, 4);
    wipe(ctx->sbox, sizeof ctx->sbox);
    wipe(ctx->rnd, sizeof ctx->rnd);
    ctx->m_in = ctx->m_out = 0;
    return rc;
}

HDS_AI_GUARDED int hds_maes_init_common(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *e,
                                        const uint8_t *rho, size_t key_len) {
    int rc;
    size_t i;
    uint8_t z;
    if (ctx == NULL) return -1;
    wipe(ctx, sizeof *ctx);
    if (dom == NULL || e == NULL || (key_len != 16 && key_len != 32)) return -1;
    ctx->nr = key_len == 16 ? 10 : 14;
    /* The first Nk words are the key: ê (or h = ê ⊕ A·ρ) → shares directly (key-domain §5.1). */
    rc = rho == NULL ? hds_domain_to_shares(dom, e, key_len, ctx->rk0, ctx->rk1)
                     : hds_domain_to_shares_rr(dom, e, rho, key_len, ctx->rk0, ctx->rk1);
    /* Anti-instrumentation (docs/harden.md §9): s1 ← s1 ⊕ (z & g) with g fresh, so a detection
     * (z = 0xFF) loads the random wrong key k ⊕ g, a different one on every call; z = 0 changes
     * nothing. g is drawn whatever z is, and nothing branches on z. */
    if (rc == 0 && hds_rng_fill(ctx->rnd, key_len) != 0) rc = -1;
    z = hds_ai_word();
    for (i = 0; i < key_len; i++) ctx->rk1[i] = (uint8_t)(ctx->rk1[i] ^ (z & ctx->rnd[i]));
    wipe(ctx->rnd, key_len);
    if (rc != 0 || key_expansion(ctx, (int)(key_len / 4)) != 0) {
        wipe(ctx, sizeof *ctx);
        return -1;
    }
    PROBE(ctx, "init");
    return 0;
}

HDS_AI_GUARDED int hds_maes_init(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *e,
                                 size_t key_len) {
    return hds_maes_init_common(ctx, dom, e, NULL, key_len);
}

HDS_AI_GUARDED int hds_maes_init_rr(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *h,
                                    const uint8_t *rho, size_t key_len) {
    if (rho == NULL) return -1;
    return hds_maes_init_common(ctx, dom, h, rho, key_len);
}

/* ---- Linear steps on one share. State byte r + 4c is row r, column c (FIPS-197 §3.4). ---- */

/* ShiftRows (§5.1.2): new[r + 4c] = old[r + 4((c + r) mod 4)]; inverse uses (c − r) mod 4. */
static const uint8_t SR_SRC[2][16] = {
    {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11}, /* r + 4((c + r) mod 4) */
    {0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3}, /* r + 4((c − r) mod 4) */
};

static void shift_rows_one(uint8_t s[16], int inverse) {
    uint8_t t[16];
    const uint8_t *src = SR_SRC[inverse != 0];
    int i;
    for (i = 0; i < 16; i++) t[i] = s[src[i]];
    memcpy(s, t, 16);
    wipe(t, 16);
}

/* MixColumns (§5.1.3) on one column. */
static void mix_column(uint8_t *a) {
    uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    a[0] = (uint8_t)(xt(a0) ^ xt(a1) ^ a1 ^ a2 ^ a3);
    a[1] = (uint8_t)(a0 ^ xt(a1) ^ xt(a2) ^ a2 ^ a3);
    a[2] = (uint8_t)(a0 ^ a1 ^ xt(a2) ^ xt(a3) ^ a3);
    a[3] = (uint8_t)(xt(a0) ^ a0 ^ a1 ^ a2 ^ xt(a3));
}

/* InvMixColumns (§5.3.3) on one column: {0e}, {0b}, {0d}, {09}. */
static void inv_mix_column(uint8_t *a) {
    uint8_t m9[4], m11[4], m13[4], m14[4];
    int r;
    for (r = 0; r < 4; r++) {
        uint8_t x2 = xt(a[r]), x4 = xt(x2), x8 = xt(x4);
        m9[r] = (uint8_t)(x8 ^ a[r]);
        m11[r] = (uint8_t)(x8 ^ x2 ^ a[r]);
        m13[r] = (uint8_t)(x8 ^ x4 ^ a[r]);
        m14[r] = (uint8_t)(x8 ^ x4 ^ x2);
    }
    a[0] = (uint8_t)(m14[0] ^ m11[1] ^ m13[2] ^ m9[3]);
    a[1] = (uint8_t)(m9[0] ^ m14[1] ^ m11[2] ^ m13[3]);
    a[2] = (uint8_t)(m13[0] ^ m9[1] ^ m14[2] ^ m11[3]);
    a[3] = (uint8_t)(m11[0] ^ m13[1] ^ m9[2] ^ m14[3]);
    wipe(m9, 4);
    wipe(m11, 4);
    wipe(m13, 4);
    wipe(m14, 4);
}

static int fail_block(hds_maes_ctx *ctx, uint8_t out0[16], uint8_t out1[16]) {
    wipe(ctx, sizeof *ctx);
    wipe(out0, 16);
    wipe(out1, 16);
    return -1;
}

#if HAVE_V52
/* ======== The 5.2 core (test-only controls): one mask pair per block, fixed order. ======== */

static void v52_add_round_key(hds_maes_ctx *ctx, int round) {
    int i;
    for (i = 0; i < 16; i++) {
        ctx->s0[i] = (uint8_t)(ctx->s0[i] ^ ctx->rk0[16 * round + i]);
        ctx->s1[i] = (uint8_t)(ctx->s1[i] ^ ctx->rk1[16 * round + i]);
    }
}

static void v52_sub_bytes(hds_maes_ctx *ctx) {
    int i;
    for (i = 0; i < 16; i++) sub_byte(ctx, &ctx->s0[i], &ctx->s1[i]);
}

static void v52_shift_rows(hds_maes_ctx *ctx, int inverse) {
    shift_rows_one(ctx->s0, inverse);
    shift_rows_one(ctx->s1, inverse);
}

static void v52_mix_columns(hds_maes_ctx *ctx, int inverse) {
    int c;
    for (c = 0; c < 4; c++) {
        if (inverse) {
            inv_mix_column(ctx->s0 + 4 * c);
            inv_mix_column(ctx->s1 + 4 * c);
        } else {
            mix_column(ctx->s0 + 4 * c);
            mix_column(ctx->s1 + 4 * c);
        }
    }
}

static int v52_begin_block(hds_maes_ctx *ctx, const uint8_t *base, const uint8_t in0[16],
                           const uint8_t in1[16]) {
    int i, rk_len = 16 * (ctx->nr + 1);
    if (hds_rng_fill(ctx->rnd, (size_t)rk_len) != 0) return -1;
    for (i = 0; i < rk_len; i++) {
        ctx->rk0[i] = (uint8_t)(ctx->rk0[i] ^ ctx->rnd[i]);
        ctx->rk1[i] = (uint8_t)(ctx->rk1[i] ^ ctx->rnd[i]);
    }
    if (new_table(ctx, base) != 0) return -1;
    if (hds_rng_fill(ctx->rnd, 16) != 0) return -1;
    for (i = 0; i < 16; i++) {
        uint8_t r = ctx->rnd[i];
        uint8_t a = (uint8_t)(in0[i] ^ r);
        ctx->s0[i] = (uint8_t)(a ^ in1[i]);
        ctx->s1[i] = r;
    }
    return 0;
}

static void v52_end_block(hds_maes_ctx *ctx, uint8_t out0[16], uint8_t out1[16]) {
    memcpy(out0, ctx->s0, 16);
    memcpy(out1, ctx->s1, 16);
    PROBE(ctx, "block-out");
    wipe(ctx->s0, 16);
    wipe(ctx->s1, 16);
    wipe(ctx->sbox, sizeof ctx->sbox);
    wipe(ctx->rnd, sizeof ctx->rnd);
    ctx->m_in = ctx->m_out = 0;
}

static int v52_encrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                       uint8_t out0[16], uint8_t out1[16]) {
    int round;
    if (v52_begin_block(ctx, SBOX, in0, in1) != 0) return fail_block(ctx, out0, out1);
    v52_add_round_key(ctx, 0);
    for (round = 1; round <= ctx->nr; round++) {
        v52_sub_bytes(ctx);
        PROBE(ctx, "sub");
        v52_shift_rows(ctx, 0);
        if (round != ctx->nr) v52_mix_columns(ctx, 0);
        v52_add_round_key(ctx, round);
        PROBE(ctx, "slot");
    }
    v52_end_block(ctx, out0, out1);
    return 0;
}

static int v52_decrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                       uint8_t out0[16], uint8_t out1[16]) {
    int round;
    if (v52_begin_block(ctx, INV_SBOX, in0, in1) != 0) return fail_block(ctx, out0, out1);
    v52_add_round_key(ctx, ctx->nr);
    for (round = ctx->nr - 1; round >= 0; round--) {
        v52_shift_rows(ctx, 1);
        v52_sub_bytes(ctx);
        PROBE(ctx, "sub");
        v52_add_round_key(ctx, round);
        if (round != 0) v52_mix_columns(ctx, 1);
        PROBE(ctx, "slot");
    }
    v52_end_block(ctx, out0, out1);
    return 0;
}
#endif /* HAVE_V52 */

/* ======== The shipped core (harden.md §6). ======== */

/* Next byte of the per-block randomness pool; a failed refill is sticky (rng_err). */
static uint8_t pool_byte(hds_maes_ctx *ctx) {
    if (ctx->pool_pos >= HDS_MAES_POOL) {
        if (hds_rng_fill(ctx->pool, HDS_MAES_POOL) != 0) ctx->rng_err = 1;
        ctx->pool_pos = 0;
    }
    return ctx->pool[ctx->pool_pos++];
}

/* 256 mod n, n = 1..HDS_MAES_MAX_SLOTS (no division at run time). */
static const uint8_t MOD256[HDS_MAES_MAX_SLOTS + 1] = {
    0, 0, 0, 1, 0, 1, 4, 4, 0, 4, 6, 3, 4, 9, 4, 1, 0, 1, 4, 9, 16, 4, 14,
};

/* Uniform in [0, n), 1 <= n <= HDS_MAES_MAX_SLOTS: multiply-shift with rejection (Lemire 2019,
 * "Fast Random Integer Generation in an Interval", ACM TOMACS), over one byte: m = b·n is accepted
 * when m mod 256 >= 256 mod n, and then ⌊m / 256⌋ is exactly uniform. */
static unsigned uniform(hds_maes_ctx *ctx, unsigned n) {
    unsigned m, tries = 0;
#ifdef HADES_TEST_HOOKS
    if (FLAGS & HDS_TEST_MAES_BIAS_PERM) return 0; /* negative control: a fixed permutation */
#endif
    /* At most 64 draws: a constant or failed (zeroed) RNG would otherwise loop forever, since b = 0
     * is rejected whenever 256 mod n > 0. With a real RNG the cap is reached with probability
     * <= (14/256)^64; the last draw is then used as is. */
    do {
        m = (unsigned)pool_byte(ctx) * n;
    } while ((m & 0xffu) < MOD256[n] && ++tries < 64u);
    return m >> 8;
}

/* Fisher–Yates: p = a uniform permutation of 0..n-1. */
static void shuffle(hds_maes_ctx *ctx, uint8_t *p, unsigned n) {
    unsigned i, j;
    uint8_t t;
    for (i = 0; i < n; i++) p[i] = (uint8_t)i;
    for (i = n - 1; i > 0; i--) {
        j = uniform(ctx, i + 1);
        t = p[i];
        p[i] = p[j];
        p[j] = t;
    }
}

/* Fresh (m_in, m_out) and S'[x ⊕ m_in] = base[x] ⊕ m_out, visiting x = j ⊕ t from a random t. */
static void slot_table(hds_maes_ctx *ctx, const uint8_t base[256]) {
    unsigned j;
    uint8_t t;
    ctx->m_in = pool_byte(ctx);
    ctx->m_out = pool_byte(ctx);
    t = pool_byte(ctx);
    for (j = 0; j < 256; j++) {
        uint8_t x = (uint8_t)(j ^ t);
        ctx->sbox[(uint8_t)(x ^ ctx->m_in)] = (uint8_t)(base[x] ^ ctx->m_out);
    }
}

/* SubBytes on W in the order π, each byte remasked with a fresh u right after the lookup. */
static void slot_sub_bytes(hds_maes_ctx *ctx) {
    int n;
    for (n = 0; n < 16; n++) {
        unsigned i = ctx->perm[n];
        uint8_t x = (uint8_t)(ctx->s0[i] ^ ctx->m_in);
        uint8_t u = pool_byte(ctx);
        x = (uint8_t)(x ^ ctx->s1[i]);
        ctx->s0[i] = (uint8_t)(ctx->sbox[x] ^ u);
        ctx->s1[i] = (uint8_t)(ctx->m_out ^ u);
    }
}

/* AddRoundKey on W with the slot key (k0, k1), in the order π. */
static void slot_add_key(hds_maes_ctx *ctx) {
    int n;
    for (n = 0; n < 16; n++) {
        unsigned i = ctx->perm[n];
        ctx->s0[i] = (uint8_t)(ctx->s0[i] ^ ctx->k0[i]);
        ctx->s1[i] = (uint8_t)(ctx->s1[i] ^ ctx->k1[i]);
    }
}

/* (Inv)MixColumns on W, columns in the order cperm, kept only where keep = 0xFF. */
static void slot_mix(hds_maes_ctx *ctx, int inverse, uint8_t keep) {
    uint8_t p0[16], p1[16];
    int n;
    memcpy(p0, ctx->s0, 16);
    memcpy(p1, ctx->s1, 16);
    for (n = 0; n < 4; n++) {
        unsigned c = ctx->cperm[n];
        if (inverse) {
            inv_mix_column(ctx->s0 + 4 * c);
            inv_mix_column(ctx->s1 + 4 * c);
        } else {
            mix_column(ctx->s0 + 4 * c);
            mix_column(ctx->s1 + 4 * c);
        }
    }
    sel16(ctx->s0, keep, ctx->s0, p0);
    sel16(ctx->s1, keep, ctx->s1, p1);
    wipe(p0, 16);
    wipe(p1, 16);
}

/* (k0, k1) ← σ ? rk[idx] : K_d, reading every round key (idx may be out of range for a dummy). */
static void slot_key(hds_maes_ctx *ctx, uint32_t idx, uint8_t sig) {
    uint64_t a[2] = {0, 0}, b[2] = {0, 0}, x[2], y[2];
    int j;
    for (j = 0; j <= ctx->nr; j++) {
        uint64_t w = wide(eq32((uint32_t)j, idx));
        memcpy(x, ctx->rk0 + 16 * j, 16);
        memcpy(y, ctx->rk1 + 16 * j, 16);
        a[0] |= x[0] & w;
        a[1] |= x[1] & w;
        b[0] |= y[0] & w;
        b[1] |= y[1] & w;
    }
    memcpy(ctx->k0, a, 16);
    memcpy(ctx->k1, b, 16);
    wipe(a, sizeof a);
    wipe(b, sizeof b);
    wipe(x, sizeof x);
    wipe(y, sizeof y);
    sel16(ctx->k0, sig, ctx->k0, ctx->kd0);
    sel16(ctx->k1, sig, ctx->k1, ctx->kd1);
}

/* Number of round slots of this ctx: Nr + D. */
static int n_slots(const hds_maes_ctx *ctx) {
    return ctx->nr + N_DUMMY;
}

/* Re-randomize the round-key shares, split the input into R, draw Q, K_d and the dummy slots. */
static void hard_begin(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16]) {
    int i, rk_len = 16 * (ctx->nr + 1), t = n_slots(ctx);
    uint8_t order[HDS_MAES_MAX_SLOTS];
    ctx->pool_pos = HDS_MAES_POOL;
    ctx->rng_err = 0;
    for (i = 0; i < rk_len; i++) {
        uint8_t r = pool_byte(ctx);
        ctx->rk0[i] = (uint8_t)(ctx->rk0[i] ^ r);
        ctx->rk1[i] = (uint8_t)(ctx->rk1[i] ^ r);
    }
    for (i = 0; i < 16; i++) {
        uint8_t r = pool_byte(ctx);
        uint8_t a = (uint8_t)(in0[i] ^ r);
        ctx->r0[i] = (uint8_t)(a ^ in1[i]);
        ctx->r1[i] = r;
    }
    for (i = 0; i < 16; i++) {
        ctx->q0[i] = pool_byte(ctx);
        ctx->q1[i] = pool_byte(ctx);
        ctx->kd0[i] = pool_byte(ctx);
        ctx->kd1[i] = pool_byte(ctx);
    }
    /* A uniform D-subset of the T slots is dummy: the first D of a random order. */
    shuffle(ctx, order, (unsigned)t);
    for (i = 0; i < t; i++) ctx->sigma[order[i]] = (uint8_t)(i < N_DUMMY ? 0x00 : 0xFF);
    wipe(order, sizeof order);
}

static int hard_end(hds_maes_ctx *ctx, uint8_t out0[16], uint8_t out1[16]) {
    if (ctx->rng_err) return fail_block(ctx, out0, out1);
    memcpy(out0, ctx->r0, 16);
    memcpy(out1, ctx->r1, 16);
    PROBE(ctx, "block-out");
    wipe(ctx->s0, 16);
    wipe(ctx->s1, 16);
    wipe(ctx->r0, 16);
    wipe(ctx->r1, 16);
    wipe(ctx->q0, 16);
    wipe(ctx->q1, 16);
    wipe(ctx->k0, 16);
    wipe(ctx->k1, 16);
    wipe(ctx->kd0, 16);
    wipe(ctx->kd1, 16);
    wipe(ctx->sbox, sizeof ctx->sbox);
    wipe(ctx->perm, sizeof ctx->perm);
    wipe(ctx->cperm, sizeof ctx->cperm);
    wipe(ctx->sigma, sizeof ctx->sigma);
    wipe(ctx->pool, sizeof ctx->pool);
    ctx->pool_pos = 0;
    ctx->m_in = ctx->m_out = 0;
    return 0;
}

/* Initial AddRoundKey of round key `idx` on the real state R (fixed position, public). */
static void hard_first_key(hds_maes_ctx *ctx, int idx) {
    int i;
    for (i = 0; i < 16; i++) {
        ctx->r0[i] = (uint8_t)(ctx->r0[i] ^ ctx->rk0[16 * idx + i]);
        ctx->r1[i] = (uint8_t)(ctx->r1[i] ^ ctx->rk1[16 * idx + i]);
    }
}

/* One block over the slots. inverse = 0: FIPS-197 §5.1 Cipher; 1: §5.3 InvCipher. */
static int hard_block(hds_maes_ctx *ctx, int inverse, const uint8_t in0[16], const uint8_t in1[16],
                      uint8_t out0[16], uint8_t out1[16]) {
    int t, slots;
    uint32_t c = 0; /* real slots done so far */
    hard_begin(ctx, in0, in1);
    hard_first_key(ctx, inverse ? ctx->nr : 0);
    slots = n_slots(ctx);
    for (t = 0; t < slots; t++) {
        uint8_t sig = ctx->sigma[t], last;
        uint32_t idx;
        if (t % T_PERIOD == 0) slot_table(ctx, inverse ? INV_SBOX : SBOX);
        shuffle(ctx, ctx->perm, 16);
        shuffle(ctx, ctx->cperm, 4);
        sel16(ctx->s0, sig, ctx->r0, ctx->q0);
        sel16(ctx->s1, sig, ctx->r1, ctx->q1);
        if (!inverse) {
            /* real round c + 1: SubBytes, ShiftRows, MixColumns (not in round Nr), AddRoundKey */
            idx = c + 1u;
            last = (uint8_t)(sig & eq32(idx, (uint32_t)ctx->nr));
            slot_key(ctx, idx, sig);
            slot_sub_bytes(ctx);
            PROBE(ctx, "sub");
            shift_rows_one(ctx->s0, 0);
            shift_rows_one(ctx->s1, 0);
            slot_mix(ctx, 0, (uint8_t)~last);
            slot_add_key(ctx);
        } else {
            /* real round Nr − 1 − c: InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns (not 0) */
            idx = (uint32_t)ctx->nr - 1u - c; /* wraps for a dummy after the last real round */
            last = (uint8_t)(sig & eq32(idx, 0u));
            slot_key(ctx, idx, sig);
            shift_rows_one(ctx->s0, 1);
            shift_rows_one(ctx->s1, 1);
            slot_sub_bytes(ctx);
            PROBE(ctx, "sub");
            slot_add_key(ctx);
            slot_mix(ctx, 1, (uint8_t)~last);
        }
        sel16(ctx->r0, sig, ctx->s0, ctx->r0);
        sel16(ctx->r1, sig, ctx->s1, ctx->r1);
        sel16(ctx->q0, sig, ctx->q0, ctx->s0);
        sel16(ctx->q1, sig, ctx->q1, ctx->s1);
        c += (uint32_t)(sig & 1u);
        PROBE(ctx, "slot");
    }
    return hard_end(ctx, out0, out1);
}

/* FIPS-197 §5.1 Cipher. */
int hds_maes_encrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                     uint8_t out0[16], uint8_t out1[16]) {
    if (ctx == NULL || (ctx->nr != 10 && ctx->nr != 14)) return -1;
#if HAVE_V52
    if (USE_V52) return v52_encrypt(ctx, in0, in1, out0, out1);
#endif
    return hard_block(ctx, 0, in0, in1, out0, out1);
}

/* FIPS-197 §5.3 InvCipher (not the §5.3.5 equivalent form). */
int hds_maes_decrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                     uint8_t out0[16], uint8_t out1[16]) {
    if (ctx == NULL || (ctx->nr != 10 && ctx->nr != 14)) return -1;
#if HAVE_V52
    if (USE_V52) return v52_decrypt(ctx, in0, in1, out0, out1);
#endif
    return hard_block(ctx, 1, in0, in1, out0, out1);
}
