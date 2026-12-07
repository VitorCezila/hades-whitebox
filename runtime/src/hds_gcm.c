/*
 * hds_gcm.c — see hds_gcm.h. Spec: docs/key-domain.md §8; NIST SP 800-38D §6.1–§6.5, §7.1, §7.2.
 *
 * Bit order (§6.1, §6.3), as in reference/src/gcm_ref.c: x_0 is the most significant bit of byte
 * 0 and the coefficient of 1 in GF(2¹²⁸); "rightshift" moves bits to higher indices; R = 0xE1 ‖ 0¹²⁰.
 *
 * Order-1 ISW product (Ishai, Sahai, Wagner 2003), a = a0 ⊕ a1, h = h0 ⊕ h1, fresh r:
 *   c1 = ((r ⊕ a0·h1) ⊕ a1·h0) ⊕ a1·h1
 *   c0 = (a0·h0) ⊕ r                         so c0 ⊕ c1 = a·h
 * r enters c1 before any cross term, and the shares of a and of h are never combined.
 */
#include "hds_gcm.h"

#include <string.h>

#include "hds_rng.h"

#ifdef HADES_TEST_HOOKS
static hds_test_gcm_probe_fn probe_fn = NULL;
static void *probe_user = NULL;
static int skip_tag_check = 0;

void hds_test_set_gcm_probe(hds_test_gcm_probe_fn fn, void *user) {
    probe_fn = fn;
    probe_user = user;
}
void hds_test_gcm_skip_tag_check(int skip) { skip_tag_check = skip; }
#define PROBE(ctx, where)                                       \
    do {                                                        \
        if (probe_fn != NULL) probe_fn(probe_user, ctx, where); \
    } while (0)
#else
#define PROBE(ctx, where) ((void)0)
#endif

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static uint64_t load64(const uint8_t *b) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | b[i];
    return v;
}

static void store64(uint8_t *b, uint64_t v) {
    int i;
    for (i = 7; i >= 0; i--) {
        b[i] = (uint8_t)v;
        v >>= 8;
    }
}

/* §6.3 Algorithm 1, z = x·y, with no branch or index that depends on x or y. */
static void gf128_mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16]) {
    uint64_t xw[2], vh = load64(y), vl = load64(y + 8), zh = 0, zl = 0;
    int w, i;
    xw[0] = load64(x);
    xw[1] = load64(x + 8);
    for (w = 0; w < 2; w++) {
        for (i = 63; i >= 0; i--) {
            uint64_t m = (uint64_t)0 - ((xw[w] >> i) & 1u);  /* x_j = 1 → all ones */
            uint64_t lsb = vl & 1u;
            zh ^= vh & m;
            zl ^= vl & m;
            vl = (vl >> 1) | (vh << 63);
            vh = (vh >> 1) ^ (((uint64_t)0 - lsb) & 0xE100000000000000ull);
        }
    }
    store64(z, zh);
    store64(z + 8, zl);
}

/* (y0, y1) ← ISW((a0, y1), (h0, h1)); ctx->a0 holds Y0 ⊕ X_i. Returns 0 or -1 (RNG). */
static int isw_mul(hds_gcm_ctx *ctx) {
    int i;
    /* Refresh the H shares: h0 ⊕ h1 is unchanged, each share is new. */
    if (hds_rng_fill(ctx->r, 16) != 0) return -1;
    for (i = 0; i < 16; i++) {
        ctx->h0[i] = (uint8_t)(ctx->h0[i] ^ ctx->r[i]);
        ctx->h1[i] = (uint8_t)(ctx->h1[i] ^ ctx->r[i]);
    }
    if (hds_rng_fill(ctx->r, 16) != 0) return -1;
    gf128_mul(ctx->a0, ctx->h1, ctx->t);
    for (i = 0; i < 16; i++) ctx->c1[i] = (uint8_t)(ctx->r[i] ^ ctx->t[i]);
    gf128_mul(ctx->y1, ctx->h0, ctx->t);
    for (i = 0; i < 16; i++) ctx->c1[i] = (uint8_t)(ctx->c1[i] ^ ctx->t[i]);
    gf128_mul(ctx->y1, ctx->h1, ctx->t);
    for (i = 0; i < 16; i++) ctx->c1[i] = (uint8_t)(ctx->c1[i] ^ ctx->t[i]);
    gf128_mul(ctx->a0, ctx->h0, ctx->t);
    for (i = 0; i < 16; i++) ctx->c0[i] = (uint8_t)(ctx->t[i] ^ ctx->r[i]);
    memcpy(ctx->y0, ctx->c0, 16);
    memcpy(ctx->y1, ctx->c1, 16);
    PROBE(ctx, "ghash-product");
    wipe(ctx->t, 16);
    wipe(ctx->r, 16);
    wipe(ctx->a0, 16);
    wipe(ctx->c0, 16);
    wipe(ctx->c1, 16);
    return 0;
}

/* Y_0 = 0 as a fresh split (m, m). */
static int ghash_init(hds_gcm_ctx *ctx) {
    if (hds_rng_fill(ctx->r, 16) != 0) return -1;
    memcpy(ctx->y0, ctx->r, 16);
    memcpy(ctx->y1, ctx->r, 16);
    wipe(ctx->r, 16);
    return 0;
}

/* §6.4 over public data zero-padded to a block multiple. */
static int ghash_update(hds_gcm_ctx *ctx, const uint8_t *data, size_t len) {
    size_t off, j;
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        for (j = 0; j < 16; j++) {
            ctx->a0[j] = (uint8_t)(ctx->y0[j] ^ (j < n ? data[off + j] : 0u));
        }
        if (isw_mul(ctx) != 0) return -1;
    }
    return 0;
}

/* [len(A)]₆₄ ‖ [len(C)]₆₄, in bits (§7.1 step 5). */
static int ghash_lengths(hds_gcm_ctx *ctx, size_t aad_len, size_t len) {
    uint8_t blk[16];
    store64(blk, (uint64_t)aad_len * 8u);
    store64(blk + 8, (uint64_t)len * 8u);
    return ghash_update(ctx, blk, 16);
}

/* H_g = CIPH_K(0¹²⁸) as shares (§6.1). */
static int hash_subkey(hds_gcm_ctx *ctx) {
    static const uint8_t zero[16] = {0};
    if (hds_maes_encrypt(&ctx->aes, zero, zero, ctx->h0, ctx->h1) != 0) return -1;
    PROBE(ctx, "hash-subkey");
    return 0;
}

/* J0 = IV ‖ 0³¹ ‖ 1 (§7.1 step 2, 96-bit IV). */
static void j0(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES]) {
    memcpy(ctx->cb, iv, HDS_GCM_IV_BYTES);
    ctx->cb[12] = 0;
    ctx->cb[13] = 0;
    ctx->cb[14] = 0;
    ctx->cb[15] = 1;
}

/* §6.2 inc_32. */
static void inc32(uint8_t cb[16]) {
    int i;
    for (i = 15; i >= 12; i--) {
        if (++cb[i] != 0) break;
    }
}

/* §6.5 GCTR_K(inc32(J0), in); the keystream shares meet only inside the XOR with the data. */
static int gctr(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *in,
                size_t len, uint8_t *out) {
    static const uint8_t zero[16] = {0};
    size_t off, j;
    j0(ctx, iv);
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        inc32(ctx->cb);
        if (hds_maes_encrypt(&ctx->aes, ctx->cb, zero, ctx->k0, ctx->k1) != 0) return -1;
        for (j = 0; j < n; j++) {
            uint8_t v = (uint8_t)(in[off + j] ^ ctx->k0[j]);
            out[off + j] = (uint8_t)(v ^ ctx->k1[j]);
        }
    }
    wipe(ctx->k0, 16);
    wipe(ctx->k1, 16);
    return 0;
}

/* GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ lengths), then T = (S0 ⊕ e0) ⊕ (S1 ⊕ e1), e = CIPH_K(J0). */
static int compute_tag(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *aad,
                       size_t aad_len, const uint8_t *c, size_t len, uint8_t tag[16]) {
    static const uint8_t zero[16] = {0};
    int i;
    if (ghash_init(ctx) != 0 || ghash_update(ctx, aad, aad_len) != 0 ||
        ghash_update(ctx, c, len) != 0 || ghash_lengths(ctx, aad_len, len) != 0) {
        return -1;
    }
    j0(ctx, iv);
    if (hds_maes_encrypt(&ctx->aes, ctx->cb, zero, ctx->k0, ctx->k1) != 0) return -1;
    for (i = 0; i < 16; i++) {
        uint8_t s0 = (uint8_t)(ctx->y0[i] ^ ctx->k0[i]);
        uint8_t s1 = (uint8_t)(ctx->y1[i] ^ ctx->k1[i]);
        tag[i] = (uint8_t)(s0 ^ s1);
    }
    wipe(ctx->k0, 16);
    wipe(ctx->k1, 16);
    wipe(ctx->y0, 16);
    wipe(ctx->y1, 16);
    return 0;
}

int hds_gcm_seal(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *aad,
                 size_t aad_len, const uint8_t *in, size_t len, uint8_t *out,
                 uint8_t tag[HDS_GCM_TAG_BYTES]) {
    if (hash_subkey(ctx) != 0 || gctr(ctx, iv, in, len, out) != 0 ||
        compute_tag(ctx, iv, aad, aad_len, out, len, tag) != 0) {
        if (len != 0) wipe(out, len);
        wipe(tag, HDS_GCM_TAG_BYTES);
        return -1;
    }
    return 0;
}

int hds_gcm_open(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *aad,
                 size_t aad_len, const uint8_t *in, size_t len, const uint8_t tag[HDS_GCM_TAG_BYTES],
                 uint8_t *out) {
    uint8_t calc[16], diff = 0;
    int i;
    if (hash_subkey(ctx) != 0 || compute_tag(ctx, iv, aad, aad_len, in, len, calc) != 0) {
        wipe(calc, sizeof calc);
        if (len != 0) wipe(out, len);
        return -1;
    }
    for (i = 0; i < 16; i++) diff = (uint8_t)(diff | (calc[i] ^ tag[i])); /* no early exit */
    wipe(calc, sizeof calc);
#ifdef HADES_TEST_HOOKS
    if (skip_tag_check) diff = 0;
#endif
    if (diff != 0) {
        if (len != 0) wipe(out, len);
        return 1;
    }
    if (gctr(ctx, iv, in, len, out) != 0) {
        if (len != 0) wipe(out, len);
        return -1;
    }
    return 0;
}
