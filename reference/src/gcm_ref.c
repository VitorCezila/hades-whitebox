/*
 * gcm_ref.c — reference AES-GCM, NIST SP 800-38D. See gcm_ref.h.
 *
 * Bit order (§6.1, §6.3): a block is a string x_0 x_1 ... x_127, with x_0 the most significant
 * bit of byte 0. In GF(2^128), x_0 is the coefficient of 1 and x_127 the coefficient of x^127,
 * so "rightshift" moves every bit to a higher index.
 */
#include "gcm_ref.h"

#include <string.h>

/* §6.3 Algorithm 1: Z = X * Y in GF(2^128), R = 11100001 || 0^120. */
static void gf_mult(const uint8_t x[16], const uint8_t y[16], uint8_t z[16])
{
    uint8_t zz[16] = {0};
    uint8_t v[16];
    int i, j;

    memcpy(v, y, 16); /* step 2: V_0 = Y */
    for (i = 0; i < 128; i++) {
        uint8_t lsb;
        if ((x[i / 8] >> (7 - i % 8)) & 1) { /* step 3: Z_{i+1} = Z_i XOR V_i if x_i = 1 */
            for (j = 0; j < 16; j++) {
                zz[j] ^= v[j];
            }
        }
        lsb = (uint8_t)(v[15] & 1); /* LSB_1(V_i) = bit 127 */
        for (j = 15; j > 0; j--) {  /* V_i >> 1 */
            v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        }
        v[0] >>= 1;
        if (lsb) {
            v[0] ^= 0xe1; /* XOR R */
        }
    }
    memcpy(z, zz, 16);
}

/* §6.4 GHASH over data zero-padded to a block multiple: Y_i = (Y_{i-1} XOR X_i) * H. */
static void ghash_update(const uint8_t h[16], uint8_t y[16], const uint8_t *data, size_t len)
{
    size_t off, j;
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        for (j = 0; j < n; j++) {
            y[j] ^= data[off + j];
        }
        gf_mult(y, h, y);
    }
}

/* [len_a]_64 || [len_b]_64, lengths in bits. */
static void ghash_lengths(const uint8_t h[16], uint8_t y[16], size_t len_a, size_t len_b)
{
    uint8_t block[16];
    uint64_t a = (uint64_t)len_a * 8, b = (uint64_t)len_b * 8;
    int i;
    for (i = 0; i < 8; i++) {
        block[7 - i] = (uint8_t)(a >> (8 * i));
        block[15 - i] = (uint8_t)(b >> (8 * i));
    }
    ghash_update(h, y, block, 16);
}

/* §6.2 inc_32: increment the rightmost 32 bits mod 2^32. */
static void inc32(uint8_t cb[16])
{
    int i;
    for (i = 15; i >= 12; i--) {
        if (++cb[i] != 0) {
            break;
        }
    }
}

/* §6.5 GCTR_K(ICB, X); in and out may be the same buffer. */
static void gctr(const aes_ref_ctx *ctx, const uint8_t icb[16], const uint8_t *in, size_t len,
                 uint8_t *out)
{
    uint8_t cb[16], ks[16];
    size_t off, j;
    memcpy(cb, icb, 16);
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        aes_ref_encrypt_block(ctx, cb, ks);
        for (j = 0; j < n; j++) {
            out[off + j] = (uint8_t)(in[off + j] ^ ks[j]);
        }
        inc32(cb);
    }
}

static int valid_params(size_t iv_len, size_t tag_len)
{
    return iv_len >= 1 && (tag_len == 4 || tag_len == 8 || (tag_len >= 12 && tag_len <= 16));
}

/* §7.1 steps 1-2: H = CIPH_K(0^128), J0. */
static void setup(const aes_ref_ctx *ctx, const uint8_t *iv, size_t iv_len, uint8_t h[16],
                  uint8_t j0[16])
{
    static const uint8_t zero[16] = {0};
    aes_ref_encrypt_block(ctx, zero, h);
    if (iv_len == 12) { /* J0 = IV || 0^31 || 1 */
        memcpy(j0, iv, 12);
        j0[12] = j0[13] = j0[14] = 0;
        j0[15] = 1;
    } else { /* J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64) */
        memset(j0, 0, 16);
        ghash_update(h, j0, iv, iv_len);
        ghash_lengths(h, j0, 0, iv_len);
    }
}

/* §7.1 steps 5-6: T = MSB_t(GCTR_K(J0, S)), S = GHASH_H(A || 0^v || C || 0^u || [len]s). */
static void compute_tag(const aes_ref_ctx *ctx, const uint8_t h[16], const uint8_t j0[16],
                        const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
                        uint8_t full_tag[16])
{
    uint8_t s[16] = {0};
    ghash_update(h, s, aad, aad_len);
    ghash_update(h, s, ct, ct_len);
    ghash_lengths(h, s, aad_len, ct_len);
    gctr(ctx, j0, s, 16, full_tag);
}

int gcm_ref_encrypt(const aes_ref_ctx *ctx, const uint8_t *iv, size_t iv_len, const uint8_t *aad,
                    size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t *tag,
                    size_t tag_len)
{
    uint8_t h[16], j0[16], cb[16], t[16];
    if (!valid_params(iv_len, tag_len)) {
        return -1;
    }
    setup(ctx, iv, iv_len, h, j0);
    memcpy(cb, j0, 16);
    inc32(cb);
    gctr(ctx, cb, pt, pt_len, ct); /* step 3: C = GCTR_K(inc_32(J0), P) */
    compute_tag(ctx, h, j0, aad, aad_len, ct, pt_len, t);
    memcpy(tag, t, tag_len);
    return 0;
}

int gcm_ref_decrypt(const aes_ref_ctx *ctx, const uint8_t *iv, size_t iv_len, const uint8_t *aad,
                    size_t aad_len, const uint8_t *ct, size_t ct_len, const uint8_t *tag,
                    size_t tag_len, uint8_t *pt)
{
    uint8_t h[16], j0[16], cb[16], t[16];
    uint8_t diff = 0;
    size_t i;
    if (!valid_params(iv_len, tag_len)) {
        if (pt != NULL && ct_len > 0) {
            memset(pt, 0, ct_len);
        }
        return -1;
    }
    setup(ctx, iv, iv_len, h, j0);
    /* §7.2 steps 5-8: T' is computed over C before any plaintext is written, so pt may alias ct
     * and nothing is released when the tag is wrong. */
    compute_tag(ctx, h, j0, aad, aad_len, ct, ct_len, t);
    for (i = 0; i < tag_len; i++) {
        diff |= (uint8_t)(t[i] ^ tag[i]);
    }
    if (diff != 0) {
        if (ct_len > 0) {
            memset(pt, 0, ct_len);
        }
        return -1;
    }
    memcpy(cb, j0, 16);
    inc32(cb);
    gctr(ctx, cb, ct, ct_len, pt); /* step 4: P = GCTR_K(inc_32(J0), C) */
    return 0;
}
