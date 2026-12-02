/*
 * kw_ref.c — reference AES Key Wrap, RFC 3394 §2.2.1 / §2.2.2 (index-based). TEST-ONLY; see
 * kw_ref.h.
 */
#include "kw_ref.h"

#include <string.h>

static const uint8_t KW_IV[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};

/* A ^= t, t as a 64-bit big-endian integer (RFC 3394 §2.2.1 step 2: A = MSB(64, B) ^ t). */
static void xor_t(uint8_t a[8], uint64_t t)
{
    int k;
    for (k = 7; k >= 0; k--) {
        a[k] ^= (uint8_t)(t & 0xff);
        t >>= 8;
    }
}

int kw_ref_wrap(const aes_ref_ctx *ctx, const uint8_t *p, size_t p_len, uint8_t *c)
{
    uint8_t b[16];
    uint8_t *r;
    size_t n, i;
    int j;

    if (p_len % 8 != 0 || p_len < 16) {
        return -1;
    }
    n = p_len / 8;
    /* 1) Initialize: A = IV, R[i] = P[i]. R[i] lives at c + 8i. */
    memcpy(c, KW_IV, 8);
    memcpy(c + 8, p, p_len);
    r = c + 8;
    /* 2) Calculate intermediate values. */
    for (j = 0; j <= 5; j++) {
        for (i = 1; i <= n; i++) {
            memcpy(b, c, 8);
            memcpy(b + 8, r + 8 * (i - 1), 8);
            aes_ref_encrypt_block(ctx, b, b);                 /* B = AES(K, A | R[i]) */
            xor_t(b, (uint64_t)n * (uint64_t)j + (uint64_t)i); /* A = MSB(64, B) ^ t  */
            memcpy(c, b, 8);
            memcpy(r + 8 * (i - 1), b + 8, 8); /* R[i] = LSB(64, B) */
        }
    }
    /* 3) Output: C[0] = A, C[i] = R[i] — already in place. */
    return 0;
}

int kw_ref_unwrap(const aes_ref_ctx *ctx, const uint8_t *c, size_t c_len, uint8_t *p)
{
    uint8_t a[8], b[16];
    size_t n, i;
    int j;

    if (c_len % 8 != 0 || c_len < 24) {
        return -1;
    }
    n = c_len / 8 - 1;
    /* 1) Initialize: A = C[0], R[i] = C[i]. R[i] lives at p + 8(i-1). */
    memcpy(a, c, 8);
    memcpy(p, c + 8, 8 * n);
    /* 2) Compute intermediate values. */
    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {
            memcpy(b, a, 8);
            xor_t(b, (uint64_t)n * (uint64_t)j + (uint64_t)i);
            memcpy(b + 8, p + 8 * (i - 1), 8);
            aes_ref_decrypt_block(ctx, b, b); /* B = AES-1(K, (A ^ t) | R[i]) */
            memcpy(a, b, 8);
            memcpy(p + 8 * (i - 1), b + 8, 8);
        }
    }
    /* 3) Output results: integrity check A == IV (§2.2.3). */
    if (memcmp(a, KW_IV, 8) != 0) {
        memset(p, 0, 8 * n);
        return -1;
    }
    return 0;
}
