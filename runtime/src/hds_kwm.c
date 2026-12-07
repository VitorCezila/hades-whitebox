/*
 * hds_kwm.c — RFC 3394 key wrap over the masked AES core. See hds_kwm.h; spec:
 * docs/key-domain.md §9.1, RFC 3394 §2.2.1 / §2.2.2 (index-based form), default IV §2.2.3.1.
 *
 * Wrap (n = p_len / 8):
 *   A = IV
 *   for j = 0..5, i = 1..n:
 *     (B0, B1) = CIPH_kek((A ‖ R_i^0), (0 ‖ R_i^1))   R_i = (P_i^0, P_i^1) on j = 0, (C_i, 0) after
 *     B = B0 ⊕ B1;  A = MSB64(B) ⊕ t,  t = n·j + i;  C_i = LSB64(B)
 *   C_0 = A
 *
 * Unwrap:
 *   A = C_0;  R_i = (C_i ⊕ r_i, r_i), r fresh
 *   for j = 5..0, i = n..1:
 *     (B0, B1) = CIPH⁻¹_kek(((A ⊕ t) ‖ R_i^0), (0 ‖ R_i^1))
 *     A = MSB64(B0) ⊕ MSB64(B1);  R_i = (LSB64(B0), LSB64(B1))
 *   A == IV ? P = R as shares : integrity failure
 *
 * The share inputs meet only inside hds_maes_*, which folds fresh randomness in before combining
 * them (hds_maes.c begin_block).
 */
#include "hds_kwm.h"

#include <string.h>

#include "hds_rng.h"

/* SP 800-38F §5.3.1: at most 2^54 semiblocks of key data. */
#define KW_MAX_SEMIBLOCKS ((uint64_t)1 << 54)

static const uint8_t KW_IV[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};

#ifdef HADES_TEST_HOOKS
static int skip_icv_check = 0;
void hds_test_kwm_skip_icv_check(int skip) { skip_icv_check = skip; }
#endif

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* a ^= t as a 64-bit big-endian integer. */
static void xor_t(uint8_t a[8], uint64_t t) {
    int k;
    for (k = 7; k >= 0; k--) {
        a[k] ^= (uint8_t)(t & 0xff);
        t >>= 8;
    }
}

int hds_kwm_wrap(hds_maes_ctx *kek, const uint8_t *p0, const uint8_t *p1, size_t p_len,
                 uint8_t *c) {
    uint8_t a[8], b0[16], b1[16];
    uint64_t n, i;
    int j, k, rc = 0;

    if (kek == NULL || p0 == NULL || p1 == NULL || c == NULL || p_len % 8 != 0 || p_len < 16) {
        return -1;
    }
    n = (uint64_t)(p_len / 8);
    if (n > KW_MAX_SEMIBLOCKS) return -1;

    memcpy(a, KW_IV, 8);
    for (j = 0; j <= 5 && rc == 0; j++) {
        for (i = 1; i <= n; i++) {
            size_t off = (size_t)(8 * (i - 1));
            memcpy(b0, a, 8);
            memset(b1, 0, 8);
            if (j == 0) {
                memcpy(b0 + 8, p0 + off, 8);
                memcpy(b1 + 8, p1 + off, 8);
            } else {
                memcpy(b0 + 8, c + 8 + off, 8);
                memset(b1 + 8, 0, 8);
            }
            if (hds_maes_encrypt(kek, b0, b1, b0, b1) != 0) {
                rc = -1;
                break;
            }
            /* B is a KW intermediate under the KEK: unmasked by design (key-domain §9.1). */
            for (k = 0; k < 16; k++) b0[k] = (uint8_t)(b0[k] ^ b1[k]);
            memcpy(a, b0, 8);
            xor_t(a, n * (uint64_t)j + i);
            memcpy(c + 8 + off, b0 + 8, 8);
        }
    }
    if (rc == 0) {
        memcpy(c, a, 8);
    } else {
        wipe(c, p_len + 8);
    }
    wipe(a, sizeof a);
    wipe(b0, sizeof b0);
    wipe(b1, sizeof b1);
    return rc;
}

int hds_kwm_unwrap(hds_maes_ctx *kek, const uint8_t *c, size_t c_len, uint8_t *p0, uint8_t *p1) {
    uint8_t a[8], b0[16], b1[16];
    uint8_t diff = 0;
    uint64_t n, i;
    size_t q, p_len;
    int j, k, rc = 0;

    if (kek == NULL || c == NULL || p0 == NULL || p1 == NULL || c_len % 8 != 0 || c_len < 24) {
        return -1;
    }
    n = (uint64_t)(c_len / 8 - 1);
    if (n > KW_MAX_SEMIBLOCKS) return -1;
    p_len = c_len - 8;

    /* R_i = (C_i ⊕ r_i, r_i): fresh shares of the public ciphertext. */
    memcpy(a, c, 8);
    if (hds_rng_fill(p1, p_len) != 0) {
        rc = -1;
    } else {
        for (q = 0; q < p_len; q++) p0[q] = (uint8_t)(c[8 + q] ^ p1[q]);
    }

    for (j = 5; j >= 0 && rc == 0; j--) {
        for (i = n; i >= 1; i--) {
            size_t off = (size_t)(8 * (i - 1));
            memcpy(b0, a, 8);
            xor_t(b0, n * (uint64_t)j + i);
            memset(b1, 0, 8);
            memcpy(b0 + 8, p0 + off, 8);
            memcpy(b1 + 8, p1 + off, 8);
            if (hds_maes_decrypt(kek, b0, b1, b0, b1) != 0) {
                rc = -1;
                break;
            }
            for (k = 0; k < 8; k++) a[k] = (uint8_t)(b0[k] ^ b1[k]); /* only the A half */
            memcpy(p0 + off, b0 + 8, 8);
            memcpy(p1 + off, b1 + 8, 8);
        }
    }

    /* Integrity check A == IV, without an early exit. */
    for (k = 0; k < 8; k++) diff |= (uint8_t)(a[k] ^ KW_IV[k]);
#ifdef HADES_TEST_HOOKS
    if (skip_icv_check) diff = 0;
#endif
    if (rc == 0 && diff != 0) rc = 1;
    if (rc != 0) {
        wipe(p0, p_len);
        wipe(p1, p_len);
    }
    wipe(a, sizeof a);
    wipe(b0, sizeof b0);
    wipe(b1, sizeof b1);
    return rc;
}
