/*
 * hds_kw.c — RFC 3394 §2.2.2 unwrap (index-based) over the white-box root. See hds_kw.h.
 *
 *   A = C[0];  R[i] = C[i]
 *   for j = 5 downto 0, i = n downto 1:
 *     B = AES⁻¹_K((A ^ t) | R[i]),  t = n·j + i (64-bit big-endian)
 *     A = MSB64(B);  R[i] = LSB64(B)
 *   A == A6A6A6A6A6A6A6A6 ? P = R : error
 *
 * Equivalent to SP 800-38F §6.2 (W⁻¹ followed by the ICV1 check of KW-AD).
 */
#include "hds_kw.h"

#include <string.h>

/* SP 800-38F §5.3.1: at most 2^54 semiblocks of key data. */
#define KW_MAX_SEMIBLOCKS ((uint64_t)1 << 54)

/* Zeroizes through a volatile pointer so the stores are not elided as dead. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

int hds_kw_unwrap(const hds_root *root, const uint8_t *in, size_t in_len, uint8_t *out) {
    uint8_t a[8], b[16];
    uint8_t diff = 0;
    uint64_t n, i, t;
    int j, k;

    if (root == NULL || in == NULL || out == NULL || in_len % 8 != 0 || in_len < 24) return -1;
    n = (uint64_t)(in_len / 8 - 1);
    if (n > KW_MAX_SEMIBLOCKS) return -1;

    /* 1) Initialize: A = C[0], R[i] = C[i]; R[i] lives at out + 8(i-1). */
    memcpy(a, in, 8);
    memcpy(out, in + 8, in_len - 8);

    /* 2) Compute intermediate values. */
    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {
            t = n * (uint64_t)j + i;
            memcpy(b, a, 8);
            for (k = 7; k >= 0; k--) {
                b[k] ^= (uint8_t)(t & 0xff);
                t >>= 8;
            }
            memcpy(b + 8, out + 8 * (i - 1), 8);
            hds_root_decrypt_block(root, b, b);
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    }

    /* 3) Integrity check A == IV, without an early exit. */
    for (k = 0; k < 8; k++) diff |= (uint8_t)(a[k] ^ 0xa6);
    wipe(a, sizeof a);
    wipe(b, sizeof b);
    if (diff != 0) {
        wipe(out, in_len - 8);
        return -1;
    }
    return 0;
}
