/*
 * hds_kw.c — RFC 3394 §2.2.2 unwrap (index-based) over the white-box root v2. See hds_kw.h.
 *
 *   A = C[0];  Ê(R[i]) = Ê(C[i])                       (C is public ciphertext)
 *   for j = 5 downto 0, i = n downto 1:
 *     B = Root'((A ^ t) | Ê(R[i])),  t = n·j + i (64-bit big-endian)
 *       = (MSB64(AES⁻¹_K((A ^ t) | R[i])), Ê(LSB64(AES⁻¹_K(...))))
 *     A = MSB64(B);  Ê(R[i]) = LSB64(B)
 *   A == A6A6A6A6A6A6A6A6 ? out = Ê(P) : error
 *
 * Root'(y) = Ê(InvCipher_K(Ê⁻¹(y))), Ê = identity on bytes 0..7 and E_{b−8} on b ∈ 8..15
 * (docs/key-domain.md §4). By induction every R value is held only as Ê(R): the clear R is never
 * formed here. Equivalent to SP 800-38F §6.2 (W⁻¹ followed by the ICV1 check of KW-AD).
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

int hds_kw_unwrap(const hds_root *root, const hds_domain *dom, const uint8_t *in, size_t in_len,
                  uint8_t *out) {
    uint8_t a[8], b[16];
    uint8_t diff = 0;
    uint64_t n, i, t;
    size_t q;
    int j, k;

    if (root == NULL || dom == NULL || in == NULL || out == NULL || in_len % 8 != 0 || in_len < 24) {
        return -1;
    }
    n = (uint64_t)(in_len / 8 - 1);
    if (n > KW_MAX_SEMIBLOCKS) return -1;

    /* 1) Initialize: A = C[0]; Ê(R[i]) = Ê(C[i]) lives at out + 8(i-1). Byte q of the key data is
     *    at position q mod 8 of its semiblock, i.e. root byte 8 + (q mod 8). */
    memcpy(a, in, 8);
    for (q = 0; q < in_len - 8; q++) {
        out[q] = (uint8_t)(hds_gf2_mul8(dom->a[q % 8u], in[8 + q]) ^ dom->c[q % 8u]);
    }

    /* 2) Compute intermediate values; R stays under Ê throughout. */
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
