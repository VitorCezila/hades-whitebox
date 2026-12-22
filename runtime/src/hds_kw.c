/*
 * hds_kw.c — RFC 3394 §2.2.2 unwrap (index-based) over the white-box root v3. See hds_kw.h.
 *
 *   Â = G(C[0]);  Ê(R[i]) = Ê(C[i])                    (C is public ciphertext)
 *   for j = 5 downto 0, i = n downto 1:
 *     B = Root''((Â ^ L·t) | Ê(R[i])),  t = n·j + i (64-bit big-endian)
 *       = (G(MSB64(AES⁻¹_K((A ^ t) | R[i]))), Ê(LSB64(AES⁻¹_K(...))))
 *     Â = MSB64(B);  Ê(R[i]) = LSB64(B)
 *   Â == G(A6A6A6A6A6A6A6A6) ? out = Ê(P) : error
 *
 * Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y))), Ĝ = G = L·x on bytes 0..7 and E_{b−8} on b ∈ 8..15
 * (docs/harden.md §2). G is linear, so Â ^ L·t = G(A ^ t): the A half is held only as Â = G(A), and
 * the clear A (like the clear R, held only as Ê(R)) is never formed here. Equivalent to SP 800-38F
 * §6.2 (W⁻¹ followed by the ICV1 check of KW-AD).
 *
 * Two R-seedings share this one loop (docs/harden.md §3):
 *   r_pre_encoded = 0 (Model A, hds_kw_unwrap): `in` is standard RFC 3394 ciphertext, so the glue
 *     applies E to each R-half, Ê(R[i]) = Ê(C[i]); `dom` is required.
 *   r_pre_encoded = 1 (provision, hds_kw_unwrap_preenc): the backend already delivered the R-halves
 *     as Ê(C[i]) (it holds E, which has left the image), so the glue copies them as they are and
 *     needs no `dom`. The A-half, the loop and the ICV are identical either way.
 */
#include "hds_kw.h"

#include <string.h>

#include "hds_ai.h"

/* SP 800-38F §5.3.1: at most 2^54 semiblocks of key data. */
#define KW_MAX_SEMIBLOCKS ((uint64_t)1 << 54)

/* Zeroizes through a volatile pointer so the stores are not elided as dead. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static int kw_unwrap_core(const hds_root *root, const hds_domain *dom, const uint8_t *in,
                          size_t in_len, uint8_t *out, int r_pre_encoded) {
    uint8_t a[8], b[16], tb[8], lt[8], ga6[8];
    static const uint8_t A6[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};
    uint8_t diff = 0;
    uint64_t n, i, t;
    size_t q;
    int j, k;

    if (root == NULL || in == NULL || out == NULL || in_len % 8 != 0 || in_len < 24) {
        return -1;
    }
    if (!r_pre_encoded && dom == NULL) return -1;
    n = (uint64_t)(in_len / 8 - 1);
    if (n > KW_MAX_SEMIBLOCKS) return -1;

    /* 1) Initialize: Â = G(C[0]); Ê(R[i]) = Ê(C[i]) lives at out + 8(i-1). Byte q of the key data is
     *    at position q mod 8 of its semiblock, i.e. root byte 8 + (q mod 8). With r_pre_encoded the
     *    R-halves of `in` already carry Ê, so they are copied without applying E. */
    hds_root_apply_g(root, in, a);
    if (r_pre_encoded) {
        memcpy(out, in + 8, in_len - 8);
    } else {
        for (q = 0; q < in_len - 8; q++) {
            out[q] = (uint8_t)(hds_gf2_mul8(dom->a[q % 8u], in[8 + q]) ^ dom->c[q % 8u]);
        }
    }

    /* 2) Compute intermediate values; A stays under G and R under Ê throughout. */
    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {
            t = n * (uint64_t)j + i;
            for (k = 7; k >= 0; k--) {
                tb[k] = (uint8_t)(t & 0xff); /* t as a 64-bit big-endian counter block */
                t >>= 8;
            }
            hds_root_apply_g(root, tb, lt); /* L·t (public), so Â ^ L·t = G(A ^ t) */
            for (k = 0; k < 8; k++) b[k] = (uint8_t)(a[k] ^ lt[k]);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            hds_root_decrypt_block(root, b, b);
            memcpy(a, b, 8); /* Â ← G(A') */
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    }

    /* 3) Integrity check Â == G(IV), without an early exit. */
    hds_root_apply_g(root, A6, ga6);
    for (k = 0; k < 8; k++) diff |= (uint8_t)(a[k] ^ ga6[k]);
    wipe(a, sizeof a);
    wipe(b, sizeof b);
    wipe(tb, sizeof tb);
    wipe(lt, sizeof lt);
    wipe(ga6, sizeof ga6);
    if (diff != 0) {
        wipe(out, in_len - 8);
        return -1;
    }
    return 0;
}

HDS_AI_GUARDED int hds_kw_unwrap(const hds_root *root, const hds_domain *dom, const uint8_t *in, size_t in_len,
                  uint8_t *out) {
    return kw_unwrap_core(root, dom, in, in_len, out, 0);
}

int hds_kw_unwrap_preenc(const hds_root *root, const uint8_t *in, size_t in_len, uint8_t *out) {
    return kw_unwrap_core(root, NULL, in, in_len, out, 1);
}
