/*
 * hds_kwm.h — AES Key Wrap (RFC 3394 §2.2.1 wrap, §2.2.2 unwrap) over the masked AES core under a
 * KEK held in a key slot (docs/key-domain.md §9.1).
 *
 * Internal runtime API, not part of the public HDS_ surface. The engine's HDS_Key_Wrap and
 * HDS_Key_UnwrapWith are the only callers in the shipped library; the test build drives it
 * directly with the CAVP KW vectors, whose plaintexts have arbitrary lengths.
 *
 * The KEK enters as an initialized hds_maes_ctx (loaded from its ê). The key data P never exists
 * in the clear here: it enters (wrap) or leaves (unwrap) as first-order Boolean shares p0 ⊕ p1.
 *
 *   wrap:   the first pass (j = 0) feeds each R_i to the cipher as shares; every cipher output B
 *           is then unmasked. B is a KW intermediate under the KEK: the later passes and the
 *           output C are functions of it, and recovering P from it requires the KEK (§9.1).
 *   unwrap: C is public; R_i is split into fresh shares at once and stays in shares end to end.
 *           Only the A half of each InvCipher output is unmasked (it is the wrap-side A).
 *
 * No security claim is made by this file: the masking is first order (hds_maes.h). Phase 4 (DCA)
 * is the oracle.
 *
 * HADES_TEST_HOOKS (test library only): hds_test_kwm_skip_icv_check makes unwrap accept any A,
 * for the key-domain §10 row 2.7 negative control.
 */
#ifndef HADES_HDS_KWM_H
#define HADES_HDS_KWM_H

#include <stddef.h>
#include <stdint.h>

#include "hds_maes.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Wraps P = p0 ⊕ p1 (p_len bytes: a multiple of 8, at least 16) into c (p_len + 8 bytes, the
 * standard RFC 3394 ciphertext), default IV A6A6A6A6A6A6A6A6. p0 and p1 are read only. c must not
 * overlap p0 or p1.
 *
 * Returns 0, or -1 on a bad argument (c not written) or a cipher/RNG failure (c zeroed).
 */
int hds_kwm_wrap(hds_maes_ctx *kek, const uint8_t *p0, const uint8_t *p1, size_t p_len,
                 uint8_t *c);

/*
 * Unwraps c (c_len bytes: a multiple of 8, at least 24) into shares p0 ⊕ p1 = P (c_len − 8 bytes
 * each). p0 and p1 must not overlap c or each other.
 *
 * Returns 0 if the integrity check passes; 1 on an integrity failure (p0 and p1 zeroed); -1 on a
 * bad argument (nothing written) or a cipher/RNG failure (p0 and p1 zeroed). The A check runs
 * after every R has been computed, without an early exit.
 */
int hds_kwm_unwrap(hds_maes_ctx *kek, const uint8_t *c, size_t c_len, uint8_t *p0, uint8_t *p1);

#ifdef HADES_TEST_HOOKS
/* Negative control (key-domain §10 row 2.7): nonzero makes unwrap accept any final A. */
void hds_test_kwm_skip_icv_check(int skip);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_KWM_H */
