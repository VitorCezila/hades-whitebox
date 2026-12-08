/*
 * kdf_ref.h — reference KDF in counter mode (NIST SP 800-108r1 §4.1) with the HMAC-SHA-256 PRF,
 * part of the Hades CORRECTNESS ORACLE.
 *
 * Test infrastructure, not library surface; MUST NEVER be linked into the shipped .so. Checked
 * against NIST CAVP KDFCTR_gen.rsp, [PRF=HMAC_SHA256] [CTRLOCATION=BEFORE_FIXED], every RLEN
 * (reference/test/kdf_kat.c). It is the expected answer for the runtime KDF behind the seal of
 * docs/android.md §5.3.
 *
 *   h = 256, n = ⌈L/h⌉ (n <= 2^r - 1),
 *   K(i) = PRF(K_I, [i]_r ‖ FixedInput),  i = 1..n,
 *   K_O  = the leftmost L bits of K(1) ‖ … ‖ K(n).
 *
 * Only whole-byte outputs (L a multiple of 8): out_len is L/8.
 *
 * The labelled form is the SP 800-108r1 §4 fixed-input encoding Hades uses:
 *   FixedInput = Label ‖ 0x00 ‖ Context ‖ [L]_32   (L in bits, big-endian), r = 32.
 */
#ifndef HADES_KDF_REF_H
#define HADES_KDF_REF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Raw counter mode: r = rlen_bits (8, 16, 24 or 32) bits of counter before `fixed`.
 * Returns 0, or -1 if rlen_bits is unsupported, out_len is 0, or n = ⌈8·out_len/256⌉ > 2^r - 1
 * (out is then zeroed when non-NULL).
 */
int kdf_ctr_hmac_sha256_ref(const uint8_t *ki, size_t ki_len, unsigned rlen_bits,
                            const uint8_t *fixed, size_t fixed_len, uint8_t *out, size_t out_len);

/*
 * Labelled form (r = 32): FixedInput = label ‖ 0x00 ‖ context ‖ [8·out_len]_32.
 * Returns 0, or -1 as above, or if 8·out_len does not fit in 32 bits.
 */
int kdf_hmac_sha256_ref(const uint8_t *ki, size_t ki_len, const uint8_t *label, size_t label_len,
                        const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* HADES_KDF_REF_H */
