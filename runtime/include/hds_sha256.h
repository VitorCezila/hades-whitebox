/*
 * hds_sha256.h — SHA-256 (FIPS 180-4), HMAC-SHA-256 (FIPS 198-1) and the SP 800-108r1 §4.1
 * counter-mode KDF with the HMAC-SHA-256 PRF.
 *
 * Internal runtime API, not part of the public HDS_ surface. Its callers are the self-check and
 * the seal of docs/android.md §5 (step 3.5): M = HMAC(k_sc, segments), D = SHA-256(KAT outputs),
 * W ⊕ KDF(M ‖ D, "hades/seal/v1", ∅, 8·176). Checked against the same CAVP / RFC 4231 vectors as
 * the reference and differentially against it (runtime/test/sha_test.c).
 *
 * NOT MASKED. These functions take their key in the clear. That is acceptable only for their
 * stated callers, whose keys are not working keys: k_sc is stored in .rodata and M ‖ D can be
 * recomputed by anyone holding the .so (android.md §5.4). Never call them with a key from the
 * protected domain; HMAC over a handle would need the masked path (v0.3, design.md §7).
 *
 * Constant-time in the data: no data-dependent branch or table index (only length-dependent
 * branches). Every context and intermediate block is zeroized after use. No security claim is
 * made here; Phase 4 measures.
 */
#ifndef HADES_HDS_SHA256_H
#define HADES_HDS_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_SHA256_LEN 32
#define HDS_SHA256_BLOCK 64

typedef struct {
    uint32_t s[8];       /* chaining state */
    uint64_t nbytes;     /* bytes absorbed so far */
    uint8_t buf[64];     /* partial block */
    size_t fill;         /* bytes in buf, 0..63 */
} hds_sha256_ctx;

typedef struct {
    hds_sha256_ctx h;     /* the inner hash while absorbing */
    uint8_t k_opad[64];   /* K0 ⊕ opad, kept for the outer hash */
} hds_hmac_sha256_ctx;

void hds_sha256_init(hds_sha256_ctx *c);
/* data may be NULL when len == 0. */
void hds_sha256_update(hds_sha256_ctx *c, const uint8_t *data, size_t len);
/* Writes the digest and zeroizes c. */
void hds_sha256_final(hds_sha256_ctx *c, uint8_t out[HDS_SHA256_LEN]);
void hds_sha256(const uint8_t *data, size_t len, uint8_t out[HDS_SHA256_LEN]);

/* key may be NULL when key_len == 0. */
void hds_hmac_sha256_init(hds_hmac_sha256_ctx *c, const uint8_t *key, size_t key_len);
void hds_hmac_sha256_update(hds_hmac_sha256_ctx *c, const uint8_t *data, size_t len);
/* Writes the full 32-byte MAC and zeroizes c. */
void hds_hmac_sha256_final(hds_hmac_sha256_ctx *c, uint8_t out[HDS_SHA256_LEN]);
void hds_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                     uint8_t out[HDS_SHA256_LEN]);

/*
 * SP 800-108r1 §4.1, PRF = HMAC-SHA-256, 32-bit counter BEFORE the fixed input:
 *   K(i) = HMAC(ki, [i]_32 ‖ fixed), i = 1..⌈L/256⌉, out = leftmost L = 8·out_len bits.
 * Returns 0, or -1 if out is NULL, out_len is 0 or 8·out_len >= 2^32 (out zeroed when non-NULL).
 */
int hds_kdf_ctr_hmac_sha256_raw(const uint8_t *ki, size_t ki_len, const uint8_t *fixed,
                                size_t fixed_len, uint8_t *out, size_t out_len);

/*
 * The same KDF with the fixed input Hades uses (SP 800-108r1 §4):
 *   fixed = label ‖ 0x00 ‖ context ‖ [8·out_len]_32.
 * Returns 0, or -1 as above.
 */
int hds_kdf_hmac_sha256(const uint8_t *ki, size_t ki_len, const uint8_t *label, size_t label_len,
                        const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len);

/*
 * buf ⊕= hds_kdf_hmac_sha256(ki, label, context, len): the same key stream (L = 8·len), XORed into
 * buf in place, one 32-byte block at a time, so no second buffer of len bytes is needed (the root
 * bundle unmask, docs/product.md §4). Returns 0, or -1 under the same conditions as above; on -1
 * buf is left unchanged.
 */
int hds_kdf_hmac_sha256_xor(const uint8_t *ki, size_t ki_len, const uint8_t *label,
                            size_t label_len, const uint8_t *context, size_t context_len,
                            uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_SHA256_H */
