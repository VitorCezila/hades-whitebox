/*
 * hds_gcm.h — AES-GCM (NIST SP 800-38D) over the masked AES core, with GHASH on Boolean shares
 * (docs/key-domain.md §8).
 *
 * Internal runtime API; the public entry points are HDS_Cipher_Encrypt / HDS_Cipher_Decrypt in
 * hds_engine.h, which own the key-slot lookup and the IV policy. Parameters are fixed to a 96-bit
 * IV and a 128-bit tag.
 *
 *   H_g   = CIPH_K(0¹²⁸) as shares (h0, h1), never unmasked (§6.1);
 *   GHASH = Y_i = (Y_{i−1} ⊕ X_i)·H_g with Y kept as shares (y0, y1); each product is an order-1
 *           ISW multiplication with fresh 128-bit randomness, and the H shares are refreshed before
 *           every product (§6.4);
 *   GCTR  = keystream shares (k0, k1) from the masked core, combined only as (in ⊕ k0) ⊕ k1 (§6.5);
 *   T     = (S0 ⊕ e0) ⊕ (S1 ⊕ e1) with (e0, e1) = CIPH_K(J0), the only unmasked GHASH value.
 * Open computes and checks the tag BEFORE any plaintext is produced (verify-then-decrypt).
 *
 * The GF(2¹²⁸) product is §6.3 Algorithm 1 without data-dependent branches or indices.
 *
 * No security claim is made by this file. First-order masking only; the masked core's S' table
 * is cache-visible and the compiler may reorder share XORs. Phase 4 (DCA) is the oracle.
 *
 * HADES_TEST_HOOKS (test library only):
 *   hds_test_set_gcm_probe    — callback with the whole ctx after H_g and after every GHASH
 *                               product (GHASH leak scan, key-domain §10 row 2.6);
 *   hds_test_gcm_skip_tag_check — negative control: open accepts any tag.
 */
#ifndef HADES_HDS_GCM_H
#define HADES_HDS_GCM_H

#include <stddef.h>
#include <stdint.h>

#include "hds_maes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_GCM_IV_BYTES 12
#define HDS_GCM_TAG_BYTES 16

/* Every sensitive intermediate lives here, so it can be wiped and scanned as one object. */
typedef struct {
    hds_maes_ctx aes;           /* initialized by the caller with hds_maes_init */
    uint8_t h0[16], h1[16];     /* H_g shares */
    uint8_t y0[16], y1[16];     /* GHASH state shares */
    uint8_t k0[16], k1[16];     /* keystream / CIPH_K(J0) shares */
    uint8_t a0[16];             /* ISW input share 0 (Y0 ⊕ X_i) */
    uint8_t c0[16], c1[16];     /* ISW output shares */
    uint8_t t[16];              /* ISW partial product */
    uint8_t r[16];              /* fresh randomness */
    uint8_t cb[16];             /* counter block (public) */
} hds_gcm_ctx;

/*
 * §7.1 GCM-AE: out = C (len bytes), tag = T. in and out may be the same buffer (no partial
 * overlap). Returns 0, or -1 on an RNG / core failure (out and tag are then zeroed). The caller
 * wipes ctx afterwards in every case.
 */
int hds_gcm_seal(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *aad,
                 size_t aad_len, const uint8_t *in, size_t len, uint8_t *out,
                 uint8_t tag[HDS_GCM_TAG_BYTES]);

/*
 * §7.2 GCM-AD: checks tag over (aad, in) first; only if it matches writes P (len bytes) to out.
 * in and out may be the same buffer (no partial overlap). Returns 0 (valid), 1 (tag mismatch: out
 * zeroed, no plaintext produced) or -1 (RNG / core failure: out zeroed).
 */
int hds_gcm_open(hds_gcm_ctx *ctx, const uint8_t iv[HDS_GCM_IV_BYTES], const uint8_t *aad,
                 size_t aad_len, const uint8_t *in, size_t len, const uint8_t tag[HDS_GCM_TAG_BYTES],
                 uint8_t *out);

#ifdef HADES_TEST_HOOKS
typedef void (*hds_test_gcm_probe_fn)(void *user, const hds_gcm_ctx *ctx, const char *where);
void hds_test_set_gcm_probe(hds_test_gcm_probe_fn fn, void *user);
void hds_test_gcm_skip_tag_check(int skip);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_GCM_H */
