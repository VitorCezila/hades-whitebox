/*
 * hds_maes.h — masked software AES-128/256 over an encoded working key (docs/key-domain.md §5).
 *
 * Internal runtime API. The key enters as ê (hds_domain.h) and is converted straight to Boolean
 * shares; the clear key, the clear round keys and the clear state are never stored. FIPS-197 §5.1
 * Cipher, §5.3 InvCipher and §5.2 KeyExpansion (Nk = 4 / 8), first-order Boolean masking:
 *   - every round-key byte and state byte is a pair (s0, s1) with s0 ⊕ s1 = value;
 *   - linear steps act share-wise; SubBytes uses a per-block recomputed table
 *     S'[x ⊕ m_in] = S[x] ⊕ m_out with fresh m_in, m_out (Messerges 2000; Herbst et al. 2006);
 *   - the round-key shares are re-randomized before every block.
 *
 * Blocks enter as shares (in0 ⊕ in1; pass in1 = all zero for a public input) and leave as shares.
 * hds_maes_unmask combines shares; callers use it only for values that are public anyway.
 *
 * No security claim is made by this file. One mask pair per block is first-order only: second-
 * order and collision attacks are expected to work, S' lookups are cache-timing visible, and the
 * compiler may reorder XORs. Phase 4 (DCA) is the oracle.
 *
 * HADES_TEST_HOOKS (test library only): hds_test_set_probe registers a callback that receives the
 * whole context after init, after every round and after every block — the leak scan of
 * key-domain §10 row 2.3.
 */
#ifndef HADES_HDS_MAES_H
#define HADES_HDS_MAES_H

#include <stddef.h>
#include <stdint.h>

#include "hds_domain.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_MAES_BLOCK 16
#define HDS_MAES_MAX_ROUNDS 14
#define HDS_MAES_RK_LEN (16 * (HDS_MAES_MAX_ROUNDS + 1)) /* 240 */

/* Every sensitive intermediate lives here (shares only), so it can be wiped and scanned. */
typedef struct {
    int nr;                            /* 10 or 14; 0 = not initialized */
    uint8_t rk0[HDS_MAES_RK_LEN];      /* round keys, share 0 (FIPS-197 word order, bytes) */
    uint8_t rk1[HDS_MAES_RK_LEN];      /* round keys, share 1 */
    uint8_t s0[HDS_MAES_BLOCK];        /* state, share 0 */
    uint8_t s1[HDS_MAES_BLOCK];        /* state, share 1 */
    uint8_t sbox[256];                 /* masked S' / InvS' table of the current block */
    uint8_t m_in, m_out;               /* current S-box masks */
    uint8_t rnd[HDS_MAES_RK_LEN];      /* fresh randomness scratch */
} hds_maes_ctx;

/* Loads the key from ê (key_len 16 or 32). Returns 0, or -1 on a bad length or an RNG failure
 * (ctx is then wiped). */
int hds_maes_init(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *e, size_t key_len);

/* FIPS-197 Cipher / InvCipher on one block given as shares; output as shares. Any buffers may
 * alias. Returns 0, or -1 on an uninitialized ctx or RNG failure (outputs zeroed). */
int hds_maes_encrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                     uint8_t out0[16], uint8_t out1[16]);
int hds_maes_decrypt(hds_maes_ctx *ctx, const uint8_t in0[16], const uint8_t in1[16],
                     uint8_t out0[16], uint8_t out1[16]);

/* out = s0 ⊕ s1. Only for values that are public anyway (ciphertext, final tags). */
void hds_maes_unmask(const uint8_t s0[16], const uint8_t s1[16], uint8_t out[16]);

/* Zeroizes the whole context. */
void hds_maes_wipe(hds_maes_ctx *ctx);

#ifdef HADES_TEST_HOOKS
typedef void (*hds_test_probe_fn)(void *user, const hds_maes_ctx *ctx, const char *where);
void hds_test_set_probe(hds_test_probe_fn fn, void *user);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_MAES_H */
