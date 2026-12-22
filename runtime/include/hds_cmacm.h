/*
 * hds_cmacm.h — AES-CMAC (NIST SP 800-38B §6.1 subkeys, §6.2 generation, §6.3 verification) over
 * the masked AES core (docs/key-domain.md §9.2).
 *
 * Internal runtime API, not part of the public HDS_ surface. In the shipped library its only
 * caller is the engine's HDS1 import/export, under the data-seed MAC key k_mac held as ê_mac. The
 * test build drives it directly with SP 800-38B App. D and the CAVP CMAC vectors (any key, any
 * message length).
 *
 * The key enters as an initialized hds_maes_ctx (loaded from its ê); k is never formed. Every
 * secret intermediate is a pair of first-order Boolean shares:
 *   - L = CIPH_K(0¹²⁸) leaves the core as shares (l0, l1);
 *   - dbl(X) = (X ≪ 1) ⊕ (msb(X)·R_128) is GF(2)-linear, so K1 = dbl(L) and K2 = dbl(K1) are
 *     computed share by share (branch-free select on the msb);
 *   - the message is public (the HDS1 bytes) and is XORed into share 0 of the chain value;
 *     K1 / K2 are XORed share-wise into the last block.
 * Generate unmasks only the final tag (public). Verify never forms T alone: it folds
 * (t0 ⊕ T_given) ⊕ t1 into one OR over tlen bytes, with no early exit. The last XOR still yields
 * T ⊕ T_given, so a debugger at that point learns T (key-domain §9.2 honest limit).
 *
 * No security claim is made by this file: the masking is first order (hds_maes.h). Phase 4 (DCA)
 * is the oracle.
 *
 * HADES_TEST_HOOKS (test library only): a probe that receives the CMAC share state after the
 * subkeys and after every block (leak scan), and hds_test_cmacm_skip_compare, which makes verify
 * accept any tag (key-domain §10 row 2.8 negative control).
 */
#ifndef HADES_HDS_CMACM_H
#define HADES_HDS_CMACM_H

#include <stddef.h>
#include <stdint.h>

#include "hds_maes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_CMAC_TAG_LEN 16

/* The CMAC share state (exposed only so the test probe can scan it). */
typedef struct {
    uint8_t k1_0[16], k1_1[16]; /* K1 shares */
    uint8_t k2_0[16], k2_1[16]; /* K2 shares */
    uint8_t c0[16], c1[16];     /* chain value C_i shares; L before the subkeys are derived */
    uint8_t in0[16], in1[16];   /* next cipher input shares */
} hds_cmacm_state;

/*
 * The two Boolean shares of the full 16-byte tag: t0 ⊕ t1 = CMAC_K(msg), left masked (neither share
 * is the tag). msg may be NULL when len == 0; the outputs must not overlap. Returns 0, or -1 on a
 * bad argument or a cipher/RNG failure (t0, t1 zeroed). This is the one CMAC implementation;
 * generate and verify, and the HDS1 verify decoys (docs/harden.md §8), all go through it.
 */
int hds_cmacm_shares(hds_maes_ctx *key, const uint8_t *msg, size_t len, uint8_t t0[16],
                     uint8_t t1[16]);

/*
 * tag = CMAC_K(msg), the full 16 bytes (callers truncate to MSB_tlen). msg may be NULL when
 * len == 0. Returns 0, or -1 on a bad argument or a cipher/RNG failure (tag zeroed when non-NULL).
 */
int hds_cmacm_generate(hds_maes_ctx *key, const uint8_t *msg, size_t len,
                       uint8_t tag[HDS_CMAC_TAG_LEN]);

/*
 * §6.3: checks tag (tlen bytes, 1..16) against MSB_tlen(CMAC_K(msg)) in constant time.
 * Returns 0 if valid, 1 if invalid, -1 on a bad argument or a cipher/RNG failure.
 */
int hds_cmacm_verify(hds_maes_ctx *key, const uint8_t *msg, size_t len, const uint8_t *tag,
                     size_t tlen);

#ifdef HADES_TEST_HOOKS
typedef void (*hds_test_cmacm_probe_fn)(void *user, const hds_cmacm_state *st, const char *where);
void hds_test_set_cmacm_probe(hds_test_cmacm_probe_fn fn, void *user);
/* Negative control (key-domain §10 row 2.8): nonzero makes verify accept any tag. */
void hds_test_cmacm_skip_compare(int skip);
/* The current skip_compare flag, so the engine's decoyed verify (hds_engine.c) honours the same
 * control as hds_cmacm_verify (it folds the tag shares itself and cannot call verify). */
int hds_test_cmacm_skip_compare_active(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_CMACM_H */
