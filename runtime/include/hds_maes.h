/*
 * hds_maes.h — masked software AES-128/256 over an encoded working key (docs/key-domain.md §5).
 *
 * Internal runtime API. The key enters as ê (hds_domain.h) and is converted straight to Boolean
 * shares; the clear key, the clear round keys and the clear state are never stored. FIPS-197 §5.1
 * Cipher, §5.3 InvCipher and §5.2 KeyExpansion (Nk = 4 / 8), first-order Boolean masking:
 *   - every round-key byte and state byte is a pair (s0, s1) with s0 ⊕ s1 = value;
 *   - the round-key shares are re-randomized before every block;
 *   - per round slot (docs/harden.md §6, step 5.6): a fresh table S'[x ⊕ m_in] = S[x] ⊕ m_out
 *     (Messerges 2000; Herbst et al. 2006), a per-byte remask after SubBytes, a fresh byte order for
 *     SubBytes/AddRoundKey and column order for MixColumns (Veyrat-Charvillon et al. 2012), and
 *     HDS_MAES_DUMMY branch-free dummy rounds per block at random slots.
 *
 * Blocks enter as shares (in0 ⊕ in1; pass in1 = all zero for a public input) and leave as shares.
 * hds_maes_unmask combines shares; callers use it only for values that are public anyway.
 *
 * No security claim is made by this file. It is first-order masking; every random value is loaded
 * from memory and visible in a full trace (harden.md §6, white-box limit); S' lookups are
 * cache-timing visible; the compiler may reorder XORs. The attack suite is the oracle.
 *
 * HADES_TEST_HOOKS (test library only): hds_test_set_probe registers a callback that receives the
 * whole context after init, after every SubBytes ("sub"), after every round slot ("slot") and at
 * block output — the leak scans of key-domain §10 row 2.3 and harden.md §11 row 5.6.
 * hds_test_maes_config selects the 5.2 core (the attack "before"), the dummy count, the table
 * period and negative-control flags at run time.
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
#define HDS_MAES_MAX_DUMMY 8
#define HDS_MAES_MAX_SLOTS (HDS_MAES_MAX_ROUNDS + HDS_MAES_MAX_DUMMY)
#define HDS_MAES_POOL 1024 /* per-block randomness pool */

/* Every sensitive intermediate lives here (shares only), so it can be wiped and scanned. */
typedef struct {
    int nr;                            /* 10 or 14; 0 = not initialized */
    uint8_t rk0[HDS_MAES_RK_LEN];      /* round keys, share 0 (FIPS-197 word order, bytes) */
    uint8_t rk1[HDS_MAES_RK_LEN];      /* round keys, share 1 */
    uint8_t s0[HDS_MAES_BLOCK];        /* working state W of the slot, share 0 (5.2 core: the state) */
    uint8_t s1[HDS_MAES_BLOCK];        /* working state W, share 1 */
    uint8_t r0[HDS_MAES_BLOCK];        /* real state R, share 0 */
    uint8_t r1[HDS_MAES_BLOCK];        /* real state R, share 1 */
    uint8_t q0[HDS_MAES_BLOCK];        /* dummy state Q, share 0 */
    uint8_t q1[HDS_MAES_BLOCK];        /* dummy state Q, share 1 */
    uint8_t k0[HDS_MAES_BLOCK];        /* the slot's round key, share 0 */
    uint8_t k1[HDS_MAES_BLOCK];        /* the slot's round key, share 1 */
    uint8_t kd0[HDS_MAES_BLOCK];       /* dummy round key K_d, share 0 */
    uint8_t kd1[HDS_MAES_BLOCK];       /* dummy round key K_d, share 1 */
    uint8_t sbox[256];                 /* masked S' / InvS' table of the current slot */
    uint8_t m_in, m_out;               /* current S-box masks */
    uint8_t perm[HDS_MAES_BLOCK];      /* byte order of the slot */
    uint8_t cperm[4];                  /* column order of the slot */
    uint8_t sigma[HDS_MAES_MAX_SLOTS]; /* 0xFF = real slot, 0x00 = dummy */
    int rng_err;                       /* sticky: a pool refill failed in this block */
    unsigned pool_pos;
    uint8_t pool[HDS_MAES_POOL];       /* per-block randomness */
    uint8_t rnd[HDS_MAES_RK_LEN];      /* fresh randomness scratch (key expansion, 5.2 core) */
} hds_maes_ctx;

/* Loads the key from ê (key_len 16 or 32). Returns 0, or -1 on a bad length or an RNG failure
 * (ctx is then wiped). */
int hds_maes_init(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *e, size_t key_len);

/* The same from a slot's re-randomized form h = ê ⊕ A·ρ (hds_domain_to_shares_rr). */
int hds_maes_init_rr(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *h, const uint8_t *rho,
                     size_t key_len);

/* The common body of both (rho == NULL: hds_maes_init). Also where the anti-instrumentation word
 * contaminates the key (docs/harden.md §9); a guarded routine (hds_ai.h). */
int hds_maes_init_common(hds_maes_ctx *ctx, const hds_domain *dom, const uint8_t *e, const uint8_t *rho,
                         size_t key_len);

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

/* Negative-control flag: every Fisher–Yates draw returns 0 (a fixed, non-uniform permutation). */
#define HDS_TEST_MAES_BIAS_PERM 1u
/* v52 != 0: the 5.2 core (one mask pair per block, fixed order, no dummies). dummies 0..
 * HDS_MAES_MAX_DUMMY, table_period >= 1. Returns 0, or -1 (config unchanged). */
int hds_test_maes_config(int v52, int dummies, int table_period, unsigned flags);
/* Restores the compiled-in configuration. */
void hds_test_maes_default(void);
/* Dummy rounds per block in effect (0 in the 5.2 core), and whether the 5.2 core is selected. */
int hds_test_maes_dummies(void);
int hds_test_maes_is_v52(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_MAES_H */
