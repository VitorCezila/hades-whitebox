/*
 * aes_ref.h — reference AES (FIPS-197), the Hades CORRECTNESS ORACLE.
 *
 * This is test infrastructure, not library surface. It takes a raw key by design, because its job
 * is to give the expected answer that the white-box output is checked against
 * (whitebox(key, block) == reference(key, block)). The KeyHandle / no-key-bytes invariants of
 * CLAUDE.md do not apply here.
 *
 * MUST NEVER be linked into the shipped .so:
 *   - the S-box lookups are NOT constant-time (key-dependent memory access);
 *   - the expanded key sits in the clear in aes_ref_ctx.
 *
 * Scope: AES-128 only for now. The context and key schedule are parameterized by Nk/Nr so that
 * AES-256 can be added later (together with its vectors) without changing this API.
 */
#ifndef HADES_AES_REF_H
#define HADES_AES_REF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AES_REF_BLOCK 16
#define AES_REF_MAX_ROUNDS 14 /* AES-256; sized now so the ctx layout never changes */

typedef struct {
    /* Expanded key as FIPS-197 words: w[i] = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3. */
    uint32_t w[4 * (AES_REF_MAX_ROUNDS + 1)];
    int nr; /* number of rounds (10 for AES-128) */
} aes_ref_ctx;

/* Expands `key`. Returns 0 on success, -1 if key_len is unsupported (only 16 for now). */
int aes_ref_init(aes_ref_ctx *ctx, const uint8_t *key, size_t key_len);

/* FIPS-197 §5.1 Cipher. `in` and `out` may alias. */
void aes_ref_encrypt_block(const aes_ref_ctx *ctx, const uint8_t in[AES_REF_BLOCK],
                           uint8_t out[AES_REF_BLOCK]);

/* FIPS-197 §5.3 InvCipher. `in` and `out` may alias. */
void aes_ref_decrypt_block(const aes_ref_ctx *ctx, const uint8_t in[AES_REF_BLOCK],
                           uint8_t out[AES_REF_BLOCK]);

/* The FIPS-197 tables, exposed for the S-box self-consistency test. */
extern const uint8_t aes_ref_sbox[256];
extern const uint8_t aes_ref_inv_sbox[256];

#ifdef __cplusplus
}
#endif

#endif /* HADES_AES_REF_H */
