/*
 * gcm_ref.h — reference AES-GCM (NIST SP 800-38D), part of the Hades CORRECTNESS ORACLE.
 *
 * Test infrastructure, not library surface: it works over aes_ref_ctx (raw key in the clear), is
 * not constant-time (bitwise GF(2^128) multiply), and MUST NEVER be linked into the shipped .so.
 * It is the expected answer for AES-GCM over a handle (docs/key-domain.md §8) and the BoringSSL
 * differential, after being checked itself against NIST CAVP gcmEncryptExtIV / gcmDecrypt
 * (reference/test/gcm_kat.c).
 *
 * Spec-literal: §6.3 Algorithm 1 (multiply), §6.4 GHASH, §6.5 GCTR, §7.1 GCM-AE, §7.2 GCM-AD.
 * AES-128 or AES-256 (whatever the ctx holds). All lengths are in bytes. Any IV length >= 1 byte
 * (96-bit IVs take the J0 = IV || 0^31 || 1 path, others are GHASHed). Tag lengths 4, 8 and
 * 12..16 bytes (§5.2.1.2). Pointers may be NULL when their length is 0.
 */
#ifndef HADES_GCM_REF_H
#define HADES_GCM_REF_H

#include <stddef.h>
#include <stdint.h>

#include "aes_ref.h"

#ifdef __cplusplus
extern "C" {
#endif

/* §7.1: ct (pt_len bytes) and tag (tag_len bytes). Returns 0, or -1 on a bad iv_len / tag_len.
 * pt and ct may be the same buffer. */
int gcm_ref_encrypt(const aes_ref_ctx *ctx, const uint8_t *iv, size_t iv_len, const uint8_t *aad,
                    size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t *tag,
                    size_t tag_len);

/* §7.2: verifies tag, then writes pt (ct_len bytes). Returns 0 if the tag is valid; -1 if it is
 * not (pt is then all zero: no plaintext is released) or on a bad iv_len / tag_len.
 * ct and pt may be the same buffer. */
int gcm_ref_decrypt(const aes_ref_ctx *ctx, const uint8_t *iv, size_t iv_len, const uint8_t *aad,
                    size_t aad_len, const uint8_t *ct, size_t ct_len, const uint8_t *tag,
                    size_t tag_len, uint8_t *pt);

#ifdef __cplusplus
}
#endif

#endif /* HADES_GCM_REF_H */
