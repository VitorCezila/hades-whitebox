/*
 * cmac_ref.h — reference AES-CMAC (NIST SP 800-38B), part of the Hades CORRECTNESS ORACLE.
 *
 * Test infrastructure, not library surface: it works over aes_ref_ctx (raw key in the clear), is
 * not constant-time, and MUST NEVER be linked into the shipped .so. It is the expected answer for
 * the HDS1 blob MAC (docs/key-domain.md §9.2) and the BoringSSL differential, after being checked
 * itself against SP 800-38B App. D and NIST CAVP CMACGen/CMACVer (reference/test/cmac_kat.c).
 *
 * Spec-literal: §6.1 subkey generation, §6.2 MAC generation, §6.3 verification. AES-128 or
 * AES-256 (whatever the ctx holds). Lengths are in bytes.
 */
#ifndef HADES_CMAC_REF_H
#define HADES_CMAC_REF_H

#include <stddef.h>
#include <stdint.h>

#include "aes_ref.h"

#ifdef __cplusplus
extern "C" {
#endif

/* §6.1: L = CIPH_K(0^128) (optional, may be NULL), K1, K2. */
void cmac_ref_subkeys(const aes_ref_ctx *ctx, uint8_t l[16], uint8_t k1[16], uint8_t k2[16]);

/* §6.2: tag = MSB_tlen(CMAC_K(msg)). Returns 0, or -1 if tlen is not in 1..16. */
int cmac_ref_generate(const aes_ref_ctx *ctx, const uint8_t *msg, size_t msg_len, uint8_t *tag,
                      size_t tlen);

/* §6.3: returns 0 if tag (tlen bytes) is valid for msg, -1 otherwise or if tlen is not in 1..16. */
int cmac_ref_verify(const aes_ref_ctx *ctx, const uint8_t *msg, size_t msg_len, const uint8_t *tag,
                    size_t tlen);

#ifdef __cplusplus
}
#endif

#endif /* HADES_CMAC_REF_H */
