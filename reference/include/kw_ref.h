/*
 * kw_ref.h — reference AES Key Wrap (RFC 3394 §2.2.1 / §2.2.2), part of the Hades CORRECTNESS
 * ORACLE.
 *
 * Test infrastructure, not library surface: it works over aes_ref_ctx (raw key in the clear) and
 * is not constant-time. MUST NEVER be linked into the shipped .so. Its job is to give the
 * expected answer the white-box unwrap (runtime/hds_kw) is checked against, after it has itself
 * been checked against RFC 3394 §4.1 and the NIST CAVP SP 800-38F KW-AE/KW-AD vectors
 * (reference/test/kw_kat.c).
 *
 * Spec-literal: the index-based form of RFC 3394 §2.2.1 (wrap) and §2.2.2 (unwrap), default IV
 * A6A6A6A6A6A6A6A6 (§2.2.3.1). Plaintext is n >= 2 64-bit semiblocks (SP 800-38F §5.3.1).
 */
#ifndef HADES_KW_REF_H
#define HADES_KW_REF_H

#include <stddef.h>
#include <stdint.h>

#include "aes_ref.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Wraps p (p_len bytes, multiple of 8, >= 16) into c (p_len + 8 bytes). Returns 0, or -1 on a bad
 * length. p and c must not overlap. */
int kw_ref_wrap(const aes_ref_ctx *ctx, const uint8_t *p, size_t p_len, uint8_t *c);

/* Unwraps c (c_len bytes, multiple of 8, >= 24) into p (c_len - 8 bytes). Returns 0 if the
 * integrity check passes; -1 on a bad length or an integrity failure (p is then zeroed). c and p
 * must not overlap. */
int kw_ref_unwrap(const aes_ref_ctx *ctx, const uint8_t *c, size_t c_len, uint8_t *p);

#ifdef __cplusplus
}
#endif

#endif /* HADES_KW_REF_H */
