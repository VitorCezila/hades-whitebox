/*
 * sha256_ref.h — reference SHA-256 (NIST FIPS 180-4), part of the Hades CORRECTNESS ORACLE.
 *
 * Test infrastructure, not library surface: it is the expected answer for the runtime's SHA-256,
 * HMAC and KDF (docs/android.md §5, §10 row 3.2) after being checked itself against the FIPS 180-4
 * examples and NIST CAVP SHA256ShortMsg/LongMsg/Monte (reference/test/sha_kat.c). It MUST NEVER
 * be linked into the shipped .so.
 *
 * Spec-literal: §5.1.1 padding, §5.3.3 initial hash value, §4.1.2 functions, §4.2.2 constants,
 * §6.2.2 hash computation with the full 64-word message schedule. Byte-oriented messages only
 * (lengths in bytes, < 2^61).
 */
#ifndef HADES_SHA256_REF_H
#define HADES_SHA256_REF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHA256_REF_DIGEST_LEN 32
#define SHA256_REF_BLOCK_LEN 64

typedef struct {
    uint32_t h[8];      /* H^(i) */
    uint8_t block[64];  /* the message block being filled */
    size_t used;        /* bytes in block */
    uint64_t total;     /* message length so far, in bytes */
} sha256_ref_ctx;

void sha256_ref_init(sha256_ref_ctx *ctx);
void sha256_ref_update(sha256_ref_ctx *ctx, const uint8_t *msg, size_t len);
/* Pads (§5.1.1), finishes and writes the 32-byte digest. The ctx must be re-initialized to reuse. */
void sha256_ref_final(sha256_ref_ctx *ctx, uint8_t digest[SHA256_REF_DIGEST_LEN]);

/* One-shot. msg may be NULL when len == 0. */
void sha256_ref(const uint8_t *msg, size_t len, uint8_t digest[SHA256_REF_DIGEST_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* HADES_SHA256_REF_H */
