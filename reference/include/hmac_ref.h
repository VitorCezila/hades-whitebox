/*
 * hmac_ref.h — reference HMAC-SHA-256 (NIST FIPS 198-1), part of the Hades CORRECTNESS ORACLE.
 *
 * Test infrastructure, not library surface; MUST NEVER be linked into the shipped .so. Checked
 * against RFC 4231 test cases 1-7 and NIST CAVP HMAC.rsp [L=32] (reference/test/hmac_kat.c).
 *
 * Spec-literal FIPS 198-1 §4, B = 64, L = 32:
 *   K0 = K ‖ 0^(B-|K|)            if |K| <= B
 *   K0 = H(K) ‖ 0^(B-L)           if |K| >  B
 *   HMAC(K, text) = H((K0 ⊕ opad) ‖ H((K0 ⊕ ipad) ‖ text)),  ipad = 0x36^B, opad = 0x5c^B.
 */
#ifndef HADES_HMAC_REF_H
#define HADES_HMAC_REF_H

#include <stddef.h>
#include <stdint.h>

#include "sha256_ref.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HMAC_REF_LEN 32

/* mac = HMAC-SHA-256(key, msg), the full 32 bytes. key / msg may be NULL when their length is 0. */
void hmac_sha256_ref(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                     uint8_t mac[HMAC_REF_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HMAC_REF_H */
