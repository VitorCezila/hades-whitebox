/*
 * hmac_ref.c — reference HMAC-SHA-256, NIST FIPS 198-1 §4. See hmac_ref.h.
 */
#include "hmac_ref.h"

#include <string.h>

void hmac_sha256_ref(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                     uint8_t mac[HMAC_REF_LEN])
{
    uint8_t k0[SHA256_REF_BLOCK_LEN];
    uint8_t pad[SHA256_REF_BLOCK_LEN];
    uint8_t inner[SHA256_REF_DIGEST_LEN];
    sha256_ref_ctx ctx;
    size_t i;

    /* steps 1-3: K0 */
    memset(k0, 0, sizeof(k0));
    if (key_len > SHA256_REF_BLOCK_LEN) {
        sha256_ref(key, key_len, k0); /* H(K) ‖ 0^(B-L) */
    } else if (key_len > 0) {
        memcpy(k0, key, key_len);
    }
    /* steps 4-6: H((K0 ⊕ ipad) ‖ text) */
    for (i = 0; i < SHA256_REF_BLOCK_LEN; i++) {
        pad[i] = (uint8_t)(k0[i] ^ 0x36);
    }
    sha256_ref_init(&ctx);
    sha256_ref_update(&ctx, pad, sizeof(pad));
    if (msg_len > 0) {
        sha256_ref_update(&ctx, msg, msg_len);
    }
    sha256_ref_final(&ctx, inner);
    /* steps 7-9: H((K0 ⊕ opad) ‖ inner) */
    for (i = 0; i < SHA256_REF_BLOCK_LEN; i++) {
        pad[i] = (uint8_t)(k0[i] ^ 0x5c);
    }
    sha256_ref_init(&ctx);
    sha256_ref_update(&ctx, pad, sizeof(pad));
    sha256_ref_update(&ctx, inner, sizeof(inner));
    sha256_ref_final(&ctx, mac);
}
