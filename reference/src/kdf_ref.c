/*
 * kdf_ref.c — reference SP 800-108r1 §4.1 counter-mode KDF, HMAC-SHA-256 PRF. See kdf_ref.h.
 */
#include "kdf_ref.h"

#include "hmac_ref.h"

#include <stdlib.h>
#include <string.h>

int kdf_ctr_hmac_sha256_ref(const uint8_t *ki, size_t ki_len, unsigned rlen_bits,
                            const uint8_t *fixed, size_t fixed_len, uint8_t *out, size_t out_len)
{
    uint8_t block[HMAC_REF_LEN];
    uint8_t *input;
    size_t rbytes, n, i, done, take;
    unsigned j;

    if (out == NULL || out_len == 0 || (rlen_bits != 8 && rlen_bits != 16 && rlen_bits != 24 &&
                                        rlen_bits != 32)) {
        if (out != NULL) {
            memset(out, 0, out_len);
        }
        return -1;
    }
    rbytes = rlen_bits / 8;
    n = (out_len + HMAC_REF_LEN - 1) / HMAC_REF_LEN; /* ⌈L/h⌉ with L = 8·out_len, h = 256 */
    if ((uint64_t)n > (((uint64_t)1 << rlen_bits) - 1)) {
        memset(out, 0, out_len);
        return -1;
    }
    input = (uint8_t *)malloc(rbytes + fixed_len);
    if (input == NULL) {
        memset(out, 0, out_len);
        return -1;
    }
    if (fixed_len > 0) {
        memcpy(input + rbytes, fixed, fixed_len);
    }
    done = 0;
    for (i = 1; i <= n; i++) {
        for (j = 0; j < rbytes; j++) { /* [i]_r, big-endian */
            input[j] = (uint8_t)((uint64_t)i >> (8 * (rbytes - 1 - j)));
        }
        hmac_sha256_ref(ki, ki_len, input, rbytes + fixed_len, block);
        take = out_len - done < HMAC_REF_LEN ? out_len - done : HMAC_REF_LEN;
        memcpy(out + done, block, take);
        done += take;
    }
    free(input);
    return 0;
}

int kdf_hmac_sha256_ref(const uint8_t *ki, size_t ki_len, const uint8_t *label, size_t label_len,
                        const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len)
{
    uint8_t *fixed;
    size_t fixed_len, p;
    uint64_t l_bits = (uint64_t)out_len * 8u;
    int rc;

    if (out == NULL || out_len == 0 || l_bits > 0xffffffffu) {
        if (out != NULL) {
            memset(out, 0, out_len);
        }
        return -1;
    }
    fixed_len = label_len + 1 + context_len + 4;
    fixed = (uint8_t *)malloc(fixed_len);
    if (fixed == NULL) {
        memset(out, 0, out_len);
        return -1;
    }
    p = 0;
    if (label_len > 0) {
        memcpy(fixed, label, label_len);
    }
    p += label_len;
    fixed[p++] = 0x00;
    if (context_len > 0) {
        memcpy(fixed + p, context, context_len);
    }
    p += context_len;
    fixed[p++] = (uint8_t)(l_bits >> 24);
    fixed[p++] = (uint8_t)(l_bits >> 16);
    fixed[p++] = (uint8_t)(l_bits >> 8);
    fixed[p++] = (uint8_t)l_bits;
    rc = kdf_ctr_hmac_sha256_ref(ki, ki_len, 32, fixed, fixed_len, out, out_len);
    free(fixed);
    return rc;
}
