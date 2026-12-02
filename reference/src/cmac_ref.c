/*
 * cmac_ref.c — reference AES-CMAC, NIST SP 800-38B §6. See cmac_ref.h.
 */
#include "cmac_ref.h"

#include <string.h>

/* §6.1 step 2/3: X << 1, XOR R_128 = 0^120 || 10000111 if MSB_1(X) = 1. */
static void dbl(const uint8_t in[16], uint8_t out[16])
{
    uint8_t carry = (uint8_t)(in[0] >> 7);
    int i;
    for (i = 0; i < 15; i++) {
        out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    }
    out[15] = (uint8_t)(in[15] << 1);
    if (carry) {
        out[15] ^= 0x87;
    }
}

void cmac_ref_subkeys(const aes_ref_ctx *ctx, uint8_t l[16], uint8_t k1[16], uint8_t k2[16])
{
    static const uint8_t zero[16] = {0};
    uint8_t ll[16];
    aes_ref_encrypt_block(ctx, zero, ll); /* step 1: L = CIPH_K(0^b) */
    dbl(ll, k1);                          /* step 2 */
    dbl(k1, k2);                          /* step 3 */
    if (l != NULL) {
        memcpy(l, ll, 16);
    }
}

int cmac_ref_generate(const aes_ref_ctx *ctx, const uint8_t *msg, size_t msg_len, uint8_t *tag,
                      size_t tlen)
{
    uint8_t k1[16], k2[16], c[16], last[16];
    size_t n, i, j, rem;

    if (tlen < 1 || tlen > 16) {
        return -1;
    }
    cmac_ref_subkeys(ctx, NULL, k1, k2);

    /* step 2: n = ceil(Mlen / b), n = 1 if Mlen = 0 */
    n = msg_len == 0 ? 1 : (msg_len + 15) / 16;
    rem = msg_len - 16 * (n - 1); /* bytes in M_n*: 0..16 */

    /* step 4: M_n = M_n* XOR K1 if complete, else (M_n* || 10^j) XOR K2 */
    if (rem == 16) {
        for (j = 0; j < 16; j++) {
            last[j] = (uint8_t)(msg[16 * (n - 1) + j] ^ k1[j]);
        }
    } else {
        memset(last, 0, 16);
        if (rem > 0) {
            memcpy(last, msg + 16 * (n - 1), rem);
        }
        last[rem] = 0x80;
        for (j = 0; j < 16; j++) {
            last[j] ^= k2[j];
        }
    }

    /* steps 5/6: C_0 = 0^b; C_i = CIPH_K(C_{i-1} XOR M_i) */
    memset(c, 0, 16);
    for (i = 0; i + 1 < n; i++) {
        for (j = 0; j < 16; j++) {
            c[j] ^= msg[16 * i + j];
        }
        aes_ref_encrypt_block(ctx, c, c);
    }
    for (j = 0; j < 16; j++) {
        c[j] ^= last[j];
    }
    aes_ref_encrypt_block(ctx, c, c);

    memcpy(tag, c, tlen); /* step 7: T = MSB_Tlen(C_n) */
    return 0;
}

int cmac_ref_verify(const aes_ref_ctx *ctx, const uint8_t *msg, size_t msg_len, const uint8_t *tag,
                    size_t tlen)
{
    uint8_t t[16];
    uint8_t diff = 0;
    size_t i;
    if (cmac_ref_generate(ctx, msg, msg_len, t, tlen) != 0) {
        return -1;
    }
    for (i = 0; i < tlen; i++) {
        diff |= (uint8_t)(t[i] ^ tag[i]);
    }
    return diff == 0 ? 0 : -1;
}
