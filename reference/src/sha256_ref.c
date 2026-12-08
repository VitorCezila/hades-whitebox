/*
 * sha256_ref.c — reference SHA-256, NIST FIPS 180-4. See sha256_ref.h.
 */
#include "sha256_ref.h"

#include <string.h>

/* §4.2.2: the first 32 bits of the fractional parts of the cube roots of the first 64 primes. */
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/* §5.3.3: H^(0), the first 32 bits of the fractional parts of the square roots of the first 8
 * primes. */
static const uint32_t H0[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

/* §3.2 ROTR^n(x), 0 < n < 32. */
static uint32_t rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

/* §4.1.2, equations (4.2)-(4.7). */
static uint32_t ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
static uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
static uint32_t bsig0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
static uint32_t bsig1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
static uint32_t ssig0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
static uint32_t ssig1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

/* §6.2.2: one block M^(i) (big-endian words, §3.1). */
static void compress(uint32_t h[8], const uint8_t m[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh, t1, t2;
    int t;

    /* step 1: prepare the message schedule */
    for (t = 0; t < 16; t++) {
        w[t] = ((uint32_t)m[4 * t] << 24) | ((uint32_t)m[4 * t + 1] << 16) |
               ((uint32_t)m[4 * t + 2] << 8) | (uint32_t)m[4 * t + 3];
    }
    for (t = 16; t < 64; t++) {
        w[t] = ssig1(w[t - 2]) + w[t - 7] + ssig0(w[t - 15]) + w[t - 16];
    }
    /* step 2: initialize the working variables */
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    /* step 3 */
    for (t = 0; t < 64; t++) {
        t1 = hh + bsig1(e) + ch(e, f, g) + K[t] + w[t];
        t2 = bsig0(a) + maj(a, b, c);
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    /* step 4: the i-th intermediate hash value */
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sha256_ref_init(sha256_ref_ctx *ctx)
{
    memcpy(ctx->h, H0, sizeof(H0));
    ctx->used = 0;
    ctx->total = 0;
}

void sha256_ref_update(sha256_ref_ctx *ctx, const uint8_t *msg, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        ctx->block[ctx->used++] = msg[i];
        if (ctx->used == 64) {
            compress(ctx->h, ctx->block);
            ctx->used = 0;
        }
    }
    ctx->total += len;
}

void sha256_ref_final(sha256_ref_ctx *ctx, uint8_t digest[SHA256_REF_DIGEST_LEN])
{
    /* §5.1.1: append bit 1, then k zero bits with l + 1 + k ≡ 448 mod 512, then l as 64 bits. */
    uint64_t l = ctx->total * 8u;
    int i;
    ctx->block[ctx->used++] = 0x80;
    if (ctx->used > 56) {
        while (ctx->used < 64) {
            ctx->block[ctx->used++] = 0;
        }
        compress(ctx->h, ctx->block);
        ctx->used = 0;
    }
    while (ctx->used < 56) {
        ctx->block[ctx->used++] = 0;
    }
    for (i = 0; i < 8; i++) {
        ctx->block[56 + i] = (uint8_t)(l >> (56 - 8 * i));
    }
    compress(ctx->h, ctx->block);
    for (i = 0; i < 8; i++) {
        digest[4 * i] = (uint8_t)(ctx->h[i] >> 24);
        digest[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
        digest[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
        digest[4 * i + 3] = (uint8_t)ctx->h[i];
    }
}

void sha256_ref(const uint8_t *msg, size_t len, uint8_t digest[SHA256_REF_DIGEST_LEN])
{
    sha256_ref_ctx ctx;
    sha256_ref_init(&ctx);
    if (len > 0) {
        sha256_ref_update(&ctx, msg, len);
    }
    sha256_ref_final(&ctx, digest);
}
