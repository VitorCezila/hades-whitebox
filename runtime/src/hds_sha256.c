/*
 * hds_sha256.c — SHA-256, HMAC-SHA-256 and the SP 800-108 counter KDF. See hds_sha256.h.
 *
 * Deliberately not a copy of reference/src/sha256_ref.c: the message schedule is a rolling
 * 16-word window, full blocks are compressed straight from the caller's buffer, and the padding
 * is built in one pass. The differential test compares two implementations, not one twice.
 */
#include "hds_sha256.h"

#include <string.h>

/* Zeroizes through a volatile pointer so the stores are not elided as dead. */
static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

/* FIPS 180-4 §4.2.2 */
static const uint32_t RC[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* FIPS 180-4 §6.2.2 over one 64-byte block, schedule kept as a 16-word ring. */
static void block(uint32_t s[8], const uint8_t *p)
{
    uint32_t w[16];
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    uint32_t t1, t2, x, y;
    unsigned i;

    for (i = 0; i < 64; i++) {
        if (i < 16) {
            w[i] = load_be32(p + 4 * i);
        } else {
            x = w[(i + 1) & 15];  /* W_{t-15} */
            y = w[(i + 14) & 15]; /* W_{t-2} */
            w[i & 15] += (ROR(y, 17) ^ ROR(y, 19) ^ (y >> 10)) + w[(i + 9) & 15] +
                         (ROR(x, 7) ^ ROR(x, 18) ^ (x >> 3));
        }
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + RC[i] + w[i & 15];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
    s[5] += f;
    s[6] += g;
    s[7] += h;
    wipe(w, sizeof(w));
}

void hds_sha256_init(hds_sha256_ctx *c)
{
    /* FIPS 180-4 §5.3.3 */
    c->s[0] = 0x6a09e667u;
    c->s[1] = 0xbb67ae85u;
    c->s[2] = 0x3c6ef372u;
    c->s[3] = 0xa54ff53au;
    c->s[4] = 0x510e527fu;
    c->s[5] = 0x9b05688cu;
    c->s[6] = 0x1f83d9abu;
    c->s[7] = 0x5be0cd19u;
    c->nbytes = 0;
    c->fill = 0;
}

void hds_sha256_update(hds_sha256_ctx *c, const uint8_t *data, size_t len)
{
    size_t take;
    if (len == 0) {
        return;
    }
    c->nbytes += len;
    if (c->fill > 0) {
        take = HDS_SHA256_BLOCK - c->fill;
        if (take > len) {
            take = len;
        }
        memcpy(c->buf + c->fill, data, take);
        c->fill += take;
        data += take;
        len -= take;
        if (c->fill < HDS_SHA256_BLOCK) {
            return;
        }
        block(c->s, c->buf);
        c->fill = 0;
    }
    while (len >= HDS_SHA256_BLOCK) {
        block(c->s, data);
        data += HDS_SHA256_BLOCK;
        len -= HDS_SHA256_BLOCK;
    }
    if (len > 0) {
        memcpy(c->buf, data, len);
        c->fill = len;
    }
}

void hds_sha256_final(hds_sha256_ctx *c, uint8_t out[HDS_SHA256_LEN])
{
    /* FIPS 180-4 §5.1.1: 0x80, zeros to 56 mod 64, then the bit length as 64 bits big-endian. */
    uint8_t tail[128];
    uint64_t bits = c->nbytes << 3;
    size_t n = (c->fill < 56) ? 64 : 128;
    unsigned i;

    memset(tail, 0, sizeof(tail));
    memcpy(tail, c->buf, c->fill);
    tail[c->fill] = 0x80;
    for (i = 0; i < 8; i++) {
        tail[n - 1 - i] = (uint8_t)(bits >> (8 * i));
    }
    block(c->s, tail);
    if (n == 128) {
        block(c->s, tail + 64);
    }
    for (i = 0; i < 8; i++) {
        store_be32(out + 4 * i, c->s[i]);
    }
    wipe(tail, sizeof(tail));
    wipe(c, sizeof(*c));
}

void hds_sha256(const uint8_t *data, size_t len, uint8_t out[HDS_SHA256_LEN])
{
    hds_sha256_ctx c;
    hds_sha256_init(&c);
    hds_sha256_update(&c, data, len);
    hds_sha256_final(&c, out);
}

/* FIPS 198-1 §4 */
void hds_hmac_sha256_init(hds_hmac_sha256_ctx *c, const uint8_t *key, size_t key_len)
{
    uint8_t k0[HDS_SHA256_BLOCK];
    uint8_t k_ipad[HDS_SHA256_BLOCK];
    unsigned i;

    memset(k0, 0, sizeof(k0));
    if (key_len > HDS_SHA256_BLOCK) {
        hds_sha256(key, key_len, k0); /* K0 = H(K) ‖ 0^32 */
    } else if (key_len > 0) {
        memcpy(k0, key, key_len);     /* K0 = K ‖ 0^(64-|K|) */
    }
    for (i = 0; i < HDS_SHA256_BLOCK; i++) {
        k_ipad[i] = (uint8_t)(k0[i] ^ 0x36u);
        c->k_opad[i] = (uint8_t)(k0[i] ^ 0x5cu);
    }
    hds_sha256_init(&c->h);
    hds_sha256_update(&c->h, k_ipad, sizeof(k_ipad));
    wipe(k0, sizeof(k0));
    wipe(k_ipad, sizeof(k_ipad));
}

void hds_hmac_sha256_update(hds_hmac_sha256_ctx *c, const uint8_t *data, size_t len)
{
    hds_sha256_update(&c->h, data, len);
}

void hds_hmac_sha256_final(hds_hmac_sha256_ctx *c, uint8_t out[HDS_SHA256_LEN])
{
    uint8_t inner[HDS_SHA256_LEN];
    hds_sha256_final(&c->h, inner);
    hds_sha256_init(&c->h);
    hds_sha256_update(&c->h, c->k_opad, sizeof(c->k_opad));
    hds_sha256_update(&c->h, inner, sizeof(inner));
    hds_sha256_final(&c->h, out);
    wipe(inner, sizeof(inner));
    wipe(c, sizeof(*c));
}

void hds_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                     uint8_t out[HDS_SHA256_LEN])
{
    hds_hmac_sha256_ctx c;
    hds_hmac_sha256_init(&c, key, key_len);
    hds_hmac_sha256_update(&c, data, len);
    hds_hmac_sha256_final(&c, out);
}

/* SP 800-108r1 §4.1. The fixed input is given as up to three pieces absorbed in order, so the
 * labelled form needs no buffer: (label ‖ 0x00 ‖ context) then [L]_32. */
static int kdf_ctr(const uint8_t *ki, size_t ki_len, const uint8_t *p1, size_t n1,
                   const uint8_t *p2, size_t n2, const uint8_t *p3, size_t n3, int sep,
                   int xor_into, uint8_t *out, size_t out_len)
{
    static const uint8_t zero = 0x00;
    hds_hmac_sha256_ctx keyed, c;
    uint8_t ctr[4], k[HDS_SHA256_LEN];
    uint32_t i;
    size_t done, take, j;

    if (out == NULL || out_len == 0 || out_len > 0x1fffffffu) { /* 8·out_len < 2^32 */
        if (out != NULL && !xor_into) {
            memset(out, 0, out_len);
        }
        return -1;
    }
    /* n = ⌈L/256⌉ <= 2^27 < 2^32 - 1, so the 32-bit counter never wraps. */
    hds_hmac_sha256_init(&keyed, ki, ki_len);
    for (i = 1, done = 0; done < out_len; i++) {
        memcpy(&c, &keyed, sizeof(c));
        store_be32(ctr, i);
        hds_hmac_sha256_update(&c, ctr, 4);
        hds_hmac_sha256_update(&c, p1, n1);
        if (sep) {
            hds_hmac_sha256_update(&c, &zero, 1);
        }
        hds_hmac_sha256_update(&c, p2, n2);
        hds_hmac_sha256_update(&c, p3, n3);
        hds_hmac_sha256_final(&c, k);
        take = out_len - done;
        if (take > HDS_SHA256_LEN) {
            take = HDS_SHA256_LEN;
        }
        if (xor_into) {
            for (j = 0; j < take; j++) {
                out[done + j] ^= k[j];
            }
        } else {
            memcpy(out + done, k, take);
        }
        done += take;
    }
    wipe(k, sizeof(k));
    wipe(&keyed, sizeof(keyed));
    return 0;
}

int hds_kdf_ctr_hmac_sha256_raw(const uint8_t *ki, size_t ki_len, const uint8_t *fixed,
                                size_t fixed_len, uint8_t *out, size_t out_len)
{
    return kdf_ctr(ki, ki_len, fixed, fixed_len, NULL, 0, NULL, 0, 0, 0, out, out_len);
}

int hds_kdf_hmac_sha256(const uint8_t *ki, size_t ki_len, const uint8_t *label, size_t label_len,
                        const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len)
{
    uint8_t l[4];
    store_be32(l, (uint32_t)(out_len << 3)); /* only read when out_len passes the range check */
    return kdf_ctr(ki, ki_len, label, label_len, context, context_len, l, 4, 1, 0, out, out_len);
}

int hds_kdf_hmac_sha256_xor(const uint8_t *ki, size_t ki_len, const uint8_t *label,
                            size_t label_len, const uint8_t *context, size_t context_len,
                            uint8_t *buf, size_t len)
{
    uint8_t l[4];
    store_be32(l, (uint32_t)(len << 3)); /* only read when len passes the range check */
    return kdf_ctr(ki, ki_len, label, label_len, context, context_len, l, 4, 1, 1, buf, len);
}
