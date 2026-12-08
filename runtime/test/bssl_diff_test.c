/*
 * bssl_diff_test.c — Phase 2 close: differential of Hades against BoringSSL (docs/key-domain.md
 * §1 decision 3, §10 row 2.9; docs/design.md §9 "Differential").
 *
 * BoringSSL is an implementation written outside this repository, built in CI at a pinned commit
 * (CLAUDE.md §7). Every other runtime oracle is a NIST vector or our own reference/; this one is
 * independent of both. It is TEST-ONLY: BoringSSL is never linked into hades_runtime.
 *
 * Usage: bssl_diff_test <blob-dir> [--seed <u64>] [--perturb | --wrong-key]
 *
 * The engine runs over the FIPS-197 C.1 root (c1_stageC_seed1.hdsr) and example data seed 1.
 * Every engine key enters the way the product does, through a Model A envelope that BoringSSL
 * wraps under the (published) root key; the test never hands the engine a clear key. Keys,
 * messages, AAD and usages come from splitmix64 seeded by --seed (printed; CI passes the run id).
 * Hades draws GCM IVs and masks from its real OS RNG.
 *
 * Families (BoringSSL API in brackets):
 *   D1 Model A entry: HDS_Key_Unwrap of [AES_wrap_key(root, H ‖ k)], ê decoded by the TEST-ONLY
 *      Ê⁻¹ equals k, alg/usage from H;
 *   D2 GCM-AE: HDS_Cipher_Encrypt C ‖ T == [EVP_AEAD_CTX_seal] with the IV Hades chose;
 *   D3 GCM-AD: HDS_Cipher_Decrypt of [seal] gives P; plus (normal mode) one bit flip of C ‖ T or
 *      AAD rejected by both (HDS_ERR_AUTH with zeroed output, [EVP_AEAD_CTX_open] fails);
 *   D4 KW wrap: HDS_Key_Wrap == [AES_wrap_key(kek, H ‖ k)] and [AES_unwrap_key] of it is H ‖ k;
 *   D5 KW unwrap: HDS_Key_UnwrapWith of [AES_wrap_key(kek, H ‖ k)] holds k; plus (normal mode) a
 *      blob under another KEK rejected by both;
 *   D6 CMAC: hds_cmacm_generate (masked core loaded from a test-encoded ê) == [AES_CMAC];
 *   D7 HDS1 export: header fields, ê field decoded == k, and the tag ==
 *      [AES_CMAC(Ê⁻¹(ê_mac), body)].
 * Negative controls (ctest; each prints NEGATIVE CONTROL OK only if EVERY case of EVERY family
 * diverges):
 *   --perturb:   one random bit of the Hades output (D2, D4, D6, D7) or of the BoringSSL blob that
 *                Hades consumes (D1, D3, D5) is flipped before the comparison;
 *   --wrong-key: BoringSSL is fed the key with its first byte XOR 1.
 *
 * All keys are test keys from a public PRNG stream or published vectors. Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/cmac.h>

#ifndef OPENSSL_IS_BORINGSSL
#error "bssl_diff_test must be built against BoringSSL (HADES_BORINGSSL_DIR), not another OpenSSL"
#endif

#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_maes.h"
#include "hds_root.h"
#include "maes_support.h"
#include "test_support.h"

#define KEYS_PER_SIZE 200 /* D1, D7: 2 x 200; D2/D3: 3 cases per key */
#define GCM_PER_KEY 3
#define WRAP_PER_PAIR 200 /* D4: 3 pairs; D5: 4 pairs */
#define CMAC_PER_SIZE 500
#define MAX_PT 512
#define MAX_AAD 64
#define MAX_MSG 300

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */
static const size_t EDGES[10] = {0, 1, 15, 16, 17, 31, 32, 33, 64, 65};

enum { MODE_NORMAL, MODE_PERTURB, MODE_WRONG_KEY };

static int mode = MODE_NORMAL;
static int failures = 0;       /* harness errors (setup, unexpected API failures) */
static int families_bad = 0;   /* families whose count is wrong for the mode */
static HDS_Engine *eng = NULL;
static hds_domain dom;         /* E of example data seed 1, for the test-only encode/decode */
static uint64_t st;            /* the case stream */

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static void stream_bytes(uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(&st);
}

static size_t stream_below(size_t bound) { return (size_t)(splitmix64(&st) % bound); }

/* Copy of k that BoringSSL receives: k itself, or k with byte 0 XOR 1 under --wrong-key. */
static void bkey(const uint8_t *k, size_t n, uint8_t *out) {
    memcpy(out, k, n);
    if (mode == MODE_WRONG_KEY) out[0] ^= 0x01;
}

/* Under --perturb, flips one random bit of buf (len > 0). */
static void perturb(uint8_t *buf, size_t len) {
    size_t bit;
    if (mode != MODE_PERTURB || len == 0) return;
    bit = stream_below(len * 8);
    buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
}

/* Reports one family. Normal mode: every case must match. Control modes: every case must diverge. */
static void report(const char *name, unsigned match, unsigned total) {
    int ok = mode == MODE_NORMAL ? match == total : match == 0;
    printf("  %s: %u/%u match", name, match, total);
    if (mode != MODE_NORMAL) printf(" (diverged, i.e. caught: %u of %u)", total - match, total);
    printf("%s\n", ok ? "" : "  <-- WRONG");
    if (!ok || total == 0) families_bad++;
}

static void header(uint8_t h[8], size_t key_len, uint8_t usage) {
    memset(h, 0, 8);
    h[0] = 0x48;
    h[1] = 0x01;
    h[2] = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    h[3] = usage;
}

/* BoringSSL RFC 3394 wrap (default IV) of h ‖ k under kek into c (16 + key_len). Returns 0 / -1. */
static int bssl_wrap(const uint8_t *kek, size_t kek_len, const uint8_t h[8], const uint8_t *k,
                     size_t key_len, uint8_t *c) {
    AES_KEY ak;
    uint8_t p[40];
    int r;
    memcpy(p, h, 8);
    memcpy(p + 8, k, key_len);
    r = AES_set_encrypt_key(kek, (unsigned)(kek_len * 8), &ak) == 0 &&
                AES_wrap_key(&ak, NULL, c, p, 8 + key_len) == (int)(16 + key_len)
            ? 0
            : -1;
    memset(p, 0, sizeof p);
    memset(&ak, 0, sizeof ak);
    return r;
}

/* BoringSSL RFC 3394 unwrap of c (clen) under kek into p. Returns the length, or -1. */
static int bssl_unwrap(const uint8_t *kek, size_t kek_len, const uint8_t *c, size_t clen, uint8_t *p) {
    AES_KEY ak;
    int r = -1;
    if (AES_set_decrypt_key(kek, (unsigned)(kek_len * 8), &ak) == 0) r = AES_unwrap_key(&ak, NULL, p, c, clen);
    memset(&ak, 0, sizeof ak);
    return r;
}

/* Model A load through a BoringSSL envelope, always with the TRUE key, never perturbed. */
static HDS_KeyRef load_key(const uint8_t *k, size_t key_len, uint8_t usage) {
    uint8_t h[8], c[48];
    HDS_KeyRef ref = 0;
    header(h, key_len, usage);
    if (bssl_wrap(ROOT_KEY, 16, h, k, key_len, c) != 0) {
        fail("BoringSSL envelope wrap");
        return 0;
    }
    if (HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) != HDS_OK) ref = 0;
    return ref;
}

static void release(HDS_KeyRef ref) {
    if (ref != 0 && HDS_Key_Release(eng, ref) != HDS_OK) fail("release");
}

/* 1 if the slot behind ref holds `want` (decoded by the TEST-ONLY Ê⁻¹) with the given alg/usage. */
static int slot_holds(HDS_KeyRef ref, const uint8_t *want, size_t key_len, uint8_t usage) {
    hds_slot s;
    uint8_t dk[32];
    int ok;
    if (hds_test_slot_peek(eng, ref, &s) != HDS_OK) return 0;
    maes_test_decode(&dom, s.e, key_len, dk);
    ok = s.key_len == key_len && s.usage == usage &&
         s.alg == (key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256) && memcmp(dk, want, key_len) == 0;
    memset(dk, 0, sizeof dk);
    memset(&s, 0, sizeof s);
    return ok;
}

static const EVP_AEAD *gcm_aead(size_t key_len) {
    return key_len == 16 ? EVP_aead_aes_128_gcm() : EVP_aead_aes_256_gcm();
}

/* BoringSSL GCM seal. Returns the output length (len + 16), or 0 on failure. */
static size_t bssl_seal(const uint8_t *k, size_t key_len, const uint8_t iv[12], const uint8_t *aad,
                        size_t aad_len, const uint8_t *pt, size_t len, uint8_t *out) {
    EVP_AEAD_CTX ctx;
    size_t out_len = 0;
    if (!EVP_AEAD_CTX_init(&ctx, gcm_aead(key_len), k, key_len, 16, NULL)) return 0;
    if (!EVP_AEAD_CTX_seal(&ctx, out, &out_len, len + 16, iv, 12, pt, len, aad, aad_len)) out_len = 0;
    EVP_AEAD_CTX_cleanup(&ctx);
    return out_len;
}

/* BoringSSL GCM open of C ‖ T (len ≥ 16) into out, which holds len − 16 bytes (BoringSSL zeroes
 * max_out_len bytes of out on a rejected tag, so the capacity must be exact). Returns 1 if accepted. */
static int bssl_open(const uint8_t *k, size_t key_len, const uint8_t iv[12], const uint8_t *aad,
                     size_t aad_len, const uint8_t *in, size_t len, uint8_t *out) {
    EVP_AEAD_CTX ctx;
    size_t out_len = 0;
    int ok;
    if (len < 16 || !EVP_AEAD_CTX_init(&ctx, gcm_aead(key_len), k, key_len, 16, NULL)) return 0;
    ok = EVP_AEAD_CTX_open(&ctx, out, &out_len, len - 16, iv, 12, in, len, aad, aad_len) &&
         out_len == len - 16;
    EVP_AEAD_CTX_cleanup(&ctx);
    return ok;
}

static int all_zero(const uint8_t *b, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

/* ---- D1: Model A entry ---------------------------------------------------------------------- */

static void test_model_a(void) {
    unsigned match = 0, total = 0, s, i;
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        for (i = 0; i < KEYS_PER_SIZE; i++) {
            uint8_t k[32], bk[16], h[8], c[48];
            uint8_t usage = (uint8_t)(stream_below(HDS_USAGE_ALL) + 1);
            HDS_KeyRef ref = 0;
            stream_bytes(k, key_len);
            header(h, key_len, usage);
            bkey(ROOT_KEY, 16, bk);
            total++;
            if (bssl_wrap(bk, 16, h, k, key_len, c) != 0) {
                fail("D1: BoringSSL wrap");
                continue;
            }
            perturb(c, 16 + key_len);
            if (HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) == HDS_OK && slot_holds(ref, k, key_len, usage))
                match++;
            if (ref != 0) release(ref);
        }
    }
    report("D1 Model A envelope (BoringSSL AES_wrap_key -> HDS_Key_Unwrap)", match, total);
}

/* ---- D2 / D3 / D7: GCM and HDS1 export over the same keys ------------------------------------- */

static void test_gcm_and_export(void) {
    unsigned enc_match = 0, dec_match = 0, tamper_ok = 0, exp_match = 0, n_gcm = 0, n_exp = 0, s, i, j;
    uint8_t kmac[16];
    maes_test_decode(&dom, dom.e_mac, 16, kmac); /* TEST-ONLY: k_mac for the BoringSSL side */
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        for (i = 0; i < KEYS_PER_SIZE; i++) {
            uint8_t k[32], bk[32];
            uint8_t usage = HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT;
            HDS_KeyRef ref;
            stream_bytes(k, key_len);
            bkey(k, key_len, bk);
            ref = load_key(k, key_len, usage);
            if (ref == 0) {
                fail("GCM key load");
                continue;
            }
            for (j = 0; j < GCM_PER_KEY; j++) {
                unsigned c = i * GCM_PER_KEY + j;
                size_t len = c < 10 ? EDGES[c] : stream_below(MAX_PT + 1);
                size_t aad_len = c < 10 ? EDGES[9 - c] : stream_below(MAX_AAD + 1);
                uint8_t pt[MAX_PT], aad[MAX_AAD + 1], hct[MAX_PT + 16], bct[MAX_PT + 16];
                uint8_t back[MAX_PT + 1], bback[MAX_PT + 1];
                size_t hlen = sizeof hct, blen, plen;
                HDS_CipherParams p;
                stream_bytes(pt, len);
                stream_bytes(aad, aad_len);
                n_gcm++;

                /* D2: Hades encrypts with an IV it draws; BoringSSL seals under that IV. */
                memset(&p, 0, sizeof p);
                p.mode = HDS_MODE_AES_GCM;
                p.aad = aad_len ? aad : NULL;
                p.aad_len = aad_len;
                if (HDS_Cipher_Encrypt(eng, ref, &p, len ? pt : NULL, len, hct, &hlen) == HDS_OK &&
                    hlen == len + 16) {
                    blen = bssl_seal(bk, key_len, p.iv, aad, aad_len, pt, len, bct);
                    perturb(hct, hlen);
                    if (blen == hlen && memcmp(hct, bct, hlen) == 0) enc_match++;
                }

                /* D3: BoringSSL seals under a stream IV; Hades decrypts. */
                stream_bytes(p.iv, sizeof p.iv);
                blen = bssl_seal(bk, key_len, p.iv, aad, aad_len, pt, len, bct);
                if (blen != len + 16) {
                    fail("D3: BoringSSL seal");
                    continue;
                }
                perturb(bct, blen);
                plen = sizeof back;
                if (HDS_Cipher_Decrypt(eng, ref, &p, bct, blen, back, &plen) == HDS_OK && plen == len &&
                    memcmp(back, pt, len) == 0)
                    dec_match++;

                /* D3 tamper agreement (normal mode only): one bit of C ‖ T, or of the AAD. */
                if (mode == MODE_NORMAL) {
                    size_t where = stream_below((blen + aad_len) * 8);
                    uint8_t *tgt = where < blen * 8 ? bct : aad;
                    size_t bit = where < blen * 8 ? where : where - blen * 8;
                    HDS_Result r;
                    int bssl_ok;
                    tgt[bit / 8] ^= (uint8_t)(1u << (bit % 8));
                    memset(back, 0xA5, sizeof back);
                    plen = sizeof back;
                    r = HDS_Cipher_Decrypt(eng, ref, &p, bct, blen, back, &plen);
                    bssl_ok = bssl_open(k, key_len, p.iv, aad, aad_len, bct, blen, bback);
                    if (r == HDS_ERR_AUTH && plen == sizeof back && all_zero(back, len) && !bssl_ok)
                        tamper_ok++;
                    else
                        printf("D3: tamper %u/%u: Hades %d, BoringSSL %s\n", s, c, (int)r,
                               bssl_ok ? "accepted" : "rejected");
                }
                memset(pt, 0, sizeof pt);
                memset(back, 0, sizeof back);
            }

            /* D7: HDS1 export of the same key. */
            {
                uint8_t blob[HDS_HDS1_LEN_256], bt[16], bkm[16], de[32];
                size_t blob_len = sizeof blob, body;
                n_exp++;
                if (HDS_Key_Export(eng, ref, HDS_SCOPE_PERSISTENT, blob, &blob_len) == HDS_OK &&
                    blob_len == (key_len == 16 ? (size_t)HDS_HDS1_LEN_128 : (size_t)HDS_HDS1_LEN_256)) {
                    perturb(blob, blob_len);
                    body = blob_len - 16;
                    bkey(kmac, 16, bkm);
                    maes_test_decode(&dom, blob + 16, key_len, de);
                    if (AES_CMAC(bt, bkm, 16, blob, body) == 1 && memcmp(bt, blob + body, 16) == 0 &&
                        memcmp(blob, "HDS1", 4) == 0 && memcmp(blob + 4, dom.app_tag, 8) == 0 &&
                        blob[12] == (key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256) &&
                        blob[13] == usage && blob[14] == 0x01 && blob[15] == 0x00 &&
                        memcmp(de, k, key_len) == 0)
                        exp_match++;
                    memset(bkm, 0, sizeof bkm);
                    memset(de, 0, sizeof de);
                }
            }
            release(ref);
            memset(k, 0, sizeof k);
            memset(bk, 0, sizeof bk);
        }
    }
    memset(kmac, 0, sizeof kmac);
    report("D2 GCM-AE (HDS_Cipher_Encrypt vs EVP_AEAD_CTX_seal)", enc_match, n_gcm);
    report("D3 GCM-AD (EVP_AEAD_CTX_seal -> HDS_Cipher_Decrypt)", dec_match, n_gcm);
    if (mode == MODE_NORMAL) {
        printf("  D3 tamper rejected by both: %u/%u\n", tamper_ok, n_gcm);
        if (tamper_ok != n_gcm) fail("D3: tamper agreement");
    }
    report("D7 HDS1 export tag (HDS_Key_Export vs AES_CMAC over k_mac)", exp_match, n_exp);
}

/* ---- D4 / D5: RFC 3394 under a KEK handle ------------------------------------------------------ */

static void test_kw(void) {
    /* (kek_len, key_len): D4 needs kek >= key; D5 accepts any. */
    static const size_t PAIRS[4][2] = {{16, 16}, {32, 16}, {32, 32}, {16, 32}};
    unsigned w_match = 0, w_total = 0, u_match = 0, u_total = 0, wrong_ok = 0, wrong_total = 0, pi, i;
    for (pi = 0; pi < 4; pi++) {
        size_t kek_len = PAIRS[pi][0], key_len = PAIRS[pi][1];
        for (i = 0; i < WRAP_PER_PAIR; i++) {
            uint8_t kek[32], bkek[32], k[32], other[32], h[8], hw[48], bw[48], bp[40];
            uint8_t usage = (uint8_t)(stream_below(HDS_USAGE_ALL) + 1);
            HDS_KeyRef rkek, rk = 0, rnew = 0;
            size_t hlen = sizeof hw;
            stream_bytes(kek, kek_len);
            stream_bytes(k, key_len);
            stream_bytes(other, kek_len);
            bkey(kek, kek_len, bkek);
            header(h, key_len, usage);
            rkek = load_key(kek, kek_len, HDS_USAGE_WRAP | HDS_USAGE_UNWRAP);
            if (rkek == 0) {
                fail("KEK load");
                continue;
            }

            /* D4: only where the KEK is at least as long as the key (HDS_Key_Wrap rule). */
            if (kek_len >= key_len) {
                w_total++;
                rk = load_key(k, key_len, (uint8_t)(usage | HDS_USAGE_EXPORT));
                header(h, key_len, (uint8_t)(usage | HDS_USAGE_EXPORT));
                if (rk != 0 && HDS_Key_Wrap(eng, rk, rkek, hw, &hlen) == HDS_OK &&
                    hlen == 16 + key_len && bssl_wrap(bkek, kek_len, h, k, key_len, bw) == 0) {
                    perturb(hw, hlen);
                    if (memcmp(hw, bw, hlen) == 0 &&
                        bssl_unwrap(bkek, kek_len, hw, hlen, bp) == (int)(8 + key_len) &&
                        memcmp(bp, h, 8) == 0 && memcmp(bp + 8, k, key_len) == 0)
                        w_match++;
                }
                release(rk);
                header(h, key_len, usage);
            }

            /* D5: BoringSSL wraps, Hades unwraps under the KEK handle. */
            u_total++;
            if (bssl_wrap(bkek, kek_len, h, k, key_len, bw) == 0) {
                perturb(bw, 16 + key_len);
                if (HDS_Key_UnwrapWith(eng, rkek, bw, 16 + key_len, &rnew) == HDS_OK &&
                    slot_holds(rnew, k, key_len, usage))
                    u_match++;
                release(rnew);
                rnew = 0;
            } else {
                fail("D5: BoringSSL wrap");
            }

            /* D5 wrong-KEK agreement (normal mode only). */
            if (mode == MODE_NORMAL) {
                int hades_rejects, bssl_rejects;
                wrong_total++;
                if (bssl_wrap(other, kek_len, h, k, key_len, bw) != 0) {
                    fail("D5: BoringSSL wrap under other KEK");
                } else {
                    hades_rejects =
                        HDS_Key_UnwrapWith(eng, rkek, bw, 16 + key_len, &rnew) == HDS_ERR_INVALID_BLOB &&
                        rnew == 0;
                    bssl_rejects = bssl_unwrap(kek, kek_len, bw, 16 + key_len, bp) == -1;
                    if (hades_rejects && bssl_rejects) wrong_ok++;
                    release(rnew);
                    rnew = 0;
                }
            }
            release(rkek);
            memset(k, 0, sizeof k);
            memset(kek, 0, sizeof kek);
            memset(bkek, 0, sizeof bkek);
            memset(bp, 0, sizeof bp);
        }
    }
    report("D4 KW wrap (HDS_Key_Wrap vs AES_wrap_key / AES_unwrap_key)", w_match, w_total);
    report("D5 KW unwrap (AES_wrap_key -> HDS_Key_UnwrapWith)", u_match, u_total);
    if (mode == MODE_NORMAL) {
        printf("  D5 wrong KEK rejected by both: %u/%u\n", wrong_ok, wrong_total);
        if (wrong_ok != wrong_total) fail("D5: wrong-KEK agreement");
    }
}

/* ---- D6: CMAC over the masked core ------------------------------------------------------------- */

static void test_cmac(void) {
    unsigned match = 0, total = 0, s, i;
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        for (i = 0; i < CMAC_PER_SIZE; i++) {
            uint8_t k[32], bk[32], e[32], msg[MAX_MSG], ht[16], bt[16];
            size_t len = i < 10 ? EDGES[i] : stream_below(MAX_MSG + 1);
            hds_maes_ctx ctx;
            stream_bytes(k, key_len);
            stream_bytes(msg, len);
            bkey(k, key_len, bk);
            maes_test_encode(&dom, k, key_len, e); /* TEST-ONLY encoder: k -> ê */
            total++;
            if (hds_maes_init(&ctx, &dom, e, key_len) == 0 &&
                hds_cmacm_generate(&ctx, len ? msg : NULL, len, ht) == 0 &&
                AES_CMAC(bt, bk, key_len, msg, len) == 1) {
                perturb(ht, sizeof ht);
                if (memcmp(ht, bt, 16) == 0) match++;
            }
            hds_maes_wipe(&ctx);
            memset(k, 0, sizeof k);
            memset(bk, 0, sizeof bk);
            memset(e, 0, sizeof e);
        }
    }
    report("D6 CMAC (hds_cmacm_generate vs AES_CMAC)", match, total);
}

int main(int argc, char **argv) {
    uint8_t *blob, domain[HDS_DOMAIN_FILE_LEN];
    char path[4096];
    FILE *f;
    uint64_t seed = 0x6273736c64696666ull; /* "bssldiff" */
    int i, rc;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <blob-dir> [--seed <u64>] [--perturb | --wrong-key]\n", argv[0]);
        return 2;
    }
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--perturb") == 0) mode = MODE_PERTURB;
        else if (strcmp(argv[i], "--wrong-key") == 0) mode = MODE_WRONG_KEY;
        else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) seed = strtoull(argv[++i], NULL, 0);
        else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    blob = read_blob(argv[1], "c1_stageC_seed1.hdsr");
    snprintf(path, sizeof path, "%s/domain/d1.hdse", argv[1]);
    f = fopen(path, "rb");
    if (blob == NULL || f == NULL || fread(domain, 1, sizeof domain, f) != sizeof domain ||
        hds_domain_load(&dom, domain, sizeof domain) != 0) {
        printf("FATAL: cannot load the C.1 root or example data seed 1\n");
        if (f != NULL) fclose(f);
        free(blob);
        return 1;
    }
    fclose(f);
    if (hds_engine_init_explicit(&eng, blob, HDS_ROOT_BLOB_LEN, domain, sizeof domain) != HDS_OK) {
        printf("FATAL: hds_engine_init_explicit\n");
        free(blob);
        return 1;
    }

    st = seed;
    printf("Hades vs BoringSSL differential (seed %llu)%s\n", (unsigned long long)seed,
           mode == MODE_PERTURB ? " - NEGATIVE CONTROL: perturbed outputs"
           : mode == MODE_WRONG_KEY ? " - NEGATIVE CONTROL: BoringSSL fed the wrong key" : "");
    test_model_a();
    test_gcm_and_export();
    test_kw();
    test_cmac();
    if (hds_test_slots_in_use(eng) != 0) fail("slots left in use");

    rc = failures != 0 || families_bad != 0;
    if (mode == MODE_NORMAL) {
        if (rc) printf("FAILED: %d harness check(s), %d family count(s) wrong\n", failures, families_bad);
        else printf("PASSED\n");
    } else {
        if (rc) printf("NEGATIVE CONTROL FAILED: %d harness error(s), %d family count(s) not fully caught\n",
                       failures, families_bad);
        else printf("NEGATIVE CONTROL OK\n");
    }
    HDS_Engine_Free(eng);
    memset(&dom, 0, sizeof dom);
    free(blob);
    return rc;
}
