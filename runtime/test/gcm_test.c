/*
 * gcm_test.c — host tests for AES-GCM over a key handle (docs/key-domain.md §8, §10 row 2.6).
 * Links hades_runtime_testhooks (chosen-IV entry, RNG override, GCM probe, tag-check switch) and
 * the reference oracle (AES, KW, GCM — each checked against NIST vectors in reference/).
 *
 * Usage: gcm_test <blob-dir> <vectors-dir> [--skip-tag-check | --leak-scan [--zero-mask]]
 *
 * Every key enters the engine the way the product does: the reference KW wraps H ‖ k under the
 * root key (FIPS-197 C.1 published key, c1_stageC_seed1.hdsr, example data seed 1) and
 * HDS_Key_Unwrap loads it as ê. The test never hands the engine a clear key.
 *
 * Oracles:
 *   T1 CAVP gcmEncryptExtIV128/256: cases with IVlen 96 and Taglen 128 through the chosen-IV test
 *      entry; C and T must match, and HDS_Cipher_Decrypt of the vector must return PT. Other
 *      parameters are skipped BY PARAMETER (files untouched) and counted: 375 run, 7,500 skipped
 *      per file, asserted;
 *   T2 CAVP gcmDecrypt128/256: 375 run per file; the 196 / 191 FAIL cases must give HDS_ERR_AUTH
 *      with the output zeroed, the rest must return PT;
 *   T3 differential vs reference GCM: 102 public test keys per size × 7 lengths (AAD lengths
 *      cycling): Hades encrypt (RNG IV) → reference decrypt; reference encrypt → Hades decrypt;
 *      Hades → Hades (in == out on every other case); tag/C/AAD/IV tampering → HDS_ERR_AUTH, zeroed;
 *   T4 identical C ‖ T under two deterministic RNG streams and the OS RNG; GHASH shares differ;
 *   T5 10,000 encrypts → 10,000 distinct IVs (sanity, not a proof);
 *   T6 usage, refs and arguments;
 *   T8 SP 800-38D §8.3 cap (android.md §7): a slot counter set to 2³² − 1 by a test hook allows
 *      one encryption; the next three return HDS_ERR_USAGE with zeroed output and IV and an
 *      untouched out_len; decrypt still works at the cap; a fresh slot starts at 0. T5 also checks
 *      that the counter reads 10,000.
 *   --leak-scan (T7): every probe point of the GCM ctx is searched for any 4-byte window of the
 *      clear H_g and of every clear Y_i (from a test-local GHASH); 0 hits expected. Buffers only:
 *      no registers or stack; not a DCA result.
 * Negative controls (key-domain §10 row 2.6 and ctest):
 *   --skip-tag-check: open accepts any tag; T2 must report accepted FAIL vectors;
 *   a build-dir vector copy with a flipped tag byte must be reported as a divergence;
 *   --leak-scan --zero-mask: a zero RNG must trip the leak scan;
 *   --no-gcm-cap (android.md §10 row 3.4): with the cap check disabled, T8 must report the cap not
 *      enforced.
 *
 * All keys are public (NIST CAVP, FIPS-197 C.1, a fixed splitmix64 stream). Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "gcm_ref.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_gcm.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "rsp_reader.h"
#include "test_support.h"

#define FIELD_CAP 256
#define DIFF_KEYS 102
#define IV_RUNS 10000

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */

static int failures = 0;
static HDS_Engine *eng = NULL;

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static int all_zero(const uint8_t *b, size_t n) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

/* Returns 1 if equal; otherwise prints the first diverging byte with `source` and returns 0. */
static int same(const char *source, const char *what, const uint8_t *exp, const uint8_t *act,
                size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (exp[i] != act[i]) {
            printf("%s: %s first diverging byte: index %u (expected %02x, actual %02x)\n", source,
                   what, (unsigned)i, exp[i], act[i]);
            return 0;
        }
    }
    return 1;
}

/* ---- Keys into the engine (Model A, like the backend) ------------------------------------- */

static HDS_KeyRef load_key(const uint8_t *k, size_t key_len, uint8_t usage) {
    aes_ref_ctx ctx;
    uint8_t p[40], c[48];
    HDS_KeyRef ref = 0;
    memset(p, 0, 8);
    p[0] = 0x48;
    p[1] = 0x01;
    p[2] = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    p[3] = usage;
    memcpy(p + 8, k, key_len);
    aes_ref_init(&ctx, ROOT_KEY, 16);
    if (kw_ref_wrap(&ctx, p, 8 + key_len, c) != 0 ||
        HDS_Key_Unwrap(eng, c, 16 + key_len, &ref) != HDS_OK) {
        ref = 0;
    }
    memset(p, 0, sizeof p);
    memset(&ctx, 0, sizeof ctx);
    return ref;
}

static void release(HDS_KeyRef ref) {
    if (HDS_Key_Release(eng, ref) != HDS_OK) fail("release");
}

static void stream_bytes(uint64_t *st, uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(st);
}

static void params_init(HDS_CipherParams *p, const uint8_t *iv, const uint8_t *aad, size_t aad_len) {
    memset(p, 0, sizeof *p);
    p->mode = HDS_MODE_AES_GCM;
    if (iv != NULL) memcpy(p->iv, iv, HDS_GCM_IV_LEN);
    p->aad = aad;
    p->aad_len = aad_len;
}

/* ---- T1 / T2: CAVP ----------------------------------------------------------------------- */

typedef struct {
    long keylen, ivlen, ptlen, aadlen, taglen, count;
    int have_key, have_iv, have_pt, have_aad, have_ct, have_tag, is_fail;
    uint8_t key[32], iv[FIELD_CAP], pt[FIELD_CAP], aad[FIELD_CAP], ct[FIELD_CAP], tag[16];
    size_t key_len, iv_len, pt_len, aad_len, ct_len, tag_len;
} gcm_record;

typedef struct {
    unsigned cases, run, skipped, pass, fail_cases, fail_accepted;
} cavp_counts;

static void record_reset(gcm_record *r) {
    r->count = -1;
    r->have_key = r->have_iv = r->have_pt = r->have_aad = r->have_ct = r->have_tag = 0;
    r->is_fail = 0;
}

/* Runs one record. Returns 0, or -1 if malformed (fatal). */
static int run_record(const char *file, int decrypt, size_t file_key_len, const gcm_record *r,
                      cavp_counts *n) {
    char src[256];
    uint8_t buf[FIELD_CAP + 16], out[FIELD_CAP + 16];
    HDS_CipherParams p;
    HDS_KeyRef ref;
    HDS_Result res;
    size_t olen;
    int ok = 1;

    snprintf(src, sizeof src, "%s [Keylen = %ld, IVlen = %ld, PTlen = %ld, AADlen = %ld, "
             "Taglen = %ld] Count=%ld", file, r->keylen, r->ivlen, r->ptlen, r->aadlen, r->taglen,
             r->count);
    if (r->count < 0 || !r->have_key || !r->have_iv || !r->have_aad || !r->have_ct ||
        !r->have_tag || (decrypt ? (r->have_pt == r->is_fail) : (!r->have_pt || r->is_fail)) ||
        r->keylen != (long)(8 * file_key_len) || r->key_len != file_key_len ||
        (long)(8 * r->iv_len) != r->ivlen || (long)(8 * r->aad_len) != r->aadlen ||
        (long)(8 * r->ct_len) != r->ptlen || (long)(8 * r->tag_len) != r->taglen ||
        (r->have_pt && r->pt_len != r->ct_len)) {
        printf("FATAL %s: malformed or incomplete record\n", src);
        return -1;
    }
    n->cases++;
    /* Filtered by parameter, never by editing the file (key-domain §8). */
    if (r->ivlen != 96 || r->taglen != 128) {
        n->skipped++;
        return 0;
    }
    n->run++;
    if (decrypt && r->is_fail) n->fail_cases++;

    ref = load_key(r->key, r->key_len, (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT));
    if (ref == 0) {
        printf("%s: key rejected by HDS_Key_Unwrap\n", src);
        fail("CAVP: load key");
        return 0;
    }
    params_init(&p, r->iv, r->aad, r->aad_len);
    memcpy(buf, r->ct, r->ct_len);
    memcpy(buf + r->ct_len, r->tag, 16);

    if (!decrypt) {
        olen = sizeof out;
        res = hds_test_cipher_encrypt_iv(eng, ref, &p, r->pt, r->pt_len, out, &olen);
        if (res != HDS_OK || olen != r->pt_len + 16) {
            printf("%s: encrypt refused\n", src);
            ok = 0;
        } else if (!same(src, "CT", r->ct, out, r->ct_len) ||
                   !same(src, "Tag", r->tag, out + r->ct_len, 16)) {
            ok = 0;
        }
        olen = sizeof out;
        memset(out, 0xa5, sizeof out);
        res = HDS_Cipher_Decrypt(eng, ref, &p, buf, r->ct_len + 16, out, &olen);
        if (res != HDS_OK || olen != r->ct_len || !same(src, "PT", r->pt, out, r->pt_len)) {
            printf("%s: the vector does not decrypt back to PT\n", src);
            ok = 0;
        }
    } else {
        olen = sizeof out;
        memset(out, 0xa5, sizeof out);
        res = HDS_Cipher_Decrypt(eng, ref, &p, buf, r->ct_len + 16, out, &olen);
        if (r->is_fail) {
            if (res != HDS_ERR_AUTH) {
                printf("%s: FAIL vector was accepted\n", src);
                n->fail_accepted++;
                ok = 0;
            } else if (!all_zero(out, r->ct_len)) {
                printf("%s: rejected, but the output was not zeroed\n", src);
                ok = 0;
            } else if (olen != sizeof out) {
                printf("%s: rejected, but *out_len was written\n", src);
                ok = 0;
            }
        } else if (res != HDS_OK || olen != r->ct_len) {
            printf("%s: valid vector was rejected\n", src);
            ok = 0;
        } else if (!same(src, "PT", r->pt, out, r->pt_len)) {
            ok = 0;
        }
    }
    release(ref);
    if (ok) n->pass++;
    return 0;
}

static void run_file(const char *dir, const char *file, int decrypt, size_t key_len,
                     unsigned exp_fail) {
    rsp_reader rd;
    gcm_record *r = (gcm_record *)calloc(1, sizeof *r);
    cavp_counts n;
    int tok, bad = 0, in_record = 0;
    char *name, *value;
    memset(&n, 0, sizeof n);
    if (r == NULL || rsp_open(&rd, dir, file) != 0) {
        printf("FATAL cannot open %s/%s\n", dir, file);
        fail("CAVP: open");
        free(r);
        return;
    }
    r->keylen = r->ivlen = r->ptlen = r->aadlen = r->taglen = -1;
    record_reset(r);
    while (!bad) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR) {
            printf("FATAL %s line %u: unreadable\n", file, rd.lineno);
            bad = 1;
            break;
        }
        if (tok == RSP_EOF || tok == RSP_HEADER || strcmp(name, "Count") == 0) {
            if (in_record) {
                if (run_record(file, decrypt, key_len, r, &n) != 0) {
                    bad = 1;
                    break;
                }
                in_record = 0;
                record_reset(r);
            }
            if (tok == RSP_EOF) break;
            if (tok == RSP_HEADER) {
                long v = strtol(value, NULL, 10);
                if (strcmp(name, "Keylen") == 0) r->keylen = v;
                else if (strcmp(name, "IVlen") == 0) r->ivlen = v;
                else if (strcmp(name, "PTlen") == 0) r->ptlen = v;
                else if (strcmp(name, "AADlen") == 0) r->aadlen = v;
                else if (strcmp(name, "Taglen") == 0) r->taglen = v;
                else {
                    printf("FATAL %s line %u: unknown header '%s'\n", file, rd.lineno, name);
                    bad = 1;
                }
                continue;
            }
            r->count = strtol(value, NULL, 10);
            in_record = 1;
            continue;
        }
        if (!in_record) {
            bad = 1;
        } else if (strcmp(name, "Key") == 0) {
            bad = !(r->have_key = rsp_hex(value, r->key, sizeof r->key, &r->key_len) == 0);
        } else if (strcmp(name, "IV") == 0) {
            bad = !(r->have_iv = rsp_hex(value, r->iv, FIELD_CAP, &r->iv_len) == 0);
        } else if (strcmp(name, "PT") == 0) {
            bad = !(r->have_pt = rsp_hex(value, r->pt, FIELD_CAP, &r->pt_len) == 0);
        } else if (strcmp(name, "AAD") == 0) {
            bad = !(r->have_aad = rsp_hex(value, r->aad, FIELD_CAP, &r->aad_len) == 0);
        } else if (strcmp(name, "CT") == 0) {
            bad = !(r->have_ct = rsp_hex(value, r->ct, FIELD_CAP, &r->ct_len) == 0);
        } else if (strcmp(name, "Tag") == 0) {
            bad = !(r->have_tag = rsp_hex(value, r->tag, sizeof r->tag, &r->tag_len) == 0);
        } else if (strcmp(name, "FAIL") == 0 && value[0] == '\0') {
            r->is_fail = 1;
        } else {
            bad = 1;
        }
        if (bad) printf("FATAL %s line %u: malformed '%s'\n", file, rd.lineno, name);
    }
    rsp_close(&rd);
    free(r);
    if (bad) fail("CAVP: parse");
    printf("%s %s: %u cases, %u run (96-bit IV, 128-bit tag), %u skipped by parameter; "
           "%u/%u pass; %u FAIL vectors, FAIL vectors accepted: %u\n",
           decrypt ? "T2" : "T1", file, n.cases, n.run, n.skipped, n.pass, n.run, n.fail_cases,
           n.fail_accepted);
    if (n.cases != 7875 || n.run != 375 || n.skipped != 7500 || n.fail_cases != exp_fail) {
        printf("%s: expected 7875 cases, 375 run, 7500 skipped, %u FAIL\n", file, exp_fail);
        fail("CAVP: counts");
    }
    if (n.pass != n.run) fail("CAVP: vectors");
}

/* ---- T3: differential vs reference GCM, round-trip, tampering ----------------------------- */

/* 1 if decrypt is rejected with AUTH and out is zeroed. */
static int auth_rejected(HDS_KeyRef ref, const HDS_CipherParams *p, const uint8_t *in, size_t len) {
    uint8_t out[1024 + 16];
    size_t olen = sizeof out;
    memset(out, 0xa5, sizeof out);
    return HDS_Cipher_Decrypt(eng, ref, p, in, len, out, &olen) == HDS_ERR_AUTH &&
           olen == sizeof out && all_zero(out, len - 16);
}

static void test_differential(void) {
    static const size_t PT_LENS[] = {0, 1, 15, 16, 17, 64, 1000};
    static const size_t AAD_LENS[] = {0, 1, 20, 100};
    uint64_t st = 0x48414445532d3236ull; /* "HADES-26" */
    unsigned cases = 0, ok_cases = 0, tamper = 0, tamper_ok = 0;
    int s, k;
    size_t j;
    for (s = 0; s < 2; s++) {
        size_t key_len = s == 0 ? 16 : 32;
        for (k = 0; k < DIFF_KEYS; k++) {
            uint8_t key[32];
            aes_ref_ctx rctx;
            HDS_KeyRef ref;
            stream_bytes(&st, key, key_len);
            aes_ref_init(&rctx, key, key_len);
            ref = load_key(key, key_len, (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT));
            if (ref == 0) {
                fail("T3: load key");
                continue;
            }
            for (j = 0; j < sizeof PT_LENS / sizeof PT_LENS[0]; j++) {
                size_t len = PT_LENS[j], aad_len = AAD_LENS[(j + (size_t)k) % 4], olen;
                uint8_t pt[1000], aad[100], ct[1000 + 16], back[1000 + 16], iv[12], rtag[16];
                HDS_CipherParams p;
                int ok = 1, b;
                cases++;
                stream_bytes(&st, pt, len);
                stream_bytes(&st, aad, aad_len);
                params_init(&p, NULL, aad, aad_len);
                /* Hades encrypt (RNG IV) → reference decrypt. */
                olen = sizeof ct;
                if (HDS_Cipher_Encrypt(eng, ref, &p, pt, len, ct, &olen) != HDS_OK ||
                    olen != len + 16) {
                    ok = 0;
                } else if (gcm_ref_decrypt(&rctx, p.iv, 12, aad, aad_len, ct, len, ct + len, 16,
                                           back) != 0 || memcmp(back, pt, len) != 0) {
                    printf("T3: reference rejects or mis-decrypts Hades output (AES-%d key %d len %u)\n",
                           s ? 256 : 128, k, (unsigned)len);
                    ok = 0;
                }
                /* Hades → Hades; in == out on every other case. */
                if (ok) {
                    uint8_t *dst = (j % 2 == 0) ? back : ct;
                    if (dst == back) memcpy(back, ct, len + 16);
                    olen = sizeof back;
                    if (HDS_Cipher_Decrypt(eng, ref, &p, dst, len + 16, dst, &olen) != HDS_OK ||
                        olen != len || memcmp(dst, pt, len) != 0) {
                        printf("T3: Hades round-trip failed (len %u)\n", (unsigned)len);
                        ok = 0;
                    }
                }
                /* Reference encrypt → Hades decrypt. */
                stream_bytes(&st, iv, 12);
                gcm_ref_encrypt(&rctx, iv, 12, aad, aad_len, pt, len, ct, rtag, 16);
                memcpy(ct + len, rtag, 16);
                params_init(&p, iv, aad, aad_len);
                olen = sizeof back;
                if (HDS_Cipher_Decrypt(eng, ref, &p, ct, len + 16, back, &olen) != HDS_OK ||
                    olen != len || memcmp(back, pt, len) != 0) {
                    printf("T3: Hades rejects or mis-decrypts reference output (len %u)\n",
                           (unsigned)len);
                    ok = 0;
                }
                if (ok) ok_cases++;
                /* Tampering, on the first 8 keys per size: every tag bit, one bit of C, AAD, IV. */
                if (k < 8) {
                    for (b = 0; b < 128; b++) {
                        ct[len + b / 8] ^= (uint8_t)(1u << (b % 8));
                        tamper++;
                        tamper_ok += (unsigned)auth_rejected(ref, &p, ct, len + 16);
                        ct[len + b / 8] ^= (uint8_t)(1u << (b % 8));
                    }
                    if (len > 0) {
                        ct[len / 2] ^= 0x10;
                        tamper++;
                        tamper_ok += (unsigned)auth_rejected(ref, &p, ct, len + 16);
                        ct[len / 2] ^= 0x10;
                    }
                    if (aad_len > 0) {
                        aad[aad_len - 1] ^= 0x01;
                        tamper++;
                        tamper_ok += (unsigned)auth_rejected(ref, &p, ct, len + 16);
                        aad[aad_len - 1] ^= 0x01;
                    }
                    p.iv[5] ^= 0x80;
                    tamper++;
                    tamper_ok += (unsigned)auth_rejected(ref, &p, ct, len + 16);
                }
            }
            release(ref);
            memset(key, 0, sizeof key);
            memset(&rctx, 0, sizeof rctx);
        }
    }
    printf("T3 differential vs reference GCM + round-trip: %u/%u cases (%d keys x 2 sizes x 7 lengths)\n",
           ok_cases, cases, DIFF_KEYS);
    printf("T3 tampering rejected with AUTH and zeroed output: %u/%u\n", tamper_ok, tamper);
    if (cases != 2u * DIFF_KEYS * 7u || ok_cases != cases) fail("T3: differential");
    if (tamper == 0 || tamper_ok != tamper) fail("T3: tampering");
}

/* ---- T4: RNG independence ------------------------------------------------------------------ */

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    stream_bytes((uint64_t *)user, buf, n);
    return 0;
}

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static uint8_t first_y0[16];
static int have_first_y0;

static void capture_probe(void *user, const hds_gcm_ctx *ctx, const char *where) {
    (void)user;
    if (!have_first_y0 && strcmp(where, "ghash-product") == 0) {
        memcpy(first_y0, ctx->y0, 16);
        have_first_y0 = 1;
    }
}

static void test_rng_independence(void) {
    uint64_t st = 0x524e472d32362d30ull, sa, sb;
    int s, k, same_out = 0, diff_shares = 0, total = 0;
    for (s = 0; s < 2; s++) {
        size_t key_len = s == 0 ? 16 : 32;
        for (k = 0; k < 20; k++) {
            uint8_t key[32], pt[64], aad[20], iv[12], o[3][64 + 16], y[2][16];
            HDS_CipherParams p;
            HDS_KeyRef ref;
            int run, ok = 1;
            stream_bytes(&st, key, key_len);
            stream_bytes(&st, pt, sizeof pt);
            stream_bytes(&st, aad, sizeof aad);
            stream_bytes(&st, iv, sizeof iv);
            ref = load_key(key, key_len, HDS_USAGE_ENCRYPT);
            if (ref == 0) {
                fail("T4: load key");
                continue;
            }
            params_init(&p, iv, aad, sizeof aad);
            sa = 0xaaaa0026ull + (uint64_t)k;
            sb = 0xbbbb0026ull + (uint64_t)k;
            for (run = 0; run < 3; run++) {
                size_t olen = sizeof o[run];
                if (run == 0) hds_test_set_rng(stream_rng, &sa);
                if (run == 1) hds_test_set_rng(stream_rng, &sb);
                have_first_y0 = 0;
                hds_test_set_gcm_probe(capture_probe, NULL);
                if (hds_test_cipher_encrypt_iv(eng, ref, &p, pt, sizeof pt, o[run], &olen) != HDS_OK)
                    ok = 0;
                hds_test_set_gcm_probe(NULL, NULL);
                hds_test_set_rng(NULL, NULL);
                if (run < 2) memcpy(y[run], first_y0, 16);
            }
            total++;
            if (ok && memcmp(o[0], o[1], sizeof o[0]) == 0 && memcmp(o[0], o[2], sizeof o[0]) == 0)
                same_out++;
            if (memcmp(y[0], y[1], 16) != 0) diff_shares++;
            release(ref);
            memset(key, 0, sizeof key);
        }
    }
    printf("T4 identical C || T under RNG streams A, B and the OS RNG: %d/%d\n", same_out, total);
    printf("T4 GHASH shares differ between streams A and B: %d/%d\n", diff_shares, total);
    if (total != 40 || same_out != total || diff_shares != total) fail("T4: RNG independence");
}

/* ---- T5: IV freshness ---------------------------------------------------------------------- */

static int cmp_iv(const void *a, const void *b) { return memcmp(a, b, 12); }

static void test_iv_freshness(void) {
    static uint8_t ivs[IV_RUNS][12];
    uint8_t key[16], out[16];
    HDS_KeyRef ref;
    uint64_t st = 0x49562d6672657368ull;
    int i, dup = 0, bad = 0;
    stream_bytes(&st, key, 16);
    ref = load_key(key, 16, HDS_USAGE_ENCRYPT);
    if (ref == 0) {
        fail("T5: load key");
        return;
    }
    for (i = 0; i < IV_RUNS; i++) {
        HDS_CipherParams p;
        size_t olen = sizeof out;
        params_init(&p, NULL, NULL, 0);
        if (HDS_Cipher_Encrypt(eng, ref, &p, NULL, 0, out, &olen) != HDS_OK) bad++;
        memcpy(ivs[i], p.iv, 12);
    }
    qsort(ivs, IV_RUNS, 12, cmp_iv);
    for (i = 1; i < IV_RUNS; i++) dup += memcmp(ivs[i - 1], ivs[i], 12) == 0;
    {
        hds_slot s;
        memset(&s, 0, sizeof s);
        if (hds_test_slot_peek(eng, ref, &s) != HDS_OK || s.gcm_invocations != IV_RUNS) bad++;
        printf("T5 distinct IVs over %d encrypts: %d duplicates, %d errors, slot counter %llu\n", IV_RUNS, dup,
               bad, (unsigned long long)s.gcm_invocations);
        memset(&s, 0, sizeof s);
    }
    if (dup != 0 || bad != 0) fail("T5: IV freshness");
    release(ref);
}

/* ---- T8: SP 800-38D §8.3 invocation cap, per slot (android.md §7) ---------------------------- */

/* Returns 1 if the cap held: at 2³² − 1 one encrypt passes, the next is USAGE with zeroed output. */
static int test_iv_cap(void) {
    uint8_t key[32], pt[40], out[56], back[40];
    uint64_t st = 0x49562d6361702121ull;
    HDS_KeyRef ref, ref2;
    HDS_CipherParams p, p2;
    size_t olen, blen;
    hds_slot s;
    int ok = 1, capped = 0, i;
    memset(&s, 0, sizeof s);
    stream_bytes(&st, key, sizeof key);
    stream_bytes(&st, pt, sizeof pt);
    ref = load_key(key, 32, HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT);
    if (ref == 0 || hds_test_set_gcm_invocations(eng, ref, HDS_GCM_MAX_INVOCATIONS - 1u) != HDS_OK) {
        fail("T8: load key");
        return 0;
    }
    params_init(&p, NULL, pt, 8);
    olen = sizeof out;
    if (HDS_Cipher_Encrypt(eng, ref, &p, pt, sizeof pt, out, &olen) != HDS_OK || olen != sizeof out) {
        printf("T8: the last encryption under the cap failed\n");
        ok = 0;
    }
    /* At the cap, decrypt still works (it doesn't count). */
    blen = sizeof back;
    if (HDS_Cipher_Decrypt(eng, ref, &p, out, olen, back, &blen) != HDS_OK || memcmp(back, pt, sizeof pt) != 0) {
        printf("T8: decrypt at the cap\n");
        ok = 0;
    }
    for (i = 0; i < 3; i++) { /* every call past the cap is refused, IV and output untouched */
        HDS_Result r;
        params_init(&p2, NULL, pt, 8);
        memset(out, 0xa5, sizeof out);
        olen = sizeof out;
        r = HDS_Cipher_Encrypt(eng, ref, &p2, pt, sizeof pt, out, &olen);
        if (r == HDS_ERR_USAGE) {
            int z;
            size_t j;
            for (z = 1, j = 0; j < sizeof out; j++) z &= out[j] == 0;
            for (j = 0; j < HDS_GCM_IV_LEN; j++) z &= p2.iv[j] == 0;
            if (z && olen == sizeof out) capped++;
            else printf("T8: refused, but output, IV or out_len touched\n");
        }
    }
    if (hds_test_slot_peek(eng, ref, &s) != HDS_OK || s.gcm_invocations != HDS_GCM_MAX_INVOCATIONS) ok = 0;
    if (capped != 3) ok = 0;
    printf("T8 IV cap: %d/3 encryptions past 2^32 refused with zeroed output; IV cap not enforced: %s\n", capped,
           capped == 3 ? "no" : "YES");
    release(ref);

    /* A key loaded again into a fresh slot starts a new count (per-slot budget, android §7). */
    ref2 = load_key(key, 32, HDS_USAGE_ENCRYPT);
    olen = sizeof out;
    params_init(&p2, NULL, NULL, 0);
    if (ref2 == 0 || hds_test_slot_peek(eng, ref2, &s) != HDS_OK || s.gcm_invocations != 0 ||
        HDS_Cipher_Encrypt(eng, ref2, &p2, pt, sizeof pt, out, &olen) != HDS_OK ||
        hds_test_slot_peek(eng, ref2, &s) != HDS_OK || s.gcm_invocations != 1) {
        printf("T8: a fresh slot does not start at 0\n");
        ok = 0;
    }
    if (ref2 != 0) release(ref2);
    memset(key, 0, sizeof key);
    memset(&s, 0, sizeof s);
    if (!ok) fail("T8: IV cap");
    return capped == 3;
}

/* ---- T6: usage, refs, arguments ------------------------------------------------------------ */

static void expect(HDS_Result got, HDS_Result want, const char *what, int *n, int *ok) {
    (*n)++;
    if (got == want) {
        (*ok)++;
    } else {
        printf("T6 %s: unexpected result %08x\n", what, (unsigned)got);
    }
}

static void test_usage_args(void) {
    uint8_t key[16], pt[32] = {0}, out[64], in[48];
    uint64_t st = 0x55534147452d3236ull;
    HDS_KeyRef enc, dec, both, stale;
    HDS_CipherParams p, bad_mode;
    size_t olen;
    int n = 0, ok = 0;
    stream_bytes(&st, key, 16);
    enc = load_key(key, 16, HDS_USAGE_ENCRYPT);
    dec = load_key(key, 16, HDS_USAGE_DECRYPT);
    both = load_key(key, 16, (uint8_t)(HDS_USAGE_ALL & ~(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT)));
    stale = load_key(key, 16, HDS_USAGE_ALL);
    if (enc == 0 || dec == 0 || both == 0 || stale == 0) {
        fail("T6: load keys");
        return;
    }
    release(stale);
    params_init(&p, NULL, NULL, 0);
    bad_mode = p;
    bad_mode.mode ^= 1u;

    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, &p, pt, 32, out, &olen), HDS_OK, "encrypt with ENCRYPT", &n, &ok);
    memcpy(in, out, 48);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, dec, &p, in, 48, out, &olen), HDS_OK, "decrypt with DECRYPT", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, dec, &p, pt, 32, out, &olen), HDS_ERR_USAGE, "encrypt, DECRYPT-only", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, enc, &p, in, 48, out, &olen), HDS_ERR_USAGE, "decrypt, ENCRYPT-only", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, both, &p, pt, 32, out, &olen), HDS_ERR_USAGE, "encrypt, other bits", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, both, &p, in, 48, out, &olen), HDS_ERR_USAGE, "decrypt, other bits", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, stale, &p, pt, 32, out, &olen), HDS_ERR_BAD_HANDLE, "encrypt, released ref", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, stale, &p, in, 48, out, &olen), HDS_ERR_BAD_HANDLE, "decrypt, released ref", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, 0, &p, in, 48, out, &olen), HDS_ERR_BAD_HANDLE, "decrypt, ref 0", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(NULL, enc, &p, pt, 32, out, &olen), HDS_ERR_ARG, "encrypt, NULL engine", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, NULL, pt, 32, out, &olen), HDS_ERR_ARG, "encrypt, NULL params", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, &bad_mode, pt, 32, out, &olen), HDS_ERR_ARG, "encrypt, wrong mode", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, &p, NULL, 32, out, &olen), HDS_ERR_ARG, "encrypt, NULL in", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, &p, pt, 32, NULL, &olen), HDS_ERR_ARG, "encrypt, NULL out", &n, &ok);
    expect(HDS_Cipher_Encrypt(eng, enc, &p, pt, 32, out, NULL), HDS_ERR_ARG, "encrypt, NULL out_len", &n, &ok);
    olen = 47;
    expect(HDS_Cipher_Encrypt(eng, enc, &p, pt, 32, out, &olen), HDS_ERR_ARG, "encrypt, capacity 47", &n, &ok);
    p.aad_len = 5;
    olen = sizeof out;
    expect(HDS_Cipher_Encrypt(eng, enc, &p, pt, 32, out, &olen), HDS_ERR_ARG, "encrypt, NULL aad", &n, &ok);
    p.aad_len = 0;
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, dec, &bad_mode, in, 48, out, &olen), HDS_ERR_ARG, "decrypt, wrong mode", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, dec, &p, in, 15, out, &olen), HDS_ERR_ARG, "decrypt, len 15", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, dec, &p, NULL, 48, out, &olen), HDS_ERR_ARG, "decrypt, NULL in", &n, &ok);
    olen = 31;
    expect(HDS_Cipher_Decrypt(eng, dec, &p, in, 48, out, &olen), HDS_ERR_ARG, "decrypt, capacity 31", &n, &ok);
    olen = sizeof out;
    expect(HDS_Cipher_Decrypt(eng, dec, &p, in, 48, NULL, &olen), HDS_ERR_ARG, "decrypt, NULL out", &n, &ok);
    expect(HDS_Cipher_Decrypt(eng, dec, &p, in, 48, out, NULL), HDS_ERR_ARG, "decrypt, NULL out_len", &n, &ok);
    printf("T6 usage, refs and arguments: %d/%d\n", ok, n);
    if (ok != n) fail("T6: usage/args");
    release(enc);
    release(dec);
    release(both);
}

/* ---- T7: GHASH leak scan ------------------------------------------------------------------- */

#define MAX_SECRETS 16 /* H + Y_1..Y_k, k ≤ 4 (aad) + 4 (pt) + 1 (lengths) */

static uint8_t secrets[MAX_SECRETS][16];
static int n_secrets;
static unsigned long leak_hits, probes;

/* Test-local §6.3 product (branchy; test code only). */
static void ref_mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16]) {
    uint8_t v[16], zz[16] = {0};
    int i, j;
    memcpy(v, y, 16);
    for (i = 0; i < 128; i++) {
        uint8_t lsb;
        if ((x[i / 8] >> (7 - i % 8)) & 1)
            for (j = 0; j < 16; j++) zz[j] ^= v[j];
        lsb = (uint8_t)(v[15] & 1);
        for (j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(z, zz, 16);
}

static void ref_ghash_blocks(const uint8_t h[16], uint8_t y[16], const uint8_t *d, size_t len) {
    size_t off, j;
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        for (j = 0; j < n; j++) y[j] ^= d[off + j];
        ref_mul(y, h, y);
        memcpy(secrets[n_secrets++], y, 16);
    }
}

static void scan_probe(void *user, const hds_gcm_ctx *ctx, const char *where) {
    const uint8_t *b = (const uint8_t *)ctx;
    size_t n = sizeof *ctx, i;
    int s, w;
    (void)user;
    (void)where;
    probes++;
    for (s = 0; s < n_secrets; s++) {
        for (w = 0; w + 4 <= 16; w++) {
            const uint8_t *win = secrets[s] + w;
            if ((win[0] | win[1] | win[2] | win[3]) == 0) continue; /* wiped buffers are zero */
            for (i = 0; i + 4 <= n; i++) {
                if (b[i] == win[0] && memcmp(b + i, win, 4) == 0) leak_hits++;
            }
        }
    }
}

static int leak_scan(int zero_mask) {
    uint64_t st = 0x4c45414b2d32362eull;
    int s, k, errors = 0;
    if (zero_mask) hds_test_set_rng(zero_rng, NULL);
    for (s = 0; s < 2; s++) {
        size_t key_len = s == 0 ? 16 : 32;
        for (k = 0; k < 20; k++) {
            uint8_t key[32], pt[64], aad[20], iv[12], out[64 + 16], h[16], zero[16] = {0}, y[16] = {0}, lb[16] = {0};
            aes_ref_ctx rctx;
            HDS_CipherParams p;
            HDS_KeyRef ref;
            size_t olen = sizeof out;
            stream_bytes(&st, key, key_len);
            stream_bytes(&st, pt, sizeof pt);
            stream_bytes(&st, aad, sizeof aad);
            stream_bytes(&st, iv, sizeof iv);
            /* Clear H_g and Y_i, from the clear key (test side only). */
            aes_ref_init(&rctx, key, key_len);
            aes_ref_encrypt_block(&rctx, zero, h);
            gcm_ref_encrypt(&rctx, iv, 12, aad, sizeof aad, pt, sizeof pt, out, out + 64, 16);
            n_secrets = 0;
            memcpy(secrets[n_secrets++], h, 16);
            ref_ghash_blocks(h, y, aad, sizeof aad);
            ref_ghash_blocks(h, y, out, sizeof pt);
            lb[7] = (uint8_t)(sizeof aad * 8);
            lb[14] = (uint8_t)((sizeof pt * 8) >> 8);
            lb[15] = (uint8_t)(sizeof pt * 8);
            ref_ghash_blocks(h, y, lb, 16);
            ref = load_key(key, key_len, (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT));
            if (ref == 0) {
                errors++;
                continue;
            }
            params_init(&p, iv, aad, sizeof aad);
            hds_test_set_gcm_probe(scan_probe, NULL);
            if (hds_test_cipher_encrypt_iv(eng, ref, &p, pt, sizeof pt, out, &olen) != HDS_OK) errors++;
            olen = sizeof pt;
            if (HDS_Cipher_Decrypt(eng, ref, &p, out, sizeof out, pt, &olen) != HDS_OK) errors++;
            hds_test_set_gcm_probe(NULL, NULL);
            release(ref);
            memset(key, 0, sizeof key);
            memset(&rctx, 0, sizeof rctx);
        }
    }
    hds_test_set_rng(NULL, NULL);
    printf("gcm leak scan: %lu hits (%s), %lu probe points, 40 keys, %d errors\n", leak_hits,
           zero_mask ? "zero-mask RNG" : "OS RNG", probes, errors);
    /* 40 keys × (enc + dec) × (H + 2 aad + 4 pt + 1 length products) = 640 probe points. */
    if (probes != 640) printf("probe count mismatch (expected 640)\n");
    return leak_hits == 0 && errors == 0 && probes == 640 ? 0 : 1;
}

/* ---- main ---------------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    uint8_t *blob, domain[HDS_DOMAIN_FILE_LEN];
    char path[4096];
    FILE *f;
    int mode_skip = 0, mode_leak = 0, zero_mask = 0, no_cap = 0, i, rc;
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <blob-dir> <vectors-dir> [--skip-tag-check | --leak-scan [--zero-mask] | --no-gcm-cap]\n",
                argv[0]);
        return 2;
    }
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--skip-tag-check") == 0) mode_skip = 1;
        else if (strcmp(argv[i], "--no-gcm-cap") == 0) no_cap = 1;
        else if (strcmp(argv[i], "--leak-scan") == 0) mode_leak = 1;
        else if (strcmp(argv[i], "--zero-mask") == 0) zero_mask = 1;
        else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    blob = read_blob(argv[1], "c1_stageC_seed1.hdsr");
    snprintf(path, sizeof path, "%s/domain/d1.hdse", argv[1]);
    f = fopen(path, "rb");
    if (blob == NULL || f == NULL || fread(domain, 1, sizeof domain, f) != sizeof domain) {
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

    if (mode_leak) {
        rc = leak_scan(zero_mask);
    } else if (no_cap) {
        printf("NEGATIVE CONTROL: GCM invocation cap disabled\n");
        hds_test_disable_gcm_cap(1);
        (void)test_iv_cap();
        hds_test_disable_gcm_cap(0);
        rc = failures != 0;
    } else {
        if (mode_skip) {
            printf("NEGATIVE CONTROL: tag check disabled\n");
            hds_test_gcm_skip_tag_check(1);
        }
        run_file(argv[2], "gcmEncryptExtIV128.rsp", 0, 16, 0);
        run_file(argv[2], "gcmEncryptExtIV256.rsp", 0, 32, 0);
        run_file(argv[2], "gcmDecrypt128.rsp", 1, 16, 196);
        run_file(argv[2], "gcmDecrypt256.rsp", 1, 32, 191);
        if (!mode_skip) {
            test_differential();
            test_rng_independence();
            test_iv_freshness();
            test_usage_args();
            (void)test_iv_cap();
        }
        rc = failures != 0;
        if (rc) printf("FAILED: %d check(s)\n", failures);
        else printf("PASSED\n");
    }
    HDS_Engine_Free(eng);
    free(blob);
    return rc;
}
