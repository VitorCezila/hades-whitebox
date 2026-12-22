/*
 * hds1_test.c — host tests for HDS1 import / export PERSISTENT (HDS_Key_Import, HDS_Key_Export;
 * docs/key-domain.md §9.2, §10 row 2.8). Links hades_runtime_testhooks (slot peek, RNG, CMAC
 * compare switch) and the reference oracle (AES, CMAC, KW, GCM — checked in reference/).
 *
 * Usage: hds1_test <blob-dir> <vectors-dir> [--skip-mac-check | --zero-rho]
 *
 * Three engines, one per example data seed n: root c1_stageC_seed{n}.hdsr (FIPS-197 C.1 root key)
 * with domain/d{n}.hdse. Fixtures: hds1/manifest.txt and hds1/malformed.txt, written by the
 * generator's HDS1 encoder (the Model B producer) from PUBLISHED keys.
 *
 * Oracles:
 *   T1 every fixture imports into its own engine; the slot holds the test encoder's ê of the
 *      published key with the fixture's alg and usage; the blob's MAC equals the reference CMAC
 *      under k_mac = Ê⁻¹(ê_mac) (test-only decode); Export reproduces the fixture byte for byte
 *      (USAGE when the fixture lacks EXPORT);
 *   T2 CAVP gcmDecrypt128/256, IVlen 96 / Taglen 128 (375 per file): each case's key is imported
 *      from its HDS1 fixture and decrypts the case; FAIL cases give HDS_ERR_AUTH;
 *   T3 round-trip: Model A keys (HDS_Key_Unwrap) → Export → Import → GCM encrypt under one ref,
 *      decrypt under the other; same ê; re-export identical; MAC = reference CMAC;
 *   T4 another data seed: every seed-2/3 fixture rejected by the seed-1 engine (and seed-1 by
 *      seed-2), and again with the tag field rewritten to the importing app's tag (MAC catches it);
 *   T5 every single-bit flip of 12 fixtures (48 and 64 B, all seeds) rejected, no slot created;
 *   T6 malformed.txt (one bad field, VALID MAC, checked here with the reference CMAC) and bad
 *      lengths rejected;
 *   T7 table full, export gates (EXPORT bit, scope, capacity, stale ref), arguments;
 *   T8 slot re-randomization (docs/harden.md §6 item 5): the same fixture imported twice rests
 *      under two different raw slot byte strings h = ê ⊕ A·ρ, neither equal to ê; both peek as the
 *      encoded key and export the fixture byte for byte; the two refs agree under GCM.
 * Negative controls (ctest):
 *   --skip-mac-check: hds_test_cmacm_skip_compare(1); T5 must report accepted bit flips;
 *   --zero-rho: a zero RNG during T8's imports (ρ = 0); the raw slot must then equal ê.
 *
 * All keys are public (NIST CAVP GCM, FIPS-197, a fixed splitmix64 stream). Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "cmac_ref.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_obf.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "rsp_reader.h"
#include "test_support.h"

#define MAX_FIX 1024
#define MAX_MAL 64
#define FIELD_CAP 256
#define RT_KEYS 20

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */

typedef struct {
    int seed; /* 0..2 */
    uint8_t usage;
    uint8_t key[32];
    size_t key_len;
    uint8_t blob[64];
    size_t len;
} fixture;

typedef struct {
    char name[32];
    uint8_t blob[64];
    size_t len;
} malformed;

static int failures = 0;
static HDS_Engine *engs[MAES_DOMAINS];
static uint8_t *roots[MAES_DOMAINS];
static hds_domain doms[MAES_DOMAINS];
static fixture fix[MAX_FIX];
static int nfix = 0;
static malformed mal[MAX_MAL];
static int nmal = 0;

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static void stream_bytes(uint64_t *st, uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(st);
}

static unsigned in_use_total(void) {
    unsigned n = 0;
    int s;
    for (s = 0; s < MAES_DOMAINS; s++) n += hds_test_slots_in_use(engs[s]);
    return n;
}

/* Reference MAC check: blob tail == CMAC_{k_mac}(blob body), k_mac = Ê⁻¹(ê_mac) (TEST-ONLY). */
static int ref_mac_ok(int seed, const uint8_t *blob, size_t len) {
    uint8_t kmac[16], t[16];
    aes_ref_ctx ctx;
    int ok;
    maes_test_decode(&doms[seed], doms[seed].e_mac, 16, kmac);
    aes_ref_init(&ctx, kmac, 16);
    cmac_ref_generate(&ctx, blob, len - 16, t, 16);
    ok = memcmp(t, blob + len - 16, 16) == 0;
    memset(kmac, 0, sizeof kmac);
    memset(&ctx, 0, sizeof ctx);
    return ok;
}

/* ---- loading ------------------------------------------------------------------------------ */

static int load_fixtures(const char *dir) {
    char path[4096], line[512], key[80], blob[160];
    FILE *f;
    int seed;
    unsigned usage;
    snprintf(path, sizeof path, "%s/hds1/manifest.txt", dir);
    f = fopen(path, "r");
    if (f == NULL) return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        fixture *x;
        int kl, bl;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (nfix >= MAX_FIX || sscanf(line, "%d %x %79s %159s", &seed, &usage, key, blob) != 4 ||
            seed < 1 || seed > MAES_DOMAINS) {
            fclose(f);
            return -1;
        }
        x = &fix[nfix];
        x->seed = seed - 1;
        x->usage = (uint8_t)usage;
        kl = maes_hex(key, x->key, sizeof x->key);
        bl = maes_hex(blob, x->blob, sizeof x->blob);
        if ((kl != 16 && kl != 32) || bl != kl + 32) {
            fclose(f);
            return -1;
        }
        x->key_len = (size_t)kl;
        x->len = (size_t)bl;
        nfix++;
    }
    fclose(f);
    snprintf(path, sizeof path, "%s/hds1/malformed.txt", dir);
    f = fopen(path, "r");
    if (f == NULL) return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        int bl;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (nmal >= MAX_MAL || sscanf(line, "%31s %159s", mal[nmal].name, blob) != 2) {
            fclose(f);
            return -1;
        }
        bl = maes_hex(blob, mal[nmal].blob, sizeof mal[nmal].blob);
        if (bl != 48 && bl != 64) {
            fclose(f);
            return -1;
        }
        mal[nmal].len = (size_t)bl;
        nmal++;
    }
    fclose(f);
    return 0;
}

static int load_engines(const char *dir) {
    char path[4096];
    uint8_t raw[HDS_DOMAIN_FILE_LEN];
    int s;
    for (s = 0; s < MAES_DOMAINS; s++) {
        FILE *f;
        char name[64];
        size_t n = 0;
        snprintf(name, sizeof name, "c1_stageC_seed%d.hdsr", s + 1);
        roots[s] = read_blob(dir, name);
        snprintf(path, sizeof path, "%s/domain/d%d.hdse", dir, s + 1);
        f = fopen(path, "rb");
        if (f != NULL) {
            n = fread(raw, 1, sizeof raw, f);
            fclose(f);
        }
        if (roots[s] == NULL || n != sizeof raw || hds_domain_load(&doms[s], raw, n) != 0 ||
            hds_engine_init_explicit(&engs[s], roots[s], HDS_ROOT_BLOB_LEN, raw, n) != HDS_OK) {
            return -1;
        }
    }
    return 0;
}

/* ---- T1: fixtures ------------------------------------------------------------------------- */

static void test_fixtures(void) {
    int i, ok = 0, exported = 0, export_denied = 0;
    for (i = 0; i < nfix; i++) {
        const fixture *x = &fix[i];
        HDS_Engine *e = engs[x->seed];
        HDS_KeyRef ref = 0;
        hds_slot slot;
        uint8_t enc[32], out[64];
        size_t out_len = sizeof out;
        int good = 1;
        HDS_Result r;
        if (HDS_Key_Import(e, x->blob, x->len, &ref) != HDS_OK || hds_test_slot_peek(e, ref, &slot) != HDS_OK) {
            printf("T1 fixture %d (seed %d): import failed\n", i, x->seed + 1);
            continue;
        }
        maes_test_encode(&doms[x->seed], x->key, x->key_len, enc);
        if (slot.key_len != x->key_len || memcmp(slot.e, enc, x->key_len) != 0 ||
            slot.alg != (x->key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256) || slot.usage != x->usage) {
            printf("T1 fixture %d: slot does not hold the encoded published key\n", i);
            good = 0;
        }
        if (!ref_mac_ok(x->seed, x->blob, x->len)) {
            printf("T1 fixture %d: MAC differs from the reference CMAC\n", i);
            good = 0;
        }
        r = HDS_Key_Export(e, ref, HDS_SCOPE_PERSISTENT, out, &out_len);
        if (x->usage & HDS_USAGE_EXPORT) {
            if (r != HDS_OK || out_len != x->len || memcmp(out, x->blob, x->len) != 0) {
                printf("T1 fixture %d: export does not reproduce the fixture\n", i);
                good = 0;
            } else {
                exported++;
            }
        } else if (r != HDS_ERR_USAGE || out_len != sizeof out) {
            printf("T1 fixture %d: export without EXPORT not denied\n", i);
            good = 0;
        } else {
            export_denied++;
        }
        if (HDS_Key_Release(e, ref) != HDS_OK) good = 0;
        memset(&slot, 0, sizeof slot);
        memset(enc, 0, sizeof enc);
        ok += good;
    }
    printf("  fixtures: %d/%d imported as the encoded key, MAC = reference CMAC; export identical %d, denied (no EXPORT) %d\n",
           ok, nfix, exported, export_denied);
    if (nfix != 756 || ok != nfix) fail("T1: fixtures");
}

/* ---- T2: CAVP gcmDecrypt through imported keys -------------------------------------------- */

static const fixture *find_fixture(const uint8_t *key, size_t key_len) {
    int i;
    for (i = 0; i < nfix; i++) {
        if (fix[i].key_len == key_len && memcmp(fix[i].key, key, key_len) == 0) return &fix[i];
    }
    return NULL;
}

typedef struct {
    long count;
    uint8_t key[32], iv[FIELD_CAP], ct[FIELD_CAP], aad[FIELD_CAP], tag[FIELD_CAP], pt[FIELD_CAP];
    size_t key_len, iv_len, ct_len, aad_len, tag_len, pt_len;
    int have_pt, is_fail;
} gcm_rec;

static void gcm_case(const char *file, const gcm_rec *r, unsigned *run, unsigned *pass,
                     unsigned *fails_rejected, unsigned *missing) {
    const fixture *x = find_fixture(r->key, r->key_len);
    HDS_KeyRef ref = 0;
    HDS_CipherParams p;
    uint8_t in[FIELD_CAP * 2], out[FIELD_CAP];
    size_t out_len = sizeof out;
    HDS_Result res;
    (*run)++;
    if (x == NULL) {
        (*missing)++;
        printf("T2 %s Count=%ld: no HDS1 fixture for this key\n", file, r->count);
        return;
    }
    if (HDS_Key_Import(engs[x->seed], x->blob, x->len, &ref) != HDS_OK) {
        printf("T2 %s Count=%ld: import failed\n", file, r->count);
        return;
    }
    memset(&p, 0, sizeof p);
    p.mode = HDS_MODE_AES_GCM;
    memcpy(p.iv, r->iv, HDS_GCM_IV_LEN);
    p.aad = r->aad_len ? r->aad : NULL;
    p.aad_len = r->aad_len;
    memcpy(in, r->ct, r->ct_len);
    memcpy(in + r->ct_len, r->tag, 16);
    res = HDS_Cipher_Decrypt(engs[x->seed], ref, &p, in, r->ct_len + 16, r->ct_len ? out : NULL, &out_len);
    if (r->is_fail) {
        if (res == HDS_ERR_AUTH) {
            (*pass)++;
            (*fails_rejected)++;
        } else {
            printf("T2 %s Count=%ld: FAIL vector accepted\n", file, r->count);
        }
    } else if (res == HDS_OK && out_len == r->pt_len && memcmp(out, r->pt, r->pt_len) == 0) {
        (*pass)++;
    } else {
        printf("T2 %s Count=%ld: decrypt mismatch\n", file, r->count);
    }
    HDS_Key_Release(engs[x->seed], ref);
}

static void run_gcm_file(const char *dir, const char *file, size_t key_len, unsigned exp_fail) {
    rsp_reader rd;
    gcm_rec r;
    long ivlen = -1, taglen = -1;
    unsigned run = 0, pass = 0, frej = 0, missing = 0, total = 0;
    int tok, in_rec = 0, bad = 0;
    char *name, *value;
    if (rsp_open(&rd, dir, file) != 0) {
        fail("T2: open gcmDecrypt");
        return;
    }
    memset(&r, 0, sizeof r);
    for (;;) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR) {
            bad = 1;
            break;
        }
        if (tok == RSP_EOF || tok == RSP_HEADER || strcmp(name, "Count") == 0) {
            if (in_rec) {
                total++;
                if (ivlen == 96 && taglen == 128) {
                    if (r.key_len != key_len || r.iv_len != 12 || r.tag_len != 16 ||
                        (!r.is_fail && !r.have_pt)) {
                        bad = 1;
                        break;
                    }
                    gcm_case(file, &r, &run, &pass, &frej, &missing);
                }
                in_rec = 0;
            }
            if (tok == RSP_EOF) break;
            if (tok == RSP_HEADER) {
                if (strcmp(name, "IVlen") == 0) ivlen = strtol(value, NULL, 10);
                else if (strcmp(name, "Taglen") == 0) taglen = strtol(value, NULL, 10);
                continue;
            }
            memset(&r, 0, sizeof r);
            r.count = strtol(value, NULL, 10);
            in_rec = 1;
            continue;
        }
        if (!in_rec) {
            bad = 1;
            break;
        }
        if (strcmp(name, "Key") == 0) bad = rsp_hex(value, r.key, sizeof r.key, &r.key_len) != 0;
        else if (strcmp(name, "IV") == 0) bad = rsp_hex(value, r.iv, FIELD_CAP, &r.iv_len) != 0;
        else if (strcmp(name, "CT") == 0) bad = rsp_hex(value, r.ct, FIELD_CAP, &r.ct_len) != 0;
        else if (strcmp(name, "AAD") == 0) bad = rsp_hex(value, r.aad, FIELD_CAP, &r.aad_len) != 0;
        else if (strcmp(name, "Tag") == 0) bad = rsp_hex(value, r.tag, FIELD_CAP, &r.tag_len) != 0;
        else if (strcmp(name, "PT") == 0) {
            bad = rsp_hex(value, r.pt, FIELD_CAP, &r.pt_len) != 0;
            r.have_pt = 1;
        } else if (strcmp(name, "FAIL") == 0) r.is_fail = 1;
        else bad = 1;
        if (bad) break;
    }
    rsp_close(&rd);
    printf("  %s via HDS1 import: %u run (%u FAIL rejected), %u pass, %u skipped by parameter, %u without fixture\n",
           file, run, frej, pass, total - run, missing);
    if (bad || run != 375 || frej != exp_fail || pass != run || missing != 0) fail("T2: CAVP GCM through imported keys");
}

/* ---- T3: round-trip ----------------------------------------------------------------------- */

static HDS_KeyRef model_a(HDS_Engine *e, const uint8_t *k, size_t key_len, uint8_t usage) {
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
    if (kw_ref_wrap(&ctx, p, 8 + key_len, c) != 0 || HDS_Key_Unwrap(e, c, 16 + key_len, &ref) != HDS_OK) ref = 0;
    memset(p, 0, sizeof p);
    memset(&ctx, 0, sizeof ctx);
    return ref;
}

static void test_round_trip(void) {
    uint64_t st = 0x686473312d727431ull;
    int i, ok = 0, total = 0;
    for (i = 0; i < 2 * RT_KEYS; i++) {
        size_t key_len = i < RT_KEYS ? 16 : 32, blob_len = 64, b2_len = 64, ct_len = 80, pt_len = 64;
        int s = i % MAES_DOMAINS, good = 1;
        uint8_t k[32], blob[64], b2[64], pt[64], ct[80], back[64];
        uint8_t usage = (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT | (i & 1 ? HDS_USAGE_MAC : 0));
        HDS_KeyRef r1, r2 = 0;
        HDS_CipherParams p;
        hds_slot s1, s2;
        stream_bytes(&st, k, key_len);
        stream_bytes(&st, pt, sizeof pt);
        total++;
        r1 = model_a(engs[s], k, key_len, usage);
        if (r1 == 0 || HDS_Key_Export(engs[s], r1, HDS_SCOPE_PERSISTENT, blob, &blob_len) != HDS_OK ||
            blob_len != 32 + key_len || HDS_Key_Import(engs[s], blob, blob_len, &r2) != HDS_OK) {
            good = 0;
        } else {
            memset(&p, 0, sizeof p);
            p.mode = HDS_MODE_AES_GCM;
            if (hds_test_slot_peek(engs[s], r1, &s1) != HDS_OK || hds_test_slot_peek(engs[s], r2, &s2) != HDS_OK ||
                s1.key_len != s2.key_len || memcmp(s1.e, s2.e, key_len) != 0 || s1.usage != s2.usage ||
                s1.alg != s2.alg) {
                good = 0;
            }
            if (!ref_mac_ok(s, blob, blob_len)) good = 0;
            if (HDS_Cipher_Encrypt(engs[s], r1, &p, pt, sizeof pt, ct, &ct_len) != HDS_OK ||
                HDS_Cipher_Decrypt(engs[s], r2, &p, ct, ct_len, back, &pt_len) != HDS_OK ||
                memcmp(back, pt, sizeof pt) != 0) {
                good = 0;
            }
            if (HDS_Key_Export(engs[s], r2, HDS_SCOPE_PERSISTENT, b2, &b2_len) != HDS_OK || b2_len != blob_len ||
                memcmp(b2, blob, blob_len) != 0) {
                good = 0;
            }
            memset(&s1, 0, sizeof s1);
            memset(&s2, 0, sizeof s2);
        }
        if (r1 != 0) HDS_Key_Release(engs[s], r1);
        if (r2 != 0) HDS_Key_Release(engs[s], r2);
        memset(k, 0, sizeof k);
        ok += good;
    }
    printf("  round-trip Model A -> Export -> Import -> GCM: %d/%d keys\n", ok, total);
    if (ok != total || in_use_total() != 0) fail("T3: round-trip");
}

/* ---- T4: another data seed ---------------------------------------------------------------- */

static void test_cross_seed(void) {
    int i, rejected = 0, total = 0, retag_rejected = 0, retag_total = 0;
    for (i = 0; i < nfix; i++) {
        const fixture *x = &fix[i];
        int target = x->seed == 0 ? 1 : 0;
        HDS_KeyRef ref = 0;
        uint8_t b[64];
        total++;
        if (HDS_Key_Import(engs[target], x->blob, x->len, &ref) == HDS_ERR_INVALID_BLOB && ref == 0) rejected++;
        else if (ref != 0) HDS_Key_Release(engs[target], ref);
        memcpy(b, x->blob, x->len);
        memcpy(b + 4, doms[target].app_tag, 8); /* the importing app's tag; MAC is now stale */
        retag_total++;
        ref = 0;
        if (HDS_Key_Import(engs[target], b, x->len, &ref) == HDS_ERR_INVALID_BLOB && ref == 0) retag_rejected++;
        else if (ref != 0) HDS_Key_Release(engs[target], ref);
    }
    printf("  another data seed: %d/%d rejected, with this app's tag rewritten %d/%d rejected\n", rejected,
           total, retag_rejected, retag_total);
    if (rejected != total || retag_rejected != retag_total || in_use_total() != 0) fail("T4: another data seed");
}

/* ---- T5: single-bit flips ----------------------------------------------------------------- */

static int test_bit_flips(void) {
    static const int pick[12] = {0, 1, 2, 3, 100, 101, 400, 401, 750, 751, 752, 753};
    unsigned flips = 0, rejected = 0, accepted = 0;
    int j;
    for (j = 0; j < 12; j++) {
        const fixture *x = &fix[pick[j] % nfix];
        HDS_Engine *e = engs[x->seed];
        size_t bit;
        for (bit = 0; bit < 8 * x->len; bit++) {
            uint8_t b[64];
            HDS_KeyRef ref = 0;
            unsigned before = hds_test_slots_in_use(e);
            HDS_Result r;
            memcpy(b, x->blob, x->len);
            b[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            r = HDS_Key_Import(e, b, x->len, &ref);
            flips++;
            if (r == HDS_ERR_INVALID_BLOB && ref == 0 && hds_test_slots_in_use(e) == before) {
                rejected++;
            } else {
                accepted++;
                if (ref != 0) HDS_Key_Release(e, ref);
            }
        }
    }
    printf("  bit flips: %u of %u rejected with no slot, bit flips accepted: %u\n", rejected, flips, accepted);
    return accepted == 0 && flips > 0 ? 0 : 1;
}

/* ---- T6: malformed and bad lengths -------------------------------------------------------- */

static void test_malformed(void) {
    static const size_t bad_len[] = {0, 1, 16, 32, 47, 49, 63, 65, 96};
    uint8_t buf[128];
    int i, ok = 0;
    unsigned before = in_use_total();
    for (i = 0; i < nmal; i++) {
        HDS_KeyRef ref = 0;
        int mac_valid = ref_mac_ok(0, mal[i].blob, mal[i].len);
        HDS_Result r = HDS_Key_Import(engs[0], mal[i].blob, mal[i].len, &ref);
        if (mac_valid && r == HDS_ERR_INVALID_BLOB && ref == 0) ok++;
        else printf("T6 %s: %s\n", mal[i].name, mac_valid ? "accepted" : "fixture MAC is not valid");
        if (ref != 0) HDS_Key_Release(engs[0], ref);
    }
    memset(buf, 0, sizeof buf);
    memcpy(buf, fix[0].blob, fix[0].len);
    for (i = 0; i < (int)(sizeof bad_len / sizeof bad_len[0]); i++) {
        HDS_KeyRef ref = 0;
        if (HDS_Key_Import(engs[fix[0].seed], buf, bad_len[i], &ref) == HDS_ERR_INVALID_BLOB && ref == 0) ok++;
        else printf("T6: length %u accepted\n", (unsigned)bad_len[i]);
    }
    printf("  malformed (valid MAC, one bad field) + bad lengths: %d/%d rejected\n", ok,
           nmal + (int)(sizeof bad_len / sizeof bad_len[0]));
    if (nmal != 16 || ok != nmal + (int)(sizeof bad_len / sizeof bad_len[0]) || in_use_total() != before) {
        fail("T6: malformed");
    }
}

/* ---- T7: table full, export gates, arguments ---------------------------------------------- */

static void test_gates(void) {
    HDS_KeyRef refs[HDS_MAX_KEYS], ref = 0, noexp = 0;
    const fixture *x = &fix[0], *y = NULL;
    uint8_t out[64];
    size_t out_len;
    int i, ok = 1;
    HDS_Engine *e = engs[x->seed];

    for (i = 0; i < nfix && y == NULL; i++) {
        if (fix[i].seed == x->seed && !(fix[i].usage & HDS_USAGE_EXPORT)) y = &fix[i];
    }
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        refs[i] = 0;
        if (HDS_Key_Import(e, x->blob, x->len, &refs[i]) != HDS_OK) ok = 0;
    }
    if (HDS_Key_Import(e, x->blob, x->len, &ref) != HDS_ERR_TABLE_FULL || ref != 0) {
        printf("T7: table full not reported\n");
        ok = 0;
    }
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        if (refs[i] != 0) HDS_Key_Release(e, refs[i]);
    }

    if (HDS_Key_Import(NULL, x->blob, x->len, &ref) != HDS_ERR_ARG ||
        HDS_Key_Import(e, NULL, x->len, &ref) != HDS_ERR_ARG ||
        HDS_Key_Import(e, x->blob, x->len, NULL) != HDS_ERR_ARG || ref != 0) {
        printf("T7: import NULL arguments\n");
        ok = 0;
    }

    if (HDS_Key_Import(e, x->blob, x->len, &ref) != HDS_OK || y == NULL ||
        HDS_Key_Import(e, y->blob, y->len, &noexp) != HDS_OK) {
        printf("T7: fixtures\n");
        ok = 0;
    } else {
        static const uint32_t bad_scope[] = {0u, 1u, HDS_SCOPE_PERSISTENT ^ 1u, HDS_MODE_AES_GCM, 0xFFFFFFFFu};
        out_len = sizeof out;
        if (HDS_Key_Export(e, noexp, HDS_SCOPE_PERSISTENT, out, &out_len) != HDS_ERR_USAGE || out_len != sizeof out) {
            printf("T7: export of a key without EXPORT\n");
            ok = 0;
        }
        for (i = 0; i < (int)(sizeof bad_scope / sizeof bad_scope[0]); i++) {
            out_len = sizeof out;
            if (HDS_Key_Export(e, ref, bad_scope[i], out, &out_len) != HDS_ERR_ARG || out_len != sizeof out) {
                printf("T7: scope %08x accepted\n", (unsigned)bad_scope[i]);
                ok = 0;
            }
        }
        memset(out, 0xa5, sizeof out);
        out_len = x->len - 1;
        if (HDS_Key_Export(e, ref, HDS_SCOPE_PERSISTENT, out, &out_len) != HDS_ERR_ARG || out_len != x->len - 1 ||
            out[0] != 0xa5) {
            printf("T7: short capacity\n");
            ok = 0;
        }
        out_len = sizeof out;
        if (HDS_Key_Export(NULL, ref, HDS_SCOPE_PERSISTENT, out, &out_len) != HDS_ERR_ARG ||
            HDS_Key_Export(e, ref, HDS_SCOPE_PERSISTENT, NULL, &out_len) != HDS_ERR_ARG ||
            HDS_Key_Export(e, ref, HDS_SCOPE_PERSISTENT, out, NULL) != HDS_ERR_ARG) {
            printf("T7: export NULL arguments\n");
            ok = 0;
        }
        HDS_Key_Release(e, ref);
        HDS_Key_Release(e, noexp);
        out_len = sizeof out;
        if (HDS_Key_Export(e, ref, HDS_SCOPE_PERSISTENT, out, &out_len) != HDS_ERR_BAD_HANDLE ||
            HDS_Key_Export(e, 0, HDS_SCOPE_PERSISTENT, out, &out_len) != HDS_ERR_BAD_HANDLE) {
            printf("T7: stale / zero ref\n");
            ok = 0;
        }
    }
    printf("  table full, export gates, arguments: %s\n", ok ? "ok" : "FAILED");
    if (!ok || in_use_total() != 0) fail("T7: gates");
}

/* ---- T8: slot re-randomization ---------------------------------------------------------------- */

#define RR_FIXTURES 60

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static void test_slot_rerandomization(int zero_rho) {
    int i, n = 0, raw_ne = 0, raw_distinct = 0, peek_ok = 0, export_ok = 0, gcm_ok = 0, raw_eq = 0;
    for (i = 0; i < nfix && n < RR_FIXTURES; i++) {
        const fixture *x = &fix[i];
        HDS_Engine *e = engs[x->seed];
        HDS_KeyRef r1 = 0, r2 = 0;
        hds_slot a, b, p1, p2;
        uint8_t enc[32], out[64], ct[32], pt[16], msg[16] = {0x48, 0x61, 0x64, 0x65, 0x73};
        size_t out_len = sizeof out;
        int ok;
        if (!(x->usage & HDS_USAGE_EXPORT) || !(x->usage & HDS_USAGE_ENCRYPT) || !(x->usage & HDS_USAGE_DECRYPT)) continue;
        n++;
        if (zero_rho) hds_test_set_rng(zero_rng, NULL);
        ok = HDS_Key_Import(e, x->blob, x->len, &r1) == HDS_OK && HDS_Key_Import(e, x->blob, x->len, &r2) == HDS_OK;
        if (zero_rho) hds_test_set_rng(NULL, NULL);
        if (!ok || hds_test_slot_raw(e, r1 & 0xffu, &a) != 0 || hds_test_slot_raw(e, r2 & 0xffu, &b) != 0 ||
            hds_test_slot_peek(e, r1, &p1) != HDS_OK || hds_test_slot_peek(e, r2, &p2) != HDS_OK) {
            printf("T8 fixture %d: import / slot read failed\n", i);
            fail("T8: import");
            continue;
        }
        maes_test_encode(&doms[x->seed], x->key, x->key_len, enc);
        raw_ne += memcmp(a.e, enc, x->key_len) != 0 && memcmp(b.e, enc, x->key_len) != 0;
        raw_eq += memcmp(a.e, enc, x->key_len) == 0 && memcmp(b.e, enc, x->key_len) == 0;
        raw_distinct += memcmp(a.e, b.e, x->key_len) != 0;
        peek_ok += memcmp(p1.e, enc, x->key_len) == 0 && memcmp(p2.e, enc, x->key_len) == 0;
        export_ok += HDS_Key_Export(e, r2, HDS_SCOPE_PERSISTENT, out, &out_len) == HDS_OK && out_len == x->len &&
                     memcmp(out, x->blob, x->len) == 0;
        {
            HDS_CipherParams p;
            size_t ct_len = sizeof ct, pt_len = sizeof pt;
            memset(&p, 0, sizeof p);
            p.mode = HDS_MODE_AES_GCM;
            gcm_ok += HDS_Cipher_Encrypt(e, r1, &p, msg, sizeof msg, ct, &ct_len) == HDS_OK &&
                      HDS_Cipher_Decrypt(e, r2, &p, ct, ct_len, pt, &pt_len) == HDS_OK && pt_len == sizeof msg &&
                      memcmp(pt, msg, sizeof msg) == 0;
        }
        HDS_Key_Release(e, r1);
        HDS_Key_Release(e, r2);
        memset(&a, 0, sizeof a);
        memset(&b, 0, sizeof b);
        memset(&p1, 0, sizeof p1);
        memset(&p2, 0, sizeof p2);
        memset(enc, 0, sizeof enc);
    }
    if (zero_rho) {
        printf("  slot re-randomization control (rho = 0): raw slot equals the encoded key %d/%d\n", raw_eq, n);
        if (n != RR_FIXTURES || raw_eq != n) fail("T8 control: rho = 0 did not leave e^ in the slot");
        return;
    }
    printf("  slot re-randomization: %d fixtures imported twice; raw h != e^ %d/%d, two imports differ %d/%d, "
           "peek = encoded key %d/%d, export identical %d/%d, GCM across refs %d/%d\n",
           n, raw_ne, n, raw_distinct, n, peek_ok, n, export_ok, n, gcm_ok, n);
    if (n != RR_FIXTURES || raw_ne != n || raw_distinct != n || peek_ok != n || export_ok != n || gcm_ok != n)
        fail("T8: slot re-randomization");
}

/* ---- T9: HDS1 verify decoys (docs/harden.md §8) ------------------------------------------------ */

#define CAP_MAX_INV 16
typedef struct {
    int ninv;                        /* CMAC invocations seen (= HDS_OBF_DECOYS + 1 per import) */
    uint8_t tag[CAP_MAX_INV][16];    /* c0 ⊕ c1 of the last block of each invocation (that key's T) */
    uint8_t share0[CAP_MAX_INV][16]; /* c0 of the last block (to confirm the masks are fresh) */
} decoy_cap;

/* Captures each masked-CMAC invocation's final tag shares. "subkeys" starts a new invocation;
 * every "block" overwrites that invocation's tag, so the last block leaves the real T. */
static void decoy_probe(void *user, const hds_cmacm_state *st, const char *where) {
    decoy_cap *c = (decoy_cap *)user;
    int idx, k;
    if (strcmp(where, "subkeys") == 0) {
        if (c->ninv < CAP_MAX_INV) c->ninv++;
        return;
    }
    idx = c->ninv - 1;
    if (idx < 0 || idx >= CAP_MAX_INV) return;
    for (k = 0; k < 16; k++) c->tag[idx][k] = (uint8_t)(st->c0[k] ^ st->c1[k]);
    memcpy(c->share0[idx], st->c0, 16);
}

static int cmp16(const void *a, const void *b) { return memcmp(a, b, 16); }

static void test_decoy_verify(void) {
#if HDS_OBF_DECOYS > 0
    const int want = HDS_OBF_DECOYS + 1;
    const fixture *x = &fix[0]; /* a valid 48-byte PERSISTENT fixture */
    HDS_Engine *e = engs[x->seed];
    const uint8_t *real_tag = x->blob + (x->len - HDS_CMAC_TAG_LEN);
    decoy_cap c1, c2;
    HDS_KeyRef ref = 0;
    int i, masks_vary = 0, real_present = 0;

    memset(&c1, 0, sizeof c1);
    memset(&c2, 0, sizeof c2);
    hds_test_set_cmacm_probe(decoy_probe, &c1);
    if (HDS_Key_Import(e, x->blob, x->len, &ref) != HDS_OK) fail("T9: valid fixture did not import");
    if (ref != 0) HDS_Key_Release(e, ref);
    hds_test_set_cmacm_probe(decoy_probe, &c2);
    ref = 0;
    if (HDS_Key_Import(e, x->blob, x->len, &ref) != HDS_OK) fail("T9: valid fixture did not import (2)");
    if (ref != 0) HDS_Key_Release(e, ref);
    hds_test_set_cmacm_probe(NULL, NULL);

    if (c1.ninv != want || c2.ninv != want) {
        printf("T9: expected %d CMAC invocations per import, saw %d / %d\n", want, c1.ninv, c2.ninv);
        fail("T9: decoy count");
    }
    /* Each invocation's tag (real + decoys) is a constant for this blob, so the two imports yield
     * the same multiset of tags although the shuffle reorders them. */
    qsort(c1.tag, (size_t)want, 16, cmp16);
    qsort(c2.tag, (size_t)want, 16, cmp16);
    if (memcmp(c1.tag, c2.tag, (size_t)want * 16) != 0) fail("T9: decoy tags not constant across imports");
    /* The real tag of a valid blob is its stored CMAC field; it must be one of the pairs. */
    for (i = 0; i < want; i++) if (memcmp(c1.tag[i], real_tag, 16) == 0) real_present = 1;
    if (!real_present) fail("T9: the real tag is not among the captured pairs");
    /* The shares are fresh per invocation: some final share-0 differs between the two imports. */
    for (i = 0; i < want; i++) if (memcmp(c1.share0[i], c2.share0[i], 16) != 0) masks_vary = 1;
    if (!masks_vary) fail("T9: tag shares did not change between imports (masks not fresh)");
    printf("  verify decoys: %d constant pairs per import (1 real + %d decoys), same multiset both imports, "
           "real tag present, shares fresh\n", want, HDS_OBF_DECOYS);
#else
    printf("  verify decoys: HDS_OBF_DECOYS == 0 (control build), skipped\n");
#endif
}

int main(int argc, char **argv) {
    int skip = 0, zero_rho = 0, s, rc = 0;
    if (argc < 3 || argc > 4 ||
        (argc == 4 && strcmp(argv[3], "--skip-mac-check") != 0 && strcmp(argv[3], "--zero-rho") != 0)) {
        fprintf(stderr, "usage: %s <blob-dir> <vectors-dir> [--skip-mac-check | --zero-rho]\n", argv[0]);
        return 2;
    }
    skip = argc == 4 && strcmp(argv[3], "--skip-mac-check") == 0;
    zero_rho = argc == 4 && strcmp(argv[3], "--zero-rho") == 0;
    if (load_engines(argv[1]) != 0 || load_fixtures(argv[1]) != 0) {
        printf("FATAL: cannot load the roots, HDSE v2 domains or HDS1 fixtures\n");
        rc = 1;
    } else if (zero_rho) {
        printf("NEGATIVE CONTROL: zero RNG during import (rho = 0)\n");
        test_slot_rerandomization(1);
    } else if (skip) {
        printf("NEGATIVE CONTROL: MAC compare disabled\n");
        hds_test_cmacm_skip_compare(1);
        if (test_bit_flips() != 0) fail("T5: bit flips");
        hds_test_cmacm_skip_compare(0);
    } else {
        printf("Hades HDS1 import / export PERSISTENT\n");
        test_fixtures();
        run_gcm_file(argv[2], "gcmDecrypt128.rsp", 16, 196);
        run_gcm_file(argv[2], "gcmDecrypt256.rsp", 32, 191);
        test_round_trip();
        test_cross_seed();
        if (test_bit_flips() != 0) fail("T5: bit flips");
        test_malformed();
        test_gates();
        test_slot_rerandomization(0);
        test_decoy_verify();
    }
    if (rc == 0) {
        if (failures != 0) printf("FAILED: %d check(s)\n", failures);
        else printf("PASSED\n");
        rc = failures != 0;
    }
    for (s = 0; s < MAES_DOMAINS; s++) {
        HDS_Engine_Free(engs[s]);
        free(roots[s]);
    }
    return rc;
}
