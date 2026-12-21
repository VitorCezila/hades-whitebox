/*
 * device_test.c — host tests for the DEVICE export scope (HDS_Engine_BindDevice,
 * HDS_Engine_NewDeviceSecret, HDS_Key_Export / HDS_Key_Import with scope 0x03; docs/harden.md §4,
 * §11 row 5.5). Links hades_runtime_testhooks (slot peek, RNG, CMAC compare switch, pad switch,
 * engine bytes) and the reference oracle (AES, CMAC, GCM, KW, SP 800-108 KDF — checked in reference/).
 *
 * Usage: device_test <blob-dir> [--skip-mac-check | --skip-pad]
 *
 * Three engines A (and a second engine B per seed for the cross-engine checks), one per example
 * data seed n: root c1_stageC_seed{n}.hdsr with domain/d{n}.hdse. Fixtures: hds1/manifest.txt (the
 * generator's HDS1 blobs of PUBLISHED keys; a PERSISTENT blob carries ê in clear at bytes 16..).
 * The device secrets are TEST-ONLY EXAMPLE values from a fixed splitmix64 stream.
 *
 * The DEVICE blob, built and opened here independently with the reference KDF and CMAC:
 *   k_dev = KDF(d_sec, "hades/device-mac/v1", ∅, 128)
 *   pad   = KDF(d_sec, "hades/device-pad/v1", nonce, 8·|ê|)
 *   blob  = "HDS1" ‖ app tag ‖ alg ‖ usage ‖ 0x03 ‖ 0 ‖ nonce(16) ‖ ê ⊕ pad ‖ CMAC_{k_dev}(…)
 *
 * Oracles:
 *   D1 reference differential, both directions, every fixture: a reference-built DEVICE blob of
 *      the fixture's ê imports into a slot holding exactly that ê, alg and usage; the runtime's
 *      DEVICE export (keys with EXPORT) opens under the reference (CMAC valid, header right, field
 *      unpadded to ê) and its field differs from ê; GCM under the imported key equals reference
 *      GCM under the published clear key, both directions;
 *   D2 round-trip: Model A keys → DEVICE export on engine A → import on engine B bound to the same
 *      d_sec → GCM across the two; two exports of one key differ (fresh nonce);
 *   D3 every single-bit flip of 12 DEVICE blobs (64 and 80 B, all seeds) rejected, no slot;
 *   D4 rejections with no slot: another d_sec, another data seed (also with the tag rewritten),
 *      an unbound engine, a DEVICE blob re-MACed under the data-seed k_mac, a PERSISTENT blob relabelled 0x03, a DEVICE blob relabelled 0x01/0x02,
 *      DEVICE-128 at 48 B and DEVICE-256 truncated;
 *   D5 gates: unprovisioned bind / new secret → NOT_PROVISIONED; argument errors; DEVICE export on
 *      an unbound engine and without EXPORT → USAGE; re-provisioning unbinds; NewDeviceSecret under
 *      a fixed RNG stream returns that stream and binds it; under the OS RNG two secrets differ;
 *   D6 leak scan of the engine struct after bind / export / import: no 4-byte window of the clear
 *      d_sec, k_dev or any resident clear key; the encoded E(d_sec) and E(k_dev) are found (probe
 *      sanity: the scan does look where the binding lives).
 * Negative controls (ctest):
 *   --skip-mac-check: hds_test_cmacm_skip_compare(1); D4 must report a wrong d_sec accepted;
 *   --skip-pad: hds_test_device_skip_pad(1); D1 must report exported fields equal to ê.
 *
 * Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "cmac_ref.h"
#include "gcm_ref.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "kdf_ref.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "test_support.h"

#define MAX_FIX 1024
#define RT_KEYS 20
#define DSEC 32
#define NONCE 16

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */
static const char LABEL_MAC[] = "hades/device-mac/v1";
static const char LABEL_PAD[] = "hades/device-pad/v1";

typedef struct {
    int seed; /* 0..2 */
    uint8_t usage;
    uint8_t key[32];
    size_t key_len;
    uint8_t blob[64];
    size_t len;
} fixture;

static int failures = 0;
static HDS_Engine *eng_a[MAES_DOMAINS], *eng_b[MAES_DOMAINS];
static uint8_t *roots[MAES_DOMAINS];
static hds_domain doms[MAES_DOMAINS];
static uint8_t raw_doms[MAES_DOMAINS][HDS_DOMAIN_FILE_LEN];
static fixture fix[MAX_FIX];
static int nfix = 0;
/* TEST-ONLY example device secrets: one per seed, plus a "second device". */
static uint8_t dsec[MAES_DOMAINS][DSEC], dsec_other[DSEC];
static uint64_t nonce_st = 0x6465766963656e6eull;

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
    for (s = 0; s < MAES_DOMAINS; s++) n += hds_test_slots_in_use(eng_a[s]) + hds_test_slots_in_use(eng_b[s]);
    return n;
}

static int rejected(HDS_Engine *e, const uint8_t *blob, size_t len) {
    HDS_KeyRef ref = 0;
    unsigned before = hds_test_slots_in_use(e);
    HDS_Result r = HDS_Key_Import(e, blob, len, &ref);
    if (ref != 0) HDS_Key_Release(e, ref);
    return r == HDS_ERR_INVALID_BLOB && ref == 0 && hds_test_slots_in_use(e) == before;
}

/* ---- the reference DEVICE blob (independent of the runtime) ------------------------------- */

static void ref_kdev(const uint8_t d[DSEC], uint8_t k[16]) {
    if (kdf_hmac_sha256_ref(d, DSEC, (const uint8_t *)LABEL_MAC, sizeof LABEL_MAC - 1, NULL, 0, k, 16) != 0) {
        fail("reference KDF (k_dev)");
        memset(k, 0, 16);
    }
}

static void ref_pad(const uint8_t d[DSEC], const uint8_t nonce[NONCE], uint8_t *pad, size_t n) {
    if (kdf_hmac_sha256_ref(d, DSEC, (const uint8_t *)LABEL_PAD, sizeof LABEL_PAD - 1, nonce, NONCE, pad, n) != 0) {
        fail("reference KDF (pad)");
        memset(pad, 0, n);
    }
}

static void ref_cmac(const uint8_t d[DSEC], const uint8_t *msg, size_t len, uint8_t tag[16]) {
    uint8_t k[16];
    aes_ref_ctx ctx;
    ref_kdev(d, k);
    aes_ref_init(&ctx, k, 16);
    cmac_ref_generate(&ctx, msg, len, tag, 16);
    memset(k, 0, sizeof k);
    memset(&ctx, 0, sizeof ctx);
}

/* Builds a DEVICE blob of ê under d_sec for data seed s. Returns its length (64 or 80). */
static size_t ref_device_blob(int s, const uint8_t d[DSEC], const uint8_t nonce[NONCE], uint8_t usage,
                              const uint8_t *e, size_t n, uint8_t out[80]) {
    uint8_t pad[32];
    size_t i, body = 32 + n;
    memcpy(out, "HDS1", 4);
    memcpy(out + 4, doms[s].app_tag, 8);
    out[12] = n == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    out[13] = usage;
    out[14] = 0x03;
    out[15] = 0;
    memcpy(out + 16, nonce, NONCE);
    ref_pad(d, nonce, pad, n);
    for (i = 0; i < n; i++) out[32 + i] = (uint8_t)(e[i] ^ pad[i]);
    ref_cmac(d, out, body, out + body);
    memset(pad, 0, sizeof pad);
    return body + 16;
}

/* Opens a DEVICE blob under the reference: 0 and ê (n bytes) if the MAC and header are right. */
static int ref_device_open(int s, const uint8_t d[DSEC], const uint8_t *b, size_t len, uint8_t alg,
                           uint8_t usage, uint8_t *e) {
    uint8_t pad[32], t[16];
    size_t i, n = len - 48;
    int ok;
    if (len != 64 && len != 80) return -1;
    ref_cmac(d, b, len - 16, t);
    ok = memcmp(t, b + len - 16, 16) == 0 && memcmp(b, "HDS1", 4) == 0 && memcmp(b + 4, doms[s].app_tag, 8) == 0 &&
         b[12] == alg && b[13] == usage && b[14] == 0x03 && b[15] == 0;
    ref_pad(d, b + 16, pad, n);
    for (i = 0; i < n; i++) e[i] = (uint8_t)(b[32 + i] ^ pad[i]);
    memset(pad, 0, sizeof pad);
    return ok ? 0 : -1;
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
    return 0;
}

static int load_engines(const char *dir) {
    char path[4096];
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
            n = fread(raw_doms[s], 1, HDS_DOMAIN_FILE_LEN, f);
            fclose(f);
        }
        if (roots[s] == NULL || n != HDS_DOMAIN_FILE_LEN || hds_domain_load(&doms[s], raw_doms[s], n) != 0 ||
            hds_engine_init_explicit(&eng_a[s], roots[s], HDS_ROOT_BLOB_LEN, raw_doms[s], n) != HDS_OK ||
            hds_engine_init_explicit(&eng_b[s], roots[s], HDS_ROOT_BLOB_LEN, raw_doms[s], n) != HDS_OK) {
            return -1;
        }
    }
    return 0;
}

static int bind_all(void) {
    int s;
    for (s = 0; s < MAES_DOMAINS; s++) {
        if (HDS_Engine_BindDevice(eng_a[s], dsec[s], DSEC) != HDS_OK ||
            HDS_Engine_BindDevice(eng_b[s], dsec[s], DSEC) != HDS_OK) {
            return -1;
        }
    }
    return 0;
}

/* GCM under `ref` (engine e) == reference GCM under the clear key, both directions. 1 if equal. */
static int gcm_matches_reference(HDS_Engine *e, HDS_KeyRef ref, uint8_t usage, const uint8_t *k, size_t kl,
                                 uint64_t *st) {
    aes_ref_ctx ctx;
    HDS_CipherParams p;
    uint8_t pt[48], ct[64], back[48], rct[48], rtag[16], iv[12], aad[13];
    size_t ct_len = sizeof ct, pt_len = sizeof back;
    int ok = 1;
    stream_bytes(st, pt, sizeof pt);
    stream_bytes(st, iv, sizeof iv);
    stream_bytes(st, aad, sizeof aad);
    aes_ref_init(&ctx, k, kl);
    memset(&p, 0, sizeof p);
    p.mode = HDS_MODE_AES_GCM;
    p.aad = aad;
    p.aad_len = sizeof aad;
    if (usage & HDS_USAGE_ENCRYPT) {
        if (HDS_Cipher_Encrypt(e, ref, &p, pt, sizeof pt, ct, &ct_len) != HDS_OK ||
            gcm_ref_decrypt(&ctx, p.iv, 12, aad, sizeof aad, ct, sizeof pt, ct + sizeof pt, 16, back) != 0 ||
            memcmp(back, pt, sizeof pt) != 0) {
            ok = 0;
        }
    }
    if (usage & HDS_USAGE_DECRYPT) {
        gcm_ref_encrypt(&ctx, iv, 12, aad, sizeof aad, pt, sizeof pt, rct, rtag, 16);
        memcpy(ct, rct, sizeof rct);
        memcpy(ct + sizeof rct, rtag, 16);
        memcpy(p.iv, iv, 12);
        if (HDS_Cipher_Decrypt(e, ref, &p, ct, sizeof ct, back, &pt_len) != HDS_OK || memcmp(back, pt, sizeof pt) != 0) {
            ok = 0;
        }
    }
    memset(&ctx, 0, sizeof ctx);
    return ok;
}

/* ---- D1: reference differential over every fixture ---------------------------------------- */

static unsigned fields_equal_e = 0;

static void test_reference(void) {
    uint64_t st = 0x64312d7265666572ull;
    int i, ok = 0, exported = 0, gcm_ok = 0, gcm_run = 0;
    for (i = 0; i < nfix; i++) {
        const fixture *x = &fix[i];
        HDS_Engine *e = eng_a[x->seed];
        const uint8_t *ehat = x->blob + 16; /* a PERSISTENT blob carries ê in clear */
        uint8_t nonce[NONCE], dev[80], out[80], back[32];
        size_t dlen, out_len = sizeof out;
        HDS_KeyRef ref = 0;
        hds_slot slot;
        int good = 1;
        HDS_Result r;
        stream_bytes(&nonce_st, nonce, sizeof nonce);
        dlen = ref_device_blob(x->seed, dsec[x->seed], nonce, x->usage, ehat, x->key_len, dev);
        if (HDS_Key_Import(e, dev, dlen, &ref) != HDS_OK || hds_test_slot_peek(e, ref, &slot) != HDS_OK) {
            printf("D1 fixture %d (seed %d): reference DEVICE blob not imported\n", i, x->seed + 1);
            continue;
        }
        if (slot.key_len != x->key_len || memcmp(slot.e, ehat, x->key_len) != 0 ||
            slot.alg != (x->key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256) || slot.usage != x->usage) {
            printf("D1 fixture %d: slot does not hold the fixture's ê\n", i);
            good = 0;
        }
        r = HDS_Key_Export(e, ref, HDS_SCOPE_DEVICE, out, &out_len);
        if (x->usage & HDS_USAGE_EXPORT) {
            /* pad missing: the exported field is the slot's own ê */
            if (r == HDS_OK && memcmp(out + 32, slot.e, x->key_len) == 0) fields_equal_e++;
            if (r != HDS_OK || out_len != x->len + 16 ||
                ref_device_open(x->seed, dsec[x->seed], out, out_len, slot.alg, x->usage, back) != 0 ||
                memcmp(back, ehat, x->key_len) != 0) {
                printf("D1 fixture %d: runtime DEVICE export does not open under the reference\n", i);
                good = 0;
            } else {
                exported++;
            }
        } else if (r != HDS_ERR_USAGE || out_len != sizeof out) {
            printf("D1 fixture %d: DEVICE export without EXPORT not denied\n", i);
            good = 0;
        }
        if (x->usage & (HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT)) {
            gcm_run++;
            if (gcm_matches_reference(e, ref, x->usage, x->key, x->key_len, &st)) gcm_ok++;
            else printf("D1 fixture %d: GCM differs from the reference under the published key\n", i);
        }
        if (HDS_Key_Release(e, ref) != HDS_OK) good = 0;
        memset(&slot, 0, sizeof slot);
        memset(back, 0, sizeof back);
        ok += good;
    }
    printf("  reference differential: %d/%d reference DEVICE blobs imported as the fixture's ê; %d runtime exports open under the reference KDF + CMAC; GCM == reference %d/%d; exported fields equal to the slot key: %u\n",
           ok, nfix, exported, gcm_ok, gcm_run, fields_equal_e);
    if (nfix != 756 || ok != nfix || gcm_ok != gcm_run || gcm_run == 0 || exported == 0 || fields_equal_e != 0) {
        fail("D1: reference differential");
    }
}

/* ---- D2: round-trip across engines -------------------------------------------------------- */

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
    uint64_t st = 0x64322d726f756e64ull;
    int i, ok = 0, total = 0;
    for (i = 0; i < 2 * RT_KEYS; i++) {
        size_t key_len = i < RT_KEYS ? 16 : 32, b1_len = 80, b2_len = 80, ct_len = 80, pt_len = 64;
        int s = i % MAES_DOMAINS, good = 1;
        uint8_t k[32], b1[80], b2[80], pt[64], ct[80], back[64];
        uint8_t usage = (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT);
        HDS_KeyRef r1, r2 = 0;
        HDS_CipherParams p;
        hds_slot s1, s2;
        stream_bytes(&st, k, key_len);
        stream_bytes(&st, pt, sizeof pt);
        total++;
        r1 = model_a(eng_a[s], k, key_len, usage);
        if (r1 == 0 || HDS_Key_Export(eng_a[s], r1, HDS_SCOPE_DEVICE, b1, &b1_len) != HDS_OK ||
            b1_len != 48 + key_len || HDS_Key_Export(eng_a[s], r1, HDS_SCOPE_DEVICE, b2, &b2_len) != HDS_OK ||
            b2_len != b1_len || memcmp(b1 + 16, b2 + 16, 16) == 0 || memcmp(b1 + 32, b2 + 32, key_len) == 0 ||
            HDS_Key_Import(eng_b[s], b1, b1_len, &r2) != HDS_OK) {
            good = 0;
        } else {
            memset(&p, 0, sizeof p);
            p.mode = HDS_MODE_AES_GCM;
            if (hds_test_slot_peek(eng_a[s], r1, &s1) != HDS_OK || hds_test_slot_peek(eng_b[s], r2, &s2) != HDS_OK ||
                s1.key_len != s2.key_len || memcmp(s1.e, s2.e, key_len) != 0 || s1.usage != s2.usage) {
                good = 0;
            }
            if (HDS_Cipher_Encrypt(eng_a[s], r1, &p, pt, sizeof pt, ct, &ct_len) != HDS_OK ||
                HDS_Cipher_Decrypt(eng_b[s], r2, &p, ct, ct_len, back, &pt_len) != HDS_OK ||
                memcmp(back, pt, sizeof pt) != 0) {
                good = 0;
            }
            memset(&s1, 0, sizeof s1);
            memset(&s2, 0, sizeof s2);
        }
        if (r1 != 0) HDS_Key_Release(eng_a[s], r1);
        if (r2 != 0) HDS_Key_Release(eng_b[s], r2);
        memset(k, 0, sizeof k);
        ok += good;
    }
    printf("  round-trip Model A -> DEVICE export (engine A) -> import (engine B, same d_sec) -> GCM: %d/%d keys; two exports differ in nonce and field\n",
           ok, total);
    if (ok != total || in_use_total() != 0) fail("D2: round-trip");
}

/* ---- D3: single-bit flips ----------------------------------------------------------------- */

static int test_bit_flips(void) {
    static const int pick[12] = {0, 1, 2, 3, 100, 101, 400, 401, 750, 751, 752, 753};
    unsigned flips = 0, rejected_n = 0, accepted = 0;
    int j;
    for (j = 0; j < 12; j++) {
        const fixture *x = &fix[pick[j] % nfix];
        HDS_Engine *e = eng_a[x->seed];
        uint8_t nonce[NONCE], dev[80];
        size_t bit, len;
        stream_bytes(&nonce_st, nonce, sizeof nonce);
        len = ref_device_blob(x->seed, dsec[x->seed], nonce, x->usage, x->blob + 16, x->key_len, dev);
        for (bit = 0; bit < 8 * len; bit++) {
            uint8_t b[80];
            memcpy(b, dev, len);
            b[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            flips++;
            if (rejected(e, b, len)) rejected_n++;
            else accepted++;
        }
    }
    printf("  bit flips: %u of %u DEVICE-blob flips rejected with no slot, bit flips accepted: %u\n", rejected_n,
           flips, accepted);
    return accepted == 0 && flips > 0 ? 0 : 1;
}

/* ---- D4: rejections ----------------------------------------------------------------------- */

static unsigned wrong_dsec_accepted = 0;

static void test_rejections(void) {
    int i, total = 0, ok = 0;
    unsigned wrong_total = 0, wrong_rej = 0;
    HDS_Engine *unbound = NULL;
    /* Another d_sec: engine B of each seed rebound to the "other device" secret. */
    for (i = 0; i < MAES_DOMAINS; i++) {
        if (HDS_Engine_BindDevice(eng_b[i], dsec_other, DSEC) != HDS_OK) fail("D4: rebind");
    }
    for (i = 0; i < nfix; i++) {
        const fixture *x = &fix[i];
        uint8_t nonce[NONCE], dev[80];
        size_t len;
        stream_bytes(&nonce_st, nonce, sizeof nonce);
        len = ref_device_blob(x->seed, dsec[x->seed], nonce, x->usage, x->blob + 16, x->key_len, dev);
        wrong_total++;
        if (rejected(eng_b[x->seed], dev, len)) wrong_rej++;
        else wrong_dsec_accepted++;
    }
    for (i = 0; i < MAES_DOMAINS; i++) {
        if (HDS_Engine_BindDevice(eng_b[i], dsec[i], DSEC) != HDS_OK) fail("D4: rebind back");
    }
    printf("  another d_sec: %u/%u rejected, wrong d_sec accepted: %u\n", wrong_rej, wrong_total, wrong_dsec_accepted);
    if (wrong_rej != wrong_total) fail("D4: another d_sec");

    if (hds_engine_init_explicit(&unbound, roots[0], HDS_ROOT_BLOB_LEN, raw_doms[0], HDS_DOMAIN_FILE_LEN) != HDS_OK) {
        fail("D4: unbound engine");
        return;
    }
    for (i = 0; i < 64; i++) {
        const fixture *x = &fix[(i * 11) % nfix];
        int s = x->seed, other = s == 0 ? 1 : 0;
        uint8_t nonce[NONCE], dev[80], b[80];
        size_t len;
        stream_bytes(&nonce_st, nonce, sizeof nonce);
        len = ref_device_blob(s, dsec[s], nonce, x->usage, x->blob + 16, x->key_len, dev);
        /* another data seed, the same d_sec bound there */
        if (HDS_Engine_BindDevice(eng_b[other], dsec[s], DSEC) != HDS_OK) fail("D4: cross bind");
        total++;
        ok += rejected(eng_b[other], dev, len);
        memcpy(b, dev, len);
        memcpy(b + 4, doms[other].app_tag, 8); /* this app's tag; MAC is now stale */
        total++;
        ok += rejected(eng_b[other], b, len);
        if (HDS_Engine_BindDevice(eng_b[other], dsec[other], DSEC) != HDS_OK) fail("D4: cross bind back");
        /* an engine that is not bound */
        total++;
        ok += rejected(unbound, dev, len); /* seed-1 engine, never bound */
        /* relabelled scope bytes: DEVICE → 0x01 / 0x02 */
        memcpy(b, dev, len);
        b[14] = 0x01;
        total++;
        ok += rejected(eng_a[s], b, len);
        b[14] = 0x02;
        total++;
        ok += rejected(eng_a[s], b, len);
        /* scope 0x03 must never fall back to the data-seed MAC key: the DEVICE blob re-MACed under
         * k_mac = Ê⁻¹(ê_mac) (what anyone holding E could compute) is rejected (wbc-attacker 5.5) */
        {
            uint8_t kmac[16];
            aes_ref_ctx mc;
            memcpy(b, dev, len);
            maes_test_decode(&doms[s], doms[s].e_mac, 16, kmac);
            aes_ref_init(&mc, kmac, 16);
            cmac_ref_generate(&mc, b, len - 16, b + len - 16, 16);
            memset(kmac, 0, sizeof kmac);
            memset(&mc, 0, sizeof mc);
            total++;
            ok += rejected(eng_a[s], b, len);
        }
        /* PERSISTENT relabelled 0x03 (48 B: impossible DEVICE length; 64 B: parsed as DEVICE-128) */
        memcpy(b, x->blob, x->len);
        b[14] = 0x03;
        total++;
        ok += rejected(eng_a[s], b, x->len);
        /* truncated / extended */
        total++;
        ok += rejected(eng_a[s], dev, len - 16);
        total++;
        ok += rejected(eng_a[s], dev, 48);
    }
    HDS_Engine_Free(unbound);
    printf("  another data seed (+ tag rewritten), unbound engine, relabelled scope bytes, bad lengths: %d/%d rejected with no slot\n",
           ok, total);
    if (ok != total || in_use_total() != 0) fail("D4: rejections");
}

/* ---- D5: gates ---------------------------------------------------------------------------- */

static uint64_t fixed_rng_state;
static int fixed_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    stream_bytes(&fixed_rng_state, buf, n);
    return 0;
}

static void test_gates(const char *dir) {
    uint64_t st = 0x64352d6761746573ull;
    HDS_Engine *e = eng_a[0], *un = NULL;
    hds_root root;
    uint8_t k[16], out[80], d1[DSEC], d2[DSEC], expect[DSEC], blob[80];
    size_t out_len, blen = sizeof blob;
    HDS_KeyRef ref, noexp, got = 0;
    int ok = 1;
    (void)dir;

    /* Unprovisioned engine. */
    if (hds_root_init(&root, roots[0], HDS_ROOT_BLOB_LEN) != 0 || hds_engine_init_unprovisioned(&un, &root) != HDS_OK) {
        fail("D5: unprovisioned engine");
        return;
    }
    if (HDS_Engine_BindDevice(un, dsec[0], DSEC) != HDS_ERR_NOT_PROVISIONED ||
        HDS_Engine_NewDeviceSecret(un, d1, DSEC) != HDS_ERR_NOT_PROVISIONED) {
        printf("D5: unprovisioned bind not refused\n");
        ok = 0;
    }
    HDS_Engine_Free(un);
    /* Arguments. */
    if (HDS_Engine_BindDevice(NULL, dsec[0], DSEC) != HDS_ERR_ARG || HDS_Engine_BindDevice(e, NULL, DSEC) != HDS_ERR_ARG ||
        HDS_Engine_BindDevice(e, dsec[0], DSEC - 1) != HDS_ERR_ARG || HDS_Engine_BindDevice(e, dsec[0], DSEC + 1) != HDS_ERR_ARG ||
        HDS_Engine_NewDeviceSecret(NULL, d1, DSEC) != HDS_ERR_ARG || HDS_Engine_NewDeviceSecret(e, NULL, DSEC) != HDS_ERR_ARG ||
        HDS_Engine_NewDeviceSecret(e, d1, 16) != HDS_ERR_ARG) {
        printf("D5: argument errors\n");
        ok = 0;
    }

    stream_bytes(&st, k, sizeof k);
    ref = model_a(e, k, sizeof k, HDS_USAGE_DECRYPT | HDS_USAGE_ENCRYPT | HDS_USAGE_EXPORT);
    noexp = model_a(e, k, sizeof k, HDS_USAGE_DECRYPT);
    memset(k, 0, sizeof k);
    if (ref == 0 || noexp == 0) ok = 0;
    out_len = sizeof out;
    if (HDS_Key_Export(e, noexp, HDS_SCOPE_DEVICE, out, &out_len) != HDS_ERR_USAGE || out_len != sizeof out) {
        printf("D5: DEVICE export without EXPORT\n");
        ok = 0;
    }
    out_len = 63;
    if (HDS_Key_Export(e, ref, HDS_SCOPE_DEVICE, out, &out_len) != HDS_ERR_ARG || out_len != 63) {
        printf("D5: DEVICE export into 63 B\n");
        ok = 0;
    }

    /* Re-provisioning unbinds: a DEVICE export is then a usage error until the next bind. */
    if (hds_engine_set_provisioned(e, &doms[0]) != HDS_OK) ok = 0;
    out_len = sizeof out;
    if (HDS_Key_Export(e, ref, HDS_SCOPE_DEVICE, out, &out_len) != HDS_ERR_USAGE || out_len != sizeof out) {
        printf("D5: DEVICE export on an unbound (re-provisioned) engine\n");
        ok = 0;
    }

    /* NewDeviceSecret under a fixed RNG stream: returns the stream's first 32 bytes and binds them. */
    fixed_rng_state = 0x6e65772d64736563ull;
    {
        uint64_t peek = fixed_rng_state;
        stream_bytes(&peek, expect, sizeof expect);
    }
    hds_test_set_rng(fixed_rng, NULL);
    if (HDS_Engine_NewDeviceSecret(e, d1, DSEC) != HDS_OK || memcmp(d1, expect, DSEC) != 0) {
        printf("D5: NewDeviceSecret under a fixed stream\n");
        ok = 0;
    }
    hds_test_set_rng(NULL, NULL);
    if (HDS_Key_Export(e, ref, HDS_SCOPE_DEVICE, blob, &blen) != HDS_OK) ok = 0;
    /* engine B of seed 1 bound to d1 imports it; bound to dsec[0] it does not */
    if (HDS_Engine_BindDevice(eng_b[0], d1, DSEC) != HDS_OK || HDS_Key_Import(eng_b[0], blob, blen, &got) != HDS_OK) {
        printf("D5: a secret from NewDeviceSecret does not bind on another engine\n");
        ok = 0;
    }
    if (got != 0) HDS_Key_Release(eng_b[0], got);
    if (HDS_Engine_BindDevice(eng_b[0], dsec[0], DSEC) != HDS_OK || !rejected(eng_b[0], blob, blen)) ok = 0;
    /* OS RNG: two fresh secrets differ */
    if (HDS_Engine_NewDeviceSecret(e, d1, DSEC) != HDS_OK || HDS_Engine_NewDeviceSecret(e, d2, DSEC) != HDS_OK ||
        memcmp(d1, d2, DSEC) == 0) {
        printf("D5: two OS-RNG device secrets are equal\n");
        ok = 0;
    }
    if (HDS_Engine_BindDevice(e, dsec[0], DSEC) != HDS_OK) ok = 0;
    memset(d1, 0, sizeof d1);
    memset(d2, 0, sizeof d2);
    HDS_Key_Release(e, ref);
    HDS_Key_Release(e, noexp);
    printf("  gates (unprovisioned, arguments, EXPORT bit, capacity, re-provision unbinds, NewDeviceSecret streams): %s\n",
           ok ? "ok" : "FAILED");
    if (!ok || in_use_total() != 0) fail("D5: gates");
}

/* ---- D6: leak scan of the engine struct --------------------------------------------------- */

static unsigned scan(const uint8_t *mem, size_t n, const uint8_t *secret, size_t len) {
    unsigned hits = 0;
    size_t i, j;
    for (j = 0; j + 4 <= len; j++) {
        for (i = 0; i + 4 <= n; i++) {
            if (memcmp(mem + i, secret + j, 4) == 0) {
                hits++;
                break;
            }
        }
    }
    return hits;
}

static void test_leak_scan(void) {
    const uint8_t *mem;
    size_t n;
    unsigned clear_hits = 0, enc_hits = 0, s, probes = 0;
    int i;
    HDS_KeyRef refs[8];
    uint8_t out[80], kdev[16], enc[32];
    /* resident keys: 8 fixtures of seed 1, each imported DEVICE and exported DEVICE */
    for (i = 0; i < 8; i++) {
        const fixture *x = &fix[i * 3];
        uint8_t nonce[NONCE], dev[80];
        size_t len, out_len = sizeof out;
        refs[i] = 0;
        if (x->seed != 0) continue;
        stream_bytes(&nonce_st, nonce, sizeof nonce);
        len = ref_device_blob(0, dsec[0], nonce, x->usage, x->blob + 16, x->key_len, dev);
        if (HDS_Key_Import(eng_a[0], dev, len, &refs[i]) != HDS_OK) fail("D6: import");
        if (x->usage & HDS_USAGE_EXPORT) HDS_Key_Export(eng_a[0], refs[i], HDS_SCOPE_DEVICE, out, &out_len);
    }
    hds_test_engine_bytes(eng_a[0], &mem, &n);
    ref_kdev(dsec[0], kdev);
    clear_hits += scan(mem, n, dsec[0], DSEC);
    clear_hits += scan(mem, n, kdev, 16);
    probes += (DSEC - 3) + (16 - 3);
    for (i = 0; i < 8; i++) {
        const fixture *x = &fix[i * 3];
        if (refs[i] == 0) continue;
        clear_hits += scan(mem, n, x->key, x->key_len);
        probes += (unsigned)x->key_len - 3;
    }
    /* probe sanity: the encoded binding is where the scan looks */
    maes_test_encode(&doms[0], dsec[0], DSEC, enc);
    enc_hits += scan(mem, n, enc, DSEC);
    maes_test_encode(&doms[0], kdev, 16, enc);
    enc_hits += scan(mem, n, enc, 16);
    for (s = 0; s < 8; s++) {
        if (refs[s] != 0) HDS_Key_Release(eng_a[0], refs[s]);
    }
    memset(kdev, 0, sizeof kdev);
    memset(enc, 0, sizeof enc);
    printf("  device leak scan (engine struct, %u B, 4-byte windows of clear d_sec, k_dev, resident keys; %u probes): %u hits; encoded E(d_sec), E(k_dev) found %u/42\n",
           (unsigned)n, probes, clear_hits, enc_hits);
    if (clear_hits != 0 || enc_hits != 42) fail("D6: leak scan");
}

int main(int argc, char **argv) {
    int skip_mac = 0, skip_pad = 0, s, flips_bad;
    uint64_t st = 0x6578616d706c6564ull; /* TEST-ONLY example device secrets */
    if (argc < 2) {
        fprintf(stderr, "usage: device_test <blob-dir> [--skip-mac-check | --skip-pad]\n");
        return 2;
    }
    if (argc > 2 && strcmp(argv[2], "--skip-mac-check") == 0) skip_mac = 1;
    if (argc > 2 && strcmp(argv[2], "--skip-pad") == 0) skip_pad = 1;
    for (s = 0; s < MAES_DOMAINS; s++) stream_bytes(&st, dsec[s], DSEC);
    stream_bytes(&st, dsec_other, DSEC);
    if (load_engines(argv[1]) != 0 || load_fixtures(argv[1]) != 0 || nfix == 0 || bind_all() != 0) {
        printf("FAIL: cannot load engines / fixtures or bind\n");
        return 1;
    }
    printf("Hades HDS1 DEVICE scope (example device secrets)\n");
    if (skip_mac) hds_test_cmacm_skip_compare(1);
    if (skip_pad) hds_test_device_skip_pad(1);
    test_reference();
    if (!skip_mac && !skip_pad) test_round_trip();
    flips_bad = test_bit_flips();
    if (flips_bad && !skip_mac && !skip_pad) fail("D3: bit flips");
    test_rejections();
    if (skip_mac) hds_test_cmacm_skip_compare(0);
    if (skip_pad) hds_test_device_skip_pad(0);
    if (!skip_mac && !skip_pad) {
        test_gates(argv[1]);
        test_leak_scan();
    }
    for (s = 0; s < MAES_DOMAINS; s++) {
        HDS_Engine_Free(eng_a[s]);
        HDS_Engine_Free(eng_b[s]);
        free(roots[s]);
    }
    memset(dsec, 0, sizeof dsec);
    memset(dsec_other, 0, sizeof dsec_other);
    if (skip_mac || skip_pad) {
        printf("negative control run (%s): see the counts above\n", skip_mac ? "--skip-mac-check" : "--skip-pad");
        return 0;
    }
    if (failures != 0) {
        printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("all DEVICE checks passed\n");
    return 0;
}
