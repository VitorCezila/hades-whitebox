/*
 * cmacm_test.c — host tests for the masked AES-CMAC (runtime/src/hds_cmacm.c, docs/key-domain.md
 * §9.2, §10 row 2.8). Links hades_runtime_testhooks (RNG override, probes) and the reference
 * oracle (AES, CMAC — checked against SP 800-38B and CAVP in reference/).
 *
 * Usage: cmacm_test <blob-dir> <vectors-dir> [--leak-scan [--zero-mask]]
 *
 * The key is loaded the way the engine loads k_mac: its ê (TEST-ONLY encoder of maes_support.c,
 * under example data seeds d1..d3, cycled per case) goes into hds_maes_init.
 *
 * Oracles:
 *   T1 SP 800-38B App. D.1 (AES-128) and D.3 (AES-256): K1, K2 (shares combined by the test probe)
 *      and Examples 1-4 / 9-12, generate and verify;
 *   T2 CAVP CMACGenAES128/256 (96 each): MSB_Tlen of the tag equals Mac, and verify accepts it;
 *      CAVP CMACVerAES128/256 (240 each, 48 P): P verifies, every F is rejected;
 *   T3 differential vs reference CMAC: 2 x 20 random keys (128, 256) x message lengths 0..80,
 *      generate and verify, plus a one-bit flip of the tag rejected;
 *   T4 identical tags under two deterministic RNG streams and the OS RNG;
 *   T5 argument errors and an uninitialized context.
 *   --leak-scan: the masked core's ctx and the CMAC share state at every probe point hold no
 *      4-byte window of k, L, K1 or K2 (buffers only; not a DCA result).
 * Negative controls (ctest):
 *   --leak-scan --zero-mask: a zero RNG must trip the leak scan;
 *   a build-dir copy of CMACGenAES128 with one Mac byte flipped must be reported.
 *
 * All keys are public (SP 800-38B, NIST CAVP, a fixed splitmix64 stream). Keys are never printed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "cmac_ref.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "maes_support.h"
#include "rsp_reader.h"
#include "test_support.h"

static int failures = 0;
static hds_domain domains[MAES_DOMAINS];

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

/* Returns 1 if equal; otherwise prints the first diverging byte with `source` and returns 0. */
static int same(const char *source, const uint8_t *exp, const uint8_t *act, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (exp[i] != act[i]) {
            printf("%s: first diverging byte: index %u (expected %02x, actual %02x)\n", source,
                   (unsigned)i, exp[i], act[i]);
            return 0;
        }
    }
    return 1;
}

static void stream_bytes(uint64_t *st, uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)splitmix64(st);
}

/* Key → ê under domain d → masked context. Returns 0 or -1. */
static int load_key(hds_maes_ctx *ctx, int d, const uint8_t *k, size_t k_len) {
    uint8_t e[32];
    int rc;
    maes_test_encode(&domains[d], k, k_len, e);
    rc = hds_maes_init(ctx, &domains[d], e, k_len);
    memset(e, 0, sizeof e);
    return rc;
}

static int mgen(int d, const uint8_t *k, size_t k_len, const uint8_t *msg, size_t len, uint8_t t[16]) {
    hds_maes_ctx ctx;
    int rc = -1;
    if (load_key(&ctx, d, k, k_len) == 0) rc = hds_cmacm_generate(&ctx, msg, len, t);
    hds_maes_wipe(&ctx);
    return rc;
}

static int mver(int d, const uint8_t *k, size_t k_len, const uint8_t *msg, size_t len,
                const uint8_t *t, size_t tlen) {
    hds_maes_ctx ctx;
    int rc = -1;
    if (load_key(&ctx, d, k, k_len) == 0) rc = hds_cmacm_verify(&ctx, msg, len, t, tlen);
    hds_maes_wipe(&ctx);
    return rc;
}

/* ---- T1: SP 800-38B Appendix D (corrected; same data as reference/test/cmac_kat.c) ---------- */

static const uint8_t D_MSG[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
};
static const size_t D_MLEN[4] = {0, 16, 40, 64};

typedef struct {
    const char *name;
    size_t key_len;
    uint8_t key[32];
    uint8_t k1[16], k2[16];
    uint8_t t[4][16];
} d_example;

static const d_example D_EXAMPLES[2] = {
    {"SP 800-38B D.1 (AES-128)",
     16,
     {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c},
     {0xfb, 0xee, 0xd6, 0x18, 0x35, 0x71, 0x33, 0x66, 0x7c, 0x85, 0xe0, 0x8f, 0x72, 0x36, 0xa8, 0xde},
     {0xf7, 0xdd, 0xac, 0x30, 0x6a, 0xe2, 0x66, 0xcc, 0xf9, 0x0b, 0xc1, 0x1e, 0xe4, 0x6d, 0x51, 0x3b},
     {{0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46},
      {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c},
      {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27},
      {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe}}},
    {"SP 800-38B D.3 (AES-256)",
     32,
     {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
      0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4},
     {0xca, 0xd1, 0xed, 0x03, 0x29, 0x9e, 0xed, 0xac, 0x2e, 0x9a, 0x99, 0x80, 0x86, 0x21, 0x50, 0x2f},
     {0x95, 0xa3, 0xda, 0x06, 0x53, 0x3d, 0xdb, 0x58, 0x5d, 0x35, 0x33, 0x01, 0x0c, 0x42, 0xa0, 0xd9},
     {{0x02, 0x89, 0x62, 0xf6, 0x1b, 0x7b, 0xf8, 0x9e, 0xfc, 0x6b, 0x55, 0x1f, 0x46, 0x67, 0xd9, 0x83},
      {0x28, 0xa7, 0x02, 0x3f, 0x45, 0x2e, 0x8f, 0x82, 0xbd, 0x4b, 0xf2, 0x8d, 0x8c, 0x37, 0xc3, 0x5c},
      {0xaa, 0xf3, 0xd8, 0xf1, 0xde, 0x56, 0x40, 0xc2, 0x32, 0xf5, 0xb1, 0x69, 0xb9, 0xc9, 0x11, 0xe6},
      {0xe1, 0x99, 0x21, 0x90, 0x54, 0x9f, 0x6e, 0xd5, 0x69, 0x6a, 0x2c, 0x05, 0x6c, 0x31, 0x54, 0x10}}},
};

/* Probe that combines the subkey shares (TEST-ONLY: it forms K1/K2 to compare with App. D). */
static uint8_t seen_k1[16], seen_k2[16];
static int seen_subkeys;
static void subkey_probe(void *user, const hds_cmacm_state *st, const char *where) {
    int i;
    (void)user;
    if (strcmp(where, "subkeys") != 0) return;
    for (i = 0; i < 16; i++) {
        seen_k1[i] = (uint8_t)(st->k1_0[i] ^ st->k1_1[i]);
        seen_k2[i] = (uint8_t)(st->k2_0[i] ^ st->k2_1[i]);
    }
    seen_subkeys++;
}

static void test_appendix_d(void) {
    unsigned pass = 0, total = 0;
    int x, i, d;
    char src[96];
    for (x = 0; x < 2; x++) {
        const d_example *e = &D_EXAMPLES[x];
        for (d = 0; d < MAES_DOMAINS; d++) {
            uint8_t t[16];
            seen_subkeys = 0;
            hds_test_set_cmacm_probe(subkey_probe, NULL);
            total += 2;
            if (mgen(d, e->key, e->key_len, D_MSG, 0, t) == 0 && seen_subkeys == 1) {
                snprintf(src, sizeof src, "%s K1 (d%d)", e->name, d + 1);
                pass += (unsigned)same(src, e->k1, seen_k1, 16);
                snprintf(src, sizeof src, "%s K2 (d%d)", e->name, d + 1);
                pass += (unsigned)same(src, e->k2, seen_k2, 16);
            }
            hds_test_set_cmacm_probe(NULL, NULL);
            for (i = 0; i < 4; i++) {
                snprintf(src, sizeof src, "%s Mlen %u bits (d%d)", e->name, (unsigned)(8 * D_MLEN[i]), d + 1);
                total += 2;
                if (mgen(d, e->key, e->key_len, D_MSG, D_MLEN[i], t) == 0 && same(src, e->t[i], t, 16)) pass++;
                if (mver(d, e->key, e->key_len, D_MSG, D_MLEN[i], e->t[i], 16) == 0) pass++;
                else printf("%s: verify rejected the published tag\n", src);
            }
        }
    }
    memset(seen_k1, 0, sizeof seen_k1);
    memset(seen_k2, 0, sizeof seen_k2);
    printf("  SP 800-38B App. D.1/D.3 x 3 domains: %u/%u\n", pass, total);
    if (pass != total) fail("T1: Appendix D");
}

/* ---- T2: CAVP CMACGen / CMACVer ---------------------------------------------------------------- */

#define MAX_MSG 65536

typedef struct {
    long count, klen, mlen, tlen;
    int have_key, have_msg, have_mac, have_result, result_pass;
    uint8_t key[32];
    size_t key_len;
    uint8_t *msg;
    size_t msg_hex_len;
    uint8_t mac[16];
    size_t mac_len;
} cmac_record;

static void record_reset(cmac_record *r) {
    r->count = r->klen = r->mlen = r->tlen = -1;
    r->have_key = r->have_msg = r->have_mac = r->have_result = 0;
}

/* Returns 0, or -1 on a malformed record (fatal). Counts one case in *pass on success. */
static int run_record(const char *file, int verify, size_t file_key_len, const cmac_record *r,
                      unsigned *pass, unsigned *n_p, unsigned *f_rejected) {
    char src[256];
    uint8_t t[16];
    int d = (int)(r->count % MAES_DOMAINS);
    snprintf(src, sizeof src, "%s Count=%ld", file, r->count);
    if (r->count < 0 || !r->have_key || !r->have_msg || !r->have_mac || r->klen != (long)file_key_len ||
        r->key_len != file_key_len || r->mlen < 0 || r->tlen < 1 || r->tlen > 16 ||
        (size_t)r->tlen != r->mac_len || (r->mlen > 0 && (size_t)r->mlen != r->msg_hex_len) ||
        verify != r->have_result) {
        printf("FATAL %s: malformed or incomplete record\n", src);
        return -1;
    }
    if (!verify) {
        if (mgen(d, r->key, r->key_len, r->msg, (size_t)r->mlen, t) == 0 &&
            same(src, r->mac, t, (size_t)r->tlen) &&
            mver(d, r->key, r->key_len, r->msg, (size_t)r->mlen, r->mac, (size_t)r->tlen) == 0) {
            (*pass)++;
        }
        return 0;
    }
    if (r->result_pass) (*n_p)++;
    {
        int rc = mver(d, r->key, r->key_len, r->msg, (size_t)r->mlen, r->mac, (size_t)r->tlen);
        if ((r->result_pass && rc == 0) || (!r->result_pass && rc == 1)) {
            (*pass)++;
            if (!r->result_pass) (*f_rejected)++;
        } else {
            printf("%s: %s (rc %d)\n", src, r->result_pass ? "P vector rejected" : "F vector accepted", rc);
        }
    }
    return 0;
}

static void run_cmac_file(const char *dir, const char *file, int verify, size_t key_len,
                          unsigned expected_cases, unsigned expected_p) {
    rsp_reader rd;
    cmac_record r;
    unsigned n = 0, pass = 0, n_p = 0, f_rej = 0;
    int tok, bad = 0, in_record = 0;
    char *name, *value;
    r.msg = (uint8_t *)malloc(MAX_MSG);
    if (r.msg == NULL || rsp_open(&rd, dir, file) != 0) {
        printf("FATAL cannot open %s/%s\n", dir, file);
        free(r.msg);
        fail("T2: open");
        return;
    }
    record_reset(&r);
    while (!bad) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR || tok == RSP_HEADER) {
            bad = 1;
            break;
        }
        if (tok == RSP_EOF || strcmp(name, "Count") == 0) {
            if (in_record) {
                if (run_record(file, verify, key_len, &r, &pass, &n_p, &f_rej) != 0) {
                    bad = 1;
                    break;
                }
                n++;
            }
            if (tok == RSP_EOF) break;
            record_reset(&r);
            r.count = strtol(value, NULL, 10);
            in_record = 1;
            continue;
        }
        if (!in_record) bad = 1;
        else if (strcmp(name, "Klen") == 0) r.klen = strtol(value, NULL, 10);
        else if (strcmp(name, "Mlen") == 0) r.mlen = strtol(value, NULL, 10);
        else if (strcmp(name, "Tlen") == 0) r.tlen = strtol(value, NULL, 10);
        else if (strcmp(name, "Key") == 0) bad = !(r.have_key = rsp_hex(value, r.key, sizeof r.key, &r.key_len) == 0);
        else if (strcmp(name, "Msg") == 0) bad = !(r.have_msg = rsp_hex(value, r.msg, MAX_MSG, &r.msg_hex_len) == 0);
        else if (strcmp(name, "Mac") == 0) bad = !(r.have_mac = rsp_hex(value, r.mac, sizeof r.mac, &r.mac_len) == 0);
        else if (strcmp(name, "Result") == 0) {
            r.have_result = 1;
            if (value[0] == 'P') r.result_pass = 1;
            else if (value[0] == 'F') r.result_pass = 0;
            else bad = 1;
        } else bad = 1;
        if (bad) printf("FATAL %s line %u: malformed '%s'\n", file, rd.lineno, name);
    }
    rsp_close(&rd);
    free(r.msg);
    if (verify) printf("  %s: %u cases (%u P), %u pass, F rejected: %u\n", file, n, n_p, pass, f_rej);
    else printf("  %s: %u cases, %u pass\n", file, n, pass);
    if (bad || n != expected_cases || (verify && n_p != expected_p)) fail("T2: CAVP file read/counts");
    if (pass != n) fail("T2: CAVP");
}

/* ---- T3: differential vs reference CMAC ------------------------------------------------------- */

static void test_differential(void) {
    uint64_t st = 0x636d61632d646966ull;
    unsigned cases = 0, ok = 0;
    int s, i;
    size_t len;
    for (s = 0; s < 2; s++) {
        size_t k_len = s ? 32 : 16;
        for (i = 0; i < 20; i++) {
            uint8_t k[32], msg[80], t_ref[16], t[16];
            aes_ref_ctx ref;
            int d = (i + s) % MAES_DOMAINS;
            stream_bytes(&st, k, k_len);
            stream_bytes(&st, msg, sizeof msg);
            aes_ref_init(&ref, k, k_len);
            for (len = 0; len <= sizeof msg; len++) {
                int good;
                cmac_ref_generate(&ref, msg, len, t_ref, 16);
                good = mgen(d, k, k_len, msg, len, t) == 0 && memcmp(t, t_ref, 16) == 0 &&
                       mver(d, k, k_len, msg, len, t_ref, 16) == 0;
                memcpy(t, t_ref, 16);
                t[len % 16] ^= (uint8_t)(1u << (len % 8));
                good = good && mver(d, k, k_len, msg, len, t, 16) == 1;
                cases++;
                if (good) ok++;
                else printf("differential: key size %u, key #%d, len %u diverges\n", (unsigned)(8 * k_len), i, (unsigned)len);
            }
            memset(&ref, 0, sizeof ref);
        }
    }
    printf("  differential vs reference CMAC: %u/%u cases (2 x 20 keys x lengths 0..80, flips rejected)\n", ok, cases);
    if (ok != cases) fail("T3: differential");
}

/* ---- T4: RNG independence ------------------------------------------------------------------- */

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    stream_bytes((uint64_t *)user, buf, n);
    return 0;
}

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static void test_rng_independence(void) {
    uint64_t st = 0x636d61632d726e67ull;
    unsigned cases = 0, ok = 0;
    int i, run;
    for (i = 0; i < 20; i++) {
        size_t k_len = (i & 1) ? 32 : 16, len = (size_t)(i * 7 % 49);
        uint8_t k[32], msg[48], t[3][16];
        int good = 1;
        stream_bytes(&st, k, k_len);
        stream_bytes(&st, msg, sizeof msg);
        for (run = 0; run < 3; run++) {
            uint64_t sa = 0x2222222222222222ull * (uint64_t)(run + 1);
            if (run < 2) hds_test_set_rng(stream_rng, &sa);
            if (mgen(i % MAES_DOMAINS, k, k_len, msg, len, t[run]) != 0) good = 0;
            hds_test_set_rng(NULL, NULL);
        }
        if (memcmp(t[0], t[1], 16) != 0 || memcmp(t[0], t[2], 16) != 0) good = 0;
        cases++;
        if (good) ok++;
    }
    printf("  RNG independence: %u/%u cases\n", ok, cases);
    if (ok != cases) fail("T4: RNG independence");
}

/* ---- T5: arguments -------------------------------------------------------------------------- */

static void test_args(void) {
    hds_maes_ctx ctx;
    uint8_t k[16] = {0}, msg[16] = {0}, t[16];
    int ok = 1;
    if (load_key(&ctx, 0, k, 16) != 0) ok = 0;
    memset(t, 0x5a, sizeof t);
    if (hds_cmacm_generate(NULL, msg, 16, t) != -1) ok = 0;
    if (hds_cmacm_generate(&ctx, NULL, 1, t) != -1) ok = 0;
    if (hds_cmacm_generate(&ctx, msg, 16, NULL) != -1) ok = 0;
    if (hds_cmacm_generate(&ctx, NULL, 0, t) != 0) ok = 0; /* empty message, NULL allowed */
    if (hds_cmacm_verify(&ctx, msg, 16, t, 0) != -1 || hds_cmacm_verify(&ctx, msg, 16, t, 17) != -1 ||
        hds_cmacm_verify(NULL, msg, 16, t, 16) != -1 || hds_cmacm_verify(&ctx, msg, 16, NULL, 16) != -1 ||
        hds_cmacm_verify(&ctx, NULL, 1, t, 16) != -1) {
        ok = 0;
    }
    hds_maes_wipe(&ctx);
    /* A wiped context must fail, not MAC under a zero key. */
    memset(t, 0x5a, sizeof t);
    if (hds_cmacm_generate(&ctx, msg, 16, t) != -1) ok = 0;
    {
        int z = 1, i;
        for (i = 0; i < 16; i++) z &= t[i] == 0;
        if (!z) ok = 0;
    }
    if (hds_cmacm_verify(&ctx, msg, 16, t, 16) != -1) ok = 0;
    printf("  arguments: %s\n", ok ? "ok" : "FAILED");
    if (!ok) fail("T5: arguments");
}

/* ---- leak scan ------------------------------------------------------------------------------ */

static uint8_t needles[4][32]; /* k, L, K1, K2 */
static size_t needle_len[4];
static unsigned long leak_hits, probes;

static void scan_bytes(const uint8_t *b, size_t n) {
    size_t i, w;
    int s;
    for (s = 0; s < 4; s++) {
        for (w = 0; w + 4 <= needle_len[s]; w++) {
            const uint8_t *win = needles[s] + w;
            for (i = 0; i + 4 <= n; i++) {
                if (b[i] == win[0] && memcmp(b + i, win, 4) == 0) leak_hits++;
            }
        }
    }
}

static void maes_scan(void *user, const hds_maes_ctx *ctx, const char *where) {
    (void)user;
    (void)where;
    probes++;
    scan_bytes((const uint8_t *)ctx, sizeof *ctx);
}

static void cmac_scan(void *user, const hds_cmacm_state *st, const char *where) {
    (void)user;
    (void)where;
    probes++;
    scan_bytes((const uint8_t *)st, sizeof *st);
}

static int leak_scan(int zero_mask) {
    uint64_t st = 0x636d61632d6c6b31ull, rng = 0x636d61632d6c6b32ull;
    unsigned i, errors = 0;
    for (i = 0; i < 6; i++) {
        size_t k_len = (i & 1) ? 32 : 16, len = 16u * (i / 2 + 1) - (i % 3 == 2 ? 5u : 0u);
        uint8_t msg[48], t[16];
        aes_ref_ctx ref;
        stream_bytes(&st, needles[0], k_len);
        stream_bytes(&st, msg, sizeof msg);
        needle_len[0] = k_len;
        aes_ref_init(&ref, needles[0], k_len);
        cmac_ref_subkeys(&ref, needles[1], needles[2], needles[3]);
        memset(&ref, 0, sizeof ref);
        needle_len[1] = needle_len[2] = needle_len[3] = 16;
        if (zero_mask) hds_test_set_rng(zero_rng, NULL);
        else hds_test_set_rng(stream_rng, &rng);
        hds_test_set_probe(maes_scan, NULL);
        hds_test_set_cmacm_probe(cmac_scan, NULL);
        if (mgen((int)(i % MAES_DOMAINS), needles[0], k_len, msg, len, t) != 0) errors++;
        if (mver((int)(i % MAES_DOMAINS), needles[0], k_len, msg, len, t, 16) != 0) errors++;
        hds_test_set_cmacm_probe(NULL, NULL);
        hds_test_set_probe(NULL, NULL);
        hds_test_set_rng(NULL, NULL);
    }
    memset(needles, 0, sizeof needles);
    printf("cmac leak scan: %lu hits (%s), %lu probe points, 6 keys, %u errors\n", leak_hits,
           zero_mask ? "zero-mask RNG" : "fixed RNG stream", probes, errors);
    return leak_hits == 0 && errors == 0 && probes > 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    char ddir[4096];
    int d, scan = 0, zero = 0;
    if (argc < 3 || argc > 5) goto usage;
    if (argc >= 4) {
        if (strcmp(argv[3], "--leak-scan") != 0) goto usage;
        scan = 1;
        if (argc == 5) {
            if (strcmp(argv[4], "--zero-mask") != 0) goto usage;
            zero = 1;
        }
    }
    snprintf(ddir, sizeof ddir, "%s/domain", argv[1]);
    for (d = 0; d < MAES_DOMAINS; d++) {
        if (maes_load_domain(ddir, d, &domains[d]) != 0) {
            printf("FATAL: cannot load example data seed domains\n");
            return 1;
        }
    }
    if (scan) return leak_scan(zero);
    printf("Hades masked AES-CMAC\n");
    test_appendix_d();
    run_cmac_file(argv[2], "CMACGenAES128.rsp", 0, 16, 96, 0);
    run_cmac_file(argv[2], "CMACGenAES256.rsp", 0, 32, 96, 0);
    run_cmac_file(argv[2], "CMACVerAES128.rsp", 1, 16, 240, 48);
    run_cmac_file(argv[2], "CMACVerAES256.rsp", 1, 32, 240, 48);
    test_differential();
    test_rng_independence();
    test_args();
    if (failures != 0) printf("FAILED: %d check(s)\n", failures);
    else printf("PASSED\n");
    return failures != 0;
usage:
    fprintf(stderr, "usage: %s <blob-dir> <vectors-dir> [--leak-scan [--zero-mask]]\n", argv[0]);
    return 2;
}
