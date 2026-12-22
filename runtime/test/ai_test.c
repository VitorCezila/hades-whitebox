/*
 * ai_test.c — anti-instrumentation (docs/harden.md §9, §11 row 5.9).
 *
 * Built twice from this file:
 *   - ai_test       against hades_runtime_testhooks (response on, as shipped);
 *   - ai_test_noai  against hades_runtime_testhooks_noai (HADES_AI_CTL_OFF, the test-only control)
 *                   with AI_EXPECT_NOAI: the NEGATIVE CONTROL. The same stimuli leave every output
 *                   correct, which proves the garbage checks below are caused by the response and
 *                   can fail.
 *
 * Fixtures: the first random root key of diff/ (a public test key, never printed) and its data
 * seed's domain/; the working key is a splitmix64 test key. The oracle is the reference AES-GCM
 * (reference/src/gcm_ref.c, CAVP-checked) and RFC 3394 KW (kw_ref.c) for the Model A envelope.
 *
 *   A0 clean: the probe word is 0 after an operation; Model A unwrap OK; fixed-IV GCM encrypt equals
 *      the reference; decrypt of a reference ciphertext OK with the plaintext; HDS1 PERSISTENT
 *      export → import OK.
 *   A1 for every guarded routine i, a flipped snapshot byte (the stand-in for an inline hook's
 *      prologue rewrite): the probe word is 0xFF (both builds: the probe itself works). Shipped:
 *      encrypt under one fixed IV twice gives two different outputs, neither the reference; decrypt
 *      → HDS_ERR_AUTH; Model A unwrap → HDS_ERR_INVALID_BLOB; HDS1 import → HDS_ERR_INVALID_BLOB;
 *      no other result code. noai: all as A0. Snapshot restored → A0 again.
 *   A2 (Linux) a real tracer: a forked child PTRACE_ATTACHes this process (PR_SET_PTRACER_ANY),
 *      then the same expectations as A1; after the tracer exits, A0 again.
 */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "aes_ref.h"
#include "gcm_ref.h"
#include "hds_ai.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_root.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "test_support.h"

#ifdef AI_EXPECT_NOAI
#define RESPONSE_ON 0
#else
#define RESPONSE_ON 1
#endif

static int failures = 0;
static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static uint8_t root_key[16];
static uint8_t work_key[16];
static uint8_t envelope[32];
static uint8_t hds1_blob[HDS_HDS1_LEN_128];
static size_t hds1_len;
static const uint8_t IV[12] = {0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};
static const uint8_t AAD[8] = {0x61, 0x69, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x00}; /* "ai-test" */
static uint8_t pt[48];
static uint8_t ref_ct[48 + 16]; /* reference C ‖ T under work_key, IV, AAD */

/* Reads diff/manifest.txt and takes the first `random` entry: key, data seed, file. */
static int first_random(const char *diff_dir, int *dseed, char file[64]) {
    char path[4096], line[256];
    FILE *f;
    if (snprintf(path, sizeof path, "%s/manifest.txt", diff_dir) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char k[32], keyhex[40];
        int seed;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (sscanf(line, "%31s %d %d %39s %63s", k, &seed, dseed, keyhex, file) != 5) break;
        if (strcmp(k, "random") != 0) continue;
        fclose(f);
        return (*dseed >= 1 && *dseed <= MAES_DOMAINS && parse_hex16(keyhex, root_key) == 0) ? 0 : -1;
    }
    fclose(f);
    return -1;
}

static void make_fixtures(void) {
    aes_ref_ctx ctx;
    uint8_t p[24];
    uint64_t s = 0x5eed0059u; /* public test stream */
    size_t i;
    splitmix_block(&s, work_key);
    for (i = 0; i < sizeof pt; i += 16) splitmix_block(&s, pt + i);
    /* Model A envelope: KW_root(H ‖ k), H = 'H' 01 alg usage 0000 0000 (key-domain §7) */
    memset(p, 0, 8);
    p[0] = 0x48;
    p[1] = 0x01;
    p[2] = HDS_ALG_AES128;
    p[3] = HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT;
    memcpy(p + 8, work_key, 16);
    aes_ref_init(&ctx, root_key, 16);
    if (kw_ref_wrap(&ctx, p, sizeof p, envelope) != 0) fail("reference kw_ref_wrap");
    aes_ref_init(&ctx, work_key, 16);
    if (gcm_ref_encrypt(&ctx, IV, sizeof IV, AAD, sizeof AAD, pt, sizeof pt, ref_ct, ref_ct + sizeof pt, 16) != 0) {
        fail("reference gcm_ref_encrypt");
    }
    memset(p, 0, sizeof p);
    memset(&ctx, 0, sizeof ctx);
}

/* Outcome of one round of operations on a fresh unwrap of the envelope. */
typedef struct {
    HDS_Result unwrap, enc1, enc2, dec, import;
    int enc1_ref, enc2_ref, enc_same, dec_pt;
    uint8_t z;
} round_t;

static void run_round(HDS_Engine *eng, HDS_KeyRef clean_ref, round_t *r) {
    HDS_CipherParams prm;
    HDS_KeyRef ref = 0, imp = 0;
    uint8_t c1[sizeof ref_ct], c2[sizeof ref_ct], back[sizeof pt];
    size_t n;
    memset(r, 0, sizeof *r);
    r->unwrap = HDS_Key_Unwrap(eng, envelope, sizeof envelope, &ref);
    r->z = hds_test_ai_last_raw();
    if (r->unwrap == HDS_OK) (void)HDS_Key_Release(eng, ref);
    /* The cipher operations use the key unwrapped while clean, so they isolate the masked core. */
    memset(&prm, 0, sizeof prm);
    prm.mode = HDS_MODE_AES_GCM;
    memcpy(prm.iv, IV, sizeof IV);
    prm.aad = AAD;
    prm.aad_len = sizeof AAD;
    n = sizeof c1;
    r->enc1 = hds_test_cipher_encrypt_iv(eng, clean_ref, &prm, pt, sizeof pt, c1, &n);
    n = sizeof c2;
    r->enc2 = hds_test_cipher_encrypt_iv(eng, clean_ref, &prm, pt, sizeof pt, c2, &n);
    r->enc1_ref = memcmp(c1, ref_ct, sizeof c1) == 0;
    r->enc2_ref = memcmp(c2, ref_ct, sizeof c2) == 0;
    r->enc_same = memcmp(c1, c2, sizeof c1) == 0;
    n = sizeof back;
    memset(back, 0, sizeof back);
    r->dec = HDS_Cipher_Decrypt(eng, clean_ref, &prm, ref_ct, sizeof ref_ct, back, &n);
    r->dec_pt = memcmp(back, pt, sizeof pt) == 0;
    r->import = HDS_Key_Import(eng, hds1_blob, hds1_len, &imp);
    if (r->import == HDS_OK) (void)HDS_Key_Release(eng, imp);
}

static int round_clean(const round_t *r) {
    return r->unwrap == HDS_OK && r->enc1 == HDS_OK && r->enc2 == HDS_OK && r->enc1_ref && r->enc2_ref &&
           r->dec == HDS_OK && r->dec_pt && r->import == HDS_OK;
}

/* The shipped response: silent, non-deterministic garbage through the ordinary result codes. */
static int round_garbage(const round_t *r) {
    return r->unwrap == HDS_ERR_INVALID_BLOB && r->enc1 == HDS_OK && r->enc2 == HDS_OK && !r->enc1_ref &&
           !r->enc2_ref && !r->enc_same && r->dec == HDS_ERR_AUTH && r->import == HDS_ERR_INVALID_BLOB;
}

static void expect_detected(HDS_Engine *eng, HDS_KeyRef ref, const char *what) {
    round_t r;
    char msg[160];
    run_round(eng, ref, &r);
    if (r.z != 0xFFu) {
        snprintf(msg, sizeof msg, "%s: probe word %02x, expected ff", what, r.z);
        fail(msg);
    }
    if (RESPONSE_ON ? !round_garbage(&r) : !round_clean(&r)) {
        snprintf(msg, sizeof msg,
                 "%s: unwrap %d enc %d/%d ref %d/%d same %d dec %d pt %d import %d (expected %s)", what,
                 (int)r.unwrap, (int)r.enc1, (int)r.enc2, r.enc1_ref, r.enc2_ref, r.enc_same, (int)r.dec,
                 r.dec_pt, (int)r.import, RESPONSE_ON ? "silent garbage" : "correct (control)");
        fail(msg);
    }
}

static void expect_clean(HDS_Engine *eng, HDS_KeyRef ref, const char *what) {
    round_t r;
    char msg[160];
    run_round(eng, ref, &r);
    if (r.z != 0u || !round_clean(&r)) {
        snprintf(msg, sizeof msg, "%s: z %02x unwrap %d enc %d/%d ref %d/%d dec %d pt %d import %d", what, r.z,
                 (int)r.unwrap, (int)r.enc1, (int)r.enc2, r.enc1_ref, r.enc2_ref, (int)r.dec, r.dec_pt,
                 (int)r.import);
        fail(msg);
    }
}

#if defined(__linux__)
/* A2: a forked tracer attaches to this process, continues it, and holds until told to exit. */
static void test_tracer(HDS_Engine *eng, HDS_KeyRef ref) {
    int up[2], down[2], st;
    char c = 0;
    pid_t me = getpid(), child;
    if (pipe(up) != 0 || pipe(down) != 0) {
        fail("A2: pipe");
        return;
    }
    (void)prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0); /* Yama scope 1: let the child trace us */
    child = fork();
    if (child < 0) {
        fail("A2: fork");
        return;
    }
    if (child == 0) {
        char ok = 1, w;
        close(up[0]);
        close(down[1]);
        if (ptrace(PTRACE_ATTACH, me, NULL, NULL) != 0) {
            ok = 0;
        } else if (waitpid(me, &st, __WALL) != me || ptrace(PTRACE_CONT, me, NULL, NULL) != 0) {
            ok = 0;
        }
        if (write(up[1], &ok, 1) != 1) _exit(2);
        while (read(down[0], &w, 1) < 0 && errno == EINTR) {
        }
        _exit(0); /* the kernel detaches a tracer that exits */
    }
    close(up[1]);
    close(down[0]);
    while (read(up[0], &c, 1) < 0 && errno == EINTR) {
    }
    if (c != 1) {
        fail("A2: the tracer could not attach (ptrace refused): the debugger probe is untested");
    } else {
        expect_detected(eng, ref, "A2 traced");
    }
    if (write(down[1], &c, 1) != 1) fail("A2: pipe write");
    while (waitpid(child, &st, 0) < 0 && errno == EINTR) {
    }
    close(up[0]);
    close(down[1]);
    (void)prctl(PR_SET_PTRACER, 0, 0, 0, 0);
    expect_clean(eng, ref, "A2 after the tracer exited");
}
#endif

int main(int argc, char **argv) {
    char diff_dir[4096], domain_dir[4096], file[64], path[4200];
    uint8_t *root = NULL, dom_raw[HDS_DOMAIN_FILE_LEN];
    HDS_Engine *eng = NULL;
    HDS_KeyRef ref = 0;
    int dseed = 0;
    unsigned i, count;
    FILE *f;
    char what[64];

    if (argc < 2) {
        printf("usage: ai_test <blob-dir>\n");
        return 2;
    }
    snprintf(diff_dir, sizeof diff_dir, "%s/diff", argv[1]);
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", argv[1]);
    if (first_random(diff_dir, &dseed, file) != 0 || (root = read_blob(diff_dir, file)) == NULL) {
        printf("FAIL: cannot read diff/ fixtures\n");
        return 1;
    }
    snprintf(path, sizeof path, "%s/d%d.hdse", domain_dir, dseed);
    f = fopen(path, "rb");
    if (f == NULL || fread(dom_raw, 1, sizeof dom_raw, f) != sizeof dom_raw) {
        printf("FAIL: cannot read %s\n", path);
        if (f != NULL) fclose(f);
        return 1;
    }
    fclose(f);
    make_fixtures();
    if (hds_engine_init_explicit(&eng, root, HDS_ROOT_BLOB_LEN, dom_raw, sizeof dom_raw) != HDS_OK ||
        HDS_Key_Unwrap(eng, envelope, sizeof envelope, &ref) != HDS_OK) {
        printf("FAIL: clean engine / unwrap\n");
        return 1;
    }
    hds1_len = sizeof hds1_blob;
    if (HDS_Key_Export(eng, ref, HDS_SCOPE_PERSISTENT, hds1_blob, &hds1_len) != HDS_OK) fail("A0: export");

    expect_clean(eng, ref, "A0 clean");

    count = hds_test_ai_count();
    if (count < 19u) fail("fewer guarded routines than the public entry points");
    for (i = 0; i < count; i++) {
        hds_test_ai_corrupt_snapshot(i);
        snprintf(what, sizeof what, "A1 routine %u hooked", i);
        expect_detected(eng, ref, what);
        hds_test_ai_corrupt_snapshot(~0u);
        snprintf(what, sizeof what, "A1 routine %u restored", i);
        expect_clean(eng, ref, what);
    }

#if defined(__linux__)
    test_tracer(eng, ref);
#else
    printf("A2 skipped: no ptrace on this host (CI runs it on Linux)\n");
#endif

    (void)HDS_Key_Release(eng, ref);
    HDS_Engine_Free(eng);
    free(root);
    memset(root_key, 0, sizeof root_key);
    memset(work_key, 0, sizeof work_key);
    if (failures) {
        printf("ai_test%s: %d FAILED\n", RESPONSE_ON ? "" : "_noai", failures);
        return 1;
    }
    printf("ai_test%s: %u guarded routines, %s; all checks passed\n", RESPONSE_ON ? "" : "_noai", count,
           RESPONSE_ON ? "detection gives silent non-deterministic garbage" : "control: detection ignored, outputs correct");
    return 0;
}
