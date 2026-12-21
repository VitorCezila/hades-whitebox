/*
 * session_test.c — host tests for the SESSION export scope (HDS_Key_Export / HDS_Key_Import with
 * HDS_SCOPE_SESSION; docs/android.md §6, §10 row 3.4). Links hades_runtime_testhooks (slot peek,
 * RNG override, CMAC compare switch, session reset / fork-reset switch) and the reference oracle
 * (AES, CMAC, KW — checked in reference/).
 *
 * Usage: session_test <blob-dir> [--skip-mac-check | --no-fork-reset]
 *        session_test <blob-dir> --child <hex blob>          (internal: the exec'd second process)
 *
 * Two engines per example data seed n (root c1_stageC_seed{n}.hdsr, FIPS-197 C.1 root key, with
 * domain/d{n}.hdse): A exports, B imports, so a blob crosses engines as SESSION is meant to.
 *
 * Oracles:
 *   S1 round-trip: Model A keys (AES-128/256) → Export SESSION on A → Import on B; same ê, alg and
 *      usage; GCM under A's ref decrypts under B's; re-export from B byte-identical; the blob's tag
 *      field is the session tag, scope byte 0x02, MAC = reference CMAC under k_sess = Ê⁻¹(ê_sess)
 *      (test-only decode); it differs from the PERSISTENT export of the same key;
 *   S2 cross-scope matrix: scope byte {01, 02} × tag {app, session} × MAC key {k_mac, k_sess},
 *      each built with the reference CMAC over the test encoder's ê: only (01, app, k_mac) and
 *      (02, session, k_sess) import; the other 6 are rejected with no slot; and 6 unknown scope
 *      bytes (00, 03, 04, 42, 81, FF) with a VALID tag and MAC under either pair are rejected;
 *   S3 every single-bit flip of SESSION blobs (48 and 64 B, 3 domains) rejected with no slot;
 *   S4 another data seed: a SESSION blob of domain n rejected by the engines of the other domains;
 *   S5 second process (fork + exec of this binary): the child rejects the parent's blob with no
 *      slot and passes its own SESSION round-trip;
 *   S6 fork without exec, after the parent drew its secret: the child rejects the parent's blob;
 *      the parent still accepts it afterwards;
 *   S7 session reset (what a new process sees): the old blob is rejected and a new export differs;
 *      an RNG failure gives HDS_ERR_INTERNAL on SESSION export/import with no slot, and the next
 *      call (RNG restored) draws and works;
 *   S8 gates: export without EXPORT, unknown scope constants, capacity, stale ref, table full.
 * S5 and S6 need fork/exec and are compiled out on Windows (the dev box; CI is Linux).
 * Negative controls (ctest):
 *   --skip-mac-check: hds_test_cmacm_skip_compare(1); S3 must report accepted bit flips;
 *   --no-fork-reset: hds_test_session_disable_fork_reset(1); S6 must report the child accepting.
 *
 * All keys are public (FIPS-197 C.1 root key, a fixed splitmix64 stream). Keys are never printed.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* fork, execl, _exit under -std=c99 */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "aes_ref.h"
#include "cmac_ref.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "hds_session.h"
#include "kw_ref.h"
#include "maes_support.h"
#include "test_support.h"

#define RT_KEYS 12

static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; /* FIPS-197 C.1 */

static int failures = 0;
static HDS_Engine *eng_a[MAES_DOMAINS], *eng_b[MAES_DOMAINS];
static uint8_t *roots[MAES_DOMAINS];
static hds_domain doms[MAES_DOMAINS];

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
    for (s = 0; s < MAES_DOMAINS; s++) {
        if (eng_a[s] != NULL) n += hds_test_slots_in_use(eng_a[s]);
        if (eng_b[s] != NULL) n += hds_test_slots_in_use(eng_b[s]);
    }
    return n;
}

/* Reference CMAC (TEST-ONLY) of an HDS1 body under the key whose ê is e16, decoded with Ê⁻¹. */
static void ref_mac(int seed, const uint8_t e16[16], const uint8_t *body, size_t body_len, uint8_t t[16]) {
    uint8_t k[16];
    aes_ref_ctx ctx;
    maes_test_decode(&doms[seed], e16, 16, k);
    aes_ref_init(&ctx, k, 16);
    cmac_ref_generate(&ctx, body, body_len, t, 16);
    memset(k, 0, sizeof k);
    memset(&ctx, 0, sizeof ctx);
}

static int load_engines(const char *dir, int n) {
    char path[4096];
    uint8_t raw[HDS_DOMAIN_FILE_LEN];
    int s;
    for (s = 0; s < n; s++) {
        FILE *f;
        char name[64];
        size_t got = 0;
        snprintf(name, sizeof name, "c1_stageC_seed%d.hdsr", s + 1);
        roots[s] = read_blob(dir, name);
        snprintf(path, sizeof path, "%s/domain/d%d.hdse", dir, s + 1);
        f = fopen(path, "rb");
        if (f != NULL) {
            got = fread(raw, 1, sizeof raw, f);
            fclose(f);
        }
        if (roots[s] == NULL || got != sizeof raw || hds_domain_load(&doms[s], raw, got) != 0 ||
            hds_engine_init_explicit(&eng_a[s], roots[s], HDS_ROOT_BLOB_LEN, raw, got) != HDS_OK ||
            hds_engine_init_explicit(&eng_b[s], roots[s], HDS_ROOT_BLOB_LEN, raw, got) != HDS_OK) {
            return -1;
        }
    }
    return 0;
}

static void free_engines(void) {
    int s;
    for (s = 0; s < MAES_DOMAINS; s++) {
        HDS_Engine_Free(eng_a[s]);
        HDS_Engine_Free(eng_b[s]);
        free(roots[s]);
        eng_a[s] = eng_b[s] = NULL;
        roots[s] = NULL;
    }
}

/* Model A: KW_root(H ‖ k) by the reference KW, unwrapped by the engine. 0 on failure. */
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

/* Imports blob into e; returns 1 if it was rejected as INVALID_BLOB with no slot created. */
static int rejected(HDS_Engine *e, const uint8_t *blob, size_t len) {
    HDS_KeyRef ref = 0;
    unsigned before = hds_test_slots_in_use(e);
    HDS_Result r = HDS_Key_Import(e, blob, len, &ref);
    if (ref != 0) HDS_Key_Release(e, ref);
    return r == HDS_ERR_INVALID_BLOB && ref == 0 && hds_test_slots_in_use(e) == before;
}

/* A SESSION blob of a fresh Model A key on engine A of domain s. Returns its length, or 0. */
static size_t session_blob(int s, uint64_t *st, size_t key_len, uint8_t blob[64]) {
    uint8_t k[32];
    size_t len = 64;
    HDS_KeyRef ref;
    stream_bytes(st, k, key_len);
    ref = model_a(eng_a[s], k, key_len, HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT);
    memset(k, 0, sizeof k);
    if (ref == 0) return 0;
    if (HDS_Key_Export(eng_a[s], ref, HDS_SCOPE_SESSION, blob, &len) != HDS_OK) len = 0;
    HDS_Key_Release(eng_a[s], ref);
    return len;
}

/* ---- S1: round-trip ----------------------------------------------------------------------- */

static void test_round_trip(void) {
    uint64_t st = 0x73657373696f6e31ull;
    uint8_t tag[8], e_sess[16];
    int i, ok = 0, total = 0;
    for (i = 0; i < 2 * RT_KEYS; i++) {
        size_t key_len = i < RT_KEYS ? 16 : 32, blob_len = 64, b2_len = 64, pb_len = 64, ct_len = 80, pt_len = 64;
        int s = i % MAES_DOMAINS, good = 1;
        uint8_t k[32], blob[64], b2[64], pblob[64], pt[64], ct[80], back[64], t[16];
        uint8_t usage = (uint8_t)(HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT | (i & 1 ? HDS_USAGE_MAC : 0));
        HDS_KeyRef r1, r2 = 0;
        HDS_CipherParams p;
        hds_slot s1, s2;
        stream_bytes(&st, k, key_len);
        stream_bytes(&st, pt, sizeof pt);
        total++;
        r1 = model_a(eng_a[s], k, key_len, usage);
        memset(k, 0, sizeof k);
        if (r1 == 0 || HDS_Key_Export(eng_a[s], r1, HDS_SCOPE_SESSION, blob, &blob_len) != HDS_OK ||
            blob_len != 32 + key_len || HDS_Key_Import(eng_b[s], blob, blob_len, &r2) != HDS_OK ||
            hds_session_get(tag, e_sess) != 0) {
            good = 0;
        } else {
            if (memcmp(blob, "HDS1", 4) != 0 || memcmp(blob + 4, tag, 8) != 0 || blob[14] != 0x02 ||
                blob[15] != 0 || memcmp(blob + 4, doms[s].app_tag, 8) == 0) {
                good = 0;
            }
            ref_mac(s, e_sess, blob, blob_len - 16, t);
            if (memcmp(t, blob + blob_len - 16, 16) != 0) good = 0;
            if (hds_test_slot_peek(eng_a[s], r1, &s1) != HDS_OK || hds_test_slot_peek(eng_b[s], r2, &s2) != HDS_OK ||
                s1.key_len != s2.key_len || memcmp(s1.e, s2.e, key_len) != 0 || s1.usage != s2.usage ||
                s1.alg != s2.alg || memcmp(blob + 16, s1.e, key_len) != 0) {
                good = 0;
            }
            memset(&p, 0, sizeof p);
            p.mode = HDS_MODE_AES_GCM;
            if (HDS_Cipher_Encrypt(eng_a[s], r1, &p, pt, sizeof pt, ct, &ct_len) != HDS_OK ||
                HDS_Cipher_Decrypt(eng_b[s], r2, &p, ct, ct_len, back, &pt_len) != HDS_OK ||
                memcmp(back, pt, sizeof pt) != 0) {
                good = 0;
            }
            if (HDS_Key_Export(eng_b[s], r2, HDS_SCOPE_SESSION, b2, &b2_len) != HDS_OK || b2_len != blob_len ||
                memcmp(b2, blob, blob_len) != 0) {
                good = 0;
            }
            if (HDS_Key_Export(eng_a[s], r1, HDS_SCOPE_PERSISTENT, pblob, &pb_len) != HDS_OK ||
                pb_len != blob_len || memcmp(pblob, blob, blob_len) == 0) {
                good = 0;
            }
            memset(&s1, 0, sizeof s1);
            memset(&s2, 0, sizeof s2);
        }
        if (r1 != 0) HDS_Key_Release(eng_a[s], r1);
        if (r2 != 0) HDS_Key_Release(eng_b[s], r2);
        ok += good;
    }
    memset(e_sess, 0, sizeof e_sess);
    printf("  round-trip Model A -> Export SESSION (A) -> Import (B) -> GCM: %d/%d keys\n", ok, total);
    if (ok != total || in_use_total() != 0) fail("S1: round-trip");
}

/* ---- S2: cross-scope matrix --------------------------------------------------------------- */

static void test_cross_scope(void) {
    uint64_t st = 0x63726f7373736370ull;
    uint8_t tag[8], e_sess[16];
    int s, kl, combo, ok = 0, total = 0, accepted = 0;
    if (hds_session_get(tag, e_sess) != 0) {
        fail("S2: session secret");
        return;
    }
    for (s = 0; s < MAES_DOMAINS; s++) {
        for (kl = 16; kl <= 32; kl += 16) {
            uint8_t k[32], e[32];
            stream_bytes(&st, k, (size_t)kl);
            maes_test_encode(&doms[s], k, (size_t)kl, e);
            for (combo = 0; combo < 8; combo++) {
                int scope_sess = combo & 1, tag_sess = (combo >> 1) & 1, key_sess = (combo >> 2) & 1;
                int want = (scope_sess && tag_sess && key_sess) || (!scope_sess && !tag_sess && !key_sess);
                size_t body = 16u + (size_t)kl, len = body + 16u;
                uint8_t b[64];
                HDS_KeyRef ref = 0;
                HDS_Result r;
                hds_slot slot;
                memcpy(b, "HDS1", 4);
                memcpy(b + 4, tag_sess ? tag : doms[s].app_tag, 8);
                b[12] = kl == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
                b[13] = HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT;
                b[14] = scope_sess ? 0x02 : 0x01;
                b[15] = 0;
                memcpy(b + 16, e, (size_t)kl);
                ref_mac(s, key_sess ? e_sess : doms[s].e_mac, b, body, b + body);
                total++;
                if (want) {
                    r = HDS_Key_Import(eng_b[s], b, len, &ref);
                    if (r == HDS_OK && hds_test_slot_peek(eng_b[s], ref, &slot) == HDS_OK &&
                        memcmp(slot.e, e, (size_t)kl) == 0) {
                        ok++;
                        accepted++;
                    } else {
                        printf("S2: valid combo %d (domain %d, %d B) not imported\n", combo, s + 1, kl);
                    }
                    if (ref != 0) HDS_Key_Release(eng_b[s], ref);
                    memset(&slot, 0, sizeof slot);
                } else if (rejected(eng_b[s], b, len)) {
                    ok++;
                } else {
                    printf("S2: cross-scope combo %d (domain %d, %d B) accepted\n", combo, s + 1, kl);
                }
            }
            /* Unknown scope bytes with a fully VALID tag and MAC, under either pair: all rejected. */
            for (combo = 0; combo < 2 * 6; combo++) {
                static const uint8_t unknown[6] = {0x00, 0x05, 0x04, 0x42, 0x81, 0xFF}; /* 0x03 = DEVICE since 5.5 */
                int sess = combo & 1;
                size_t body = 16u + (size_t)kl, len = body + 16u;
                uint8_t b[64];
                memcpy(b, "HDS1", 4);
                memcpy(b + 4, sess ? tag : doms[s].app_tag, 8);
                b[12] = kl == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
                b[13] = HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT;
                b[14] = unknown[combo >> 1];
                b[15] = 0;
                memcpy(b + 16, e, (size_t)kl);
                ref_mac(s, sess ? e_sess : doms[s].e_mac, b, body, b + body);
                total++;
                if (rejected(eng_b[s], b, len)) ok++;
                else printf("S2: unknown scope byte %02x with a valid MAC accepted\n", b[14]);
            }
            memset(k, 0, sizeof k);
        }
    }
    memset(e_sess, 0, sizeof e_sess);
    printf("  cross-scope (scope byte x tag x MAC key, + unknown scope bytes): %d/%d as expected (%d valid imported, %d rejected)\n",
           ok, total, accepted, ok - accepted);
    if (ok != total || total != 120 || accepted != 12 || in_use_total() != 0) fail("S2: cross-scope");
}

/* ---- S3: single-bit flips ----------------------------------------------------------------- */

static int test_bit_flips(void) {
    uint64_t st = 0x666c697073657373ull;
    unsigned flips = 0, rej = 0, accepted = 0;
    int s, kl;
    for (s = 0; s < MAES_DOMAINS; s++) {
        for (kl = 16; kl <= 32; kl += 16) {
            uint8_t blob[64];
            size_t len = session_blob(s, &st, (size_t)kl, blob), bit;
            if (len == 0) {
                fail("S3: SESSION blob");
                continue;
            }
            for (bit = 0; bit < 8 * len; bit++) {
                uint8_t b[64];
                memcpy(b, blob, len);
                b[bit / 8] ^= (uint8_t)(1u << (bit % 8));
                flips++;
                if (rejected(eng_b[s], b, len)) rej++;
                else accepted++;
            }
        }
    }
    printf("  bit flips: %u of %u rejected with no slot, bit flips accepted: %u\n", rej, flips, accepted);
    return accepted == 0 && flips == 3u * 8u * (48u + 64u) ? 0 : 1;
}

/* ---- S4: another data seed ---------------------------------------------------------------- */

static void test_cross_domain(void) {
    uint64_t st = 0x646f6d61696e7373ull;
    int s, t, kl, rej = 0, total = 0;
    for (s = 0; s < MAES_DOMAINS; s++) {
        for (kl = 16; kl <= 32; kl += 16) {
            uint8_t blob[64];
            size_t len = session_blob(s, &st, (size_t)kl, blob);
            for (t = 0; t < MAES_DOMAINS; t++) {
                if (t == s) continue;
                total++;
                if (len != 0 && rejected(eng_a[t], blob, len) && rejected(eng_b[t], blob, len)) rej++;
            }
        }
    }
    printf("  another data seed: %d/%d SESSION blobs rejected by both engines of the other domains\n", rej, total);
    if (rej != total || total != 12 || in_use_total() != 0) fail("S4: another data seed");
}

/* ---- S5 / S6: other processes ------------------------------------------------------------- */

#ifndef _WIN32
static void to_hex(const uint8_t *b, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = '\0';
}

static int wait_child(pid_t pid) {
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

/* The exec'd child: rejects the parent's blob, and its own SESSION round-trip works. */
static int child_main(const char *dir, const char *hex) {
    uint8_t blob[64], own[64];
    uint64_t st = 0x6368696c64736573ull;
    size_t own_len;
    int len, rej, rt = 0;
    HDS_KeyRef ref = 0;
    if (load_engines(dir, 1) != 0 || (len = maes_hex(hex, blob, sizeof blob)) <= 0) {
        printf("  [child] FATAL: setup\n");
        free_engines();
        return 3;
    }
    rej = rejected(eng_b[0], blob, (size_t)len);
    own_len = session_blob(0, &st, 16, own);
    if (own_len != 0 && HDS_Key_Import(eng_b[0], own, own_len, &ref) == HDS_OK) rt = 1;
    if (ref != 0) HDS_Key_Release(eng_b[0], ref);
    printf("  [child pid %ld] parent's SESSION blob rejected: %s, own SESSION round-trip: %s\n", (long)getpid(),
           rej ? "yes" : "NO", rt ? "ok" : "FAILED");
    free_engines();
    return rej && rt ? 0 : 1;
}

static void test_exec_child(const char *self, const char *dir) {
    uint64_t st = 0x6578656373657373ull;
    uint8_t blob[64];
    char hex[129];
    size_t len = session_blob(0, &st, 32, blob);
    pid_t pid;
    int rc;
    if (len == 0) {
        fail("S5: SESSION blob");
        return;
    }
    to_hex(blob, len, hex);
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        execl(self, self, dir, "--child", hex, (char *)NULL);
        _exit(4);
    }
    rc = wait_child(pid);
    printf("  second process (fork + exec): child exit %d\n", rc);
    if (rc != 0 || rejected(eng_b[0], blob, len)) fail("S5: second process (or the parent lost its blob)");
}

/* Returns 1 if the forked (no exec) child accepted the parent's SESSION blob. */
static int test_fork_child(void) {
    uint64_t st = 0x666f726b73657373ull;
    uint8_t blob[64];
    size_t len = session_blob(0, &st, 16, blob);
    pid_t pid;
    int rc, parent_ok;
    HDS_KeyRef ref = 0;
    if (len == 0) {
        fail("S6: SESSION blob");
        return 0;
    }
    fflush(stdout);
    pid = fork();
    if (pid == 0) _exit(rejected(eng_b[0], blob, len) ? 0 : 1); /* inherited engines; no atexit */
    rc = wait_child(pid);
    parent_ok = HDS_Key_Import(eng_b[0], blob, len, &ref) == HDS_OK;
    if (ref != 0) HDS_Key_Release(eng_b[0], ref);
    printf("  fork (no exec): fork child accepted parent blob: %d (exit %d), parent still accepts: %s\n",
           rc == 1, rc, parent_ok ? "yes" : "NO");
    if (rc != 0 || !parent_ok) fail("S6: fork child");
    return rc == 1;
}
#endif

/* ---- S7: session reset and RNG failure ---------------------------------------------------- */

static int failing_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    (void)buf;
    (void)n;
    return -1;
}

static void test_reset(void) {
    uint64_t st = 0x7265736574736573ull;
    uint8_t old[64], fresh[64], k[16], out[64];
    size_t len = session_blob(0, &st, 16, old), out_len, flen;
    HDS_KeyRef ref, got = 0;
    int ok = len != 0;
    hds_test_session_reset();
    if (ok && !rejected(eng_b[0], old, len)) {
        printf("S7: blob from before the reset accepted\n");
        ok = 0;
    }
    st = 0x7265736574736573ull; /* the same key again: only the session secret differs */
    flen = session_blob(0, &st, 16, fresh);
    if (flen != len || memcmp(fresh, old, len) == 0) {
        printf("S7: export after reset unchanged\n");
        ok = 0;
    }

    stream_bytes(&st, k, sizeof k);
    ref = model_a(eng_a[0], k, sizeof k, HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT);
    memset(k, 0, sizeof k);
    hds_test_session_reset();
    hds_test_set_rng(failing_rng, NULL);
    out_len = sizeof out;
    memset(out, 0xa5, sizeof out);
    if (ref == 0 || HDS_Key_Export(eng_a[0], ref, HDS_SCOPE_SESSION, out, &out_len) != HDS_ERR_INTERNAL ||
        out_len != sizeof out || out[0] != 0xa5) {
        printf("S7: SESSION export under a failing RNG\n");
        ok = 0;
    }
    if (HDS_Key_Import(eng_b[0], fresh, flen, &got) != HDS_ERR_INTERNAL || got != 0) {
        printf("S7: SESSION import under a failing RNG\n");
        ok = 0;
    }
    hds_test_set_rng(NULL, NULL);
    out_len = sizeof out;
    if (HDS_Key_Export(eng_a[0], ref, HDS_SCOPE_SESSION, out, &out_len) != HDS_OK ||
        HDS_Key_Import(eng_b[0], out, out_len, &got) != HDS_OK) {
        printf("S7: no retry after the RNG recovered\n");
        ok = 0;
    }
    if (got != 0) HDS_Key_Release(eng_b[0], got);
    if (ref != 0) HDS_Key_Release(eng_a[0], ref);
    printf("  session reset + RNG failure / retry: %s\n", ok ? "ok" : "FAILED");
    if (!ok || in_use_total() != 0) fail("S7: reset");
}

/* ---- S8: gates ---------------------------------------------------------------------------- */

static void test_gates(void) {
    static const uint32_t bad_scope[] = {0u, 1u, 2u, HDS_SCOPE_SESSION ^ 1u, HDS_SCOPE_SESSION ^ 0x80000000u,
                                         HDS_MODE_AES_GCM, 0xFFFFFFFFu};
    uint64_t st = 0x6761746573657373ull;
    HDS_KeyRef refs[HDS_MAX_KEYS], ref, noexp, got = 0;
    uint8_t k[16], blob[64], out[64];
    size_t len = session_blob(0, &st, 16, blob), out_len;
    int i, ok = len != 0;
    HDS_Engine *e = eng_a[0];

    stream_bytes(&st, k, sizeof k);
    ref = model_a(e, k, sizeof k, HDS_USAGE_DECRYPT | HDS_USAGE_EXPORT);
    noexp = model_a(e, k, sizeof k, HDS_USAGE_DECRYPT);
    memset(k, 0, sizeof k);
    if (ref == 0 || noexp == 0) ok = 0;
    out_len = sizeof out;
    if (HDS_Key_Export(e, noexp, HDS_SCOPE_SESSION, out, &out_len) != HDS_ERR_USAGE || out_len != sizeof out) {
        printf("S8: SESSION export of a key without EXPORT\n");
        ok = 0;
    }
    for (i = 0; i < (int)(sizeof bad_scope / sizeof bad_scope[0]); i++) {
        if (bad_scope[i] == HDS_SCOPE_PERSISTENT) continue;
        out_len = sizeof out;
        if (HDS_Key_Export(e, ref, bad_scope[i], out, &out_len) != HDS_ERR_ARG || out_len != sizeof out) {
            printf("S8: scope %08x accepted\n", (unsigned)bad_scope[i]);
            ok = 0;
        }
    }
    memset(out, 0xa5, sizeof out);
    out_len = 47;
    if (HDS_Key_Export(e, ref, HDS_SCOPE_SESSION, out, &out_len) != HDS_ERR_ARG || out_len != 47 || out[0] != 0xa5) {
        printf("S8: short capacity\n");
        ok = 0;
    }
    HDS_Key_Release(e, ref);
    HDS_Key_Release(e, noexp);
    out_len = sizeof out;
    if (HDS_Key_Export(e, ref, HDS_SCOPE_SESSION, out, &out_len) != HDS_ERR_BAD_HANDLE) {
        printf("S8: stale ref\n");
        ok = 0;
    }
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        refs[i] = 0;
        if (HDS_Key_Import(eng_b[0], blob, len, &refs[i]) != HDS_OK) ok = 0;
    }
    if (HDS_Key_Import(eng_b[0], blob, len, &got) != HDS_ERR_TABLE_FULL || got != 0) {
        printf("S8: table full not reported\n");
        ok = 0;
    }
    for (i = 0; i < HDS_MAX_KEYS; i++) {
        if (refs[i] != 0) HDS_Key_Release(eng_b[0], refs[i]);
    }
    printf("  gates (EXPORT bit, scope constants, capacity, stale ref, table full): %s\n", ok ? "ok" : "FAILED");
    if (!ok || in_use_total() != 0) fail("S8: gates");
}

int main(int argc, char **argv) {
    int skip_mac = 0, no_fork_reset = 0, rc = 0;
    if (argc == 4 && strcmp(argv[2], "--child") == 0) {
#ifndef _WIN32
        return child_main(argv[1], argv[3]);
#else
        return 2;
#endif
    }
    if (argc == 3 && strcmp(argv[2], "--skip-mac-check") == 0) skip_mac = 1;
    else if (argc == 3 && strcmp(argv[2], "--no-fork-reset") == 0) no_fork_reset = 1;
    else if (argc != 2) {
        fprintf(stderr, "usage: %s <blob-dir> [--skip-mac-check | --no-fork-reset]\n", argv[0]);
        return 2;
    }
    if (load_engines(argv[1], MAES_DOMAINS) != 0) {
        printf("FATAL: cannot load the roots or HDSE v2 domains\n");
        free_engines();
        return 1;
    }
    if (skip_mac) {
        printf("NEGATIVE CONTROL: MAC compare disabled\n");
        hds_test_cmacm_skip_compare(1);
        if (test_bit_flips() != 0) fail("S3: bit flips");
        hds_test_cmacm_skip_compare(0);
    } else if (no_fork_reset) {
#ifndef _WIN32
        printf("NEGATIVE CONTROL: fork child keeps the parent's session secret\n");
        hds_test_session_disable_fork_reset(1);
        (void)test_fork_child();
        hds_test_session_disable_fork_reset(0);
#else
        printf("fork is not available on this platform\n");
        failures++;
#endif
    } else {
        printf("Hades HDS1 SESSION scope\n");
        test_round_trip();
        test_cross_scope();
        if (test_bit_flips() != 0) fail("S3: bit flips");
        test_cross_domain();
#ifndef _WIN32
        test_exec_child("/proc/self/exe", argv[1]);
        (void)test_fork_child();
#else
        printf("  S5/S6 (fork/exec) not built on Windows\n");
#endif
        test_reset();
        test_gates();
    }
    if (failures != 0) printf("FAILED: %d check(s)\n", failures);
    else printf("PASSED\n");
    rc = failures != 0;
    free_engines();
    return rc;
}
