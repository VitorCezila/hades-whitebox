/*
 * root_fault_test.c — the anti-DFA redundancy of the white-box root (docs/harden.md §7, §11 row 5.7),
 * exercised by transient state faults (the test hook hds_test_root_fault) and by a patched table byte.
 *
 * Built twice from this file:
 *   - root_fault_test        against hades_runtime_testhooks (contamination on, as shipped);
 *   - root_fault_test_nodfa  against hades_runtime_testhooks_nodfa (HADES_ROOT_CTL_NO_ANTIDFA, the
 *                            test-only control) with ROOT_FAULT_EXPECT_NODFA: the NEGATIVE CONTROL.
 *                            The same fault gives a deterministic faulty output with the 4-byte
 *                            last-round DFA pattern, which proves the checks below can fail.
 *
 * Oracle: FIPS-197 (2001) Appendix C.1 through the Ĝ harness (root_v3_decrypt), and RFC 3394 §4.1
 * through hds_kw_unwrap. argv[1] is the exportTestBlobs directory (C.1 PUBLISHED EXAMPLE KEY,
 * example seeds only, CLAUDE.md §2).
 *
 * With contamination on:
 *   F1 a fault at the input of round 9 of P gives an output != C.1 that differs between two calls;
 *   F2 the same fault in P' gives the same;
 *   F3 a fault at the input of round 7, 8 or T10 of either path (every byte, sampled) is never
 *      returned as a deterministic faulty output;
 *   F4 RFC 3394 §4.1 unwrap under a P fault fails its integrity check (-1, out zeroized), and
 *      succeeds again once the fault is cleared;
 *   F5 a patched byte in a round-8 TyiTable entry of P that C.1 reads gives a non-deterministic
 *      wrong output (the static-patch model);
 *   L1 STATED LIMIT, asserted: a fault at the shared input of round 7 (both paths alike) is not
 *      detected: deterministic, wrong output.
 * Unfaulted, C.1 decrypts and stays deterministic.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hds_kw.h"
#include "hds_root.h"
#include "maes_support.h"
#include "test_support.h"

/* FIPS-197 (2001) Appendix C.1 and RFC 3394 §4.1: published example values, not secrets. */
static const uint8_t C1_CT[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                  0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
static const uint8_t C1_PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
#define PATH_P 0u
#define PATH_DUP 1u
#define PATH_BOTH 2u /* the shared round-7 input: the same encoded fault reaches both paths */

static int failures = 0;
static hds_domain dom;

static void fail(const char *what) {
    printf("FAIL: %s\n", what);
    failures++;
}

static int ndiff(const uint8_t *a, const uint8_t *b) {
    int n = 0, i;
    for (i = 0; i < 16; i++) n += a[i] != b[i];
    return n;
}

/* Two faulted calls on C.1. Returns 0 = output correct, 1 = deterministic wrong output,
 * 2 = non-deterministic (contaminated). `first` receives the first output. */
static int faulted(const hds_root *root, unsigned path, unsigned round, unsigned byte, uint8_t v,
                   uint8_t first[16]) {
    uint8_t a[16], b[16];
    hds_test_root_fault(path, round, byte, v);
    root_v3_decrypt(root, &dom, C1_CT, a);
    root_v3_decrypt(root, &dom, C1_CT, b);
    hds_test_root_fault(0, 0, 0, 0);
    if (first != NULL) memcpy(first, a, 16);
    if (memcmp(a, b, 16) != 0) return 2;
    return memcmp(a, C1_PT, 16) != 0 ? 1 : 0;
}

static int c1_ok(const hds_root *root) {
    uint8_t a[16], b[16];
    root_v3_decrypt(root, &dom, C1_CT, a);
    root_v3_decrypt(root, &dom, C1_CT, b);
    return memcmp(a, C1_PT, 16) == 0 && memcmp(b, C1_PT, 16) == 0;
}

#ifndef ROOT_FAULT_EXPECT_NODFA

static const uint8_t RFC_KEYDATA[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t RFC_CT[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                                   0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                                   0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};

static void test_contamination(const hds_root *root) {
    static const unsigned rounds[] = {7u, 8u, 9u, 10u};
    uint8_t o[16];
    unsigned path, ri, byte;
    int r, bad = 0, n = 0;

    r = faulted(root, PATH_P, 9u, 5u, 0x5a, o);
    if (r != 2) fail("F1: round-9 fault in P was not contaminated");
    else printf("ok: F1 round-9 fault in P -> non-deterministic output (%d bytes off C.1)\n", ndiff(o, C1_PT));

    r = faulted(root, PATH_DUP, 9u, 5u, 0x5a, o);
    if (r != 2) fail("F2: round-9 fault in P' was not contaminated");
    else printf("ok: F2 round-9 fault in P' -> non-deterministic output\n");

    for (path = PATH_P; path <= PATH_DUP; path++) {
        for (ri = 0; ri < 4u; ri++) {
            for (byte = 0; byte < 16u; byte++) {
                r = faulted(root, path, rounds[ri], byte, (uint8_t)(0x01u + 0x1Du * byte), NULL);
                n++;
                if (r != 2) {
                    printf("F3: path %u round %u byte %u -> %s\n", path, rounds[ri], byte,
                           r == 1 ? "deterministic faulty output" : "correct output");
                    bad++;
                }
            }
        }
    }
    if (bad) fail("F3: a fault inside the duplicated rounds escaped contamination");
    else printf("ok: F3 %d faults (rounds 7..10, both paths, every byte) all contaminated\n", n);
}

static void test_kw(const hds_root *root) {
    uint8_t out[16], k[16];
    int rc;
    hds_test_root_fault(PATH_P, 9u, 3u, 0x77);
    rc = hds_kw_unwrap(root, &dom, RFC_CT, sizeof RFC_CT, out);
    hds_test_root_fault(0, 0, 0, 0);
    if (rc != -1) {
        fail("F4: RFC 3394 unwrap under a P fault passed its integrity check");
        return;
    }
    rc = hds_kw_unwrap(root, &dom, RFC_CT, sizeof RFC_CT, out);
    maes_test_decode(&dom, out, 16, k);
    if (rc != 0 || memcmp(k, RFC_KEYDATA, 16) != 0) fail("F4: RFC 3394 unwrap fails after the fault is cleared");
    else printf("ok: F4 RFC 3394 unwrap under a fault -> -1 (ordinary integrity failure), clean after\n");
    memset(k, 0, sizeof k);
}

/* F5: the static-patch model. Find a P round-8 TyiTable entry that C.1 reads: flip each entry's
 * low bit in turn over the first table until C.1 changes, then require non-determinism. */
static void test_patch(const char *dir) {
    hds_root root;
    uint8_t *blob = read_blob(dir, "c1_stageC_seed1.hdsr");
    size_t base = HDS_ROOT_HEADER_LEN + 7u * HDS_ROOT_ROUND_LEN; /* round 8 = index 7, Tyi first */
    unsigned x;
    int done = 0;
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0) {
        fail("F5: cannot load blob");
        free(blob);
        return;
    }
    for (x = 0; x < 16u * 256u && !done; x++) {
        size_t off = base + 4u * x;
        uint8_t o[16];
        int r;
        blob[off] ^= 0x01;
        r = faulted(&root, 0, 0, 0, 0, o); /* no transient fault: the patch is the fault */
        blob[off] ^= 0x01;
        if (r == 0) continue; /* entry not read by C.1 */
        done = 1;
        if (r != 2) fail("F5: a patched round-8 P table entry gave a deterministic faulty output");
        else printf("ok: F5 patched round-8 P TyiTable entry %u -> non-deterministic output\n", x);
    }
    if (!done) fail("F5: no round-8 table entry read by C.1 was found");
    free(blob);
}

#else /* ROOT_FAULT_EXPECT_NODFA: the negative control */

static void test_control(const hds_root *root) {
    uint8_t o[16];
    int r = faulted(root, PATH_P, 9u, 5u, 0x5a, o);
    int n = ndiff(o, C1_PT);
    if (r == 1 && n == 4) {
        printf("ok: NEGATIVE CONTROL round-9 fault in P passes through: deterministic, %d bytes off C.1 "
               "(the last-round DFA pattern)\n", n);
    } else {
        printf("FAIL: control fault gave class %d with %d bytes off C.1\n", r, n);
        fail("NEGATIVE CONTROL: with contamination off, the fault must give a usable differential");
    }
    r = faulted(root, PATH_DUP, 9u, 5u, 0x5a, o);
    if (r != 0) fail("NEGATIVE CONTROL: a P' fault must leave the control's output (from P) correct");
    else printf("ok: NEGATIVE CONTROL P' fault ignored (the control returns P)\n");
}

#endif

int main(int argc, char **argv) {
    char domain_dir[4096];
    hds_root root;
    uint8_t *blob;
    uint8_t o[16];
    int r;
    if (argc != 2) {
        printf("usage: %s <test-blob-dir>\n", argv[0]);
        return 2;
    }
    snprintf(domain_dir, sizeof domain_dir, "%s/domain", argv[1]);
    blob = read_blob(argv[1], "c1_stageC_seed1.hdsr");
    if (maes_load_domain(domain_dir, 0, &dom) != 0 || blob == NULL ||
        hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0) {
        printf("FATAL: cannot load the C.1 blob or its domain\n");
        free(blob);
        return 1;
    }
    if (!c1_ok(&root)) fail("unfaulted C.1");
    else printf("ok: unfaulted C.1 decrypts, deterministic\n");

#ifndef ROOT_FAULT_EXPECT_NODFA
    test_contamination(&root);
    test_kw(&root);
    test_patch(argv[1]);
#else
    test_control(&root);
#endif

    /* L1 (stated limit, docs/harden.md §7): the shared round-7 input is not covered. */
    r = faulted(&root, PATH_BOTH, 7u, 5u, 0x5a, o);
    if (r != 1) fail("L1: a fault at the shared round-7 input was expected to pass undetected");
    else printf("ok: L1 (stated limit) shared round-7 input fault passes: deterministic, %d bytes off C.1\n",
                ndiff(o, C1_PT));

    if (!c1_ok(&root)) fail("C.1 after the faults were cleared");
    free(blob);
    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all root fault checks passed\n");
    return 0;
}
