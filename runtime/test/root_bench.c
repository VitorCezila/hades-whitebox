/*
 * root_bench.c — per-block latency of the white-box root, format v4 (docs/harden.md §7, step 5.7).
 * Informative only: it never fails on a number. Meaningful only in a Release (no sanitizer) build.
 *
 * Times hds_root_decrypt_block on the C.1 example-key blob (both anti-DFA paths, the fold, one RNG
 * draw and the G layers per block), median of REPS runs of BLOCKS blocks, and prints ns/block.
 * The v3 single-path root cannot be timed here (the v4 loader rejects it). The duplicate's share is
 * derived from the lookup count instead (chow-math §9: 2,720 vs 2,032 lookups per block).
 *
 * Usage: root_bench <test-blob-dir>
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 199309L /* clock_gettime under -std=c99 */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hds_root.h"
#include "test_support.h"

#define BLOCKS 4000
#define REPS 7

static double now_s(void) {
    struct timespec t;
#if defined(_WIN32)
    timespec_get(&t, TIME_UTC);
#else
    clock_gettime(CLOCK_MONOTONIC, &t);
#endif
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
    hds_root root;
    uint8_t *blob;
    uint8_t s[16] = {0x69, 0xc4, 0xe0, 0xd8}; /* any input; chained so the loop is not elided */
    double r[REPS];
    int k, i;
    if (argc != 2) {
        printf("usage: %s <test-blob-dir>\n", argv[0]);
        return 2;
    }
    blob = read_blob(argv[1], "c1_stageC_seed1.hdsr");
    if (blob == NULL || hds_root_init(&root, blob, HDS_ROOT_BLOB_LEN) != 0) {
        printf("FATAL: cannot load the C.1 blob\n");
        free(blob);
        return 1;
    }
    for (k = 0; k < REPS; k++) {
        double t = now_s();
        for (i = 0; i < BLOCKS; i++) hds_root_decrypt_block(&root, s, s);
        r[k] = (now_s() - t) / BLOCKS * 1e9;
    }
    qsort(r, REPS, sizeof r[0], cmp_d);
    printf("root v4 (anti-DFA, rounds 7-10 twice): %.0f ns/block (median of %d x %d; last byte %02x)\n",
           r[REPS / 2], REPS, BLOCKS, s[0]);
    free(blob);
    return 0;
}
