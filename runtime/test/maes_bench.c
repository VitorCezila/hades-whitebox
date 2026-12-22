/*
 * maes_bench.c — per-block latency of the masked core (harden.md §6 "Fixing D", step 5.6).
 * Links hades_runtime_testhooks; meaningful only in a Release (no sanitizer) build.
 *
 * Times hds_maes_encrypt / hds_maes_decrypt (AES-128 and AES-256, OS RNG) for the 5.2 core (the
 * attack "before") and for the shipped core with D = 0..HDS_MAES_MAX_DUMMY dummy rounds, median of
 * REPS runs of BLOCKS blocks each, and prints ns/block and the ratio to the 5.2 core. D is pinned
 * (HDS_MAES_DUMMY) as the largest value whose AES-128 encrypt ratio stays <= BUDGET, the budget the
 * user set on 2026-12-21. Exit status: 1 if the compiled-in configuration exceeds BUDGET.
 *
 * Usage: maes_bench <domain-dir>
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 199309L /* clock_gettime under -std=c99 */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hds_maes.h"
#include "maes_support.h"

#define BLOCKS 4000
#define REPS 7
#define BUDGET 5.0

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

/* Median ns/block over REPS runs. */
static double time_core(hds_maes_ctx *ctx, int dec) {
    double r[REPS];
    uint8_t a[16] = {0x32, 0x43, 0xf6, 0xa8}, z[16] = {0}, o0[16], o1[16];
    int k, i;
    for (k = 0; k < REPS; k++) {
        double t = now_s();
        for (i = 0; i < BLOCKS; i++) {
            if ((dec ? hds_maes_decrypt(ctx, a, z, o0, o1) : hds_maes_encrypt(ctx, a, z, o0, o1)) != 0) {
                printf("FAIL: core refused\n");
                exit(1);
            }
            a[i & 15] ^= o0[0];
        }
        r[k] = (now_s() - t) / BLOCKS * 1e9;
    }
    qsort(r, REPS, sizeof r[0], cmp_d);
    return r[REPS / 2];
}

int main(int argc, char **argv) {
    hds_domain dom;
    uint8_t key[32] = {0}, e[32];
    int s, dir, d, fail = 0;
    if (argc != 2) {
        printf("usage: %s <domain-dir>\n", argv[0]);
        return 2;
    }
    if (maes_load_domain(argv[1], 0, &dom) != 0) return 1;
    hds_test_maes_default();
    printf("compiled-in dummy rounds: %d, budget %.1fx the 5.2 core\n", hds_test_maes_dummies(), BUDGET);
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        hds_maes_ctx ctx;
        maes_test_encode(&dom, key, key_len, e);
        if (hds_maes_init(&ctx, &dom, e, key_len) != 0) return 1;
        for (dir = 0; dir < 2; dir++) {
            double base, shipped;
            hds_test_maes_config(1, 0, 1, 0);
            base = time_core(&ctx, dir);
            hds_test_maes_default();
            shipped = time_core(&ctx, dir);
            printf("AES-%d %s: 5.2 core %.0f ns/block; shipped %.0f ns/block, ratio %.2f\n",
                   s ? 256 : 128, dir ? "dec" : "enc", base, shipped, shipped / base);
            if (s == 0 && dir == 0) {
                for (d = 0; d <= HDS_MAES_MAX_DUMMY; d++) {
                    double t;
                    hds_test_maes_config(0, d, 1, 0);
                    t = time_core(&ctx, dir);
                    printf("  sweep D=%d: %.0f ns/block, ratio %.2f%s\n", d, t, t / base,
                           t / base <= BUDGET ? "" : " (over budget)");
                }
                hds_test_maes_default();
                if (shipped / base > BUDGET) fail = 1;
            }
        }
        hds_maes_wipe(&ctx);
    }
    printf("%s\n", fail ? "FAIL: the compiled-in configuration exceeds the budget" : "within budget");
    return fail;
}
