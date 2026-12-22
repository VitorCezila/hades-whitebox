/*
 * maes_shuffle_test.c — harden.md §6 items 3 and 4, step 5.6. Links hades_runtime_testhooks.
 *
 * Over N blocks of the shipped core (AES-128 and AES-256, encrypt and decrypt, a fixed test RNG
 * stream):
 *   - byte order: at every "slot" probe the slot's permutation π is read from the context; the
 *     16 x 16 table count[position][value] must be uniform (Pearson χ², 225 degrees of freedom);
 *   - column order: the same for the 4 x 4 column permutation (9 degrees of freedom);
 *   - dummy slots: at "block-out" the selectors σ are read; the count of dummies per slot position
 *     must be uniform over the T = Nr + D positions (T − 1 degrees of freedom), every block must have
 *     exactly D dummies, and the real slots must be in the right number.
 * Thresholds are the χ² critical values at p = 1e-6 (computed offline, below), so a correct
 * implementation fails about once in a million runs per statistic; the RNG stream is fixed, so the
 * result is reproducible.
 *
 * --bias (negative control): HDS_TEST_MAES_BIAS_PERM makes every Fisher–Yates draw 0, so the
 * permutations and the dummy positions are fixed; every χ² must exceed its threshold. ctest checks
 * "bias detected: 3/3".
 *
 * Usage: maes_shuffle_test <domain-dir> [--bias]
 */
#include <stdio.h>
#include <string.h>

#include "hds_maes.h"
#include "hds_rng.h"
#include "maes_support.h"

#define BLOCKS_PER_CASE 2500 /* x 4 cases (128/256 x enc/dec); ~10^5 permutations of 0..15 */

/* χ² critical values, upper tail p = 1e-6 (regularized incomplete gamma, bisection). */
#define CRIT_DF225 340.6
#define CRIT_DF9 44.8
#define CRIT_DF17_128 60.1 /* AES-128: T = 18 (D = 8) */
#define CRIT_DF21 67.1 /* AES-256: T = 22 (D = 8) */

static unsigned long perm_cnt[16][16], col_cnt[4][4], dummy_cnt[2][HDS_MAES_MAX_SLOTS];
static unsigned long blocks[2], slot_probes, bad_dummy_count;
static int cur; /* 0 = AES-128, 1 = AES-256 */

static uint64_t sm(uint64_t *x) {
    uint64_t z = (*x += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) buf[i] = (uint8_t)sm((uint64_t *)user);
    return 0;
}

static void probe(void *user, const hds_maes_ctx *ctx, const char *where) {
    int i, t, d = 0;
    (void)user;
    if (strcmp(where, "slot") == 0) {
        slot_probes++;
        for (i = 0; i < 16; i++) perm_cnt[i][ctx->perm[i] & 15]++;
        for (i = 0; i < 4; i++) col_cnt[i][ctx->cperm[i] & 3]++;
    } else if (strcmp(where, "block-out") == 0) {
        t = ctx->nr + hds_test_maes_dummies();
        blocks[cur]++;
        for (i = 0; i < t; i++) {
            if (ctx->sigma[i] == 0x00) {
                dummy_cnt[cur][i]++;
                d++;
            } else if (ctx->sigma[i] != 0xFF) {
                bad_dummy_count++;
            }
        }
        if (d != hds_test_maes_dummies()) bad_dummy_count++;
    }
}

static double chi2(const unsigned long *cnt, int n, double expect) {
    double x = 0;
    int i;
    for (i = 0; i < n; i++) {
        double e = (double)cnt[i] - expect;
        x += e * e / expect;
    }
    return x;
}

int main(int argc, char **argv) {
    hds_domain dom;
    uint64_t st = 0x5a5f1e5ull;
    uint8_t key[32], e[32], in[16], zero[16] = {0}, o0[16], o1[16];
    int bias, s, dir, b, i, d, over = 0, fail = 0;
    unsigned long total_slots = 0;
    double x_perm = 0, x_col = 0, x_dum[2];
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--bias") != 0)) {
        printf("usage: %s <domain-dir> [--bias]\n", argv[0]);
        return 2;
    }
    bias = argc == 3;
    if (maes_load_domain(argv[1], 0, &dom) != 0) return 1;
    hds_test_maes_default();
    d = hds_test_maes_dummies();
    if (bias && hds_test_maes_config(0, d, 1, HDS_TEST_MAES_BIAS_PERM) != 0) return 1;
    hds_test_set_rng(stream_rng, &st);
    hds_test_set_probe(probe, NULL);
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        hds_maes_ctx ctx;
        cur = s;
        stream_rng(&st, key, key_len);
        maes_test_encode(&dom, key, key_len, e);
        if (hds_maes_init(&ctx, &dom, e, key_len) != 0) return 1;
        for (dir = 0; dir < 2; dir++) {
            for (b = 0; b < BLOCKS_PER_CASE; b++) {
                stream_rng(&st, in, 16);
                if ((dir ? hds_maes_decrypt(&ctx, in, zero, o0, o1) : hds_maes_encrypt(&ctx, in, zero, o0, o1)) != 0) {
                    printf("FAIL: core refused\n");
                    return 1;
                }
            }
        }
        total_slots += 2ul * BLOCKS_PER_CASE * (unsigned long)(ctx.nr + d);
        hds_maes_wipe(&ctx);
    }
    hds_test_set_probe(NULL, NULL);
    hds_test_set_rng(NULL, NULL);
    hds_test_maes_default();

    for (i = 0; i < 16; i++) x_perm += chi2(perm_cnt[i], 16, (double)slot_probes / 16.0);
    for (i = 0; i < 4; i++) x_col += chi2(col_cnt[i], 4, (double)slot_probes / 4.0);
    for (s = 0; s < 2; s++) {
        int t = (s ? 14 : 10) + d;
        x_dum[s] = d > 0 ? chi2(dummy_cnt[s], t, (double)blocks[s] * d / t) : 0.0;
    }
    printf("dummy rounds %d; slots %lu (expected %lu), blocks %lu + %lu\n", d, slot_probes, total_slots,
           blocks[0], blocks[1]);
    printf("byte order chi2 = %.1f (df 225, crit %.1f)\n", x_perm, CRIT_DF225);
    printf("column order chi2 = %.1f (df 9, crit %.1f)\n", x_col, CRIT_DF9);
    printf("dummy position chi2 = %.1f (AES-128, df %d, crit %.1f), %.1f (AES-256, df %d, crit %.1f)\n",
           x_dum[0], 9 + d, CRIT_DF17_128, x_dum[1], 13 + d, CRIT_DF21);
    printf("blocks with a wrong dummy count or selector: %lu\n", bad_dummy_count);
    if (slot_probes != total_slots || bad_dummy_count != 0) fail = 1;
    over = (x_perm > CRIT_DF225) + (x_col > CRIT_DF9) + (d > 0 && x_dum[0] > CRIT_DF17_128 && x_dum[1] > CRIT_DF21);
    if (bias) {
        printf("bias detected: %d/3\n", over);
        return fail || over != 3;
    }
    if (d != 8) {
        printf("FAIL: the dummy-position critical values are for D = 8; recompute them for D = %d\n", d);
        return 1;
    }
    if (over != 0 || x_dum[0] > CRIT_DF17_128 || x_dum[1] > CRIT_DF21) fail = 1;
    printf("%s\n", fail ? "FAIL" : "uniform: 3/3");
    return fail;
}
