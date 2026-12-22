/*
 * maes_leak_scan.c — key-domain §10 row 2.3 leak scan. Links hades_runtime_testhooks.
 *
 * At every probe point of the masked core (after init, after every round, at block output) the
 * whole hds_maes_ctx and the resting ê buffer are scanned for any 4-byte window of the clear key k
 * and for every clear round-key word (expanded by the reference AES on the test side). With real
 * masks there must be zero hits.
 *
 * --zero-mask (negative control): an RNG hook that returns only zeros. Every share 1 is then zero,
 * so share 0 holds the clear round keys; the scan must report hits. ctest checks the line
 * "leak scan: <n> hits" with n >= 1.
 *
 * Pairwise check (harden.md §6 item 2, step 5.6): at every "sub" probe (right after SubBytes) the
 * working state W must not hold two bytes under the same output mask, i.e. s0_i ⊕ s0_j must not be
 * the unmasked S(v_i) ⊕ S(v_j). Since s0_i ⊕ s0_j ⊕ S(v_i) ⊕ S(v_j) = s1_i ⊕ s1_j, a pair is
 * unmasked exactly when s1_i = s1_j. Under independent masks ~120/256 pairs collide per probe by
 * chance; a probe with >= PAIR_TRIP equal pairs is a shared mask. --v52 (negative control) runs the
 * 5.2 core, whose SubBytes leaves all 16 bytes under m_out: every probe must trip.
 *
 * Scope, stated honestly: only runtime-owned buffers. Registers, the stack and compiler temporaries
 * are not scanned, and the absence of a byte pattern says nothing about power/EM/DCA leakage.
 * Phase 4 DCA is the real oracle.
 *
 * Usage: maes_leak_scan <domain-dir> [--zero-mask | --v52]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "maes_support.h"

#define KEYS_PER_SIZE 100 /* ~1 KB x ~75 targets x ~5,400 probes: ~0.1 expected chance 4-byte coincidences, fixed stream */

static uint32_t targets[64 + 32];
static int n_targets;
static const uint8_t *scan_e;
static size_t scan_e_len;
static long hits, probes, sub_probes, pair_trips;

#define PAIR_TRIP 16 /* P(Binomial(120, 1/256) >= 16) < 1e-12 */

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

static int zero_rng(void *user, uint8_t *buf, size_t n) {
    (void)user;
    memset(buf, 0, n);
    return 0;
}

static uint32_t win(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

/* Prefilter on the top 16 bits of a window (the 5.6 core's context is ~3x larger and probed ~3x
 * more often); only a prefilter hit goes to the exact search. */
static uint8_t hi_seen[65536 / 8];

static int is_target(uint32_t w) {
    if (!(hi_seen[w >> 19] & (1u << ((w >> 16) & 7u)))) return 0;
    return bsearch(&w, targets, (size_t)n_targets, sizeof targets[0], cmp_u32) != NULL;
}

static void scan(const uint8_t *buf, size_t len, const char *what, const char *where) {
    size_t i;
    for (i = 0; i + 4 <= len; i++) {
        if (is_target(win(buf + i))) {
            if (hits < 3) printf("hit: %s offset %zu at probe '%s'\n", what, i, where);
            hits++;
        }
    }
}

static void probe(void *user, const hds_maes_ctx *ctx, const char *where) {
    (void)user;
    probes++;
    if (strcmp(where, "sub") == 0) {
        int i, j, eq = 0;
        sub_probes++;
        for (i = 0; i < 16; i++)
            for (j = i + 1; j < 16; j++) eq += ctx->s1[i] == ctx->s1[j];
        if (eq >= PAIR_TRIP) {
            if (pair_trips < 3) printf("pair: %d of 120 pairs share a mask at a sub probe\n", eq);
            pair_trips++;
        }
    }
    scan((const uint8_t *)ctx, sizeof *ctx, "ctx", where);
    scan(scan_e, scan_e_len, "e^", where);
}

/* Targets: every 4-byte window of k, and every round-key word w[i] (FIPS-197 byte order). */
static void set_targets(const uint8_t *key, size_t key_len) {
    aes_ref_ctx ref;
    size_t i;
    int nw;
    n_targets = 0;
    for (i = 0; i + 4 <= key_len; i++) targets[n_targets++] = win(key + i);
    aes_ref_init(&ref, key, key_len);
    nw = 4 * (ref.nr + 1);
    for (i = 0; i < (size_t)nw; i++) targets[n_targets++] = ref.w[i];
    memset(&ref, 0, sizeof ref);
    qsort(targets, (size_t)n_targets, sizeof targets[0], cmp_u32);
    memset(hi_seen, 0, sizeof hi_seen);
    for (i = 0; i < (size_t)n_targets; i++) hi_seen[targets[i] >> 19] |= (uint8_t)(1u << ((targets[i] >> 16) & 7u));
}

int main(int argc, char **argv) {
    hds_domain dom[MAES_DOMAINS];
    uint64_t inputs = 0x1ea5ca11ull, masks = 0x3a5c0de5ull;
    int zero_mask, v52, d, s, k, dummies;
    long expect_probes = 0, expect_sub = 0;
    if (argc < 2 || argc > 3 ||
        (argc == 3 && strcmp(argv[2], "--zero-mask") != 0 && strcmp(argv[2], "--v52") != 0)) {
        printf("usage: %s <domain-dir> [--zero-mask | --v52]\n", argv[0]);
        return 2;
    }
    zero_mask = argc == 3 && strcmp(argv[2], "--zero-mask") == 0;
    v52 = argc == 3 && strcmp(argv[2], "--v52") == 0;
    if (v52 && hds_test_maes_config(1, 0, 1, 0) != 0) return 1;
    dummies = hds_test_maes_dummies();
    for (d = 0; d < MAES_DOMAINS; d++)
        if (maes_load_domain(argv[1], d, &dom[d]) != 0) return 1;
    if (zero_mask) hds_test_set_rng(zero_rng, NULL);
    else hds_test_set_rng(stream_rng, &masks);
    hds_test_set_probe(probe, NULL);

    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        int nr = s ? 14 : 10;
        for (k = 0; k < KEYS_PER_SIZE; k++) {
            const hds_domain *dm = &dom[k % MAES_DOMAINS];
            uint8_t key[32], e[32], in[16], zero[16] = {0}, o0[16], o1[16];
            hds_maes_ctx ctx;
            stream_rng(&inputs, key, key_len);
            stream_rng(&inputs, in, 16);
            set_targets(key, key_len);
            maes_test_encode(dm, key, key_len, e);
            scan_e = e;
            scan_e_len = key_len;
            if (hds_maes_init(&ctx, dm, e, key_len) != 0 || hds_maes_encrypt(&ctx, in, zero, o0, o1) != 0 ||
                hds_maes_decrypt(&ctx, in, zero, o0, o1) != 0) {
                printf("FAIL: core refused\n");
                return 1;
            }
            hds_maes_wipe(&ctx);
            /* init + per block: a "sub" and a "slot" probe per round slot, and "block-out" */
            expect_probes += 1 + 2 * (2 * (nr + dummies) + 1);
            expect_sub += 2 * (nr + dummies);
        }
    }
    hds_test_set_probe(NULL, NULL);
    hds_test_set_rng(NULL, NULL);

    hds_test_maes_default();

    printf("probes: %ld (expected %ld), keys: %d per size, dummy rounds %d%s\n", probes, expect_probes,
           KEYS_PER_SIZE, dummies, v52 ? ", 5.2 core" : "");
    printf("leak scan: %ld hits%s\n", hits, zero_mask ? " (zero-mask RNG)" : "");
    printf("pairwise scan: %ld of %ld sub probes share a mask\n", pair_trips, sub_probes);
    if (probes != expect_probes || sub_probes != expect_sub) {
        printf("FAIL: probe count mismatch, the scan did not run where expected\n");
        return 1;
    }
    if (zero_mask) return hits > 0 ? 0 : 1;
    if (v52) { /* the control must trip at every probe */
        if (sub_probes > 0 && pair_trips == sub_probes) printf("v52 control: every sub probe shares a mask\n");
        return pair_trips == sub_probes && sub_probes > 0 ? 0 : 1;
    }
    return hits == 0 && pair_trips == 0 ? 0 : 1;
}
