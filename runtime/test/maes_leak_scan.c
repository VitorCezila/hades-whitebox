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
 * Scope, stated honestly: only runtime-owned buffers. Registers, the stack and compiler temporaries
 * are not scanned, and the absence of a byte pattern says nothing about power/EM/DCA leakage.
 * Phase 4 DCA is the real oracle.
 *
 * Usage: maes_leak_scan <domain-dir> [--zero-mask]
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
static long hits, probes;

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

static int is_target(uint32_t w) {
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
}

int main(int argc, char **argv) {
    hds_domain dom[MAES_DOMAINS];
    uint64_t inputs = 0x1ea5ca11ull, masks = 0x3a5c0de5ull;
    int zero_mask, d, s, k;
    long expect_probes = 0;
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--zero-mask") != 0)) {
        printf("usage: %s <domain-dir> [--zero-mask]\n", argv[0]);
        return 2;
    }
    zero_mask = argc == 3;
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
            expect_probes += 1 + 2 * (nr + 1);
        }
    }
    hds_test_set_probe(NULL, NULL);
    hds_test_set_rng(NULL, NULL);

    printf("probes: %ld (expected %ld), keys: %d per size\n", probes, expect_probes, KEYS_PER_SIZE);
    printf("leak scan: %ld hits%s\n", hits, zero_mask ? " (zero-mask RNG)" : "");
    if (probes != expect_probes) {
        printf("FAIL: probe count mismatch, the scan did not run where expected\n");
        return 1;
    }
    if (zero_mask) return hits > 0 ? 0 : 1;
    return hits == 0 ? 0 : 1;
}
