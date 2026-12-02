/*
 * maes_rng_test.c — the masked core's output does not depend on its randomness, and its shares do
 * (docs/key-domain.md §10 row 2.3, "identical output under two RNG streams"). Links
 * hades_runtime_testhooks.
 *
 * For 2 sizes x 50 keys x 20 blocks x {enc, dec} = 4,000 blocks, the unmasked output must be equal
 * under stream A, stream B and the OS RNG, and equal to the reference AES. The output SHARES must
 * differ between A and B on every block — a check that fails if the masks were not applied
 * (proves randomness actually reaches the shares).
 *
 * --same-stream (negative control): stream B is seeded like stream A, so the shares coincide and
 * the shares check must fail; ctest requires "shares differ between streams A and B: 0/4000".
 *
 * Usage: maes_rng_test <domain-dir> [--same-stream]
 */
#include <stdio.h>
#include <string.h>

#include "aes_ref.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "maes_support.h"

static uint64_t sm(uint64_t *x) {
    uint64_t z = (*x += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static int stream_rng(void *user, uint8_t *buf, size_t n) {
    uint64_t *st = (uint64_t *)user;
    size_t i;
    for (i = 0; i < n; i++) buf[i] = (uint8_t)sm(st);
    return 0;
}

static void fill(uint64_t *st, uint8_t *b, size_t n) {
    stream_rng(st, b, n);
}

/* Runs one block with the given RNG (fn NULL = OS). Returns 0 and the output shares, or -1. */
static int run(const hds_domain *d, const uint8_t *e, size_t key_len, int dec, const uint8_t in[16],
               hds_test_rng_fn fn, void *user, uint8_t o0[16], uint8_t o1[16]) {
    hds_maes_ctx ctx;
    uint8_t zero[16] = {0};
    int rc;
    hds_test_set_rng(fn, user);
    rc = hds_maes_init(&ctx, d, e, key_len);
    if (rc == 0) rc = dec ? hds_maes_decrypt(&ctx, in, zero, o0, o1) : hds_maes_encrypt(&ctx, in, zero, o0, o1);
    hds_maes_wipe(&ctx);
    hds_test_set_rng(NULL, NULL);
    return rc;
}

int main(int argc, char **argv) {
    hds_domain dom[MAES_DOMAINS];
    uint64_t inputs = 0x4e6e6e0ull, sa = 0xaaaa0001ull, sb = 0xbbbb0002ull;
    int d, s, k, b, dec, blocks = 0, bad_out = 0, same_shares = 0;
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--same-stream") != 0)) {
        printf("usage: %s <domain-dir> [--same-stream]\n", argv[0]);
        return 2;
    }
    if (argc == 3) sb = sa;
    for (d = 0; d < MAES_DOMAINS; d++)
        if (maes_load_domain(argv[1], d, &dom[d]) != 0) return 1;
    for (s = 0; s < 2; s++) {
        size_t key_len = s ? 32 : 16;
        for (k = 0; k < 50; k++) {
            const hds_domain *dm = &dom[k % MAES_DOMAINS];
            uint8_t key[32], e[32];
            aes_ref_ctx ref;
            fill(&inputs, key, key_len);
            aes_ref_init(&ref, key, key_len);
            maes_test_encode(dm, key, key_len, e);
            for (b = 0; b < 20; b++) {
                for (dec = 0; dec < 2; dec++) {
                    uint8_t in[16], want[16], a0[16], a1[16], b0[16], b1[16], c0[16], c1[16];
                    uint8_t ga[16], gb[16], gc[16];
                    fill(&inputs, in, 16);
                    if (dec) aes_ref_decrypt_block(&ref, in, want);
                    else aes_ref_encrypt_block(&ref, in, want);
                    if (run(dm, e, key_len, dec, in, stream_rng, &sa, a0, a1) != 0 ||
                        run(dm, e, key_len, dec, in, stream_rng, &sb, b0, b1) != 0 ||
                        run(dm, e, key_len, dec, in, NULL, NULL, c0, c1) != 0) {
                        bad_out++;
                        continue;
                    }
                    hds_maes_unmask(a0, a1, ga);
                    hds_maes_unmask(b0, b1, gb);
                    hds_maes_unmask(c0, c1, gc);
                    if (memcmp(ga, want, 16) != 0 || memcmp(gb, want, 16) != 0 || memcmp(gc, want, 16) != 0) {
                        if (bad_out < 5)
                            printf("output differs across RNG streams: AES-%d key #%d block #%d %s\n", s ? 256 : 128, k,
                                   b, dec ? "dec" : "enc");
                        bad_out++;
                    }
                    if (memcmp(a0, b0, 16) == 0 || memcmp(a1, b1, 16) == 0) same_shares++;
                    blocks++;
                }
            }
        }
    }
    printf("identical output under streams A, B and the OS RNG: %d/%d blocks\n", blocks - bad_out, blocks);
    printf("shares differ between streams A and B: %d/%d blocks\n", blocks - same_shares, blocks);
    if (blocks != 4000 || bad_out != 0 || same_shares != 0) {
        printf("FAIL\n");
        return 1;
    }
    printf("all RNG-stream checks passed\n");
    return 0;
}
