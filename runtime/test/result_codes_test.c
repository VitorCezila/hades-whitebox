/*
 * result_codes_test.c — the HDS_ constants are far apart (docs/key-domain.md §6, §10 row 2.5;
 * docs/android.md §3, §10 row 3.3).
 *
 * Usage: result_codes_test [--inject-close-pair]
 *   For each set (results, modes, scopes) checks that no constant is 0 or all-ones and that every
 *   pair differs in >= 12 bits. Runs on the committed example set and, with
 *   HADES_GENERATED_CONSTS, on the generator's hds_consts.h for a code seed.
 *   --inject-close-pair (negative control) appends a code at distance 11 from HDS_OK; the checker
 *   must then report the violation.
 */
#include <stdio.h>
#include <string.h>

#include "hds_result.h"

#define MIN_DISTANCE 12

static int popcount32(uint32_t x) {
    int n = 0;
    while (x) {
        n += (int)(x & 1u);
        x >>= 1;
    }
    return n;
}

/* Returns the number of violations, printing each. */
static int check(const char *set, const uint32_t *codes, int n) {
    int i, j, bad = 0, min = 32;
    for (i = 0; i < n; i++) {
        if (codes[i] == 0u || codes[i] == 0xFFFFFFFFu) {
            printf("%s %d is 0x%08X (all-zero or all-one)\n", set, i, (unsigned)codes[i]);
            bad++;
        }
        for (j = i + 1; j < n; j++) {
            int d = popcount32(codes[i] ^ codes[j]);
            if (d < min) min = d;
            if (d < MIN_DISTANCE) {
                printf("%s %d and %d: Hamming distance %d < %d\n", set, i, j, d, MIN_DISTANCE);
                bad++;
            }
        }
    }
    printf("%s: %d constants, minimum pairwise distance %d, %d violations\n", set, n, min, bad);
    return bad;
}

int main(int argc, char **argv) {
    uint32_t codes[HDS_RESULT_COUNT + 1] = HDS_RESULT_ALL;
    uint32_t modes[HDS_MODE_COUNT] = HDS_MODE_ALL;
    uint32_t scopes[HDS_SCOPE_COUNT] = HDS_SCOPE_ALL;
    int n = HDS_RESULT_COUNT, inject = argc > 1 && strcmp(argv[1], "--inject-close-pair") == 0, bad;
    if (inject) {
        codes[n++] = HDS_OK ^ 0x000007FFu; /* exactly 11 bits from HDS_OK */
    }
    bad = check("results", codes, n);
    bad += check("modes", modes, HDS_MODE_COUNT);
    bad += check("scopes", scopes, HDS_SCOPE_COUNT);
    if (bad != 0) {
        printf("FAILED\n");
        return 1;
    }
    printf("PASSED\n");
    return 0;
}
