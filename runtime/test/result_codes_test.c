/*
 * result_codes_test.c — the HDS_Result constants are far apart (docs/key-domain.md §6, §10 row 2.5).
 *
 * Usage: result_codes_test [--inject-close-pair]
 *   Checks that no code is 0 or all-ones and that every pair differs in >= 12 bits.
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
static int check(const uint32_t *codes, int n) {
    int i, j, bad = 0, min = 32;
    for (i = 0; i < n; i++) {
        if (codes[i] == 0u || codes[i] == 0xFFFFFFFFu) {
            printf("code %d is 0x%08X (all-zero or all-one)\n", i, (unsigned)codes[i]);
            bad++;
        }
        for (j = i + 1; j < n; j++) {
            int d = popcount32(codes[i] ^ codes[j]);
            if (d < min) min = d;
            if (d < MIN_DISTANCE) {
                printf("codes %d and %d: Hamming distance %d < %d\n", i, j, d, MIN_DISTANCE);
                bad++;
            }
        }
    }
    printf("result codes: %d codes, minimum pairwise distance %d, %d violations\n", n, min, bad);
    return bad;
}

int main(int argc, char **argv) {
    uint32_t codes[HDS_RESULT_COUNT + 1] = HDS_RESULT_ALL;
    int n = HDS_RESULT_COUNT, inject = argc > 1 && strcmp(argv[1], "--inject-close-pair") == 0;
    if (inject) {
        codes[n++] = HDS_OK ^ 0x000007FFu; /* exactly 11 bits from HDS_OK */
    }
    if (check(codes, n) != 0) {
        printf("FAILED\n");
        return 1;
    }
    printf("PASSED\n");
    return 0;
}
