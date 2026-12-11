/*
 * keycheck.c — the Phase 4 key check (docs/attacks.md §3: "success is checked, never
 * self-reported").
 *
 * An attack's claimed key is compared with the PUBLISHED example key of its target. Only a byte-for-
 * byte match counts as "recovered"; anything else (wrong length, bad hex, one bit off) is "not
 * recovered". The expected keys are published test-vector keys only (CLAUDE.md §2): no real key or
 * seed ever enters attacks/.
 *
 * usage: hds_keycheck <name> <candidate-hex>    prints KEY MATCH (exit 0) or KEY MISMATCH (exit 1)
 *        hds_keycheck --flip-control <name>     negative control: the real key with each single bit
 *                                               flipped must be rejected; prints NEGATIVE CONTROL OK
 *        hds_keycheck --list                    the known names
 * Exit 2 on a usage error or an unknown name.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const char *name;
    const char *hex;
    const char *source;
} example_key;

/* Published keys only. */
static const example_key KEYS[] = {
    /* The root key every attack target embeds (generator/build/test-blobs/sealed/root_key.hex). */
    {"root_c1", "000102030405060708090a0b0c0d0e0f", "FIPS-197 Appendix C.1 (EXAMPLE)"},
    /* The 4.5 working key (masked core, T2): deliberately not the root key, so a trace that also
     * covers the root unwrap cannot pass by finding root_c1. */
    {"wk_a1", "2b7e151628aed2a6abf7158809cf4f3c", "FIPS-197 Appendix A.1 (EXAMPLE)"},
    /* AES-256 example, for working-key targets that use it. */
    {"c3_256", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "FIPS-197 Appendix C.3 (EXAMPLE)"},
};
#define N_KEYS (sizeof KEYS / sizeof KEYS[0])

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Number of bytes decoded into out (cap 32), or -1 if s is not well-formed hex of <= 32 bytes. */
static int decode(const char *s, uint8_t out[32]) {
    size_t n = strlen(s), i;
    if (n == 0 || n % 2 != 0 || n / 2 > 32) return -1;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static const example_key *find(const char *name) {
    size_t i;
    for (i = 0; i < N_KEYS; i++)
        if (strcmp(KEYS[i].name, name) == 0) return &KEYS[i];
    return NULL;
}

/* The one decision: 1 if the candidate bytes equal the expected key exactly. */
static int matches(const uint8_t *want, int want_len, const uint8_t *got, int got_len) {
    return got_len == want_len && memcmp(want, got, (size_t)want_len) == 0;
}

int main(int argc, char **argv) {
    const example_key *k;
    uint8_t want[32], got[32];
    int wl, gl;
    size_t i;

    if (argc == 2 && strcmp(argv[1], "--list") == 0) {
        for (i = 0; i < N_KEYS; i++) printf("%s  %s\n", KEYS[i].name, KEYS[i].source);
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: hds_keycheck <name> <candidate-hex> | --flip-control <name> | --list\n");
        return 2;
    }
    if (strcmp(argv[1], "--flip-control") == 0) {
        unsigned bit, rejected = 0, total;
        k = find(argv[2]);
        if (k == NULL) return 2;
        wl = decode(k->hex, want);
        total = (unsigned)wl * 8u;
        if (!matches(want, wl, want, wl)) {
            printf("NEGATIVE CONTROL FAILED: the key does not match itself\n");
            return 1;
        }
        for (bit = 0; bit < total; bit++) {
            memcpy(got, want, (size_t)wl);
            got[bit / 8] ^= (uint8_t)(0x80u >> (bit % 8));
            if (!matches(want, wl, got, wl)) rejected++;
        }
        /* Truncated and extended candidates must be rejected too. */
        memcpy(got, want, (size_t)wl);
        if (!matches(want, wl, got, wl - 1)) rejected++;
        if (wl < 32 && !matches(want, wl, got, wl + 1)) rejected++;
        total += wl < 32 ? 2u : 1u;
        if (rejected != total) {
            printf("NEGATIVE CONTROL FAILED: %s: %u/%u altered candidates rejected\n", k->name, rejected, total);
            return 1;
        }
        printf("NEGATIVE CONTROL OK: %s: %u/%u altered candidates rejected (every single-bit flip, "
               "truncated, extended)\n", k->name, rejected, total);
        return 0;
    }
    k = find(argv[1]);
    if (k == NULL) {
        fprintf(stderr, "hds_keycheck: unknown key name (see --list)\n");
        return 2;
    }
    wl = decode(k->hex, want);
    gl = decode(argv[2], got);
    if (gl >= 0 && matches(want, wl, got, gl)) {
        printf("KEY MATCH: %s (%s)\n", k->name, k->source);
        return 0;
    }
    printf("KEY MISMATCH: %s\n", k->name);
    return 1;
}
