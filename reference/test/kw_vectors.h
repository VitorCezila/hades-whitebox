/*
 * kw_vectors.h — parser for the NIST CAVP SP 800-38F key-wrap vector files (KW_AE_128/256.txt,
 * KW_AD_128/256.txt). TEST-ONLY; shared by reference/test/kw_kat.c and runtime/test/kw_test.c.
 *
 * Every key here is a public NIST test key (reference/vectors/README.md).
 */
#ifndef HADES_KW_VECTORS_H
#define HADES_KW_VECTORS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    long count;        /* COUNT within its [PLAINTEXT LENGTH] section */
    unsigned pt_bits;  /* [PLAINTEXT LENGTH = ...] */
    uint8_t key[32];   /* K */
    size_t key_len;    /* 16 or 32, from the length of K */
    uint8_t *p;        /* P, or NULL when the case is FAIL */
    size_t p_len;
    uint8_t *c;        /* C */
    size_t c_len;
    int fail;          /* KW-AD: the bare "FAIL" line — unwrap must reject C */
} kw_case;

/*
 * Loads every record of `path`. Each record must have K and C, and exactly one of P or FAIL; the
 * lengths must match the section's PLAINTEXT LENGTH (C = P + 8 bytes). Returns 0 and sets
 * *cases / *n on success; on any malformed or unreadable input prints a FATAL line and returns -1.
 */
int kw_vectors_load(const char *path, kw_case **cases, size_t *n);

void kw_vectors_free(kw_case *cases, size_t n);

/* Parses exactly 2*len hex digits into out[len]. Returns 0 on success, -1 otherwise. */
int kw_parse_hex(const char *s, uint8_t *out, size_t len);

#endif /* HADES_KW_VECTORS_H */
