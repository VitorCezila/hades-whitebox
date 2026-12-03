/*
 * maes_support.h — helpers for the masked-core tests (TEST-ONLY, never linked into hades_runtime).
 *
 * The encoder here takes a CLEAR key: k → ê = E(k), which is exactly what the library must never
 * do. It exists so the vector runners can feed published example keys into the protected domain
 * (docs/key-domain.md §10 row 2.3, "test-only encoder").
 */
#ifndef HADES_RUNTIME_MAES_SUPPORT_H
#define HADES_RUNTIME_MAES_SUPPORT_H

#include <stddef.h>
#include <stdint.h>

#include "hds_domain.h"

#define MAES_DOMAINS 3

/* Loads <dir>/d{idx+1}.hdse (idx 0..2) through hds_domain_load. Returns 0 or -1 (with a message). */
int maes_load_domain(const char *dir, int idx, hds_domain *d);

/* Test-only E: e_j = A_{j mod 8}·k_j ⊕ c_{j mod 8}, with its own GF(2) product (not the library's). */
void maes_test_encode(const hds_domain *d, const uint8_t *k, size_t n, uint8_t *e);

/* Parses an even-length hex string into out (capacity cap). Returns the length, or -1. */
int maes_hex(const char *s, uint8_t *out, size_t cap);

#endif /* HADES_RUNTIME_MAES_SUPPORT_H */
