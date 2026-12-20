/*
 * maes_support.h — helpers for the masked-core tests (TEST-ONLY, never linked into hades_runtime).
 *
 * The encoder here takes a CLEAR key: k → ê = E(k), which is exactly what the library must never
 * do. It exists so the vector runners can feed published example keys into the protected domain
 * (docs/key-domain.md §10 row 2.3, "test-only encoder"). The decoder and the root-v2 harness
 * (row 2.4) let the root and KW runners compare encoded outputs with published plain values.
 */
#ifndef HADES_RUNTIME_MAES_SUPPORT_H
#define HADES_RUNTIME_MAES_SUPPORT_H

#include <stddef.h>
#include <stdint.h>

#include "hds_domain.h"
#include "hds_root.h"

#define MAES_DOMAINS 3

/* Loads <dir>/d{idx+1}.hdse (idx 0..2) through hds_domain_load. Returns 0 or -1 (with a message). */
int maes_load_domain(const char *dir, int idx, hds_domain *d);

/* Test-only E: e_j = A_{j mod 8}·k_j ⊕ c_{j mod 8}, with its own GF(2) product (not the library's). */
void maes_test_encode(const hds_domain *d, const uint8_t *k, size_t n, uint8_t *e);

/* Test-only E⁻¹: k_j = A⁻¹_{j mod 8}·(e_j ⊕ c_{j mod 8}). The library has no decode (key-domain §5.1). */
void maes_test_decode(const hds_domain *d, const uint8_t *e, size_t n, uint8_t *k);

/*
 * Test-only harness around a root v3 (docs/harden.md §2, "Ĝ applied in the harness"): out =
 * Ĝ⁻¹(Root''(Ĝ(in))), which is plain InvCipher_K(in) when `d` is the E and L is the matrix the root
 * was generated with. Ĝ = G (= L·x, L read from the blob and inverted here) on bytes 0..7 and
 * E_{b−8} on b ∈ 8..15. in/out may alias.
 */
void root_v3_decrypt(const hds_root *root, const hds_domain *d, const uint8_t in[16], uint8_t out[16]);

/* The root external encoding G = L·x on an 8-byte half (L read from [root]'s v3 blob), and its
 * inverse G⁻¹ = L⁻¹·x (L inverted here). in8/out8 may alias. For harnesses that build Root''(y)
 * expectations by hand (e.g. the sealed KAT 7). */
void maes_root_g(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]);
void maes_root_ginv(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]);

/* Parses an even-length hex string into out (capacity cap). Returns the length, or -1. */
int maes_hex(const char *s, uint8_t *out, size_t cap);

#endif /* HADES_RUNTIME_MAES_SUPPORT_H */
