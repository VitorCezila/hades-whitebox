/*
 * hds_domain.h — the working-key domain encoding E (docs/key-domain.md §3, §5.1).
 *
 * Internal runtime API. E is eight invertible affine byte maps E_p(x) = A_p·x ⊕ c_p, applied as
 * ê_j = E_{j mod 8}(k_j). Working keys rest only as ê. This module converts ê to first-order
 * Boolean shares (m, r), m ⊕ r = k, and back, WITHOUT ever forming k (key-domain §5.1). There is
 * deliberately no decode function: k → ê and ê → k exist only in test code.
 *
 * E comes from the data seed, through the generator, as an HDSE v2 file (docs/table-format.md),
 * which also carries the HDS1 app tag and the HDS1 MAC key as ê_mac = E(k_mac) (key-domain §9.2).
 * In Phase 3 it is embedded in the .so.
 *
 * No security claim is made by this file. The code holds A_p, A_p⁻¹ and c_p, so whoever lifts E
 * decodes every ê of the app (key-domain §3, honest limit); Phase 4 measures that cost.
 */
#ifndef HADES_HDS_DOMAIN_H
#define HADES_HDS_DOMAIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_DOMAIN_POSITIONS 8
#define HDS_DOMAIN_HEADER_LEN 16u
#define HDS_DOMAIN_E_LEN 136u    /* 8 x (A rows[8], A^-1 rows[8], c) */
#define HDS_DOMAIN_TAG_LEN 8u    /* HDS1 app tag */
#define HDS_DOMAIN_MAC_KEY_LEN 16u /* ê_mac: the AES-128 HDS1 MAC key under E */
#define HDS_DOMAIN_BODY_LEN (HDS_DOMAIN_E_LEN + HDS_DOMAIN_TAG_LEN + HDS_DOMAIN_MAC_KEY_LEN) /* 160 */
#define HDS_DOMAIN_FILE_LEN (HDS_DOMAIN_HEADER_LEN + HDS_DOMAIN_BODY_LEN) /* 176, HDSE v2 */

/* Phase 5 domain envelope (docs/harden.md §3): KW over the root of H_dom(8) ‖ Ê⁻¹(HDSE)(176), i.e.
 * 23 plaintext semiblocks + the KW IV semiblock. 8 + HDS_DOMAIN_FILE_LEN bytes of unwrap output. */
#define HDS_DOMAIN_ENVELOPE_LEN (8u + 8u + HDS_DOMAIN_FILE_LEN) /* 192 */

/* Row r of a matrix is a byte; y = M·x means bit r of y = parity(row_r & x) (chow-math §2). */
typedef struct {
    uint8_t a[HDS_DOMAIN_POSITIONS][8];
    uint8_t a_inv[HDS_DOMAIN_POSITIONS][8];
    uint8_t c[HDS_DOMAIN_POSITIONS];
    uint8_t app_tag[HDS_DOMAIN_TAG_LEN];  /* HDS1 app tag (public) */
    uint8_t e_mac[HDS_DOMAIN_MAC_KEY_LEN]; /* ê_mac = E(k_mac); k_mac is never formed */
} hds_domain;

/* Parses an HDSE v2 file. Rejects a wrong magic, version (v1 included), length or reserved field,
 * and any A_p·A_p⁻¹ ≠ I or A_p⁻¹·A_p ≠ I. Returns 0, or -1 (d is then zeroed). */
int hds_domain_load(hds_domain *d, const uint8_t *buf, size_t len);

/*
 * The sealed path (docs/android.md §4): reads an HDSE v2 BODY (HDS_DOMAIN_BODY_LEN bytes: E, app
 * tag, ê_mac) as it is, with no check at all. Under a failed self-check the bytes are pseudorandom
 * and d holds a garbage E; every use of E is a fixed-length byte operation, so that is safe.
 */
void hds_domain_load_raw(hds_domain *d, const uint8_t body[HDS_DOMAIN_BODY_LEN]);

/* y = M·x over GF(2), branch-free. */
uint8_t hds_gf2_mul8(const uint8_t rows[8], uint8_t x);

/*
 * ê (n bytes, position j mod 8) → shares: s1_j ← RNG, s0_j = A⁻¹·((ê_j ⊕ c) ⊕ A·s1_j), so
 * s0_j ⊕ s1_j = k_j. Returns 0, or -1 on an RNG failure (s0 and s1 are then zeroed). The outputs
 * must not overlap e.
 */
int hds_domain_to_shares(const hds_domain *d, const uint8_t *e, size_t n, uint8_t *s0, uint8_t *s1);

/*
 * Re-randomized resting form (docs/harden.md §6 item 5): a slot holds h_j = ê_j ⊕ A·ρ_j =
 * E(k_j ⊕ ρ_j) with ρ its own per-slot random bytes. h → shares: s1_j ← RNG r_j, then
 * s0_j = A⁻¹·((h_j ⊕ c) ⊕ A·r_j) = k_j ⊕ ρ_j ⊕ r_j and s1_j = r_j ⊕ ρ_j, so s0 ⊕ s1 = k with neither ê
 * nor k formed. Returns 0, or -1 on an RNG failure (s0 and s1 zeroed). Outputs must not overlap h, rho.
 */
int hds_domain_to_shares_rr(const hds_domain *d, const uint8_t *h, const uint8_t *rho, size_t n,
                            uint8_t *s0, uint8_t *s1);
/* ê ⊕ A·ρ (and back: the same map). For ê → h at slot fill and h → ê at export only. */
void hds_domain_rr(const hds_domain *d, const uint8_t *in, const uint8_t *rho, size_t n, uint8_t *out);
/* Shares → ê: ê_j = (A·s0_j ⊕ c) ⊕ A·s1_j. The shares are not combined first. */
void hds_domain_from_shares(const hds_domain *d, const uint8_t *s0, const uint8_t *s1, size_t n,
                            uint8_t *e);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_DOMAIN_H */
