/*
 * hds_engine_internal.h — runtime-internal access to the key slots (docs/key-domain.md §6).
 *
 * Not part of the public HDS_ surface. hds_engine_acquire is the single gate every key operation
 * (GCM, wrap, export: steps 2.6–2.8) goes through before touching ê: it validates the ref and
 * checks the usage bits.
 *
 * HADES_TEST_HOOKS (hades_runtime_testhooks only, never shipped): slot inspection for the engine
 * tests and the usage-check switch of the key-domain §10 row 2.5 negative control. The hooks read
 * ê and raw slot bytes, never a clear key; decoding happens in test code.
 */
#ifndef HADES_HDS_ENGINE_INTERNAL_H
#define HADES_HDS_ENGINE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "hds_domain.h"
#include "hds_engine.h"
#include "hds_root.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_SLOT_MAX_KEY 32
#define HDS_REF_INDEX_BITS 8u
#define HDS_REF_GEN_MAX 0x00FFFFFFu /* 24-bit generation */

typedef struct {
    uint32_t generation;              /* 1..HDS_REF_GEN_MAX; 0 = retired forever */
    uint8_t in_use;
    uint8_t alg;                      /* HDS_ALG_* */
    uint8_t usage;                    /* HDS_USAGE_* bits */
    uint8_t key_len;                  /* 16 or 32 */
    uint8_t e[HDS_SLOT_MAX_KEY];      /* h = ê ⊕ A·ρ = E(k ⊕ ρ) (harden.md §6 item 5); never k */
    uint8_t rho[HDS_SLOT_MAX_KEY];    /* this slot's re-randomization ρ, drawn at fill */
    uint64_t gcm_invocations;         /* GCM encryptions so far (SP 800-38D §8.3); 0 on fill */
} hds_slot;

/* SP 800-38D §8.3: at most 2³² RBG-based IV invocations per key; enforced per slot (android §7). */
#define HDS_GCM_MAX_INVOCATIONS (((uint64_t)1) << 32)

/*
 * The Phase 2 init, with the root and domain given by the caller. Internal: used by the host test
 * builds (hades_runtime / hades_runtime_testhooks), never exported from the sealed library, whose
 * only init is HDS_Engine_Init(engine, bundle, len) (docs/product.md §4).
 *
 * Creates an engine over a root blob (HDSR v2, stage C only) and the HDSE v2 file of the same data
 * seed (E, HDS1 app tag, ê_mac). The root is zero-copy: `root_blob` must outlive the engine. E is
 * copied. Returns HDS_OK, HDS_ERR_ARG (NULL pointer) or HDS_ERR_INTERNAL (malformed or non-stage-C
 * root, malformed E, allocation failure); *engine is NULL on failure.
 */
HDS_Result hds_engine_init_explicit(HDS_Engine **engine, const uint8_t *root_blob, size_t root_len,
                                    const uint8_t *domain, size_t domain_len);

/*
 * Creates an engine over an already bound root and a domain, with NO validation (the sealed path,
 * docs/android.md §4: a rejection there would be the compare the seal removes). The root must
 * outlive the engine; dom is copied. Returns HDS_OK, HDS_ERR_ARG or HDS_ERR_INTERNAL (allocation).
 */
HDS_Result hds_engine_init_bound(HDS_Engine **engine, const hds_root *root, const hds_domain *dom);

/*
 * Resolves `ref` and checks that the key carries every bit of `required` (nonzero, within
 * HDS_USAGE_ALL). Returns HDS_OK with *slot set; HDS_ERR_BAD_HANDLE; HDS_ERR_USAGE; HDS_ERR_ARG.
 * *slot is written only on HDS_OK.
 */
HDS_Result hds_engine_acquire(HDS_Engine *engine, HDS_KeyRef ref, uint32_t required,
                              const hds_slot **slot);

/*
 * Phase 5 (docs/harden.md §3): unwraps the domain envelope `env` (HDS_DOMAIN_ENVELOPE_LEN bytes)
 * through the engine's root with the pre-encoded-R seeding, folds the H_dom header check and the
 * delivered HDSE magic/version into one decision, and on success writes the clear 176-byte HDSE
 * file to `hdse_delivered` (NOT yet the seal-v2 unmask; the embedded init does that). Does not touch
 * the engine's domain or its provisioned flag. Returns HDS_OK, HDS_ERR_INVALID_BLOB or HDS_ERR_ARG.
 * Used by HDS_Engine_Provision (sealed) and by the host provision tests.
 */
HDS_Result hds_engine_unwrap_domain(HDS_Engine *engine, const uint8_t *env, size_t len,
                                    uint8_t hdse_delivered[HDS_DOMAIN_FILE_LEN]);

/* The sealed creation path (docs/android.md §4): bind `root`, no domain, unprovisioned. The root
 * must outlive the engine. Returns HDS_OK, HDS_ERR_ARG or HDS_ERR_INTERNAL (allocation). */
HDS_Result hds_engine_init_unprovisioned(HDS_Engine **engine, const hds_root *root);

/* The sealed path (docs/product.md §4): the engine takes ownership of `buf` (malloc'd, `len`
 * bytes: the unmasked bundle body its root is bound to). HDS_Engine_Free wipes and frees it. */
void hds_engine_adopt(HDS_Engine *engine, uint8_t *buf, size_t len);
/* The adopted buffer (NULL if none) and the engine's bound root. */
const uint8_t *hds_engine_owned(const HDS_Engine *engine);
const hds_root *hds_engine_root(const HDS_Engine *engine);

/* Copies `dom` into the engine and marks it provisioned (the sealed init, after the seal-v3 unmask;
 * the host explicit init is provisioned at creation). Returns HDS_OK or HDS_ERR_ARG. */
HDS_Result hds_engine_set_provisioned(HDS_Engine *engine, const hds_domain *dom);

/* ê = E(x) for n ≤ 32 clear bytes, via fresh shares; 0 or -1. Guarded routine (hds_ai.h). */
int hds_engine_encode_via_shares(const hds_domain *d, const uint8_t *x, size_t n, uint8_t *e);

/* HDS1 verify with decoys (docs/harden.md §8a): 0 valid, 1 invalid, -1 on a cipher/RNG failure.
 * Guarded routine (hds_ai.h). */
int hds_engine_hds1_verify(const HDS_Engine *engine, const uint8_t mac_e[HDS_DOMAIN_MAC_KEY_LEN],
                           const uint8_t *msg, size_t len, const uint8_t *tag, size_t tlen);

#ifdef HADES_TEST_HOOKS
/* Copies the slot of a valid ref (ê, alg, usage, key_len). Returns HDS_OK or HDS_ERR_BAD_HANDLE. */
HDS_Result hds_test_slot_peek(HDS_Engine *engine, HDS_KeyRef ref, hds_slot *out);
/* Raw copy of slot `idx` regardless of state (zeroization check). Returns 0, or -1 if idx bad. */
int hds_test_slot_raw(HDS_Engine *engine, unsigned idx, hds_slot *out);
/* Number of slots in use. */
unsigned hds_test_slots_in_use(HDS_Engine *engine);
/* Sets slot idx's generation (to drive generation exhaustion). Returns 0, or -1. */
int hds_test_set_generation(HDS_Engine *engine, unsigned idx, uint32_t generation);
/* Negative control (key-domain §10 row 2.5): nonzero disables the usage check in acquire. */
void hds_test_disable_usage_check(int disable);
/* Negative control (key-domain §10 row 2.7): nonzero makes HDS_Key_UnwrapWith skip its whole
 * integrity decision (A and H), so a wrong-KEK blob is accepted. With hds_kwm's ICV switch alone a
 * wrong KEK would still be caught by the H check. */
void hds_test_disable_unwrap_integrity(int disable);
/* HDS_Cipher_Encrypt with the CALLER's params->iv (CAVP encrypt vectors, key-domain §8). The
 * shipped library has no chosen-IV entry point. */
/* Sets the GCM invocation counter of a valid ref (drives the 2³² cap test). HDS_OK or BAD_HANDLE. */
HDS_Result hds_test_set_gcm_invocations(HDS_Engine *engine, HDS_KeyRef ref, uint64_t count);
/* The engine's whole struct, as bytes (DEVICE leak scan, harden.md §11 row 5.5). */
void hds_test_engine_bytes(const HDS_Engine *engine, const uint8_t **p, size_t *n);
/* Negative control (harden.md §11 row 5.5): nonzero makes the DEVICE pad all-zero, so an exported
 * DEVICE field equals ê (and import still round-trips). */
void hds_test_device_skip_pad(int skip);
/* Negative control (android.md §10 row 3.4): nonzero makes encrypt ignore the GCM invocation cap. */
void hds_test_disable_gcm_cap(int disable);
HDS_Result hds_test_cipher_encrypt_iv(HDS_Engine *engine, HDS_KeyRef ref,
                                      const HDS_CipherParams *params, const uint8_t *in, size_t len,
                                      uint8_t *out, size_t *out_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_ENGINE_INTERNAL_H */
