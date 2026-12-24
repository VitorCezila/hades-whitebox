/*
 * hds_engine.h — the public C API of the protected key domain (docs/key-domain.md §6, §7;
 * docs/design.md §6). Used by the JNI layer (Phase 3) and testable on host.
 *
 * An HDS_Engine owns a fixed table of key slots. A slot holds { generation, in_use, alg, usage,
 * ê } and never a clear key: ê is the working key under the domain encoding E (key-domain §3).
 * Callers see keys only as HDS_KeyRef values, which are slot index + generation, never pointers.
 * A stale, released, forged or out-of-range ref is rejected with HDS_ERR_BAD_HANDLE and never
 * dereferenced.
 *
 * Single thread per engine (design §6). No security claim is made by this file; Phase 4 measures.
 */
#ifndef HADES_HDS_ENGINE_H
#define HADES_HDS_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#include "hds_result.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct hds_engine HDS_Engine;

/* (generation << 8) | slot index. 0 is never a valid ref. */
typedef uint32_t HDS_KeyRef;

/* Usage bits: the wire byte of the Model A header H (key-domain §7) and of HDS1 (§9.2). */
#define HDS_USAGE_UNWRAP  0x01u /* the key may act as KEK for HDS_Key_UnwrapWith (import) */
#define HDS_USAGE_DECRYPT 0x02u
#define HDS_USAGE_ENCRYPT 0x04u
#define HDS_USAGE_WRAP    0x08u /* the key may act as KEK for HDS_Key_Wrap (export) */
#define HDS_USAGE_EXPORT  0x10u /* the key may leave the domain, wrapped */
#define HDS_USAGE_MAC     0x20u
#define HDS_USAGE_ALL     0x3Fu

/* Algorithm byte of H / HDS1. */
#define HDS_ALG_AES128 0x01u
#define HDS_ALG_AES256 0x02u
#define HDS_ALG_DOMAIN 0x10u /* H_dom of the Phase 5 domain envelope (docs/harden.md §3); never a key */

#define HDS_MAX_KEYS 64

/*
 * HDS_API marks the public surface. Empty by default (static host library). The sealed host shared
 * library (docs/android.md §4, step 3.5) builds with -fvisibility=hidden and HADES_EXPORT_API, so
 * only these functions are exported. (The Android .so of step 3.6 exports JNI_OnLoad only.)
 */
#ifndef HDS_API
#if defined(HADES_EXPORT_API) && (defined(__GNUC__) || defined(__clang__))
#define HDS_API __attribute__((visibility("default")))
#else
#define HDS_API
#endif
#endif

#ifdef HADES_EMBEDDED
/*
 * The shipped init (docs/android.md §4, §5; docs/product.md §4). The library holds no root: `bundle`
 * is the root bundle HDSB v1 (HDS_BUNDLE_LEN bytes, hds_embedded.h) the customer's backend serves
 * for this package and ABI. Init runs the self-check (HMAC-SHA-256 over the library's non-writable
 * segments, then KATs 1–6), copies the bundle body to the heap and unmasks it with a key derived from
 * that result and the library's own package ID, then binds the root it holds. There is no compare: a
 * bundle for another package, a patched library or a flipped bundle byte yields a garbage root (and,
 * at HDS_Engine_Provision, a garbage E), and every later operation fails the way a bad input fails.
 * Nothing here reports tampering. The bundle header's package ID and ABI are public and ignored.
 *
 * Returns HDS_OK; HDS_ERR_INVALID_BLOB (NOT an HDSB v1 bundle by its public structure: length,
 * magic, version, reserved bytes, body length); HDS_ERR_ARG (NULL); HDS_ERR_INTERNAL (allocation
 * failure). *engine is NULL on failure. The self-check never changes the result. The caller keeps
 * `bundle`; the engine keeps its own copy.
 */
HDS_API HDS_Result HDS_Engine_Init(HDS_Engine **engine, const uint8_t *bundle, size_t len);

/*
 * Provisions the domain (docs/harden.md §3, design.md §5). `env` is the backend's domain envelope
 * `env_dom` (HDS_DOMAIN_ENVELOPE_LEN bytes), root-wrapped: the engine unwraps it through the
 * white-box root into the domain encoding E and its HDS1 tag and MAC key, which no longer live in
 * the `.so`. The app persists `env_dom` and calls this once at every start, after HDS_Engine_Init;
 * re-provisioning replaces the domain.
 *
 * The delivered domain is re-entangled with the image's self-check and the delivered root (seal
 * v3: M, KATs 1–7, the root's hash, W from the bundle): a patched segment, a patched root or a
 * failing KAT silently yields a garbage E (nothing is reported), exactly as a bad input fails.
 * Until an engine is provisioned, every key operation returns HDS_ERR_NOT_PROVISIONED.
 *
 * Returns HDS_OK; HDS_ERR_INVALID_BLOB (bad length, KW integrity failure, or a non-domain envelope:
 * the engine stays unprovisioned); HDS_ERR_ARG (NULL). A tampered image still returns HDS_OK here.
 */
HDS_API HDS_Result HDS_Engine_Provision(HDS_Engine *engine, const uint8_t *env, size_t len);
#endif

/* ---- DEVICE scope: the per-install device secret (docs/harden.md §4, bindToDevice) ------------ */

#define HDS_DEVICE_SECRET_LEN 32 /* d_sec */

/*
 * Draws a fresh 32-byte device secret d_sec from the runtime RNG, binds the engine to it (as
 * HDS_Engine_BindDevice does) and writes it to `out` so the caller can seal it under a
 * non-exportable Android Keystore key. The caller wipes its copy. `len` must be
 * HDS_DEVICE_SECRET_LEN.
 *
 * Returns HDS_OK; HDS_ERR_ARG (NULL, len); HDS_ERR_NOT_PROVISIONED; HDS_ERR_INTERNAL (RNG
 * failure: nothing bound, out zeroed). out is written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Engine_NewDeviceSecret(HDS_Engine *engine, uint8_t *out, size_t len);

/*
 * Binds the engine to a device secret d_sec (HDS_DEVICE_SECRET_LEN bytes), enabling DEVICE export
 * and import. The engine keeps d_sec and the DEVICE MAC key k_dev only under the domain encoding E,
 * never in the clear. Rebinding replaces the previous secret. Provisioning (again) unbinds, because
 * it replaces E.
 *
 * Returns HDS_OK; HDS_ERR_ARG (NULL, len); HDS_ERR_NOT_PROVISIONED; HDS_ERR_INTERNAL (RNG failure:
 * the engine is left unbound).
 */
HDS_API HDS_Result HDS_Engine_BindDevice(HDS_Engine *engine, const uint8_t *d_sec, size_t len);

/* Zeroizes every slot and E, then frees the engine. NULL is a no-op. */
HDS_API void HDS_Engine_Free(HDS_Engine *engine);

/*
 * Model A (key-domain §7): `blob` = KW_K(H ‖ k), RFC 3394 under the root key, len 32 (AES-128)
 * or 48 (AES-256). H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00, so the backend authenticates the
 * usage. The key lands in a fresh slot as ê; the clear key is never formed.
 *
 * Returns HDS_OK and writes *out; HDS_ERR_INVALID_BLOB (bad length, KW integrity failure or bad
 * H: no slot is created); HDS_ERR_TABLE_FULL; HDS_ERR_ARG. *out is written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Key_Unwrap(HDS_Engine *engine, const uint8_t *blob, size_t len,
                                  HDS_KeyRef *out);

/*
 * Exports the key behind `key` wrapped under the key behind `kek` (key-domain §9.1):
 * out = KW_kek(H ‖ k), RFC 3394, H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00 with the key's own
 * alg and usage, so any holder of the KEK (a backend, another Hades) can unwrap it. The clear k is
 * never formed: it enters the masked cipher as shares of its ê.
 *
 * `key` must carry HDS_USAGE_EXPORT and `kek` HDS_USAGE_WRAP; the KEK must be at least as long as
 * the key (SP 800-57 Pt 1), else HDS_ERR_USAGE. `key` == `kek` is HDS_ERR_ARG.
 * *out_len is the capacity of out on entry and 32 (AES-128 key) or 48 (AES-256) on HDS_OK.
 *
 * Returns HDS_OK; HDS_ERR_ARG (NULL, same ref, capacity); HDS_ERR_BAD_HANDLE; HDS_ERR_USAGE;
 * HDS_ERR_INTERNAL (RNG failure). out and *out_len are written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Key_Wrap(HDS_Engine *engine, HDS_KeyRef key, HDS_KeyRef kek, uint8_t *out,
                                size_t *out_len);

/*
 * Imports `blob` = KW_kek(H ‖ k) (len 32 or 48, the HDS_Key_Wrap format) under the key behind
 * `kek`, which must carry HDS_USAGE_UNWRAP. Any KEK length is accepted. k stays in shares
 * end to end and lands in a fresh slot as ê; alg and usage come from H, which the KW integrity
 * check authenticates.
 *
 * Returns HDS_OK and writes *out; HDS_ERR_INVALID_BLOB (bad length, KW integrity failure, e.g. a
 * wrong KEK, or bad H: no slot is created); HDS_ERR_TABLE_FULL; HDS_ERR_BAD_HANDLE;
 * HDS_ERR_USAGE; HDS_ERR_ARG; HDS_ERR_INTERNAL (RNG failure). *out is written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Key_UnwrapWith(HDS_Engine *engine, HDS_KeyRef kek, const uint8_t *blob,
                                      size_t len, HDS_KeyRef *out);

/* ---- HDS1 import / export, PERSISTENT, SESSION, DEVICE (key-domain §9.2, android.md §6) ----- */

/* HDS_SCOPE_PERSISTENT / HDS_SCOPE_SESSION are in hds_result.h (diversified per build). HDS1 wire
 * bytes: PERSISTENT 0x01 (app tag, CMAC under the data-seed MAC key), SESSION 0x02 (the process's
 * session tag, CMAC under the process's session key: valid only in the process that made it). */
#define HDS_HDS1_LEN_128 48 /* "HDS1" ‖ tag(8) ‖ alg ‖ usage ‖ scope ‖ 0 ‖ ê(16) ‖ CMAC(16) */
#define HDS_HDS1_LEN_256 64 /* the same with ê(32) */
/* DEVICE (wire 0x03, docs/harden.md §4): the HDS1 header with the app tag, a 16-byte nonce, then
 * field = ê ⊕ KDF(d_sec, "hades/device-pad/v1", nonce, 8·|ê|) and the AES-CMAC under
 * k_dev = KDF(d_sec, "hades/device-mac/v1", ∅, 128). Valid only on an engine bound to the same d_sec. */
#define HDS_HDS1_DEV_LEN_128 64 /* "HDS1" ‖ tag(8) ‖ alg ‖ usage ‖ 0x03 ‖ 0 ‖ nonce(16) ‖ field(16) ‖ CMAC(16) */
#define HDS_HDS1_DEV_LEN_256 80 /* the same with field(32) */

/*
 * Model B import (key-domain §9.2, design.md §5): `blob` is an HDS1 blob, len 48 / 64 (AES-128 /
 * AES-256, PERSISTENT or SESSION) or 64 / 80 (AES-128 / AES-256, DEVICE), produced for this app's
 * data seed (generator / hades-keytool, or HDS_Key_Export). The public scope byte (blob[14]) selects
 * the layout and the expected tag and MAC key: 0x02 → this process's session tag and key, 0x03 →
 * the app tag and the bound device MAC key, anything else → the app tag and the data-seed MAC key.
 * The magic, the tag, alg vs length, the usage bits (nonzero, none unknown), scope ∈ {0x01, 0x02,
 * 0x03}, reserved = 0 and the AES-CMAC are all checked, with one decision. ê is stored as-is (a
 * DEVICE blob's field is unpadded first); nothing is decoded. A SESSION blob from another process
 * (or a fork() child of this one) fails, and so does a DEVICE blob under another device secret.
 *
 * Returns HDS_OK and writes *out; HDS_ERR_INVALID_BLOB (any check failed, or a DEVICE blob on an
 * engine not bound to a device secret: no slot is created); HDS_ERR_TABLE_FULL; HDS_ERR_ARG; HDS_ERR_INTERNAL (RNG failure). *out is written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Key_Import(HDS_Engine *engine, const uint8_t *blob, size_t len,
                                  HDS_KeyRef *out);

/*
 * Exports the key behind `key` as an HDS1 blob of this app (key-domain §9.2). `key` must carry
 * HDS_USAGE_EXPORT; `scope` is HDS_SCOPE_PERSISTENT, HDS_SCOPE_SESSION or HDS_SCOPE_DEVICE (the
 * engine must then be bound to a device secret). The blob keeps the key's alg and usage, carries ê
 * (DEVICE: ê padded under a fresh nonce; never the clear key) and is MACed through the masked
 * cipher. *out_len is the capacity of out on entry and the blob length on HDS_OK (48 / 64, DEVICE
 * 64 / 80).
 *
 * Returns HDS_OK; HDS_ERR_ARG (NULL, unknown scope, capacity); HDS_ERR_BAD_HANDLE; HDS_ERR_USAGE
 * (no EXPORT, or DEVICE on an unbound engine); HDS_ERR_INTERNAL (RNG failure). out and *out_len are
 * written only on HDS_OK.
 */
HDS_API HDS_Result HDS_Key_Export(HDS_Engine *engine, HDS_KeyRef key, uint32_t scope, uint8_t *out,
                                  size_t *out_len);

/* Zeroizes the slot and invalidates every ref to it. Returns HDS_OK or HDS_ERR_BAD_HANDLE. */
HDS_API HDS_Result HDS_Key_Release(HDS_Engine *engine, HDS_KeyRef ref);

/* ---- AES-GCM over a handle (key-domain §8, NIST SP 800-38D) -------------------------------- */

/* HDS_MODE_AES_GCM is in hds_result.h (diversified per build). */
#define HDS_GCM_IV_LEN 12  /* 96-bit IV only */
#define HDS_GCM_TAG_LEN 16 /* 128-bit tag only */

typedef struct {
    uint32_t mode;                /* HDS_MODE_AES_GCM */
    uint8_t iv[HDS_GCM_IV_LEN];   /* encrypt: written by the engine; decrypt: read */
    const uint8_t *aad;           /* may be NULL when aad_len == 0 */
    size_t aad_len;               /* ≤ 2⁶¹ − 1 */
} HDS_CipherParams;

/*
 * GCM-AE (§7.1) under the key behind `ref`, which must carry HDS_USAGE_ENCRYPT. The IV is drawn
 * from the runtime RNG and written to params->iv; the caller cannot choose it (design.md §6).
 * in: len plaintext bytes, len ≤ (2³² − 2)·16 (NULL allowed when len == 0).
 * out: C ‖ T, len + 16 bytes. *out_len is the capacity of out on entry and len + 16 on HDS_OK.
 * in == out is allowed (no partial overlap).
 *
 * SP 800-38D §8.3: each slot allows 2³² encryptions (RBG-based IVs). Past that, encrypt returns
 * HDS_ERR_USAGE with out zeroed and no IV drawn; decrypt is unaffected. The count is per slot
 * (android.md §7): it restarts when the key is loaded into a new slot.
 *
 * Returns HDS_OK; HDS_ERR_ARG (NULL, wrong mode, capacity, length limits); HDS_ERR_BAD_HANDLE;
 * HDS_ERR_USAGE (missing ENCRYPT, or the invocation cap; out zeroed); HDS_ERR_INTERNAL (RNG
 * failure; out zeroed).
 */
HDS_API HDS_Result HDS_Cipher_Encrypt(HDS_Engine *engine, HDS_KeyRef ref, HDS_CipherParams *params,
                                      const uint8_t *in, size_t len, uint8_t *out, size_t *out_len);

/*
 * GCM-AD (§7.2) under the key behind `ref`, which must carry HDS_USAGE_DECRYPT.
 * in: C ‖ T, len ≥ 16 bytes. out: P, len − 16 bytes (NULL allowed when that is 0). *out_len is
 * the capacity on entry and len − 16 on HDS_OK. The tag is checked before any plaintext is
 * produced. in == out is allowed (no partial overlap).
 *
 * Returns HDS_OK; HDS_ERR_AUTH (tag mismatch: out zeroed, *out_len untouched); HDS_ERR_ARG;
 * HDS_ERR_BAD_HANDLE; HDS_ERR_USAGE; HDS_ERR_INTERNAL (RNG failure; out zeroed).
 */
HDS_API HDS_Result HDS_Cipher_Decrypt(HDS_Engine *engine, HDS_KeyRef ref,
                                      const HDS_CipherParams *params, const uint8_t *in, size_t len,
                                      uint8_t *out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_ENGINE_H */
