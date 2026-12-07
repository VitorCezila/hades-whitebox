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
#define HDS_USAGE_UNWRAP  0x01u
#define HDS_USAGE_DECRYPT 0x02u
#define HDS_USAGE_ENCRYPT 0x04u
#define HDS_USAGE_WRAP    0x08u /* the key may act as a KEK */
#define HDS_USAGE_EXPORT  0x10u /* the key may leave the domain, wrapped */
#define HDS_USAGE_MAC     0x20u
#define HDS_USAGE_ALL     0x3Fu

/* Algorithm byte of H / HDS1. */
#define HDS_ALG_AES128 0x01u
#define HDS_ALG_AES256 0x02u

#define HDS_MAX_KEYS 64

/*
 * Creates an engine over a root blob (HDSR v2, stage C only) and the domain encoding E of the
 * same data seed (HDSE v1). The root is zero-copy: `root_blob` must outlive the engine. E is
 * copied. Returns HDS_OK, HDS_ERR_ARG (NULL pointer) or HDS_ERR_INTERNAL (malformed or non-stage-C
 * root, malformed E, allocation failure); *engine is NULL on failure.
 *
 * Phase 3 replaces the arguments with the root and E embedded in the .so.
 */
HDS_Result HDS_Engine_Init(HDS_Engine **engine, const uint8_t *root_blob, size_t root_len,
                           const uint8_t *domain, size_t domain_len);

/* Zeroizes every slot and E, then frees the engine. NULL is a no-op. */
void HDS_Engine_Free(HDS_Engine *engine);

/*
 * Model A (key-domain §7): `blob` = KW_K(H ‖ k), RFC 3394 under the root key, len 32 (AES-128)
 * or 48 (AES-256). H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00, so the backend authenticates the
 * usage. The key lands in a fresh slot as ê; the clear key is never formed.
 *
 * Returns HDS_OK and writes *out; HDS_ERR_INVALID_BLOB (bad length, KW integrity failure or bad
 * H: no slot is created); HDS_ERR_TABLE_FULL; HDS_ERR_ARG. *out is written only on HDS_OK.
 */
HDS_Result HDS_Key_Unwrap(HDS_Engine *engine, const uint8_t *blob, size_t len, HDS_KeyRef *out);

/* Zeroizes the slot and invalidates every ref to it. Returns HDS_OK or HDS_ERR_BAD_HANDLE. */
HDS_Result HDS_Key_Release(HDS_Engine *engine, HDS_KeyRef ref);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_ENGINE_H */
