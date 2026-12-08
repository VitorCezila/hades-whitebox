/*
 * hds_root.h — the white-box AES-128 decryption root (Chow, equivalent inverse cipher).
 *
 * Internal runtime API, not part of the public HDS_ surface (docs/design.md §6). It evaluates
 * Root'(y) = Ê(InvCipher_K(Ê⁻¹(y))) over the tables of a blob in format v2 (docs/table-format.md),
 * following the pipeline of docs/chow-math.md §8: input and output bytes 0..7 are clear, bytes
 * 8..15 are under the domain encoding E (docs/key-domain.md §4), folded into the round-1 and final
 * tables. The key never appears here: it exists only as folded into the tables.
 *
 * Zero-copy: hds_root points into the caller's blob, which must outlive it. This lets the blob
 * live in read-only data (the --emit-c array), where the Phase 3 self-check covers it.
 *
 * No security claim is made by this file. Table lookups use data-dependent addresses by
 * construction (that is the DCA surface measured in Phase 4).
 */
#ifndef HADES_HDS_ROOT_H
#define HADES_HDS_ROOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_ROOT_BLOCK 16
#define HDS_ROOT_HEADER_LEN 16u
#define HDS_ROOT_BODY_LEN 520192u
#define HDS_ROOT_BLOB_LEN (HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_LEN) /* 520,208 */
#define HDS_ROOT_VERSION 2u /* v1 (no Ê, Phase 1) is rejected */

/* Blob stage codes (docs/table-format.md). Only stage C ships; A/B exist for tests. */
#define HDS_ROOT_STAGE_A 1
#define HDS_ROOT_STAGE_B 2
#define HDS_ROOT_STAGE_C 3

/* Holds only a pointer to the tables and the stage code; never key bytes. */
typedef struct {
    const uint8_t *body;
    uint8_t stage;
} hds_root;

/*
 * Validates the header (magic, version == HDS_ROOT_VERSION, stage 1..3, reserved fields, body length, total
 * length) and binds `root` to the blob's tables. Returns 0 on success, -1 on any malformed blob
 * (single error code; `root` is left cleared). The caller that ships production tables (Phase 3
 * engine init) must additionally require root->stage == HDS_ROOT_STAGE_C.
 */
int hds_root_init(hds_root *root, const uint8_t *blob, size_t len);

/*
 * The sealed path (docs/android.md §4): binds `root` to a stage C body of HDS_ROOT_BODY_LEN bytes
 * with no header check, so a tampered header cannot turn into an early, distinct failure. The
 * generator guarantees stage C for the embedded array; the self-check covers its bytes.
 */
void hds_root_bind_unchecked(hds_root *root, const uint8_t *body);

/* One block through Root' (bytes 8..15 of `in` and `out` under Ê). `in` and `out` may alias. */
void hds_root_decrypt_block(const hds_root *root, const uint8_t in[HDS_ROOT_BLOCK],
                            uint8_t out[HDS_ROOT_BLOCK]);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_ROOT_H */
