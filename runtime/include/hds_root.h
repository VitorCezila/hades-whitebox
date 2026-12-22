/*
 * hds_root.h — the white-box AES-128 decryption root (Chow, equivalent inverse cipher).
 *
 * Internal runtime API, not part of the public HDS_ surface (docs/design.md §6). It evaluates
 * Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y))) over the tables of a blob in format v4 (docs/table-format.md),
 * following the pipeline of docs/chow-math.md §8 with the root external-encoding layers of
 * docs/harden.md §2 around it: bytes 0..7 of the input and output are under G = L·x (the input
 * layer removes it before round 1, the output layer re-applies it after T10), bytes 8..15 are under
 * the domain encoding E (docs/key-domain.md §4), folded into the round-1 and final tables. The key
 * never appears here: it exists only as folded into the tables. L is not secret (the A half is
 * public); it is serialized so the KW glue can compute G(C_0) and L·t over public values.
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

/* v1/v2 body (docs/chow-math.md §9): nine rounds + T10, packed XOR tables. */
#define HDS_ROOT_BODY_V12_LEN 520192u

/* Root external-encoding layers, appended in v3 (docs/harden.md §2). Offsets are within the body. */
#define HDS_ROOT_G_MATRIX_LEN (64u * 8u)         /* L, 64 rows × u64 = 512 */
#define HDS_ROOT_G_SLICE_LEN (8u * 256u * 8u)    /* GI or GO: 8 tables × 256 × u64 = 16,384 */
#define HDS_ROOT_G_TREE_NODE_LEN (16u * 128u)    /* one 64-bit XOR node = 16 nibble tables = 2,048 */
#define HDS_ROOT_G_TREE_LEN (7u * HDS_ROOT_G_TREE_NODE_LEN) /* 14,336 */
#define HDS_ROOT_OFF_G HDS_ROOT_BODY_V12_LEN
#define HDS_ROOT_OFF_GI (HDS_ROOT_OFF_G + HDS_ROOT_G_MATRIX_LEN)
#define HDS_ROOT_OFF_INTREE (HDS_ROOT_OFF_GI + HDS_ROOT_G_SLICE_LEN)
#define HDS_ROOT_OFF_GO (HDS_ROOT_OFF_INTREE + HDS_ROOT_G_TREE_LEN)
#define HDS_ROOT_OFF_OUTTREE (HDS_ROOT_OFF_GO + HDS_ROOT_G_SLICE_LEN)

#define HDS_ROOT_BODY_V3_LEN (HDS_ROOT_OFF_OUTTREE + HDS_ROOT_G_TREE_LEN) /* 582,144 */

/* Anti-DFA duplicate P' (v4, docs/harden.md §7): rounds 7..9 (same layout as the main rounds),
 * then T10'. Appended after the v3 layers. */
#define HDS_ROOT_ROUND_LEN 57344u                /* Tyi + X1 + MBL + X2 */
#define HDS_ROOT_T10_LEN 4096u
#define HDS_ROOT_DUP_FIRST_ROUND 7u              /* P and P' share rounds 1..6 */
#define HDS_ROOT_DUP_ROUNDS 3u
#define HDS_ROOT_OFF_DUP HDS_ROOT_BODY_V3_LEN
#define HDS_ROOT_OFF_DUP_T10 (HDS_ROOT_OFF_DUP + HDS_ROOT_DUP_ROUNDS * HDS_ROOT_ROUND_LEN)
#define HDS_ROOT_DUP_LEN (HDS_ROOT_DUP_ROUNDS * HDS_ROOT_ROUND_LEN + HDS_ROOT_T10_LEN) /* 176,128 */

#define HDS_ROOT_BODY_LEN (HDS_ROOT_BODY_V3_LEN + HDS_ROOT_DUP_LEN)   /* 758,272 */
#define HDS_ROOT_BLOB_LEN (HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_LEN)   /* 758,288 */
#define HDS_ROOT_VERSION 4u /* v1 (no Ê), v2 (no G) and v3 (no anti-DFA duplicate) are rejected */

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

/*
 * One block through Root'' (bytes 0..7 under G, bytes 8..15 under Ê). `in` and `out` may alias.
 * Anti-DFA (docs/harden.md §7): rounds 7..10 run twice, over the main tables (P) and the duplicate
 * (P'), from the shared round-6 state. Both T10 outputs sit under the same external encoding; any
 * difference contaminates the result with fresh random bytes, branch-free. A fault therefore gives
 * a non-deterministic wrong output, never an error (CLAUDE.md §2). No security claim: the number is
 * the 5.7 attack measurement.
 */
void hds_root_decrypt_block(const hds_root *root, const uint8_t in[HDS_ROOT_BLOCK],
                            uint8_t out[HDS_ROOT_BLOCK]);

#ifdef HADES_TEST_HOOKS
/*
 * Test-only transient fault (root_fault_test): on the next block calls, XOR `xor_val` into state
 * byte `byte` at the INPUT of round `round` (1..10, 10 = T10) of path `path` (0 = P, 1 = P',
 * 2 = both alike; for round <= 6 the state is shared and `path` is ignored). xor_val = 0 clears it.
 */
void hds_test_root_fault(unsigned path, unsigned round, unsigned byte, uint8_t xor_val);
#endif

/*
 * Applies the external encoding G = L·x to an 8-byte value: out8 = L · in8, with in8/out8 the A
 * half as a GF(2)^64 vector (bit 0 = LSB, byte 0 first). L is read from the blob's v3 section. The
 * KW glue uses this to form G(C_0) and L·t over public values (docs/harden.md §2). `in8`/`out8` may
 * alias. Reads nothing key-dependent.
 */
void hds_root_apply_g(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]);

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_ROOT_H */
