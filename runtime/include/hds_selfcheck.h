/*
 * hds_selfcheck.h — the self-check on load (docs/android.md §5.1, §5.2; docs/product.md §4).
 *
 * Internal runtime API, sealed library only (it reads hds_embedded.h). It computes
 *
 *   M      = HMAC-SHA-256(k_sc, S_1 ‖ … ‖ S_n)   S_i = memory image [p_vaddr, +p_filesz) of each
 *                                                PT_LOAD of THIS library without PF_W, in order
 *   D_16   = SHA-256(out_1 ‖ … ‖ out_6)                                  KATs 1–6 (200 B)
 *   D_full = SHA-256(out_1 ‖ … ‖ out_6 ‖ Root''(y) ‖ SHA-256(HDSR))      + KAT 7 on the DELIVERED
 *                                                                        root and its hash (248 B)
 *
 * and returns M ‖ D_16 (the bundle unmask key of HDS_Engine_Init) or M ‖ D_full (the seal v3 key of
 * HDS_Engine_Provision). It never compares any value with anything: a wrong M or D silently gives a
 * garbage root or E. A failure inside (RNG, a missing segment) just yields another M or D.
 *
 * HADES_TEST_HOOKS (hades_sealed_th only, never shipped; exported there with HDS_API so the harness
 * can dlsym them):
 *   hds_test_selfcheck_corrupt_kat — flips bit 0 of KAT i's output before hashing (row 3.5:
 *                                    "each KAT corrupted → the same silent failure"); 0 = off;
 *   hds_test_selfcheck_override    — `md` is 128 bytes, M ‖ D_16 then M ‖ D_full: the next
 *                                    computations return those instead (the tamper-sweep negative
 *                                    control); NULL = off;
 *   hds_test_selfcheck_last        — the M ‖ D_full last COMPUTED (before any override);
 *   hds_test_selfcheck_last16      — the M ‖ D_16 last COMPUTED (before any override);
 *   hds_test_selfcheck_kat_out     — the output of KAT i of the last D_full computation (before
 *                                    corruption).
 */
#ifndef HADES_HDS_SELFCHECK_H
#define HADES_HDS_SELFCHECK_H

#include <stddef.h>
#include <stdint.h>

#include "hds_engine.h" /* HDS_API */
#include "hds_root.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_SELFCHECK_MD_LEN 64 /* M ‖ D */
#define HDS_SELFCHECK_KATS 7
#define HDS_SELFCHECK_D16_INPUT_LEN 200
#define HDS_SELFCHECK_D_INPUT_LEN 248 /* out_1..7 (216) ‖ SHA-256(HDSR) (32) */

/* md = M ‖ D_16. Always writes all 64 bytes. */
void hds_selfcheck_md16(uint8_t md[HDS_SELFCHECK_MD_LEN]);

/* md = M ‖ D_full over the delivered root: `root` bound to `root_blob` + header, `root_blob` the
 * whole HDS_ROOT_BLOB_LEN-byte HDSR file, `y` the 16-byte KAT 7 input. Always writes all 64 bytes. */
void hds_selfcheck_mdfull(const hds_root *root, const uint8_t *root_blob, const uint8_t y[16],
                          uint8_t md[HDS_SELFCHECK_MD_LEN]);

#ifdef HADES_TEST_HOOKS
HDS_API void hds_test_selfcheck_corrupt_kat(int kat);
HDS_API void hds_test_selfcheck_override(const uint8_t *md);
HDS_API void hds_test_selfcheck_last(uint8_t md[HDS_SELFCHECK_MD_LEN]);
HDS_API void hds_test_selfcheck_last16(uint8_t md[HDS_SELFCHECK_MD_LEN]);
/* Copies KAT `kat` (1..7) into buf (capacity cap); returns its length, or 0 on a bad index/cap. */
HDS_API size_t hds_test_selfcheck_kat_out(int kat, uint8_t *buf, size_t cap);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_SELFCHECK_H */
