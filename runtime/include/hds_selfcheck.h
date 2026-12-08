/*
 * hds_selfcheck.h — the self-check on load (docs/android.md §5.1, §5.2).
 *
 * Internal runtime API, sealed library only (it reads hds_embedded.h). It computes
 *
 *   M = HMAC-SHA-256(k_sc, S_1 ‖ … ‖ S_n)   S_i = memory image [p_vaddr, +p_filesz) of each PT_LOAD
 *                                            of THIS library without PF_W, program-header order
 *   D = SHA-256(out_1 ‖ … ‖ out_7)          the KAT outputs, layout of SelfCheck.kt (216 B)
 *
 * and returns M ‖ D. It never compares either value with anything: the only consumer is the seal
 * unmask of HDS_Engine_Init (§5.3), where a wrong M or D silently gives a garbage E. A failure
 * inside (RNG, a missing segment) just yields another M or D.
 *
 * HADES_TEST_HOOKS (hades_sealed_th only, never shipped; exported there with HDS_API so the harness
 * can dlsym them):
 *   hds_test_selfcheck_corrupt_kat — flips bit 0 of KAT i's output before hashing (row 3.5:
 *                                    "each KAT corrupted → the same silent failure"); 0 = off;
 *   hds_test_selfcheck_override    — the next computations return the given M ‖ D instead (the
 *                                    tamper-sweep negative control); NULL = off;
 *   hds_test_selfcheck_last        — the M ‖ D last COMPUTED (before any override);
 *   hds_test_selfcheck_kat_out     — the output of KAT i of the last computation (before corruption).
 */
#ifndef HADES_HDS_SELFCHECK_H
#define HADES_HDS_SELFCHECK_H

#include <stddef.h>
#include <stdint.h>

#include "hds_engine.h" /* HDS_API */

#ifdef __cplusplus
extern "C" {
#endif

#define HDS_SELFCHECK_MD_LEN 64 /* M ‖ D */
#define HDS_SELFCHECK_KATS 7
#define HDS_SELFCHECK_D_INPUT_LEN 216

/* md = M ‖ D. Always writes all 64 bytes. */
void hds_selfcheck_md(uint8_t md[HDS_SELFCHECK_MD_LEN]);

#ifdef HADES_TEST_HOOKS
HDS_API void hds_test_selfcheck_corrupt_kat(int kat);
HDS_API void hds_test_selfcheck_override(const uint8_t *md);
HDS_API void hds_test_selfcheck_last(uint8_t md[HDS_SELFCHECK_MD_LEN]);
/* Copies KAT `kat` (1..7) into buf (capacity cap); returns its length, or 0 on a bad index/cap. */
HDS_API size_t hds_test_selfcheck_kat_out(int kat, uint8_t *buf, size_t cap);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_SELFCHECK_H */
