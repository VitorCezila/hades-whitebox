/*
 * hds_result.h — result, mode and scope constants of the HDS_ API (docs/key-domain.md §6,
 * docs/design.md §6, docs/android.md §3).
 *
 * Every constant is a random 32-bit value, never 0 or all-ones, and every pair within a set
 * (results, modes, scopes) differs in at least 12 bits (checked by runtime/test/result_codes_test.c).
 * A single bit flip or a skipped `cmp r0, #0` therefore cannot turn a failure into HDS_OK. Code
 * compares ONLY against the named constant, never against zero or with `<`/`>`.
 *
 * With HADES_GENERATED_CONSTS defined, the values come from hds_consts.h, which the generator
 * draws from the per-build code seed (CodeHeaders.kt), so no two apps share them. Otherwise the
 * fixed Phase 2 values below are used: the committed EXAMPLE set for host builds only.
 * Wire bytes (H, HDS1, alg, usage) are a data format and are not here (hds_engine.h).
 */
#ifndef HADES_HDS_RESULT_H
#define HADES_HDS_RESULT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t HDS_Result;

#ifdef HADES_GENERATED_CONSTS
#include "hds_consts.h"
#else
#define HDS_OK               ((HDS_Result)0x9FFAB057u)
#define HDS_ERR_INVALID_BLOB ((HDS_Result)0xC268779Bu) /* wrapped/imported blob rejected; no key created */
#define HDS_ERR_USAGE        ((HDS_Result)0x01FCCE39u) /* key lacks the usage bit the operation needs */
#define HDS_ERR_BAD_HANDLE   ((HDS_Result)0x1583585Fu) /* stale, released, forged or out-of-range ref */
#define HDS_ERR_ARG          ((HDS_Result)0x0F3E6C26u) /* NULL pointer or invalid parameter */
#define HDS_ERR_TABLE_FULL   ((HDS_Result)0x28CCF808u) /* no free key slot */
#define HDS_ERR_INTERNAL     ((HDS_Result)0x14CEE695u) /* RNG failure, bad root/domain at init */
#define HDS_ERR_AUTH         ((HDS_Result)0x9F1D9C0Du) /* GCM tag mismatch; output zeroed */
#define HDS_ERR_NOT_PROVISIONED ((HDS_Result)0xEDB49837u) /* engine has no domain yet (Phase 5 provision) */

/* Every constant above, per set, for the Hamming-distance test. */
#define HDS_RESULT_ALL                                                                  \
    {HDS_OK, HDS_ERR_INVALID_BLOB, HDS_ERR_USAGE, HDS_ERR_BAD_HANDLE, HDS_ERR_ARG,      \
     HDS_ERR_TABLE_FULL, HDS_ERR_INTERNAL, HDS_ERR_AUTH, HDS_ERR_NOT_PROVISIONED}
#define HDS_RESULT_COUNT 9

/* Mode constant: compared exactly (HDS_CipherParams.mode). */
#define HDS_MODE_AES_GCM ((uint32_t)0x5B3C91E6u)
#define HDS_MODE_ALL {HDS_MODE_AES_GCM}
#define HDS_MODE_COUNT 1

/* Scope constants: compared exactly (HDS_Key_Export). HDS1 wire bytes: PERSISTENT 0x01,
 * SESSION 0x02 (android.md §6), DEVICE 0x03 (harden.md §4, step 5.5). */
#define HDS_SCOPE_PERSISTENT ((uint32_t)0x233859E6u)
#define HDS_SCOPE_SESSION    ((uint32_t)0xC5E7A21Bu)
#define HDS_SCOPE_DEVICE     ((uint32_t)0x17208331u)
#define HDS_SCOPE_ALL {HDS_SCOPE_PERSISTENT, HDS_SCOPE_SESSION, HDS_SCOPE_DEVICE}
#define HDS_SCOPE_COUNT 3
#endif /* HADES_GENERATED_CONSTS */

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_RESULT_H */
