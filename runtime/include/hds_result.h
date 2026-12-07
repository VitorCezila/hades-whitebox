/*
 * hds_result.h — result codes of the HDS_ API (docs/key-domain.md §6, docs/design.md §6).
 *
 * Every code is a fixed random 32-bit constant, never 0 or all-ones, and every pair differs in
 * at least 12 bits (checked by runtime/test/result_codes_test.c). A single bit flip or a skipped
 * `cmp r0, #0` therefore cannot turn a failure into HDS_OK. Code compares ONLY against the named
 * constant, never against zero or with `<`/`>`.
 *
 * Phase 2: the values are fixed here, drawn once from a CSPRNG. Phase 3: the generator emits this
 * header from the per-build code seed, so no two apps share the constants.
 */
#ifndef HADES_HDS_RESULT_H
#define HADES_HDS_RESULT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t HDS_Result;

#define HDS_OK               ((HDS_Result)0x9FFAB057u)
#define HDS_ERR_INVALID_BLOB ((HDS_Result)0xC268779Bu) /* wrapped/imported blob rejected; no key created */
#define HDS_ERR_USAGE        ((HDS_Result)0x01FCCE39u) /* key lacks the usage bit the operation needs */
#define HDS_ERR_BAD_HANDLE   ((HDS_Result)0x1583585Fu) /* stale, released, forged or out-of-range ref */
#define HDS_ERR_ARG          ((HDS_Result)0x0F3E6C26u) /* NULL pointer or invalid parameter */
#define HDS_ERR_TABLE_FULL   ((HDS_Result)0x28CCF808u) /* no free key slot */
#define HDS_ERR_INTERNAL     ((HDS_Result)0x14CEE695u) /* RNG failure, bad root/domain at init */
#define HDS_ERR_AUTH         ((HDS_Result)0x9F1D9C0Du) /* reserved for step 2.6 (GCM tag mismatch) */

/* Every code above, for the Hamming-distance test. */
#define HDS_RESULT_ALL                                                                  \
    {HDS_OK, HDS_ERR_INVALID_BLOB, HDS_ERR_USAGE, HDS_ERR_BAD_HANDLE, HDS_ERR_ARG,      \
     HDS_ERR_TABLE_FULL, HDS_ERR_INTERNAL, HDS_ERR_AUTH}
#define HDS_RESULT_COUNT 8

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_RESULT_H */
