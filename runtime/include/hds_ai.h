/*
 * hds_ai.h — anti-instrumentation probes (docs/harden.md §9, step 5.9). Internal runtime API.
 *
 * Two probes, folded into one detection word z ∈ {0x00, 0xFF}:
 *   t  debugger: TracerPid of /proc/thread-self/status, read by inline openat/read/close syscalls on
 *      x86_64/aarch64 Linux (libc elsewhere). Non-zero, or any open/read/parse failure, gives 0xFF
 *      (fail-closed, decided 2026-12-22). No /proc (the Windows dev box): t = 0.
 *   p  hooks: the first HDS_AI_PB bytes of each guarded routine, compared by an OR fold (no branch)
 *      with a snapshot taken once per process at the first engine allocation (hds_ai_arm). A hook
 *      written before that is outside this probe: it changes M, so the seal already fails
 *      (docs/android.md §5.3).
 * z = t | p is computed at the entry of every public operation (hds_ai_probe) into a thread-local
 * word and read only by the two fold points: the masked-core key load (hds_maes_init_common:
 * s1 ← s1 ⊕ (z & g), g fresh) and the root's anti-DFA fold (µ ← µ | z). A detection therefore gives
 * silent, non-deterministic garbage through the ordinary failure paths; nothing throws and no result
 * code tells it apart (CLAUDE.md §2).
 *
 * HADES_AI_CTL_OFF (test-only attack control, hades_sealed_noai, never shipped): both probes run and
 * z is computed, then forced to 0 at the fold points.
 *
 * No security claim (CLAUDE.md §1): memory reads, hooks past the guarded bytes, Stalker-style
 * tracing, a patched check plus re-seal, or an overwritten snapshot/word are not detected.
 */
#ifndef HADES_HDS_AI_H
#define HADES_HDS_AI_H

#include <stddef.h>
#include <stdint.h>

#include "hds_engine.h" /* HDS_API */

#ifdef __cplusplus
extern "C" {
#endif

/* Bytes compared at the start of each guarded routine (an x86_64 or arm64 inline hook rewrites at
 * most 16). */
#define HDS_AI_PB 32u

/* Guarded routines are kept out of line, so the copy whose bytes are checked is the one that runs. */
#if defined(__GNUC__) || defined(__clang__)
#define HDS_AI_GUARDED __attribute__((noinline))
#else
#define HDS_AI_GUARDED
#endif

/* Takes the prologue snapshot, once per process. Called on every engine allocation. */
void hds_ai_arm(void);

/* Runs both probes and stores z for this thread. Called at the entry of every public operation. */
void hds_ai_probe(void);

/* This thread's z (0x00 or 0xFF) as seen by a fold point; 0 under HADES_AI_CTL_OFF. */
uint8_t hds_ai_word(void);

#ifdef HADES_TEST_HOOKS
/* Number of guarded routines. */
HDS_API unsigned hds_test_ai_count(void);
/* Flips one snapshot byte of guarded routine i (a stand-in for a prologue rewrite); i out of range
 * restores the snapshot to the live code bytes. */
HDS_API void hds_test_ai_corrupt_snapshot(unsigned i);
/* z as last computed by hds_ai_probe on this thread, before the HADES_AI_CTL_OFF override. */
HDS_API uint8_t hds_test_ai_last_raw(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_AI_H */
