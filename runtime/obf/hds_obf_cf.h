/*
 * hds_obf_cf.h — per-build control-flow obfuscation material for the critical routines
 * (docs/harden.md §8b, step 5.8b).
 *
 * This committed file is the DEFAULT. It is the IDENTITY configuration (HDS_CF_ACTIVE 0): the
 * dispatcher state numbers are the plain block indices, the value barrier is a no-op, and the
 * split constants are the constants themselves. So the flattened `switch` dispatchers in the
 * runtime (hds_domain.c, hds_engine.c, hds_root.c, hds_engine_embedded.c) collapse to the ordinary
 * straight-line code — this build is the `hades_sealed_noobf` control, the static time-to-locate
 * baseline (docs/harden.md §11 row 5.8b).
 *
 * The generator emits a per-code-seed override of the same shape (same macro names, same routine
 * block counts) with HDS_CF_ACTIVE 1, shuffled state numbers drawn from DRBG(code_seed,
 * "hades/obf/v1"), live value barriers and split constants. The build puts the generated header on
 * the include path BEFORE runtime/obf (via HADES_CODE_HEADERS_DIR, or HADES_GEN_DIR in the plugin),
 * so it shadows this one, exactly as hds_consts.h / hds_symbols.h / hds_obf.h do (docs/android.md
 * §3). The shipped library carries the per-seed flattened dispatchers.
 *
 * The transform is semantics-preserving: the obfuscated shipped build and this identity control
 * produce byte-identical outputs (the §11 negative control). No security claim is made by this
 * file (CLAUDE.md §1): flattening raises the cost of LOCATING the routine; the attack suite
 * (time-to-locate, shipped vs noobf) is the oracle for how much.
 *
 * Mechanism. Each critical routine is written in runtime/src as a flattened dispatcher
 *   uint32_t st = HDS_CF_BARRIER(HDS_CF_<R>_S0);
 *   for (;;) switch (st) { case HDS_CF_<R>_S0: ...; st = HDS_CF_<R>_S1; break; ... }
 * The state numbers HDS_CF_<R>_S<i> are distinct constants. In the per-seed header they are a
 * shuffled, well-separated draw and every `st = ...` passes through HDS_CF_BARRIER, so the compiler
 * cannot recover the linear order and must keep the dispatcher. The dead labels HDS_CF_<R>_D<j> are
 * state numbers the real flow never assigns to `st`; the compiler cannot prove `st` never equals
 * them (it comes through the barrier), so the plausible-looking dead cases survive. In this identity
 * default HDS_CF_BARRIER is the identity, so `st` is a small compile-time constant at each step and
 * the dead cases are provably unreachable — the optimizer removes the dispatcher.
 */
#ifndef HADES_HDS_OBF_CF_H
#define HADES_HDS_OBF_CF_H

#include <stdint.h>

/* 0 = identity (this committed default). The generator emits 1. */
#define HDS_CF_ACTIVE 0

/* Value barrier on the dispatcher state word: when active, forces the value through a register so
 * the compiler can no longer recover the linear order (the same device as root_vbarrier in
 * hds_root.c). A no-op when inactive, and on a non-GNU compiler. */
#if HDS_CF_ACTIVE && (defined(__GNUC__) || defined(__clang__))
static inline uint32_t hds_cf_barrier(uint32_t v) {
    __asm__ __volatile__("" : "+r"(v));
    return v;
}
#else
static inline uint32_t hds_cf_barrier(uint32_t v) { return v; }
#endif
#define HDS_CF_BARRIER(v) hds_cf_barrier((uint32_t)(v))

/* A plausible-but-inert operation for a dead case body, over a scratch accumulator that never
 * reaches an output. `acc` and `st` are in scope at the dispatcher. */
#define HDS_CF_DEAD(acc) ((acc) = (uint8_t)(((acc) << 1) ^ ((acc) >> 3) ^ 0x6bu))

/* --- Per-routine dispatcher state numbers (identity: S<i> = i; dead labels distinct and high). ---
 * Block counts are normative and append-only; they match CodeHeaders.OBF_CF_ROUTINES.
 *  DOM  hds_domain_to_shares / _rr      4 states, 2 dead
 *  DFS  hds_domain_from_shares          2 states, 1 dead
 *  VFY  hds1_verify_decoyed             4 states, 2 dead
 *  ENC  encode_via_shares               4 states, 1 dead
 *  DFA  hds_root anti-DFA fold          3 states, 1 dead
 *  SEAL HDS_Engine_Provision unmask     5 states, 1 dead
 */
#define HDS_CF_DOM_S0 0x00000000u
#define HDS_CF_DOM_S1 0x00000001u
#define HDS_CF_DOM_S2 0x00000002u
#define HDS_CF_DOM_S3 0x00000003u
#define HDS_CF_DOM_D0 0xD0000000u
#define HDS_CF_DOM_D1 0xD0000001u

#define HDS_CF_DFS_S0 0x00000000u
#define HDS_CF_DFS_S1 0x00000001u
#define HDS_CF_DFS_D0 0xD1000000u

#define HDS_CF_VFY_S0 0x00000000u
#define HDS_CF_VFY_S1 0x00000001u
#define HDS_CF_VFY_S2 0x00000002u
#define HDS_CF_VFY_S3 0x00000003u
#define HDS_CF_VFY_D0 0xD2000000u
#define HDS_CF_VFY_D1 0xD2000001u

#define HDS_CF_ENC_S0 0x00000000u
#define HDS_CF_ENC_S1 0x00000001u
#define HDS_CF_ENC_S2 0x00000002u
#define HDS_CF_ENC_S3 0x00000003u
#define HDS_CF_ENC_D0 0xD3000000u

#define HDS_CF_DFA_S0 0x00000000u
#define HDS_CF_DFA_S1 0x00000001u
#define HDS_CF_DFA_S2 0x00000002u
#define HDS_CF_DFA_D0 0xD4000000u

#define HDS_CF_SEAL_S0 0x00000000u
#define HDS_CF_SEAL_S1 0x00000001u
#define HDS_CF_SEAL_S2 0x00000002u
#define HDS_CF_SEAL_S3 0x00000003u
#define HDS_CF_SEAL_S4 0x00000004u
#define HDS_CF_SEAL_D0 0xD5000000u

/* Split constant: the seal KDF label "hades/seal/v2" (hds_engine_embedded.c), stored as two halves
 * A, B with A ^ B == the label, joined into a local buffer at the point of use so the cleartext
 * label is not a contiguous constant in the per-seed image. Identity default: A = 0, B = label. */
#define HDS_CF_SEAL_LABEL_LEN 13
__attribute__((unused)) static const uint8_t hds_cf_seal_label_a[HDS_CF_SEAL_LABEL_LEN] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
__attribute__((unused)) static const uint8_t hds_cf_seal_label_b[HDS_CF_SEAL_LABEL_LEN] = {
    'h', 'a', 'd', 'e', 's', '/', 's', 'e', 'a', 'l', '/', 'v', '2',
};

#endif /* HADES_HDS_OBF_CF_H */
