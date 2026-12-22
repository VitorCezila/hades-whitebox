/*
 * hds_obf.h — per-build obfuscation material for the critical routines (docs/harden.md §8).
 *
 * This committed file is the DEFAULT, used by the ordinary host build and by any build with no
 * code-seed headers. The generator emits a per-code-seed override of the same shape (same macro
 * names, HDS_OBF_DECOY_MAX, two [HDS_OBF_DECOY_MAX][16] arrays), written into the code-seed header
 * directory, which the build puts on the include path BEFORE runtime/obf, so it shadows this one
 * (as hds_consts.h / hds_symbols.h do, docs/android.md §3). The default decoy keys below are
 * example values, explicitly not secret; the generator draws real per-build ones from the code
 * seed (DRBG "hades/obf/decoy/v1").
 *
 * 5.8a — HDS1 verify decoys. HDS1 import validates a blob by folding the two Boolean shares of the
 * masked AES-CMAC tag (docs/key-domain.md §9.2); a memory trace that reads that one pair recovers
 * the tag (attack 4.7). To hide which pair is real, import also computes HDS_OBF_DECOYS genuine
 * CMAC share pairs under fixed decoy keys, by the same hds_cmacm_shares path. Each decoy key is
 * fixed per build, so each decoy pair's XOR is a constant per blob — the exact property the 4.7
 * extractor keys on — and the pairs are indistinguishable by shape. Only the real pair decides the
 * result (hds_engine.c). The decoy keys rest only as ê (encoded at provision through the delivered
 * domain E, like any key); the raw split halves are joined and wiped there.
 *
 * Each raw decoy key k_i (16 bytes) is stored as two halves a_i, b_i with k_i = a_i ⊕ b_i, so no
 * raw key is a contiguous constant in the image.
 *
 * No security claim is made by this file (CLAUDE.md §1): decoys raise the forgery-oracle cost; the
 * attack suite (4.7 re-run on the shipped vs the nodecoy control) is the oracle for how much.
 */
#ifndef HADES_HDS_OBF_H
#define HADES_HDS_OBF_H

#include <stdint.h>

/* The number of decoy keys the arrays below hold. The active count HDS_OBF_DECOYS may be set lower
 * on the command line (the nodecoy attack control passes -DHDS_OBF_DECOYS=0); it never exceeds MAX. */
#define HDS_OBF_DECOY_MAX 7
#ifndef HDS_OBF_DECOYS
#define HDS_OBF_DECOYS HDS_OBF_DECOY_MAX
#endif

#define HDS_OBF_R16(x) {x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x}

/* Example split halves: a_i ≡ 0x3c, b_i ≡ (0xc1 + i) ⊕ 0x3c, so k_i ≡ (0xc1 + i) (16 equal bytes,
 * distinct per i). Not secret; the generator overrides them per build. */
__attribute__((unused)) static const uint8_t hds_obf_decoy_a[HDS_OBF_DECOY_MAX][16] = {
    HDS_OBF_R16(0x3c), HDS_OBF_R16(0x3c), HDS_OBF_R16(0x3c), HDS_OBF_R16(0x3c),
    HDS_OBF_R16(0x3c), HDS_OBF_R16(0x3c), HDS_OBF_R16(0x3c),
};
__attribute__((unused)) static const uint8_t hds_obf_decoy_b[HDS_OBF_DECOY_MAX][16] = {
    HDS_OBF_R16(0xfd), HDS_OBF_R16(0xfe), HDS_OBF_R16(0xff), HDS_OBF_R16(0xf8),
    HDS_OBF_R16(0xf9), HDS_OBF_R16(0xfa), HDS_OBF_R16(0xfb),
};

#undef HDS_OBF_R16

#endif /* HADES_HDS_OBF_H */
