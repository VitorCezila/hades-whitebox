/*
 * hds_embedded.h — the data the sealed library embeds (docs/android.md §4, §5).
 *
 * Internal runtime API. Every object is DEFINED in hds_embedded_data.c, which the generator writes
 * per build (`generator embed`, EmbedEmitter.kt) into build/; it is never committed. Only the sealed
 * shared library links it; the host static libraries (hades_runtime, hades_runtime_testhooks) do
 * not.
 *
 *   hds_emb_root            HDSR v3 stage C root, header included (.rodata, zero-copy)
 *   hds_emb_selftest_domain the self-test encoding E_st, an HDSE E body (.rodata)
 *   hds_emb_kat_e           ê_st (under E_st, never the app's E) of the published KAT keys (.rodata)
 *   hds_emb_root_kat_in     y, the input of the root KAT (.rodata)
 *   hds_emb_k_sc            k_sc, the HMAC key of M (.rodata, so M covers it)
 *   hds_emb_seal            W = KDF(M_exp ‖ D_exp, "hades/seal/v2", ∅, 8·176), a pure mask with NO
 *                           HDSE (docs/harden.md §3), WRITABLE (.data): the sealer overwrites the
 *                           compiled-in marker after linking. Not covered by M. HDS_Engine_Provision
 *                           uses it to unmask the backend-delivered HDSE, entangled with M ‖ D.
 *
 * HDSE is no longer in the image at all (Phase 5): the backend delivers it as env_dom. No security
 * claim (android.md §5.4): k_sc is in the image, so M is a keyed hash anyone holding the library can
 * recompute; W leaks nothing about HDSE.
 */
#ifndef HADES_HDS_EMBEDDED_H
#define HADES_HDS_EMBEDDED_H

#include <stdint.h>

#include "hds_domain.h"
#include "hds_root.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Offsets of the ê_st KAT keys inside hds_emb_kat_e (SelfCheck.KAT_KEYS order). */
#define HDS_EMB_KAT_AES128 0u  /* FIPS-197 C.1 key, 16 B */
#define HDS_EMB_KAT_AES256 16u /* FIPS-197 C.3 key, 32 B */
#define HDS_EMB_KAT_KW 48u     /* RFC 3394 §4.1 KEK, 16 B */
#define HDS_EMB_KAT_CMAC 64u   /* SP 800-38B D.1 key, 16 B */
#define HDS_EMB_KAT_GCM 80u    /* CAVP gcmEncryptExtIV128 case key, 16 B */
#define HDS_EMB_KAT_E_LEN 96u

#define HDS_EMB_ROOT_KAT_LEN 16u
#define HDS_EMB_KSC_LEN 32u
#define HDS_SEAL_LEN HDS_DOMAIN_FILE_LEN /* 176: one HDSE v2 file */

extern const uint8_t hds_emb_root[HDS_ROOT_BLOB_LEN];
extern const uint8_t hds_emb_selftest_domain[HDS_DOMAIN_E_LEN];
extern const uint8_t hds_emb_kat_e[HDS_EMB_KAT_E_LEN];
extern const uint8_t hds_emb_root_kat_in[HDS_EMB_ROOT_KAT_LEN];
extern const uint8_t hds_emb_k_sc[HDS_EMB_KSC_LEN];
extern uint8_t hds_emb_seal[HDS_SEAL_LEN];

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_EMBEDDED_H */
