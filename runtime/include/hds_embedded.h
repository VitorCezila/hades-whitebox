/*
 * hds_embedded.h — the data the sealed library embeds (docs/android.md §4, §5; docs/product.md §4).
 *
 * Internal runtime API. Every object is DEFINED in hds_embedded_data.c, which the generator writes
 * per build (`generator embed`, EmbedEmitter.kt) from the CODE seed only into build/; it is never
 * committed. Only the sealed shared library links it; the host static libraries (hades_runtime,
 * hades_runtime_testhooks) do not. Everything is .rodata, so M covers it:
 *
 *   hds_emb_selftest_domain the self-test encoding E_st, an HDSE E body
 *   hds_emb_kat_e           ê_st (under E_st, never the app's E) of the published KAT keys
 *   hds_emb_k_sc            k_sc, the HMAC key of M
 *   hds_emb_package_id      the package ID (public): the context of the bundle mask
 *
 * Since 6.3 (seal v3) the library holds NO root, no root KAT input and no writable seal slot: the
 * root, y and W arrive in the root bundle HDSB v1 (layout below), and HDSE arrives as env_dom.
 * No security claim (android.md §5.4): k_sc is in the image, so M, and with it the bundle mask, can
 * be recomputed by anyone holding the library.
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
#define HDS_EMB_PACKAGE_ID_LEN 16u
#define HDS_SEAL_LEN HDS_DOMAIN_FILE_LEN /* 176: one HDSE v2 file */

/*
 * Root bundle HDSB v1 (docs/product.md §4, docs/table-format.md), little-endian:
 *   0  4  "HDSB"         4  1  version 1     5  1  ABI (public; ignored by the runtime)
 *   6  2  reserved 0     8 16  package ID (public; ignored: the runtime masks with its own)
 *  24  4  body length = HDS_BUNDLE_BODY_LEN
 *  28  …  body ⊕ KDF(M ‖ D_16, "hades/bundle/v1", package ID, 8·|body|)
 * body = HDSR v4 root (header included) ‖ y (16 B) ‖ W (176 B).
 */
#define HDS_BUNDLE_HEADER_LEN 28u
#define HDS_BUNDLE_VERSION 1u
#define HDS_BUNDLE_OFF_Y HDS_ROOT_BLOB_LEN
#define HDS_BUNDLE_OFF_W (HDS_ROOT_BLOB_LEN + HDS_EMB_ROOT_KAT_LEN)
#define HDS_BUNDLE_ROOTY_LEN HDS_BUNDLE_OFF_W /* root ‖ y: the region masked under ctx = ID ‖ h_W */
#define HDS_BUNDLE_BODY_LEN (HDS_ROOT_BLOB_LEN + HDS_EMB_ROOT_KAT_LEN + HDS_SEAL_LEN) /* 758,480 */
#define HDS_BUNDLE_LEN (HDS_BUNDLE_HEADER_LEN + HDS_BUNDLE_BODY_LEN)

extern const uint8_t hds_emb_selftest_domain[HDS_DOMAIN_E_LEN];
extern const uint8_t hds_emb_kat_e[HDS_EMB_KAT_E_LEN];
extern const uint8_t hds_emb_k_sc[HDS_EMB_KSC_LEN];
extern const uint8_t hds_emb_package_id[HDS_EMB_PACKAGE_ID_LEN];

#ifdef __cplusplus
}
#endif

#endif /* HADES_HDS_EMBEDDED_H */
