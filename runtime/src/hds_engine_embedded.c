/*
 * hds_engine_embedded.c — the shipped, argument-free HDS_Engine_Init (docs/android.md §4, §5.3).
 * Sealed library only (HADES_EMBEDDED); see hds_engine.h.
 *
 *   md        = M ‖ D                                 (hds_selfcheck_md, §5.1, §5.2)
 *   HDSE_used = W ⊕ KDF(md, "hades/seal/v1", ∅, 8·176)  (W = hds_emb_seal, written by the sealer)
 *   E, app tag, ê_mac ← body of HDSE_used, read as it is (hds_domain_load_raw)
 *
 * There is no compare and no branch on md or on HDSE_used. On an untouched library whose KATs pass,
 * HDSE_used is the build's HDSE; otherwise it is a pseudorandom string and the engine silently runs
 * under a garbage E: Model A unwraps then fail the H check, imports fail the MAC, and GCM gives
 * wrong output or AUTH, exactly as for a bad input. The root is bound without its header check for
 * the same reason. HDSE_used, md and the mask are wiped before returning.
 *
 * No security claim (android.md §5.4): an attacker who re-seals, or reads E from the heap under a
 * debugger, defeats this. Phase 4 measures.
 */
#ifdef HADES_EMBEDDED

#include <string.h>

#include "hds_domain.h"
#include "hds_embedded.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_root.h"
#include "hds_selfcheck.h"
#include "hds_sha256.h"

static const uint8_t SEAL_LABEL[13] = {'h', 'a', 'd', 'e', 's', '/', 's', 'e', 'a', 'l', '/', 'v', '1'};

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

HDS_Result HDS_Engine_Init(HDS_Engine **engine) {
    uint8_t md[HDS_SELFCHECK_MD_LEN], mask[HDS_SEAL_LEN], hdse[HDS_SEAL_LEN];
    hds_root root;
    hds_domain dom;
    HDS_Result res;
    size_t i;

    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;

    hds_root_bind_unchecked(&root, hds_emb_root + HDS_ROOT_HEADER_LEN);
    hds_selfcheck_md(md);
    if (hds_kdf_hmac_sha256(md, sizeof md, SEAL_LABEL, sizeof SEAL_LABEL, NULL, 0, mask, sizeof mask) != 0) {
        memset(mask, 0, sizeof mask); /* unreachable for these fixed lengths */
    }
    for (i = 0; i < HDS_SEAL_LEN; i++) hdse[i] = (uint8_t)(hds_emb_seal[i] ^ mask[i]);
    hds_domain_load_raw(&dom, hdse + HDS_DOMAIN_HEADER_LEN);
    res = hds_engine_init_bound(engine, &root, &dom);

    wipe(md, sizeof md);
    wipe(mask, sizeof mask);
    wipe(hdse, sizeof hdse);
    wipe(&dom, sizeof dom);
    return res;
}

#else
/* ISO C forbids an empty translation unit. */
typedef int hds_engine_embedded_unused;
#endif
