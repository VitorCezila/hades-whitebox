/*
 * hds_engine_embedded.c — the shipped, argument-free init + domain provisioning (docs/android.md
 * §4, §5.3; docs/harden.md §3). Sealed library only (HADES_EMBEDDED); see hds_engine.h.
 *
 * HDS_Engine_Init binds the embedded root and creates an UNPROVISIONED engine. It runs no self-check
 * and holds no domain: HDSE has left the image (Phase 5). Every operation on an unprovisioned engine
 * returns HDS_ERR_NOT_PROVISIONED.
 *
 * HDS_Engine_Provision(engine, env_dom) unwraps the backend's domain envelope through the root
 * (hds_engine_unwrap_domain) and, on success, binds the domain under the seal-v2 unmask:
 *
 *   md         = M ‖ D                                              (hds_selfcheck_md, §5.1, §5.2)
 *   HDSE_used  = HDSE_delivered ⊕ W ⊕ KDF(md, "hades/seal/v2", ∅, 8·176)   (W = hds_emb_seal, .data)
 *   E, app tag, ê_mac ← body of HDSE_used, read as it is (hds_domain_load_raw)
 *
 * There is no compare and no branch on md. On an untouched library whose KATs pass, W = KDF(M_exp ‖
 * D_exp, …) cancels KDF(md, …) and HDSE_used is the backend's HDSE; otherwise HDSE_used is a
 * pseudorandom string and the engine silently runs under a garbage E (Model A then fails the H
 * check, imports fail the MAC, GCM gives wrong output or AUTH — exactly as for a bad input). The
 * root is bound without its header check for the same reason. All temporaries are wiped.
 *
 * A bad env_dom (wrong length, KW integrity failure, or a non-domain envelope) returns
 * HDS_ERR_INVALID_BLOB and leaves the engine unprovisioned — that is input validation, not tamper
 * detection. No security claim (android.md §5.4, harden.md §3): an attacker who re-seals, or reads
 * E from the heap after provisioning, defeats this. Phase 4/5.10 measure.
 */
#ifdef HADES_EMBEDDED

#include <string.h>

#include "hds_ai.h"
#include "hds_domain.h"
#include "hds_embedded.h"
#include "hds_engine.h"
#include "hds_engine_internal.h"
#include "hds_obf_cf.h"
#include "hds_root.h"
#include "hds_selfcheck.h"
#include "hds_sha256.h"

/* The seal KDF label "hades/seal/v2" is reconstructed at its point of use from the split halves of
 * hds_obf_cf.h, so the per-seed image holds no contiguous copy (docs/harden.md §8b). The identity
 * default halves give exactly these bytes. */

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

HDS_AI_GUARDED HDS_Result HDS_Engine_Init(HDS_Engine **engine) {
    hds_root root;
    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    hds_root_bind_unchecked(&root, hds_emb_root + HDS_ROOT_HEADER_LEN);
    return hds_engine_init_unprovisioned(engine, &root);
}

HDS_AI_GUARDED HDS_Result HDS_Engine_Provision(HDS_Engine *engine, const uint8_t *env, size_t len) {
    uint8_t hdse_deliv[HDS_DOMAIN_FILE_LEN]; /* the clear HDSE the backend delivered (176 B) */
    uint8_t md[HDS_SELFCHECK_MD_LEN], mask[HDS_SEAL_LEN], hdse_used[HDS_SEAL_LEN];
    uint8_t seal_label[HDS_CF_SEAL_LABEL_LEN];
    hds_domain dom;
    HDS_Result res = HDS_ERR_INTERNAL;
    size_t i;
    uint8_t cf_acc = 0;
    uint32_t st;

    hds_ai_probe(); /* docs/harden.md §9: z for the unwrap, the KATs and the seal unmask */
    if (engine == NULL || env == NULL) return HDS_ERR_ARG;

    /* Flattened dispatcher (docs/harden.md §8b; states HDS_CF_SEAL_*): S0 unwraps the delivered
     * HDSE, S1 recomputes the seal mask (KDF over the self-check digest, label joined from its
     * split halves), S2 unmasks HDSE, S3 loads E and provisions, S4 wipes and returns. */
    st = HDS_CF_BARRIER(HDS_CF_SEAL_S0);
    for (;;) {
        int cf_stop = 0;
        switch (st) {
        case HDS_CF_SEAL_S0:
            res = hds_engine_unwrap_domain(engine, env, len, hdse_deliv);
            if (res != HDS_OK) return res; /* bad env_dom: the engine stays unprovisioned, no wipe */
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S1);
            break;
        case HDS_CF_SEAL_S1:
            hds_selfcheck_md(md);
            for (i = 0; i < HDS_CF_SEAL_LABEL_LEN; i++) {
                seal_label[i] = (uint8_t)(hds_cf_seal_label_a[i] ^ hds_cf_seal_label_b[i]);
            }
            if (hds_kdf_hmac_sha256(md, sizeof md, seal_label, sizeof seal_label, NULL, 0, mask,
                                    sizeof mask) != 0) {
                memset(mask, 0, sizeof mask); /* unreachable for these fixed lengths */
            }
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S2);
            break;
        case HDS_CF_SEAL_S2:
            for (i = 0; i < HDS_SEAL_LEN; i++) {
                hdse_used[i] = (uint8_t)(hdse_deliv[i] ^ hds_emb_seal[i] ^ mask[i]);
            }
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S3);
            break;
        case HDS_CF_SEAL_S3:
            hds_domain_load_raw(&dom, hdse_used + HDS_DOMAIN_HEADER_LEN);
            res = hds_engine_set_provisioned(engine, &dom);
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S4);
            break;
        case HDS_CF_SEAL_S4:
            cf_stop = 1;
            break;
        case HDS_CF_SEAL_D0:
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S4);
            break;
        default:
            st = HDS_CF_BARRIER(HDS_CF_SEAL_S4); /* fail-closed */
            break;
        }
        if (cf_stop) break;
    }

    wipe(hdse_deliv, sizeof hdse_deliv);
    wipe(md, sizeof md);
    wipe(mask, sizeof mask);
    wipe(hdse_used, sizeof hdse_used);
    wipe(seal_label, sizeof seal_label);
    wipe(&dom, sizeof dom);
    return res;
}

#else
/* ISO C forbids an empty translation unit. */
typedef int hds_engine_embedded_unused;
#endif
