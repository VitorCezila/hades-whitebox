/*
 * hds_engine_embedded.c — the shipped init from a root bundle + domain provisioning (docs/android.md
 * §4, §5.3; docs/harden.md §3; docs/product.md §4, seal v3). Sealed library only (HADES_EMBEDDED);
 * see hds_engine.h.
 *
 * HDS_Engine_Init(engine, bundle) — the library holds no root:
 *
 *   md16  = M ‖ D_16                                         (hds_selfcheck_md16: M, KATs 1–6)
 *   h_W   = SHA-256(W_s)                         W_s = the stored (masked) last 176 B of the body
 *   W     = W_s ⊕ KDF(md16, "hades/bundle-w/v1", package ID, 8·176)
 *   root ‖ y = (root ‖ y)_s ⊕ KDF(md16, "hades/bundle/v1", package ID ‖ h_W, 8·758,304)
 *   (all in place, on the heap); body = HDSR v4 root ‖ y ‖ W; the root is bound without its header
 *   check. A flipped W_s byte changes h_W, so the whole root ‖ y unmasks to garbage.
 *
 * The package ID is the library's own (hds_emb_package_id, .rodata, under M); the bundle header's
 * package ID and ABI are public and ignored. Only the public structure of the bundle is validated
 * (length, magic, version, reserved, body length): that is input validation, not tamper detection.
 *
 * HDS_Engine_Provision(engine, env_dom) unwraps the backend's domain envelope through the root
 * (hds_engine_unwrap_domain) and, on success, binds the domain under the seal-v3 unmask:
 *
 *   md         = M ‖ D_full     (hds_selfcheck_mdfull: KATs 1–6, KAT 7 = the delivered root on y,
 *                                SHA-256 of the delivered HDSR)
 *   HDSE_used  = HDSE_delivered ⊕ W ⊕ KDF(md, "hades/seal/v3", ∅, 8·176)      (W from the bundle)
 *   E, app tag, ê_mac ← body of HDSE_used, read as it is (hds_domain_load_raw)
 *
 * There is no compare and no branch on md16 or md. On an untouched library with its own bundle
 * whose KATs pass, the masks cancel; otherwise the root and/or HDSE_used are pseudorandom and the
 * engine silently runs under a garbage root or E (Model A then fails the H check, imports fail the
 * MAC, GCM gives wrong output or AUTH — exactly as for a bad input). All temporaries are wiped; the
 * heap body is wiped and freed by HDS_Engine_Free.
 *
 * A bad env_dom (wrong length, KW integrity failure, or a non-domain envelope) returns
 * HDS_ERR_INVALID_BLOB and leaves the engine unprovisioned — that is input validation, not tamper
 * detection. No security claim (android.md §5.4, product.md §4): M and D_16 can be rebuilt from the
 * library offline, so the bundle mask can be removed offline; an attacker who reads E from the heap
 * after provisioning defeats the seal. Phase 6.10 measures.
 */
#ifdef HADES_EMBEDDED

#include <stdlib.h>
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

/* The seal KDF label "hades/seal/v3" is reconstructed at its point of use from the split halves of
 * hds_obf_cf.h, so the per-seed image holds no contiguous copy (docs/harden.md §8b). The identity
 * default halves give exactly these bytes. The bundle label below is a plain constant: it is public
 * (docs/product.md §4) and splitting the seal label was a measured null (attack-report v2 §2.6). */
static const uint8_t BUNDLE_LABEL[] = "hades/bundle/v1";
static const uint8_t BUNDLE_W_LABEL[] = "hades/bundle-w/v1";

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* The public structure of an HDSB v1 bundle (hds_embedded.h): 0 if it holds, nonzero otherwise. */
static unsigned bundle_bad(const uint8_t *b) {
    unsigned bad = 0;
    bad |= (unsigned)(b[0] ^ (unsigned)'H') | (unsigned)(b[1] ^ (unsigned)'D');
    bad |= (unsigned)(b[2] ^ (unsigned)'S') | (unsigned)(b[3] ^ (unsigned)'B');
    bad |= (unsigned)(b[4] ^ HDS_BUNDLE_VERSION) | (unsigned)b[6] | (unsigned)b[7];
    bad |= (unsigned)(b[24] ^ (HDS_BUNDLE_BODY_LEN & 0xFFu));
    bad |= (unsigned)(b[25] ^ ((HDS_BUNDLE_BODY_LEN >> 8) & 0xFFu));
    bad |= (unsigned)(b[26] ^ ((HDS_BUNDLE_BODY_LEN >> 16) & 0xFFu));
    bad |= (unsigned)(b[27] ^ ((HDS_BUNDLE_BODY_LEN >> 24) & 0xFFu));
    return bad;
}

HDS_AI_GUARDED HDS_Result HDS_Engine_Init(HDS_Engine **engine, const uint8_t *bundle, size_t len) {
    uint8_t md[HDS_SELFCHECK_MD_LEN];
    uint8_t ctx[HDS_EMB_PACKAGE_ID_LEN + 32];
    uint8_t *body;
    hds_root root;
    HDS_Result r;

    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    if (bundle == NULL) return HDS_ERR_ARG;
    if (len != HDS_BUNDLE_LEN || bundle_bad(bundle) != 0) return HDS_ERR_INVALID_BLOB;

    body = (uint8_t *)malloc(HDS_BUNDLE_BODY_LEN);
    if (body == NULL) return HDS_ERR_INTERNAL;
    memcpy(body, bundle + HDS_BUNDLE_HEADER_LEN, HDS_BUNDLE_BODY_LEN);
    hds_selfcheck_md16(md);
    /* ctx = package ID ‖ h_W, h_W = SHA-256 of the STORED W_s (before its unmask): a flipped W_s byte
     * garbles the whole root ‖ y, like a root flip (product.md §4). Fixed lengths: the KDF cannot
     * refuse; if it did, body would stay masked, i.e. garbage. */
    memcpy(ctx, hds_emb_package_id, HDS_EMB_PACKAGE_ID_LEN);
    hds_sha256(body + HDS_BUNDLE_OFF_W, HDS_SEAL_LEN, ctx + HDS_EMB_PACKAGE_ID_LEN);
    (void)hds_kdf_hmac_sha256_xor(md, sizeof md, BUNDLE_W_LABEL, sizeof BUNDLE_W_LABEL - 1u,
                                  hds_emb_package_id, HDS_EMB_PACKAGE_ID_LEN, body + HDS_BUNDLE_OFF_W, HDS_SEAL_LEN);
    (void)hds_kdf_hmac_sha256_xor(md, sizeof md, BUNDLE_LABEL, sizeof BUNDLE_LABEL - 1u,
                                  ctx, sizeof ctx, body, HDS_BUNDLE_ROOTY_LEN);
    wipe(md, sizeof md);
    wipe(ctx, sizeof ctx);

    hds_root_bind_unchecked(&root, body + HDS_ROOT_HEADER_LEN);
    r = hds_engine_init_unprovisioned(engine, &root);
    wipe(&root, sizeof root);
    if (r != HDS_OK) {
        wipe(body, HDS_BUNDLE_BODY_LEN);
        free(body);
        return r;
    }
    hds_engine_adopt(*engine, body, HDS_BUNDLE_BODY_LEN);
    return HDS_OK;
}

HDS_AI_GUARDED HDS_Result HDS_Engine_Provision(HDS_Engine *engine, const uint8_t *env, size_t len) {
    uint8_t hdse_deliv[HDS_DOMAIN_FILE_LEN]; /* the clear HDSE the backend delivered (176 B) */
    uint8_t md[HDS_SELFCHECK_MD_LEN], mask[HDS_SEAL_LEN], hdse_used[HDS_SEAL_LEN];
    uint8_t seal_label[HDS_CF_SEAL_LABEL_LEN];
    const uint8_t *body;
    hds_domain dom;
    HDS_Result res = HDS_ERR_INTERNAL;
    size_t i;
    uint8_t cf_acc = 0;
    uint32_t st;

    hds_ai_probe(); /* docs/harden.md §9: z for the unwrap, the KATs and the seal unmask */
    if (engine == NULL || env == NULL) return HDS_ERR_ARG;
    body = hds_engine_owned(engine);
    if (body == NULL) return HDS_ERR_ARG; /* not an engine of HDS_Engine_Init */

    /* Flattened dispatcher (docs/harden.md §8b; states HDS_CF_SEAL_*): S0 unwraps the delivered
     * HDSE, S1 recomputes the seal mask (KDF over M ‖ D_full, label joined from its split halves),
     * S2 unmasks HDSE with W from the bundle, S3 loads E and provisions, S4 wipes and returns. */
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
            hds_selfcheck_mdfull(hds_engine_root(engine), body, body + HDS_BUNDLE_OFF_Y, md);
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
                hdse_used[i] = (uint8_t)(hdse_deliv[i] ^ body[HDS_BUNDLE_OFF_W + i] ^ mask[i]);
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
