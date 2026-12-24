/*
 * hds_engine.c — engine, key slot table and Model A unwrap (docs/key-domain.md §6, §7).
 * See hds_engine.h and hds_engine_internal.h.
 *
 * Provisioning (Phase 5, docs/harden.md §3): the domain E no longer lives in the engine at creation.
 * The host explicit path (hds_engine_init_bound/_explicit) is given E directly and is provisioned at
 * once; the sealed path creates an unprovisioned engine and loads E through HDS_Engine_Provision,
 * which calls hds_engine_unwrap_domain (env_dom unwrapped over the root) here. Every key operation
 * below returns HDS_ERR_NOT_PROVISIONED until then.
 *
 * HDS_Key_Unwrap (key-domain §7):
 *   1. hds_kw_unwrap(root, E, blob) → Ê(H ‖ k): byte q under E_{q mod 8}, so H sits under
 *      E_0..E_7 and k byte j under E_{(8+j) mod 8} = E_{j mod 8}. Ê(k) is therefore exactly ê of
 *      key-domain §3 and is stored as-is, with no re-encoding; the clear k is never formed.
 *   2. The A check is inside hds_kw_unwrap (accumulated, no early exit).
 *   3. Only the 8 header bytes are decoded, by header_decode below (static, not in any header).
 *      H is not secret: it is the backend's statement of alg and usage.
 *   4. H is validated by accumulating every mismatch, then a single exit.
 *   5. Ê(k) is copied into a free slot.
 * Any failure: every buffer is wiped and no slot is touched.
 *
 * HDS_Cipher_Encrypt / HDS_Cipher_Decrypt (key-domain §8): acquire the slot with the ENCRYPT /
 * DECRYPT bit, load ê into the masked core, and run hds_gcm (masked GHASH, verify-then-decrypt).
 * The IV of encrypt comes from the runtime RNG; the chosen-IV path exists only under test hooks.
 *
 * HDS_Key_Wrap / HDS_Key_UnwrapWith (key-domain §9.1): RFC 3394 over the masked core with the
 * KEK's ê (hds_kwm). Wrap needs key ∋ EXPORT and kek ∋ WRAP, and a KEK at least as long as the
 * key; it feeds H ‖ k as shares (k from ê, never formed). UnwrapWith needs kek ∋ UNWRAP; it keeps
 * k in shares, combines only H, validates A and H with a single exit, and converts the key shares
 * back to ê. Same failure discipline as HDS_Key_Unwrap: no slot, every buffer wiped.
 *
 * HDS_Key_Import / HDS_Key_Export (key-domain §9.2): HDS1 = "HDS1" ‖ app tag ‖ alg ‖ usage ‖
 * scope ‖ reserved ‖ ê ‖ CMAC_{k_mac}. k_mac is used only through the masked core loaded from
 * ê_mac (hds_cmacm). Import checks the length first, then folds magic, tag, alg/length, usage,
 * scope, reserved and the MAC (always computed) into one decision; on success ê is copied as-is,
 * with no decoding (Model B). Export needs EXPORT and a scope constant, writes the slot's ê and
 * MACs it; CMAC is deterministic, so an imported blob exports byte for byte.
 *
 * SESSION scope (android.md §6): the same layout with scope byte 0x02, the process's session tag
 * in the app-tag field and the CMAC under k_sess (ê_sess, hds_session). Import selects the tag and
 * MAC key from the public scope byte: 0x02 → session, anything else → data seed (so an unknown
 * scope is still evaluated, and still fails). The rest of the folded decision is unchanged.
 *
 * DEVICE scope (docs/harden.md §4, step 5.5): HDS_Engine_BindDevice / _NewDeviceSecret keep the
 * device secret d_sec and k_dev = KDF(d_sec, "hades/device-mac/v1", ∅, 128) only under E (ê_dsec,
 * ê_dev, made from shares with hds_domain_from_shares). A DEVICE blob (wire 0x03) is the HDS1
 * header ‖ nonce(16) ‖ field ‖ CMAC_{k_dev}, field = ê ⊕ KDF(d_sec, "hades/device-pad/v1", nonce,
 * 8·|ê|). The KDF is unmasked by design (row 3.2): d_sec is recombined from its shares for one KDF
 * call and wiped. k_dev is used only through the masked core, like ê_mac. Import picks the layout
 * from the public scope byte (64 B is DEVICE-128 or HDS1-256) and folds the DEVICE checks into the
 * same single decision; the pad is removed only after the decision.
 *
 * GCM IV budget (android.md §7, SP 800-38D §8.3): each slot counts its encryptions; at 2³² the
 * next encrypt returns HDS_ERR_USAGE with zeroed output, before any IV is drawn. Decrypt does not
 * count. The count is per slot: an export → import starts a new one.
 */
#include "hds_engine.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hds_ai.h"
#include "hds_cmacm.h"
#include "hds_domain.h"
#include "hds_engine_internal.h"
#include "hds_obf.h"
#include "hds_obf_cf.h"
#include "hds_gcm.h"
#include "hds_kw.h"
#include "hds_kwm.h"
#include "hds_maes.h"
#include "hds_rng.h"
#include "hds_root.h"
#include "hds_session.h"
#include "hds_sha256.h"

#define H_MAGIC 0x48u   /* 'H' */
#define H_VERSION 0x01u
#define H_LEN 8u
#define ENVELOPE_128 (8u + H_LEN + 16u) /* A ‖ H ‖ k = 32 */
#define ENVELOPE_256 (8u + H_LEN + 32u) /* 48 */
#define HDS1_HDR_LEN 16u
#define HDS1_LEN_128 (HDS1_HDR_LEN + 16u + HDS_CMAC_TAG_LEN) /* 48 */
#define HDS1_LEN_256 (HDS1_HDR_LEN + 32u + HDS_CMAC_TAG_LEN) /* 64 */
#define HDS1_SCOPE_WIRE_PERSISTENT 0x01u
#define HDS1_SCOPE_WIRE_SESSION 0x02u
#define HDS1_SCOPE_WIRE_DEVICE 0x03u
#define DEV_NONCE_LEN 16u
#define DEV_MAC_KEY_LEN 16u /* k_dev: AES-128 */
#define HDS1_DEV_LEN_128 (HDS1_HDR_LEN + DEV_NONCE_LEN + 16u + HDS_CMAC_TAG_LEN) /* 64 */
#define HDS1_DEV_LEN_256 (HDS1_HDR_LEN + DEV_NONCE_LEN + 32u + HDS_CMAC_TAG_LEN) /* 80 */
#define HDS1_MAX_LEN HDS1_DEV_LEN_256

static const uint8_t DEV_LABEL_MAC[] = "hades/device-mac/v1";
static const uint8_t DEV_LABEL_PAD[] = "hades/device-pad/v1";

typedef char dev_len_matches_header[(HDS1_DEV_LEN_128 == HDS_HDS1_DEV_LEN_128 &&
                                     HDS1_DEV_LEN_256 == HDS_HDS1_DEV_LEN_256) ? 1 : -1];
typedef char dev_mac_len_matches[(DEV_MAC_KEY_LEN == HDS_DOMAIN_MAC_KEY_LEN) ? 1 : -1];

struct hds_engine {
    hds_root root;      /* points into the caller's blob (zero-copy), or into `owned` (sealed) */
    uint8_t *owned;     /* sealed path: the unmasked bundle body (docs/product.md §4); freed here */
    size_t owned_len;
    hds_domain dom;     /* E of the data seed; valid only once provisioned */
    uint8_t provisioned; /* 0 until the domain is loaded (Phase 5, docs/harden.md §3) */
    uint8_t dev_bound;   /* 1 once bound to a device secret (harden.md §4); 0 after (re)provision */
    uint8_t e_dsec[HDS_DEVICE_SECRET_LEN]; /* E(d_sec); d_sec is never stored in the clear */
    uint8_t e_dev[DEV_MAC_KEY_LEN];        /* E(k_dev) */
    /* HDS1 verify decoy MAC keys as ê, encoded through the provisioned domain (docs/harden.md §8);
     * fixed per build, so each decoy's CMAC of a blob is a constant pair, like the real tag. */
    uint8_t dec_mac_e[HDS_OBF_DECOY_MAX][HDS_DOMAIN_MAC_KEY_LEN];
    hds_slot slots[HDS_MAX_KEYS];
};

#define H_DOM_ALG HDS_ALG_DOMAIN /* H_dom alg byte 0x10 (docs/harden.md §3) */

#ifdef HADES_TEST_HOOKS
static int usage_check_disabled = 0;
static int unwrap_integrity_disabled = 0;
static int gcm_cap_disabled = 0;
void hds_test_disable_usage_check(int disable) { usage_check_disabled = disable; }
void hds_test_disable_unwrap_integrity(int disable) { unwrap_integrity_disabled = disable; }
void hds_test_disable_gcm_cap(int disable) { gcm_cap_disabled = disable; }
static int device_pad_disabled = 0;
void hds_test_device_skip_pad(int skip) { device_pad_disabled = skip; }
#endif

/* Zeroizes through a volatile pointer so the stores are not elided as dead. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* h_p = A_p⁻¹·(ê_p ⊕ c_p), p = 0..7: the header ONLY. Never called on key bytes. */
static void header_decode(const hds_domain *d, const uint8_t e[H_LEN], uint8_t h[H_LEN]) {
    unsigned p;
    for (p = 0; p < H_LEN; p++) h[p] = hds_gf2_mul8(d->a_inv[p], (uint8_t)(e[p] ^ d->c[p]));
}

/* 0 if H is valid for a key of key_len bytes, nonzero otherwise; no early exit. */
static unsigned header_bad(const uint8_t h[H_LEN], size_t key_len) {
    unsigned exp_alg = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    unsigned bad = 0;
    bad |= (unsigned)h[0] ^ H_MAGIC;
    bad |= (unsigned)h[1] ^ H_VERSION;
    bad |= (unsigned)h[2] ^ exp_alg;
    bad |= (unsigned)h[3] & ~HDS_USAGE_ALL & 0xFFu;  /* unknown usage bits */
    bad |= (((unsigned)h[3] - 1u) >> 8) & 1u;          /* usage == 0 */
    bad |= (unsigned)(h[4] | h[5] | h[6] | h[7]);      /* zero padding */
    return bad;
}

/* H = 'H' ‖ 0x01 ‖ alg ‖ usage ‖ 00 00 00 00 (key-domain §7). */
static void header_build(const hds_slot *s, uint8_t h[H_LEN]) {
    memset(h, 0, H_LEN);
    h[0] = H_MAGIC;
    h[1] = H_VERSION;
    h[2] = s->alg;
    h[3] = s->usage;
}

/* Index of a free, non-retired slot, or HDS_MAX_KEYS if the table is full. */
static unsigned free_slot(const HDS_Engine *engine) {
    unsigned idx;
    for (idx = 0; idx < HDS_MAX_KEYS; idx++) {
        if (!engine->slots[idx].in_use && engine->slots[idx].generation != 0) break;
    }
    return idx;
}

/* Fills slot idx from a validated H and ê, re-randomized: ρ ← RNG, stored h = ê ⊕ A·ρ (harden.md
 * §6 item 5). Returns HDS_OK with *out set, or HDS_ERR_INTERNAL on an RNG failure (slot untouched). */
static HDS_Result slot_commit(HDS_Engine *engine, unsigned idx, const uint8_t h[H_LEN],
                              const uint8_t *e, size_t key_len, HDS_KeyRef *out) {
    hds_slot *s = &engine->slots[idx];
    uint8_t rho[HDS_SLOT_MAX_KEY];
    if (hds_rng_fill(rho, key_len) != 0) {
        wipe(rho, sizeof rho);
        return HDS_ERR_INTERNAL;
    }
    s->alg = h[2];
    s->usage = h[3];
    s->key_len = (uint8_t)key_len;
    memcpy(s->rho, rho, key_len);
    hds_domain_rr(&engine->dom, e, rho, key_len, s->e);
    s->gcm_invocations = 0;
    s->in_use = 1;
    wipe(rho, sizeof rho);
    *out = (s->generation << HDS_REF_INDEX_BITS) | idx;
    return HDS_OK;
}

/* hds_maes_init over a slot's resting form. */
static int slot_maes_init(const HDS_Engine *engine, hds_maes_ctx *ctx, const hds_slot *s) {
    return hds_maes_init_rr(ctx, &engine->dom, s->e, s->rho, s->key_len);
}

/* Returns the slot of a valid ref, or NULL. Never dereferences an out-of-range index. */
static hds_slot *resolve(HDS_Engine *engine, HDS_KeyRef ref) {
    uint32_t idx = ref & ((1u << HDS_REF_INDEX_BITS) - 1u);
    uint32_t gen = ref >> HDS_REF_INDEX_BITS;
    hds_slot *s;
    if (engine == NULL || idx >= HDS_MAX_KEYS) return NULL;
    s = &engine->slots[idx];
    if (s->generation == 0 || !s->in_use || s->generation != gen) return NULL;
    return s;
}

static HDS_Result acquire_slot(HDS_Engine *engine, HDS_KeyRef ref, uint32_t required,
                               hds_slot **slot);

/* Allocates an engine bound to `root`, slots fresh, unprovisioned. *engine set only on HDS_OK. */
static HDS_Result engine_alloc(HDS_Engine **engine, const hds_root *root) {
    HDS_Engine *e;
    unsigned i;
    hds_ai_arm(); /* the prologue snapshot, once per process (docs/harden.md §9) */
    e = (HDS_Engine *)calloc(1, sizeof *e);
    if (e == NULL) return HDS_ERR_INTERNAL;
    e->root = *root;
    e->provisioned = 0;
    for (i = 0; i < HDS_MAX_KEYS; i++) e->slots[i].generation = 1;
    *engine = e;
    return HDS_OK;
}

/* Encode the fixed decoy MAC keys through the just-set domain (docs/harden.md §8). Called from
 * every path that sets engine->dom. A per-decoy RNG failure leaves that ê zeroed (a zero decoy key
 * is still a genuine constant-tag CMAC); provisioning never fails for a decoy. */
static void provision_decoys(HDS_Engine *engine) {
#if HDS_OBF_DECOYS > 0
    uint8_t raw[HDS_DOMAIN_MAC_KEY_LEN];
    unsigned i, k;
    for (i = 0; i < (unsigned)HDS_OBF_DECOYS; i++) {
        for (k = 0; k < HDS_DOMAIN_MAC_KEY_LEN; k++) {
            raw[k] = (uint8_t)(hds_obf_decoy_a[i][k] ^ hds_obf_decoy_b[i][k]);
        }
        if (hds_engine_encode_via_shares(&engine->dom, raw, HDS_DOMAIN_MAC_KEY_LEN, engine->dec_mac_e[i]) != 0) {
            memset(engine->dec_mac_e[i], 0, HDS_DOMAIN_MAC_KEY_LEN);
        }
    }
    wipe(raw, sizeof raw);
#else
    (void)engine;
#endif
}

HDS_Result hds_engine_init_bound(HDS_Engine **engine, const hds_root *root, const hds_domain *dom) {
    HDS_Result r;
    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    if (root == NULL || dom == NULL) return HDS_ERR_ARG;
    r = engine_alloc(engine, root);
    if (r != HDS_OK) return r;
    /* The host explicit path is given the domain directly, so it is provisioned at creation. */
    (*engine)->dom = *dom;
    (*engine)->provisioned = 1;
    provision_decoys(*engine);
    return HDS_OK;
}

/* The sealed path (docs/android.md §4, harden.md §3): bind the root only; the domain arrives later
 * through HDS_Engine_Provision. The engine is unprovisioned until then. */
HDS_Result hds_engine_init_unprovisioned(HDS_Engine **engine, const hds_root *root) {
    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    if (root == NULL) return HDS_ERR_ARG;
    return engine_alloc(engine, root);
}

/* Forgets the device binding (its ê values are under the E being replaced, or are stale). */
static void device_unbind(HDS_Engine *engine) {
    engine->dev_bound = 0;
    wipe(engine->e_dsec, sizeof engine->e_dsec);
    wipe(engine->e_dev, sizeof engine->e_dev);
}

HDS_Result hds_engine_set_provisioned(HDS_Engine *engine, const hds_domain *dom) {
    if (engine == NULL || dom == NULL) return HDS_ERR_ARG;
    device_unbind(engine); /* a new E: the device binding must be redone (harden.md §4) */
    engine->dom = *dom;
    engine->provisioned = 1;
    provision_decoys(engine);
    return HDS_OK;
}

/* ---- DEVICE scope (docs/harden.md §4) ---------------------------------------------------------- */

/* ê = E(x) for n ≤ 32 clear bytes, via fresh shares (x ⊕ r, r); x itself is not copied. 0 or -1.
 * Flattened dispatcher (docs/harden.md §8b; states HDS_CF_ENC_*): S0 draws r (fail → S2), S1 masks
 * and encodes through the domain, S2 is the failure cleanup, S3 the success return. */
HDS_AI_GUARDED int hds_engine_encode_via_shares(const hds_domain *d, const uint8_t *x, size_t n, uint8_t *e) {
    uint8_t r[HDS_DEVICE_SECRET_LEN], m[HDS_DEVICE_SECRET_LEN];
    size_t i;
    int cf_ret = 0;
    uint8_t cf_acc = 0;
    uint32_t st = HDS_CF_BARRIER(HDS_CF_ENC_S0);
    for (;;) {
        int cf_stop = 0;
        switch (st) {
        case HDS_CF_ENC_S0:
            st = HDS_CF_BARRIER((n > sizeof r || hds_rng_fill(r, n) != 0) ? HDS_CF_ENC_S2
                                                                          : HDS_CF_ENC_S1);
            break;
        case HDS_CF_ENC_S1:
            for (i = 0; i < n; i++) m[i] = (uint8_t)(x[i] ^ r[i]);
            hds_domain_from_shares(d, m, r, n, e);
            wipe(r, sizeof r);
            wipe(m, sizeof m);
            st = HDS_CF_BARRIER(HDS_CF_ENC_S3);
            break;
        case HDS_CF_ENC_S2:
            wipe(r, sizeof r);
            cf_ret = -1;
            cf_stop = 1;
            break;
        case HDS_CF_ENC_S3:
            cf_ret = 0;
            cf_stop = 1;
            break;
        case HDS_CF_ENC_D0:
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_ENC_S2);
            break;
        default:
            cf_ret = -1; /* fail-closed: never produced */
            cf_stop = 1;
            break;
        }
        if (cf_stop) break;
    }
    return cf_ret;
}

/* pad = KDF(d_sec, "hades/device-pad/v1", nonce, 8·n), d_sec recombined from E(d_sec) for this one
 * call (the KDF is unmasked by design, android.md §10 row 3.2). 0, or -1 (pad zeroed). */
static int device_pad(const HDS_Engine *engine, const uint8_t nonce[DEV_NONCE_LEN], uint8_t *pad,
                      size_t n) {
    uint8_t s0[HDS_DEVICE_SECRET_LEN], s1[HDS_DEVICE_SECRET_LEN];
    unsigned i;
    int rc = -1;
    if (hds_domain_to_shares(&engine->dom, engine->e_dsec, sizeof s0, s0, s1) == 0) {
        for (i = 0; i < sizeof s0; i++) s0[i] ^= s1[i]; /* d_sec, for one KDF call */
        rc = hds_kdf_hmac_sha256(s0, sizeof s0, DEV_LABEL_PAD, sizeof DEV_LABEL_PAD - 1u, nonce,
                                 DEV_NONCE_LEN, pad, n);
    }
    wipe(s0, sizeof s0);
    wipe(s1, sizeof s1);
    if (rc != 0) wipe(pad, n);
#ifdef HADES_TEST_HOOKS
    if (rc == 0 && device_pad_disabled) wipe(pad, n); /* negative control: field == ê */
#endif
    return rc;
}

/* Binds the engine to d_sec: ê_dsec = E(d_sec), ê_dev = E(KDF(d_sec, "hades/device-mac/v1")). */
static HDS_Result device_bind(HDS_Engine *engine, const uint8_t d_sec[HDS_DEVICE_SECRET_LEN]) {
    uint8_t k_dev[DEV_MAC_KEY_LEN];
    int ok;
    device_unbind(engine);
    ok = hds_kdf_hmac_sha256(d_sec, HDS_DEVICE_SECRET_LEN, DEV_LABEL_MAC, sizeof DEV_LABEL_MAC - 1u,
                             NULL, 0, k_dev, sizeof k_dev) == 0 &&
         hds_engine_encode_via_shares(&engine->dom, k_dev, sizeof k_dev, engine->e_dev) == 0 &&
         hds_engine_encode_via_shares(&engine->dom, d_sec, HDS_DEVICE_SECRET_LEN, engine->e_dsec) == 0;
    wipe(k_dev, sizeof k_dev);
    if (!ok) {
        device_unbind(engine);
        return HDS_ERR_INTERNAL;
    }
    engine->dev_bound = 1;
    return HDS_OK;
}

HDS_AI_GUARDED HDS_Result HDS_Engine_BindDevice(HDS_Engine *engine, const uint8_t *d_sec, size_t len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    if (engine == NULL || d_sec == NULL || len != HDS_DEVICE_SECRET_LEN) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    return device_bind(engine, d_sec);
}

HDS_AI_GUARDED HDS_Result HDS_Engine_NewDeviceSecret(HDS_Engine *engine, uint8_t *out, size_t len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    uint8_t d_sec[HDS_DEVICE_SECRET_LEN];
    HDS_Result res = HDS_ERR_INTERNAL;
    if (engine == NULL || out == NULL || len != HDS_DEVICE_SECRET_LEN) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    if (hds_rng_fill(d_sec, sizeof d_sec) == 0) res = device_bind(engine, d_sec);
    if (res == HDS_OK) memcpy(out, d_sec, sizeof d_sec);
    wipe(d_sec, sizeof d_sec);
    return res;
}

HDS_Result hds_engine_unwrap_domain(HDS_Engine *engine, const uint8_t *env, size_t len,
                                    uint8_t hdse_delivered[HDS_DOMAIN_FILE_LEN]) {
    uint8_t out[HDS_DOMAIN_ENVELOPE_LEN - 8u]; /* 184: Ê(H_dom) ‖ HDSE */
    uint8_t h[H_LEN];
    hds_domain deliv;
    const uint8_t *hdr;
    static const uint8_t H_DOM[H_LEN] = {H_MAGIC, H_VERSION, H_DOM_ALG, 0u, 0u, 0u, 0u, 0u};
    unsigned bad, i;
    int rc;

    if (engine == NULL || env == NULL || hdse_delivered == NULL) return HDS_ERR_ARG;
    if (len != HDS_DOMAIN_ENVELOPE_LEN) return HDS_ERR_INVALID_BLOB;

    /* KW unwrap over the root (R-halves arrive Ê-encoded, no engine domain needed). out[0..7] =
     * Ê(H_dom); out[8..183] = the delivered 176-byte HDSE file. out is zeroed on an ICV failure. */
    rc = hds_kw_unwrap_preenc(&engine->root, env, len, out);
    hdr = out + H_LEN;
    /* Decode Ê(H_dom) under the DELIVERED E, never the sealed one: a text-patched image keeps a
     * real delivered E (only the seal-unmasked HDSE_used is garbage), so this stays silent. */
    hds_domain_load_raw(&deliv, hdr + HDS_DOMAIN_HEADER_LEN);
    header_decode(&deliv, out, h);
    bad = (unsigned)(rc != 0);
    for (i = 0; i < H_LEN; i++) bad |= (unsigned)(h[i] ^ H_DOM[i]);
    /* The delivered HDSE must be a well-formed HDSE v2 file (magic ‖ version 2 ‖ 0 ‖ body-len 160). */
    bad |= (unsigned)(hdr[0] ^ (unsigned)'H') | (unsigned)(hdr[1] ^ (unsigned)'D');
    bad |= (unsigned)(hdr[2] ^ (unsigned)'S') | (unsigned)(hdr[3] ^ (unsigned)'E');
    bad |= (unsigned)(hdr[4] ^ 2u) | (unsigned)hdr[5] | (unsigned)hdr[6] | (unsigned)hdr[7];
    bad |= (unsigned)(hdr[8] ^ (HDS_DOMAIN_BODY_LEN & 0xFFu));
    bad |= (unsigned)(hdr[9] ^ ((HDS_DOMAIN_BODY_LEN >> 8) & 0xFFu));
    bad |= (unsigned)hdr[10] | (unsigned)hdr[11];
    bad |= (unsigned)hdr[12] | (unsigned)hdr[13] | (unsigned)hdr[14] | (unsigned)hdr[15];
    if (bad == 0) memcpy(hdse_delivered, hdr, HDS_DOMAIN_FILE_LEN);
    wipe(out, sizeof out);
    wipe(h, sizeof h);
    wipe(&deliv, sizeof deliv);
    return bad != 0 ? HDS_ERR_INVALID_BLOB : HDS_OK;
}

HDS_Result hds_engine_init_explicit(HDS_Engine **engine, const uint8_t *root_blob, size_t root_len,
                                    const uint8_t *domain, size_t domain_len) {
    hds_root root;
    hds_domain dom;
    HDS_Result res;
    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    if (root_blob == NULL || domain == NULL) return HDS_ERR_ARG;
    if (hds_root_init(&root, root_blob, root_len) != 0 || root.stage != HDS_ROOT_STAGE_C ||
        hds_domain_load(&dom, domain, domain_len) != 0) {
        wipe(&dom, sizeof dom);
        return HDS_ERR_INTERNAL;
    }
    res = hds_engine_init_bound(engine, &root, &dom);
    wipe(&dom, sizeof dom);
    return res;
}

void hds_engine_adopt(HDS_Engine *engine, uint8_t *buf, size_t len) {
    if (engine == NULL) return;
    engine->owned = buf;
    engine->owned_len = buf != NULL ? len : 0;
}

const uint8_t *hds_engine_owned(const HDS_Engine *engine) {
    return engine != NULL ? engine->owned : NULL;
}

const hds_root *hds_engine_root(const HDS_Engine *engine) {
    return engine != NULL ? &engine->root : NULL;
}

void HDS_Engine_Free(HDS_Engine *engine) {
    if (engine == NULL) return;
    if (engine->owned != NULL) {
        wipe(engine->owned, engine->owned_len);
        free(engine->owned);
    }
    wipe(engine, sizeof *engine);
    free(engine);
}

HDS_AI_GUARDED HDS_Result HDS_Key_Unwrap(HDS_Engine *engine, const uint8_t *blob, size_t len, HDS_KeyRef *out) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    uint8_t buf[ENVELOPE_256 - 8u]; /* Ê(H ‖ k) */
    uint8_t h[H_LEN];
    size_t key_len;
    unsigned idx, bad;
    int rc;

    if (engine == NULL || blob == NULL || out == NULL) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    if (len != ENVELOPE_128 && len != ENVELOPE_256) return HDS_ERR_INVALID_BLOB;
    key_len = len - 8u - H_LEN;

    idx = free_slot(engine);
    if (idx == HDS_MAX_KEYS) return HDS_ERR_TABLE_FULL;

    rc = hds_kw_unwrap(&engine->root, &engine->dom, blob, len, buf); /* zeroes buf on failure */
    header_decode(&engine->dom, buf, h);
    bad = header_bad(h, key_len) | (unsigned)(rc != 0);
    if (bad != 0) {
        wipe(h, sizeof h);
        wipe(buf, sizeof buf);
        return HDS_ERR_INVALID_BLOB;
    }

    HDS_Result res = slot_commit(engine, idx, h, buf + H_LEN, key_len, out);
    wipe(h, sizeof h);
    wipe(buf, sizeof buf);
    return res;
}

/* ---- Key-to-key: wrap / unwrap under a KEK handle (key-domain §9.1) -------------------------- */

HDS_AI_GUARDED HDS_Result HDS_Key_Wrap(HDS_Engine *engine, HDS_KeyRef key, HDS_KeyRef kek, uint8_t *out,
                        size_t *out_len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    const hds_slot *ks = NULL, *kk = NULL;
    hds_maes_ctx ctx;
    uint8_t h[H_LEN], r[H_LEN];
    uint8_t p0[H_LEN + HDS_SLOT_MAX_KEY], p1[H_LEN + HDS_SLOT_MAX_KEY], c[ENVELOPE_256];
    size_t key_len, need;
    HDS_Result res;
    unsigned i;

    if (engine == NULL || out == NULL || out_len == NULL || key == kek) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    res = hds_engine_acquire(engine, key, HDS_USAGE_EXPORT, &ks);
    if (res != HDS_OK) return res;
    res = hds_engine_acquire(engine, kek, HDS_USAGE_WRAP, &kk);
    if (res != HDS_OK) return res;
    key_len = ks->key_len;
    if (kk->key_len < key_len) return HDS_ERR_USAGE; /* KEK weaker than the key (SP 800-57) */
    need = 8u + H_LEN + key_len;
    if (*out_len < need) return HDS_ERR_ARG;

    /* P = H ‖ k as shares: H (public) split by fresh r; k straight from ê (§5.1), never formed. */
    header_build(ks, h);
    res = HDS_ERR_INTERNAL;
    if (hds_rng_fill(r, sizeof r) == 0 &&
        hds_domain_to_shares_rr(&engine->dom, ks->e, ks->rho, key_len, p0 + H_LEN, p1 + H_LEN) == 0) {
        for (i = 0; i < H_LEN; i++) {
            p1[i] = r[i];
            p0[i] = (uint8_t)(h[i] ^ r[i]);
        }
        if (slot_maes_init(engine, &ctx, kk) == 0 &&
            hds_kwm_wrap(&ctx, p0, p1, H_LEN + key_len, c) == 0) {
            memcpy(out, c, need);
            *out_len = need;
            res = HDS_OK;
        }
    }
    wipe(&ctx, sizeof ctx);
    wipe(h, sizeof h);
    wipe(r, sizeof r);
    wipe(p0, sizeof p0);
    wipe(p1, sizeof p1);
    wipe(c, sizeof c);
    return res;
}

HDS_AI_GUARDED HDS_Result HDS_Key_UnwrapWith(HDS_Engine *engine, HDS_KeyRef kek, const uint8_t *blob, size_t len,
                              HDS_KeyRef *out) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    const hds_slot *kk = NULL;
    hds_maes_ctx ctx;
    uint8_t p0[H_LEN + HDS_SLOT_MAX_KEY], p1[H_LEN + HDS_SLOT_MAX_KEY], h[H_LEN];
    uint8_t e[HDS_SLOT_MAX_KEY];
    size_t key_len;
    unsigned idx, bad, i;
    HDS_Result res;
    int rc = -1;

    if (engine == NULL || blob == NULL || out == NULL) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    res = hds_engine_acquire(engine, kek, HDS_USAGE_UNWRAP, &kk);
    if (res != HDS_OK) return res;
    if (len != ENVELOPE_128 && len != ENVELOPE_256) return HDS_ERR_INVALID_BLOB;
    key_len = len - 8u - H_LEN;
    idx = free_slot(engine);
    if (idx == HDS_MAX_KEYS) return HDS_ERR_TABLE_FULL;

    if (slot_maes_init(engine, &ctx, kk) == 0) {
        rc = hds_kwm_unwrap(&ctx, blob, len, p0, p1); /* zeroes the shares on any failure */
    }
    wipe(&ctx, sizeof ctx);
    if (rc < 0) {
        wipe(p0, sizeof p0);
        wipe(p1, sizeof p1);
        return HDS_ERR_INTERNAL;
    }
    /* H is not secret (the wrapper's statement of alg and usage): combine its shares only. */
    for (i = 0; i < H_LEN; i++) h[i] = (uint8_t)(p0[i] ^ p1[i]);
    bad = header_bad(h, key_len) | (unsigned)(rc != 0);
#ifdef HADES_TEST_HOOKS
    if (unwrap_integrity_disabled) bad = 0;
#endif
    if (bad != 0) {
        wipe(h, sizeof h);
        wipe(p0, sizeof p0);
        wipe(p1, sizeof p1);
        return HDS_ERR_INVALID_BLOB;
    }
    /* Key shares → ê (key-domain §5.1, reverse); byte j sits under E_{j mod 8}. */
    hds_domain_from_shares(&engine->dom, p0 + H_LEN, p1 + H_LEN, key_len, e);
    res = slot_commit(engine, idx, h, e, key_len, out);
    wipe(e, sizeof e);
    wipe(h, sizeof h);
    wipe(p0, sizeof p0);
    wipe(p1, sizeof p1);
    return res;
}

/* ---- HDS1 import / export PERSISTENT (key-domain §9.2) --------------------------------------- */

static const uint8_t HDS1_MAGIC[4] = {0x48u, 0x44u, 0x53u, 0x31u}; /* "HDS1" */

/* 1 if bytes a == b, else 0, branch-free: (a ^ b) − 1 borrows past bit 8 only when a ^ b == 0. */
static unsigned byte_eq(unsigned a, unsigned b) { return (((a ^ b) & 0xFFu) - 1u) >> 8 & 1u; }

typedef char hds1_tag_len_matches[(HDS_DOMAIN_TAG_LEN == HDS_SESSION_TAG_LEN) ? 1 : -1];
typedef char hds1_mac_len_matches[(HDS_DOMAIN_MAC_KEY_LEN == HDS_SESSION_KEY_LEN) ? 1 : -1];

/* The tag and the MAC key (as ê) a scope wire byte selects: SESSION → the process's session
 * secret; DEVICE → the app tag and ê_dev (the caller has checked the engine is bound); anything
 * else → the data seed's. The wire byte is public. 0, or -1 on an RNG failure. */
static int scope_keys(const HDS_Engine *engine, unsigned wire, uint8_t tag[HDS_DOMAIN_TAG_LEN],
                      uint8_t mac_e[HDS_DOMAIN_MAC_KEY_LEN]) {
    if (wire == HDS1_SCOPE_WIRE_SESSION) return hds_session_get(tag, mac_e);
    memcpy(tag, engine->dom.app_tag, HDS_DOMAIN_TAG_LEN);
    memcpy(mac_e, wire == HDS1_SCOPE_WIRE_DEVICE ? engine->e_dev : engine->dom.e_mac,
           HDS_DOMAIN_MAC_KEY_LEN);
    return 0;
}

/* magic ‖ tag ‖ alg ‖ usage ‖ scope ‖ reserved for slot s. */
static void hds1_header(const uint8_t tag[HDS_DOMAIN_TAG_LEN], unsigned wire, const hds_slot *s,
                        uint8_t hdr[HDS1_HDR_LEN]) {
    memcpy(hdr, HDS1_MAGIC, 4);
    memcpy(hdr + 4, tag, HDS_DOMAIN_TAG_LEN);
    hdr[12] = s->alg;
    hdr[13] = s->usage;
    hdr[14] = (uint8_t)wire;
    hdr[15] = 0u;
}

/*
 * HDS1 verify with decoys (docs/harden.md §8). Computes the real tag's two Boolean shares (under
 * mac_e) and HDS_OBF_DECOYS genuine decoy CMAC share pairs (under engine->dec_mac_e) over the same
 * message, all by the one hds_cmacm_shares path into one buffer, and compares each
 * (t0 ⊕ T_given) ⊕ t1 over tlen bytes with no early exit, in a per-import random order. Every pair's
 * XOR is a constant for a given blob (fixed keys), so a memory trace sees HDS_OBF_DECOYS + 1
 * indistinguishable constant pairs and cannot tell which is the real tag (attack 4.7). Only the real
 * pair (key index 0) decides. Returns 0 valid, 1 invalid, -1 on a cipher/RNG failure.
 */
HDS_AI_GUARDED int hds_engine_hds1_verify(const HDS_Engine *engine, const uint8_t mac_e[HDS_DOMAIN_MAC_KEY_LEN],
                                          const uint8_t *msg, size_t len, const uint8_t *tag, size_t tlen) {
    enum { N = HDS_OBF_DECOYS + 1 };
    hds_maes_ctx ctx;
    uint8_t t0[N][16], t1[N][16];
    uint8_t order[N];
    unsigned fold[N], real_fold = 0;
    int p, fail = 0, cf_ret = 0;
    unsigned i, k;
    uint8_t cf_acc = 0;
    /* Flattened dispatcher (docs/harden.md §8b; states HDS_CF_VFY_*): S0 lays out the per-import
     * random order, S1 runs the real + decoy CMAC pairs and folds each, S2 reduces only the real
     * pair and wipes, S3 returns. The branch-free, no-early-exit fold of 5.8a is unchanged. */
    uint32_t st = HDS_CF_BARRIER(HDS_CF_VFY_S0);
    for (;;) {
        int cf_stop = 0;
        switch (st) {
        case HDS_CF_VFY_S0:
            for (i = 0; i < (unsigned)N; i++) order[i] = (uint8_t)i;
#if HDS_OBF_DECOYS > 0
            {
                uint8_t rbyte[N];
                if (hds_rng_fill(rbyte, N) == 0) { /* Fisher–Yates; hides position, not key */
                    for (i = N - 1u; i > 0u; i--) {
                        unsigned j = rbyte[i] % (i + 1u);
                        uint8_t t = order[i];
                        order[i] = order[j];
                        order[j] = t;
                    }
                }
                wipe(rbyte, sizeof rbyte);
            }
#endif
            st = HDS_CF_BARRIER(HDS_CF_VFY_S1);
            break;
        case HDS_CF_VFY_S1:
            for (p = 0; p < N; p++) {
                unsigned slot = order[p];
                const uint8_t *keyE = slot == 0u ? mac_e : engine->dec_mac_e[slot - 1u];
                unsigned d = 0;
                if (hds_maes_init(&ctx, &engine->dom, keyE, HDS_DOMAIN_MAC_KEY_LEN) != 0 ||
                    hds_cmacm_shares(&ctx, msg, len, t0[slot], t1[slot]) != 0) {
                    fail = 1;
                }
                wipe(&ctx, sizeof ctx);
                for (k = 0; k < tlen; k++) {
                    d |= (unsigned)(uint8_t)((uint8_t)(t0[slot][k] ^ tag[k]) ^ t1[slot][k]);
                }
                fold[slot] = d;
            }
            st = HDS_CF_BARRIER(HDS_CF_VFY_S2);
            break;
        case HDS_CF_VFY_S2:
            real_fold = fold[0];
            for (i = 0; i < (unsigned)N; i++) {
                wipe(t0[i], 16);
                wipe(t1[i], 16);
            }
            wipe(fold, sizeof fold);
            if (fail) {
                cf_ret = -1;
            } else {
#ifdef HADES_TEST_HOOKS
                if (hds_test_cmacm_skip_compare_active()) real_fold = 0; /* control, as hds_cmacm_verify */
#endif
                cf_ret = real_fold != 0 ? 1 : 0;
            }
            st = HDS_CF_BARRIER(HDS_CF_VFY_S3);
            break;
        case HDS_CF_VFY_S3:
            cf_stop = 1;
            break;
        case HDS_CF_VFY_D0:
        case HDS_CF_VFY_D1:
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_VFY_S2);
            break;
        default:
            cf_ret = -1; /* fail-closed: never produced */
            cf_stop = 1;
            break;
        }
        if (cf_stop) break;
    }
    return cf_ret;
}

HDS_AI_GUARDED HDS_Result HDS_Key_Import(HDS_Engine *engine, const uint8_t *blob, size_t len, HDS_KeyRef *out) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    uint8_t h[H_LEN], tag[HDS_DOMAIN_TAG_LEN], mac_e[HDS_DOMAIN_MAC_KEY_LEN];
    uint8_t e[HDS_SLOT_MAX_KEY], pad[HDS_SLOT_MAX_KEY];
    size_t key_len, body_len, field_off;
    unsigned idx, bad = 0, i, exp_alg, scope, dev;
    int rc = -1;

    if (engine == NULL || blob == NULL || out == NULL) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    if (len != HDS1_LEN_128 && len != HDS1_LEN_256 && len != HDS1_DEV_LEN_256) {
        return HDS_ERR_INVALID_BLOB;
    }
    /* The public scope byte selects the layout (64 B is DEVICE-128 or HDS1-256), the expected tag
     * and the MAC key (android.md §6, harden.md §4). */
    scope = blob[14];
    dev = scope == HDS1_SCOPE_WIRE_DEVICE;
    if (dev ? len == HDS1_LEN_128 : len == HDS1_DEV_LEN_256) return HDS_ERR_INVALID_BLOB;
    /* An unbound engine has no k_dev: no DEVICE blob can be valid here. INVALID_BLOB (not USAGE),
     * so a scope-byte bit flip of a PERSISTENT/SESSION blob (0x01/0x02 → 0x03) fails like any flip. */
    if (dev && !engine->dev_bound) return HDS_ERR_INVALID_BLOB;
    field_off = HDS1_HDR_LEN + (dev ? DEV_NONCE_LEN : 0u);
    body_len = len - HDS_CMAC_TAG_LEN;
    key_len = body_len - field_off;
    exp_alg = key_len == 16 ? HDS_ALG_AES128 : HDS_ALG_AES256;
    idx = free_slot(engine);
    if (idx == HDS_MAX_KEYS) return HDS_ERR_TABLE_FULL;

    if (scope_keys(engine, scope, tag, mac_e) != 0) {
        wipe(tag, sizeof tag);
        wipe(mac_e, sizeof mac_e);
        return HDS_ERR_INTERNAL;
    }

    /* Every field check and the MAC are folded into one decision; no early exit. */
    for (i = 0; i < 4; i++) bad |= (unsigned)(blob[i] ^ HDS1_MAGIC[i]);
    for (i = 0; i < HDS_DOMAIN_TAG_LEN; i++) bad |= (unsigned)(blob[4 + i] ^ tag[i]);
    bad |= (unsigned)blob[12] ^ exp_alg;
    bad |= (unsigned)blob[13] & ~HDS_USAGE_ALL & 0xFFu; /* unknown usage bits */
    bad |= (((unsigned)blob[13] - 1u) >> 8) & 1u;         /* usage == 0 */
    bad |= 1u ^ (byte_eq(scope, HDS1_SCOPE_WIRE_PERSISTENT) | byte_eq(scope, HDS1_SCOPE_WIRE_SESSION) |
                 byte_eq(scope, HDS1_SCOPE_WIRE_DEVICE));
    bad |= (unsigned)blob[15];
    rc = hds_engine_hds1_verify(engine, mac_e, blob, body_len, blob + body_len, HDS_CMAC_TAG_LEN);
    wipe(tag, sizeof tag);
    wipe(mac_e, sizeof mac_e);
    if (rc < 0) return HDS_ERR_INTERNAL;
    bad |= (unsigned)(rc != 0);
    if (bad != 0) return HDS_ERR_INVALID_BLOB;

    /* DEVICE: ê = field ⊕ pad, only after the MAC accepted the blob (encrypt-then-MAC). */
    if (dev) {
        if (device_pad(engine, blob + HDS1_HDR_LEN, pad, key_len) != 0) {
            wipe(pad, sizeof pad);
            return HDS_ERR_INTERNAL;
        }
        for (i = 0; i < key_len; i++) e[i] = (uint8_t)(blob[field_off + i] ^ pad[i]);
    } else {
        memcpy(e, blob + field_off, key_len);
    }

    /* Model B: ê is stored as-is; there is no decoding (design.md §5). */
    memset(h, 0, sizeof h);
    h[2] = blob[12];
    h[3] = blob[13];
    HDS_Result res = slot_commit(engine, idx, h, e, key_len, out);
    wipe(h, sizeof h);
    wipe(e, sizeof e);
    wipe(pad, sizeof pad);
    return res;
}

HDS_AI_GUARDED HDS_Result HDS_Key_Export(HDS_Engine *engine, HDS_KeyRef key, uint32_t scope, uint8_t *out,
                          size_t *out_len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    const hds_slot *s = NULL;
    hds_maes_ctx ctx;
    uint8_t buf[HDS1_MAX_LEN], tag[HDS_DOMAIN_TAG_LEN], mac_e[HDS_DOMAIN_MAC_KEY_LEN];
    uint8_t pad[HDS_SLOT_MAX_KEY];
    size_t body_len, need, field_off, i;
    HDS_Result res;
    unsigned wire;
    int ok;

    if (engine == NULL || out == NULL || out_len == NULL) return HDS_ERR_ARG;
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    if (scope == HDS_SCOPE_PERSISTENT) {
        wire = HDS1_SCOPE_WIRE_PERSISTENT;
    } else if (scope == HDS_SCOPE_SESSION) {
        wire = HDS1_SCOPE_WIRE_SESSION;
    } else if (scope == HDS_SCOPE_DEVICE) {
        wire = HDS1_SCOPE_WIRE_DEVICE;
    } else {
        return HDS_ERR_ARG;
    }
    res = hds_engine_acquire(engine, key, HDS_USAGE_EXPORT, &s);
    if (res != HDS_OK) return res;
    if (wire == HDS1_SCOPE_WIRE_DEVICE && !engine->dev_bound) return HDS_ERR_USAGE;
    field_off = HDS1_HDR_LEN + (wire == HDS1_SCOPE_WIRE_DEVICE ? DEV_NONCE_LEN : 0u);
    body_len = field_off + s->key_len;
    need = body_len + HDS_CMAC_TAG_LEN;
    if (*out_len < need) return HDS_ERR_ARG;

    res = HDS_ERR_INTERNAL;
    if (scope_keys(engine, wire, tag, mac_e) == 0) {
        hds1_header(tag, wire, s, buf);
        if (wire == HDS1_SCOPE_WIRE_DEVICE) {
            /* field = ê ⊕ KDF(d_sec, pad label, nonce): a fresh nonce per export. */
            ok = hds_rng_fill(buf + HDS1_HDR_LEN, DEV_NONCE_LEN) == 0 &&
                 device_pad(engine, buf + HDS1_HDR_LEN, pad, s->key_len) == 0;
            /* ê = h ⊕ A·ρ, then ⊕ pad */
            if (ok) hds_domain_rr(&engine->dom, s->e, s->rho, s->key_len, buf + field_off);
            for (i = 0; ok && i < s->key_len; i++) buf[field_off + i] = (uint8_t)(buf[field_off + i] ^ pad[i]);
        } else {
            /* ê = h ⊕ A·ρ: never decoded to k */
            hds_domain_rr(&engine->dom, s->e, s->rho, s->key_len, buf + field_off);
            ok = 1;
        }
        if (ok && hds_maes_init(&ctx, &engine->dom, mac_e, HDS_DOMAIN_MAC_KEY_LEN) == 0 &&
            hds_cmacm_generate(&ctx, buf, body_len, buf + body_len) == 0) {
            memcpy(out, buf, need);
            *out_len = need;
            res = HDS_OK;
        }
    }
    wipe(&ctx, sizeof ctx);
    wipe(buf, sizeof buf);
    wipe(pad, sizeof pad);
    wipe(tag, sizeof tag);
    wipe(mac_e, sizeof mac_e);
    return res;
}

HDS_Result HDS_Key_Release(HDS_Engine *engine, HDS_KeyRef ref) {
    hds_slot *s = resolve(engine, ref);
    uint32_t gen;
    if (s == NULL) return HDS_ERR_BAD_HANDLE;
    gen = s->generation;
    wipe(s, sizeof *s);
    /* A slot whose generation would wrap is retired forever, so a stale ref never revives. */
    s->generation = gen >= HDS_REF_GEN_MAX ? 0 : gen + 1;
    return HDS_OK;
}

HDS_Result hds_engine_acquire(HDS_Engine *engine, HDS_KeyRef ref, uint32_t required,
                              const hds_slot **slot) {
    hds_slot *s = NULL;
    HDS_Result r;
    if (slot == NULL) return HDS_ERR_ARG;
    r = acquire_slot(engine, ref, required, &s);
    if (r == HDS_OK) *slot = s;
    return r;
}

/* The single ref + usage gate (key-domain §6); mutable for the GCM counter. */
static HDS_Result acquire_slot(HDS_Engine *engine, HDS_KeyRef ref, uint32_t required,
                               hds_slot **slot) {
    hds_slot *s;
    if (engine == NULL || slot == NULL || required == 0 || (required & ~HDS_USAGE_ALL) != 0) {
        return HDS_ERR_ARG;
    }
    s = resolve(engine, ref);
    if (s == NULL) return HDS_ERR_BAD_HANDLE;
#ifdef HADES_TEST_HOOKS
    if (!usage_check_disabled)
#endif
    {
        if ((s->usage & required) != required) return HDS_ERR_USAGE;
    }
    *slot = s;
    return HDS_OK;
}

/* ---- AES-GCM over a handle (key-domain §8) -------------------------------------------------- */

#define GCM_MAX_PT ((uint64_t)0xFFFFFFFEu * 16u)          /* (2³² − 2) blocks, §5.2.1.1 */
#define GCM_MAX_AAD ((((uint64_t)1) << 61) - 1u)         /* 2⁶⁴ − 1 bits, in bytes */

/* Shared argument checks; HDS_OK if params are well-formed for GCM. */
static HDS_Result gcm_params_ok(const HDS_CipherParams *p) {
    if (p == NULL || p->mode != HDS_MODE_AES_GCM) return HDS_ERR_ARG;
    if (p->aad == NULL && p->aad_len != 0) return HDS_ERR_ARG;
    if ((uint64_t)p->aad_len > GCM_MAX_AAD) return HDS_ERR_ARG;
    return HDS_OK;
}

/* Seal with the given IV into out (len + 16 bytes). Caller has validated everything. */
static HDS_Result gcm_seal_slot(HDS_Engine *engine, const hds_slot *s, const uint8_t iv[12],
                                const HDS_CipherParams *p, const uint8_t *in, size_t len,
                                uint8_t *out) {
    hds_gcm_ctx g;
    HDS_Result r = HDS_ERR_INTERNAL;
    if (slot_maes_init(engine, &g.aes, s) == 0 &&
        hds_gcm_seal(&g, iv, p->aad, p->aad_len, in, len, out, out + len) == 0) {
        r = HDS_OK;
    } else {
        wipe(out, len + HDS_GCM_TAG_LEN);
    }
    wipe(&g, sizeof g);
    return r;
}

/*
 * GCM-AE under ref. iv_in == NULL: the §8.2.2 RBG-based IV, 96 random bits drawn here, never chosen
 * by the caller (design.md §6), and copied to iv_out on success. iv_in != NULL: the test-only
 * chosen-IV path. Both count against the slot's §8.3 budget; at the cap nothing is drawn or sealed.
 */
static HDS_Result gcm_encrypt(HDS_Engine *engine, HDS_KeyRef ref, const HDS_CipherParams *p,
                              const uint8_t *iv_in, uint8_t *iv_out, const uint8_t *in, size_t len,
                              uint8_t *out, size_t *out_len) {
    hds_slot *s = NULL;
    uint8_t iv[HDS_GCM_IV_LEN];
    unsigned capped;
    HDS_Result r;
    if (engine == NULL || out == NULL || out_len == NULL || (in == NULL && len != 0)) {
        return HDS_ERR_ARG;
    }
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    if (gcm_params_ok(p) != HDS_OK || (uint64_t)len > GCM_MAX_PT ||
        len > SIZE_MAX - HDS_GCM_TAG_LEN || *out_len < len + HDS_GCM_TAG_LEN) {
        return HDS_ERR_ARG;
    }
    r = acquire_slot(engine, ref, HDS_USAGE_ENCRYPT, &s);
    if (r != HDS_OK) return r;

    capped = s->gcm_invocations >= HDS_GCM_MAX_INVOCATIONS; /* checked before any IV is drawn */
#ifdef HADES_TEST_HOOKS
    if (gcm_cap_disabled) capped = 0;
#endif
    if (capped) {
        wipe(out, len + HDS_GCM_TAG_LEN);
        return HDS_ERR_USAGE;
    }
    if (iv_in != NULL) {
        memcpy(iv, iv_in, sizeof iv);
    } else if (hds_rng_fill(iv, sizeof iv) != 0) {
        wipe(out, len + HDS_GCM_TAG_LEN);
        return HDS_ERR_INTERNAL;
    }
    r = gcm_seal_slot(engine, s, iv, p, in, len, out);
    if (r == HDS_OK) {
        s->gcm_invocations++;
        *out_len = len + HDS_GCM_TAG_LEN;
        if (iv_out != NULL) memcpy(iv_out, iv, sizeof iv);
    }
    return r;
}

HDS_AI_GUARDED HDS_Result HDS_Cipher_Encrypt(HDS_Engine *engine, HDS_KeyRef ref, HDS_CipherParams *params,
                              const uint8_t *in, size_t len, uint8_t *out, size_t *out_len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    if (params == NULL) return HDS_ERR_ARG;
    return gcm_encrypt(engine, ref, params, NULL, params->iv, in, len, out, out_len);
}

HDS_AI_GUARDED HDS_Result HDS_Cipher_Decrypt(HDS_Engine *engine, HDS_KeyRef ref, const HDS_CipherParams *params,
                              const uint8_t *in, size_t len, uint8_t *out, size_t *out_len) {
    hds_ai_probe(); /* docs/harden.md §9: z for this operation */
    const hds_slot *s = NULL;
    hds_gcm_ctx g;
    uint8_t tag[HDS_GCM_TAG_LEN];
    size_t ct_len;
    HDS_Result r;
    int rc;
    if (engine == NULL || in == NULL || out_len == NULL || len < HDS_GCM_TAG_LEN) {
        return HDS_ERR_ARG;
    }
    if (!engine->provisioned) return HDS_ERR_NOT_PROVISIONED;
    ct_len = len - HDS_GCM_TAG_LEN;
    if (gcm_params_ok(params) != HDS_OK || (uint64_t)ct_len > GCM_MAX_PT ||
        (out == NULL && ct_len != 0) || *out_len < ct_len) {
        return HDS_ERR_ARG;
    }
    r = hds_engine_acquire(engine, ref, HDS_USAGE_DECRYPT, &s);
    if (r != HDS_OK) return r;
    memcpy(tag, in + ct_len, HDS_GCM_TAG_LEN); /* before out (possibly == in) is written */
    if (slot_maes_init(engine, &g.aes, s) != 0) {
        rc = -1;
        if (ct_len != 0) wipe(out, ct_len);
    } else {
        rc = hds_gcm_open(&g, params->iv, params->aad, params->aad_len, in, ct_len, tag, out);
    }
    wipe(&g, sizeof g);
    wipe(tag, sizeof tag);
    if (rc == 0) {
        *out_len = ct_len;
        return HDS_OK;
    }
    return rc == 1 ? HDS_ERR_AUTH : HDS_ERR_INTERNAL;
}

#ifdef HADES_TEST_HOOKS
HDS_Result hds_test_cipher_encrypt_iv(HDS_Engine *engine, HDS_KeyRef ref,
                                      const HDS_CipherParams *params, const uint8_t *in, size_t len,
                                      uint8_t *out, size_t *out_len) {
    hds_ai_probe(); /* as HDS_Cipher_Encrypt */
    if (params == NULL) return HDS_ERR_ARG;
    return gcm_encrypt(engine, ref, params, params->iv, NULL, in, len, out, out_len);
}

HDS_Result hds_test_set_gcm_invocations(HDS_Engine *engine, HDS_KeyRef ref, uint64_t count) {
    hds_slot *s = resolve(engine, ref);
    if (s == NULL) return HDS_ERR_BAD_HANDLE;
    s->gcm_invocations = count;
    return HDS_OK;
}

HDS_Result hds_test_slot_peek(HDS_Engine *engine, HDS_KeyRef ref, hds_slot *out) {
    hds_slot *s = resolve(engine, ref);
    if (s == NULL || out == NULL) return HDS_ERR_BAD_HANDLE;
    *out = *s;
    /* the effective ê = h ⊕ A·ρ, so tests decode a slot as before; rho is not reported */
    hds_domain_rr(&engine->dom, s->e, s->rho, s->key_len, out->e);
    memset(out->rho, 0, sizeof out->rho);
    return HDS_OK;
}

int hds_test_slot_raw(HDS_Engine *engine, unsigned idx, hds_slot *out) {
    if (engine == NULL || out == NULL || idx >= HDS_MAX_KEYS) return -1;
    *out = engine->slots[idx];
    return 0;
}

unsigned hds_test_slots_in_use(HDS_Engine *engine) {
    unsigned i, n = 0;
    for (i = 0; i < HDS_MAX_KEYS; i++) n += engine->slots[i].in_use ? 1u : 0u;
    return n;
}

void hds_test_engine_bytes(const HDS_Engine *engine, const uint8_t **p, size_t *n) {
    *p = (const uint8_t *)engine;
    *n = sizeof *engine;
}

int hds_test_set_generation(HDS_Engine *engine, unsigned idx, uint32_t generation) {
    if (engine == NULL || idx >= HDS_MAX_KEYS || generation > HDS_REF_GEN_MAX) return -1;
    engine->slots[idx].generation = generation;
    return 0;
}
#endif
