/*
 * hds_engine.c — engine, key slot table and Model A unwrap (docs/key-domain.md §6, §7).
 * See hds_engine.h and hds_engine_internal.h.
 *
 * HDS_Key_Unwrap (key-domain §7):
 *   1. hds_kw_unwrap(root v2, E, blob) → Ê(H ‖ k): byte q under E_{q mod 8}, so H sits under
 *      E_0..E_7 and k byte j under E_{(8+j) mod 8} = E_{j mod 8}. Ê(k) is therefore exactly ê of
 *      key-domain §3 and is stored as-is, with no re-encoding; the clear k is never formed.
 *   2. The A check is inside hds_kw_unwrap (accumulated, no early exit).
 *   3. Only the 8 header bytes are decoded, by header_decode below (static, not in any header).
 *      H is not secret: it is the backend's statement of alg and usage.
 *   4. H is validated by accumulating every mismatch, then a single exit.
 *   5. Ê(k) is copied into a free slot.
 * Any failure: every buffer is wiped and no slot is touched.
 */
#include "hds_engine.h"

#include <stdlib.h>
#include <string.h>

#include "hds_domain.h"
#include "hds_engine_internal.h"
#include "hds_kw.h"
#include "hds_root.h"

#define H_MAGIC 0x48u   /* 'H' */
#define H_VERSION 0x01u
#define H_LEN 8u
#define ENVELOPE_128 (8u + H_LEN + 16u) /* A ‖ H ‖ k = 32 */
#define ENVELOPE_256 (8u + H_LEN + 32u) /* 48 */

struct hds_engine {
    hds_root root;      /* points into the caller's blob (zero-copy) */
    hds_domain dom;     /* E of the data seed */
    hds_slot slots[HDS_MAX_KEYS];
};

#ifdef HADES_TEST_HOOKS
static int usage_check_disabled = 0;
void hds_test_disable_usage_check(int disable) { usage_check_disabled = disable; }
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

HDS_Result HDS_Engine_Init(HDS_Engine **engine, const uint8_t *root_blob, size_t root_len,
                           const uint8_t *domain, size_t domain_len) {
    HDS_Engine *e;
    unsigned i;
    if (engine == NULL) return HDS_ERR_ARG;
    *engine = NULL;
    if (root_blob == NULL || domain == NULL) return HDS_ERR_ARG;
    e = (HDS_Engine *)calloc(1, sizeof *e);
    if (e == NULL) return HDS_ERR_INTERNAL;
    if (hds_root_init(&e->root, root_blob, root_len) != 0 || e->root.stage != HDS_ROOT_STAGE_C ||
        hds_domain_load(&e->dom, domain, domain_len) != 0) {
        HDS_Engine_Free(e);
        return HDS_ERR_INTERNAL;
    }
    for (i = 0; i < HDS_MAX_KEYS; i++) e->slots[i].generation = 1;
    *engine = e;
    return HDS_OK;
}

void HDS_Engine_Free(HDS_Engine *engine) {
    if (engine == NULL) return;
    wipe(engine, sizeof *engine);
    free(engine);
}

HDS_Result HDS_Key_Unwrap(HDS_Engine *engine, const uint8_t *blob, size_t len, HDS_KeyRef *out) {
    uint8_t buf[ENVELOPE_256 - 8u]; /* Ê(H ‖ k) */
    uint8_t h[H_LEN];
    size_t key_len;
    unsigned idx, bad;
    hds_slot *s;
    int rc;

    if (engine == NULL || blob == NULL || out == NULL) return HDS_ERR_ARG;
    if (len != ENVELOPE_128 && len != ENVELOPE_256) return HDS_ERR_INVALID_BLOB;
    key_len = len - 8u - H_LEN;

    for (idx = 0; idx < HDS_MAX_KEYS; idx++) {
        if (!engine->slots[idx].in_use && engine->slots[idx].generation != 0) break;
    }
    if (idx == HDS_MAX_KEYS) return HDS_ERR_TABLE_FULL;

    rc = hds_kw_unwrap(&engine->root, &engine->dom, blob, len, buf); /* zeroes buf on failure */
    header_decode(&engine->dom, buf, h);
    bad = header_bad(h, key_len) | (unsigned)(rc != 0);
    if (bad != 0) {
        wipe(h, sizeof h);
        wipe(buf, sizeof buf);
        return HDS_ERR_INVALID_BLOB;
    }

    s = &engine->slots[idx];
    s->alg = h[2];
    s->usage = h[3];
    s->key_len = (uint8_t)key_len;
    memcpy(s->e, buf + H_LEN, key_len);
    s->in_use = 1;
    wipe(h, sizeof h);
    wipe(buf, sizeof buf);
    *out = (s->generation << HDS_REF_INDEX_BITS) | idx;
    return HDS_OK;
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

#ifdef HADES_TEST_HOOKS
HDS_Result hds_test_slot_peek(HDS_Engine *engine, HDS_KeyRef ref, hds_slot *out) {
    hds_slot *s = resolve(engine, ref);
    if (s == NULL || out == NULL) return HDS_ERR_BAD_HANDLE;
    *out = *s;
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

int hds_test_set_generation(HDS_Engine *engine, unsigned idx, uint32_t generation) {
    if (engine == NULL || idx >= HDS_MAX_KEYS || generation > HDS_REF_GEN_MAX) return -1;
    engine->slots[idx].generation = generation;
    return 0;
}
#endif
