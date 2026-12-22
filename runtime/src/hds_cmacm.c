/*
 * hds_cmacm.c — AES-CMAC over the masked AES core. See hds_cmacm.h; spec: docs/key-domain.md
 * §9.2, NIST SP 800-38B §6.1–§6.3.
 *
 *   (l0, l1)      = CIPH_K((0, 0))                      L = l0 ⊕ l1
 *   K1^s          = dbl(l^s),  K2^s = dbl(K1^s)         s = 0, 1 (dbl is linear)
 *   n             = max(1, ⌈len/16⌉); last block complete iff len > 0 and 16 | len
 *   (c0, c1)      = (0, 0)
 *   for i = 1..n:
 *     M'          = M_i, or M_n ⊕ K1 / pad(M_n) ⊕ K2 on the last block (K share-wise)
 *     (c0, c1)    = CIPH_K((c0 ⊕ M'^0, c1 ⊕ M'^1))     M public: M^0 = M, M^1 = 0
 *   T             = c0 ⊕ c1                             (generate only)
 */
#include "hds_cmacm.h"

#include <string.h>

#define R128 0x87u

#ifdef HADES_TEST_HOOKS
static hds_test_cmacm_probe_fn probe_fn = NULL;
static void *probe_user = NULL;
static int skip_compare = 0;
void hds_test_set_cmacm_probe(hds_test_cmacm_probe_fn fn, void *user) {
    probe_fn = fn;
    probe_user = user;
}
void hds_test_cmacm_skip_compare(int skip) { skip_compare = skip; }
int hds_test_cmacm_skip_compare_active(void) { return skip_compare; }
#define PROBE(st, where)                                     \
    do {                                                     \
        if (probe_fn != NULL) probe_fn(probe_user, st, where); \
    } while (0)
#else
#define PROBE(st, where) ((void)0)
#endif

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* SP 800-38B §6.1 doubling of one share: (x ≪ 1) ⊕ (msb(x)·R_128), branch-free. */
static void dbl(const uint8_t x[16], uint8_t out[16]) {
    uint8_t mask = (uint8_t)(0u - (unsigned)(x[0] >> 7));
    int i;
    for (i = 0; i < 15; i++) out[i] = (uint8_t)((x[i] << 1) | (x[i + 1] >> 7));
    out[15] = (uint8_t)((x[15] << 1) ^ (R128 & mask));
}

/* Leaves the tag as shares (t0, t1). Returns 0 or -1 (shares zeroed). */
int hds_cmacm_shares(hds_maes_ctx *key, const uint8_t *msg, size_t len, uint8_t t0[16],
                     uint8_t t1[16]) {
    hds_cmacm_state st;
    size_t n, i, off, take;
    int complete, k, rc = 0;

    if (key == NULL || t0 == NULL || t1 == NULL || (msg == NULL && len != 0)) {
        if (t0 != NULL) wipe(t0, 16);
        if (t1 != NULL) wipe(t1, 16);
        return -1;
    }

    memset(&st, 0, sizeof st);
    /* L = CIPH_K(0¹²⁸) as shares, in st.c0 / st.c1. */
    if (hds_maes_encrypt(key, st.in0, st.in1, st.c0, st.c1) != 0) {
        rc = -1;
    } else {
        dbl(st.c0, st.k1_0);
        dbl(st.c1, st.k1_1);
        dbl(st.k1_0, st.k2_0);
        dbl(st.k1_1, st.k2_1);
        memset(st.c0, 0, 16); /* C_0 = 0 */
        memset(st.c1, 0, 16);
        PROBE(&st, "subkeys");
    }

    n = len == 0 ? 1 : (len + 15) / 16;
    complete = len > 0 && len % 16 == 0;
    for (i = 0; i < n && rc == 0; i++) {
        off = 16 * i;
        take = len - off < 16 ? len - off : 16; /* len ≥ off for every i < n */
        memcpy(st.in0, st.c0, 16);
        memcpy(st.in1, st.c1, 16);
        for (k = 0; k < (int)take; k++) st.in0[k] ^= msg[off + (size_t)k];
        if (i == n - 1) {
            if (complete) {
                for (k = 0; k < 16; k++) {
                    st.in0[k] ^= st.k1_0[k];
                    st.in1[k] ^= st.k1_1[k];
                }
            } else {
                st.in0[take] ^= 0x80u; /* pad: 1 then 0s (§6.2 step 3) */
                for (k = 0; k < 16; k++) {
                    st.in0[k] ^= st.k2_0[k];
                    st.in1[k] ^= st.k2_1[k];
                }
            }
        }
        if (hds_maes_encrypt(key, st.in0, st.in1, st.c0, st.c1) != 0) {
            rc = -1;
            break;
        }
        PROBE(&st, "block");
    }
    if (rc == 0) {
        memcpy(t0, st.c0, 16);
        memcpy(t1, st.c1, 16);
    } else {
        wipe(t0, 16);
        wipe(t1, 16);
    }
    wipe(&st, sizeof st);
    return rc;
}

int hds_cmacm_generate(hds_maes_ctx *key, const uint8_t *msg, size_t len,
                       uint8_t tag[HDS_CMAC_TAG_LEN]) {
    uint8_t t0[16], t1[16];
    int rc;
    if (tag == NULL) return -1;
    if (key == NULL || (msg == NULL && len != 0)) {
        wipe(tag, HDS_CMAC_TAG_LEN);
        return -1;
    }
    rc = hds_cmacm_shares(key, msg, len, t0, t1);
    if (rc == 0) {
        hds_maes_unmask(t0, t1, tag); /* the tag is public output */
    } else {
        wipe(tag, HDS_CMAC_TAG_LEN);
    }
    wipe(t0, sizeof t0);
    wipe(t1, sizeof t1);
    return rc;
}

int hds_cmacm_verify(hds_maes_ctx *key, const uint8_t *msg, size_t len, const uint8_t *tag,
                     size_t tlen) {
    uint8_t t0[16], t1[16];
    uint8_t d = 0;
    size_t k;
    int rc;
    if (key == NULL || tag == NULL || tlen < 1 || tlen > 16 || (msg == NULL && len != 0)) return -1;
    rc = hds_cmacm_shares(key, msg, len, t0, t1);
    if (rc == 0) {
        /* (t0 ⊕ T_given) ⊕ t1, OR-accumulated: constant time, no early exit. */
        for (k = 0; k < tlen; k++) d |= (uint8_t)((uint8_t)(t0[k] ^ tag[k]) ^ t1[k]);
#ifdef HADES_TEST_HOOKS
        if (skip_compare) d = 0;
#endif
        rc = d != 0 ? 1 : 0;
    }
    wipe(t0, sizeof t0);
    wipe(t1, sizeof t1);
    return rc;
}
