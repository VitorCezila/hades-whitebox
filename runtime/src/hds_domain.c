/* hds_domain.c — see hds_domain.h. Spec: docs/key-domain.md §3, §5.1; docs/table-format.md HDSE. */
#include "hds_domain.h"

#include <string.h>

#include "hds_ai.h"
#include "hds_obf_cf.h"
#include "hds_rng.h"

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

uint8_t hds_gf2_mul8(const uint8_t rows[8], uint8_t x) {
    unsigned y = 0;
    int r;
    for (r = 0; r < 8; r++) {
        unsigned v = (unsigned)(rows[r] & x);
        v ^= v >> 4;
        v ^= v >> 2;
        v ^= v >> 1;
        y |= (v & 1u) << r;
    }
    return (uint8_t)y;
}

/* M·N = I, checked on the 8 unit vectors. */
static int is_inverse(const uint8_t m[8], const uint8_t n[8]) {
    int b;
    for (b = 0; b < 8; b++) {
        if (hds_gf2_mul8(m, hds_gf2_mul8(n, (uint8_t)(1u << b))) != (uint8_t)(1u << b)) return 0;
    }
    return 1;
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int hds_domain_load(hds_domain *d, const uint8_t *buf, size_t len) {
    int p;
    if (d == NULL) return -1;
    memset(d, 0, sizeof *d);
    if (buf == NULL || len != HDS_DOMAIN_FILE_LEN) return -1;
    if (memcmp(buf, "HDSE", 4) != 0) return -1;
    if (buf[4] != 2u || buf[5] != 0u) return -1; /* version 2, LE u16; v1 is retired */
    if (buf[6] != 0u || buf[7] != 0u) return -1;
    if (le32(buf + 8) != HDS_DOMAIN_BODY_LEN) return -1;
    if (le32(buf + 12) != 0u) return -1;
    for (p = 0; p < HDS_DOMAIN_POSITIONS; p++) {
        const uint8_t *q = buf + HDS_DOMAIN_HEADER_LEN + 17u * (unsigned)p;
        memcpy(d->a[p], q, 8);
        memcpy(d->a_inv[p], q + 8, 8);
        d->c[p] = q[16];
        if (!is_inverse(d->a[p], d->a_inv[p]) || !is_inverse(d->a_inv[p], d->a[p])) {
            wipe(d, sizeof *d);
            return -1;
        }
    }
    memcpy(d->app_tag, buf + HDS_DOMAIN_HEADER_LEN + HDS_DOMAIN_E_LEN, HDS_DOMAIN_TAG_LEN);
    memcpy(d->e_mac, buf + HDS_DOMAIN_HEADER_LEN + HDS_DOMAIN_E_LEN + HDS_DOMAIN_TAG_LEN,
           HDS_DOMAIN_MAC_KEY_LEN);
    return 0;
}

void hds_domain_load_raw(hds_domain *d, const uint8_t body[HDS_DOMAIN_BODY_LEN]) {
    int p;
    for (p = 0; p < HDS_DOMAIN_POSITIONS; p++) {
        const uint8_t *q = body + 17u * (unsigned)p;
        memcpy(d->a[p], q, 8);
        memcpy(d->a_inv[p], q + 8, 8);
        d->c[p] = q[16];
    }
    memcpy(d->app_tag, body + HDS_DOMAIN_E_LEN, HDS_DOMAIN_TAG_LEN);
    memcpy(d->e_mac, body + HDS_DOMAIN_E_LEN + HDS_DOMAIN_TAG_LEN, HDS_DOMAIN_MAC_KEY_LEN);
}

/* Flattened dispatcher (docs/harden.md §8b; states HDS_CF_DOM_*): S0 draws the second share,
 * S1 unmasks every byte, S2 is the RNG-failure cleanup, S3 the success return. Identity header →
 * straight line; per-seed header → the shuffled, barriered dispatcher of the shipped build. */
HDS_AI_GUARDED int hds_domain_to_shares(const hds_domain *d, const uint8_t *e, size_t n, uint8_t *s0, uint8_t *s1) {
    size_t j;
    uint8_t cf_acc = 0;
    uint32_t st = HDS_CF_BARRIER(HDS_CF_DOM_S0);
    for (;;) {
        switch (st) {
        case HDS_CF_DOM_S0:
            st = HDS_CF_BARRIER(hds_rng_fill(s1, n) != 0 ? HDS_CF_DOM_S2 : HDS_CF_DOM_S1);
            break;
        case HDS_CF_DOM_S1:
            for (j = 0; j < n; j++) {
                size_t p = j % HDS_DOMAIN_POSITIONS;
                /* x = (ê ⊕ c) ⊕ A·r = A·(k ⊕ r); then m = A⁻¹·x = k ⊕ r. k itself is never formed. */
                uint8_t x = (uint8_t)(e[j] ^ d->c[p]);
                x = (uint8_t)(x ^ hds_gf2_mul8(d->a[p], s1[j]));
                s0[j] = hds_gf2_mul8(d->a_inv[p], x);
            }
            st = HDS_CF_BARRIER(HDS_CF_DOM_S3);
            break;
        case HDS_CF_DOM_S2:
            wipe(s0, n);
            wipe(s1, n);
            return -1;
        case HDS_CF_DOM_S3:
            return 0;
        case HDS_CF_DOM_D0:
        case HDS_CF_DOM_D1: /* never produced: labels the real flow never assigns to st */
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_DOM_S2);
            break;
        default:
            st = HDS_CF_BARRIER(HDS_CF_DOM_S2); /* fail-closed */
            break;
        }
    }
}

/* Flattened like hds_domain_to_shares (same HDS_CF_DOM_* states); the per-byte block additionally
 * folds ρ into the second share. */
HDS_AI_GUARDED int hds_domain_to_shares_rr(const hds_domain *d, const uint8_t *h, const uint8_t *rho, size_t n,
                            uint8_t *s0, uint8_t *s1) {
    size_t j;
    uint8_t cf_acc = 0;
    uint32_t st = HDS_CF_BARRIER(HDS_CF_DOM_S0);
    for (;;) {
        switch (st) {
        case HDS_CF_DOM_S0:
            st = HDS_CF_BARRIER(hds_rng_fill(s1, n) != 0 ? HDS_CF_DOM_S2 : HDS_CF_DOM_S1);
            break;
        case HDS_CF_DOM_S1:
            for (j = 0; j < n; j++) {
                size_t p = j % HDS_DOMAIN_POSITIONS;
                /* x = (h ⊕ c) ⊕ A·r = A·(k ⊕ ρ ⊕ r); m = A⁻¹·x; the second share absorbs ρ. */
                uint8_t x = (uint8_t)(h[j] ^ d->c[p]);
                x = (uint8_t)(x ^ hds_gf2_mul8(d->a[p], s1[j]));
                s0[j] = hds_gf2_mul8(d->a_inv[p], x);
                s1[j] = (uint8_t)(s1[j] ^ rho[j]);
            }
            st = HDS_CF_BARRIER(HDS_CF_DOM_S3);
            break;
        case HDS_CF_DOM_S2:
            wipe(s0, n);
            wipe(s1, n);
            return -1;
        case HDS_CF_DOM_S3:
            return 0;
        case HDS_CF_DOM_D0:
        case HDS_CF_DOM_D1:
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_DOM_S2);
            break;
        default:
            st = HDS_CF_BARRIER(HDS_CF_DOM_S2);
            break;
        }
    }
}

void hds_domain_rr(const hds_domain *d, const uint8_t *in, const uint8_t *rho, size_t n, uint8_t *out) {
    size_t j;
    for (j = 0; j < n; j++) out[j] = (uint8_t)(in[j] ^ hds_gf2_mul8(d->a[j % HDS_DOMAIN_POSITIONS], rho[j]));
}

/* Flattened dispatcher (states HDS_CF_DFS_*): S0 recombines every byte, S1 returns. */
HDS_AI_GUARDED void hds_domain_from_shares(const hds_domain *d, const uint8_t *s0, const uint8_t *s1, size_t n,
                            uint8_t *e) {
    size_t j;
    uint8_t cf_acc = 0;
    uint32_t st = HDS_CF_BARRIER(HDS_CF_DFS_S0);
    for (;;) {
        switch (st) {
        case HDS_CF_DFS_S0:
            for (j = 0; j < n; j++) {
                size_t p = j % HDS_DOMAIN_POSITIONS;
                uint8_t x = (uint8_t)(hds_gf2_mul8(d->a[p], s0[j]) ^ d->c[p]);
                e[j] = (uint8_t)(x ^ hds_gf2_mul8(d->a[p], s1[j]));
            }
            st = HDS_CF_BARRIER(HDS_CF_DFS_S1);
            break;
        case HDS_CF_DFS_S1:
            return;
        case HDS_CF_DFS_D0:
            HDS_CF_DEAD(cf_acc);
            st = HDS_CF_BARRIER(HDS_CF_DFS_S1);
            break;
        default:
            return;
        }
    }
}
