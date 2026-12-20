/* maes_support.c — see maes_support.h. TEST-ONLY. */
#include "maes_support.h"

#include <stdio.h>
#include <string.h>

int maes_load_domain(const char *dir, int idx, hds_domain *d) {
    char path[4096];
    uint8_t buf[HDS_DOMAIN_FILE_LEN + 1];
    size_t n;
    FILE *f;
    if (snprintf(path, sizeof path, "%s/d%d.hdse", dir, idx + 1) >= (int)sizeof path) return -1;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("cannot open %s\n", path);
        return -1;
    }
    n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (hds_domain_load(d, buf, n) != 0) {
        printf("%s: rejected by hds_domain_load (%zu bytes)\n", path, n);
        return -1;
    }
    return 0;
}

/* Bit-by-bit product, deliberately written differently from hds_gf2_mul8. */
static uint8_t mul8(const uint8_t rows[8], uint8_t x) {
    uint8_t y = 0;
    int r, b;
    for (r = 0; r < 8; r++) {
        int bit = 0;
        for (b = 0; b < 8; b++) bit ^= ((rows[r] >> b) & 1) & ((x >> b) & 1);
        y = (uint8_t)(y | (bit << r));
    }
    return y;
}

void maes_test_encode(const hds_domain *d, const uint8_t *k, size_t n, uint8_t *e) {
    size_t j;
    for (j = 0; j < n; j++) e[j] = (uint8_t)(mul8(d->a[j % 8], k[j]) ^ d->c[j % 8]);
}

void maes_test_decode(const hds_domain *d, const uint8_t *e, size_t n, uint8_t *k) {
    size_t j;
    for (j = 0; j < n; j++) k[j] = mul8(d->a_inv[j % 8], (uint8_t)(e[j] ^ d->c[j % 8]));
}

/* ---- Root external encoding G = L·x (docs/harden.md §2), TEST-ONLY. L is read from the v3 blob;
 * the harness applies G on the way in and computes L⁻¹ here to apply G⁻¹ on the way out. ---- */

static uint64_t ld64(const uint8_t *p) {
    uint64_t v = 0;
    int k;
    for (k = 0; k < 8; k++) v |= (uint64_t)p[k] << (8 * k);
    return v;
}

static void st64(uint64_t v, uint8_t *p) {
    int k;
    for (k = 0; k < 8; k++) p[k] = (uint8_t)(v >> (8 * k));
}

static uint64_t gmul(const uint64_t rows[64], uint64_t x) {
    uint64_t y = 0;
    int r;
    for (r = 0; r < 64; r++) {
        uint64_t t = rows[r] & x;
        t ^= t >> 32; t ^= t >> 16; t ^= t >> 8; t ^= t >> 4; t ^= t >> 2; t ^= t >> 1;
        y |= (t & 1u) << r;
    }
    return y;
}

/* Gauss–Jordan over GF(2); inv must be non-singular (it always is for a sampled L). */
static void ginv(const uint64_t rows[64], uint64_t inv[64]) {
    uint64_t a[64];
    int col, r;
    for (r = 0; r < 64; r++) { a[r] = rows[r]; inv[r] = (uint64_t)1 << r; }
    for (col = 0; col < 64; col++) {
        uint64_t bit = (uint64_t)1 << col;
        int pivot = -1;
        for (r = col; r < 64; r++) if (a[r] & bit) { pivot = r; break; }
        if (pivot < 0) return; /* singular: never happens for a sampled L */
        if (pivot != col) {
            uint64_t ta = a[pivot]; a[pivot] = a[col]; a[col] = ta;
            uint64_t ti = inv[pivot]; inv[pivot] = inv[col]; inv[col] = ti;
        }
        for (r = 0; r < 64; r++) if (r != col && (a[r] & bit)) { a[r] ^= a[col]; inv[r] ^= inv[col]; }
    }
}

void root_v3_decrypt(const hds_root *root, const hds_domain *d, const uint8_t in[16], uint8_t out[16]) {
    uint64_t rows[64], inv[64];
    uint8_t y[16];
    int r;
    const uint8_t *g = root->body + HDS_ROOT_OFF_G;
    for (r = 0; r < 64; r++) rows[r] = ld64(g + 8 * r);
    ginv(rows, inv);
    st64(gmul(rows, ld64(in)), y); /* Ĝ: G on bytes 0..7 */
    maes_test_encode(d, in + 8, 8, y + 8); /* Ĝ: E on bytes 8..15 */
    hds_root_decrypt_block(root, y, y);
    st64(gmul(inv, ld64(y)), out); /* Ĝ⁻¹: G⁻¹ on bytes 0..7 */
    maes_test_decode(d, y + 8, 8, out + 8); /* Ĝ⁻¹: E⁻¹ on bytes 8..15 */
}

void maes_root_g(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]) {
    uint64_t rows[64];
    const uint8_t *g = root->body + HDS_ROOT_OFF_G;
    int r;
    for (r = 0; r < 64; r++) rows[r] = ld64(g + 8 * r);
    st64(gmul(rows, ld64(in8)), out8);
}

void maes_root_ginv(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]) {
    uint64_t rows[64], inv[64];
    const uint8_t *g = root->body + HDS_ROOT_OFF_G;
    int r;
    for (r = 0; r < 64; r++) rows[r] = ld64(g + 8 * r);
    ginv(rows, inv);
    st64(gmul(inv, ld64(in8)), out8);
}

static int nib(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

int maes_hex(const char *s, uint8_t *out, size_t cap) {
    size_t len = strlen(s), i;
    if (len % 2 != 0 || len / 2 > cap) return -1;
    for (i = 0; i < len / 2; i++) {
        int hi = nib((unsigned char)s[2 * i]), lo = nib((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(len / 2);
}
