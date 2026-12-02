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
