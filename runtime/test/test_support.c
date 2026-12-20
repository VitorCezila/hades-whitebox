/* test_support.c — see test_support.h. TEST-ONLY. */
#include "test_support.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hds_root.h"

uint8_t *read_sized_blob(const char *dir, const char *name, size_t len) {
    char path[4096];
    FILE *f;
    uint8_t *buf;
    size_t n;
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path) return NULL;
    f = fopen(path, "rb");
    if (f == NULL) {
        printf("cannot open %s\n", path);
        return NULL;
    }
    buf = malloc(len + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    n = fread(buf, 1, len + 1, f);
    fclose(f);
    if (n != len) {
        printf("%s: expected %zu bytes, read %zu\n", path, len, n);
        free(buf);
        return NULL;
    }
    return buf;
}

uint8_t *read_blob(const char *dir, const char *name) {
    return read_sized_blob(dir, name, HDS_ROOT_BLOB_LEN);
}

uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void splitmix_block(uint64_t *x, uint8_t out[16]) {
    uint64_t lo = splitmix64(x), hi = splitmix64(x);
    int i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(lo >> (8 * i));
        out[8 + i] = (uint8_t)(hi >> (8 * i));
    }
}

static int hex_nibble(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

int parse_hex16(const char *s, uint8_t out[16]) {
    size_t i;
    if (strlen(s) != 32) return -1;
    for (i = 0; i < 16; i++) {
        int hi = hex_nibble((unsigned char)s[2 * i]);
        int lo = hex_nibble((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}
