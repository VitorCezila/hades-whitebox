/*
 * hds_root.c — evaluator for the Chow decryption root, blob format v3 (v2 body + the root
 * external-encoding layers of docs/harden.md §2: the matrix L, an input layer that removes G before
 * round 1, and an output layer that re-applies G after T10).
 *
 * Spec: docs/chow-math.md §8 (pipeline), docs/harden.md §2 (G) and docs/table-format.md (layout).
 * The executable model is the test-only ChowEvaluator (generator/src/test/.../ChowTestSupport.kt).
 * If this file and the spec disagree, one of them is a bug.
 *
 * All multi-byte entries are read with explicit little-endian byte loads, so neither the blob's
 * alignment nor the host's endianness matters.
 */
#include "hds_root.h"

#include <string.h>

/* ---- Layout (docs/table-format.md "Body") ---- */
#define TYI_LEN (16u * 256u * 4u)                /* 16,384 */
#define XOR_TABLE_LEN 128u                       /* 256 packed 4-bit entries */
#define XOR_STAGE_LEN (4u * 3u * 8u * XOR_TABLE_LEN) /* 12,288 */
#define MBL_LEN (4u * 4u * 256u * 4u)            /* 16,384 */
#define ROUND_LEN (TYI_LEN + XOR_STAGE_LEN + MBL_LEN + XOR_STAGE_LEN) /* 57,344 */
#define T10_LEN (16u * 256u)                     /* 4,096 */

#define OFF_TYI 0u
#define OFF_X1 (OFF_TYI + TYI_LEN)
#define OFF_MBL (OFF_X1 + XOR_STAGE_LEN)
#define OFF_X2 (OFF_MBL + MBL_LEN)
#define OFF_T10 (9u * ROUND_LEN)

#if OFF_T10 + T10_LEN != HDS_ROOT_BODY_V12_LEN
#error "table layout does not add up to the v1/v2 body length"
#endif

/* InvShiftRows source index, chow-math §2: src(r + 4c) = r + 4((c - r) mod 4). Read as SRC[j] & 15:
 * the table sits in .rodata, and a tampered entry must not index outside s (android.md §4). */
static const uint8_t SRC[16] = {0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3};

static uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    int k;
    for (k = 0; k < 8; k++) v |= (uint64_t)p[k] << (8 * k);
    return v;
}

static void store_le64(uint64_t v, uint8_t *p) {
    int k;
    for (k = 0; k < 8; k++) p[k] = (uint8_t)(v >> (8 * k));
}

static uint16_t load_le16(const uint8_t *p) {
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

/* Hygiene only (not a security claim): wipe stack temporaries in a way the compiler keeps. */
static void root_memzero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

int hds_root_init(hds_root *root, const uint8_t *blob, size_t len) {
    if (root == NULL) return -1;
    root->body = NULL;
    root->stage = 0;
    if (blob == NULL || len != HDS_ROOT_BLOB_LEN) return -1;
    if (memcmp(blob, "HDSR", 4) != 0) return -1;
    if (load_le16(blob + 4) != HDS_ROOT_VERSION) return -1;
    if (blob[6] < HDS_ROOT_STAGE_A || blob[6] > HDS_ROOT_STAGE_C) return -1;
    if (blob[7] != 0u) return -1;
    if (load_le32(blob + 8) != HDS_ROOT_BODY_LEN) return -1;
    if (load_le32(blob + 12) != 0u) return -1;
    root->body = blob + HDS_ROOT_HEADER_LEN;
    root->stage = blob[6];
    return 0;
}

void hds_root_bind_unchecked(hds_root *root, const uint8_t *body) {
    root->body = body;
    root->stage = HDS_ROOT_STAGE_C;
}

/*
 * One 32-bit XOR as eight nibble tables (chow-math §7). `w` points at the 8 consecutive tables
 * (c, w, n = 0..7). Entry e = (x << 4) | y: low nibble of byte e >> 1 when e is even, high when odd.
 */
static uint32_t xor32(const uint8_t *w, uint32_t x, uint32_t y) {
    uint32_t r = 0;
    unsigned n;
    for (n = 0; n < 8u; n++) {
        unsigned e = (((x >> (4u * n)) & 0xFu) << 4) | ((y >> (4u * n)) & 0xFu);
        unsigned v = (w[n * XOR_TABLE_LEN + (e >> 1)] >> (4u * (e & 1u))) & 0xFu;
        r |= (uint32_t)v << (4u * n);
    }
    return r;
}

/* A = v0 ^ v1 (w = 0), B = v2 ^ v3 (w = 1), result = A ^ B (w = 2), for column c of one stage. */
static uint32_t xor_tree(const uint8_t *stage, unsigned c, const uint32_t v[4]) {
    const uint8_t *col = stage + (24u * c) * XOR_TABLE_LEN;
    uint32_t a = xor32(col + 0u * 8u * XOR_TABLE_LEN, v[0], v[1]);
    uint32_t b = xor32(col + 1u * 8u * XOR_TABLE_LEN, v[2], v[3]);
    return xor32(col + 2u * 8u * XOR_TABLE_LEN, a, b);
}

/*
 * One 64-bit nibble XOR of the root external-encoding layers (docs/harden.md §2). `node` points at
 * the 16 consecutive nibble tables of one XOR node; nibble n of the result comes from node table n.
 */
static uint64_t gxor64(const uint8_t *node, uint64_t x, uint64_t y) {
    uint64_t r = 0;
    unsigned n;
    for (n = 0; n < 16u; n++) {
        unsigned e = (unsigned)((((x >> (4u * n)) & 0xFu) << 4) | ((y >> (4u * n)) & 0xFu));
        unsigned v = (node[n * XOR_TABLE_LEN + (e >> 1)] >> (4u * (e & 1u))) & 0xFu;
        r |= (uint64_t)v << (4u * n);
    }
    return r;
}

/* The 7-node tree over 8 leaves ((0,1)(2,3)(4,5)(6,7) → (·)(·) → ·); returns node 6's value. */
static uint64_t gtree64(const uint8_t *tree, const uint64_t leaf[8]) {
    uint64_t v0 = gxor64(tree + 0u * HDS_ROOT_G_TREE_NODE_LEN, leaf[0], leaf[1]);
    uint64_t v1 = gxor64(tree + 1u * HDS_ROOT_G_TREE_NODE_LEN, leaf[2], leaf[3]);
    uint64_t v2 = gxor64(tree + 2u * HDS_ROOT_G_TREE_NODE_LEN, leaf[4], leaf[5]);
    uint64_t v3 = gxor64(tree + 3u * HDS_ROOT_G_TREE_NODE_LEN, leaf[6], leaf[7]);
    uint64_t v4 = gxor64(tree + 4u * HDS_ROOT_G_TREE_NODE_LEN, v0, v1);
    uint64_t v5 = gxor64(tree + 5u * HDS_ROOT_G_TREE_NODE_LEN, v2, v3);
    return gxor64(tree + 6u * HDS_ROOT_G_TREE_NODE_LEN, v4, v5);
}

void hds_root_apply_g(const hds_root *root, const uint8_t in8[8], uint8_t out8[8]) {
    const uint8_t *g = root->body + HDS_ROOT_OFF_G;
    uint64_t x = load_le64(in8);
    uint64_t y = 0;
    unsigned r;
    for (r = 0; r < 64u; r++) {
        uint64_t t = load_le64(g + 8u * r) & x; /* row r · x over GF(2): parity of the AND */
        t ^= t >> 32; t ^= t >> 16; t ^= t >> 8; t ^= t >> 4; t ^= t >> 2; t ^= t >> 1;
        y |= (t & 1u) << r;
    }
    store_le64(y, out8);
}

void hds_root_decrypt_block(const hds_root *root, const uint8_t in[HDS_ROOT_BLOCK],
                            uint8_t out[HDS_ROOT_BLOCK]) {
    uint8_t s[16], next[16];
    uint32_t a[4], m[4];
    unsigned i, c, r, t, k, j;

    memcpy(s, in, 16);
    /* Input layer (docs/harden.md §2): bytes 0..7 (= G(A)) become clear A under the round-1 input
     * encoding D_in; bytes 8..15 (= Ê(R)) pass through, their tables remove Ê. */
    {
        const uint8_t *gi = root->body + HDS_ROOT_OFF_GI;
        const uint8_t *intree = root->body + HDS_ROOT_OFF_INTREE;
        uint64_t leaf[8], din;
        unsigned b;
        for (b = 0; b < 8u; b++) leaf[b] = load_le64(gi + 8u * (256u * b + s[b]));
        din = gtree64(intree, leaf);
        for (b = 0; b < 8u; b++) s[b] = (uint8_t)(din >> (8u * b));
    }
    for (i = 0; i < 9u; i++) {
        const uint8_t *round = root->body + i * ROUND_LEN;
        const uint8_t *tyi = round + OFF_TYI;
        const uint8_t *x1 = round + OFF_X1;
        const uint8_t *mbl = round + OFF_MBL;
        const uint8_t *x2 = round + OFF_X2;
        for (c = 0; c < 4u; c++) {
            uint32_t u, v;
            for (r = 0; r < 4u; r++) {
                j = r + 4u * c;
                a[r] = load_le32(tyi + 4u * (256u * j + s[SRC[j] & 15u]));
            }
            u = xor_tree(x1, c, a);
            for (t = 0; t < 4u; t++) {
                m[t] = load_le32(mbl + 4u * (256u * (4u * c + t) + ((u >> (8u * t)) & 0xFFu)));
            }
            v = xor_tree(x2, c, m);
            for (k = 0; k < 4u; k++) next[k + 4u * c] = (uint8_t)(v >> (8u * k));
        }
        memcpy(s, next, 16);
    }
    {
        const uint8_t *t10 = root->body + OFF_T10;
        for (j = 0; j < 16u; j++) next[j] = t10[256u * j + s[SRC[j] & 15u]];
    }
    /* Output layer (docs/harden.md §2): T10's A-half bytes (under D_out) become raw G(pt_A); bytes
     * 8..15 (= Ê(pt)) pass through. */
    {
        const uint8_t *go = root->body + HDS_ROOT_OFF_GO;
        const uint8_t *outtree = root->body + HDS_ROOT_OFF_OUTTREE;
        uint64_t leaf[8], graw;
        unsigned b;
        for (b = 0; b < 8u; b++) leaf[b] = load_le64(go + 8u * (256u * b + next[b]));
        graw = gtree64(outtree, leaf);
        for (b = 0; b < 8u; b++) next[b] = (uint8_t)(graw >> (8u * b));
    }
    memcpy(out, next, 16); /* `out` written last, so in/out may alias */

    root_memzero(s, sizeof s);
    root_memzero(next, sizeof next);
    root_memzero(a, sizeof a);
    root_memzero(m, sizeof m);
}
