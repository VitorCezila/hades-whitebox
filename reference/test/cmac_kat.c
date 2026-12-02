/*
 * cmac_kat.c — known-answer tests for the reference AES-CMAC (NIST SP 800-38B).
 *
 * Usage: cmac_kat <vectors_dir>
 *
 *   - SP 800-38B (2005, with the corrected Appendix D) D.1 AES-128 and D.3 AES-256: L = CIPH_K(0),
 *     K1, K2 and Examples 1-4 / 9-12 (Mlen 0, 128, 320, 512 bits);
 *   - NIST CAVP CMACGenAES128/256.rsp (96 cases each): the generated tag must equal Mac;
 *   - NIST CAVP CMACVerAES128/256.rsp (240 cases each, 48 with Result = P): P must verify,
 *     F must be rejected.
 *
 * Every case runs; exact counts are asserted per file, so a truncated or misread file fails.
 * All keys are public NIST test keys (reference/vectors/README.md).
 */
#include "aes_ref.h"
#include "cmac_ref.h"
#include "rsp_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    unsigned pass;
    unsigned fail;
} set_result;

#define MAX_SETS 16
static set_result g_sets[MAX_SETS];
static int g_nsets;
static int g_fatal;

static set_result *new_set(const char *name)
{
    if (g_nsets >= MAX_SETS) {
        fprintf(stderr, "internal error: too many sets\n");
        exit(2);
    }
    g_sets[g_nsets].name = name;
    g_sets[g_nsets].pass = 0;
    g_sets[g_nsets].fail = 0;
    return &g_sets[g_nsets++];
}

static void print_hex(const char *label, const uint8_t *b, size_t n)
{
    size_t i;
    printf("    %-10s ", label);
    if (n > 64) {
        printf("(%u bytes) ", (unsigned)n);
        n = 64;
    }
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

static void check_bytes(set_result *set, const char *source, const uint8_t *key, size_t key_len,
                        const uint8_t *expected, const uint8_t *actual, size_t n)
{
    size_t i;
    if (memcmp(expected, actual, n) == 0) {
        set->pass++;
        return;
    }
    set->fail++;
    printf("FAIL [%s] %s\n", set->name, source);
    print_hex("key", key, key_len);
    print_hex("expected", expected, n);
    print_hex("actual", actual, n);
    for (i = 0; i < n; i++) {
        if (expected[i] != actual[i]) {
            printf("    first diverging byte: index %u (expected %02x, actual %02x)\n",
                   (unsigned)i, expected[i], actual[i]);
            break;
        }
    }
}

/* ------------------------------------------------------------------------------------------ */
/* SP 800-38B Appendix D (corrected version, in the 2005 PDF; see vectors/README.md)          */
/* ------------------------------------------------------------------------------------------ */

/* The common 64-byte string the D examples truncate. */
static const uint8_t D_MSG[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
};
static const size_t D_MLEN[4] = {0, 16, 40, 64}; /* 0, 128, 320, 512 bits */

typedef struct {
    const char *name;
    size_t key_len;
    uint8_t key[32];
    uint8_t l[16], k1[16], k2[16];
    uint8_t t[4][16];
} d_example;

static const d_example D_EXAMPLES[2] = {
    {"SP 800-38B D.1 (AES-128, Examples 1-4)",
     16,
     {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c},
     {0x7d, 0xf7, 0x6b, 0x0c, 0x1a, 0xb8, 0x99, 0xb3, 0x3e, 0x42, 0xf0, 0x47, 0xb9, 0x1b, 0x54, 0x6f},
     {0xfb, 0xee, 0xd6, 0x18, 0x35, 0x71, 0x33, 0x66, 0x7c, 0x85, 0xe0, 0x8f, 0x72, 0x36, 0xa8, 0xde},
     {0xf7, 0xdd, 0xac, 0x30, 0x6a, 0xe2, 0x66, 0xcc, 0xf9, 0x0b, 0xc1, 0x1e, 0xe4, 0x6d, 0x51, 0x3b},
     {{0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46},
      {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c},
      {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27},
      {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe}}},
    {"SP 800-38B D.3 (AES-256, Examples 9-12)",
     32,
     {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
      0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4},
     {0xe5, 0x68, 0xf6, 0x81, 0x94, 0xcf, 0x76, 0xd6, 0x17, 0x4d, 0x4c, 0xc0, 0x43, 0x10, 0xa8, 0x54},
     {0xca, 0xd1, 0xed, 0x03, 0x29, 0x9e, 0xed, 0xac, 0x2e, 0x9a, 0x99, 0x80, 0x86, 0x21, 0x50, 0x2f},
     {0x95, 0xa3, 0xda, 0x06, 0x53, 0x3d, 0xdb, 0x58, 0x5d, 0x35, 0x33, 0x01, 0x0c, 0x42, 0xa0, 0xd9},
     {{0x02, 0x89, 0x62, 0xf6, 0x1b, 0x7b, 0xf8, 0x9e, 0xfc, 0x6b, 0x55, 0x1f, 0x46, 0x67, 0xd9, 0x83},
      {0x28, 0xa7, 0x02, 0x3f, 0x45, 0x2e, 0x8f, 0x82, 0xbd, 0x4b, 0xf2, 0x8d, 0x8c, 0x37, 0xc3, 0x5c},
      {0xaa, 0xf3, 0xd8, 0xf1, 0xde, 0x56, 0x40, 0xc2, 0x32, 0xf5, 0xb1, 0x69, 0xb9, 0xc9, 0x11, 0xe6},
      {0xe1, 0x99, 0x21, 0x90, 0x54, 0x9f, 0x6e, 0xd5, 0x69, 0x6a, 0x2c, 0x05, 0x6c, 0x31, 0x54, 0x10}}},
};

static void test_appendix_d(const d_example *d)
{
    set_result *set = new_set(d->name);
    aes_ref_ctx ctx;
    uint8_t l[16], k1[16], k2[16], t[16];
    char source[96];
    int i;

    if (aes_ref_init(&ctx, d->key, d->key_len) != 0) {
        set->fail++;
        printf("FAIL [%s] aes_ref_init rejected the key\n", set->name);
        return;
    }
    cmac_ref_subkeys(&ctx, l, k1, k2);
    check_bytes(set, "L = CIPH_K(0^128)", d->key, d->key_len, d->l, l, 16);
    check_bytes(set, "K1", d->key, d->key_len, d->k1, k1, 16);
    check_bytes(set, "K2", d->key, d->key_len, d->k2, k2, 16);
    for (i = 0; i < 4; i++) {
        snprintf(source, sizeof(source), "example Mlen = %u bits", (unsigned)(8 * D_MLEN[i]));
        if (cmac_ref_generate(&ctx, D_MSG, D_MLEN[i], t, 16) != 0) {
            set->fail++;
            printf("FAIL [%s] %s: generate refused\n", set->name, source);
            continue;
        }
        check_bytes(set, source, d->key, d->key_len, d->t[i], t, 16);
        if (cmac_ref_verify(&ctx, D_MSG, D_MLEN[i], d->t[i], 16) == 0) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] %s: verify rejected the published tag\n", set->name, source);
        }
    }
}

/* ------------------------------------------------------------------------------------------ */
/* CAVP CMACGen / CMACVer                                                                      */
/* ------------------------------------------------------------------------------------------ */

#define MAX_MSG 65536

typedef struct {
    long count;
    long klen, mlen, tlen;
    int have_key, have_msg, have_mac, have_result;
    uint8_t key[32];
    size_t key_len;
    uint8_t *msg;
    size_t msg_hex_len;
    uint8_t mac[16];
    size_t mac_len;
    int result_pass; /* Ver: 1 = P, 0 = F */
} cmac_record;

static void record_reset(cmac_record *rec)
{
    rec->count = -1;
    rec->klen = rec->mlen = rec->tlen = -1;
    rec->have_key = rec->have_msg = rec->have_mac = rec->have_result = 0;
}

/* Runs one complete record. Returns 0, or -1 on a malformed record (fatal). */
static int run_record(set_result *set, const char *filename, int verify, size_t file_key_len,
                      const cmac_record *rec, unsigned *n_pass_cases)
{
    char source[256];
    aes_ref_ctx ctx;
    uint8_t t[16];

    snprintf(source, sizeof(source), "%s Count=%ld", filename, rec->count);
    if (rec->count < 0 || !rec->have_key || !rec->have_msg || !rec->have_mac ||
        rec->klen != (long)file_key_len || rec->key_len != file_key_len || rec->mlen < 0 ||
        rec->tlen < 1 || rec->tlen > 16 || (size_t)rec->tlen != rec->mac_len ||
        (rec->mlen > 0 && (size_t)rec->mlen != rec->msg_hex_len) ||
        verify != rec->have_result) {
        printf("FATAL [%s] %s: malformed or incomplete record\n", filename, source);
        return -1;
    }
    if (aes_ref_init(&ctx, rec->key, rec->key_len) != 0) {
        set->fail++;
        printf("FAIL [%s] %s: aes_ref_init rejected the key\n", set->name, source);
        return 0;
    }
    if (!verify) {
        cmac_ref_generate(&ctx, rec->msg, (size_t)rec->mlen, t, (size_t)rec->tlen);
        check_bytes(set, source, rec->key, rec->key_len, rec->mac, t, (size_t)rec->tlen);
        return 0;
    }
    if (rec->result_pass) {
        (*n_pass_cases)++;
    }
    if ((cmac_ref_verify(&ctx, rec->msg, (size_t)rec->mlen, rec->mac, (size_t)rec->tlen) == 0) ==
        rec->result_pass) {
        set->pass++;
    } else {
        set->fail++;
        printf("FAIL [%s] %s: %s\n", set->name, source,
               rec->result_pass ? "P vector was rejected" : "F vector was accepted");
        print_hex("key", rec->key, rec->key_len);
        print_hex("msg", rec->msg, (size_t)rec->mlen);
        print_hex("mac", rec->mac, rec->mac_len);
    }
    return 0;
}

static void run_cmac_file(const char *dir, const char *filename, int verify, size_t key_len,
                          unsigned expected_cases, unsigned expected_pass)
{
    rsp_reader r;
    set_result *set = new_set(filename);
    cmac_record rec;
    unsigned n_cases = 0, n_pass_cases = 0;
    int tok, bad = 0, in_record = 0;
    char *name, *value;

    rec.msg = (uint8_t *)malloc(MAX_MSG);
    if (rec.msg == NULL || rsp_open(&r, dir, filename) != 0) {
        printf("FATAL [%s] cannot open %s/%s\n", filename, dir, filename);
        g_fatal = 1;
        free(rec.msg);
        return;
    }
    record_reset(&rec);

    while (!bad) {
        tok = rsp_next(&r, &name, &value);
        if (tok == RSP_ERROR || tok == RSP_HEADER) {
            printf("FATAL [%s] line %u: unexpected content\n", filename, r.lineno);
            bad = 1;
            break;
        }
        if (tok == RSP_EOF || strcmp(name, "Count") == 0) {
            if (in_record) {
                if (run_record(set, filename, verify, key_len, &rec, &n_pass_cases) != 0) {
                    bad = 1;
                    break;
                }
                n_cases++;
            }
            if (tok == RSP_EOF) {
                break;
            }
            record_reset(&rec);
            rec.count = strtol(value, NULL, 10);
            in_record = 1;
            continue;
        }
        if (!in_record) {
            printf("FATAL [%s] line %u: field before Count\n", filename, r.lineno);
            bad = 1;
        } else if (strcmp(name, "Klen") == 0) {
            rec.klen = strtol(value, NULL, 10);
        } else if (strcmp(name, "Mlen") == 0) {
            rec.mlen = strtol(value, NULL, 10);
        } else if (strcmp(name, "Tlen") == 0) {
            rec.tlen = strtol(value, NULL, 10);
        } else if (strcmp(name, "Key") == 0) {
            rec.have_key = rsp_hex(value, rec.key, sizeof(rec.key), &rec.key_len) == 0;
            bad = !rec.have_key;
        } else if (strcmp(name, "Msg") == 0) {
            rec.have_msg = rsp_hex(value, rec.msg, MAX_MSG, &rec.msg_hex_len) == 0;
            bad = !rec.have_msg;
        } else if (strcmp(name, "Mac") == 0) {
            rec.have_mac = rsp_hex(value, rec.mac, sizeof(rec.mac), &rec.mac_len) == 0;
            bad = !rec.have_mac;
        } else if (strcmp(name, "Result") == 0) {
            rec.have_result = 1;
            if (value[0] == 'P') {
                rec.result_pass = 1;
            } else if (value[0] == 'F') {
                rec.result_pass = 0;
            } else {
                bad = 1;
            }
        } else {
            printf("FATAL [%s] line %u: unknown field '%s'\n", filename, r.lineno, name);
            bad = 1;
        }
        if (bad) {
            printf("FATAL [%s] line %u: malformed '%s'\n", filename, r.lineno, name);
        }
    }
    rsp_close(&r);
    free(rec.msg);

    if (bad) {
        g_fatal = 1;
    }
    if (n_cases != expected_cases || (verify && n_pass_cases != expected_pass)) {
        printf("FATAL [%s] read %u cases (%u P), expected %u (%u P)\n", filename, n_cases,
               n_pass_cases, expected_cases, expected_pass);
        g_fatal = 1;
    }
    if (verify) {
        printf("  %s: %u cases (%u P, %u F)\n", filename, n_cases, n_pass_cases,
               n_cases - n_pass_cases);
    } else {
        printf("  %s: %u cases\n", filename, n_cases);
    }
}

/* ------------------------------------------------------------------------------------------ */

static void test_bad_tlen(void)
{
    set_result *set = new_set("generate/verify reject tlen 0 and 17");
    aes_ref_ctx ctx;
    uint8_t t[32] = {0};
    aes_ref_init(&ctx, D_EXAMPLES[0].key, 16);
    set->pass += cmac_ref_generate(&ctx, D_MSG, 16, t, 0) == -1;
    set->pass += cmac_ref_generate(&ctx, D_MSG, 16, t, 17) == -1;
    set->pass += cmac_ref_verify(&ctx, D_MSG, 16, t, 0) == -1;
    set->pass += cmac_ref_verify(&ctx, D_MSG, 16, t, 17) == -1;
    set->fail = 4 - set->pass;
    if (set->fail) {
        printf("FAIL [%s] an out-of-range tlen was accepted\n", set->name);
    }
}

int main(int argc, char **argv)
{
    unsigned total_pass = 0, total_fail = 0;
    int k;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <vectors_dir>\n", argv[0]);
        return 2;
    }
    printf("Hades reference AES-CMAC - known-answer tests\n");
    test_appendix_d(&D_EXAMPLES[0]);
    test_appendix_d(&D_EXAMPLES[1]);
    test_bad_tlen();
    run_cmac_file(argv[1], "CMACGenAES128.rsp", 0, 16, 96, 0);
    run_cmac_file(argv[1], "CMACGenAES256.rsp", 0, 32, 96, 0);
    run_cmac_file(argv[1], "CMACVerAES128.rsp", 1, 16, 240, 48);
    run_cmac_file(argv[1], "CMACVerAES256.rsp", 1, 32, 240, 48);

    printf("\nSummary:\n");
    for (k = 0; k < g_nsets; k++) {
        printf("  %s  %5u/%-5u  %s\n", g_sets[k].fail == 0 ? "PASS" : "FAIL", g_sets[k].pass,
               g_sets[k].pass + g_sets[k].fail, g_sets[k].name);
        total_pass += g_sets[k].pass;
        total_fail += g_sets[k].fail;
    }
    printf("TOTAL: %u passed, %u failed%s\n", total_pass, total_fail,
           g_fatal ? " - FATAL: vector input problem (see above)" : "");
    return (total_fail == 0 && !g_fatal) ? 0 : 1;
}
