/*
 * gcm_kat.c — known-answer tests for the reference AES-GCM (NIST SP 800-38D).
 *
 * Usage: gcm_kat <vectors_dir>
 *
 *   - NIST CAVP gcmEncryptExtIV128/256.rsp (7,875 cases each): CT and Tag must match, and the
 *     case must decrypt back to PT;
 *   - NIST CAVP gcmDecrypt128/256.rsp (7,875 cases each; 4,011 / 3,919 are FAIL): a FAIL case must
 *     be rejected with the output zeroed, every other case must decrypt to PT;
 *   - a deterministic random encrypt -> decrypt round-trip with tag/ciphertext/AAD tamper checks.
 *
 * Every parameter set in the files is run (IV 8/96/1024 bits, tags 32..128 bits): nothing is
 * skipped. Each record's field lengths are checked against its [..len] headers, and exact counts
 * are asserted per file. All keys are public NIST test keys (reference/vectors/README.md).
 */
#include "aes_ref.h"
#include "gcm_ref.h"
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
    for (i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

/* Returns 1 if equal; otherwise prints the first diverging byte and returns 0. */
static int same(const char *what, const uint8_t *expected, const uint8_t *actual, size_t n)
{
    size_t i;
    if (n == 0 || memcmp(expected, actual, n) == 0) {
        return 1;
    }
    for (i = 0; i < n; i++) {
        if (expected[i] != actual[i]) {
            printf("    %s first diverging byte: index %u (expected %02x, actual %02x)\n", what,
                   (unsigned)i, expected[i], actual[i]);
            break;
        }
    }
    return 0;
}

static int all_zero(const uint8_t *b, size_t n)
{
    size_t i;
    uint8_t acc = 0;
    for (i = 0; i < n; i++) {
        acc |= b[i];
    }
    return acc == 0;
}

/* ------------------------------------------------------------------------------------------ */
/* CAVP files                                                                                  */
/* ------------------------------------------------------------------------------------------ */

#define FIELD_CAP 256 /* the largest field in the files is a 1024-bit IV (128 B) */

typedef struct {
    /* [..] headers of the current group, in bits */
    long keylen, ivlen, ptlen, aadlen, taglen;
    /* current record */
    long count;
    int have_key, have_iv, have_pt, have_aad, have_ct, have_tag, is_fail;
    uint8_t key[32], iv[FIELD_CAP], pt[FIELD_CAP], aad[FIELD_CAP], ct[FIELD_CAP], tag[16];
    size_t key_len, iv_len, pt_len, aad_len, ct_len, tag_len;
} gcm_record;

static void record_reset(gcm_record *r)
{
    r->count = -1;
    r->have_key = r->have_iv = r->have_pt = r->have_aad = r->have_ct = r->have_tag = 0;
    r->is_fail = 0;
}

static void print_case(const gcm_record *r)
{
    print_hex("key", r->key, r->key_len);
    print_hex("iv", r->iv, r->iv_len);
    print_hex("aad", r->aad, r->aad_len);
    print_hex("ct", r->ct, r->ct_len);
    print_hex("tag", r->tag, r->tag_len);
}

/* Runs one complete record. Returns 0, or -1 if it is malformed (fatal). */
static int run_record(set_result *set, const char *filename, int decrypt, size_t file_key_len,
                      const gcm_record *r, unsigned *n_fail_cases)
{
    char source[256];
    aes_ref_ctx ctx;
    uint8_t out[FIELD_CAP], tag[16];
    int ok = 1;
    int rc;

    snprintf(source, sizeof(source), "%s [Keylen = %ld, IVlen = %ld, PTlen = %ld, AADlen = %ld, "
             "Taglen = %ld] Count=%ld", filename, r->keylen, r->ivlen, r->ptlen, r->aadlen,
             r->taglen, r->count);
    /* Field lengths must agree with the group headers: a misparse cannot slip through. */
    if (r->count < 0 || !r->have_key || !r->have_iv || !r->have_aad || !r->have_ct ||
        !r->have_tag || (decrypt ? (r->have_pt == r->is_fail) : (!r->have_pt || r->is_fail)) ||
        r->keylen != (long)(8 * file_key_len) || r->key_len != file_key_len ||
        (long)(8 * r->iv_len) != r->ivlen || (long)(8 * r->aad_len) != r->aadlen ||
        (long)(8 * r->ct_len) != r->ptlen || (long)(8 * r->tag_len) != r->taglen ||
        (r->have_pt && r->pt_len != r->ct_len)) {
        printf("FATAL [%s] %s: malformed or incomplete record\n", filename, source);
        return -1;
    }
    if (aes_ref_init(&ctx, r->key, r->key_len) != 0) {
        set->fail++;
        printf("FAIL [%s] %s: aes_ref_init rejected the key\n", set->name, source);
        return 0;
    }

    if (!decrypt) {
        rc = gcm_ref_encrypt(&ctx, r->iv, r->iv_len, r->aad, r->aad_len, r->pt, r->pt_len, out,
                             tag, r->tag_len);
        if (rc != 0) {
            printf("FAIL [%s] %s: encrypt refused the parameters\n", set->name, source);
            ok = 0;
        } else {
            if (!same("CT", r->ct, out, r->ct_len) || !same("Tag", r->tag, tag, r->tag_len)) {
                printf("FAIL [%s] %s ENCRYPT\n", set->name, source);
                print_case(r);
                print_hex("actual ct", out, r->ct_len);
                print_hex("actual tag", tag, r->tag_len);
                ok = 0;
            }
            rc = gcm_ref_decrypt(&ctx, r->iv, r->iv_len, r->aad, r->aad_len, r->ct, r->ct_len,
                                 r->tag, r->tag_len, out);
            if (rc != 0 || !same("PT", r->pt, out, r->pt_len)) {
                printf("FAIL [%s] %s: the vector does not decrypt back to PT\n", set->name,
                       source);
                ok = 0;
            }
        }
    } else {
        memset(out, 0xa5, sizeof(out));
        rc = gcm_ref_decrypt(&ctx, r->iv, r->iv_len, r->aad, r->aad_len, r->ct, r->ct_len,
                             r->tag, r->tag_len, out);
        if (r->is_fail) {
            (*n_fail_cases)++;
            if (rc == 0) {
                printf("FAIL [%s] %s: FAIL vector was accepted\n", set->name, source);
                print_case(r);
                ok = 0;
            } else if (!all_zero(out, r->ct_len)) {
                printf("FAIL [%s] %s: rejected, but the output was not zeroed\n", set->name,
                       source);
                ok = 0;
            }
        } else if (rc != 0) {
            printf("FAIL [%s] %s: valid vector was rejected\n", set->name, source);
            print_case(r);
            ok = 0;
        } else if (!same("PT", r->pt, out, r->pt_len)) {
            printf("FAIL [%s] %s DECRYPT\n", set->name, source);
            print_case(r);
            print_hex("expected", r->pt, r->pt_len);
            print_hex("actual", out, r->pt_len);
            ok = 0;
        }
    }
    if (ok) {
        set->pass++;
    } else {
        set->fail++;
    }
    return 0;
}

static int parse_field(const char *value, uint8_t *out, size_t cap, size_t *len)
{
    return rsp_hex(value, out, cap, len) == 0;
}

static void run_gcm_file(const char *dir, const char *filename, int decrypt, size_t key_len,
                         unsigned expected_cases, unsigned expected_fail)
{
    rsp_reader rd;
    set_result *set = new_set(filename);
    gcm_record *r = (gcm_record *)calloc(1, sizeof(gcm_record));
    unsigned n_cases = 0, n_fail_cases = 0;
    int tok, bad = 0, in_record = 0;
    char *name, *value;

    if (r == NULL || rsp_open(&rd, dir, filename) != 0) {
        printf("FATAL [%s] cannot open %s/%s\n", filename, dir, filename);
        g_fatal = 1;
        free(r);
        return;
    }
    r->keylen = r->ivlen = r->ptlen = r->aadlen = r->taglen = -1;
    record_reset(r);

    while (!bad) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR) {
            printf("FATAL [%s] line %u: unreadable\n", filename, rd.lineno);
            bad = 1;
            break;
        }
        /* A record ends at the next Count, the next header group, or EOF. */
        if (tok == RSP_EOF || tok == RSP_HEADER || strcmp(name, "Count") == 0) {
            if (in_record) {
                if (run_record(set, filename, decrypt, key_len, r, &n_fail_cases) != 0) {
                    bad = 1;
                    break;
                }
                n_cases++;
                in_record = 0;
                record_reset(r);
            }
            if (tok == RSP_EOF) {
                break;
            }
            if (tok == RSP_HEADER) {
                long v = strtol(value, NULL, 10);
                if (strcmp(name, "Keylen") == 0) r->keylen = v;
                else if (strcmp(name, "IVlen") == 0) r->ivlen = v;
                else if (strcmp(name, "PTlen") == 0) r->ptlen = v;
                else if (strcmp(name, "AADlen") == 0) r->aadlen = v;
                else if (strcmp(name, "Taglen") == 0) r->taglen = v;
                else {
                    printf("FATAL [%s] line %u: unknown header '%s'\n", filename, rd.lineno, name);
                    bad = 1;
                }
                continue;
            }
            r->count = strtol(value, NULL, 10);
            in_record = 1;
            continue;
        }
        if (!in_record) {
            printf("FATAL [%s] line %u: field before Count\n", filename, rd.lineno);
            bad = 1;
        } else if (strcmp(name, "Key") == 0) {
            bad = !(r->have_key = parse_field(value, r->key, sizeof(r->key), &r->key_len));
        } else if (strcmp(name, "IV") == 0) {
            bad = !(r->have_iv = parse_field(value, r->iv, FIELD_CAP, &r->iv_len));
        } else if (strcmp(name, "PT") == 0) {
            bad = !(r->have_pt = parse_field(value, r->pt, FIELD_CAP, &r->pt_len));
        } else if (strcmp(name, "AAD") == 0) {
            bad = !(r->have_aad = parse_field(value, r->aad, FIELD_CAP, &r->aad_len));
        } else if (strcmp(name, "CT") == 0) {
            bad = !(r->have_ct = parse_field(value, r->ct, FIELD_CAP, &r->ct_len));
        } else if (strcmp(name, "Tag") == 0) {
            bad = !(r->have_tag = parse_field(value, r->tag, sizeof(r->tag), &r->tag_len));
        } else if (strcmp(name, "FAIL") == 0 && value[0] == '\0') {
            r->is_fail = 1;
        } else {
            printf("FATAL [%s] line %u: unknown field '%s'\n", filename, rd.lineno, name);
            bad = 1;
        }
        if (bad) {
            printf("FATAL [%s] line %u: malformed '%s'\n", filename, rd.lineno, name);
        }
    }
    rsp_close(&rd);
    free(r);

    if (bad) {
        g_fatal = 1;
    }
    if (n_cases != expected_cases || n_fail_cases != expected_fail) {
        printf("FATAL [%s] read %u cases (%u FAIL), expected %u (%u FAIL)\n", filename, n_cases,
               n_fail_cases, expected_cases, expected_fail);
        g_fatal = 1;
    }
    printf("  %s: %u cases (%u FAIL)\n", filename, n_cases, n_fail_cases);
}

/* ------------------------------------------------------------------------------------------ */
/* Round-trip + tamper (NOT an oracle on its own: the CAVP files are)                          */
/* ------------------------------------------------------------------------------------------ */

static uint64_t g_rng = 0x2545f4914f6cdd1dULL; /* fixed seed: deterministic run */

static uint64_t xorshift64(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static void fill_random(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        b[i] = (uint8_t)(xorshift64() >> 56);
    }
}

static void test_round_trip(unsigned iterations)
{
    static const size_t TAG_LENS[] = {4, 8, 12, 13, 14, 15, 16};
    set_result *set = new_set("random round-trip + tag/CT/AAD tamper rejected");
    unsigned it;
    for (it = 0; it < iterations; it++) {
        aes_ref_ctx ctx;
        uint8_t key[32], iv[64], aad[64], pt[100], ct[100], back[100], tag[16], bad[16];
        size_t key_len = (it & 1) ? 32 : 16;
        size_t iv_len = 1 + (size_t)(xorshift64() % 64);
        size_t aad_len = (size_t)(xorshift64() % 65);
        size_t pt_len = (size_t)(xorshift64() % 101);
        size_t tag_len = TAG_LENS[xorshift64() % 7];
        int ok = 1;

        if (it % 4 == 0) {
            iv_len = 12; /* exercise the 96-bit J0 path often */
        }
        fill_random(key, key_len);
        fill_random(iv, iv_len);
        fill_random(aad, aad_len);
        fill_random(pt, pt_len);
        aes_ref_init(&ctx, key, key_len);
        ok &= gcm_ref_encrypt(&ctx, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag, tag_len) == 0;
        ok &= gcm_ref_decrypt(&ctx, iv, iv_len, aad, aad_len, ct, pt_len, tag, tag_len, back) == 0;
        ok &= pt_len == 0 || memcmp(pt, back, pt_len) == 0;

        memcpy(bad, tag, tag_len); /* one flipped tag bit */
        bad[xorshift64() % tag_len] ^= (uint8_t)(1u << (xorshift64() % 8));
        ok &= gcm_ref_decrypt(&ctx, iv, iv_len, aad, aad_len, ct, pt_len, bad, tag_len, back) == -1;
        ok &= all_zero(back, pt_len);
        if (pt_len > 0) { /* one flipped ciphertext bit */
            size_t at = (size_t)(xorshift64() % pt_len);
            ct[at] ^= 0x01;
            ok &= gcm_ref_decrypt(&ctx, iv, iv_len, aad, aad_len, ct, pt_len, tag, tag_len,
                                  back) == -1;
            ct[at] ^= 0x01;
        }
        if (aad_len > 0) { /* one flipped AAD bit */
            aad[0] ^= 0x80;
            ok &= gcm_ref_decrypt(&ctx, iv, iv_len, aad, aad_len, ct, pt_len, tag, tag_len,
                                  back) == -1;
        }
        if (ok) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] iteration %u (key %u B, iv %u B, aad %u B, pt %u B, tag %u B)\n",
                   set->name, it, (unsigned)key_len, (unsigned)iv_len, (unsigned)aad_len,
                   (unsigned)pt_len, (unsigned)tag_len);
        }
    }
}

static void test_bad_params(void)
{
    set_result *set = new_set("encrypt/decrypt reject iv_len 0 and tag_len 0/5/11/17");
    static const size_t BAD_TAGS[] = {0, 5, 11, 17};
    aes_ref_ctx ctx;
    uint8_t key[16] = {0}, iv[12] = {0}, buf[16] = {0}, tag[32] = {0};
    size_t i;
    aes_ref_init(&ctx, key, 16);
    if (gcm_ref_encrypt(&ctx, iv, 0, NULL, 0, buf, 16, buf, tag, 16) == -1 &&
        gcm_ref_decrypt(&ctx, iv, 0, NULL, 0, buf, 16, tag, 16, buf) == -1) {
        set->pass++;
    } else {
        set->fail++;
        printf("FAIL [%s] iv_len 0 was accepted\n", set->name);
    }
    for (i = 0; i < sizeof(BAD_TAGS) / sizeof(BAD_TAGS[0]); i++) {
        if (gcm_ref_encrypt(&ctx, iv, 12, NULL, 0, buf, 16, buf, tag, BAD_TAGS[i]) == -1 &&
            gcm_ref_decrypt(&ctx, iv, 12, NULL, 0, buf, 16, tag, BAD_TAGS[i], buf) == -1) {
            set->pass++;
        } else {
            set->fail++;
            printf("FAIL [%s] tag_len %u was accepted\n", set->name, (unsigned)BAD_TAGS[i]);
        }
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
    printf("Hades reference AES-GCM - known-answer tests\n");
    run_gcm_file(argv[1], "gcmEncryptExtIV128.rsp", 0, 16, 7875, 0);
    run_gcm_file(argv[1], "gcmEncryptExtIV256.rsp", 0, 32, 7875, 0);
    run_gcm_file(argv[1], "gcmDecrypt128.rsp", 1, 16, 7875, 4011);
    run_gcm_file(argv[1], "gcmDecrypt256.rsp", 1, 32, 7875, 3919);
    test_bad_params();
    test_round_trip(2000);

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
