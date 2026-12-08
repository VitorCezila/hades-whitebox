/*
 * sha2_vectors.c — see sha2_vectors.h.
 */
#include "sha2_vectors.h"

#include "rsp_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

void sha2_check(sha2_tally *t, const char *source, const uint8_t *expected, const uint8_t *actual,
                size_t n)
{
    size_t i;
    if (memcmp(expected, actual, n) == 0) {
        t->pass++;
        return;
    }
    t->fail++;
    printf("FAIL [%s] %s\n", t->name, source);
    print_hex("expected", expected, n);
    print_hex("actual", actual, n);
    for (i = 0; i < n; i++) {
        if (expected[i] != actual[i]) {
            printf("FAIL [%s] %s: first diverging byte: index %u (expected %02x, actual %02x)\n",
                   t->name, source, (unsigned)i, expected[i], actual[i]);
            break;
        }
    }
}

static void fatal(sha2_tally *t, const char *file, unsigned line, const char *what)
{
    printf("FATAL [%s] %s line %u: %s\n", t->name, file, line, what);
    t->fatal = 1;
}

/* ------------------------------------------------------------------------------------------ */
/* FIPS 180-4 examples (NIST CSRC "SHA256.pdf" / "SHA2_Additional.pdf" example values)         */
/* ------------------------------------------------------------------------------------------ */

void sha2_run_fips_examples(const sha2_impl *impl, sha2_tally *t)
{
    static const char abc[] = "abc";
    static const char two[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const uint8_t abc_md[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    static const uint8_t two_md[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    };
    uint8_t md[32];
    impl->sha256((const uint8_t *)abc, 3, md);
    sha2_check(t, "FIPS 180-4 example \"abc\" (one block)", abc_md, md, 32);
    impl->sha256((const uint8_t *)two, 56, md);
    sha2_check(t, "FIPS 180-4 example 448-bit message (two blocks)", two_md, md, 32);
}

/* ------------------------------------------------------------------------------------------ */
/* SHA256ShortMsg / SHA256LongMsg                                                              */
/* ------------------------------------------------------------------------------------------ */

#define MAX_MSG 8192

void sha2_run_msg_file(const sha2_impl *impl, const char *dir, const char *file,
                       unsigned expected_cases, sha2_tally *t)
{
    rsp_reader r;
    char *name, *value;
    uint8_t *msg = (uint8_t *)malloc(MAX_MSG);
    uint8_t md[32], out[32];
    size_t msg_len = 0, md_len = 0;
    long len_bits = -1;
    int have_msg = 0, tok;
    unsigned n = 0;
    char source[160];

    if (msg == NULL || rsp_open(&r, dir, file) != 0) {
        fatal(t, file, 0, "cannot open");
        free(msg);
        return;
    }
    while ((tok = rsp_next(&r, &name, &value)) != RSP_EOF) {
        if (tok == RSP_ERROR) {
            fatal(t, file, r.lineno, "read error");
            break;
        }
        if (tok == RSP_HEADER) {
            if (strcmp(name, "L") != 0 || strcmp(value, "32") != 0) {
                fatal(t, file, r.lineno, "unexpected header");
                break;
            }
        } else if (strcmp(name, "Len") == 0) {
            len_bits = strtol(value, NULL, 10);
            have_msg = 0;
        } else if (strcmp(name, "Msg") == 0) {
            if (rsp_hex(value, msg, MAX_MSG, &msg_len) != 0) {
                fatal(t, file, r.lineno, "bad Msg");
                break;
            }
            have_msg = 1;
        } else if (strcmp(name, "MD") == 0) {
            if (len_bits < 0 || len_bits % 8 != 0 || !have_msg ||
                rsp_hex(value, md, sizeof(md), &md_len) != 0 || md_len != 32 ||
                (len_bits > 0 && (size_t)len_bits / 8 != msg_len)) {
                fatal(t, file, r.lineno, "malformed record");
                break;
            }
            impl->sha256(msg, (size_t)len_bits / 8, out);
            snprintf(source, sizeof(source), "%s Len=%ld", file, len_bits);
            sha2_check(t, source, md, out, 32);
            n++;
            len_bits = -1;
            have_msg = 0;
        } else {
            fatal(t, file, r.lineno, "unknown field");
            break;
        }
    }
    rsp_close(&r);
    free(msg);
    if (n != expected_cases) {
        printf("FATAL [%s] %s: read %u cases, expected %u\n", t->name, file, n, expected_cases);
        t->fatal = 1;
    }
    printf("  %s: %u cases\n", file, n);
}

/* ------------------------------------------------------------------------------------------ */
/* SHA256Monte                                                                                 */
/* ------------------------------------------------------------------------------------------ */

void sha2_run_monte(const sha2_impl *impl, const char *dir, sha2_tally *t)
{
    static const char file[] = "SHA256Monte.rsp";
    rsp_reader r;
    char *name, *value;
    uint8_t seed[32], expected[32], m[96], md[3][32];
    size_t len;
    long count = -1, next = 0;
    int have_seed = 0, tok, i;
    char source[96];

    if (rsp_open(&r, dir, file) != 0) {
        fatal(t, file, 0, "cannot open");
        return;
    }
    while ((tok = rsp_next(&r, &name, &value)) != RSP_EOF) {
        if (tok == RSP_ERROR) {
            fatal(t, file, r.lineno, "read error");
            break;
        }
        if (tok == RSP_HEADER) {
            if (strcmp(name, "L") != 0 || strcmp(value, "32") != 0) {
                fatal(t, file, r.lineno, "unexpected header");
                break;
            }
        } else if (strcmp(name, "Seed") == 0) {
            if (rsp_hex(value, seed, sizeof(seed), &len) != 0 || len != 32) {
                fatal(t, file, r.lineno, "bad Seed");
                break;
            }
            have_seed = 1;
        } else if (strcmp(name, "COUNT") == 0) {
            count = strtol(value, NULL, 10);
        } else if (strcmp(name, "MD") == 0) {
            if (!have_seed || count != next || rsp_hex(value, expected, 32, &len) != 0 ||
                len != 32) {
                fatal(t, file, r.lineno, "malformed checkpoint");
                break;
            }
            memcpy(md[0], seed, 32);
            memcpy(md[1], seed, 32);
            memcpy(md[2], seed, 32);
            for (i = 3; i < 1003; i++) {
                memcpy(m, md[0], 32);
                memcpy(m + 32, md[1], 32);
                memcpy(m + 64, md[2], 32);
                memcpy(md[0], md[1], 32);
                memcpy(md[1], md[2], 32);
                impl->sha256(m, sizeof(m), md[2]);
            }
            snprintf(source, sizeof(source), "%s COUNT=%ld", file, count);
            sha2_check(t, source, expected, md[2], 32);
            memcpy(seed, md[2], 32);
            next++;
        } else {
            fatal(t, file, r.lineno, "unknown field");
            break;
        }
    }
    rsp_close(&r);
    if (next != 100) {
        printf("FATAL [%s] %s: read %ld checkpoints, expected 100\n", t->name, file, next);
        t->fatal = 1;
    }
    printf("  %s: %ld checkpoints (100,000 hashes)\n", file, next);
}

/* ------------------------------------------------------------------------------------------ */
/* HMAC.rsp                                                                                    */
/* ------------------------------------------------------------------------------------------ */

void sha2_run_hmac_file(const sha2_impl *impl, const char *dir, sha2_tally *t)
{
    static const char file[] = "HMAC.rsp";
    rsp_reader r;
    char *name, *value;
    uint8_t key[256], msg[1024], mac[64], out[32];
    size_t key_len = 0, msg_len = 0, mac_len = 0;
    long l = -1, count = -1, klen = -1, tlen = -1;
    int have_key = 0, have_msg = 0, tok;
    unsigned run = 0, skipped = 0;
    char source[96];

    if (rsp_open(&r, dir, file) != 0) {
        fatal(t, file, 0, "cannot open");
        return;
    }
    while ((tok = rsp_next(&r, &name, &value)) != RSP_EOF) {
        if (tok == RSP_ERROR) {
            fatal(t, file, r.lineno, "read error");
            break;
        }
        if (tok == RSP_HEADER) {
            if (strcmp(name, "L") != 0) {
                fatal(t, file, r.lineno, "unexpected header");
                break;
            }
            l = strtol(value, NULL, 10);
        } else if (strcmp(name, "Count") == 0) {
            count = strtol(value, NULL, 10);
            klen = tlen = -1;
            have_key = have_msg = 0;
        } else if (strcmp(name, "Klen") == 0) {
            klen = strtol(value, NULL, 10);
        } else if (strcmp(name, "Tlen") == 0) {
            tlen = strtol(value, NULL, 10);
        } else if (strcmp(name, "Key") == 0) {
            have_key = rsp_hex(value, key, sizeof(key), &key_len) == 0;
        } else if (strcmp(name, "Msg") == 0) {
            have_msg = rsp_hex(value, msg, sizeof(msg), &msg_len) == 0;
        } else if (strcmp(name, "Mac") == 0) {
            if (l < 0 || count < 0 || !have_key || !have_msg || klen < 0 ||
                (size_t)klen != key_len || tlen < 1 ||
                rsp_hex(value, mac, sizeof(mac), &mac_len) != 0 || (size_t)tlen != mac_len) {
                fatal(t, file, r.lineno, "malformed record");
                break;
            }
            if (l != 32) {
                skipped++;
                continue;
            }
            if (tlen > 32) {
                fatal(t, file, r.lineno, "Tlen > 32 in [L=32]");
                break;
            }
            impl->hmac(key, key_len, msg, msg_len, out);
            snprintf(source, sizeof(source), "%s [L=32] Count=%ld Klen=%ld Tlen=%ld", file, count,
                     klen, tlen);
            sha2_check(t, source, mac, out, (size_t)tlen);
            run++;
        } else {
            fatal(t, file, r.lineno, "unknown field");
            break;
        }
    }
    rsp_close(&r);
    t->skipped += skipped;
    if (run != 225 || skipped != 1350) {
        printf("FATAL [%s] %s: %u run / %u skipped, expected 225 / 1350\n", t->name, file, run,
               skipped);
        t->fatal = 1;
    }
    printf("  %s: %u [L=32] cases, %u other-hash cases skipped\n", file, run, skipped);
}

/* ------------------------------------------------------------------------------------------ */
/* RFC 4231 §4.2-§4.8 (HMAC-SHA-256 rows only)                                                  */
/* ------------------------------------------------------------------------------------------ */

void sha2_run_rfc4231(const sha2_impl *impl, sha2_tally *t)
{
    static const char d2[] = "what do ya want for nothing?";
    static const char d6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    static const char d7[] =
        "This is a test using a larger than block-size key and a larger than block-size data. "
        "The key needs to be hashed before being used by the HMAC algorithm.";
    static const uint8_t mac[7][32] = {
        {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
         0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7},
        {0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
         0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43},
        {0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46, 0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91, 0x81, 0xa7,
         0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22, 0xd9, 0x63, 0x55, 0x14, 0xce, 0xd5, 0x65, 0xfe},
        {0x82, 0x55, 0x8a, 0x38, 0x9a, 0x44, 0x3c, 0x0e, 0xa4, 0xcc, 0x81, 0x98, 0x99, 0xf2, 0x08, 0x3a,
         0x85, 0xf0, 0xfa, 0xa3, 0xe5, 0x78, 0xf8, 0x07, 0x7a, 0x2e, 0x3f, 0xf4, 0x67, 0x29, 0x66, 0x5b},
        {0xa3, 0xb6, 0x16, 0x74, 0x73, 0x10, 0x0e, 0xe0, 0x6e, 0x0c, 0x79, 0x6c, 0x29, 0x55, 0x55, 0x2b},
        {0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f,
         0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54},
        {0x9b, 0x09, 0xff, 0xa7, 0x1b, 0x94, 0x2f, 0xcb, 0x27, 0x63, 0x5f, 0xbc, 0xd5, 0xb0, 0xe9, 0x44,
         0xbf, 0xdc, 0x63, 0x64, 0x4f, 0x07, 0x13, 0x93, 0x8a, 0x7f, 0x51, 0x53, 0x5c, 0x3a, 0x35, 0xe2},
    };
    uint8_t key[131], data[50], out[32];
    char source[64];
    int i;

    /* §4.2 case 1: key 0x0b x 20, "Hi There" */
    memset(key, 0x0b, 20);
    impl->hmac(key, 20, (const uint8_t *)"Hi There", 8, out);
    sha2_check(t, "RFC 4231 test case 1 (§4.2)", mac[0], out, 32);
    /* §4.3 case 2: key "Jefe" */
    impl->hmac((const uint8_t *)"Jefe", 4, (const uint8_t *)d2, strlen(d2), out);
    sha2_check(t, "RFC 4231 test case 2 (§4.3)", mac[1], out, 32);
    /* §4.4 case 3: key 0xaa x 20, data 0xdd x 50 */
    memset(key, 0xaa, 20);
    memset(data, 0xdd, 50);
    impl->hmac(key, 20, data, 50, out);
    sha2_check(t, "RFC 4231 test case 3 (§4.4)", mac[2], out, 32);
    /* §4.5 case 4: key 01..19 (25 bytes), data 0xcd x 50 */
    for (i = 0; i < 25; i++) {
        key[i] = (uint8_t)(i + 1);
    }
    memset(data, 0xcd, 50);
    impl->hmac(key, 25, data, 50, out);
    sha2_check(t, "RFC 4231 test case 4 (§4.5)", mac[3], out, 32);
    /* §4.6 case 5: key 0x0c x 20, truncated to 128 bits */
    memset(key, 0x0c, 20);
    impl->hmac(key, 20, (const uint8_t *)"Test With Truncation", 20, out);
    sha2_check(t, "RFC 4231 test case 5 (§4.6, 128-bit truncation)", mac[4], out, 16);
    /* §4.7 / §4.8 cases 6, 7: key 0xaa x 131 (> block size: hashed first) */
    memset(key, 0xaa, 131);
    impl->hmac(key, 131, (const uint8_t *)d6, strlen(d6), out);
    snprintf(source, sizeof(source), "RFC 4231 test case 6 (§4.7, %u-byte data)", (unsigned)strlen(d6));
    sha2_check(t, source, mac[5], out, 32);
    impl->hmac(key, 131, (const uint8_t *)d7, strlen(d7), out);
    snprintf(source, sizeof(source), "RFC 4231 test case 7 (§4.8, %u-byte data)", (unsigned)strlen(d7));
    sha2_check(t, source, mac[6], out, 32);
}

/* ------------------------------------------------------------------------------------------ */
/* KDFCTR_gen.rsp                                                                              */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    long count, l_bits, fixed_decl;
    uint8_t ki[256], fixed[512], ko[512];
    size_t ki_len, fixed_len, ko_len;
    int have_ki, have_fixed, have_ko;
} kdf_record;

void sha2_run_kdfctr(const sha2_impl *impl, const char *dir, unsigned rlens, sha2_tally *t)
{
    static const char file[] = "KDFCTR_gen.rsp";
    rsp_reader r;
    char *name, *value;
    char prf[64] = "", loc[64] = "";
    long rlen = -1;
    kdf_record *rec = (kdf_record *)calloc(1, sizeof(kdf_record));
    uint8_t out[512];
    unsigned records = 0, run[4] = {0, 0, 0, 0}, skipped = 0, k;
    int tok, bad = 0;
    char source[160];

    if (rec == NULL || rsp_open(&r, dir, file) != 0) {
        fatal(t, file, 0, "cannot open");
        free(rec);
        return;
    }
    while (!bad && (tok = rsp_next(&r, &name, &value)) != RSP_EOF) {
        if (tok == RSP_ERROR) {
            fatal(t, file, r.lineno, "read error");
            break;
        }
        if (tok == RSP_HEADER) {
            if (strcmp(name, "PRF") == 0) {
                snprintf(prf, sizeof(prf), "%s", value);
            } else if (strcmp(name, "CTRLOCATION") == 0) {
                snprintf(loc, sizeof(loc), "%s", value);
            } else if (strcmp(name, "RLEN") == 0) {
                rlen = strtol(value, NULL, 10); /* "32_BITS" -> 32 */
            } else {
                fatal(t, file, r.lineno, "unexpected header");
                bad = 1;
            }
            continue;
        }
        if (strcmp(name, "COUNT") == 0) {
            memset(rec, 0, sizeof(*rec));
            rec->count = strtol(value, NULL, 10);
            rec->l_bits = rec->fixed_decl = -1;
        } else if (strcmp(name, "L") == 0) {
            rec->l_bits = strtol(value, NULL, 10);
        } else if (strcmp(name, "KI") == 0) {
            rec->have_ki = rsp_hex(value, rec->ki, sizeof(rec->ki), &rec->ki_len) == 0;
            bad = !rec->have_ki;
        } else if (strcmp(name, "FixedInputDataByteLen") == 0) {
            rec->fixed_decl = strtol(value, NULL, 10);
        } else if (strcmp(name, "FixedInputData") == 0) {
            rec->have_fixed =
                rsp_hex(value, rec->fixed, sizeof(rec->fixed), &rec->fixed_len) == 0;
            bad = !rec->have_fixed;
        } else if (strcmp(name, "DataBeforeCtrLen") == 0 || strcmp(name, "DataAfterCtrLen") == 0 ||
                   strcmp(name, "DataBeforeCtrData") == 0 ||
                   strcmp(name, "DataAfterCtrData") == 0) {
            /* MIDDLE_FIXED sections only; never run */
        } else if (strcmp(name, "KO") == 0) {
            rec->have_ko = rsp_hex(value, rec->ko, sizeof(rec->ko), &rec->ko_len) == 0;
            if (!rec->have_ko || rec->count < 0 || rec->l_bits <= 0 || !rec->have_ki ||
                (size_t)rec->l_bits != 8 * rec->ko_len) {
                fatal(t, file, r.lineno, "malformed record");
                bad = 1;
                break;
            }
            records++;
            if (strcmp(prf, "HMAC_SHA256") != 0 || strcmp(loc, "BEFORE_FIXED") != 0 ||
                rlen < 8 || rlen > 32 || rlen % 8 != 0 || !(rlens & (1u << (rlen / 8 - 1)))) {
                skipped++;
                continue;
            }
            if (!rec->have_fixed || rec->fixed_decl < 0 ||
                (size_t)rec->fixed_decl != rec->fixed_len) {
                fatal(t, file, r.lineno, "malformed BEFORE_FIXED record");
                bad = 1;
                break;
            }
            snprintf(source, sizeof(source), "%s [HMAC_SHA256 BEFORE_FIXED RLEN=%ld] COUNT=%ld L=%ld",
                     file, rlen, rec->count, rec->l_bits);
            memset(out, 0, sizeof(out));
            if (impl->kdf_ctr(rec->ki, rec->ki_len, (unsigned)rlen, rec->fixed, rec->fixed_len, out,
                              rec->ko_len) != 0) {
                t->fail++;
                printf("FAIL [%s] %s: KDF refused\n", t->name, source);
            } else {
                sha2_check(t, source, rec->ko, out, rec->ko_len);
            }
            run[rlen / 8 - 1]++;
        } else {
            fatal(t, file, r.lineno, "unknown field");
            bad = 1;
        }
    }
    rsp_close(&r);
    free(rec);
    if (bad && !t->fatal) {
        fatal(t, file, r.lineno, "malformed field");
    }
    t->skipped += skipped;
    if (records != 4800) {
        printf("FATAL [%s] %s: read %u records, expected 4800\n", t->name, file, records);
        t->fatal = 1;
    }
    for (k = 0; k < 4; k++) {
        unsigned want = (rlens & (1u << k)) ? 40u : 0u;
        if (run[k] != want) {
            printf("FATAL [%s] %s: RLEN=%u ran %u cases, expected %u\n", t->name, file, 8 * (k + 1),
                   run[k], want);
            t->fatal = 1;
        }
    }
    printf("  %s: HMAC_SHA256 BEFORE_FIXED RLEN 8/16/24/32 ran %u/%u/%u/%u, %u other cases skipped\n",
           file, run[0], run[1], run[2], run[3], skipped);
}
