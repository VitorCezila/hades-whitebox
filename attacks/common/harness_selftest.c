/*
 * harness_selftest.c — the 4.2 oracle for the target driver (docs/attacks.md §7 row 4.2).
 *
 * Every input is made on the REFERENCE side (reference/: FIPS-197 AES, RFC 3394 KW, SP 800-38D
 * GCM), never by Hades, and every output of the driver is checked against the published answer:
 *
 *   gen   <vectors-dir> <script-out> <expect-out>
 *         For the first case of every IV96/Tag128 section (each PTlen x AADlen) of CAVP
 *         gcmDecrypt128.rsp and gcmDecrypt256.rsp:
 *         a Model A envelope KW_C1(H || k), H = 'H' 1 alg DECRYPT|ENCRYPT 0^4, made by the
 *         reference KW under the FIPS-197 C.1 root key; "unwrap" it, "decrypt" the case (PT, or
 *         AUTH for a FAIL case), and for a PASS case "encrypt" its PT (the result is checked by
 *         decrypting it with the reference GCM). Plus a one-bit-flipped envelope (INVALID_BLOB) and
 *         an unknown key name (BAD_HANDLE).
 *   gen-masked <script-out> <expect-out>
 *         The 4.5 working-key target (docs/attacks.md §7 row 4.5): a Model A envelope
 *         KW_C1(H || k_A1), k_A1 = the FIPS-197 Appendix A.1 key (EXAMPLE; deliberately not the
 *         root key), H usage DECRYPT|ENCRYPT. Unwrap it, encrypt a known 64-byte plaintext (checked
 *         with the reference GCM under k_A1), decrypt a reference-made case at a chosen IV, release.
 *         It proves the handle the attack traces holds k_A1.
 *   gen-device <script-out> <expect-out>
 *         The 5.5 DEVICE scope (docs/harden.md §11 row 5.5; format docs/key-domain.md §9.2): bind
 *         an EXAMPLE device secret, unwrap a k_A1 envelope with EXPORT, export it PERSISTENT and
 *         twice DEVICE. Each DEVICE blob is opened by the REFERENCE KDF + CMAC: header right, MAC
 *         valid under k_dev, field unpadded equal to the PERSISTENT blob's ê, nonces differ. Then
 *         device-new: a DEVICE export no longer verifies under the old secret. An encrypt proves
 *         the handle holds k_A1; after release, export is BAD_HANDLE.
 *   check <expect> <driver-output>
 *         HARNESS OK, or HARNESS FAILED at the first diverging line.
 *   check-silent <expect> <driver-output>
 *         for a library that must not work (the pre-seal image): SILENT OK if no unwrap succeeded.
 *
 * The expect file has one line per driver output line: "= <exact text>", or
 * "ENC <key> <aad> <pt>" (an encrypt result to verify with the reference GCM), or
 * "PER <usage>" / "DEV <d_sec> <usage>" / "DEVX <d_sec>" (the DEVICE checks of gen-device).
 * Example keys only: the root key is the published C.1 key; the working keys come from CAVP files.
 */
#define _POSIX_C_SOURCE 200809L /* getline, strtok_r */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes_ref.h"
#include "cmac_ref.h"
#include "gcm_ref.h"
#include "kdf_ref.h"
#include "kw_ref.h"
#include "rsp_reader.h"

#define CASES 32 /* max sections per file; at least MIN_CASES must be found */
#define MIN_CASES 10
#define CAP 256

/* The PUBLISHED FIPS-197 C.1 key, the root key of every measured library (example only). */
static const uint8_t ROOT_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

typedef struct {
    uint8_t key[32], iv[12], ct[CAP], aad[CAP], tag[16], pt[CAP];
    size_t key_len, ct_len, aad_len, pt_len;
    int fail;
} gcm_case;

static gcm_case cases[2 * CASES];
static unsigned n_cases = 0;

static void die(const char *what) {
    printf("HARNESS FAILED: %s\n", what);
    exit(1);
}

static void load_cases(const char *dir, const char *file) {
    rsp_reader rd;
    char *name, *value;
    long ivlen = -1, taglen = -1;
    int tok, in_rec = 0, take = 0, section_taken = 0;
    unsigned got = 0;
    gcm_case c;
    size_t n;
    if (rsp_open(&rd, dir, file) != 0) die("cannot open a CAVP gcmDecrypt file");
    memset(&c, 0, sizeof c);
    for (;;) {
        tok = rsp_next(&rd, &name, &value);
        if (tok == RSP_ERROR) die("CAVP file unreadable");
        if (tok == RSP_EOF || tok == RSP_HEADER || strcmp(name, "Count") == 0) {
            if (in_rec && take && !section_taken && got < CASES) {
                section_taken = 1;
                cases[n_cases++] = c;
                got++;
            }
            in_rec = 0;
            memset(&c, 0, sizeof c);
            if (tok == RSP_EOF) break;
            if (tok == RSP_HEADER) {
                section_taken = 0; /* a new [Keylen][IVlen][PTlen][AADlen][Taglen] section */
                if (strcmp(name, "IVlen") == 0) ivlen = strtol(value, NULL, 10);
                if (strcmp(name, "Taglen") == 0) taglen = strtol(value, NULL, 10);
                continue;
            }
            in_rec = 1;
            take = ivlen == 96 && taglen == 128;
            continue;
        }
        if (!in_rec || !take) continue;
        if (strcmp(name, "Key") == 0) {
            if (rsp_hex(value, c.key, sizeof c.key, &c.key_len) != 0) die("Key");
        } else if (strcmp(name, "IV") == 0) {
            if (rsp_hex(value, c.iv, sizeof c.iv, &n) != 0 || n != 12) die("IV");
        } else if (strcmp(name, "CT") == 0) {
            if (rsp_hex(value, c.ct, CAP, &c.ct_len) != 0) die("CT");
        } else if (strcmp(name, "AAD") == 0) {
            if (rsp_hex(value, c.aad, CAP, &c.aad_len) != 0) die("AAD");
        } else if (strcmp(name, "Tag") == 0) {
            if (rsp_hex(value, c.tag, sizeof c.tag, &n) != 0 || n != 16) die("Tag");
        } else if (strcmp(name, "PT") == 0) {
            if (rsp_hex(value, c.pt, CAP, &c.pt_len) != 0) die("PT");
        } else if (strcmp(name, "FAIL") == 0) {
            c.fail = 1;
        }
    }
    rsp_close(&rd);
    if (got < MIN_CASES) die("too few IV96/Tag128 sections");
}

static void put_hex(FILE *f, const uint8_t *p, size_t n) {
    size_t i;
    if (n == 0) {
        fputs("-", f);
        return;
    }
    for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
}

/* The PUBLISHED FIPS-197 Appendix A.1 key: the 4.5 working key (example only; hds_keycheck wk_a1). */
static const uint8_t WK_A1[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                  0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

/* Model A envelope of key by the reference KW under the C.1 root key. Returns its length. */
static size_t envelope_key_usage(const uint8_t *key, size_t key_len, uint8_t usage, uint8_t out[48]);
static size_t envelope_key(const uint8_t *key, size_t key_len, uint8_t out[48]) {
    return envelope_key_usage(key, key_len, 0x02 | 0x04, out); /* HDS_USAGE_DECRYPT | HDS_USAGE_ENCRYPT */
}
static size_t envelope_key_usage(const uint8_t *key, size_t key_len, uint8_t usage, uint8_t out[48]) {
    aes_ref_ctx kek;
    uint8_t p[40];
    memset(p, 0, sizeof p);
    p[0] = 'H';
    p[1] = 0x01;
    p[2] = key_len == 16 ? 0x01 : 0x02; /* HDS_ALG_AES128 / HDS_ALG_AES256 (wire bytes) */
    p[3] = usage;
    memcpy(p + 8, key, key_len);
    if (aes_ref_init(&kek, ROOT_KEY, 16) != 0 || kw_ref_wrap(&kek, p, 8 + key_len, out) != 0)
        die("reference KW");
    return 16 + key_len;
}

static size_t envelope(const gcm_case *c, uint8_t out[48]) { return envelope_key(c->key, c->key_len, out); }

static int gen(const char *vec, const char *script_path, const char *expect_path) {
    FILE *s = fopen(script_path, "w"), *x = fopen(expect_path, "w");
    unsigned i, name = 0, n_fail = 0, n_data = 0;
    uint8_t env[48];
    size_t el;
    if (s == NULL || x == NULL) die("cannot write the script");
    load_cases(vec, "gcmDecrypt128.rsp");
    load_cases(vec, "gcmDecrypt256.rsp");
    fprintf(s, "# 4.2 harness self-test: reference-made Model A envelopes under the FIPS-197 C.1 root key,\n"
               "# CAVP gcmDecrypt128/256 IV96/Tag128 cases (EXAMPLE keys only)\n");
    for (i = 0; i < n_cases; i++) {
        const gcm_case *c = &cases[i];
        el = envelope(c, env);
        fputs("unwrap ", s);
        put_hex(s, env, el);
        fputs("\n", s);
        fprintf(x, "= ok k%u\n", name);
        fprintf(s, "decrypt k%u ", name);
        put_hex(s, c->iv, 12);
        fputs(" ", s);
        put_hex(s, c->aad, c->aad_len);
        fputs(" ", s);
        if (c->ct_len > 0) put_hex(s, c->ct, c->ct_len); /* ct || tag as one field */
        put_hex(s, c->tag, 16);
        fputs("\n", s);
        if (c->fail) {
            fputs("= err AUTH\n", x);
            n_fail++;
        } else {
            if (c->pt_len > 0) n_data++;
            fputs("= ok ", x);
            put_hex(x, c->pt, c->pt_len);
            fputs("\n", x);
            fprintf(s, "encrypt k%u ", name);
            put_hex(s, c->aad, c->aad_len);
            fputs(" ", s);
            put_hex(s, c->pt, c->pt_len);
            fputs("\n", s);
            fputs("ENC ", x);
            put_hex(x, c->key, c->key_len);
            fputs(" ", x);
            put_hex(x, c->aad, c->aad_len);
            fputs(" ", x);
            put_hex(x, c->pt, c->pt_len);
            fputs("\n", x);
        }
        fprintf(s, "release k%u\n", name);
        fputs("= ok\n", x);
        name++;
    }
    /* A one-bit flip of the first envelope must be rejected with no key created. */
    el = envelope(&cases[0], env);
    env[el - 1] ^= 0x01;
    fputs("unwrap ", s);
    put_hex(s, env, el);
    fputs("\n", s);
    fputs("= err INVALID_BLOB\n", x);
    /* A name the driver never handed out reaches the engine as ref 0: BAD_HANDLE. */
    fprintf(s, "decrypt k%u ", name + 7);
    put_hex(s, cases[0].iv, 12);
    fputs(" - ", s);
    put_hex(s, cases[0].tag, 16);
    fputs("\n", s);
    fputs("= err BAD_HANDLE\n", x);
    if (fclose(s) != 0 || fclose(x) != 0) die("cannot write the script");
    /* The oracle must decrypt real data, not only check tags. */
    if (n_data == 0) die("no PASS case with a non-empty PT selected");
    printf("harness script: %u cases (%u FAIL, %u PASS with PT data), %u unwraps, + bit flip + "
           "unknown handle\n", n_cases, n_fail, n_data, name + 1);
    return 0;
}

/* The 4.5 working-key target script (see the header). */
static int gen_masked(const char *script_path, const char *expect_path) {
    FILE *s = fopen(script_path, "w"), *x = fopen(expect_path, "w");
    uint8_t env[48], pt[64], ct[64], tag[16], iv[12];
    aes_ref_ctx k;
    size_t el, i;
    if (s == NULL || x == NULL) die("cannot write the masked script");
    for (i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)i;
    for (i = 0; i < sizeof iv; i++) iv[i] = (uint8_t)(0xa0 + i);
    fprintf(s, "# 4.5 working-key target: Model A envelope KW_C1(H || k_A1) under the FIPS-197 C.1 root key,\n"
               "# k_A1 = FIPS-197 Appendix A.1 key (EXAMPLE). Line 1 creates k0 (ENCRYPT|DECRYPT, AES-128).\n");
    el = envelope_key(WK_A1, sizeof WK_A1, env);
    fputs("unwrap ", s);
    put_hex(s, env, el);
    fputs("\n", s);
    fputs("= ok k0\n", x);
    /* Encrypt: engine IV; the output must decrypt to pt under the reference GCM with k_A1. */
    fputs("encrypt k0 - ", s);
    put_hex(s, pt, sizeof pt);
    fputs("\n", s);
    fputs("ENC ", x);
    put_hex(x, WK_A1, sizeof WK_A1);
    fputs(" - ", x);
    put_hex(x, pt, sizeof pt);
    fputs("\n", x);
    /* Decrypt at a chosen IV: a reference-made C || T under k_A1 must give pt back. */
    if (aes_ref_init(&k, WK_A1, sizeof WK_A1) != 0 ||
        gcm_ref_encrypt(&k, iv, sizeof iv, NULL, 0, pt, sizeof pt, ct, tag, sizeof tag) != 0)
        die("reference GCM");
    fputs("decrypt k0 ", s);
    put_hex(s, iv, sizeof iv);
    fputs(" - ", s);
    put_hex(s, ct, sizeof ct);
    put_hex(s, tag, sizeof tag);
    fputs("\n", s);
    fputs("= ok ", x);
    put_hex(x, pt, sizeof pt);
    fputs("\n", x);
    /* The same case with one tag bit flipped: AUTH. */
    tag[15] ^= 0x01;
    fputs("decrypt k0 ", s);
    put_hex(s, iv, sizeof iv);
    fputs(" - ", s);
    put_hex(s, ct, sizeof ct);
    put_hex(s, tag, sizeof tag);
    fputs("\n", s);
    fputs("= err AUTH\n", x);
    fputs("release k0\n", s);
    fputs("= ok\n", x);
    if (fclose(s) != 0 || fclose(x) != 0) die("cannot write the masked script");
    printf("masked script: k_A1 envelope, 1 encrypt, 2 decrypts at a chosen IV, release\n");
    return 0;
}

/* TEST-ONLY example device secrets (never a real device's). */
static const uint8_t DSEC_A[32] = {0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2d, 0x64, 0x65, 0x76,
                                   0x69, 0x63, 0x65, 0x2d, 0x41, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                   0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
#define DEV_USAGE (0x02 | 0x04 | 0x10) /* DECRYPT | ENCRYPT | EXPORT */

static int gen_device(const char *script_path, const char *expect_path) {
    FILE *s = fopen(script_path, "w"), *x = fopen(expect_path, "w");
    uint8_t env[48], pt[32];
    size_t el, i;
    if (s == NULL || x == NULL) die("cannot write the device script");
    for (i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)(0x30 + i);
    fprintf(s, "# 5.5 DEVICE scope: EXAMPLE device secret, k_A1 (FIPS-197 A.1, EXAMPLE) with EXPORT\n");
    fputs("device-bind ", s);
    put_hex(s, DSEC_A, sizeof DSEC_A);
    fputs("\n", s);
    fputs("= ok\n", x);
    el = envelope_key_usage(WK_A1, sizeof WK_A1, DEV_USAGE, env);
    fputs("unwrap ", s);
    put_hex(s, env, el);
    fputs("\n", s);
    fputs("= ok k0\n", x);
    fputs("export k0 persistent\n", s);
    fprintf(x, "PER %02x\n", DEV_USAGE);
    for (i = 0; i < 2; i++) {
        fputs("export k0 device\n", s);
        fputs("DEV ", x);
        put_hex(x, DSEC_A, sizeof DSEC_A);
        fprintf(x, " %02x\n", DEV_USAGE);
    }
    fputs("device-new\n", s);
    fputs("= ok\n", x);
    fputs("export k0 device\n", s);
    fputs("DEVX ", x);
    put_hex(x, DSEC_A, sizeof DSEC_A);
    fputs("\n", x);
    fputs("encrypt k0 - ", s);
    put_hex(s, pt, sizeof pt);
    fputs("\n", s);
    fputs("ENC ", x);
    put_hex(x, WK_A1, sizeof WK_A1);
    fputs(" - ", x);
    put_hex(x, pt, sizeof pt);
    fputs("\n", x);
    fputs("release k0\n", s);
    fputs("= ok\n", x);
    fputs("export k0 device\n", s);
    fputs("= err BAD_HANDLE\n", x);
    if (fclose(s) != 0 || fclose(x) != 0) die("cannot write the device script");
    printf("device script: bind, k_A1 unwrap, PERSISTENT + 2 DEVICE exports, device-new, encrypt, release\n");
    return 0;
}

/* DEVICE checker state: the PERSISTENT blob's tag and ê, and the last DEVICE nonce. */
static uint8_t per_tag[8], per_e[32], last_nonce[16];
static size_t per_len = 0;
static int have_nonce = 0;

/* "ok <hex>" -> bytes; returns the length or 0. */
static size_t ok_blob(const char *got, uint8_t *b, size_t cap) {
    size_t n;
    if (strncmp(got, "ok ", 3) != 0 || rsp_hex(got + 3, b, cap, &n) != 0) return 0;
    return n;
}

static int per_ok(const char *spec, const char *got) {
    uint8_t b[64];
    size_t n = ok_blob(got, b, sizeof b);
    unsigned usage = (unsigned)strtoul(spec, NULL, 16);
    if (n != 48 || memcmp(b, "HDS1", 4) != 0 || b[12] != 0x01 || b[13] != usage || b[14] != 0x01 || b[15] != 0)
        return 0;
    memcpy(per_tag, b + 4, 8);
    memcpy(per_e, b + 16, 16);
    per_len = 16;
    return 1;
}

/* Opens a DEVICE blob under d_sec with the reference: 1 if the MAC verifies (and *e_ok if the
 * unpadded field equals the PERSISTENT ê). */
static int dev_open(const uint8_t *b, size_t n, const uint8_t d[32], int *e_ok) {
    static const char lmac[] = "hades/device-mac/v1", lpad[] = "hades/device-pad/v1";
    uint8_t kdev[16], pad[32], t[16];
    aes_ref_ctx k;
    size_t i, kl = n - 48;
    int mac;
    if (kdf_hmac_sha256_ref(d, 32, (const uint8_t *)lmac, sizeof lmac - 1, NULL, 0, kdev, 16) != 0 ||
        kdf_hmac_sha256_ref(d, 32, (const uint8_t *)lpad, sizeof lpad - 1, b + 16, 16, pad, kl) != 0 ||
        aes_ref_init(&k, kdev, 16) != 0 || cmac_ref_generate(&k, b, n - 16, t, 16) != 0)
        die("reference KDF / CMAC");
    mac = memcmp(t, b + n - 16, 16) == 0;
    *e_ok = kl == per_len;
    for (i = 0; i < kl && *e_ok; i++) *e_ok = (uint8_t)(b[32 + i] ^ pad[i]) == per_e[i];
    return mac;
}

static int dev_ok(const char *spec, const char *got, int expect_mac) {
    char dh[80];
    unsigned usage = 0;
    uint8_t d[32], b[80];
    size_t dl, n = ok_blob(got, b, sizeof b);
    int e_ok = 0, mac;
    if (per_len == 0 || n != 64) return 0;
    if (expect_mac) {
        if (sscanf(spec, "%79s %x", dh, &usage) != 2) return 0;
    } else if (sscanf(spec, "%79s", dh) != 1) {
        return 0;
    }
    if (rsp_hex(dh, d, sizeof d, &dl) != 0 || dl != 32) return 0;
    if (memcmp(b, "HDS1", 4) != 0 || memcmp(b + 4, per_tag, 8) != 0 || b[12] != 0x01 || b[14] != 0x03 || b[15] != 0)
        return 0;
    if (expect_mac && b[13] != usage) return 0;
    if (have_nonce && memcmp(b + 16, last_nonce, 16) == 0) return 0; /* a fresh nonce per export */
    memcpy(last_nonce, b + 16, 16);
    have_nonce = 1;
    if (memcmp(b + 32, per_e, 16) == 0) return 0; /* the field must not be ê */
    mac = dev_open(b, n, d, &e_ok);
    return expect_mac ? (mac && e_ok) : !mac;
}

static int hex_field(const char *s, uint8_t *out, size_t cap, size_t *len) {
    if (strcmp(s, "-") == 0) {
        *len = 0;
        return 0;
    }
    return rsp_hex(s, out, cap, len);
}

/* An encrypt output "ok <iv> <ct||tag>" decrypts, under the reference GCM, to the expected PT. */
static int enc_ok(char *spec, const char *got) {
    char *save = NULL, *kh = strtok_r(spec, " \n", &save), *ah = strtok_r(NULL, " \n", &save),
         *ph = strtok_r(NULL, " \n", &save);
    char iv_h[32], ct_h[600];
    uint8_t key[32], aad[CAP], pt[CAP], iv[12], ct[CAP + 16], dec[CAP + 16];
    size_t kl, al, pl, ivl, cl;
    aes_ref_ctx k;
    if (kh == NULL || ah == NULL || ph == NULL) return 0;
    if (sscanf(got, "ok %31s %599s", iv_h, ct_h) != 2) return 0;
    if (rsp_hex(kh, key, sizeof key, &kl) != 0 || hex_field(ah, aad, sizeof aad, &al) != 0 ||
        hex_field(ph, pt, sizeof pt, &pl) != 0 || rsp_hex(iv_h, iv, sizeof iv, &ivl) != 0 || ivl != 12 ||
        rsp_hex(ct_h, ct, sizeof ct, &cl) != 0 || cl != pl + 16)
        return 0;
    if (aes_ref_init(&k, key, kl) != 0) return 0;
    if (gcm_ref_decrypt(&k, iv, 12, aad, al, ct, pl, ct + pl, 16, dec) != 0) return 0;
    return memcmp(dec, pt, pl) == 0;
}

static void chomp(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

static int check(const char *expect_path, const char *out_path, int silent) {
    FILE *x = fopen(expect_path, "r"), *o = fopen(out_path, "r");
    char *xl = NULL, *ol = NULL;
    size_t xc = 0, oc = 0;
    unsigned line = 0, n_ok = 0, n_enc = 0, unwraps = 0, unwrap_ok = 0;
    if (x == NULL || o == NULL) die("cannot open the expect or output file");
    while (getline(&xl, &xc, x) != -1) {
        line++;
        if (getline(&ol, &oc, o) == -1) {
            printf("HARNESS FAILED: output ends at line %u\n", line);
            return 1;
        }
        chomp(xl);
        chomp(ol);
        if (strncmp(xl, "= ok k", 6) == 0 || strcmp(xl, "= err INVALID_BLOB") == 0) {
            unwraps++;
            if (strncmp(ol, "ok k", 4) == 0) unwrap_ok++;
        }
        if (silent) continue;
        if (strncmp(xl, "ENC ", 4) == 0) {
            if (!enc_ok(xl + 4, ol)) {
                printf("HARNESS FAILED: line %u: encrypt output does not decrypt to the case PT under "
                       "the reference GCM\n", line);
                return 1;
            }
            n_enc++;
        } else if (strncmp(xl, "PER ", 4) == 0 || strncmp(xl, "DEV ", 4) == 0 || strncmp(xl, "DEVX ", 5) == 0) {
            int good = xl[0] == 'P' ? per_ok(xl + 4, ol) : xl[3] == 'X' ? dev_ok(xl + 5, ol, 0) : dev_ok(xl + 4, ol, 1);
            if (!good) {
                printf("HARNESS FAILED: line %u: %.4s check failed on \"%.60s\"\n", line, xl, ol);
                return 1;
            }
        } else if (strcmp(xl + 2, ol) != 0) {
            printf("HARNESS FAILED: line %u: expected \"%.60s\", got \"%.60s\"\n", line, xl + 2, ol);
            return 1;
        }
        n_ok++;
    }
    if (getline(&ol, &oc, o) != -1) {
        printf("HARNESS FAILED: extra output after line %u\n", line);
        return 1;
    }
    free(xl);
    free(ol);
    fclose(x);
    fclose(o);
    if (silent) {
        if (unwrap_ok != 0) {
            printf("SILENT FAILED: %u/%u unwraps succeeded on a library that must not work\n", unwrap_ok, unwraps);
            return 1;
        }
        printf("SILENT OK: 0/%u unwraps succeeded\n", unwraps);
        return 0;
    }
    printf("HARNESS OK: %u/%u lines (%u encrypts verified by the reference GCM)\n", n_ok, line, n_enc);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "gen") == 0) return gen(argv[2], argv[3], argv[4]);
    if (argc == 4 && strcmp(argv[1], "gen-masked") == 0) return gen_masked(argv[2], argv[3]);
    if (argc == 4 && strcmp(argv[1], "gen-device") == 0) return gen_device(argv[2], argv[3]);
    if (argc == 4 && strcmp(argv[1], "check") == 0) return check(argv[2], argv[3], 0);
    if (argc == 4 && strcmp(argv[1], "check-silent") == 0) return check(argv[2], argv[3], 1);
    fprintf(stderr, "usage: harness_selftest gen <vectors-dir> <script> <expect> | gen-masked <script> <expect> | gen-device <script> <expect> | check[-silent] <expect> <output>\n");
    return 2;
}
