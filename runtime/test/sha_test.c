/*
 * sha_test.c — the runtime's SHA-256, HMAC-SHA-256 and SP 800-108 KDF (hds_sha256.c) against the
 * vectors and against the reference oracle (docs/android.md §10 row 3.2).
 *
 * Usage: sha_test <vectors_dir> <kdf_manifest> [--perturb-ref]
 *
 *   1. Vectors, through the same runners as reference/test/sha_kat.c (sha2_vectors.c): FIPS 180-4
 *      examples, CAVP SHA256ShortMsg/LongMsg/Monte, RFC 4231 1-7, CAVP HMAC [L=32], CAVP KDFCTR
 *      HMAC_SHA256 BEFORE_FIXED RLEN=32 (the runtime counter is 32 bits; RLEN 8/16/24 are counted
 *      as skipped). The message-file and HMAC vectors run twice: one-shot, and fed through
 *      update() in pseudorandom chunks (0..129 bytes) to cross every block boundary.
 *   2. Differential vs the reference on public-seed pseudorandom inputs: 10,000 SHA-256 messages
 *      (0..1,100 B), 5,000 HMACs (key 0..200 B, message 0..600 B), 2,000 labelled KDFs (K_I
 *      1..100 B incl. 64 B as M ‖ D; out 1..400 B incl. the 176 B seal length) and 1,000 raw
 *      KDFs, every runtime input chunked.
 *   3. The generator's labelled-KDF fixtures (<blob dir>/kdf/manifest.txt, Kdf.derive on the JDK's
 *      HmacSHA256): the runtime must reproduce every line. This is the generator <-> runtime
 *      contract the seal of docs/android.md §5.3 depends on.
 *   4. KDF argument refusals.
 *
 * --perturb-ref (negative control): flips one bit of the reference output of the first case of
 * each differential family; the test must then report those mismatches and fail.
 *
 * Every key here is a public test key or public-seed pseudorandom data.
 */
#include "hds_sha256.h"

#include "hmac_ref.h"
#include "kdf_ref.h"
#include "sha256_ref.h"
#include "rsp_reader.h"
#include "sha2_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* xorshift64* — public, fixed seed; test data only. */
static uint64_t g_rng = 0x48616465735f3332ull; /* "Hades_32" */

static uint64_t rnd(void)
{
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return g_rng * 0x2545f4914f6cdd1dull;
}

static size_t rnd_below(size_t n)
{
    return (size_t)(rnd() % n);
}

static void rnd_fill(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        b[i] = (uint8_t)rnd();
    }
}

/* ---- runtime adapters for the vector runners ---- */

static void rt_sha256(const uint8_t *msg, size_t len, uint8_t d[32])
{
    hds_sha256(msg, len, d);
}

static void sha_chunked(hds_sha256_ctx *c, const uint8_t *msg, size_t len)
{
    size_t n;
    while (len > 0) {
        n = rnd_below(130);
        if (n > len) {
            n = len;
        }
        hds_sha256_update(c, msg, n); /* n == 0 is a legal no-op call */
        msg += n;
        len -= n;
    }
}

static void rt_sha256_chunked(const uint8_t *msg, size_t len, uint8_t d[32])
{
    hds_sha256_ctx c;
    hds_sha256_init(&c);
    sha_chunked(&c, msg, len);
    hds_sha256_final(&c, d);
}

static void rt_hmac(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                    uint8_t mac[32])
{
    hds_hmac_sha256(key, key_len, msg, msg_len, mac);
}

static void rt_hmac_chunked(const uint8_t *key, size_t key_len, const uint8_t *msg,
                            size_t msg_len, uint8_t mac[32])
{
    hds_hmac_sha256_ctx c;
    size_t n;
    hds_hmac_sha256_init(&c, key, key_len);
    while (msg_len > 0) {
        n = rnd_below(130);
        if (n > msg_len) {
            n = msg_len;
        }
        hds_hmac_sha256_update(&c, msg, n);
        msg += n;
        msg_len -= n;
    }
    hds_hmac_sha256_final(&c, mac);
}

static int rt_kdf_ctr(const uint8_t *ki, size_t ki_len, unsigned rlen_bits, const uint8_t *fixed,
                      size_t fixed_len, uint8_t *out, size_t out_len)
{
    if (rlen_bits != 32) {
        return -1; /* never called: the runner selects RLEN=32 only */
    }
    return hds_kdf_ctr_hmac_sha256_raw(ki, ki_len, fixed, fixed_len, out, out_len);
}

/* ---- differential ---- */

static int g_perturb;

static void perturb_first(unsigned i, uint8_t *ref)
{
    if (g_perturb && i == 0) {
        ref[0] ^= 0x01;
    }
}

static void diff_sha(sha2_tally *t)
{
    static uint8_t msg[1100];
    uint8_t a[32], b[32];
    char source[64];
    unsigned i;
    size_t len;
    for (i = 0; i < 10000; i++) {
        len = rnd_below(1101);
        rnd_fill(msg, len);
        sha256_ref(msg, len, a);
        perturb_first(i, a);
        rt_sha256_chunked(msg, len, b);
        snprintf(source, sizeof(source), "differential SHA-256 case %u (len %u)", i, (unsigned)len);
        sha2_check(t, source, a, b, 32);
    }
}

static void diff_hmac(sha2_tally *t)
{
    static uint8_t key[200], msg[600];
    uint8_t a[32], b[32];
    char source[80];
    unsigned i;
    size_t klen, mlen;
    for (i = 0; i < 5000; i++) {
        klen = rnd_below(201);
        mlen = rnd_below(601);
        rnd_fill(key, klen);
        rnd_fill(msg, mlen);
        hmac_sha256_ref(key, klen, msg, mlen, a);
        perturb_first(i, a);
        rt_hmac_chunked(key, klen, msg, mlen, b);
        snprintf(source, sizeof(source), "differential HMAC case %u (key %u, msg %u)", i,
                 (unsigned)klen, (unsigned)mlen);
        sha2_check(t, source, a, b, 32);
    }
}

static void diff_kdf(sha2_tally *t)
{
    static uint8_t ki[100], label[40], ctx[40], fixed[120], a[400], b[400];
    char source[112];
    unsigned i;
    size_t ki_len, label_len, ctx_len, fixed_len, out_len;
    int ra, rb;

    for (i = 0; i < 2000; i++) {
        ki_len = (i % 10 == 0) ? 64 : 1 + rnd_below(100);
        label_len = rnd_below(41);
        ctx_len = rnd_below(41);
        out_len = (i % 7 == 0) ? 176 : 1 + rnd_below(400);
        rnd_fill(ki, ki_len);
        rnd_fill(label, label_len);
        rnd_fill(ctx, ctx_len);
        ra = kdf_hmac_sha256_ref(ki, ki_len, label, label_len, ctx, ctx_len, a, out_len);
        perturb_first(i, a);
        rb = hds_kdf_hmac_sha256(ki, ki_len, label, label_len, ctx, ctx_len, b, out_len);
        snprintf(source, sizeof(source), "differential KDF case %u (ki %u, label %u, ctx %u, out %u)",
                 i, (unsigned)ki_len, (unsigned)label_len, (unsigned)ctx_len, (unsigned)out_len);
        if (ra != 0 || rb != 0) {
            t->fail++;
            printf("FAIL [%s] %s: refused (ref %d, runtime %d)\n", t->name, source, ra, rb);
            continue;
        }
        sha2_check(t, source, a, b, out_len);
    }
    for (i = 0; i < 1000; i++) {
        ki_len = 1 + rnd_below(100);
        fixed_len = rnd_below(121);
        out_len = 1 + rnd_below(400);
        rnd_fill(ki, ki_len);
        rnd_fill(fixed, fixed_len);
        ra = kdf_ctr_hmac_sha256_ref(ki, ki_len, 32, fixed, fixed_len, a, out_len);
        perturb_first(i, a);
        rb = hds_kdf_ctr_hmac_sha256_raw(ki, ki_len, fixed, fixed_len, b, out_len);
        snprintf(source, sizeof(source), "differential raw KDF case %u (ki %u, fixed %u, out %u)", i,
                 (unsigned)ki_len, (unsigned)fixed_len, (unsigned)out_len);
        if (ra != 0 || rb != 0) {
            t->fail++;
            printf("FAIL [%s] %s: refused (ref %d, runtime %d)\n", t->name, source, ra, rb);
            continue;
        }
        sha2_check(t, source, a, b, out_len);
    }
}

/* "-" is an empty field. Returns 0, or -1 on bad hex / overflow. */
static int fixture_hex(const char *s, uint8_t *out, size_t cap, size_t *len)
{
    if (strcmp(s, "-") == 0) {
        *len = 0;
        return 0;
    }
    return rsp_hex(s, out, cap, len);
}

static void check_fixtures(const char *path, sha2_tally *t)
{
    static char line[4096];
    static char f_ki[512], f_label[512], f_ctx[512], f_out[1024];
    static uint8_t ki[256], label[256], ctx[256], want[512], got[512];
    size_t ki_len, label_len, ctx_len, want_len;
    unsigned out_len, n = 0, lineno = 0;
    char source[96];
    FILE *f = fopen(path, "rb");

    if (f == NULL) {
        printf("FATAL [%s] cannot open %s\n", t->name, path);
        t->fatal = 1;
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        lineno++;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        if (sscanf(line, "%511s %511s %511s %u %1023s", f_ki, f_label, f_ctx, &out_len, f_out) != 5 ||
            fixture_hex(f_ki, ki, sizeof(ki), &ki_len) != 0 ||
            fixture_hex(f_label, label, sizeof(label), &label_len) != 0 ||
            fixture_hex(f_ctx, ctx, sizeof(ctx), &ctx_len) != 0 ||
            rsp_hex(f_out, want, sizeof(want), &want_len) != 0 || want_len != out_len) {
            printf("FATAL [%s] %s line %u: malformed fixture\n", t->name, path, lineno);
            t->fatal = 1;
            break;
        }
        snprintf(source, sizeof(source), "generator KDF fixture line %u (ki %u, out %u)", lineno,
                 (unsigned)ki_len, out_len);
        if (hds_kdf_hmac_sha256(ki, ki_len, label, label_len, ctx, ctx_len, got, out_len) != 0) {
            t->fail++;
            printf("FAIL [%s] %s: refused\n", t->name, source);
        } else {
            sha2_check(t, source, want, got, out_len);
        }
        n++;
    }
    fclose(f);
    if (n != 203) {
        printf("FATAL [%s] %s: read %u fixtures, expected 203\n", t->name, path, n);
        t->fatal = 1;
    }
    printf("  %s: %u generator fixtures\n", path, n);
}

static void test_refusals(sha2_tally *t)
{
    static const uint8_t ki[32] = {0};
    uint8_t out[16];
    unsigned ok = 0;
    ok += hds_kdf_hmac_sha256(ki, 32, ki, 4, NULL, 0, out, 0) == -1;
    ok += hds_kdf_hmac_sha256(ki, 32, ki, 4, NULL, 0, NULL, 16) == -1;
    ok += hds_kdf_ctr_hmac_sha256_raw(ki, 32, ki, 4, out, 0) == -1;
    ok += hds_kdf_ctr_hmac_sha256_raw(ki, 32, ki, 4, NULL, 16) == -1;
    ok += hds_kdf_hmac_sha256(NULL, 0, NULL, 0, NULL, 0, out, 16) == 0; /* empty key and inputs */
    t->pass += ok;
    t->fail += 5 - ok;
    if (ok != 5) {
        printf("FAIL [%s] a KDF argument check is wrong\n", t->name);
    }
}

/* hds_kdf_hmac_sha256_xor == buf ⊕ hds_kdf_hmac_sha256 at edge lengths and at the root-bundle body
 * length (docs/product.md §4: 758,480 B). The expected side is built from the plain KDF, a
 * different code path through kdf_ctr. Under --perturb-ref one expected bit is flipped, which this
 * check must catch. Also: -1 leaves buf unchanged. */
static void test_kdf_xor(sha2_tally *t)
{
    static const size_t lens[] = {1, 31, 32, 33, 64, 176, 1000, 758480};
    static const uint8_t label[] = "hades/bundle/v1";
    uint8_t ki[64], ctx[16];
    size_t k, i;
    for (i = 0; i < sizeof ki; i++) ki[i] = (uint8_t)(0xa5 ^ (i * 7));
    for (i = 0; i < sizeof ctx; i++) ctx[i] = (uint8_t)(i * 13 + 1);
    for (k = 0; k < sizeof lens / sizeof lens[0]; k++) {
        size_t n = lens[k];
        uint8_t *buf = (uint8_t *)malloc(n), *ks = (uint8_t *)malloc(n), *want = (uint8_t *)malloc(n);
        if (buf == NULL || ks == NULL || want == NULL) {
            printf("FATAL [%s] out of memory\n", t->name);
            t->fatal = 1;
            free(buf);
            free(ks);
            free(want);
            return;
        }
        for (i = 0; i < n; i++) buf[i] = (uint8_t)(i * 31 + n);
        if (hds_kdf_hmac_sha256(ki, sizeof ki, label, sizeof label - 1, ctx, sizeof ctx, ks, n) != 0) {
            t->fail++;
            printf("FAIL [%s] plain KDF refused len %u\n", t->name, (unsigned)n);
        } else {
            for (i = 0; i < n; i++) want[i] = (uint8_t)(buf[i] ^ ks[i]);
            if (g_perturb) want[n / 2] ^= 0x10u;
            if (hds_kdf_hmac_sha256_xor(ki, sizeof ki, label, sizeof label - 1, ctx, sizeof ctx, buf, n) != 0 ||
                memcmp(buf, want, n) != 0) {
                t->fail++;
                printf("FAIL [%s] KDF-XOR differs from buf ^ KDF at len %u\n", t->name, (unsigned)n);
            } else {
                t->pass++;
            }
        }
        free(buf);
        free(ks);
        free(want);
    }
    {
        uint8_t b[8] = {1, 2, 3, 4, 5, 6, 7, 8}, c[8];
        memcpy(c, b, sizeof b);
        if (hds_kdf_hmac_sha256_xor(ki, 32, label, 4, NULL, 0, b, 0) == -1 &&
            hds_kdf_hmac_sha256_xor(ki, 32, label, 4, NULL, 0, NULL, 8) == -1 && memcmp(b, c, sizeof b) == 0) {
            t->pass++;
        } else {
            t->fail++;
            printf("FAIL [%s] KDF-XOR argument check is wrong\n", t->name);
        }
    }
}

int main(int argc, char **argv)
{
    static const sha2_impl oneshot = {rt_sha256, rt_hmac, rt_kdf_ctr};
    static const sha2_impl chunked = {rt_sha256_chunked, rt_hmac_chunked, rt_kdf_ctr};
    sha2_tally sets[11] = {
        {"SHA-256 FIPS 180-4 examples", 0, 0, 0, 0},
        {"SHA-256 CAVP ShortMsg + LongMsg (one-shot)", 0, 0, 0, 0},
        {"SHA-256 CAVP ShortMsg + LongMsg (chunked)", 0, 0, 0, 0},
        {"SHA-256 CAVP Monte", 0, 0, 0, 0},
        {"HMAC-SHA-256 RFC 4231 + CAVP [L=32] (one-shot + chunked)", 0, 0, 0, 0},
        {"KDF CTR HMAC-SHA-256 BEFORE_FIXED RLEN=32 (CAVP)", 0, 0, 0, 0},
        {"differential vs reference: SHA-256, HMAC", 0, 0, 0, 0},
        {"differential vs reference: KDF (labelled + raw)", 0, 0, 0, 0},
        {"generator KDF fixtures (seal contract)", 0, 0, 0, 0},
        {"KDF argument refusals", 0, 0, 0, 0},
        {"KDF-XOR in place == buf ^ KDF (bundle unmask)", 0, 0, 0, 0},
    };
    unsigned total_pass = 0, total_fail = 0, k;
    int fatal = 0;

    if (argc < 3 || argc > 4 || (argc == 4 && strcmp(argv[3], "--perturb-ref") != 0)) {
        fprintf(stderr, "usage: %s <vectors_dir> <kdf_manifest> [--perturb-ref]\n", argv[0]);
        return 2;
    }
    g_perturb = argc == 4;
    printf("Hades runtime SHA-256 / HMAC-SHA-256 / SP 800-108 KDF%s\n",
           g_perturb ? " - NEGATIVE CONTROL: reference outputs perturbed" : "");

    sha2_run_fips_examples(&oneshot, &sets[0]);
    sha2_run_fips_examples(&chunked, &sets[0]);
    sha2_run_msg_file(&oneshot, argv[1], "SHA256ShortMsg.rsp", 65, &sets[1]);
    sha2_run_msg_file(&oneshot, argv[1], "SHA256LongMsg.rsp", 64, &sets[1]);
    sha2_run_msg_file(&chunked, argv[1], "SHA256ShortMsg.rsp", 65, &sets[2]);
    sha2_run_msg_file(&chunked, argv[1], "SHA256LongMsg.rsp", 64, &sets[2]);
    sha2_run_monte(&oneshot, argv[1], &sets[3]);
    sha2_run_rfc4231(&oneshot, &sets[4]);
    sha2_run_rfc4231(&chunked, &sets[4]);
    sha2_run_hmac_file(&oneshot, argv[1], &sets[4]);
    sha2_run_hmac_file(&chunked, argv[1], &sets[4]);
    sha2_run_kdfctr(&oneshot, argv[1], 0x8u, &sets[5]);
    diff_sha(&sets[6]);
    diff_hmac(&sets[6]);
    diff_kdf(&sets[7]);
    check_fixtures(argv[2], &sets[8]);
    test_refusals(&sets[9]);
    test_kdf_xor(&sets[10]);

    printf("\nSummary:\n");
    for (k = 0; k < sizeof(sets) / sizeof(sets[0]); k++) {
        printf("  %s  %5u/%-5u  (%u skipped)  %s\n",
               sets[k].fail == 0 && !sets[k].fatal ? "PASS" : "FAIL", sets[k].pass,
               sets[k].pass + sets[k].fail, sets[k].skipped, sets[k].name);
        total_pass += sets[k].pass;
        total_fail += sets[k].fail;
        fatal |= sets[k].fatal;
    }
    printf("TOTAL: %u passed, %u failed%s\n", total_pass, total_fail,
           fatal ? " - FATAL: vector input problem (see above)" : "");
    return (total_fail == 0 && !fatal) ? 0 : 1;
}
