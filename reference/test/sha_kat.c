/*
 * sha_kat.c — known-answer tests for the reference SHA-256, HMAC-SHA-256 and SP 800-108 counter
 * KDF (docs/android.md §10 row 3.2, the oracle the runtime is then held to).
 *
 * Usage: sha_kat <vectors_dir>
 *
 *   - SHA-256: FIPS 180-4 examples, CAVP SHA256ShortMsg (65), SHA256LongMsg (64),
 *     SHA256Monte (100 checkpoints); one-shot and byte-by-byte incremental must agree;
 *   - HMAC-SHA-256: RFC 4231 test cases 1-7, CAVP HMAC.rsp [L=32] (225);
 *   - KDF: CAVP KDFCTR_gen.rsp HMAC_SHA256 BEFORE_FIXED, RLEN 8/16/24/32 (160); argument refusals.
 *
 * Runners and case counts live in sha2_vectors.c. All keys are public test keys.
 */
#include "hmac_ref.h"
#include "kdf_ref.h"
#include "sha256_ref.h"
#include "sha2_vectors.h"

#include <stdio.h>
#include <string.h>

/* Feeds the message one byte at a time, so every block boundary goes through update(). */
static void sha256_bytewise(const uint8_t *msg, size_t len, uint8_t digest[32])
{
    sha256_ref_ctx ctx;
    size_t i;
    sha256_ref_init(&ctx);
    for (i = 0; i < len; i++) {
        sha256_ref_update(&ctx, msg + i, 1);
    }
    sha256_ref_final(&ctx, digest);
}

static int kdf_ctr(const uint8_t *ki, size_t ki_len, unsigned rlen_bits, const uint8_t *fixed,
                   size_t fixed_len, uint8_t *out, size_t out_len)
{
    return kdf_ctr_hmac_sha256_ref(ki, ki_len, rlen_bits, fixed, fixed_len, out, out_len);
}

static void test_kdf_refusals(sha2_tally *t)
{
    static const uint8_t ki[32] = {0};
    uint8_t out[8192];
    unsigned ok = 0;
    /* out_len 0; RLEN 12; n = 256 > 2^8 - 1 (8,192 B = 256 PRF blocks); NULL out */
    ok += kdf_ctr_hmac_sha256_ref(ki, 32, 32, ki, 4, out, 0) == -1;
    ok += kdf_ctr_hmac_sha256_ref(ki, 32, 12, ki, 4, out, 16) == -1;
    ok += kdf_ctr_hmac_sha256_ref(ki, 32, 8, ki, 4, out, 8192) == -1;
    ok += kdf_ctr_hmac_sha256_ref(ki, 32, 8, ki, 4, out, 8160) == 0; /* n = 255 is allowed */
    ok += kdf_ctr_hmac_sha256_ref(ki, 32, 32, ki, 4, NULL, 16) == -1;
    ok += kdf_hmac_sha256_ref(ki, 32, NULL, 0, NULL, 0, out, 0) == -1;
    t->pass += ok;
    t->fail += 6 - ok;
    if (ok != 6) {
        printf("FAIL [%s] an out-of-range KDF argument was accepted or a valid one refused\n",
               t->name);
    }
}

int main(int argc, char **argv)
{
    static const sha2_impl oneshot = {sha256_ref, hmac_sha256_ref, kdf_ctr};
    static const sha2_impl bytewise = {sha256_bytewise, hmac_sha256_ref, kdf_ctr};
    sha2_tally sets[7] = {
        {"SHA-256 FIPS 180-4 examples", 0, 0, 0, 0},
        {"SHA-256 CAVP ShortMsg + LongMsg (one-shot)", 0, 0, 0, 0},
        {"SHA-256 CAVP ShortMsg + LongMsg (byte by byte)", 0, 0, 0, 0},
        {"SHA-256 CAVP Monte", 0, 0, 0, 0},
        {"HMAC-SHA-256 RFC 4231 + CAVP [L=32]", 0, 0, 0, 0},
        {"KDF CTR HMAC-SHA-256 BEFORE_FIXED (CAVP)", 0, 0, 0, 0},
        {"KDF argument refusals", 0, 0, 0, 0},
    };
    unsigned total_pass = 0, total_fail = 0, k;
    int fatal = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <vectors_dir>\n", argv[0]);
        return 2;
    }
    printf("Hades reference SHA-256 / HMAC-SHA-256 / SP 800-108 KDF - known-answer tests\n");
    sha2_run_fips_examples(&oneshot, &sets[0]);
    sha2_run_fips_examples(&bytewise, &sets[0]);
    sha2_run_msg_file(&oneshot, argv[1], "SHA256ShortMsg.rsp", 65, &sets[1]);
    sha2_run_msg_file(&oneshot, argv[1], "SHA256LongMsg.rsp", 64, &sets[1]);
    sha2_run_msg_file(&bytewise, argv[1], "SHA256ShortMsg.rsp", 65, &sets[2]);
    sha2_run_msg_file(&bytewise, argv[1], "SHA256LongMsg.rsp", 64, &sets[2]);
    sha2_run_monte(&oneshot, argv[1], &sets[3]);
    sha2_run_rfc4231(&oneshot, &sets[4]);
    sha2_run_hmac_file(&oneshot, argv[1], &sets[4]);
    sha2_run_kdfctr(&oneshot, argv[1], 0xfu, &sets[5]);
    test_kdf_refusals(&sets[6]);

    printf("\nSummary:\n");
    for (k = 0; k < sizeof(sets) / sizeof(sets[0]); k++) {
        printf("  %s  %5u/%-5u  (%u skipped)  %s\n", sets[k].fail == 0 && !sets[k].fatal ? "PASS" : "FAIL",
               sets[k].pass, sets[k].pass + sets[k].fail, sets[k].skipped, sets[k].name);
        total_pass += sets[k].pass;
        total_fail += sets[k].fail;
        fatal |= sets[k].fatal;
    }
    printf("TOTAL: %u passed, %u failed%s\n", total_pass, total_fail,
           fatal ? " - FATAL: vector input problem (see above)" : "");
    return (total_fail == 0 && !fatal) ? 0 : 1;
}
