/*
 * sha2_vectors.h — known-answer runners for SHA-256, HMAC-SHA-256 and the SP 800-108 counter KDF.
 * TEST-ONLY; shared by reference/test/sha_kat.c (over the reference) and runtime/test/sha_test.c
 * (over the runtime), so both are held to exactly the same vectors.
 *
 * Sources (provenance and SHA-256 pins in reference/vectors/README.md):
 *   - FIPS 180-4 example values "abc" and the 448-bit two-block message (transcribed here);
 *   - CAVP SHA256ShortMsg.rsp (65), SHA256LongMsg.rsp (64), SHA256Monte.rsp (100 checkpoints);
 *   - CAVP HMAC.rsp [L=32] (225; the other L sections are counted as skipped);
 *   - RFC 4231 §4.2-§4.8, test cases 1-7 (transcribed here; case 5 truncated to 128 bits);
 *   - CAVP KDFCTR_gen.rsp [PRF=HMAC_SHA256] [CTRLOCATION=BEFORE_FIXED], per RLEN.
 *
 * Every runner asserts its exact case count; a file it misreads is FATAL, never a silent pass.
 * Every key here is a public test key.
 */
#ifndef HADES_SHA2_VECTORS_H
#define HADES_SHA2_VECTORS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    /* digest = SHA-256(msg). */
    void (*sha256)(const uint8_t *msg, size_t len, uint8_t digest[32]);
    /* mac = HMAC-SHA-256(key, msg), full 32 bytes. */
    void (*hmac)(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                 uint8_t mac[32]);
    /* Counter-mode KDF, counter of rlen_bits before `fixed`. Returns 0, or -1 if refused. */
    int (*kdf_ctr)(const uint8_t *ki, size_t ki_len, unsigned rlen_bits, const uint8_t *fixed,
                   size_t fixed_len, uint8_t *out, size_t out_len);
} sha2_impl;

typedef struct {
    const char *name;
    unsigned pass;
    unsigned fail;
    unsigned skipped; /* cases outside the implementation's parameters, counted */
    int fatal;        /* the vector input itself could not be read as expected */
} sha2_tally;

/* Compares and on mismatch prints "FAIL [name] source: first diverging byte: index i (expected
 * xx, actual yy)". */
void sha2_check(sha2_tally *t, const char *source, const uint8_t *expected, const uint8_t *actual,
                size_t n);

void sha2_run_fips_examples(const sha2_impl *impl, sha2_tally *t);
/* SHA256ShortMsg.rsp / SHA256LongMsg.rsp: Len (bits), Msg, MD. */
void sha2_run_msg_file(const sha2_impl *impl, const char *dir, const char *file,
                       unsigned expected_cases, sha2_tally *t);
/* SHA256Monte.rsp, SHAVS §6.4 (SHA-2): MD0 = MD1 = MD2 = Seed; M_i = MD_{i-3} ‖ MD_{i-2} ‖
 * MD_{i-1}, MD_i = SHA(M_i) for i = 3..1002; checkpoint = MD_1002, which seeds the next. */
void sha2_run_monte(const sha2_impl *impl, const char *dir, sha2_tally *t);
/* HMAC.rsp: [L=32] cases checked on their leftmost Tlen bytes; other L counted as skipped. */
void sha2_run_hmac_file(const sha2_impl *impl, const char *dir, sha2_tally *t);
void sha2_run_rfc4231(const sha2_impl *impl, sha2_tally *t);
/* KDFCTR_gen.rsp: runs [PRF=HMAC_SHA256] [CTRLOCATION=BEFORE_FIXED] sections whose RLEN is in
 * `rlens` (bit k-1 set = RLEN k·8, k = 1..4); every other case is counted as skipped. Asserts
 * 40 cases per selected RLEN and 4,800 records in all. */
void sha2_run_kdfctr(const sha2_impl *impl, const char *dir, unsigned rlens, sha2_tally *t);

#endif /* HADES_SHA2_VECTORS_H */
