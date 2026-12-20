/*
 * test_support.h — shared helpers for the runtime host tests (TEST-ONLY, never linked into
 * hades_runtime).
 */
#ifndef HADES_RUNTIME_TEST_SUPPORT_H
#define HADES_RUNTIME_TEST_SUPPORT_H

#include <stddef.h>
#include <stdint.h>

/* Reads `dir`/`name`; it must be exactly HDS_ROOT_BLOB_LEN bytes (the v3 blob). Returns a malloc'd
 * buffer the caller frees, or NULL (with a message) on any error. */
uint8_t *read_blob(const char *dir, const char *name);

/* Like read_blob but for a file of exactly `len` bytes, e.g. the shorter v1/v2 fixtures that the
 * v3 loader must reject (HDS_ROOT_HEADER_LEN + HDS_ROOT_BODY_V12_LEN). */
uint8_t *read_sized_blob(const char *dir, const char *name, size_t len);

/* SplitMix64: a fixed, reproducible stream for test ciphertexts. Not a cryptographic RNG. */
uint64_t splitmix64(uint64_t *x);

/* Fills one 16-byte block from the stream. */
void splitmix_block(uint64_t *x, uint8_t out[16]);

/* Parses exactly 32 hex digits into 16 bytes. Returns 0 on success, -1 otherwise. */
int parse_hex16(const char *s, uint8_t out[16]);

#endif /* HADES_RUNTIME_TEST_SUPPORT_H */
