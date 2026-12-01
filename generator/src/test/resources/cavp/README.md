# CAVP HMAC_DRBG vectors — provenance

The generator's HMAC_DRBG (SP 800-90A Rev.1 §10.1.2, docs/chow-math.md §10) is checked against
these vectors before the generator uses it. All values are **public NIST test data**, not secrets.

`HMAC_DRBG.rsp` is copied **verbatim and unmodified** (CRLF line endings preserved; `*.rsp -text` in
`.gitattributes`) from the NIST CAVP DRBG test vectors:

- Source archive: <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip>
- `drbgtestvectors.zip` SHA-256 (downloaded 2026-12-01): `5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769`
- Inner archive `drbgvectors_no_reseed.zip` (no reseed, prediction resistance not enabled) SHA-256:
  `8f9644adc655dd651c90b73190175b1d99164dc5a4861edab16e39862ead27ad`
- `HMAC_DRBG.rsp` SHA-256: `9fdd7f11dbbe75e0a7e19c6ae57660008dd4e74672ebb67119cab287c7aa5a79`
  (CAVS 14.3, "Generated on Tue Apr 02 15:42:24 2013")

The test runs every `[SHA-256]` case (16 sections × 15 = 240 cases; EntropyInputLen 256,
NonceLen 128, PersonalizationStringLen 0/256, AdditionalInputLen 0/256, ReturnedBitsLen 1024).
Per the archive's Readme: Instantiate, Generate (discarded), Generate; `ReturnedBits` is the
output of the second Generate.

Verify: `sha256sum generator/src/test/resources/cavp/HMAC_DRBG.rsp`. **Never edit this file.** If a
vector fails, the implementation is wrong (CLAUDE.md §2).
