# Hades

Hades is an open-source **white-box cryptography (WBC) library for Android**, delivered as an AAR.

**Read this first.** White-box cryptography is *obfuscation that raises the cost of attack* — it is
**not** provable security. Every white-box scheme published in the academic literature has been
broken, and Hades does not claim to be an exception. What this project does differently is
measure: it ships an attack suite (BGE, DCA, DFA) and publishes, for each release, which attacks
recovered the key and at what cost (time, traces). The numbers are the claim — not adjectives.

## What it is for

Letting an Android app use AES keys — embedded at build time or delivered by a backend — while
making it costly for an attacker who controls the device to extract those keys from the APK, the
disk, or memory.

- **Protected domain:** operations run over encoded keys; the API exposes only opaque `KeyHandle`s,
  with no method that returns key bytes.
- **Two key-entry models:** keys from a backend wrapped with AES-KW (Model A), or keys known at
  build time and encoded offline into a blob (Model B).
- **Per-build diversification:** a random seed per build changes the tables, encodings and blob
  format, so one app's `.so` and blobs do not work in another.

**Not protected** (see the threat model in the design doc): code lifting — copying the library and
calling it as a black box — without device binding; compromise of the build environment; physical
side-channel attacks (power, EM).

## Status

**Early — Phase 1 (core).** Nothing here is usable yet. The reference AES (the test oracle, in
`reference/`) passes the FIPS-197 and NIST AESAVS known-answer tests on the host; the Chow white-box
root is next. No attack results have been published yet. Progress is
tracked in [`PROGRESS.md`](PROGRESS.md).

## Design

The full design — threat model, architecture, API, protections, roadmap — lives in
[`docs/design.md`](docs/design.md).

## Build

`./gradlew assemble` (requires JDK 21, Android SDK platform 37, NDK 28.2.13676358 and CMake 3.22.1).

## License

[Apache License 2.0](LICENSE).
