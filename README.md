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

**Phases 0–5 done (core, key domain, Android, break, harden); Phase 6 (product) is next.** Not yet
released, and not ready for production use.

- A Chow white-box AES-128 root (with an external encoding and an anti-DFA duplicate of rounds 7–10)
  unwraps backend keys into a protected domain. A masked AES-128/256 core runs GCM, AES-KW and CMAC
  over the encoded keys. Blobs are exported as `PERSISTENT`, `SESSION` or `DEVICE`
  (`bindToDevice`, through the Android Keystore).
- A Gradle plugin builds a diversified, sealed `libhades.so` per app. It has a self-check on load,
  and tampering makes operations fail silently. A Kotlin API exposes only opaque `KeyHandle`s.
- Correctness: FIPS-197, AESAVS, RFC 3394 and NIST CAVP (KW, GCM, CMAC, SHA-256, HMAC, KDF) vectors,
  plus a differential against BoringSSL, all in CI.
- Security: the attack suite's measured costs, each countermeasure before and after, including the
  ones that did **not** move, are in [`docs/attack-report.md`](docs/attack-report.md).

Progress is tracked in [`PROGRESS.md`](PROGRESS.md).

## Documentation

| Document | What it covers |
| --- | --- |
| [`docs/design.md`](docs/design.md) | Source of truth: threat model, architecture, API, protections, roadmap |
| [`docs/attack-report.md`](docs/attack-report.md) | Measured attack cost per layer, the latest release |
| [`docs/commands.md`](docs/commands.md) | Every build, test and attack command, with what each suite covers |
| [`docs/table-format.md`](docs/table-format.md) | The root table blob (HDSR v4) and the domain file (HDSE v2) |
| [`docs/chow-math.md`](docs/chow-math.md), [`key-domain.md`](docs/key-domain.md), [`android.md`](docs/android.md), [`attacks.md`](docs/attacks.md), [`harden.md`](docs/harden.md) | The specification of each phase, 1 to 5, with its decisions and oracles |
| [`docs/product.md`](docs/product.md) | The Phase 6 delivery plan (factory, sealed AAR, keytool) |
| [`docs/git-conventions.md`](docs/git-conventions.md) | Commits, branches, PRs |

## Build

`./gradlew assemble` (requires JDK 21, Android SDK platform 37, NDK 28.2.13676358 and CMake 3.22.1).
Tests and the attack suite: [`docs/commands.md`](docs/commands.md).

## License

[Apache License 2.0](LICENSE).
