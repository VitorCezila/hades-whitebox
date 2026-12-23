# Hades

Hades is a closed, commercial **white-box cryptography (WBC) product for Android**. Each customer
receives a diversified, sealed package (an AAR with the native runtime, a backend keytool and
integration docs), never the source.

**Read this first.** White-box cryptography is *obfuscation that raises the cost of attack* — it is
**not** provable security. Every white-box scheme published in the academic literature has been
broken, and Hades does not claim to be an exception. What this product does differently is
measure: an attack suite (BGE, DCA, DFA and more) runs against every release, and each release
ships with a report of which attacks recovered the key and at what cost (time, traces), including
the countermeasures that did not move. Customers receive that report with the package. The numbers
are the claim — not adjectives. Closed source raises the reverse-engineering cost but is not
counted as a defense: the attacks run on the binary.

## What it is for

Letting an Android app use AES keys — delivered by the customer's backend or encoded in advance —
while making it costly for an attacker who controls the device to extract those keys from the APK,
the disk, or memory.

- **Protected domain:** operations run over encoded keys; the API exposes only opaque `KeyHandle`s,
  with no method that returns key bytes.
- **No customer secret in the app build:** the app only adds the AAR. The root key and the data
  seed stay on the customer's backend, where `hades-keytool` runs; the white-box root reaches the
  app at run time.
- **Two key-entry models:** keys from a backend wrapped with AES-KW (Model A), or keys encoded in
  advance by the keytool into a blob (Model B).
- **Diversification:** a fresh code seed per package request changes the code, constants and
  symbols, so no two packages share a `.so`; a per-app data seed makes one app's blobs useless in
  another.

**Not protected** (see the threat model in the design doc): code lifting — copying the library and
calling it as a black box — without device binding; compromise of the in-house factory or of the
customer backend that holds the root key; physical side-channel attacks (power, EM).

## Status

**Phases 0–5 done (core, key domain, Android, break, harden); Phase 6 (product: factory, keytool,
root delivered at run time) is in progress.** Not yet released, and not ready for production use.
Until Phase 6 lands, the root is embedded in the `.so` and the Gradle plugin is the only build path.

- A Chow white-box AES-128 root (with an external encoding and an anti-DFA duplicate of rounds 7–10)
  unwraps backend keys into a protected domain. A masked AES-128/256 core runs GCM, AES-KW and CMAC
  over the encoded keys. Blobs are exported as `PERSISTENT`, `SESSION` or `DEVICE`
  (`bindToDevice`, through the Android Keystore).
- An internal Gradle plugin builds a diversified, sealed `libhades.so`. It has a self-check on
  load, and tampering makes operations fail silently. A Kotlin API exposes only opaque `KeyHandle`s.
- Correctness: FIPS-197, AESAVS, RFC 3394 and NIST CAVP (KW, GCM, CMAC, SHA-256, HMAC, KDF) vectors,
  plus a differential against BoringSSL, all in CI.
- Security: the attack suite's measured costs, each countermeasure before and after, including the
  ones that did **not** move, are in [`docs/attack-report.md`](docs/attack-report.md).

Progress is tracked in [`PROGRESS.md`](PROGRESS.md).

## Documentation

| Document | What it covers |
| --- | --- |
| [`docs/design.md`](docs/design.md) | Source of truth: threat model, architecture, API, protections, roadmap |
| [`docs/product.md`](docs/product.md) | The product shape (Phase 6): factory, sealed AAR, keytool on the customer backend, root bundle |
| [`docs/attack-report.md`](docs/attack-report.md) | Measured attack cost per layer, the latest release |
| [`docs/commands.md`](docs/commands.md) | Every build, test and attack command, with what each suite covers |
| [`docs/table-format.md`](docs/table-format.md) | The root table blob (HDSR v4) and the domain file (HDSE v2) |
| [`docs/chow-math.md`](docs/chow-math.md), [`key-domain.md`](docs/key-domain.md), [`android.md`](docs/android.md), [`attacks.md`](docs/attacks.md), [`harden.md`](docs/harden.md) | The specification of each phase, 1 to 5, with its decisions and oracles |
| [`docs/git-conventions.md`](docs/git-conventions.md) | Commits, branches, PRs |

## Build

`./gradlew assemble` (requires JDK 21, Android SDK platform 37, NDK 28.2.13676358 and CMake 3.22.1).
Tests and the attack suite: [`docs/commands.md`](docs/commands.md).

## License

Proprietary. All rights reserved; see [`LICENSE`](LICENSE). Customers use Hades under the terms of
their own agreement. Third-party files in this repository (for example the Gradle wrapper) keep
their own licences.
