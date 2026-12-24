# CLAUDE.md — Hades

Closed, commercial **white-box cryptography (WBC) product for Android**. It gives a customer's app
cryptographic primitives whose key never exists in the clear — not in the APK, not on disk, not
in memory — even when the attacker fully controls the device. Customers receive a diversified,
sealed package (binaries + integration docs), never the source (`docs/product.md`).

This file is the project's constitution. Read it at the start of every session and obey the
invariants below over any one-off request. The full design lives in `docs/design.md` — that is
the source of truth; diverging from it is a bug.

---

## 1. Core principle: everything anchored to verifiable truth

Cryptography is not validated by opinion, and least of all by trusting freshly written code. Two
golden oracles govern this repository:

1. **Test vectors** decide correctness — FIPS-197 (AES) and RFC 3394 (AES-KW). It either matches
   the vector or it does not.
2. **The attack suite** (`attacks/`) decides security — the attack either recovers the key in N
   traces or it does not.

Golden rule: **no claim of "correct" or "secure" counts without the oracle.** If the assistant
says something is secure, the next step is to run the attack and watch the number. Security
claims are hypotheses to be tested, never conclusions.

---

## 2. Non-negotiable invariants

These are never violated. If a request conflicts with one of them, refuse and explain.

- **`KeyHandle` is opaque.** Never add a method, field, or conversion that returns raw key bytes
  (`toByteArray`, `getKey`, a `toString` with contents, serialization, etc.). The only way a key
  leaves the domain is wrapped (`wrap`).
- **No key in logs, exceptions, error messages, or `toString`.** Not even in debug builds.
- **Test vectors are never weakened to pass.** If a FIPS/RFC vector fails, the code is wrong —
  never the test. Never `skip` it, loosen a tolerance, or edit the expected value to make the
  build go green. That is a red flag.
- **The correctness loop closes before moving on.** `whitebox(key, block) == reference(key, block)`
  must pass for thousands of pairs before any later phase begins.
- **Detected tampering does not throw.** Fail silently: the runtime produces an incorrect result
  non-deterministically (see §4). Throwing a `TamperDetectedException` tells the attacker exactly
  where the check is.
- **Secrets never enter the repo.** Real keys, code and data seeds, production blobs and bundles,
  and the factory's generation records and symbol maps stay out of version control. Test fixtures
  use example keys that are explicitly marked as such.
- **No "unbreakable."** No doc, README, commit, or comment promises absolute security. WBC is
  obfuscation that raises the cost of attack.

---

## 3. What we want (target properties)

The product is measured by these properties — drawn from the commercial reference libraries in
this space, but with one differentiator: every defense ships with its measured attack cost. The
attack reports, including what broke and what did not move, are delivered to customers with each
release.

- **Protected domain (encrypted domain).** Every operation runs over the already-encoded key; the
  app never handles a key in the clear. The API exposes only opaque `KeyHandle`s.
- **No customer secret in the app build.** The customer's app only adds the factory's AAR. The root
  key and the data seed stay on the customer's backend; the white-box root reaches the app from
  there at run time, as a bundle bound to the package.
- **Two key-entry models:**
  - *Model A* — a key from the backend, wrapped with AES-KW, unwrapped by the static white-box
    root into the protected domain (enables key rotation without a new build).
  - *Model B* — a key known in advance, encoded by `hades-keytool` on the customer's backend (the
    key never leaves the customer) and imported as a blob.
- **Diversification.** A fresh code seed per factory request drives the code, constants, symbols
  and layout, so no two packages share the same `.so`. A per-app data seed drives the blob format,
  so a blob from one app does not work in another. Each keytool run draws its own table encodings.
- **Self-check on load.** HMAC-SHA-256 over code and read-only data, plus KATs for each algorithm
  at init. Failure disables all operations.
- **Strength is the stack, not the root.** The product's security comes from the layered
  countermeasures (external encodings, anti-DCA, anti-DFA, obfuscation, diversification,
  `bindToDevice`), not from a supposedly perfect table construction. The root sits behind an
  interface so it can be swapped without changing the API.

---

## 4. Architecture

| Component | Runs at | Responsible for |
| --- | --- | --- |
| `hades-factory` (generator) | vendor, in house | Code seed per customer request → diversified, sealed runtime in a package (AAR + `package.json`) + a generation record |
| `hades-keytool` | customer backend | Root key + data seed → root bundle, `env_dom`, Model B blobs |
| Gradle plugin | internal builds only | Compiles the runtime per build for `demo/`, `hades-test/` and CI (`exampleSecrets()` only) |
| Native runtime (`.so`, C/NDK) | device | White-box root, protected domain, all cryptographic operations |
| JNI layer + Kotlin API | device | `KeyHandle`, `unwrap`/`import`/`wrap`/`decrypt`/`mac`/`derive` |

The cryptographic core lives in C (far harder to reverse than Dex bytecode). The Kotlin API never
holds key logic — it only passes handles.

This is the Phase 6 target shape (`docs/product.md`). Since step 6.3 the root comes to the runtime in
a root bundle (`HDS_Engine_Init(engine, bundle, len)`, seal v3); until steps 6.4–6.5 land, the
generator builds the bundle and the Gradle plugin is the only build path.

---

## 5. Workflow

### Build order
1. **Oracle first.** A reference AES validated against FIPS-197 (or BoringSSL as an external
   reference). The white-box output is checked against it.
2. **The Chow generator** (JVM/Kotlin or Python) emitting the tables.
3. **The C runtime** consuming the tables.
4. **The differential test** closing the loop. Only then move on.

### How the assistant should work here
- **Plan mode for anything cryptographic** (Chow, encodings, countermeasures): write the plan and
  the formulas before a line of code, for review against the paper. Normal mode is for scaffolding
  and plumbing.
- **Small, frequent commits**, each with the vectors passing. In crypto, a large diff cannot be
  reviewed safely. Branches, commits and PR titles follow `docs/git-conventions.md`
  (Conventional Commits, `<type>/<scope>-<desc>` branches, `Vectors:`/`Attack:` trailers).
- **Countermeasures in a measurable loop:** implement → the attack measures → the traces-to-break
  number rises → the commit records the number. This is TDD for security.
- **Adversarial separation:** the attack suite should be written/run by an agent that has not seen
  the countermeasure code. Review of critical code is done "as an attacker who wants to extract
  the key," not to approve it.
- **Distrust the assistant's security claims by default.** It implements Chow from the paper and
  writes the scaffolding competently, but it may introduce a side channel without noticing. The
  verdict always comes from the vector and the attack, never from the assistant.

### Agents (`.claude/agents/`)
- **`vector-check`** is the correctness oracle. Invoke it after any change to the cipher, the
  generator, or the runtime. It runs the test vectors and reports pass/fail; it never edits code
  or tests.
- **`wbc-attacker`** is the security oracle. Invoke it after a root or countermeasure is
  implemented. It tries to extract the key and reports the measured cost. It must not have written
  the code it attacks, so do not hand it the countermeasure's implementation details — let it work
  from the interface and the compiled `.so`.

### Skills (`.claude/skills/`)
- **`/next-step`** picks the first unchecked item in `PROGRESS.md` and drives it through plan →
  implement → oracles → PR → PROGRESS update. It's the default way to advance the roadmap.

### Progress tracking (`PROGRESS.md`)
- When a milestone's status changes, or an attack/vector produces a number worth keeping, update
  `PROGRESS.md`. **Overwrite** its sections; never let it grow into a journal. Detailed history
  belongs in git commits and in `docs/` reports, not there.

---

## 6. Repository layout (by phase)

```
docs/            design.md (source of truth), threat model, attack reports
reference/       reference AES in C + FIPS-197 / RFC 3394 vectors
generator/       table generator (Chow) and encodings; Gradle plugin
runtime/         native core in C/NDK (white-box root + protected domain)
jni/             JNI bridge
hades/           public Kotlin API (KeyHandle, operations)  → packaged as an AAR
hades-test/      debug-only app: the plugin with exampleSecrets(), emulator API tests
plugin/          Gradle plugin com.cezila.hades (standalone build; generator + runtime bundled)
keytool/         hades-keytool (customer backend: bundle, env_dom, Model B) — step 6.4, not yet created
factory/         hades-factory (in house: request → package + record) — step 6.5, not yet created
attacks/         BGE, DCA, DFA, E/seal, HDS1, anti-instrumentation — run in CI against every build
demo/            Android app + example backend (wrapped keys)
```

Milestones follow the roadmap phases in `docs/design.md`: core → key domain → Android → break →
harden → product.

---

## 7. Commands

The short form. What each suite covers, every flag, the CLIs and the controls are in
`docs/commands.md`. Keep both up to date when a build, test or attack command changes.
CI is the authoritative runner: on this dev box test binaries may be blocked, and the attack suite
is Linux only.

```
# Android build (hades AAR + plugin-built :hades-test / :demo)
./gradlew assemble

# Correctness: reference vectors (FIPS-197, AESAVS, RFC 3394, CAVP KW/GCM/CMAC/SHA/HMAC/KDFCTR)
cmake -S reference -B build/reference && cmake --build build/reference
ctest --test-dir build/reference --output-on-failure
#   Windows: add -G Ninja -DCMAKE_C_COMPILER=clang (llvm-mingw + the SDK's CMake/Ninja)

# Generator (JVM) + example test blobs
./gradlew :generator:test
./gradlew :generator:exportTestBlobs :generator:installDist      # writes generator/build/test-blobs

# C runtime suite (root, masked core, engine, GCM, KW, CMAC, HDS1, SESSION, DEVICE, SHA, sealed lib)
cmake -S runtime -B build/runtime -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs \
  -DHADES_GENERATOR=$PWD/generator/build/install/generator/bin/generator
cmake --build build/runtime && ctest --test-dir build/runtime --output-on-failure
#   code seeds: -DHADES_CODE_HEADERS_DIR=.../test-blobs/codeseed/s<n>;  BoringSSL: -DHADES_BORINGSSL_DIR=<dir>

# Gradle plugin, Kotlin API, demo
./gradlew -p plugin test
./gradlew :hades:testDebugUnitTest :demo:backend:test
./gradlew :hades-test:connectedDebugAndroidTest :demo:connectedDebugAndroidTest   # emulator

# Attack suite (security; docs/attacks.md, results in docs/attack-report.md; Linux / CI job `attacks`)
cmake -S runtime -B build/runtime-rel -DCMAKE_BUILD_TYPE=Release -DHADES_ATTACK_CONTROLS=ON \
  -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs -DHADES_GENERATOR=$PWD/generator/build/install/generator/bin/generator
cmake --build build/runtime-rel --target hades_sealed hades_sealed_th hades_sealed_stagea hades_sealed_gid hades_sealed_m52 hades_sealed_m52_th hades_sealed_nodfa hades_sealed_nodecoy hades_sealed_noobf hades_sealed_noai
cmake -S attacks -B build/attacks -DHADES_ATTACK_LIB_DIR=$PWD/build/runtime-rel/sealed \
  -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs
cmake --build build/attacks && ctest --test-dir build/attacks --output-on-failure
#   large DCA acquisitions (N = 5000): gh workflow run ci.yml --ref <branch>
```

---

## 8. Honesty posture

Every release ships with an attack report that states what the attack suite managed to break, and
in how much time/how many traces, including the countermeasures that did not move. It goes to every
customer with the package, under the exact configuration measured. That is the product's
differentiator: the real cost of each attack, rather than promising security the whole field does
not yet know how to deliver. Closed source raises the reverse-engineering cost but proves nothing:
DCA, DFA and BGE run on the binary, so the report stays the measure.

The documentation is precise about limits — including what is *not* protected (code lifting
without `bindToDevice`, compromise of the in-house factory or of the customer backend that holds
the root key and data seed, physical side-channel attacks).
