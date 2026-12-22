# CLAUDE.md — Hades

Open-source **white-box cryptography (WBC) library for Android**. It gives other apps
cryptographic primitives whose key never exists in the clear — not in the APK, not on disk, not
in memory — even when the attacker fully controls the device.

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
- **Secrets never enter the repo.** Real keys, build seeds, and production blobs stay out of
  version control. Test fixtures use example keys that are explicitly marked as such.
- **No "unbreakable."** No doc, README, commit, or comment promises absolute security. WBC is
  obfuscation that raises the cost of attack.

---

## 3. What we want (target properties)

The product is measured by these properties — drawn from the commercial reference libraries in
this space, but with one differentiator: everything here is auditable, and every defense
publishes its measured attack cost.

- **Protected domain (encrypted domain).** Every operation runs over the already-encoded key; the
  app never handles a key in the clear. The API exposes only opaque `KeyHandle`s.
- **Two key-entry models:**
  - *Model A* — a key from the backend, wrapped with AES-KW, unwrapped by the static white-box
    root into the protected domain (enables key rotation without a new build).
  - *Model B* — a key known at build time, encoded offline by a tool on the developer's machine
    (the key never leaves for third parties) and imported as a blob.
- **Per-build diversification.** A random seed per build defines the tables, encodings, and blob
  format. No two apps share the same `.so`, and a blob from one app/version does not work in
  another.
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
| Generator (Gradle plugin) | build, dev machine | Per-build seed → tables, encodings, diversified C runtime bundled in the AAR |
| `hades-keytool` | build, dev machine | Encodes build-time-known keys (Model B) into blobs |
| Native runtime (`.so`, C/NDK) | device | White-box root, protected domain, all cryptographic operations |
| JNI layer + Kotlin API | device | `KeyHandle`, `unwrap`/`import`/`wrap`/`decrypt`/`mac`/`derive` |

The cryptographic core lives in C (far harder to reverse than Dex bytecode). The Kotlin API never
holds key logic — it only passes handles.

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
keytool/         hades-keytool (Model B)
attacks/         BGE, DCA, DFA — run in CI against every build
demo/            Android app + example backend (wrapped keys)
```

Milestones follow the roadmap phases in `docs/design.md`: core → key domain → Android → break →
harden → product.

---

## 7. Commands

> Fill in as the build takes shape. Keep the real build, test, and attack commands here so the
> assistant uses them instead of guessing.

```
# build (Android: hades AAR + the plugin-built :hades-test / :demo apps incl. libhades.so)
./gradlew assemble

# vector tests (correctness) — reference AES-128/256 vs FIPS-197 + NIST AESAVS, reference AES-KW
# vs RFC 3394 §4.1/§4.3/§4.6 + NIST CAVP KW_AE/AD_128/256, reference CMAC vs SP 800-38B App. D + CAVP CMACGen/Ver,
# reference GCM vs CAVP gcmEncryptExtIV/gcmDecrypt (128/256), reference SHA-256 / HMAC-SHA-256 /
# SP 800-108 counter KDF vs FIPS 180-4 + CAVP SHA256Short/Long/Monte, RFC 4231 + CAVP HMAC L=32,
# CAVP KDFCTR HMAC_SHA256 BEFORE_FIXED (sha_kat); host-only, no SDK/NDK
cmake -S reference -B build/reference            # CI adds: -DCMAKE_BUILD_TYPE=Debug -DHADES_REF_SANITIZE=ON
cmake --build build/reference
ctest --test-dir build/reference --output-on-failure
#   Windows dev box: llvm-mingw clang + the Android SDK's CMake/Ninja:
#   cmake -S reference -B build/reference -G Ninja -DCMAKE_C_COMPILER=clang
#   (endpoint security on some dev boxes blocks unsigned test binaries; CI is the authoritative run)

# Chow table generator (JVM; runs locally too): FIPS-197 A.1/C.1, CAVP HMAC_DRBG, stages A/B/C,
# AESAVS DECRYPT, 10,200-block differential vs JDK AES, SP 800-108 KDF vs CAVP KDFCTR RLEN=32
# (KdfTest), self-check KATs == published vectors + Root'(y) formula == tables (SelfCheckTest), ELF32/64
# sealer and its refusals (SealerTest), negative controls
./gradlew :generator:test
#   CLI (stage C, root format v2 = E of the data seed on bytes 8..15; key = 32 hex chars, seeds =
#   32 raw bytes each; never commit any of them):
./gradlew :generator:run --args="--key-file <k.hex> --seed-file <s.bin> --data-seed-file <d.bin> --out root.hdsr [--emit-c hades_root_blob.c] [--emit-domain domain.hdse]"

# C runtime root v2 (host; Ê applied in the harness, test-only Ê⁻¹): C.1 example-key blobs (stages
# A/B/C x 3 example seed pairs) vs FIPS-197 C.1 + 1,000-block differential vs reference AES each,
# the --emit-c array, v1 blob rejected; plus the chow-math §11 differential (102 example keys x 100
# blocks, all 284 AESAVS DECRYPT); AES-KW unwrap over the root writing e^ (kw_test: RFC 3394 §4.1,
# all 500 CAVP KW_AD_128, round-trip vs reference KW, all decoded by the test-only Ê⁻¹); masked AES-128/256
# core over the domain encoding E (maes_kat_test: FIPS-197 C.1/C.3 + AESAVS 128/256 enc+dec under 3
# example data seeds, 12,000-block differential; maes_rng_test; maes_leak_scan + zero-mask control, + the 5.6
# pairwise shared-mask scan and its 5.2-core control; maes_shuffle_test: byte/column order + dummy positions χ²,
# --bias control; maes_bench: 5.2 core vs shipped + D sweep, Release only, budget 5x; hds1_test T8 slot
# re-randomization + --zero-rho control);
# key engine + Model A HDS_Key_Unwrap (engine_test: H ‖ k envelope round-trip vs reference KW for
# 102 keys x {128, 256}, INVALID_BLOB with no slot, refs, usage gate; result_codes_test: Hamming ≥ 12);
# AES-GCM over a handle with masked GHASH (gcm_test: CAVP gcmEncryptExtIV/gcmDecrypt 128/256 at
# 96-bit IV + 128-bit tag, 375 per file, the rest skipped by parameter and counted; differential vs
# reference GCM, tampering, RNG independence, IV freshness, usage/args; --leak-scan over the GCM ctx);
# masked AES-KW over a KEK context (kwm_test: RFC 3394 §4.1/§4.3/§4.6, all 2,000 CAVP KW_AE/AD_128/256,
# differential vs reference KW, RNG independence); HDS_Key_Wrap / HDS_Key_UnwrapWith (keywrap_test:
# wrap == reference KW, reference blobs unwrapped to the right ê, round-trip + GCM, wrong KEK / bit
# flips / bad H rejected with no slot, WRAP/UNWRAP/EXPORT gates, KEK strength; --leak-scan);
# masked AES-CMAC (cmacm_test: SP 800-38B App. D + all CAVP CMACGen/Ver 128/256, differential vs
# reference CMAC, RNG independence; --leak-scan); HDS1 HDS_Key_Import / HDS_Key_Export (hds1_test:
# generator fixtures import as ê and export byte for byte, decrypt their CAVP gcmDecrypt cases,
# round-trip, another data seed / every bit flip / MAC-valid malformed rejected, gates);
# SESSION export scope (session_test: round-trip across engines + GCM + reference CMAC under k_sess,
# scope byte x tag x MAC key matrix, every bit flip, another data seed, fork + exec second process,
# fork child without exec, reset / RNG failure, gates; --skip-mac-check / --no-fork-reset controls);
# per-slot GCM IV cap at 2^32 (gcm_test T8; gcm_detects_disabled_iv_cap);
# DEVICE scope (device_test D1-D6: reference KDF + CMAC differential over all HDS1 fixtures both ways,
# GCM == reference, cross-engine round-trip, every bit flip, wrong d_sec / data seed / unbound /
# relabelled scope, gates, engine-struct leak scan; device_detects_wrong_dsec / _skipped_pad controls);
# runtime SHA-256 / HMAC / SP 800-108 KDF for the self-check (sha_test: the same vector runners as
# sha_kat, 18,000-case differential vs reference, the generator's kdf/ fixtures = seal contract);
# negative controls in all.
# exportTestBlobs writes ~380 MB of example-key blobs under generator/build/ (gitignored), plus
# domain/d{1,2,3}.hdse (HDSE v2: E, HDS1 app tag, ê_mac; d1_v1.hdse is the rejected v1 control),
# hds1/ (HDS1 fixtures from published keys) and kdf/ (labelled-KDF fixtures, public-seed inputs).
# The generator JVM tests add SP 800-38B App. D +
# CAVP CMAC for its CMAC (CmacTest) and the HDSE v2 / HDS1 layout (Hds1Test).
./gradlew :generator:exportTestBlobs                # writes generator/build/test-blobs
cmake -S runtime -B build/runtime -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs   # CI adds: -DCMAKE_BUILD_TYPE=Debug -DHADES_RUNTIME_SANITIZE=ON
cmake --build build/runtime
ctest --test-dir build/runtime --output-on-failure --verbose
#   Diversified constants + symbols (android.md §3, row 3.3): exportTestBlobs also writes
#   codeseed/s{1,2,3}/hds_consts.h + hds_symbols.h from example code seeds (CodeHeaders.kt;
#   CodeHeadersTest in :generator:test). Rebuild the whole suite against one seed's headers with
#   -DHADES_CODE_HEADERS_DIR=$PWD/generator/build/test-blobs/codeseed/s1 (CI runs s1..s3 in
#   build/runtime-cs<n>); adds symbols_all_mapped (nm: no HDS_/hds_ global left; the plain build runs
#   it as its control) and result_codes_detects_duplicate.
#   Sealed host library (android.md §4, §5, §10 row 3.5; Linux only, mandatory there): the configure
#   needs the generator launcher, which embeds and seals with exportTestBlobs' example inputs
#   (sealed/, codeseed/s<n>/code_seed.bin). Builds hades_sealed (+ its unsealed copy) and the test-hooks
#   hades_sealed_th; sealed_test (T1 C M‖D == JVM, T2 KATs, T3 Model A/HDS1 + CAVP GCM + exports, T4 KAT
#   corruption, T5 tiered tamper sweep, T6 unsealed) + sealed_detects_override + seal_refuses_resealing:
#   ./gradlew :generator:installDist
#   add to the runtime configure: -DHADES_GENERATOR=$PWD/generator/build/install/generator/bin/generator
#                                 [-DHADES_SWEEP_SEED=<u64>] [-DHADES_SWEEP_FLIPS=1000]
#   CLI (stage C; seeds/keys never committed):
#   generator embed --key-file <k.hex> --seed-file <code.bin> --data-seed-file <data.bin> --out hds_embedded_data.c
#   generator seal  --key-file ... --seed-file ... --data-seed-file ... --so <lib.so> --out <lib.so> [--test-dump-md <f>]
#   One flip, child output visible: sealed_test <args> --flip <offset>
#   BoringSSL differential (Phase 2 close, key-domain §10 row 2.9; bssl_diff_test + 2 negative
#   controls): build BoringSSL at BORINGSSL_COMMIT from .github/workflows/ci.yml (crypto target
#   only), put include/ + lib/libcrypto.a in one dir, and add to the runtime configure:
#   -DHADES_BORINGSSL_DIR=<dir> [-DHADES_BSSL_SEED=<u64>]   (unset: the test is not built)

# Gradle plugin com.cezila.hades (android.md §2, §10 row 3.6): standalone build under plugin/, compiles
# generator/src/main in and bundles runtime/ + jni/; needs the Android SDK (ANDROID_HOME or ../local.properties)
# with the NDK + cmake;3.22.1. TestKit fixture app: exports == {JNI_OnLoad}, symbol check on the unstripped
# twin, seal recomputed over the shipped .so, no secret in the APK, release diversification / pinned-seed
# reproducibility, refusals, symbol-map-disabled control. Runs locally (JVM + NDK tools, no test binary).
./gradlew -p plugin test
#   consumer DSL: hades { rootKeyFile = file(...); dataSeedFile = file(...) [codeSeedFile, abis, cmakeVersion] }
#   or exampleSecrets() (demo/tests only, refused on release); minSdk >= 28; task hadesBuild<Variant>

# Kotlin API + JNI (android.md §8, §10 row 3.7). The hades AAR is Kotlin only; :hades-test (debug only)
# applies the plugin (included via pluginManagement includeBuild("plugin")) with exampleSecrets().
./gradlew :hades:testDebugUnitTest                    # ApiShapeTest: reflection, no key bytes / serialization
./gradlew :hades-test:connectedDebugAndroidTest       # HadesApiTest on an emulator/device (x86_64 lib only)
#   negative control: add -Phades.testOnly.perturbDecrypt=true -> the decrypt tests (6 since 5.5) must fail
#   (.github/scripts/android-it-control.sh checks the JUnit XML; CI job android-it, API 34 emulator)

# Demo + example backend (android.md §9, §10 row 3.8; closes Phase 3). :demo (debug only, exampleSecrets(),
# arm64-v8a + x86_64) ships the envelope.bin / payload.bin that :demo:backend (JVM CLI, JDK AES-KW + AES/GCM,
# published FIPS-197 C.1 root key, no Hades code) writes at build time.
./gradlew :demo:backend:test                          # JDK KW vs RFC 3394 §4.1/§4.6, envelope/payload layout
./gradlew :demo:connectedDebugAndroidTest             # DemoPayloadTest: plaintext, every payload bit flip, other root key
#   negative control: .github/scripts/demo-it-control.sh (perturbDecrypt -> only the plaintext test fails)

# attack suite (security; docs/attacks.md, report in docs/attack-report.md). Linux only; CI job `attacks`.
# The measured build is Release (no sanitizer), sealed, example secrets; the controls (stage A tables,
# G-off root = the 5.3 "before", hooks lib with the zero-mask RNG, pre-seal image) are built only with
# HADES_ATTACK_CONTROLS=ON. The 5.6 "before" is hades_sealed_m52 (the 5.2 masked core + libc getrandom; _m52_th adds the hooks for the zero-mask gate); the
# LD_PRELOAD shim attacks/rng/zero_getrandom.c measures RNG neutralization (rng_preload_* tests).
./gradlew :generator:exportTestBlobs :generator:installDist
cmake -S runtime -B build/runtime-rel -DCMAKE_BUILD_TYPE=Release -DHADES_ATTACK_CONTROLS=ON \
  -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs -DHADES_GENERATOR=$PWD/generator/build/install/generator/bin/generator
cmake --build build/runtime-rel --target hades_sealed hades_sealed_th hades_sealed_stagea hades_sealed_gid hades_sealed_m52 hades_sealed_m52_th
cmake -S attacks -B build/attacks -DHADES_ATTACK_LIB_DIR=$PWD/build/runtime-rel/sealed \
  -DHADES_TEST_BLOB_DIR=$PWD/generator/build/test-blobs
cmake --build build/attacks
ctest --test-dir build/attacks --output-on-failure   # driver vs reference-made inputs, key check, report format
#   dev machine without Linux (Docker, attacks/local/README.md): iterate here, let CI confirm:
#   docker compose -f attacks/local/compose.yml run --rm attacks [offline|masked|ctest <args>|shell]
#   driver: build/attacks/hades_driver <lib.so> [--script F] [--test-rng zero] [--env-dom F]   (commands: driver.c header;
#   incl. export persistent|session|device, device-bind, device-new; DEVICE harness: driver_device_shipped)
#   key check: hds_keycheck root_c1 <hex>   report: python3 attacks/common/report.py --help
#   tools (pinned, attacks/tools/pins.env): bash attacks/tools/fetch-tools.sh build/tools && bash attacks/tools/build-tools.sh build/tools
```

---

## 8. Honesty posture

Every release publishes what the attack suite managed to break, and in how much time/how many
traces. That is the project's differentiator: it is the only Android WBC that shows the real cost
of each attack, rather than promising security the whole field does not yet know how to deliver.
The documentation is precise about limits — including what is *not* protected (code lifting
without `bindToDevice`, compromise of the build environment, physical side-channel attacks).
