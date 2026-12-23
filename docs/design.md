# Hades — Design Document

White-box cryptography product for Android. This document is the source of truth for the project;
`CLAUDE.md` and the code defer to it.

_Last updated: 2026-12-23 (amended as built at the Phase 5 close; closed-product posture, step 6.2)_

---

## 1. Overview and goals

Hades is a closed, commercial white-box cryptography (WBC) product for Android. It replicates, as
closely as possible, the architecture of the leading commercial WBC libraries — keys that never
exist in the clear, a protected domain where all operations happen, and a binary diversified per
customer package — but with one differentiator: every defense ships with its measured attack cost,
and the attack report goes to every customer with each release. Customers receive a sealed package
(binaries and integration docs), never the source (`docs/product.md`). The name comes from the helm
of Hades, which made its wearer invisible.

### Goals

- Let an Android app use backend-delivered or pre-encoded AES keys without those keys ever
  appearing in the clear in the APK, on disk, or in memory.
- Offer a Kotlin API built on opaque handles (`KeyHandle`), with no method that returns key bytes.
- Keep every customer secret out of the app build: the root key and the data seed stay on the
  customer's backend, and the root reaches the app at run time.
- Generate, per customer request, a native runtime that is unique per package (code
  diversification), with blobs unique per app (data diversification).
- Run an attack suite (BGE, DCA, DFA and the Phase 5 attacks) against each release and deliver the
  results, including what broke, to customers.

### Non-goals

- Provable security: WBC is obfuscation and raises the cost of attack; it does not make it
  impossible.
- Replacing the Android Keystore when the key can be born on the device.
- FIPS 140-3 certification (reference products hold level 1; Hades only follows the same
  algorithms and self-check tests).
- Algorithm parity with commercial products in v1: RSA, ECC, and DES are out of scope.
- PCI certification. Phase 8 (Payments) builds to the shape of PCI MPoC's PIN requirements and
  measures them; it doesn't claim or pursue an evaluation.
- Attestation and monitoring (the MPoC A&M back end). It is a separate service, not part of the
  white box; Hades only has to coexist with it.

---

## 2. Threat model

The attacker fully controls the device; Hades protects the keys against extraction, not the app
against misuse.

### Attacker capabilities

- Root, debugger, Frida, emulator; reads and alters any byte of memory at any time.
- Static reverse engineering of the APK and the `.so` (Ghidra, IDA).
- Execution-trace capture for DCA and fault injection for DFA.
- Access to multiple copies of the app (different versions, different apps using Hades).

### Protected assets

| Asset | Threat | Primary defense |
| --- | --- | --- |
| White-box root key | Table extraction (BGE, DCA, DFA) | Internal and external encodings, countermeasures |
| Working keys (dynamic) | Reading them in the clear from memory | Always kept encoded inside the protected domain |
| Build encoding | Blob reuse across apps or versions | Per-seed data diversification |
| Runtime integrity | Patching to skip checks or leak values | HMAC of the `.so` on load + silent failure |

### Out of scope

- Oracle attack (code lifting): the attacker copies the whole library and calls it as a black box.
  Hades mitigates with external encodings and `bindToDevice`, but does not prevent it.
- Compromise of the build environment, of the in-house factory, or of the customer backend that runs
  `hades-keytool` and holds the root key and the data seed (`product.md` §2, §9).
- Physical side-channel attacks (power, electromagnetic).

**Honesty posture:** every release ships with an attack report that states what the attack suite
managed to break and how long it took, under the exact configuration measured; customers receive
it with the package. Closed source raises the reverse-engineering cost but is not counted as a
defense: the attacks run on the binary. No documentation uses the word "unbreakable."

---

## 3. Concepts

Hades combines a **static** white-box (the root) with a **dynamic** white-box (the protected
domain), and the root of trust for both is the diversified code generated at build time.

| | Static white-box | Dynamic white-box |
| --- | --- | --- |
| Where the key is | Dissolved into tables at build time | An input at runtime, always encoded |
| What is secret | The key, inside the tables | The encoding function, inside the code |
| Key rotation | New build | Import another blob |
| Role in Hades | Root key that unwraps backend keys | All working keys |

**Protected domain (encrypted domain).** A key that enters Hades never leaves in the clear: it is
represented by a `KeyHandle` whose contents are encoded, and every operation (encrypt, unwrap,
derive) works over the encoded form. The only exit for a key is wrapped (`wrap`). This mirrors the
design where the data stays encrypted during execution and the app never handles keys in the
clear.

**Code diversification.** A random *code seed* per factory request defines the constants, symbols,
obfuscation and layout of the runtime; no two packages have the same `.so`. In the product shape the
root's tables and internal encodings come from a *table seed* drawn by each keytool run instead
(`docs/product.md` §2). Until step 6.3 lands, the code seed still drives the root, which the Gradle
plugin embeds per build.

**Data diversification.** A separate per-app *data seed*, stable across that app's builds, defines
the encoding of working keys and of the stored key blobs. A blob extracted from one app is not
usable in another, and a `PERSISTENT` blob survives the app's updates (§11;
`docs/key-domain.md` §1).

**Root ≠ Chow, in the long run.** v1 uses Chow et al. (2002) as the root because it is documented
and attackable. Reference products claim not to have the characteristics exploited by the Billet
attack (BGE); the Hades root sits behind an interface so it can be swapped for a bespoke design
without changing the API. The product's strength comes from the stack of countermeasures, not from
the root being unbreakable.

---

## 4. Architecture

Hades splits into a factory that builds a diversified package per customer request, a keytool that
runs on the customer's backend, and a native runtime that runs on the device, linked by the Kotlin
API through JNI. This is the product shape of Phase 6 (`docs/product.md`). Until it is built, the
Gradle plugin compiles the runtime per app build, and it stays as the internal path for `demo/`,
`hades-test/` and CI.

```mermaid
flowchart TB
  subgraph vendor["Vendor — in-house factory"]
    factory["hades-factory (generator)<br/>code seed per request → constants, symbols, sealed .so"]
  end
  subgraph customer["Customer backend"]
    keytool["hades-keytool<br/>root key + data seed → root bundle, env_dom, Model B blobs"]
    backend["Key service<br/>Model A envelopes — AES-KW"]
  end
  subgraph runtime["Runtime — device"]
    app["App (Kotlin)"] --> api["Hades API<br/>KeyHandle"]
    api --> jni["JNI"]
    jni --> so["Native runtime (.so)<br/>white-box root · protected domain"]
  end
  factory -->|"AAR: .so + Kotlin API (no customer secret)"| api
  keytool -->|"root bundle, env_dom (run time)"| so
  backend -->|"Model A"| so
```

The cryptographic core lives in C (far harder to reverse than Dex bytecode). The Kotlin API never
holds key logic — it only passes handles.

---

## 5. Key lifecycle

There are three entry points into the protected domain, and none of them exposes the key in the
clear on the device.

### Model A — unwrap by the white-box root (backend keys)

1. The backend generates the working key and wraps it with AES-KW (RFC 3394) using the root key.
   The wrapped data are `H ‖ key`, where the 8-byte header `H` carries the algorithm and the
   permitted operations, so KW integrity authenticates the usage (`docs/key-domain.md` §7).
2. The app receives the blob and calls `hades.unwrap(blob)`.
3. The unwrap runs inside the static white-box and writes the result already encoded; the
   `KeyHandle` points to that form. Unwrap needs only AES *decryption* with the root key, so the
   root white-boxes the inverse cipher (`docs/chow-math.md`); root-key encryption (wrap) runs only
   on the backend.

### Provisioning the domain (from Phase 5)

The app's domain file (E, app tag, blob MAC key) isn't stored in the `.so`. The backend sends it
once as a domain envelope wrapped under the root key, and the app keeps that envelope and passes
it to `provision` on every start. Until an engine is provisioned, every other operation is a usage
error. The envelope format and its limits are in `docs/harden.md` §3.

**Product shape (Phase 6).** The root itself also arrives at run time. The customer's backend
serves a root bundle built by `hades-keytool` for the app's package and ABI, and the app passes it to
`init` before `provision` (`docs/product.md` §4, §6). After an app update to a new package, only the
bundle changes. The domain envelope, PERSISTENT blobs and DEVICE blobs keep working.

### Model B — import of a pre-encoded key (keys known at build time)

1. The customer's backend runs `hades-keytool import` with the app's data seed. The key never goes
   to the vendor, and it is never on a developer machine (`docs/product.md` §5).
2. The encoded blob goes into `assets/` or is served at run time.
3. The app calls `hades.import(blob)`, which only validates and loads; there is no decoding.

### Model C — on-device generation

`hades.generate(AES_256)` uses a DRBG (Hash_DRBG SHA-256, seeded by `getrandom`) and writes the
key directly in encoded form.

### Protected blob format (HDS1)

Frozen in `docs/key-domain.md` §9.2; summary:

| Field | Size | Contents |
| --- | --- | --- |
| magic + version | 4 B | `HDS1` |
| app tag | 8 B | Derived from the data seed; rejects blobs from another app |
| alg, usage, scope, reserved | 4 B | Algorithm and size, permitted operations (e.g. `unwrap` only), export scope |
| encoded key | 16 or 32 B | Bytes in the app's domain encoding |
| MAC | 16 B | AES-CMAC, computed through the masked cipher, over the preceding fields |

A key carries its permitted operations: an `unwrap` key cannot be used for `decrypt`, which keeps
the app from becoming a generic oracle.

### Export scope

`wrap` takes an explicit scope, so the caller states how long and where the exported blob must
stay valid:

| Scope | Valid across | Use |
| --- | --- | --- |
| `SESSION` | The same process only; bound to a per-process secret, never persisted | Handing a key between engines/threads |
| `PERSISTENT` | Restarts and reboots, same app | Keys the app stores on disk |
| `DEVICE` | Restarts, same app **and** same device | `bindToDevice` (combined with an Android Keystore key) |

A blob carries its format version. Importing an older-version `PERSISTENT` blob returns a distinct
"needs upgrade" result, and an explicit upgrade call re-encodes it inside the protected domain
(never through plaintext). Persistence across builds is resolved by the data/code seed split (§11).
Phase 2 ships `wrap(key, kek)` (RFC 3394) and `PERSISTENT`; Phase 3 adds `SESSION` (HDS1 scope
byte `0x02`, bound to a per-process secret that a `fork()` child does not inherit;
`docs/android.md` §6), and Phase 5 adds `DEVICE` (HDS1 scope byte `0x03`, step 5.5,
`docs/harden.md` §4).

---

## 6. Public API

The Kotlin API exposes only handles and operations; there is no call that returns key bytes in the
clear.

```kotlin
val hades = Hades.init(context)                  // HMAC of the .so + KATs; failure disables all calls
                                                 // Phase 6: Hades.init(context, rootBundle) (product.md §4)
hades.provision(domainEnvelope)                  // Phase 5: domain from the backend, root-wrapped
hades.bindToDevice()                             // Phase 5: DEVICE scope, device secret under the Android Keystore

// Model A: session key from the backend
val session: KeyHandle = hades.unwrap(wrappedFromBackend)

// Model B: key encoded at build time
val content: KeyHandle = hades.import(assets.open("content.hds").readBytes())

val plain = hades.decrypt(session, AesGcm(iv, aad), ciphertext)
val tag   = hades.mac(session, HmacSha256, payload)
val child = hades.derive(session, Kdf.Sp800108Cmac, label = "db")
val out   = hades.wrap(child, wrappingKey = content)   // the only way to export

session.close()                                  // zeroizes the native memory
```

### API rules

- `KeyHandle` is opaque, `AutoCloseable`, and does not implement `toString` with contents.
- Usage errors (closed handle, operation not permitted) throw; detected tampering does **not**
  throw anything (see Protections).
- Single-thread per instance; the app creates one instance per thread if needed.
- No raw mode that turns the library into a block oracle: ECB is not exposed to apps, and padding
  is never done on the Kotlin side.
- For AEAD encryption the native side generates the IV; the caller cannot choose one.
- Key material never crosses the Kotlin heap: no `ByteArray` parameter carries a key in the clear,
  including configuration keys.
- Every native buffer that held plaintext or intermediate key state is zeroized before release, on
  success and on error paths alike.

### Internal C API

Prefix `HDS_`, used by the JNI layer and testable on host:

```c
HDS_Result HDS_Engine_Init(HDS_Engine** engine);       /* Phase 6: takes the root bundle (product.md §4) */
HDS_Result HDS_Engine_Provision(HDS_Engine*, const uint8_t* env, size_t len);   /* Phase 5 */
HDS_Result HDS_Key_Unwrap(HDS_Engine*, const uint8_t* blob, size_t len, HDS_KeyRef* out);
HDS_Result HDS_Key_Import(HDS_Engine*, const uint8_t* blob, size_t len, HDS_KeyRef* out);
HDS_Result HDS_Key_Export(HDS_Engine*, HDS_KeyRef key, uint32_t scope, uint8_t* out, size_t* out_len);
HDS_Result HDS_Cipher_Decrypt(HDS_Engine*, HDS_KeyRef, HDS_CipherParams*, const uint8_t* in, size_t len, uint8_t* out, size_t* out_len);
HDS_Result HDS_Key_Wrap(HDS_Engine*, HDS_KeyRef key, HDS_KeyRef kek, uint8_t* out, size_t* out_len);
HDS_Result HDS_Key_UnwrapWith(HDS_Engine*, HDS_KeyRef kek, const uint8_t* blob, size_t len, HDS_KeyRef* out);
void       HDS_Key_Release(HDS_Engine*, HDS_KeyRef);
```

`HDS_KeyRef` is a `uint32_t` slot index plus generation, not a pointer (see "Handles are not
pointers" below; `docs/key-domain.md` §6).

Hardening rules for the internal API:

- **Diversified result codes.** `HDS_Result` values and every in-memory enum (mode, scope) are
  random 32-bit constants drawn from the build seed, with a minimum pairwise Hamming distance
  (target ≥ 12) within each set. A single bit flip or a skipped `cmp r0, #0` cannot turn a failure
  into success, and no constant is shared between two apps to search for. The generator emits them
  as a header; code compares only against the named constant, never against zero. **Exception:**
  bytes that are part of a wire format (the algorithm and usage bytes of the Model A header H and
  of HDS1, the HDS1 scope byte) stay fixed. Diversifying them would break interoperability with the
  backend and blob persistence (`android.md` §3; decided 2026-12-08).
- **Diversified symbols.** The generator emits a per-code-seed header that renames every non-static
  symbol to a seed-derived name, and the `.so` exports only `JNI_OnLoad`: natives are bound with
  `RegisterNatives`, so no `Java_<package>_<class>_<method>` symbol names the API.
- **Handles are not pointers.** Kotlin holds an opaque index into a native handle table, checked
  together with a generation counter; a closed, forged or stale handle is a usage error, never a
  dereference. There is no getter for the native value.
- **No plaintext helpers in any shipped artifact.** Test-only code that reads a key back in the
  clear lives in a host-only test target and is never compiled into the AAR, debug variant
  included.

---

## 7. Algorithms and scope by version

v1 covers the symmetric core; asymmetric algorithms come after v2.

| Algorithm / mode | Use in Hades | Version |
| --- | --- | --- |
| AES-128 white-box (Chow, equivalent inverse cipher — decryption only) | Static root | v0.1 |
| AES-KW (RFC 3394) | Unwrap / wrap | v0.1 |
| AES-128/256 over encoded key | ECB, CTR, CBC | v0.2 |
| AES-GCM | Authenticated encryption | v0.2 |
| AES-CMAC | MAC and blob integrity | v0.2 |
| HMAC-SHA-256 | MAC | v0.3 |
| KDF SP 800-108 (CMAC, counter) | `derive` | v0.3 |
| Hash_DRBG SHA-256 | `generate` | v0.3 |
| ECDH (curve chosen in the Phase 7 plan) | Per-device key delivery | Phase 7 |
| AES DUKPT (ANSI X9.24-3-2017), AES-128/256 derivation | Per-transaction working keys | Phase 8 |
| ISO 9564-1 format 4 PIN block | PIN encryption under a DUKPT key | Phase 8 |
| ECDSA P-256 | Signature | Future |
| RSA PKCS#1 v1.5 / PSS | Signature | Out of roadmap |

---

## 8. Protections

Each layer answers a specific attack; heavy obfuscation applies only to the critical code, to
contain the performance cost.

| Layer | Against | How |
| --- | --- | --- |
| Internal encodings | Reading the tables directly | Non-linear 4-bit bijections plus linear mixing bijections (Chow) |
| External encodings | Code lifting, known-plaintext | Root input and output encoded (a 64-bit linear G on bytes 0..7, the domain encoding E on 8..15). The runtime computes every root input, so the Model A envelope stays standard RFC 3394 (`docs/harden.md` §2) |
| Domain off the image | Offline rebuild of E from the `.so` | The domain (E, app tag, MAC key) is delivered once by the backend, wrapped under the root, and is not stored in the `.so` (`docs/harden.md` §3) |
| Masking | DCA | Intermediate values split into random shares, dummy rounds, operation order varied per run |
| Redundancy | DFA | Duplicated computation of the last rounds; divergence contaminates the output |
| Binary obfuscation | Static reverse engineering | Control-flow flattening, opaque predicates and split constants emitted at source level by the generator per code seed (stock NDK, no compiler fork; decided 2026-12-18, `docs/harden.md` §8), stripped symbols. **Measured (5.8b/5.10): no static locate-cost gain** — the transform is semantics-preserving but does not move the time to locate the critical routines; recorded null (`docs/attack-report.md` §2.6) |
| Self-check on load | Patching the `.so` | HMAC-SHA-256 over code and read-only data plus KATs for each algorithm; the expected MAC is written into the linked `.so` by a post-link step of the factory (of the Gradle plugin on internal builds; it cannot exist before linking) |
| Diversified constants | Fault injection and patching of checks; cross-app signatures | Seed-derived result codes and enums with high Hamming distance; seed-derived symbol names (§6) |
| Anti-instrumentation | Frida, debugger | Per-op detection word: a `TracerPid` probe (inline syscalls, fail-closed) plus a prologue checksum over 22 guarded routines, folded into the domain/key derivation so a detected process computes garbage (silent). **Measured (5.9/5.10): the `TracerPid` debugger layer is bypassable** (gdb `read(2)`-buffer rewrite, ~0.9 s, no code touched); hardware breakpoints and memory reads are undetected; the one new catch (a post-provision inline hook, the Frida case) is **not measured** — the hosted x86_64 emulator dies at boot (`docs/attack-report.md` §2.7) |
| `bindToDevice` | Library copied to another device | `DEVICE` export scope: blobs padded and MACed under a per-install secret held by an Android Keystore key (`docs/harden.md` §4) |

**Silent failure.** When the self-check or the anti-DFA check detects something, Hades does not
throw a `TamperDetectedException` (that would show the attacker where the check is). Instead it
produces incorrect results non-deterministically. The developer validates with known inputs in
tests; in production, a tampered device simply cannot decrypt.

**Secure by default.** Every protection above is on in the default configuration; turning one off
is an explicit, visible opt-out: a factory request option, recorded in the package manifest
(`docs/product.md` §3). Each attack report states the exact configuration it measured. Only release
builds of the runtime are ever delivered; a logging or debug variant of the `.so` is never
distributed.

---

## 9. Validation and attacks

The `attacks/` suite is part of the repository and runs in CI against every build; it is what
separates the project from a tutorial implementation.

### Correctness

- FIPS-197 vectors for AES and RFC 3394 vectors for AES-KW.
- Round-trip tests: `wrap` then `unwrap`, `encrypt` then `decrypt`.
- Differential: Hades output equals a reference (BoringSSL) output for the same key and input.

### Attacks (reproducing the literature against the library itself)

- **BGE:** recovers the key from plain Chow via the tables; serves as the baseline (breaks in
  minutes).
- **DCA:** collects memory-access traces with emulator instrumentation and runs correlation
  analysis, with the Side-Channel Marvels tools (TracerGrind, Daredevil; JeanGrey/phoenixAES for
  DFA) at pinned commits (`docs/attacks.md` §1).
- **DFA:** injects faults into the last rounds and attempts differential analysis, both by table
  re-execution and live against the sealed `.so` (anti-DFA redundancy, v4 root).

Phase 5 added to the suite, run against the hardened build with a test-only control per
countermeasure: external encoding G on the root A half, the offline E-rebuild / re-seal, DEVICE-blob
code lifting, masked-core DCA at N=5000, the HDS1 import-verify forgery oracle, the static
obfuscation locate measure, and the anti-instrumentation gates (host gdb; `ai_test`'s forked ptrace
tracer; the Frida-on-emulator gate, currently blocked by hosted-emulator infra). Each cost, with its
CI run, is in `docs/attack-report.md` (v2 = the Phase 5 close).

### Metrics reported to customers per release

| Metric | How to measure |
| --- | --- |
| Attack cost | Traces or time to recover the key, per defense layer |
| Size | Bytes of the tables in the APK (Chow takes hundreds of KB) |
| Latency | Microseconds per block, root vs native AES |
| Test coverage | Vectors passing, per algorithm |

External benchmark: the CHES WhibOx challenges serve as a reference for what the community
considers hard.

---

## 10. Roadmap

Each phase starts only when the previous one passes its definition of done; the attack phase comes
before hardening on purpose, so that each countermeasure has a before/after number.

| Phase | Deliverable | Definition of done |
| --- | --- | --- |
| 0 — Study | Notes on Chow, BGE, DCA, and the reference model | Written summary and test vectors gathered |
| 1 — Core | AES-128 Chow root, `unwrap` only, plus AES-KW, in C | Passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key, diversified blobs | Round-trip and differential against BoringSSL |
| 3 — Android | Gradle plugin with DSL and per-build seed, AAR with JNI, self-check on load | Demo app decrypts a backend payload |
| 4 — Break | `attacks/` suite with BGE, DCA, and DFA against phases 1 and 2 | Report with attack cost per layer |
| 5 — Harden | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice` | Each countermeasure with a before/after metric |
| 6 — Product | In-house factory, sealed AAR, closed `hades-keytool` on the customer backend, root delivered at run time, generation records, threat model, benchmarks (`product.md`) | A factory package plus a keytool bundle decrypts the demo backend's payload; after a switch to a new package, the domain and the PERSISTENT and DEVICE blobs still import; the attack suite re-run on the product shape |
| 7 — Per-device keys | Per-device key delivery (ECDH) into the protected domain, so no single root key opens every install's envelopes | Its plan's vectors pass; the demo backend delivers a key to one device that another device's library can't open; attack cost reported |
| 8 — Payments | AES DUKPT, ISO 9564 format 4 PIN block, secure PIN entry, over the protected domain | X9.24-3 and ISO 9564 vectors pass; the demo backend decrypts a PIN block with its BDK; attack cost on the DUKPT state reported |

Phase 6 follows `product.md` (v1 decided 2026-12-09, v2 2026-12-23): the customer gets binaries and
integration docs, never the source, and the app build uses no customer secret. Phases 7 and 8 each
get their own plan before any code. Attestation and monitoring stay outside Hades (§1, non-goals).

---

## 11. Open questions and risks

- **Dynamic keys do not become tables on the device.** Generating tables at runtime is expensive
  and would expose the key. v2 uses masking as the encoding for working keys, which is weaker than
  the static root. Document this asymmetry in the threat model.
- **Root strength.** Plain Chow falls fast. It is deliberate in v1 (it serves as a teaching
  target), but the root must evolve before any serious use. Remember: the product's strength comes
  from the stack of countermeasures, not from the root alone.
- **Code lifting is not solved by WBC.** Only `bindToDevice` with the Keystore truly mitigates it;
  without secure hardware, the risk remains.
- **Performance.** Chow's tables and masking make the cipher much slower than native AES. Measure
  early to decide what stays only in the root. Consider a per-operation profile (e.g. `FAST` vs
  `HARDENED`, i.e. unmasked vs masked path) so bulk data does not pay the full cost; each profile
  gets its own attack-cost number.
- **Persistence vs per-build diversification — resolved (2026-12-02): seed split.** A stable
  per-app *data seed* drives the working-key encoding, the blob MAC key and the app tag; a
  per-build *code seed* drives the tables, symbols and constants. `PERSISTENT` blobs survive
  updates. Accepted cost: whoever lifts the encoding from one version decodes that app's blobs in
  every version (not another app's). The alternatives (an upgrade path carrying old decoders;
  re-provisioning after each update) were rejected. See `docs/key-domain.md` §1.
- **One root key per app until Phase 7.** Every install shares the Model A root key, so breaking the
  root on one device opens every captured envelope of that app. Phase 7 (per-device key delivery)
  exists to close this before Phase 8 puts payment keys behind it (`docs/product.md` §9).
- **APK size.** Hundreds of KB per static key; set a limit on embedded keys. In the product shape the
  root is a run-time download (~758 KB per ABI), not an APK asset.
- **Obfuscation maintenance — resolved (2026-12-18): no compiler fork.** The generator emits
  obfuscated C per code seed for the critical routines, built with the stock NDK
  (`docs/harden.md` §8). Generic whole-binary transforms are given up in exchange.

---

## 12. References

- Chow, Eisen, Johnson, van Oorschot. _White-Box Cryptography and an AES Implementation_ (2002).
- Billet, Gilbert, Ech-Chatbi. _Cryptanalysis of a White Box AES Implementation_ (2004) — the BGE
  attack.
- Bos, Hubain, Michiels, Teuwen. _Differential Computation Analysis_ (2016).
- James Muir. _A Tutorial on White-box AES_ (2013).
- Lepoint, Rivain, De Mulder, Roelse, Preneel. _Two Attacks on a White-Box AES Implementation_
  (2013) — improved BGE.
- `docs/chow-math.md` — the Phase 1 root's formulas.
- `docs/key-domain.md` — the Phase 2 protected domain, handles and HDS1 blob.
- `docs/android.md` — the Phase 3 plan: Gradle plugin, sealed self-check, `SESSION`, JNI, demo.
- `docs/attacks.md` — the Phase 4 plan: attack targets, harness, metrics per layer.
- `docs/harden.md` — the Phase 5 plan and as-built notes: every countermeasure, its control and
  its metric. Never given to the `wbc-attacker` agent.
- `docs/attack-report.md` — the measured cost of each attack per layer (v2 = the Phase 5 close).
- `docs/table-format.md` — the root table blob (HDSR v4) and the domain file (HDSE v2).
- `docs/product.md` — the Phase 6 delivery plan v2 (factory, sealed AAR, keytool on the customer
  backend, root bundle at run time, the Phase 6 steps).
- Side-Channel Marvels (https://github.com/SideChannelMarvels) and the CHES WhibOx challenges
  (https://whibox.io/contests/).
- NIST CMVP non-proprietary security policies (https://csrc.nist.gov/projects/cryptographic-module-validation-program)
  for reference on the algorithm set and self-check tests.
