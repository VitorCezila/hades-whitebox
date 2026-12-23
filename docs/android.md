# Android — Phase 3 plan (plugin, embedded runtime, self-check, JNI, demo)

_Status: Phase 3 complete (3.8 closed it). Last updated: 2026-12-08._

_Superseded since, by Phase 5 (this text is kept as the Phase 3 record): HDSE is no longer sealed
into the `.so` (§4, §5.3). The backend delivers it as `env_dom` and `provision` loads it, and the
seal is v2, a pure mask with no HDSE in it (`harden.md` §3). The root is HDSR v4
(`table-format.md`). The Kotlin API adds `provision` and `bindToDevice` (`harden.md` §3, §4).
Anti-instrumentation, listed as "not covered" in §11, is `harden.md` §9._

This is the specification for Phase 3 of the roadmap (`design.md` §10): a Gradle plugin with a DSL
and a per-build seed, an AAR with JNI, and a self-check on load. Phase 3 is done when **the demo
app decrypts a backend payload**. Each sub-step listed in `PROGRESS.md` implements one section here
and closes with the oracle in §10. If code and this document disagree, one of them is a bug; if
this document and `design.md` disagree, `design.md` wins.

**No security claim is made here.** The self-check, the diversified constants and the stripped
symbols raise the cost of patching and reversing. Phase 4 measures by how much. Correctness claims
count only once the vectors in §10 pass in CI.

---

## 1. Decisions this plan rests on

Taken on 2026-12-07:

1. **Self-check failure is entangled, never compared.** The domain file HDSE (E, app tag, ê_mac;
   `table-format.md`) is never stored in the `.so` in the clear. The post-link step stores it only
   masked by a key derived from the expected self-check result (§5). At load, the runtime unmasks it
   with the result it computes itself. A patched segment or a failing KAT gives a garbage E. Every
   operation then fails the way an ordinary bad input fails (`INVALID_BLOB`, `AUTH`, wrong
   ciphertext), with no compare or branch to patch and nothing thrown (`CLAUDE.md` §2). This is how
   "failure disables all operations" (`CLAUDE.md` §3) is met in Phase 3. Phase 5 hardens it.
2. **GCM IV budget: per-slot counter.** SP 800-38D §8.3 caps RBG-IV invocations at 2³² per key.
   Each slot counts its encryptions and refuses with `HDS_ERR_USAGE` at the cap (§7). This resolves
   the Phase 2 open question.
3. **Code seed per build.** A release build draws a fresh 32 B code seed from `SecureRandom` and
   never persists it. A debug build reuses a seed kept in `build/` until `clean`, so incremental
   builds don't recompile the native code each time. An optional `codeSeedFile` pins the seed for
   reproducible builds. That is a visible opt-out (`design.md` §8, secure by default). The data seed
   stays per app and stable (`key-domain.md` §1).
4. **Demo backend: a JVM CLI in `demo/backend`, in this repo.** `CLAUDE.md` §6 places the example
   backend under `demo/`. A separate repo (e.g. a Python simulator) would split the Model A envelope
   contract (`H ‖ k`, `key-domain.md` §7) across two repos, and CI would have to check out and pin
   both. The JDK's `AESWrap` (RFC 3394) and `AES/GCM/NoPadding` are already an implementation
   independent of Hades, and that independence is what the demo proves. A networked or
   other-language backend can come in Phase 6.
5. **The `.so` is built per app, by the plugin.** Diversified constants and symbols are compile-time
   `#define`s (§3), so no prebuilt `.so` can be shared between apps. The AAR (`hades/`) carries only
   the Kotlin API. The plugin carries the runtime and JNI C sources, compiles them with the
   consuming app's NDK, seals them (§5) and hands them to AGP as generated jniLibs. Consequence,
   stated openly: **an app that uses Hades needs the NDK installed.**
6. **`app/` becomes `demo/`** (the `CLAUDE.md` §6 layout).

## 2. Build pipeline (Gradle plugin)

Plugin id `com.cezila.hades`, applied to the consuming app module. The generator becomes its
library (the CLI stays for tests). DSL:

```kotlin
hades {
    rootKeyFile  = file("/secure/hades/root.hex")   // Model A root key, 16 B as 32 hex chars
    dataSeedFile = file("/secure/hades/data.bin")   // 32 raw bytes, stable per app
    codeSeedFile = null                             // opt-out: pin for reproducible builds
    abis         = listOf("arm64-v8a", "armeabi-v7a") // debug adds x86_64 (emulators)
    // exampleSecrets()                             // demo/tests only: published key + ExampleSeeds
}
```

- **Secrets stay out of the project.** The plugin fails the build when `rootKeyFile` or
  `dataSeedFile` resolves inside the root project directory. The only exception is
  `exampleSecrets()`, which uses the FIPS-197 C.1 key and an `ExampleSeeds` data seed, both
  published. A **release** variant configured with `exampleSecrets()` fails the build.
- **Tasks per variant:**
  1. `hadesGenerate<Variant>` writes, under `build/generated/hades/<variant>/`:
     - the HDSR v2 root as a C array (`CEmitter`);
     - `hds_consts.h` and `hds_symbols.h` (§3);
     - the self-test domain E_st and the KAT material (§5.2);
     - `k_sc` and the seal marker (§5).
  2. `hadesCompile<Variant><Abi>` runs CMake + Ninja with the NDK toolchain file over the runtime
     + JNI sources and the generated files, then links and strips (`-s`).
  3. `hadesSeal<Variant><Abi>` is the post-link step of §5, run on the stripped `.so`.
  4. The sealed `.so` is registered with `variant.sources.jniLibs.addGeneratedSourceDirectory`.
- Nothing generated is committed or logged. The plugin never prints a key, a seed, HDSE, `k_sc` or
  W. The generated directory is under `build/` (gitignored).
- **Amended in step 3.6 (2026-12-08, user decisions):**
  - **One task per variant.** The three tasks above are folded into `hadesBuild<Variant>`, which
    draws or reads the code seed, generates, compiles every ABI, strips (`llvm-strip --strip-all`)
    and seals inside one task action. Separate tasks would have to write a release build's code seed
    to `build/` to pass it from generate to seal, which decision 3 forbids. A release variant is
    never up to date and never cached. When it ends, its `hds_embedded_data.c` and CMake trees are
    deleted. Only `hds_consts.h` / `hds_symbols.h` remain (they hold no secret; the constants are in
    the `.so`). Gradle fingerprints the secret files as task inputs, which means it stores a hash of
    their contents, never the contents.
  - **minSdk ≥ 28.** `hds_rng.c` uses `getrandom`, which bionic declares from API 28. The plugin
    refuses a variant with a lower minSdk, and the NDK platform is the app's minSdk. The `hades` AAR
    and `app/` move to minSdk 28.
  - **Where it lives.** `plugin/` is a standalone build (`./gradlew -p plugin test`). It compiles
    `generator/src/main` into its jar, so there is one implementation, still tested by
    `:generator:test`, and it bundles `runtime/` and `jni/` as a zip resource. Example secrets are
    `ExampleSecrets` in the plugin: the FIPS-197 C.1 key and ExampleDataSeeds 1, both published.
  - **Until 3.7 binds the natives**, `JNI_OnLoad` reaches nothing, so the library links with
    `--no-gc-sections`. Otherwise the NDK's release `--gc-sections` would drop the runtime and the seal
    placeholder. Step 3.7 removes the flag.
  - **Test-only switches.** The gradle properties `hades.testOnly.unstrippedCopy` (keep the pre-strip
    twin) and `hades.testOnly.noSymbolMap` (the §10 row 3.6 control) are refused on release variants.

## 3. Diversified constants and symbols (code seed)

This implements `design.md` §6, "Diversified result codes" and "Diversified symbols".

- **Constants.** Draw from `DRBG(code_seed, "hades/constants/v1")` (HMAC_DRBG as in `chow-math.md`
  §10). Every `HDS_Result`, `HDS_MODE_*` and `HDS_SCOPE_*` constant is drawn as a 32-bit value, in a
  fixed order. A candidate is redrawn if it is 0 or all-ones, or if its Hamming distance to any
  earlier constant of the same set is below 12. The result is emitted as `hds_consts.h`.
  `runtime/include/hds_result.h` keeps the Phase 2 values as the committed **example** set for host
  builds and includes the generated header instead when `HADES_GENERATED_CONSTS` is defined.
- **Wire bytes stay fixed.** The bytes of H (`key-domain.md` §7), HDS1 and the usage and algorithm
  bytes are a data format, not in-memory constants. Diversifying them would break interoperability
  with the backend and break blob persistence.
- **Symbols.** `hds_symbols.h` is force-included (`-include`) into every runtime and JNI unit. It
  maps every non-`static` `HDS_*` / `hds_*` identifier to `h_<16 hex>` drawn from
  `DRBG(code_seed, "hades/symbols/v1")`, redrawing on collision. The symbol list is produced by
  scanning the runtime headers at generation time, so a new function can't be missed silently
  (§10 row 3.6 checks the output).
- **Exports.** `-fvisibility=hidden`, a version script `{ global: JNI_OnLoad; local: *; };`, and
  natives bound with `RegisterNatives`, so no `Java_*` symbol exists. The JNI registration table
  still names the Kotlin methods: the Kotlin API ships in the AAR and its public names survive R8,
  so those names are not secret.

## 4. Embedded root and domain

- The root (HDSR v2, stage C) is a `const` array in `.rodata`, used zero-copy as in Phase 2.
- The shipped library gets `HDS_Engine_Init(HDS_Engine **engine)`, which takes no arguments. It
  reads the embedded root, runs the self-check (§5) and unmasks the domain. The Phase 2
  `HDS_Engine_Init(engine, root, len, domain, len)` stays as an internal function, used only by the
  host test target, and is never exported from the shipped `.so`.
- **No validation branch on the shipped path.** The Phase 2 HDSE parser rejects a domain whose
  `A_p·A_p⁻¹ ≠ I`. On the sealed path the unmasked bytes are used as they are, because a rejection
  there would be exactly the compare that decision 1 removes. Garbage E must never crash or loop:
  every use of E is a fixed-length byte or bit operation (to be checked by the §10 row 3.5 tamper
  sweep under ASan/UBSan).
  - **Amended in step 3.5 (2026-12-08):** the root is bound without its header check as well
    (`hds_root_bind_unchecked`): a flipped root header must not surface as an early, distinct
    `INTERNAL`. Every table in `.rodata` that is read as an *index* is bounded where it is used
    (`SRC[j] & 15` in the root; the KAT output offsets are immediates). A tampered entry gives a
    wrong value, never an out-of-bounds access.
- **Amended in step 6.3 (2026-12-23, `product.md` §4):** the root is no longer in the image. The
  shipped init is `HDS_Engine_Init(HDS_Engine **engine, const uint8_t *bundle, size_t len)`: it
  validates the bundle's public structure only (`table-format.md`, HDSB v1), unmasks the body into
  a heap copy the engine owns (wiped and freed by `HDS_Engine_Free`) and binds the root unchecked.
  `hds_emb_root`, `hds_emb_root_kat_in` and the `.data` seal slot are gone; `hds_emb_package_id`
  (16 B, `.rodata`) is new. Kotlin: `Hades.init(context, bundle)`, `Hades.packageId`, `Hades.abi`.

## 5. Self-check on load and the seal

Formulas. `HMAC` = HMAC-SHA-256 (FIPS 198-1, FIPS 180-4). `KDF` = SP 800-108r1 §4.1 counter mode
with the HMAC-SHA-256 PRF, a 32-bit counter before the fixed input, and `L` in bits after it.

### 5.1 Code and read-only data

```
M = HMAC(k_sc, S_1 ‖ S_2 ‖ … ‖ S_n)
```

- The `S_i` are the memory images of the `.so`'s **non-writable `PT_LOAD` segments** (no `PF_W`),
  in program-header order, located at run time with `dl_iterate_phdr` (`p_vaddr` + load bias,
  `p_filesz` bytes). With `-z text`, which the NDK uses by default and the build enforces, these
  segments carry no dynamic relocations, so their memory image equals their file bytes. The sealer
  therefore hashes the file.
- `k_sc` (32 B) is drawn from `DRBG(code_seed, "hades/selfcheck/v1")` and stored in `.rodata`, so it
  is covered by M itself.
- Writable segments (`.data`, `.bss`, GOT, RELRO) are **not** covered: the loader relocates them.
  That includes the seal W.

### 5.2 Known-answer tests

```
D = SHA-256( out_1 ‖ out_2 ‖ … ‖ out_m )
```

The KATs run in this order, each output appended in full:

| # | KAT | Vector |
| --- | --- | --- |
| 1 | SHA-256 and HMAC-SHA-256 (run first; M and D depend on them) | FIPS 180-4 "abc"; RFC 4231 case 2 |
| 2 | Masked AES-128 encrypt and decrypt | FIPS-197 C.1 |
| 3 | Masked AES-256 encrypt and decrypt | FIPS-197 C.3 |
| 4 | Masked AES-KW wrap | RFC 3394 §4.1 |
| 5 | Masked AES-CMAC | SP 800-38B App. D.1 example 2 |
| 6 | AES-GCM encrypt (internal fixed-IV path, `static`, called only here) | one CAVP `gcmEncryptExtIV128` case, 96-bit IV |
| 7 | White-box root | one build-time pair `(y, Root'(y))`, with y drawn from the code seed |

- **KAT keys run under a self-test encoding E_st, never under the app's E.** E_st is drawn from
  `DRBG(code_seed, "hades/selftest-domain/v1")` with the `key-domain.md` §3 procedure. A published
  key next to its ê under E would give an attacker known-plaintext equations for `A_p` and `c_p`.
  The ê values of the KAT keys under E_st are embedded, never the clear keys.
- The masked operations give the same output under any mask, so D is deterministic. The plugin
  computes `D_exp` on the JVM from the expected vector outputs (the JDK and the generator's own
  CMAC and Chow code). It does not run the C code.
- **Pinned in step 3.5 (2026-12-08):** y is drawn from `DRBG(code_seed, "hades/selftest-root/v1")`
  (16 B). KAT 6 is `gcmEncryptExtIV128` `[Keylen = 128][IVlen = 96][PTlen = 128][AADlen = 128]
  [Taglen = 128]` Count = 0. The outputs are 64 ‖ 32 ‖ 32 ‖ 24 ‖ 16 ‖ 32 ‖ 16 = 216 B, in table
  order: KAT 2 and 3 are Enc(pt) ‖ Dec(ct), and KAT 6 is C ‖ T. The JVM computes Root'(y) by the
  `key-domain.md` §4 formula with the JDK's AES, never through the tables (`SelfCheck.kt`).
- **Amended in step 6.3 (2026-12-23, seal v3, `product.md` §4):** the digest is split. `D_16` =
  SHA-256 of KATs 1–6 (200 B) keys the bundle mask at init. `D_full` = SHA-256(out_1..6 ‖
  Root''(y) ‖ SHA-256(HDSR)) keys the seal at provision: KAT 7 runs over the **delivered** root on
  the bundle's y (drawn from the table seed, `"hades/selftest-root/v1"`), and the delivered root's
  hash enters D because M no longer covers it.

### 5.3 The seal

**Superseded by seal v3 in step 6.3 (2026-12-23):** W travels in the root bundle, not in `.data`,
and is the pure mask `KDF(M_exp ‖ D_full, "hades/seal/v3", ∅, 8·176)`; at provision
`HDSE_used = unwrap(env_dom) ⊕ W ⊕ KDF(M ‖ D_full, "hades/seal/v3", ∅, 8·176)` (`product.md` §4,
`table-format.md` HDSB v1). There is no marker and no `seal` command: `generator measure` computes
`M_exp` without modifying the file, and `generator bundle` builds the bundle (`--test-dump-md`
writes `M_exp ‖ D_16 ‖ D_full`). The text below is the Phase 3 design (seal v1), kept as history.

```
W = HDSE ⊕ KDF(K_I = M_exp ‖ D_exp, label = "hades/seal/v1", context = ∅, L = 8·176)
HDSE_used = W ⊕ KDF(M ‖ D, …)          (at load, inside HDS_Engine_Init)
```

- The image is compiled with a 176 B placeholder in `.data`, initialized to a 32 B marker drawn from
  `DRBG(code_seed, "hades/seal-marker/v1")` followed by zeros.
- `hadesSeal` parses the stripped ELF and recomputes `M_exp` over the file. It requires the marker
  to occur **exactly once**, inside a writable segment, and overwrites those 176 B with W. The
  marker is a build-time value; it doesn't survive sealing.
- If the `.so` is untouched and every KAT passes, `HDSE_used = HDSE`. Otherwise it is a
  pseudorandom 176 B string, and the engine works under a wrong E, a wrong app tag and a wrong
  ê_mac. Model A unwraps then fail the H check, imports fail the MAC, and GCM gives wrong output
  or fails `AUTH`. It is non-deterministic across builds and silent.
- The clear HDSE exists only in the generator's memory during the build and in the engine's heap
  after init (as in Phase 2). `HDSE_used` is zeroized once it is parsed into the engine.
- **Added in step 3.5 (2026-12-08):**
  - The sealer also refuses when the 176 B overlap a non-writable `PT_LOAD`, or when their 144-byte
    tail is not zero. A sealed file has no marker left, so it can't be sealed twice.
  - `generator seal --test-dump-md <file>` writes `M_exp ‖ D_exp` as hex. It exists for the C-vs-JVM
    check of §10 row 3.5 only, and the plugin never passes it. It reveals nothing the `.so` doesn't
    already hold (§5.4).

### 5.4 Honest limits

- `k_sc` sits in the binary, so M is a keyed hash an attacker can recompute. The seal is
  obfuscation of the integrity check, not a MAC against a reverse engineer.
- An attacker who runs init under a debugger reads `HDSE_used` from the heap: that is E. This
  doesn't change Phase 2's position (E has always been in the process). Phase 4 measures it next to
  E lifting.
- Patching writable data, or hooking at run time after init (Frida), is not detected. That is
  anti-instrumentation, Phase 5.
- An attacker who patches code **and** re-seals (recomputing M and W from a dumped HDSE) defeats
  it. The cost of doing so is what Phase 4 reports.
- **Confirmed by the step 3.5 `wbc-attacker` review (2026-12-08, static analysis of the CI-built
  library only):**
  - Every input of M and D is in the untouched file: k_sc, the hashed segments, the public KAT
    vectors, y and the root tables (KAT 7 is just a forward evaluation of the embedded root). So
    `HDSE = W ⊕ KDF(M ‖ D, …)`, and with it E, can be rebuilt **offline, without running the
    library**. The reviewer estimates 1–3 days for one crypto reverse engineer, or minutes with one
    run under a debugger.
  - Re-sealing after a code patch takes hours more, because W sits outside M.
  - The entanglement holds: `HDS_Engine_Init` has no branch, compare or distinct code on the result.
  - The ASan/Debug host build carries source paths and ASan global names (`hds_emb_k_sc`,
    `hds_emb_seal`, …), which turn the search into a table lookup. Phase 4 numbers must be taken on
    a non-sanitized, stripped build.

## 6. `SESSION` scope

This implements `design.md` §5, "Export scope".

- **Per-process secret.** The process draws an 8 B session tag and a 16 B ê_sess straight from the
  RNG. A uniformly random ê is the image of a uniformly random k_sess under E, so nothing is ever
  decoded. The values live in a process-global struct (`runtime/src/hds_session.c`), are never
  persisted, and are zeroized by a destructor when the library is unloaded.
  - **Amended in step 3.4 (2026-12-08):** this plan first said "on first engine init, under
    `pthread_once`". A `fork()` child inherits the parent's memory, so with a one-shot init it
    would accept the parent's SESSION blobs, which breaks `design.md` §5, "the same process only".
    The secret is instead drawn lazily, under a mutex, on the first SESSION export or import. An
    RNG failure leaves it undrawn (`HDS_ERR_INTERNAL`) and the next call retries. A
    `pthread_atfork` child handler wipes it, so a forked child draws its own. Windows (the dev box)
    has no `fork` and no handler.
  - ê_sess is read under the importing engine's E. Engines of **different** data seeds in one
    process (host tests only) therefore reject each other's SESSION blobs. The shipped `.so` has a
    single E (§4), so every engine in the process shares them.
- **Blob.** It uses the HDS1 layout (`key-domain.md` §9.2) with **scope byte `0x02`**, the session
  tag in the app-tag field and the AES-CMAC under k_sess (through the masked core). Its length is
  48 or 64 B, like PERSISTENT.
- `HDS_Key_Export(engine, key, HDS_SCOPE_SESSION, …)` requires `EXPORT`.
- `HDS_Key_Import` takes the expected tag and MAC key from the scope byte, which is public. The
  existing single folded decision does the rest. An unknown scope byte is still evaluated with the
  data-seed key and is still a failure. A blob from another process fails the tag and the MAC,
  giving `INVALID_BLOB` with no slot created.
- **Honest limit:** confidentiality rests on E, exactly as for PERSISTENT. SESSION limits *where* a
  blob is accepted, not who can read ê.

## 7. GCM IV counter

- Each slot gains a `uint64_t gcm_invocations`, zeroed when the slot is filled and when it is
  released.
- `HDS_Cipher_Encrypt` checks `gcm_invocations < 2³²` **before** drawing the IV. At the cap it
  returns `HDS_ERR_USAGE` with zeroed output. On success the counter increments. Decrypt doesn't
  count. (Step 3.4: the test-only chosen-IV path counts too, so there is a single code path.)
- **Honest limit:** the counter is per slot. Exporting a key and importing it again starts a new
  count. A per-key budget would need persistent state, which is out of scope.

## 8. JNI bridge and Kotlin API

This implements `design.md` §6 for the operations the engine has today.

```kotlin
class Hades private constructor(...) : AutoCloseable {
    companion object { fun init(context: Context): Hades }        // never throws on tamper (§5)
    fun unwrap(blob: ByteArray): KeyHandle                        // Model A
    fun import(blob: ByteArray): KeyHandle                        // HDS1, PERSISTENT or SESSION
    fun export(key: KeyHandle, scope: Scope): ByteArray           // Scope.PERSISTENT | Scope.SESSION
    fun wrap(key: KeyHandle, wrappingKey: KeyHandle): ByteArray   // RFC 3394
    fun unwrap(blob: ByteArray, wrappingKey: KeyHandle): KeyHandle
    fun encrypt(key: KeyHandle, aad: ByteArray, plaintext: ByteArray): AesGcmSealed  // iv ‖ C ‖ T, IV native
    fun decrypt(key: KeyHandle, params: AesGcm, ciphertext: ByteArray): ByteArray
}
```

- **`KeyHandle`:**
  - holds an `Int` ref plus its owning `Hades`, and is `AutoCloseable` (`close` →
    `HDS_Key_Release`);
  - has no getter, no `equals` on contents, and a `toString` of `KeyHandle(closed=…)` only;
  - is never `Serializable` or `Parcelable`.
- **Errors:**
  - Usage errors (closed or foreign handle, missing usage bit, wrong thread, arguments) throw a
    `HadesException` subclass.
  - `INVALID_BLOB` throws `HadesException.InvalidBlob` (not tamper detection: `key-domain.md` §1
    decision 2).
  - `AUTH` throws `javax.crypto.AEADBadTagException`.
  - `Hades.init` never throws because of the self-check.
- **Threading:** one engine per `Hades` instance, owned by the thread that created it. A call from
  another thread throws `IllegalStateException` (`design.md` §6). `close()` frees the engine, which
  zeroizes every slot.
- **JNI:**
  - Pure C, compiled with the runtime under `hds_symbols.h`.
  - Byte arrays are copied with `Get/SetByteArrayRegion` into native buffers, which are zeroized on
    every path. The JNI layer never uses `GetPrimitiveArrayCritical` (it could pin the Java array)
    or direct buffers.
  - Result codes are compared only against the named constants and map to exceptions in the JNI
    layer, through `ThrowNew`.
- **No key crosses the Kotlin heap.** Every `ByteArray` parameter or result is a wrapped blob, data
  or a tag. The `Hades` and `KeyHandle` sources hold no key logic (`CLAUDE.md` §4).
- `mac`, `derive` and `generate` stay v0.3 (`design.md` §7). The smoke stub `HadesNative.selfTest`
  is removed.
- **Amended in step 3.7 (2026-12-08):**
  - **Engines are refs too.** The JNI layer keeps a 16-entry engine table checked with an 8-bit
    generation, and Kotlin holds an `Int` engine ref, never a pointer (`design.md` §6, "Handles are
    not pointers"). One mutex covers the table and every operation, so a ref can't be freed while
    another thread is using it. A 17th live `Hades` throws `TableFull`.
  - **Exceptions.** `HadesException` is a sealed, unchecked class (`InvalidBlob`, `Usage`,
    `BadHandle`, `InvalidArgument`, `TableFull`, `Internal`), since usage errors are programming
    errors. `decrypt` declares the platform's checked `AEADBadTagException`. A call from another
    thread, or on a closed `Hades`, throws `IllegalStateException`. A closed or foreign `KeyHandle`
    throws `BadHandle` in Kotlin before any native call. `KeyHandle.close` after its `Hades` closed
    is a no-op.
  - The natives live on `internal object HadesNative` (static, `RegisterNatives`). Kotlin passes a
    scope ordinal, so the diversified mode and scope constants never leave C.
  - The emulator tests run in `:hades-test`, a debug-only application that applies the plugin with
    `exampleSecrets()` (a user decision). The AAR ships no `.so`.
  - The Model A envelopes of the tests are built with an RFC 3394 implementation in the test, on
    the platform's AES-ECB and checked against RFC 3394 §4.1/§4.6, rather than with the platform's
    `AESWrap` (which providers don't consistently offer on Android).
  - There is no `Cleaner`-based auto-close: `java.lang.ref.Cleaner` needs API 33 and minSdk is 28,
    so callers must `close()`.

## 9. Demo and backend

- `demo/backend` is a JVM CLI (Kotlin, no Android dependency). For the example root key (FIPS-197
  C.1, published) it:
  1. draws a fresh AES-256 working key k (`SecureRandom`);
  2. builds `H = 'H' ‖ 0x01 ‖ 0x02 ‖ DECRYPT ‖ 0⁴` and wraps `H ‖ k` with JDK `AESWrap` under the
     root key;
  3. encrypts a fixed demo plaintext with JDK `AES/GCM/NoPadding` under k, with a random IV;
  4. writes `envelope.bin` and `payload.bin` (`iv ‖ C ‖ T`) and **forgets k**.
- A Gradle task runs the backend into the demo's generated assets. `demo/` (formerly `app/`) applies
  the plugin with `exampleSecrets()`, calls `unwrap(envelope)` and `decrypt(…, payload)`, and shows
  the plaintext.
- The backend never ships in the APK. Its root key is the published example key and is labelled as
  such in the code.

## 10. Oracles per sub-step

Each sub-step is one PR. Each closes with its oracle green in CI, plus a negative control that
shows the check can fail.

| # | Sub-step | Oracle | Negative control |
| --- | --- | --- | --- |
| 3.2 | Reference SHA-256 / HMAC-SHA-256 in `reference/` (oracle first), then runtime `hds_sha256.c` + HMAC + SP 800-108 HMAC counter KDF | CAVP SHA256ShortMsg, SHA256LongMsg, SHA256Monte; CAVP HMAC (`L=32` cases); RFC 4231 cases 1–7; CAVP KDF-CTR (HMAC-SHA256 PRF, counter before fixed input); runtime vs reference differential on random inputs; generator KDF vs JDK `HmacSHA256`. Every file vendored verbatim and SHA-256-pinned | flipped expected digest caught; flipped KDF output caught |
| 3.3 | Generator emits `hds_consts.h` + `hds_symbols.h` from the code seed; runtime builds against them | JVM: determinism per seed, every pair Hamming ≥ 12, no 0 or all-ones, symbol names unique, every header symbol mapped; host: the whole Phase 2 runtime suite passes under 3 example code seeds' headers | a candidate set with a Hamming-11 pair rejected by the generator; a header with a duplicated code fails `result_codes_test` |
| 3.4 | `SESSION` scope + GCM IV counter | session export → import round-trip + GCM; a SESSION blob from a second process (fork/exec helper) rejected; every single-bit flip rejected; PERSISTENT ↔ SESSION cross-scope (each tag and key) rejected; a counter set to 2³² − 1 by a test hook allows one encryption, then `USAGE` with zeroed output | MAC compare skipped (test hook) → bit-flip test fails; counter check disabled → cap test fails |
| 3.5 | Embedded root + sealed HDSE + self-check (host shared library, Linux CI, built like the NDK lib: `-z text`, hidden visibility, stripped) | JVM sealer `M_exp`, `D_exp` == C self-check M, D on the same file; the sealed `.so` loaded with `dlopen` passes a Model A round-trip vs reference KW and a GCM CAVP case; **tamper sweep** (ASan/UBSan): 1 byte flipped at ≥ 1,000 random offsets of the non-writable segments → no crash, and every Model A unwrap / import / GCM decrypt fails with an ordinary code (no new or distinct result); each KAT corrupted by a test hook → the same silent failure; marker found exactly once or the sealer refuses | test hook that unmasks with `M_exp, D_exp` instead of the computed values → tamper sweep sees operations succeed → test fails |
| 3.6 | Gradle plugin: DSL, seeds, NDK build per ABI, seal, jniLibs | Gradle TestKit build of a fixture app (`exampleSecrets()`, debug + release-with-pinned-test-seed path): `llvm-nm -D` exports only `JNI_OnLoad`; no `HDS_`/`hds_` in `llvm-strings`; two release builds → different `.so` bytes and constants; the APK holds no key, seed, HDSE or HDSR file; secrets inside the project dir rejected; release with `exampleSecrets()` rejected; `.so` size per ABI recorded | the same checks run on a build with `hds_symbols.h` disabled → the symbol check trips |
| 3.7 | JNI + Kotlin API | JVM unit: reflection over `KeyHandle`/`Hades` (no method returns key bytes, no `Serializable`/`Parcelable`, `toString` holds no contents); emulator (x86_64 in CI): Model A envelopes made by JDK `AESWrap` unwrap and decrypt JDK GCM ciphertexts, CAVP `gcmDecrypt128/256` IV96/Tag128 subset through the API (FAIL → `AEADBadTagException`), SESSION across two `Hades` instances, wrong-thread and closed-handle use throw | perturbed decrypt output (test-only flag in the instrumented build) caught |
| 3.8 | **Phase 3 close:** `demo/` + `demo/backend` | backend output decrypted by the demo's instrumented test to the expected plaintext in CI (emulator) | a payload with one flipped tag bit → `AEADBadTagException`; an envelope wrapped under another key → `InvalidBlob` |

- **Row 3.5 amended (2026-12-08, user decision): the tamper sweep is tiered.** A literal "no crash
  at any offset" can't hold: a flipped `.text` byte breaks the code itself, and a flipped
  loader-metadata byte (`.rela.dyn`, `.dynsym`, the program headers) can make `dlopen` fail or
  crash. Each flip runs in a forked child with a timeout.
  - **Every byte:** no flip may yield a *working* key, meaning an unwrap or import whose key
    decrypts the CAVP case correctly.
  - **Data bytes** (`.rodata`, `.eh_frame*`, unsectioned padding): exactly the ordinary codes
    (`HDS_Engine_Init` OK, unwrap and import `INVALID_BLOB`), with no crash and no timeout.
  - **`.text` and loader metadata:** reported as a histogram (silent / crash / timeout / load
    refused / odd code).
  - The pre-seal image is also checked to be silent.
- Sub-steps 3.2 to 3.8 also go through the `vector-check` agent.
- 3.5 gets a `wbc-attacker` review that works from the interface and the compiled `.so` only, and
  asks how hard it is to bypass or re-seal. That is a review, not a number; numbers come in Phase 4.
- 3.6 records the first "table size in APK" figure.
- **Row 3.6 amended (2026-12-08): the symbol check runs on the unstripped twin.** The shipped `.so`
  is stripped and built with hidden visibility, so it holds no function names with or without
  `hds_symbols.h`. Its `llvm-nm -D` and byte scan for `HDS_`/`hds_` pass either way, and the
  disabled-map control can't trip them. Both checks still run on the shipped file. The control
  targets the pre-strip twin (`hades.testOnly.unstrippedCopy`), where every symbol, locals included,
  must avoid `HDS_`/`hds_`: with the map, the names are `h_<hex>`; without it, `HDS_Key_Unwrap` and
  others appear. That is why the one static `hds_memzero` in `hds_root.c` was renamed
  `root_memzero`. The row also gains a seal check on the shipped file:
  `W = HDSE ⊕ KDF(M_exp ‖ D_exp)` is recomputed with `M_exp` over the shipped bytes, must occur
  exactly once, and the marker must be gone. The C self-check on Android runs in 3.7 (emulator).
- **Row 3.7 as run (2026-12-08):** `ApiShapeTest` (JVM, reflection) plus `HadesApiTest` on an
  x86_64 API 34 emulator (`reactivecircus/android-emulator-runner`, pinned by commit). The negative
  control (`.github/scripts/android-it-control.sh`) reruns the suite with
  `-Phades.testOnly.perturbDecrypt=true`. It requires exactly the five decrypt-checking tests to fail
  and the six others to pass. With `--gc-sections` back on, the sealer finding the marker exactly
  once is the check that gc kept the seal.
- **Row 3.8 as run (2026-12-08):**
  - The backend is the Gradle project `:demo:backend`. It uses the JDK's `AES/KW/NoPadding`, the
    RFC 3394 cipher that JDK 17+ also names `AESWrap`, because it allows `ENCRYPT_MODE` on raw
    bytes. Its JVM tests pin it to RFC 3394 §4.1/§4.6 and pin the envelope layout (`H ‖ k`,
    key-domain §7). The payload is encrypted without AAD.
  - `:demo` runs the backend twice at build time. The `payload` run writes `envelope.bin` and
    `payload.bin` into the APK's assets. The `other-root` run writes an envelope under a fresh
    random root key into the **test** APK only.
  - `DemoPayloadTest` reads the shipped assets and opens them through `DemoPayload.open`, the
    method the UI calls.
  - The row's tag-bit control is widened: every bit flip of `iv ‖ C ‖ T` must give
    `AEADBadTagException`.
  - Added control: `.github/scripts/demo-it-control.sh` reruns the suite with
    `-Phades.testOnly.perturbDecrypt=true`. Only the plaintext test may fail, at element [0].
  - `:demo` is debug only, like `:hades-test`, because the plugin refuses example secrets on
    release. Its APK is limited by `abiFilters` to the ABIs that carry `libhades.so` (arm64-v8a,
    x86_64).

## 11. Not covered (explicit)

- `DEVICE` scope and `bindToDevice`, anti-instrumentation (ptrace, trampolines), O-LLVM
  obfuscation, encrypted strings, and a silent failure hardened beyond the entanglement of §5
  (Phase 5).
- External encodings on root bytes 0..7, the clear A half of KW (Phase 5; the open question stays
  in `PROGRESS.md`).
- Per-key (persistent) GCM IV budgets (§7).
- `mac`, `derive`, `generate`, HMAC as a user-facing MAC (v0.3, `design.md` §7).
- `hades-keytool`, a Maven Central release of the plugin and AAR, and a networked or production
  backend (Phase 6).
- **Security.** Phase 3 makes no claim. Phase 4 measures the seal, the self-check and the key
  domain.

## 12. References

- NIST FIPS 180-4 (SHA-256), FIPS 198-1 (HMAC), RFC 4231 (HMAC-SHA-256 test cases).
- NIST SP 800-108r1 §4.1 (KDF in counter mode); CAVP KBKDF vectors.
- NIST SP 800-38D §8.3 (IV invocation limit).
- ELF gABI (program headers, `PT_LOAD`, `PF_W`); `dl_iterate_phdr(3)`.
- Android NDK: JNI tips (`RegisterNatives`, `JNI_OnLoad`); AGP variant API (`sources.jniLibs`).
- `docs/design.md` §5, §6, §8, §10; `docs/key-domain.md` §1, §3, §6–§9; `docs/chow-math.md` §10;
  `docs/table-format.md` (HDSR v2, HDSE v2).
