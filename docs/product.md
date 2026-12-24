# Product delivery — plan v2 (factory package, backend keytool, root delivered at run time)

_Status: Phase 6 plan, step 6.1; §4 pinned and built in step 6.3. Last updated: 2026-12-23.
Supersedes v1 (2026-12-09, written before Phase 5; it is in the git history)._

This plan changes **how Hades reaches a customer**. Today every consuming app applies the Gradle
plugin, which compiles the runtime from source with the app's NDK and diversifies it per build
(`android.md` §1, decisions 3 and 5). In the product shape:

- an in-house **factory** generates a diversified, sealed package per customer request, and the
  customer receives binaries and integration docs, never the source;
- the customer's app build **uses no customer secret**: it only adds the AAR;
- the customer's keys are handled by a closed **keytool** that runs on the **customer's backend**,
  next to the keys the backend already holds;
- the white-box root reaches the app **from that backend at run time**, as the domain already does
  (`harden.md` §3).

**No security claim is made here.** Moving the build in house and the root to run time changes who
holds what. It doesn't make the white box stronger. This plan has to keep every measured property
of Phase 5 and say plainly which ones it weakens (§9). Step 6.10 re-measures on the product shape.

If this document and `design.md` disagree, `design.md` wins until it is amended.

---

## 1. Decisions this plan rests on

User decisions, 2026-12-23 (they replace v1's decisions of 2026-12-09 where they differ):

1. **Closed product.** The customer gets binaries and docs. Making the repository private is the
   owner's action, outside this plan. The posture text (`CLAUDE.md`, `design.md`, README) changes
   in step 6.2.
2. **Package format: a sealed AAR** (v1 decision 1, kept). It carries the Kotlin API and a
   `libhades.so` per ABI that the factory has already compiled, stripped and sealed. The customer
   needs no NDK.
3. **Diversification per request, not per app build.** Each factory request draws a fresh code seed,
   so identical selections give different constants, symbols and layout. A customer who reuses one
   package across releases ships the same code diversification each time. The integration docs tell
   the customer to request a new package for each app release. Re-diversifying at every customer
   build (a closed post-link step in the customer's build) is deferred (§10).
4. **The code seed is discarded after each generation** (v1 decision 2, kept). The records (§8) never
   hold it.
5. **No customer secret in the app build.** The root key and the data seed never reach the factory
   or the developer's machine.
6. **The keytool runs on the customer's backend.** That backend already holds the root key (it wraps
   Model A envelopes) and the data seed (it builds `env_dom`, `harden.md` §3). Running the keytool
   anywhere else would copy those secrets to a second place.
7. **The root is delivered at run time** by the customer's backend, as a bundle bound to the package
   (§4). The `.so` holds no customer root.
8. **Keys don't expire.** Licence terms are a separate commercial topic (§10). Long-lived
   per-device state (for example the DUKPT state of Phase 8) is stored in the `DEVICE` scope by
   default. No backend keeps a raw per-device secret. Every blob and state format is versioned and
   comes with an upgrade path (§6).
9. **Per-device key delivery is its own phase.** A key exchange per device (ECDH) becomes Phase 7,
   before Payments (Phase 8): with one root key shared by every install, breaking one root opens
   every captured envelope (§9).

What this plan deliberately does **not** do, though it is common in commercial packages:
- pass a storage key through the Kotlin heap in the clear so the app can hand it to the native core;
- keep a raw per-device secret in a backend store so it can be re-encoded for each package;
- ship a persistent-state format without an upgrade path.

## 2. Who holds what

| Secret | Owner | Where it lives | Drives |
| --- | --- | --- | --- |
| Code seed (32 B, per request) | Vendor | Factory, then discarded | `hds_consts.h`, `hds_symbols.h`, obfuscation (`harden.md` §8), `k_sc`, self-test domain E_st, package ID |
| Root key (16 B) | Customer | Customer backend (KMS/HSM recommended) | Chow root tables (via the keytool), Model A envelopes |
| Data seed (32 B, stable per app) | Customer | Customer backend | E, app tag, ê_mac (`key-domain.md` §1), `env_dom`, Model B blobs |
| Table seed (32 B, per keytool run) | — | Drawn and discarded by the keytool | The root's internal encodings, G (`harden.md` decision 7), the anti-DFA duplicate P′ |
| `d_sec` (32 B, per install) | Device | Android Keystore seal (`harden.md` §4) | The `DEVICE` scope |

Today the code seed also drives the root's encodings, G and P′ (`design.md` §11, "seed split"). In
this shape the root is built by the keytool, so those come from the table seed instead. The root is
still diversified, by the customer's keytool runs instead of by the factory.

**Honest limit.** Building Chow tables needs the root key in the clear **in the keytool's memory**
for the length of the run. A KMS can store the key wrapped and can run AES-KW for Model A, but it
can't generate tables. The integration docs say to run the keytool as an isolated job and to wipe
its working directory.

## 3. Factory

`hades-factory` is an in-house CLI (a web portal can come later, §10). Inputs: customer ID, feature
selection, request options, Hades version, ABIs. Per request it:

1. Draws the code seed from the OS CSPRNG (`SecureRandom`; an HSM/KMS when one exists).
2. Draws a **package ID**: 16 random bytes with no meaning, recorded against the customer and the
   request.
3. Generates `hds_consts.h` / `hds_symbols.h` (`generator/…/CodeHeaders.kt`), the obfuscation
   headers, `k_sc`, E_st and the self-test material.
4. Compiles the runtime + JNI **with only the selected modules** for each ABI, then strips them. The
   package ID sits in `.rodata`, covered by the self-check hash M.
5. Computes `M_exp` and `D_exp,1..6` per ABI (§4) and writes them to `package.json`.
6. Builds the AAR, `package.json` (§7) and the package zip, then writes the record (§8).
7. Zeroizes the code seed.

It reuses the generator (`generator/`) and the plugin's build path
(`plugin/…/HadesBuildTask.kt`). The plugin stays as an internal path for `demo/`, `hades-test/` and
CI (`exampleSecrets()` only).

**Feature selection.** Each operation group (GCM, KW, CMAC, HDS1 import/export; later the Phase 7
key exchange and the Phase 8 DUKPT and PIN block) is a compile-time module. A module left out is
absent from the binary, and its Kotlin entry point throws `HadesException.Unsupported`. The KAT
list (`android.md` §5.2) holds only the selected modules, so D depends on the selection.

**Request options.** These are the visible opt-outs of `design.md` §8 ("secure by default") and
`harden.md` decision 9. They are chosen per request, not in a Gradle DSL. Each is recorded in
`package.json` and in the record, and is reported with the attack number of its Phase 5 control:

| Option | Default | Number it is reported with |
| --- | --- | --- |
| `antiInstrumentation = off` | on | the `noai` control (`attack-report.md` v2 §2.7) |
| `obfuscation = off` | on | the `noobf` control: no measured locate-cost gain (§2.6) |

Every other protection is not optional.

## 4. The root bundle (delivered at run time)

The root leaves `.rodata`. The keytool builds a **root bundle** per package and ABI, and the
customer's backend serves it to the app. All formulas below use the KDF and HMAC of `android.md` §5.

```
D_1..6   = SHA-256( out_1 ‖ … ‖ out_6 )                    KATs 1–6 of android.md §5.2 (selected modules)
D_full   = SHA-256( out_1 ‖ … ‖ out_6 ‖ Root''(y) ‖ SHA-256(HDSR) )          KAT 7 + the root's hash
W        = KDF(K_I = M_exp ‖ D_exp,full, label = "hades/seal/v3", context = ∅, L = 8·176)

body     = HDSR v4 (the root, with L, G and P′ from the table seed)  ‖  y  ‖  W
W_s      = W ⊕ KDF(K_I = M_exp ‖ D_exp,1..6, label = "hades/bundle-w/v1", context = package ID, L = 8·176)
bundle   = header(magic "HDSB", version, package ID, ABI, |body|)
           ‖ ( (HDSR ‖ y) ⊕ KDF(K_I = M_exp ‖ D_exp,1..6, label = "hades/bundle/v1",
                                context = package ID ‖ SHA-256(W_s), L = 8·758,304) )
           ‖ W_s
```

- **W is bound to the root** (amended in 6.3 after the bundle-body sweep): the root ‖ y mask is keyed
  through its context by the hash of the stored W_s, so a flipped W_s byte garbles the whole root, as
  a flipped root byte does. With a single XOR mask a W flip only flipped the same byte of the domain
  file the engine loads, which nothing checks (its header is never read): 6 of 16 sampled W flips
  still gave a working key.

- y is 16 random bytes drawn by the keytool. The keytool computes `Root''(y)` with the JDK's AES, as
  `SelfCheck.kt` does today, never through the tables.
- **At init** the app passes the bundle. The runtime checks only its structure, unmasks the body
  with its own `M ‖ D_1..6` and its own package ID, and binds the root without a check. **At
  provision** it recomputes M and KATs 1–6, runs KAT 7 over the delivered root, hashes the root and
  reaches `D_full`; then `HDSE_used = unwrap(env_dom)[8..183] ⊕ W ⊕ KDF(M ‖ D_full, "hades/seal/v3",
  ∅, 8·176)`. As before, there is no compare and no branch on any of these values, and nothing is
  cached between init and provision.
- **What it removes.**
  - A self-test root in the image. The factory doesn't have the customer's root, and KAT 7 now runs
    on the delivered one.
  - The `.data` seal slot. W travels in the bundle, because it depends on the root.
- **What it adds.** M no longer covers the root, because the root is no longer in the file. The
  root's hash enters `D_full`, so a patched table gives a garbage E, silently, as a patched code
  byte does.
- **The header is public.** It carries the package ID in the clear. Kotlin compares it with
  `Hades.packageId` to know that it has to fetch a new bundle after an app update. That is a usage
  check on public data, not tamper detection.
- **A wrong bundle fails like a bad input.** A bundle for another package, a flipped `.so` byte or a
  flipped bundle byte gives a garbage root or E, so Model A fails its H check, imports fail their MAC
  and GCM fails `AUTH`. Init never throws on it.
- **Honest limit (as `android.md` §5.4).** M and `D_1..6` can be rebuilt from the `.so` offline, so
  the bundle mask can be removed offline. The root's exposure then equals Phase 3's, where the
  tables sat in `.rodata`. Step 6.10 measures it.

**Pinned in step 6.3.** The header layout, byte order and version rules are in `table-format.md`
("Root bundle — HDSB v1"); `android.md` §5 points here for seal v3. In the internal builds (the
plugin, CMake, CI) the generator plays the keytool's part: `generator measure` writes
`package_id`, `m_exp` and `d_16` per library into `lib<t>.pkg` (the precursor of `package.json`) and
`generator bundle` builds the bundle from it. Until the factory (6.5) the package ID is
`DRBG(code_seed, "hades/package-id/v1")`, 16 B.

Known and stated: `D_1..6` is a public constant across builds (KATs 1–6 run published vectors and
are deterministic), so the bundle mask is keyed by M alone (k_sc and the code), as `android.md`
§5.4 says of the seal.

## 5. Keytool (on the customer's backend)

`hades-keytool` is a closed JVM library with a CLI (an R8-obfuscated jar; a container image is
optional). It contains the generator's Chow, RootExt, DomainEncoding, EnvDom, Hds1 and Kdf code.

```
hades-keytool keygen  --out-root-key k.bin --out-data-seed d.bin            # once per app
hades-keytool bundle  --package package.json --abi arm64-v8a \
                      --root-key-file k.bin --data-seed-file d.bin --out root-arm64-v8a.hdsb
hades-keytool domain  --root-key-file k.bin --data-seed-file d.bin --out env_dom.bin
hades-keytool import  ...                                                    # Model B blobs
```

- `bundle` draws a fresh table seed per run. It checks that `package.json` is self-consistent and
  matches the files it lists (SHA-256), and **refuses** otherwise.
- `domain` output does not depend on the package: the same `env_dom` serves every package of the app.
- It never prints or logs a key, a seed, E, W or an unmasked bundle.
- A bundle is per package and ABI. The backend builds it once per package and serves it to every
  device of that package. A bundle per device is a review item (§11).

## 6. App flow and package updates

**First use.**
1. The app sends its package ID and ABI. The backend returns the root bundle.
2. `Hades.init(bundle)`.
3. The app fetches `env_dom` and calls `provision(env_dom)`.
4. `bindToDevice()` (`harden.md` §4).

The app keeps the bundle and `env_dom` in private storage and passes them on every start.

**A new package** (a new app release built with a new factory package):
- The package ID changes, so the app fetches the bundle for the new package.
- `env_dom` still opens, because the root key and the data seed are unchanged.
- PERSISTENT blobs still import, because E, the app tag and ê_mac are unchanged.
- DEVICE blobs still import, because the Keystore seal survives an app update.

The package seed changes only the code and the shape of the `.so`, never the format of anything the
device stores.

**Format rules.**
- Every blob and state format carries a version.
- A Hades release reads every format version it still supports.
- A format change comes with an upgrade path (import the old version, export the new one) and a
  fixture from the previous release that must still import.
- Long-lived per-device state uses the `DEVICE` scope.
- An uninstall deletes the state. After a reinstall the customer's backend provisions the device
  again.

**Outside Hades.** Authenticating the app to the customer's backend before it serves a bundle,
`env_dom` or a key envelope (platform attestation, app-signature checks) is the customer's
responsibility. The integration docs recommend it and say what each served item exposes.

## 7. What the customer receives

```
hades-<version>-<package id prefix>.zip
  hades-<version>.aar        Kotlin API + jni/<abi>/libhades.so (sealed, no customer root)
  hades-keytool-<version>.jar
  package.json               package ID, version, ABIs, features, request options,
                             SHA-256 of each file, M_exp / D_exp,1..6 per ABI
  docs/integration.md        app setup, backend setup (keytool, bundle and env_dom endpoints,
                             Model A envelopes), package updates, errors, limits
```

`package.json` holds nothing beyond what the `.so` already gives an attacker who analyses it offline
(`android.md` §5.4). Step 6.4 confirms this in review.

## 8. Generation records

The factory writes one record per generation, outside any repo:

| Item | Stored | Protection |
| --- | --- | --- |
| Manifest: package ID, customer, timestamp, features, options, Hades version, generator commit, NDK, ABIs, SHA-256 of every delivered file | Yes | Integrity (append-only log) |
| Delivered package zip | Yes | Access-controlled archive |
| Symbol map (`h_<hex>` → name) per package | Yes | Encrypted under a records key held outside the record store (KMS) |
| Code seed | **No** (decision 4) | — |
| Customer keys, data seed, bundles, `env_dom` | **Never** received | — |

Uses: re-delivering a package, symbolicating a crash report, and tracing a leaked `.so` to its
customer and request through its package ID. The package ID is not secret.

## 9. What this weakens, stated openly

- **Diversification is per request, not per build** (decision 3). The customer controls how often it
  changes.
- **The factory is a single high-value target.** It holds the generator and every customer's
  records. Its compromise leaks no customer key, but it undoes symbol renaming (symbol maps). It is
  outside the attack suite and stated in the threat model.
- **The root is rebuildable offline from the bundle** (§4). That is the same exposure as Phase 3.
- **One root key is shared by every install of an app until Phase 7.** Whoever breaks the root of
  one device can unwrap every Model A envelope of that app they have captured, from any device.
- **The customer's backend holds the root key and the data seed**, and the keytool holds the root
  key in the clear while it runs (§2). Their protection is the customer's.
- **Closed source raises the reverse-engineering cost but proves nothing.** DCA, DFA and BGE run on
  the binary. The attack reports stay the measure, delivered to customers.

## 10. Not covered

- Re-diversification at every customer build (a closed post-link step).
- A factory web portal. The CLI comes first.
- Licensing: expiry, binding to `applicationId` or to the signing certificate. A Java-side check is
  hookable, so this needs its own threat analysis.
- Format A: a static library plus a public C header with diversified names and a post-link sealer.
- Per-device key exchange (ECDH): Phase 7, with its own plan.
- AES DUKPT, ISO 9564 format 4 and secure PIN entry: Phase 8, with its own plan.
- Platform attestation and monitoring: outside Hades (`design.md` §1).

## 11. For review

1. **Bundle per package (recommended) or per device.** Per device means a fresh table seed per
   device: every install gets different tables for the same key. It doesn't make the key harder to
   recover (BGE and DCA target K), and it costs the backend one ~758 KB table generation per device.
   Decide with step 6.9's keytool timing.

## 12. Steps (one PR each)

Each step closes with its correctness oracle green in CI and a negative control that proves the
check can fail. Commits that touch the runtime or the generator carry a `Vectors:` trailer
(`docs/git-conventions.md`).

| # | Step | Oracle | Negative control | `vector-check` |
| --- | --- | --- | --- | --- |
| 6.1 | This plan | — | — | no |
| 6.2 | Posture: `CLAUDE.md`, `design.md`, README describe a closed product; attack reports go to customers | — | — | no |
| 6.3 | Runtime: the root from a bundle (§4); the generator emits bundles; the plugin and test paths use them | Whole runtime suite, sealed tests, C.1/AESAVS/differential/RFC 3394 + CAVP KW with the root loaded from a bundle; `HadesApiTest`, `DemoPayloadTest` | A bundle for another package, one flipped `.so` byte, one flipped root byte in the bundle → silent failure, no exception at init | yes |
| 6.4 | Keytool | Keytool bundle and `env_dom` == the generator's for the same seeds; round-trip | Tampered `package.json` → refused; no secret on stdout or in logs (scan) | yes |
| 6.5 | Factory: request → package + record | 3 generations with one selection each pass the emulator suite; constants and symbols differ pairwise; manifest == files | Pinned test-only seed → byte-identical `.so` (CI only); altered zip → manifest mismatch | yes |
| 6.6 | Feature selection | Selected ops pass their CAVP vectors; unselected ops throw `Unsupported` and their symbols are absent (`nm` on the unstripped twin) | All features vs one: the KAT list and D differ | yes |
| 6.7 | End to end + package update (Phase 6 definition of done) | The demo decrypts the backend payload with package P + bundle(P); after switching to P′, `env_dom` and P's PERSISTENT and DEVICE blobs import in P′ | Bundle(P) on P′ → silent failure; another app's blob → rejected | yes |
| 6.8 | Request options (`antiInstrumentation`, `obfuscation`) | A package with each option off passes the suite | Each option reported with its control's attack number | yes |
| 6.9 | Benchmarks | Root vs native AES latency; the masked core's worst mode (closes the `PROGRESS.md` gate question); the JNI global mutex; bundle init time; keytool time; sizes | — | no |
| 6.10 | **Phase 6 close:** the attack suite on the product shape, `attack-report.md` v3 | BGE/DCA/DFA on the bundle-delivered root; offline bundle unmask; bundle swap between packages; code lifting | Each attack's control recovers in the same run | no |
