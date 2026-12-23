# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 5 — Harden: DONE (5.10 closed it, PR #50).** Every Phase 4 attack was re-run on the hardened
default build in one CI dispatch run (51321978242, commit `8c81f4e`), each countermeasure with a
test-only control attacked in the same run. `docs/attack-report.md` is rewritten as **v2**: one
before/after table per layer, plus a `wbc-attacker` blind end-to-end pass.
- **Moved, measured:** root external encoding G (BGE A-half **8/8 → 0/8**, verified vs true K10);
  domain E off the image (rebuildable → not in the file); DEVICE binding (lift+E recovered → DEVICE
  blob without `d_sec` not recovered); HDS1 verify decoys (forged → 0 imported); inline-syscall RNG
  (`LD_PRELOAD` reaches the 5.2 core → 0 on shipped).
- **Did not move / decision 6 not met, recorded as such (`CLAUDE.md` §1/§8):** masked-core DCA (the
  5.2 control resists at N=5000 too; shipped is alignment-resistant, 0 usable traces, not DCA-proven);
  live DFA (held by KW/RFC-3394 integrity, not the anti-DFA duplicate); source-level obfuscation (no
  static locate gain, not whole-program CFF); the `TracerPid` debugger layer (bypassed ~0.9 s, no code
  touched; hw breakpoints + memory reads undetected).
- **Not measured:** the Frida-on-emulator hook — the hosted x86_64 emulator dies at boot (exit 143)
  under both `adb root` and `su`; effort bounded (user decision 2026-12-23), recorded "not measured
  (infra)". The `su` fix stays in; the gate carries to Phase 6 on the nightly/dispatch cadence.
- **Named residuals for later (not Phase 5):** G material off the image; deeper obfuscation
  (affine-leaf data flow + fingerprint defusal); the transient round-9 ptrace fault; masked-DCA
  per-trace re-alignment; syscall-level RNG zeroing (`attack-report.md` §4).

**Next: Phase 6 — Product.** Factory package + closed `hades-keytool` bundle decrypts the demo
payload; re-run the suite on the product shape (`docs/product.md`). First step is the Phase 6 plan.
Open the DSL opt-outs (`design.md` §8 "secure by default") here, each with its own attack number
(`harden.md` decision 9); reconcile `product.md` §4.1 with `harden.md` §3.

**`harden.md` is never given to `wbc-attacker`.** Run the `attacks/local` container before every push.

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | ✅ done | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | ✅ done | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
| 3 — Android | ✅ done | Gradle plugin + per-build seed, AAR with JNI, self-check on load; demo app decrypts a backend payload |
| 4 — Break | ✅ done | `attacks/` with BGE, DCA, DFA (+ E/seal, HDS1 forgery) vs phases 1–3; `docs/attack-report.md` gives the cost per layer |
| 5 — Harden | ✅ done | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice`; before/after metric each in `docs/attack-report.md` v2 (run 51321978242). Frida not measured (infra); null/decision-6 results recorded, not argued away |
| 6 — Product | 🔄 next | Factory package + keytool bundle decrypts the demo payload; attacks re-run on the product shape (`docs/product.md`) |
| 7 — Payments | ⬜ todo | AES DUKPT (X9.24-3) + ISO 9564 format 4 PIN block + secure PIN entry; vectors pass, backend decrypts the PIN block |

## Next up (Phase 1)

- [x] Reference AES in C, validated against FIPS-197 (the oracle)
- [x] Chow math plan written and reviewed against the paper (`docs/chow-math.md`; root = inverse cipher)
- [x] Chow table generator (Kotlin/JVM): blob format v1 in `docs/table-format.md`
- [x] C runtime consuming the tables (`runtime/`: v1 blob loader + chow-math §8 evaluator)
- [x] Differential test closes: `whitebox(key, block) == reference(key, block)` (`runtime/test/differential_test.c`)
- [x] AES-KW unwrap over the white-box root, RFC 3394 §4.1 (128-bit KEK) (`runtime/src/hds_kw.c`)

## Next up (Phase 2)

Each item is one PR; its oracle and negative control are in `docs/key-domain.md` §10.

- [x] Key-domain plan (`docs/key-domain.md`; persistence, KW failure, ext. reference, scopes decided)
- [x] 2.2 Reference AES-256, GCM, CMAC in `reference/` + FIPS-197 C.3, AESAVS 256, CAVP GCM/CMAC
- [x] 2.3 Domain encoding E (data seed) + masked AES-128/256 core, enc + dec, with leak scan
- [x] 2.4 Root format v2 (E on bytes 8..15); KW unwrap writes ê, raw path internal only
- [x] 2.5 Engine, handle table, `HDS_Key_Unwrap` (Model A `H ‖ k` envelope), usage, result codes
- [x] 2.6 AES-GCM encrypt/decrypt over a handle (masked GHASH)
- [x] 2.7 `wrap(key, kek)` / unwrap with a KEK handle (RFC 3394 via masked AES)
- [x] 2.8 HDS1 import / export `PERSISTENT` (CMAC under the data-seed MAC key; HDSE v2 carries tag + ê_mac)
- [x] 2.9 BoringSSL differential in CI (closes Phase 2)

## Next up (Phase 3)

Each item is one PR; its oracle and negative control are in `docs/android.md` §10.

- [x] Phase 3 plan (`docs/android.md`; self-check entangled, GCM IV per-slot cap, code seed per release, JVM backend)
- [x] 3.2 Reference + runtime SHA-256 / HMAC-SHA-256 / SP 800-108 HMAC KDF (CAVP, RFC 4231)
- [x] 3.3 Generator emits diversified `hds_consts.h` + `hds_symbols.h` from the code seed
- [x] 3.4 `SESSION` scope + per-slot GCM IV counter
- [x] 3.5 Embedded root + sealed HDSE + self-check on load (host shared lib, tamper sweep)
- [x] 3.6 Gradle plugin: DSL, seeds, NDK build per ABI, seal, jniLibs
- [x] 3.7 JNI + Kotlin API (`Hades`, `KeyHandle`), emulator tests
- [x] 3.8 `demo/` + JVM backend: demo decrypts a backend payload (closes Phase 3)

## Next up (Phase 4)

Each item is one PR; its oracle and negative control are in `docs/attacks.md` §7.

- [x] Phase 4 plan (`docs/attacks.md`; targets, separation, pinned SCM tooling, example secrets only)
- [x] 4.2 Harness: Release `hades_sealed` target, driver, control builds, `attacks` CI job, report format
- [x] 4.3 Root: BGE (`wbc-attacker`)
- [x] 4.4 Root: DCA and DFA (`wbc-attacker`)
- [x] 4.5 Masked working-key core: DCA (`wbc-attacker`)
- [x] 4.6 E rebuild + re-seal cost (`wbc-attacker`)
- [x] 4.7 HDS1 verify forgery oracle; `docs/attack-report.md` complete (closes Phase 4)

## Next up (Phase 5)

Each item is one PR; its oracle, negative control and before/after metric are in `docs/harden.md` §11.

- [x] Phase 5 plan (`docs/harden.md`; domain off the image, DEVICE scope, source-level obfuscation, Frida on emulator)
- [x] 5.2 DCA acquisition baseline for the masked core (cheaper capture, nightly thousands; `wbc-attacker`)
- [x] 5.3 Root v3: external encoding G (64-bit linear) on the A half (BGE A-half 8/16 → 0/16)
- [x] 5.4 Domain off the image: backend `env_dom` under the root, `provision`, seal v2
- [x] 5.5 `bindToDevice`: `DEVICE` scope over an Android Keystore key
- [x] 5.6 Masking: per-round masks, shuffling, dummy rounds, slot re-randomization
- [x] 5.7 Anti-DFA: duplicated rounds 7–10 (root v4), branch-free contamination
- [x] 5.8a HDS1 verify decoys (n=7 genuine CMAC pairs; forgery 118→5 candidates, 0 imported)
- [x] 5.8b Source-level obfuscation (flattened dispatcher); semantics-preserving, but time-to-locate unchanged (~10–15 min both ways) — recorded null
- [x] 5.9 Anti-instrumentation (TracerPid + prologue-checksum probes; silent contamination). Host debugger layer bypassed (gdb, ~0.85 s, no code touched) — recorded null; Frida on dispatch/nightly
- [x] 5.10 Re-run all attacks on one commit; `attack-report.md` v2 with before/after per layer + blind pass (PR #50, run 51321978242). Frida not measured (hosted-emulator infra); closes Phase 5

## Open questions

_Phase 5 is closed; the items below are residuals it measured and named, plus Phase 6 inputs. Full
before/after and the honesty notes are in `docs/attack-report.md` v2 (§4 residuals)._

- **Named residuals for a later pass (not Phase 6 crypto unless re-scoped):** G material off the image
  (G blocks the A-half carving but is reconstructable offline); deeper obfuscation (affine-leaf
  data-flow + defusing the dispatcher fingerprint; 5.8b was a measured null); the transient round-9
  ptrace fault reading the root output before the KW check; masked-DCA implementation-aware per-trace
  re-alignment; syscall-level RNG zeroing. None were pursued in 5.10 (user decisions 2026-12-22/23).
- **Frida (5.9):** before/after **not measured** — the hosted x86_64 emulator dies at boot (exit 143)
  under both `adb root` and `su`. Carries to Phase 6; the gate stays on nightly/dispatch.
- **Masked-core latency (5.6):** `maes_bench` gates AES-128 encrypt only, at 5×. AES-256 encrypt read
  3.91×–5.04×. Decide in Phase 6 benchmarks: gate the worst mode / lower D (D = 8 now), or accept it.
- **E / domain, DEVICE (unchanged honest limits):** `env_dom` is public and identical per install; a
  debugger reads E after `provision`; E still opens PERSISTENT blobs; on the original device the
  Keystore is an oracle; no attestation, no real second device tested.
- **Phase 6:** `product.md` §11 items (bundle mask scope, asset loading, seal placeholder, keytool
  form). Reconcile `product.md` §4.1 with `harden.md` §3. Open the `design.md` §8 DSL opt-outs here,
  each with its own attack number. Benchmark the JNI global mutex.

## Latest numbers

_(One line per area, latest only. Full detail and run links: `docs/attack-report.md` and the commits.)_

**Correctness (CI, host ASan/UBSan unless noted; every suite has negative controls that are caught):**
- Reference: FIPS-197 + AESAVS 128/256, RFC 3394 + CAVP KW, CAVP GCM (31,500), CMAC, SHA-256/HMAC/KDFCTR (760) — all pass (run 48047507238)
- Masked core (5.6): FIPS-197 + AESAVS 1,378 × 3 domains, 12,000-block differential, leak scan 0/16,600, shared masks 0/8,000, shuffle χ² within critical values — pass (run 50935309465)
- GCM / KW / CMAC / HDS1 / SESSION / DEVICE over handles: CAVP + differentials + every bit flip rejected — pass (run 50935309465)
- Sealed library + tamper sweep: KATs 7/7, 0 working keys under 1,000 flips, data bytes all silent (run 48084232068; still passing in 50935309465)
- BoringSSL differential: all 7 families pass (run 50935309465)
- Root v4 (5.7): C.1 × 3 stages × 3 seeds, 10,200-block differential, AESAVS 284, RFC 3394 + 500 CAVP KW, v1/v2/v3 rejected, `root_fault_test` (128 faults in rounds 7–10 contaminated; `nodfa` control gives the 4-byte DFA pattern) — pass (run 51047913526)
- Anti-instrumentation (5.9): runtime suite 57/57 Linux Debug ASan incl. `ai_test` (corrupted snapshot of each of 19 guarded routines + a real forked ptrace tracer → silent garbage; `ai_test_noai` all correct); host gdb gate `debugger_control_noai`/`debugger_shipped` green (run 51182960158)
- Plain + 3 code seeds: 58/58 and 59/59 each (run 51047913526)
- Android (API 34 emulator): HadesApiTest 15/15, DemoPayloadTest 3/3 (run 50935309465); plugin TestKit 4/4 (run 48127400810)

**Security (Release sealed, example secrets; `wbc-attacker`). Phase 5 close — all from one run
51321978242, commit `8c81f4e`, unless marked historical:**
- Root BGE/G (5.3): verified A-half bytes **8/8** correct on `gid` (G=identity, = true K10[0..7]) → **0/8** on shipped (no candidate emitted); stage-A gate 16/16 KEY MATCH (decision-6 control)
- Root DCA: stage-A gate 16/16 (32 traces); `gid`/shipped stage C not recovered (ranks 8 raw bytes, 0 verified)
- Root live DFA (5.7), round-9 faults, N = 200: `nodfa` and shipped both **not recovered**, 0 exploitable, 0 re-sealed — decision 6 not met (held by KW integrity, not the duplicate)
- Masked core DCA (5.6), N = 5000: zero-mask gate recovers in 48 traces; 5.2 control (`m52`) not recovered at order 1/2; shipped **0 usable traces** (alignment-resistant) — decision 6 not met
- RNG neutralization (5.6): `LD_PRELOAD` getrandom reaches `m52` → **0** calls on shipped (inline syscall)
- E rebuild offline (5.4): before 74 s → KEY MATCH (historical, run 50805959641); after **not rebuilt**, 210 s, 0 hits — E left the image
- Code lifting (5.5): PERSISTENT + E → KEY MATCH, DEVICE+`d_sec` gate → KEY MATCH; DEVICE without `d_sec` **not recovered** (5 imports rejected)
- HDS1 forgery (5.8a), decoys n=7: `nodecoy` forges (6 candidates, 1 imported) → shipped **not recovered** (5 candidates, 0 imported); `[M]`-trace extractor only — debugger fold read / E→k_mac lift unaffected
- Obfuscation (5.8b): static time-to-locate the domain unmask **~10–15 min on both** `noobf` and shipped — **no gain**; not whole-program CFF (100 funcs both, top func identical size, +2.3 % `.text`). Recorded null
- Anti-instrumentation (5.9): host gdb — shipped SILENT 0/51 unwraps (`noai` HARNESS OK 180/180), but **bypassed** — `read(2)`-buffer TracerPid rewrite restores HARNESS OK 180/180, ~0.9 s, no code touched; hw breakpoints + memory reads undetected (historical, run 51182960158). **Frida emulator before/after: not measured (hosted-emulator infra, exit 143)**
- Blind end-to-end on shipped: **no clear key** under debugger + TracerPid-bypass + full memory scan; round-9 ptrace fault and masked-DCA re-alignment **not built within budget**

**Cost / size:**
- Masked-core latency (5.6, D = 8): AES-128 enc 2.91×, AES-256 enc 3.91× the 5.2 core (run 50940321564)
- libhades.so: 576,656 B arm64-v8a, 586,112 B x86_64 (before v4; not re-measured); root blob v4 758,288 B; host `libhades_sealed.so` 842,072 B
- Root per-block latency (v4, CI Release x86-64): 4,878–6,254 ns/block (runs 51047913526, 51055437464); vs native AES: _not measured_
