# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 5 — Harden: step 5.10, re-run all attacks and close.**
5.8b (source-level obfuscation) is done (PR #48): the five critical routines compile through a
per-build flattened dispatcher (seed-shuffled, register-barriered state numbers, dead cases, split
seal label) from the generator header `hds_obf_cf.h`, material-driven (crypto stays single-source;
decided 2026-12-22). It is semantics-preserving (shipped and the `noobf` control conform to the one
harness oracle). **But the measured security benefit is null:** `wbc-attacker` located the domain
unmask in ~10–15 min in both builds — the crypto leaf's bit-density signature is untouched, the
exported `HDS_*` entry points keep the call graph recoverable, and the dispatcher's per-build magic
constants actually fingerprint the ~6 protected routines (making them enumerable). Recorded as a
null result (`CLAUDE.md` §1/§8), not argued away; a deeper obfuscation (data-flow of the affine leaf
+ defusing the fingerprint) is left to 5.10 or later (user decision 2026-12-22).
5.9 (anti-instrumentation) is done (PR #49): a per-op detection word — a `TracerPid` probe (inline
syscalls, fail-closed) and a prologue-checksum probe over 22 guarded routines snapshotted at init —
silently contaminates the masked-core key load and the root anti-DFA fold on detection (no throw, no
distinct code). Blocking oracles green: `ai_test` (a real forked ptrace tracer, Linux) and the host
gdb gate (`attacks` job: shipped goes silent under gdb, `noai` conforms). **Measured security: the
debugger (`TracerPid`) layer is bypassable** — `wbc-attacker` restored HARNESS OK 180/180 under gdb
in ~0.85 s by rewriting the `read(2)` buffer, no code touched; hardware breakpoints and memory reads
are undetected; software-breakpoint/patch detection is the older seal self-check, not a 5.9 gain
(recorded, `CLAUDE.md` §1/§8). The one new catch — a post-provision inline hook, the Frida case — is
measured by the `android-frida` gate, which runs nightly/on dispatch (off the PR path, user decision
2026-12-22: `adb root` vs the emulator-runner is infra-flaky) alongside the large DCA acquisitions
(`harden.md` decision 4); its before/after is pending the first green dispatch run.
5.10 (re-run every Phase 4 attack on the hardened build; `attack-report.md` with before/after
columns) is next; it is crypto, so it enters plan mode.
The plan is `docs/harden.md`, decided 2026-12-18:
- the domain (HDSE) leaves the `.so` and is provisioned by the backend under the root — done in 5.4;
- `bindToDevice` = the `DEVICE` scope over an Android Keystore key — done in 5.5;
- obfuscation is generator source-level (no O-LLVM fork);
- anti-instrumentation goes last, measured with Frida on the emulator;
- large DCA acquisitions run nightly or on dispatch.

Every countermeasure PR measures before (a test-only control with that countermeasure off) and after
(the shipped build) in the same CI run. Phase 4 + the 5.3–5.6 results are in `docs/attack-report.md`.
5.7 is done (PR #46): root format v4 runs rounds 7–10 twice from the shared round-6 state, with an
independently encoded duplicate, contaminating branch-free on divergence. 5.8 split into 5.8a
(verify decoys, done, PR #47) and 5.8b (source-level obfuscation, done, PR #48; flattened dispatcher,
material-driven — semantics-preserving but no locate-cost gain, recorded null).
**`harden.md` is never given to `wbc-attacker`.** Run the `attacks/local` container before every push.

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | ✅ done | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | ✅ done | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
| 3 — Android | ✅ done | Gradle plugin + per-build seed, AAR with JNI, self-check on load; demo app decrypts a backend payload |
| 4 — Break | ✅ done | `attacks/` with BGE, DCA, DFA (+ E/seal, HDS1 forgery) vs phases 1–3; `docs/attack-report.md` gives the cost per layer |
| 5 — Harden | 🔄 in progress (plan done) | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice`; before/after metric each |
| 6 — Product | ⬜ todo | Factory package + keytool bundle decrypts the demo payload; attacks re-run on the product shape (`docs/product.md`) |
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
- [ ] 5.10 Re-run all attacks; `attack-report.md` with before/after (closes Phase 5)

## Open questions

- **Masked-core latency (5.6):** `maes_bench` gates AES-128 encrypt only, at 5×. AES-256 encrypt read
  3.91× (run 50940321564) and 5.04× (run 50935309465). Either gate the worst mode and lower D (D = 8
  now), or accept AES-256 above 5×.
- **Masked core (5.6):** decision 6 is not met for DCA, because the 5.2 control also resists at
  N = 5000. Not measured: implementation-aware re-alignment and syscall-level RNG zeroing → 5.8 / 5.10.
- **Anti-DFA (5.7):** decision 6 is not met: live faults recover neither the `nodfa` control nor the
  shipped build (KW integrity + seal v2 block both). Not measured: a ptrace round-9 fault reading the
  root output before the KW check; faults at the shared round-7 input (stated limit) → 5.9 / 5.10.
- **Root:** G (5.3) blocks BGE on the A half but is lifted offline by the 4.6 tail reconstruction. A
  G whose material is off the image is still needed → 5.10.
- **E / domain:** `env_dom` is public and the same for every install. A debugger reads E after
  `provision`. E still opens PERSISTENT blobs (`harden.md` §3).
- **DEVICE (5.5):** on the original device the Keystore is an oracle. No attestation. No real second
  device or process restart tested.
- **HDS1 forgery (4.7):** 5.8a decoys block the memory-trace extractor, but a debugger still forges
  and 5.8b obfuscation did not raise the locate cost (null) → carries to 5.10 / a later pass.
- **Obfuscation (5.8b):** source-level CFF gave no locate-cost gain and the dispatcher fingerprints
  the protected routines. A real gain needs affine-leaf data-flow obfuscation + fingerprint defusal
  (substantial generator work) → 5.10 or a later obfuscation pass; not pursued now (user, 2026-12-22).
- **Anti-instrumentation (5.9):** the `TracerPid` debugger response is bypassed without touching code
  (`read(2)`-buffer rewrite, ~0.85 s); hardware breakpoints and plain memory reads are undetected;
  code-patch detection is the older seal check, not a 5.9 gain. The prologue-checksum catch of a
  post-provision inline hook is unmeasured on the PR path. **Frida before/after pending** a green
  `android-frida` dispatch run (the gate dies on `adb root` vs the emulator-runner; infra, not the
  countermeasure) → carries to 5.10.
- **Phase 6:** `product.md` §11 items (bundle mask scope, asset loading, seal placeholder, keytool
  form). Reconcile `product.md` §4.1 with `harden.md` §3. Benchmark the JNI global mutex.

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

**Security (Release sealed, example secrets; `wbc-attacker`):**
- Root BGE (5.3): A half 8/8 → **0/8** key bytes with G; stage-A gate 16/16 (run 50682757307)
- Root DCA/DFA: stage C not recovered (DCA 8 A-half candidates, 0 correct; emulated DFA 200 faults, no master, unchanged on v4) (runs 50682757307, 51055437464)
- Root live DFA (5.7), round-9 table faults, N = 200: `nodfa` control and shipped both **not recovered**, 0 exploitable, 0 re-sealed (run 51055437464)
- Masked core DCA (5.6), N = 5000: zero-mask gate recovers in 48 traces; 5.2 control not recovered at order 1/2 (acq 4040 s); shipped **0 alignable traces** (run 50940321564)
- RNG neutralization (5.6): `LD_PRELOAD` getrandom 5,795 calls on the control → **0** on shipped (run 50935309465)
- E rebuild offline (5.4): before 74 s CPU → KEY MATCH; after 186 s, **0 hits** — E left the image (run 50805959641)
- Code lifting (5.5): PERSISTENT + E → KEY MATCH; DEVICE without d_sec **not recovered** (run 50869788296)
- Anti-instrumentation (5.9): host gdb — shipped SILENT 0/51 unwraps (before: `noai` HARNESS OK 180/180), but **bypassed**: `read(2)`-buffer TracerPid rewrite restores HARNESS OK 180/180, ~0.85 s, no code touched; hw breakpoints + memory reads undetected; code-patch detection is the older seal, not a 5.9 gain (run 51182960158, `attacks/antiinstr/`). Frida emulator before/after **pending** a green dispatch run
- HDS1 forgery (5.8a), verify decoys n=7 (paired run 51085430867): `nodecoy` before forges (6 candidates, 1 imported, 6 queries); shipped after **not recovered** (5 candidates, 0 imported, 6 queries) — memory-trace extractor only; register read of the fold and E→k_mac lift (4.6) unaffected
- Source-level obfuscation (5.8b, run 51135778143): static time-to-locate the domain unmask **~10–15 min on both** `noobf` and shipped — **no gain**; the GF(2) affine leaf signature is untouched, exported `HDS_*` keep the call graph, and the dispatcher's per-build constants fingerprint the ~6 protected routines (enumerable). Semantics-preserving (both conform to the harness oracle). Recorded null

**Cost / size:**
- Masked-core latency (5.6, D = 8): AES-128 enc 2.91×, AES-256 enc 3.91× the 5.2 core (run 50940321564)
- libhades.so: 576,656 B arm64-v8a, 586,112 B x86_64 (before v4; not re-measured); root blob v4 758,288 B; host `libhades_sealed.so` 842,072 B
- Root per-block latency (v4, CI Release x86-64): 4,878–6,254 ns/block (runs 51047913526, 51055437464); vs native AES: _not measured_
