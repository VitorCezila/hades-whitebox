# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 5 — Harden: done (5.10, PR #50).** Every Phase 4 attack was re-run on the hardened default
build in one CI dispatch run (51321978242, commit `8c81f4e`), with a test-only control for each
countermeasure. `docs/attack-report.md` v2 has the before/after per layer and a blind pass.
- **Moved:** root external encoding G, domain E off the image, DEVICE binding, HDS1 verify decoys,
  the inline-syscall RNG.
- **Did not move, or decision 6 not met (recorded as such):** masked-core DCA, live DFA,
  source-level obfuscation, the `TracerPid` debugger layer.
- **Not measured:** Frida on the emulator (hosted-emulator infra, exit 143).

**Phase 6 — Product: in progress (6.1 plan, 6.2 posture, 6.3 root bundle done).** `docs/product.md`
v2: a factory package per customer request; the app build uses no customer secret; `hades-keytool`
runs on the customer backend; package updates keep `env_dom`, PERSISTENT and DEVICE blobs. Since
6.3 (PR #54) the `.so` holds no root: it arrives at run time in a root bundle HDSB v1
(`docs/table-format.md`), masked under M_exp ‖ D_16 and the package ID, with W bound to the root;
seal v3 (KAT 7 + root hash in D_full, no `.data` slot). The generator's `measure` / `bundle` and the
plugin build it until the keytool exists. Per-device key delivery (ECDH) is Phase 7, before Payments
(Phase 8). **Next: 6.4** (`hades-keytool` — crypto, plan mode).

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
| 6 — Product | 🔄 in progress | Factory package + keytool bundle decrypts the demo payload; a package switch keeps the domain and PERSISTENT/DEVICE blobs; attacks re-run on the product shape (`docs/product.md` v2) |
| 7 — Per-device keys | ⬜ todo | Per-device key delivery (ECDH) into the protected domain; one device's envelope doesn't open on another; own plan, vectors and attack cost |
| 8 — Payments | ⬜ todo | AES DUKPT (X9.24-3) + ISO 9564 format 4 PIN block + secure PIN entry; vectors pass, backend decrypts the PIN block |

## Next up (Phase 6)

Each item is one PR. The steps of finished phases are in the git history and in each phase doc's
oracle table (`key-domain.md` §10, `android.md` §10, `attacks.md` §7, `harden.md` §11).

Oracles and negative controls per step: `product.md` §12.

- [x] 6.1 Phase 6 plan: `docs/product.md` v2, `design.md` roadmap (Phase 7 per-device keys, Phase 8 Payments)
- [x] 6.2 Posture docs: `CLAUDE.md`, `design.md`, README describe a closed product; reports go to customers
- [x] 6.3 Runtime: root from a bundle (`product.md` §4; seal v3, KAT 7 + root hash in D, no `.data` seal slot)
- [ ] 6.4 `hades-keytool` (customer backend): keygen, bundle, domain, import
- [ ] 6.5 `hades-factory`: request → package + record
- [ ] 6.6 Feature selection (compile-time modules, `Unsupported`)
- [ ] 6.7 End to end + package update (Phase 6 definition of done)
- [ ] 6.8 Request options (`antiInstrumentation`, `obfuscation`) with their attack numbers
- [ ] 6.9 Benchmarks (root vs native AES, masked-core worst mode, JNI mutex, bundle init, keytool time, sizes)
- [ ] 6.10 Phase 6 close: attack suite on the product shape, `attack-report.md` v3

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
  3.91×–5.04×. Decide in 6.9: gate the worst mode / lower D (D = 8 now), or accept it.
- **E / domain, DEVICE (unchanged honest limits):** `env_dom` is public and identical per install; a
  debugger reads E after `provision`; E still opens PERSISTENT blobs; on the original device the
  Keystore is an oracle; no attestation, no real second device tested.
- **One root key per app until Phase 7:** breaking one device's root opens every captured Model A
  envelope of that app (`product.md` §9).
- **Root bundle mask (6.3) is not a confidentiality boundary:** keyed by M (k_sc in the image), a
  public D_16 and the public package ID. The `wbc-attacker` preview rebuilt every input from the
  `.so` + public vectors (no byte-exact unmask in the time-box; one un-vendored CAVP GCM output
  missing) — the real offline unmask and the re-measured numbers are 6.10.
- **Phase 6 review item:** root bundle per package (recommended) or per device — decide with the 6.9
  keytool timing (`product.md` §11).

## Latest numbers

_(One line per area, latest only. Full detail and run links: `docs/attack-report.md` and the commits.)_

**Correctness (CI, host ASan/UBSan unless noted; every suite has negative controls that are caught):**
- Reference: FIPS-197 + AESAVS 128/256, RFC 3394 + CAVP KW, CAVP GCM (31,500), CMAC, SHA-256/HMAC/KDFCTR (760) — all pass (run 48047507238)
- Masked core (5.6): FIPS-197 + AESAVS 1,378 × 3 domains, 12,000-block differential, leak scan 0/16,600, shared masks 0/8,000, shuffle χ² within critical values — pass (run 50935309465)
- GCM / KW / CMAC / HDS1 / SESSION / DEVICE over handles: CAVP + differentials + every bit flip rejected — pass (run 50935309465)
- Sealed library from a root bundle (6.3): M / D_16 / D_full C == JVM, KATs 7/7, 8/8 malformed bundles refused, wrong package / library silent; `.so` sweep 0 working keys under 1,000 flips, data bytes all silent; bundle-body sweep 532/532 silent (root 500, y 16, W 16; W was 6/16 before binding W to the root) — plain + 3 code seeds (run 51411780085)
- BoringSSL differential: all 7 families pass (run 50935309465)
- Root v4 (5.7): C.1 × 3 stages × 3 seeds, 10,200-block differential, AESAVS 284, RFC 3394 + 500 CAVP KW, v1/v2/v3 rejected, `root_fault_test` (128 faults in rounds 7–10 contaminated; `nodfa` control gives the 4-byte DFA pattern) — pass (run 51047913526)
- Anti-instrumentation (5.9): runtime suite 57/57 Linux Debug ASan incl. `ai_test` (corrupted snapshot of each of 19 guarded routines + a real forked ptrace tracer → silent garbage; `ai_test_noai` all correct); host gdb gate `debugger_control_noai`/`debugger_shipped` green (run 51182960158)
- Plain + 3 code seeds: 58/58 and 59/59 each (run 51047913526)
- Runtime suite (6.3): plain 60/60, code seeds 61/61 each; BoringSSL D1–D7 match (run 51411780085)
- Android (API 34 emulator): HadesApiTest 18/18 (incl. the 3 bundle tests), DemoPayloadTest 3/3; plugin TestKit 4/4; generator 84/84 (run 51411780085)

**Security (Release sealed, example secrets; `wbc-attacker`). Phase 5 close — all from one run
51321978242, commit `8c81f4e`, unless marked historical:**
- Root BGE/G (5.3): verified A-half bytes **8/8** correct on `gid` (G=identity, = true K10[0..7]) → **0/8** on shipped (no candidate emitted); stage-A gate 16/16 KEY MATCH (decision-6 control)
- Root DCA: stage-A gate 16/16 (32 traces); `gid`/shipped stage C not recovered (ranks 8 raw bytes, 0 verified)
- Root live DFA (5.7), round-9 faults, N = 200: `nodfa` and shipped both **not recovered**, 0 exploitable, 0 re-sealed — decision 6 not met (held by KW integrity, not the duplicate)
- Masked core DCA (5.6), N = 5000: zero-mask gate recovers in 48 traces; 5.2 control (`m52`) not recovered at order 1/2; shipped **0 usable traces** (alignment-resistant) — decision 6 not met
- RNG neutralization (5.6): `LD_PRELOAD` getrandom reaches `m52` → **0** calls on shipped (inline syscall)
- E rebuild offline (5.4): before 74 s → KEY MATCH (historical, run 50805959641); after **not rebuilt**, 210 s, 0 hits — E left the image
- Code lifting (5.5): PERSISTENT + E → KEY MATCH, DEVICE+`d_sec` gate → KEY MATCH; DEVICE without `d_sec` **not recovered** (5 imports rejected)
- HDS1 forgery (5.8a), decoys n=7: `nodecoy` forges (6 candidates, 1 imported) → shipped **not recovered** (5 candidates, 0 imported); same outcome on the 6.3 bundle build, acquisition 255 s → 2,701 s for 6 queries (every traced run now includes the bundle unmask, run 51444609079); `[M]`-trace extractor only — debugger fold read / E→k_mac lift unaffected
- Obfuscation (5.8b): static time-to-locate the domain unmask **~10–15 min on both** `noobf` and shipped — **no gain**; not whole-program CFF (100 funcs both, top func identical size, +2.3 % `.text`). Recorded null
- Anti-instrumentation (5.9): host gdb — shipped SILENT 0/51 unwraps (`noai` HARNESS OK 180/180), but **bypassed** — `read(2)`-buffer TracerPid rewrite restores HARNESS OK 180/180, ~0.9 s, no code touched; hw breakpoints + memory reads undetected (historical, run 51182960158). **Frida emulator before/after: not measured (hosted-emulator infra, exit 143)**
- Blind end-to-end on shipped: **no clear key** under debugger + TracerPid-bypass + full memory scan; round-9 ptrace fault and masked-DCA re-alignment **not built within budget**

**Cost / size:**
- Masked-core latency (5.6, D = 8): AES-128 enc 2.91×, AES-256 enc 3.91× the 5.2 core (run 50940321564)
- libhades.so: 576,656 B arm64-v8a, 586,112 B x86_64 (before v4; not re-measured); root blob v4 758,288 B; host `libhades_sealed.so` 842,072 B
- Root per-block latency (v4, CI Release x86-64): 4,878–6,254 ns/block (runs 51047913526, 51055437464); vs native AES: _not measured_
