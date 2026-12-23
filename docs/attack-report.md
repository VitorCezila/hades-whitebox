# Attack report — v2 (Phase 5 close, 5.10)

_Status: Phase 5 complete. Every Phase 4 attack re-run on the hardened default build in one CI run
(dispatch run [51321978242](https://github.com/VitorCezila/hades-whitebox/actions/runs/51321978242),
commit `8c81f4e`), with a test-only control for each countermeasure built and attacked in the same
run. One failure in that run: the `android-frida` job (5.9 Frida hook) — the GitHub-hosted x86_64
emulator dies at boot (exit 143) regardless of `adb root` vs `su`, so the Frida before/after is
**not measured (infra)** (§2.7). All other numbers below are from that run unless a row is marked
**historical** (its before-control cannot exist on today's build, so the Phase-4 baseline is quoted
for context only). Rewritten per release, not appended (`docs/attacks.md` §5)._

This report gives the measured cost of each attack on each layer of Hades. **It makes no security
claim.** A recovered key is a measured break. A key that isn't recovered is a measured cost ("not
recovered within budget N"), never evidence of strength (`CLAUDE.md` §1). White-box cryptography is
obfuscation that raises the cost of an attack. It is not a guarantee. Where a countermeasure's
"after" number did not move, it is recorded as such, not argued away (`CLAUDE.md` §8).

## 1. Configuration measured

Every number names its configuration (`docs/attacks.md` §1 decision 6). Unless a row says otherwise:

| Field | Value |
| --- | --- |
| Library | `libhades_sealed.so`, `runtime/` Release (no sanitizer), `-fvisibility=hidden`, `-z text`, stripped, sealed |
| Platform | x86-64 Linux host (GitHub `ubuntu-latest`); not the Android `.so` (§3) |
| Secrets | EXAMPLE only: FIPS-197 C.1 root key (true K10 `13111d7fe3944a17f307a78b4d2b30c5`), `ExampleDataSeeds` 1, `ExampleSeeds` code seed s1 |
| Code seed | plain constants and symbols, unless the row names s1..s3 |
| Tools | `attacks/tools/pins.env`: Tracer (TracerGrind, texttrace), Daredevil, JeanGrey at pinned commits; Valgrind 3.24.0; gdb for the 5.9 host gate |
| Entry point | `attacks/common/driver.c`: public C API only, through `dlopen`; the library is unprovisioned at load and the domain is provisioned over the root from the published `env_dom` |
| Success | checked by `hds_keycheck` (or the T3/T4 import/decrypt check), never self-reported |

**Decision 6** (`docs/attacks.md` §7): a shipped "not recovered" counts only when the *same* attack
recovered the key — or forged — from its weakened control **in the same run**. Rows where the
control did not recover either are marked "decision 6 not met": they cannot tell before from after.

**Controls built and attacked in run 51321978242** (only under `HADES_ATTACK_CONTROLS=ON`, never
shipped): `…_stagea` (stage-A tables), `…_gid` (external encoding G forced to identity, 5.3 before),
`…_th` / `…_m52_th` (zero-mask RNG), `…_unsealed` (pre-seal image), `…_m52` (5.2 masked core, 5.6
before), `…_nodfa` (anti-DFA contamination off, 5.7 before), `…_nodecoy` (HDS1 verify decoys off,
5.8a before), `…_noobf` (straight-line, identity obfuscation header, 5.8b before), `…_noai`
(anti-instrumentation response off, 5.9 before).

## 2. Results per layer

Columns: **Phase-4 baseline** (context, from the cited historical run) · **before** (the control in
this run) · **after** (shipped in this run) · **moved?**. The security oracle re-measured the
verified numbers and ran a blind pass (§3); its verdicts are folded in here.

### 2.1 White-box root (T1)

| Attack | Metric (verified vs true K10 / `hds_keycheck`) | Phase-4 baseline | Before (control, this run) | After (shipped, this run) | Moved? |
| --- | --- | --- | --- | --- | --- |
| BGE | A-half key bytes recovered, verified correct | 8/16 in ~7 s (v2 root, run 48436900701) | `…_gid` (G=identity): **8/8** bytes 0..7 exact (`13111d7fe3944a17` == K10[0..7]) | **0/8** — the affine-key oracle emits **no** candidate for any of the 8 positions | **yes** |
| BGE | full master | not recovered (E-half never completed) | not recovered | not recovered | — |
| DCA (round-1 offline route) | A-half bytes verified | 0/8 (ranks 8 wrong) | `…_gid`: ranks 8 raw `K'_0` bytes, 0 verified | not recovered | held (internal encodings) |
| DCA (stage-A round-2 gate) | master | 16/16, 32 traces | — (`…_stagea` **gate: 16/16 KEY MATCH**, 32 traces — the decision-6 control) | — (G does not touch this route) | — |
| Emulated DFA (phoenixAES) | master | 200 faults effective in the clear half, bounded 8/16 by E | — | stage C: 200 faults, no verified master (E never stripped) | — |
| Live DFA (v4), round-9 table fault, N=200 | exploitable faults | — | `…_nodfa`: 200 deterministic, **0 exploitable**, 0 re-sealed | 200 deterministic, **0 exploitable**, 0 re-sealed | **no — decision 6 not met** |

- **BGE/G held (5.3).** With G off (the `…_gid` control) BGE pulls bytes 0..7 exactly, reproducing
  the Phase-4 clear-half wall; with G on, the stripped round-0 per-byte oracle becomes
  `InvS(G⁻¹(x) ⊕ k)` with an unknown per-byte bijection, so **no** candidate is emitted (8/8 → 0/8,
  verified against K10, not a candidate count). The generic `bge.py` "8/16 candidates, not_recovered"
  is a position count, not a verified recovery; the real delta is the 8/8→0/8 above. The E-folded
  half (bytes 8..15) still rests on E alone; completing the master via BGE-with-E needs E, which is
  now off the image (§2.3). G is reconstructable offline by a 4.6-style tail parse (≈74 s, run
  50805959641) — it raises the carving cost, it is not a secret store.
- **Live DFA held by integrity, not by the duplicate (5.7).** Decision 6 is not met: the `…_nodfa`
  control is not recovered either. What blocks the live route on both builds is older than 5.7 — the
  root runs only inside AES-KW unwrap and `provision`, which reject a faulted output (RFC 3394
  integrity) before any plaintext exists, and a patched table trips the load-time self-check (seal v2
  defeats re-seal, §2.3). The builds are indistinguishable through the public interface. The two
  routes that *would* separate them — a transient round-9 ptrace fault reading the root output before
  the KW compare, and faults at the shared round-7 input — were not built within budget (§3).

### 2.2 Masked working-key core (T2)

| Attack | Phase-4 baseline | Before (`…_m52`, 5.2 core, this run) | After (shipped, this run) | Moved? |
| --- | --- | --- | --- | --- |
| Gate: order-1 DCA on the zero-mask control (`…_m52_th`, `--test-rng zero`) | — | **recovered** 16/16 KEY MATCH `wk_a1`, 48 traces; shuffled neg-ctl KEY MISMATCH (correct) | — | — |
| Generic DCA, order 1 | acquisition-bound at 31 traces (run 48799933272) | **not recovered** within 5000 traces (acq ≈4778 s, ≈0.94 s/trace) | **0 usable traces** captured in the same step `…_m52` captured 5000 (per-decrypt alignment fails) | masking holds on the control; shipped alignment-resistant |
| Generic DCA, order 2 | — | **not recovered** within 5000 traces (12/12 POI-capped) | 0 usable traces (same) | same |
| RNG neutralization: `LD_PRELOAD` zeroing libc `getrandom` | — | **works** on `…_m52` (libc getrandom) | **no effect**: shipped imports no `getrandom`; inline `syscall` nr 318 | yes (RNG off-reach) |

- **Decision 6 is not met for the DCA rows.** The unweakened 5.2 control (`…_m52`) also resists
  generic DCA at N=5000, order 1 and 2. Only the zero-mask gate falls. So the DCA rows show generic
  DCA cannot tell before from after — **not** a measured gain in masking strength.
- **What moved is acquisition.** The shipped core yielded **0 usable traces** in the very step where
  `…_m52` captured 5000: the per-decrypt instruction stream is not identical run to run, so the
  address-indexed alignment 4.5/5.2 depend on finds no period (reproduces run 50940321564). That is a
  cost to *this* pipeline. An implementation-aware per-trace re-alignment was **not built** within
  budget (§3): the shipped side is therefore alignment-resistant, not DCA-proven.
- **RNG.** `LD_PRELOAD` no longer reaches the shipped RNG (0 calls intercepted vs >0 on `…_m52`).
  Syscall-level neutralization (seccomp/ptrace/patch+re-seal) was reasoned about, not run.
- **Latency** (`maes_bench`, Release x86-64, ratio to the 5.2 core, D=8): recorded by the run's
  benchmark step; the 5× budget gate covers AES-128 encrypt. AES-256 can exceed it on a noisy runner
  (carried to Phase 6 benchmarks).

### 2.3 Domain encoding E and the seal (T3)

| Attack (offline, from the untouched `.so`) | Phase-4 baseline (seal v1) | Before (control, this run) | After (seal v2 shipped, this run) | Moved? |
| --- | --- | --- | --- | --- |
| E rebuild via the HDSE-magic oracle | **recovered** in ≈74 s → `root_c1` KEY MATCH (run 50805959641, **historical**) | `…_unsealed` (pre-seal image): seal **slot** located trivially by the 176-B marker at file offset 0xd00a0 → `COST COLLAPSED` (no applied seal to reverse) | **not recovered**: 210 s, 0 hits, no `HDSE` anywhere in the file | **yes** (E left the image) |

- The seal-v2 sealer writes `W = KDF(M_exp ‖ D_exp)` — a pure mask, no `HDSE` XOR'd in — so the
  HDSE-magic oracle's writable window is all-zero on the untouched file and no candidate is accepted.
  E exists only after `provision`, reconstructed at runtime from `env_dom` + the root.
- **Decision 6 nuance.** The `…_unsealed` control's collapse is in the seal-**slot location** (the
  pre-seal marker is trivially found), not in key recovery — there is no key control for this offline
  target. The measured fact is the before/after on the shipped file: E was rebuildable (historical),
  now it is not in the file.
- **Honest limits** (unchanged): `env_dom` is public and identical for every install; a debugger that
  reads the engine heap after `provision` still recovers E. Making E cost an attacker the device
  needs `bindToDevice` (§2.4).

### 2.4 `bindToDevice` — lifting an exported blob (DEVICE scope, T-lift)

| Attack (lifted copy, E granted) | Phase-4 baseline | Before (this run) | After (this run) | Moved? |
| --- | --- | --- | --- | --- |
| PERSISTENT blob + E | — | **recovered**: `E⁻¹(ê)` → `wk_a1` KEY MATCH, 0 queries | — | — |
| DEVICE blob + the original `d_sec` (gate) | — | **recovered** (proves the decode), KEY MATCH `wk_a1` | — | — |
| DEVICE blob, no `d_sec` | a PERSISTENT blob decodes with E | — | **not recovered**: 5 imports on a fresh device / attacker's own `d_sec` / unbound / scope-relabelled → `INVALID_BLOB` | **yes** |

- Decision 6 met: the persistent-lift before and the d_sec gate both recover in this run, so the
  DEVICE "not recovered" is a measured block. A lift plus E no longer suffices for a DEVICE blob;
  the pad and MAC key derive from a 256-bit Keystore secret the lifter never sees. **Not covered:** an
  attacker on the original device (Keystore is an oracle), PERSISTENT/SESSION blobs (still E-only),
  attestation, a real second device.

### 2.5 HDS1 import-verify forgery (T4)

| Attack (live, 6 TracerGrind imports/blob) | Phase-4 baseline | Before (`…_nodecoy`, this run) | After (shipped, this run) | Moved? |
| --- | --- | --- | --- | --- |
| Share recombination → import the forged blob + GCM-verify | 118 candidates, 1 imported (run 50144852209) | **recovered** (`FORGERY ACCEPTED`): 6 candidates, **1 imported**, 6 queries | **not recovered**: 5 candidates, **0 imported**, 6 queries | **yes** |
| Negative control `…_negctl_noracle` (guessed tag, no oracle read) | — | **rejected** (`INVALID_BLOB`, no slot) | (same) | — |

- Decision 6 met: `…_nodecoy` forges in this run (the `[M]`-trace share-recombination oracle and the
  GCM check both work), so the shipped "not recovered" is a measured block. The `n=7` genuine-CMAC
  decoy share pairs flood the verify window so the real pair is no longer the only constant-XOR pair.
- **This is not unforgeability.** It defeats *this* `[M]`-channel extractor only. A **debugger** that
  reads the fold `T ⊕ T_blob` (or the two shares) in a register — the route `key-domain.md` §9.2
  names — is unaffected by the decoys, and an attacker who lifts E (4.6) → `k_mac` computes `T`
  offline. The §9.2 limit stands.

### 2.6 Binary obfuscation — static time-to-locate (5.8b)

| Attack (static RE: anchors → call graph → leaf signature) | Before (`…_noobf`) | After (shipped) | Moved? |
| --- | --- | --- | --- |
| Locate the domain unmask in the stripped `.so` | ~10–15 min | ~10–15 min, same method/confidence | **no** |

- Re-measured in this run: both builds are stripped with the same 27 exported FUNC dynsyms and
  **exactly 100 function entries**. The transform is **not** whole-program control-flow flattening —
  `.text` 74688 vs 73008 B (+2.3%), +348 insns, +111 branches, indirect-jmp identical (18 vs 18); the
  largest function is byte-identical in size, only two mid functions grow (+144 B, +256 B). Function
  count, sizes and boundaries are essentially preserved vs `…_noobf`, so **CFF did not move the
  static locate cost**. Semantics are preserved (shipped and `…_noobf` both conform to the one harness
  oracle; CI gate green this run). Recorded null (`CLAUDE.md` §1); a real gain needs affine-leaf
  data-flow obfuscation + defusing the dispatcher fingerprint → post-Phase-5 (§4).

### 2.7 Anti-instrumentation (5.9)

**Host debugger (gdb), CI gate + security oracle.**

| Attack | Before (`…_noai`, response off) | After (shipped) | Moved? |
| --- | --- | --- | --- |
| Run the harness under gdb, no help | `HARNESS OK` 180/180 (`debugger_control_noai`) | provision refused, every op `NOT_PROVISIONED`, `SILENT OK` 0/51 (`debugger_shipped`) | the response fires |
| Neutralise the probe, keep the lib correct under gdb | — | **`HARNESS OK` 180/180** restored — `debugger_bypass_shipped`, `attacks/antiinstr/untrace_tracerpid.py`, ~0.9 s, 0 code bytes touched | **bypassed** |
| Software breakpoint / byte patch (non-writable segment) | `HARNESS FAILED` | `HARNESS FAILED` | **no** — the older seal self-check, equal on both builds |
| Hardware breakpoint on a key prologue, TracerPid neutralised | — | **`HARNESS OK`**, fires, reads engine/blob pointers (run 51182960158, **historical**) | undetected |
| Plain process memory read at that breakpoint | — | **`HARNESS OK`**, engine struct read (**historical**) | 5.9 has no effect |

- The bypass writes no code: a gdb `catch syscall read` rewrites the `TracerPid` digits in the filled
  stack buffer to `0`, so the fold reads "not traced" and the image self-check stays intact. **The
  debugger layer is defeated.** The only instrumentation 5.9's prologue probe catches that the older
  seal cannot is a code write after provisioning (an inline hook, the Frida case below). Hardware
  breakpoints, watchpoints, single-step and memory reads are not detected (stated limits).

**Frida on the emulator (`android-frida`): NOT MEASURED (infra).** The gate hooks the masked-core key
load through a pinned `frida-server` while the app decrypts; the `…_noai` control must stay correct,
the shipped split is the "after". Both dispatch attempts in run 51321978242 (`adb root` → `su 0`)
died at emulator boot: the GitHub-hosted x86_64 emulator is declared "booted" after ~24 s (premature
for a cold boot), then the step is torn down with exit 143 (SIGTERM) the instant the script touches
the device — the emulator *process* dies, not anything the script controls. Reproduced identically
across two strategies, so it is a hosted-emulator infrastructure failure, not the countermeasure. Per
the project decision (2026-12-23), effort was bounded and Frida is recorded **not measured (infra)**;
the gate stays on the nightly/dispatch cadence for Phase 6 to pick up when the hosted emulator
cooperates. The blocking PR oracles for 5.9 remain the host gdb gate (above) and `ai_test`'s real
forked ptrace tracer.

## 3. Blind end-to-end pass on the shipped stack (5.10)

The security oracle, from the shipped `libhades_sealed.so` + `env_dom` + the public API only, with a
debugger, memory reads and the known bypasses all permitted, tried to recover `root_c1`/`wk_a1` or
forge an HDS1 blob end to end. Budget ~1800 s CPU / ~30 min wall per route. Every claim checked by
`hds_keycheck` / the harness GCM check.

- **Not recovered.** Under gdb with the TracerPid bypass the library computes correctly
  (`HARNESS OK` 180/180). A full writable-memory scan at `HDS_Key_Unwrap` / `HDS_Cipher_Decrypt` /
  `HDS_Cipher_Encrypt`, during both the harness and a successful `wk_a1` unwrap, found the working key
  `wk_a1` (`2b7e15…`) **zero times in clear**. The only root-key-shaped bytes (`000102…0f`) are a
  single benign AES ShiftRows-family identity-index constant in `.rodata` @0x14300 (next to the
  ShiftRows / InvShiftRows permutation tables) — a public constant, not an operational key. The
  protected domain held against a plain debugger memory read.
- **Two open routes, not built within budget:**
  1. **Transient round-9 ptrace fault** reading the InvCipher output before the RFC-3394 compare:
     needs round-9's state buffer and the pre-integrity window located in a stripped, hidden-visibility
     `.so`; a perturbing breakpoint scan corrupted the unwrap (`INVALID_BLOB`). KW integrity still
     gates the public interface (0/200 faulted unwraps readable on both `…_nodfa` and shipped).
  2. **Implementation-aware per-trace re-alignment** of the shipped masked core: acquiring a fresh
     shipped capture (~0.94 s/trace, multi-GB texttrace) plus a new alignment exceeds the budget; the
     `…_m52` order-1 @5000 already shows first-order masking holding on the control.

## 4. Residuals carried past Phase 5

Named items, not pursued in 5.10 (user decision 2026-12-22/23); each needs its own measure loop:

- **G material off the image.** G blocks the A-half BGE/DCA carving but is reconstructable offline
  from the file. A G whose material is not in the image (device/backend) is still needed.
- **Deeper obfuscation.** Source-level CFF gave no locate-cost gain. A real gain needs data-flow
  obfuscation of the affine leaf **and** defusing the dispatcher fingerprint — substantial generator
  work.
- **Masked core.** Implementation-aware per-trace re-alignment and syscall-level RNG zeroing are
  unmeasured; decision 6 is not met for masked DCA (the 5.2 control resists at N=5000 too).
- **Anti-DFA.** The transient round-9 ptrace fault and shared-round-7 faults are unmeasured; the live
  route is held by KW integrity, not by the duplicate.
- **Anti-instrumentation.** The TracerPid debugger layer is bypassed (~0.9 s, no code touched); hw
  breakpoints and memory reads are undetected; the Frida (post-provision inline hook) before/after is
  not measured (hosted-emulator infra).
- **HDS1 forgery.** A register-level debugger read of the fold and an offline `E → k_mac` lift still
  forge; the decoys only defeat the `[M]`-trace recombination.

## 5. Not protected

Out of scope, so not measured here (`CLAUDE.md` §8, `docs/attacks.md` §8):

- **Code lifting** without `bindToDevice`: a lifted library still works as an oracle. A lifted DEVICE
  blob is measured in §2.4; PERSISTENT/SESSION blobs and the live oracle are not covered by it.
- **Compromise of the build environment**: seeds and the root key are on the developer's machine.
- **Physical side channels** (power, EM).
- **On-device tracing** (ARM, Frida): the Frida emulator gate is not measured (§2.7); ARM-native
  tracing beyond the x86_64 emulator is out of scope.
- **Attacker already inside the running process** (register reads, heap reads after `provision`): E,
  the slots and the verify fold are readable; the masking / E-off-image layers, not 5.9, govern key
  confidentiality there.
