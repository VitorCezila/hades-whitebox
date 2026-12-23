# Attacks — Phase 4 plan (targets, harness, metrics per layer)

_Status: Phase 4 complete (4.7 closed it); as-built notes in §4. Last updated: 2026-12-18. The
harness, decision 6 and the report format carry into Phase 5, whose controls and re-runs are in
`harden.md` §1, §11 and `attack-report.md` v2._

This is the specification for Phase 4 of the roadmap (`design.md` §10): an `attacks/` suite run
against the Phase 1–3 artifacts. Phase 4 is done when **a report gives the attack cost per layer**.
Phase 4 comes before hardening on purpose: every Phase 5 countermeasure needs a "before" number.
Each sub-step listed in `PROGRESS.md` implements one section here and closes with the oracle in §7.
If code and this document disagree, one of them is a bug; if this document and `design.md`
disagree, `design.md` wins.

**No security claim is made here, and Phase 4 makes none either.** A recovered key is a measured
break. A key that isn't recovered is a measured cost ("not recovered within budget N"), never
evidence of strength (`CLAUDE.md` §1).

---

## 1. Decisions this plan rests on

Taken on 2026-12-08:

1. **Adversarial separation** (`CLAUDE.md` §5). The `wbc-attacker` agent writes and runs the
   attack code of every sub-step from 4.3 on. It works from the public interface (`runtime/include`,
   the Kotlin API) and the compiled library. The main assistant writes only the harness plumbing:
   the target build, the driver, the CI job and the report format (§4). It never briefs the agent
   on countermeasure internals. The agent may read `runtime/` and `generator/` only *after* a
   break, to explain why it worked (its own definition).
2. **Targets, in order** (one PR each, §7):
   1. the Chow root;
   2. the masked working-key core;
   3. E lifting and re-sealing;
   4. the HDS1 verify oracle.
3. **Tooling.** Trace capture, correlation analysis and fault analysis use the Side-Channel Marvels
   tools: TracerGrind (Valgrind), Daredevil and JeanGrey. They are fetched in a Linux CI job at
   commits pinned in the workflow, never vendored (they are GPL; the repo only invokes them). Intel
   PIN (TracerPIN) isn't used, because it is proprietary. The BGE attack and the E, seal and HDS1
   measurements are written under `attacks/`.
4. **Example secrets only.** Every target is built from published example keys (FIPS-197 C.1 and
   the `ExampleSeeds`/`ExampleDataSeeds` already used by the tests). No real key or seed enters
   `attacks/`, its fixtures, its logs or CI (`CLAUDE.md` §2).
5. **The measured build is the shipped configuration.** That is the stripped, non-sanitized host
   shared library built like the NDK one (`-fvisibility=hidden`, `-z text`, sealed): the
   `hades_sealed` target of `runtime/CMakeLists.txt` in a Release configuration. ASan/Debug builds
   carry source paths and global names that turn the search into a lookup (`android.md` §5.4), so
   no number is taken on them. The plain build is measured first; the code-seed variants s1..s3
   show whether a number depends on the seed.
6. **Every number names its configuration** (`design.md` §8): commit, build flags, code seed,
   target, attack, tool commits and budget.

## 2. Artifacts under test

The "expected" column restates hypotheses the earlier plans already wrote down. Phase 4 tests
them; it doesn't adopt them.

| # | Artifact | Spec | Asset (`design.md` §2) | Expected (hypothesis, source) |
| --- | --- | --- | --- | --- |
| T1 | White-box root v2 (plain Chow, identity external encodings on bytes 0..7, E folded on 8..15) | `chow-math.md` §5–§8, `key-domain.md` §4 | Root key | Falls to BGE and DCA (`chow-math.md` §12) |
| T2 | Masked AES-128/256 core over ê (first order, one mask pair per invocation, S-box table recomputation) | `key-domain.md` §5 | Working keys | Falls to second-order and collision analysis (`key-domain.md` §5.2) |
| T3 | Domain encoding E and the seal W | `key-domain.md` §3, `android.md` §5 | Build encoding; runtime integrity | E statically rebuildable from the untouched `.so`; re-sealing costs hours (`android.md` §5.4, step 3.5 review) |
| T4 | HDS1 import verify | `key-domain.md` §9.2 | Working keys (forgery) | `T ⊕ T_blob` readable under a debugger (`key-domain.md` §9.2) |

## 3. Attack catalogue

Each entry gives the published reference, what counts as success, and the metric. How to mount
the attack is the `wbc-attacker`'s work in the sub-step (decision 1); this plan doesn't prescribe
it.

| Target | Attack | Reference | Success | Metric |
| --- | --- | --- | --- | --- |
| T1 | BGE | Billet, Gilbert, Ech-Chatbi, SAC 2004; improved by Lepoint, Rivain, De Mulder, Roelse, Preneel, SAC 2013 | Recovered root key == FIPS-197 C.1 key, byte for byte | Wall-clock and CPU time from the extracted tables to the key; the table extraction is reported separately |
| T1 | DCA | Bos, Hubain, Michiels, Teuwen, CHES 2016 | Same | Number of traces to rank the correct key first for all 16 bytes; trace size; total time |
| T1 | DFA | The JeanGrey/phoenixAES analysis of the published AES DFA literature (cited in the sub-step) | Same | Number of faulted executions; total time |
| T2 | DCA (first order, then higher order if first order fails) | Bos et al. 2016; the masking-literature references of `key-domain.md` §12 | Recovered working key == the example key under test | Traces to recovery per order; total time |
| T3 | E rebuild and re-seal | `android.md` §5.4 | Rebuilt E decodes a fixture ê to its published example key; a patched and re-sealed library passes its KATs | Analyst time and CPU time, with and without running the library |
| T4 | Forgery-oracle measurement | `key-domain.md` §9.2 | A blob that wasn't issued by the generator imports | Queries and time per forged blob |

- **Success is checked, never self-reported.** The harness compares the attack's output with the
  published example key (or, for T3/T4, runs the import/decrypt check). A claimed recovery that
  doesn't match counts as "not recovered".
- **Budget.** Each attack has a budget, fixed in its sub-step before the run (traces, faults,
  CPU-hours). Exceeding it ends the run with "not recovered within N". CI runs a bounded budget on
  every pull request, every push to `main` and nightly; a larger budget runs on manual dispatch, and
  its result is recorded the same way. The 4.5 live tracing (~50 min) is left out only when no changed
  file can reach the measured library, the driver or the attack code
  (`.github/scripts/masked-dca-needed.sh`); the nightly run never leaves it out.
- **The clear A half** (open question): T1's sub-steps report separately whether the identity
  encoding on root bytes 0..7 is what the attack uses.
- **MB block rank** (open question, `chow-math.md` §6): T1's BGE sub-step records whether the
  uniform GL(32,2) sampling changes its cost compared with the published figures.

## 4. Harness

- **Layout:**
  - `attacks/common/`: the target driver, the report writer and the key check;
  - `attacks/root/`, `attacks/masked/`, `attacks/domain/`, `attacks/hds1/`: one per target.
- **Target driver.** A small host program that `dlopen`s the measured library and calls only the
  public C API (`HDS_Engine_Init`, `HDS_Key_Unwrap`, `HDS_Key_Import`, `HDS_Cipher_*`). It reads
  its input from stdin or a file, so a tracer can wrap it. It's the attacker's only entry point;
  the internal Phase 2 init stays unexported.
- **Controls.** The deliberately weakened builds used by §7: stage A tables (no internal
  encodings), the `hades_sealed_th` zero-mask RNG hook, and the pre-seal `libhades_unsealed.so`.
  They are built only in the `attacks` job and never shipped.
- **Report format.**
  - One JSON object per run: target, attack, configuration (§1 decision 6), budget, result
    (`recovered` / `not_recovered`), cost fields and the CI run id.
  - One summary line per run, in the `PROGRESS.md` style.
- **CI job `attacks`** (Linux):
  - builds the generator launcher, the example inputs and the Release `hades_sealed`;
  - fetches TracerGrind, Daredevil and JeanGrey at pinned commits, and fails if a commit doesn't
    match;
  - runs each attack within its CI budget and uploads the JSON reports as artifacts.
- **As built in 4.2** (2026-12-09):
  - Driver commands and output format: header of `attacks/common/driver.c`. The zero-mask switch
    (`--test-rng zero`) only works with the hooks library; the shipped library doesn't export the hook.
  - Stage A control: `generator embed --test-stage A`, used only under `HADES_ATTACK_CONTROLS=ON`.
    The build plugin never passes it, and the default embed refuses a stage A blob.
  - G-off control (Phase 5, 5.3): `generator embed --test-ext g-identity` builds
    `libhades_sealed_gid.so`, the shipped library with the root external encoding G forced to the
    identity — the "before" for BGE/DCA on the root A half (`harden.md` §1 decision 5, §11 row 5.3).
    Also `HADES_ATTACK_CONTROLS=ON` only; the build plugin never passes it.
  - Tool pins: `attacks/tools/pins.env`. Tracer's Valgrind patches stop at 3.15.0, whose configure
    rejects the runners' glibc. `build-tools.sh` applies the same three edits as
    `valgrind-3.15.0.diff` to Valgrind 3.24.0, whose tarball is pinned by SHA-256.
  - Report writer: `attacks/common/report.py` (schema `hades-attack-report/1`). It stores a candidate
    only when the check accepted it.
- **As built in 4.5** (2026-12-11, `attacks/masked/`):
  - The masked core has no static tables (masks are drawn per invocation), so the attack traces
    live decrypt runs: one chosen-IV, wrong-tag `decrypt` per TracerGrind process enciphers the
    IV-dependent `CIPH_K(J0)` block under verify-then-decrypt. The working-key target is the
    FIPS-197 A.1 key `wk_a1` (a new `hds_keycheck` name), set up by `harness_selftest gen-masked`.
  - The capture is bounded (deadline = `acq_budget_frac`·`budget_cpu_s`) and memory-bounded: the
    texttrace is read from the END (`--tail-bytes`, the IV-dependent J0 block is the last AES),
    occurrences counted from EOF so alignment holds, keeping only the last `--seg-cap` byte-access
    samples. Traces are address-indexed by `(INS_ADDRESS, occurrence, channel)`.
  - Two channels per record — the loaded DATA value and the access ADDRESS low byte (the table
    index) — scored on separate CPA models (`SBOX[in⊕g]` on DATA, `in⊕g` on ADDRESS); Phase B
    recovers the fixed J0 counter bytes from the round-1 MixColumns output. A tie goes to DATA: a table
    base near 0x80 also gives `k ⊕ 0x80` a perfect ADDRESS score (`masked/selftest.py`, offline).
  - The 4.5 ctests carry the `needs_tools` label and run in a dedicated CI step after the tool
    build (live tracing is mandatory — there is no offline route). The gate's zero-mask capture is
    cached and reused by the shuffled negative control.
- **As built in 4.6** (2026-12-16, `attacks/domain/`):
  - `seal.py` reconstructs the seal and `E` **offline from the untouched file** — no tracer, no
    running the library — so it runs in the main tool-free ctest step (`-LE needs_tools`), not the
    `needs_tools` lane. `M` = HMAC over the non-writable `PT_LOAD` segments; `D` = SHA-256 of the
    KAT outputs (KATs 1–6 the published vectors, KAT 7 a forward eval of the embedded root tables,
    reusing `attacks/root/hades_tables.py`); `HDSE = W ⊕ KDF(M‖D)`.
  - `k_sc`, `y` and `W` are pinned **jointly** by one HDSE-magic oracle: a candidate `(k_sc, y)` is
    kept only when the 176-byte writable window XORs to a well-formed HDSE (magic + version 2 +
    invertible `E`). This both bounds the search and rejects the clear self-test domain `E_st`
    (a decoy present in both images). No clear-`E` carve, no code-seed shortcut, no stored `Root'(y)`.
  - The gate `domain_seal_rebuild_target` decodes a published HDS1 fixture ê with the rebuilt `E⁻¹`
    (`hds_keycheck`), then patches one inert byte in an inter-section padding gap of a non-writable
    segment (excluding the ELF header/phdr/shdr tables, the HDSR body, `k_sc`, `y`, `W`) and
    re-seals: the patched-not-resealed copy is driven silent (`SILENT OK`), the re-sealed copy
    passes the harness (`HARNESS OK`). The negative control `domain_seal_negctl_unsealed` detects
    the pre-seal marker first and prints `COST COLLAPSED` without reconstruction or decode.
    (Retired in step 6.3: seal v3 writes nothing into the library, so no pre-seal image exists.)
- **Step 6.3 (2026-12-23), inputs only:** the root moved into the root bundle (`product.md` §4).
  The driver loads `lib<t>.hdsb` (or `--bundle`); the table-carving attacks remove the bundle mask
  with the build's `lib<t>.pkg` (`hades_tables.read_target`, **assisted unmask**, the same exposure
  as the earlier root in `.rodata`); `dfa_live.py` faults bundle-body bytes. The real offline unmask
  and the re-measured numbers are step 6.10.
- **As built in 4.7** (2026-12-18, `attacks/hds1/`):
  - `forge.py` measures the HDS1 import-verify forgery oracle (T4). The verify's fold
    `(t0 ⊕ T_blob) ⊕ t1 = T ⊕ T_blob` is register-only, so TracerGrind's `[M]` channel (memory
    accesses, not registers) can't read it — the first gate run proved it (`0/16` fold bytes, only
    the submitted-tag echo). Instead the attack reads the two Boolean CMAC shares `t0`, `t1` from the
    `[M]` trace and **recombines** them (`t0 ⊕ t1 = T`): it pairs two buffer groups whose per-byte
    values XOR to a constant across the live imports (neither an echo), giving a ranked candidate
    list, and the engine selects the real tag — all candidates imported in one driver process, one
    returns `ok`. So it needs the pinned tools and the driver (`HADES_TOOLS_DIR`/`HADES_DRIVER`) and
    carries the `needs_tools` label, like 4.5. The forged blob is a published fixture ê with its
    usage byte changed (never issued by the generator); ê still decodes to `root_c1`, so the import
    is confirmed by a reference GCM check (`harness_selftest`), never by extracting key bytes.
  - The gate `hds1_forge_gate` (`needs_tools`, run after the tool build) recovers the tag and the
    forged blob imports + GCM-verifies (`FORGERY ACCEPTED`). The negative control
    `hds1_forge_negctl_noracle` is tool-free (no tracer): the same blob with a guessed tag is
    rejected (`INVALID_BLOB`, no slot), so it runs in the main `-LE needs_tools` step. A tool-free
    `hds1_forge_selftest` validates the share-recombination math against a synthetic trace (and
    guards against the register-only regression) without a tracer.
- **What turns CI red.** A harness error, a failed key check *on a control* (§7), or a tool fetch
  mismatch. A real target that isn't recovered is a recorded result, not a failure. A real target
  that *is* recovered is also a recorded result: Phase 4 expects breaks.

## 5. Metrics per layer and the report

- `docs/attack-report.md` is the Phase 4 deliverable: one row per (target × attack × configuration)
  with the cost, the CI run and the commit. It also states the "not protected" list of
  `CLAUDE.md` §8. It is rewritten per release, not appended.
- `PROGRESS.md` "Latest numbers" keeps the latest value per row. Its existing placeholders (BGE on
  the plain Chow root, DCA traces to recover the root key, DCA on the masked working-key core) are
  filled by 4.3–4.5.
- The `design.md` §9 metrics that aren't attack costs (latency, size) are out of this plan
  (Phase 6), except that the size of the measured library is recorded with each run.

## 6. Open questions settled by Phase 4

| `PROGRESS.md` open question | Settled by |
| --- | --- |
| Root A half: how much the clear A exposes to BGE on round 1 | 4.3 (and 4.4 for DCA/DFA) |
| HDS1 verify `T ⊕ T_blob` forgery oracle, next to E lifting | 4.7 |
| Seal: E rebuild offline and the re-seal cost, on a stripped non-ASan build | 4.6 |
| Mixing bijections: full-rank 4×4 sub-blocks in MB | 4.3 records the measured cost; Phase 5 decides |

The NDK and JNI-mutex questions stay open for Phase 6.

## 7. Oracles per sub-step

Each sub-step is one PR. An attack's result on the real target counts only after the same attack
**recovers the key from its weakened control** in the same CI run. This proves the attack and the
key check can succeed, so a "not recovered" on the target means something.

| # | Sub-step | Oracle | Negative control |
| --- | --- | --- | --- |
| 4.2 | Harness: Release `hades_sealed` target, driver, control builds, `attacks` CI job with pinned tools, report format, `docs/attack-report.md` skeleton (plumbing, no attack code) | The driver through the shipped library decrypts the FIPS-197 C.1 Model A envelope and a CAVP GCM case; the pinned tools build; the key check accepts the example key | The key check rejects a key with one flipped bit; a wrong tool commit fails the job |
| 4.3 | T1: BGE (`wbc-attacker`) | Recovered key matches C.1 | BGE recovers the key from stage A tables |
| 4.4 | T1: DCA and DFA (`wbc-attacker`) | Same | Each attack recovers the key from stage A tables |
| 4.5 | T2: DCA on the masked core (`wbc-attacker`) | Recovered working key matches the example key | First-order DCA recovers it under the zero-mask RNG hook |
| 4.6 | T3: E rebuild and re-seal (`wbc-attacker`) | Rebuilt E decodes a fixture ê to its published key; the patched + re-sealed library passes its KATs | Against the pre-seal image the measured cost collapses (no seal to undo) |
| 4.7 | T4: HDS1 forgery oracle (`wbc-attacker`); **Phase 4 close:** `docs/attack-report.md` complete | A forged blob imports and decrypts its GCM check | The forged blob is rejected by an unmodified engine when the oracle step is skipped |

- 4.3–4.7 also go through the `vector-check` agent if they touch the runtime or the generator (they
  shouldn't: attacks only read the build).
- Each sub-step's commit carries an `Attack:` trailer (`docs/git-conventions.md`) with the measured
  number. There is no "before" in Phase 4: the number is the baseline for Phase 5.

## 8. Not covered (explicit)

- **On-device tracing.** Phase 4 traces the x86-64 host build. ARM `.so` emulation (e.g. QEMU-based
  tracing) and on-device Frida runs are left for Phase 5, where `bindToDevice` and
  anti-instrumentation are measured. (As run: `bindToDevice` was measured; the Frida emulator gate
  was not, because of hosted-emulator infra, `attack-report.md` §2.7.)
- Physical side channels (power, EM): out of scope (`design.md` §2).
- Code lifting as a "break": out of scope; only `bindToDevice` mitigates it (`design.md` §11).
- Countermeasures of any kind (Phase 5).
- Intel PIN / TracerPIN (decision 3).
- Latency and APK size benchmarks (Phase 6).

## 9. References

- O. Billet, H. Gilbert, C. Ech-Chatbi. _Cryptanalysis of a White Box AES Implementation_. SAC 2004.
- T. Lepoint, M. Rivain, Y. De Mulder, P. Roelse, B. Preneel. _Two Attacks on a White-Box AES
  Implementation_. SAC 2013.
- J. W. Bos, C. Hubain, W. Michiels, P. Teuwen. _Differential Computation Analysis: Hiding Your
  White-Box Designs is Not Enough_. CHES 2016.
- Side-Channel Marvels (https://github.com/SideChannelMarvels): Tracer, Daredevil, Deadpool,
  JeanGrey.
- CHES WhibOx contests (https://whibox.io/contests/): the external reference for "hard".
- `docs/design.md` §2, §8–§11; `docs/chow-math.md` §6, §12; `docs/key-domain.md` §3–§5, §9.2,
  §11; `docs/android.md` §5.4; `docs/git-conventions.md`.
