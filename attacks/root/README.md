# T1 BGE — attack on the plain Chow AES-128 decryption root

> **Phase 4 record.** The BGE, DCA and DFA sections below describe the 4.3/4.4 attacks on root v2
> (A half clear, `HDSE` carvable from the `.so`). Since Phase 5 the root carries the external
> encoding G on the A half (v3) and the anti-DFA duplicate (v4), and `HDSE` is no longer in the
> `.so`. The current numbers, each with its control, are in `docs/attack-report.md` §2.1. The live
> DFA section at the end is the 5.7 measurement.

Step 4.3 (`docs/attacks.md` §3, §7). Attacker-side, stdlib-only Python 3. The attack
reads only the compiled library and the published format (`docs/table-format.md`,
`docs/chow-math.md`); it does not read `runtime/` or `generator/` sources.

- `hades_tables.py` — deliverable #1, **table extraction** (reported separately,
  `docs/attacks.md` §3). Carves the `HDSR` blob out of a `.so` by magic + the
  `body_len` header field, parses the Chow tables, and exposes the per-column round
  evaluator. Also carves the embedded domain-encoding blob (`HDSE` v2 = the working-key
  encoding `E`), by magic or, if the magic was stripped, by a structural scan for the
  eight invertible affine byte maps. Works identically on the real target and the
  stage-A control.
- `bge.py` — the **BGE attack** and the orchestration (extract → BGE → candidate →
  `hds_keycheck` → `report.py`). Success is decided by `hds_keycheck`, never self-reported.

## Method

Billet–Gilbert–Ech-Chatbi (SAC 2004); the affine-equivalence core is the
Lepoint–Rivain–De Mulder–Roelse–Preneel (SAC 2013) refinement. The equivalent inverse
cipher keeps the `InvS → linear → XOR` round shape BGE targets (`chow-math.md` §12), so
within a round the 32×32 mixing bijection cancels and each state byte carries only a
byte-wise encoding.

1. **Phase 1 — strip output encodings to affine.** For a round column and output byte,
   vary two input bytes. The composed maps `y(·,b) ∘ y(·,a)⁻¹` form the conjugate
   translation group `{Q ∘ (⊕δ) ∘ Q⁻¹}`, an 8-dimensional GF(2) vector space under
   composition. Labelling it and choosing a linear isomorphism to GF(2)⁸ yields `λ` with
   `λ ∘ Q` affine. After Phase 1 each output byte is an affine image of
   `⊕_r IMC[k][r] · InvS(enc_r⁻¹(x_r) ⊕ key_r)`.
2. **Key byte oracle.** When a round's per-byte input encodings are **affine**, the
   S-box-stripped map `t ↦ f(InvSbox[t] ⊕ key)` is GF(2)-affine for exactly one `key`
   byte (the AES S-box has no nonzero input-translation self-equivalence), which is that
   key byte. Round 1 inputs are affine: identity on state bytes 0..7, the affine domain
   encoding `E` on 8..15. On the **stage-A control** the internal encodings are the
   identity, so round 2 is affine too (and `E`-free), giving all 16 bytes from the
   tables alone.
3. **Key schedule.** One full round key (`K₁₀` from round 1, or `K₉ = MixColumns(K′₁)`
   from stage-A round 2) is peeled; inverting the AES-128 key schedule yields the master.

## Which layer gave way (post-break)

- **Identity external encoding on bytes 0..7 — gave way.** The 8 key bytes whose round-1
  input is the raw ciphertext fall from the tables alone, with no `E` (pure BGE).
- **Domain encoding `E` folded onto bytes 8..15 — held against the tables alone.** Its
  per-byte output constant is an observational gauge BGE cannot pin from the round
  structure, so pure-table BGE recovers 8/16 bytes. Carving `E` from the binary's
  embedded `HDSE` blob (the T3 surface, step 4.6) is the intended route to the
  remaining 8 bytes, but on the shipped stage-C target that carve does not currently
  linearize them: the measured break is **8/16 bytes, no candidate master key**.
  Closing the E-folded half is follow-up work (step 4.6).
- **Internal encodings (8×8/32×32 mixing bijections, 4-bit nibble bijections) — gave
  way.** Phase 1 removes them exactly as the construction predicts (`chow-math.md` §7).

## Run

CI (`attacks` job, Linux). Build the Release sealed target and controls, configure
`attacks`, then run the two ctests (see `attacks/CMakeLists.txt` header for the build):

```
ctest --test-dir build/attacks -R root_bge --output-on-failure
#   root_bge_gate_stagea   GATE: BGE recovers root_c1 from libhades_sealed_stagea.so
#   root_bge_target_stagec RECORDED: BGE on libhades_sealed.so (non-gating)
```

Directly:

```
python3 attacks/root/bge.py --library <lib.so> \
        --keycheck <hds_keycheck> --report-py attacks/common/report.py \
        --out report.json --tools-env attacks/tools/pins.env [--gate]
# extraction only:
python3 attacks/root/hades_tables.py <lib.so|blob.hdsr>
```

Local self-test (optional, Windows/JVM): `./gradlew :generator:exportTestBlobs` writes
`generator/build/test-blobs/c1_stage{A,C}_seed*.hdsr` and `domain/d*.hdse`; concatenate a
stage-C blob with its `d*.hdse` to emulate a sealed `.so` and run `bge.py` against it.

## Budget / cost

Budget `cpu_s = 1800` (stage C), `600` (stage-A gate). Measured in CI (run 48431358526,
the authoritative source): extraction ≈ 0.18 s; BGE ≈ 5 s wall/CPU.
- **Stage A (gate):** full break — 16/16 bytes, master key recovered;
  `hds_keycheck root_c1 …` prints `KEY MATCH: root_c1`.
- **Stage C (recorded, non-gating):** 8/16 bytes (the identity-encoded half 0..7),
  no candidate master key — the E-folded half is not yet recovered.

---

# T1 DCA — Differential Computation Analysis on the Chow root

Step 4.4 (`docs/attacks.md` §3 row T1/DCA, §7 row 4.4). Bos–Hubain–Michiels–Teuwen,
CHES 2016. Attacker-side, stdlib-only Python 3 (`dca.py`). Reads only the compiled
library and the published format; `runtime/` and `generator/` are not read.

## How it was mounted

The driver's `unwrap <blob>` is Model A = AES-KW unwrap (RFC 3394 §2.2.2): `6n`
InvCipher_K block calls. For a 32-byte AES-128 blob the **first** block call decrypts
a 16-byte input fixed by the blob (first inner step `t = n·j+i = 18 = 0x12`):
`in[0..6]=blob[0..6]`, `in[7]=blob[7]⊕0x12`, `in[8..15]=blob[24..31]`. Attacker-chosen
blobs therefore give known, chosen ciphertexts to the root's first round — the known
data a DCA correlates against.

- **Capture.** TracerGrind wraps the whole driver process (one `unwrap` per process),
  `texttrace` renders the trace, and a CPA ranks the key bytes — the measured path for
  the shipped target (`capture_live`, best-effort). The deterministic engine, and the
  gate, use a **software computation trace of the extracted root** (the same table set
  the `.so` runs): DCA is a software side channel, so the white-box's own intermediates
  are a faithful trace (Bos et al. §II).
- **Model (`chow-math.md` §12).** A Tyi output byte `b` of table `j` is
  `IMC[b][j mod 4] · InvS(x ⊕ K')`. The CPA model for a guess `g` is the Hamming weight
  of that exact byte; on clear stage-A data the true key correlates 1.0.
- **Round 1** (model `InvS(in ⊕ k)`) pulls the 8 raw `K'_0 = K_10` bytes at positions
  0..7. **Round 2 is the E-free full key:** the round-1 output state is E-free, and on
  the stage-A control it is clear, so it is the round-2 known input. A chained CPA on
  the round-2 Tyi leak recovers all 16 bytes of `K'_1 = InvMixColumns(K_9)`; MixColumns
  then AES-128 key-schedule inversion give the master — never touching E. This mirrors
  the BGE gate's round-2 route.

## Which layer gave way (post-break)

- **Identity external encoding on bytes 0..7 — gave way.** Round-1 CPA ranks those 8
  `K'_0` bytes first.
- **Internal nibble/mixing encodings — gave way on stage A, held on stage C.** With
  identity internal encodings the round-2 clear-state route closes (16/16). On the
  shipped stage-C target the extracted-table outputs are nibble/MB-encoded, so the
  round-2 route does not linearise; round-1 CPA on the encoded outputs is the only live
  leak and does not by itself complete the master (recorded result).
- **Domain encoding `E` on bytes 8..15 — held against the tables alone.** The round-1
  E half needs `E`, masked in the sealed binary; recovering it is step 4.6.

## Run

CI (`attacks` job, Linux), after building the Release sealed target and controls:

```
ctest --test-dir build/attacks -R root_dca --output-on-failure
```

Directly (SCM tools from `attacks/tools/build-tools.sh`, at `--tools-dir` /
`$HADES_TOOLS_DIR`; the live path also needs `--driver <hades_driver>`):

```
python3 attacks/root/dca.py --library <lib.so> \
        --keycheck <hds_keycheck> --report-py attacks/common/report.py \
        --out report.json --tools-env attacks/tools/pins.env \
        [--tools-dir <built-tools-dir>] [--driver <hades_driver>] \
        [--budget-traces N] [--gate]
```

## Budget / cost

Budget `traces` (CI default 512; a validated self-test recovers the full master from a
synthetic stage-A root in 256), `cpu_s = 1800` (600 for the stage-A gate). The report
records traces-to-recover (smallest trace count at which all 16 round-2 bytes rank
first and `hds_keycheck` accepts the master), trace size and wall/CPU time.

- **Stage A (gate):** round-2 chained DCA recovers the master, E-free; `hds_keycheck
  root_c1 …` prints `KEY MATCH: root_c1`.
- **Stage C (recorded, non-gating):** encoded round outputs; no verified master from
  the extracted tables. The live TracerGrind path is attempted and its result recorded.

---

# T1 DFA — Differential Fault Analysis on the Chow root

Step 4.4 (`docs/attacks.md` §3 row T1/DFA, §7 row 4.4). JeanGrey/phoenixAES over the
published AES DFA (Piret–Quisquater, CHES 2003). Attacker-side Python 3 (`dfa.py`);
phoenixAES is the one pinned external tool, invoked never vendored.

## How it was mounted

The root is the AES-128 **inverse** cipher, written as the equivalent inverse cipher
(`chow-math.md` §3–4): nine Tyi rounds then the no-MixColumns final `T10`, whose last
key add `K'_10 = K_0` is the master. A last-round DFA on this decryption therefore
recovers the master directly (`phoenixAES(encrypt=False)`); the key schedule inverts
any round-key convention.

- **Fault model.** A transient one-byte fault at the input of round 9 (the last Tyi
  round) diffuses through one InvMixColumns into four round-9 output bytes, which the
  byte-wise `T10` maps to four output bytes — the clean Piret–Quisquater single-fault
  pattern (validated: every one-byte round-9 fault changes exactly 4 output bytes, and
  the unfaulted output equals the FIPS-197 C.1 plaintext). The fault is injected while
  re-executing the **extracted root** — the table-level analogue of patching a copy of
  the `.so` so one state byte is corrupted in one round. A persistent table-entry flip
  (the step-3.5 tamper mechanism) faults every block hitting that entry and gives no
  clean single-byte differential, so the DFA uses the transient state fault.
- **Why not the live driver.** `unwrap` returns a key handle or the 1-bit AES-KW
  integrity verdict (`ok` / `INVALID_BLOB`), never the root's plaintext (keys are
  opaque, `key-domain.md` §2 decision 2). phoenixAES needs byte-level faulty outputs,
  so the live interface yields no differential; a white-box fault attack reads the
  faulty plaintext by re-executing the computation it owns.
- **Solve.** phoenixAES peels the round key from the (reference, faulty…) output file;
  `master_candidates` key-schedule-inverts it and `hds_keycheck` decides.

## Which layer gave way (post-break)

- **No-MixColumns output (`T10`) bytes 0..7 — gave way.** The last-round DFA pulls the
  master bytes behind the clear half.
- **Domain encoding `E` on `T10` bytes 8..15 — held, and it bounds DFA here.** Each
  one-byte fault spreads one per column, so two of the four differential bytes land in
  the E-encoded half. Without a decodable `E` only 8 of 16 output bytes are clear and
  phoenixAES cannot close the other two columns: DFA stalls at 8/16, the master is not
  completed. Unlike DCA/BGE, DFA has no E-free full-key route on this construction: it is
  a last-round attack and the only no-MixColumns output half is E-encoded.

**Role in 4.4 (no DFA gate).** Because last-round DFA needs *both* a clean single-byte
state fault (identity internal encodings ⇒ stage A) *and* a decodable output (carvable
`E`), and no control has both (stage-A sealed masks `E`; the unsealed image keeps stage-C
encoded intermediates), DFA cannot meet the `docs/attacks.md` §7 "recover from stage A"
gate. So 4.4 gates on **DCA** and runs **DFA recorded, non-gating at both stages** to pin
the 8/16 bound; full DFA recovery depends on carving `E` and folds into step 4.6. This is
a measured property of the construction, not a strength claim (`CLAUDE.md` §1).

## Run

```
ctest --test-dir build/attacks -R root_dfa --output-on-failure
#   root_dfa_record_stagea   RECORDED: DFA on libhades_sealed_stagea.so (non-gating)
#   root_dfa_target_stagec   RECORDED: DFA on libhades_sealed.so       (non-gating)
python3 attacks/root/dfa.py --library <lib.so> \
        --keycheck <hds_keycheck> --report-py attacks/common/report.py \
        --out report.json --tools-env attacks/tools/pins.env \
        --tools-dir <built-tools-dir> [--budget-faults N]
```

`--gate` exists (exit non-zero on non-recovery) but 4.4 does not use it for DFA: no
control gives DFA a clean 16/16 recovery, so a DFA gate would always fail (see "Role in
4.4" above). DCA carries the gate.

## Budget / cost

Budget `faults` (CI default 200; a few dozen effective single-byte faults suffice for
phoenixAES; manual dispatch may raise it), `cpu_s = 1800`. The
report records faults used, effective faults (those changing the clear half) and
wall/CPU time. The authoritative numbers are whatever the attack ctests report in CI;
if phoenixAES cannot return a verified round key within budget on the shipped stage-C
target, that is the recorded result ("not recovered within N faults"), not a strength
claim.

---

# T1 DFA on the LIVE library — step 5.7 before/after (anti-DFA duplicate)

Step 5.7 (`docs/harden.md` §7). Attacker-side Python 3 (`dfa_live.py`); phoenixAES is the
one pinned external tool, invoked never vendored. Reads only the compiled libraries, the
public header, the driver and the published format.

Distinct from the 4.4 DFA (`dfa.py`): that one re-executes the **extracted** tables in an
emulator, so v4's duplicate `P'` and the contamination never enter its computation and its
number is identical on v3 and v4 *by construction*. 5.7 injects the fault into the **real
sealed `.so`** and runs the root with the shipped code — the only place the duplicate can act.

## The two builds

- `libhades_sealed_nodfa.so` — the **before**: the shipped library with the anti-DFA
  contamination switched off (`HADES_ROOT_CTL_NO_ANTIDFA`). Both root copies still run; the
  divergence is computed and then ignored, so a fault passes through.
- `libhades_sealed.so` — the **after**: contamination on.

On unfaulted input the two copies agree, so both builds compute the same function
(`driver_control_nodfa` = `HARNESS OK`).

## Method

For each of N faults: copy the `.so`, flip one random byte in a chosen root-table region
(`round9`, `t10` or the v4 `pprime` duplicate), try to re-seal with the 4.6 tooling
(`seal.py`), then drive the **live** library through `hades_driver` — provision the backend
domain envelope and unwrap the published `k_A1` Model A envelope — twice, recording whether
the output is deterministic. A faulted unwrap that still returns a handle is exported and
collected for phoenixAES.

## Which layer held (measured, not assumed)

- **KW integrity bounds the live surface.** The root runs only inside KW unwrap /
  `HDS_Engine_Provision`, whose RFC-3394 check rejects any faulted output before a handle or
  plaintext exists. The driver never returns the root's InvCipher plaintext (keys are opaque,
  `hds_engine.h`), so phoenixAES has nothing to analyse on either build.
- **The load-time self-check bounds persistent faults.** A table byte sits in a non-writable
  segment covered by the self-check (`M` over those segments; `D` over the KATs incl.
  `out_7 = Root''(y)`), so a patch yields a garbage domain and the unwrap fails — identically
  on both builds. **Re-seal is defeated on the shipped seal-v2 image** (step 5.4): `find_seal`
  cannot locate the seal slot `W` or the KAT input `y`, so no valid `W'` can be written. The
  campaign reports this per run (`resealed=0`).
- **Result:** neither build is recovered live; the two are indistinguishable through this
  surface. By the Decision-6 rule (`docs/attack-report.md` §1, `docs/attacks.md` §7) a shipped
  "not recovered" counts only if the control recovers in the same run, so this campaign is **not** a measured
  gain for the duplicate — the duplicate's effect is simply not observable through the public
  interface, where KW integrity already rejects a faulted Model-A unwrap. A fault read that
  bypasses integrity (a `ptrace` transient state fault plus a memory read of the plaintext at
  round 9) is the method that could tell the builds apart; it needs round-9 and the output
  buffer located in a stripped, hidden-visibility `.so` and was not achieved within budget.

## Run

```
ctest --test-dir build/attacks -R root_dfa_live --output-on-failure
#   root_dfa_live_control_nodfa   RECORDED: live DFA on libhades_sealed_nodfa.so (before)
#   root_dfa_live_target_shipped  RECORDED: live DFA on libhades_sealed.so       (after)
python3 attacks/root/dfa_live.py --library <lib.so> --driver <hades_driver> \
        --env-dom <env_dom.bin> --masked-script <masked.script> \
        --keycheck <hds_keycheck> [--region round9|t10|pprime] [--budget-faults N]
```

## Budget / cost

Budget `faults` (200 each build), `cpu_s = 1800`. The report records faults injected,
deterministic outputs, faulted unwraps that returned a handle, re-sealed copies, phoenixAES-
exploitable outputs and whether `hds_keycheck` accepted a master. Authoritative numbers come
from the ctest run.
