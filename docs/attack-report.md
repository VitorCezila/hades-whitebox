# Attack report — Phase 4

_Status: Phase 4 complete. Steps 4.3 (BGE), 4.4 (DCA, DFA) on the root, 4.5 (DCA on the masked
working-key core), 4.6 (E rebuild + re-seal, T3) and 4.7 (HDS1 forgery oracle, T4) measured.
Phase 5 in progress: 5.3 (root external encoding G on the A half), 5.4 (domain off the image) and
5.5 (`bindToDevice`, code lifting of an exported blob), 5.6 (masking), 5.7 (anti-DFA
redundancy), 5.8a (HDS1 verify decoys), 5.8b (source-level obfuscation — no measured locate-cost
gain) and 5.9 (anti-instrumentation — host debugger layer bypassed, Frida measurement pending), all
measured in §5. Rewritten per release, not appended (`docs/attacks.md` §5)._

This report gives the measured cost of each attack on each layer of Hades. **It makes no security
claim.** A recovered key is a measured break. A key that isn't recovered is a measured cost ("not
recovered within budget N"), never evidence of strength (`CLAUDE.md` §1). White-box cryptography
is obfuscation that raises the cost of an attack. It is not a guarantee.

## 1. Configuration measured

Every number names its configuration (`docs/attacks.md` §1 decision 6). Unless a row says
otherwise:

| Field | Value |
| --- | --- |
| Library | `libhades_sealed.so`, `runtime/` Release (no sanitizer), `-fvisibility=hidden`, `-z text`, stripped, sealed |
| Platform | x86-64 Linux host (GitHub `ubuntu-latest`); not the Android `.so` (§4) |
| Secrets | EXAMPLE only: FIPS-197 C.1 root key, `ExampleDataSeeds` 1, `ExampleSeeds` code seed s1 |
| Code seed | plain constants and symbols, unless the row names s1..s3 |
| Tools | `attacks/tools/pins.env`: Tracer (TracerGrind, texttrace), Daredevil, JeanGrey at pinned commits; Valgrind 3.24.0 |
| Entry point | `attacks/common/driver.c`: public C API only, through `dlopen` |
| Success | checked by `hds_keycheck` (or the T3/T4 import/decrypt check), never self-reported |

## 2. Results

One row per (target × attack × configuration). Each row counts only if, in the same CI run, the same
attack recovered the key from its weakened control (`docs/attacks.md` §7).

| Target | Attack | Config | Control recovered? | Result | Cost | Budget | CI run | Commit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 root | BGE | plain | yes: stage A 16/16, `root_c1` KEY MATCH (7.0 s CPU) | **partial**: 8/16 key bytes (state bytes 0..7), no candidate key; not recovered | extract 0.25 s + BGE 7.0 s CPU | cpu_s 1800 | [48436900701](https://github.com/VitorCezila/hades-whitebox/actions/runs/48436900701) | `98a5ce8` |
| T1 root | DCA | plain | yes: stage A 16/16, `root_c1` KEY MATCH, 32 traces (7.0 s CPU) | **not recovered** on stage C: the round-1 CPA ranks 8 A-half candidates but 0 are correct (verified vs K10 in §5); real recovery is only the stage-A round-2 gate | gate 32 traces; stage C 512 traces, 9.5 s CPU | traces 512 / cpu_s 1800 | [48451695589](https://github.com/VitorCezila/hades-whitebox/actions/runs/48451695589) | `58e8f52` |
| T1 root | DFA | plain | no control recovers (E-bound, see note) | not recovered: phoenixAES ran, 200 faults all effective in the clear half, bounded to 8/16 by E | ~1 s solve + 0.13 s extract | faults 200 / cpu_s 1800 | [48451695589](https://github.com/VitorCezila/hades-whitebox/actions/runs/48451695589) | `58e8f52` |
| T2 masked core | DCA, first order | plain | yes: zero-mask `libhades_sealed_th.so`, `wk_a1` KEY MATCH 16/16, 48 traces (pos 0..11 via address/data S-box channel, 12..15 via MixColumns) | **not recovered**: masked `libhades_sealed.so`, no candidate; acquisition-bound (31 traces, fewer than the 48 the unmasked gate used), so this does not measure the mask | gate 48 traces (acq 1728 s + 161 s CPU); target 31 traces, 115 s CPU | traces 5000 / cpu_s 1800 | [48799933272](https://github.com/VitorCezila/hades-whitebox/actions/runs/48799933272) | `b838623` |
| T2 masked core | DCA, higher order | plain | (order-1 gate above) | **not recovered**: masked `libhades_sealed.so`, order-2 centred-product on bytes 0..11 only, no candidate; acquisition-bound, as above | 31 traces, 244 s CPU | traces 5000 / cpu_s 2400 | [48799933272](https://github.com/VitorCezila/hades-whitebox/actions/runs/48799933272) | `b838623` |
| T3 E + seal | E rebuild, re-seal | plain | n/a (break is on the target); pre-seal `libhades_unsealed.so`: `COST COLLAPSED` (marker present, no reconstruction) | **recovered**: E rebuilt offline from the untouched sealed `.so`, decodes a fixture ê → `root_c1` KEY MATCH; a code-patched copy re-sealed with `W'=HDSE⊕KDF(M'‖D)` passes its KATs (HARNESS OK) while patched-not-resealed is silent (SILENT OK) | offline_cpu_s 67.56 (joint HDSE-magic oracle) + reseal 0.004 s; analyst ≈ 1–3 days offline / minutes with one debugger run (§5.4) | cpu_s 1800 | [49867204885](https://github.com/VitorCezila/hades-whitebox/actions/runs/49867204885) | `24ec705` |
| T4 HDS1 verify | forgery oracle | plain | n/a (break is on the target); negative control `hds1_forge_negctl_noracle`: the same forged blob with the oracle step skipped (guessed tag) → `INVALID_BLOB`, no slot | **recovered**: a generator-never-issued HDS1 blob (a published fixture ê with the usage byte changed, `0x3f`→`0x06`) imported and GCM-verified live under `root_c1` (FORGERY ACCEPTED), by recombining the two masked AES-CMAC tag shares `t0`,`t1` (`t0⊕t1 = T`) read from the `[M]` trace. This is the Phase-4 baseline and the 5.8a **before**, now re-pointed onto the `libhades_sealed_nodecoy` control; after 5.8a the shipped library resists (§ 5.8) | 1 memory observation of the shares per blob (a debugger reads them in one run); 6 live TracerGrind imports only disambiguate the trace columns (118 candidate tags, 1 imported); wall_s 208, cpu_s 16.1, trace_bytes 2.70 GB | cpu_s 600, queries 6 | [50144852209](https://github.com/VitorCezila/hades-whitebox/actions/runs/50144852209) | `83acfac` |

Controls (`docs/attacks.md` §4): stage A tables (`libhades_sealed_stagea.so`), zero-mask RNG
(`libhades_sealed_th.so` with `--test-rng zero`), pre-seal image (`libhades_unsealed.so`).

Where it gave way (4.3, `attacks/root/README.md`): the internal encodings (mixing bijections, nibble
bijections) fall to BGE's phase 1 as the construction predicts. The identity external encoding on
bytes 0..7 then gives those 8 key bytes. The domain encoding E on bytes 8..15 held against the
tables alone. Carving E from the embedded HDSE did not linearize that half within BGE's phase 1 on
this target (a limit of that route, not of E); step 4.6 confirms E itself is rebuildable offline.
That is a measured partial break, not evidence of strength.

Where it gave way (4.4, `attacks/root/README.md`): **DCA** confirms the pipeline on the control but
does **not** reach BGE's verified 8/16 on stage C. On stage A its round-2 route is E-free, so all 16
bytes rank first in 32 traces and the master is key-checked (the gate). On the shipped stage-C target
the round-1 offline CPA correlates against internally-encoded Tyi output bytes: it still ranks 8
A-half candidates (the `raw_half` diagnostic), but those candidates are **wrong** — verified against
the true K10 in §5, 0/8 are correct. (The earlier reading of this row as "8/16 bytes, clear half"
was that unverified `raw_half` count, now corrected; DCA's only verified recovery is the stage-A
gate.) **DFA** is strictly weaker here and has *no* full-recovery control: a last-round attack
reads the output, and the E-encoded half (bytes 8..15) is never stripped by any stage, so phoenixAES
— which genuinely ran (200 faults, all effective in the clear half) — only ever sees 8 clear output
bytes and cannot complete a round key (0/16 on both stage A and stage C). Its "not recovered" is
anchored not by a §7 control (none can exist for last-round DFA on this construction) but by the
independent BGE/DCA 8/16 wall and the offline validation that the fault→master pipeline closes when
fed a full round key. Full DFA recovery depends on carving E (step 4.6). No evidence of strength.

Not settled (4.5, T2, `attacks/masked/README.md`): **DCA on the masked working-key core**. The
attack is proven on the control — against the zero-mask `libhades_sealed_th.so` (`--test-rng zero`,
an unmasked AES) first-order DCA recovers the whole working key `wk_a1` (FIPS-197 A.1) byte for
byte, 16/16 at correlation +1.000 in 48 live TracerGrind traces: a chosen-IV decrypt enciphers the
IV-dependent `CIPH_K(J0)` block, and a signed CPA scores the round-1 S-box on two channels (the
loaded value `SBOX[in⊕k]` and the table-index low byte of the access address `in⊕k`), positions
0..11 via the address/data channel and the fixed J0 counter bytes 12..15 via the round-1 MixColumns
output. The shuffled negative control does not recover, so the recovery tracks the right inputs.
Against the shipped masked `libhades_sealed.so` the same first-order attack **does not recover**
from the 31 traces it captured before its time budget ran out, and the **second-order** centred-
product variant, on the same 31 traces and bytes 0..11 only, does not recover either (the
5000-trace budget is a nominal cap). The gate's 48 traces are the **capture cap** set for it
(`--cap-traces 48`), not a minimum the unmasked attack needs — so the masked core resisting 31
traces while the unmasked attack recovers within that cap is at most a **weak indication that the
mask raises the bar, not a measured cost**. 4.5 proves the attack pipeline, not the cost of the
masking (`key-domain.md` §5.2); a Phase-5 baseline needs a cheaper or longer acquisition (thousands
of traces) before the number means anything.

Where it gave way (4.6, T3, `attacks/domain/README.md`): **E rebuild and re-seal**, exactly as the
step-3.5 review predicted (`docs/android.md` §5.4). The domain encoding `E` is reconstructed
**offline from the untouched sealed `.so`**, with no tracer and without running the library: `M` is
the HMAC over the non-writable `PT_LOAD` segments, `D` is the SHA-256 of the KAT outputs (KATs 1–6
the published vectors, KAT 7 a forward evaluation of the embedded root tables), and
`HDSE = W ⊕ KDF(M‖D)`. `k_sc`, `y` and `W` are pinned jointly by a single HDSE-magic oracle: a
candidate `(k_sc, y)` is accepted only when the 176-byte writable window XORs to a well-formed HDSE
(`"HDSE"` + version 2 + a valid `E`), so the oracle confirms all of `k_sc`, `y`, `W` and `E` at
once and ignores the clear self-test domain `E_st` decoy. The rebuilt `E⁻¹` decodes a published HDS1
fixture ê to its clear key (`root_c1`, KEY MATCH). The integrity check is then defeated: a copy with
one inert byte flipped in an inter-section padding gap of a non-writable segment goes silent when
driven as-is (the stale `W` unmasks a garbage `E` — SILENT OK), and runs normally once re-sealed
with `W' = HDSE ⊕ KDF(M'‖D)` (HARNESS OK). The whole reconstruction is 67.56 s of
CPU; re-sealing adds one HMAC + KDF (0.004 s). The seal is obfuscation of the integrity check, not a
MAC against a reverse engineer. The §7 negative control confirms the measurement: against the
pre-seal image (`libhades_unsealed.so`) the marker is still present, so the seal slot is located
trivially and there is no applied seal to reverse — the cost collapses (`COST COLLAPSED`). This also
answers the root's held half (4.3/4.4): the E-encoded bytes 8..15 rested on `E` alone, and `E` is
liftable — Phase 5 must add an external encoding whose material is not in the image (`bindToDevice`
or a backend secret), since nothing in the shipped file can stay secret from a static analyst. 4.6
measures the cost; it does not re-run BGE to complete the root key (out of scope here).

Where it gave way (4.7, T4, `attacks/hds1/README.md`): **the HDS1 import-verify forgery oracle**,
the predicted `key-domain.md` §9.2 limit, but not by the route that section's one-liner suggests.
The verify folds `(t0 ⊕ T_blob) ⊕ t1 = T ⊕ T_blob` into a single OR with no early exit; `T ⊕ T_blob`
is the unmasked value a **debugger** reads in a register to learn the tag `T` of any blob. Under the
suite's tooling that register value is not available — TracerGrind's `[M]` channel records memory
accesses, not registers (the first gate run confirmed it: `0/16` fold bytes recovered, only the echo
of the submitted tag). What memory *does* hold at the compare are the two Boolean shares `t0`, `t1`
of the masked AES-CMAC tag, with `t0 ⊕ t1 = T` within one run. So the attack **recombines the
shares**: it pairs two `[M]` buffer groups whose per-byte values XOR to a constant across 6 live
imports (neither an echo), yielding a ranked list of 118 candidate tags, and the engine itself
selects the real one — all candidates are imported in one driver process and exactly one returns
`ok`. The forged blob is a published fixture ê with its usage byte changed (`0x3f`→`0x06`), a blob
the generator never issued; with the recovered tag it imports and its live GCM output verifies
against the reference under `root_c1` (FORGERY ACCEPTED). The §7 negative control
(`hds1_forge_negctl_noracle`) submits the same blob with a guessed tag and no memory read: the
unmodified engine rejects it (`INVALID_BLOB`, no slot). The information cost is **one observation of
the shares per forged blob** (a debugger reads them in one run); the 6 traced imports only
disambiguate the trace columns (wall 208 s, CPU 16 s, 2.70 GB per trace is the pipeline cost, not
the oracle's). As `key-domain.md` §9.2 and §9 state, this is an honest limit, not a surprise:
whoever can read the verify (a debugger, or E via 4.6 → `k_mac`) can forge HDS1 blobs **for that
app**; the app tag and MAC stop cross-app reuse and corruption, not an attacker already inside.
Phase 5 may harden it (obfuscate the compare, bind the MAC to material not in the image).

## 3. Open questions this report settles

| Question (`PROGRESS.md`) | Answer |
| --- | --- |
| Root A half: how much the clear A exposes to BGE on round 1 | On the v2 root, **BGE** pulled 8 of the 16 key bytes from the clear half (bytes 0..7), verified against K10 in ~7 s (the E-folded half held, so no master; the remaining 64 bits are a 2^64 search). **DCA** did *not* verify-recover those 8 (its round-1 CPA ranked 8 wrong candidates on stage C; 0 correct — see §2 note); its only verified recovery is the stage-A gate (16/16, 32 traces). DFA was bounded to 0/16 on the sealed build. **Step 5.3 (§5) closes BGE's clear-half route**: the 64-bit linear external encoding G on bytes 0..7 takes BGE from a verified 8/16 to **0/16**. The E-folded half still rests on `E` (liftable offline, 4.6); completing the root key via BGE-with-E stays a Phase-5 note, not run here |
| Mixing bijections: full-rank 4×4 sub-blocks in MB | Not settled by 4.3: BGE strips the internal encodings whatever the sub-block ranks. Open for Phase 5 |
| Masked working-key core: does the first-order mask hold against DCA | 4.5: first-order DCA breaks the zero-mask control (16/16, 48 traces) but does not recover the shipped masked core at first or second order from the 31 traces captured. Not settled: the gate's 48 is its capture cap (`--cap-traces 48`), not a minimum, so the masked core resisting 31 traces is at most a weak indication the mask helps, not a cost. Phase 5 needs thousands of traces before it has a baseline |
| Seal: E rebuild offline and the re-seal cost | 4.6: `E` is rebuilt offline from the untouched sealed `.so` in 67.56 s (`HDSE = W ⊕ KDF(M‖D)`, with `k_sc`/`y`/`W` pinned jointly by the HDSE-magic oracle) and decodes a fixture ê to `root_c1`; a code-patched copy re-seals (one HMAC + KDF, 0.004 s) and passes its KATs while patched-not-resealed is silent. Confirmed as predicted (`android.md` §5.4). Phase 5 needs seal/encoding material that is not in the image |
| HDS1 verify `T ⊕ T_blob` forgery oracle | 4.7: recovered. `T ⊕ T_blob` is register-only, so the `[M]` memory trace can't read it; instead the two masked CMAC shares `t0`,`t1` are read from memory and recombined (`t0⊕t1 = T`) over 6 live imports (118 candidates ranked, the engine selects 1). A generator-never-issued blob (fixture ê, usage changed) then imports and GCM-verifies under `root_c1`; without the memory read (negative control) it is rejected. One share observation per blob (a debugger reads it in one run). An honest limit (`key-domain.md` §9.2): whoever reads the verify, or lifts E (4.6) → `k_mac`, can forge blobs for that app. **5.8a** (§5.8) adds `n = 7` genuine-CMAC decoy share pairs to the verify: the `[M]`-trace share-recombination extractor collapses (118 → 5 candidates, 0 imported) and no longer forges the shipped library, while it still forges the `nodecoy` control — but a register-level debugger read and an offline `E → k_mac` lift are unaffected |

## 4. Not protected

Out of scope, so not measured here (`CLAUDE.md` §8, `docs/attacks.md` §8):

- **Code lifting** without `bindToDevice`: a lifted library still works as an oracle (`design.md` §11).
  A lifted DEVICE blob is measured in §5.5; PERSISTENT/SESSION blobs and the live oracle are not covered by it.
- **Compromise of the build environment**: the seeds and the root key are on the developer's machine.
- **Physical side channels** (power, EM).
- **On-device tracing** (ARM emulation, Frida): Phase 5.

## 5. Phase 5 — hardening (in progress)

Measured on the same config as §1 unless noted. Each Phase-5 row names the "before" control it is
compared against and the number that moved; a countermeasure counts only if the attack still breaks
the control in the same run.

### 5.3 Root external encoding on the A half (G)

The step adds a 64-bit linear external encoding G on root bytes 0..7 (blob format v3). The "before"
is `libhades_sealed_gid.so`, a test-only control built from the same sources with G forced to the
identity (`generator embed --test-ext g-identity`, `HADES_ATTACK_CONTROLS=ON`); the "after" is the
shipped `libhades_sealed.so`.

| Attack | Metric (verified vs true K10 / `hds_keycheck`) | Before (`…_gid`, G off) | After (v3 shipped) | Cost |
| --- | --- | --- | --- | --- |
| BGE | A-half key bytes recovered, verified | **8/8** (bytes 0..7 exact) | **0/8** | extract ~0.21 s + BGE ~5.1 s CPU |
| BGE | full master | not recovered (E-half never completed, as in v2) | not recovered | — |
| DCA (round-1 offline route) | A-half bytes verified | 0/8 (ranks 8 wrong candidates) | 0/8 | ~9.5 s CPU, 512 traces |
| DCA (stage-A round-2 gate) | master | 16/16 KEY MATCH, 32 traces | 16/16 KEY MATCH, 32 traces | gate; G does not touch this route |
| DFA (phoenixAES) | master | not recovered (200 faults) | not recovered | ~1.3 s solve |

Tooling re-validated the same run on the stage-A control (BGE and DCA both 16/16, `root_c1` KEY
MATCH), so the "after" zeros are a measured block, not a broken harness.

Where it gave way / held: **G held.** With G off (the control) BGE pulls bytes 0..7 exactly,
reproducing the 4.3 wall; with G on, the stripped round-0 per-byte oracle becomes
`InvS(G⁻¹(x) ⊕ k)` with an unknown per-byte secret bijection, so key and encoding are inseparable
from the tables and BGE's 8 candidates are all wrong (**8/16 → 0/16**, verified). The internal
encodings still fall to BGE phase 1 and the E-folded half (bytes 8..15) still holds against the
tables alone — both unchanged by G. DCA and DFA are unchanged at the verified-recovery level (both
were already non-recovering on stage C; the stage-A gate G does not touch).

Is G liftable from the image? Not by BGE/DCA's generic round-0 carving — the v3 body grew
`520192 → 582144`; the evaluated round prefix (rounds 1..8, T10) is byte-identical to the control,
and a new 61,952-byte tail carries G with near-uniform entropy and no carveable permutation/affine
tables, so the suite's phase-1 linearization sees only `InvS(G⁻¹(x) ⊕ k)`. But a **4.6-style offline
reconstruction of the tail format does lift G** (measured, not hypothetical): the tail is parsed by
its published layout (`docs/table-format.md`: `L`, the `GI`/`GO` slice tables, the two nibble-XOR
trees), the matrices are read straight from the read-only blob bytes, and `Root''(y)` is recomputed
byte-for-byte — exactly what 4.6 needs to derive `D`. Updated `attacks/root/hades_tables.py`
(`RootExt` + `Root.decrypt_full`) does this, and `domain_seal_rebuild_target` reconstructs the HDSE
and decodes a fixture ê to `root_c1` in **≈74 s CPU** on the shipped v3 `.so` (v2 was 67.56 s; G adds
~6 s). So G raises the cost of the A-half BGE/DCA carving, but — as with every other in-image layer —
it is **not** secret from a static analyst who reverses the loader: it is reconstructable offline, not
a secret-key store. Making it cost anything to a reverse engineer needs material outside the image
(`bindToDevice` or a backend secret), per §4's 4.6 finding.

Honesty note on the metric: `attacks/root/bge.py` emits an affine-key *candidate* for every A-half
position whether or not it is correct (the `tables_only_bytes` diagnostic, and on v3 it is still 8);
only a full 16/16 verified by `hds_keycheck` is a break. The candidate count is **not** a recovery.
The §2 BGE/DCA rows and the comment wording were corrected accordingly.

### 5.4 Domain off the image (seal v2 + `provision`)

The step removes the domain encoding `E` (the sealed `HDSE`) from the `.so`. The sealer now writes
`W = KDF(M_exp ‖ D_exp, "hades/seal/v2")` — a **pure mask**, with no `HDSE` XOR'd into the image.
The engine is **unprovisioned** at load; the backend delivers `env_dom` (192 B, `AES-KW` of
`H_dom ‖ Ê⁻¹(HDSE)` under the root, R-halves pre-encoded), and `HDS_Engine_Provision` unwraps it
through the white-box root and sets `HDSE_used = HDSE_delivered ⊕ W ⊕ KDF(M ‖ D)`. On an untouched
image `M = M_exp, D = D_exp`, so the two `KDF` terms cancel and `HDSE_used` is the backend's HDSE; a
patched image binds a pseudorandom `E` and fails every operation like a bad input (silent).

The "before" is the seal-v1 result in §2 (4.6): `E` rebuilt offline from the untouched `.so` in
≈74 s → `root_c1` KEY MATCH. The "after" is the shipped seal-v2 `.so`, attacked by the **same**
`attacks/domain/seal.py` re-pointed to the published v2 label (`wbc-attacker`, CI run 50805959641).

| Attack (offline, from the untouched `.so`) | Before (seal v1, root v3) | After (seal v2) | Cost |
| --- | --- | --- | --- |
| E rebuild via the HDSE-magic oracle | **recovered**: `HDSE = W ⊕ KDF(M‖D)`, decodes a fixture ê → `root_c1` KEY MATCH | **not recovered**: `W ⊕ KDF(M‖D) = 0`, no `HDSE` anywhere in the file | ≈74 s → recovered | **offline_cpu_s 186.15, 0 hits** (budget 300), no key |
| re-seal after a code patch | passes KATs (`W' = HDSE ⊕ KDF(M'‖D)`) | still possible (the mask is public-derivable), but yields **no key** — `E` is not in the file to re-embed | — |

(The "Cost" column carries both numbers for the E-rebuild row: before ≈74 s to recovery, after 186.15 s exhausting the grid with no hit.)

Why it holds: the HDSE-magic oracle slides `(k_sc, y)` windows over the read-only data and accepts
one only when the 176-byte writable window XORs to a well-formed `HDSE` (`"HDSE"` + version 2 + a
valid `E`). With `W` a pure mask that window is all-zero on the untouched file, so no candidate is
ever accepted: `E` has genuinely left the image. `wbc-attacker` confirmed this by independent static
analysis of the shipped `.so`: the **only** `"HDSE"` ASCII occurrence is in the R-X code segment,
immediately followed by `0f 85` (an x86-64 `jne`) with a garbage version/length — an opcode
coincidence, not a domain structure; and the 176-byte seal slot (RW- segment) is 176/176 random
bytes in the sealed image versus a 32-byte marker + zero padding in the pre-seal image, i.e. a pure
mask with nothing under it. What a static analyst can still do is read the loader and recompute the
mask, but there is no `HDSE` to unmask. `E` now exists only after `provision`, reconstructed at
runtime from `env_dom` + the root.

Honest limits (`docs/harden.md` §3), unchanged by this step and **not** a strength claim: `env_dom`
is identical for every install and is public (anyone who installs the app can fetch it), and a
debugger that reads the engine heap after `provision` still recovers `E`. Making `E` cost an
attacker the device needs material outside the image — `bindToDevice` (5.5). The authoritative
before/after is the `wbc-attacker` run recorded here (CI run 50805959641); the
`domain_seal_rebuild_target` test, formerly
a gate, is now a recorded non-gating observation that `E` is no longer in the file.

### 5.5 `bindToDevice`: lifting an exported blob (DEVICE scope)

The step adds the `DEVICE` export scope (HDS1 scope byte `0x03`, `docs/key-domain.md` §9.2). A
per-install secret `d_sec` is sealed by a non-exportable Android Keystore key, and a DEVICE blob
carries `ê ⊕ KDF(d_sec, "hades/device-pad/v1", nonce)` plus a CMAC under `k_dev = KDF(d_sec, …)`.
Threat: **code lifting**. The attacker copies the app's `.so`, `env_dom` and an exported blob to its
own device, and is granted the domain encoding `E` (the strongest lifter: `E` is public-derivable
after 5.4). `d_sec` stays sealed on the original device.

`wbc-attacker` (`attacks/device/lift.py`, from the public header, the driver and §9.2 only) drives
the shipped `libhades_sealed.so` to export `k_A1` (FIPS-197 A.1, EXAMPLE) under both scopes, bound
to an EXAMPLE "original device" secret. Every candidate is checked by `hds_keycheck wk_a1`. CI run
[50869788296](https://github.com/VitorCezila/hades-whitebox/actions/runs/50869788296).

| Attack (lifted copy, E granted) | Result | Cost |
| --- | --- | --- |
| Before: PERSISTENT blob + E | **recovered**: `E⁻¹(ê)` → `wk_a1` KEY MATCH | offline_cpu_s 0.0047, 0 queries |
| Gate: DEVICE blob + the original `d_sec` | **recovered** (proves the decode is right) | offline_cpu_s 0.0047, 0 queries |
| After: DEVICE blob, no `d_sec` | **not recovered** within cpu_s 300: import on a fresh device, under the attacker's own `d_sec`, on an unbound engine, and relabelled to scope 0x01 / 0x02 all → `INVALID_BLOB`; `E⁻¹(field)` = `k ⊕ A⁻¹·pad`, masked | offline_cpu_s 0.0059, 5 queries |

What this measures, and what it does not. The result is near-tautological by construction (the pad
and MAC key derive from a 256-bit secret the lifter never sees). What moved is that **a lift plus E
no longer suffices** for a DEVICE blob. `wbc-attacker` examined the published format for nonce
reuse, field/tag malleability and 64-byte DEVICE-128 vs HDS1-256 scope confusion, and found no break.
It flagged one sharp edge: cross-scope safety rests on the scope byte selecting `k_dev`, never the
data-seed `k_mac`. `device_test` D4 now asserts that a scope-0x03 blob re-MACed under `k_mac` is
rejected (576/576 D4 cases, same run). Not covered: an attacker **on the original device** (the
Keystore acts as an oracle; `d_sec` crosses the Kotlin heap once per bind and lives in the engine as
`E(d_sec)`), PERSISTENT/SESSION blobs (still `E`-only), key attestation (software Keystores still
bind and report `SOFTWARE`), and a real second device (the emulator test deletes the Keystore alias
instead).

### 5.6 Masking hardening of the working-key core

The step hardens the masked working-key core (`docs/key-domain.md` §5.2) that runs every operation
over a key handle. It also re-randomizes each key slot's resting value and moves the RNG to a raw
`getrandom` syscall on x86-64 and arm64. The *before* is `libhades_sealed_m52.so`: a test-only
control with the 5.2 core, the same build otherwise, never shipped. The *after* is the shipped
`libhades_sealed.so`. `wbc-attacker` worked from the public header, the driver, the attack harness
and the compiled `.so` files. It was not given the countermeasure's design or source.
Example secrets only; the target is `wk_a1` (FIPS-197 A.1), checked by `hds_keycheck`.

| Attack | Before (`m52`, 5.2 core) | After (shipped) | Run |
| --- | --- | --- | --- |
| Gate: order-1 DCA on the zero-mask control (`m52_th`, `--test-rng zero`) | **recovered** 16/16, KEY MATCH, 48 traces (acq 39 s, 0.79 s/trace); shuffled control KEY MISMATCH | — | [50940321564](https://github.com/VitorCezila/hades-whitebox/actions/runs/50940321564) |
| Generic DCA, order 1 | **not recovered** within 5000 traces (acq 4040 s, analysis 481 s CPU, 0.79 s/trace, 17,508 B/trace) | **0 usable traces**: no per-decrypt period, segmentation fails (acq 60 s, 4,132 MiB text per 48 decrypts) | 50940321564 |
| Generic DCA, order 2 | **not recovered** within 5000 traces (analysis 377 s CPU) | **0 usable traces** (same) | 50940321564 |
| RNG neutralization: `LD_PRELOAD` zeroing libc `getrandom` | **works**: 5,795 calls intercepted | **no effect**: 0 calls intercepted; the `.so` imports no `getrandom`, an inlined `syscall` (nr 318) with an EINTR retry is used instead (`wbc-attacker`, objdump) | [50935309465](https://github.com/VitorCezila/hades-whitebox/actions/runs/50935309465) |

What this measures, and what it does not.
- **Decision 6 is not met for the DCA rows.** A shipped-side "not recovered" counts only if the same
  attack recovers the control in the same run. Here the unweakened 5.2 control also resists generic
  DCA at 5000 traces, order 1 and 2. The only control that falls is the zero-mask one. So the DCA rows
  show that generic DCA cannot tell before from after. They are **not** a measured gain in masking
  strength.
- **What did move is acquisition.** On the shipped core the per-decrypt instruction stream is no longer
  identical from one decrypt to the next. The address-indexed alignment that 4.5 and 5.2 depend on
  finds no period, so no trace can be aligned, at any N. It even fails on the hooks build with masks
  zeroed (CI run 50906637244). That is a cost to *this* pipeline. An attacker who models the
  implementation can try to re-align per trace, and that has not been measured.
- **RNG.** `LD_PRELOAD` no longer reaches the shipped RNG. Zeroing at the syscall level (seccomp-BPF,
  ptrace, or a binary patch plus re-seal, which 4.6 showed is possible) was reasoned about but not run.
- **Static.** The shipped `.text` is 3,072 B (≈5%) larger than the control's. There are no static
  masks or tables to lift.
- **Latency (`maes_bench`, CI Release x86-64, ratio to the 5.2 core, D = 8).**
  - Dispatch run 50940321564: AES-128 enc 2.91×, AES-128 dec 2.88×, AES-256 enc 3.91×, AES-256 dec 3.77×.
  - PR run 50935309465: AES-128 enc 3.99×, AES-256 enc **5.04×**.
  - The budget gate (5×) covers AES-128 encrypt only, so AES-256 can exceed it on a noisy runner.
- **Not measured:**
  - per-trace re-alignment or mask/permutation recovery by an implementation-aware attacker;
  - syscall-level RNG neutralization;
  - collision and template attacks;
  - ARM on-device traces.

  These go to 5.8 (obfuscation) and 5.10 (re-run).

### 5.7 Anti-DFA redundancy on the root (format v4)

The root now runs rounds 7–10 twice, over the main tables and over an independently encoded
duplicate, and contaminates its output with fresh random bytes when the two disagree. The *before*
is `libhades_sealed_nodfa.so`: a test-only control in which both copies still run but the
contamination is off. The *after* is the shipped `libhades_sealed.so`. `wbc-attacker` worked from the
published blob format, the driver, the attack harness and the compiled `.so` files. It was not given
the countermeasure's design or source. Example secrets only; the target is the root key (`root_c1`),
checked by `hds_keycheck`.

| Attack | Before (`nodfa`) | After (shipped) | Run |
| --- | --- | --- | --- |
| Live DFA: one table byte faulted in round 9 of the real `.so`, 4.6 re-seal attempted, driven through `hades_driver` twice per fault (`dfa_live.py`) | **not recovered**: 200 faults, 200 deterministic, 0 re-sealed, 0 phoenixAES-exploitable (silent ×110, `INVALID_BLOB` ×90), 0.23 s CPU | **not recovered**: 200 faults, 200 deterministic, 0 re-sealed, 0 exploitable (silent ×112, `INVALID_BLOB` ×88), 0.23 s CPU | [51055437464](https://github.com/VitorCezila/hades-whitebox/actions/runs/51055437464) |
| Emulation DFA (4.4): faults while re-executing the extracted tables | — | **not recovered**: 200 faults, 200 effective in the clear half, bounded to 8/16 by E, ~1.5 s solve. Unchanged from v3 | 51055437464 |

What this measures, and what it does not.
- **Decision 6 is not met.** The control is not recovered either, so the live rows cannot tell before
  from after. They are **not** a measured gain from the duplicate.
- **What blocks the live route on both builds** is older than 5.7. The root runs only inside AES-KW
  unwrap and `provision`, which reject a faulted output before any plaintext exists. A patched table
  also fails the load-time self-check. The seal v2 re-seal (4.6) no longer works: 0 of 200 were
  re-sealed.
- **The contamination does fire.** In an extra probe that faults the duplicate's tables, the shipped
  build rejects 113 of 200 during `provision`, while the control rejects none (it ignores the
  duplicate). That shows the mechanism acting, not a raised attack cost.
- **Not measured:**
  - a transient ptrace fault at round 9 that reads the root output buffer before the KW check. That
    is the route that would separate the builds, and it was not built within budget without the
    source;
  - faults at the shared round-7 input, which is a stated limit (`root_fault_test` L1);
  - a neutralized RNG, which makes the contamination a no-op;
  - ARM on-device faults.

  These go to 5.9 (anti-instrumentation) and 5.10 (re-run).
- **The emulation DFA bypasses the duplicate** by construction, because it re-executes only the main
  tables. It stays bounded by E, as in Phase 4.
- **Cost.**
  - The root blob grows by 176,128 B (v4: 758,288 B).
  - `root_bench` (CI Release, x86-64) reads 4,878 ns/block in run 51047913526 and 6,254 ns/block in
    run 51055437464, which is runner noise.
  - The duplicate adds 688 table lookups to the 2,032 per block (chow-math §9, derived).
  - The host `libhades_sealed.so` is 842,072 B.

### 5.8a HDS1 verify decoys (share-recombination forgery oracle)

HDS1 import now folds the submitted tag against the real masked AES-CMAC tag shares **plus `n = 7`
decoy share pairs** (each a genuine CMAC whose XOR is constant across imports of the same blob,
like the real tag). The 4.7 forgery recombines two `[M]` buffer groups whose per-byte values XOR to
a constant across live imports; the decoys flood the verify window with extra constant-XOR share
pairs, so the extractor can no longer isolate the one pair that is the real tag. The *before* is
`libhades_sealed_nodecoy.so`: a test-only control with the verify decoys switched off, the same
build otherwise, never shipped. The *after* is the shipped `libhades_sealed.so`. `wbc-attacker`
worked from the published blob format (`docs/key-domain.md` §9, §9.2), the driver, the attack
harness and the compiled `.so` files; it was not given the countermeasure's design or source.
Example secrets only; the forged credential is the HDS1 CMAC tag `T` of a published fixture ê
(data seed 1 → `root_c1`) with its usage byte changed (`0x3f`→`0x06`), a blob the generator never
issued, confirmed by a live reference GCM check under `root_c1` (`harness_selftest`), never by
extracting key bytes.

| Attack (live, `forge.py`, 6 TracerGrind imports/blob) | Before (`nodecoy`, decoys off) | After (shipped) | Run |
| --- | --- | --- | --- |
| Share recombination → import the forged blob + GCM-verify | **recovered** (`FORGERY ACCEPTED`): 6 candidate tags, **1 imported**, 1 share observation suffices | **not recovered** (`FORGERY NOT RECOVERED`): 5 candidate tags, **0 imported** from 6 live queries | paired [51085430867](https://github.com/VitorCezila/hades-whitebox/actions/runs/51085430867) |
| Negative control `hds1_forge_negctl_noracle` (same blob, oracle skipped, guessed tag) | **rejected** (`INVALID_BLOB`, no slot) — the forgery rests on the memory read, not the blob shape | (same control) | 51085430867 |

The before/after now come from one paired run — `hds1_forge_gate_nodecoy` (before, `FORGERY
ACCEPTED`) and `hds1_forge_target_shipped` (after, `FORGERY NOT RECOVERED`), both on commit `26cdcf2`,
run [51085430867](https://github.com/VitorCezila/hades-whitebox/actions/runs/51085430867). For
context, the Phase-4 baseline on the then-shipped library (run 50144852209, before any decoys) ranked
118 candidate tags and imported 1; with the decoys the candidate count collapses and none imports.

Where it gave way / held: **the decoys held against this extractor.** With the decoys off (the
control) the oracle recovers the tag exactly as in 4.7 — the two genuine shares are the only
constant-XOR pair in the window, so one pair imports. With the decoys on, the share-recombination
search returns a collapsed candidate list (5 vs 118) and **none imports**: the real pair is no longer
distinguishable by the "constant XOR across imports, neither an echo" rule alone, because each decoy
pair satisfies it too. The ctest gate confirms the measurement in the same run: on `nodecoy` the
forgery is accepted (the oracle and the GCM check both work), so the shipped-side "not recovered" is
a measured block, not a broken harness (§7 decision 6).

What this measures, and what it does not.
- **This is not a proof the MAC is now unforgeable.** It defeats *this* `[M]`-channel
  share-recombination extractor. A **debugger** that reads the fold `T ⊕ T_blob` (or the two shares)
  in a register at the compare — the route `key-domain.md` §9.2 actually names — is **unaffected by
  the decoys**: it reads the one real value directly and was never measured by the suite's `[M]`
  tooling (4.7 established that `[M]` cannot see the register fold). An attacker who lifts `E`
  (4.6) → `k_mac` can still compute `T` offline for any blob. So the honest limit of §9.2 stands;
  5.8a raises the cost of the specific memory-trace recombination, nothing more.
- **Not measured:** register-level reads (ptrace/debugger) at the fold; distinguishing the real pair
  from the decoys by a stronger statistic (e.g. correlating the recombined tag with the submitted
  blob across chosen-`e^` imports, or ranking pairs by their position in the verify rather than just
  constant-XOR); the decoy count `n`’s effect on the candidate list; ARM on-device traces.
- **Cost.** The 7 decoy pairs add 7 genuine CMAC evaluations to every import. Latency/size deltas
  are the generator/runtime benchmark's to record, not measured here.

### 5.8b Source-level obfuscation — static time-to-locate (no measured gain)

The five critical routines (domain unmask, HDS1/`DEVICE` verify fold, ê→shares, the anti-DFA fold,
the provision seal-KDF) are compiled through a per-build **flattened dispatcher** (a `switch`/`for(;;)`
state machine over seed-shuffled, register-barriered state numbers, with never-produced dead-case
labels and a split seal label), from the generator header `hds_obf_cf.h`. The transform is
semantics-preserving (the shipped library and the straight-line `hades_sealed_noobf` control both
conform to the one harness oracle; CI gate, run 51135778143). The measured property is the **static
time to locate the domain unmask** in the stripped `.so`, shipped vs `noobf`. `wbc-attacker` worked
from the two binaries and the public header only (not the design or source).

| Attack (static RE: `readelf`/`nm` anchors → call graph → bit-density signature) | Before (`noobf`) | After (shipped) | Run |
| --- | --- | --- | --- |
| Locate the domain unmask (ê → masked shares, per-byte GF(2) affine decode under E) | **~10–15 min**, zero ambiguity: `sub_5810` (848 B), ranked by the GF(2) parity-fold signature, confirmed by its callers (cipher core + import helper) | **~10–15 min**, same method/confidence: `sub_5920` (1024 B, +20%), same routine | 51135778143 (artifacts) |

**The number did not move — recorded as such (`CLAUDE.md` §1), not argued away.** Against a
signature + call-graph attacker, source-level control-flow flattening gave no locate-cost gain, and
arguably helped the attacker:
- **The crypto leaf is untouched.** The flattening wraps only entry/exit and the RNG-failure handling;
  the per-byte affine loop that the locating signature keys on is byte-for-byte identical (246 vs 248
  instructions, trivial scheduling only), so the unmask ranked at the same position in both builds.
- **The exported `HDS_*` entry points survive**, so the full call graph is recoverable in the shipped
  build exactly as in `noobf`.
- **The dispatcher is a new, louder anchor.** Its per-build magic constants in a `cmp eax` chain
  fingerprint exactly the ~6 protected routines (`noobf` has 0 such functions). Flattening made the
  protected set *enumerable* — narrowing the search, not widening it. No key material leaks through
  the constants, but they flag where to look.

What this means, and the decision taken.
- **Correctness only.** 5.8b ships a correct, semantics-preserving transform and per-build
  diversification of the control flow. It does **not**, by this measurement, raise the cost of
  locating the critical routines.
- **Not fixed in 5.8b (user decision, 2026-12-22):** beating a leaf-signature/call-graph attacker
  needs data-flow obfuscation of the affine loop itself **and** defusing the dispatcher fingerprint
  (e.g. applying the dispatcher shape to decoy routines, dropping the big-constant `cmp` chain) —
  substantial generator work with its own measure loop. Recorded as a null result; revisited, if at
  all, in 5.10 or a later obfuscation pass. The honest posture (`CLAUDE.md` §8) is to publish that
  this layer, as built, does not move the attacker's number.

### 5.9 Anti-instrumentation (debugger + prologue-hook probes)

5.9 computes a detection word `z` at the entry of every operation and, on detection, silently
contaminates the masked-core key load and the root anti-DFA fold (garbage out, no error). `z`
combines a **debugger** probe (`TracerPid` of `/proc/thread-self/status`, read by inline syscalls,
fail-closed) and a **prologue** probe (an OR fold of the first 32 bytes of 22 guarded routines
against a snapshot taken once at the first engine allocation). Measured two ways; `wbc-attacker`
worked from the public header, the driver, the harness and the stripped `.so` only.

**Host debugger (gdb), CI `attacks` gate + `wbc-attacker`.**

| Attack | Before (`noai`, response off) | After (shipped) | Cost | Moved? | Run |
| --- | --- | --- | --- | --- | --- |
| Run the harness under a gdb tracer, no help | `HARNESS OK` 180/180 (the debugger alone breaks nothing) | provision refused, every op `NOT_PROVISIONED`, `SILENT OK` 0/51 unwraps | — | the response fires | CI `debugger_control_noai` / `debugger_shipped`, run 51173739526 |
| Neutralise the probe, keep the lib correct under gdb | — | **`HARNESS OK` 180/180** restored | ~0.85 s/run, 131 `read(2)`-buffer rewrites; ~1 h to develop | **bypassed** | `attacks/antiinstr/untrace_tracerpid.py` (local container) |

The bypass writes **no code**: a gdb `catch syscall read` rewrites the `TracerPid` digits in the
just-filled stack buffer to `0`, so the fold reads "not traced" and the image self-check stays
intact. The `TracerPid` string and the ~40-instruction probe are plaintext in `.rodata`, located in
~15–20 min. **The debugger layer is defeated.**

**Hooks, breakpoints and memory reads (`wbc-attacker`, host).**

| Placement | Before (`noai`) | After (shipped) | Moved? |
| --- | --- | --- | --- |
| Software breakpoint / byte patch present at provision, anywhere in a non-writable segment | `HARNESS FAILED` | `HARNESS FAILED` | **no** — this is the older seal self-check (HMAC over the non-writable segments), equal on both builds, not a 5.9 gain |
| Hardware breakpoint on a key-handling prologue (`HDS_Key_Unwrap`), TracerPid neutralised | — | **`HARNESS OK`**, fires 51×, reads engine/blob pointers | undetected |
| Plain process memory read at that breakpoint | — | **`HARNESS OK`**, 96 B of the engine struct read | 5.9 has no effect |

So the only instrumentation 5.9's prologue probe can catch that the older seal cannot is a **code
write after provisioning** — an inline hook of the kind Frida installs. `wbc-attacker` did not place
one (it used hardware breakpoints, which write no code, to sidestep); that case is the Android/Frida
measurement below. Hardware breakpoints, watchpoints, single-step and memory reads are not detected
(stated limits, `harden.md` §9), and key confidentiality under a memory read is governed by the
masking / E-off-image layers (4.6, 5.4, 5.6), not by 5.9.

**Frida on the emulator (CI `android-frida`, nightly/dispatch).** The gate hooks the masked-core key
load through a pinned `frida-server` (an inline trampoline, written **after** provisioning) while the
app decrypts; the `noai` control must stay correct, the shipped split is the "after". _Not yet
obtained: runs 51173739526 and 51182960158 both died on emulator/adb bring-up — `adb root` restarts
adbd and the reactivecircus emulator-runner tears the step down (exit 143) before any measurement, a
GitHub-hosted-emulator infra issue, not the countermeasure. The job was moved to the nightly schedule
and manual dispatch (off the PR path, user decision 2026-12-22); the before/after is filled here from
the first green dispatch run. The blocking PR oracles for 5.9 are the host gdb gate (above) and
`ai_test`'s real ptrace tracer._

**Verdict so far.** The debugger (`TracerPid`) layer is **bypassed** at ~0.85 s with no code touched.
The code-integrity detection that remains is the older seal self-check (not a 5.9 gain), blind to
hardware breakpoints and memory reads. 5.9's one genuinely new catch — a post-provision inline hook
via the prologue checksum — is pending the Frida run. As with 5.8b, a layer that did not move the
attacker's number is recorded as such (`CLAUDE.md` §1, §8), not argued away.
