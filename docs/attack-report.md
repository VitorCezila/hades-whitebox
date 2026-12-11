# Attack report — Phase 4

_Status: steps 4.3 (BGE), 4.4 (DCA, DFA) on the root and 4.5 (DCA on the masked working-key core)
measured; T3–T4 rows not run yet. Rewritten per release, not appended (`docs/attacks.md` §5)._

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
| T1 root | DCA | plain | yes: stage A 16/16, `root_c1` KEY MATCH, 32 traces (7.0 s CPU) | **partial**: 8/16 bytes (clear half 0..7), no master; not recovered | gate 32 traces; stage C 512 traces, 7.0 s CPU | traces 512 / cpu_s 1800 | [48451695589](https://github.com/VitorCezila/hades-whitebox/actions/runs/48451695589) | `58e8f52` |
| T1 root | DFA | plain | no control recovers (E-bound, see note) | not recovered: phoenixAES ran, 200 faults all effective in the clear half, bounded to 8/16 by E | ~1 s solve + 0.13 s extract | faults 200 / cpu_s 1800 | [48451695589](https://github.com/VitorCezila/hades-whitebox/actions/runs/48451695589) | `58e8f52` |
| T2 masked core | DCA, first order | plain | yes: zero-mask `libhades_sealed_th.so`, `wk_a1` KEY MATCH 16/16, 48 traces (pos 0..11 via address/data S-box channel, 12..15 via MixColumns) | **not recovered**: masked `libhades_sealed.so`, no candidate; the first-order Boolean mask holds | gate 48 traces (acq 1728 s + 161 s CPU); target 31 traces, 115 s CPU | traces 5000 / cpu_s 1800 | [48799933272](https://github.com/VitorCezila/hades-whitebox/actions/runs/48799933272) | `b838623` |
| T2 masked core | DCA, higher order | plain | (order-1 gate above) | **not recovered**: masked `libhades_sealed.so`, order-2 centred-product, no candidate | 31 traces, 244 s CPU | traces 5000 / cpu_s 2400 | [48799933272](https://github.com/VitorCezila/hades-whitebox/actions/runs/48799933272) | `b838623` |
| T3 E + seal | E rebuild, re-seal | plain | — | _not run (4.6)_ | | | | |
| T4 HDS1 verify | forgery oracle | plain | — | _not run (4.7)_ | | | | |

Controls (`docs/attacks.md` §4): stage A tables (`libhades_sealed_stagea.so`), zero-mask RNG
(`libhades_sealed_th.so` with `--test-rng zero`), pre-seal image (`libhades_unsealed.so`).

Where it gave way (4.3, `attacks/root/README.md`): the internal encodings (mixing bijections, nibble
bijections) fall to BGE's phase 1 as the construction predicts. The identity external encoding on
bytes 0..7 then gives those 8 key bytes. The domain encoding E on bytes 8..15 held against the
tables alone. Carving E from the embedded HDSE did not linearize that half on this target either;
step 4.6 returns to it. That is a measured partial break, not evidence of strength.

Where it gave way (4.4, `attacks/root/README.md`): **DCA** reaches the same 8/16 wall as BGE but
confirms the pipeline on the control: on stage A its round-2 route is E-free, so all 16 bytes rank
first in 32 traces and the master is key-checked (the gate); on the shipped stage-C target the
round-2 route needs identity internal encodings and the E-half needs E, so it stops at 8 raw bytes,
no master. **DFA** is strictly weaker here and has *no* full-recovery control: a last-round attack
reads the output, and the E-encoded half (bytes 8..15) is never stripped by any stage, so phoenixAES
— which genuinely ran (200 faults, all effective in the clear half) — only ever sees 8 clear output
bytes and cannot complete a round key (0/16 on both stage A and stage C). Its "not recovered" is
anchored not by a §7 control (none can exist for last-round DFA on this construction) but by the
independent BGE/DCA 8/16 wall and the offline validation that the fault→master pipeline closes when
fed a full round key. Full DFA recovery depends on carving E (step 4.6). No evidence of strength.

Where it held (4.5, T2, `attacks/masked/README.md`): **DCA on the masked working-key core**. The
attack is proven on the control — against the zero-mask `libhades_sealed_th.so` (`--test-rng zero`,
an unmasked AES) first-order DCA recovers the whole working key `wk_a1` (FIPS-197 A.1) byte for
byte, 16/16 at correlation +1.000 in 48 live TracerGrind traces: a chosen-IV decrypt enciphers the
IV-dependent `CIPH_K(J0)` block, and a signed CPA scores the round-1 S-box on two channels (the
loaded value `SBOX[in⊕k]` and the table-index low byte of the access address `in⊕k`), positions
0..11 via the address/data channel and the fixed J0 counter bytes 12..15 via the round-1 MixColumns
output. The shuffled negative control does not recover, so the recovery tracks the right inputs.
Against the shipped masked `libhades_sealed.so` the same first-order attack **does not recover**
within 5000 traces / 1800 s CPU (31 traces, no candidate), and the **second-order** centred-product
variant does not recover within 5000 traces / 2400 s either — the first-order Boolean masking with
per-invocation S-box table recomputation holds against this first- and second-order DCA at this
budget. That is a measured cost, the Phase-5 baseline, not evidence of strength (`key-domain.md`
§5.2): a higher order, a profiled/collision attack, or a larger budget is out of this step.

## 3. Open questions this report settles

| Question (`PROGRESS.md`) | Answer |
| --- | --- |
| Root A half: how much the clear A exposes to BGE on round 1 | BGE and DCA both pull 8 of the 16 root key bytes from the clear half (bytes 0..7) in ~7 s; the E-folded half held, so no master (the remaining 64 bits are a 2^64 search, outside budget). DCA's gate shows the clear half even yields the full key when internal encodings are identity (stage A, 32 traces). DFA is bounded to the same clear half (0/16 on the sealed build) — it cannot even reach 8/16 because, unlike BGE/DCA, it reads only the output and needs E to read bytes 8..15. The clear A half is the common entry; closing the E half is 4.6 |
| Mixing bijections: full-rank 4×4 sub-blocks in MB | Not settled by 4.3: BGE strips the internal encodings whatever the sub-block ranks. Open for Phase 5 |
| Masked working-key core: does the first-order mask hold against DCA | 4.5: first-order DCA breaks the zero-mask control (16/16, 48 traces) but does not recover the shipped masked core at first or second order within 5000 traces / 1800–2400 s. First-order masking + table recomputation holds at this budget; Phase 5 keeps the number as its baseline |
| Seal: E rebuild offline and the re-seal cost | _4.6_ |
| HDS1 verify `T ⊕ T_blob` forgery oracle | _4.7_ |

## 4. Not protected

Out of scope, so not measured here (`CLAUDE.md` §8, `docs/attacks.md` §8):

- **Code lifting** without `bindToDevice`: a lifted library still works as an oracle (`design.md` §11).
- **Compromise of the build environment**: the seeds and the root key are on the developer's machine.
- **Physical side channels** (power, EM).
- **On-device tracing** (ARM emulation, Frida): Phase 5.
