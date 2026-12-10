# Attack report — Phase 4

_Status: steps 4.3 (BGE) and 4.4 (DCA, DFA) on the root measured; T2–T4 rows not run yet. Rewritten
per release, not appended (`docs/attacks.md` §5)._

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
| T2 masked core | DCA, first order | plain | — | _not run (4.5)_ | | | | |
| T2 masked core | DCA, higher order | plain | — | _not run (4.5)_ | | | | |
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

## 3. Open questions this report settles

| Question (`PROGRESS.md`) | Answer |
| --- | --- |
| Root A half: how much the clear A exposes to BGE on round 1 | BGE and DCA both pull 8 of the 16 root key bytes from the clear half (bytes 0..7) in ~7 s; the E-folded half held, so no master (the remaining 64 bits are a 2^64 search, outside budget). DCA's gate shows the clear half even yields the full key when internal encodings are identity (stage A, 32 traces). DFA is bounded to the same clear half (0/16 on the sealed build) — it cannot even reach 8/16 because, unlike BGE/DCA, it reads only the output and needs E to read bytes 8..15. The clear A half is the common entry; closing the E half is 4.6 |
| Mixing bijections: full-rank 4×4 sub-blocks in MB | Not settled by 4.3: BGE strips the internal encodings whatever the sub-block ranks. Open for Phase 5 |
| Seal: E rebuild offline and the re-seal cost | _4.6_ |
| HDS1 verify `T ⊕ T_blob` forgery oracle | _4.7_ |

## 4. Not protected

Out of scope, so not measured here (`CLAUDE.md` §8, `docs/attacks.md` §8):

- **Code lifting** without `bindToDevice`: a lifted library still works as an oracle (`design.md` §11).
- **Compromise of the build environment**: the seeds and the root key are on the developer's machine.
- **Physical side channels** (power, EM).
- **On-device tracing** (ARM emulation, Frida): Phase 5.
