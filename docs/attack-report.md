# Attack report — Phase 4

_Status: step 4.3 (BGE on the root) measured; the other rows are not run yet. Rewritten per
release, not appended (`docs/attacks.md` §5)._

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
| T1 root | DCA | plain | — | _not run (4.4)_ | | | | |
| T1 root | DFA | plain | — | _not run (4.4)_ | | | | |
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

## 3. Open questions this report settles

| Question (`PROGRESS.md`) | Answer |
| --- | --- |
| Root A half: how much the clear A exposes to BGE on round 1 | BGE: 8 of the 16 root key bytes from the tables alone (the clear half), in ~7 s. The E-folded half held, so no master key. The remaining 64 bits would need a 2^64 search, outside the budget. DCA/DFA: _4.4_ |
| Mixing bijections: full-rank 4×4 sub-blocks in MB | Not settled by 4.3: BGE strips the internal encodings whatever the sub-block ranks. Open for Phase 5 |
| Seal: E rebuild offline and the re-seal cost | _4.6_ |
| HDS1 verify `T ⊕ T_blob` forgery oracle | _4.7_ |

## 4. Not protected

Out of scope, so not measured here (`CLAUDE.md` §8, `docs/attacks.md` §8):

- **Code lifting** without `bindToDevice`: a lifted library still works as an oracle (`design.md` §11).
- **Compromise of the build environment**: the seeds and the root key are on the developer's machine.
- **Physical side channels** (power, EM).
- **On-device tracing** (ARM emulation, Frida): Phase 5.
