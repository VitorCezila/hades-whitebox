# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 1 — Core.** The oracle (`reference/`), the Chow math plan (`docs/chow-math.md`), the
Kotlin table generator (`generator/`, blob format `docs/table-format.md`), the C root evaluator
(`runtime/`, `hds_root`) and the C differential (chow-math §11) are done. Next concrete step:
AES-KW unwrap over the white-box root, RFC 3394 §2.2.2 / §4.1 (128-bit KEK).

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | 🔸 in progress | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | ⬜ todo | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
| 3 — Android | ⬜ todo | Gradle plugin + per-build seed, AAR with JNI, self-check on load; demo app decrypts a backend payload |
| 4 — Break | ⬜ todo | `attacks/` with BGE, DCA, DFA vs phases 1–2; report with attack cost per layer |
| 5 — Harden | ⬜ todo | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice`; before/after metric each |
| 6 — Product | ⬜ todo | Threat model, benchmarks, `hades-keytool`, Maven Central; honest README + demo backend |

## Next up (Phase 1)

- [x] Reference AES in C, validated against FIPS-197 (the oracle)
- [x] Chow math plan written and reviewed against the paper (`docs/chow-math.md`; root = inverse cipher)
- [x] Chow table generator (Kotlin/JVM): blob format v1 in `docs/table-format.md`
- [x] C runtime consuming the tables (`runtime/`: v1 blob loader + chow-math §8 evaluator)
- [x] Differential test closes: `whitebox(key, block) == reference(key, block)` (`runtime/test/differential_test.c`)
- [ ] AES-KW unwrap over the white-box root, RFC 3394 §4.1 (128-bit KEK)

## Open questions

- Mixing bijections: Phase 1 samples uniform GL(n,2); check whether Chow requires full-rank 4×4
  sub-blocks in MB (`docs/chow-math.md` §6) before Phase 5 hardening.

## Latest numbers

_(One line per metric, latest only. Filled in as things get measured.)_

- Reference AES-128 KATs: FIPS-197 A.1/B/C.1 + AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt (568 AESAVS cases) — all pass in CI (ASan/UBSan); negative control confirms a flipped byte is caught
- Chow generator (JVM, stage C): FIPS-197 A.1/C.1 + CAVP HMAC_DRBG SHA-256 (240) + AESAVS DECRYPT (284) + 10,200-block differential vs JDK AES — all pass in CI; 3 negative controls caught
- BGE on plain Chow root: _not run yet_
- DCA traces to recover root key: _not run yet_
- Per-block latency (root vs native AES): _not measured_
- C runtime root (host, ASan/UBSan): C.1 (stages A/B/C × 3 seeds, 9,000 blocks) + chow-math §11 differential — 102 example keys over 3 seeds × 100 = 10,200 blocks vs reference AES and AESAVS DECRYPT 284/284 (150 table generations) — all pass in CI (run 46928110221); 7 negative controls caught
- Chow root blob: 520,208 B (16 B header + 520,192 B tables, XOR packed), measured by the generator; ~30 ms to generate on JVM (CI run 46742267175)
- Table size in APK: _not measured_ (blob not yet embedded in the .so)
