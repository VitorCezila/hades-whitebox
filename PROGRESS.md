# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 1 — Core.** The oracle (`reference/`) and the Chow math plan (`docs/chow-math.md`, a
white-boxed AES-128 *equivalent inverse cipher*) are done. Next concrete step: the Kotlin Chow table
generator, implementing `docs/chow-math.md` §3–§10 and passing its §11 oracle checks (key schedule
against A.1/C.1, HMAC_DRBG against CAVP, stages A/B/C).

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
- [ ] Chow table generator (Kotlin/JVM)
- [ ] C runtime consuming the tables
- [ ] Differential test closes: `whitebox(key, block) == reference(key, block)`
- [ ] AES-KW unwrap over the white-box root, RFC 3394 §4.1 (128-bit KEK)

## Open questions

- Table serialization format (generator → runtime): decide in the generator step.
- Mixing bijections: Phase 1 samples uniform GL(n,2); check whether Chow requires full-rank 4×4
  sub-blocks in MB (`docs/chow-math.md` §6) before Phase 5 hardening.

## Latest numbers

_(One line per metric, latest only. Filled in as things get measured.)_

- Reference AES-128 KATs: FIPS-197 A.1/B/C.1 + AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt (568 AESAVS cases) — all pass in CI (ASan/UBSan); negative control confirms a flipped byte is caught
- BGE on plain Chow root: _not run yet_
- DCA traces to recover root key: _not run yet_
- Per-block latency (root vs native AES): _not measured_
- Table size in APK: _not measured_ (derived in `docs/chow-math.md` §9: 520,192 B packed)
