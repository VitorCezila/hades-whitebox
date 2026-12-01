# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 1 — Core.** The oracle is done: reference AES-128 in C (`reference/`) passes FIPS-197 and the
NIST AESAVS KATs on the host, and runs in CI. Next concrete step: in plan mode, write the Chow math
plan (4-bit non-linear bijections, linear mixing bijections, table composition) for review against
the paper, before any code.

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
- [ ] Chow math plan written and reviewed against the paper (plan mode)
- [ ] Chow table generator (JVM/Kotlin or Python)
- [ ] C runtime consuming the tables
- [ ] Differential test closes: `whitebox(key, block) == reference(key, block)`

## Open questions

- Root direction: Phase 1 says the root does `unwrap` (AES-KW, RFC 3394), which needs the AES
  *inverse* cipher, but Chow (2002) describes encryption. Decide in the Chow math plan.

## Latest numbers

_(One line per metric, latest only. Filled in as things get measured.)_

- Reference AES-128 KATs: FIPS-197 A.1/B/C.1 + AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt (568 AESAVS cases) — all pass in CI (ASan/UBSan); negative control confirms a flipped byte is caught
- BGE on plain Chow root: _not run yet_
- DCA traces to recover root key: _not run yet_
- Per-block latency (root vs native AES): _not measured_
- Table size in APK: _not measured_
