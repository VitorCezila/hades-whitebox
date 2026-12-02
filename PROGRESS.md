# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 2 — Key domain.** The plan is `docs/key-domain.md`. Done so far: the `reference/` oracle
covers AES-256, CMAC and GCM; E is sampled from the data seed (HDSE v1, `docs/table-format.md`);
the masked AES-128/256 core runs over ê in `runtime/`. Next: 2.4, root format v2 with E folded
onto root bytes 8..15, so KW unwrap writes ê and the raw path becomes internal only (key-domain §4,
§10 row 2.4). Crypto step: plan mode first.

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | ✅ done | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | 🔸 in progress | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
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
- [x] AES-KW unwrap over the white-box root, RFC 3394 §4.1 (128-bit KEK) (`runtime/src/hds_kw.c`)

## Next up (Phase 2)

Each item is one PR; its oracle and negative control are in `docs/key-domain.md` §10.

- [x] Key-domain plan (`docs/key-domain.md`; persistence, KW failure, ext. reference, scopes decided)
- [x] 2.2 Reference AES-256, GCM, CMAC in `reference/` + FIPS-197 C.3, AESAVS 256, CAVP GCM/CMAC
- [x] 2.3 Domain encoding E (data seed) + masked AES-128/256 core, enc + dec, with leak scan
- [ ] 2.4 Root format v2 (E on bytes 8..15); KW unwrap writes ê, raw path internal only
- [ ] 2.5 Engine, handle table, `HDS_Key_Unwrap` (Model A `H ‖ k` envelope), usage, result codes
- [ ] 2.6 AES-GCM encrypt/decrypt over a handle (masked GHASH)
- [ ] 2.7 `wrap(key, kek)` / unwrap with a KEK handle (RFC 3394 via masked AES)
- [ ] 2.8 HDS1 import / export `PERSISTENT` (CMAC under the data-seed MAC key)
- [ ] 2.9 BoringSSL differential in CI (closes Phase 2)

## Open questions

- Raw unwrap output: `hds_kw_unwrap` still writes key data in the clear until step 2.4 lands
  (key-domain §4); it must never be reachable from JNI.
- Mixing bijections: Phase 1 samples uniform GL(n,2); check whether Chow requires full-rank 4×4
  sub-blocks in MB (`docs/chow-math.md` §6) before Phase 5 hardening.

## Latest numbers

_(One line per metric, latest only. Filled in as things get measured.)_

- Reference AES-128/256 KATs: FIPS-197 A.1/A.3/B/C.1/C.3 + AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt 128 (568) and 256 (810) — all pass in CI (ASan/UBSan, run 46968015997); 2 negative controls caught
- Reference AES-CMAC: SP 800-38B App. D.1/D.3 + CAVP CMACGenAES128/256 (192) + CMACVerAES128/256 (480, 384 F rejected) — all pass in CI (run 46968015997); 2 negative controls caught
- Reference AES-GCM: CAVP gcmEncryptExtIV128/256 (15,750) + gcmDecrypt128/256 (15,750, 7,930 FAIL rejected and zeroed), every IV/tag length, none skipped — all pass in CI (run 46968015997); 2 negative controls caught
- Masked AES-128/256 core over ê (host, ASan/UBSan): FIPS-197 C.1/C.3 + AESAVS ECB 128/256 enc+dec (1,378) under 3 example-data-seed domains, 12,000-block differential vs reference, generator ê agreement 54/54, same output under 2 RNG streams + OS RNG (4,000 blocks) — all pass in CI (run 46991597161); 5 negative controls caught (wrong domain, flipped AESAVS-256, same RNG stream, zero mask, JVM corrupted A⁻¹)
- Leak scan of the masked core's buffers (4-byte windows of k / clear round keys, 5,400 probes): 0 hits; zero-mask RNG control trips it (373,000 hits). Buffers only — no registers/stack, not a DCA result
- Reference AES-KW: RFC 3394 §4.1 + CAVP SP 800-38F KW_AE_128 (500) + KW_AD_128 (500, 100 FAIL) — all pass in CI (run 46933808194); 2 negative controls caught (wrong C, accepted FAIL); vector files SHA-256-pinned at configure
- White-box AES-KW unwrap (host, ASan/UBSan): RFC 3394 §4.1 (stages A/B/C × 3 seeds + emit-c) + CAVP KW_AD_128 500/500 (400 P, 100 FAIL rejected and zeroed) + round-trip vs reference KW, 102 keys × 6 lengths with bit-flip rejection — all pass in CI (run 46933808194); 5 negative controls caught
- Chow generator (JVM, stage C): FIPS-197 A.1/C.1 + CAVP HMAC_DRBG SHA-256 (240) + AESAVS DECRYPT (284) + 10,200-block differential vs JDK AES — all pass in CI; 3 negative controls caught
- BGE on plain Chow root: _not run yet_
- DCA traces to recover root key: _not run yet_
- DCA on the masked working-key core: _not run yet_ (Phase 4; first order, expected to fall to second-order/collision)
- Per-block latency (root vs native AES): _not measured_
- C runtime root (host, ASan/UBSan): C.1 (stages A/B/C × 3 seeds, 9,000 blocks) + chow-math §11 differential — 102 example keys over 3 seeds × 100 = 10,200 blocks vs reference AES and AESAVS DECRYPT 284/284 (150 table generations) — all pass in CI (run 46928110221); 7 negative controls caught
- Chow root blob: 520,208 B (16 B header + 520,192 B tables, XOR packed), measured by the generator; ~30 ms to generate on JVM (CI run 46742267175)
- Table size in APK: _not measured_ (blob not yet embedded in the .so)
