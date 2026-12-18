# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 5 — Harden** (next). Phase 4 is complete: `docs/attack-report.md` gives the cost per layer.
Recap of what Phase 4 measured. Root (4.3 BGE, 4.4 DCA/DFA): BGE and DCA both break the stage-A
control 16/16 and reach 8/16 on the shipped stage-C tables (the clear A half), no master; DFA is
bounded to the clear half. Masked working-key core (4.5): first-order DCA breaks the zero-mask
control 16/16 at the gate's 48-trace capture cap and does not recover the shipped core (31 traces
captured, acquisition-bound) — a weak indication the mask helps, not a cost. Seal (4.6, T3): `E` is
rebuilt **offline** from the untouched sealed `.so` in 67.56 s and a patched copy re-seals, so the
E-half rests on `E` alone. HDS1 forgery (4.7, T4): the import verify's `T ⊕ T_blob` is register-only,
so the attack recombines the two masked-CMAC shares (`t0 ⊕ t1 = T`) read from the `[M]` trace over 6
live imports and the engine selects the tag; a generator-never-issued blob then imports and
GCM-verifies under `root_c1` — a documented honest limit (`key-domain.md` §9.2). Phase 5 targets:
external encoding on root bytes 0..7 and seal/encoding material not in the image (`bindToDevice`, a
backend secret); a cheaper/longer DCA acquisition for a real masking baseline; hardening the verify.

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | ✅ done | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | ✅ done | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
| 3 — Android | ✅ done | Gradle plugin + per-build seed, AAR with JNI, self-check on load; demo app decrypts a backend payload |
| 4 — Break | ✅ done | `attacks/` with BGE, DCA, DFA (+ E/seal, HDS1 forgery) vs phases 1–3; `docs/attack-report.md` gives the cost per layer |
| 5 — Harden | ⬜ todo | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice`; before/after metric each |
| 6 — Product | ⬜ todo | Factory package + keytool bundle decrypts the demo payload; attacks re-run on the product shape (`docs/product.md`) |
| 7 — Payments | ⬜ todo | AES DUKPT (X9.24-3) + ISO 9564 format 4 PIN block + secure PIN entry; vectors pass, backend decrypts the PIN block |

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
- [x] 2.4 Root format v2 (E on bytes 8..15); KW unwrap writes ê, raw path internal only
- [x] 2.5 Engine, handle table, `HDS_Key_Unwrap` (Model A `H ‖ k` envelope), usage, result codes
- [x] 2.6 AES-GCM encrypt/decrypt over a handle (masked GHASH)
- [x] 2.7 `wrap(key, kek)` / unwrap with a KEK handle (RFC 3394 via masked AES)
- [x] 2.8 HDS1 import / export `PERSISTENT` (CMAC under the data-seed MAC key; HDSE v2 carries tag + ê_mac)
- [x] 2.9 BoringSSL differential in CI (closes Phase 2)

## Next up (Phase 3)

Each item is one PR; its oracle and negative control are in `docs/android.md` §10.

- [x] Phase 3 plan (`docs/android.md`; self-check entangled, GCM IV per-slot cap, code seed per release, JVM backend)
- [x] 3.2 Reference + runtime SHA-256 / HMAC-SHA-256 / SP 800-108 HMAC KDF (CAVP, RFC 4231)
- [x] 3.3 Generator emits diversified `hds_consts.h` + `hds_symbols.h` from the code seed
- [x] 3.4 `SESSION` scope + per-slot GCM IV counter
- [x] 3.5 Embedded root + sealed HDSE + self-check on load (host shared lib, tamper sweep)
- [x] 3.6 Gradle plugin: DSL, seeds, NDK build per ABI, seal, jniLibs
- [x] 3.7 JNI + Kotlin API (`Hades`, `KeyHandle`), emulator tests
- [x] 3.8 `demo/` + JVM backend: demo decrypts a backend payload (closes Phase 3)

## Next up (Phase 4)

Each item is one PR; its oracle and negative control are in `docs/attacks.md` §7.

- [x] Phase 4 plan (`docs/attacks.md`; targets, separation, pinned SCM tooling, example secrets only)
- [x] 4.2 Harness: Release `hades_sealed` target, driver, control builds, `attacks` CI job, report format
- [x] 4.3 Root: BGE (`wbc-attacker`)
- [x] 4.4 Root: DCA and DFA (`wbc-attacker`)
- [x] 4.5 Masked working-key core: DCA (`wbc-attacker`)
- [x] 4.6 E rebuild + re-seal cost (`wbc-attacker`)
- [x] 4.7 HDS1 verify forgery oracle; `docs/attack-report.md` complete (closes Phase 4)

## Open questions

- Phase 6 review items still open: `docs/product.md` §11 (bundle mask scope, asset loading, seal
  placeholder, keytool form). The NDK requirement goes away with the sealed AAR (decision 1).
- Root A half (4.3/4.4 answer): the clear A half gives 8/16 root key bytes to BGE and to DCA from the
  tables alone in ~7 s; the E-folded half held, so no master key. DFA is weaker still — bounded to the
  clear half (0/16 on the sealed build), since it reads only the output and that half is E-encoded.
  4.6 answer: `E` is rebuildable offline (below), so the E-half rested on `E` alone; the "did not
  linearize" in 4.3 was a limit of BGE's phase-1 route, not strength of `E`. Phase 5: external
  encoding on bytes 0..7, and material not in the image. Completing the root key via BGE-with-`E`
  was not re-run in 4.6 (out of scope).
- Masked core DCA (4.5) is not yet a cost baseline: the shipped target resisted 31 captured traces,
  but the gate's 48 is a capture cap (`--cap-traces 48`), not a minimum — a weak indication the mask
  helps, not a cost. Order 2 attacks only bytes 0..11. Phase 5 needs a cheaper or longer acquisition
  (thousands of traces, both halves) before "before/after" numbers on masking mean anything.
- HDS1 forgery (4.7 answer): recovered. `T ⊕ T_blob` is register-only (the §9.2 debugger reads it in
  a register), so the `[M]` trace can't; the attack recombines the two masked-CMAC shares
  (`t0 ⊕ t1 = T`) over 6 live imports and the engine selects the tag (118 candidates → 1). A
  never-issued blob then imports and GCM-verifies under `root_c1`; the negative control (no memory
  read) is rejected. One share observation per blob. Honest limit (`key-domain.md` §9.2); Phase 5 may
  harden the verify (obfuscation, MAC bound to material not in the image).
- Seal (4.6 answer): confirmed. `E` is rebuilt offline from the untouched stripped Release `.so` in
  67.56 s (`HDSE = W ⊕ KDF(M ‖ D)`; `k_sc`/`y`/`W` pinned jointly by an HDSE-magic
  oracle, no code-seed, no stored `Root'(y)`), decodes a fixture ê to `root_c1`; re-sealing a patched
  copy is one HMAC + KDF (0.004 s) and it passes its KATs. Analyst ≈ 1–3 days offline / minutes with
  a debugger (`android.md` §5.4). Phase 5 must add seal/encoding material that isn't in the image
  (`bindToDevice`, a backend secret) — nothing in the shipped file can stay secret from a static analyst.
- JNI: one global mutex serializes every operation of every `Hades` instance (android.md §8, 3.7).
  Benchmark multi-threaded use in Phase 6; per-engine locking if it matters.
- Mixing bijections: Phase 1 samples uniform GL(n,2); check whether Chow requires full-rank 4×4
  sub-blocks in MB (`docs/chow-math.md` §6) before Phase 5 hardening. 4.3 did not settle it: BGE
  strips the internal encodings either way.

## Latest numbers

_(One line per metric, latest only. Filled in as things get measured.)_

- Reference AES-128/256 KATs: FIPS-197 A.1/A.3/B/C.1/C.3 + AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt 128 (568) and 256 (810) — all pass in CI (ASan/UBSan, run 46968015997); 2 negative controls caught
- Reference AES-CMAC: SP 800-38B App. D.1/D.3 + CAVP CMACGenAES128/256 (192) + CMACVerAES128/256 (480, 384 F rejected) — all pass in CI (run 46968015997); 2 negative controls caught
- Reference AES-GCM: CAVP gcmEncryptExtIV128/256 (15,750) + gcmDecrypt128/256 (15,750, 7,930 FAIL rejected and zeroed), every IV/tag length, none skipped — all pass in CI (run 46968015997); 2 negative controls caught
- Masked AES-128/256 core over ê (host, ASan/UBSan): FIPS-197 C.1/C.3 + AESAVS ECB 128/256 enc+dec (1,378) under 3 example-data-seed domains, 12,000-block differential vs reference, generator ê agreement 54/54, same output under 2 RNG streams + OS RNG (4,000 blocks) — all pass in CI (run 46991597161); 5 negative controls caught (wrong domain, flipped AESAVS-256, same RNG stream, zero mask, JVM corrupted A⁻¹)
- Leak scan of the masked core's buffers (4-byte windows of k / clear round keys, 5,400 probes): 0 hits; zero-mask RNG control trips it (373,000 hits). Buffers only — no registers/stack, not a DCA result
- Reference AES-KW: RFC 3394 §4.1/§4.3/§4.6 + CAVP SP 800-38F KW_AE_128/256 (500 each) + KW_AD_128/256 (500 each, 100 FAIL each) — all pass in CI (run 47905158002); 3 negative controls caught (wrong C for 128 and 256, accepted FAIL); vector files SHA-256-pinned at configure
- Masked AES-KW over a KEK handle (host, ASan/UBSan): kwm_test RFC 3394 §4.1/§4.3/§4.6 × 3 domains + CAVP KW_AE/AD_128/256 2,000/2,000 (200 FAIL rejected, shares zeroed) + 200-case differential vs reference KW + RNG independence 20/20; keywrap_test `HDS_Key_Wrap` == reference KW 306/306, `HDS_Key_UnwrapWith` of reference blobs 408/408, round-trip + GCM 50/50, wrong KEK 0/102 accepted, 640 bit flips / 14 bad H / 8 bad lengths rejected with no slot, usage/args 23/23 — all pass in CI (run 47905158002); 4 negative controls caught (ICV skipped: 100 FAIL accepted; flipped KW_AE_256; integrity off: 102/102 wrong-KEK accepted; zero mask)
- KW leak scan of the masked ctx during Wrap/UnwrapWith (4-byte windows of the wrapped k, 2,744 probe points): 0 hits; zero-mask RNG control trips it (120 hits). Buffers only — not a DCA result
- White-box AES-KW unwrap over root v2, output ê decoded by test-only Ê⁻¹ (host, ASan/UBSan): RFC 3394 §4.1 (stages A/B/C × 3 seed pairs + emit-c, output ≠ clear key) + CAVP KW_AD_128 500/500 (400 P, 100 FAIL rejected and zeroed) + round-trip vs reference KW, 102 keys × 6 lengths with bit-flip rejection — all pass in CI (run 47871343116); 7 negative controls caught (incl. wrong data seed on decode and on unwrap)
- Key engine + Model A `HDS_Key_Unwrap` (host, ASan/UBSan): `H ‖ k` envelope round-trip vs reference KW, 102 root keys x {128, 256} (204, all 63 usages), slot ê decoded by test-only Ê⁻¹ and driving the masked core like reference AES; 120 invalid envelopes (bit flips, bad H under valid KW, bad lengths, wrong data seed) rejected with no slot; refs incl. 100,000 random (0 forged accepted), free-slot generation ref, table full, generation retire; usage gate 372/372 denials (incl. partly held multi-bit), 255/255 grants; result codes min Hamming 12 — all pass in CI (run 47880368537); 2 negative controls caught (usage check disabled, close code pair)
- AES-GCM over a handle, masked GHASH (host, ASan/UBSan): CAVP gcmEncryptExtIV128/256 + gcmDecrypt128/256 at 96-bit IV / 128-bit tag, 375 per file (7,500 per file skipped by parameter, counted), 387 FAIL rejected with zeroed output; 1,428-case differential vs reference GCM both directions; 14,628 tamperings rejected; same C ‖ T under 2 RNG streams + OS RNG (40/40); 10,000 distinct IVs; usage/args 23/23 — all pass in CI (run 47892704956); 3 negative controls caught (tag check skipped: 387 FAIL accepted; flipped CAVP tag; zero-mask leak scan)
- GHASH leak scan of the GCM ctx (4-byte windows of clear H_g and every Y_i, 640 probe points): 0 hits; zero-mask RNG control trips it (31,440 hits). Buffers only — not a DCA result
- Masked AES-CMAC (host, ASan/UBSan): cmacm_test SP 800-38B App. D.1/D.3 incl. K1/K2 × 3 domains (60/60) + CAVP CMACGen 128/256 (192) + CMACVer 128/256 (480, 384 F rejected) + 3,240-case differential vs reference CMAC + RNG independence 20/20 — all pass in CI (run 47929740837); 2 negative controls caught (flipped CMACGen Mac, zero-mask leak scan)
- CMAC leak scan (core ctx + CMAC share state, 4-byte windows of k, L, K1, K2, 516 probe points): 0 hits; zero-mask RNG trips it (11,904 hits). Buffers only — not a DCA result
- HDS1 import/export (host, ASan/UBSan): 756 generator fixtures import as ê with reference-CMAC tags and export byte for byte (189 without EXPORT denied); CAVP gcmDecrypt128/256 IV96/Tag128 750 via imported keys (387 FAIL rejected); Model A → Export → Import → GCM 40/40; another data seed 756/756 rejected (also with the tag rewritten); 5,120 bit flips, 16 MAC-valid malformed, 9 bad lengths rejected with no slot; HDSE v1 rejected — all pass in CI (run 47929740837); negative control caught (MAC compare skipped: 3,652 flips accepted)
- Generator CMAC (JVM): SP 800-38B App. D + CAVP CMACGen/Ver 128/256 (672) — pass in CI (run 47929740837); HDSE v2 / HDS1 layout tests pass; 1 negative control caught
- Chow generator (JVM, stage C): FIPS-197 A.1/C.1 + CAVP HMAC_DRBG SHA-256 (240) + AESAVS DECRYPT (284) + 10,200-block differential vs JDK AES — all pass in CI; 3 negative controls caught
- BoringSSL differential (pinned 3dc4b638, tag 0.20261105.0; host, ASan/UBSan, random keys, seed = run id): Model A envelope 400/400, GCM-AE 1,200/1,200, GCM-AD 1,200/1,200 (+ tamper rejected by both 1,200/1,200), KW wrap 600/600, KW unwrap 800/800 (+ wrong KEK rejected by both 800/800), masked CMAC 1,000/1,000, HDS1 export tag 400/400 — all pass in CI (run 47943894479); 2 negative controls caught every case of every family (perturbed Hades output, BoringSSL fed a wrong key)
- Reference SHA-256 / HMAC-SHA-256 / SP 800-108 KDF (host, ASan/UBSan): FIPS 180-4 examples + CAVP SHA256ShortMsg/LongMsg (129, one-shot and byte by byte) + SHA256Monte (100) + RFC 4231 1–7 + CAVP HMAC L=32 (225) + CAVP KDFCTR HMAC_SHA256 BEFORE_FIXED RLEN 8/16/24/32 (160) — 760/760 pass in CI (run 48047507238); 3 negative controls caught (flipped MD, Mac, KO); vector files SHA-256-pinned
- Runtime SHA-256 / HMAC / KDF, unmasked by design (host, ASan/UBSan): the same vectors one-shot + chunked, KDFCTR RLEN=32 (40), 18,000-case differential vs reference, 203/203 generator KDF fixtures (seal contract) — 19,074/19,074 pass in CI (run 48047507238); 3 negative controls caught (perturbed reference, flipped KO, flipped fixture)
- Generator KDF (JVM): CAVP KDFCTR HMAC_SHA256 BEFORE_FIXED RLEN=32 (40) + JDK HmacSHA256 vs RFC 4231 1–7 — pass in CI (run 48047507238); 1 negative control caught
- Diversified constants + symbols (row 3.3, scope set now PERSISTENT + SESSION): CodeHeadersTest (500 seeds, min in-set distance 12, 59 runtime functions mapped, header scan == source scan); whole runtime suite under 3 example code seeds 47/47 each + plain 46/46 (ASan/UBSan, BoringSSL differential incl.); every library global renamed to h_<hex> — all pass in CI (run 48070563834); 3 negative controls caught (Hamming-11 candidate redrawn, duplicated code in hds_consts.h, plain names trip symbols_all_mapped)
- SESSION scope (row 3.4, host, ASan/UBSan): session_test round-trip across engines + GCM + reference CMAC under k_sess 24/24; scope byte × tag × MAC key matrix + 6 unknown scope bytes with valid MACs 120/120 (12 valid imported); 2,688/2,688 bit flips rejected with no slot; another data seed 12/12 rejected; fork + exec second process rejects the parent's blob; fork child (no exec) rejects it; reset / RNG failure + retry; gates — all pass in CI (run 48070563834, plain + 3 code seeds); 2 negative controls caught (MAC compare skipped: 1,956 flips accepted; fork reset disabled: child accepts). hds1_test T6 25/25 after a scope-check fix (run 48068861389 had accepted scope byte 0x00)
- GCM IV cap (row 3.4, SP 800-38D §8.3, per slot): gcm_test T8 counter at 2³² − 1 → 1 encryption, then 3/3 refused with `USAGE`, zeroed output and IV; decrypt unaffected; fresh slot starts at 0; T5 counter 10,000 — pass in CI (run 48070563834); negative control caught (cap check disabled: 0/3 refused)
- Sealed host library (row 3.5, x86-64 Linux, ASan/UBSan, -fvisibility=hidden, -z text, stripped, example secrets): C self-check M ‖ D == JVM sealer M_exp ‖ D_exp; 7/7 KATs == published (KAT 7 vs reference AES under test-only Ê); shipped library Model A + GCM 40/40 and HDS1 import + GCM 40/40 (gcmDecrypt128/256 IV96/Tag128, 18 FAIL → AUTH); exports = the 10 public functions; 7/7 corrupted KATs and the unsealed image silent — pass in CI, plain + 3 code seeds (run 48084232068); 2 negative controls caught (self-check override: 54–57 working keys in 64 flips; resealing refused)
- Tamper sweep (row 3.5, tiered, plain build, 1,000 flips over 888,973 non-writable bytes): working keys 0; data bytes 643/643 silent (0 crash, 0 timeout); .text 171 = 106 silent / 61 crash / 4 timeout; loader 186 = 105 silent / 78 crash / 1 timeout / 2 load refused — run 48084232068 (code-seed builds, 250 flips each: 0 working, data 166/166 silent). Integrity obfuscation only; re-seal cost not measured (Phase 4). Sweep children are RSS-capped at 512 MiB by the parent (a tampered child reached 7.36 GB uncapped and took main's runner down, run 48094615253); with main's seed: 2 + 1 + 1 + 1 children killed at the cap, 0 working keys, data bytes silent (run 48111139496)
- Kotlin API + JNI (row 3.7, x86_64 API 34 emulator, example root key): ApiShapeTest 5/5 (JVM reflection); HadesApiTest 11/11: Model A differential vs platform AES/GCM 200 keys both directions, CAVP gcmDecrypt128/256 IV96/Tag128 750/750 (FAIL → AEADBadTagException, files SHA-256-pinned), PERSISTENT round-trip, SESSION across 2 instances, KW wrap == RFC 3394, 256/256 envelope bit flips → InvalidBlob, usage/handle/arg/table-full/thread errors — pass in CI (run 48127400810); negative control caught (decrypt perturbed: 5/5 decrypt tests fail, 6/6 others pass)
- Demo + backend (row 3.8, x86_64 API 34 emulator, example root key): DemoBackendTest 6/6 (JDK AES-KW == RFC 3394 §4.1/§4.6, envelope = KW(root, H ‖ k256), payload decrypts under the JDK); DemoPayloadTest 3/3: the shipped backend payload decrypts to the expected plaintext through `DemoPayload.open`, 856/856 bit flips of iv ‖ C ‖ T → AEADBadTagException, other-root envelope → InvalidBlob — pass in CI (run 48150320767); negative control caught (decrypt perturbed: plaintext test fails at [0], 2/2 rejection tests pass)
- Attack harness (row 4.2, Release sealed host library, no sanitizer, example secrets, plain build): driver through the shipped library 180/180 output lines vs reference-made inputs (50 C.1 Model A envelopes + 1 bit-flipped, one case per IV96/Tag128 section of CAVP gcmDecrypt128/256: 50 cases, 22 FAIL → AUTH, 24 PASS with PT data, 28 encrypts verified by the reference GCM, bit flip → INVALID_BLOB, unknown handle → BAD_HANDLE); stage A and zero-RNG controls 180/180; unsealed image 0/51 unwraps; shipped library refuses the RNG hook; key check accepts C.1, rejects 130/130 (128-bit) and 257/257 (256-bit) altered candidates; report format 3/3 valid; tools build at pins (Valgrind 3.24.0 + TracerGrind, texttrace, Daredevil, JeanGrey), TracerGrind wraps the driver — pass in CI (run 48413534751); controls caught: corrupted output line reported, altered tool commit and altered Valgrind SHA-256 refused. Library 588,152 B
- BGE on plain Chow root (row 4.3, Release sealed, example secrets, plain build; `wbc-attacker`, BGE + Lepoint et al. affine-equivalence, tables carved from the `.so`): stage-A control recovered 16/16 → `root_c1`, `hds_keycheck` KEY MATCH (gate; 0.23 s extract + 7.0 s CPU); shipped stage C 8/16 key bytes from the tables (state bytes 0..7, the clear A half), E-folded half 8..15 not linearized even with E carved from the HDSE, no candidate key, not recovered within cpu_s 1800 (0.25 s + 7.0 s) — CI run 48436900701
- DCA on plain Chow root (row 4.4, Release sealed, example secrets, plain build; `wbc-attacker`, Bos et al. CHES 2016, round-1/round-2 CPA over a software computation trace of the extracted tables): stage-A control recovered 16/16 → `root_c1`, `hds_keycheck` KEY MATCH (gate; traces-to-recover 32, extract 0.13 s + cpa 7.0 s CPU); shipped stage C 8 raw K'_0 bytes (clear half 0..7), round-2 route blocked by internal encodings and the E-half by masked E, no candidate key, not recovered within 512 traces / cpu_s 1800; live TracerGrind path ran but the texttrace format was unmatched — CI run 48451695589
- DFA on plain Chow root (row 4.4, same build; `wbc-attacker`, phoenixAES, inverse-cipher Piret–Quisquater fault model, faults by binary patching): phoenixAES genuinely ran on both stage A and stage C but recovered no key-checked master — 200 faults, all 200 effective in the clear half, bounded to 8/16 by the E-encoded output half that no stage strips (0/16 on the sealed build). No full-recovery control exists for last-round DFA here; result anchored by the BGE/DCA 8/16 wall + offline pipeline validation. Recorded, non-gating; full recovery needs E (4.6) — CI run 48451695589
- DCA traces to recover root key: 32 on the stage-A control (gate); not recovered on the shipped stage-C target within 512 traces (row 4.4 above)
- DCA on the masked working-key core (4.5, Release sealed, example secrets, plain; `wbc-attacker`, Bos et al. CHES 2016, live TracerGrind, signed two-channel CPA): gate = zero-mask `libhades_sealed_th.so` → `wk_a1` (FIPS-197 A.1) KEY MATCH 16/16 at corr +1.000 in 48 traces (pos 0..11 via the DATA/ADDRESS S-box channel, 12..15 via MixColumns), shuffled control KEY MISMATCH; shipped masked `libhades_sealed.so` not recovered at order 1 (31 traces, 1800 s CPU) nor order 2 (31 traces, 2400 s, bytes 0..11 only) — acquisition-bound below the 48 traces the unmasked gate needed, so not a measure of the mask (5000 = nominal cap) — CI run 48799933272
- E rebuild + re-seal (4.6, T3, Release sealed, example secrets, plain; `wbc-attacker`, offline from the untouched `.so`, docs/android.md §5.4): `E` rebuilt as `HDSE = W ⊕ KDF(M‖D)` with `k_sc`/`y`/`W` pinned jointly by an HDSE-magic oracle in offline_cpu_s 67.56, decodes a published HDS1 fixture ê to `root_c1` (KEY MATCH); a copy with one inert non-writable padding byte flipped is driven silent (SILENT OK) and, re-sealed with `W'=HDSE⊕KDF(M'‖D)` (0.004 s), passes its KATs (HARNESS OK); pre-seal negative control `libhades_unsealed.so` COST COLLAPSED (marker present) — gate + negative control pass in CI (run 49867204885); analyst ≈ 1–3 days offline / minutes with a debugger
- HDS1 forgery oracle (4.7, T4, Release sealed, example secrets, plain; `wbc-attacker`, live TracerGrind): the verify's `T ⊕ T_blob` is register-only, so the attack recombines the two masked-CMAC shares `t0`,`t1` (`t0 ⊕ t1 = T`) from the `[M]` trace of 6 live imports (118 candidate tags ranked, the engine imports and accepts 1); a generator-never-issued blob (fixture ê, usage 0x3f→0x06) then imports and GCM-verifies under `root_c1` (FORGERY ACCEPTED); negative control `hds1_forge_negctl_noracle` (guessed tag, no memory read) → INVALID_BLOB, no slot — gate + control pass in CI (run 50144852209); cost = 1 share observation per blob (debugger), wall_s 208 / cpu_s 16.1 / 2.70 GB per trace is the pipeline cost
- Per-block latency (root vs native AES): _not measured_
- C runtime root v2 (host, ASan/UBSan, Ê in the harness): C.1 (stages A/B/C × 3 seed pairs, 9,000 blocks) + chow-math §11 differential — 102 example keys over 3 seeds × 100 = 10,200 blocks vs reference AES and AESAVS DECRYPT 284/284 (150 table generations) — all pass in CI (run 47871343116); 8 negative controls caught (incl. v1 blob rejected, wrong data seed)
- Root v1 → v2 regression (JVM): byte-identical except exactly the 8 folded Tyi_1 and 8 T10 tables, stages A/B/C × 3 seed pairs — pass in CI (run 47871343116)
- Chow root blob (v2): 520,208 B (16 B header + 520,192 B tables, XOR packed), unchanged by folding E; ~32 ms to generate on JVM (local)
- Plugin (row 3.6, TestKit fixture app, AGP 9.1.1, NDK 28.2): debug `exampleSecrets()` (3 ABIs) + release with random secrets outside the project (2 ARM ABIs): exports == {JNI_OnLoad}, no `HDS_`/`hds_` bytes in the shipped .so or symbol in its unstripped twin, W recomputed over the shipped file found once with the marker gone, no key / seeds / clear HDSE / HDSR-HDSE file in the APK or build log, two release builds differ (bytes + constants), two pinned-seed builds identical, 4 refusals — 4/4 pass in CI (run 48127400810, after 3.7 dropped `--no-gc-sections` and added the perturbDecrypt refusal); negative control caught (symbol map disabled: 52 plain names in arm64-v8a and x86_64)
- Table size in APK: libhades.so (root 520 KB + runtime + JNI, `--gc-sections`) = 576,656 B arm64-v8a, 565,976–566,024 B armeabi-v7a, 586,112 B x86_64 (stored uncompressed); fixture APK 3,267,458 B release / 4,192,822 B debug (run 48127400810)
