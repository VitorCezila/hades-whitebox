# PROGRESS — Hades

> **Keep this file short and bounded (~one screen). It is state, not a journal.**
> Detailed history lives in git commits and in `docs/` attack reports — never here.
> Update it when a milestone's status changes. **Overwrite** the sections below; do not append.
> Under "Latest numbers", keep only the most recent value per metric.

## Current focus

**Phase 5 — Harden: step 5.7, anti-DFA (duplicated rounds 8–10, branch-free contamination).**
The plan is `docs/harden.md`, decided 2026-12-18:
- the domain (HDSE) leaves the `.so` and is provisioned by the backend under the root — done in 5.4;
- `bindToDevice` = the `DEVICE` scope over an Android Keystore key — done in 5.5;
- obfuscation is generator source-level (no O-LLVM fork);
- anti-instrumentation goes last, measured with Frida on the emulator;
- large DCA acquisitions run nightly or on dispatch.

Every countermeasure PR measures before (a test-only control with that countermeasure off) and after
(the shipped build) in the same CI run. Phase 4 + the 5.3–5.6 results are in `docs/attack-report.md`.
5.6 is done (PR #45): the masked core has per-round tables, a per-byte remask, shuffled byte and
column order, 8 branch-free dummy rounds, per-slot re-randomized ê and a raw-syscall RNG.
5.7 is next. It is crypto, so it enters plan mode. **`harden.md` is never given to `wbc-attacker`.**

## Milestones

| Phase | Status | Definition of done |
| --- | --- | --- |
| 0 — Study | ✅ done | `design.md` + `CLAUDE.md` written; vectors to be gathered in Phase 1 |
| 1 — Core | ✅ done | AES-128 Chow root (`unwrap` only) + AES-KW in C; passes FIPS-197 and RFC 3394 on host |
| 2 — Key domain | ✅ done | `KeyHandle`, `unwrap`/`wrap`/`import`, AES-GCM over encoded key; round-trip + differential vs BoringSSL |
| 3 — Android | ✅ done | Gradle plugin + per-build seed, AAR with JNI, self-check on load; demo app decrypts a backend payload |
| 4 — Break | ✅ done | `attacks/` with BGE, DCA, DFA (+ E/seal, HDS1 forgery) vs phases 1–3; `docs/attack-report.md` gives the cost per layer |
| 5 — Harden | 🔄 in progress (plan done) | External encodings, masking, anti-DFA, obfuscation, silent failure, `bindToDevice`; before/after metric each |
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

## Next up (Phase 5)

Each item is one PR; its oracle, negative control and before/after metric are in `docs/harden.md` §11.

- [x] Phase 5 plan (`docs/harden.md`; domain off the image, DEVICE scope, source-level obfuscation, Frida on emulator)
- [x] 5.2 DCA acquisition baseline for the masked core (cheaper capture, nightly thousands; `wbc-attacker`)
- [x] 5.3 Root v3: external encoding G (64-bit linear) on the A half (BGE A-half 8/16 → 0/16)
- [x] 5.4 Domain off the image: backend `env_dom` under the root, `provision`, seal v2
- [x] 5.5 `bindToDevice`: `DEVICE` scope over an Android Keystore key
- [x] 5.6 Masking: per-round masks, shuffling, dummy rounds, slot re-randomization
- [ ] 5.7 Anti-DFA: duplicated rounds 8–10, branch-free contamination
- [ ] 5.8 Source-level obfuscation + HDS1 verify decoys
- [ ] 5.9 Anti-instrumentation (TracerPid, prologue checksums), Frida on the emulator
- [ ] 5.10 Re-run all attacks; `attack-report.md` with before/after (closes Phase 5)

## Open questions

- Phase 6 review items still open: `docs/product.md` §11 (bundle mask scope, asset loading, seal
  placeholder, keytool form). The NDK requirement goes away with the sealed AAR (decision 1).
- Root A half: closed by 5.3. G (64-bit linear external encoding on bytes 0..7) takes BGE from a
  verified 8/16 to 0/16; DCA/DFA unchanged (already non-recovering on stage C; the prior DCA "8/16"
  was an unverified candidate count, corrected in `attack-report.md`). Completing the root key via
  BGE-with-`E` stays unmeasured until 5.10. G resists BGE/DCA generic carving but is **lifted offline
  by the 4.6 tail reconstruction** (`RootExt`, ~74 s): it raises A-half carving cost, it is not a
  secret-key store. An external encoding whose material is outside the image (`bindToDevice` / backend
  secret) is still needed to make G cost a reverse engineer anything — 5.10.
- Masked core after 5.6: decision 6 is **not met** for DCA. The 5.2 control also resists generic DCA
  at 5000 traces (order 1 and 2), so generic DCA cannot show before→after. What moved is acquisition:
  the shipped core gives 0 alignable traces. An implementation-aware attacker (per-trace re-alignment,
  mask/permutation recovery) and syscall-level RNG zeroing (seccomp/ptrace/patch + re-seal) are not
  measured → 5.8 / 5.10.
- Masked-core latency: `maes_bench` gates only AES-128 encrypt at 5×. AES-256 encrypt measured 3.91×
  (run 50940321564) and **5.04×** (run 50935309465) on CI runners. Decide whether to gate the worst
  mode and lower D (D = 8 now), or accept AES-256 above 5×.
- E/seal: 5.4 moved HDSE off the image, so the 4.6 offline E-rebuild finds nothing in the untouched `.so`.
  E arrives at runtime via the backend's `env_dom` under the root. Honest limits (`harden.md` §3):
  env_dom is public and the same for every install, and a debugger still reads E from the heap after
  `provision`. 5.5 makes E insufficient for a lifted DEVICE blob (it needs `d_sec`), but E still opens
  PERSISTENT blobs.
- DEVICE scope (5.5): the limits are measured or stated, not closed.
  - On the original device the Keystore is an oracle, and `d_sec` crosses the Kotlin heap once per
    bind and sits in the engine as E(d_sec).
  - No key attestation; software-only Keystores still bind and report `SOFTWARE`.
  - A real second device and a real process restart are not tested (emulator: new instance + alias
    deletion).
  - Cross-scope safety rests on the scope byte selecting k_dev. A k_mac-fallback regression test now
    guards it (device_test D4).
- HDS1 forgery (4.7: share recombination, 118 candidates → 1, one observation per blob) → 5.8
  (decoys + obfuscation). After 5.4 `k_mac` is off the image. A debugger still forges
  (`key-domain.md` §9.2).
- `product.md` §4.1 domain bundle vs `harden.md` §3: Phase 6 must reconcile them (HDSE now comes
  from the backend).
- JNI: one global mutex serializes every operation of every `Hades` instance (android.md §8, 3.7).
  Benchmark multi-threaded use in Phase 6; per-engine locking if it matters.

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
- BGE on the Chow root — 5.3 before→after (Release sealed, example secrets, plain; `wbc-attacker`, BGE + Lepoint et al. affine-equivalence, tables carved from the `.so`): stage-A control still 16/16 → `root_c1` KEY MATCH (gate). Before = `libhades_sealed_gid.so` (G forced to identity): A-half **8/8** key bytes verified vs K10 (the v2 wall). After = shipped v3 (G on bytes 0..7): A-half **0/8** — the 8 affine-key candidates are all wrong; no master either way (E-half never completed). extract ~0.21 s + BGE ~5.1 s CPU — CI run 50682757307
- DCA/DFA on the Chow root — unchanged by 5.3 at the verified level (`wbc-attacker`): DCA's only verified recovery is the stage-A round-2 gate (16/16, 32 traces); on stage C the round-1 CPA ranks 8 A-half candidates but 0 are correct (verified vs K10), on both the G-off control and v3. DFA (phoenixAES, 200 faults) recovers no master on either. The prior 4.4 "8/16" was that unverified candidate count — corrected in `attack-report.md` — CI run 50682757307
- Masked core 5.6 before→after (Release sealed, example secrets, plain; `wbc-attacker` + recorded DCA at N = 5000): gate = zero-mask 5.2 control `m52_th` → `wk_a1` KEY MATCH 16/16 in 48 traces, shuffled control KEY MISMATCH. Before = `libhades_sealed_m52.so`: **not recovered** at order 1 (acq 4040 s, analysis 481 s CPU, 0.79 s/trace) or order 2 (377 s CPU) within 5000. After = shipped: **0 usable traces** at order 1 and 2 (no per-decrypt period; 4,132 MiB text per 48 decrypts). `LD_PRELOAD` getrandom: 5,795 calls zeroed on the control, **0** on the shipped `.so` (inline syscall). Generic DCA does not separate before from after (decision 6 not met) — CI runs 50940321564, 50935309465
- Masked core 5.6 correctness (host, plain + 3 code seeds): maes_kat FIPS-197 C.1/C.3 + AESAVS 1,378 × 3 domains + 12,000-block differential; GCM/KW/CMAC/HDS1/SESSION/DEVICE/sealed/BoringSSL suites unchanged and passing; maes_shuffle χ² byte order 240.1 (crit 340.6), columns 11.8 (44.8), dummy positions 10.9 / 20.3 (60.1 / 67.1); leak scan 0/16,600 probes, pairwise shared masks 0/8,000; slot ρ: raw h ≠ ê 60/60, two imports differ 60/60, exports identical 60/60 — all pass in CI (run 50935309465, `vector-check` clean); controls caught (zero mask 1,183,600 hits, 5.2 core 4,800/4,800 shared masks, biased permutation 3/3, ρ = 0 60/60)
- Masked core latency (5.6, `maes_bench`, CI Release x86-64, D = 8, ratio to the 5.2 core): AES-128 enc 2.91× / dec 2.88×, AES-256 enc 3.91× / dec 3.77× (run 50940321564); D sweep 2.14× (D = 0) to 2.91× (D = 8); another run read AES-128 enc 3.99× and AES-256 enc 5.04× (run 50935309465)
- DCA on the masked working-key core (5.2, Release sealed, example secrets, plain; `wbc-attacker`, Bos et al. CHES 2016, live TracerGrind, batched capture + Walsh–Hadamard-folded order-1 CPA / POI-bounded order-2 combining): gate = zero-mask `libhades_sealed_th.so` → `wk_a1` (FIPS-197 A.1) KEY MATCH 16/16, shuffled control KEY MISMATCH; shipped masked `libhades_sealed.so` **not recovered at order 1 within 5000 traces** (candidate ≠ `wk_a1`; acq 4396 s, analysis 576 s CPU, 0.86 s/trace) nor **order 2 within 5000** (analysis 487 s CPU; bytes 0..11 only — the J0 counter bytes 12..15 have no second-order share pair, so order 2 never assembles a full master). A real baseline, no longer acquisition-bound (4.5 stopped at 31); the *before* of 5.6 — CI run 50391168172
- E rebuild offline — 5.4 before→after (T3, Release sealed, example secrets, plain; `wbc-attacker`, offline from the untouched `.so`, docs/harden.md §3). Before (seal v1, root v3): `E` rebuilt as `HDSE = W ⊕ KDF(M‖D)` with `k_sc`/`y`/`W` pinned jointly by an HDSE-magic oracle in offline_cpu_s ≈74, decoding a published HDS1 fixture ê to `root_c1` (KEY MATCH; run 50682757307). After (seal v2): `W` is a pure mask, so `W ⊕ KDF(M‖D) = 0` on the untouched file — the HDSE-magic oracle exhausted the grid in **offline_cpu_s 186.15 with 0 hits** (budget 300), `not_recovered`, no key. `wbc-attacker` independently confirmed (static analysis of the shipped `.so`): the only `HDSE` ASCII is an opcode coincidence (`0f 85`) in the R-X segment, and the 176-B seal slot is 176/176 random bytes (a pure mask) — **E has left the image**. The 4.6 target test is now a recorded non-gating observation; the pre-seal negative control still COST COLLAPSED (run 50805959641). Honest limits unchanged: env_dom public, and E is still reachable via env_dom + a heap read after `provision` (runtime, not offline; `bindToDevice` in 5.5 raises that cost)
- HDS1 forgery oracle (4.7, T4, Release sealed, example secrets, plain; `wbc-attacker`, live TracerGrind): the verify's `T ⊕ T_blob` is register-only, so the attack recombines the two masked-CMAC shares `t0`,`t1` (`t0 ⊕ t1 = T`) from the `[M]` trace of 6 live imports (118 candidate tags ranked, the engine imports and accepts 1); a generator-never-issued blob (fixture ê, usage 0x3f→0x06) then imports and GCM-verifies under `root_c1` (FORGERY ACCEPTED); negative control `hds1_forge_negctl_noracle` (guessed tag, no memory read) → INVALID_BLOB, no slot — gate + control pass in CI (run 50144852209); cost = 1 share observation per blob (debugger), wall_s 208 / cpu_s 16.1 / 2.70 GB per trace is the pipeline cost
- Domain off the image (5.4, seal v2 + provision; host sealed suite + generator + emulator): `HDS_Engine_Init` leaves the engine unprovisioned (`HDS_ERR_NOT_PROVISIONED`, min pairwise Hamming 12 over 9 codes); `HDS_Engine_Provision` unwraps the backend's `env_dom` (192 B = `C[0..7] ‖ Ê(C[8..])`) under the root and re-entangles the delivered HDSE with the self-check digest (seal v2 `W = KDF(M_exp‖D_exp)`, pure mask). sealed_test T7: before provision ops are NOT_PROVISIONED; wrong-root / bit-flip / key-header / Model-A envelopes → INVALID_BLOB, still unprovisioned; the real env_dom provisions and decrypts; T1–T6 provision first and hold (a patched image provisions but binds a garbage E → silent). Generator EnvDomTest (JDK clear-KW round-trip to `Ê(H_dom) ‖ HDSE` for 3 data seeds) + SealerTest v2 (W = pure mask) + CodeHeadersTest (9 codes). Emulator: HadesApiTest provisioningGate; demo/`:hades-test` provision from the plugin's `assets/env_dom.bin` — all pass in CI (run 50805959641, plain + 3 code seeds + emulator + plugin TestKit)
- Per-block latency (root vs native AES): _not measured_
- C runtime root v3 (host, ASan/UBSan, Ĝ in the harness: G on bytes 0..7 + Ê on 8..15): C.1 (stages A/B/C × 3 seed pairs) + chow-math §11 differential (102 example keys × 100 blocks over 3 seeds + AESAVS DECRYPT 284/284) through the Ĝ harness; v1 and v2 blobs rejected by the v3 loader — all pass in CI (run 50648284117, plain + 3 code seeds); negative controls caught (incl. v2 blob rejected, flipped input-layer entry, wrong data seed)
- Root v3 overlay (JVM): with G forced to the identity the v3 blob's main tables are byte-identical to the v2 blob's (RootV3Test.gIdentityControlIsAPureOverlayOverV2); sampled L invertible for every example seed — pass in CI (run 50648284117)
- Chow root blob (v3): 582,160 B (16 B header + 582,144 B body = 520,192 B tables + 61,952 B external-encoding layers: L, input layer, output layer); v2 was 520,208 B
- Plugin (row 3.6, TestKit fixture app, AGP 9.1.1, NDK 28.2): debug `exampleSecrets()` (3 ABIs) + release with random secrets outside the project (2 ARM ABIs): exports == {JNI_OnLoad}, no `HDS_`/`hds_` bytes in the shipped .so or symbol in its unstripped twin, W recomputed over the shipped file found once with the marker gone, no key / seeds / clear HDSE / HDSR-HDSE file in the APK or build log, two release builds differ (bytes + constants), two pinned-seed builds identical, 4 refusals — 4/4 pass in CI (run 48127400810, after 3.7 dropped `--no-gc-sections` and added the perturbDecrypt refusal); negative control caught (symbol map disabled: 52 plain names in arm64-v8a and x86_64)
- Table size in APK: libhades.so (root 520 KB + runtime + JNI, `--gc-sections`) = 576,656 B arm64-v8a, 565,976–566,024 B armeabi-v7a, 586,112 B x86_64 (stored uncompressed); fixture APK 3,267,458 B release / 4,192,822 B debug (run 48127400810)
- DEVICE scope (5.5, host, ASan/UBSan, plain + 3 code seeds): device_test reference KDF + CMAC differential 756/756 imported as ê, 567/567 runtime exports open under the reference, GCM == reference 756/756; cross-engine round-trip 40/40; 6,656/6,656 bit flips, another d_sec 756/756, another data seed / unbound / k_mac fallback / relabelled scope / bad lengths 576/576 rejected with no slot; engine leak scan 0 clear hits (encoded probes 42/42); sealed_test T3 DEVICE import + GCM 40/40, NewDeviceSecret rebinds 2/2, 13 exports; HadesApiTest 15/15 incl. DEVICE export → new instance → import, lost Keystore key → `fresh = true` + InvalidBlob — all pass in CI (run 50869788296); controls caught (MAC skipped: 756 wrong-d_sec accepted; pad off: 567 exports == slot key; harness wrong secret fails line 4; perturbed decrypt: 6/6 decrypt tests fail, 9/9 others pass)
- Code lifting of an exported blob — 5.5 before→after (T5, Release sealed, example secrets, plain; `wbc-attacker`, `attacks/device/lift.py`, E granted from `domain/d1.hdse`): before = PERSISTENT blob + E → `wk_a1` KEY MATCH, offline_cpu_s 0.0047, 0 queries; gate = DEVICE blob + the original EXAMPLE d_sec → KEY MATCH; after = DEVICE blob without d_sec **not recovered** within cpu_s 300 (offline_cpu_s 0.0059, 5 live imports: fresh device, attacker d_sec, unbound, relabel 0x01/0x02 — all INVALID_BLOB; E-only decode masked by the pad) — CI run 50869788296. Near-tautological by construction (a 256-bit PRF key); what it measures is that a lift no longer suffices
