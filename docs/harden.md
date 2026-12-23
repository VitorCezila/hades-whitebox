# Harden — Phase 5 plan (external encodings, domain off the image, bindToDevice, countermeasures)

_Status: Phase 5 complete (5.10 closed it). Last updated: 2026-12-23 (§10: the close as run — every
countermeasure re-measured on one commit, `docs/attack-report.md` rewritten v2; the Frida gate is the
one item not measured, blocked by hosted-emulator infra)._

This is the specification for Phase 5 of the roadmap (`design.md` §10). Phase 5 is done when
**each countermeasure has a before/after attack number**. Each sub-step listed in `PROGRESS.md`
implements one section here and closes with the oracle in §11. If code and this document disagree,
one of them is a bug. If this document and `design.md` disagree, `design.md` wins.

**No security claim is made here.** Every countermeasure below is a hypothesis about raising the
cost of an attack. The attack suite decides, by a number, whether it did (`CLAUDE.md` §1). A
countermeasure whose "after" number doesn't move is recorded as such. It is not argued away.

**Adversarial separation.** This document describes countermeasure internals. It is **never** given
to the `wbc-attacker` agent, and no prompt to that agent quotes it (`attacks.md` §1 decision 1). The
agent works from the public interface, the compiled library and its own previous reports. It may
read this document only *after* a break, to explain the break.

---

## 0. What Phase 4 says must change

From `docs/attack-report.md` (CI runs cited there):

| Phase 4 result | Consequence for Phase 5 |
| --- | --- |
| 4.3/4.4: BGE and DCA take 8/16 root key bytes from the clear A half (bytes 0..7) in about 7 s | An external encoding on the A half (§2) |
| 4.5: the masked core resisted 31 captured traces, which is acquisition-bound and not a cost | A real DCA baseline before the masking changes (§5) |
| 4.6: `E` rebuilt offline from the untouched `.so` in 67.56 s; re-seal 0.004 s | E must not be derivable from the file (§3); lifted copies need device material (§4) |
| 4.7: HDS1 forgery by recombining the CMAC shares (118 candidates, 1 observation per blob) | Verify hardening and obfuscation (§8) |
| 4.4 DFA: 200/200 faults effective in the clear half, recovery bounded by E | Anti-DFA redundancy (§7), measured as the share of exploitable faults |

## 1. Decisions this plan rests on

User decisions, taken on 2026-12-18:

1. **The material that isn't in the image comes from both the backend and the device.**
   - The domain file HDSE (E, app tag, ê_mac) leaves the `.so`. The backend delivers it once,
     wrapped under the white-box root (§3).
   - `bindToDevice` adds the `DEVICE` export scope, bound to an Android Keystore key, against code
     lifting (§4).
2. **Binary obfuscation is generator source-level.** The generator emits per-code-seed obfuscated C
   for the critical routines (§8) and builds with the stock NDK. There is no O-LLVM fork. This amends
   `design.md` §8 and closes its §11 maintenance risk.
3. **Anti-instrumentation is in Phase 5, as the last countermeasure step (§9).** It is measured
   with a pinned Frida on the x86_64 emulator in CI.
4. **Large DCA acquisitions run nightly and on manual dispatch.** Pull requests run a smoke budget
   plus every control. The recorded numbers come from the nightly or dispatch run, which is cited
   in the row.

Technical decisions in this plan:

5. **Before and after in the same CI run.** Each countermeasure PR builds a test-only control with
   that one countermeasure switched off, only under `HADES_ATTACK_CONTROLS=ON` and never shipped.
   This is the "before". The shipped Release sealed build is the "after". The Phase 4 number is
   quoted as context, but the "before" is re-measured, because earlier Phase 5 steps change the
   build.
6. **A "not recovered" counts only when** the same attack recovered the key, or forged, from its
   weakened control in the same run (`attacks.md` §7).
7. **The external encoding G comes from the code seed.** In the product shape (`product.md` §2)
   the root's encodings come from the keytool's table seed, so G moves with them.
8. **Mixing bijections stay uniform in `GL(n,2)`** (`chow-math.md` §1). 4.3 showed that BGE strips
   the internal encodings whatever the sub-block ranks are, so a rank condition has no measured
   value. This closes the `PROGRESS.md` open question.
9. **No Gradle DSL opt-outs in Phase 5.** Every protection is on, and the controls of decision 5
   are test-only. The visible opt-outs of `design.md` §8 ("secure by default") come with the
   product shape (Phase 6), each with its own attack-cost number.
10. **Order.** 5.2 (baseline) → 5.3 (G) → 5.4 (domain) → 5.5 (device) → 5.6 (masking) → 5.7
    (anti-DFA) → 5.8 (obfuscation and verify) → 5.9 (anti-instrumentation) → 5.10 (close).
    Obfuscation comes after the routines it obfuscates exist. Anti-instrumentation is last
    (decision 3).

## 2. Root external encoding on the A half (5.3), root format v3

Root v2 (`key-domain.md` §4) has the identity external encoding on bytes 0..7, which is the entry
4.3 and 4.4 used. Root v3 computes

```
Root''(y) = Ĝ( InvCipher_K( Ĝ⁻¹(y) ) )      Ĝ = G on bytes 0..7,  E_{b−8} on byte b ∈ 8..15
G(x)      = L · x                            L ∈ GL(64, 2),  x ∈ GF(2)^64 (bytes 0..7, bit 0 = LSB)
```

- **Sampling.** `L` is drawn from `DRBG(code_seed, "hades/root-ext/v1")` with the `chow-math.md` §6
  procedure (uniform entries, invertibility by Gaussian elimination, redraw on singular). The same
  matrix is used for input and output: KW feeds the output A back as the next input A, so they must
  match.
- **KW unwrap closes under G** (RFC 3394 §2.2.2). G is linear, so `G(A ⊕ t) = G(A) ⊕ L·t`. With A
  held only as `G(A)`:
  ```
  Â ← G(C_0)                                   (runtime, once; C_0 is public ciphertext)
  B ← Root''( (Â ⊕ L·t) ‖ Ê(R_i) )             = ( G(A'), Ê(R_i') )
  final check: Â == G(A6A6A6A6A6A6A6A6)        (a constant; folded with the H check, single exit)
  ```
  The clear A is never formed. A is not secret (`key-domain.md` §4); G exists to deny BGE and DCA a
  clear round-1 input and round-10 output. `L·t` and `G(C_0)` are computed in the runtime over
  public values. L is in the image, which is the static-analyst limit of §3.
- **The backend doesn't change.** The Model A envelope stays standard RFC 3394, because the root's
  input is always computed by the runtime. `design.md` §8 "External encodings" is amended to say so.
- **Folding.** G mixes all 8 bytes, so it can't be folded into the per-byte round-1 tables:
  - an **input layer** of 8 tables `y_b → L⁻¹ slice` (8 → 64 bits, nibble-encoded output) plus a
    nibble XOR tree into the round-1 input encodings of the A-half bytes;
  - an **output layer** that takes the T10 outputs of bytes 0..7 into a 64-bit mix the same way.
  The table layout, the encodings on the new wires and the size (an estimated +90 KB; measured, not
  promised) are pinned in the step's `table-format.md` update. The version goes to `3`. v2 is
  rejected by the v3 loader.
- **Honest limit.** L and the layers are in the image. G removes the clear entry; it doesn't make
  the root's key secret against an attacker who strips G as well. BGE-style attacks on the inner
  rounds don't need the outer rounds at all (Billet et al. §4). The measurement says which route the
  attacker takes.

## 3. Domain off the image (5.4)

4.6 rebuilt `HDSE = W ⊕ KDF(M ‖ D)` from public inputs. In 5.4 HDSE is no longer in the `.so`. The
backend delivers it once, through the white-box root:

```
env_dom   = KW_root( H_dom ‖ Ê⁻¹(HDSE) )          plaintext 8 + 176 = 184 B, envelope 192 B
unwrap    → Ê( H_dom ‖ Ê⁻¹(HDSE) ) = Ê(H_dom) ‖ HDSE      (root v3 output on the R half is Ê)
```

- **Ê⁻¹ is applied by the backend** to each 8-byte semiblock (E_{q mod 8}⁻¹ on byte q). The root's
  folded E then writes the clear HDSE straight into the output buffer. In the image, E exists only
  fused with K inside the root tables. The backend knows E because it holds the app's data seed
  next to the root key.
- **H_dom** = `'H' ‖ 0x01 ‖ 0x10 ‖ 0x00 ‖ 00 00 00 00`, where alg byte `0x10` means "domain". It is
  never accepted as a key envelope, and a key envelope is never accepted as a domain. The check
  decodes `Ê(H_dom)` **under the E just delivered** (`header_decode` with the new domain) and folds
  it with the KW ICV and the HDSE magic/version into one decision with a single exit. No E-dependent
  constant goes into the image.
- **The seal keeps the entanglement** (`android.md` §1 decision 1, §5.3), with no HDSE in it:
  ```
  W          = KDF(K_I = M_exp ‖ D_exp, label = "hades/seal/v2", context = ∅, L = 8·176)
  HDSE_used  = unwrap(env_dom)[8..183] ⊕ W ⊕ KDF(M ‖ D, "hades/seal/v2", ∅, 8·176)
  ```
  On an untouched `.so` the two KDF terms cancel. A patched segment or a failing KAT gives a garbage
  HDSE, silently, as in Phase 3. W reveals nothing about HDSE. The `.data` slot keeps its size, so
  the sealer, the marker and the refusals of `android.md` §5.3 are unchanged except for the label.
  **Superseded in step 6.3 by seal v3** (`product.md` §4, `table-format.md` HDSB v1): W moves
  into the root bundle and is keyed by `M_exp ‖ D_full`, with D_full covering KAT 7 over the
  delivered root and that root's hash; the `.data` slot, the marker and the sealer are gone.
  The provisioning formula keeps its shape with the label `"hades/seal/v3"`.
- **API.**
  - C: `HDS_Engine_Provision(HDS_Engine*, const uint8_t* env, size_t len)`.
  - Kotlin: `Hades.provision(envelope: ByteArray)`. The envelope is root-wrapped, so it carries no
    clear key material across the heap (`design.md` §6).
  - Every other operation on an unprovisioned engine returns `HDS_ERR_NOT_PROVISIONED`, a new
    diversified code, which Kotlin throws as a usage error. This is a usage state, not tamper
    detection, so a distinct result gives away nothing (`CLAUDE.md` §2 applies to tampering).
  - The app persists `env_dom` and passes it on every init. Re-provisioning replaces the domain.
- **Backend.** `demo/backend domain` writes `env_dom`. The demo ships it next to `envelope.bin`.
- **Self-test.** KAT 7 still runs the root over the self-test pair `(y, Root''(y))` (`android.md`
  §5.2). E_st is unchanged.
- **Honest limits.**
  - `env_dom` is the same for every install of an app. Anyone who installs the app can fetch it.
  - A debugger reads HDSE from the heap after provisioning (as `android.md` §5.4 already states).
  - Whoever recovers the root key K gets E, by comparing the tables' R-half outputs with
    `InvCipher_K`. **E now rests on the root and on running the app, not on the file.**
  - Model B blobs built into the APK can be imported only after provisioning.
  - Product shape: `product.md` v1 §4.1's domain bundle carried HDSE. v2 §4 adapts it to this
    section: the root, not the domain, is delivered as a bundle (§12).

## 4. `bindToDevice`: the `DEVICE` scope (5.5)

`design.md` §5 defines `DEVICE` as "restarts, same app **and** same device". The threat is code
lifting: copying the app's files and the library to another device.

- **Device secret.**
  - At the first init, the runtime draws `d_sec` (32 B) from its RNG.
  - Kotlin encrypts it with a non-exportable Android Keystore AES-256-GCM key (alias per app;
    StrongBox when present, otherwise TEE; which one is recorded in the test output) and stores
    `iv ‖ c ‖ tag` in the app's private storage.
  - On later inits, Kotlin decrypts it with the Keystore, passes it to native once, and zeroizes the
    `ByteArray`.
- **DEVICE blob.** This is HDS1 scope byte `0x03`, with a 16 B nonce after the reserved byte:
  ```
  pad   = KDF(d_sec, "hades/device-pad/v1",  context = nonce, L = 8·|ê|)
  field = ê ⊕ pad
  k_dev = KDF(d_sec, "hades/device-mac/v1", context = ∅,     L = 128)   (AES-128 CMAC key)
  MAC   = CMAC_k_dev(magic ‖ app tag ‖ alg ‖ usage ‖ 0x03 ‖ 0 ‖ nonce ‖ field)
  ```
  - The exact layout (lengths 64/80 B) is pinned in the step and in `key-domain.md` §9.2.
  - Import folds every check into one decision, as HDS1 already does.
  - `k_dev` is converted to shares at derivation and is used only through the masked CMAC, as
    k_sess is (`android.md` §6). The KDF itself is unmasked by design (row 3.2), so `d_sec` and
    `k_dev` exist in the clear for the length of one derivation.
- **Honest limits.**
  - `d_sec` crosses the Kotlin heap once per init.
  - On the original device, a root attacker can use the Keystore as an oracle anyway.
  - `DEVICE` stops a **lifted** copy on another device. It does nothing against an attacker on the
    original device.
  - Without a Keystore (or with a software-only Keystore), `DEVICE` binds to nothing stronger than
    the app's storage. The engine reports which backing it got, and it doesn't refuse.
- **Kotlin API.** `hades.export(key, Scope.DEVICE)`; `import` accepts the scope.
- **Amended in step 5.5 (2026-12-21).**
  - **API (user decisions).**
    - `hades.bindToDevice(): DeviceBinding(backing, fresh)` is explicit and is called after
      `provision()`. Before the bind, a DEVICE export throws `Usage`.
    - When the sealed `d_sec` can't be opened (alias missing or invalidated, bad tag, file
      missing), a new secret is drawn and `fresh = true` is reported. Old DEVICE blobs then fail
      with `InvalidBlob`. Nothing is thrown as tamper.
    - Keystore details:
      - alias `hades.device.v1`, AES-256-GCM, no user authentication;
      - StrongBox when `FEATURE_STRONGBOX_KEYSTORE` is present, otherwise TEE/software;
      - the backing is taken from `KeyInfo`;
      - the sealed form (`iv ‖ c ‖ tag`, AAD `"hades/device-seal/v1"`) lives in
        `noBackupFilesDir/hades/device.bin`.
  - **C API.**
    - `HDS_Engine_NewDeviceSecret(engine, out, 32)` draws `d_sec`, binds it, and returns it once
      for the Keystore seal.
    - `HDS_Engine_BindDevice(engine, d_sec, 32)` binds an unsealed one.
    - Both need a provisioned engine. Re-provisioning unbinds, because E changes.
    - `HDS_SCOPE_DEVICE` is a new diversified scope constant.
  - **Engine state.**
    - The engine keeps `E(d_sec)` and `E(k_dev)`, made from shares (`hds_domain_from_shares`).
      `k_dev` is used only through the masked CMAC.
    - Each pad recombines `d_sec` from shares for one KDF call. The KDF is unmasked by design.
  - **Import.**
    - The public scope byte selects the layout, since 64 B is DEVICE-128 or HDS1-256
      (`key-domain.md` §9.2).
    - On an **unbound** engine, a DEVICE blob is `INVALID_BLOB`, not `USAGE`. A scope-byte bit
      flip `0x01`/`0x02` → `0x03` must fail like any other flip.
    - ê is unpadded only after the single folded decision.
  - **Emulator.**
    - A new `Hades` instance stands in for a restart.
    - Deleting the Keystore alias stands in for another device.
    - `device.bin` is checked for presence and length only: the test never sees `d_sec`.

## 5. DCA acquisition baseline (5.2)

4.5 captured 31 traces before its budget ran out, so the masked core has no "before".

- **Harness plumbing** (main assistant, `attacks.md` §1 decision 1). A cheaper capture:
  - restrict TracerGrind to the address range of the measured library and to the instruction
    window of the IV-dependent J0 block;
  - keep the tail-only parse of 4.5;
  - report the cost per trace.
  The goal is thousands of traces per nightly run. The pull-request run takes a smoke budget (≤ 50
  traces) plus the zero-mask gate.
- **Attack** (`wbc-attacker`): first- and second-order DCA on the shipped masked core, both halves
  (bytes 0..15), with a traces-to-recover number or "not recovered within N", where N ≥ 5,000 is
  fixed before the run.
- **Gate:** the zero-mask control `libhades_sealed_th.so` recovers `wk_a1` with the new capture in
  the same run.
- This step changes no countermeasure. Its number is the "before" of 5.6.

## 6. Masking hardening (5.6)

The 4.5 hypothesis (`key-domain.md` §5.2): one mask pair per invocation leaves second-order and
collision attacks open. Following `design.md` §8 ("dummy rounds, operation order varied per run").
Forms pinned on 2026-12-21, with the user's decisions on the metric, the RNG, the latency budget and ρ.

**White-box limit, stated first.** Every random draw (masks, permutation, dummy selectors, ρ) is
loaded from memory, so it is visible in a full instruction/memory trace. The table recomputation
writes to `base + (x ⊕ m_in)`, and those addresses reveal `m_in`. These measures raise the cost of
**generic** DCA, which models no implementation. An attacker who models the implementation can strip
them trace by trace. 5.8's obfuscation is what makes that modelling expensive. The attack decides.

The state byte `i` is row `i mod 4`, column `i div 4`. Shares `(s0, s1)` with `s0 ⊕ s1 = v`.

1. **Per-round table** (Messerges 2000; Herbst, Oswald, Mangard 2006).
   - Before each round's SubBytes, draw a fresh `(m_in, m_out)` and rebuild
     `S'[x ⊕ m_in] = S[x] ⊕ m_out` (`InvS` for the inverse cipher).
   - The rebuild visits `x = j ⊕ t` for `j = 0..255`, with `t` drawn per rebuild.
   - Key expansion keeps one table per `init`. This is a stated limit.
2. **Per-byte remask after SubBytes.** The 5.2 core left every byte under the same `m_out`, so
   `s0_i ⊕ s0_j` was unmasked. Now, for each byte, draw `u_i` and set
   `s0_i ← S'[(s0_i ⊕ m_in) ⊕ s1_i] ⊕ u_i` and `s1_i ← m_out ⊕ u_i`.
   - The XOR with `u_i` comes before any share-0 combination.
   - **Rejection sampling** (Lemire 2019) is capped at 64 draws. A constant or failed (zeroed) RNG
     would otherwise loop forever, which the zero-mask control hit. A real RNG reaches the cap with
     probability ≤ (14/256)⁶⁴.
3. **Shuffling** (Veyrat-Charvillon, Medwed, Kerckhof, Standaert 2012).
   - Each round draws a fresh permutation `π` of 0..15. It is Fisher–Yates with rejection sampling,
     so every draw is uniform.
   - SubBytes (with its remask) and AddRoundKey visit the bytes in the order `π`.
   - MixColumns visits the columns in the order of a fresh permutation of 0..3.
   - ShiftRows is a fixed data movement and is not shuffled.
4. **Dummy rounds**, branch-free, with an address pattern that doesn't depend on the selectors.
   - **Slots and states.** Each block runs `T = Nr + D` round slots, and a uniform `D`-subset of
     them is dummy, with selector `σ_t ∈ {0x00, 0xFF}` (`0xFF` = real). The real state `R` and the
     dummy state `Q` are both held as shares. `Q` and a dummy round key `K_d` are random per block.
   - **One slot `t`.**
     - `W ← sel(σ_t, R, Q)`, reading both states.
     - `K ← ⊕_j (rk[j] & eq(c_t, j)) ⊕ (K_d & ¬σ_t)`, where `c_t` is the count of real slots so far.
       Every round key is read in every slot.
     - Run the round on `W`. MixColumns is always computed, then kept or dropped by
       `sel(last_t, preMC, postMC)`.
     - `R ← sel(σ_t, W, R)` and `Q ← sel(σ_t, Q, W)`.
   - **Fixing `D`.** The first budget, ≤ 2× the 5.2 core per block, could not be met: items 2 and 3
     alone, with no per-round tables and `D = 0`, already cost 2.24× (local Release, x86-64).
     - On 2026-12-21 the user set the budget to **≤ 5×** and kept the full design: a table every
       round and the largest `D` that fits.
     - CI Release on Linux (run 50902544097), AES-128 encrypt: `D = 4` costs 2.53× and `D = 8` costs
       2.91×. So `D = 8`, the top of the sweep (`HDS_MAES_MAX_DUMMY`).
     - The local mingw build reads higher (4.6× at `D = 4`), because its 5.2 core pays less for
       the RNG.
     - `maes_bench` measures it in the CI Release build, with the 5.2 core, the shipped core and a
       sweep of `D` from 0 to 8. It fails if the compiled-in configuration exceeds 5×.
     - The CI ratio is the recorded number.
5. **Slot re-randomization** (`key-domain.md` §11). It runs per slot and is drawn at creation.
   - The slot stores `ρ` and `h_j = ê_j ⊕ A_{j mod 8}·ρ_j = E_{j mod 8}(k_j ⊕ ρ_j)`.
   - **Use.** Draw `r` and compute `x = h ⊕ c ⊕ A·r = A·(k ⊕ ρ ⊕ r)`. Then `s0 = A⁻¹·x` and
     `s1 = r ⊕ ρ`, so neither ê nor `k` is formed.
   - **Export.** The field gets `ê = h ⊕ A·ρ`.
   - The same key rests under different bytes in every slot and every run. `ρ` sits next to `h`, so
     this defeats scanning memory for a known ê, not a memory dump.
6. **RNG.** `getrandom` is reached through an inline `syscall` instruction (x86_64, aarch64, arm).
   There is no libc symbol to interpose, and patching the call site trips the seal.
   - RNG neutralization is measured in this step, as getrandom → 0 against the shipped `.so` by any
     means within budget. A ptrace or kernel hook is 5.9's ground.
7. **The output is unchanged** under any mask, order or dummy placement, so every existing vector
   holds.

**Metric** (decision 5). The *before* is `hades_sealed_m52`, a test-only control built with
`HADES_MAES_CTL_V52`: the 5.2 core, sealed. The *after* is the shipped `hades_sealed`.
- `wbc-attacker` may use any attack on both builds at the same N ≥ 5000, nightly or on dispatch:
  collision, mask recovery from the trace, or second order over all 16 bytes.
- A "not recovered" counts only if the control falls in the same run (decision 6).

## 7. Anti-DFA redundancy (5.7)

4.4's DFA patched table bytes and faulted the last rounds. Following `design.md` §8 ("duplicated
computation of the last rounds; divergence contaminates the output"). Forms pinned on 2026-12-22,
with the user's decisions on the fork point and the metric.

Rounds are numbered in processing order (`chow-math.md` §8): rounds 1..9 carry TyiTables, and T10
is round 10.

- **Duplicate rounds 7–10.** A second table set P′ runs rounds 7, 8, 9 and T10 next to the main set
  P, both starting from the shared round-6 output `s₆`.
  - P′'s round-7 tables decode P's round-6 output encodings (`V₆`, `L₇`). Every other encoding of
    P′ (MB′, L′₈..L′₁₀, the nibble encodings) is fresh, from `DRBG(code_seed, "hades/root-dup/v1")`
    in the chow-math §10 per-round order.
  - P′'s T10 ends under the **same** external output encoding as P's (`D_out` on bytes 0..7, `Ê` on
    8..15), so the two results compare byte for byte.
  - Root format v4 (`table-format.md`) appends P′ after the v3 layers: +176,128 B. A static patch of
    one table copy faults only one path.
  - **Why 7, not 8 (decision of 2026-12-22).** The first draft forked at round 8. The round-8 input
    state was then shared, so a one-byte transient fault there reached both copies, gave δ = 0 and
    passed. That is exactly the Piret–Quisquater fault model. Forking at round 7 leaves the round-7
    input as the only shared point. A fault there has spread over the whole state by round 9, where
    only multi-round DFA applies, not phoenixAES.
- **Contamination, branch-free:**
  ```
  δ   = R₁ ⊕ R₂                    (both T10 outputs, same D_out/Ê encoding)
  d   = OR of the 16 bytes of δ
  μ   = 0 − ((d + 0xFF) >> 8)      (0x00 or 0xFF, behind a compiler value barrier: no branch)
  R   = R₁ ⊕ (μ & r)               r: 16 fresh bytes from the RNG (§6 item 6) per block call
  out = output layer of §2 on R
  ```
  - A single fault in rounds 7–10 of either path gives a non-deterministic garbage output. It
    doesn't give a faulty output with a usable differential, and it doesn't produce an error.
  - In KW the A check then fails like any bad input (`INVALID_BLOB`). That is the ordinary result,
    not a tamper signal (`CLAUDE.md` §2).
  - The test-only control `HADES_ROOT_CTL_NO_ANTIDFA` (`hades_sealed_nodfa`, and the hooks library
    of `root_fault_test_nodfa`) still runs both paths and computes δ, then forces μ = 0.
- **Metric (decision of 2026-12-22): faults into the live library.**
  - The *before* is `hades_sealed_nodfa`. The *after* is the shipped `hades_sealed`.
  - Any fault method within budget counts: a patched table byte plus a re-seal (4.6), or a transient
    fault through a debugger.
  - Measured: the share of faulty outputs that phoenixAES can exploit, and key-checked recovery.
  - The 4.4 DFA, which re-executes the extracted tables, is recorded as well. It never runs P′, so it
    is a declared bypass, not an "after".
- **Honest limits:**
  - a fault at the shared round-7 input, or earlier, is not detected (`root_fault_test` L1 asserts
    it);
  - a fault after the fold (μ, r, the output layer, which holds no key) is not detected;
  - the same fault in both copies, which needs both paths' encodings, is not detected;
  - emulating the extracted tables bypasses the check entirely;
  - a neutralized RNG (r = 0) turns contamination into a no-op. 5.6 measured `getrandom → 0` on the
    shipped `.so` within budget. A ptrace or kernel hook is 5.9's ground.

  The metric says how much harder the remaining routes are.

## 8. Source-level obfuscation and verify hardening (5.8)

5.8 ships in two PRs: **5.8a** is the verify decoys below; **5.8b** is the source-level obfuscation
of the critical routines. The obfuscation is a generator block-template → flattened-dispatcher
codegen, large enough that `CLAUDE.md` §5 (a crypto diff must stay reviewable) and §11 warrant the
split. The decoys do not depend on the obfuscation; the obfuscation later covers the decoy
construction too.

### 8a. Verify decoys (5.8a)

**Verify hardening (4.7).** HDS1 import computes **`n = 7`** genuine decoy CMAC share pairs next to
the real `(t0, t1)`, by the one `hds_cmacm_shares` path, into one buffer, folding each
`(t0 ⊕ T_given) ⊕ t1` in a per-import random order; only the real pair (index 0) decides. Each decoy
key is fixed per build (drawn from `DRBG(code_seed, "hades/obf/decoy/v1")`, emitted in `hds_obf.h`;
`runtime/obf/hds_obf.h` is the committed default, shadowed by the generated header as
`hds_consts.h`/`hds_symbols.h` are), so each decoy pair's XOR is also constant across imports of the
same blob — the exact property the 4.7 pairing relied on. The decoy keys rest only as ê, encoded at
provision through the delivered E. The **before** is `hades_sealed_nodecoy` (`-DHDS_OBF_DECOYS=0`).

**Honest limit:** a debugger that follows the data into the final OR still forges
(`key-domain.md` §9.2). After 5.4, `k_mac` is no longer derivable from the file, so forging needs
the live app.

### 8b. Source-level obfuscation (5.8b)

Decision 2: no compiler fork. The generator already emits per-code-seed headers (`android.md` §3).
It will also emit obfuscated C for the critical routines:

- **Routines:**
  - the domain unmask and provisioning (§3);
  - the HDS1/`DEVICE` verify fold;
  - ê → shares (`key-domain.md` §5.1);
  - the anti-DFA fold (§7);
  - the seal KDF call site.
- **Transforms, all drawn from `DRBG(code_seed, "hades/obf/v1")`:**
  - control-flow flattening into a dispatcher with seed-shuffled state numbers;
  - opaque predicates built from invariants of runtime values;
  - constants split into seed-drawn XOR pairs that are joined at their point of use;
  - dead-but-plausible blocks.
  The transforms are semantics-preserving. Every output is checked by the existing suites under the
  three example code seeds. The **before** is `hades_sealed_noobf` (the straight-line build), which
  is the static time-to-locate baseline.

**Refinement as implemented (5.8b, decided 2026-12-22): material-driven, not codegen.** "The
generator emits obfuscated C for the critical routines" reads literally as the generator producing
whole routine bodies. Instead the crypto **stays single-source in `runtime/src`**: each routine is
written **once** as a flattened dispatcher over explicit basic blocks, and the generator emits only
the per-seed **material** in a fourth code-seed header, `hds_obf_cf.h` (the same shadow-the-committed-
default mechanism as `hds_obf.h`, `android.md` §3). This keeps the crypto diff reviewable
(`CLAUDE.md` §5) and avoids two sources of truth. The material is: shuffled dispatcher state numbers
(distinct, pairwise ≥ `MIN_DISTANCE` bits apart), a register value barrier on the state word
(`HDS_CF_BARRIER`, the device of `root_vbarrier`), never-produced dead-case labels, and the seal
label split into XOR halves joined at its point of use. The committed default
`runtime/obf/hds_obf_cf.h` is the identity (`HDS_CF_ACTIVE 0`): the barrier is a no-op and the state
numbers are the block indices, so the dispatcher collapses to the original straight line — this is
what `hades_sealed_noobf` compiles. Opaque predicates reduce, in this first cut, to the
barrier-hidden state word itself: the compiler cannot prove `st` never reaches a dead label, so the
dead cases survive without a separately fabricated predicate.

**Negative control (as implemented): harness conformance, not a raw diff.** The driver emits GCM
encrypts under a fresh random IV, so raw stdout is not byte-equal even for one library run twice
(28 of 180 lines differ). The semantics-preserving property is therefore checked by driving **both**
the shipped obfuscated library and `hades_sealed_noobf` through the harness script and asserting
both conform to the one `harness.expect` (`harness_selftest` verifies the random-IV encrypts by
decrypting with the reference GCM). Identical input→output semantics, which is what "byte-identical
outputs" was shorthand for.

## 9. Anti-instrumentation (5.9)

- **Debugger:** `TracerPid` from `/proc/self/status`, read by raw `openat`/`read` syscalls (no libc
  wrapper to hook), at init and on each operation.
- **Hooks:** a checksum of the first bytes of each critical function (§8's list plus the public
  entry points), recomputed on each operation and compared, by fold not branch, with values fixed
  at the seal. Frida's inline hooks rewrite those prologues after init, which is outside M
  (`android.md` §5.4).
- **Response.** Detections are folded into one word that contaminates the remask randomness (§6)
  and the anti-DFA `r` term (§7). A detection gives silent, non-deterministic garbage, and nothing
  throws (`design.md` §8).
- **Honest limit:** a hook placed past the checks, or a patched check that is then re-sealed (4.6),
  still works. This raises cost; it doesn't decide anything.

**As implemented (5.9; user decisions of 2026-12-22).** `runtime/src/hds_ai.c`:

- **Debugger probe `t`.** `/proc/thread-self/status` (the calling thread, so a tracer attached to
  one thread only is still seen) is read by inline `openat`/`read`/`close` syscalls on x86_64 and
  aarch64 (libc on the other ABIs, as the RNG). `t = 0xFF` if `TracerPid` is non-zero **or** if the
  file can't be opened, read or parsed: **fail-closed** (decided 2026-12-22), so blocking the read
  (seccomp, a ptrace syscall rewrite) does not switch the check off. No `/proc` (the Windows dev box):
  `t = 0`.
- **Prologue probe `p`.** The guarded list L is the critical routines of §8b (`hds_domain_to_shares`,
  `_rr`, `hds_domain_from_shares`, `hds_engine_encode_via_shares`, `hds_engine_hds1_verify`, the root
  `hds_root_decrypt_block` that holds the §7 fold, `HDS_Engine_Provision` with the seal KDF call site,
  `hds_selfcheck_md`) plus the masked-core key load (`hds_maes_init_common`, `hds_maes_init`, `_rr`),
  `hds_kw_unwrap` and every public `HDS_*` operation: 22 routines in the sealed build, 19 in the host
  explicit build. Each is `noinline` (the checked copy is the one that runs), and its address is
  taken in code, not from a pointer table.
- **The reference is an init snapshot, not a value fixed at the seal** (amended 2026-12-22). The first
  `PB = 32` bytes of each routine in L are copied once per process at the first engine allocation.
  A hook written before that changes the bytes M hashes at provision, so the seal already gives a
  wrong E (`android.md` §5.3); a hook written after it is what `p` sees. The snapshot avoids a seal
  format change and a sealer that would have to locate routines in a stripped ELF.
- **Per operation.** `hds_ai_probe` runs at the entry of every public operation (Provision, Bind,
  NewDeviceSecret, Unwrap, Wrap, UnwrapWith, Import, Export, Encrypt, Decrypt) and stores
  `z = t | p` in a thread-local word: `p = mask(OR over L and b of (code[b] ⊕ snap[b]))`, with
  `mask(d) = 0 − ((d + 0xFF) >> 8)` behind a value barrier.
- **Response.**
  - Masked core, in `hds_maes_init_common` (every masked key load: slots, HDS1 MAC, the KATs): with
    g fresh, `s1 ← s1 ⊕ (z & g)`, so a detection loads the random wrong key `k ⊕ g`, a new one on
    each call.
  - Root, in the §7 fold: `µ ← µ | z`. The OR comes after the `nodfa` override, so that control
    drops only the anti-DFA term.
  - The result is GCM `AUTH` on decrypt, garbage on encrypt, `INVALID_BLOB` from KW and HDS1, and a
    refused provision (the root unwrap of `env_dom` fails). Each is the ordinary code for bad input.
    Nothing branches on z, nothing throws.
- **Control.** `HADES_AI_CTL_OFF`: both probes run, then z is ignored at the fold points
  (`hades_sealed_noai`, `hades_runtime_testhooks_noai`, the plugin's
  `-Phades.testOnly.noAntiInstrumentation=true`, refused on release).
- **Metric.** It's measured two ways, each before (noai) vs after (shipped):
  - **a real debugger on the host** (CI `attacks`, blocking on every PR): the harness driver as a gdb
    inferior (`debugger_control_noai` / `debugger_shipped`). This plus `ai_test` (the real ptrace
    tracer) are the blocking PR oracles.
  - **Frida on the emulator** (CI `android-frida`): a pinned frida-server hook on the masked-core key
    load while 20 GCM decrypts run. It runs on the **nightly schedule and on manual dispatch, not on
    pull requests** (user decision 2026-12-22): `adb root` restarts adbd and the reactivecircus
    emulator-runner tears the step down before any measurement, a GitHub-hosted-emulator infra issue,
    not the countermeasure. Same cadence as the large DCA acquisitions (decision 4). The plan was
    to fill the Frida before/after from the first green dispatch run. None came: at the close it
    is recorded as not measured (§10).
  The Frida hook needs a write into the code and is caught by `p`. frida-server's own ptrace attach is
  transient, so it is not what `t` sees; the gdb gate is.
- **Stated limits, in addition to the one above.**
  - Memory reads (`Memory.read*`, `/proc/pid/mem`) are not instrumentation of the code: E, the slots
    and ρ are readable without any hook, and detection spoils only the computation after it.
  - The following are not seen: hooks past the first 32 B or outside L, Frida Stalker (no code
    write), hardware breakpoints without a tracer, kernel hooks, an overwritten snapshot or z, and
    the JNI functions.
  - A developer's native debugger (lldb attached to the app) garbles Hades operations. That is the
    behaviour, not a bug.

## 10. Phase 5 close (5.10)

- Re-run every Phase 4 attack (BGE, DCA, DFA on the root; DCA on the masked core; E rebuild and
  re-seal; HDS1 forgery) on the hardened default build, plus 5.5's lifting and 5.9's Frida hook.
- Rewrite `docs/attack-report.md` with **before / after** columns per layer.
- Update `PROGRESS.md`. Amend `design.md` where a step changed it.

**As run (2026-12-23, dispatch run 51321978242, commit `8c81f4e`).** Every countermeasure's control
and the shipped build were built and attacked in one run; `attack-report.md` is rewritten as v2 with
a per-layer before/after table, and a security-oracle blind pass is folded in (§3 there). Results:

- **Moved, measured:** root external encoding G (BGE A-half 8/8 → 0/8, verified vs true K10); domain
  E off the image (rebuildable → not in the file); DEVICE binding (lift+E recovered → DEVICE blob
  without `d_sec` not recovered); HDS1 verify decoys (forged → 0 imported); the inline-syscall RNG
  (`LD_PRELOAD` reaches the 5.2 core → 0 on shipped).
- **Did not move / decision 6 not met, recorded as such:** masked-core DCA (the 5.2 control also
  resists at N=5000; shipped is alignment-resistant, 0 usable traces, not DCA-proven); live DFA (held
  by KW/RFC-3394 integrity, not the anti-DFA duplicate); source-level obfuscation (no static
  locate-cost gain, not whole-program CFF); the `TracerPid` debugger layer (bypassed ~0.9 s, no code
  touched), with hardware breakpoints and memory reads undetected.
- **Not measured:** the Frida-on-emulator hook — the GitHub-hosted x86_64 emulator dies at boot (exit
  143) under both `adb root` and `su`; effort was bounded (user decision 2026-12-23) and this is
  recorded "not measured (infra)". The gate stays on the nightly/dispatch cadence for Phase 6.
- **Blind pass:** no clear key surfaced under a debugger + memory scan on the shipped stack; the
  transient round-9 ptrace fault and an implementation-aware masked-DCA re-alignment were not built
  within budget. Both, plus G-material-off-the-image and deeper obfuscation, are named residuals
  (`attack-report.md` §4) for a later pass, not Phase 5 work.

## 11. Oracles per sub-step

Each sub-step is one PR. Each closes with its correctness oracle green in CI, a negative control
that proves the check can fail, and, for a countermeasure, the before/after attack number of
decision 5. Commits carry `Vectors:` and `Attack: <attack> - <after> (before: <before>)` trailers
(`docs/git-conventions.md`).

| # | Sub-step | Correctness oracle | Negative control | Attack metric (before → after) | `vector-check` |
| --- | --- | --- | --- | --- | --- |
| 5.1 | This plan | — | — | — | no |
| 5.2 | DCA acquisition baseline (harness + `wbc-attacker`) | The driver through the shipped library is unchanged (4.2 checks) | The zero-mask control recovers `wk_a1` with the new capture; a shuffled control doesn't | Masked core: traces-to-recover at order 1/2, both halves (Phase 4: acquisition-bound at 31) | no |
| 5.3 | Root v3: G on the A half | C.1 (stages A/B/C × 3 seeds) and the chow-math §11 differential with Ĝ in the harness; RFC 3394 §4.1 + all CAVP KW_AD_128 through the runtime; Model A, sealed and plugin suites green | G = identity (test-only) reproduces root v2 byte for byte; v2 rejected by the v3 loader | BGE and DCA on the root (Phase 4: 8/16 bytes in ~7 s) | yes |
| 5.4 | Domain off the image + `provision` | HDS1 fixtures import only after provisioning; Model A + GCM, sealed tests T1–T6, `HadesApiTest`, demo payload on the emulator | Wrong-root and bit-flipped `env_dom` → `INVALID_BLOB`, not provisioned; key envelope as domain and domain as key rejected; tampered `.so` silent | E rebuild offline (Phase 4: 67.56 s) | yes |
| 5.5 | `DEVICE` scope | Host: DEVICE round-trip with an injected `d_sec`, every bit flip rejected; emulator: export → restart → import → GCM | Wrong `d_sec` (host) and a deleted Keystore alias (emulator, standing in for another device) → rejected with no slot | Offline decode of a lifted DEVICE blob (before: a PERSISTENT blob decodes with E) | yes |
| 5.6 | Masking: per-round masks, per-byte remask, shuffling, dummy rounds, slot re-randomization, inline RNG | Every masked-core suite (maes_kat, gcm, kwm, cmacm, hds1, session, device, BoringSSL differential) unchanged; same output under 3 RNG streams + OS RNG; permutation/dummy χ²; slot `h ≠ ê`, exports unchanged; leak scans 0 hits | Zero-mask: DCA recovers, leak scan trips; remask off: pairwise probe trips; ρ = 0: slot equals ê; biased permutation: χ² fails | Best attack on `hades_sealed_m52` (5.2 core) vs shipped, N ≥ 5000; getrandom → 0 on the shipped `.so` | yes |
| 5.7 | Anti-DFA redundancy (rounds 7–10, root v4) | All root vectors (C.1, §11 differential, KW) unchanged; v4 body = v3 body + P′; JVM evaluator P = P′ on every block; `root_fault_test` (faults in rounds 7–10 of either path and a patched table byte contaminate, KW → `INVALID_BLOB`) | Contamination off (`root_fault_test_nodfa`): the same fault gives a deterministic 4-byte DFA differential; v3 rejected by the v4 loader | Share of phoenixAES-exploitable faults injected into the live library, `hades_sealed_nodfa` → `hades_sealed` (Phase 4: 200/200 effective in the clear half) | yes |
| 5.8a | Verify decoys (`n = 7`) | Whole runtime suite under code seeds s1..s3 (hds1 T9: 8 constant pairs, real present, shares fresh), sealed tests, plugin test | Decoys off (`hades_sealed_nodecoy`): forged as in 4.7 | HDS1 forgery candidates and queries per blob (before: 118 / 1 observation, run 50144852209) | yes |
| 5.8b | Source-level obfuscation | Whole runtime suite under code seeds s1..s3, sealed tests, plugin test | `hades_sealed_noobf` (identity header) and the shipped library both conform to the one `harness.expect` (semantics preserved; raw diff precluded by random IVs) | Static time-to-locate the domain unmask (shipped vs `hades_sealed_noobf`) | yes |
| 5.9 | Anti-instrumentation | `HadesApiTest` and `DemoPayloadTest` green on the emulator with no instrumentation; whole runtime suite (incl. `ai_test`: corrupted snapshot per guarded routine, a real ptrace tracer) under code seeds s1..s3 | Detection off (test-only, `noai`): `ai_test_noai` stays correct under the same stimuli; the Frida hook reads its target and the op stays correct; the gdb-run driver conforms to `harness.expect` | Harness under gdb, blocking on PR (before: `noai` conforms; after: shipped checked silent); pinned `frida-server` hook on nightly/dispatch, ops correct out of 20 (before: `noai`; after: shipped) | yes |
| 5.10 | **Phase 5 close:** re-run all attacks, `attack-report.md` v2 | — | Each attack's control recovers in the same run | Every Phase 4 row, before and after | no |

## 12. Not covered (explicit)

- Physical side channels (power, EM) and build-environment compromise (`design.md` §2).
- Licensing and binding to `applicationId` or to the signing certificate (`product.md` §10, Phase 6).
- A wider-than-byte E. The masked core's affine conversion needs byte-wise E (`key-domain.md` §3).
- Boolean masking above first order. It's added only if 5.6's numbers show the shuffled first-order
  core falls cheaply.
- ARM-native tracing beyond the x86_64 emulator.
- The product shape: Phase 6 adapts §3 to a root delivered at run time (`product.md` v2 §4) and
  re-runs the suite.
- Opt-outs (decision 9): Phase 6 offers them as factory request options (`product.md` v2 §3).
- Replacing the Chow root with a different construction (`design.md` §3). G and anti-DFA are
  layers on top of it.

## 13. References

- S. Chow, P. Eisen, H. Johnson, P. C. van Oorschot. _White-Box Cryptography and an AES
  Implementation_. SAC 2002 (external encodings, §4).
- O. Billet, H. Gilbert, C. Ech-Chatbi. _Cryptanalysis of a White Box AES Implementation_. SAC 2004.
- T. Lepoint, M. Rivain, Y. De Mulder, P. Roelse, B. Preneel. _Two Attacks on a White-Box AES
  Implementation_. SAC 2013.
- J. W. Bos, C. Hubain, W. Michiels, P. Teuwen. _Differential Computation Analysis_. CHES 2016.
- G. Piret, J.-J. Quisquater. _A Differential Fault Attack Technique against SPN Structures_.
  CHES 2003.
- T. Messerges. _Securing the AES Finalists Against Power Analysis Attacks_. FSE 2000.
- C. Herbst, E. Oswald, S. Mangard. _An AES Smart Card Implementation Resistant to Power Analysis
  Attacks_. ACNS 2006.
- M. Rivain, E. Prouff, J. Doget. _Higher-Order Masking and Shuffling for Software Implementations
  of Block Ciphers_. CHES 2009.
- N. Veyrat-Charvillon, M. Medwed, S. Kerckhof, F.-X. Standaert. _Shuffling against Side-Channel
  Attacks: A Comprehensive Study with Cautionary Note_. ASIACRYPT 2012.
- RFC 3394; NIST SP 800-38B; SP 800-108r1; Android Keystore system documentation
  (developer.android.com, "Android Keystore system").
- `docs/design.md` §5, §8, §11; `docs/attack-report.md`; `docs/attacks.md`; `docs/key-domain.md`
  §3–§5, §9.2, §11; `docs/android.md` §5, §6; `docs/chow-math.md` §1, §6, §12; `docs/product.md`.
