# Key domain — Phase 2 plan (protected domain, handles, blobs)

_Status: Phase 2 complete (2.9 closed it). Last updated: 2026-12-07 (step 2.5 decisions in §6, §7;
step 2.6 in §8; step 2.7 usage split and KEK rules in §6, §9.1; step 2.8 HDSE v2 carrier, import
decision and export signature in §9.2)._

_Superseded since, by later phases (this text is kept as the Phase 2 record): the root is v4, not v2
(`table-format.md`); the engine no longer receives HDSE at init but through `provision`
(`harden.md` §3); the masked core of §5.2 is replaced by `harden.md` §6 and survives only as the
`hades_sealed_m52` control. The SESSION and DEVICE scopes are added in place, in §9.2._

This is the specification for Phase 2 of the roadmap (`design.md` §10): `KeyHandle`,
`unwrap`/`wrap`/`import`, AES-GCM over an encoded key and diversified blobs. Each sub-step listed
in `PROGRESS.md` implements one section here and closes with the oracle in §10. If code and this
document disagree, one of them is a bug; if this document and `design.md` disagree, `design.md`
wins.

**No security claim is made here.** Every statement about masking or encodings is a hypothesis
for the Phase 4 attack suite. Correctness claims count only once the vectors in §10 pass in CI.

---

## 1. Decisions this plan rests on

Taken on 2026-12-02 (they resolve open questions from `PROGRESS.md` and `design.md` §11):

1. **Seed split.** A per-app **data seed** (32 B, stable across the app's builds) drives the
   working-key encoding E (§3), the blob MAC key and the app tag (§9). A per-build **code seed**
   (32 B) drives the Chow tables, and in Phase 3 the symbols and result constants. A `PERSISTENT`
   blob therefore survives an app update. The cost, stated openly: an attacker who extracts E from
   one version can decode that app's blobs in every version, though still not another app's.
2. **AES-KW integrity failure surfaces** as a distinct result, `HDS_ERR_INVALID_BLOB`, and creates
   no handle. The attacker controls the wrapped blob anyway, so reporting a failure gives away no
   tamper-check location (this is not tamper detection in the `design.md` §8 sense). Each query
   reveals one bit about a 64-bit check.
3. **External differential reference = BoringSSL**, pinned to a commit and built in CI
   (`design.md` §9).
4. **Export forms in Phase 2**: `wrap(key, kek)` (RFC 3394, interoperable) and
   `export(PERSISTENT)` (HDS1, §9). `SESSION` is deferred to Phase 3 and `DEVICE`
   (`bindToDevice`) to Phase 5.

## 2. Notation

- `k` is a working key of 16 B (AES-128) or 32 B (AES-256), with bytes `k_0..k_{n−1}`.
- `GF(2)^8` is a byte as a bit vector (bit 0 = LSB, as in `chow-math.md` §2). `GL(8,2)` is the set
  of invertible 8×8 bit matrices.
- `DRBG(seed, pers)` is HMAC_DRBG SHA-256 (SP 800-90A Rev.1 §10.1.2), instantiated exactly as in
  `chow-math.md` §10 except for the seed and the personalization string. It is a deterministic
  expander, already checked against CAVP in the generator.
- `⊕` is XOR. `·` is a matrix-vector product over GF(2), or a product in GF(2¹²⁸) in §7.
- "Shares" means first-order Boolean shares: `(x ⊕ m, m)` with `m` fresh from the runtime RNG.

## 3. Domain encoding E (working keys at rest)

For each position `p ∈ {0..7}`, an invertible affine byte map:

```
E_p(x) = A_p · x ⊕ c_p        A_p ∈ GL(8,2),  c_p ∈ GF(2)^8
ê_j    = E_{j mod 8}(k_j)     j = 0..n−1
```

- **Sampling:** `DRBG(data_seed, "hades/domain-encoding/v1")`. In order `p = 0..7`, draw `A_p`
  with the procedure of `chow-math.md` §6 (uniform entries, invertibility by Gaussian elimination,
  redraw on singular), then `c_p` (one byte). The same data seed always gives the same E.
- **Why byte-wise affine.** First, it folds into the Chow root at no extra size: per-byte table
  re-indexing (§4). Second, it is affine, so it converts to Boolean shares without ever forming
  `k` (§5.1). A wider linear mix (64 or 128 bits) would need new table layers in the root, and a
  non-linear byte bijection would need table recomputation to convert to shares.
- **Positions mod 8.** E repeats every semiblock because AES-KW feeds each semiblock through the
  same root positions (§4). As a result, equal semiblocks of a key have equal encodings.
- **Honest limit.** The code contains `A_p⁻¹` and `c_p`. A dynamic white-box is obfuscation:
  whoever lifts E out of the binary decodes every ê of that app (`design.md` §11, the
  static/dynamic asymmetry). Phase 4 measures how expensive that is.

## 4. Root format v2: E on root bytes 8..15

The Phase 1 root computes `D(ct) = InvCipher_K(ct)` with identity external encodings
(`chow-math.md` §1). Root v2 computes

```
Root'(y) = Ê( InvCipher_K( Ê⁻¹(y) ) )      Ê = identity on bytes 0..7, E_{b−8} on byte b ∈ 8..15
```

Folding (layout from `table-format.md`, `src(j) = r + 4·((c − r) mod 4)` for `j = r + 4c`):

- Round 1: `Tyi'_1[j][x] = Tyi_1[j][ E_{src(j)−8}⁻¹(x) ]` for every `j` with `src(j) ∈ 8..15`;
  otherwise unchanged.
- Final: `T10'[j][x] = E_{j−8}( T10[j][x] )` for `j ∈ 8..15`; otherwise unchanged.

The layout and the size (520,208 B) are unchanged. The semantics change, so `table-format.md`
bumps `version` to `2`. The generator takes both seeds: the tables come from
`DRBG(code_seed, "hades/chow-root/v1")` exactly as before, and E comes from the data seed (§3).
For one (code seed, key), v1 and v2 are therefore byte-identical in every section except `Tyi_1`
and `T10`. This gives the generator tests a cheap regression oracle.

**AES-KW unwrap closes under E** (RFC 3394 §2.2.2). With `R_i` held as ê:

```
B = Root'( (A ⊕ t) ‖ Ê(R_i) ) = ( MSB64(InvCipher_K((A ⊕ t) ‖ R_i)),  Ê(LSB64(InvCipher_K(...))) )
A ← MSB64(B)            (clear)
Ê(R_i) ← LSB64(B)       (stays encoded)
```

By induction over the `6n` steps, every R value is held only as ê, and the output buffer of
`hds_kw_unwrap` is `Ê(P)`. The clear R is never formed. A stays clear: every A value is an
InvCipher output that an attacker can already obtain by driving the root as an oracle, and the
final A is checked against the constant `A6A6A6A6A6A6A6A6`.

## 5. Masked AES over ê (FIPS-197 §5, AES-128 and AES-256)

Working keys don't become tables on the device (`design.md` §11). They are used through a masked
software AES, forward (§5.1 of FIPS-197) and inverse (§5.3), with the key expansion of §5.2
(`Nk = 4` or `8`).

### 5.1 ê → shares, without decoding

```
r_j  ← RNG
x_j  = ê_j ⊕ c_p ⊕ A_p·r_j  =  A_p·(k_j ⊕ r_j)
m_j  = A_p⁻¹ · x_j          =  k_j ⊕ r_j                 shares (m, r), k_j never formed
```

Every intermediate is `k_j` masked by `r_j` or its image under `A_p`.

The reverse direction (shares → ê) is used by §8's unwrap:
`ê_j = (A_p·m_j ⊕ c_p) ⊕ A_p·r_j`, with the `c_p` term added before the shares are combined.

### 5.2 Masked cipher

- First-order Boolean masking of both the key expansion and the state.
- **S-box: per-invocation table recomputation** (Messerges 2000; Herbst, Oswald, Mangard 2006).
  Each block draws fresh `m_in` and `m_out` and builds `S'[x ⊕ m_in] = S[x] ⊕ m_out` (`InvS` for
  the inverse cipher).
- ShiftRows, MixColumns and AddRoundKey are linear and are applied share-wise. A remask step
  restores the invariant mask before each S-box layer.
- Interface: the input may be shares or clear, and the output may stay as shares or be unmasked.
  Callers unmask only values that are public anyway: ciphertext, KW intermediates under a KEK and
  final tags.
- **Hypotheses for Phase 4:** a single mask pair per invocation leaves second-order and collision
  attacks open. Table recomputation has a known leakage literature. Phase 4 is expected to break
  this, and Phase 5 hardens it.
- **Phase 5 (5.6).** `harden.md` §6 replaces this per-block form with a per-round table, a per-byte
  remask after SubBytes, shuffling and dummy rounds. The form above survives only in the test-only
  control `hades_sealed_m52`.

## 6. Engine, handles, usage

- `HDS_Engine` owns a fixed-size handle table. A slot holds
  `{ generation:u32, in_use, alg, usage, ê[32] }` and **never** a clear key.
- **Handles are refs, not pointers.** The C API uses `uint32_t HDS_KeyRef` = slot index ‖
  generation, which amends the `HDS_Key*` sketch in `design.md` §6. JNI passes the ref through
  unchanged. A stale, forged or out-of-range ref is a usage error, never a dereference.
- **Ref layout (step 2.5):** `ref = (generation << 8) | index`, with 64 slots and a 24-bit
  generation that starts at 1, so ref 0 is never valid. A slot whose generation would wrap is
  retired for good, so a stale ref never comes back to life.
- `HDS_Key_Release` zeroizes the slot through a volatile pointer and bumps its generation.
- **Engine init in Phase 2** takes the root blob (HDSR v2, **stage C only**, zero-copy) and the
  HDSE bytes of the same data seed. Phase 3 replaces these arguments with the root and E embedded
  in the `.so`.
- `hds_engine_acquire(engine, ref, required)` is the single ref and usage gate. Every key operation
  (2.6–2.8) goes through it before touching ê.
- **Usage bits:** `UNWRAP` (the key may act as KEK for `HDS_Key_UnwrapWith`, i.e. import),
  `DECRYPT`, `ENCRYPT`, `WRAP` (the key may act as KEK for `HDS_Key_Wrap`, i.e. export), `EXPORT`
  (the key may leave the domain wrapped) and `MAC`. Every operation checks the bit before touching
  the key. The WRAP/UNWRAP split (decided 2026-12-07, step 2.7) follows PKCS#11
  `CKA_WRAP`/`CKA_UNWRAP`: a backend can issue an import-only transport KEK that can't become an
  export channel.
- **Result codes:** `hds_result.h` defines named `HDS_Result` constants. In Phase 2 they are fixed
  random 32-bit values with pairwise Hamming distance ≥ 12 (checked by a test). In Phase 3 the
  generator emits them from the code seed (`design.md` §6). Code compares only against the named
  constant, never against zero.
- **RNG:** `getrandom` on Linux/Android, plus `BCryptGenRandom` for the mingw dev box. A
  deterministic RNG hook exists only in the `HADES_TEST_HOOKS` test library and is never compiled
  into `hades_runtime`.
- Every buffer that held shares, ê, H, or GHASH state is zeroized before return, on error paths as
  well (`design.md` §6).

## 7. Model A: the backend envelope

The backend wraps `H ‖ k` with RFC 3394 under the root key:

```
H (8 B) = 'H' (0x48) ‖ version (0x01) ‖ alg ‖ usage ‖ 00 00 00 00
alg     = 0x01 AES-128 | 0x02 AES-256
```

- KW integrity covers H, so the **usage is authenticated by the backend**. The app can't promote
  an `UNWRAP`-only key into a `DECRYPT` oracle (`design.md` §5).
- `HDS_Key_Unwrap(engine, blob, len, &ref)` runs the following steps:
  1. Run root-v2 KW unwrap (§4). The output is `Ê(H) ‖ Ê(k)`.
  2. Check A in constant time.
  3. Decode **only H** with `Ê⁻¹`. H is not secret. The decoder is a `static` function of the
     engine that works on 8 bytes only; no header declares a general `Ê⁻¹`.
  4. Validate H by accumulation, with a single exit: magic, version, `alg` matching the length
     (`len − 8 − 8` ∈ {16, 32}), known usage bits, **usage ≠ 0**, and zero padding.
  5. Copy `Ê(k)` into a fresh slot. Byte `j` of k sits at KW position `8 + j`, under
     `E_{(8+j) mod 8} = E_{j mod 8}`, so `Ê(k)` is exactly ê (§3) and needs no re-encoding.
- If A or H is bad, the function returns `HDS_ERR_INVALID_BLOB`, zeroizes every buffer, and
  creates no slot.
- The raw Phase 1 entry `hds_kw_unwrap` becomes an internal function whose output is `Ê(P)`, and
  nothing exposes it outside the engine. The CAVP KW vectors with arbitrary lengths run against
  it in the test build, decoding with a test-only `Ê⁻¹`.

## 8. AES-GCM over a handle (SP 800-38D)

- `H_g = CIPH_K(0¹²⁸)` (§6.1) is produced as shares and **never unmasked**.
- **GHASH** (§6.4): `Y_i = (Y_{i−1} ⊕ X_i) · H_g`. `Y` stays shared too, since a clear `Y_1` gives
  `H_g = Y_1 / X_1`. The shared product uses order-1 ISW multiplication in GF(2¹²⁸) (Ishai, Sahai,
  Wagner 2003) with a fresh 128-bit random value per product. `X_i` is public and is XORed into
  one share.
- **GCTR** (§6.5): the keystream blocks come out of the masked cipher as shares. They are combined
  only inside the XOR with the data: `out = (in ⊕ ks₀) ⊕ ks₁`.
- **Tag** (§7.1 step 6): `T = MSB_t(GHASH_shares ⊕ CIPH_K(J0)_shares)`, unmasked only as the final
  value.
- **Decrypt** (§7.2): recompute T, compare it in constant time, and on mismatch zeroize the output
  and return `HDS_ERR_AUTH`. Plaintext is never released before the check. Requires `DECRYPT`.
- **Encrypt** (§7.1): the IV is 96 bits from the runtime RNG, and the caller cannot choose it
  (`design.md` §6). A chosen-IV entry point for the CAVP encrypt vectors exists only under
  `HADES_TEST_HOOKS`. Requires `ENCRYPT`.
- Supported parameters: IV 96 bits only and tag 128 bits, which keeps the API small. The CAVP
  cases with other lengths are filtered **by parameter in the runner, never by editing the files**.
  The runner counts and reports what it skipped.

**Step 2.6 decisions (2026-12-07):**

- **API shape follows `design.md` §6.** `HDS_Cipher_Encrypt` / `HDS_Cipher_Decrypt(engine, ref,
  HDS_CipherParams*, in, len, out, out_len)`. The params carry `mode` (`HDS_MODE_AES_GCM`, a fixed
  random constant compared exactly), the 12-byte IV (written by encrypt, read by decrypt) and the
  AAD. The output is `C ‖ T` and the IV travels separately, like Kotlin's `AesGcm(iv, aad)`.
  `*out_len` is the capacity on entry and the written length on `HDS_OK`.
- **ISW order.** `c1 = ((r ⊕ a0·h1) ⊕ a1·h0) ⊕ a1·h1`, `c0 = (a0·h0) ⊕ r`, so r enters before any
  cross term. The H shares are refreshed with fresh randomness before every product, and `Y_0` starts
  as a fresh split `(m, m)`. The GF(2¹²⁸) product is §6.3 Algorithm 1 with mask-select in place of
  the branch and conditional reduction.
- **Verify, then decrypt.** GHASH over (A, C) and the tag are computed first. GCTR runs only after
  the constant-time compare succeeds, so a bad tag never produces plaintext, not even transiently.
- **Limits** (§5.2.1.1): `len(P) ≤ (2³² − 2)·16` bytes and `len(A) ≤ 2⁶¹ − 1` bytes, otherwise
  `HDS_ERR_ARG`.
- **Not enforced in Phase 2:** the §8.3 cap of 2³² RBG-IV invocations per key. Slots are
  in-memory, and Phase 3 decides whether a per-slot counter is needed. (Decided: per-slot
  counter, implemented in step 3.4, `android.md` §7.)

## 9. Key-to-key operations and the HDS1 blob

### 9.1 `wrap(key, kek)` / `unwrap(blob, kek)` (RFC 3394 §2.2.1, §2.2.2)

- `HDS_Key_Wrap(key, kek)` produces `KW_kek(H ‖ k)` with the §7 header. It requires
  `key.usage ∋ EXPORT` and `kek.usage ∋ WRAP`.
  - The key data enter as shares (§5.1); H is public and is split with fresh randomness.
  - Each `CIPH_kek` call takes `A` in the clear and `R_i` as shares.
  - Its output is unmasked: every KW intermediate under the KEK is ciphertext-like and becomes
    part of the public output.
  - **Step 2.7 decisions (2026-12-07):** the KEK must be at least as long as the key
    (SP 800-57 Pt 1), otherwise `HDS_ERR_USAGE`; `key == kek` (same ref) is `HDS_ERR_ARG`. Two
    slots holding the same value are not detected.
- `HDS_Key_UnwrapWith(blob, kek)` runs the inverse with `CIPH⁻¹_kek`.
  - Every R stays as shares from end to end, and only A is unmasked.
  - After the A check and the H check, the key shares are converted to ê (§5.1, reverse
    direction).
  - It requires `kek.usage ∋ UNWRAP` (amended in step 2.7; this plan originally gated it on
    `WRAP`, leaving `UNWRAP` without a consumer). Any KEK length is accepted.
- The output interoperates: a backend or another Hades holding the same KEK can unwrap it.
- Implementation: `runtime/src/hds_kwm.c` (KW over the masked core, general length so the CAVP
  vectors run through it) under `HDS_Key_Wrap` / `HDS_Key_UnwrapWith` in `hds_engine.c`.
- **Honest limit:** a KEK whose value the attacker knows turns `Wrap` into a decode path for every
  key carrying `EXPORT`. That is inherent to export; it is what the `EXPORT` and `WRAP` bits gate.

### 9.2 HDS1 blob (this freezes the `design.md` §5 draft)

| Offset | Size | Field | Contents |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `HDS1` (format version 1) |
| 4 | 8 | app tag | 8 B from `DRBG(data_seed, "hades/blob-tag/v1")`. Rejects another app's blobs |
| 12 | 1 | alg | `0x01` AES-128, `0x02` AES-256 |
| 13 | 1 | usage | Bits of §6 |
| 14 | 1 | scope | `0x01` PERSISTENT; `0x02` SESSION (step 3.4, `android.md` §6: session tag in the tag field, CMAC under the per-process k_sess); `0x03` DEVICE (step 5.5, below) |
| 15 | 1 | reserved | `0` |
| 16 | 16 or 32 | encoded key | ê (§3) |
| 32 or 48 | 16 | MAC | AES-CMAC over bytes `0 .. 31` or `0 .. 47` |

The total is 48 B (AES-128) or 64 B (AES-256).

**DEVICE (scope `0x03`, step 5.5, `harden.md` §4).** The same header with the app tag, then a
16-byte nonce, then the padded key, then the MAC:

| Offset | Size | Field | Contents |
| --- | --- | --- | --- |
| 0 | 16 | header | `HDS1` ‖ app tag ‖ alg ‖ usage ‖ `0x03` ‖ `0` |
| 16 | 16 | nonce | fresh from the RNG per export |
| 32 | 16 or 32 | field | `ê ⊕ KDF(d_sec, "hades/device-pad/v1", nonce, 8·|ê|)` |
| 48 or 64 | 16 | MAC | `CMAC_{k_dev}` over bytes `0 .. 47` or `0 .. 63`, `k_dev = KDF(d_sec, "hades/device-mac/v1", ∅, 128)` |

The total is 64 B (AES-128) or 80 B (AES-256). The KDF is SP 800-108r1 §4.1 counter mode with
HMAC-SHA-256 and the fixed input `label ‖ 0x00 ‖ context ‖ [L]₃₂` (row 3.2). `d_sec` is the
install's 32-byte device secret. A 64-byte blob is DEVICE-128 or HDS1-256: the public scope byte
decides. On an engine with no device secret bound, a DEVICE blob is `INVALID_BLOB`.

- **MAC:** AES-CMAC (SP 800-38B §6.2) under the AES-128 key `k_mac`, drawn as 16 B from
  `DRBG(data_seed, "hades/blob-mac/v1")`.
  - The `.so` holds `k_mac` only as ê_mac, and `k_mac` is used only through the masked cipher.
  - `L = CIPH(0)` and the subkeys `K1`/`K2` (§6.1) stay as shares. Doubling in GF(2¹²⁸) is linear,
    so it is applied share-wise.
  - The tag comparison is constant-time.
  - **Carrier (decided 2026-12-07, step 2.8):** the app tag and ê_mac reach the runtime in the
    HDSE v2 file of the data seed (`docs/table-format.md`), next to E. `HDS_Engine_Init` keeps its
    signature; HDSE v1 is rejected. Each value is the first bytes of its DRBG byte stream
    (`chow-math.md` §10): tag = 8 B, `k_mac` = 16 B.
  - Masked CMAC (`runtime/src/hds_cmacm.c`): `dbl(X) = (X ≪ 1) ⊕ (msb(X)·R_128)` is applied to
    each share with a branch-free select. The message (the blob bytes) is public and is XORed into
    share 0; `K1`/`K2` are XORed share-wise into the last block. General message length, so every
    CAVP CMAC vector runs through it. Verify folds `(t0 ⊕ T_blob) ⊕ t1` into one OR, no early exit.
- `HDS_Key_Import` checks the length first (an early exit: nothing can be parsed without it).
  Then the magic, the app tag, reserved = 0, the alg/length match, the usage bits (nonzero, no
  unknown bit), scope = `0x01` and the MAC are **all** evaluated and folded into one decision with
  a single exit; the MAC is always computed (amended in step 2.8, this list was first written as an
  ordered early-exit chain). Any failure returns `HDS_ERR_INVALID_BLOB` and creates no slot. On
  success it copies ê into a slot. There is **no decoding** (Model B, `design.md` §5).
  Since step 3.4, the public scope byte first selects the expected tag and MAC key (`0x02` →
  session, anything else → data seed), and the scope check accepts `0x01` or `0x02`
  (`android.md` §6). Since step 5.5 it also selects the layout and accepts `0x03` (app tag, MAC key
  k_dev; ê is unpadded only after the single decision).
- `HDS_Key_Export(engine, key, scope, out, out_len)` requires `EXPORT` and
  `scope == HDS_SCOPE_PERSISTENT` (a fixed random 32-bit constant, diversified in Phase 3; the wire
  byte is `0x01`; any other value is `HDS_ERR_ARG`; step 3.4 adds `HDS_SCOPE_SESSION`, wire byte
  `0x02`). It writes the slot's alg, usage and ê into the
  layout and MACs it through the masked cipher. CMAC is deterministic, so exporting an imported
  blob reproduces it byte for byte.
- **Model B producer.** Until `hades-keytool` exists (Phase 6), the generator emits HDS1 test blobs
  for published example keys from example data seeds, so the import tests have fixtures.
- **Honest limit:** whoever decodes E also gets `k_mac`, and can forge HDS1 blobs **for that app**.
  The app tag and MAC stop cross-app reuse and accidental corruption. They don't stop an attacker
  who has already lifted E.
- **Honest limit (step 2.8):** the last step of the import verify combines into `T ⊕ T_blob`. A
  debugger at that point learns the correct tag of any blob it submits, i.e. a forgery oracle. That
  attacker can lift E anyway; Phase 4 measures it, Phase 5 may harden it.
- An HDS1 blob's confidentiality rests entirely on E: the blob carries ê, not a wrapped key.
- An unknown magic or version returns `HDS_ERR_INVALID_BLOB`. The "needs upgrade" result
  (`design.md` §5) can't occur until an HDS2 exists.

## 10. Oracles per sub-step

Each sub-step is a PR, and each closes with its oracle green in CI plus a negative control that
proves the check can fail.

| # | Sub-step | Oracle | Negative control |
| --- | --- | --- | --- |
| 2.2 | Reference AES-256, GCM, CMAC in `reference/` (oracle first) | FIPS-197 C.3; AESAVS ECB GFSbox/KeySbox/VarKey/VarTxt **256** (from the already-pinned `KAT_AES.zip`); CAVP `gcmEncryptExtIV128/256`, `gcmDecrypt128/256` including FAIL; CAVP `CMACGenAES128/256`, `CMACVerAES128/256`; SP 800-38B App. D. Every file vendored verbatim and SHA-256-pinned | flipped expected byte caught; accepted FAIL caught |
| 2.3 | E + masked AES core | Generator: E sampling deterministic per seed, every `A_p` invertible. Runtime: FIPS-197 C.1/C.3 and AESAVS 128/256 enc + dec through a test-only encoder `k → ê`; ≥ 10,000 random-key blocks vs reference (both directions, both sizes); identical output under two RNG streams | **Leak scan**: snapshot the runtime-owned buffers (cipher context, slot) at fixed points and search for any 4-byte window of `k` or the clear round keys. A zero-mask RNG must trip it. Limited in scope (no registers, no stack); DCA in Phase 4 is the real oracle |
| 2.4 | Root v2 + KW → ê | C.1 stages A/B/C × 3 code seeds with Ê applied in the harness; `chow-math.md` §11 differential; RFC 3394 §4.1 and all 500 `KW_AD_128` on the core, output decoded by test-only `Ê⁻¹`; v1 vs v2 byte-identical outside `Tyi_1`/`T10` | decode with the wrong data seed caught; v1 blob rejected by the v2 loader |
| 2.5 | Engine + `HDS_Key_Unwrap` (Model A) | envelope round-trip vs reference KW for 102 example keys × {128, 256}; bad A, bad H, bad length → `INVALID_BLOB` with no slot created; stale/forged ref rejected; every usage denial; result-code Hamming test | test-hooks build with the usage check disabled must fail the usage test |
| 2.6 | AES-GCM over a handle | CAVP GCM 128/256 encrypt (test IV hook) and decrypt incl. FAIL (96-bit IV, 128-bit tag; skips counted); random encrypt → decrypt round-trip | tampered tag accepted → caught |
| 2.7 | `wrap(key, kek)` / unwrap with KEK | RFC 3394 §4.1, §4.3, §4.6; CAVP `KW_AE/AD_128` and `KW_AE/AD_256` (vendor `_256`) through the core; wrap → unwrap round-trip | unwrap under the wrong KEK accepted → caught (the test hook disables the whole A + H decision: with A alone skipped, the H check still catches a wrong KEK) |
| 2.8 | HDS1 import / export (PERSISTENT) | masked CMAC: SP 800-38B App. D.1/D.3, all CAVP `CMACGenAES128/256` and `CMACVerAES128/256` (F rejected), differential vs reference CMAC; generator-emitted HDS1 fixtures (example keys, example data seeds) import and decrypt a GCM KAT, and export reproduces them byte for byte; export → import round-trip; a blob from another data seed rejected; every single-bit flip of every field rejected; MAC-valid blobs with one bad field rejected | test-hooks build that skips the MAC compare must fail the bit-flip test; flipped CMACGen vector; zero-mask RNG trips the CMAC leak scan |
| 2.9 | **Phase 2 close:** BoringSSL differential | BoringSSL at a pinned commit, built in CI: random keys × GCM encrypt/decrypt, KW wrap/unwrap, CMAC, Hades vs BoringSSL | perturbed Hades output caught |

Sub-steps 2.3 to 2.9 also go through the `vector-check` agent. 2.3, 2.4 and 2.8 get a
`wbc-attacker` pass in Phase 4, not here: the attack suite isn't built yet, and §11 says what is
expected to fall.

## 11. Not covered (explicit)

- `SESSION` scope (Phase 3) and `DEVICE` / `bindToDevice` (Phase 5).
- Per-process re-randomization of the resting ê in the slot (Phase 5: per slot, `harden.md` §6
  item 5).
- Higher-order masking, shuffling and dummy rounds; anti-DFA redundancy; external encodings on
  root bytes 0..7 (the A half); and a wider-than-byte E (Phase 5).
- Diversified result codes and symbol names (Phase 3).
- Model C `generate`, HMAC-SHA-256 and the SP 800-108 KDF (v0.3, `design.md` §7).
- `hades-keytool` itself (Phase 6).
- Kotlin `KeyHandle` and JNI (Phase 3). Phase 2 is the C engine on host.
- **Security.** Phase 2 is expected to be weak: E is in the code, the masking is first-order, and
  the root is plain Chow. Phase 4 measures how weak.

## 12. References

- NIST FIPS 197 (AES): §5.1 Cipher, §5.2 KeyExpansion, §5.3 InvCipher; App. C.1, C.3.
- RFC 3394 (AES Key Wrap): §2.2.1, §2.2.2, §2.2.3; §4.1, §4.3, §4.6. NIST SP 800-38F §5.3.1.
- NIST SP 800-38D (GCM): §6.1–§6.5, §7.1, §7.2.
- NIST SP 800-38B (CMAC): §6.1, §6.2; App. D.
- NIST SP 800-90A Rev.1 §10.1.2 (HMAC_DRBG).
- T. Messerges, _Securing the AES Finalists Against Power Analysis Attacks_ (FSE 2000).
- C. Herbst, E. Oswald, S. Mangard, _An AES Smart Card Implementation Resistant to Power Analysis
  Attacks_ (ACNS 2006).
- Y. Ishai, A. Sahai, D. Wagner, _Private Circuits: Securing Hardware against Probing Attacks_
  (CRYPTO 2003).
- `docs/chow-math.md` (root formulas) and `docs/table-format.md` (root blob layout).
