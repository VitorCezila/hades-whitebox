# Chow white-box AES-128 — math plan (decryption root)

_Status: implemented (Phase 1); the differential of §11 passes in CI. Last updated: 2026-12-01.
Later layers on top of this root, not repeated here: the domain encoding E on bytes 8..15
(`key-domain.md` §4, root v2), the external encoding G on bytes 0..7 (`harden.md` §2, v3) and the
anti-DFA duplicate of rounds 7–10 (`harden.md` §7, v4). The current blob layout is
`table-format.md`._

This is the specification that the Phase 1 generator (`generator/`, Kotlin), the C runtime
(`runtime/`) and the differential test implement. It gives every formula with its source. If code
and this document disagree, one of them is a bug; if this document and `design.md` disagree,
`design.md` wins.

**Nothing in this document is "verified" until the generator's differential test passes**
(`whitebox(key, ct) == aes_ref_decrypt_block(key, ct)`, §11). A throwaway Python prototype of
§3–§8 was used while writing it (not committed; see the PR), but that is a sanity check, not the
oracle.

---

## 1. Scope

- **AES-128 decryption (InvCipher), white-boxed.** The root's job is AES-KW *unwrap* (RFC 3394
  §2.2.2), which calls AES decryption with the root key. Encryption with the root key (wrap) runs
  only on the backend, so the device ships no encryption *code path*. This does **not** guarantee
  that the device cannot encrypt: an attacker who inverts the tables (each column-round is a 32-bit
  bijection, ≈2³² to tabulate with identity external encodings) or recovers the key (§12) can.
  Decision recorded in `design.md` §7.
- **Deliberate deviation from Chow:** mixing bijections are sampled uniformly from GL(n, 2) without
  any extra block-rank condition (§6).
- **Plain Chow on purpose.** Chow et al. (2002) with internal encodings only: 8×8 and 32×32 linear
  mixing bijections and 4-bit non-linear bijections. It is the Phase 4 attack baseline and is
  expected to fall to BGE and DCA (§12). The root sits behind an interface (`design.md` §3).
- **External encodings are the identity in Phase 1.** Round 1 reads raw ciphertext bytes; round 10
  writes raw plaintext bytes. External encodings arrive in Phase 5. Exception, from Phase 2: root
  format v2 folds the working-key domain encoding into bytes 8..15 of round 1 and T10, so AES-KW
  unwrap writes its output already encoded (`docs/key-domain.md` §4).
- No security claim is made here. Security numbers come only from `attacks/`.

## 2. Notation and conventions

| Symbol | Meaning |
| --- | --- |
| `s[j]`, `j = r + 4c` | State byte at row `r`, column `c` (FIPS-197 §3.4, column-major; input byte `j` → `s[j]`) |
| `⊕` | XOR (addition in GF(2⁸) and in GF(2)ⁿ) |
| `•` | Multiplication in GF(2⁸) modulo `x⁸+x⁴+x³+x+1` (FIPS-197 §4.2) |
| `f ∘ g` | Composition, `g` first |
| `InvS` | Inverse S-box (FIPS-197-upd1 §5.3.2 Table 6; Figure 14 in the 2001 edition) |
| `w[0..43]` | AES-128 expanded key words (FIPS-197 §5.2); `K_ρ = w[4ρ..4ρ+3]` as 16 bytes: byte `j = k + 4c` of `K_ρ` is byte `k` (row `k`) of `w[4ρ+c]` |

**GF(2) vectors and matrices.** A byte `v` is the column vector `(v₀, …, v₇)ᵀ` with `v₀` the least
significant bit. A 32-bit word `W` is `(W₀, …, W₃₁)ᵀ` where bits `8k..8k+7` are **byte `k` = row
`k`** of a state column. Matrices act on the left: `y = M·x`. "Byte slice `t`" of a 32×32 matrix is
its columns `8t..8t+7`.

**One byte order for words.** A FIPS word `w[i] = [a₀, a₁, a₂, a₃]` is printed with `a₀` leftmost,
but here `a_k` is always **row `k`**. As a GF(2) word it sits in bits `8k..8k+7`, whatever the
print order. Never pack row 0 with `<< 24`.

**Nibbles.** Nibble `n` of a word is bits `4n..4n+3`; a byte's low nibble is nibble 0. A
"nibble-wise" encoding of a 32-bit wire is eight independent 4-bit bijections, one per nibble.

**InvShiftRows as an index map** (FIPS-197 §5.3.1, row `r` rotated right by `r`):

```
InvShiftRows(s)[j] = s[src(j)],   src(r + 4c) = r + 4·((c − r) mod 4)
```

| `j`      | 0 | 1  | 2  | 3 | 4 | 5 | 6  | 7  | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
| ---      | - | -  | -  | - | - | - | -  | -  | - | - | -  | -  | -  | -  | -  | -  |
| `src(j)` | 0 | 13 | 10 | 7 | 4 | 1 | 14 | 11 | 8 | 5 | 2  | 15 | 12 | 9  | 6  | 3  |

## 3. Equivalent inverse cipher (FIPS-197 §5.3.5)

The straightforward InvCipher (§5.3) applies `InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns`
— a different order from the forward cipher, which Chow's construction is built around. The
**equivalent inverse cipher** restores the forward shape by moving `InvMixColumns` before
`AddRoundKey` and compensating in the key schedule (`InvMixColumns` is linear):

```
dw[0]  = K_0
dw[r]  = InvMixColumns(K_r)        for r = 1..9
dw[10] = K_10
```

```
EqInvCipher(ct):
  s ← ct ⊕ dw[10]
  for r = 9 down to 1:
      s ← InvSubBytes(s); s ← InvShiftRows(s); s ← InvMixColumns(s); s ← s ⊕ dw[r]
  s ← InvSubBytes(s); s ← InvShiftRows(s); s ← s ⊕ dw[0]
  return s
```

`InvSubBytes` and `InvShiftRows` commute (one is byte-wise, the other a byte permutation), so their
order inside a round is free.

**Processing-order relabelling.** Define round keys in the order they are used:

```
K'_i = dw[10 − i],   i = 0..10       (K'_0 = K_10, K'_10 = K_0, K'_i = InvMixColumns(K_{10−i}) for 1 ≤ i ≤ 9)
```

**Oracle for this section:** FIPS-197 (2001) Appendix C.1, "EQUIVALENT INVERSE CIPHER (DECRYPT)",
lists `round[i].ik_sch` = `K'_i` and every intermediate state for key `000102…0f`. The generator's
key-schedule unit test checks all eleven `K'_i` against it, after checking `w[0..43]` against
FIPS-197 Appendix A.1.

## 4. Restructuring (decryption analogue of the Chow/Muir T-box restructuring)

`InvShiftRows` is a byte permutation, so `InvShiftRows(x ⊕ K) = InvShiftRows(x) ⊕ InvShiftRows(K)`.
Using it, each round key moves *forward* into the next round, so every round starts with a key
addition that a lookup table can absorb:

```
s ← ct
for i = 1..9:
    s ← InvShiftRows(s)
    s ← s ⊕ k̂_{i−1}           where k̂_{i−1} = InvShiftRows(K'_{i−1}), i.e. k̂_{i−1}[j] = K'_{i−1}[src(j)]
    s ← InvSubBytes(s)
    s ← InvMixColumns(s)
s ← InvShiftRows(s)
s ← s ⊕ k̂_9
s ← InvSubBytes(s)
s ← s ⊕ K'_10                 (not shifted: it is added after the last permutation)
pt ← s
```

**Equivalence.** In `EqInvCipher`, round `i` (= FIPS round `10 − i`) ends with `⊕ K'_i`, and the
next round begins with `InvShiftRows`. Carrying the key across gives `InvShiftRows(s) ⊕
InvShiftRows(K'_i)` at the start of round `i + 1`, which is the line above. `K'_0` (the initial
whitening) lands in round 1 the same way.

## 5. Tables without encodings

Each output position `j = r + 4c` of a round reads one input byte, `s[src(j)]`.

**T-boxes** (8 → 8 bits):

```
T_i^j(x)  = InvS(x ⊕ K'_{i−1}[src(j)])                    i = 1..9
T_10^j(x) = InvS(x ⊕ K'_9[src(j)]) ⊕ K'_10[j]
```

**Ty tables** (8 → 32 bits). With the InvMixColumns matrix (FIPS-197 §5.3.3)

```
      ⎡0e 0b 0d 09⎤
IMC = ⎢09 0e 0b 0d⎥        column c of the output: (s'_{0c}, …, s'_{3c})ᵀ = IMC · (s_{0c}, …, s_{3c})ᵀ
      ⎢0d 09 0e 0b⎥
      ⎣0b 0d 09 0e⎦
```

the output column is the XOR of four words, one per input row `r`:

```
Ty_r(z) = Σ_{k=0..3} (IMC[k][r]•z) << 8k        (row k in bits 8k..8k+7, §2; Σ is XOR)
```

**TyiTables** (8 → 32, rounds 1..9): `TyiTable_i^j = Ty_r ∘ T_i^j` for `j = r + 4c`. The new column
`c` is

```
col_c = TyiTable_i^{0+4c}(s[src(0+4c)]) ⊕ TyiTable_i^{1+4c}(s[src(1+4c)])
      ⊕ TyiTable_i^{2+4c}(s[src(2+4c)]) ⊕ TyiTable_i^{3+4c}(s[src(3+4c)])
```

and in the unencoded build the three 32-bit XORs are done directly. Round 10 is just
`pt[j] = T_10^j(s[src(j)])`.

**Worked check (stage A of §11).** With all encodings set to the identity, the state after round
`i` (1..9) must equal FIPS-197 C.1 "EQUIVALENT INVERSE CIPHER" `round[i].im_col` (the key `K'_i`
has moved into round `i+1`), and the final output must be
`00112233445566778899aabbccddeeff` for ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a`.

## 6. Mixing bijections (Chow et al.; Muir, "mixing bijections")

Two families of random invertible GF(2) matrices diffuse each table's input and output so that a
single table no longer exposes a single key byte through a byte-wise function.

| Matrix | Size | Count | Where it lives |
| --- | --- | --- | --- |
| `L_i^p` | 8×8 | per round `i = 2..10`, per state byte `p` | Applied at the end of round `i−1` (inside the MBL table), removed by `(L_i^p)⁻¹` at the front of round `i`'s table |
| `MB_i^c` | 32×32 | per round `i = 1..9`, per column `c` | Applied inside the TyiTables, removed inside the MBL tables |

Round 1's input has no `L` (identity, §1).

**Folding `MB` into the TyiTables.** `MB` is linear, so

```
MB_i^c · col_c = ⊕_r MB_i^c · TyiTable_i^{r+4c}(…)
```

and each TyiTable outputs `MB_i^c · Ty_r(T_i^j(·))` directly. The XORs are unchanged.

**MBL tables** (8 → 32, rounds 1..9). Let `U = MB_i^c · col_c`, with bytes `U_0..U_3`. Splitting
`MB⁻¹` into byte slices,

```
col_c = (MB_i^c)⁻¹ · U = ⊕_{t=0..3} (MB_i^c)⁻¹[:, slice t] · U_t
```

so `MBL_i^{c,t}(u) = Λ_{i+1}^c · (MB_i^c)⁻¹[:, slice t] · u`, where `Λ_{i+1}^c =
diag(L_{i+1}^{0+4c}, L_{i+1}^{1+4c}, L_{i+1}^{2+4c}, L_{i+1}^{3+4c})` is block-diagonal, applying
next round's `L` to each output byte. XORing the four MBL outputs gives `Λ · col_c`: column `c` of
the new state, with byte `p = k + 4c` under `L_{i+1}^p`.

**Routing.** The `L` belongs to the state byte position `p` it encodes, not to the table that reads
it. In round `i+1`, table `j` reads byte `p = src(j)` and therefore starts with `(L_{i+1}^{src(j)})⁻¹`.
Equivalently: state byte `p` produced by column `⌊p/4⌋` of round `i` is consumed by table
`j = src⁻¹(p)` of round `i+1` (`src⁻¹(r+4c) = r + 4·((c + r) mod 4)`).

**Sampling.** Draw each entry uniformly from the DRBG (§10), test invertibility by Gaussian
elimination over GF(2), and reject singular matrices. About 29% of draws are invertible for both
sizes (`∏(1 − 2⁻ᵏ)`: 0.2899 for n = 8, 0.2888 for n = 32). The inverse comes from the same
elimination. This is uniform over GL(n, 2).

**Deviation, to be checked against the paper.** Chow et al. may require the 32×32 `MB` to have
full-rank 4×4 sub-blocks (see Xiao and Zhou, ePrint 2002/096, written for that construction). Phase 1
does **not** enforce that condition. Correctness is unaffected. The effect on attack cost is
measured in Phase 4, and adopting the condition is an open question in PROGRESS.md.

## 7. Non-linear encodings (Chow et al.; Muir, "non-linear encodings")

Every wire between two tables carries a nibble-wise encoding: each nibble passes through its own
random 4-bit bijection, and the next table undoes it first. A wire's encoding is created by the
table that writes it and decoded by every table that reads it.

| Wire (round `i`, 1..9) | Width | Encoded by | Decoded by |
| --- | --- | --- | --- |
| `a_i^j` TyiTable output | 32 | TyiTable `j` (fresh 8 bijections) | XOR stage 1 |
| `A, B` partial XORs | 32 | XOR stage 1 (fresh) | XOR stage 1 (second level) |
| `U_i^c` | 32 | XOR stage 1 (fresh) | MBL tables `(c, t)`: table `t` decodes nibbles `2t, 2t+1` |
| `m_i^{c,t}` MBL output | 32 | MBL table (fresh) | XOR stage 2 |
| `A', B'` partial XORs | 32 | XOR stage 2 (fresh) | XOR stage 2 (second level) |
| `V_i^c` new state column | 32 | XOR stage 2 (fresh) | Round `i+1` table `src⁻¹(p)` for byte `p = k + 4c`: nibbles `2k, 2k+1` |

Round 10 tables decode their input and write plaintext unencoded.

**XOR tables.** Each 32-bit XOR is eight nibble-XOR tables, 8 bits in (two encoded nibbles) and 4
bits out:

```
XOR(x, y) = g( f₁⁻¹(x) ⊕ f₂⁻¹(y) )
```

where `f₁, f₂` are the encodings of the two input nibbles and `g` is the fresh output encoding. A
column is combined as `A = a₀ ⊕ a₁`, `B = a₂ ⊕ a₃`, `U = A ⊕ B`: 3 words × 8 nibbles = 24 tables per
column, 96 per stage, 192 per round.

**Full table formulas** (`D` = decode, `E` = encode, all nibble-wise):

```
TyiTable_i^j(x)  = E_{a_i^j}( MB_i^c · Ty_r( InvS( (L_i^{src(j)})⁻¹ · D_{in,i}^{src(j)}(x) ⊕ K'_{i−1}[src(j)] ) ) )
MBL_i^{c,t}(x)   = E_{m_i^{c,t}}( Λ_{i+1}^c · (MB_i^c)⁻¹[:, slice t] · D_{U_i^c, nibbles 2t,2t+1}(x) )
T_10^j(x)        = InvS( (L_10^{src(j)})⁻¹ · D_{in,10}^{src(j)}(x) ⊕ K'_9[src(j)] ) ⊕ K'_10[j]
```

with `j = r + 4c`, `D_{in,1}` and `L_1` the identity, and `D_{in,i+1}^p` the nibbles `2k, 2k+1` of
`V_i^c` for `p = k + 4c`.

**Sampling.** Fisher–Yates over `{0..15}` with indices drawn by unbiased rejection from the DRBG
(never `rand() % n`). The inverse is stored alongside, and only the inverse is folded into the
consuming table.

**Known weakness, intentional.** Within a round, `MB` and `MB⁻¹` cancel, so each state byte carries
only a byte-wise unknown bijection (two 4-bit encodings composed with `L`). The round is therefore
an AES round with byte-wise input and output encodings. BGE recovers those per-byte encodings round
by round, then the key (§12).

## 8. Whole pipeline

Per round `i = 1..9`, using the wire names from §7:

```
for c = 0..3:
    a_r = TyiTable_i^{r+4c}( s[src(r+4c)] )                  r = 0..3       (4 lookups/column, 8→32)
    U   = XOR(XOR(a_0, a_1), XOR(a_2, a_3))                 nibble-wise    (24 lookups/column)
    m_t = MBL_i^{c,t}( byte t of U )                        t = 0..3       (4 lookups/column, 8→32)
    V   = XOR(XOR(m_0, m_1), XOR(m_2, m_3))                 nibble-wise    (24 lookups/column)
    s'[k + 4c] = byte k of V                                k = 0..3
s ← s'
```

then `pt[j] = T_10^j(s[src(j)])`.

```mermaid
flowchart LR
  ct["ciphertext<br/>(raw)"] --> R1
  subgraph R1["round i (×9)"]
    direction LR
    T["16 TyiTables<br/>L⁻¹ · T-box · Ty · MB"] --> X1["96 XOR tables"]
    X1 --> M["16 MBL tables<br/>MB⁻¹ · L_next"]
    M --> X2["96 XOR tables"]
  end
  R1 --> F["16 final T-boxes<br/>L⁻¹ · T-box ⊕ K'_10"]
  F --> pt["plaintext<br/>(raw)"]
```

## 9. Table inventory and size (derived, not measured)

| Table | Count | Entries × width | Bytes |
| --- | --- | --- | --- |
| TyiTable | 9 × 16 = 144 | 256 × 32 bit | 147,456 |
| MBL | 9 × 16 = 144 | 256 × 32 bit | 147,456 |
| XOR | 9 × 192 = 1,728 | 256 × 4 bit (packed 2 per byte) | 221,184 |
| Final T-box | 16 | 256 × 8 bit | 4,096 |
| **Total** | | | **520,192 (~508 KiB)** |

If XOR tables are stored one entry per byte, they take 442,368 B and the total is 741,376 B. Per
block: 144 + 144 + 1,728 + 16 = 2,032 lookups. The generator step measures the real size; only that
number goes into PROGRESS.md.

Later formats add to this body: the root external-encoding layers (v3, +61,952 B, `harden.md` §2)
and the anti-DFA duplicate of rounds 7–10 (v4, +176,128 B, `harden.md` §7). The shipped v4 blob is
758,288 B (`table-format.md`). Per block, v4 runs rounds 7–10 twice: 144 + 144 + 1,728 + 16 plus
48 + 48 + 576 + 16 = 2,720 lookups, before the external layers.

## 10. Randomness and determinism

- **Single source:** HMAC_DRBG with SHA-256 (NIST SP 800-90A Rev.1 §10.1.2), instantiated from the
  per-build seed (`design.md` §3). With a fixed seed as `entropy_input`, it is a **deterministic
  expander**, not an SP 800-90A-conformant random source. The seed's entropy comes from
  `SecureRandom`. Instantiate: `entropy_input` = the 32-byte seed, `nonce` = empty,
  `personalization_string` = `"hades/chow-root/v1"` (ASCII), no reseed, no additional input. The CAVP
  test exercises the same `Instantiate`/`Generate` code with the vectors' own inputs. Every `L`, `MB` and nibble bijection is drawn from it in a fixed,
  documented order (rounds ascending, then table kind, then index). The same seed and key always
  produce the same tables, so a failing differential case reproduces exactly.
- The DRBG implementation is itself checked against the NIST CAVP HMAC_DRBG vectors (SHA-256,
  no reseed, no prediction resistance) before the generator uses it.

**Draw order and byte mapping (normative; any change bumps the blob version in
`docs/table-format.md`).**

- **Byte stream:** `Generate` is called with fixed 1,024-byte requests and no additional input. The
  bytes are consumed in order.
- **Matrices:** each draw reads `n·n/8` bytes. For 8×8, byte `r` is row `r`. For 32×32, row `r` is
  the little-endian u32 of bytes `4r..4r+3`. Bit `b` of a row is column `b`, so
  `y_r = parity(row_r & x)`. A singular draw is rejected and the next draw starts at the next unused
  byte.
- **Nibble bijections:** Fisher–Yates over `{0..15}` for `i = 15` down to `1`. Each attempt reads
  one byte `b`. If `b ≥ 256 − (256 mod (i+1))` it is rejected; otherwise `j = b mod (i+1)` and
  entries `i` and `j` are swapped. A wire encoding is 8 bijections for nibbles 0..7.
- **Order:** for each round `i = 1..9`:
  1. `MB_i^c` for `c = 0..3`;
  2. `L_{i+1}^p` for `p = 0..15`;
  3. the wire encodings `a_i^j` for `j = 0..15`;
  4. for each `c = 0..3`, the A, B and U encodings;
  5. `m_i^{c,t}` for `c = 0..3`, then `t = 0..3`;
  6. for each `c = 0..3`, the A′, B′ and V encodings.

  Round 10 draws nothing.
- **Stages:** everything is always drawn in this order. Stage A then uses the identity for `L`,
  `MB` and the nibble encodings. Stage B uses the identity only for the nibble encodings. So for one
  seed, stages B and C share the same `L`/`MB`.
- The production seed comes from `SecureRandom` at build time and is never committed. Seeds in test
  fixtures are explicitly marked as examples (CLAUDE.md §2).
- The generator handles the root key only on the developer's machine, and never writes it to logs
  or output files. Key material exists only as folded into tables.

## 11. Verification matrix (oracles for the next steps)

| Check | Oracle | Step |
| --- | --- | --- |
| Kotlin `w[0..43]` | FIPS-197 Appendix A.1 | generator |
| Kotlin `K'_0..K'_10` | FIPS-197 (2001) C.1 equivalent-inverse `ik_sch` | generator |
| DRBG | NIST CAVP HMAC_DRBG SHA-256 vectors | generator |
| Matrices and bijections | `M·M⁻¹ = I` for every sampled matrix; every bijection is a permutation and `f⁻¹∘f = id` | generator |
| **Stage A** (no encodings) | Round states = C.1 `im_col`; output = `aes_ref_decrypt_block` | generator + runtime |
| **Stage B** (+ `L`/`MB`, identity nibble encodings) | Output = `aes_ref_decrypt_block` | generator + runtime |
| **Stage C** (full Chow) | Output = `aes_ref_decrypt_block` | generator + runtime |
| Differential | ≥ 100 random keys (one table generation each, spread over ≥ 3 seeds) × ≥ 100 random ciphertexts each, so ≥ 10,000 blocks; all 284 AESAVS `[DECRYPT]` cases (one generation per case key); FIPS-197 C.1 | differential |

Stages A and B are build-time switches of the generator, used only in tests. The shipped runtime
always uses stage C.

**Negative controls**: each one must make the differential fail, which proves the check can fail.

1. Flip one bit in one TyiTable entry that the test block reaches.
2. Use `K'` in reverse order (`K'_10` where `K'_0` belongs).
3. Pair one `L` with an inverse that is not its own.

## 12. Security expectations — hypotheses, measured in Phase 4

None of these is a claim. Phase 4 runs each attack and records the number.

- **BGE** (Billet, Gilbert, Ech-Chatbi 2004) recovers round keys from plain Chow tables. The
  literature reports about 2³⁰ work, reduced to about 2²² by Lepoint, Rivain, De Mulder, Roelse,
  Preneel (2013). The attack works on the round structure `InvS → linear → XOR`, which the
  equivalent inverse cipher keeps, so it is expected to apply to this decryption root unchanged.
- **DCA** (Bos et al. 2016) targets `InvS(ct[src(j)] ⊕ K'_0[src(j)])`, the first-round T-box output
  in §5. Round-1 lookup addresses are raw ciphertext bytes and carry no key dependence, so the
  expected leak is in the encoded table outputs (data traces) and the round-2 addresses. That is a
  hypothesis to be measured. A hit gives
  `K'_0 = K_10`, and the master key `K_0` follows by inverting the AES-128 key schedule.
- **Structure leak:** with external encodings at the identity, the first-round inputs and last-round
  outputs are raw. This makes the root a clean baseline; external encodings (Phase 5) are the first
  countermeasure to measure against it.

## 13. Not covered here

- External encodings, masking, anti-DFA redundancy, binary obfuscation, `bindToDevice` (Phase 5).
- AES-192/256 roots. Only AES-128 is covered, which is why only RFC 3394 §4.1 (128-bit KEK) applies
  to the Phase 1 AES-KW step.
- AES-KW itself: this document defines only the block function `D_root(ct)` that unwrap calls.
- The table serialization format and the generator → runtime file layout: see
  `docs/table-format.md`.
- The C runtime API and constant-time or memory-layout concerns (runtime step).

## 14. References

- S. Chow, P. Eisen, H. Johnson, P. C. van Oorschot. _White-Box Cryptography and an AES
  Implementation_. SAC 2002, LNCS 2595 (encodings, mixing bijections, AES table construction).
- J. A. Muir. _A Tutorial on White-box AES_. IACR ePrint 2013/104 (table construction, encodings).
- NIST FIPS 197 (2001) and FIPS 197-upd1 (2023). §5.2 key expansion, §5.3 InvCipher, §5.3.5
  equivalent inverse cipher, Appendix A.1, Appendix C.1 (2001 edition; round values for the
  equivalent inverse cipher).
- NIST SP 800-90A Rev.1. §10.1.2 HMAC_DRBG.
- O. Billet, H. Gilbert, C. Ech-Chatbi. _Cryptanalysis of a White Box AES Implementation_. SAC 2004.
- T. Lepoint, M. Rivain, Y. De Mulder, P. Roelse, B. Preneel. _Two Attacks on a White-Box AES
  Implementation_. SAC 2013.
- Y. Xiao, Y. Zhou. _Generating Large Non-Singular Matrices over an Arbitrary Field with Blocks of
  Full Rank_. IACR ePrint 2002/096.
- J. W. Bos, C. Hubain, W. Michiels, P. Teuwen. _Differential Computation Analysis_. CHES 2016.
- RFC 3394. _Advanced Encryption Standard (AES) Key Wrap Algorithm_. §2.2.2 (unwrap), §4.1.
