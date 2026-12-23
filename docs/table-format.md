# Chow root table blob — format v4

_Status: implemented by `generator/` (`TableBlob.kt`, `RootExt.kt`, `ChowGenerator.kt`, `CEmitter.kt`)
and `runtime/` (`hds_root.c`). Last updated: 2026-12-22 (v4: the anti-DFA duplicate of rounds 7–10,
`docs/harden.md` §7; v3: the root external encoding G of §2)._

This is the generator → runtime hand-off for the white-box AES-128 decryption root specified in
`docs/chow-math.md`, with the domain encoding of `docs/key-domain.md` §4 and the root external
encoding of `docs/harden.md` §2 folded in. The C runtime reads exactly this layout. If code and
this document disagree, one of them is a bug.

**v3 semantics.** The root computes `Root''(y) = Ĝ(InvCipher_K(Ĝ⁻¹(y)))`, where `Ĝ` is the external
encoding `G = L·x` (`L ∈ GL(64,2)`, bytes 0..7 as a GF(2)⁶⁴ vector, bit 0 = LSB, byte 0 first) on
bytes 0..7 and `E_{b−8}` (the HDSE file of the same app, below) on byte `b ∈ 8..15`. The generator
takes the code seed (tables, G) and the data seed (E).

- `E` folds per byte as in v2: `Ê⁻¹` into the round-1 TyiTables `j` with `src(j) ∈ 8..15`
  (`Tyi'_1[j][x] = Tyi_1[j][E_{src(j)−8}⁻¹(x)]`) and `Ê` into the final T-boxes `j ∈ 8..15`
  (`T10'[j][x] = E_{j−8}(T10[j][x])`).
- `G` mixes all 8 A-half bytes, so it cannot fold per byte. It lives in two added layers (below):
  an **input layer** that removes `G` before round 1, leaving the clear A under fresh round-1 input
  encodings `D_in` (folded into the A-half round-1 TyiTables, `src(j) ∈ 0..7`), and an **output
  layer** that takes the A-half T10 outputs (under fresh `D_out`, folded into those T10 tables) to
  raw `G(pt_A)`.

The nine-round body and T10 are otherwise the v2 tables for the same (code seed, key): a v3 blob's
main-table body (its first `520,192` bytes) equals the v2 blob's except the A-half round-1
TyiTables and A-half T10 (which carry `D_in`/`D_out`), and with `G` forced to the identity it
equals them byte for byte (checked by `RootV3Test`). **v3** (G, no duplicate), **v2** (Ê only, no G)
and **v1** (Phase 1, no Ê) are retired: the runtime rejects all three, and the generator writes
them only in tests.

**v4 semantics.** The same function as v3. v4 appends the anti-DFA duplicate P′ (`docs/harden.md`
§7): a second, independently encoded copy of rounds 7, 8, 9 and T10. The runtime runs rounds 7..10
over both copies from the shared round-6 state, compares the two T10 outputs (same `D_out`/`Ê`
encoding), and contaminates the result on any difference. The v3 body is a byte-exact prefix of the
v4 body for the same (code seed, data seed, key) (`RootV4Test`).

## Principles

- The blob holds **tables**, plus the forward matrix `L` of G (not a key: the A half is public,
  `key-domain.md` §4; `L` serves the KW glue and the test harness). It carries no seed, no root key,
  no round key and no hash. The key exists only as folded into the tables (chow-math §10).
- All multi-byte integers are **little-endian**.
- Size is fixed for v4: a 16-byte header plus a **758,272-byte** body, 758,288 B in total. That is
  the v1/v2 body of **520,192** B (chow-math §9), plus **61,952** B of root external-encoding layers
  (v3), plus **176,128** B of the anti-DFA duplicate (v4, below). All measured by the generator
  tests.
- Generated blobs are build outputs. They are never committed (`.gitignore`: `*.hdsr`,
  `hades_root_blob.c`).

## Header (16 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `HDSR` |
| 4 | 2 | version | `4` |
| 6 | 1 | stage | `3` (= C, full Chow) in anything the CLI emits. `1`/`2` (stages A/B, chow-math §11) exist only in tests |
| 7 | 1 | reserved | `0` |
| 8 | 4 | body_len | `758272` |
| 12 | 4 | reserved | `0` |

A reader must reject a blob with the wrong magic, version, length or non-zero reserved fields.

## Body

The rounds are numbered `i = 1..9` as in chow-math §8. For each round, in order:

| Section | Layout (outer → inner) | Entry | Bytes |
| --- | --- | --- | --- |
| Tyi | `[j 0..15][x 0..255]` | u32 | 16,384 |
| X1 | `[c 0..3][w 0..2][n 0..7]`, 128 B per table | packed 4-bit | 12,288 |
| MBL | `[c 0..3][t 0..3][x 0..255]` | u32 | 16,384 |
| X2 | `[c 0..3][w 0..2][n 0..7]`, 128 B per table | packed 4-bit | 12,288 |

Each round is 57,344 B. After the nine rounds comes:

| Section | Layout | Entry | Bytes |
| --- | --- | --- | --- |
| T10 | `[j 0..15][x 0..255]` | u8 | 4,096 |

`9 × 57,344 + 4,096 = 520,192`. This part is the same in v1 to v4 (only the A-half round-1
TyiTables and A-half T10 differ between versions, per the semantics above).

### Root external-encoding layers (v3 and v4, `docs/harden.md` §2)

After T10, a v3 blob appends `61,952` B, in this order:

| Section | Layout (outer → inner) | Entry | Bytes |
| --- | --- | --- | --- |
| L | `[row 0..63]` | u64 | 512 |
| GI | `[b 0..7][y 0..255]` | u64 | 16,384 |
| input tree | `[node 0..6][nibble 0..15]`, 128 B per table | packed 4-bit | 14,336 |
| GO | `[j 0..7][e 0..255]` | u64 | 16,384 |
| output tree | `[node 0..6][nibble 0..15]`, 128 B per table | packed 4-bit | 14,336 |

- **L** is the forward matrix of `G = L·x`: row `r` is a u64, bit `b` is column `b`, so
  `y_r = parity(row_r & x)`. The runtime reads it for the KW glue (`G(C_0)`, `L·t`); the test
  harness reads it to apply `Ĝ` (and inverts it test-side for `Ĝ⁻¹`).
- **GI** (input slice tables): `GI[b][y] = D_in-nibble-encode( L⁻¹·(y << 8b) )`, a 64-bit value.
  XORing the eight `GI[b][y_b]` over the input tree gives the clear A under `D_in`.
- **GO** (output slice tables): `GO[j][e] = go-nibble-encode( L·(D_out⁻¹(e) << 8j) )`. XORing the
  eight `GO[j][e_j]` over the output tree gives raw `G(pt_A)`.
- **Trees** are 64-bit nibble-XOR trees of 7 nodes over 8 inputs: level 1 nodes 0..3 =
  `(0,1)(2,3)(4,5)(6,7)`, level 2 nodes 4..5 = `(n0,n1)(n2,n3)`, node 6 = `(n4,n5)`. Each node is 16
  nibble tables (one per nibble of the 64-bit wire), packed two 4-bit entries per byte as the round
  XOR tables are. The input tree's node-6 output encoding is `D_in`; the output tree's node-6 output
  encoding is the identity (raw `G(pt_A)`).

**Draw order of `DRBG(code_seed, "hades/root-ext/v1")`** (normative; a distinct stream from
`"hades/chow-root/v1"`, so the v2 main tables are untouched): `L` (64×64, rejection-sampled with its
inverse as in chow-math §6); `gi_a[b]` for `b = 0..7` (16-nibble wire encodings); the 7 input-tree
node output encodings in node order (node 6 = `D_in`); `D_out` (16 nibbles, byte `j` = nibbles
`2j,2j+1`); `go_a[j]` for `j = 0..7`; the 6 non-final output-tree node encodings (node 6 is the
identity, not drawn).

### Anti-DFA duplicate P′ (v4 only, `docs/harden.md` §7)

After the output tree, a v4 blob appends `176,128` B:

| Section | Layout | Bytes |
| --- | --- | --- |
| P′ rounds 7, 8, 9 | each round Tyi, X1, MBL, X2, exactly as a main round | 3 × 57,344 = 172,032 |
| T10′ | `[j 0..15][x 0..255]`, u8 | 4,096 |

- P′'s round-7 Tyi tables read the main path's round-6 output: their input decoding is `(L₇ᵖ)⁻¹ ·
  V₆⁻¹`, as for P's round 7. All of P′'s other internal encodings are its own.
- T10′ outputs bytes 0..7 under `D_out` and bytes 8..15 under `Ê`, exactly as T10. For a correct
  evaluation T10′(s′) = T10(s) on every block.
- **Draw order of `DRBG(code_seed, "hades/root-dup/v1")`** (normative; a stream distinct from the
  main and root-ext streams, so the v3 bytes are untouched): for each P′ round 7, 8, 9, the
  chow-math §10 per-round order (`MB`, `L_next`, `a`, the A/B/U encodings, `m`, the A′/B′/V
  encodings). Round 9's `L_next` is `L′₁₀`, which T10′ removes. Stages A/B substitute identities
  exactly as for the main path, so at stage A, P′ equals P table for table.

### Indexing (chow-math §8)

- **Tyi / T10**, position `j = r + 4c`: index with the state byte `s[src(j)]`, where
  `src(r + 4c) = r + 4·((c − r) mod 4)`. In round 1 the state is the root input: clear bytes
  0..7, bytes 8..15 under E (the round-1 tables remove it).
- **X1, column `c`:** `w = 0` is `A = a₀ ⊕ a₁`, `w = 1` is `B = a₂ ⊕ a₃` and `w = 2` is `U = A ⊕ B`,
  where `a_r` is the Tyi output at position `r + 4c`. Table `n` combines nibble `n` (bits
  `4n..4n+3`) of the two operands and yields nibble `n` of the result.
- **MBL `(c, t)`:** index with byte `t` (bits `8t..8t+7`) of `U`. The four outputs feed X2.
- **X2, column `c`:** the same structure over the MBL outputs `m₀..m₃`, giving `A′`, `B′` and then
  `V`. Byte `k` of `V` is the new state byte `k + 4c`.
- **T10** output bytes 0..7 are clear plaintext; bytes 8..15 are under E (`E_{j−8}`). AES-KW
  keeps its R half there, so the unwrap output is ê (`key-domain.md` §4).

### Packed XOR tables

Each XOR table has 256 four-bit entries, stored two per byte. The entry for left nibble `x` (the
first operand) and right nibble `y` is

```
e = (x << 4) | y
value = (blob_table[e >> 1] >> (4 * (e & 1))) & 0xF     // even e: low nibble, odd e: high nibble
```

## C wrapper

`--emit-c <file.c>` writes the same bytes, header included, as

```c
const uint8_t hades_root_blob[758288] = { 0x48, 0x44, 0x53, 0x52, ... };
const size_t hades_root_blob_len = 758288;
```

so the runtime can link the tables as read-only data, which the self-check on load covers in
Phase 3. Tests load `.hdsr` files instead, so the differential doesn't need a compile per key.

## Versioning

Any change to the layout, the table semantics or the DRBG draw order (chow-math §10) that changes
the bytes for a given (seed, key) bumps `version`. v1 → v2 folded the domain encoding onto bytes
8..15 (`key-domain.md` §4). v2 → v3 added the root external encoding G on bytes 0..7
(`harden.md` §2): the two layers and the `L` matrix, and the A-half round-1/T10 tables now carry
`D_in`/`D_out`. v3 → v4 appended the anti-DFA duplicate P′ of rounds 7–10 (`harden.md` §7).

---

# Domain encoding file — HDSE v2

_Status: implemented by `generator/` (`DomainEncoding.kt`, `DataDomain.kt`) and `runtime/`
(`hds_domain.c`). Last updated: 2026-12-07 (v2: app tag and ê_mac, step 2.8)._

The generator → runtime hand-off for everything the per-app **data seed** drives
(`docs/key-domain.md` §1): the working-key domain encoding E (§3), the HDS1 app tag and the HDS1
MAC key as ê_mac = E(k_mac) (§9.2). The root tables (HDSR, above) fold the same E onto bytes
8..15, so a root only works with the HDSE of its own data seed; the generator CLI writes both
(`--emit-domain`). The file holds E, the tag and ê_mac, never a clear key or a seed. Whoever holds
it decodes every ê of the app (and k_mac), so it is a build output and is never committed
(`.gitignore`: `*.hdse`).

Where it lives has changed per phase. In Phase 2 the host tests load it from `exportTestBlobs`. In
Phase 3 it was sealed into the `.so` (`android.md` §5.3, seal v1). Since Phase 5 (step 5.4) it is
not in the `.so` at all: the backend delivers it once as the root-wrapped envelope `env_dom`, and
`provision` writes it into the engine (`harden.md` §3, seal v2). The layout below is unchanged.

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `HDSE` |
| 4 | 2 | version | `2` |
| 6 | 2 | reserved | `0` |
| 8 | 4 | body_len | `160` |
| 12 | 4 | reserved | `0` |
| 16 + 17p | 8 | `A_p` | rows 0..7, row `r` is a byte, `y_r = parity(row_r & x)` (chow-math §2) |
| 24 + 17p | 8 | `A_p⁻¹` | rows 0..7 |
| 32 + 17p | 1 | `c_p` | constant byte |
| 152 | 8 | app tag | `DRBG(data_seed, "hades/blob-tag/v1")`, first 8 bytes (key-domain §9.2) |
| 160 | 16 | ê_mac | `E(k_mac)`, byte j under `E_{j mod 8}`; `k_mac` = first 16 bytes of `DRBG(data_seed, "hades/blob-mac/v1")` |

The E body repeats for `p = 0..7` (offsets 16..151), then the tag and ê_mac: 176 B in total,
little-endian. A reader rejects a wrong magic, version, length or non-zero reserved field, and any
position where `A_p·A_p⁻¹ ≠ I` or `A_p⁻¹·A_p ≠ I`. A change to the sampling order of key-domain §3
or §9.2 or to this layout bumps `version`.

**v1** (152 B: header with `version = 1`, `body_len = 136`, then E only) is retired with step 2.8:
the runtime rejects it, and the generator writes it only as a test control.

---

# Root bundle — HDSB v1

_Status: implemented by `generator/` (`Bundle.kt`, `Measure.kt`, `SelfCheck.kt`) and `runtime/`
(`hds_engine_embedded.c`, `hds_selfcheck.c`). Last updated: 2026-12-23 (step 6.3, seal v3). The
formulas are `product.md` §4._

Since step 6.3 the `.so` holds no root. The root reaches the app at run time as a **root bundle**,
built per package and ABI (by `generator bundle` today, by `hades-keytool` from step 6.4) and passed
to `HDS_Engine_Init(engine, bundle, len)`. It is a build output that holds the root tables (masked)
and is never committed (`.gitignore`: `*.hdsb`).

Header (28 bytes, little-endian, **public**: anyone can read it):

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `HDSB` |
| 4 | 1 | version | `1` |
| 5 | 1 | ABI | `1` arm64-v8a, `2` armeabi-v7a, `3` x86_64, `4` x86, `0x7f` host (test only) |
| 6 | 2 | reserved | `0` |
| 8 | 16 | package ID | the package the bundle is masked for |
| 24 | 4 | body_len | `758,480` |

Then `body_len` bytes of masked body:

```
body          = HDSR v4 (the full root blob above, header included, 758,288 B) ‖ y (16 B) ‖ W (176 B)
W_s           = W ⊕ KDF(K_I = M_exp ‖ D_16, label "hades/bundle-w/v1", context = package ID, L = 8·176)
h_W           = SHA-256(W_s)                                               (the stored bytes)
masked body   = ((HDSR ‖ y) ⊕ KDF(K_I = M_exp ‖ D_16, label "hades/bundle/v1",
                                  context = package ID ‖ h_W (48 B), L = 8·758,304)) ‖ W_s
D_16          = SHA-256(out_1 ‖ … ‖ out_6)                                  KATs 1–6, android.md §5.2 (200 B)
D_full        = SHA-256(out_1 ‖ … ‖ out_6 ‖ Root''(y) ‖ SHA-256(HDSR))      (248 B of input)
W             = KDF(K_I = M_exp ‖ D_full, label "hades/seal/v3", context ∅, L = 8·176)
```

The KDF is the counter-mode KDF of `android.md` §5 (SP 800-108r1 §4.1, HMAC-SHA-256, fixed input
`label ‖ 0x00 ‖ context ‖ [L]_32`). `M_exp` is the measure of `android.md` §5.1 over the stripped
`.so`. y is 16 bytes from `DRBG(table_seed, "hades/selftest-root/v1")`; `Root''(y)` is computed
with the JDK's AES, never through the tables.

**What a reader checks.** Only the public structure: total length `28 + body_len`, magic, version,
reserved bytes and `body_len`. A mismatch is `HDS_ERR_INVALID_BLOB` at init (input validation).
The runtime **ignores** the header's package ID and ABI: it unmasks with its own package ID
(`.rodata`, under M), so a bundle for another package, or a flipped byte anywhere in the `.so` or
the body, gives a garbage root, y or W, and init still returns `HDS_OK`; every key operation then
fails like a bad input. The header's package ID is for the app (`Hades.bundlePackageId` against
`Hades.packageId`) to tell it needs a new bundle: a usage check, not tamper detection.

**Versioning.** A change to the header, the body layout, the mask or the W formula bumps `version`.
A new HDSR version inside the body changes `body_len` and therefore also bumps it.

**The measure file `lib<t>.pkg`** (internal builds, the precursor of `package.json`, step 6.5) is
the text `package_id=<32 hex>`, `m_exp=<64 hex>`, `d_16=<64 hex>`, one per line, written by
`generator measure` and read by `generator bundle`. None of it is secret beyond the `.so`: anyone
with the file recomputes it (`android.md` §5.4).
