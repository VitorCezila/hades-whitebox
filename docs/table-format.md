# Chow root table blob — format v2

_Status: implemented by `generator/` (`TableBlob.kt`, `CEmitter.kt`) and `runtime/` (`hds_root.c`).
Last updated: 2026-12-07._

This is the generator → runtime hand-off for the white-box AES-128 decryption root specified in
`docs/chow-math.md`, with the domain encoding of `docs/key-domain.md` §4 folded in. The C runtime
reads exactly this layout. If code and this document disagree, one of them is a bug.

**v2 semantics.** The root computes `Root'(y) = Ê(InvCipher_K(Ê⁻¹(y)))`, where `Ê` is the identity
on bytes 0..7 and `E_{b−8}` (the HDSE file of the same app, below) on byte `b ∈ 8..15`. The
generator takes the code seed (tables) and the data seed (E). `Ê⁻¹` is folded into the round-1
TyiTables `j` with `src(j) ∈ 8..15` (`Tyi'_1[j][x] = Tyi_1[j][E_{src(j)−8}⁻¹(x)]`) and `Ê` into
the final T-boxes `j ∈ 8..15` (`T10'[j][x] = E_{j−8}(T10[j][x])`). Every other table is the
v1 table for the same (code seed, key), so v1 and v2 differ in exactly those 16 tables (checked
by `RootV2Test`). **v1** (Phase 1, no Ê) is retired: the runtime rejects it, and the generator
writes it only in tests.

## Principles

- The blob holds **only tables**. It carries no seed, no key, no round key and no hash. The key
  exists only as folded into the tables (chow-math §10).
- All multi-byte integers are **little-endian**.
- Size is fixed for v1: a 16-byte header plus a **520,192-byte** body, 520,208 B in total. This is
  the packed size derived in chow-math §9 and measured by the generator tests.
- Generated blobs are build outputs. They are never committed (`.gitignore`: `*.hdsr`,
  `hades_root_blob.c`).

## Header (16 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `HDSR` |
| 4 | 2 | version | `2` |
| 6 | 1 | stage | `3` (= C, full Chow) in anything the CLI emits. `1`/`2` (stages A/B, chow-math §11) exist only in tests |
| 7 | 1 | reserved | `0` |
| 8 | 4 | body_len | `520192` |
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

`9 × 57,344 + 4,096 = 520,192`. The layout is the same in v1 and v2.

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
const uint8_t hades_root_blob[520208] = { 0x48, 0x44, 0x53, 0x52, ... };
const size_t hades_root_blob_len = 520208;
```

so the runtime can link the tables as read-only data, which the self-check on load covers in
Phase 3. Tests load `.hdsr` files instead, so the differential doesn't need a compile per key.

## Versioning

Any change to the layout, the table semantics or the DRBG draw order (chow-math §10) that changes
the bytes for a given (seed, key) bumps `version`. v1 → v2 folded the domain encoding onto bytes
8..15 (`key-domain.md` §4). Phase 5 external encodings on bytes 0..7 will need a new version.

---

# Domain encoding file — HDSE v2

_Status: implemented by `generator/` (`DomainEncoding.kt`, `DataDomain.kt`) and `runtime/`
(`hds_domain.c`). Last updated: 2026-12-07 (v2: app tag and ê_mac, step 2.8)._

The generator → runtime hand-off for everything the per-app **data seed** drives
(`docs/key-domain.md` §1): the working-key domain encoding E (§3), the HDS1 app tag and the HDS1
MAC key as ê_mac = E(k_mac) (§9.2). The root tables (HDSR v2, above) fold the same E onto bytes
8..15, so a root only works with the HDSE of its own data seed; the generator CLI writes both
(`--emit-domain`). The file holds E, the tag and ê_mac, never a clear key or a seed. Whoever holds
it decodes every ê of the app (and k_mac), so it is a build output and is never committed
(`.gitignore`: `*.hdse`). The runtime embeds it in the `.so` in Phase 3; until then, tests load it
from `exportTestBlobs`.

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
