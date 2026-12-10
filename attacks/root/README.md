# T1 BGE — attack on the plain Chow AES-128 decryption root

Step 4.3 (`docs/attacks.md` §3, §7). Attacker-side, stdlib-only Python 3. The attack
reads only the compiled library and the published format (`docs/table-format.md`,
`docs/chow-math.md`); it does not read `runtime/` or `generator/` sources.

- `hades_tables.py` — deliverable #1, **table extraction** (reported separately,
  `docs/attacks.md` §3). Carves the `HDSR` blob out of a `.so` by magic + the
  `body_len` header field, parses the Chow tables, and exposes the per-column round
  evaluator. Also carves the embedded domain-encoding blob (`HDSE` v2 = the working-key
  encoding `E`), by magic or, if the magic was stripped, by a structural scan for the
  eight invertible affine byte maps. Works identically on the real target and the
  stage-A control.
- `bge.py` — the **BGE attack** and the orchestration (extract → BGE → candidate →
  `hds_keycheck` → `report.py`). Success is decided by `hds_keycheck`, never self-reported.

## Method

Billet–Gilbert–Ech-Chatbi (SAC 2004); the affine-equivalence core is the
Lepoint–Rivain–De Mulder–Roelse–Preneel (SAC 2013) refinement. The equivalent inverse
cipher keeps the `InvS → linear → XOR` round shape BGE targets (`chow-math.md` §12), so
within a round the 32×32 mixing bijection cancels and each state byte carries only a
byte-wise encoding.

1. **Phase 1 — strip output encodings to affine.** For a round column and output byte,
   vary two input bytes. The composed maps `y(·,b) ∘ y(·,a)⁻¹` form the conjugate
   translation group `{Q ∘ (⊕δ) ∘ Q⁻¹}`, an 8-dimensional GF(2) vector space under
   composition. Labelling it and choosing a linear isomorphism to GF(2)⁸ yields `λ` with
   `λ ∘ Q` affine. After Phase 1 each output byte is an affine image of
   `⊕_r IMC[k][r] · InvS(enc_r⁻¹(x_r) ⊕ key_r)`.
2. **Key byte oracle.** When a round's per-byte input encodings are **affine**, the
   S-box-stripped map `t ↦ f(InvSbox[t] ⊕ key)` is GF(2)-affine for exactly one `key`
   byte (the AES S-box has no nonzero input-translation self-equivalence), which is that
   key byte. Round 1 inputs are affine: identity on state bytes 0..7, the affine domain
   encoding `E` on 8..15. On the **stage-A control** the internal encodings are the
   identity, so round 2 is affine too (and `E`-free), giving all 16 bytes from the
   tables alone.
3. **Key schedule.** One full round key (`K₁₀` from round 1, or `K₉ = MixColumns(K′₁)`
   from stage-A round 2) is peeled; inverting the AES-128 key schedule yields the master.

## Which layer gave way (post-break)

- **Identity external encoding on bytes 0..7 — gave way.** The 8 key bytes whose round-1
  input is the raw ciphertext fall from the tables alone, with no `E` (pure BGE).
- **Domain encoding `E` folded onto bytes 8..15 — held against the tables alone.** Its
  per-byte output constant is an observational gauge BGE cannot pin from the round
  structure, so pure-table BGE recovers 8/16 bytes. Carving `E` from the binary's
  embedded `HDSE` blob (the T3 surface, step 4.6) is the intended route to the
  remaining 8 bytes, but on the shipped stage-C target that carve does not currently
  linearize them: the measured break is **8/16 bytes, no candidate master key**.
  Closing the E-folded half is follow-up work (step 4.6).
- **Internal encodings (8×8/32×32 mixing bijections, 4-bit nibble bijections) — gave
  way.** Phase 1 removes them exactly as the construction predicts (`chow-math.md` §7).

## Run

CI (`attacks` job, Linux). Build the Release sealed target and controls, configure
`attacks`, then run the two ctests (see `attacks/CMakeLists.txt` header for the build):

```
ctest --test-dir build/attacks -R root_bge --output-on-failure
#   root_bge_gate_stagea   GATE: BGE recovers root_c1 from libhades_sealed_stagea.so
#   root_bge_target_stagec RECORDED: BGE on libhades_sealed.so (non-gating)
```

Directly:

```
python3 attacks/root/bge.py --library <lib.so> \
        --keycheck <hds_keycheck> --report-py attacks/common/report.py \
        --out report.json --tools-env attacks/tools/pins.env [--gate]
# extraction only:
python3 attacks/root/hades_tables.py <lib.so|blob.hdsr>
```

Local self-test (optional, Windows/JVM): `./gradlew :generator:exportTestBlobs` writes
`generator/build/test-blobs/c1_stage{A,C}_seed*.hdsr` and `domain/d*.hdse`; concatenate a
stage-C blob with its `d*.hdse` to emulate a sealed `.so` and run `bge.py` against it.

## Budget / cost

Budget `cpu_s = 1800` (stage C), `600` (stage-A gate). Measured in CI (run 48431358526,
the authoritative source): extraction ≈ 0.18 s; BGE ≈ 5 s wall/CPU.
- **Stage A (gate):** full break — 16/16 bytes, master key recovered;
  `hds_keycheck root_c1 …` prints `KEY MATCH: root_c1`.
- **Stage C (recorded, non-gating):** 8/16 bytes (the identity-encoded half 0..7),
  no candidate master key — the E-folded half is not yet recovered.
