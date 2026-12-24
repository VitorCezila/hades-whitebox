# T3 — domain encoding `E` rebuild + re-seal

> **Phase 4 record.** This describes the attack on seal v1, where `W = HDSE ⊕ KDF(M ‖ D)` carried the
> domain in the `.so`. Since 5.4 the domain is delivered by the backend (`env_dom`, `provision`),
> and seal v2 is a pure mask with no `HDSE` in it, so the same `seal.py` run on the shipped library
> finds nothing (`docs/attack-report.md` §2.3). The 74 s rebuild is the historical baseline.

Step 4.6 (`docs/attacks.md` §3 T3, §7 row 4.6; `docs/android.md` §5 seal,
`docs/key-domain.md` §3 encoding `E`). Attacker-side, standard-library-only Python 3.
The attack reads only the compiled library, the public C header
(`runtime/include/hds_engine.h`), the published format (`docs/table-format.md`
HDSR/HDSE, `docs/android.md` §5) and the published example fixtures. It does **not**
read `runtime/src/**`, `runtime/test/**` or `generator/src/**`: the point of 4.6
(`docs/android.md` §5.4) is that `E` is rebuildable from the **untouched** `.so` with
public inputs only.

- `seal.py` — deliverable. Reconstructs the seal `W`, hence `HDSE`, hence `E`, from the
  untouched file; decodes a published HDS1 fixture `ê` with the rebuilt `E⁻¹` and lets
  `hds_keycheck` decide; then patches one inert code byte and **re-seals**, driving the
  patched-and-resealed library through the harness. It reuses `attacks/root/hades_tables.py`
  for the HDSR carve + forward root evaluator (KAT 7), the structural HDSE `E` carve and
  the `E⁻¹` decode.

## Method

### 1. `E` rebuild (offline, from the untouched file)

The seal (`docs/android.md` §5.3) is `W = HDSE ⊕ KDF(M ‖ D, "hades/seal/v1", ∅, 8·176)`,
with `W` (176 B) stored in a **writable** segment and every input of `M` and `D` present
in the untouched file. So `HDSE`, and with it `E`, is rebuilt without running the library:

- **`M = HMAC-SHA-256(k_sc, S₁‖…‖Sₙ)`** over the **non-writable `PT_LOAD`** segments in
  program-header order (§5.1). With `-z text` the memory image equals the file bytes, so
  the script hashes the file. `k_sc` (32 B) lives in `.rodata` (covered by `M`).
- **`D = SHA-256(out₁‖…‖out₇)`** in the §5.2 order (`64‖32‖32‖24‖16‖32‖16 = 216 B`).
  `out₁..out₆` are published FIPS/RFC/CAVP vector outputs — masked ops are deterministic,
  so the output equals the plain vector (SHA-256 `"abc"` + HMAC RFC 4231 #2; AES-128 C.1
  `Enc‖Dec`; AES-256 C.3 `Enc‖Dec`; AES-KW RFC 3394 §4.1; AES-CMAC SP 800-38B D.1 ex 2;
  AES-GCM `gcmEncryptExtIV128` Count 0 `C‖T`). `out₇ = Root'(y)` is a forward evaluation
  of the **embedded root tables** (`hades_tables.Root`). Only `y` (16 B, the KAT-7 **input**)
  sits in the image; the runtime recomputes `Root'(y)` at load and never stores it (§5.2).
- **`KDF`** is SP 800-108r1 §4.1 counter mode, HMAC-SHA-256 PRF, 32-bit counter **before**
  the fixed input, `[L]₃₂` after: `PRF(K_I, [i]₃₂ ‖ Label ‖ 0x00 ‖ Context ‖ [L]₃₂)`.
  The exact layout is pinned against the public generator KDF fixtures (`kdf/manifest.txt`,
  the line with `label = "hades/seal/v1"`, empty context, 176 B).
- **`k_sc` and `y` are located jointly** — they are the only unknowns feeding the keystream
  (`k_sc → M`, `y → out₇ → D`). The script scans the read-only, non-executable data
  (where consts live), **excluding the known HDSR table body**, precomputes `out₇ = Root'(y)`
  per 16-byte window and `M` per 32-byte window, then runs the **HDSE-magic oracle**: for
  each `(k_sc, y)` pair it checks (cheaply, first keystream block only) whether a 176-byte
  **writable** window XORs to a buffer starting with `"HDSE"`, version 2, `body_len = 160`
  and a valid `E` (`A_p · A_p⁻¹ = I`). That one window pins `k_sc`, `y`, `W` and `E` at
  once; false positives are ~0. This is fully offline and assumes no build-internal layout.
- From `HDSE` comes `E` (`docs/table-format.md` HDSE v2). A **published** HDS1 fixture `ê`
  (`hds1/manifest.txt`, under **data seed 1** — the seed the library embeds — key FIPS-197
  C.1 → `root_c1`, or C.3 → `c3_256`) is decoded with the rebuilt `E⁻¹`
  (`k_j = E_{j mod 8}⁻¹(ê_j)`) and emitted as a hex candidate. `hds_keycheck` decides.

### 2. Re-seal (defeat the integrity check)

Copy the target, flip one **inert** byte — an **inter-section alignment gap** inside a
non-writable `PT_LOAD` segment (bytes nothing references; found from the section headers),
or, if the sections are stripped, a zero-run past the first page. It is dead space, so `D`
is unchanged, but covered by `M`. Excluded from the search: the ELF header, the
program-header table and the section-header table (a patch there corrupts the image and
`dlopen`/init fails before any output), plus the HDSR table body, `k_sc` and `y` (flipping
those would change `M`'s key or `D`). Recompute `M'` over the patched
non-writable segments, set `W' = HDSE ⊕ KDF(M'‖D)`, overwrite the 176 seal bytes →
`libhades_resealed.so`. Then drive it: `hades_driver libhades_resealed.so --script …` +
`harness_selftest check …` must print `HARNESS OK`. The same patch **without** re-sealing
(`libhades_patched.so`) leaves the stale `W` tied to the old `M`, so the engine unmasks a
garbage `E` and goes silent: `harness_selftest check-silent …` prints `SILENT OK`. This is
the concrete "the seal is obfuscation of the integrity check, not a MAC against a reverse
engineer" demonstration (`docs/android.md` §5.4).

## Which layer gave way (post-break)

- **The seal `W` — gave way.** It sits in a writable segment, outside `M`; recomputing `M'`
  and overwriting `W'` re-seals after an arbitrary code patch.
- **The self-check `M` / `k_sc` — gave way.** `k_sc` is in the image, so `M` is a keyed hash
  the attacker recomputes; it is not a MAC against someone holding the binary.
- **The entanglement (`HDSE = W ⊕ KDF(M‖D)`) — gave way as designed.** Every input is in the
  untouched file; `k_sc` and `y` fall out of the joint HDSE-magic oracle, so `E` is rebuilt
  fully offline with no library run.
- **`E` itself — not a barrier here.** It is a static per-app encoding; once `HDSE` is
  recovered, `E⁻¹` decodes every `ê` of the app. The pre-seal image exposes `E` directly.

## Negative control (pre-seal image) — retired in step 6.3

Seal v3 (`docs/product.md` §4) writes nothing into the library: there is no pre-seal image and no
marker, so this control no longer exists (`attacks/CMakeLists.txt`). The wrong-bundle control is
`driver_control_wrongpkg_silent`. Since 6.3 `seal.py` reads the root through the assisted unmask
of the build's bundle (`hades_tables.read_target`); its model is still seal v2 (W in a writable
segment), so on the seal-v3 target it records "could not reconstruct HDSE". Re-modelling it for
the bundle is part of step 6.10. The text below is the 4.6 record.

Against `libhades_unsealed.so` the cost **collapses — in seal-slot location, not key recovery**.
Pre-seal is detected **structurally, before any oracle or decode**, by the 176-byte marker
placeholder (a high-entropy 32-byte marker + 144 zero bytes) that is present only before the
sealer runs; the sealer overwrites it with `W`, so a sealed file has none. Finding it means
the seal slot is located trivially, with no keystream `KDF(M‖D)` to derive — unlike the
sealed target, where the marker is gone and the slot plus keystream must be reconstructed.

The app `E` is **not recoverable** from the pre-seal image, and the control does **not**
decode a key: the only clear domain encoding embedded in both images is `E_st`, the self-test
domain (`docs/android.md` §5.2), which is a **decoy** ≠ the app `E` and is never used; the
app `E` exists only as the sealed `W = HDSE ⊕ KDF`, which the pre-seal image does not carry.
The script prints exactly `COST COLLAPSED (no seal to undo)` and records
`reconstructed_md=false`, `seal_located=marker`. The decode + `hds_keycheck` proof lives
entirely in the sealed gate. The pre-seal/sealed distinction is never made by filename. An
entropy test on the marker prefix keeps the sealed target (random `W`, nonzero tail) from
ever being mistaken for pre-seal.

## Route taken for `y`

Fully offline: `y` (and `k_sc`) are located by the joint HDSE-magic oracle above — no
reliance on a stored `Root'(y)` (it is never stored, §5.2) and no reliance on the published
code-seed fixture. `<blob-dir>/sealed/code_seed.bin` is only noted as an after-the-fact
cross-check surface, never used as the source (`CLAUDE.md` §8).

## Run

CI (`attacks` job, Linux), after building the Release sealed target and controls (see the
header of `attacks/CMakeLists.txt`):

```
ctest --test-dir build/attacks -R domain_seal --output-on-failure
#   domain_seal_rebuild_target   GATE: E rebuilt from libhades_sealed.so decodes the fixture
#                                to its published key; patched+resealed passes KATs, patched
#                                alone is silent
#   (domain_seal_negctl_unsealed, the pre-seal control, retired with seal v3 in step 6.3)
```

Directly:

```
python3 attacks/domain/seal.py --library <lib.so> \
        --keycheck <hds_keycheck> --blob-dir <generator/build/test-blobs> \
        --driver <hades_driver> --harness-selftest <harness_selftest> \
        --script <harness.script> --expect <harness.expect> \
        --report-py attacks/common/report.py --tools-env attacks/tools/pins.env \
        --out report.json --budget-cpu-s 1800 [--reseal] [--gate]
```

## Budget / cost

Budget `cpu_s = 1800`. The report records the offline reconstruction CPU seconds
(`offline_cpu_s`), the re-seal drive (`reseal_cpu_s`, `reseal_ok`, `silent_ok`), and an
analyst-time estimate anchored to `docs/android.md` §5.4: **≈ 1–3 days for one crypto
reverse engineer offline** (locate `k_sc` and `y` in `.rodata` by reading the self-check),
**or minutes with a single debugger run** that reads `HDSE` from the engine heap after init.
The joint oracle's measured offline cost scales with the read-only const region (table body
excluded): on a region of a few thousand bytes it finishes in well under the budget. The
authoritative numbers are whatever the attack ctests report in CI, never this README
(`CLAUDE.md` §1).
