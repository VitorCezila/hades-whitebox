# T3 — domain encoding `E` rebuild + re-seal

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
  for the HDSR carve + forward root evaluator (KAT 7) and the HDSE `E` carve/decode.

## Method

### 1. `E` rebuild (offline, from the untouched file)

The seal (`docs/android.md` §5.3) is `W = HDSE ⊕ KDF(M ‖ D, "hades/seal/v1", ∅, 8·176)`,
with `W` (176 B) stored in a **writable** segment and every input of `M` and `D` present
in the untouched file. So `HDSE`, and with it `E`, is rebuilt without running the library:

- **`M = HMAC-SHA-256(k_sc, S₁‖…‖Sₙ)`** over the **non-writable `PT_LOAD`** segments in
  program-header order (§5.1). With `-z text` the memory image equals the file bytes, so
  the script hashes the file. `k_sc` (32 B) lives in `.rodata` (covered by `M`) and is
  **located by analysis of the image**, not taken from a fixture: the script scans the
  read-only data (excluding the known HDSR table body) and the HDSE-magic oracle (below)
  confirms the right 32-byte window. The published `sealed/.../code_seed.bin` is used, if
  present, only as an after-the-fact cross-check note — never as the primary source
  (`CLAUDE.md` §8, honest cost).
- **`D = SHA-256(out₁‖…‖out₇)`** in the §5.2 order (`64‖32‖32‖24‖16‖32‖16 = 216 B`).
  `out₁..out₆` are published FIPS/RFC/CAVP vector outputs — masked ops are deterministic,
  so the output equals the plain vector (SHA-256 `"abc"` + HMAC RFC 4231 #2; AES-128 C.1
  `Enc‖Dec`; AES-256 C.3 `Enc‖Dec`; AES-KW RFC 3394 §4.1; AES-CMAC SP 800-38B D.1 ex 2;
  AES-GCM `gcmEncryptExtIV128` Count 0 `C‖T`). `out₇ = Root'(y)` is a forward evaluation
  of the **embedded root tables** (`hades_tables.Root`); `y` (16 B) is located in the
  image by the `(y ‖ Root'(y))` build-time pair (§5.2).
- **`KDF`** is SP 800-108r1 §4.1 counter mode, HMAC-SHA-256 PRF, 32-bit counter **before**
  the fixed input, `[L]₃₂` after: `PRF(K_I, [i]₃₂ ‖ Label ‖ 0x00 ‖ Context ‖ [L]₃₂)`.
  The exact layout is pinned against the public generator KDF fixtures (`kdf/manifest.txt`,
  the line with `label = "hades/seal/v1"`, empty context, 176 B).
- **`HDSE = W ⊕ KDF(M‖D)`**, located jointly with `k_sc` through the **HDSE-magic oracle**:
  for each candidate `k_sc`, compute the keystream and search the writable segments for the
  176-byte window that XORs to a buffer starting with `"HDSE"`, version 2, `body_len = 160`
  and a valid `E` (`A_p · A_p⁻¹ = I`). False positives are ~0.
- From `HDSE` comes `E` (`docs/table-format.md` HDSE v2). A **published** HDS1 fixture `ê`
  (`hds1/manifest.txt`, under **data seed 1** — the seed the library embeds — key FIPS-197
  C.1 → `root_c1`, or C.3 → `c3_256`) is decoded with the rebuilt `E⁻¹`
  (`k_j = E_{j mod 8}⁻¹(ê_j)`) and emitted as a hex candidate. `hds_keycheck` decides.

### 2. Re-seal (defeat the integrity check)

Copy the target, flip one **inert** byte (inter-function padding in an executable segment:
never executed, so `D` is unchanged, but covered by `M`), recompute `M'` over the patched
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
  untouched file, so `E` is rebuilt fully offline, no library run required.
- **`E` itself — not a barrier here.** It is a static per-app encoding; once `HDSE` is
  recovered, `E⁻¹` decodes every `ê` of the app. The pre-seal image exposes `E` directly.

## Negative control (pre-seal image)

Against `libhades_unsealed.so` the cost **collapses**: a clear `HDSE` is carvable (and the
176-byte placeholder marker is present), so `E` is recovered with no `M‖D` reconstruction
and no seal to undo. The fixture still decodes to its published key (the pipeline is sound);
the script prints `COST COLLAPSED (no seal to undo)` and the report records
`reconstructed_md=false`, `seal_located=marker`. The pre-seal/sealed distinction is detected
**structurally** (clear `HDSE` / marker present vs. an applied seal), never by filename.

## Run

CI (`attacks` job, Linux), after building the Release sealed target and controls (see the
header of `attacks/CMakeLists.txt`):

```
ctest --test-dir build/attacks -R domain_seal --output-on-failure
#   domain_seal_rebuild_target   GATE: E rebuilt from libhades_sealed.so decodes the fixture
#                                to its published key; patched+resealed passes KATs, patched
#                                alone is silent
#   domain_seal_negctl_unsealed  CONTROL: libhades_unsealed.so -> COST COLLAPSED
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
reverse engineer offline, or minutes with a single debugger run** that reads `HDSE` from the
engine heap after init. The authoritative numbers are whatever the attack ctests report in
CI, never this README (`CLAUDE.md` §1). The offline reconstruction here is a few hundred ms
to a few minutes of CPU on the shipped stripped, sealed, Release library; it recovers `E`
and the fixture key, and the re-seal passes the KATs.
