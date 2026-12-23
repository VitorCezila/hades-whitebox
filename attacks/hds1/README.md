# T4 — HDS1 import-verify forgery oracle

> **Phase 4 record.** Since 5.8a the import verify also computes `n = 7` decoy CMAC share pairs.
> Against them this extractor yields 5 candidates and 0 imports on the shipped library, while the
> `hades_sealed_nodecoy` control still forges (`docs/attack-report.md` §2.5). The debugger-read
> route described below is not affected by the decoys.

Step 4.7 (`docs/attacks.md` §3 T4, §7 row 4.7; `docs/key-domain.md` §9.2). Attacker-side,
standard-library-only Python 3. The attack reads only the compiled library, the public C header
(`runtime/include/hds_engine.h`), the target driver (`attacks/common/driver.c`), the published
format (`docs/key-domain.md` §9, §9.2; `docs/table-format.md`) and the published example
fixtures. It does **not** read `runtime/src/**` or `generator/src/**`: the blob layout and the
`T ⊕ T_blob` combine are published, so the attack works from the docs, not the implementation.

- `forge.py` — deliverable. Fabricates an HDS1 blob the generator never issued, reads the correct
  tag out of a live import under TracerGrind, and proves the forged key is the live FIPS-197 C.1
  key via the reference GCM (`harness_selftest`), without ever extracting key bytes.

## The model (what the attacker can do)

A debugger/tracer on the device while an `HDS_Key_Import` runs. No other capability is assumed:
no key bytes are read, no source is read, nothing is patched. This is the cost the step-2.8
honest-limit note (`docs/key-domain.md` §9.2) predicted.

## The weakness

HDS1 import validates a blob by computing the masked AES-CMAC tag `T` of the submitted bytes and
folding `(t0 ⊕ T_blob) ⊕ t1` into a **single OR, no early exit** — the MAC is always computed and
every field decided at once (`docs/key-domain.md` §9.2). `t0 ⊕ t1 = T` are the two Boolean shares
of the tag, so that fold forms the **unmasked** 16-byte value

```
combine = (t0 ⊕ T_blob) ⊕ t1 = T ⊕ T_blob
```

on **every** import, even one that will be rejected. A debugger that reads that value learns
`T ⊕ T_blob`; since the attacker chose `T_blob`, it learns `T` — the correct tag of any blob it
submits. That is a forgery oracle.

**Important (confirmed on the real trace, step 4.7):** that fold is a **register/SIMD** value. It is
computed and OR-reduced in registers and is never written to memory byte-addressably, so
TracerGrind's `[M]` DATA channel — which records *memory* accesses, not register contents — cannot
see it. (A first attempt that searched for it in memory recovered the all-zero tag: it locked onto
the tag echo, the only memory value whose XOR-with-`Z` is constant, and the forged import was
rejected.) What the memory trace *does* carry at the tag compare is the tag echo and the two Boolean
**shares** `t0`, `t1` of the masked AES-CMAC tag (loaded/stored as the masked compare runs), with
`t0 ⊕ t1 = T` within a trace. So the attack recovers `T` by **recombining the shares**, not by
reading the fold.

## Why there is no offline route (unlike E, 4.6)

`T` is a masked AES-CMAC under the data-seed MAC key `k_mac`, which exists in the `.so` only as
its domain-encoded form `ê_mac` and is used only through the per-invocation-masked cipher. There
is no static tag to read: the shares exist only while a live import runs. So every observation
must come from a **live** import captured under the pinned TracerGrind. Absent the tools or the
driver there is no recovery path (the gate is only ever run with the tools present); the attack
then prints `GATE FAILED` with that note.

## Method

1. **Published fixture.** Take an HDS1 fixture from `<blob-dir>/hds1/manifest.txt` under data
   seed 1 (the seed the library embeds), key = FIPS-197 C.1 (`000102…0f`), alg AES-128. Layout
   (`docs/key-domain.md` §9.2):
   `[0:4]"HDS1" · [4:12] app tag · [12] alg · [13] usage · [14] scope · [15] reserved ·
   [16:32] ê · [32:48] CMAC T_blob`; the MAC covers bytes `0 .. 31`.
2. **Forge.** Keep `ê` (so the imported key is still the C.1 key), but change the **usage** byte
   to a different valid value (nonzero, no unknown bit, still carrying ENCRYPT|DECRYPT). Its CMAC
   no longer matches, so an honest engine rejects it (`INVALID_BLOB`, no slot).
3. **Oracle (live).** Import the forged blob with chosen tags `T_blob = Z_j` under TracerGrind and
   recover `T` by recombining the two masked-CMAC shares `t0`, `t1` in the memory trace
   (`t0 ⊕ t1 = T`). See "How `T` is extracted".
4. **Accept.** Set the forged blob's tag field := recovered `T` and import it again → the engine
   accepts (`ok k0`).
5. **Confirm live, no key bytes.** `encrypt k0 - <pt>` under the forged key; `harness_selftest`
   verifies the driver's GCM output against the **reference** GCM under the **public** C.1 key (an
   `ENC <key> <aad> <pt>` expect line). The engine never hands over key bytes.

### How `T` is extracted from the trace

`key-domain.md` §9.2 describes a debugger reading `T ⊕ T_blob` at the fold — that is a **register**
read. The `[M]` memory trace cannot see it (see the box above), but it does carry, at the tag
compare, the tag echo (`column[j] = Z_j[i]`) and the two Boolean shares `t0`, `t1` of the masked
AES-CMAC tag. Within one trace `t0 ⊕ t1 = T`; across the `m = --queries` traces `T` is invariant
while each share is **fresh-random** (per-invocation masks). So `T` is recovered by **recombining
the shares**:

- Capture `m` live imports (chosen tags `Z_j`) and address-index each trace by
  `(INS_ADDRESS, occurrence-from-EOF, byte)` as the 4.5 DCA does — the import is control-flow
  oblivious, so columns align; only the trace **tail** (where the compare sits) need be parsed.
- The two 16-byte shares appear as **buffer groups**: one 16-byte SIMD record (`__m128i`), or one
  instruction visited 16 times in a byte loop. Either shape is an instruction-group keyed by its
  `(occurrence, byte)` coordinates. The extractor pairs two buffer groups whose per-coordinate
  values XOR to a **constant across all `m` traces** (both varying per trace, neither an echo); that
  per-coordinate constant, read in coordinate order, is a tag byte — **zero tag bytes included** (no
  nonzero filter, the earlier bug).
- Masking lets several masked 16-byte states share a per-invocation mask and so yield a *spurious*
  constant XOR. The extractor therefore returns a **ranked list** of candidate tags (share pairs
  nearest the compare first, each forward and reversed for the loop direction), and the **live
  import** is the selector: all candidates are imported in one driver process and only the true `T`
  is accepted (`ok k0`). This keeps success *checked*, never self-reported.

`forge.py --self-test` validates this against a synthetic trace that models the real observable —
tag echo + two shares `t0`, `t1` (`t0 ⊕ t1 = T`, no materialised combine) + a spurious same-mask
pair + noise, in both the SIMD and the byte-wise layout, with zero and nonzero tag bytes. It asserts
(a) share recombination yields `T` among the candidates for both layouts, and (b) the previous
"nonzero-fold" memory reader now returns the all-zero tag — i.e. the self-test reproduces and guards
against the exact CI failure.

## What success means and what it measures

- **Success (gate):** a blob the generator **never issued** imports (`ok k0`) and its live GCM
  output verifies against the reference GCM under the public C.1 key. The script prints
  `FORGERY ACCEPTED` (and the harness `HARNESS OK`). Any failure prints `GATE FAILED`.
- **Measures:** `queries` (traced imports used to locate the shares) and `wall_s` / `cpu_s` per
  forged blob. A debugger needs **one** observation (read `t0`, `t1`, or `T ⊕ T_blob`, in registers at
  the fold); the extra queries only disambiguate which trace columns are the shares, so the report also
  records `oracle_observations_min = 1`. `recovered_key` in the report is the leaked HDS1 CMAC tag
  `T` — the forgery credential — **not** an AES key; the AES key is never extracted.

## Negative control (`--no-oracle`)

Skip the oracle entirely and guess the tag (all zero). The same forged blob is submitted to the
**unmodified** engine, which rejects it (`INVALID_BLOB`, no slot): the script prints
`REJECTED (no oracle)`. If the engine instead accepted it, the script prints
`NEGATIVE CONTROL FAILED`. This confirms the oracle observation (recombining `t0`, `t1` from the
trace) is **necessary** — the forgery stands or falls on the oracle, not on the blob construction.

## Which layer gave way (post-break)

- **The single-OR fold — gave way as documented.** Computing the MAC with no early exit removes
  the old timing side channel, but the folded `(t0 ⊕ T_blob) ⊕ t1 = T ⊕ T_blob` is the unmasked
  tag XOR a value the attacker chose, so one memory read yields `T` for any submitted blob.
- **The CMAC masking — did not help here.** It protects `k_mac`, not the tag: the fold deliberately
  recombines the shares, and `T` is public once a blob is submitted.
- **The app tag / `ê` confidentiality — out of scope for this break.** The forged key is still the
  app's own C.1 fixture key (`ê` unchanged); forging an *arbitrary* key additionally needs `k_mac`,
  which rests on `E` (step 4.6 shows `E` is liftable offline). This step measures the forgery-oracle
  cost; it does not re-lift `E`.

No security claim is made (`CLAUDE.md` §1): this is a measured, predicted break
(`docs/key-domain.md` §9.2). The authoritative numbers are whatever the attack ctests report in
CI, never this README.

## Run

CI (`attacks` job, Linux), after building the Release sealed target and controls (see the header
of `attacks/CMakeLists.txt`) and the pinned tools (`attacks/tools/`):

```
python3 attacks/hds1/forge.py --library <lib.so> \
        --driver <hades_driver> --harness-selftest <harness_selftest> \
        --blob-dir <generator/build/test-blobs> --keycheck <hds_keycheck> \
        --report-py attacks/common/report.py --tools-env attacks/tools/pins.env \
        --out report.json --tools-dir <HADES_TOOLS_DIR> --code-seed plain \
        --budget-cpu-s 1800 [--gate | --no-oracle]
```

The live gate (`--gate`) needs the pinned tools (`HADES_TOOLS_DIR`); the `--no-oracle` control
needs only the driver and the target. `--self-test` validates the extractor offline (no tools).
