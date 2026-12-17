# T4 — HDS1 import-verify forgery oracle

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

in memory on **every** import, even one that will be rejected. A tracer that reads that
intermediate learns `T ⊕ T_blob`; since the attacker chose `T_blob`, it learns `T` — the correct
tag of any blob it submits. That is a forgery oracle.

## Why there is no offline route (unlike E, 4.6)

`T` is a masked AES-CMAC under the data-seed MAC key `k_mac`, which exists in the `.so` only as
its domain-encoded form `ê_mac` and is used only through the per-invocation-masked cipher. There
is no static tag to read: the combine exists only while a live import runs. So every observation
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
   read the combine `T ⊕ Z_j` out of the trace → `T` (we chose `Z_j`). See "How `T` is extracted".
4. **Accept.** Set the forged blob's tag field := recovered `T` and import it again → the engine
   accepts (`ok k0`).
5. **Confirm live, no key bytes.** `encrypt k0 - <pt>` under the forged key; `harness_selftest`
   verifies the driver's GCM output against the **reference** GCM under the **public** C.1 key (an
   `ENC <key> <aad> <pt>` expect line). The engine never hands over key bytes.

### How `T` is extracted from the trace

The combine is 16 unmasked bytes `combine[i] = T[i] ⊕ Z_j[i]`, with `Z_j` the chosen tag of
query `j` (random, distinct per query) and `T` fixed (the header and `ê` are fixed). Capture
`m = --queries` live imports (one per `Z_j`) and address-index each trace by
`(INS_ADDRESS, occurrence-from-EOF, byte)`, exactly as the 4.5 DCA does — the import is
control-flow oblivious, so the sample columns align across traces, and occurrences are counted
from EOF so only the trace **tail** (where the verify sits) need be parsed. A sample column is
the same operand byte across all `m` traces. The combine column for position `i` satisfies

```
column[j] ⊕ Z_j[i] = T[i]   (constant over all j)
```

while every masked-share column (`t0`, `t1`, `t0 ⊕ T_blob`) is random per trace and is constant
after XOR-with-`Z` only by chance (`256^-(m-1)`). So `T[i]` is the value for which some column is
constant after XOR with `Z_.[i]`. This is a signed-value DCA over the published fold, not a key
search. Two queries already suffice — the task's "diff two blobs" method: the column that changes
by exactly `Z0 ⊕ Z1` is the combine — and `m ≥ 4` makes the automated location certain. The
extractor (`recover_tag`) is validated against a synthetic trace by `forge.py --self-test`
(the true tag is recovered and the shares alone never yield a full tag).

## What success means and what it measures

- **Success (gate):** a blob the generator **never issued** imports (`ok k0`) and its live GCM
  output verifies against the reference GCM under the public C.1 key. The script prints
  `FORGERY ACCEPTED` (and the harness `HARNESS OK`). Any failure prints `GATE FAILED`.
- **Measures:** `queries` (traced imports used to locate the combine) and `wall_s` / `cpu_s` per
  forged blob. A debugger needs **one** observation of the 16-byte combine; the extra queries only
  disambiguate which trace bytes are the combine in a raw instruction trace, so the report also
  records `oracle_observations_min = 1`. `recovered_key` in the report is the leaked HDS1 CMAC tag
  `T` — the forgery credential — **not** an AES key; the AES key is never extracted.

## Negative control (`--no-oracle`)

Skip the oracle entirely and guess the tag (all zero). The same forged blob is submitted to the
**unmodified** engine, which rejects it (`INVALID_BLOB`, no slot): the script prints
`REJECTED (no oracle)`. If the engine instead accepted it, the script prints
`NEGATIVE CONTROL FAILED`. This confirms the memory read of `T ⊕ T_blob` is **necessary** — the
forgery stands or falls on the oracle, not on the blob construction.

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
