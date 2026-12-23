# T2 DCA — attack on the masked working-key AES-GCM core

> **Phase 4/5.2 record.** The target described below is the 4.5 core (one mask pair per
> invocation). Since 5.6 the shipped core has per-round tables, per-byte remasking, shuffling and
> dummy rounds, and the 4.5/5.2 core survives only as the `hades_sealed_m52` control. The current
> numbers (N = 5000, both builds) are in `docs/attack-report.md` §2.2.

Step 4.5 (`docs/attacks.md` §2 row T2, §3, §7 row 4.5). Attacker-side, stdlib-only Python 3
(`dca.py`). The attack reads only the compiled library, the target driver
(`attacks/common/driver.c`) and the published docs (`docs/key-domain.md` §5, §8,
`docs/attacks.md`); it does not read `runtime/` or `generator/` sources. The one external
dependency is the pinned Side-Channel Marvels **TracerGrind + texttrace** (`attacks/tools/pins.env`),
invoked as a subprocess, never vendored.

The target holds **k_A1 = `2b7e151628aed2a6abf7158809cf4f3c`** (FIPS-197 Appendix A.1, an example
key, deliberately not the C.1 root key) behind the handle `k0` that `masked.script` creates by
unwrapping the Model A envelope `KW_C1(H ‖ k_A1)` with `ENCRYPT|DECRYPT` usage.

## Why there are no tables to extract

Unlike the Chow root (4.3/4.4), the masked core keeps nothing static: fresh Boolean mask pairs are
drawn per invocation and the S-box table is recomputed each block (`key-domain.md` §5.2; Messerges,
FSE 2000; Herbst–Oswald–Mangard, ACNS 2006). So every trace is a **live** TracerGrind capture of the
driver; with the tools or driver absent the attack degrades cleanly to "tools unavailable".

## How it was mounted

**Acquisition — one known AES call per process.** GCM keystream/tag blocks are `AES_k` over counter
blocks (SP 800-38D §6.5). For a 96-bit IV, `J0 = IV ‖ 0x00000001` and the tag folds in `CIPH_K(J0)`
(SP 800-38D §7.1 step 6). A `decrypt k0 <IV> - <tag>` computes `CIPH_K(J0)` for the tag compare
**before** any plaintext is released (`key-domain.md` §8, verify-then-decrypt); a wrong tag yields no
output, but the forward AES on `J0 = IV‖00000001` still executed. A **chosen IV** therefore hands the
masked core a known, chosen AES input block — on a wrong-tag decrypt, and even under `--test-rng zero`
(the IV is caller-chosen, not an RNG draw). One TracerGrind process per IV = one trace with a known
input. Only counter bytes 0..11 (the IV) vary; bytes 12..15 are the fixed `0x00000001`.

The trace is rendered by `texttrace` to a text file (its two-arg form; it writes nothing to stdout). The sample vector is **address-indexed**, not position-indexed: every kept `[M]` record is keyed by `(INS_ADDRESS, occurrence-at-that-address, byte-offset)`. A table-based AES is control-flow oblivious, so the k-th access by a given instruction is the SAME operation in every trace, and that key occupies the same column regardless of record-count drift or truncation (positional alignment collapses here because the dumps differ in length). Columns are the keys **common to every trace** (the intersection). Segmentation keeps only short accesses (`--seg-maxlen`, default 4 bytes, both R and W): the round-1 S-box is 16 byte LOADs and the masked state/table bytes are byte STOREs, while the 8-byte pointer/stack spills (address noise) are dropped. The constant `H_g = CIPH_K(0)` loads fall out in the variance filter, leaving the IV-dependent J0 round-1 columns. Each kept record contributes two channels: the loaded/stored **DATA** value byte(s), and for reads the low byte of **START_ADDRESS** (the ADDRESS channel). For a table-lookup S-box the accessed address is `table_base + (in_p ⊕ k_p)`, so the address low byte is the key-dependent index — the classic Bos et al. memory-address DCA leak, and the one that carries signal when the loaded value alone does not. Phase A therefore scores each guess with **both** models and takes the better per column: the output model `SBOX[in_p ⊕ g]` (data channel) and the index model `in_p ⊕ g` (address channel). The first-trace diagnostic also prints the **vary-count split** (address-derived vs data-derived varying columns) so the channel that carries the leak is visible in the CI log. A first-trace stderr line reports the `[M]` count, the number of **distinct INS_ADDRESSes**, the kept byte-accesses and the common-key count, so a residual alignment problem is visible in the CI log. Acquisition is **bounded**: TracerGrind is filtered to the loaded **library module** (`--filter` defaults to the `.so` basename, e.g. `libhades_sealed_th.so` — the AES runs inside the dlopen'd library, not the driver image; `--filter ""` disables it), each texttrace is streamed and the raw/text files are deleted immediately. The IV-dependent AES is the decrypt's tag block `CIPH_K(J0)`, the **last** AES in the process (after the whole AES-KW unwrap and the constant `H_g = CIPH_K(0)`), so the parser keeps a **tail window** of the last `--seg-cap` samples (a bounded `deque`, occurrences counted over the full stream so keys stay aligned); the constant head is discarded. The decrypt uses a non-empty ciphertext with a zero tag so a cipher operation definitely runs (verify-then-decrypt still computes `CIPH_K(J0)` before the compare and returns `AUTH`). To avoid scanning the full multi-GB dump, only the last `--tail-bytes` of the texttrace are read (`seek` to EOF-minus-tail, drop the partial first line) and parsed in REVERSE, so occurrences are counted FROM THE END: the k-th-from-last access by an instruction is the same operation in every trace (control-flow oblivious), which keeps alignment while cutting ~50M lines/trace to a few hundred k. The first-trace diagnostic prints the tail lines scanned, the kept **EXEC_ID range** (its max is the trace end) and the sample counts, so the log shows the J0 tail is included, and no new process is launched once `--acq-budget-frac × --budget-cpu-s` wall-clock seconds have elapsed. The gate and its shuffle-control are separate processes but **share one capture**: whoever runs first writes it to a cache next to the report, the other reuses it (so the zero-mask traces are identical and acquisition is paid once, per `docs/attacks.md` §7).

**Distinguisher — signed value-model CPA (Bos et al., CHES 2016 §II).** The parsed trace samples are
operand value bytes, so the CPA model is the predicted intermediate **value** and the statistic is a
**signed** Pearson, not `|ρ|` over a Hamming-weight model. On clear data the true guess reproduces the
intermediate exactly (`ρ = +1.0`) while its bitwise complement scores `−1.0`; the sign breaks the
`g` vs `g⊕0xff` (and Hamming-weight) ambiguity that otherwise ties the two.

- **Phase A (positions 0..11).** Round-1 leak `SubBytes(in_p ⊕ K0_p)` (FIPS-197 §5.1), scored
  **channel-separated**: the output model `SBOX[in_p ⊕ g]` against DATA columns and the index
  model `in_p ⊕ g` against ADDRESS columns, best of the two. The separation matters — the index
  model at `g=0` equals the raw input `in_p`, so scored against all columns it falsely wins (+1.0)
  on any column holding `in_p` (an input-byte load), which pinned a position at `0x00`; restricting
  it to address columns (whose input-load addresses are constant and dropped) removes that
  artifact. A tie goes to the DATA channel: adding 0x80 to a byte equals XOR 0x80, so when the low
  byte of the table base is near 0x80 the wrong guess `k_p ⊕ 0x80` also scores +1.0 on the address
  channel, and rounding used to pick the winner (CI run 50073983914, base 0x84, byte 5 read as `2e`
  instead of `ae`). `selftest.py` sweeps the base on synthetic traces, without the tools.
  AES-128 round-key 0 *is* the key, so these are 12 bytes of k_A1 directly.
- **Phase B (counter positions 12..15).** A constant S-box input gives no round-1 variation, so the
  key byte is pulled from the round-1 **MixColumns output** (FIPS-197 §5.1.3), which mixes the one
  fixed S-box byte with three varying ones; once Phase A is known the whole output column is
  predicted and the fixed byte is the only unknown. Each guess is scored by the **sum** of the
  signed correlations over all four output rows (the true guess must fit every row), which sharpens
  the thin margin. The forward analogue of the root DCA's round-2 chaining (`attacks/root/dca.py`).
  A 16-entry **per-position diagnostic** (recovered byte, signed correlation, winning phase/channel)
  is printed to stderr so a weak or missing position is localised directly in the CI log.

**Order 2 (shipped masked target).** With one mask pair per invocation the first-order leak cancels;
the second-order attack combines two samples of the same trace with the **centred product** (Prouff,
Rivain, Bévan, _Statistical Analysis of Second Order Differential Power Analysis_, IEEE Trans.
Computers 2009; the DCA transposition is Bos et al. 2016 §V) and correlates `HW(SBOX[in_p ⊕ g])`
against the combined samples. It is bounded (columns sub-sampled, pair budget capped) to stay within
the CPU budget and attacks Phase A only; the counter half would need a second-order round-1-output
model and is not closed within budget.

## Gate vs shipped-target acquisition

- **Gate** (`--zero-rng --order 1`, `libhades_sealed_th.so`): the all-zero RNG unmasks the core, so
  the two-phase CPA above recovers all 16 bytes and `hds_keycheck wk_a1 …` prints `KEY MATCH: wk_a1`.
  This proves the capture, alignment and key check work.
- **Negative control** (`--shuffle-control`): the same zero-mask traces with the trace↔input pairing
  permuted must **not** recover; the run prints `KEY MISMATCH: wk_a1`. A recovery here would mean the
  result is a trace-shape artifact, not real correlation, and is reported as `NEGATIVE CONTROL FAILED`.
- **Shipped target** (`--order 1` then `--order 2`, `libhades_sealed.so`): the real masked core. The
  same chosen-IV acquisition is used. First order is expected to hold (`key-domain.md` §5.2); whatever
  is measured is recorded, and a non-recovery within budget is a valid recorded result — not fabricated.

## Which layer gave way / held

- **Identity external encoding on the counter block — gave way (clear gate).** The chosen IV drives a
  known AES input; the two-phase CPA pulls all 16 key bytes once the masks are off.
- **First-order Boolean masking + per-block S-box recomputation — expected to hold at order 1.** With
  masks live the round-1 value leak is split, so first-order CPA has no single-sample correlation; this
  is the hypothesis the recorded `order 1` run on the shipped target tests.
- **One mask pair per invocation — the order-2 surface.** The hypothesis (`key-domain.md` §5.2) is that
  a single mask pair falls to second-order/collision analysis; the recorded `order 2` run measures it.

## Run

CI (`attacks` job, Linux), with the pinned tools built and passed through
`HADES_TOOLS_DIR`/`HADES_DRIVER` (these tests carry the `needs_tools` label):

```
ctest --test-dir build/attacks -R masked_dca --output-on-failure
#   masked_dca_gate_zerorng   GATE: first-order DCA recovers wk_a1 under --test-rng zero
#   masked_dca_negctl_shuffled NEG CTL: shuffled pairing must not recover
#   masked_dca_target_o1      RECORDED: order 1 on libhades_sealed.so (non-gating)
#   masked_dca_target_ho      RECORDED: order 2 on libhades_sealed.so (non-gating)
```

Directly:

```
python3 attacks/masked/dca.py --library <lib.so> --driver <hades_driver> \
        --masked-script <masked.script> --keycheck <hds_keycheck> --expect-key wk_a1 \
        --report-py attacks/common/report.py --out report.json \
        --tools-env attacks/tools/pins.env --tools-dir <built-tools-dir> \
        --order {1,2} [--zero-rng] [--shuffle-control] [--gate]
```

## 5.2: batched acquisition (amortising the unwrap)

Step 4.5 ran **one TracerGrind process per trace** at ~20 s each, so only ~40–48 traces fit the
budget — acquisition-bound, not a measure of the mask. Step 5.2 (`docs/harden.md` §5) measured where
the cost went: the **KW-256 unwrap** that sets up the `k0` handle is ~99.8 % of a trace (908 MB raw;
each J0 `decrypt` adds ~1.6 MB), and `texttrace` rendering the whole dump is the wall-time
bottleneck. So each traced process now runs `unwrap` once then **K `decrypt`s** (`--decrypts-per-proc`,
default 100), amortising the unwrap K-fold.

Splitting the one trace back into K per-decrypt J0 traces: **EXEC_ID gives no boundary** — with the
library instruction filter on, the driver's between-line loop (getline/parse/dispatch) runs outside
the filtered module and does not advance EXEC_ID, so consecutive decrypts are contiguous. But each
`decrypt` is control-flow **oblivious** (the premise the whole DCA rests on), so the reversed `[M]`
stream is **periodic** over the decrypt region at the end. `_detect_period` reads the record period
`rpd` from the code itself: instructions whose occurrences are evenly spaced (gap variation < `tol`,
gap > `min_gap` to skip tight intra-round loops) vote for their spacing, and the winner is the
spacing the stream actually **autocorrelates** at — the block period, not a round sub-period (on the
zero-mask build the block period scored 0.92 while every round-length candidate collapsed to ≈ 0).
`_segment_reversed` then cuts the last K periods off the end (the K decrypts; the unwrap sits before
them), newest-first, and returns them in script order so each J0 pairs with its IV. If the period
can't be found or the tail is too short the capture aborts rather than mis-pair a J0 with the wrong
IV. `K == 1` keeps the exact 4.5 whole-tail parse. **The CPA, alignment and key check are
unchanged** — a segment is parsed exactly as a single-decrypt trace was.

Measured in the local container (zero-mask gate, K = 48 in one process): **KEY MATCH 16/16** at corr
+1.000, the shuffled control KEY MISMATCH, **~0.94 s/trace** (vg 0.33 + texttrace 0.52 + parse 0.09)
versus ~20 s/trace at one process per trace. The per-trace cost (`per_trace_s`, `vg_per_trace_s`,
`txt_mb_per_trace`) is in the report JSON. CI is the authoritative run.

## Budget / cost

The shipped-target trace count is a build variable (`attacks/CMakeLists.txt`):
`HADES_MDCA_TARGET_TRACES` (+ `HADES_MDCA_CPU_S`, `HADES_MDCA_PER_PROC`), with the ctest timeout
computed from them. CI passes **5000 traces** (`cpu_s = 5400`) on `schedule`/`workflow_dispatch` and
the **50-trace smoke** default on a pull request; the number is recorded from the nightly/dispatch run. The gate and
its shuffled control batch all 48 clear-gate traces in one process. The attack caps the TracerGrind
processes it launches (`--cap-traces`; the signed value model separates the clear gate in a few dozen
traces; validated at N=24 and N=48 on a synthetic clear-AES trace) and the pure-Python CPA columns
(`--cap-cols`) and the kept byte-accesses (`--seg-cap`, `--seg-maxlen`); acquisition is capped to `--acq-budget-frac` (default 0.6) of `--budget-cpu-s` wall-clock and then the CPA runs on the traces collected, so a run can never hang the runner. The CPA math (both phases, signed value
model) is validated against a synthetic clear-AES intermediate trace; the live capture, trace
alignment and the masked-target outcome are measured in CI, the authoritative source. The report
records the order, traces used, trace size, acquisition time, analysis CPU and (on recovery)
traces-to-recover.
