#!/usr/bin/env python3
"""DCA on the Hades plain-Chow AES-128 decryption root (T1, step 4.4).

Differential Computation Analysis (Bos, Hubain, Michiels, Teuwen, CHES 2016).
Attacker-side, stdlib only. Works from the compiled library and the published
format (hades_tables.py, docs/chow-math.md section 12, docs/table-format.md); the
runtime/ and generator/ sources are not read.

Data source (the driver, attacks/common/driver.c)
  `unwrap <blob>` runs Model A = AES-KW unwrap (RFC 3394 2.2.2) over the white-box
  root: 6n InvCipher_K block calls. For a 32-byte AES-128 blob the FIRST block call
  decrypts a 16-byte input fully determined by the blob (RFC 3394 first inner step,
  j=5, i=n=3, t = n*j+i = 18 = 0x12):
      in[0..6] = blob[0..6], in[7] = blob[7]^0x12, in[8..15] = blob[24..31]
  So attacker-chosen blobs give known, chosen ciphertext inputs to the root's
  first-round tables -- the known data DCA correlates against.

Model (chow-math.md section 12)
  Round 1: predicted intermediate = InvSbox[in[src(j)] ^ K'_0[src(j)]], the T-box
  output. A hit gives K'_0 = K_10; inverting the AES-128 key schedule gives the
  master K_0. Round-1 input bytes 0..7 are raw (identity external encoding) -> their
  8 key bytes fall directly. Bytes 8..15 carry the domain encoding E (key-domain
  section 4), masked in the sealed binary, so the raw round-1 model misses them --
  the same wall BGE hits (8/16).

  E-free full key (the gate). The round-1 OUTPUT state is E-free (E touches only the
  round-1 input bytes 8..15 and T10 output). On the stage-A control (identity
  internal encodings) that state is clear, so it serves as the round-2 known input:
  a chained DCA on the round-2 Tyi leak (chow-math section 12 "round-2 addresses")
  recovers all 16 bytes of K'_1 = InvMixColumns(K_9). MixColumns + key-schedule
  inversion give the master without touching E. This mirrors the BGE gate's route.

Leak model used here. A Tyi output u32 byte b at table j is IMC[b][j mod 4] . InvS(x
  ^ K) (chow-math section 5). The CPA model for a guess g is the Hamming weight of
  that exact byte, HW(IMC[b][j mod 4] . InvS(x ^ g)), correlated against HW of the
  measured byte. On clear stage-A data the true key gives correlation 1.0.

Capture
  Primary (measured target): TracerGrind over the live driver, texttrace to text,
  an internal CPA (Daredevil-style) over the parsed samples (best-effort, see
  capture_live). Deterministic engine (the gate and the recorded fallback): a
  software computation trace of the EXTRACTED root -- the same table set the .so
  executes. DCA is a software side channel, so a trace of the white-box's own
  intermediates is a faithful capture (Bos et al. section II).

Layer that gives way / that holds (authoritative numbers come from CI):
  - Identity external encoding on bytes 0..7: round-1 DCA pulls those 8 K'_0 bytes.
  - Internal nibble/mixing encodings: identity on stage A, so the round-2 clear-state
    route closes (16/16); on the shipped stage-C target the outputs are encoded and
    this route does not linearise.
  - Domain encoding E on bytes 8..15: needs E, masked in the sealed binary -> the
    round-1 E half is not recoverable from the tables alone (step 4.6).
"""
import argparse
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hades_tables import IMC, INVS, SRC, gf_mul, load_target  # noqa: E402
from bge import _invert_schedule, _mixcolumns  # noqa: E402  (same attack package)

HW = [bin(i).count("1") for i in range(256)]


# ----------------------------------------------------------------- RFC 3394 input
def first_block_input(blob):
    """The 16-byte ciphertext the root's first InvCipher call decrypts, for a
    32-byte AES-128 Model A blob (RFC 3394 2.2.2 first inner step, t = 0x12)."""
    c0 = bytearray(blob[0:8])
    c0[7] ^= 0x12
    return bytes(c0) + bytes(blob[24:32])


# ----------------------------------------------------------------- CPA core
def _pearson(dm, sm, col):
    n = len(col)
    m = sum(col) / n
    ss = 0.0
    cov = 0.0
    for t in range(n):
        d = col[t] - m
        ss += d * d
        cov += dm[t] * d
    if ss == 0.0 or sm == 0.0:
        return 0.0
    return abs(cov) / ((sm * ss) ** 0.5)


def cpa_byte(known, cols, mults):
    """Rank the 256 candidates for one key byte. cols[b] is the measured sample
    column (HW of Tyi output byte b), mults[b] its GF multiplier IMC[b][row]. The
    model for a guess g in column b is HW(mults[b] . InvS(known ^ g)); the score is
    the max |Pearson| over the four columns. Returns (best_guess, best_corr)."""
    n = len(known)
    best_g, best_c = 0, -1.0
    for g in range(256):
        base = [INVS[known[t] ^ g] for t in range(n)]
        for b, col in enumerate(cols):
            c = mults[b]
            model = [HW[gf_mul(c, base[t])] for t in range(n)]
            mm = sum(model) / n
            dm = [v - mm for v in model]
            sm = sum(d * d for d in dm)
            corr = _pearson(dm, sm, col)
            if corr > best_c:
                best_c, best_g = corr, g
    return best_g, best_c


def _tyi_cols(root, r, j, known):
    """The four HW-of-byte sample columns and their GF multipliers for Tyi table j
    of round r, evaluated at the per-trace input bytes `known`."""
    row = j % 4
    raw = [root.tyi(r, j, x) for x in known]
    cols = [[HW[(v >> (8 * b)) & 0xFF] for v in raw] for b in range(4)]
    mults = [IMC[b][row] for b in range(4)]
    return cols, mults


# ----------------------------------------------------------------- table capture
def build_trace(root, inputs):
    """Software computation trace from the extracted root: per input, the clear
    round-1 output state (the round-2 known input)."""
    s1_states = []
    for inp in inputs:
        s1 = [0] * 16
        for c in range(4):
            y = root.eval_column(0, c, [inp[SRC[rr + 4 * c]] for rr in range(4)])
            for k in range(4):
                s1[k + 4 * c] = y[k]
        s1_states.append(s1)
    return s1_states


def attack_round1(root, inputs):
    """Round-1 DCA: recover K'_0 at the raw positions 0..7 (model InvS(in ^ k))."""
    kp0 = [None] * 16
    for j in range(16):
        pos = SRC[j]
        if pos >= 8:
            continue  # E-folded half: masked E, not recoverable from the tables
        known = [inp[pos] for inp in inputs]
        cols, mults = _tyi_cols(root, 0, j, known)
        kp0[pos], _ = cpa_byte(known, cols, mults)
    return kp0


def attack_round2(root, s1_states, n=None):
    """Round-2 DCA (E-free): recover all 16 bytes of K'_1 from the clear round-1
    output state. Returns (kp1, master_bytes or None)."""
    if n is None:
        n = len(s1_states)
    kp1 = [None] * 16
    for j in range(16):
        pos = SRC[j]
        known = [s1_states[t][pos] for t in range(n)]
        cols, mults = _tyi_cols(root, 1, j, known)
        kp1[pos], _ = cpa_byte(known, cols, mults)
    master = None
    if all(b is not None for b in kp1):
        k9 = _mixcolumns(kp1)          # K'_1 = InvMixColumns(K_9) -> K_9
        master = _invert_schedule(k9, 9)
    return kp1, master


# ----------------------------------------------------- live capture (best-effort)
def _tool(tools_dir, *parts):
    return os.path.join(tools_dir, *parts) if tools_dir else None


def capture_live(driver, lib, blobs, tools_dir, workdir):
    """TracerGrind capture of the live driver, one process per blob, parsed to a
    per-trace sample vector of hex operand/value low bytes (data DCA).

    Best-effort: returns a list of equal-length sample lists, or None if the pinned
    tools, the driver or the trace format are not as expected. The gate never
    depends on this; it is the live measurement path for the shipped target. Tools
    are laid out by attacks/tools/build-tools.sh:
    <tools_dir>/prefix/bin/{valgrind,texttrace}, <tools_dir>/JeanGrey (DFA)."""
    valgrind = _tool(tools_dir, "prefix", "bin", "valgrind")
    texttrace = _tool(tools_dir, "prefix", "bin", "texttrace")
    if not (driver and tools_dir and valgrind and texttrace
            and os.path.exists(driver) and os.path.exists(valgrind) and os.path.exists(texttrace)):
        return None
    try:
        traces = []
        for i, blob in enumerate(blobs):
            script = os.path.join(workdir, "dca_%d.script" % i)
            with open(script, "w") as f:
                f.write("unwrap %s\n" % blob.hex())
            raw = os.path.join(workdir, "dca_%d.trace" % i)
            subprocess.run([valgrind, "--tool=tracergrind", "--output=%s" % raw,
                            driver, lib, "--script", script],
                           capture_output=True, check=True, timeout=300)
            txt = subprocess.run([texttrace, raw], capture_output=True, text=True,
                                 check=True, timeout=300).stdout
            samples = []
            for line in txt.splitlines():
                for tok in line.replace(",", " ").split():
                    if tok.startswith("0x") and len(tok) <= 18:
                        try:
                            samples.append(int(tok, 16) & 0xFF)
                        except ValueError:
                            pass
            if not samples:
                return None
            traces.append(samples)
        width = min(len(t) for t in traces)
        return [t[:width] for t in traces]
    except (subprocess.SubprocessError, OSError):
        return None


def attack_live_round1(traces, inputs):
    """Round-1 CPA over live-captured sample columns (raw positions 0..7). The live
    trace carries unknown bytes, so the generic HW(InvS(in ^ g)) model is used."""
    if not traces:
        return [None] * 16
    width = len(traces[0])
    cols = [[HW[tr[s]] for tr in traces] for s in range(width)]
    mults = [1] * width
    kp0 = [None] * 16
    for pos in range(8):
        known = [inp[pos] for inp in inputs]
        kp0[pos], _ = cpa_byte(known, cols, mults)
    return kp0


# ----------------------------------------------------------------- full attack
def run_dca(path, budget_traces, tools_dir, driver, keycheck, workdir):
    t0 = time.time()
    root, stage, _dom = load_target(path)
    t_extract = time.time() - t0

    rng = random.Random(0xDCA4)   # fixed seed: reproducible, example data only
    n = budget_traces
    blobs = [bytes(rng.randrange(256) for _ in range(32)) for _ in range(n)]
    inputs = [first_block_input(b) for b in blobs]

    t1 = time.time()
    s1_states = build_trace(root, inputs)
    kp0 = attack_round1(root, inputs)
    _kp1, master = attack_round2(root, s1_states)
    cpa_wall = time.time() - t1

    def keychecks(cand):
        if not cand:
            return False
        r = subprocess.run([keycheck, "root_c1", cand], capture_output=True, text=True)
        return r.returncode == 0

    master_hex = master.hex() if master else None
    recovered = keychecks(master_hex)

    ttr = None
    if recovered:
        for probe in sorted(set([32, 64, 128, 256, 384, 512, n])):
            if probe > n:
                break
            _, m = attack_round2(root, s1_states, probe)
            if m and keychecks(m.hex()):
                ttr = probe
                break

    live_note = "live TracerGrind path not run (tables route recovered)"
    if not recovered:
        live = capture_live(driver, path, blobs[:min(64, n)], tools_dir, workdir)
        if live is not None:
            live_kp0 = attack_live_round1(live, inputs)
            got = sum(b is not None for b in live_kp0)
            live_note = ("live TracerGrind captured %d traces; round-1 CPA ranked %d raw bytes"
                         % (len(live), got))
        else:
            live_note = "live TracerGrind/Daredevil unavailable or trace format unmatched"

    raw_half = sum(b is not None for b in kp0)
    if recovered:
        note = ("stage A: round-2 chained DCA on the clear round-1 output state recovered "
                "K'_1 = InvMixColumns(K_9); master via the key schedule, E-free")
    else:
        note = ("stage %s: round-1 DCA ranks the %d raw K'_0 bytes (positions 0..7); the round-2 "
                "clear-state route needs identity internal encodings, and the E-folded half (bytes "
                "8..15) needs the masked domain encoding E -- no verified master from the tables; %s"
                % ({1: "A", 2: "B", 3: "C"}.get(stage, "?"), raw_half, live_note))

    return {
        "stage": stage,
        "master": master_hex if recovered else None,
        "recovered": recovered,
        "traces": n,
        "traces_to_recover": ttr,
        "trace_bytes": 16 * 4 + 16 * 4,   # round-1 + round-2 Tyi sample bytes
        "raw_half_bytes": raw_half,
        "extract_s": round(t_extract, 3),
        "cpa_wall_s": round(cpa_wall, 3),
        "note": note,
    }


# ----------------------------------------------------------------- orchestration
def main():
    ap = argparse.ArgumentParser(description="DCA on the Hades Chow root (T1)")
    ap.add_argument("--library", required=True, help="target .so (or .hdsr) to attack")
    ap.add_argument("--keycheck", required=True, help="hds_keycheck binary")
    ap.add_argument("--report-py", help="attacks/common/report.py")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--budget-traces", type=int, default=512,
                    help="known-input traces (CI default 512; manual dispatch may raise it)")
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"),
                    help="built SCM tools (build-tools.sh dest): <dir>/prefix/bin, <dir>/JeanGrey")
    ap.add_argument("--driver", default=os.environ.get("HADES_DRIVER"),
                    help="hades_driver for the live TracerGrind path (optional)")
    ap.add_argument("--workdir", default=None, help="scratch dir for traces (default: a temp dir)")
    ap.add_argument("--gate", action="store_true",
                    help="exit non-zero if the master key is not recovered")
    a = ap.parse_args()

    workdir = a.workdir
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="hades_dca_")

    cpu0 = time.process_time()
    res = run_dca(a.library, a.budget_traces, a.tools_dir, a.driver, a.keycheck, workdir)
    cpu = round(time.process_time() - cpu0, 3)

    print("[dca] stage=%s traces=%d extract=%.3fs cpa=%.3fs cpu=%.3fs"
          % ({1: "A", 2: "B", 3: "C"}.get(res["stage"], "?"),
             res["traces"], res["extract_s"], res["cpa_wall_s"], cpu))
    print("[dca] note:", res["note"])
    if res["traces_to_recover"] is not None:
        print("[dca] traces-to-recover (all 16 round-2 bytes rank first):", res["traces_to_recover"])
    cand = res["master"]
    print("[dca] candidate master key:", cand if cand else "(none - key not fully recovered)")

    recovered = False
    if cand:
        kc = subprocess.run([a.keycheck, "root_c1", cand], capture_output=True, text=True)
        sys.stdout.write(kc.stdout)
        sys.stderr.write(kc.stderr)
        recovered = kc.returncode == 0

    if a.report_py and a.out:
        cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T1",
               "--attack", "DCA", "--library", a.library,
               "--code-seed", a.code_seed, "--build-type", a.build_type,
               "--budget", "traces=%d" % a.budget_traces,
               "--budget", "cpu_s=%d" % a.budget_cpu_s,
               "--cost", "traces_used=%d" % res["traces"],
               "--cost", "trace_bytes=%d" % res["trace_bytes"],
               "--cost", "extract_s=%s" % res["extract_s"],
               "--cost", "cpa_wall_s=%s" % res["cpa_wall_s"],
               "--cost", "cpa_cpu_s=%s" % cpu,
               "--cost", "raw_half_bytes=%d" % res["raw_half_bytes"],
               "--note", res["note"]]
        if res["traces_to_recover"] is not None:
            cmd += ["--cost", "traces_to_recover=%d" % res["traces_to_recover"]]
        if a.tools_env:
            cmd += ["--tools-env", a.tools_env]
        if cand:
            cmd += ["--check-cmd", "%s root_c1 {candidate}" % a.keycheck, "--candidate", cand]
        subprocess.run(cmd, check=True)

    if a.gate and not recovered:
        print("[dca] GATE FAILED: master key not recovered", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
