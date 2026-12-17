#!/usr/bin/env python3
"""T4 - HDS1 import-verify forgery oracle (attacks/hds1, step 4.7).

Attacker-side, stdlib-only Python 3. The pinned Side-Channel Marvels tools (TracerGrind +
texttrace) are invoked as subprocesses, never vendored. The attack reads ONLY the PUBLIC
interface: the compiled .so, the target driver (attacks/common/driver.c), the public header
(runtime/include/hds_engine.h) and the published docs (key-domain.md section 9, section 9.2;
table-format.md). It does NOT read runtime/src/** or generator/**.

The weakness (key-domain.md section 9.2, honest-limit of step 2.8)
  HDS1 import validates the blob by computing the masked AES-CMAC tag T of the submitted bytes
  and folding (t0 XOR T_blob) XOR t1 into a single OR (no early exit; the MAC is always
  computed, every field decided at once). t0 XOR t1 = T are the two Boolean shares of the tag,
  so that fold forms the UNMASKED 16-byte value

        combine = (t0 XOR T_blob) XOR t1 = T XOR T_blob

  in memory on every import, even on a reject. A tracer/debugger that reads that intermediate
  learns T XOR T_blob; since the attacker chose T_blob, it learns T -- the correct tag of ANY
  blob it submits. That is a forgery oracle.

Why there is NO offline route (unlike E, 4.6)
  T is a masked AES-CMAC under the data-seed MAC key k_mac, which lives in the .so only as its
  domain-encoded form and is used only through the per-invocation-masked cipher. There is no
  static tag to read: the combine only exists while a live import runs. So every observation
  must come from a LIVE import captured under TracerGrind. If the pinned tools or the driver
  are absent there is no recovery path (the gate is only ever run with the tools present).

The forgery (what success means)
  1. Take a PUBLISHED HDS1 fixture (hds1/manifest.txt, data seed 1 = the seed the library
     embeds, key = FIPS-197 C.1 000102..0f, alg AES-128). Blob layout (key-domain.md section 9.2):
       [0:4]  "HDS1"   [4:12] app tag   [12] alg   [13] usage   [14] scope   [15] reserved
       [16:16+klen] e-hat   [last 16] CMAC tag T_blob    (MAC covers bytes 0 .. 15+klen)
  2. Forge a blob the generator never issued: keep the e-hat (so the imported key is still the
     C.1 key) but change the USAGE byte to a different valid value (nonzero, no unknown bit).
     Its CMAC no longer matches, so an honest engine rejects it (INVALID_BLOB, no slot).
  3. Oracle (LIVE, under TracerGrind): import the forged blob with CHOSEN tags T_blob = Z_j and
     read the combine T XOR Z_j out of the trace -> T (we know Z_j). See recover_tag().
  4. Set the forged blob's tag := recovered T and import it again -> the engine accepts (ok k0).
  5. Confirm the forged key is LIVE and equals the C.1 key WITHOUT extracting key bytes: encrypt
     under k0 and let harness_selftest verify the GCM output against the reference GCM under the
     PUBLIC C.1 key (an "ENC <key> <aad> <pt>" expect line). The engine never hands over bytes.

How the oracle extracts T from the trace (recover_tag)
  The combine is 16 unmasked bytes combine[i] = T[i] XOR Z_j[i], with Z_j the chosen tag of
  query j (random, distinct per query) and T fixed (the header/e-hat are fixed). Capture
  m = --queries live imports, one per Z_j, and address-index each trace by (INS_ADDRESS,
  occurrence-from-EOF, byte) exactly as the 4.5 DCA does (the import is control-flow oblivious,
  so the keys align; occurrences counted from EOF so only the trace TAIL -- where the verify
  sits -- need be parsed). A sample column is the SAME operand byte across all m traces. The
  combine column for position i satisfies  column[j] XOR Z_j[i] = T[i]  CONSTANT over all j,
  while every masked share column (t0, t1, t0 XOR Z_j) is random per trace and is constant after
  XOR-with-Z only by chance (256^-(m-1)). So T[i] is the value v for which some column is
  constant after XOR with Z_.[i]; with m distinct Z bytes a false column is ~256^-(m-1). This is
  a signed-value DCA over the published fold, not a key search. Two queries already suffice (the
  task's "diff two blobs" method: the column that changes by exactly Z0 XOR Z1 is the combine);
  m >= 4 makes the automated location certain. A debugger needs ONE observation (read the
  16-byte combine at the fold); the extra traces only disambiguate which bytes are the combine
  in a raw instruction trace, so the reported query count is the trace cost, not the oracle's
  information cost.

Authoritative numbers come from CI (the ctests in attacks/CMakeLists.txt). The extraction math
is validated here against a synthetic trace (--self-test). No security claim is made (CLAUDE.md
section 1): this is a measured, documented break (key-domain.md section 9.2).
"""
import argparse
import collections
import os
import random
import shlex
import subprocess
import sys
import time

C1_KEY = "000102030405060708090a0b0c0d0e0f"  # FIPS-197 C.1 key (PUBLIC, example only)
HDS1_MAGIC = b"HDS1"
USAGE_ALL = 0x3F          # all valid usage bits (hds_engine.h)
USAGE_ENC_DEC = 0x06      # HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT


# -------------------------------------------------------------------- fixture / forge
def pick_fixture(blob_dir):
    """A PUBLISHED HDS1 fixture under data seed 1 whose key is the FIPS-197 C.1 key (AES-128).
    manifest.txt lines are 'seed usage key_hex blob_hex'. Returns the 48-byte blob bytes."""
    path = os.path.join(blob_dir, "hds1", "manifest.txt")
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4:
                continue
            seed, _usage, key_hex, blob_hex = parts
            if seed != "1" or key_hex.lower() != C1_KEY:
                continue
            blob = bytes.fromhex(blob_hex)
            if blob[:4] == HDS1_MAGIC and blob[12] == 0x01 and len(blob) == 48:
                return blob
    raise ValueError("no AES-128 C.1 HDS1 fixture under data seed 1 in " + path)


def forge_usage(orig_usage):
    """A valid usage (nonzero, no unknown bit) that DIFFERS from the fixture's and still carries
    ENCRYPT|DECRYPT (so the forged key can be exercised for the GCM check)."""
    for cand in (USAGE_ALL, USAGE_ENC_DEC, 0x07, 0x16, 0x26):
        if cand != orig_usage and (cand & ~USAGE_ALL) == 0 and (cand & USAGE_ENC_DEC) == USAGE_ENC_DEC:
            return cand
    raise ValueError("could not pick a forged usage distinct from 0x%02x" % orig_usage)


def forge_base(fixture):
    """The MAC-covered prefix (bytes 0 .. len-16) with the usage byte changed. e-hat is left
    untouched, so the imported key is still the C.1 key. The 16-byte tag is appended by callers."""
    maclen = len(fixture) - 16
    base = bytearray(fixture[:maclen])
    orig = base[13]
    base[13] = forge_usage(orig)
    return bytes(base), orig, base[13]


# -------------------------------------------------------------------- trace parsing
def _tool(tools_dir, *parts):
    return os.path.join(tools_dir, *parts) if tools_dir else None


def _parse_m(line):
    """One [M] memory record -> (ins_hex, mode, data_hex) or None (same grammar as masked/dca.py)."""
    parts = line.split()
    try:
        ins = parts[parts.index("INS_ADDRESS:") + 1]
        mode = parts[parts.index("MODE:") + 1]
        data = parts[parts.index("DATA:") + 1]
    except (ValueError, IndexError):
        return None
    return ins, mode, data


def _index_trace(lines, seg_maxlen, seg_cap):
    """ADDRESS-INDEXED trace keyed by (INS_ADDRESS, occurrence, byte). `lines` is fed REVERSED
    (EOF first), so occurrences count from the end: the k-th-from-last access by an instruction is
    the same operation in every trace (the import is control-flow oblivious), so only the TAIL is
    parsed and the keys still align. DATA value bytes only (the combine is a stored/loaded value);
    records longer than seg_maxlen are dropped, parsing stops at seg_cap samples."""
    occ = {}
    samples = {}
    total = 0
    for line in lines:
        if line[:3] != "[M]":
            continue
        rec = _parse_m(line)
        if rec is None:
            continue
        ins, _mode, data = rec
        ln = len(data) // 2
        if ln == 0 or ln > seg_maxlen:
            continue
        try:
            ins = int(ins, 16)
        except ValueError:
            continue
        k = occ.get(ins, 0)
        occ[ins] = k + 1
        for b in range(ln):
            try:
                samples[(ins, k, b)] = int(data[2 * b:2 * b + 2], 16)
                total += 1
            except ValueError:
                break
        if seg_cap and total >= seg_cap:
            break
    return samples, total


def _read_tail(path, tail_bytes):
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        if tail_bytes and sz > tail_bytes:
            f.seek(sz - tail_bytes)
            f.readline()
        data = f.read()
    return data.decode("utf-8", "replace").splitlines()


def _align(dicts):
    """Per-trace dicts -> equal-length byte vectors over the keys COMMON to every trace."""
    common = set(dicts[0])
    for d in dicts[1:]:
        common &= set(d)
    keys = sorted(common)
    vecs = [bytes(d[k] for k in keys) for d in dicts]
    return keys, vecs


# -------------------------------------------------------------------- extraction
def recover_tag(vecs, zblobs, min_distinct):
    """Recover the 16-byte tag T from aligned trace columns. combine[i] = T[i] XOR Z_j[i], so the
    true column for position i is CONSTANT after XOR with Z_.[i]; T[i] is that constant. Returns
    (T_bytes_or_None, per_position_support_Counters)."""
    if not vecs:
        return None, []
    m = len(vecs)
    width = len(vecs[0])
    md = min(min_distinct, m)
    per = [collections.Counter() for _ in range(16)]
    zcols = [[z[i] for z in zblobs] for i in range(16)]
    zdistinct = [len(set(zcols[i])) >= md for i in range(16)]
    for col in range(width):
        column = [vecs[j][col] for j in range(m)]
        for i in range(16):
            if not zdistinct[i]:
                continue
            xs = column[0] ^ zcols[i][0]
            ok = True
            for j in range(1, m):
                if (column[j] ^ zcols[i][j]) != xs:
                    ok = False
                    break
            if ok:
                per[i][xs] += 1
    T = bytearray(16)
    complete = True
    for i in range(16):
        if not per[i]:
            complete = False
            T[i] = 0
        else:
            T[i] = per[i].most_common(1)[0][0]
    return (bytes(T) if complete else None), per


# -------------------------------------------------------------------- live capture
def capture(driver, lib, base, zblobs, tools_dir, workdir, deadline_s, seg_maxlen, seg_cap, filt,
            tail_bytes, verbose):
    """One TracerGrind process per chosen tag Z_j: import the forged (base || Z_j) blob (rejected,
    but the CMAC + fold still run). Returns (keys, vecs, trace_bytes) or None if the tools/driver
    are unavailable or no trace parsed."""
    valgrind = _tool(tools_dir, "prefix", "bin", "valgrind")
    texttrace = _tool(tools_dir, "prefix", "bin", "texttrace")
    if not (driver and tools_dir and valgrind and texttrace and os.path.exists(driver)
            and os.path.exists(valgrind) and os.path.exists(texttrace)):
        return None
    dicts = []
    used_z = []
    total_bytes = 0
    tstart = time.time()
    for j, z in enumerate(zblobs):
        if j > 0 and time.time() - tstart > deadline_s:
            print("[forge] acquisition deadline reached after %d queries" % j, file=sys.stderr)
            break
        blob = base + bytes(z)
        script = os.path.join(workdir, "forge_q%d.script" % j)
        raw = os.path.join(workdir, "forge_q%d.trace" % j)
        txt = os.path.join(workdir, "forge_q%d.txt" % j)
        try:
            with open(script, "w") as f:
                f.write("import %s\n" % blob.hex())
            cmd = [valgrind, "--tool=tracergrind"]
            if filt:
                cmd += ["--filter=%s" % filt]
            cmd += ["--output=%s" % raw, driver, lib, "--script", script]
            subprocess.run(cmd, capture_output=True, check=True, timeout=600)
            subprocess.run([texttrace, raw, txt], capture_output=True, check=True, timeout=600)
            tb = os.path.getsize(txt)
            total_bytes = max(total_bytes, tb)
            tail = _read_tail(txt, tail_bytes)
            samples, nsamp = _index_trace(reversed(tail), seg_maxlen, seg_cap)
        except (subprocess.SubprocessError, OSError) as e:
            if verbose:
                print("[forge] query %d failed: %s" % (j, e), file=sys.stderr)
            continue
        finally:
            for f in (raw, txt, script):
                try:
                    os.remove(f)
                except OSError:
                    pass
        if j == 0 and verbose:
            print("[forge] query0: %d samples kept from the trace tail" % nsamp, file=sys.stderr)
        if samples:
            dicts.append(samples)
            used_z.append(z)
    if len(dicts) < 2:
        return None
    keys, vecs = _align(dicts)
    if verbose:
        print("[forge] aligned %d traces on %d common sample columns" % (len(vecs), len(keys)),
              file=sys.stderr)
    return used_z, vecs, total_bytes


# -------------------------------------------------------------------- driver / harness
def _run_driver(driver, lib, script_lines, out_path):
    """Run the driver on a one-off script and return its output lines, or None if the driver
    cannot be executed (missing, not an ELF, timeout)."""
    script = out_path + ".script"
    try:
        with open(script, "w") as f:
            f.write("\n".join(script_lines) + "\n")
        with open(out_path, "w") as o:
            subprocess.run([driver, lib, "--script", script], stdout=o,
                           stderr=subprocess.DEVNULL, timeout=120)
        with open(out_path, encoding="utf-8") as f:
            return [ln.rstrip("\n") for ln in f]
    except (OSError, subprocess.SubprocessError):
        return None


def gate_check(a, base, T, workdir):
    """Import (base || T), encrypt under the forged key, and let harness_selftest verify the GCM
    output against the reference GCM under the PUBLIC C.1 key. Returns (accepted, harness_stdout,
    expect_path, out_path)."""
    pt = bytes(range(16, 48))  # 32 known bytes (public)
    blob = (base + bytes(T)).hex()
    script_lines = ["import %s" % blob, "encrypt k0 - %s" % pt.hex(), "release k0"]
    out_path = os.path.join(workdir, "forge_gate.out")
    out = _run_driver(a.driver, a.library, script_lines, out_path)
    expect_path = os.path.join(workdir, "forge_gate.expect")
    with open(expect_path, "w") as f:
        f.write("= ok k0\n")
        f.write("ENC %s - %s\n" % (C1_KEY, pt.hex()))
        f.write("= ok\n")
    if out is None:
        return False, "driver could not be executed", expect_path, out_path
    import_ok = len(out) >= 1 and out[0].startswith("ok k")
    try:
        hc = subprocess.run([a.harness_selftest, "check", expect_path, out_path],
                            capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as e:
        return False, "harness_selftest could not be executed: %s" % e, expect_path, out_path
    sys.stdout.write(hc.stdout)
    sys.stderr.write(hc.stderr)
    harness_ok = "HARNESS OK" in hc.stdout
    return (import_ok and harness_ok), hc.stdout, expect_path, out_path


def negctl_check(a, base, workdir):
    """Negative control: NO oracle. Guess the tag (all zero) and import the forged blob -- an
    honest engine must reject it (INVALID_BLOB, no slot). Returns (rejected, driver_first_line)."""
    guess = bytes(16)  # a guessed tag; without the oracle it is wrong
    blob = (base + guess).hex()
    out_path = os.path.join(workdir, "forge_negctl.out")
    out = _run_driver(a.driver, a.library, ["import %s" % blob], out_path)
    if out is None:
        return None, "driver could not be executed"
    first = out[0] if out else ""
    rejected = not first.startswith("ok k")
    return rejected, first


# -------------------------------------------------------------------- report
def write_report(a, result_recovered, T, costs, note, check_cmd):
    if not (a.report_py and a.out):
        return
    cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T4",
           "--attack", "forgery-oracle", "--library", a.library,
           "--code-seed", a.code_seed, "--build-type", "Release",
           "--budget", "cpu_s=%d" % a.budget_cpu_s,
           "--budget", "queries=%d" % a.queries]
    for k, v in costs.items():
        cmd += ["--cost", "%s=%s" % (k, v)]
    cmd += ["--note", note]
    if a.tools_env:
        cmd += ["--tools-env", a.tools_env]
    if result_recovered and T is not None and check_cmd:
        cmd += ["--check-cmd", check_cmd, "--candidate", T.hex()]
    subprocess.run(cmd, check=True)


# -------------------------------------------------------------------- self-test
def selftest():
    """Validate recover_tag against a synthetic trace: one column per combine byte (T[i] XOR Z_j),
    plus masked-share and fixed noise columns. The extractor must recover T exactly and must not be
    fooled by the shares."""
    rng = random.Random(0x4D54)  # fixed, example data only
    T = bytes(rng.randrange(256) for _ in range(16))
    m = 8
    zblobs = [[rng.randrange(256) for _ in range(16)] for _ in range(m)]
    t0 = [[rng.randrange(256) for _ in range(16)] for _ in range(m)]  # per-trace fresh share
    fixed_noise = [rng.randrange(256) for _ in range(40)]
    vecs = []
    for j in range(m):
        row = []
        for i in range(16):
            row.append(T[i] ^ zblobs[j][i])          # the leaking combine
        for i in range(16):
            row.append(t0[j][i])                     # share 0 (random per trace)
        for i in range(16):
            row.append(t0[j][i] ^ T[i])              # share 1 = t0 XOR T (random per trace)
        for i in range(16):
            row.append(t0[j][i] ^ zblobs[j][i])      # t0 XOR T_blob intermediate (masked)
        row.extend(fixed_noise)                      # fixed unrelated bytes
        vecs.append(bytes(row))
    rec, _per = recover_tag(vecs, zblobs, min_distinct=4)
    ok = rec == T
    print("[forge:self-test] recovered T == truth: %s (m=%d traces, %d columns)"
          % (ok, m, len(vecs[0])))
    # The share/noise columns must NOT have produced a competing full tag.
    rec2, _ = recover_tag([bytes(r[16:]) for r in vecs], zblobs, min_distinct=4)
    print("[forge:self-test] shares+noise alone yield a full tag: %s (must be False)"
          % (rec2 is not None))
    return ok and rec2 is None


# -------------------------------------------------------------------- main
def run(a, workdir):
    res = {"queries": 0, "trace_bytes": 0, "acq_s": 0.0, "note": ""}
    try:
        fixture = pick_fixture(a.blob_dir)
    except (OSError, ValueError) as e:
        res["note"] = "fixture unavailable: %s" % e
        return None, None, res
    base, orig_usage, new_usage = forge_base(fixture)
    print("[forge] fixture usage 0x%02x -> forged usage 0x%02x (e-hat unchanged = C.1 key)"
          % (orig_usage, new_usage))

    if a.no_oracle:
        # Negative control: skip the oracle, guess the tag, expect rejection.
        rejected, first = negctl_check(a, base, workdir)
        res["note"] = ("negative control: no oracle read; the forged blob with a guessed "
                       "(all-zero) tag imports as '%s'" % first)
        return ("negctl", rejected), None, res

    # Gate: use the forgery oracle.
    rng = random.Random(0x4D54F0)  # fixed seed: reproducible chosen tags (example data)
    zblobs = [[rng.randrange(256) for _ in range(16)] for _ in range(a.queries)]
    valgrind = _tool(a.tools_dir, "prefix", "bin", "valgrind")
    if not (a.tools_dir and valgrind and os.path.exists(valgrind) and a.driver
            and os.path.exists(a.driver)):
        res["note"] = ("live TracerGrind/driver unavailable (HADES_TOOLS_DIR/--driver); there is "
                       "no offline route to T (masked CMAC computed at runtime), so the oracle "
                       "cannot run")
        return ("gate_notools", None), None, res

    t0 = time.time()
    deadline = max(30.0, a.acq_budget_frac * a.budget_cpu_s)
    cap = capture(a.driver, a.library, base, zblobs, a.tools_dir, workdir, deadline,
                  a.seg_maxlen, a.seg_cap, os.path.basename(a.library), a.tail_bytes, True)
    res["acq_s"] = round(time.time() - t0, 3)
    if not cap:
        res["note"] = "capture produced no usable traces"
        return ("gate_nocap", None), None, res
    used_z, vecs, trace_bytes = cap
    res["queries"] = len(vecs)
    res["trace_bytes"] = trace_bytes
    T, per = recover_tag(vecs, used_z, a.min_distinct)
    support = min((c.most_common(1)[0][1] if c else 0) for c in per) if per else 0
    print("[forge] recovered tag T = %s (min per-byte support %d columns across %d traces)"
          % (T.hex() if T else "(incomplete)", support, len(vecs)))
    if T is None:
        res["note"] = "could not locate all 16 combine bytes within the captured traces"
        return ("gate_nokey", None), None, res
    accepted, _hc, expect_path, out_path = gate_check(a, base, T, workdir)
    res["note"] = ("forgery oracle: read the unmasked fold combine = T XOR T_blob from %d live "
                   "TracerGrind imports; recovered T and imported a generator-never-issued blob "
                   "(usage 0x%02x->0x%02x), GCM-verified live against the reference under the C.1 "
                   "key. recovered_key = the leaked HDS1 CMAC tag T (the forgery credential), not "
                   "an AES key; the engine never hands over key bytes. A debugger needs 1 "
                   "observation; the %d queries only disambiguate which trace bytes are the combine."
                   % (len(vecs), orig_usage, new_usage, len(vecs)))
    check_cmd = " ".join(shlex.quote(x) for x in [a.harness_selftest, "check", expect_path, out_path])
    return ("gate", accepted), (T, check_cmd), res


def main():
    ap = argparse.ArgumentParser(description="T4 HDS1 import-verify forgery oracle")
    ap.add_argument("--library", help="target .so to attack")
    ap.add_argument("--driver", default=os.environ.get("HADES_DRIVER"), help="hades_driver")
    ap.add_argument("--harness-selftest", help="harness_selftest binary (GCM verifier)")
    ap.add_argument("--blob-dir", help="HADES_TEST_BLOB_DIR (has hds1/manifest.txt)")
    ap.add_argument("--keycheck", help="hds_keycheck (passed through; may be unused)")
    ap.add_argument("--report-py", help="attacks/common/report.py")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"),
                    help="built SCM tools: <dir>/prefix/bin/{valgrind,texttrace}")
    ap.add_argument("--gate", action="store_true", help="gate mode: use the oracle, expect ACCEPTANCE")
    ap.add_argument("--no-oracle", action="store_true",
                    help="negative control: skip the oracle (guess the tag), expect REJECTION")
    # Tractability / acquisition knobs.
    ap.add_argument("--queries", type=int, default=6,
                    help="live imports used to disambiguate the combine (a debugger needs 1)")
    ap.add_argument("--min-distinct", type=int, default=2,
                    help="min distinct chosen-tag bytes required per position before a column counts "
                         "(>=2 rejects fixed columns; the strength is the m-trace constancy 256^-(m-1))")
    ap.add_argument("--seg-maxlen", type=int, default=16, help="keep [M] accesses of LENGTH <= this")
    ap.add_argument("--seg-cap", type=int, default=500000, help="tail sample window per trace")
    ap.add_argument("--tail-bytes", type=int, default=200 * 1024 * 1024,
                    help="parse only the last this-many bytes of each texttrace (the verify is last)")
    ap.add_argument("--acq-budget-frac", type=float, default=0.6)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--self-test", action="store_true", help="validate recover_tag on a synthetic trace")
    a = ap.parse_args()

    if a.self_test:
        return 0 if selftest() else 1

    if a.library is None:
        ap.error("--library is required")

    for req in ("blob_dir", "harness_selftest"):
        if getattr(a, req) is None and not a.no_oracle:
            ap.error("--%s is required" % req.replace("_", "-"))
    if a.blob_dir is None:
        ap.error("--blob-dir is required")

    workdir = a.workdir
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="hades_forge_")

    cpu0 = time.process_time()
    wall0 = time.time()
    outcome, keyinfo, res = run(a, workdir)
    cpu = round(time.process_time() - cpu0, 3)
    wall = round(time.time() - wall0, 3)

    print("[forge] T4 HDS1 forgery: mode=%s queries=%d acq=%.3fs cpu=%.3fs"
          % ("no-oracle" if a.no_oracle else "gate", res["queries"], res["acq_s"], cpu))
    print("[forge] note:", res["note"])

    costs = {"queries": res["queries"], "oracle_observations_min": 1, "wall_s": wall,
             "cpu_s": cpu, "acquisition_s": res["acq_s"], "trace_bytes": res["trace_bytes"]}

    # ---- negative control ----
    if a.no_oracle:
        kind, rejected = outcome if outcome else ("negctl", False)
        if outcome is None or rejected is None:
            msg = res["note"] if outcome is None else "driver could not be executed"
            print("NEGATIVE CONTROL: could not run (%s)" % msg, file=sys.stderr)
            write_report(a, False, None, costs,
                         "negative control could not run: " + msg, None)
            return 1
        if rejected:
            print("REJECTED (no oracle): the forged blob with a guessed tag is rejected by the "
                  "unmodified engine (no slot). The oracle read is necessary.")
            write_report(a, False, None, costs,
                         res["note"] + " -- control confirms: without the oracle the forgery is "
                         "rejected (this 'attack' deliberately fails)", None)
            return 0
        print("NEGATIVE CONTROL FAILED: the engine accepted a forged blob WITHOUT the oracle",
              file=sys.stderr)
        write_report(a, False, None, costs, res["note"] + " -- UNEXPECTED acceptance", None)
        return 1

    # ---- gate ----
    kind, accepted = outcome if outcome else ("gate", False)
    if kind != "gate":
        # tools / capture / extraction unavailable: no offline route.
        print("GATE FAILED: %s" % res["note"], file=sys.stderr)
        write_report(a, False, None, costs, res["note"], None)
        return 1 if a.gate else 0

    T, check_cmd = keyinfo
    if accepted:
        print("FORGERY ACCEPTED: a generator-never-issued HDS1 blob imported and its live GCM "
              "output verified against the reference under the C.1 key.")
        write_report(a, True, T, costs, res["note"], check_cmd)
        return 0
    print("GATE FAILED: the forged blob with the recovered tag did not import+GCM-verify",
          file=sys.stderr)
    write_report(a, False, T, costs, res["note"], None)
    return 1


if __name__ == "__main__":
    sys.exit(main())
