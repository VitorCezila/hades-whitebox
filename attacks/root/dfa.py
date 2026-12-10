#!/usr/bin/env python3
"""DFA on the Hades plain-Chow AES-128 decryption root (T1, step 4.4).

Differential Fault Analysis via the JeanGrey/phoenixAES solver of the published AES
DFA (Piret-Quisquater, CHES 2003; Tunstall-Mukhopadhyay-Ali, 2011). Attacker-side,
stdlib only (phoenixAES is the one pinned external tool, invoked never vendored).
Works from the compiled library and the published format (hades_tables.py,
docs/chow-math.md, docs/table-format.md); runtime/ and generator/ are not read.

The root is the AES-128 INVERSE cipher (decryption), run by `unwrap` (AES-KW). It is
written as the equivalent inverse cipher (chow-math section 3-4): nine Tyi rounds
(InvShiftRows, +k_hat, InvSubBytes, InvMixColumns) then the final T10 round
(InvShiftRows, +k_hat_9, InvSubBytes, +K'_10), whose last key add K'_10 = K_0 is the
master itself. So a last-round DFA on this decryption recovers the master directly
(phoenixAES encrypt=False); the key schedule inverts any round-key convention.

Fault model
  phoenixAES wants a one-byte fault at the input of the second-to-last round that
  diffuses through exactly one (Inv)MixColumns into four output bytes. Here that is
  the state entering the last Tyi round (round 9, 0-based r=8): one byte there feeds
  one InvMixColumns, spreading to four bytes of the round-9 output, which the
  byte-wise T10 maps to four output bytes. This is a transient one-byte STATE fault,
  injected while executing the EXTRACTED root -- the table-level analogue of
  patching a copy of the .so so one state byte is corrupted in one round. (A
  persistent table-entry flip, the step-3.5 tamper mechanism, faults every block
  that hits that entry and does not give a clean single-byte differential, so the
  standard DFA model uses the transient state fault.)

What the live interface exposes. The driver's `unwrap` returns a key handle or the
  1-bit AES-KW integrity verdict (ok / INVALID_BLOB), never the root's plaintext
  (keys are opaque, key-domain section 2 decision 2). phoenixAES needs byte-level
  faulty outputs, so the live .so yields no differential to analyse; the mountable
  DFA reads the faulty plaintext by re-executing the extracted root, which is what a
  white-box fault attack does (it owns the computation).

Layer that gives way / that holds (authoritative numbers come from CI):
  - No-MixColumns output (T10) bytes 0..7 are clear -> the last-round DFA pulls the
    master bytes behind them.
  - Domain encoding E on T10 bytes 8..15 (key-domain section 4), masked in the
    sealed binary: without a decodable E only 8 of 16 output bytes are clear, and
    phoenixAES cannot close the other columns. The full key needs E (step 4.6). This
    is the structural reason DFA stalls here, and it bounds the stage-A gate too
    (see README): the gate recovers only if E is carvable from the control.
"""
import argparse
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hades_tables import SBOX, SRC, load_target  # noqa: E402
from bge import _invert_schedule  # noqa: E402  (same attack package)


# ----------------------------------------------------------------- fault injection
def _round(root, r, s):
    ns = [0] * 16
    for c in range(4):
        y = root.eval_column(r, c, [s[SRC[rr + 4 * c]] for rr in range(4)])
        for k in range(4):
            ns[k + 4 * c] = y[k]
    return ns


def decrypt_faulted(root, inp, fault_pos=None, fault_val=0, dom=None):
    """Full root decryption with an optional transient one-byte fault injected into
    the state entering the last Tyi round (round 9, 0-based r=8). Returns the 16-byte
    output; bytes 8..15 are decoded through the carved domain encoding E when `dom`
    is given, else left as E(plaintext)."""
    s = list(inp)
    for r in range(8):                 # Tyi rounds 1..8 (processing)
        s = _round(root, r, s)
    if fault_pos is not None:
        s[fault_pos] ^= fault_val      # fault at the input of round 9
    s = _round(root, 8, s)             # round 9: the last InvMixColumns
    out = [root.t10(j, s[SRC[j]]) for j in range(16)]
    if dom is not None:
        for j in range(8, 16):
            out[j] = dom.dec(j - 8, out[j])   # E^-1 -> clear plaintext byte
    return bytes(out)


# ----------------------------------------------------------------- fault campaign
def collect_faults(root, inp, n_faults, dom, rng):
    """Reference output plus up to n_faults faulty outputs for the SAME input (what
    phoenixAES consumes). Returns (ref_bytes, faulty_hex_list, n_effective) where
    n_effective counts faults that changed the output in the clear half 0..7."""
    ref = decrypt_faulted(root, inp, dom=dom)
    faulty, effective = [], 0
    for _ in range(n_faults):
        pos = rng.randrange(16)
        val = rng.randrange(1, 256)
        f = decrypt_faulted(root, inp, pos, val, dom=dom)
        if f == ref:
            continue
        faulty.append(f.hex())
        if any(f[j] != ref[j] for j in range(8)):
            effective += 1
    return ref, faulty, effective


def master_candidates(rk_hex):
    """From a phoenixAES last-round key, the master-key candidates to key-check. The
    recovered round key may be K_0 (this decryption's last add) or K_10 depending on
    the tool's convention; the AES-128 schedule inverts either way."""
    try:
        rk = bytes.fromhex(rk_hex)
    except ValueError:
        return []
    if len(rk) != 16:
        return []
    cands = [rk.hex()]                                   # already the master (K_0)
    for rnd in (10, 9, 1):
        try:
            cands.append(_invert_schedule(list(rk), rnd).hex())
        except Exception:
            pass
    seen, out = set(), []
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def run_phoenix(ref, faulty, tools_dir, workdir):
    """Run JeanGrey/phoenixAES over the fault file (decryption, encrypt=False).
    Returns the recovered last-round key hex, or None. phoenixAES lives at
    <tools_dir>/JeanGrey/phoenixAES (attacks/tools/build-tools.sh)."""
    jg = os.path.join(tools_dir, "JeanGrey", "phoenixAES") if tools_dir else None
    if not (jg and os.path.isdir(jg)):
        return None
    path = os.path.join(workdir, "faults.txt")
    with open(path, "w") as f:
        f.write(ref.hex() + "\n")
        for line in faulty:
            f.write(line + "\n")
    # Run phoenixAES in a child so its import never touches this process; parse its
    # printed last round key (32 hex chars) from stdout.
    code = (
        "import sys; sys.path.insert(0, %r); import phoenixAES\n"
        "k = phoenixAES.crack_file(%r, encrypt=False, verbose=0)\n"
        "print('PHOENIX_KEY=' + (k or ''))\n" % (jg, path)
    )
    try:
        r = subprocess.run([sys.executable, "-I", "-c", code],
                           capture_output=True, text=True, timeout=1200)
    except (subprocess.SubprocessError, OSError):
        return None
    key = None
    for line in (r.stdout or "").splitlines():
        if line.startswith("PHOENIX_KEY="):
            v = line.split("=", 1)[1].strip()
            if len(v) >= 32:
                key = v[-32:]
    return key


# ----------------------------------------------------------------- full attack
def run_dfa(path, budget_faults, tools_dir, keycheck, workdir):
    t0 = time.time()
    root, stage, dom = load_target(path)
    have_e = dom is not None and dom.valid()
    t_extract = time.time() - t0

    rng = random.Random(0xDFA7)   # fixed seed: reproducible, example data only
    inp = bytes(rng.randrange(256) for _ in range(16))

    t1 = time.time()
    ref, faulty, effective = collect_faults(root, inp, budget_faults, dom if have_e else None, rng)
    rk_hex = run_phoenix(ref, faulty, tools_dir, workdir)
    solve_wall = time.time() - t1

    def keychecks(cand):
        r = subprocess.run([keycheck, "root_c1", cand], capture_output=True, text=True)
        return r.returncode == 0

    master = None
    if rk_hex:
        for cand in master_candidates(rk_hex):
            if keychecks(cand):
                master = cand
                break

    if master:
        note = ("stage %s: last-round DFA over %d faulty T10 outputs (one-byte round-9 faults); "
                "phoenixAES peeled the round key, master via the AES-128 key schedule"
                % ({1: "A", 2: "B", 3: "C"}.get(stage, "?"), len(faulty)))
    else:
        reason = ("phoenixAES not available at <tools-dir>/JeanGrey" if rk_hex is None and not tools_dir
                  else ("domain encoding E not carvable from the sealed binary, so only output bytes "
                        "0..7 are clear and phoenixAES cannot close the E-folded columns (step 4.6)"
                        if not have_e else
                        "phoenixAES did not return a key-checked round key within the fault budget"))
        note = ("stage %s: %d faults injected (%d effective in the clear half); no verified master -- %s"
                % ({1: "A", 2: "B", 3: "C"}.get(stage, "?"), len(faulty), effective, reason))

    return {
        "stage": stage,
        "master": master,
        "recovered": master is not None,
        "faults": len(faulty),
        "effective_faults": effective,
        "have_e": have_e,
        "extract_s": round(t_extract, 3),
        "solve_wall_s": round(solve_wall, 3),
        "note": note,
    }


# ----------------------------------------------------------------- orchestration
def main():
    ap = argparse.ArgumentParser(description="DFA on the Hades Chow root (T1)")
    ap.add_argument("--library", required=True, help="target .so (or .hdsr) to attack")
    ap.add_argument("--keycheck", required=True, help="hds_keycheck binary")
    ap.add_argument("--report-py", help="attacks/common/report.py")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--budget-faults", type=int, default=200,
                    help="faulty executions (CI default 200; manual dispatch may raise it)")
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"),
                    help="built SCM tools (build-tools.sh dest): <dir>/JeanGrey/phoenixAES")
    ap.add_argument("--workdir", default=None, help="scratch dir (default: a temp dir)")
    ap.add_argument("--gate", action="store_true",
                    help="exit non-zero if the master key is not recovered")
    a = ap.parse_args()

    workdir = a.workdir
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="hades_dfa_")

    cpu0 = time.process_time()
    res = run_dfa(a.library, a.budget_faults, a.tools_dir, a.keycheck, workdir)
    cpu = round(time.process_time() - cpu0, 3)

    print("[dfa] stage=%s faults=%d effective=%d have_E=%s extract=%.3fs solve=%.3fs cpu=%.3fs"
          % ({1: "A", 2: "B", 3: "C"}.get(res["stage"], "?"), res["faults"],
             res["effective_faults"], res["have_e"], res["extract_s"], res["solve_wall_s"], cpu))
    print("[dfa] note:", res["note"])
    cand = res["master"]
    print("[dfa] candidate master key:", cand if cand else "(none - key not fully recovered)")

    recovered = False
    if cand:
        kc = subprocess.run([a.keycheck, "root_c1", cand], capture_output=True, text=True)
        sys.stdout.write(kc.stdout)
        sys.stderr.write(kc.stderr)
        recovered = kc.returncode == 0

    if a.report_py and a.out:
        cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T1",
               "--attack", "DFA", "--library", a.library,
               "--code-seed", a.code_seed, "--build-type", a.build_type,
               "--budget", "faults=%d" % a.budget_faults,
               "--budget", "cpu_s=%d" % a.budget_cpu_s,
               "--cost", "faults_used=%d" % res["faults"],
               "--cost", "effective_faults=%d" % res["effective_faults"],
               "--cost", "extract_s=%s" % res["extract_s"],
               "--cost", "solve_wall_s=%s" % res["solve_wall_s"],
               "--cost", "solve_cpu_s=%s" % cpu,
               "--note", res["note"]]
        if a.tools_env:
            cmd += ["--tools-env", a.tools_env]
        if cand:
            cmd += ["--check-cmd", "%s root_c1 {candidate}" % a.keycheck, "--candidate", cand]
        subprocess.run(cmd, check=True)

    if a.gate and not recovered:
        print("[dfa] GATE FAILED: master key not recovered", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
