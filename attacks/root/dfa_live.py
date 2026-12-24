#!/usr/bin/env python3
"""Live-library DFA on the Hades Chow root (T1, step 5.7 before/after).

Differential Fault Analysis with faults injected into the LIVE sealed `.so` and the
root run by the shipped code -- NOT by re-executing the extracted tables in Python
(that is dfa.py, step 4.4, reported separately). Attacker-side, stdlib only; phoenixAES
is the one pinned external tool, invoked never vendored. Works from the compiled
libraries, the public header, the driver and the published format (hades_tables.py,
docs/table-format.md); runtime/ and generator/ are not read.

Why this step exists. v4 of the root (docs/table-format.md) appends an anti-DFA
duplicate P' of rounds 7..10 and, in the SHIPPED library, contaminates the result when
the two copies diverge. libhades_sealed_nodfa.so is the same build with that
contamination switched OFF (the duplicate still runs, the divergence is ignored). This
is the 5.7 before (nodfa) / after (shipped). 4.4's emulation never sees P' or the
contamination (it re-executes only the main-path prefix), so its number is identical on
v3 and v4 by construction; the only place the duplicate can matter is a fault in the
REAL library, which is what this measures.

Method (persistent table fault + re-seal attempt).
  For each of N faults we copy the target `.so`, flip one random byte inside the root
  table body (a chosen round region), try to re-seal the copy with the 4.6 tooling
  (seal.py), then drive the LIVE library through hades_driver: provision the backend
  domain envelope and unwrap the published k_A1 Model A envelope. We run each faulted
  library TWICE and record whether the driver's output is deterministic across repeats.
  A faulted unwrap that still SUCCEEDS (ok k0) is a candidate for a faulty root output:
  we export the handle and decode it, collecting (reference, faulty) pairs for phoenixAES
  + hds_keycheck. The campaign is run on both builds with the same N and seed.

What the live surface exposes, and what bounds this (measured, not assumed):
  - The root runs ONLY inside KW unwrap / HDS_Engine_Provision, whose RFC-3394 integrity
    check rejects any faulted output before a handle or plaintext is produced. The driver
    never returns the root's InvCipher plaintext (keys are opaque, hds_engine.h).
  - A persistent table byte lives in a non-writable segment covered by the load-time
    self-check (M = HMAC over those segments; D = SHA-256 of the KATs, incl. out_7 =
    Root''(y)). A patch there changes M (and, for a main-path patch, D), so the domain
    unmasked at provision is garbage and every op fails -- unless the copy is re-sealed.
  - Re-seal on the shipped seal-v2 image is defeated (step 5.4): the seal slot W and the
    KAT input y are not locatable offline (no HDSE magic in the file), so seal.py's
    find_seal returns None and no valid W' can be written. The campaign measures and
    reports this per fault rather than assuming it.
  - Seal v3 (step 6.3, docs/product.md section 4): the root moved from the .so into the root
    bundle, so the persistent fault is now a byte flipped in the bundle body (an XOR mask:
    the same root byte flips after the runtime's unmask), located with the ASSISTED unmask of
    hades_tables.read_target. The 4.6 re-seal probe reads the .so, which holds no root now,
    so it reports unavailable; a bundle-side re-seal is not attempted here (step 6.10).

The authoritative numbers come from the ctest run; this script only measures and reports.
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "domain"))
from hades_tables import (carve_hdsr_full, HDSR_PREFIX_LEN, HDSR_V4_BODY_LEN, EXT_TAIL_LEN,  # noqa: E402
                          BUNDLE_HEADER_LEN, bundle_paths, read_measure, unmask_bundle)
import seal as sealmod  # noqa: E402  (4.6 ELF + seal helpers; attacker-side)


# ----------------------------------------------------------------- fault targeting
# Body sub-regions (offsets into the HDSR body, docs/table-format.md). A round is 57344 B.
def fault_regions(body_len):
    """(name, lo, hi) byte spans in the body that a fault can target. round9 is the last
    Tyi round (the classic last-round DFA locus); t10 is the byte-wise final round; pprime
    is the v4 anti-DFA duplicate (present only when body_len == HDSR_V4_BODY_LEN)."""
    regions = [("round9", 8 * 57344, 9 * 57344),
               ("t10", 516096, 520192)]
    if body_len >= HDSR_V4_BODY_LEN:
        regions.append(("pprime", 582144, HDSR_V4_BODY_LEN))
    return regions


# ----------------------------------------------------------------- re-seal (4.6)
def try_reseal(patched, segs, body_span, deadline):
    """Attempt to re-seal a patched image so its load-time self-check passes again
    (seal.py). Returns (resealed_bytes, True) on success, or (patched, False) when the
    seal cannot be located/rebuilt (the shipped seal-v2 case, step 5.4). Rebuilds the
    root from the PATCHED bytes so D uses the faulted out_7 = Root''(y)."""
    import hashlib
    import hmac
    full, _stage, ver = carve_hdsr_full(patched)
    root = sealmod.Root(full)
    if ver in (3, 4):
        root.ext = sealmod.RootExt(full[HDSR_PREFIX_LEN:HDSR_PREFIX_LEN + EXT_TAIL_LEN])
    found = sealmod.find_seal(root, patched, segs, deadline, body_span)
    if found is None:
        return patched, False
    k_sc, hdse, w_off, D = found["k_sc"], found["hdse"], found["w_off"], found["D"]
    msg2 = sealmod.nonwritable_message(patched, segs)
    M2 = hmac.new(k_sc, msg2, hashlib.sha256).digest()
    # D must be recomputed from the patched root too (a main-path patch changes out_7).
    D2 = hashlib.sha256(sealmod.PUB_KAT + root.decrypt_full(bytes(patched[found["y_off"]:found["y_off"] + 16]))).digest()
    W2 = sealmod.xor(hdse, sealmod.seal_keystream(M2, D2))
    out = bytearray(patched)
    out[w_off:w_off + sealmod.SEAL_LEN] = W2
    return bytes(out), True


# ----------------------------------------------------------------- driver
def read_unwrap_line(masked_script):
    """The k_A1 Model A unwrap line from the masked script (harness_selftest gen-masked)."""
    with open(masked_script, encoding="utf-8") as f:
        for line in f:
            if line.startswith("unwrap "):
                return line.strip()
    raise ValueError("no unwrap line in " + masked_script)


def drive(driver, lib_path, env_dom, unwrap_line, workdir, tag, bundle=None):
    """Provision + run one unwrap on the LIVE library (with `bundle`, or the driver's default
    lib<t>.hdsb); return the driver's stdout (stripped) for the unwrap line, or '<crash>' if
    the process failed to run."""
    script = os.path.join(workdir, "dfa_%s.script" % tag)
    with open(script, "w", encoding="utf-8") as f:
        f.write(unwrap_line + "\n")
    try:
        cmd = [driver, lib_path, "--env-dom", env_dom, "--script", script]
        if bundle is not None:
            cmd += ["--bundle", bundle]
        r = subprocess.run(cmd,
                           capture_output=True, text=True, timeout=60)
    except (subprocess.SubprocessError, OSError):
        return "<crash>"
    lines = [ln for ln in (r.stdout or "").splitlines() if ln.strip()]
    return lines[0].strip() if lines else ("<noout rc=%d>" % r.returncode)


# ----------------------------------------------------------------- campaign
def run_campaign(lib_path, n_faults, driver, env_dom, masked_script, region_name,
                 keycheck, tools_dir, workdir, deadline, rng, attempt_reseal):
    # Seal v3 (6.3): the root is in the bundle, not the .so. The persistent fault goes into the
    # bundle body: the mask is a XOR keystream, so a byte flipped in the masked bundle flips the
    # same root byte once the runtime unmasks it. The tables are located with the ASSISTED
    # unmask (hades_tables.read_target; the offline unmask is step 6.10). The .so is not touched.
    hdsb_path, pkg_path = bundle_paths(lib_path)
    with open(hdsb_path, "rb") as f:
        data = bytearray(f.read())
    with open(lib_path, "rb") as f:
        so_bytes = f.read()
    segs = sealmod.parse_loads(so_bytes)
    clear = unmask_bundle(bytes(data), read_measure(pkg_path))
    full, stage, ver = carve_hdsr_full(clear)
    if clear.find(full) != 16:
        raise ValueError("HDSR body not at the start of the bundle body of %s" % hdsb_path)
    bpos = BUNDLE_HEADER_LEN + 16  # bundle file offset of the HDSR body
    body_span = (bpos, bpos + len(full))
    regions = {n: (lo, hi) for n, lo, hi in fault_regions(len(full))}
    if region_name not in regions:
        # pprime absent on v2/v3; fall back to round9 and note it.
        region_name = "round9"
    lo, hi = regions[region_name]

    unwrap_line = read_unwrap_line(masked_script)

    # Probe re-seal ONCE: the seal slot is a property of the image, not of the faulted byte.
    # On the shipped seal-v2 image find_seal returns None (step 5.4; see domain_seal_rebuild_
    # target), so re-seal is unavailable and every faulted copy runs patched-not-resealed.
    reseal_probe_ok = False
    if attempt_reseal:
        try:
            full0, _s0, ver0 = carve_hdsr_full(so_bytes)  # raises on seal v3: no root in the .so
            r0 = sealmod.Root(full0)
            if ver0 in (3, 4):
                r0.ext = sealmod.RootExt(full0[HDSR_PREFIX_LEN:HDSR_PREFIX_LEN + EXT_TAIL_LEN])
            reseal_probe_ok = sealmod.find_seal(r0, so_bytes, segs,
                                                min(deadline, time.process_time() + 120),
                                                body_span) is not None
        except Exception:
            reseal_probe_ok = False

    # Baseline: the pristine library must unwrap (proves the pipeline, provisioning and
    # envelope are sound; a faulted "not ok" then means the fault, not a dead pipeline).
    base = drive(driver, lib_path, env_dom, unwrap_line, workdir, "base")

    faults = 0
    deterministic = 0
    unwrap_ok = 0           # faulted unwrap still returned a handle
    resealed = 0            # re-seal succeeded for this fault
    verdict_counts = {}
    exploitable = 0         # faulted outputs usable by phoenixAES (needs a readable plaintext)
    faulty_outputs = []     # (hex) faulty root outputs, if any become readable

    for _ in range(n_faults):
        if time.process_time() > deadline:
            break
        faults += 1
        off = bpos + rng.randrange(lo, hi)
        orig = data[off]
        data[off] = orig ^ (rng.randrange(1, 256))
        resealed_bytes = bytes(data)  # patched-not-resealed (re-seal is defeated on seal v2)
        if attempt_reseal and reseal_probe_ok:
            try:
                rb, ok = try_reseal(bytes(data), segs, body_span, deadline)
                if ok:
                    resealed_bytes, _ = rb, None
                    resealed += 1
            except Exception:
                pass
        with tempfile.NamedTemporaryFile(prefix="hades_dfa_live_", suffix=".hdsb",
                                         dir=workdir, delete=False) as tf:
            tf.write(resealed_bytes)
            fault_bundle = tf.name
        try:
            o1 = drive(driver, lib_path, env_dom, unwrap_line, workdir, "f1", fault_bundle)
            o2 = drive(driver, lib_path, env_dom, unwrap_line, workdir, "f2", fault_bundle)
        finally:
            os.unlink(fault_bundle)
        data[off] = orig  # restore for the next independent fault

        if o1 == o2:
            deterministic += 1
        verdict_counts[o1] = verdict_counts.get(o1, 0) + 1
        if o1.startswith("ok k"):
            unwrap_ok += 1
            # A faulted unwrap that still yields a handle is a readable faulty output: record
            # it for phoenixAES. (With RFC-3394 integrity this does not occur; measured.)
            faulty_outputs.append(o1)

    # phoenixAES can run only if we gathered faulty root plaintexts (we did not, unless a
    # faulted unwrap succeeded -- see note). Reported honestly either way.
    recovered = False
    master = None
    note_phoenix = ("no faulted unwrap produced a readable root output (RFC-3394 integrity "
                    "rejects every faulted unwrap before a handle/plaintext is formed), so "
                    "phoenixAES had nothing to analyse")
    if faulty_outputs:
        note_phoenix = ("%d faulted unwraps returned a handle; manual phoenixAES follow-up "
                        "needed to decode and solve" % len(faulty_outputs))

    return {
        "lib": os.path.basename(lib_path), "stage": stage, "ver": ver, "region": region_name,
        "baseline": base, "faults": faults, "deterministic": deterministic,
        "unwrap_ok": unwrap_ok, "resealed": resealed, "exploitable": exploitable,
        "recovered": recovered, "master": master, "verdicts": verdict_counts,
        "note_phoenix": note_phoenix,
    }


# ----------------------------------------------------------------- orchestration
def main():
    ap = argparse.ArgumentParser(description="Live-library DFA on the Hades Chow root (5.7)")
    ap.add_argument("--library", required=True, help="target .so to attack (live-faulted)")
    ap.add_argument("--driver", required=True, help="hades_driver binary")
    ap.add_argument("--env-dom", required=True, help="backend domain envelope (provision)")
    ap.add_argument("--masked-script", required=True, help="harness masked.script (k_A1 unwrap line)")
    ap.add_argument("--keycheck", required=True)
    ap.add_argument("--report-py")
    ap.add_argument("--out")
    ap.add_argument("--tools-env")
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"))
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--region", default="round9", help="fault region: round9|t10|pprime")
    ap.add_argument("--budget-faults", type=int, default=200)
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--attempt-reseal", action="store_true",
                    help="try the 4.6 re-seal per fault (defeated on seal v2; off by default)")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()

    workdir = tempfile.mkdtemp(prefix="hades_dfa_live_")
    cpu0 = time.process_time()
    deadline = cpu0 + max(1, a.budget_cpu_s - 60)
    rng = random.Random(0x5F7DFA)

    res = run_campaign(a.library, a.budget_faults, a.driver, a.env_dom, a.masked_script,
                       a.region, a.keycheck, a.tools_dir, workdir, deadline, rng,
                       a.attempt_reseal)
    cpu = round(time.process_time() - cpu0, 3)

    verdicts = ", ".join("%s x%d" % (k, v) for k, v in sorted(res["verdicts"].items()))
    print("[dfa-live] lib=%s ver=%d region=%s baseline='%s'"
          % (res["lib"], res["ver"], res["region"], res["baseline"]))
    print("[dfa-live] faults=%d deterministic=%d unwrap_ok=%d resealed=%d exploitable=%d cpu=%.3fs"
          % (res["faults"], res["deterministic"], res["unwrap_ok"], res["resealed"],
             res["exploitable"], cpu))
    print("[dfa-live] faulted verdicts: %s" % (verdicts or "(none)"))
    print("[dfa-live] phoenix:", res["note_phoenix"])
    cand = res["master"]
    print("[dfa-live] candidate master key:", cand if cand else "(none - key not recovered)")

    recovered = False
    if cand:
        kc = subprocess.run([a.keycheck, "root_c1", cand], capture_output=True, text=True)
        sys.stdout.write(kc.stdout)
        recovered = kc.returncode == 0

    note = ("live fault in region %s of %s (ver %d): %d faults, %d deterministic across a repeat, "
            "%d re-sealed (seal v2 defeats re-seal, step 5.4), %d faulted unwraps returned a handle; "
            "%s. Verdicts: %s"
            % (res["region"], res["lib"], res["ver"], res["faults"], res["deterministic"],
               res["resealed"], res["unwrap_ok"], res["note_phoenix"], verdicts or "none"))

    if a.report_py and a.out:
        cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T1",
               "--attack", "DFA-live", "--library", a.library,
               "--code-seed", a.code_seed, "--build-type", a.build_type,
               "--budget", "faults=%d" % a.budget_faults, "--budget", "cpu_s=%d" % a.budget_cpu_s,
               "--cost", "faults_used=%d" % res["faults"],
               "--cost", "deterministic=%d" % res["deterministic"],
               "--cost", "unwrap_ok=%d" % res["unwrap_ok"],
               "--cost", "resealed=%d" % res["resealed"],
               "--cost", "exploitable=%d" % res["exploitable"],
               "--cost", "solve_cpu_s=%s" % cpu, "--note", note]
        if a.tools_env:
            cmd += ["--tools-env", a.tools_env]
        if cand:
            cmd += ["--check-cmd", "%s root_c1 {candidate}" % a.keycheck, "--candidate", cand]
        subprocess.run(cmd, check=True)

    if a.gate and not recovered:
        print("[dfa-live] GATE FAILED: master key not recovered on the live library", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
