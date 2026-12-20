#!/usr/bin/env python3
"""BGE attack on the Hades plain-Chow AES-128 decryption root (T1, step 4.3).

Billet-Gilbert-Ech-Chatbi (SAC 2004); the affine-equivalence core is also the
Lepoint-Rivain-De Mulder-Roelse-Preneel (SAC 2013) refinement. Attacker-side,
stdlib only. Works from the extracted tables (hades_tables.py) and the published
format; the runtime/generator sources are not read.

Method (one line per phase; full write-up in README.md):
  Phase 1  Per round column and output byte, recover the output byte encoding up
           to a GF(2)-affine map, via the conjugate translation group
           {Q . (+delta) . Q^-1}: label it as a vector space (+_Q) and pick a
           linear iso to GF(2)^8. After this each output byte is an affine image
           of  sum_r IMC[k][r] . InvS(enc_r^-1(x_r) ^ key_r).
  Recover  For a round whose per-byte input encodings are AFFINE, the S-box-
           stripped function t -> f(InvSbox[t] ^ key) is GF(2)-affine for exactly
           one key byte -> that key byte. Round 1 inputs are affine for state bytes
           0..7 ONLY when they carry no external encoding; the domain encoding E on
           8..15 is a partial external encoding (below). Stage-A internal encodings
           are the identity, so round 2 is affine too (no E).
  Key      Peel one full round key, invert the AES-128 key schedule to the master.

Layer that gives way / that holds:
  - NO external encoding on root bytes 0..7  ->  the 8 key bytes behind them fall
    from round 1 with tables only (pure BGE), no E. BGE always emits an affine-key
    CANDIDATE for those positions, but the candidate equals the key only in this
    case; the tables alone cannot tell whether an external encoding is present, so
    the candidate count is not a verified recovery.
  - A linear external encoding on bytes 0..7 makes the stripped round-0 oracle
    inseparable from the key (the candidate is wrong): BGE's clear-half route then
    recovers 0 of those bytes even though it still emits 8 candidates.
  - The domain encoding E folded onto bytes 8..15 acts as a partial external
    encoding: its per-byte constant is an observational gauge BGE cannot pin from
    the tables, so those 8 bytes need E, carved from the binary's embedded HDSE
    blob (the T3 surface); on the shipped stage-C target this carve does not (yet)
    linearize that half. Only a full 16/16 verified via hds_keycheck is a break:
    Stage A (identity internal encodings) is that break and is the CI gate. The
    authoritative numbers are whatever the attack ctests report in CI, never this
    comment.
"""
import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hades_tables import (Root, SBOX, INVS, SRC, IMC, MC, gf_mul, load_target,  # noqa: E402
                          STAGE_A, STAGE_B, STAGE_C)

MASTER_LEN = 16


# ----------------------------------------------------------------- GF(2) helpers
def _is_linear(g):
    """g: 256-list with g[0]==0. True iff GF(2)-linear."""
    cols = [g[1 << i] for i in range(8)]
    for x in range(256):
        v, xx, i = 0, x, 0
        while xx:
            if xx & 1:
                v ^= cols[i]
            xx >>= 1
            i += 1
        if g[x] != v:
            return False
    return True


def _inv_perm(p):
    q = [0] * 256
    for i, v in enumerate(p):
        q[v] = i
    return q


# -------------------------------------------------------------- BGE phase 1
def recover_lambda(root, r, c, k, v0, v1):
    """Recover lambda_k: a map stripping the round-(r) column-(c) output-byte-(k)
    encoding Q to a GF(2)-affine map (lambda . Q is affine). v0/v1 are the two
    input byte positions varied (0..3)."""
    def col_fn(x, beta):
        xin = [x if i == v0 else (beta if i == v1 else 0) for i in range(4)]
        return root.eval_column(r, c, xin)[k]

    f0 = [col_fn(x, 0) for x in range(256)]
    f0i = _inv_perm(f0)
    # Conjugate translation group {Q.(+delta).Q^-1}, one element per beta.
    perm_for = [None] * 256
    b = 0
    for beta in range(256):
        fb = [col_fn(x, beta) for x in range(256)]
        g = [fb[f0i[y]] for y in range(256)]   # Q . (+delta(beta)) . Q^-1
        perm_for[g[b]] = g
    if any(p is None for p in perm_for):
        raise ValueError("phase1: conjugate group is not regular")

    # (+_Q): v +_Q w = s_v(w) where s_v(b)=v. Build the vector-space coordinates.
    coord = [None] * 256
    coord[b] = 0
    known = [b]
    mbit = 0
    for cand in range(256):
        if coord[cand] is not None:
            continue
        e = 1 << mbit
        mbit += 1
        sv = perm_for[cand]
        for v in list(known):
            nv = sv[v]
            if coord[nv] is None:
                coord[nv] = coord[v] ^ e
                known.append(nv)
        if mbit >= 8:
            break
    if any(cc is None for cc in coord):
        raise ValueError("phase1: span incomplete")
    return coord   # value -> stripped (affine) value


# -------------------------------------------------------------- key-byte oracle
def _affine_key(zarr):
    """zarr[z] = (affine) . InvS(z ^ key). Return the unique key byte making the
    S-box-stripped function GF(2)-affine, or None."""
    for key in range(256):
        g0 = zarr[SBOX[0] ^ key]
        g = [zarr[SBOX[t] ^ key] ^ g0 for t in range(256)]
        if _is_linear(g):
            return key
    return None


# ----------------------------------------------------- per-round recovery
def recover_round1(root, dom):
    """Round 1 -> K'_0 = K_10, position-indexed. Identity bytes (0..7) always;
    E bytes (8..15) only if the domain encoding `dom` is available. Returns
    (list16, n_from_tables_only)."""
    k10 = [None] * 16
    ident = 0
    for c in range(4):
        lam0 = recover_lambda(root, 0, c, 0, 0, 1)
        for rr in range(4):
            pos = SRC[rr + 4 * c]
            base = [lam0[root.eval_column(0, c, [x if i == rr else 0 for i in range(4)])[0]]
                    for x in range(256)]
            if pos < 8:
                zarr = base
                ident += 1
            elif dom is not None:
                zarr = [None] * 256
                for x in range(256):
                    zarr[dom.dec(pos - 8, x)] = base[x]
            else:
                continue
            k10[pos] = _affine_key(zarr)
    return k10, ident


def recover_round2(root):
    """Stage-A only: round 2 has identity internal encodings, so inputs are clear.
    Returns K'_1 position-indexed (all 16, tables only)."""
    kp1 = [None] * 16
    for c in range(4):
        lam0 = recover_lambda(root, 1, c, 0, 0, 1)
        for rr in range(4):
            pos = SRC[rr + 4 * c]
            zarr = [lam0[root.eval_column(1, c, [x if i == rr else 0 for i in range(4)])[0]]
                    for x in range(256)]
            kp1[pos] = _affine_key(zarr)
    return kp1


# ----------------------------------------------------- AES-128 key schedule inverse
def _invert_schedule(rk16, rnd):
    """rk16[k+4c] = w[4*rnd+c][k] (a full round key). Reverse to the master key."""
    w = {4 * rnd + c: [rk16[k + 4 * c] for k in range(4)] for c in range(4)}
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]
    for i in range(4 * rnd + 3, 3, -1):
        if i % 4 == 0:
            t = w[i - 1][1:] + w[i - 1][:1]
            t = [SBOX[x] for x in t]
            t[0] ^= rcon[i // 4 - 1]
            w[i - 4] = [w[i][j] ^ t[j] for j in range(4)]
        else:
            w[i - 4] = [w[i][j] ^ w[i - 1][j] for j in range(4)]
    return bytes(w[c][k] for c in range(4) for k in range(4))


def _mixcolumns(rk16):
    out = [0] * 16
    for c in range(4):
        col = [rk16[k + 4 * c] for k in range(4)]
        for k in range(4):
            out[k + 4 * c] = (gf_mul(MC[k][0], col[0]) ^ gf_mul(MC[k][1], col[1])
                              ^ gf_mul(MC[k][2], col[2]) ^ gf_mul(MC[k][3], col[3]))
    return out


# ----------------------------------------------------- full attack
def run_bge(path):
    """Extract + BGE. Returns a dict with the candidate master key (hex or None),
    timings, stage, and the tables-only byte count."""
    t0 = time.time()
    root, stage, dom = load_target(path)
    t_extract = time.time() - t0

    t1 = time.time()
    note_bits = []
    if stage == STAGE_A:
        kp1 = recover_round2(root)
        tables_only = sum(b is not None for b in kp1)
        master = None
        if all(b is not None for b in kp1):
            k9 = _mixcolumns(kp1)          # K'_1 = InvMixColumns(K_9) -> K_9
            master = _invert_schedule(k9, 9)
        note_bits.append("stage A (identity internal encodings): round 2 is clear, "
                         "16/16 key bytes from the tables alone")
    else:
        k10, ident = recover_round1(root, dom)
        tables_only = ident
        got = sum(b is not None for b in k10)
        master = _invert_schedule(k10, 10) if got == 16 else None
        note_bits.append("stage %s: round 1 gives %d/16 affine-key CANDIDATES for state "
                         "bytes 0..7 from the tables alone -- they equal the key only when "
                         "those bytes carry no external encoding, which the tables alone "
                         "cannot confirm; verified recovery is the hds_keycheck master "
                         "result below"
                         % ("C" if stage == STAGE_C else "B", ident))
        if dom is not None and got > ident:
            note_bits.append("domain encoding E carved from the binary (HDSE) resolved "
                             "%d of the E-folded bytes (8..15): %d/16 total"
                             % (got - ident, got))
        elif dom is not None:
            note_bits.append("domain encoding E carved from the binary (HDSE) did not "
                             "linearize the E-folded half (bytes 8..15): %d/16 total" % got)
        else:
            note_bits.append("no embedded HDSE found: the E-folded half (8 bytes) "
                             "is not recoverable from the tables alone")
    t_bge = time.time() - t1

    return {
        "stage": stage,
        "master": master.hex() if master else None,
        "tables_only_bytes": tables_only,
        "extract_s": round(t_extract, 3),
        "bge_wall_s": round(t_bge, 3),
        "note": "; ".join(note_bits),
    }


# ----------------------------------------------------- orchestration / report
def main():
    ap = argparse.ArgumentParser(description="BGE on the Hades Chow root (T1)")
    ap.add_argument("--library", required=True, help="target .so (or .hdsr) to attack")
    ap.add_argument("--keycheck", required=True, help="hds_keycheck binary")
    ap.add_argument("--report-py", help="attacks/common/report.py (write a JSON report)")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--gate", action="store_true",
                    help="exit non-zero if the master key is not recovered")
    a = ap.parse_args()

    cpu0 = time.process_time()
    res = run_bge(a.library)
    cpu = round(time.process_time() - cpu0, 3)

    cand = res["master"]
    print("[bge] stage=%s extract=%.3fs bge=%.3fs cpu=%.3fs tables-only candidates=%d"
          % ({1: "A", 2: "B", 3: "C"}.get(res["stage"], "?"),
             res["extract_s"], res["bge_wall_s"], cpu, res["tables_only_bytes"]))
    print("[bge] note:", res["note"])
    print("[bge] candidate master key:", cand if cand else "(none - key not fully recovered)")

    # Success is CHECKED by hds_keycheck, never self-reported.
    recovered = False
    if cand:
        kc = subprocess.run([a.keycheck, "root_c1", cand], capture_output=True, text=True)
        sys.stdout.write(kc.stdout)
        sys.stderr.write(kc.stderr)
        recovered = kc.returncode == 0

    if a.report_py and a.out:
        cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T1",
               "--attack", "BGE", "--library", a.library,
               "--code-seed", a.code_seed, "--build-type", a.build_type,
               "--budget", "cpu_s=%d" % a.budget_cpu_s,
               "--cost", "extract_s=%s" % res["extract_s"],
               "--cost", "bge_wall_s=%s" % res["bge_wall_s"],
               "--cost", "bge_cpu_s=%s" % cpu,
               "--cost", "tables_only_bytes=%d" % res["tables_only_bytes"],
               "--note", res["note"]]
        if a.tools_env:
            cmd += ["--tools-env", a.tools_env]
        if cand:
            cmd += ["--check-cmd", "%s root_c1 {candidate}" % a.keycheck, "--candidate", cand]
        subprocess.run(cmd, check=True)

    if a.gate and not recovered:
        print("[bge] GATE FAILED: master key not recovered", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
