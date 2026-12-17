#!/usr/bin/env python3
"""Offline regression for the order-1 analysis of dca.py: no tracer, no library.

Builds clear synthetic traces for the published example key k_A1 (FIPS-197 Appendix A.1) with the
same IVs as the gate: the round-1 S-box outputs and MixColumns outputs on the DATA channel, and the
low byte of the S-box load address on the ADDRESS channel. The low byte of the table base is swept,
because near 0x80 the address channel also gives +1.0 to the wrong guess k ^ 0x80. Every recovered
key is judged by hds_keycheck. --no-tie-rule is the negative control: it must miss the key."""
import argparse
import os
import random
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dca  # noqa: E402

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # EXAMPLE key, FIPS-197 Appendix A.1
BASES = (0x00, 0x40, 0x70, 0x74, 0x78, 0x7C, 0x80, 0x84, 0x88, 0x8C, 0x94, 0xC0)
TRACES = 48


def data_columns(inputs):
    sbox = [[dca.SBOX[x[p] ^ KEY[p]] for p in range(16)] for x in inputs]
    cols = [[s[p] for s in sbox] for p in dca.VARY_POS]
    for col in range(4):
        idx = dca._column_inputs(col)
        for row in range(4):
            out = []
            for s in sbox:
                o = 0
                for r in range(4):
                    o ^= dca.gf_mul(dca.MC[row][r], s[idx[r]])
                out.append(o)
            cols.append(out)
    return cols


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keycheck", required=True, help="hds_keycheck binary")
    ap.add_argument("--no-tie-rule", action="store_true", help="negative control")
    a = ap.parse_args()
    if a.no_tie_rule:
        dca.TIE_EPS = 0.0

    rng = random.Random(0x4D5CA)  # the gate's IV seed (dca.run)
    inputs = [dca.counter_block(bytes(rng.randrange(256) for _ in range(12)))
              for _ in range(TRACES)]
    data = dca._prep_cols(data_columns(inputs))
    failed = []
    for base in BASES:
        addr = dca._prep_cols([[((x[p] ^ KEY[p]) + base) & 0xFF for x in inputs]
                               for p in dca.VARY_POS])
        vary = dca.recover_varying(inputs, data, addr)
        fixed = dca.recover_fixed(inputs, data, {p: v[0] for p, v in vary.items()})
        key = dca.assemble_master(vary, fixed).hex()
        kc = subprocess.run([a.keycheck, "wk_a1", key], capture_output=True, text=True)
        print("table base 0x%02x: %s %s" % (base, key, kc.stdout.strip()))
        if kc.returncode != 0:
            failed.append("0x%02x" % base)
    if failed:
        print("SELFTEST FAILED: key missed at table base %s" % ", ".join(failed))
        return 1
    print("SELFTEST OK: key recovered at all %d table bases" % len(BASES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
