#!/usr/bin/env python3
"""Offline regression for the order-1 analysis of dca.py: no tracer, no library.

Builds clear synthetic traces for the published example key k_A1 (FIPS-197 Appendix A.1) with the
same IVs as the gate: the round-1 S-box outputs and MixColumns outputs on the DATA channel, and the
low byte of the S-box load address on the ADDRESS channel. The low byte of the table base is swept,
because near 0x80 the address channel also gives +1.0 to the wrong guess k ^ 0x80. Every recovered
key is judged by hds_keycheck. --no-tie-rule is the negative control: it must miss the key.

It also checks the ORDER-2 combining math (second_order_recover) on synthetic first-order
Boolean-masked shares: for each varying position the masked S-box output value and its mask
byte are emitted as two sample columns (plus noise columns), and the Hamming-weight
centred-product distinguisher must rank all 12 varying key bytes. This is the tool-free
oracle for the order-2 analysis, mirroring the order-1 base sweep; the live second-order
outcome on the shipped library is measured by the ctests."""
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


ORDER2_TRACES = 400       # a first-order mask needs more traces at order 2 than the clear sweep
ORDER2_NOISE = 40         # extra random columns the POI/pair bounding must see past


def order2_regression(seed=0x4D5CA):
    """Synthetic first-order-masked order-2 recovery: emit (masked S-box output, mask) per varying
    position plus noise columns, variance-sort as reduce_columns would, and require the combining
    CPA to rank all 12 varying bytes. Returns (ok, got, corr_min) with got the correct-byte count."""
    rng = random.Random(seed)
    ivs = [bytes(rng.randrange(256) for _ in range(12)) for _ in range(ORDER2_TRACES)]
    inputs = [dca.counter_block(iv) for iv in ivs]
    cols = []
    for p in dca.VARY_POS:
        masks = [rng.randrange(256) for _ in range(ORDER2_TRACES)]
        share1 = [dca.SBOX[inputs[t][p] ^ KEY[p]] ^ masks[t] for t in range(ORDER2_TRACES)]
        cols.append(share1)
        cols.append(masks[:])
    for _ in range(ORDER2_NOISE):
        cols.append([rng.randrange(256) for _ in range(ORDER2_TRACES)])
    rng.shuffle(cols)
    n = ORDER2_TRACES
    scored = []
    for c in cols:
        if len(set(c)) < 2:
            continue
        m = sum(c) / n
        scored.append((sum((v - m) ** 2 for v in c), c))
    scored.sort(key=lambda x: x[0], reverse=True)
    pool = [c for _, c in scored]
    res = dca.second_order_recover(inputs, pool, max_pairs=80000, cap_poi=400)
    got = sum(1 for p in dca.VARY_POS if res[p][0] == KEY[p])
    corr_min = min(res[p][1] for p in dca.VARY_POS)
    return got == len(dca.VARY_POS), got, corr_min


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
    if not a.no_tie_rule:
        ok2, got2, cmin2 = order2_regression()
        print("order-2 combining: %d/%d varying bytes ranked (min abscorr %.3f)"
              % (got2, len(dca.VARY_POS), cmin2))
        if not ok2:
            print("SELFTEST FAILED: order-2 combining missed %d varying byte(s)"
                  % (len(dca.VARY_POS) - got2))
            return 1
    print("SELFTEST OK: key recovered at all %d table bases; order-2 combining ranked all "
          "%d varying bytes" % (len(BASES), len(dca.VARY_POS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
