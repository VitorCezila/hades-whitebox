#!/usr/bin/env python3
"""DCA on the Hades masked working-key AES-GCM core (T2, step 4.5).

Differential Computation Analysis (Bos, Hubain, Michiels, Teuwen, CHES 2016) against the
first-order Boolean-masked AES-128 core that runs over the domain-encoded working key
e-hat (key-domain.md section 5). Attacker-side, stdlib-only Python 3; the pinned
Side-Channel Marvels tools (TracerGrind + texttrace) are invoked as subprocesses, never
vendored. The attack reads only the PUBLIC interface: the compiled .so, the target driver
(attacks/common/driver.c) and the published docs. It does NOT read runtime/ or generator/.

Why there is no offline table route (unlike the root, 4.3/4.4)
  The masked core draws fresh mask pairs and recomputes the S-box table at runtime
  (key-domain.md section 5.2): there is nothing static to extract. Every trace must come
  from a LIVE execution captured under TracerGrind. If the pinned tools or the driver are
  not present there is no recovery path and the attack degrades to tools-unavailable.

Acquisition (vertical, one AES call per process, chosen known input)
  GCM keystream/tag blocks are AES_k over counter blocks (SP 800-38D section 6.5). For a
  96-bit IV, J0 = IV || 0x00000001 and the tag folds in CIPH_K(J0) (section 7.1 step 6). A
  decrypt at a chosen IV computes CIPH_K(J0) for the tag compare BEFORE any plaintext is
  released (key-domain.md section 8, verify-then-decrypt); a wrong tag yields no output but
  the forward AES on J0 = IV||00000001 still ran. So a CHOSEN IV gives a known, chosen AES
  input block, even on a wrong-tag decrypt, and even under --test-rng zero (the IV is
  caller-chosen, not an RNG draw). One traced process per IV = one trace with known input.
  Only input bytes 0..11 of the counter block (the IV) vary; bytes 12..15 are the fixed
  0x00000001, so the key is recovered in two phases.

Model (unmasked reference = the zero-mask gate; FIPS-197 section 5.1 forward cipher)
  AES-128 round-key 0 IS the key, so recovering K0 recovers k_A1. The parsed trace samples
  are operand value bytes, so the distinguisher is a SIGNED Pearson against the predicted
  intermediate VALUE (not Hamming weight): on clear data the true guess reproduces the
  intermediate exactly and scores +1.0, while its bitwise complement scores -1.0 and is
  rejected by the sign (the abs-Pearson/Hamming-weight ambiguity that makes g and g^0xff
  indistinguishable).
  - Phase A (varying positions 0..11): round-1 leak = SubBytes(in_p XOR K0_p); the model for
    a guess g is SBOX[in_p XOR g].
  - Phase B (fixed counter positions 12..15): a constant S-box input gives no round-1
    variation, so the key byte is pulled from the round-1 MixColumns OUTPUT, which mixes the
    one fixed S-box byte with three varying ones (FIPS-197 section 5.1.3); the whole output
    column is predictable once Phase A is known. The forward analogue of the root DCA round-2
    chaining (attacks/root/dca.py).

Order 2 (shipped masked target)
  With one mask pair per invocation the first-order leak cancels; the second-order attack maps
  each sample byte to its Hamming weight, combines two samples of the same trace with the centred
  product (Prouff, Rivain, Bevan, Statistical Analysis of Second Order DPA, IEEE Trans. Computers
  2009; the DCA transposition is Bos et al. 2016 section V) and correlates HW(SBOX[in_p XOR g])
  against the combined samples (positions 0..11). To finish within budget at thousands of traces
  rather than time out, it (a) keeps only the highest-variance POIs (the masked shares are
  near-uniform bytes, so they sit at the top), (b) bounds the number of combined pairs, and
  (c) scores all 256 guesses of every column in one Walsh-Hadamard transform (the correlation is
  an XOR-convolution of the model table with the column's per-input-value partial sums), so the
  analysis cost no longer scales with the trace count. Counter positions 12..15 are NOT scored at
  order 2: their first-order byte came from the round-1 MixColumns OUTPUT (phase B), whose masked
  value needs the centred product of two shares of that output byte -- a distinct pair this phase-A
  combining does not form -- so order 2 reports 0..11 and never a full master. A non-recovery
  within budget is a recorded result, never a strength claim (CLAUDE.md section 1).

Authoritative numbers come from CI. The CPA math (order-1 both phases signed value model; order-2
Hamming-weight combining) is validated against synthetic traces by selftest.py; the live capture,
alignment and the masked-target outcome are measured by the ctests in attacks/CMakeLists.txt, the
oracle.
"""
import argparse
import collections
import os
import random
import subprocess
import sys
import time

# -------------------------------------------------------------------- AES tables
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
HW = [bin(i).count("1") for i in range(256)]
# AES MixColumns matrix (FIPS-197 section 5.1.3).
MC = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]


def gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


# The four counter-block positions that stay fixed at 0x00000001 (J0, 96-bit IV).
FIXED_POS = (12, 13, 14, 15)
FIXED_VAL = {12: 0x00, 13: 0x00, 14: 0x00, 15: 0x01}
VARY_POS = tuple(range(12))


def _column_inputs(col):
    # idx[r] = r + 4*((col+r) mod 4): the four input indices feeding round-1 output column
    # col (FIPS-197 ShiftRows then MixColumns).
    return [r + 4 * ((col + r) % 4) for r in range(4)]


# Each fixed position f -> (output column that carries it, the row it lands on after ShiftRows).
FIXED_COL = {12: (3, 0), 13: (2, 1), 14: (1, 2), 15: (0, 3)}


def counter_block(iv12):
    return bytes(iv12) + b"\x00\x00\x00\x01"


# -------------------------------------------------------------------- CPA core
# The distinguisher is accelerated by FOLDING over the 256 possible input-byte values. A key-byte
# guess g only enters a model through table[in_p ^ g], so the Pearson correlation of a sample column
# against ALL 256 guesses is the XOR-correlation of the model table with the per-value partial sums
# of that (centred) column -- evaluated for every guess at once with a Walsh-Hadamard transform
# (O(256 log 256)). The analysis cost is then independent of the trace count n beyond a single
# bucketing pass, which is what lets order 2 run over thousands of traces within budget. The score
# for each (guess, column) is the SAME correlation the earlier per-guess code produced
# (selftest.py is the oracle for both orders).
def _wht(a):
    """In-place fast Walsh-Hadamard transform (unnormalised) of a length-256 sequence."""
    a = list(a)
    h = 1
    while h < 256:
        for i in range(0, 256, h * 2):
            for j in range(i, i + h):
                x = a[j]
                y = a[j + h]
                a[j] = x + y
                a[j + h] = x - y
        h *= 2
    return a


def _xorcorr(tab_w, b):
    """[sum_v tab[v ^ g] * b[v] for g in 0..255] via the WHT (XOR convolution). tab_w is _wht(tab)."""
    B = _wht(b)
    P = [tab_w[i] * B[i] for i in range(256)]
    C = _wht(P)
    inv = 1.0 / 256.0
    return [c * inv for c in C]


IDVAL = list(range(256))                       # the index/value table (identity): model in_p ^ g
_ID_W = _wht(IDVAL)
_IDSQ_W = _wht([v * v for v in IDVAL])
_SBOX_W = _wht(SBOX)                            # the round-1 S-box output value model
_SBOXSQ_W = _wht([v * v for v in SBOX])
HW_SBOX = [HW[SBOX[v]] for v in range(256)]     # Hamming-weight S-box model (order-2 combining)
_HWSBOX_W = _wht(HW_SBOX)
_HWSBOXSQ_W = _wht([v * v for v in HW_SBOX])


def _prep_cols(cols):
    """Centre each sample column once: returns [(centered_list, ss)]."""
    prepped = []
    for col in cols:
        n = len(col)
        m = sum(col) / n
        c = [v - m for v in col]
        ss = sum(v * v for v in c)
        prepped.append((c, ss))
    return prepped


def _counts(byte_seq):
    cnt = [0] * 256
    for v in byte_seq:
        cnt[v] += 1
    return cnt


def _model_ss(tab_w, tabsq_w, cnt, n):
    """ss_model[g] = sum_t (table[in ^ g] - mean)^2 for all g, from the input-value counts. This is
    the exact variance of the per-guess model vector the per-guess code built, computed once per
    (position, table) instead of per guess."""
    s1 = _xorcorr(tab_w, cnt)
    s2 = _xorcorr(tabsq_w, cnt)
    return [s2[g] - s1[g] * s1[g] / n for g in range(256)]


def _bucket(byte_seq, centered):
    """Partial sums S[v] = sum of the centred column over traces whose input byte equals v."""
    S = [0.0] * 256
    for v, x in zip(byte_seq, centered):
        S[v] += x
    return S


def _best_signed(model, prepped):
    """Max SIGNED Pearson of a model vector against every prepared sample column (kept for the unit
    self-test of the math; the folded path above is what the analysis uses). Signed, not abs: on
    clear data the true guess reproduces the intermediate (+1.0) while its complement scores -1.0, so
    the sign breaks the g vs g^0xff ambiguity."""
    n = len(model)
    mm = sum(model) / n
    dm = [v - mm for v in model]
    sm = sum(v * v for v in dm)
    if sm == 0.0:
        return -2.0
    best = -2.0
    for c, ss in prepped:
        if ss == 0.0:
            continue
        cov = 0.0
        for t in range(n):
            cov += dm[t] * c[t]
        corr = cov / ((sm * ss) ** 0.5)
        if corr > best:
            best = corr
    return best


# -------------------------------------------------------------------- phase A / B
# Scores closer than this are a tie: the gap is floating-point rounding, not evidence.
TIE_EPS = 1e-9


def recover_varying(inputs, data_prepped, addr_prepped):
    """Phase A: round-1 CPA for the 12 varying positions, channel-separated. A table-lookup S-box
    leaks on two things: the loaded VALUE (DATA channel) is SBOX[in_p ^ k_p], and the accessed
    ADDRESS low byte (ADDRESS channel) is the table index (in_p ^ k_p up to the base). Each model is
    scored on its OWN channel only: the output model SBOX[in_p ^ g] on DATA columns, the index model
    (in_p ^ g) on ADDRESS columns. This separation is essential: the index model at g=0 equals the
    raw input in_p and would falsely win (+1.0) against any column holding in_p (e.g. an input-byte
    load); scoring it only on address columns (whose input-load addresses are constant and dropped)
    removes that g=0 artifact that pinned position 8 at 0x00.

    A tie goes to the DATA channel, which alone identifies the byte. The ADDRESS channel sees
    (in_p ^ k_p) + (table base & 0xff) mod 256, and adding 0x80 equals XOR 0x80: with a base near
    0x80 the wrong guess k_p ^ 0x80 also scores +1.0 there (selftest.py sweeps the base). Returns
    {pos: (byte, corr, channel)} with channel in {"A-data", "A-addr"}. Folded over input values (the
    per-guess scan became one WHT per column); the scores match the per-guess code exactly."""
    out = {}
    n = len(inputs)
    for p in VARY_POS:
        inb = [inputs[t][p] for t in range(n)]
        cnt = _counts(inb)
        best = {"A-data": (-2.0, 0), "A-addr": (-2.0, 0)}  # channel -> (corr, guess)
        if data_prepped:
            ssm = _model_ss(_SBOX_W, _SBOXSQ_W, cnt, n)
            for c, ss in data_prepped:
                if ss == 0.0:
                    continue
                cov = _xorcorr(_SBOX_W, _bucket(inb, c))  # cov[g] = sum_t SBOX[in^g] c[t]
                for g in range(256):
                    sm = ssm[g]
                    if sm <= 0.0:
                        continue
                    corr = cov[g] / ((sm * ss) ** 0.5)
                    if corr > best["A-data"][0]:
                        best["A-data"] = (corr, g)
        if addr_prepped:
            ssm = _model_ss(_ID_W, _IDSQ_W, cnt, n)
            for c, ss in addr_prepped:
                if ss == 0.0:
                    continue
                cov = _xorcorr(_ID_W, _bucket(inb, c))    # cov[g] = sum_t (in^g) c[t]
                for g in range(256):
                    sm = ssm[g]
                    if sm <= 0.0:
                        continue
                    corr = cov[g] / ((sm * ss) ** 0.5)
                    if corr > best["A-addr"][0]:
                        best["A-addr"] = (corr, g)
        ch = "A-data" if best["A-data"][0] >= best["A-addr"][0] - TIE_EPS else "A-addr"
        out[p] = (best[ch][1], best[ch][0], ch)
    return out


def recover_fixed(inputs, data_prepped, k_vary):
    """Phase B: round-1 MixColumns-output CPA for the 4 fixed counter positions (12..15), using the
    Phase-A key bytes. The fixed byte adds a constant to its column, read out of the MixColumns
    output (DATA channel). Each guess is scored by the SUM of signed correlations over ALL FOUR
    output rows of the affected column (not the max): the true guess must fit every row, which
    sharpens the thin margin that left bytes 13/14 unstable. Returns {pos: (byte, corr, "B")}.

    Folded like phase A: for output row i the predicted byte is base_i[t] XOR c(i,g), where base_i is
    the MixColumns combination of the three KNOWN S-box bytes and c(i,g)=xtime-combo of the fixed
    S-box byte. The per-guess scan over a column is one WHT of the base-value partial sums (the model
    value table is the identity, indexed by base XOR c)."""
    out = {}
    n = len(inputs)
    for f in FIXED_POS:
        colnum, r_f = FIXED_COL[f]
        idx = _column_inputs(colnum)
        # S-box bytes of the three KNOWN inputs feeding this column (r != r_f), per trace.
        sbx = []
        for t in range(n):
            row = [0, 0, 0, 0]
            for r in range(4):
                if r == r_f:
                    continue
                row[r] = SBOX[inputs[t][idx[r]] ^ k_vary[idx[r]]]
            sbx.append(row)
        row_best = [[-9.0] * 256 for _ in range(4)]  # row_best[i][g] = max over data cols
        for i in range(4):
            base = []
            for t in range(n):
                o = 0
                for r in range(4):
                    if r == r_f:
                        continue
                    o ^= gf_mul(MC[i][r], sbx[t][r])
                base.append(o)
            cnt = _counts(base)
            ssm_c = _model_ss(_ID_W, _IDSQ_W, cnt, n)   # indexed by c = base-offset of the guess
            c_of_g = [gf_mul(MC[i][r_f], SBOX[FIXED_VAL[f] ^ g]) for g in range(256)]
            if not data_prepped:
                continue
            for c, ss in data_prepped:
                if ss == 0.0:
                    continue
                cov = _xorcorr(_ID_W, _bucket(base, c))  # cov[c_off] = sum_t (base^c_off) col
                rb = row_best[i]
                for g in range(256):
                    cc = c_of_g[g]
                    sm = ssm_c[cc]
                    if sm <= 0.0:
                        continue
                    corr = cov[cc] / ((sm * ss) ** 0.5)
                    if corr > rb[g]:
                        rb[g] = corr
        best_g, best_c = 0, -9.0
        for g in range(256):
            rs = row_best[0][g] + row_best[1][g] + row_best[2][g] + row_best[3][g]
            if rs > best_c:
                best_c, best_g = rs, g
        out[f] = (best_g, best_c / 4.0, "B")  # mean per-row correlation
    return out


def assemble_master(k_vary, k_fixed):
    key = [None] * 16
    for p, v in k_vary.items():
        key[p] = v[0]
    for p, v in k_fixed.items():
        key[p] = v[0]
    if any(b is None for b in key):
        return None
    return bytes(key)


# -------------------------------------------------------------------- second order
def second_order_recover(inputs, cols, max_pairs, cap_poi):
    """Order-2 combining CPA on the varying positions 0..11 (phase A only), made tractable at
    thousands of traces by two bounds and the WHT fold.

    Points of interest: the sample columns arrive variance-sorted (reduce_columns), so the first
    cap_poi are the most data-dependent -- the masked shares, being near-uniform random bytes, sit
    at the top. Only those are combined. The number of centred-product pairs is then bounded to
    max_pairs by trimming the POI set to keep*(keep-1)/2 <= max_pairs: rather than combine every pair
    of ~2000 columns (the order-2 intractability of 5.2), only the highest-variance POIs are paired.

    Combining (Prouff-Rivain-Bevan, Statistical Analysis of Second Order DPA, IEEE TC 2009; the DCA
    transposition is Bos et al. CHES 2016 section V): each POI byte is mapped to its Hamming weight
    and centred, and a pair is combined by the centred product. The centred product of HW(share1) and
    HW(share2) is linear in HW of the unmasked value, so it correlates with HW(SBOX[in_p ^ g]) (abs
    Pearson -- the combined polarity is negative, so the sign is not fixed). Each combined column is
    streamed (built, scored against all 12 positions via one WHT per position, then discarded), so
    memory stays O(cap_poi * n) regardless of the pair count.

    Returns {pos: (byte, abscorr)} for 0..11. Counter positions 12..15 are NOT scored here: at first
    order they came from the round-1 MixColumns OUTPUT (phase B), whose masked value at second order
    would need the centred product of two shares of that output byte -- a distinct pair of memory
    samples this phase-A combining does not form. They are reported as uncovered, not silently
    dropped; a 0..11-only result is therefore never a full (keycheck-confirmable) master, which is
    why order-2 recovery is only ever claimed through hds_keycheck on a complete key."""
    import math
    n = len(inputs)
    if len(cols) < 2 or n == 0:
        return {}
    poi = cols[:cap_poi]
    keep = len(poi)
    if keep * (keep - 1) // 2 > max_pairs:
        keep = max(2, int((1 + math.sqrt(1 + 8 * max_pairs)) / 2))
    poi = poi[:keep]
    hwc = []
    for col in poi:
        h = [HW[v] for v in col]
        m = sum(h) / n
        hwc.append([v - m for v in h])
    inb = [[inputs[t][p] for t in range(n)] for p in VARY_POS]
    ssmp = [_model_ss(_HWSBOX_W, _HWSBOXSQ_W, _counts(inb[j]), n) for j in range(len(VARY_POS))]
    best = {p: (0, -1.0) for p in VARY_POS}
    npair = 0
    for a in range(keep):
        ca = hwc[a]
        for b in range(a + 1, keep):
            cb = hwc[b]
            prod = [ca[t] * cb[t] for t in range(n)]
            m = sum(prod) / n
            pc = [v - m for v in prod]
            ss = sum(v * v for v in pc)
            if ss == 0.0:
                continue
            npair += 1
            for j, p in enumerate(VARY_POS):
                cov = _xorcorr(_HWSBOX_W, _bucket(inb[j], pc))
                ssm = ssmp[j]
                bg, bc = best[p]
                for g in range(256):
                    sm = ssm[g]
                    if sm <= 0.0:
                        continue
                    corr = abs(cov[g]) / ((sm * ss) ** 0.5)
                    if corr > bc:
                        bc, bg = corr, g
                best[p] = (bg, bc)
    return {p: best[p] for p in VARY_POS}


# -------------------------------------------------------------------- live capture
# Memory-access data bytes keyed into the sample vector. Both reads and writes are kept: the
# masked S-box table recomputation STOREs its outputs and the round transforms LOAD them, so
# the intermediate value appears in both streams; a table-based AES is control-flow oblivious,
# so the count of [M] records is constant across inputs and the vectors align by position.
MODES = ("R", "W")


def _tool(tools_dir, *parts):
    return os.path.join(tools_dir, *parts) if tools_dir else None


def read_unwrap_line(masked_script):
    """The unwrap KW_C1(H || k_A1) line from masked.script (creates k0)."""
    try:
        with open(masked_script) as f:
            for line in f:
                if line.startswith("unwrap "):
                    return line.strip()
    except OSError:
        return None
    return None


def _parse_m(line):
    """Parse one [M] memory record -> (ins_addr, mode, data_hex) or None. Format:
      [M] EXEC_ID: .. INS_ADDRESS: <hex> START_ADDRESS: <hex> LENGTH: <d> MODE: R|W DATA: <hexbytes>"""
    parts = line.split()
    try:
        exec_id = parts[parts.index("EXEC_ID:") + 1]
        ins = parts[parts.index("INS_ADDRESS:") + 1]
        start = parts[parts.index("START_ADDRESS:") + 1]
        mode = parts[parts.index("MODE:") + 1]
        data = parts[parts.index("DATA:") + 1]
    except (ValueError, IndexError):
        return None
    return exec_id, ins, start, mode, data


_CH_ADDR0 = 100  # channel tag for START_ADDRESS low byte (data channels are the byte offset)


def _m_ins(line):
    """The INS_ADDRESS integer of an [M] record, or None. Used to find the per-decrypt period when
    splitting a batched trace; the sample parsing is still done by _index_trace."""
    parts = line.split()
    try:
        return int(parts[parts.index("INS_ADDRESS:") + 1], 16)
    except (ValueError, IndexError):
        return None


def _detect_period(ins, window=120000, min_occ=3, min_gap=256, tol=50):
    """The per-decrypt record period rpd of a batched masked-core trace, or None.

    Each `decrypt` runs the identical control-flow-oblivious sequence (that obliviousness is what
    makes the core attackable at all), so the reversed [M] stream is periodic with period rpd over
    the decrypt region at the end. EXEC_ID gives no boundary (the driver's between-line loop runs
    outside the filtered library and does not advance it), so the period is read from the code
    itself: instructions whose occurrences are evenly spaced (gap variation < tol, gap > min_gap, to
    skip tight intra-round loops) vote for their spacing, and the winning spacing is the one the
    stream actually autocorrelates at -- the block period, not a round sub-period. Measured on the
    zero-mask build, the block period beats every round-length candidate on autocorrelation
    (docs/attacks.md as built in 5.2)."""
    import statistics  # noqa: F401 (kept for parity; median via sorted below to avoid float)
    W = min(window, len(ins))
    pos = {}
    for i in range(W):
        pos.setdefault(ins[i], []).append(i)
    votes = {}
    for ps in pos.values():
        if len(ps) < min_occ:
            continue
        d = [ps[j + 1] - ps[j] for j in range(len(ps) - 1)]
        if max(d) - min(d) < tol and min(d) > min_gap:
            g = round(sum(d) / len(d))
            votes[g] = votes.get(g, 0) + 1
    if not votes:
        return None

    def autocorr(p):
        w = min(40000, len(ins) - p)
        if w <= 0:
            return 0.0
        return sum(1 for i in range(w) if ins[i] == ins[i + p]) / w

    best = max(votes, key=lambda g: (round(autocorr(g), 3), votes[g]))
    return best if autocorr(best) > 0.5 else None


def _periodic_reps(ins, p, o=0):
    """How many whole periods of length p the reversed instruction stream repeats from offset o
    (0 = the end of the trace): 1 + the length of the run where ins[i] == ins[i + p], over p."""
    n = len(ins) - p
    i = o
    while i < n and ins[i] == ins[i + p]:
        i += 1
    return 1 + (i - o) // p


def _periodic_start(ins, p, k):
    """(offset, periods) of the longest run of period p starting within the first 2p records of the
    reversed stream; stops looking once a run covers k periods."""
    best = (0, _periodic_reps(ins, p))
    if best[1] >= k:
        return best
    for o in range(1, min(2 * p, len(ins) - p)):
        if ins[o] != ins[o + p]:
            continue
        r = _periodic_reps(ins, p, o)
        if r > best[1]:
            best = (o, r)
            if r >= k:
                break
    return best


def _segment_reversed(mlines, k):
    """Split the REVERSED (end-of-file first) [M] lines of a batched trace into the last `k` decrypt
    segments, returned in SCRIPT order (so they line up with the IVs). Each segment is a list of [M]
    lines kept newest-first, which is what _index_trace wants.

    One traced process runs `unwrap` once then K `decrypt` lines, amortising the KW-256 unwrap
    (~99.8% of the trace) over K J0 blocks (docs/harden.md section 5). For k == 1 this returns the
    whole stream as a single segment -- exactly the one-decrypt-per-process parse of 4.5. For k > 1
    it finds the record period (see _detect_period) and cuts the first k periods off the end (the k
    decrypts; the unwrap sits before them). Returns [] if the period can't be found or the stream is
    too short, so the caller aborts rather than mis-pairing a J0 with the wrong IV."""
    if k <= 1:
        return [mlines]
    ins = [_m_ins(ln) for ln in mlines]
    rpd = _detect_period(ins)
    if not rpd:
        return []
    # The periodic run need not start at the last record: library code that runs after the final
    # decrypt (and only there) sits in front of it in the reversed stream. Find the offset o where
    # the longest run starts, and cut the segments from there.
    o, reps = _periodic_start(ins, rpd, k)
    # The detected period can also be a sub-period of the decrypt (two identical AES blocks per
    # decrypt): if the run holds m >= 2 periods per decrypt, the block period is m times it.
    m = reps // k
    print("[dca] period %d records, run of %d periods from offset %d for %d decrypts -> %d per decrypt"
          % (rpd, reps, o, k, max(m, 1)), file=sys.stderr)
    if m >= 2:
        rpd *= m
    mlines = mlines[o:]
    if len(mlines) < k * rpd:
        return []
    segs = [mlines[j * rpd:(j + 1) * rpd] for j in range(k)]
    segs.reverse()  # newest-first -> script order (segs[0] == the first decrypt of the batch)
    return segs


def _index_trace(lines, modes, seg_maxlen, seg_cap):
    """ADDRESS-INDEXED trace keyed by (INS_ADDRESS, occurrence, byte/channel). `lines` is fed in
    REVERSE (end-of-file first) by the caller, so the occurrence counter here counts FROM THE END:
    the k-th-from-last access by instruction A is the same operation in every trace (control-flow
    oblivious), which lets us read only the file TAIL and still align without scanning from byte 0.
    The IV-dependent AES (decrypt tag block CIPH_K(J0)) is the LAST AES, so the tail is where the
    signal lives. Keeps two channels per record: DATA value byte(s), and for reads the START_ADDRESS
    low byte (the table index = the key-dependent leak of a table lookup). Segmentation keeps only
    short accesses (LENGTH <= seg_maxlen); parsing stops once seg_cap samples are collected (the
    end-closest ones). Returns (dict, n_lines, n_m, n_selected, n_distinct_addr, first_two_kept,
    total_samples, min_exec, max_exec)."""
    occ = {}
    samples = {}
    n_lines = n_m = n_sel = total_samp = 0
    first = []
    emin = emax = None
    for line in lines:
        n_lines += 1
        if line[:3] != "[M]":
            continue
        n_m += 1
        rec = _parse_m(line)
        if rec is None:
            continue
        exec_id, ins, start, mode, data = rec
        if mode not in modes:
            continue
        ln = len(data) // 2
        if ln == 0 or ln > seg_maxlen:
            continue
        if len(first) < 2:
            first.append(line.rstrip())
        try:
            ins = int(ins, 16)  # compact integer key (vs a 16-char hex string)
        except ValueError:
            continue
        try:
            e = int(exec_id)
            emin = e if emin is None or e < emin else emin
            emax = e if emax is None or e > emax else emax
        except ValueError:
            pass
        k = occ.get(ins, 0)
        occ[ins] = k + 1
        # DATA channel: the loaded/stored value byte(s).
        for b in range(ln):
            try:
                samples[(ins, k, b)] = int(data[2 * b:2 * b + 2], 16)
                total_samp += 1
            except ValueError:
                break
        # ADDRESS channel (reads only): low byte of START_ADDRESS = the table index for an S-box
        # LOAD (table_base + (in_p ^ k_p)); the key-dependent leak of a table-lookup AES.
        if mode == "R":
            try:
                samples[(ins, k, _CH_ADDR0)] = int(start, 16) & 0xFF
                total_samp += 1
            except ValueError:
                pass
        n_sel += 1
        if seg_cap and total_samp >= seg_cap:
            break
    return (samples, n_lines, n_m, n_sel, len(occ), first, total_samp,
            emin if emin is not None else "-", emax if emax is not None else "-")


def _read_tail(path, tail_bytes):
    """Return the texttrace file's TAIL as a forward-order list of lines: seek to size-tail_bytes,
    drop the partial first line, read the rest. tail_bytes=0 reads the whole file. This avoids
    scanning the full multi-GB dump when only the end (the J0 block) is needed."""
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        if tail_bytes and sz > tail_bytes:
            f.seek(sz - tail_bytes)
            f.readline()  # discard the partial first line
        data = f.read()
    return data.decode("utf-8", "replace").splitlines()


def _align_traces(dicts):
    """Turn per-trace address-indexed dicts into equal-length byte vectors over the keys COMMON to
    every trace (oblivious execution -> the key sets match; the intersection is the safe alignment).
    Returns (list_of_bytes, n_common_keys)."""
    if not dicts:
        return [], 0
    common = set(dicts[0])
    for d in dicts[1:]:
        common &= set(d)
    keys = sorted(common)
    vecs = [bytes(d[k] for k in keys) for d in dicts]
    return vecs, keys


def _parse_samples(txt, modes=MODES, seg_maxlen=4, seg_cap=0):
    """String-input wrapper over _index_trace (unit self-test). Returns the full _index_trace tuple
    (dict, n_lines, n_m, n_selected, n_distinct, first, total_samp, first_exec, last_exec)."""
    return _index_trace(txt.splitlines(), modes, seg_maxlen, seg_cap)


def capture(driver, lib, unwrap_line, ivs, zero_rng, tools_dir, workdir, deadline_s, seg_maxlen,
            seg_cap, filt, tail_bytes, decrypts_per_proc=1, env_dom=None, preload=None):
    """Trace the masked core and return one sample dict per IV, in IV order.

    Each traced process runs `unwrap` once then up to `decrypts_per_proc` wrong-tag `decrypt` lines
    at the chosen IVs (so CIPH_K(IV||00000001) runs for the tag compare before any plaintext). The
    KW-256 unwrap is ~99.8% of the trace, so batching K decrypts amortises it over K J0 blocks
    (docs/harden.md section 5). The single texttrace tail is split into the K per-decrypt segments at
    the EXEC_ID gaps the driver's between-line loop leaves (see _segment_reversed), and each segment
    is parsed into an ADDRESS-INDEXED dict by the unchanged _index_trace. The raw/text files are
    deleted immediately, and no new process is launched once deadline_s wall-clock seconds have
    elapsed. Returns a list of equal-length byte vectors aligned over the common
    (INS_ADDRESS, occurrence, byte) keys, or None if the tools / driver / trace format are
    unavailable."""
    valgrind = _tool(tools_dir, "prefix", "bin", "valgrind")
    texttrace = _tool(tools_dir, "prefix", "bin", "texttrace")
    if not (driver and tools_dir and unwrap_line and valgrind and texttrace
            and os.path.exists(driver) and os.path.exists(valgrind) and os.path.exists(texttrace)):
        return None
    k = max(1, decrypts_per_proc)
    n = len(ivs)
    if k == 1:
        batches = [[iv] for iv in ivs]  # 4.5: one decrypt per process, whole-tail parse
    else:
        # Even batches of up to k decrypts. Never leave a tiny remainder batch: period detection
        # needs a once-per-decrypt instruction to recur >= 3 times, so each batch must hold >= 3
        # decrypts. Cap the process count at n // 3 to guarantee that.
        nproc = max(1, (n + k - 1) // k)
        nproc = min(nproc, max(1, n // 3))
        base, rem = divmod(n, nproc)
        batches = []
        idx = 0
        for p in range(nproc):
            sz = base + (1 if p < rem else 0)
            batches.append(ivs[idx:idx + sz])
            idx += sz
    # The K J0 blocks are the last K*rpd records, but texttrace interleaves bulky [B] lines, so one
    # decrypt costs ~8 MB of text. Grow the parsed tail to hold all K decrypts (plus a head margin
    # for the period-detection window and the unwrap/J0 boundary), or the segmenter would abort with
    # "too short". k == 1 keeps the caller's tail_bytes (the whole-tail 4.5 parse).
    eff_tail = tail_bytes
    if k > 1:
        want = k * 8 * 1024 * 1024 + 64 * 1024 * 1024
        eff_tail = want if tail_bytes == 0 else max(tail_bytes, want)
    # Compact each trace to a fixed-width byte row AS it is parsed, instead of holding one fat
    # per-trace dict for every trace until the end: at thousands of traces the ~6k-entry dicts cost
    # several GB and OOM the CI runner (run 50373569799). Execution is oblivious, so every trace
    # shares the first trace's key set; a key missing from any later trace is marked absent and
    # dropped at the end. This is exactly _align_traces' intersection (which is always a subset of
    # the first trace's keys), so (vecs, keys) are byte-for-byte what _align_traces produced, at
    # ~31 MB (n x |keys| bytes) instead of ~n x 1 MB of dicts.
    rows = []            # one full-width byte vector per trace, over keys0
    keys0 = None         # the fixed key order from the first trace (oblivious execution)
    absent = None        # keys0 positions missing in some trace -> dropped from the common set
    tstart = time.time()
    first_proc = True
    # Per-phase cost accounting (docs/harden.md section 5: "report the cost per trace"). The three
    # phases are the TracerGrind run, the texttrace render and the tail parse; raw/txt bytes are the
    # file sizes before they are deleted. Summed over the processes run; run() divides by the traces
    # captured, so batching shows up directly as a lower per-trace cost.
    cost = {"vg_s": 0.0, "tt_s": 0.0, "parse_s": 0.0, "raw_bytes": 0, "txt_bytes": 0}
    try:
        for bi, batch in enumerate(batches):
            if bi > 0 and time.time() - tstart > deadline_s:
                print("[dca] acquisition deadline reached after %d traces (%.0fs budget)"
                      % (len(rows), deadline_s), file=sys.stderr)
                break
            script = os.path.join(workdir, "mdca_%d.script" % bi)
            with open(script, "w") as f:
                f.write(unwrap_line + "\n")
                # ct||tag = 16-byte ct ++ 16-byte zero tag (NON-empty ct so a cipher operation
                # definitely runs; the tag will not verify -> AUTH, but verify-then-decrypt computes
                # CIPH_K(J0) first). One line per IV in this batch, in order.
                for iv in batch:
                    f.write("decrypt k0 %s - %s\n" % (bytes(iv).hex(), "00" * 32))
            raw = os.path.join(workdir, "mdca_%d.trace" % bi)
            # Filter on the loaded LIBRARY module (the AES runs inside the dlopen'd .so, not the
            # driver image). filt="" -> no filter.
            cmd = [valgrind, "--tool=tracergrind"]
            if filt:
                cmd += ["--filter=%s" % filt]
            cmd += ["--output=%s" % raw, driver, lib]
            if zero_rng:
                cmd += ["--test-rng", "zero"]
            if env_dom:
                cmd += ["--env-dom", env_dom]  # provision the domain over the root (Phase 5)
            cmd += ["--script", script]
            tvg = time.time()
            if first_proc:
                print("[dca] proc0: tracing unwrap + %d decrypts" % len(batch), file=sys.stderr)
                sys.stderr.flush()
            env = None
            if preload:
                # 5.6: an LD_PRELOAD shim for the traced driver (attacks/rng/zero_getrandom.c zeroes
                # libc getrandom: the zero-mask condition for a library without the test hook).
                env = dict(os.environ, LD_PRELOAD=preload)
            subprocess.run(cmd, capture_output=True, check=True, timeout=600, env=env)
            cost["vg_s"] += time.time() - tvg
            # texttrace takes TWO args (raw trace in, text out) and writes to the FILE; it prints
            # nothing to stdout (SideChannelMarvels/Tracer texttrace.c main()).
            txtfile = os.path.join(workdir, "mdca_%d.txt" % bi)
            ttt = time.time()
            subprocess.run([texttrace, raw, txtfile], capture_output=True, check=True, timeout=600)
            cost["tt_s"] += time.time() - ttt
            if first_proc:
                print("[dca] proc0: tracergrind %.0fs, texttrace %.0fs, text %d MiB"
                      % (cost["vg_s"], cost["tt_s"], os.path.getsize(txtfile) >> 20), file=sys.stderr)
                sys.stderr.flush()
            try:
                cost["raw_bytes"] += os.path.getsize(raw)
                cost["txt_bytes"] += os.path.getsize(txtfile)
            except OSError:
                pass
            tpar = time.time()
            # Keep only [M] lines (newest first), then split into the last len(batch) decrypt
            # segments in script order. Each is parsed exactly as a single-decrypt trace was in 4.5.
            # A longer block (5.6: per-round tables, dummy rounds) needs a longer tail than the 8 MB
            # per decrypt estimate: on a short segmentation the window doubles, up to 1 GiB, before
            # the capture is abandoned. The window used is logged once so the budget can be tuned.
            while True:
                tail = _read_tail(txtfile, eff_tail)
                mlines = [ln for ln in reversed(tail) if ln[:3] == "[M]"]
                del tail
                segs = _segment_reversed(mlines, len(batch))
                # 1 GiB of text is already ~15M Python lines; past it the runner swaps (CI run
                # 50930072499: the live-RNG target never segments and a 4 GiB ladder stalled the job).
                if len(segs) == len(batch) or eff_tail == 0 or eff_tail >= 1024 ** 3:
                    break
                if os.path.getsize(txtfile) <= eff_tail:
                    break  # the whole file was already read: a longer window cannot help
                eff_tail *= 2
                print("[dca] segmentation short (%d of %d): tail window raised to %d MiB"
                      % (len(segs), len(batch), eff_tail >> 20), file=sys.stderr)
            if first_proc:
                print("[dca] tail window %d MiB for %d decrypts per process"
                      % (eff_tail >> 20, len(batch)), file=sys.stderr)
            cost["parse_s"] += time.time() - tpar
            for junk in (raw, txtfile, script):
                try:
                    os.remove(junk)
                except OSError:
                    pass
            if len(segs) != len(batch):
                # The period was not found or the tail was too short: the segmentation is unreliable
                # for this build. Fail cleanly (None) rather than mis-pair a J0 with the wrong IV.
                print("[dca] segmentation failed: %d segments for %d decrypts -- capture aborted "
                      "(raise --tail-bytes or lower --decrypts-per-proc)" % (len(segs), len(batch)),
                      file=sys.stderr)
                return None
            for si, seg in enumerate(segs):
                tp = time.time()
                (samples, n_lines, n_m, n_sel, n_addr, firstln,
                 total_samp, min_exec, max_exec) = _index_trace(seg, MODES, seg_maxlen, seg_cap)
                cost["parse_s"] += time.time() - tp
                if first_proc and si == 0:
                    print("[dca] proc0 decrypts=%d; seg0: %d lines, %d [M], %d distinct INS_ADDR, "
                          "%d kept (LEN<=%d), %d samples, EXEC_ID %s..%s"
                          % (len(batch), n_lines, n_m, n_addr, n_sel, seg_maxlen, total_samp,
                             min_exec, max_exec), file=sys.stderr)
                    for ln in firstln[:2]:
                        print("[dca] seg0 kept: %s" % ln[:160], file=sys.stderr)
                if not samples:
                    return None
                if keys0 is None:
                    keys0 = sorted(samples)
                    absent = bytearray(len(keys0))
                row = bytearray(len(keys0))
                for i, key in enumerate(keys0):
                    v = samples.get(key, -1)
                    if v < 0:
                        absent[i] = 1   # missing here -> excluded from the common set
                    else:
                        row[i] = v
                rows.append(bytes(row))
            if first_proc:
                nd = max(1, len(rows))
                print("[dca] proc0 cost: vg=%.1fs texttrace=%.1fs parse=%.1fs raw=%dMB txt=%dMB "
                      "over %d decrypts -> %.1fs/trace"
                      % (cost["vg_s"], cost["tt_s"], cost["parse_s"], cost["raw_bytes"] >> 20,
                         cost["txt_bytes"] >> 20, len(rows),
                         (cost["vg_s"] + cost["tt_s"] + cost["parse_s"]) / nd), file=sys.stderr)
                first_proc = False
    except (subprocess.SubprocessError, OSError):
        return None
    if not rows or keys0 is None:
        return None
    cost["n"] = len(rows)
    # Drop the keys missing from any trace, then slice every row to the common positions: the same
    # (vecs, keys) _align_traces(dicts) would return, built without holding the per-trace dicts.
    common_pos = [i for i in range(len(keys0)) if not absent[i]]
    keys = [keys0[i] for i in common_pos]
    vecs = [bytes(row[i] for i in common_pos) for row in rows]
    n_common = len(keys)
    # Which channel carries IV-dependent variation? Split the varying columns (before dedup) into
    # ADDRESS-derived (the table index of a lookup) vs DATA-derived (the loaded/stored value).
    vary_addr = vary_data = 0
    for j, key in enumerate(keys):
        col = [v[j] for v in vecs]
        if len(set(col)) > 1:
            if key[2] >= _CH_ADDR0:
                vary_addr += 1
            else:
                vary_data += 1
    print("[dca] aligned %d traces on %d common keys; varying columns: %d address-derived, "
          "%d data-derived" % (len(vecs), n_common, vary_addr, vary_data), file=sys.stderr)
    if n_common == 0:
        return None
    flags = bytes(1 if key[2] >= _CH_ADDR0 else 0 for key in keys)  # per-column channel: 1 = address
    return vecs, flags, cost


# -------------------------------------------------------------------- capture cache
# The gate and its shuffle-control are separate processes but must use the SAME zero-mask traces
# (docs/attacks.md section 7). Whoever runs first caches the capture next to the report; the other
# reuses it, so acquisition is paid once. Keyed by library, RNG mode, trace count and sample cap.
def _cache_path(args, n):
    base = os.path.dirname(args.out) if args.out else args.workdir
    if not base:
        return None
    lib = os.path.basename(args.library)
    z = "z" if args.zero_rng else ("p" if args.preload else "r")
    return os.path.join(base, "mdca_cap_%s_%s_n%d_L%d_S%d_K%d.bin"
                        % (lib, z, n, args.seg_maxlen, args.seg_cap,
                           args.decrypts_per_proc))


def _save_cache(path, traces, flags):
    if not path or not traces:
        return
    width = len(traces[0])
    try:
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(len(traces).to_bytes(4, "little"))
            f.write(width.to_bytes(4, "little"))
            f.write(bytes(flags))  # width channel flags (1 = address column)
            for t in traces:
                f.write(bytes(t))
        os.replace(tmp, path)
    except OSError:
        pass


def _load_cache(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            hdr = f.read(8)
            if len(hdr) < 8:
                return None
            nt = int.from_bytes(hdr[:4], "little")
            w = int.from_bytes(hdr[4:8], "little")
            if nt == 0 or w == 0:
                return None
            flags = f.read(w)
            if len(flags) != w:
                return None
            data = f.read(nt * w)
            if len(data) != nt * w:
                return None
            return [data[i * w:(i + 1) * w] for i in range(nt)], flags
    except OSError:
        return None


def reduce_columns(traces, flags, cap):
    """Keep only data-dependent sample positions (variance filter), highest-variance first, capped to
    `cap`. Carries each surviving column's channel flag (1 = address). No value-dedup: deduping could
    drop a real S-box-load column that happens to coincide with another, which is what lost a
    position. Returns a list of (col_values, is_addr)."""
    if not traces:
        return []
    n, width = len(traces), len(traces[0])
    cols = []
    for sidx in range(width):
        col = [tr[sidx] for tr in traces]
        if len(set(col)) < 2:
            continue
        m = sum(col) / n
        var = sum((v - m) ** 2 for v in col)
        cols.append((var, col, bool(flags[sidx]) if sidx < len(flags) else False))
    cols.sort(key=lambda c: c[0], reverse=True)
    return [(col, is_addr) for _, col, is_addr in cols[:cap]]


# -------------------------------------------------------------------- full attack
def run(args, workdir):
    unwrap_line = read_unwrap_line(args.masked_script)
    rng = random.Random(0x4D5CA)  # fixed seed: reproducible, example data only
    n = min(args.budget_traces, args.cap_traces)
    ivs = [bytes(rng.randrange(256) for _ in range(12)) for _ in range(n)]
    inputs = [counter_block(iv) for iv in ivs]

    res = {"order": args.order, "traces": 0, "trace_bytes": 0, "acq_s": 0.0,
           "master": None, "note": "", "kept_cols": "-", "reused": False,
           "per_trace_s": "-", "vg_per_trace_s": "-", "txt_mb_per_trace": "-"}

    t0 = time.time()
    # The gate and its shuffle-control share one capture (docs/attacks.md section 7): whoever runs
    # first caches it, the other reuses it. Acquisition is also wall-clock bounded to a fraction of
    # the cpu-second budget so it can never hang the runner.
    cache = _cache_path(args, n)
    traces = flags = None
    loaded = _load_cache(cache)
    if loaded is not None:
        traces, flags = loaded
        res["reused"] = True
        print("[dca] reused cached capture: %d traces from %s"
              % (len(traces), os.path.basename(cache)), file=sys.stderr)
    else:
        deadline = max(30.0, args.acq_budget_frac * args.budget_cpu_s)
        # Default: filter on the library module the .so is loaded as (captures the AES [M] records);
        # --filter "" disables it, --filter <s> overrides.
        filt = os.path.basename(args.library) if args.filter is None else args.filter
        cap = capture(args.driver, args.library, unwrap_line, ivs, args.zero_rng,
                      args.tools_dir, workdir, deadline, args.seg_maxlen, args.seg_cap, filt,
                      args.tail_bytes, args.decrypts_per_proc, args.env_dom, args.preload)
        if cap:
            traces, flags, cost = cap
            _save_cache(cache, traces, flags)
            # Per-trace cost (docs/harden.md section 5): the mean over the traces captured this run.
            nc = max(1, cost.get("n", len(traces)))
            res["per_trace_s"] = round((cost["vg_s"] + cost["tt_s"] + cost["parse_s"]) / nc, 2)
            res["vg_per_trace_s"] = round(cost["vg_s"] / nc, 2)
            res["txt_mb_per_trace"] = round((cost["txt_bytes"] >> 20) / nc, 1)
            print("[dca] capture cost per trace: %.2fs total (vg %.2fs + texttrace %.2fs + parse "
                  "%.2fs), %.1f MB texttrace, over %d traces"
                  % (res["per_trace_s"], cost["vg_s"] / nc, cost["tt_s"] / nc,
                     cost["parse_s"] / nc, res["txt_mb_per_trace"], nc), file=sys.stderr)
    res["acq_s"] = round(time.time() - t0, 3)

    if not traces:
        res["note"] = ("live TracerGrind/texttrace or driver unavailable "
                       "(HADES_TOOLS_DIR/--driver); no capture")
        return res

    m = len(traces)
    inputs = inputs[:m]
    res["traces"] = m
    res["trace_bytes"] = len(traces[0])
    if args.shuffle_control:
        # Permute the input<->trace pairing (same captured traces): recovery must now fail -- the
        # correlation is an artifact if it still succeeds.
        order = list(range(m))
        rng.shuffle(order)
        inputs = [inputs[i] for i in order]

    reduced = reduce_columns(traces, flags, args.cap_cols if args.order == 1 else args.cap_cols2)
    res["kept_cols"] = len(reduced)
    if not reduced:
        res["note"] = "no data-dependent sample positions after the variance filter"
        return res
    data_cols = [c for c, is_addr in reduced if not is_addr]
    addr_cols = [c for c, is_addr in reduced if is_addr]
    data_prepped = _prep_cols(data_cols)
    addr_prepped = _prep_cols(addr_cols)

    if args.order == 1:
        k_vary = recover_varying(inputs, data_prepped, addr_prepped)
        k_fixed = recover_fixed(inputs, data_prepped, {p: v[0] for p, v in k_vary.items()})
        master = assemble_master(k_vary, k_fixed)
        res["master"] = master.hex() if master else None
        # Per-position diagnostic: recovered byte, signed correlation and the winning phase/channel
        # for every state byte, so a weak/missing position is localised directly in the CI log.
        print("[dca] per-position (data_cols=%d, addr_cols=%d):"
              % (len(data_cols), len(addr_cols)), file=sys.stderr)
        for pos in range(16):
            g, c, ch = k_vary[pos] if pos in k_vary else k_fixed[pos]
            print("[dca]   pos %2d: byte=%02x corr=%+.3f via %s" % (pos, g, c, ch), file=sys.stderr)
        res["note"] = ("order-1 two-phase CPA (signed value model, channel-separated): round-1 S-box "
                       "on IV positions 0..11 (phase A, output model on DATA cols + index model on "
                       "ADDRESS cols), round-1 MixColumns output on the J0 counter positions 12..15 "
                       "(phase B, summed over 4 output rows)")
    else:
        k_vary = second_order_recover(inputs, [c for c, _ in reduced], args.max_pairs, args.cap_poi2)
        got = sum(1 for p in VARY_POS if p in k_vary)
        # Per-position diagnostic (as order-1): the ranked byte and its combined abs-correlation for
        # every varying position, so a surprise 2nd-order break shows up directly in the CI log.
        print("[dca] order-2 per-position (kept_cols=%d, cap_poi=%d, max_pairs=%d):"
              % (len(reduced), args.cap_poi2, args.max_pairs), file=sys.stderr)
        for pos in VARY_POS:
            g, c = k_vary[pos]
            print("[dca]   pos %2d: byte=%02x abscorr=%.4f via O2-combine" % (pos, g, c),
                  file=sys.stderr)
        res["note"] = ("order-2 Hamming-weight centred-product combining CPA on positions 0..11 "
                       "(%d/12 ranked, POI-capped + pair-bounded); counter positions 12..15 are NOT "
                       "covered at order 2 (their phase-B round-1-output model needs the centred "
                       "product of two shares of the MixColumns output, a pair this phase-A combining "
                       "does not form) -- so no full master is assembled and order-2 is reported as "
                       "not recovered unless hds_keycheck confirms a complete key" % got)
        res["master"] = None
    return res


def main():
    ap = argparse.ArgumentParser(description="DCA on the Hades masked working-key core (T2)")
    ap.add_argument("--library", required=True, help="target .so to attack")
    ap.add_argument("--driver", default=os.environ.get("HADES_DRIVER"),
                    help="hades_driver (live TracerGrind path; required to capture)")
    ap.add_argument("--env-dom", dest="env_dom",
                    help="domain envelope (docs/harden.md 3): the driver provisions the engine with it")
    ap.add_argument("--masked-script", required=True,
                    help="masked.script (holds the k_A1 unwrap line)")
    ap.add_argument("--keycheck", required=True, help="hds_keycheck binary")
    ap.add_argument("--expect-key", default="wk_a1", help="hds_keycheck name for the working key")
    ap.add_argument("--report-py", help="attacks/common/report.py")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--order", type=int, choices=(1, 2), default=1)
    ap.add_argument("--budget-traces", type=int, default=2000)
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"),
                    help="built SCM tools: <dir>/prefix/bin/{valgrind,texttrace}")
    ap.add_argument("--zero-rng", action="store_true",
                    help="install the all-zero RNG via the driver --test-rng zero (hooks library only)")
    ap.add_argument("--preload", default=None,
                    help="LD_PRELOAD shim for the traced driver (e.g. libzero_getrandom.so: zero "
                         "masks on a library that uses libc getrandom, the 5.6 m52 control)")
    ap.add_argument("--shuffle-control", action="store_true",
                    help="negative control: permute trace<->input pairing; recovery must FAIL")
    ap.add_argument("--gate", action="store_true", help="exit non-zero if the key is not recovered")
    ap.add_argument("--workdir", default=None)
    # Acquisition / tractability knobs. The clear gate recovers in a few dozen traces; acquisition
    # is wall-clock bounded to acq_budget_frac * budget_cpu_s so it can never hang the runner, and
    # each trace is segmented to byte accesses and memory-bounded by seg_cap kept records.
    ap.add_argument("--cap-traces", type=int, default=40,
                    help="max TracerGrind processes launched (clear-gate CPA needs a few dozen)")
    ap.add_argument("--seg-maxlen", type=int, default=4,
                    help="keep only [M] accesses of LENGTH <= this (byte/word; drops 8-byte pointer "
                         "spills). The round-1 S-box is byte LOADs; raise to catch wider state ops")
    ap.add_argument("--seg-cap", type=int, default=500000,
                    help="size of the TAIL sample window kept per trace (samples, not records; "
                         "0 = keep all). The J0 tag block is at the END of the stream, so the window "
                         "is anchored at the end; make it large enough to reach past the decrypt")
    ap.add_argument("--tail-bytes", type=int, default=300 * 1024 * 1024,
                    help="only parse the last this-many bytes of each texttrace (the J0 block is at "
                         "the end); avoids scanning the full multi-GB dump. 0 = whole file")
    ap.add_argument("--filter", default=None,
                    help="TracerGrind --filter module (default: the library basename; \"\" disables)")
    ap.add_argument("--decrypts-per-proc", type=int, default=48,
                    help="decrypts (J0 blocks) per traced process. The KW-256 unwrap is ~99.8%% of a "
                         "trace, so batching K decrypts amortises it K-fold (docs/harden.md section 5). "
                         "1 = the 4.5 one-decrypt-per-process behaviour")
    ap.add_argument("--acq-budget-frac", type=float, default=0.6,
                    help="fraction of budget_cpu_s spent on acquisition before stopping")
    ap.add_argument("--cap-cols", type=int, default=2000, help="order-1 sample columns kept")
    ap.add_argument("--cap-cols2", type=int, default=1200,
                    help="order-2 sample columns kept after the variance filter (the POI pool)")
    ap.add_argument("--cap-poi2", type=int, default=400,
                    help="order-2 points of interest actually combined: the highest-variance "
                         "columns of the pool. The pair count is then bounded by --max-pairs; "
                         "keeping this small is what makes order-2 tractable at thousands of traces")
    ap.add_argument("--max-pairs", type=int, default=80000,
                    help="order-2 upper bound on combined-sample (centred-product) pairs; the POI "
                         "set is trimmed so keep*(keep-1)/2 <= this")
    a = ap.parse_args()

    workdir = a.workdir
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="hades_mdca_")
    a.workdir = workdir

    cpu0 = time.process_time()
    res = run(a, workdir)
    cpu = round(time.process_time() - cpu0, 3)

    print("[dca] T2 masked core: order=%d traces=%d kept_cols=%s acq=%.3fs cpu=%.3fs reused=%s"
          % (res["order"], res["traces"], res["kept_cols"], res["acq_s"], cpu, res["reused"]))
    print("[dca] note:", res["note"])

    cand = res["master"]
    print("[dca] candidate working key:", cand if cand else "(none - key not recovered)")

    recovered = False
    if cand:
        kc = subprocess.run([a.keycheck, a.expect_key, cand], capture_output=True, text=True)
        sys.stdout.write(kc.stdout)
        sys.stderr.write(kc.stderr)
        recovered = kc.returncode == 0

    # Negative control: a shuffled run must NOT recover.
    if a.shuffle_control:
        if recovered:
            print("NEGATIVE CONTROL FAILED: %s recovered from shuffled trace<->input pairing"
                  % a.expect_key, file=sys.stderr)
            return 1
        print("KEY MISMATCH: %s" % a.expect_key)

    sys.stdout.flush()
    if a.report_py and a.out:
        cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T2",
               "--attack", "DCA", "--library", a.library,
               "--code-seed", a.code_seed, "--build-type", a.build_type,
               "--budget", "traces=%d" % a.budget_traces,
               "--budget", "cpu_s=%d" % a.budget_cpu_s,
               "--budget", "order=%d" % a.order,
               "--cost", "order=%d" % a.order,
               "--cost", "traces_used=%d" % res["traces"],
               "--cost", "trace_bytes=%d" % res["trace_bytes"],
               "--cost", "acquisition_s=%s" % res["acq_s"],
               "--cost", "analysis_cpu_s=%s" % cpu,
               "--cost", "per_trace_s=%s" % res["per_trace_s"],
               "--cost", "vg_per_trace_s=%s" % res["vg_per_trace_s"],
               "--cost", "txt_mb_per_trace=%s" % res["txt_mb_per_trace"],
               "--note", res["note"]]
        if recovered:
            cmd += ["--cost", "traces_to_recover=%d" % res["traces"]]
        if a.tools_env:
            cmd += ["--tools-env", a.tools_env]
        if cand:
            cmd += ["--check-cmd", "%s %s {candidate}" % (a.keycheck, a.expect_key),
                    "--candidate", cand]
        subprocess.run(cmd, check=True)

    if a.gate and not recovered:
        print("[dca] GATE FAILED: %s not recovered" % a.expect_key, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
