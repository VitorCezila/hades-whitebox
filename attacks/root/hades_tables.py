"""HDSR table extraction + parsing for the Hades Chow root (attacks/root, step 4.3).

Attacker-side, stdlib only. Carves the table blob out of a target file by magic
(docs/table-format.md: HDSR, 16-byte header + 520,192-byte body) and exposes the
Chow tables and the per-column round evaluator the BGE attack needs. Also carves the
embedded domain-encoding blob (HDSE v2) when present, used only to resolve the
E-folded half of the key (see bge.py and README).

This module reads nothing but the compiled artifact and the published format. It works
identically on the real target and on the stage-A control blob.
"""
import struct

# ---------------------------------------------------------------- GF(2^8), S-box
def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1b
        b >>= 1
    return r


def _build_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1b if p & 0x80 else 0)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        xf = (q ^ ((q << 1) & 0xFF | q >> 7) ^ ((q << 2) & 0xFF | q >> 6)
              ^ ((q << 3) & 0xFF | q >> 5) ^ ((q << 4) & 0xFF | q >> 4)) & 0xFF
        sbox[p] = xf ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _build_sbox()
INVS = [0] * 256
for _i, _v in enumerate(SBOX):
    INVS[_v] = _i

# InvMixColumns matrix (FIPS-197 5.3.3); forward MixColumns (to invert InvMixColumns).
IMC = [[0x0e, 0x0b, 0x0d, 0x09], [0x09, 0x0e, 0x0b, 0x0d],
       [0x0d, 0x09, 0x0e, 0x0b], [0x0b, 0x0d, 0x09, 0x0e]]
MC = [[0x02, 0x03, 0x01, 0x01], [0x01, 0x02, 0x03, 0x01],
      [0x01, 0x01, 0x02, 0x03], [0x03, 0x01, 0x01, 0x02]]
# InvShiftRows source map: src(r+4c) = r + 4*((c-r) mod 4) (docs/chow-math.md 2)
SRC = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]

# The Chow round tables + T10 occupy a fixed prefix; their offsets (r*57344, T10 at
# 516096) are the same in every blob version carved so far. v2 bodies are exactly that
# prefix (520192 bytes). v3 (root external encoding on the "A half", the feat/runtime-
# root-v3-ext-g build) KEEPS that prefix unchanged -- rounds 1..8 are byte-for-byte
# identical between the shipped lib and its G-identity control -- and APPENDS a 61952-byte
# tail (the external-encoding layer) after it. The per-column round evaluator reads only
# the prefix, so it is version-agnostic; the tail is exposed separately for analysis.
HDSR_PREFIX_LEN = 520192          # rounds 0..8 (9*57344) + T10 (4096); the evaluated region
HDSR_V2_BODY_LEN = 520192
HDSR_V3_BODY_LEN = 582144
HDSR_BODY_LEN = HDSR_PREFIX_LEN   # back-compat alias (the evaluated prefix length)
STAGE_A, STAGE_B, STAGE_C = 1, 2, 3


def _nib(w, n):
    return (w >> (4 * n)) & 0xF


# version -> full body length of a valid HDSR blob.
HDSR_BODY_LEN_BY_VER = {2: HDSR_V2_BODY_LEN, 3: HDSR_V3_BODY_LEN}


def carve_hdsr(data):
    """Locate the HDSR blob by magic, validate the header, return (prefix, stage).

    Accepts v2 and v3. The returned `prefix` is always the evaluated region
    (HDSR_PREFIX_LEN bytes: rounds 0..8 + T10); on v3 the 61952-byte external-encoding
    tail that follows it is dropped from the Root (reachable via carve_hdsr_full)."""
    i = data.find(b"HDSR")
    while i != -1:
        if i + 16 <= len(data):
            ver, = struct.unpack_from("<H", data, i + 4)
            stage = data[i + 6]
            body_len, = struct.unpack_from("<I", data, i + 8)
            resv1 = data[i + 7]
            resv2, = struct.unpack_from("<I", data, i + 12)
            want = HDSR_BODY_LEN_BY_VER.get(ver)
            if (want is not None and body_len == want and resv1 == 0 and resv2 == 0
                    and stage in (STAGE_A, STAGE_B, STAGE_C)
                    and i + 16 + body_len <= len(data)):
                return data[i + 16:i + 16 + HDSR_PREFIX_LEN], stage
        i = data.find(b"HDSR", i + 1)
    raise ValueError("no valid HDSR (v2/v3) blob found in input")


def carve_hdsr_full(data):
    """Like carve_hdsr but returns (full_body, stage, ver): the full blob body including
    the v3 external-encoding tail. Used to analyse the tail, not to evaluate rounds."""
    i = data.find(b"HDSR")
    while i != -1:
        if i + 16 <= len(data):
            ver, = struct.unpack_from("<H", data, i + 4)
            stage = data[i + 6]
            body_len, = struct.unpack_from("<I", data, i + 8)
            resv1 = data[i + 7]
            resv2, = struct.unpack_from("<I", data, i + 12)
            want = HDSR_BODY_LEN_BY_VER.get(ver)
            if (want is not None and body_len == want and resv1 == 0 and resv2 == 0
                    and stage in (STAGE_A, STAGE_B, STAGE_C)
                    and i + 16 + body_len <= len(data)):
                return data[i + 16:i + 16 + body_len], stage, ver
        i = data.find(b"HDSR", i + 1)
    raise ValueError("no valid HDSR (v2/v3) blob found in input")


class Root:
    """Parsed Chow table set + per-column round evaluator (docs/table-format.md 8)."""

    def __init__(self, body):
        # Accept either the evaluated prefix or a full v2/v3 body; only the prefix is read.
        if len(body) < HDSR_PREFIX_LEN:
            raise ValueError("bad body length")
        self.body = body[:HDSR_PREFIX_LEN]

    @staticmethod
    def _rbase(r):
        return r * 57344

    def tyi(self, r, j, x):
        return struct.unpack_from("<I", self.body, self._rbase(r) + j * 1024 + x * 4)[0]

    def _xor(self, base, c, w, n, e):
        t = base + ((c * 3 + w) * 8 + n) * 128
        return (self.body[t + (e >> 1)] >> (4 * (e & 1))) & 0xF

    def x1(self, r, c, w, n, e):
        return self._xor(self._rbase(r) + 16384, c, w, n, e)

    def x2(self, r, c, w, n, e):
        return self._xor(self._rbase(r) + 45056, c, w, n, e)

    def mbl(self, r, c, t, x):
        return struct.unpack_from("<I", self.body, self._rbase(r) + 28672 + (c * 4 + t) * 1024 + x * 4)[0]

    def t10(self, j, x):
        return self.body[516096 + j * 256 + x]

    def eval_column(self, r, c, x4):
        """Round r (0-based 0..8), column c: map the 4 encoded input bytes x4[rr]
        (state byte src(rr+4c)) to the 4 new encoded state bytes k+4c, k=0..3."""
        a = [self.tyi(r, rr + 4 * c, x4[rr]) for rr in range(4)]
        An = [self.x1(r, c, 0, n, (_nib(a[0], n) << 4) | _nib(a[1], n)) for n in range(8)]
        Bn = [self.x1(r, c, 1, n, (_nib(a[2], n) << 4) | _nib(a[3], n)) for n in range(8)]
        Un = [self.x1(r, c, 2, n, (An[n] << 4) | Bn[n]) for n in range(8)]
        U = 0
        for n in range(8):
            U |= Un[n] << (4 * n)
        m = [self.mbl(r, c, t, (U >> (8 * t)) & 0xFF) for t in range(4)]
        Ap = [self.x2(r, c, 0, n, (_nib(m[0], n) << 4) | _nib(m[1], n)) for n in range(8)]
        Bp = [self.x2(r, c, 1, n, (_nib(m[2], n) << 4) | _nib(m[3], n)) for n in range(8)]
        Vn = [self.x2(r, c, 2, n, (Ap[n] << 4) | Bp[n]) for n in range(8)]
        V = 0
        for n in range(8):
            V |= Vn[n] << (4 * n)
        return [(V >> (8 * k)) & 0xFF for k in range(4)]

    def decrypt_raw(self, inp):
        """Full Root'(inp): bytes 0..7 raw, 8..15 under E (used for self-checks)."""
        s = list(inp)
        for r in range(9):
            ns = [0] * 16
            for c in range(4):
                y = self.eval_column(r, c, [s[SRC[rr + 4 * c]] for rr in range(4)])
                for k in range(4):
                    ns[k + 4 * c] = y[k]
            s = ns
        return bytes(self.t10(j, s[SRC[j]]) for j in range(16))


class Domain:
    """HDSE v2 domain encoding E (docs/table-format.md). E_p(x)=A_p.x ^ c_p, affine."""

    def __init__(self, data, body_off):
        self.A, self.Ai, self.c = [], [], []
        for p in range(8):
            b = body_off + 17 * p
            self.A.append(list(data[b:b + 8]))
            self.Ai.append(list(data[b + 8:b + 16]))
            self.c.append(data[b + 16])

    @staticmethod
    def _apply(rows, x):
        y = 0
        for r in range(8):
            if bin(rows[r] & x).count("1") & 1:
                y |= (1 << r)
        return y

    def enc(self, p, x):
        return self._apply(self.A[p], x) ^ self.c[p]

    def dec(self, p, x):
        return self._apply(self.Ai[p], x ^ self.c[p])

    def valid(self):
        for p in range(8):
            for x in (1, 2, 4, 8, 16, 32, 64, 128):
                if self.dec(p, self.enc(p, x)) != x:
                    return False
        return True


def carve_hdse(data):
    """Recover the domain encoding E. First by HDSE magic + header (docs/table-format.md);
    if the magic was stripped, by a structural scan for the 136-byte E body (eight affine
    byte maps with A_p . A_p^-1 = I). Returns a Domain, or None if E is not embedded.
    Used only to resolve the E-folded half of the key on stage C; never used on the gate."""
    i = data.find(b"HDSE")
    while i != -1:
        if i + 176 <= len(data):
            ver, = struct.unpack_from("<H", data, i + 4)
            body_len, = struct.unpack_from("<I", data, i + 8)
            if ver == 2 and body_len == 160:
                d = Domain(data, i + 16)
                if d.valid():
                    return d
        i = data.find(b"HDSE", i + 1)
    for j in range(0, len(data) - 136):
        if data[j] == 0 or data[j + 8] == 0:   # A_0 row0 and A_0^-1 row0 are nonzero
            continue
        d = Domain(data, j)
        if d.valid():
            return d
    return None


def load_target(path):
    """Read a .so/.hdsr file; return (Root, stage, Domain|None)."""
    with open(path, "rb") as f:
        data = f.read()
    body, stage = carve_hdsr(data)
    return Root(body), stage, carve_hdse(data)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        sys.exit("usage: hades_tables.py <library.so|blob.hdsr>")
    with open(sys.argv[1], "rb") as _f:
        _data = _f.read()
    _body, _stage = carve_hdsr(_data)
    _dom = carve_hdse(_data)
    print("HDSR found: stage=%d body=%d bytes" % (_stage, len(_body)))
    print("HDSE (domain E) present:", "yes (validated)" if _dom else "no")
