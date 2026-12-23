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
# tail (the external-encoding layer) after it. v4 (docs/table-format.md, the anti-DFA
# duplicate Pp of rounds 7..10) KEEPS the v3 body (prefix + 61952-byte ext tail) byte-for-
# byte and APPENDS a further 176128-byte Pp section; the v3 body is a byte-exact prefix of
# the v4 body for the same (seed, key). The per-column round evaluator reads only the first
# prefix, so it is version-agnostic; the ext tail is exposed separately, and Pp is carved but
# never needed to evaluate Root''(y) -- a redundant copy the live runtime compares, not a
# new transform.
HDSR_PREFIX_LEN = 520192          # rounds 0..8 (9*57344) + T10 (4096); the evaluated region
HDSR_V2_BODY_LEN = 520192
HDSR_V3_BODY_LEN = 582144         # prefix + 61952-byte external-encoding tail
HDSR_V4_BODY_LEN = 758272         # v3 body + 176128-byte anti-DFA duplicate Pp (rounds 7..10)
HDSR_BODY_LEN = HDSR_PREFIX_LEN   # back-compat alias (the evaluated prefix length)
STAGE_A, STAGE_B, STAGE_C = 1, 2, 3


def _nib(w, n):
    return (w >> (4 * n)) & 0xF


# version -> full body length of a valid HDSR blob (v4 is the shipped format; v2/v3 remain
# accepted because the stage controls and older fixtures still carry them).
HDSR_BODY_LEN_BY_VER = {2: HDSR_V2_BODY_LEN, 3: HDSR_V3_BODY_LEN, 4: HDSR_V4_BODY_LEN}

# v3 external-encoding tail layout (docs/table-format.md "Root external-encoding
# layers"), the 61,952 B that follow the evaluated prefix. Offsets are into the tail.
EXT_L_OFF = 0                 # L: 64 rows, u64 each                          (512)
EXT_GI_OFF = 512              # GI[b 0..7][y 0..255], u64                   (16384)
EXT_ITREE_OFF = 512 + 16384   # input tree: [node 0..6][nibble 0..15], 128 B (14336)
EXT_GO_OFF = 512 + 16384 + 14336             # GO[j 0..7][e 0..255], u64    (16384)
EXT_OTREE_OFF = 512 + 16384 + 14336 + 16384  # output tree, same shape      (14336)
EXT_TAIL_LEN = EXT_OTREE_OFF + 14336  # == 61952 == HDSR_V3_BODY_LEN - HDSR_PREFIX_LEN


def carve_hdsr(data):
    """Locate the HDSR blob by magic, validate the header, return (prefix, stage).

    Accepts v2, v3 and v4. The returned `prefix` is always the evaluated region
    (HDSR_PREFIX_LEN bytes: rounds 0..8 + T10); on v3/v4 the external-encoding tail (and,
    on v4, the Pp duplicate) that follow it are dropped from the Root (reachable via
    carve_hdsr_full)."""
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
    raise ValueError("no valid HDSR (v2/v3/v4) blob found in input")


def carve_hdsr_full(data):
    """Like carve_hdsr but returns (full_body, stage, ver): the full blob body including
    the v3/v4 external-encoding tail (and the v4 Pp duplicate). Used to analyse them, not
    to evaluate rounds."""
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
    raise ValueError("no valid HDSR (v2/v3/v4) blob found in input")


class Root:
    """Parsed Chow table set + per-column round evaluator (docs/table-format.md 8)."""

    def __init__(self, body):
        # Accept either the evaluated prefix or a full v2/v3 body; only the prefix is read.
        if len(body) < HDSR_PREFIX_LEN:
            raise ValueError("bad body length")
        self.body = body[:HDSR_PREFIX_LEN]
        self.ext = None   # RootExt (v3 external encoding G); None on v1/v2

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

    def decrypt_full(self, inp):
        """Full Root''(inp) for a v3 blob with the external encoding G attached
        (`self.ext`): the A-half (bytes 0..7) carries G = L.x, present on both the
        input and the output. Falls back to decrypt_raw when no ext is attached
        (v1/v2). Mirrors the runtime data flow docs/table-format.md describes:
          - input layer : y[0..7] -> D_in(L^-1 . y_A), fed as round-1 state bytes 0..7
            (the B-half state bytes 8..15 stay y[8..15], the E-encoded input);
          - nine Tyi rounds + T10 over the carved prefix as usual;
          - output layer: the A-half T10 outputs (D_out(pt_A)) -> raw L.pt_A = G(pt_A).
        Validated offline against FIPS-197 C.1 (Ghat-encoded ct in -> Ghat-encoded pt
        out, strips back to the exact plaintext)."""
        if self.ext is None:
            return self.decrypt_raw(inp)
        s = [0] * 16
        a = self.ext.input_layer(inp[0:8])
        for i in range(8):
            s[i] = a[i]
        for i in range(8, 16):
            s[i] = inp[i]
        for r in range(9):
            ns = [0] * 16
            for c in range(4):
                y = self.eval_column(r, c, [s[SRC[rr + 4 * c]] for rr in range(4)])
                for k in range(4):
                    ns[k + 4 * c] = y[k]
            s = ns
        t10 = [self.t10(j, s[SRC[j]]) for j in range(16)]
        a_out = self.ext.output_layer(t10[0:8])
        return bytes(a_out) + bytes(t10[8:16])


class RootExt:
    """v3 root external-encoding tail (docs/table-format.md "Root external-encoding
    layers"): the forward matrix L of G = L.x, the GI/GO 64-bit slice tables and the
    two 7-node nibble-XOR trees that apply G on the A-half (state bytes 0..7). Parsed
    straight from the carved tail -- no runtime/generator source. Exposes the two
    layers Root.decrypt_full composes:
      input_layer(y[0..7])  -> 8 bytes = D_in(L^-1 . y_A), the round-1 A-half state;
      output_layer(a[0..7]) -> 8 bytes = raw L.pt_A = G(pt_A), the A-half root output.
    Each tree is 7 nodes over 8 u64 leaves: nodes 0..3 = (0,1)(2,3)(4,5)(6,7),
    4..5 = (n0,n1)(n2,n3), 6 = (n4,n5); each node is 16 packed-4-bit nibble-XOR tables.
    The leaf/node nibble encodings cancel through the tree (input-tree node 6 emits
    D_in, output-tree node 6 emits raw), so emulating the trees needs no extra keys."""

    def __init__(self, tail):
        if len(tail) < EXT_TAIL_LEN:
            raise ValueError("v3 external-encoding tail too short: %d" % len(tail))
        self.tail = tail
        self.L = [struct.unpack_from("<Q", tail, EXT_L_OFF + 8 * r)[0] for r in range(64)]

    def _gi(self, b, y):
        return struct.unpack_from("<Q", self.tail, EXT_GI_OFF + (b * 256 + y) * 8)[0]

    def _go(self, j, e):
        return struct.unpack_from("<Q", self.tail, EXT_GO_OFF + (j * 256 + e) * 8)[0]

    def _node(self, base, node, left, right):
        """One tree node: 16 independent packed-4-bit nibble XORs over two u64 wires."""
        t, res = self.tail, 0
        nb = base + node * 2048
        for n in range(16):
            e = (((left >> (4 * n)) & 0xF) << 4) | ((right >> (4 * n)) & 0xF)
            res |= ((t[nb + n * 128 + (e >> 1)] >> (4 * (e & 1))) & 0xF) << (4 * n)
        return res

    def _tree(self, base, leaves):
        n0 = self._node(base, 0, leaves[0], leaves[1])
        n1 = self._node(base, 1, leaves[2], leaves[3])
        n2 = self._node(base, 2, leaves[4], leaves[5])
        n3 = self._node(base, 3, leaves[6], leaves[7])
        return self._node(base, 6, self._node(base, 4, n0, n1), self._node(base, 5, n2, n3))

    def input_layer(self, y8):
        v = self._tree(EXT_ITREE_OFF, [self._gi(b, y8[b]) for b in range(8)])
        return [(v >> (8 * i)) & 0xFF for i in range(8)]

    def output_layer(self, a8):
        v = self._tree(EXT_OTREE_OFF, [self._go(j, a8[j]) for j in range(8)])
        return [(v >> (8 * i)) & 0xFF for i in range(8)]

    def apply_L(self, x8):
        """G on a clear A-half (8 bytes, byte 0 first / bit 0 = LSB): y = L.x."""
        x = 0
        for i in range(8):
            x |= x8[i] << (8 * i)
        y = 0
        for r in range(64):
            if bin(self.L[r] & x).count("1") & 1:
                y |= 1 << r
        return bytes((y >> (8 * i)) & 0xFF for i in range(8))


def carve_root(data):
    """Carve the HDSR blob and build a Root with the v3 external-encoding tail
    attached (v3 and v4; ext=None on v1/v2). Returns (Root, stage, ver). Use
    Root.decrypt_full for the G-aware root output Root''(y). The v4 Pp duplicate is not
    attached: Root''(y) is defined by the main-path prefix + ext tail alone."""
    full, stage, ver = carve_hdsr_full(data)
    root = Root(full)
    if ver in (3, 4):
        # Both carry the 61952-byte external-encoding tail right after the evaluated prefix;
        # RootExt reads only EXT_TAIL_LEN of it, so slicing it out works for v3 and v4 alike
        # (on v4 the Pp duplicate follows the tail and is ignored here -- see carve_root docs).
        root.ext = RootExt(full[HDSR_PREFIX_LEN:HDSR_PREFIX_LEN + EXT_TAIL_LEN])
    return root, stage, ver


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


# ---------------------------------------------------------------- root bundle (6.3)
# Since seal v3 (docs/product.md section 4) the library holds no root: it comes at run time in a
# root bundle HDSB v1 = header(28) || (HDSR || y) XOR KDF(M_exp || D_16, "hades/bundle/v1",
# package ID || SHA-256(W_s)) || W_s, with W_s = W XOR KDF(M_exp || D_16, "hades/bundle-w/v1", package ID). ASSISTED UNMASK: the mask is removed here with the build's own measure file
# lib<t>.pkg (package_id, m_exp, d_16), standing in for the offline unmask an attacker would
# rebuild from the .so (M_exp is an HMAC under k_sc, which is in the image; D_16 is public). The
# real offline unmask is built and measured in step 6.10; until then every table-carving number
# here is "with the bundle unmasked", the same exposure as the earlier root in .rodata.
BUNDLE_HEADER_LEN = 28
BUNDLE_LABEL = b"hades/bundle/v1"
BUNDLE_W_LABEL = b"hades/bundle-w/v1"
BUNDLE_W_LEN = 176


def kdf_ctr_sha256(ki, label, context, n):
    """SP 800-108r1 section 4.1 counter mode, PRF HMAC-SHA-256, counter before the fixed input
    label || 0x00 || context || [8n]_32 (the published Hades KDF, docs/android.md section 5)."""
    import hashlib
    import hmac
    fixed = label + b"\x00" + context + struct.pack(">I", 8 * n)
    out = bytearray()
    i = 1
    while len(out) < n:
        out += hmac.new(ki, struct.pack(">I", i) + fixed, hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def read_measure(path):
    """Parse a lib<t>.pkg file: dict package_id / m_exp / d_16 -> bytes."""
    fields = {}
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line and "=" in line:
                k, v = line.split("=", 1)
                fields[k] = bytes.fromhex(v)
    return fields


def unmask_bundle(bundle, measure):
    """ASSISTED UNMASK (see above): the bundle body (HDSR || y || W) in the clear."""
    if len(bundle) < BUNDLE_HEADER_LEN or bundle[:4] != b"HDSB" or bundle[4] != 1:
        raise ValueError("not an HDSB v1 bundle")
    import hashlib
    body_len, = struct.unpack_from("<I", bundle, 24)
    body = bundle[BUNDLE_HEADER_LEN:BUNDLE_HEADER_LEN + body_len]
    ki = measure["m_exp"] + measure["d_16"]
    pid = measure["package_id"]
    # product.md section 4: the last 176 B (W) have their own mask; the root || y mask's context is
    # package ID || SHA-256(stored W), so W is bound to the root.
    w_off = len(body) - BUNDLE_W_LEN
    h_w = hashlib.sha256(body[w_off:]).digest()
    ks = (kdf_ctr_sha256(ki, BUNDLE_LABEL, pid + h_w, w_off)
          + kdf_ctr_sha256(ki, BUNDLE_W_LABEL, pid, BUNDLE_W_LEN))
    return bytes(a ^ b for a, b in zip(body, ks))


def bundle_paths(lib_path):
    """The build's bundle and measure files next to a library: lib<t>.so -> (lib<t>.hdsb, lib<t>.pkg)."""
    base = lib_path[:-3] if lib_path.endswith(".so") else lib_path
    return base + ".hdsb", base + ".pkg"


def read_target(path):
    """The bytes the table carvers search: the file itself and, when the build's lib<t>.hdsb and
    lib<t>.pkg sit next to a library, the ASSISTED-UNMASKED bundle body appended after it (so the
    HDSR magic is found there; nothing else in the analysis changes)."""
    import os
    with open(path, "rb") as f:
        data = f.read()
    hdsb, pkg = bundle_paths(path)
    if path.endswith(".so") and os.path.isfile(hdsb) and os.path.isfile(pkg):
        with open(hdsb, "rb") as f:
            data += unmask_bundle(f.read(), read_measure(pkg))
    return data


def load_target(path):
    """Read a .so (with its bundle, assisted unmask) or .hdsr file; return (Root, stage, Domain|None)."""
    data = read_target(path)
    body, stage = carve_hdsr(data)
    return Root(body), stage, carve_hdse(data)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        sys.exit("usage: hades_tables.py <library.so|blob.hdsr>")
    _data = read_target(sys.argv[1])
    _body, _stage = carve_hdsr(_data)
    _dom = carve_hdse(_data)
    print("HDSR found: stage=%d body=%d bytes" % (_stage, len(_body)))
    print("HDSE (domain E) present:", "yes (validated)" if _dom else "no")
