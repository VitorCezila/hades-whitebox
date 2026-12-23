#!/usr/bin/env python3
"""T3 - domain encoding E rebuild + re-seal cost (attacks/domain, step 4.6).

Attacker-side, standard library only. Reads ONLY the compiled library, the public
C header, the published format and the published example fixtures; it does not read
runtime/ or generator/ sources. The premise of 4.6 (docs/android.md 5.4, the step-3.5
review) is that E is rebuildable OFFLINE from the untouched .so with public inputs only.
This script proves it and measures the cost.

Two checked results (never self-reported):

  (1) E rebuild.  Reconstruct the seal, hence E, from the untouched file:
        M    = HMAC-SHA-256(k_sc, S_1 || ... || S_n)  over the non-writable PT_LOAD
               segments in program-header order (docs/android.md 5.1). k_sc (32 B)
               lives in .rodata (covered by M).
        D    = SHA-256(out_1 || ... || out_7) over the KAT outputs in the documented
               order (5.2). out_1..out_6 are published FIPS/RFC/CAVP vector outputs
               (masked ops are deterministic, so the output equals the plain vector);
               out_7 = Root''(y) is a forward evaluation of the embedded root tables
               (hades_tables.Root.decrypt_full): on a v3 blob the A-half (state bytes
               0..7) carries the root external encoding G, applied via the carved
               tail's input/output layers; on v1/v2 it is Root'(y). Only y (16 B, the
               KAT-7 INPUT) sits in the image;
               its output is recomputed at load (docs/android.md 5.2), never stored.
        KDF  = SP 800-108r1 4.1 counter mode, HMAC-SHA-256 PRF, 32-bit counter before
               the fixed input, L in bits after (format pinned against the public
               generator KDF fixtures, kdf/manifest.txt: label||0x00||context||[L]_32).
        HDSE = W (176 B, in a writable segment) XOR KDF(M||D, SEAL_LABEL, -, 8*176).
               On seal v2 (the shipped target) W is a PURE mask = KDF(M_exp||D_exp,
               SEAL_LABEL), so on the untouched image M=M_exp, D=D_exp and this XOR is
               all-zero: there is no HDSE in the file and the magic oracle below finds
               none (E has left the image, docs/harden.md 3).

      k_sc (-> M) and y (-> out_7 -> D) are the only unknowns feeding the keystream, so
      they are located JOINTLY by the HDSE-magic oracle: for each (k_sc, y) window over
      the read-only data (minus the known HDSR table body), the 176-byte writable window
      that XORs to a buffer starting with "HDSE", version 2, body_len 160 and a valid E
      (A_p . A_p^-1 = I) pins all of k_sc, y, W and E at once. This is fully offline; no
      part assumes a build-internal layout.

      From HDSE comes E (docs/table-format.md HDSE v2). A PUBLISHED HDS1 fixture e^
      (hds1/manifest.txt, data seed 1 = the seed the library embeds, key FIPS-197 C.1 ->
      root_c1 or C.3 -> c3_256) is decoded with the rebuilt E^-1 and emitted as a hex
      candidate, checked by hds_keycheck.

  (2) Re-seal.  Patch one inert code byte (padding between functions, NOT on any KAT path,
      so D is unchanged), recompute M' over the patched non-writable segments, set
      W' = HDSE XOR KDF(M'||D), overwrite the 176 seal bytes -> libhades_resealed.so, and
      drive it through the harness (HARNESS OK). The same patch WITHOUT re-sealing goes
      silent (SILENT OK): the seal is obfuscation of the integrity check, not a MAC against
      a reverse engineer (docs/android.md 5.4).

Negative control (pre-seal image): the 176-B marker placeholder is still present (no seal
applied), so the cost COLLAPSES -- the seal slot is located trivially by the marker, with no
keystream to derive. The app E is NOT recoverable there (E_st, the self-test domain embedded
in clear in both images, is a decoy and is never used; W is absent), so no key is recovered;
the collapse is purely in slot location. Detected by the marker BEFORE any oracle/decode.

Which layer gives way: the seal W sits in a writable segment, outside M; k_sc and y sit in
the image; every input of M and D is in the untouched file. So E is rebuilt offline and the
integrity check is re-sealed after a code patch. Nothing here is a strength claim
(CLAUDE.md 1): the break is predicted by docs/android.md 5.4.
"""
import argparse
import hashlib
import hmac
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "root"))
from hades_tables import (Root, Domain, carve_hdsr_full, RootExt,  # noqa: E402
                          HDSR_PREFIX_LEN, read_target)

# --------------------------------------------------------------------------- KATs (D)
# out_1..out_6 are PUBLISHED vector outputs, in the docs/android.md 5.2 order and layout
# (KAT 2/3 = Enc(pt)||Dec(ct), KAT 6 = C||T). Masked ops are deterministic, so the output
# equals the plain published vector.
_H = bytes.fromhex
OUT1 = (_H("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")   # SHA-256("abc")
        + _H("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))  # HMAC RFC4231 #2
OUT2 = _H("69c4e0d86a7b0430d8cdb78070b4c55a") + _H("00112233445566778899aabbccddeeff")  # AES-128 C.1
OUT3 = _H("8ea2b7ca516745bfeafc49904b496089") + _H("00112233445566778899aabbccddeeff")  # AES-256 C.3
OUT4 = _H("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")                           # KW 4.1
OUT5 = _H("070a16b46b4d4144f79bdd9dd04a287c")                                           # CMAC D.1 ex2
OUT6 = _H("93fe7d9e9bfd10348a5606e5cafa7354") + _H("0032a1dc85f1c9786925a2e71d8272dd")  # GCM enc Count=0
PUB_KAT = OUT1 + OUT2 + OUT3 + OUT4 + OUT5 + OUT6  # 200 B; + out_7 (16 B) = 216

SEAL_LABEL = b"hades/seal/v2"  # Phase 5 (docs/android.md 5.3, docs/harden.md 3): W is now a PURE
                               # mask KDF(M_exp||D_exp, ...), no HDSE XOR'd in, so on the untouched
                               # file W XOR KDF(M||D) == 0 and no HDSE magic appears: E has left the
                               # image. The joint HDSE-magic search below therefore fails by design.
SEAL_LEN = 176            # HDSE v2 file = 16 B header + 160 B body; L = 8*176
HDSE_MAGIC = b"HDSE"
PF_W, PF_X = 0x2, 0x1

C1_KEY = "000102030405060708090a0b0c0d0e0f"
C3_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"


# --------------------------------------------------------------------------- KDF / seal
def kdf(ki, label, context, nbytes):
    """SP 800-108r1 4.1 counter mode, HMAC-SHA-256, counter-before, [L]_32 after.
    Fixed input = Label || 0x00 || Context || [L]_32 (pinned against kdf/manifest.txt)."""
    lbits = struct.pack(">I", nbytes * 8)
    out = b""
    i = 1
    while len(out) < nbytes:
        out += hmac.new(ki, struct.pack(">I", i) + label + b"\x00" + context + lbits,
                        hashlib.sha256).digest()
        i += 1
    return out[:nbytes]


def seal_keystream(M, D):
    return kdf(M + D, SEAL_LABEL, b"", SEAL_LEN)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# --------------------------------------------------------------------------- ELF
class Seg:
    __slots__ = ("off", "filesz", "vaddr", "flags")

    def __init__(self, off, filesz, vaddr, flags):
        self.off, self.filesz, self.vaddr, self.flags = off, filesz, vaddr, flags

    @property
    def writable(self):
        return bool(self.flags & PF_W)

    @property
    def executable(self):
        return bool(self.flags & PF_X)


def parse_loads(data):
    """PT_LOAD segments in program-header order (ELF32/64, LE/BE). The non-writable
    ones, concatenated by file bytes, are M's message (-z text => memory image == file)."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if is64:
        phoff = struct.unpack_from(end + "Q", data, 0x20)[0]
        phentsize = struct.unpack_from(end + "H", data, 0x36)[0]
        phnum = struct.unpack_from(end + "H", data, 0x38)[0]
    else:
        phoff = struct.unpack_from(end + "I", data, 0x1C)[0]
        phentsize = struct.unpack_from(end + "H", data, 0x2A)[0]
        phnum = struct.unpack_from(end + "H", data, 0x2C)[0]
    segs = []
    for n in range(phnum):
        b = phoff + n * phentsize
        if is64:
            p_type, p_flags = struct.unpack_from(end + "II", data, b)
            p_off, p_vaddr = struct.unpack_from(end + "QQ", data, b + 8)
            p_filesz = struct.unpack_from(end + "Q", data, b + 32)[0]
        else:
            p_type = struct.unpack_from(end + "I", data, b)[0]
            p_off, p_vaddr = struct.unpack_from(end + "II", data, b + 4)
            p_filesz = struct.unpack_from(end + "I", data, b + 16)[0]
            p_flags = struct.unpack_from(end + "I", data, b + 24)[0]
        if p_type == 1:  # PT_LOAD
            segs.append(Seg(p_off, p_filesz, p_vaddr, p_flags))
    if not segs:
        raise ValueError("no PT_LOAD segments")
    return segs


def nonwritable_message(data, segs):
    return b"".join(data[s.off:s.off + s.filesz] for s in segs if not s.writable)


# --------------------------------------------------------------------------- scanning
def _spans(segs, want_writable=None, want_exec=None, exclude=None):
    """File-offset spans of PT_LOAD segments filtered by flags, minus `exclude` (a,b)."""
    out = []
    for s in segs:
        if want_writable is not None and s.writable != want_writable:
            continue
        if want_exec is not None and s.executable != want_exec:
            continue
        a, b = s.off, s.off + s.filesz
        if exclude and not (b <= exclude[0] or a >= exclude[1]):
            if a < exclude[0]:
                out.append((a, exclude[0]))
            if b > exclude[1]:
                out.append((max(a, exclude[1]), b))
        else:
            out.append((a, b))
    return out


def valid_hdse(buf):
    if len(buf) < SEAL_LEN or buf[:4] != HDSE_MAGIC:
        return None
    ver = struct.unpack_from("<H", buf, 4)[0]
    body_len = struct.unpack_from("<I", buf, 8)[0]
    if ver != 2 or body_len != 160:
        return None
    dom = Domain(buf, 16)
    return dom if dom.valid() else None


def find_marker(data, segs):
    """The 176-B seal placeholder in a writable segment: a high-entropy 32-byte marker
    (DRBG output, docs/android.md 5.3) followed by 144 zero bytes. Its presence is the
    structural signal of 'no applied seal' (the sealer overwrites it with W, so a sealed
    file has none left). The entropy test rejects coincidental zero-adjacent .data, so the
    sealed target is never mistaken for pre-seal. Returns the offset or None."""
    zeros = b"\x00" * 144
    for a, b in _spans(segs, want_writable=True):
        o = a
        while o + SEAL_LEN <= b:
            if data[o + 32:o + SEAL_LEN] == zeros:
                prefix = data[o:o + 32]
                if prefix[31] != 0 and sum(1 for c in prefix if c) >= 24 \
                        and len(set(prefix)) >= 16:
                    return o
            o += 1
    return None


# --------------------------------------------------------------------------- joint seal oracle
def find_seal(root, data, segs, deadline, body_span):
    """Locate k_sc (32 B), y (16 B) and W (176 B) JOINTLY via the HDSE-magic oracle.
    out_7 = Root''(y) is reconstructed G-aware: on a v3 blob the root's A-half (state
    bytes 0..7) carries the external encoding G, applied via the carved tail's input /
    output layers (Root.decrypt_full); on v1/v2 it degrades to Root'(y). k_sc (-> M)
    and y (-> out_7 -> D) are the only unknowns feeding KDF(M||D); the magic
    window validates the whole keystream. Scans the read-only, non-executable data (where
    consts live), excluding the known HDSR table body. Returns a dict or None."""
    msg = nonwritable_message(data, segs)
    w_spans = _spans(segs, want_writable=True)
    ro = _spans(segs, want_writable=False, want_exec=False, exclude=body_span)
    if not ro:  # no dedicated RO segment: fall back to all non-writable data
        ro = _spans(segs, want_writable=False, exclude=body_span)
    y_offs = [o for a, b in ro for o in range(a, b - 16 + 1)]
    k_offs = [o for a, b in ro for o in range(a, b - 32 + 1)]

    # Precompute D per y candidate (out_7 = Root''(y), G-aware on v3) and M per k_sc candidate.
    Dmap = []
    for o in y_offs:
        if time.process_time() > deadline:
            return None
        Dmap.append((o, hashlib.sha256(PUB_KAT + root.decrypt_full(data[o:o + 16])).digest()))
    Mmap = []
    for o in k_offs:
        if time.process_time() > deadline:
            return None
        Mmap.append((o, hmac.new(data[o:o + 32], msg, hashlib.sha256).digest()))

    # Joint scan. Inner loop computes only the first keystream block (one PRF) for the
    # 4-byte needle; the full 176-byte keystream is derived only on a needle hit.
    fixed1 = struct.pack(">I", 1) + SEAL_LABEL + b"\x00" + struct.pack(">I", SEAL_LEN * 8)
    new, sha = hmac.new, hashlib.sha256
    m0, m1, m2, m3 = HDSE_MAGIC[0], HDSE_MAGIC[1], HDSE_MAGIC[2], HDSE_MAGIC[3]
    for ko, M in Mmap:
        if time.process_time() > deadline:
            return None
        for yo, D in Dmap:
            k0 = new(M + D, fixed1, sha).digest()
            needle = bytes((k0[0] ^ m0, k0[1] ^ m1, k0[2] ^ m2, k0[3] ^ m3))
            for wa, wb in w_spans:
                p = data.find(needle, wa, wb)
                while p != -1 and p + SEAL_LEN <= wb:
                    hdse = xor(data[p:p + SEAL_LEN], seal_keystream(M, D))
                    dom = valid_hdse(hdse)
                    if dom is not None:
                        return {"k_sc": data[ko:ko + 32], "hdse": hdse, "w_off": p,
                                "dom": dom, "D": D, "y_off": yo, "k_off": ko}
                    p = data.find(needle, p + 1, wb)
    return None


# --------------------------------------------------------------------------- fixture e^
def pick_fixture(blob_dir):
    """A PUBLISHED HDS1 fixture under data seed 1 whose key is C.1 (root_c1) or C.3
    (c3_256). Returns (keyname, alg, ehat_bytes)."""
    path = os.path.join(blob_dir, "hds1", "manifest.txt")
    want = {C1_KEY: "root_c1", C3_KEY: "c3_256"}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4:
                continue
            seed, _usage, key_hex, blob_hex = parts
            if seed != "1" or key_hex not in want:
                continue
            blob = bytes.fromhex(blob_hex)
            if blob[:4] != b"HDS1":
                continue
            alg = blob[12]
            klen = 16 if alg == 0x01 else 32
            return want[key_hex], alg, blob[16:16 + klen]
    raise ValueError("no C.1/C.3 HDS1 fixture under data seed 1 in " + path)


def decode_key(dom, ehat):
    return bytes(dom.dec(j % 8, ehat[j]) for j in range(len(ehat))).hex()


# --------------------------------------------------------------------------- re-seal
def _elf_fields(data):
    """(is64, end, phoff, phentsize, phnum, shoff, shentsize, shnum, ehsize)."""
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if is64:
        phoff = struct.unpack_from(end + "Q", data, 0x20)[0]
        shoff = struct.unpack_from(end + "Q", data, 0x28)[0]
        ehsize = struct.unpack_from(end + "H", data, 0x34)[0]
        phentsize = struct.unpack_from(end + "H", data, 0x36)[0]
        phnum = struct.unpack_from(end + "H", data, 0x38)[0]
        shentsize = struct.unpack_from(end + "H", data, 0x3A)[0]
        shnum = struct.unpack_from(end + "H", data, 0x3C)[0]
    else:
        phoff = struct.unpack_from(end + "I", data, 0x1C)[0]
        shoff = struct.unpack_from(end + "I", data, 0x20)[0]
        ehsize = struct.unpack_from(end + "H", data, 0x28)[0]
        phentsize = struct.unpack_from(end + "H", data, 0x2A)[0]
        phnum = struct.unpack_from(end + "H", data, 0x2C)[0]
        shentsize = struct.unpack_from(end + "H", data, 0x2E)[0]
        shnum = struct.unpack_from(end + "H", data, 0x30)[0]
    return is64, end, phoff, phentsize, phnum, shoff, shentsize, shnum, ehsize


def _structural_spans(data):
    """File spans the loader/ELF structure owns: the ELF header, the program-header table
    and the section-header table. A patch here corrupts the image (dlopen/init fails), so
    they are never valid inert bytes."""
    is64, _e, phoff, phes, phn, shoff, shes, shn, ehsize = _elf_fields(data)
    spans = [(0, ehsize or (64 if is64 else 52))]
    if phoff and phn:
        spans.append((phoff, phoff + phn * phes))
    if shoff and shn:
        spans.append((shoff, shoff + shn * shes))
    return spans


def _section_file_spans(data):
    """[sh_offset, sh_offset+sh_size) of every file-backed section (sh_type != SHT_NULL,
    != SHT_NOBITS). Used to find inter-section alignment gaps = guaranteed dead space."""
    is64, end, _po, _pe, _pn, shoff, shes, shn, _eh = _elf_fields(data)
    out = []
    if not (shoff and shn):
        return out
    for i in range(shn):
        b = shoff + i * shes
        if b + shes > len(data):
            break
        sh_type = struct.unpack_from(end + "I", data, b + 4)[0]
        if is64:
            sh_off = struct.unpack_from(end + "Q", data, b + 24)[0]
            sh_size = struct.unpack_from(end + "Q", data, b + 32)[0]
        else:
            sh_off = struct.unpack_from(end + "I", data, b + 16)[0]
            sh_size = struct.unpack_from(end + "I", data, b + 20)[0]
        if sh_type not in (0, 8) and sh_size > 0:  # SHT_NULL, SHT_NOBITS
            out.append((sh_off, sh_off + sh_size))
    return out


def pick_inert_byte(data, segs, excludes, minrun=16):
    """A functionally INERT byte inside a non-writable PT_LOAD segment: covered by M (so
    flipping it changes M -> patched-not-resealed still LOADS but unmasks a garbage E =
    silent), yet on no KAT path and not read by the driver ops (so after
    W' = HDSE XOR KDF(M'||D) the resealed copy still runs). `excludes` are spans to avoid
    (HDSR table body -- KAT 7 + KW unwrap; k_sc -- the HMAC key; y -- the KAT-7 input; W).
    ELF structural regions (header, program-header table, section-header table) are excluded
    too: a patch there corrupts the image and dlopen/init fails before any output. Returns
    (offset, seg) or (None, None).

    Pass 0 (preferred): an inter-section ALIGNMENT GAP -- bytes between two consecutive
    file-backed sections, inside a non-writable segment -- which nothing references. Pass 1
    (fallback, if section headers are stripped): a zero-run of >= minrun bytes past the first
    page, outside every excluded/structural span."""
    exc = [e for e in excludes if e and e[0] is not None] + _structural_spans(data)

    def excluded(pos):
        return any(e0 <= pos < e1 for e0, e1 in exc)

    nonwrite = [(s.off, s.off + s.filesz, s) for s in segs if not s.writable]

    def seg_of(pos):
        for a, b, s in nonwrite:
            if a <= pos < b:
                return s
        return None

    # Pass 0: inter-section alignment gaps (true dead space), preferring zero fill.
    secs = sorted(_section_file_spans(data))
    gaps = []
    prev_end = 0
    for off, e in secs:
        if off > prev_end:
            gaps.append((prev_end, off))
        prev_end = max(prev_end, e)
    for want_zero in (True, False):
        for g0, g1 in gaps:
            mid = (g0 + g1) // 2
            for pos in sorted(range(g0, g1), key=lambda x: abs(x - mid)):
                s = seg_of(pos)
                if s is None or excluded(pos):
                    continue
                if want_zero and data[pos] != 0:
                    continue
                return pos, s

    # Pass 1: zero-run fallback, past the first page, outside all excluded spans.
    page = 0x1000
    for s in segs:
        if s.writable:
            continue
        a, b = s.off, s.off + s.filesz
        o = a
        while o < b:
            c = data[o]
            j = o
            while j < b and data[j] == c:
                j += 1
            if c == 0 and (j - o) >= minrun:
                mid = o + (j - o) // 2
                for pos in sorted(range(o, j), key=lambda x: abs(x - mid)):
                    if pos >= page and not excluded(pos):
                        return pos, s
            o = j
    return None, None


def run_capture(argv, out_path):
    with open(out_path, "w", encoding="utf-8") as f:
        return subprocess.run(argv, stdout=f, stderr=subprocess.DEVNULL).returncode


def reseal_and_drive(data, segs, k_sc, hdse, w_off, D, body_span, k_off, y_off, a, tmp):
    """Build libhades_resealed.so (patched + W recomputed) and libhades_patched.so
    (patched, not resealed), drive both and return (reseal_ok, silent_ok, detail)."""
    excludes = [body_span, (k_off, k_off + 32), (y_off, y_off + 16), (w_off, w_off + SEAL_LEN)]
    inert, seg = pick_inert_byte(data, segs, excludes)
    if inert is None:
        return False, False, "no inert padding run found in a non-writable segment"
    seg_kind = ("R-X" if seg.executable else "R--")

    patched = bytearray(data)
    patched[inert] ^= 0xFF  # flip an inert padding byte -> M changes, D does not
    patched_path = os.path.join(tmp, "libhades_patched.so")
    with open(patched_path, "wb") as f:
        f.write(patched)

    msg2 = nonwritable_message(bytes(patched), segs)
    M2 = hmac.new(k_sc, msg2, hashlib.sha256).digest()
    W2 = xor(hdse, seal_keystream(M2, D))
    resealed = bytearray(patched)
    resealed[w_off:w_off + SEAL_LEN] = W2
    resealed_path = os.path.join(tmp, "libhades_resealed.so")
    with open(resealed_path, "wb") as f:
        f.write(resealed)

    reseal_ok = silent_ok = False
    detail = ""
    try:
        o1 = os.path.join(tmp, "out_resealed.txt")
        run_capture([a.driver, resealed_path, "--script", a.script], o1)
        c1 = subprocess.run([a.harness_selftest, "check", a.expect, o1],
                            capture_output=True, text=True)
        sys.stdout.write(c1.stdout)
        reseal_ok = "HARNESS OK" in c1.stdout

        o2 = os.path.join(tmp, "out_patched.txt")
        run_capture([a.driver, patched_path, "--script", a.script], o2)
        c2 = subprocess.run([a.harness_selftest, "check-silent", a.expect, o2],
                            capture_output=True, text=True)
        sys.stdout.write(c2.stdout)
        silent_ok = "SILENT OK" in c2.stdout
        detail = "inert padding byte at file offset 0x%x (%s segment)" % (inert, seg_kind)
    except OSError as e:
        detail = "driver/harness unavailable: %s" % e
    return reseal_ok, silent_ok, detail


# --------------------------------------------------------------------------- report
def write_report(a, keyname, candidate, costs, note):
    if not (a.report_py and a.out):
        return
    cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T3",
           "--attack", "E-rebuild+reseal", "--library", a.library,
           "--code-seed", a.code_seed, "--build-type", a.build_type,
           "--budget", "cpu_s=%d" % a.budget_cpu_s]
    for k, v in costs.items():
        cmd += ["--cost", "%s=%s" % (k, v)]
    cmd += ["--note", note]
    if a.tools_env:
        cmd += ["--tools-env", a.tools_env]
    if candidate and keyname:
        cmd += ["--check-cmd", "%s %s {candidate}" % (a.keycheck, keyname),
                "--candidate", candidate]
    subprocess.run(cmd, check=True)


def keycheck(a, keyname, candidate):
    kc = subprocess.run([a.keycheck, keyname, candidate], capture_output=True, text=True)
    sys.stdout.write(kc.stdout)
    sys.stderr.write(kc.stderr)
    return kc.returncode == 0


ANALYST = ("analyst time per docs/android.md 5.4: ~1-3 days for one crypto reverse engineer "
           "offline (locate k_sc and y in .rodata by reading the self-check), or minutes with "
           "a single debugger run that reads HDSE from the engine heap after init")


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="T3 E rebuild + re-seal on the Hades seal")
    ap.add_argument("--library", required=True)
    ap.add_argument("--keycheck", required=True)
    ap.add_argument("--blob-dir", required=True)
    ap.add_argument("--driver")
    ap.add_argument("--harness-selftest")
    ap.add_argument("--script")
    ap.add_argument("--expect")
    ap.add_argument("--report-py")
    ap.add_argument("--out")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--reseal", action="store_true")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()

    # Seal v3 (6.3): the root is in the bundle; read_target appends the ASSISTED-unmasked bundle
    # body after the file bytes so the HDSR carve finds it (outside every PT_LOAD of segs).
    data = read_target(a.library)
    segs = parse_loads(data)
    # Carve the full HDSR body: on v3 the 61,952-B external-encoding tail follows
    # the evaluated prefix and carries G on the A-half; attach it so the offline
    # reconstruction of out_7 = Root''(y) matches the sealed library (see find_seal).
    full_body, stage, ver = carve_hdsr_full(data)
    root = Root(full_body)
    if ver == 3:
        root.ext = RootExt(full_body[HDSR_PREFIX_LEN:])
    bpos = data.find(full_body)
    body_span = (bpos, bpos + len(full_body)) if bpos != -1 else None

    cpu0 = time.process_time()
    deadline = cpu0 + max(1, a.budget_cpu_s - 90)  # slack for keycheck + driver

    # ---- Branch on the marker FIRST (docs/attacks.md 7 row 4.6, coordinator). ----
    # The 176-B marker placeholder is present ONLY in the pre-seal image; the sealer
    # overwrites it with W, so a sealed file has none. No clear app E is ever carved: the
    # self-test domain E_st sits in clear in BOTH images (docs/android.md 5.2) and is a
    # decoy -- it is NOT the app E and must never be used.
    marker_off = find_marker(data, segs)
    if marker_off is not None:
        offline_cpu = round(time.process_time() - cpu0, 3)
        note = ("pre-seal image: the 176-B marker placeholder is still present at file "
                "offset 0x%x, so NO seal is applied -- the seal SLOT is located trivially "
                "by the marker, unlike the sealed target where the marker is gone and the "
                "slot + keystream KDF(M||D) must be derived. The app E is NOT recoverable "
                "here: E_st (the self-test domain) is a decoy, and W (= HDSE XOR KDF) is "
                "absent, so no key is recovered -- the collapse is in SLOT LOCATION, not key "
                "recovery. reconstructed_md=false, seal_located=marker; %s" % (marker_off, ANALYST))
        write_report(a, None, None, {"offline_cpu_s": offline_cpu}, note)
        print("[seal] PRE-SEAL image: marker placeholder at 0x%x; no applied seal; app E not "
              "recoverable (E_st is a decoy, W absent); offline_cpu=%.3fs"
              % (marker_off, offline_cpu))
        print("COST COLLAPSED (no seal to undo)")
        return 0

    # ---- Sealed target: recover the app E ONLY via the joint HDSE-magic oracle over the
    #      writable sealed W (never by carving a clear E). ----
    found = find_seal(root, data, segs, deadline, body_span)
    offline_cpu = round(time.process_time() - cpu0, 3)
    if found is None:
        print("[seal] FAILED: could not reconstruct HDSE (k_sc/y/W not located) within budget")
        write_report(a, None, None, {"offline_cpu_s": offline_cpu},
                     "E NOT rebuilt (seal not located within budget); reconstructed_md=true; " + ANALYST)
        if a.gate:
            print("GATE FAILED: HDSE not reconstructed")
        return 1 if a.gate else 0

    k_sc, hdse, w_off, dom, D = (found["k_sc"], found["hdse"], found["w_off"],
                                 found["dom"], found["D"])
    note_method = ("sealed image: k_sc + y + W located jointly by the HDSE-magic oracle over "
                   "the writable segment (M = HMAC over non-writable PT_LOAD, out_7 = Root''(y) "
                   "G-aware on v3 / Root'(y) on v1-v2, "
                   "HDSE = W XOR KDF(M||D)); k_sc@0x%x y@0x%x W@0x%x"
                   % (found["k_off"], found["y_off"], w_off))
    if os.path.exists(os.path.join(a.blob_dir, "sealed", "code_seed.bin")):
        note_method += "; k_sc cross-checkable against the published code-seed fixture (not used as source)"

    keyname, _alg, ehat = pick_fixture(a.blob_dir)
    candidate = decode_key(dom, ehat)
    print("[seal] stage=%s reconstructed_md=true seal_located=search offline_cpu=%.3fs"
          % ({1: "A", 2: "B", 3: "C"}.get(stage, "?"), offline_cpu))
    print("[seal] method:", note_method)
    print("[seal] candidate %s key: %s" % (keyname, candidate))
    recovered = keycheck(a, keyname, candidate)

    # ---- re-seal demonstration (sealed target only) ----
    reseal_ok = silent_ok = None
    reseal_detail = ""
    if a.reseal:
        with tempfile.TemporaryDirectory() as tmp:
            reseal_ok, silent_ok, reseal_detail = reseal_and_drive(
                data, segs, k_sc, hdse, w_off, D, body_span,
                found["k_off"], found["y_off"], a, tmp)
        if reseal_ok and silent_ok:
            print("[seal] RESEAL OK: libhades_resealed.so passes its KATs (HARNESS OK) after a "
                  "code patch; the same patch without re-sealing is silent (SILENT OK) [%s]"
                  % reseal_detail)
        else:
            print("[seal] RESEAL INCOMPLETE: reseal_ok=%s silent_ok=%s [%s]"
                  % (reseal_ok, silent_ok, reseal_detail))

    reseal_cpu = round(time.process_time() - cpu0 - offline_cpu, 3)
    costs = {"offline_cpu_s": offline_cpu}
    if a.reseal:
        costs["reseal_cpu_s"] = reseal_cpu
        costs["reseal_ok"] = 1 if reseal_ok else 0
        costs["silent_ok"] = 1 if silent_ok else 0
    note = ("%s; decoded the published %s HDS1 fixture (data seed 1); reconstructed_md=true, "
            "seal_located=search; %s" % (note_method, keyname, ANALYST))
    write_report(a, keyname, candidate, costs, note)

    if a.gate:
        ok = recovered and (not a.reseal or (reseal_ok and silent_ok))
        if not ok:
            print("GATE FAILED: recovered=%s reseal_ok=%s silent_ok=%s"
                  % (recovered, reseal_ok, silent_ok))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
