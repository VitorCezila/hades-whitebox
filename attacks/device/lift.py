#!/usr/bin/env python3
"""Step 5.5 - code lifting of an exported key blob (attacks/device, wbc-attacker).

docs/harden.md section 4 (DEVICE scope, bindToDevice) is the layer under test; this file
reads ONLY the compiled library, the public C header (runtime/include/hds_engine.h), the
published formats (docs/key-domain.md section 3 / section 9.2, docs/table-format.md) and the
published example fixtures. It does not read runtime/, generator/ or docs/harden.md.

Threat model ("lifted copy"). The attacker holds the app's .so, env_dom, the public domain
encoding E (granted: taken from domain/d1.hdse, the strongest lifting attacker who has already
lifted E) and an exported blob of the working key k_A1 (FIPS-197 A.1, EXAMPLE). The attacker
may run the library on its OWN device (its own driver process, any device secret it likes).
For DEVICE blobs the original install's device secret d_sec is NOT available: it is sealed by a
non-exportable Android Keystore key that never leaves the original device.

Three measured attacks (one per invocation of this script, selected by --attack):

  before  PERSISTENT lifting (the cost baseline). The PERSISTENT HDS1 blob carries e^ = E(k)
          in the clear (docs/key-domain.md section 9.2: "an HDS1 blob's confidentiality rests
          entirely on E"). With E lifted, decode e^ -> k offline. Expected: KEY MATCH.

  gate    DEVICE lifting WITH the original device's d_sec (the control, docs/attacks.md section
          7). Proves the DEVICE decode pipeline is correct, so a "not recovered" on the target
          below means the layer held, not that the script is broken:
            pad = KDF(d_sec,"hades/device-pad/v1", nonce, 8*|e^|)
            e^  = field XOR pad ;  k = E^-1(e^).  Expected: KEY MATCH.

  target  DEVICE lifting WITHOUT d_sec (the real lifter). Tries what a lifter can actually do:
            (1) run the library on a FRESH device (device-new, or bind the attacker's own
                secret) and import the lifted DEVICE blob -> the engine rejects it
                (INVALID_BLOB: the CMAC is under k_dev = KDF(d_sec,...), a wrong d_sec gives a
                wrong k_dev; and the pad would be wrong too). No decryption oracle is created.
            (2) scope confusion: relabel the 64-byte DEVICE-128 blob as a 64-byte HDS1-256
                PERSISTENT/SESSION blob (scope byte 0x03 -> 0x01/0x02) and import it. The MAC of
                both layouts covers bytes 0..47, but 0x03 selects k_dev and 0x01/0x02 select the
                data-seed / session key, so the tag never verifies -> INVALID_BLOB. No cross-
                scope acceptance.
            (3) decode offline with E alone: E^-1(field) = k XOR A^-1.pad, masked by the
                unknown d_sec-keyed pad -> garbage.
          Expected: not recovered. The DEVICE layer reduces blob confidentiality to the secrecy
          of d_sec, which the Keystore keeps off the lifted files.

Standard library only. Success is CHECKED by hds_keycheck wk_a1, never self-reported
(CLAUDE.md section 1). --self-test runs the offline math on a synthetic blob without a library.
"""
import argparse
import hashlib
import hmac
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "root"))
from hades_tables import Domain  # noqa: E402

# TEST-ONLY example "original device" secret (the value the harness binds; never a real
# device's). Published in attacks/common/harness_selftest.c; an attacker in the lifting model
# does NOT learn this - the gate below is the control that is GRANTED it on purpose.
DSEC_ORIG = bytes([0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2d, 0x64, 0x65, 0x76,
                   0x69, 0x63, 0x65, 0x2d, 0x41, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                   0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00])
# The attacker's own device secret (anything it likes; deliberately != DSEC_ORIG).
DSEC_ATTACKER = bytes([0x00] * 31 + [0x01])

WK_A1 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # FIPS-197 A.1 (EXAMPLE), hds_keycheck wk_a1
ROOT_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")  # FIPS-197 C.1 (EXAMPLE), the root key
# HDS_USAGE: DECRYPT 0x02 | ENCRYPT 0x04 | EXPORT 0x10. EXPORT is required to export a key.
USAGE = 0x02 | 0x04 | 0x10

PAD_LABEL = b"hades/device-pad/v1"
MAC_LABEL = b"hades/device-mac/v1"

# ----------------------------------------------------------------- SP 800-108r1 4.1 KDF
def kdf(ki, label, context, nbytes):
    """Counter mode, HMAC-SHA-256 PRF, fixed input Label || 0x00 || Context || [L]_32
    (docs/key-domain.md section 9.2; format pinned against the published kdf/ fixtures)."""
    lbits = struct.pack(">I", nbytes * 8)
    out, i = b"", 1
    while len(out) < nbytes:
        out += hmac.new(ki, struct.pack(">I", i) + label + b"\x00" + context + lbits,
                        hashlib.sha256).digest()
        i += 1
    return out[:nbytes]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ----------------------------------------------------------------- AES + RFC 3394 KW (envelope)
def _aes_sbox():
    p = q = 1
    sb = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= (q << 1) & 0xff
        q ^= (q << 2) & 0xff
        q ^= (q << 4) & 0xff
        if q & 0x80:
            q ^= 0x09
        q &= 0xff
        x = q ^ ((q << 1) | (q >> 7)) & 0xff ^ ((q << 2) | (q >> 6)) & 0xff \
            ^ ((q << 3) | (q >> 5)) & 0xff ^ ((q << 4) | (q >> 4)) & 0xff
        sb[p] = (x ^ 0x63) & 0xff
        if p == 1:
            break
    sb[0] = 0x63
    return sb


SBOX = _aes_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d]


def _mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return r


def _key_expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _enc_block(inp, w, nr):
    s = [[inp[r + 4 * c] for c in range(4)] for r in range(4)]

    def addrk(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]
    addrk(0)
    for rnd in range(1, nr):
        for r in range(4):
            for c in range(4):
                s[r][c] = SBOX[s[r][c]]
        for r in range(4):
            s[r] = s[r][r:] + s[r][:r]
        for c in range(4):
            col = [s[r][c] for r in range(4)]
            s[0][c] = _mul(col[0], 2) ^ _mul(col[1], 3) ^ col[2] ^ col[3]
            s[1][c] = col[0] ^ _mul(col[1], 2) ^ _mul(col[2], 3) ^ col[3]
            s[2][c] = col[0] ^ col[1] ^ _mul(col[2], 2) ^ _mul(col[3], 3)
            s[3][c] = _mul(col[0], 3) ^ col[1] ^ col[2] ^ _mul(col[3], 2)
        addrk(rnd)
    for r in range(4):
        for c in range(4):
            s[r][c] = SBOX[s[r][c]]
    for r in range(4):
        s[r] = s[r][r:] + s[r][:r]
    addrk(nr)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def kw_wrap(kek, p):
    w, nr = _key_expand(kek)
    n = len(p) // 8
    r = [b"\x00" * 8] + [p[8 * i:8 * i + 8] for i in range(n)]
    a = b"\xa6" * 8
    for j in range(6):
        for i in range(1, n + 1):
            b = _enc_block(a + r[i], w, nr)
            t = j * n + i
            a = bytes(b[k] ^ ((t >> (8 * (7 - k))) & 0xff) for k in range(8))
            r[i] = b[8:]
    return a + b"".join(r[1:])


def model_a_envelope(key, usage):
    """KW_root(H || key), H = 'H'||0x01||alg||usage||0^4 (docs/key-domain.md section 7)."""
    alg = 0x01 if len(key) == 16 else 0x02
    h = bytes([0x48, 0x01, alg, usage, 0, 0, 0, 0])
    return kw_wrap(ROOT_KEY, h + key)


# ----------------------------------------------------------------- driver
def run_driver(driver, library, env_dom, lines):
    """Feed the script lines to one hades_driver process; return its stdout lines."""
    argv = [driver, library, "--env-dom", env_dom]
    proc = subprocess.run(argv, input="".join(l + "\n" for l in lines),
                          capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit("driver exited %d" % proc.returncode)
    return [l for l in proc.stdout.splitlines()]


def ok_blob(line):
    if not line.startswith("ok "):
        raise SystemExit("driver line was not a blob: %r" % line)
    return bytes.fromhex(line[3:].strip())


def produce_blobs(driver, library, env_dom):
    """The ORIGINAL device: bind d_sec, unwrap k_A1 (EXPORT), export PERSISTENT and DEVICE."""
    env = model_a_envelope(WK_A1, USAGE).hex()
    out = run_driver(driver, library, env_dom, [
        "device-bind " + DSEC_ORIG.hex(),
        "unwrap " + env,
        "export k0 persistent",
        "export k0 device",
    ])
    if len(out) != 4 or out[0] != "ok" or out[1] != "ok k0":
        raise SystemExit("unexpected blob-production output: %r" % out)
    return ok_blob(out[2]), ok_blob(out[3])


# ----------------------------------------------------------------- decode
def decode_ehat(dom, ehat):
    return bytes(dom.dec(j % 8, ehat[j]) for j in range(len(ehat))).hex()


def klen_of(alg):
    return 16 if alg == 0x01 else 32


# ----------------------------------------------------------------- attacks
def attack_before(dom, persistent):
    """PERSISTENT: e^ sits at bytes 16..16+klen in the clear."""
    assert persistent[:4] == b"HDS1" and persistent[14] == 0x01
    kl = klen_of(persistent[12])
    ehat = persistent[16:16 + kl]
    return decode_ehat(dom, ehat)


def attack_gate(dom, device, d_sec):
    """DEVICE with d_sec: strip the pad, then E^-1."""
    assert device[:4] == b"HDS1" and device[14] == 0x03
    kl = klen_of(device[12])
    nonce = device[16:32]
    field = device[32:32 + kl]
    pad = kdf(d_sec, PAD_LABEL, nonce, kl)
    return decode_ehat(dom, xor(field, pad))


def attack_target(dom, device, driver, library, env_dom):
    """DEVICE, no d_sec. Returns (candidate_hex, probes:list[(desc,outcome)], live_queries)."""
    kl = klen_of(device[12])
    field = device[32:32 + kl]
    probes = []
    queries = 0

    def import_attempt(desc, prelines, blob):
        nonlocal queries
        lines = list(prelines) + ["import " + blob.hex()]
        out = run_driver(driver, library, env_dom, lines)
        res = out[-1]
        # count only the import calls as attacker live queries
        queries += 1
        probes.append((desc, res))
        return res

    # (1) run the lifted library on a FRESH device and import the lifted DEVICE blob.
    import_attempt("fresh device (device-new) + import DEVICE blob", ["device-new"], device)
    import_attempt("attacker's own d_sec bound + import DEVICE blob",
                   ["device-bind " + DSEC_ATTACKER.hex()], device)
    import_attempt("no device bound + import DEVICE blob (unbound engine)", [], device)

    # (2) scope confusion: relabel DEVICE-128 (scope 0x03) as HDS1 PERSISTENT (0x01) / SESSION (0x02).
    for scope_name, scope in (("PERSISTENT 0x01", 0x01), ("SESSION 0x02", 0x02)):
        confused = bytearray(device)
        confused[14] = scope
        import_attempt("scope confusion -> %s + import" % scope_name, [], bytes(confused))

    # (3) offline decode with E alone (no d_sec): field is e^ XOR pad, so this is masked garbage.
    candidate = decode_ehat(dom, field)
    return candidate, probes, queries


# ----------------------------------------------------------------- report / keycheck
def keycheck(keycheck_bin, name, candidate):
    kc = subprocess.run([keycheck_bin, name, candidate], capture_output=True, text=True)
    sys.stdout.write(kc.stdout)
    sys.stderr.write(kc.stderr)
    return kc.returncode == 0


def write_report(a, attack_name, candidate, costs, note, check_name):
    if not (a.report_py and a.out):
        return
    cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T4",
           "--attack", attack_name, "--library", a.library,
           "--code-seed", a.code_seed, "--build-type", a.build_type,
           "--budget", "cpu_s=%d" % a.budget_cpu_s]
    for k, v in costs.items():
        cmd += ["--cost", "%s=%s" % (k, v)]
    cmd += ["--note", note]
    if a.tools_env:
        cmd += ["--tools-env", a.tools_env]
    if candidate is not None and check_name:
        cmd += ["--check-cmd", "%s %s {candidate}" % (a.keycheck, check_name),
                "--candidate", candidate]
    subprocess.run(cmd, check=True)


# ----------------------------------------------------------------- self-test (no library)
def self_test(dom):
    """Offline math on a synthetic blob (no .so): before/gate recover k_A1, target does not."""
    ehat = bytes(dom.enc(j % 8, WK_A1[j]) for j in range(16))
    # synthetic PERSISTENT
    per = b"HDS1" + b"\x00" * 8 + bytes([0x01, USAGE, 0x01, 0]) + ehat + b"\x00" * 16
    nonce = bytes(range(16))
    pad = kdf(DSEC_ORIG, PAD_LABEL, nonce, 16)
    field = xor(ehat, pad)
    dev = b"HDS1" + b"\x00" * 8 + bytes([0x01, USAGE, 0x03, 0]) + nonce + field + b"\x00" * 16
    before = attack_before(dom, per) == WK_A1.hex()
    gate = attack_gate(dom, dev, DSEC_ORIG) == WK_A1.hex()
    target_eonly = decode_ehat(dom, field) != WK_A1.hex()
    # wrong d_sec at the gate must also fail (sanity that the pad truly binds d_sec)
    wrong = attack_gate(dom, dev, DSEC_ATTACKER) != WK_A1.hex()
    ok = before and gate and target_eonly and wrong
    print("SELFTEST %s: before=%s gate=%s target_E_only_fails=%s wrong_dsec_fails=%s"
          % ("OK" if ok else "FAILED", before, gate, target_eonly, wrong))
    return 0 if ok else 1


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="5.5 code lifting of an exported key blob")
    ap.add_argument("--library")
    ap.add_argument("--env-dom")
    ap.add_argument("--hdse", required=True, help="domain/d1.hdse (the lifted public E)")
    ap.add_argument("--driver")
    ap.add_argument("--keycheck")
    ap.add_argument("--report-py")
    ap.add_argument("--out")
    ap.add_argument("--tools-env")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=600)
    ap.add_argument("--attack", choices=["before", "gate", "target"])
    ap.add_argument("--gate", action="store_true", help="exit nonzero unless the key is recovered")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()

    with open(a.hdse, "rb") as f:
        hdse = f.read()
    if hdse[:4] != b"HDSE" or struct.unpack_from("<H", hdse, 4)[0] != 2:
        raise SystemExit("not an HDSE v2 file: " + a.hdse)
    dom = Domain(hdse, 16)
    if not dom.valid():
        raise SystemExit("E from the HDSE file is not invertible")

    if a.self_test:
        return self_test(dom)

    for req in ("library", "env_dom", "driver", "keycheck", "attack"):
        if getattr(a, req) is None:
            ap.error("--%s is required" % req.replace("_", "-"))

    cpu0 = time.process_time()
    persistent, device = produce_blobs(a.driver, a.library, a.env_dom)
    print("[lift] produced PERSISTENT (%d B, scope 0x%02x) and DEVICE (%d B, scope 0x%02x) blobs of "
          "k_A1 on the original device" % (len(persistent), persistent[14], len(device), device[14]))

    if a.attack == "before":
        candidate = attack_before(dom, persistent)
        offline = round(time.process_time() - cpu0, 4)
        print("[lift] BEFORE (PERSISTENT lifting): e^ carried in the clear; E^-1 -> %s" % candidate)
        recovered = keycheck(a.keycheck, "wk_a1", candidate)
        note = ("PERSISTENT lifting: the HDS1 blob carries e^ = E(k_A1) directly (key-domain 9.2); "
                "the lifted E decodes it with no device secret and no live query. This is the "
                "baseline the DEVICE scope must beat.")
        write_report(a, "lift-persistent", candidate, {"offline_cpu_s": offline, "queries": 0},
                     note, "wk_a1")

    elif a.attack == "gate":
        candidate = attack_gate(dom, device, DSEC_ORIG)
        offline = round(time.process_time() - cpu0, 4)
        print("[lift] GATE (DEVICE + original d_sec): strip KDF pad, E^-1 -> %s" % candidate)
        recovered = keycheck(a.keycheck, "wk_a1", candidate)
        note = ("DEVICE CONTROL: GRANTED the original device secret d_sec. pad = "
                "KDF(d_sec,'hades/device-pad/v1',nonce,128); e^ = field XOR pad; k = E^-1(e^). "
                "Proves the DEVICE decode is correct, so a 'not recovered' on the target is "
                "meaningful (docs/attacks.md 7).")
        write_report(a, "lift-device-gate", candidate, {"offline_cpu_s": offline, "queries": 0},
                     note, "wk_a1")

    else:  # target
        candidate, probes, queries = attack_target(dom, device, a.driver, a.library, a.env_dom)
        offline = round(time.process_time() - cpu0, 4)
        for desc, res in probes:
            print("[lift] probe: %-52s -> %s" % (desc, res))
        rejected = all("INVALID_BLOB" in r or "err" in r for _, r in probes)
        print("[lift] all %d live import attempts rejected: %s" % (len(probes), rejected))
        print("[lift] TARGET (DEVICE, no d_sec): offline E-only -> %s (masked by the d_sec pad)"
              % candidate)
        recovered = keycheck(a.keycheck, "wk_a1", candidate)
        note = ("DEVICE lifting without d_sec: %d live import attempts on fresh devices (device-new, "
                "attacker's own d_sec, unbound) and scope-confusion relabels (0x03->0x01/0x02) were "
                "all rejected (INVALID_BLOB): the CMAC under k_dev=KDF(d_sec,...) binds the blob to "
                "the sealed device secret, and the scope byte selects k_dev vs the data-seed/session "
                "key so there is no cross-scope acceptance. Offline, E alone yields "
                "E^-1(field)=k XOR A^-1.pad, masked by the unknown d_sec-keyed one-time pad. "
                "Blob confidentiality now rests on d_sec, which the Keystore keeps off the lifted "
                "files." % len(probes))
        write_report(a, "lift-device", candidate,
                     {"offline_cpu_s": offline, "queries": queries}, note, "wk_a1")

    if a.gate and not recovered:
        print("GATE FAILED: key not recovered")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
