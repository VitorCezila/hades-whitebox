#!/usr/bin/env python3
"""T4 - HDS1 import-verify forgery oracle (attacks/hds1, step 4.7).

Attacker-side, stdlib-only Python 3. The pinned Side-Channel Marvels tools (TracerGrind +
texttrace) are invoked as subprocesses, never vendored. The attack reads ONLY the PUBLIC
interface: the compiled .so, the target driver (attacks/common/driver.c), the public header
(runtime/include/hds_engine.h) and the published docs (key-domain.md section 9, section 9.2;
table-format.md). It does NOT read runtime/src/** or generator/**.

The weakness (key-domain.md section 9.2, honest-limit of step 2.8)
  HDS1 import validates the blob by computing the masked AES-CMAC tag T of the submitted bytes
  and folding (t0 XOR T_blob) XOR t1 into a single OR (no early exit; the MAC is always
  computed, every field decided at once). t0 XOR t1 = T are the two Boolean shares of the tag,
  so that fold forms the UNMASKED 16-byte value

        combine = (t0 XOR T_blob) XOR t1 = T XOR T_blob

  in memory on every import, even on a reject. A tracer/debugger that reads that intermediate
  learns T XOR T_blob; since the attacker chose T_blob, it learns T -- the correct tag of ANY
  blob it submits. That is a forgery oracle.

Why there is NO offline route (unlike E, 4.6)
  T is a masked AES-CMAC under the data-seed MAC key k_mac, which lives in the .so only as its
  domain-encoded form and is used only through the per-invocation-masked cipher. There is no
  static tag to read: the combine only exists while a live import runs. So every observation
  must come from a LIVE import captured under TracerGrind. If the pinned tools or the driver
  are absent there is no recovery path (the gate is only ever run with the tools present).

The forgery (what success means)
  1. Take a PUBLISHED HDS1 fixture (hds1/manifest.txt, data seed 1 = the seed the library
     embeds, key = FIPS-197 C.1 000102..0f, alg AES-128). Blob layout (key-domain.md section 9.2):
       [0:4]  "HDS1"   [4:12] app tag   [12] alg   [13] usage   [14] scope   [15] reserved
       [16:16+klen] e-hat   [last 16] CMAC tag T_blob    (MAC covers bytes 0 .. 15+klen)
  2. Forge a blob the generator never issued: keep the e-hat (so the imported key is still the
     C.1 key) but change the USAGE byte to a different valid value (nonzero, no unknown bit).
     Its CMAC no longer matches, so an honest engine rejects it (INVALID_BLOB, no slot).
  3. Oracle (LIVE, under TracerGrind): import the forged blob with CHOSEN tags T_blob = Z_j and
     read the combine T XOR Z_j out of the trace -> T (we know Z_j). See recover_tag().
  4. Set the forged blob's tag := recovered T and import it again -> the engine accepts (ok k0).
  5. Confirm the forged key is LIVE and equals the C.1 key WITHOUT extracting key bytes: encrypt
     under k0 and let harness_selftest verify the GCM output against the reference GCM under the
     PUBLIC C.1 key (an "ENC <key> <aad> <pt>" expect line). The engine never hands over bytes.

How T is extracted from the trace (candidate_tags) -- CORRECTED MODEL (step 4.7)
  key-domain.md section 9.2 says a debugger learns T XOR T_blob at the fold. That is a REGISTER
  read: the unmasked fold (t0 XOR T_blob) XOR t1 = T XOR T_blob is computed and OR-reduced in
  registers/SIMD and is NEVER written to memory byte-addressably, so TracerGrind's [M] DATA channel
  (memory accesses only) cannot see it. The first attempt looked for that memory value and failed
  (it locked onto the tag ECHO, the submitted T_blob loaded for the compare, whose only constant is
  0 -> recovered tag all-zero, import rejected).
  What the [M] trace DOES carry at the tag compare: the tag echo (column[j] = Z_j[i]) and the TWO
  Boolean shares t0, t1 of the masked AES-CMAC tag, loaded/stored as the masked compare runs.
  Within one trace t0 XOR t1 = T; across traces T is invariant while each share is fresh-random. So
  T is recovered by RECOMBINING the shares: capture m = --queries live imports (chosen tags Z_j),
  address-index each trace by (INS_ADDRESS, occurrence-from-EOF, byte) as the 4.5 DCA does (the
  import is control-flow oblivious, so keys align; only the TAIL need be parsed), and find the PAIR
  of memory buffers whose per-byte values XOR to a CONSTANT across all m traces (both varying per
  trace, neither an echo). That per-byte constant, in buffer order, is T -- zero tag bytes included.
  The 16-byte shares appear as buffer groups (one 16-byte SIMD record, or one instruction visited
  16 times in a byte loop); the extractor pairs buffer groups by matching (occurrence, byte)
  coordinate. Masking lets several masked states share a per-invocation mask and give a spurious
  constant XOR, so candidate_tags returns a ranked list (share pairs nearest the compare first,
  each forward and reversed) and the LIVE import picks the true T (it alone imports). A debugger
  needs ONE observation (read t0 and t1, or T XOR T_blob, in registers at the fold); the queries
  only disambiguate the trace columns, so the reported query count is the trace cost, not the
  oracle's information cost.

Before/after (step 5.8a). A verify-side countermeasure was added to HDS1 import. --gate runs the
oracle against the pre-countermeasure control libhades_sealed_nodecoy.so (the decoys off): the
blob must still forge and GCM-verify live -> FORGERY ACCEPTED (this proves the oracle works, §7
decision 6). --target runs the SAME oracle against the shipped libhades_sealed.so and expects it
to be DEFEATED: the candidate tags collapse and none imports -> FORGERY NOT RECOVERED; a FORGERY
ACCEPTED on the shipped target would be a real break of the countermeasure. The oracle itself is
unchanged across the two modes -- only the measured library and the expected verdict differ.

Authoritative numbers come from CI (the ctests in attacks/CMakeLists.txt). The extraction math
is validated here against a synthetic trace (--self-test). No security claim is made (CLAUDE.md
section 1): this is a measured, documented break/cost (key-domain.md section 9.2).
"""
import argparse
import collections
import os
import random
import shlex
import subprocess
import sys
import time

C1_KEY = "000102030405060708090a0b0c0d0e0f"  # FIPS-197 C.1 key (PUBLIC, example only)
HDS1_MAGIC = b"HDS1"
USAGE_ALL = 0x3F          # all valid usage bits (hds_engine.h)
USAGE_ENC_DEC = 0x06      # HDS_USAGE_ENCRYPT | HDS_USAGE_DECRYPT


# -------------------------------------------------------------------- fixture / forge
def pick_fixture(blob_dir):
    """A PUBLISHED HDS1 fixture under data seed 1 whose key is the FIPS-197 C.1 key (AES-128).
    manifest.txt lines are 'seed usage key_hex blob_hex'. Returns the 48-byte blob bytes."""
    path = os.path.join(blob_dir, "hds1", "manifest.txt")
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4:
                continue
            seed, _usage, key_hex, blob_hex = parts
            if seed != "1" or key_hex.lower() != C1_KEY:
                continue
            blob = bytes.fromhex(blob_hex)
            if blob[:4] == HDS1_MAGIC and blob[12] == 0x01 and len(blob) == 48:
                return blob
    raise ValueError("no AES-128 C.1 HDS1 fixture under data seed 1 in " + path)


def forge_usage(orig_usage):
    """A valid usage (nonzero, no unknown bit) that DIFFERS from the fixture's and still carries
    ENCRYPT|DECRYPT (so the forged key can be exercised for the GCM check)."""
    for cand in (USAGE_ALL, USAGE_ENC_DEC, 0x07, 0x16, 0x26):
        if cand != orig_usage and (cand & ~USAGE_ALL) == 0 and (cand & USAGE_ENC_DEC) == USAGE_ENC_DEC:
            return cand
    raise ValueError("could not pick a forged usage distinct from 0x%02x" % orig_usage)


def forge_base(fixture):
    """The MAC-covered prefix (bytes 0 .. len-16) with the usage byte changed. e-hat is left
    untouched, so the imported key is still the C.1 key. The 16-byte tag is appended by callers."""
    maclen = len(fixture) - 16
    base = bytearray(fixture[:maclen])
    orig = base[13]
    base[13] = forge_usage(orig)
    return bytes(base), orig, base[13]


# -------------------------------------------------------------------- trace parsing
def _tool(tools_dir, *parts):
    return os.path.join(tools_dir, *parts) if tools_dir else None


def _parse_m(line):
    """One [M] memory record -> (ins_hex, mode, data_hex) or None (same grammar as masked/dca.py)."""
    parts = line.split()
    try:
        ins = parts[parts.index("INS_ADDRESS:") + 1]
        mode = parts[parts.index("MODE:") + 1]
        data = parts[parts.index("DATA:") + 1]
    except (ValueError, IndexError):
        return None
    return ins, mode, data


def _index_trace(lines, seg_maxlen, seg_cap):
    """ADDRESS-INDEXED trace keyed by (INS_ADDRESS, occurrence, byte), fed REVERSED (EOF first) so
    occurrences count from the end and only the TAIL is parsed (the import is control-flow
    oblivious, so the keys align across traces). Returns (samples, recency, total): recency[key] is
    the global [M]-record index from EOF (0 = the very last access), so the verify window is the
    records with the SMALLEST recency -- the tag compare sits at the end of the import."""
    occ = {}
    samples = {}
    recency = {}
    total = 0
    g = 0
    for line in lines:
        if line[:3] != "[M]":
            continue
        rec = _parse_m(line)
        if rec is None:
            continue
        ins, _mode, data = rec
        ln = len(data) // 2
        if ln == 0 or ln > seg_maxlen:
            continue
        try:
            ins = int(ins, 16)
        except ValueError:
            continue
        k = occ.get(ins, 0)
        occ[ins] = k + 1
        for b in range(ln):
            try:
                val = int(data[2 * b:2 * b + 2], 16)
            except ValueError:
                break
            key = (ins, k, b)
            samples[key] = val
            recency[key] = g
            total += 1
        g += 1
        if seg_cap and total >= seg_cap:
            break
    return samples, recency, total


def _read_tail(path, tail_bytes):
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        if tail_bytes and sz > tail_bytes:
            f.seek(sz - tail_bytes)
            f.readline()
        data = f.read()
    return data.decode("utf-8", "replace").splitlines()


def _align(dicts):
    """Per-trace dicts -> equal-length byte vectors over the keys COMMON to every trace."""
    common = set(dicts[0])
    for d in dicts[1:]:
        common &= set(d)
    keys = sorted(common)
    vecs = [bytes(d[k] for k in keys) for d in dicts]
    return keys, vecs


# -------------------------------------------------------------------- extraction
def recover_tag(vecs, zblobs, min_distinct):
    """Recover the 16-byte tag T from aligned trace columns.

    A column is a candidate for position i when column[j] XOR Z_j[i] is CONSTANT over all j. TWO
    column types satisfy that (and the plain generalised two-blob diff cannot tell them apart,
    because echo and fold share the same difference Z_a XOR Z_b):

      * the tag-echo: the submitted tag byte itself, loaded/stored for the compare, column[j] =
        Z_j[i], so the constant is 0 for EVERY position -- and there are many such columns;
      * the genuine fold combine[i] = T[i] XOR Z_j[i], whose constant is T[i].

    The positive discriminator is the VALUE of the constant, not its frequency: the echo is always
    0, the fold is T[i]. So per position, prefer a NONZERO constant (the fold) over 0 (the echo).
    When T[i] == 0 the fold's constant is also 0 and coincides with the echo -- but then 0 is the
    right answer anyway, so taking 0 when no nonzero candidate exists is correct. A random/noise
    column produces a nonzero constant only with probability 256^-(m-1), so with m>=4 the only
    nonzero candidate is the true fold. (The earlier version took most_common across all constants
    and the ubiquitous echo 0 outvoted the fold, yielding T=0 -- the bug this fixes.)

    min_distinct (>=2) only requires Z_.[i] to actually vary, which rejects fixed columns; the
    strength is the m-trace constancy. Returns (T_bytes_or_None, per_position_diagnostic) where
    each diagnostic entry is (kind, value, support) with kind in {"fold", "zero", "none"}."""
    if not vecs:
        return None, []
    m = len(vecs)
    width = len(vecs[0])
    md = min(min_distinct, m)
    nz = [collections.Counter() for _ in range(16)]  # nonzero constants = the fold T[i]
    zero_support = [0] * 16                           # constant-0 columns = echo (or T[i]==0 fold)
    zcols = [[z[i] for z in zblobs] for i in range(16)]
    zdistinct = [len(set(zcols[i])) >= md for i in range(16)]
    for col in range(width):
        column = [vecs[j][col] for j in range(m)]
        for i in range(16):
            if not zdistinct[i]:
                continue
            xs = column[0] ^ zcols[i][0]
            ok = True
            for j in range(1, m):
                if (column[j] ^ zcols[i][j]) != xs:
                    ok = False
                    break
            if ok:
                if xs == 0:
                    zero_support[i] += 1
                else:
                    nz[i][xs] += 1
    T = bytearray(16)
    per = []
    complete = True
    for i in range(16):
        if nz[i]:
            val, cnt = nz[i].most_common(1)[0]
            T[i] = val
            per.append(("fold", val, cnt))
        elif zero_support[i] > 0:
            T[i] = 0
            per.append(("zero", 0, zero_support[i]))
        else:
            complete = False
            T[i] = 0
            per.append(("none", 0, 0))
    return (bytes(T) if complete else None), per


# ------------------------------------------------------ share recombination (the real observable)
# CORRECTED MODEL (confirmed on the real trace, step 4.7). The unmasked fold combine = T XOR T_blob
# that key-domain.md section 9.2 describes is formed and OR-reduced in REGISTERS/SIMD; it is never
# written to memory byte-addressably, so TracerGrind's [M] DATA channel cannot see it (that is a
# REGISTER read at the fold instruction, the debugger's view). What the [M] trace DOES carry at the
# tag compare is (a) the submitted tag T_blob (the echo, column[j] = Z_j[i]) and (b) the two Boolean
# shares t0, t1 of the masked AES-CMAC tag, loaded/stored as the compare runs. Within one trace
# t0 XOR t1 = T; across traces T is invariant while each share is fresh-random. So T is recovered by
# RECOMBINING the shares: a pair of [M] columns (A, B) with A[j] XOR B[j] CONSTANT over all m traces,
# both varying per trace and neither an echo, carries a tag byte. The attack reads the shares, not
# the fold. (recover_tag above -- the nonzero-"fold" reader -- is kept only for the self-test
# regression: it returns the all-zero tag on this trace, exactly the earlier CI failure.)
def _xor_const(col_a, col_b, m):
    """The constant c if col_a[j] XOR col_b[j] == c for all j, else None."""
    c = col_a[0] ^ col_b[0]
    for j in range(1, m):
        if (col_a[j] ^ col_b[j]) != c:
            return None
    return c


def classify_columns(keys, vecs, zblobs):
    """Split aligned columns into echoes (col == the submitted tag byte Z_.[p]; these locate the
    verify window and are excluded as operands) and varying share candidates (vary per trace, not
    an echo, not fixed). Returns (echoes: {col: p}, varying: [col])."""
    m = len(vecs)
    zcols = [[z[i] for z in zblobs] for i in range(16)]
    echoes = {}
    varying = []
    for c in range(len(keys)):
        column = [vecs[j][c] for j in range(m)]
        if len(set(column)) == 1:
            continue  # fixed: not a fresh share
        p = None
        for pp in range(16):
            if all(column[j] == zcols[pp][j] for j in range(m)):
                p = pp
                break
        if p is not None:
            echoes[c] = p
        else:
            varying.append(c)
    return echoes, varying


def candidate_tags(keys, vecs, recency, zblobs, window_margin, max_groups, max_cols, max_cands,
                   verbose=False):
    """Recover T by recombining the masked-CMAC tag shares (see the block comment). The tag echo and
    the two 16-byte shares t0, t1 appear in memory as BUFFER groups -- one instruction holding 16
    DATA bytes (SIMD / __m128i) or one instruction visited 16 times in a byte loop (occurrences
    0..15). Both shapes become an instruction-group keyed by its (occurrence, byte) coordinates. Two
    share buffers are the pair (A, B) whose per-coordinate values XOR to a CONSTANT across all m
    traces (both varying per trace, neither an echo); that per-coordinate constant, read in
    coordinate order, is a tag byte -- including zero tag bytes (no nonzero filter). Masking lets
    several masked states share a per-invocation mask and yield a spurious constant XOR, so this
    returns an ordered list of candidate tags (most-recent buffer pairs first, each forward and
    reversed for the loop direction) and the live import picks the true T. Anchored to the verify
    window (records near the echoes) to stay tractable."""
    m = len(vecs)
    echoes, varying = classify_columns(keys, vecs, zblobs)
    if echoes:
        bound = max(recency[c] for c in echoes) + window_margin
        win = [c for c in varying if recency[c] <= bound]
    else:
        win = sorted(varying, key=lambda c: recency[c])[:max_cols * 4]
    # Group window columns by instruction into (occ, byte) -> column; a 16-byte buffer is a group
    # with >= 16 coordinates (SIMD: occ fixed, byte 0..15; byte loop: occ 0..15, byte 0).
    ins_groups = {}
    for c in win:
        ins, occ, b = keys[c]
        ins_groups.setdefault(ins, {})[(occ, b)] = c
    bufs = [g for g in ins_groups.values() if len(g) >= 16]

    def grec(g):
        return min(recency[c] for c in g.values())

    bufs.sort(key=grec)
    bufs = bufs[:max_groups]
    if verbose:
        print("[forge] classify: %d echo cols, %d varying (%d in window); %d buffer groups paired"
              % (len(echoes), len(varying), len(win), len(bufs)), file=sys.stderr)
    cache = {}

    def col(c):
        v = cache.get(c)
        if v is None:
            v = [vecs[j][c] for j in range(m)]
            cache[c] = v
        return v

    scored = []
    for a in range(len(bufs)):
        gA = bufs[a]
        for bb in range(a + 1, len(bufs)):
            gB = bufs[bb]
            common = sorted(coord for coord in gA if coord in gB)
            if len(common) < 16:
                continue
            dvals = []
            ok = True
            for coord in common[:16]:  # the 16 lowest coordinates = buffer positions 0..15
                d = _xor_const(col(gA[coord]), col(gB[coord]), m)
                if d is None:
                    ok = False
                    break
                dvals.append(d)
            if not ok or len(dvals) < 16:
                continue
            T = bytes(dvals[:16])
            score = min(grec(gA), grec(gB))
            if any(T):
                scored.append((score, T))
            Tr = bytes(dvals[:16][::-1])  # buffer filled high->low
            if any(Tr):
                scored.append((score, Tr))

    scored.sort(key=lambda sv: sv[0])  # most-recent (closest to the tag compare) first
    seen = set()
    uniq = []
    for _score, T in scored:
        if T in seen or not any(T):
            continue
        seen.add(T)
        uniq.append(T)
        if len(uniq) >= max_cands:
            break
    return uniq


# -------------------------------------------------------------------- live capture
def capture(driver, lib, base, zblobs, tools_dir, workdir, deadline_s, seg_maxlen, seg_cap, filt,
            tail_bytes, verbose, env_dom=None):
    """One TracerGrind process per chosen tag Z_j: import the forged (base || Z_j) blob (rejected,
    but the CMAC + fold still run). Returns (keys, vecs, trace_bytes) or None if the tools/driver
    are unavailable or no trace parsed."""
    valgrind = _tool(tools_dir, "prefix", "bin", "valgrind")
    texttrace = _tool(tools_dir, "prefix", "bin", "texttrace")
    if not (driver and tools_dir and valgrind and texttrace and os.path.exists(driver)
            and os.path.exists(valgrind) and os.path.exists(texttrace)):
        return None
    dicts = []
    recs = []
    used_z = []
    total_bytes = 0
    tstart = time.time()
    for j, z in enumerate(zblobs):
        if j > 0 and time.time() - tstart > deadline_s:
            print("[forge] acquisition deadline reached after %d queries" % j, file=sys.stderr)
            break
        blob = base + bytes(z)
        script = os.path.join(workdir, "forge_q%d.script" % j)
        raw = os.path.join(workdir, "forge_q%d.trace" % j)
        txt = os.path.join(workdir, "forge_q%d.txt" % j)
        try:
            with open(script, "w") as f:
                f.write("import %s\n" % blob.hex())
            cmd = [valgrind, "--tool=tracergrind"]
            if filt:
                cmd += ["--filter=%s" % filt]
            cmd += ["--output=%s" % raw, driver, lib, "--script", script]
            if env_dom:
                cmd += ["--env-dom", env_dom]  # provision the domain over the root (Phase 5)
            subprocess.run(cmd, capture_output=True, check=True, timeout=600)
            subprocess.run([texttrace, raw, txt], capture_output=True, check=True, timeout=600)
            tb = os.path.getsize(txt)
            total_bytes = max(total_bytes, tb)
            tail = _read_tail(txt, tail_bytes)
            samples, rec_map, nsamp = _index_trace(reversed(tail), seg_maxlen, seg_cap)
        except (subprocess.SubprocessError, OSError) as e:
            if verbose:
                print("[forge] query %d failed: %s" % (j, e), file=sys.stderr)
            continue
        finally:
            for f in (raw, txt, script):
                try:
                    os.remove(f)
                except OSError:
                    pass
        if j == 0 and verbose:
            print("[forge] query0: %d samples kept from the trace tail" % nsamp, file=sys.stderr)
        if samples:
            dicts.append(samples)
            recs.append(rec_map)
            used_z.append(z)
    if len(dicts) < 2:
        return None
    keys, vecs = _align(dicts)
    recency = [min(r[k] for r in recs) for k in keys]
    if verbose:
        print("[forge] aligned %d traces on %d common sample columns" % (len(vecs), len(keys)),
              file=sys.stderr)
    return used_z, keys, vecs, recency, total_bytes


# -------------------------------------------------------------------- driver / harness
def _run_driver(driver, lib, script_lines, out_path, env_dom=None):
    """Run the driver on a one-off script and return its output lines, or None if the driver
    cannot be executed (missing, not an ELF, timeout)."""
    script = out_path + ".script"
    try:
        with open(script, "w") as f:
            f.write("\n".join(script_lines) + "\n")
        cmd = [driver, lib, "--script", script]
        if env_dom:
            cmd += ["--env-dom", env_dom]  # provision the domain over the root (Phase 5)
        with open(out_path, "w") as o:
            subprocess.run(cmd, stdout=o, stderr=subprocess.DEVNULL, timeout=120)
        with open(out_path, encoding="utf-8") as f:
            return [ln.rstrip("\n") for ln in f]
    except (OSError, subprocess.SubprocessError):
        return None


def gate_check(a, base, T, workdir):
    """Import (base || T), encrypt under the forged key, and let harness_selftest verify the GCM
    output against the reference GCM under the PUBLIC C.1 key. Returns (accepted, harness_stdout,
    expect_path, out_path)."""
    pt = bytes(range(16, 48))  # 32 known bytes (public)
    blob = (base + bytes(T)).hex()
    script_lines = ["import %s" % blob, "encrypt k0 - %s" % pt.hex(), "release k0"]
    out_path = os.path.join(workdir, "forge_gate.out")
    out = _run_driver(a.driver, a.library, script_lines, out_path, a.env_dom)
    expect_path = os.path.join(workdir, "forge_gate.expect")
    with open(expect_path, "w") as f:
        f.write("= ok k0\n")
        f.write("ENC %s - %s\n" % (C1_KEY, pt.hex()))
        f.write("= ok\n")
    if out is None:
        return False, "driver could not be executed", expect_path, out_path
    import_ok = len(out) >= 1 and out[0].startswith("ok k")
    try:
        hc = subprocess.run([a.harness_selftest, "check", expect_path, out_path],
                            capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as e:
        return False, "harness_selftest could not be executed: %s" % e, expect_path, out_path
    sys.stdout.write(hc.stdout)
    sys.stderr.write(hc.stderr)
    harness_ok = "HARNESS OK" in hc.stdout
    return (import_ok and harness_ok), hc.stdout, expect_path, out_path


def import_batch(a, base, cands, workdir):
    """Test every candidate tag in ONE driver process (one engine init): line i imports
    (base || cands[i]); the engine prints 'ok k<n>' for a forged blob it accepts, 'err INVALID_BLOB'
    otherwise. Returns (winner_tag, n_imported) where winner is the first accepted candidate, or
    (None, 0). Only the true tag is accepted, so at most one slot is created."""
    if not cands:
        return None, 0
    lines = ["import %s" % (base + bytes(c)).hex() for c in cands]
    out = _run_driver(a.driver, a.library, lines, os.path.join(workdir, "forge_probe.out"), a.env_dom)
    if out is None:
        return None, 0
    n_ok = 0
    winner = None
    for i, ln in enumerate(out):
        if i < len(cands) and ln.startswith("ok k"):
            n_ok += 1
            if winner is None:
                winner = cands[i]
    return winner, n_ok


def negctl_check(a, base, workdir):
    """Negative control: NO oracle. Guess the tag (all zero) and import the forged blob -- an
    honest engine must reject it (INVALID_BLOB, no slot). Returns (rejected, driver_first_line)."""
    guess = bytes(16)  # a guessed tag; without the oracle it is wrong
    blob = (base + guess).hex()
    out_path = os.path.join(workdir, "forge_negctl.out")
    out = _run_driver(a.driver, a.library, ["import %s" % blob], out_path, a.env_dom)
    if out is None:
        return None, "driver could not be executed"
    first = out[0] if out else ""
    rejected = not first.startswith("ok k")
    return rejected, first


# -------------------------------------------------------------------- report
def write_report(a, result_recovered, T, costs, note, check_cmd):
    if not (a.report_py and a.out):
        return
    cmd = [sys.executable, a.report_py, "--out", a.out, "--target", "T4",
           "--attack", "forgery-oracle", "--library", a.library,
           "--code-seed", a.code_seed, "--build-type", "Release",
           "--budget", "cpu_s=%d" % a.budget_cpu_s,
           "--budget", "queries=%d" % a.queries]
    for k, v in costs.items():
        cmd += ["--cost", "%s=%s" % (k, v)]
    cmd += ["--note", note]
    if a.tools_env:
        cmd += ["--tools-env", a.tools_env]
    if result_recovered and T is not None and check_cmd:
        cmd += ["--check-cmd", check_cmd, "--candidate", T.hex()]
    subprocess.run(cmd, check=True)


# -------------------------------------------------------------------- self-test
def _legacy_recover(vecs, zblobs, min_distinct):
    """The ORIGINAL (buggy) selection: most_common over ALL constants incl. 0. Kept only so the
    self-test can prove it is fooled by the tag-echo. Not used by the attack."""
    m = len(vecs)
    md = min(min_distinct, m)
    per = [collections.Counter() for _ in range(16)]
    zcols = [[z[i] for z in zblobs] for i in range(16)]
    for col in range(len(vecs[0])):
        column = [vecs[j][col] for j in range(m)]
        for i in range(16):
            if len(set(zcols[i])) < md:
                continue
            xs = column[0] ^ zcols[i][0]
            if all((column[j] ^ zcols[i][j]) == xs for j in range(1, m)):
                per[i][xs] += 1
    return bytes(per[i].most_common(1)[0][0] if per[i] else 0 for i in range(16))


def _build_trace(records, m):
    """records: list of (ins, occ, per_trace_bytes) in MOST-RECENT-FIRST order (recency 0, 1, ...).
    per_trace_bytes is a list of m byte-lists of equal width. Returns (keys, vecs, recency) in the
    shape capture() produces."""
    keys = []
    cols = []       # per column: [value_trace0, ..., value_trace_{m-1}]
    recency = []
    for rec_idx, (ins, occ, per_trace) in enumerate(records):
        width = len(per_trace[0])
        for b in range(width):
            keys.append((ins, occ, b))
            cols.append([per_trace[j][b] for j in range(m)])
            recency.append(rec_idx)
    vecs = [bytes(cols[c][j] for c in range(len(cols))) for j in range(m)]
    return keys, vecs, recency


def _synth_shares(rng, T, m, byte_wise):
    """A synthetic trace modelling the REAL import verify (step 4.7): NO materialized combine; the
    tag echo and the two masked AES-CMAC shares t0, t1 (t0 XOR t1 = T) in memory, plus a spurious
    same-mask pair and noise. byte_wise picks the storage layout. Returns (keys, vecs, recency,
    zblobs)."""
    zblobs = [[rng.randrange(256) for _ in range(16)] for _ in range(m)]
    t0 = [[rng.randrange(256) for _ in range(16)] for _ in range(m)]
    t1 = [[t0[j][i] ^ T[i] for i in range(16)] for j in range(m)]       # t0 XOR t1 = T
    mask = [[rng.randrange(256) for _ in range(16)] for _ in range(m)]  # a per-invocation mask
    sa = [rng.randrange(256) for _ in range(16)]                        # two unrelated states...
    sb = [rng.randrange(256) for _ in range(16)]                        # ...masked by the SAME mask
    ma = [[sa[i] ^ mask[j][i] for i in range(16)] for j in range(m)]
    mb = [[sb[i] ^ mask[j][i] for i in range(16)] for j in range(m)]    # ma XOR mb = sa XOR sb (spurious const)
    records = []
    if byte_wise:
        # 16 single-byte records per buffer, occ = position (a byte loop).
        for name, buf in (("echo", zblobs), (0x2000, t0), (0x3000, t1), (0x4000, ma), (0x5000, mb)):
            ins = 0x1000 if name == "echo" else name
            for pos in range(16):
                records.append((ins, pos, [[buf[j][pos]] for j in range(m)]))
    else:
        # one 16-byte SIMD record per buffer (__m128i).
        records.append((0x1000, 0, zblobs))     # echo (T_blob)
        records.append((0x2000, 0, t0))         # share 0
        records.append((0x3000, 0, t1))         # share 1
        records.append((0x4000, 0, ma))         # spurious same-mask state a
        records.append((0x5000, 0, mb))         # spurious same-mask state b
    # bulk noise AFTER the verify (larger recency), 16-byte random records.
    for n in range(300):
        records.append((0x9000 + n, 0, [[rng.randrange(256) for _ in range(16)] for _ in range(m)]))
    keys, vecs, recency = _build_trace(records, m)
    return keys, vecs, recency, zblobs


def selftest():
    """Validate the CORRECTED extractor against a synthetic trace that models the real observable:
    the unmasked fold T XOR T_blob is NOT materialized in memory; only the tag echo and the two
    masked-CMAC shares t0, t1 (t0 XOR t1 = T) are. Asserts, for BOTH the SIMD and the byte-wise
    layouts, that share recombination (candidate_tags) returns T among its candidates; and that the
    previous 'nonzero-fold' reader (recover_tag) now FAILS -- it returns the all-zero tag because no
    combine column exists -- which is exactly the CI failure this fix addresses. T carries both zero
    and nonzero bytes."""
    rng = random.Random(0x4D54)  # fixed, example data only
    T = bytearray(rng.randrange(256) for _ in range(16))
    T[3] = 0
    T[10] = 0
    T = bytes(T)
    m = 6
    all_ok = True
    for byte_wise in (False, True):
        keys, vecs, recency, zblobs = _synth_shares(rng, T, m, byte_wise)
        cands = candidate_tags(keys, vecs, recency, zblobs, window_margin=4000, max_groups=400,
                               max_cols=600, max_cands=1000)
        found = T in cands
        rank = cands.index(T) + 1 if found else 0
        layout = "byte-wise" if byte_wise else "SIMD-16B"
        print("[forge:self-test] %-9s: share recombination yields T: %s (rank %d of %d candidates)"
              % (layout, found, rank, len(cands)))
        all_ok = all_ok and found
    # The previous nonzero-fold reader must FAIL on the shares-only trace (reproduces the CI result).
    keys, vecs, recency, zblobs = _synth_shares(rng, T, m, False)
    legacy, _per = recover_tag(vecs, zblobs, min_distinct=2)
    legacy_fails = legacy != T
    print("[forge:self-test] previous nonzero-fold reader fails on the shares-only trace: %s "
          "(must be True); it returns T = %s"
          % (legacy_fails, legacy.hex() if legacy else "(incomplete)"))
    return all_ok and legacy_fails


# -------------------------------------------------------------------- main
def run(a, workdir):
    res = {"queries": 0, "trace_bytes": 0, "acq_s": 0.0, "note": "", "candidates": 0, "imported": 0}
    try:
        fixture = pick_fixture(a.blob_dir)
    except (OSError, ValueError) as e:
        res["note"] = "fixture unavailable: %s" % e
        return None, None, res
    base, orig_usage, new_usage = forge_base(fixture)
    print("[forge] fixture usage 0x%02x -> forged usage 0x%02x (e-hat unchanged = C.1 key)"
          % (orig_usage, new_usage))

    if a.no_oracle:
        # Negative control: skip the oracle, guess the tag, expect rejection.
        rejected, first = negctl_check(a, base, workdir)
        res["note"] = ("negative control: no oracle read; the forged blob with a guessed "
                       "(all-zero) tag imports as '%s'" % first)
        return ("negctl", rejected), None, res

    # Gate: use the forgery oracle.
    rng = random.Random(0x4D54F0)  # fixed seed: reproducible chosen tags (example data)
    zblobs = [[rng.randrange(256) for _ in range(16)] for _ in range(a.queries)]
    valgrind = _tool(a.tools_dir, "prefix", "bin", "valgrind")
    if not (a.tools_dir and valgrind and os.path.exists(valgrind) and a.driver
            and os.path.exists(a.driver)):
        res["note"] = ("live TracerGrind/driver unavailable (HADES_TOOLS_DIR/--driver); there is "
                       "no offline route to T (masked CMAC computed at runtime), so the oracle "
                       "cannot run")
        return ("gate_notools", None), None, res

    t0 = time.time()
    deadline = max(30.0, a.acq_budget_frac * a.budget_cpu_s)
    cap = capture(a.driver, a.library, base, zblobs, a.tools_dir, workdir, deadline,
                  a.seg_maxlen, a.seg_cap, os.path.basename(a.library), a.tail_bytes, True, a.env_dom)
    res["acq_s"] = round(time.time() - t0, 3)
    if not cap:
        res["note"] = "capture produced no usable traces"
        return ("gate_nocap", None), None, res
    used_z, keys, vecs, recency, trace_bytes = cap
    res["queries"] = len(vecs)
    res["trace_bytes"] = trace_bytes
    cands = candidate_tags(keys, vecs, recency, used_z, a.window_margin, a.max_groups,
                           a.max_cols, a.max_cands, verbose=True)
    print("[forge] share recombination produced %d candidate tags; selecting by live import"
          % len(cands))
    res["candidates"] = len(cands)
    if not cands:
        res["note"] = ("no share-pair candidate found in the verify window across %d traces "
                       "(expected two masked-CMAC tag shares t0, t1 with t0 XOR t1 constant)"
                       % len(vecs))
        return ("gate_nokey", None), None, res
    T, n_ok = import_batch(a, base, cands, workdir)
    res["imported"] = n_ok
    print("[forge] live import of %d candidates: %d accepted" % (len(cands), n_ok))
    if T is None:
        res["note"] = ("none of the %d share-recombination candidates imported; the two shares "
                       "were not both in the captured window, or masking shape differs" % len(cands))
        return ("gate_nokey", None), None, res
    print("[forge] recovered tag T = %s (by recombining the masked-CMAC shares t0 XOR t1)" % T.hex())
    accepted, _hc, expect_path, out_path = gate_check(a, base, T, workdir)
    res["note"] = ("forgery oracle: recovered the HDS1 tag T by RECOMBINING the two masked AES-CMAC "
                   "shares t0, t1 (t0 XOR t1 = T) read from the [M] memory trace of %d live "
                   "TracerGrind imports (the unmasked fold T XOR T_blob is register-only; the "
                   "debugger of key-domain.md 9.2 reads it in a register, [M] cannot); imported a "
                   "generator-never-issued blob (usage 0x%02x->0x%02x) and GCM-verified it live "
                   "against the reference under the C.1 key. recovered_key = the leaked HDS1 CMAC "
                   "tag T (the forgery credential), not an AES key; the engine never hands over key "
                   "bytes. %d candidate tags, %d imported; a debugger needs 1 observation of the "
                   "shares, the queries only disambiguate the trace columns."
                   % (len(vecs), orig_usage, new_usage, len(cands), n_ok))
    check_cmd = " ".join(shlex.quote(x) for x in [a.harness_selftest, "check", expect_path, out_path])
    return ("gate", accepted), (T, check_cmd), res


def main():
    ap = argparse.ArgumentParser(description="T4 HDS1 import-verify forgery oracle")
    ap.add_argument("--library", help="target .so to attack")
    ap.add_argument("--driver", default=os.environ.get("HADES_DRIVER"), help="hades_driver")
    ap.add_argument("--env-dom", dest="env_dom",
                    help="domain envelope (docs/harden.md 3): the driver provisions the engine with it")
    ap.add_argument("--harness-selftest", help="harness_selftest binary (GCM verifier)")
    ap.add_argument("--blob-dir", help="HADES_TEST_BLOB_DIR (has hds1/manifest.txt)")
    ap.add_argument("--keycheck", help="hds_keycheck (passed through; may be unused)")
    ap.add_argument("--report-py", help="attacks/common/report.py")
    ap.add_argument("--out", help="report JSON path")
    ap.add_argument("--tools-env")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--budget-cpu-s", type=int, default=1800)
    ap.add_argument("--tools-dir", default=os.environ.get("HADES_TOOLS_DIR"),
                    help="built SCM tools: <dir>/prefix/bin/{valgrind,texttrace}")
    ap.add_argument("--gate", action="store_true", help="gate mode: use the oracle, expect ACCEPTANCE")
    ap.add_argument("--target", action="store_true",
                    help="target mode (after): run the oracle but EXPECT it to be DEFEATED (the "
                         "verify-side countermeasure holds -> FORGERY NOT RECOVERED); a FORGERY "
                         "ACCEPTED here is a real break of the countermeasure")
    ap.add_argument("--no-oracle", action="store_true",
                    help="negative control: skip the oracle (guess the tag), expect REJECTION")
    # Tractability / acquisition knobs.
    ap.add_argument("--queries", type=int, default=6,
                    help="live imports used to disambiguate the combine (a debugger needs 1)")
    ap.add_argument("--min-distinct", type=int, default=2,
                    help="min distinct chosen-tag bytes required per position before a column counts "
                         "(>=2 rejects fixed columns; the strength is the m-trace constancy 256^-(m-1))")
    ap.add_argument("--window-margin", type=int, default=4000,
                    help="share candidates kept within this many [M] records of the tag-echo window")
    ap.add_argument("--max-groups", type=int, default=400,
                    help="max 16-byte record groups paired in the SIMD share search (per trace)")
    ap.add_argument("--max-cols", type=int, default=600,
                    help="max varying columns paired in the byte-wise share fallback")
    ap.add_argument("--max-cands", type=int, default=1000,
                    help="max candidate tags handed to the one-process live import selector")
    ap.add_argument("--seg-maxlen", type=int, default=16, help="keep [M] accesses of LENGTH <= this")
    ap.add_argument("--seg-cap", type=int, default=500000, help="tail sample window per trace")
    ap.add_argument("--tail-bytes", type=int, default=200 * 1024 * 1024,
                    help="parse only the last this-many bytes of each texttrace (the verify is last)")
    ap.add_argument("--acq-budget-frac", type=float, default=0.6)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--self-test", action="store_true", help="validate recover_tag on a synthetic trace")
    a = ap.parse_args()

    if a.self_test:
        return 0 if selftest() else 1

    if a.library is None:
        ap.error("--library is required")

    for req in ("blob_dir", "harness_selftest"):
        if getattr(a, req) is None and not a.no_oracle:
            ap.error("--%s is required" % req.replace("_", "-"))
    if a.blob_dir is None:
        ap.error("--blob-dir is required")

    workdir = a.workdir
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="hades_forge_")

    cpu0 = time.process_time()
    wall0 = time.time()
    outcome, keyinfo, res = run(a, workdir)
    cpu = round(time.process_time() - cpu0, 3)
    wall = round(time.time() - wall0, 3)

    mode = "no-oracle" if a.no_oracle else ("target" if a.target else "gate")
    print("[forge] T4 HDS1 forgery: mode=%s queries=%d acq=%.3fs cpu=%.3fs"
          % (mode, res["queries"], res["acq_s"], cpu))
    print("[forge] note:", res["note"])

    costs = {"queries": res["queries"], "oracle_observations_min": 1, "wall_s": wall,
             "cpu_s": cpu, "acquisition_s": res["acq_s"], "trace_bytes": res["trace_bytes"],
             "candidates": res["candidates"], "imported": res["imported"]}

    # ---- negative control ----
    if a.no_oracle:
        kind, rejected = outcome if outcome else ("negctl", False)
        if outcome is None or rejected is None:
            msg = res["note"] if outcome is None else "driver could not be executed"
            print("NEGATIVE CONTROL: could not run (%s)" % msg, file=sys.stderr)
            write_report(a, False, None, costs,
                         "negative control could not run: " + msg, None)
            return 1
        if rejected:
            print("REJECTED (no oracle): the forged blob with a guessed tag is rejected by the "
                  "unmodified engine (no slot). The oracle read is necessary.")
            write_report(a, False, None, costs,
                         res["note"] + " -- control confirms: without the oracle the forgery is "
                         "rejected (this 'attack' deliberately fails)", None)
            return 0
        print("NEGATIVE CONTROL FAILED: the engine accepted a forged blob WITHOUT the oracle",
              file=sys.stderr)
        write_report(a, False, None, costs, res["note"] + " -- UNEXPECTED acceptance", None)
        return 1

    # ---- target (after): the verify-side countermeasure is expected to DEFEAT the oracle ----
    if a.target:
        kind, accepted = outcome if outcome else ("gate", False)
        if kind == "gate" and accepted:
            T, check_cmd = keyinfo
            print("FORGERY ACCEPTED: the shipped library did NOT defeat the forgery oracle -- a "
                  "generator-never-issued HDS1 blob imported and GCM-verified under the C.1 key. "
                  "That is a real break of the verify-side countermeasure, not the expected hold.",
                  file=sys.stderr)
            write_report(a, True, T, costs, res["note"], check_cmd)
            return 1
        if kind in ("gate", "gate_nokey"):
            # The oracle ran (traces captured) but produced no importable tag: the decoys defeated
            # share recombination. This is the expected hold (not recovered within budget).
            print("FORGERY NOT RECOVERED: the forgery oracle ran against the shipped library but no "
                  "share-recombination candidate imported (%d candidate tags, %d imported from %d "
                  "live queries); the verify-side countermeasure defeated the extractor. %s"
                  % (res["candidates"], res["imported"], res["queries"], res["note"]))
            write_report(a, False, None, costs, res["note"], None)
            return 0
        # tools / capture / fixture unavailable: the attack could not run, so nothing is measured
        # (needs_tools guarantees the tracer is present in the measured lane).
        print("TARGET COULD NOT RUN: %s" % res["note"], file=sys.stderr)
        write_report(a, False, None, costs, res["note"], None)
        return 1

    # ---- gate ----
    kind, accepted = outcome if outcome else ("gate", False)
    if kind != "gate":
        # tools / capture / extraction unavailable: no offline route.
        print("GATE FAILED: %s" % res["note"], file=sys.stderr)
        write_report(a, False, None, costs, res["note"], None)
        return 1 if a.gate else 0

    T, check_cmd = keyinfo
    if accepted:
        print("FORGERY ACCEPTED: a generator-never-issued HDS1 blob imported and its live GCM "
              "output verified against the reference under the C.1 key.")
        write_report(a, True, T, costs, res["note"], check_cmd)
        return 0
    print("GATE FAILED: the forged blob with the recovered tag did not import+GCM-verify",
          file=sys.stderr)
    write_report(a, False, T, costs, res["note"], None)
    return 1


if __name__ == "__main__":
    sys.exit(main())
