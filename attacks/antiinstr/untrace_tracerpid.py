# gdb -x: neutralise the 5.9 TracerPid anti-debugger probe WITHOUT patching any code.
#
# The shipped library's debugger check (file vaddr 0x11a90 in libhades_sealed.so) does inline
# openat/read/close syscalls on "/proc/thread-self/status", scans for "\nTracerPid:" and OR-folds
# the following digits: a nonzero TracerPid => "being traced" => the domain derivation is silently
# contaminated (garbage E, every op fails). Fail-closed: a failed open/read or a missing TracerPid
# field is also treated as traced.
#
# This catches read(2) (address-free, survives PIE/dlopen relocation) and rewrites every TracerPid
# digit in the filled buffer to '0'. No 0xCC is ever written into the library, so the image
# self-check (seal HMAC + prologue checksums) stays intact; the read buffer is on the writable stack.
#
# Usage:
#   gdb -q -nx -batch -iex "set debuginfod enabled off" -x untrace_tracerpid.py \
#       -ex "run <lib.so> --env-dom <env_dom.bin> --script <harness.script> > out.txt" -ex quit \
#       --args <hades_driver>
# Result on libhades_sealed.so: HARNESS OK 180/180 under gdb (~0.85 s).
import gdb


def rewrite():
    try:
        rsi = int(gdb.parse_and_eval("$rsi")) & 0xFFFFFFFFFFFFFFFF
        rdx = int(gdb.parse_and_eval("$rdx")) & 0xFFFFFFFFFFFFFFFF
    except gdb.error:
        return
    if rsi == 0 or rdx == 0 or rdx > 0x10000:
        return
    inf = gdb.selected_inferior()
    try:
        buf = bytes(inf.read_memory(rsi, rdx))
    except gdb.MemoryError:
        return
    k = buf.find(b"TracerPid:")
    if k < 0:
        return
    i = k + len(b"TracerPid:")
    while i < len(buf) and buf[i] in (0x20, 0x09):
        i += 1
    c = bytearray(buf)
    j = i
    while j < len(buf) and 0x30 <= c[j] <= 0x39:
        c[j] = 0x30
        j += 1
    if j > i and bytes(c) != buf:
        inf.write_memory(rsi, bytes(c))


gdb.execute("catch syscall read")
gdb.execute("commands\nsilent\npython rewrite()\ncontinue\nend")
