# gdb -x: measure what the 5.9 anti-instrumentation detects, with the TracerPid probe already
# neutralised (so only code/data-integrity remains in play). Composes the read(2) catchpoint
# neutraliser (see untrace_tracerpid.py) with ONE test placement selected by env vars:
#
#   AI_KIND=sw        software breakpoint (0xCC) at base+AI_TEST            -> DETECTED (garbage)
#   AI_KIND=hw        hardware breakpoint  at base+AI_TEST (no byte change) -> UNDETECTED (correct)
#   AI_KIND=mem       write one 0xCC byte at base+AI_TEST (data, any seg)   -> DETECTED (garbage)
#   AI_TEST=<hex>     file vaddr offset of the placement (e.g. db60 = HDS_Key_Unwrap prologue)
#   AI_UNWRAP=<hex>   file vaddr of HDS_Key_Unwrap for base calc (default 0xdb60 for libhades_sealed)
#
# The placement is installed at a ONE-SHOT anchor on the first HDS_Key_Unwrap, i.e. AFTER the
# library has loaded and provisioned (the realistic "attach/hook a running, provisioned process"
# case). The anchor is removed before the unwrap body runs so only the test placement is present.
import gdb, os

UNWRAP = int(os.environ.get("AI_UNWRAP", "0xdb60"), 16)
TEST = int(os.environ.get("AI_TEST", "0"), 16)
KIND = os.environ.get("AI_KIND", "sw")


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

HITS = {"n": 0}


class TestBP(gdb.Breakpoint):
    def stop(self):
        HITS["n"] += 1
        return False


class Anchor(gdb.Breakpoint):
    def __init__(self):
        super().__init__("HDS_Key_Unwrap")
        self.fired = False

    def stop(self):
        if not self.fired and TEST:
            self.fired = True
            rt = int(gdb.parse_and_eval("(void*)HDS_Key_Unwrap")) & 0xFFFFFFFFFFFFFFFF
            base = rt - UNWRAP
            addr = base + TEST
            if KIND == "sw":
                TestBP("*%#x" % addr, internal=True)
            elif KIND == "mem":
                inf = gdb.selected_inferior()
                old = bytes(inf.read_memory(addr, 1))
                inf.write_memory(addr, b"\xcc")
                gdb.write("[matrix] mem write 0xCC at base+%#x (was %02x)\n" % (TEST, old[0]))
            gdb.write("[matrix] kind=%s placement at base+%#x\n" % (KIND, TEST))
            self.enabled = False  # one-shot: drop the anchor 0xCC before the unwrap body runs
        return False


gdb.execute("set breakpoint pending on")
if TEST and KIND == "hw":
    # Set at load time on a symbol-relative spec so gdb allocates a real debug register (a hw bp
    # installed from inside a stop() at an absolute address silently falls back to software).
    class HwBP(gdb.Breakpoint):
        def stop(self):
            HITS["n"] += 1
            return False
    HwBP("*(HDS_Key_Unwrap + %#x)" % (TEST - UNWRAP), type=gdb.BP_HARDWARE_BREAKPOINT)
elif TEST:
    Anchor()
gdb.events.exited.connect(lambda e: gdb.write("[matrix] test-placement hits=%d\n" % HITS["n"]))
