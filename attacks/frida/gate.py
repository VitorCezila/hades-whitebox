#!/usr/bin/env python3
"""gate.py — drives one 5.9 Frida gate run on the emulator (docs/harden.md §11 row 5.9).

Starts hades-test's FridaProbeTest (instrumentation argument fridaProbe=true), waits for its READY
line in logcat (the probe has provisioned and unwrapped, so the hook lands after the engine's
prologue snapshot and after the seal check), attaches through frida-server, loads a hook script
(default gate.js) with OFFSET and READY prepended, and collects the probe's report:
"correct=<n> garbage=<n> other=<n> ops=<n>".

    gate.py --offset 0x1234 --expect control|shipped [--script gate.js] [--adb adb]

--expect control  (the hades_sealed_noai-equivalent build): the hook must fire on every op and
                  every op must stay correct, else exit 1 (the harness is broken: decision 6).
--expect shipped  the hook must fire on every op (else exit 1); the correct/garbage split is the
                  recorded "after" and is printed, not asserted here.
Prints one line "FRIDA <expect>: hits=<n> reads=<n> correct=<n> garbage=<n> other=<n> ops=<n>".
"""
import argparse
import re
import subprocess
import sys
import threading
import time

import frida

PKG = "com.cezila.hades.it"
RUNNER = f"{PKG}.test/androidx.test.runner.AndroidJUnitRunner"
READY_PATH = f"/data/data/{PKG}/files/frida-ready"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offset", required=True)
    ap.add_argument("--expect", required=True, choices=["control", "shipped"])
    ap.add_argument("--script", default=__file__.rsplit("/", 1)[0] + "/gate.js")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--frida-host", default="127.0.0.1:27042")
    a = ap.parse_args()
    offset = int(a.offset, 16)
    src = open(a.script, encoding="utf-8").read()
    src = f"const OFFSET = {offset};\nconst READY = {READY_PATH!r};\n" + src

    subprocess.run([a.adb, "logcat", "-c"], check=True)
    inst = subprocess.Popen(
        [a.adb, "shell", "am", "instrument", "-w", "-r", "-e", "class", f"{PKG}.FridaProbeTest",
         "-e", "fridaProbe", "true", RUNNER],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    inst_out = []
    reader = threading.Thread(target=lambda: inst_out.extend(inst.stdout), daemon=True)
    reader.start()

    pid = None
    deadline = time.time() + 120
    while time.time() < deadline and pid is None:
        log = subprocess.run([a.adb, "logcat", "-d", "-s", "FridaProbe:I"], capture_output=True, text=True).stdout
        m = re.search(r"FRIDA-PROBE READY pid=(\d+)", log)
        if m:
            pid = int(m.group(1))
        else:
            time.sleep(0.5)
    if pid is None:
        print("FRIDA GATE FAILED: the probe never logged READY")
        inst.kill()
        print("".join(inst_out))
        return 1

    state = {"hits": 0, "reads": 0, "armed": None, "errors": []}

    def on_message(msg, _data):
        if msg.get("type") == "send":
            p = msg["payload"]
            if p.get("type") == "hit":
                state["hits"], state["reads"] = p["hits"], p["reads"]
            elif p.get("type") == "armed":
                state["armed"] = p
        else:
            state["errors"].append(msg)

    device = frida.get_device_manager().add_remote_device(a.frida_host)
    t0 = time.time()
    session = device.attach(pid)
    script = session.create_script(src)
    script.on("message", on_message)
    script.load()
    while state["armed"] is None and not state["errors"] and time.time() - t0 < 30:
        time.sleep(0.1)
    print(f"frida: attached to pid {pid}, armed={state['armed']} in {time.time() - t0:.2f} s")

    try:
        inst.wait(timeout=300)
    except subprocess.TimeoutExpired:
        inst.kill()
    reader.join(timeout=5)
    try:
        session.detach()
    except frida.InvalidOperationError:
        pass
    out = "".join(inst_out)
    m = re.search(r"frida-probe=correct=(\d+) garbage=(\d+) other=(\d+) ops=(\d+)", out)
    if state["errors"]:
        print("frida script errors:", state["errors"])
    if m is None or state["armed"] is None:
        print("FRIDA GATE FAILED: no probe report or the hook never armed")
        print(out)
        return 1
    correct, garbage, other, ops = (int(x) for x in m.groups())
    print(f"FRIDA {a.expect}: hits={state['hits']} reads={state['reads']} correct={correct} "
          f"garbage={garbage} other={other} ops={ops}")
    if state["hits"] < ops:
        print(f"FRIDA GATE FAILED: the hook fired {state['hits']} times for {ops} operations")
        return 1
    if a.expect == "control" and correct != ops:
        print("FRIDA GATE FAILED: the control (response off) did not stay correct under the hook")
        return 1
    print(f"FRIDA GATE OK ({a.expect})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
