#!/usr/bin/env bash
# The 5.9 Frida gate (docs/harden.md §11 row 5.9), run on a booted x86_64 emulator by the CI job
# `android-frida`. For each variant of :hades-test's plugin-built libhades.so:
#   noai     -Phades.testOnly.noAntiInstrumentation=true (the "before": response off)
#   shipped  the default build (the "after")
# it builds and installs the app + test APKs (with the plugin's unstripped copy), resolves the
# masked-core key load's offset from the unstripped library through the build's hds_symbols.h,
# and runs attacks/frida/gate.py, which hooks that offset through frida-server while the probe
# decrypts. The noai gate must keep every op correct under the hook (else red); the shipped
# split is the recorded "after", written to build/frida/summary.txt.
#
# usage: frida-probe.sh            (needs ANDROID_NDK_HOME, adb on PATH, the frida client installed)
set -euo pipefail

source attacks/frida/pins.env
out=build/frida
mkdir -p "$out"

# frida-server at the pinned SHA-256.
curl -sSL --retry 3 -o "$out/frida-server.xz" "$FRIDA_SERVER_URL"
got=$(sha256sum "$out/frida-server.xz" | cut -d' ' -f1)
if [[ "$got" != "$FRIDA_SERVER_SHA256" ]]; then
  echo "TOOL PIN FAILED: frida-server ($got != $FRIDA_SERVER_SHA256)"
  exit 1
fi
xz -dkf "$out/frida-server.xz"
python3 -c "import frida, sys; v = frida.__version__; print('frida client', v); sys.exit(v != '$FRIDA_VERSION')"

# The attacker's device: root, SELinux permissive, frida-server as a daemon.
# adb root restarts adbd as root (frida-server needs it to ptrace the app). The device goes offline
# for a moment, so wait for it back and for boot to settle before any further adb command.
adb root
adb wait-for-device
for _ in $(seq 1 120); do
  [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n')" == "1" ]] && break
  sleep 1
done
adb shell setenforce 0 || true
adb push "$out/frida-server" /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell 'pkill -f frida-server 2>/dev/null; true'
# Launch detached: the command backgrounds on the device and nohup drops the pty, so the adb shell
# returns at once (a device-side `-D` can keep the connection open and hang the step).
adb shell 'nohup /data/local/tmp/frida-server </dev/null >/dev/null 2>&1 &'
up=0
for _ in $(seq 1 20); do
  if adb shell 'ps -A 2>/dev/null || ps 2>/dev/null' | grep -q frida-server; then up=1; break; fi
  sleep 1
done
[[ "$up" == 1 ]] || { echo "FRIDA GATE FAILED: frida-server did not start on the device"; exit 1; }
adb forward tcp:27042 tcp:27042

nm="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
work=hades-test/build/hades/debug

run_variant() {
  local name=$1 expect=$2
  shift 2
  ./gradlew :hades-test:installDebug :hades-test:installDebugAndroidTest \
    -Phades.testOnly.unstrippedCopy=true "$@" --stacktrace
  local sym
  sym=$(awk '$1 == "#define" && $2 == "hds_maes_init_common" { print $3 }' "$work/gen/hds_symbols.h")
  [[ -n "$sym" ]] || { echo "FRIDA GATE FAILED: hds_maes_init_common not in hds_symbols.h"; exit 1; }
  local addr
  addr=$("$nm" "$work/unstripped/x86_64/libhades.so" | awk -v s="$sym" '$3 == s { print $1 }')
  [[ -n "$addr" ]] || { echo "FRIDA GATE FAILED: $sym not in the unstripped library"; exit 1; }
  echo "$name: hds_maes_init_common = $sym at 0x$addr"
  python3 -I attacks/frida/gate.py --offset "0x$addr" --expect "$expect" | tee "$out/$name.log"
  grep -q "FRIDA GATE OK" "$out/$name.log"
}

run_variant noai control -Phades.testOnly.noAntiInstrumentation=true
run_variant shipped shipped
{
  grep "^FRIDA control:" "$out/noai.log" | sed 's/^/before (noai): /'
  grep "^FRIDA shipped:" "$out/shipped.log" | sed 's/^/after (shipped): /'
} | tee "$out/summary.txt"
