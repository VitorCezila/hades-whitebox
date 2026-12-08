#!/usr/bin/env bash
# Negative control of docs/android.md §10 row 3.8 (demo). Runs on the emulator the main demo run
# used, after it passed:
#   1. keeps the passing run's JUnit XML;
#   2. rebuilds :demo with -Phades.testOnly.perturbDecrypt=true (the JNI decrypt flips byte 0 of its
#      output) and reruns DemoPayloadTest, which MUST fail;
#   3. checks the perturbed run's XML: backendPayloadDecrypts failed on the plaintext assertion at
#      element [0], and the two rejection tests (tag bit flips -> AEADBadTagException, other root
#      key -> InvalidBlob) still passed, so the failure is the perturbation being caught.
set -euo pipefail

results=demo/build/outputs/androidTest-results/connected/debug
mkdir -p build/demo-it
rm -rf build/demo-it/pass build/demo-it/perturbed
cp -r "$results" build/demo-it/pass

if ./gradlew :demo:connectedDebugAndroidTest -Phades.testOnly.perturbDecrypt=true --stacktrace; then
  echo "::error::demo negative control: the perturbed decrypt was NOT caught (suite passed)"
  exit 1
fi
cp -r "$results" build/demo-it/perturbed

python3 -I - build/demo-it/perturbed <<'PY'
import glob, sys, xml.etree.ElementTree as ET

must_fail = {"backendPayloadDecrypts"}
must_pass = {"everyPayloadBitFlipIsAeadBadTag", "envelopeUnderAnotherRootKeyIsInvalidBlob"}
status = {}
for f in glob.glob(sys.argv[1] + "/**/*.xml", recursive=True):
    for tc in ET.parse(f).getroot().iter("testcase"):
        if tc.find("error") is not None:
            status[tc.get("name")] = "error"
        elif (fl := tc.find("failure")) is not None:
            text = (fl.get("message") or "") + (fl.text or "")
            ok = "decrypted backend payload" in text and "arrays first differed at element [0]" in text
            status[tc.get("name")] = "fail" if ok else "fail-other"
        else:
            status[tc.get("name")] = "pass"
print("perturbed run:", dict(sorted(status.items())))
missing = (must_fail | must_pass) - status.keys()
wrong = [n for n in must_fail if status.get(n) != "fail"] + [n for n in must_pass if status.get(n) != "pass"]
if missing or wrong:
    print(f"::error::demo negative control: missing={sorted(missing)} unexpected={sorted(wrong)}")
    sys.exit(1)
print("demo negative control caught: the plaintext test failed at element [0], "
      f"{len(must_pass)}/{len(must_pass)} rejection tests passed")
PY
