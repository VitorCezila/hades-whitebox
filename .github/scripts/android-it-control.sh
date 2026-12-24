#!/usr/bin/env bash
# Negative control of docs/android.md §10 row 3.7. Runs on the emulator the main instrumented run
# used, after it passed:
#   1. keeps the passing run's JUnit XML;
#   2. rebuilds :hades-test with -Phades.testOnly.perturbDecrypt=true (the JNI decrypt flips byte 0
#      of its output; the plugin refuses the switch on release variants) and reruns the suite, which
#      MUST fail;
#   3. checks the perturbed run's XML: every decrypt-checking test failed on an output-byte
#      assertion at element [0] and every other test passed, so the failure is the perturbation
#      being caught, not a crash or a boot problem.
set -euo pipefail

results=hades-test/build/outputs/androidTest-results/connected/debug
mkdir -p build/android-it
rm -rf build/android-it/pass build/android-it/perturbed
cp -r "$results" build/android-it/pass

if ./gradlew :hades-test:connectedDebugAndroidTest -Phades.testOnly.perturbDecrypt=true --stacktrace; then
  echo "::error::negative control: the perturbed decrypt was NOT caught (suite passed)"
  exit 1
fi
cp -r "$results" build/android-it/perturbed

python3 -I - build/android-it/perturbed <<'PY'
import glob, sys, xml.etree.ElementTree as ET

must_fail = {"modelADifferential", "cavpGcmDecrypt", "persistentExportImportRoundTrip",
             "sessionAcrossTwoInstances", "wrapAndUnwrapWithKek", "deviceExportRestartImport",
             "tamperedBundleFailsSilently"}  # 6.3: decrypts with the good bundle first
must_pass = {"everyEnvelopeBitFlipIsInvalidBlob", "usageIsEnforced", "handlesAreChecked",
             "argumentsAreChecked", "tableFullAfter64Keys", "wrongThreadAndClosedInstanceThrow",
             "deviceScopeGates", "lostKeystoreKeyVoidsDeviceBlobs", "provisioningGate",
             "bundleMatchesThisBuild", "structurallyBadBundleIsInvalidBlob"}  # 6.3: no decrypt
# A caught perturbation is an assertion on the output bytes ("arrays first differed at element
# [0]"), never a crash or an exception: any other failure cause does not count as caught.
status = {}
for f in glob.glob(sys.argv[1] + "/**/*.xml", recursive=True):
    for tc in ET.parse(f).getroot().iter("testcase"):
        if tc.find("error") is not None:
            status[tc.get("name")] = "error"
        elif (fl := tc.find("failure")) is not None:
            text = (fl.get("message") or "") + (fl.text or "")
            ok = "AssertionError" in text and "arrays first differed at element [0]" in text
            status[tc.get("name")] = "fail" if ok else "fail-other"
        else:
            status[tc.get("name")] = "pass"
print("perturbed run:", dict(sorted(status.items())))
missing = (must_fail | must_pass) - status.keys()
wrong = [n for n in must_fail if status.get(n) != "fail"] + [n for n in must_pass if status.get(n) != "pass"]
if missing or wrong:
    print(f"::error::negative control: missing={sorted(missing)} unexpected={sorted(wrong)}")
    sys.exit(1)
print(f"negative control caught: {len(must_fail)}/{len(must_fail)} decrypt tests failed, "
      f"{len(must_pass)}/{len(must_pass)} others passed")
PY
