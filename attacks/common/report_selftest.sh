#!/usr/bin/env bash
# Report-format self-test (docs/attacks.md §4, §7 row 4.2). No attack runs here: the candidate is
# the PUBLISHED FIPS-197 C.1 key handed in directly, so the test exercises only the writer, the
# key check it delegates to, and the schema.
#
# usage: report_selftest.sh <python3> <report.py> <hds_keycheck> <library.so> <pins.env> <out-dir> <code-seed>
set -uo pipefail
py=$1 report=$2 keycheck=$3 lib=$4 pins=$5 out=$6 seed=$7
mkdir -p "$out"
c1=000102030405060708090a0b0c0d0e0f
off=000102030405060708090a0b0c0d0e0e # one bit off
fail() { echo "REPORT FORMAT FAILED: $*"; exit 1; }

common=(--target harness --attack report-selftest --library "$lib" --code-seed "$seed"
        --tools-env "$pins" --budget traces=0 --check-cmd "$keycheck root_c1 {candidate}")

"$py" "$report" --out "$out/match.json" "${common[@]}" --candidate "$c1" --cost wall_s=0 || fail "writer (match)"
"$py" "$report" --out "$out/off.json" "${common[@]}" --candidate "$off" --cost wall_s=0 || fail "writer (one bit off)"
"$py" "$report" --out "$out/none.json" "${common[@]}" --cost wall_s=0 || fail "writer (no candidate)"
for f in match off none; do
  "$py" "$report" --validate "$out/$f.json" || fail "$f.json invalid"
done

grep -q '"result": "recovered"' "$out/match.json" || fail "the published key was not accepted"
grep -q '"result": "not_recovered"' "$out/off.json" || fail "a one-bit-off key was accepted"
grep -q '"result": "not_recovered"' "$out/none.json" || fail "no candidate counted as recovered"
grep -q "$off" "$out/off.json" && fail "a rejected candidate was stored in the report"
grep -q '"TRACER_COMMIT"' "$out/match.json" || fail "tool pins missing from the configuration"
grep -q '"sha256"' "$out/match.json" || fail "library hash missing from the configuration"
echo "REPORT FORMAT OK: recovered / not_recovered (one bit off) / not_recovered (no candidate), 3/3 valid"
