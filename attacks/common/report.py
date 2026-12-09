#!/usr/bin/env python3
"""Phase 4 report writer (docs/attacks.md §4, §5). Standard library only.

Writes one JSON object per attack run and prints its one-line summary in the PROGRESS.md style.

The result is never self-reported: an attack hands over its candidate, and the run counts as
"recovered" only if the check command accepts it (exit 0). For a key, the check is
`hds_keycheck <name> <candidate>` against a PUBLISHED example key. For T3/T4 it's the import or
decrypt check of that sub-step. No candidate, or a non-zero exit, gives "not_recovered".

Every number names its configuration (docs/attacks.md §1 decision 6): commit, build type and
flags, code seed, target library (path, size, SHA-256), tool commits, budget, CI run.

usage:
  report.py --out FILE --target T1 --attack BGE --library PATH --code-seed plain
            --budget traces=1000 [--budget cpu_s=600 ...]
            [--cost wall_s=12.3 ...] [--tools-env FILE]
            [--check-cmd "hds_keycheck root_c1 {candidate}" --candidate HEX]
            [--note TEXT]
  report.py --validate FILE      exit 0 if FILE is a well-formed report

Never put real keys or seeds in a report. The candidate is stored only when it matched a
published example key (then it IS the published key); a mismatch is not stored.
"""
import argparse
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys

SCHEMA = "hades-attack-report/1"
TARGETS = {"T1", "T2", "T3", "T4", "harness"}
RESULTS = {"recovered", "not_recovered"}
REQUIRED = ["schema", "target", "attack", "result", "budget", "cost", "config", "ci", "timestamp"]


def kv(items):
    out = {}
    for item in items or []:
        if "=" not in item:
            raise SystemExit(f"report.py: expected key=value, got {item!r}")
        k, v = item.split("=", 1)
        try:
            out[k] = int(v)
        except ValueError:
            try:
                out[k] = float(v)
            except ValueError:
                out[k] = v
    return out


def tool_pins(path):
    pins = {}
    if path:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    pins[k.strip()] = v.strip().strip('"')
    return pins


def library_info(path):
    with open(path, "rb") as f:
        data = f.read()
    return {"path": os.path.basename(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def run_check(cmd, candidate):
    if not cmd or candidate is None:
        return "not_recovered", None
    argv = [a.replace("{candidate}", candidate) for a in shlex.split(cmd)]
    proc = subprocess.run(argv, capture_output=True, text=True)
    return ("recovered" if proc.returncode == 0 else "not_recovered"), proc.stdout.strip()


def summary(r):
    cfg = r["config"]
    budget = ", ".join(f"{k} {v}" for k, v in r["budget"].items()) or "no budget"
    cost = ", ".join(f"{k} {v}" for k, v in r["cost"].items()) or "no cost fields"
    if r["result"] == "recovered":
        verdict = f"recovered — {cost}"
    else:
        verdict = f"not recovered within {budget} — {cost}"
    run = r["ci"].get("run_id") or "local"
    return (f"- {r['target']} {r['attack']} ({cfg['library']['path']}, {cfg['build_type']}, "
            f"code seed {cfg['code_seed']}, commit {cfg['commit'][:7]}): {verdict} (run {run})")


def validate(path):
    with open(path, encoding="utf-8") as f:
        r = json.load(f)
    missing = [k for k in REQUIRED if k not in r]
    if missing:
        raise SystemExit(f"REPORT INVALID: missing {missing}")
    if r["schema"] != SCHEMA or r["target"] not in TARGETS or r["result"] not in RESULTS:
        raise SystemExit("REPORT INVALID: schema, target or result")
    for k in ("commit", "build_type", "code_seed", "library", "tools"):
        if k not in r["config"]:
            raise SystemExit(f"REPORT INVALID: config.{k} missing")
    print(f"REPORT VALID: {os.path.basename(path)}: {r['target']} {r['attack']} {r['result']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--validate")
    ap.add_argument("--out")
    ap.add_argument("--target", choices=sorted(TARGETS))
    ap.add_argument("--attack")
    ap.add_argument("--library")
    ap.add_argument("--code-seed", default="plain")
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--build-flags", default=os.environ.get("HADES_ATTACK_BUILD_FLAGS", ""))
    ap.add_argument("--budget", action="append")
    ap.add_argument("--cost", action="append")
    ap.add_argument("--tools-env")
    ap.add_argument("--check-cmd")
    ap.add_argument("--candidate")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    if a.validate:
        validate(a.validate)
        return
    for req in ("out", "target", "attack", "library"):
        if getattr(a, req) is None:
            ap.error(f"--{req.replace('_', '-')} is required")

    result, check_out = run_check(a.check_cmd, a.candidate)
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    report = {
        "schema": SCHEMA,
        "target": a.target,
        "attack": a.attack,
        "result": result,
        "check": {"command": a.check_cmd or "", "output": check_out or ""},
        # Stored only on a match, i.e. when it is the published example key.
        "recovered_key": a.candidate if result == "recovered" else None,
        "budget": kv(a.budget),
        "cost": kv(a.cost),
        "config": {
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "build_type": a.build_type,
            "build_flags": a.build_flags,
            "code_seed": a.code_seed,
            "library": library_info(a.library),
            "tools": tool_pins(a.tools_env),
        },
        "ci": {"run_id": run_id, "run_url": f"{server}/{repo}/actions/runs/{run_id}" if run_id else ""},
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "note": a.note,
    }
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(summary(report))


if __name__ == "__main__":
    sys.exit(main())
