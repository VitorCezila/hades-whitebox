#!/usr/bin/env bash
# Decides whether the 4.5 live-tracing steps (~50 min) run for this CI event (docs/attacks.md §3).
# Prints "true" or "false".
#
# usage: masked-dca-needed.sh <event-name> [base-commit]
#
# Fail-safe: "false" only for a push or pull request whose every changed file is on the list below,
# none of which reaches the measured library, the driver or the attack code. Any other event, an
# unknown base, an empty diff or a path not listed gives "true".
set -euo pipefail

event=$1
base=${2:-}

case $event in push | pull_request) ;; *) echo true; exit 0 ;; esac
if ! git cat-file -e "$base^{commit}" 2> /dev/null; then echo true; exit 0; fi
# --no-renames: a file moved out of runtime/ must show its old path too.
files=$(git diff --name-only --no-renames "$base" HEAD) || { echo true; exit 0; }
if [[ -z $files ]]; then echo true; exit 0; fi

while IFS= read -r f; do
  case $f in
    *.md | docs/* | demo/* | hades/* | hades-test/* | jni/* | plugin/* | LICENSE | .claude/*) ;;
    *) echo true; exit 0 ;;
  esac
done <<< "$files"
echo false
