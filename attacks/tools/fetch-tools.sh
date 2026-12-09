#!/usr/bin/env bash
# Fetches the Phase 4 tools at their pinned commits (docs/attacks.md §4). Linux CI only.
#
# usage: fetch-tools.sh <dest-dir> [pins-file]       (default pins: attacks/tools/pins.env)
#
# Each repository is fetched by commit SHA alone (never a branch or tag) and the checked-out HEAD
# must equal the pin; the Valgrind tarball must match its SHA-256. Any mismatch or fetch failure
# prints "TOOL PIN FAILED: <name>" and exits 1. The negative control in CI runs this with one pin
# altered and requires that failure.
set -euo pipefail

dest=${1:?usage: fetch-tools.sh <dest-dir> [pins-file]}
pins=${2:-"$(dirname "$0")/pins.env"}
# shellcheck disable=SC1090
source "$pins"

pin_fail() {
  echo "TOOL PIN FAILED: $1" >&2
  exit 1
}

fetch_repo() { # name url commit
  local name=$1 url=$2 commit=$3 dir="$dest/$1"
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || pin_fail "$name (pin is not a full SHA-1)"
  rm -rf "$dir"
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "$url" "$commit" || pin_fail "$name (commit $commit not fetchable)"
  git -C "$dir" checkout -q FETCH_HEAD
  [[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]] || pin_fail "$name (HEAD != $commit)"
  echo "fetched $name @ $commit"
}

mkdir -p "$dest"
fetch_repo Tracer "$TRACER_REPO" "$TRACER_COMMIT"
fetch_repo Daredevil "$DAREDEVIL_REPO" "$DAREDEVIL_COMMIT"
fetch_repo JeanGrey "$JEANGREY_REPO" "$JEANGREY_COMMIT"

tarball="$dest/valgrind-$VALGRIND_VERSION.tar.bz2"
curl -sSfL -o "$tarball" "$VALGRIND_URL" || pin_fail "valgrind (download)"
echo "$VALGRIND_SHA256  $tarball" | sha256sum -c --status - || pin_fail "valgrind (SHA-256 mismatch)"
echo "fetched valgrind $VALGRIND_VERSION (sha256 $VALGRIND_SHA256)"
echo "TOOL PINS OK"
