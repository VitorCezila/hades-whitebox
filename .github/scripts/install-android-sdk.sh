#!/usr/bin/env bash
# Installs the given SDK packages, retrying a failed or corrupt download. sdkmanager keeps nothing
# usable from a failed package, so its directory is removed before the next attempt. Only the
# download is retried; no build or test goes through here.
#
# usage: install-android-sdk.sh <package>...      e.g. "ndk;28.2.13676358"
set -euo pipefail

sdkmanager=${SDKMANAGER:-"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"}
attempts=4

yes | "$sdkmanager" --licenses > /dev/null || true
for ((i = 1; i <= attempts; i++)); do
  if "$sdkmanager" --install "$@"; then
    exit 0
  fi
  echo "::warning::SDK install attempt $i of $attempts failed"
  for p in "$@"; do
    dir="$ANDROID_HOME/${p//;//}"
    # package.xml is written last: without it the package is incomplete.
    [[ -e $dir/package.xml ]] || rm -rf "$dir"
  done
  rm -rf "$ANDROID_HOME/.temp"
  if ((i < attempts)); then sleep "${RETRY_DELAY:-$((i * 15))}"; fi
done
echo "SDK install failed after $attempts attempts" >&2
exit 1
