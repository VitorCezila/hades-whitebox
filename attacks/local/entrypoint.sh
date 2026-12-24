#!/usr/bin/env bash
# Entry point of the local attack container (attacks/local/README.md). Same commands as the CI job
# `attacks`, on a Linux-side copy of the working tree mounted read-only at /src.
set -euo pipefail

repo=/work/repo
git config --global --add safe.directory /src

sync_tree() {
  local stage=/work/stage
  rm -rf "$stage" && mkdir -p "$stage" "$repo"
  cd /src
  # Tracked + new files, never ignored ones (local.properties, secrets, build outputs).
  git ls-files -co --exclude-standard -z | while IFS= read -r -d '' f; do
    if [[ -e $f ]]; then printf '%s\0' "$f"; fi
  done | rsync -a --from0 --files-from=- ./ "$stage/"
  # A Windows checkout has CRLF where the repository has LF. Give Linux the repository's bytes;
  # files stored with CRLF (the NIST .rsp vectors) stay as they are.
  git -c core.quotePath=false ls-files --eol | awk -F'\t' '$1 ~ /^i\/lf +w\/(crlf|mixed)/ { print $2 }' |
    while IFS= read -r f; do if [[ -f $stage/$f ]]; then sed -i 's/\r$//' "$stage/$f"; fi; done
  # By checksum, so unchanged files keep their timestamps and builds stay incremental.
  rsync -rlpc --delete --exclude=build/ --exclude=.gradle/ --exclude=.kotlin/ "$stage/" "$repo/"
  cd "$repo"
}

build_suite() {
  ./gradlew --no-daemon -q :generator:exportTestBlobs :generator:installDist
  cmake -S runtime -B build/runtime-rel -DCMAKE_BUILD_TYPE=Release -DHADES_ATTACK_CONTROLS=ON \
    -DHADES_TEST_BLOB_DIR="$repo/generator/build/test-blobs" \
    -DHADES_GENERATOR="$repo/generator/build/install/generator/bin/generator" > /dev/null
  cmake --build build/runtime-rel -j "$(nproc)" --target hades_sealed hades_sealed_th hades_sealed_stagea hades_sealed_gid hades_sealed_m52 hades_sealed_m52_th hades_sealed_nodfa hades_sealed_nodecoy hades_sealed_noobf hades_sealed_noai
  cmake -S attacks -B build/attacks -DHADES_ATTACK_LIB_DIR="$repo/build/runtime-rel/sealed" \
    -DHADES_TEST_BLOB_DIR="$repo/generator/build/test-blobs" > /dev/null
  cmake --build build/attacks -j "$(nproc)"
}

build_tools() {
  local stamp=build/tools/.built want
  want=$(cat attacks/tools/pins.env attacks/tools/*.sh | sha256sum)
  if [[ "$(cat "$stamp" 2> /dev/null)" != "$want" ]]; then
    bash attacks/tools/fetch-tools.sh build/tools
    bash attacks/tools/build-tools.sh build/tools
    echo "$want" > "$stamp"
  fi
  export HADES_TOOLS_DIR="$repo/build/tools" HADES_DRIVER="$repo/build/attacks/hades_driver"
}

cmd=${1:-offline}
shift || true
case $cmd in
  offline) # the tool-free gates and controls
    sync_tree; build_suite
    ctest --test-dir build/attacks --output-on-failure -LE needs_tools "$@" ;;
  masked) # the 4.5 gate and its shuffled control, traced live
    sync_tree; build_suite; build_tools
    ctest --test-dir build/attacks --output-on-failure \
      -R 'masked_dca_gate_zerorng|masked_dca_negctl_shuffled' "$@" ;;
  runtime) # the C runtime suite, Debug + ASan/UBSan, as the CI job `build` runs it (Linux-only parts
    # such as ai_test's real ptrace tracer run here)
    sync_tree
    ./gradlew --no-daemon -q :generator:exportTestBlobs :generator:installDist
    cmake -S runtime -B build/runtime-asan -DCMAKE_BUILD_TYPE=Debug -DHADES_RUNTIME_SANITIZE=ON \
      -DHADES_TEST_BLOB_DIR="$repo/generator/build/test-blobs" \
      -DHADES_GENERATOR="$repo/generator/build/install/generator/bin/generator" > /dev/null
    cmake --build build/runtime-asan -j "$(nproc)"
    ctest --test-dir build/runtime-asan --output-on-failure "$@" ;;
  ctest) # any selection, tools available
    sync_tree; build_suite; build_tools
    ctest --test-dir build/attacks --output-on-failure "$@" ;;
  shell)
    sync_tree; exec bash ;;
  *)
    echo "usage: [offline|masked|runtime [ctest args]|ctest <args>|shell]" >&2; exit 2 ;;
esac
