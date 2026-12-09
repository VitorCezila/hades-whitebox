#!/usr/bin/env bash
# Builds the tools fetched by fetch-tools.sh (docs/attacks.md §4). Linux CI only.
#
# usage: build-tools.sh <dest-dir>
#   installs into <dest-dir>/prefix: bin/valgrind (with the tracergrind tool), bin/texttrace,
#   bin/daredevil; JeanGrey's phoenixAES is checked importable from <dest-dir>/JeanGrey/phoenixAES.
# Needs: build-essential automake libcapstone-dev libsqlite3-dev clang libomp-dev python3.
# Prints "TOOLS BUILD OK" at the end.
set -euo pipefail

dest=$(cd "${1:?usage: build-tools.sh <dest-dir>}" && pwd)
source "$(dirname "$0")/pins.env"
prefix="$dest/prefix"
mkdir -p "$prefix/bin"
jobs=$(nproc)

# --- Valgrind + TracerGrind. The same three edits as Tracer's valgrind-3.15.0.diff: register the
#     tool in the top-level SUBDIRS, in configure's AC_CONFIG_FILES and in gen-mdg's tool list. ---
vg="$dest/valgrind-$VALGRIND_VERSION"
rm -rf "$vg"
tar xjf "$dest/valgrind-$VALGRIND_VERSION.tar.bz2" -C "$dest"
cp -r "$dest/Tracer/TracerGrind/tracergrind" "$vg/"
grep -qP '^\t\thelgrind \\$' "$vg/Makefile.am"
sed -i 's/^\t\thelgrind \\$/\t\thelgrind \\\n\t\ttracergrind \\/' "$vg/Makefile.am"
grep -q '^   shared/Makefile$' "$vg/configure.ac"
sed -i 's#^   shared/Makefile$#   shared/Makefile\n   tracergrind/Makefile\n   tracergrind/tests/Makefile#' "$vg/configure.ac"
sed -i 's/"lackey", "massif", "memcheck", "none"/"lackey", "massif", "memcheck", "tracergrind", "none"/' "$vg/auxprogs/gen-mdg"
grep -q 'tracergrind' "$vg/Makefile.am"
grep -q 'tracergrind/Makefile' "$vg/configure.ac"
# tg_main.c predates GCC 14, which makes -Wincompatible-pointer-types an error (const-qualified
# callback types, Bool* vs int*). Older GCCs emitted warnings and built the same code; the flag
# restores that, and the source is used as pinned, unpatched.
(cd "$vg" && ./autogen.sh > /dev/null &&
  ./configure -q --prefix="$prefix" CFLAGS="-g -O2 -Wno-error=incompatible-pointer-types" &&
  make -s -j"$jobs" && make -s install)
"$prefix/bin/valgrind" --tool=tracergrind --help > /dev/null
echo "built valgrind $VALGRIND_VERSION + tracergrind"

# --- texttrace (TracerGrind binary trace -> text) ---
# texttrace targets Capstone 2.x/3.x; the runner ships 5.x, where cs_disasm_ex (the 2.x name) is gone.
# cs_disasm is the same function under its later name, same signature: map it at compile time.
make -s -C "$dest/Tracer/TracerGrind/texttrace" CFLAGS="-O3 -Dcs_disasm_ex=cs_disasm"
cp "$dest/Tracer/TracerGrind/texttrace/texttrace" "$prefix/bin/"
echo "built texttrace"

# --- Daredevil ---
make -s -C "$dest/Daredevil" -j"$jobs"
cp "$dest/Daredevil/daredevil" "$prefix/bin/"
echo "built daredevil"

# --- JeanGrey (pure Python) ---
PYTHONPATH="$dest/JeanGrey/phoenixAES" python3 -c 'import phoenixAES; print("imported phoenixAES")'

echo "TOOLS BUILD OK"
