#!/usr/bin/env bash
# Compiles the pack parser for the host and runs it. With no argument it builds
# a synthetic fixture (no game data needed); verify against a real install with:
#   tools/build_host.sh "/path/to/Tradewinds 2"
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
workdir="${TMPDIR:-/tmp}/tw2-host"
mkdir -p "$workdir"

compiler="${CXX:-clang++}"

# M2 CPU semantics suite (no game data required)
"$compiler" -std=c++17 -O1 -Wall -Wextra \
    -I"$root/app/src/main/cpp" \
    "$root/tools/cpu_test.cpp" \
    -lm -o "$workdir/cpu_test"
"$workdir/cpu_test"

# x87 FPU lifter regression check (runs when capstone is installed)
if python3 -c "import capstone" 2>/dev/null; then
    python3 "$root/tools/test_lifter_x87.py"
fi

# Pack parser & image decoder suite
"$compiler" -std=c++17 -O1 \
    -I"$root/app/src/main/cpp" \
    "$root/app/src/main/cpp/pack.cpp" \
    "$root/tools/packtest.cpp" \
    -o "$workdir/packtest"

if [ $# -ge 1 ]; then
    "$workdir/packtest" "$1"
else
    rm -rf "$workdir/fixture"
    mkdir -p "$workdir/fixture"
    python3 "$root/tools/make_fixture.py" "$workdir/fixture/FIXTURE_00.data"
    "$workdir/packtest" "$workdir/fixture"
fi
