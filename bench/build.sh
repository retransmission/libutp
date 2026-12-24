#!/bin/bash
# Build utp-bench against libutp commits of this repository, one variant per NAME=REF.
#
#   build.sh [--shared] NAME=REF[+REF...] ...      e.g. build.sh base=main mine=HEAD
#
# Each variant is REF, or REF with the other REFs merged onto it, built into bench/out/NAME/utp-bench
# (OUT=DIR to change). utp-bench.cc always comes from the working tree, so every variant runs the same
# benchmark.
#
# By default libutp is linked statically with LTO (-flto), as Retransmission builds it (ENABLE_IPO, static
# subproject): small helpers get inlined and nothing goes through the PLT. --shared builds libutp as a
# -fPIC shared library instead, so a perf profile shows libutp's share as its own binary; it overstates
# per-call costs (~8% of CPU in helpers an LTO build inlines), so use it for profiles, not for A/B numbers.
# EXTRA_FLAGS go to every compile, e.g. EXTRA_FLAGS="-fsanitize=address,undefined -UNDEBUG -D_DEBUG" for a
# sanitizer build with libutp's asserts and invariant checks.
set -eu
B=$(cd "$(dirname "$0")" && pwd)
L=$(git -C "$B" rev-parse --show-toplevel)
OUT=${OUT:-$B/out}
[[ $OUT = /* ]] || OUT=$PWD/$OUT # before the cd below
FLAGS="-O2 -g -fno-omit-frame-pointer -std=c++17 -DNDEBUG -DPOSIX ${EXTRA_FLAGS:-}"
shared=false
if [ "${1:-}" = --shared ]; then
    shared=true
    shift
fi
[ $# -gt 0 ] || { sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 2; }
id() { git -c user.name=bench -c user.email=bench@localhost "$@"; }
cd "$L"
src=
trap '[ -z "$src" ] || git worktree remove -f "$src" 2> /dev/null || true' EXIT
for spec in "$@"; do
    name=${spec%%=*}
    [[ $spec = *=?* && $name =~ ^[A-Za-z0-9._-]+$ && $name != . && $name != .. ]] ||
        { echo "$spec: want NAME=REF, NAME of letters, digits, . _ -"; exit 2; }
    IFS=+ read -r -a refs <<< "${spec#*=}"
    src=$OUT/src-$name
    git worktree remove -f "$src" 2> /dev/null || true
    git worktree add -q --detach "$src" "${refs[0]}"
    for r in "${refs[@]:1}"; do
        (cd "$src" && id merge -q --no-edit "$r" > /dev/null) || { echo "$name: merging $r conflicts"; exit 1; }
    done
    rev=$(git -C "$src" rev-parse --short=12 HEAD)
    # The library sources: in src/, or at the top of a ref from before they moved there.
    lib=$src/src
    [ -d "$lib" ] || lib=$src
    SRCS=$(cd "$lib" && ls utp_*.cpp | sed 's/\.cpp$//')
    out=$OUT/$name
    rm -rf "$out"
    mkdir -p "$out"
    if $shared; then
        for f in $SRCS; do echo "$lib/$f.cpp"; done |
            xargs nice -n 19 g++ $FLAGS -fPIC -shared -w -I"$src/include/libutp" -o "$out/libutp.so"
        nice -n 19 g++ $FLAGS -I"$src/include" "$B/utp-bench.cc" -L"$out" -lutp -ldl \
            -Wl,-rpath,'$ORIGIN' -o "$out/utp-bench"
    else
        pids=()
        for f in $SRCS; do
            nice -n 19 g++ $FLAGS -flto=auto -w -I"$src/include/libutp" -c "$lib/$f.cpp" -o "$out/$f.o" &
            pids+=($!)
        done
        for pid in "${pids[@]}"; do
            wait "$pid" # under set -e, a failed compile ends the script
        done
        nice -n 19 g++ $FLAGS -flto=auto -I"$src/include" "$B/utp-bench.cc" "$out"/*.o \
            -ldl -o "$out/utp-bench"
        rm -f "$out"/*.o
    fi
    echo "$rev ${spec#*=}" > "$out/libutp-rev.txt"
    git worktree remove -f "$src"
    echo "$name: libutp $rev ($($shared && echo shared || echo static+LTO)) -> $out/utp-bench"
done
