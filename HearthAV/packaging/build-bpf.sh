#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build a CO-RE object and embed it in its hardened, unprivileged loader.
set -eu
umask 077
case "${1:-}" in
    sensor) src=sensor; name=hearth-sensor ;;
    lsm) src=gate; name=hearth-gate ;;
    *) exit 2 ;;
esac
component=$1
shift
if [ "$(id -u)" = 0 ] || [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 $component /absolute/new/binary [/unpacked/build-tools [/libbpf]]" >&2
    exit 2
fi
out=$1
tools=${2:-}
case "$out" in /*) ;; *) exit 2 ;; esac
case "$tools" in /*|"") ;; *) exit 2 ;; esac
case "${3:-}" in /*|"") ;; *) exit 2 ;; esac
cd "$(dirname -- "$0")/../confinement/$component"
work=$(mktemp -d "$out.build.XXXXXXXX")
trap 'rm -f -- "$work/program.h" "$work/program.o" "$work/$name"; rmdir -- "$work"' EXIT
triple=$(cc -dumpmachine)
case "$triple" in x86_64-linux*|x86_64-*-linux*) ;; *) echo 'requires x86-64 Linux' >&2; exit 1 ;; esac
libbpf=${3:-"$tools/usr"}
archive="$libbpf/lib/$triple/libbpf.a"
if [ "$#" = 3 ]; then
    archive="$libbpf/libbpf.a"
elif [ ! -f "$archive" ]; then
    archive="$libbpf/lib64/libbpf.a"
    if [ ! -f "$archive" ]; then archive="$libbpf/lib/libbpf.a"; fi
fi
test -f "$archive"
test -f "$libbpf/include/bpf/libbpf_version.h"
clang="${CLANG:-}"
if [ -z "$clang" ] || [ ! -x "$clang" ]; then
    clang=""
    for cand in clang clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14; do
        if [ -n "$tools" ] && [ -x "$tools/usr/bin/$cand" ]; then
            clang="$tools/usr/bin/$cand"
            break
        fi
    done
fi
if [ -z "$clang" ]; then
    for cand in clang clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14; do
        if resolved=$(command -v "$cand" 2>/dev/null) && [ -x "$resolved" ]; then
            clang="$resolved"
            break
        fi
    done
fi
if [ -z "$clang" ]; then
    echo "error: no clang compiler found (probed clang, clang-20..clang-14)" >&2
    exit 1
fi
"$clang" -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror \
    -fdebug-prefix-map="$PWD"=/src/hearthav/$component -fdebug-prefix-map="$libbpf"=/src/libbpf \
    -I"$libbpf/include" -I"/usr/include/$triple" -c "$src.bpf.c" -o "$work/program.o"
{
    echo 'static const unsigned char program[] = {'
    xxd -i < "$work/program.o"
    echo '};'
} > "$work/program.h"
set -- "$src.c"
if [ "$component" = lsm ]; then set -- "$@" config.c report.c; fi
cc -O2 -std=c11 -fPIE -pie -Wall -Wextra -Werror -Wformat=2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong -Wl,-s,-z,relro,-z,now,-z,noexecstack \
    -I"$libbpf/include" -I"$work" "$@" "$archive" -l:libelf.so.1 -l:libz.so.1 \
    -o "$work/$name"
chmod 0755 "$work/$name"
ln -T -- "$work/$name" "$out"
