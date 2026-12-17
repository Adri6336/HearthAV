#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Emit the optional package inputs into a fresh directory.
set -eu
umask 077
if [ "$(id -u)" = 0 ] || [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 /absolute/new/output [/unpacked/build-tools [/libbpf]]" >&2
    exit 2
fi
out=$1
tools=${2:-}
case "$out" in /*) ;; *) exit 2 ;; esac
case "$tools" in /*|"") ;; *) exit 2 ;; esac
cd "$(dirname -- "$0")"
mkdir -- "$out"
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -f -- "$work/program.h" "$work/program.o"; rmdir -- "$work"' EXIT
triple=$(cc -dumpmachine)
test "$triple" = x86_64-linux-gnu
/usr/bin/python3 -IBS -c 'import sys; sys.exit(sys.version_info[:2] != (3, 10))'
libbpf=${3:-"$tools/usr"}
archive="$libbpf/lib/$triple/libbpf.a"
if [ "$#" = 3 ]; then archive="$libbpf/libbpf.a"; fi
test -f "$archive"
test -f "$libbpf/include/bpf/libbpf_version.h"
"$tools/usr/bin/clang-14" -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror \
    -fdebug-prefix-map="$PWD"=/src/hearthav/lsm -fdebug-prefix-map="$libbpf"=/src/libbpf \
    -I"$libbpf/include" -I"/usr/include/$triple" -c gate.bpf.c -o "$work/program.o"
{
    echo 'static const unsigned char program[] = {'
    xxd -i < "$work/program.o"
    echo '};'
} > "$work/program.h"
cc -O2 -std=c11 -fPIE -pie -Wall -Wextra -Werror -Wformat=2 -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong -Wl,-s,-z,relro,-z,now,-z,noexecstack \
    -I"$libbpf/include" -I"$work" gate.c "$archive" -l:libelf.so.1 -l:libz.so.1 -o "$out/hearth-gate"
chmod 0755 "$out/hearth-gate"
./build-desk.sh "$out/hearth-desk"
printf '1\n' > "$out/hearth-lsm.enabled"
