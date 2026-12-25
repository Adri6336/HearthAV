#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
umask 077
cd "$(dirname -- "$0")"
if [ "${1:-}" = --core ]; then
    shift
    exec ../../packaging/build-bpf.sh lsm "$@"
fi
if [ "$(id -u)" = 0 ] || [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 [--core] /absolute/new/output [/unpacked/build-tools [/libbpf]]" >&2
    exit 2
fi
# Compatibility desktop build alone needs a version-specific Python launcher.
out=$1
shift
case "$out" in /*) ;; *) exit 2 ;; esac
/usr/bin/python3 -IBS -c 'import sys; sys.exit(sys.version_info[:2] != (3, 10))'
mkdir -- "$out"
../../packaging/build-bpf.sh lsm "$out/hearth-gate" "$@"
./build-desk.sh "$out/hearth-desk"
printf '1\n' > "$out/hearth-lsm.enabled"
