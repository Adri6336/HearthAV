#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
PATH=/usr/bin:/bin
export PATH
umask 077
edition=
if [ "${1:-}" = "--unified" ]; then
    edition=-DHEARTH_UNIFIED
    shift
fi
if [ "$(id -u)" = 0 ] || [ "$#" != 1 ]; then
    echo 'Use an unprivileged build account and one new, absolute output path.' >&2
    exit 2
fi
case "$1" in /*) ;; *) echo 'Expected an absolute output path.' >&2; exit 2 ;; esac
cd "$(dirname -- "$0")"
out=$(mktemp -- "$1.build.XXXXXXXX")
trap 'rm -f -- "$out"' EXIT
includes=$(env -i PATH="$PATH" /usr/bin/python3-config --includes)
libraries=$(env -i PATH="$PATH" /usr/bin/python3-config --embed --ldflags)
# The system python3-config emits individual compiler options.
set -f
env -i PATH="$PATH" /usr/bin/cc -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
    -Wformat=2 -Wformat-security -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
    -Wl,-z,relro,-z,now,-z,noexecstack $edition $includes -o "$out" desk.c $libraries
chmod 0755 "$out"
ln -T -- "$out" "$1"
