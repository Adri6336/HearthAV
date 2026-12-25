#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
PATH=/usr/bin:/bin
export PATH
umask 077
if [ "$(id -u)" = 0 ] || [ "$#" != 1 ]; then
    echo 'Use an unprivileged build account and one new, absolute output path.' >&2
    exit 2
fi
case "$1" in /*) ;; *) echo 'Expected an absolute output path.' >&2; exit 2 ;; esac
cd "$(dirname -- "$0")"
out=$(mktemp -- "$1.build.XXXXXXXX")
trap 'rm -f -- "$out"' EXIT
py_cfg=
for cand in /usr/bin/python3-config /usr/bin/python3.14-config /usr/bin/python3.13-config /usr/bin/python3.12-config /usr/bin/python3.11-config /usr/bin/python3.10-config; do
    if [ -x "$cand" ]; then
        py_cfg="$cand"
        break
    fi
done
[ -n "$py_cfg" ] || { echo 'Missing python3-config development tool.' >&2; exit 1; }
includes=$(env -i PATH="$PATH" "$py_cfg" --includes)
libraries=$(env -i PATH="$PATH" "$py_cfg" --embed --ldflags)
set -f
env -i PATH="$PATH" /usr/bin/cc -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
    -Wformat=2 -Wformat-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
    -Wl,-z,relro,-z,now,-z,noexecstack $includes -o "$out" launcher.c $libraries
chmod 0755 "$out"
ln -T -- "$out" "$1"
