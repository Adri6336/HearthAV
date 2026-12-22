#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compile only. Never write to the interpreter's package directory.
set -eu
PATH=/usr/bin:/bin
export PATH
umask 077
if [ "$(id -u)" = 0 ] || [ "$#" != 1 ]; then
    echo 'Use an unprivileged build account and one new absolute output path.' >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2 ;; esac
cd "$(dirname -- "$0")"
out=$(mktemp -- "$1.build.XXXXXXXX")
trap 'rm -f -- "$out"' EXIT
py_cfg=
for cand in /usr/bin/python3-config /usr/bin/python3.13-config /usr/bin/python3.12-config /usr/bin/python3.11-config /usr/bin/python3.10-config; do
    if [ -x "$cand" ]; then
        py_cfg="$cand"
        break
    fi
done
[ -n "$py_cfg" ] || { echo 'Missing python3-config development tool.' >&2; exit 1; }
includes=$(env -i PATH="$PATH" "$py_cfg" --includes)
set -f
env -i PATH="$PATH" /usr/bin/cc -std=c11 -O2 -fPIC -shared -fvisibility=hidden \
    -Wall -Wextra -Werror -Wformat=2 -Wformat-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack \
    -DHEARTHAV_SYSTEM_SITE $includes -o "$out" launcher.c
chmod 0644 "$out"
ln -T -- "$out" "$1"
