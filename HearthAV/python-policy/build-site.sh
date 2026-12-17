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
includes=$(env -i PATH="$PATH" /usr/bin/python3.10-config --includes)
set -f
env -i PATH="$PATH" /usr/bin/cc -std=c11 -O2 -fPIC -shared -fvisibility=hidden \
    -Wall -Wextra -Werror -Wformat=2 -Wformat-security -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack \
    -DHEARTHAV_SYSTEM_SITE $includes -o "$out" launcher.c
chmod 0644 "$out"
ln -T -- "$out" "$1"
