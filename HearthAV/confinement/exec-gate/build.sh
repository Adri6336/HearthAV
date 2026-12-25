#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
PATH=/usr/bin:/bin
export PATH
umask 077
if [ "$(id -u)" = 0 ] || [ "$#" -gt 1 ]; then
    echo "Build as an ordinary user with an optional absolute output filename." >&2
    exit 2
fi
cd "$(dirname -- "$0")"
out=${1:-"$PWD/../../hearth-exec-gate"}
case "$out" in /*) ;; *) exit 2 ;; esac
work=$(mktemp -- "$out.XXXXXXXX")
trap 'rm -f -- "$work"' EXIT
env -i PATH="$PATH" /usr/bin/cc -O2 -std=c11 -fPIE -pie -Wall -Wextra -Werror -Wformat=2 -Wformat-security \
   -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack \
   -o "$work" gate.c
chmod 0755 "$work"
# Publish only if the requested path is still free, including dangling links.
ln -T -- "$work" "$out"
