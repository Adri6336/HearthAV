#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
umask 077
if [ "$(id -u)" = 0 ] || [ "$#" != 1 ]; then
    echo "usage: $0 /absolute/new/hearth-sandbox" >&2
    exit 2
fi
out=$1
case "$out" in /*) ;; *) exit 2 ;; esac
cd "$(dirname -- "$0")"
work=$(mktemp "$(dirname -- "$out")/.hearth-sandbox.XXXXXXXX")
trap 'rm -f -- "$work"' EXIT
cc -O2 -std=c11 -Wall -Wextra -Werror -Wformat=2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong -fPIE -pie -Wl,-s,-z,relro,-z,now,-z,noexecstack \
    sandbox.c -o "$work"
chmod 0755 "$work"
ln -T -- "$work" "$out"
