#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname -- "$0")"
if [ -f ../native/shield/shield.c ]; then cd ..; fi
if [ "$(id -u)" = 0 ]; then echo "Use an unprivileged build account." >&2; exit 1; fi
out=$(mktemp ./shield-build.XXXXXXXX)
trap 'rm -f -- "$out"' EXIT
if [ -f native/shield/shield.c ]; then
  src=native/shield/shield.c
else
  src=shield.c
fi
if [ -d prebuilt ] && [ -d native ]; then
  dest=prebuilt/hearth-shield
else
  dest=hearth-shield
fi
cc -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror -Wformat=2 -Wformat-security \
   -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack \
   -o "$out" "$src"
chmod 0755 "$out"
mv -f -- "$out" "$dest"
