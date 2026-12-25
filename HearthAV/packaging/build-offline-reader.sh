#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname -- "$0")"
if [ -f ../native/offline/offline-reader.c ]; then cd ..; fi
if [ "$(id -u)" -eq 0 ]; then
    echo 'Build as an ordinary user.' >&2
    exit 2
fi
out=$(mktemp ./reader-build.XXXXXXXX)
trap 'rm -f -- "$out"' EXIT
if [ -f native/offline/offline-reader.c ]; then
  src=native/offline/offline-reader.c
else
  src=offline-reader.c
fi
if [ -d prebuilt ] && [ -d native ]; then
  dest=prebuilt/hearthav-offline-reader
else
  dest=hearthav-offline-reader
fi
cc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie \
   -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack \
   -o "$out" "$src" -lcrypto
chmod 0755 "$out"
mv -f -- "$out" "$dest"
