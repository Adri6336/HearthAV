#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
if [ -f ../native/scanner/engine.c ]; then cd ..; fi
if [ "$(id -u)" -eq 0 ]; then echo 'Build as a regular account.' >&2; exit 2; fi
out=$(mktemp ./worker-build.XXXXXXXX)
trap 'rm -f -- "$out"' EXIT
lib=-lclamav
# Optional argument points to a directory containing unpacked APT headers.
if [ "$#" -gt 0 ]; then
  lib=-l:libclamav.so.12
  set -- -I"$1/usr/include" -I"$1/usr/include/$(cc -dumpmachine)"
fi
if [ "${HEARTH_OFFLINE_BUILD:-}" = 1 ]; then set -- -DHEARTH_OFFLINE "$@"; fi
if [ -f native/scanner/engine.c ]; then
  src=native/scanner/engine.c
else
  src=engine.c
fi
if [ -d prebuilt ] && [ -d native ]; then
  dest=prebuilt/hearth-engine
else
  dest=hearth-engine
fi
if [ "${HEARTH_VERBOSE:-}" = 1 ]; then
  echo "[build] Compiling native scanner worker ($src -> $dest)..."
fi
cc -std=c11 -O2 -pthread -Wall -Wextra -Werror -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
  -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack "$@" "$src" "$lib" -o "$out"
chmod 0755 "$out"
if [ "${HEARTH_OFFLINE_BUILD:-}" != 1 ]; then
  if [ -f ./packaging/build-hearthshell.sh ]; then
    sh ./packaging/build-hearthshell.sh
    sh ./packaging/build-immune.sh
  else
    sh ./build-hearthshell.sh
    sh ./build-immune.sh
  fi
fi
mv -f -- "$out" "$dest"
if [ "${HEARTH_VERBOSE:-}" = 1 ]; then
  echo "[build] Native scanner binaries built successfully."
fi
