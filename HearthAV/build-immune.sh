#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then echo 'Build as a regular account.' >&2; exit 2; fi
case "$(uname -m)" in
  x86_64|aarch64|ppc64le|riscv64) ;;
  *) exit 0 ;;
esac
tmp=$(mktemp -d ./immune-build.XXXXXXXX)
trap 'rm -f -- "$tmp/libhi_core.so"; rmdir "$tmp"' EXIT
if [ "${HEARTH_VERBOSE:-}" = 1 ]; then
  echo "[build] Compiling HearthImmune native library (hi_core.c -> libhi_core.so)..."
fi
cc -std=c11 -D_GNU_SOURCE -O2 -fPIC -shared -Wall -Wextra -Werror \
  -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
  -Wl,-z,relro,-z,now,-z,noexecstack \
  hi_core.c -o "$tmp/libhi_core.so"
chmod 0755 "$tmp/libhi_core.so"
mv -f -- "$tmp/libhi_core.so" .
