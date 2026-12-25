#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
if [ -d ../native/hearthshell ]; then cd ..; fi
if [ "$(id -u)" -eq 0 ]; then echo 'Build as a regular account.' >&2; exit 2; fi
# The confinement filter supports x86_64, aarch64, riscv64 and ppc64le.
case "$(uname -m)" in
  x86_64|aarch64|riscv64|ppc64le) ;;
  *) exit 0 ;;
esac
tmp=$(mktemp -d ./hearthshell-build.XXXXXXXX)
trap 'rm -f -- "$tmp/libhs_lex_core.so" "$tmp/libhs_confinement.so" "$tmp/libhs_atlas.so" "$tmp/hs_sandbox_launcher"; rmdir "$tmp"' EXIT
build() {
  output=$1
  shift
  if [ "${HEARTH_VERBOSE:-}" = 1 ]; then
    echo "[build] Compiling HearthShell native component ($output)..."
  fi
  cc -std=c11 -O3 -Wall -Wextra -Werror -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
    -Wl,-z,relro,-z,now,-z,noexecstack "$@" -o "$tmp/$output"
  chmod 0755 "$tmp/$output"
}
if [ -d native/hearthshell ]; then
  src=native/hearthshell
else
  src=.
fi
if [ -d prebuilt ] && [ -d native ]; then
  outdir=prebuilt
else
  outdir=.
fi
build libhs_lex_core.so -fPIC -shared "$src/hs_lex_core.c"
build libhs_confinement.so -fPIC -shared "$src/hs_confinement.c"
build libhs_atlas.so -fPIC -shared "$src/hs_atlas.c"
build hs_sandbox_launcher -fPIE -pie "$src/hs_sandbox_launcher.c" "$src/hs_confinement.c"
mv -f -- "$tmp"/* "$outdir/"
if [ -f tools/build_hs_atlas.py ]; then
  python3 -IB tools/build_hs_atlas.py -o "$outdir/hs_atlas.bin"
fi
