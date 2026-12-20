#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then echo 'Build as a regular account.' >&2; exit 2; fi
# The confinement filter and syscall table are specific to x86-64.
[ "$(uname -m)" = x86_64 ] || exit 0
tmp=$(mktemp -d ./hearthshell-build.XXXXXXXX)
trap 'rm -f -- "$tmp/libhs_lex_core.so" "$tmp/libhs_confinement.so" "$tmp/hs_sandbox_launcher"; rmdir "$tmp"' EXIT
build() {
  output=$1
  shift
  cc -std=c11 -O3 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -Wl,-z,relro,-z,now,-z,noexecstack "$@" -o "$tmp/$output"
  chmod 0755 "$tmp/$output"
}
build libhs_lex_core.so -fPIC -shared hs_lex_core.c
build libhs_confinement.so -fPIC -shared hs_confinement.c
build hs_sandbox_launcher -fPIE -pie hs_sandbox_launcher.c hs_confinement.c
mv -f -- "$tmp"/* .
