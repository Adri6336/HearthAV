#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")"
# Optional argument points to a directory containing unpacked APT headers.
if [ "$#" -gt 0 ]; then
  set -- -I"$1/usr/include" -I"$1/usr/include/$(cc -dumpmachine)"
fi
cc -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack "$@" engine.c -l:libclamav.so.12 -o hearth-engine
