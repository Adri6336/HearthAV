#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
exec "$(dirname -- "$0")/../../build-bpf.sh" sensor "$@"
