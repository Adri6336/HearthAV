#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
exec /usr/bin/python3 -I -B -S "$(/usr/bin/dirname -- "$0")/installer.py" install "$@"
