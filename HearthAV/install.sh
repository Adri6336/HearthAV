#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(/usr/bin/dirname -- "$0")
case "${1-}" in
  --sha256|--sha256=*)
    # Preserve the explicit, checksum-gated single-account system workflow.
    exec /usr/bin/python3 -I -B -S "$here/installer.py" install "$@" ;;
esac
if [ ! -x /usr/bin/python3 ]; then
    echo "HearthAV needs Python 3.10 or newer. Install Python 3 from your Linux software center first." >&2
    exit 1
fi
if [ -f "$here/../HearthAV-Setup.run" ]; then
    exec /bin/sh "$here/../HearthAV-Setup.run" "$@"
fi
exec /usr/bin/python3 -I -B "$here/setup_desktop.py" "$@"
