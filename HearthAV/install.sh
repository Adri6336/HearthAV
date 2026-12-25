#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(/usr/bin/dirname -- "$0")

stat_uid() {
    if [ -x /usr/bin/stat ]; then
        /usr/bin/stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    elif [ -x /bin/stat ]; then
        /bin/stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    else
        stat -L -c '%u' -- "$1" 2>/dev/null || printf ''
    fi
}

find_python() {
    root_uid=$(stat_uid /usr/bin)
    case "$root_uid" in
        0|65534) ;;
        *) root_uid=0 ;;
    esac
    for py in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
        [ -x "$py" ] || continue
        uid=$(stat_uid "$py")
        [ "$uid" = "0" ] || [ "$uid" = "$root_uid" ] || continue
        if "$py" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            printf '%s\n' "$py"
            return 0
        fi
    done
    return 1
}

if ! PY=$(find_python); then
    echo "HearthAV needs Python 3.10 or newer. Install Python 3 from your Linux software center first." >&2
    exit 1
fi

pkg_script() {
    if [ -f "$here/packaging/$1" ]; then
        printf '%s\n' "$here/packaging/$1"
    else
        printf '%s\n' "$here/$1"
    fi
}

case "${1-}" in
  --sha256|--sha256=*)
    # Preserve the explicit, checksum-gated single-account system workflow.
    exec "$PY" -I -B -S "$(pkg_script installer.py)" install "$@" ;;
esac
if [ -f "$here/../HearthAV-Setup.run" ]; then
    # A checkout can contain an older release with the same version string.
    # This compares build inputs only. Verify the release separately.
    "$PY" -I -B "$(pkg_script build-setup.py)" --check-source "$here/../HearthAV-Setup.run"
    exec /bin/sh "$here/../HearthAV-Setup.run" "$@"
fi
export HEARTHAV_BUNDLE_DIR=$(cd -- "$here/.." && pwd)
if [ -f "$here/src/setup/setup_desktop.py" ]; then
    exec "$PY" -I -B "$here/src/setup/setup_desktop.py" "$@"
fi
exec "$PY" -I -B "$here/setup_desktop.py" "$@"
