#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build the single-file installer from the desktop and a verified unified core stage."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import portable
import setup_core as core

# exec before the binary payload. Keep stdin for terminal prompts and authorization.
ENTRY = b"""#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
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
    for py in /usr/bin/python3 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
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
    echo "HearthAV needs Python 3.10 or newer. Install Python 3 from your software center first." >&2
    exit 1
fi
exec "$PY" -IB -c '
import subprocess, sys, tempfile, zipfile
with tempfile.TemporaryDirectory(prefix="hearthav-setup-") as work:
    with zipfile.ZipFile(sys.argv[1]) as archive:
        archive.extractall(work)
    sys.exit(subprocess.call([sys.executable, "-IB", work + "/setup_desktop.py", *sys.argv[2:]]))
' "$0" "$@"
"""


def desktop_sources():
    files = portable.sources() | {"setup_desktop.py", "setup_ui.py", "setup_core.py", "steam.py",
                                  "freshclam_status.py", "system/orbit.wav"}
    return {name: (portable.ROOT/name).read_bytes() for name in files}


def source_id(contents):
    """Identify the desktop inputs before injecting the separately built core.

    This is a stale-build check. Only the separate signed manifest covers the
    distribution artifact and native payload.
    """
    digest = hashlib.sha256(ENTRY)
    for name, body in sorted(contents.items()):
        digest.update(name.encode() + b"\0" + hashlib.sha256(body).digest())
    return b"HearthAV-desktop-v1 " + digest.hexdigest().encode()


def check_source(bundle):
    try:
        with zipfile.ZipFile(bundle) as archive:
            if archive.comment == source_id(desktop_sources()):
                return
    except (OSError, ValueError, zipfile.BadZipFile):
        pass
    raise SystemExit("The adjacent installer does not match these desktop sources. "
                     "Use a fresh build from build-release.sh. See HearthAV/VERIFY.md.")


def build(output, stage=None):
    contents = desktop_sources()
    desktop_id = source_id(contents)
    if stage:
        report = portable.guard.verify_core(stage, os.getuid())
        if not report.get("unified") or report["failures"]:
            raise ValueError("Build a clean unified core with build-core.py --unified first")
        pieces = [(stage/path.relative_to("/")).read_bytes() for path in core.FILES]
        for path, data in zip(core.FILES, pieces, strict=True):
            if path.parent == core.SYSTEM and data != (portable.ROOT/"core/system"/path.name).read_bytes():
                raise ValueError(f"Staged {path.name} differs from source. Rebuild the unified core.")
        # No feed endpoint or privileged feed account in this edition.
        if pieces[-1] != (portable.ROOT/"core/system/hearthd.conf").read_bytes():
            raise ValueError("Staged service accounts differ from the unified core")
        pieces[-1] = b"".join(line for line in pieces[-1].splitlines(True)
                              if line.startswith((b"u hearthd ", b"u hearth-gate ")))
        pins = tuple((len(data), core.digest(data)) for data in pieces)
        contents["setup_core.py"] = contents["setup_core.py"].replace(
            b"PINS = ()", b"PINS = " + repr(pins).encode(), 1)
        contents["core.bin"] = b"".join(pieces)
    data = io.BytesIO(ENTRY)
    data.seek(len(ENTRY))
    with zipfile.ZipFile(data, "w") as package:
        package.comment = desktop_id
        for name, body in sorted(contents.items()):
            package.writestr(zipfile.ZipInfo(name), body, zipfile.ZIP_DEFLATED)
    with output.open("xb") as stream:
        stream.write(data.getvalue())
    output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--core", type=Path, help="include the unified core from this staging directory")
    mode.add_argument("--check-source", action="store_true", help="compare an existing bundle's desktop source ID")
    args = parser.parse_args()
    if args.check_source:
        check_source(args.output)
    else:
        build(args.output, args.core)
