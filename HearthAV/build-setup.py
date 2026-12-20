#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Build the single-file installer from the desktop and a verified unified core stage."""
import argparse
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
if [ ! -x /usr/bin/python3 ]; then
    echo "HearthAV needs Python 3.10 or newer. Install Python 3 from your software center first." >&2
    exit 1
fi
exec /usr/bin/python3 -IB -c '
import subprocess, sys, tempfile, zipfile
with tempfile.TemporaryDirectory(prefix="hearthav-setup-") as work:
    with zipfile.ZipFile(sys.argv[1]) as archive:
        archive.extractall(work)
    sys.exit(subprocess.call(["/usr/bin/python3", "-IB", work + "/setup_desktop.py", *sys.argv[2:]]))
' "$0" "$@"
"""


def build(output, stage=None):
    files = portable.sources() | {"setup_desktop.py", "setup_ui.py", "setup_core.py", "steam.py",
                                  "freshclam_status.py"}
    contents = {name: (portable.ROOT/name).read_bytes() for name in files}
    if stage:
        report = portable.guard.verify_core(stage, os.getuid())
        if not report.get("unified") or report["failures"]:
            raise ValueError("Build a clean unified core with build-core.py --unified first")
        pieces = [(stage/path.relative_to("/")).read_bytes() for path in core.FILES]
        for path, data in zip(core.FILES, pieces, strict=True):
            if path.parent == core.SYSTEM and data != (portable.ROOT/"core/system"/path.name).read_bytes():
                raise ValueError(f"Staged {path.name} differs from source. Rebuild the unified core.")
        # No feed endpoint or privileged feed account in this edition.
        pieces[-1] = next(line for line in pieces[-1].splitlines(True) if line.startswith(b"u hearthd "))
        pins = tuple((len(data), core.digest(data)) for data in pieces)
        contents["setup_core.py"] = contents["setup_core.py"].replace(
            b"PINS = ()", b"PINS = " + repr(pins).encode(), 1)
        contents["core.bin"] = b"".join(pieces)
    data = io.BytesIO(ENTRY)
    data.seek(len(ENTRY))
    with zipfile.ZipFile(data, "w") as package:
        for name, body in sorted(contents.items()):
            package.writestr(zipfile.ZipInfo(name), body, zipfile.ZIP_DEFLATED)
    with output.open("xb") as stream:
        stream.write(data.getvalue())
    output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--core", type=Path, help="include the unified core from this staging directory")
    args = parser.parse_args()
    build(args.output, args.core)
