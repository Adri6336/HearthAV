#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise an extracted offline ClamAV 1.5+ helper with inert ZIP members."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path, help="Extracted usr/lib/hearthav-offline/runtime")
    args = parser.parse_args()
    if not os.geteuid():
        parser.error("Use an ordinary account.")
    sys.path.insert(0, str(args.runtime.resolve(strict=True)))
    import inspection
    import scanner

    with tempfile.TemporaryDirectory() as temp, scanner.Engine(startup_timeout=540) as engine:
        if tuple(map(int, engine.info["engine"].split(".")[:2])) < (1, 5):
            parser.error("The embedded review API requires ClamAV 1.5 or later.")
        engine.sock.settimeout(205)  # Match recovery.py in offline boot mode.
        print(json.dumps(engine.info), flush=True)
        path = Path(temp) / "notes.zip"
        failures = 0
        for count, size, partial in (
                (65, 12, False), (18, 60000, False),
                (1024, 65536, False), (1025, 65536, True),
                (8192, 12, False), (8193, 12, True)):
            member = (b"fixture text" * ((size + 11) // 12))[:size]
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                for i in range(count):
                    archive.writestr(f"{i}.txt", member)
            start = time.monotonic()
            with scanner.regular(path) as fd:
                actual = engine.scan(fd)
            expected = ("limit", inspection.LAYER_PARTIAL) if partial else None
            failures += int(actual != expected)
            print(json.dumps(dict(members=count, size=size, actual=actual, expected=expected,
                                  seconds=round(time.monotonic() - start, 3))), flush=True)
        if failures:
            raise SystemExit(f"{failures} unexpected result(s)")


if __name__ == "__main__":
    main()
