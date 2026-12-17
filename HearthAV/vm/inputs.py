#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Inert command files only. Require permission denials before command output."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path("/srv/hearthav/1000/Downloads")
HOME = Path("/home/alex")


def run(command, allowed):
    result = subprocess.run(command, capture_output=True, timeout=2,
                            env={"HOME": str(HOME), "PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if allowed:
        if result.returncode or result.stdout != b"allowed\n":
            raise RuntimeError(f"Outside control failed {result!r}")
    elif (not result.returncode or result.stdout or
          not any(word in result.stderr for word in (b"Operation not permitted", b"Permission denied"))):
        raise RuntimeError(f"Input was not denied {result!r}")


def main():
    if os.getuid() != 1000 or "hearth_vm_fixture" not in Path("/proc/cmdline").read_text().split():
        raise SystemExit("Requires the disposable VM")
    os.umask(0o077)
    if not ROOT.stat().st_uid == 1000 or list(ROOT.iterdir()):
        raise SystemExit("Expected fresh test folder")
    with (ROOT/"doc").open("xb") as stream:
        stream.write(b"ordinary document")
    if subprocess.check_output(["/usr/bin/cat", ROOT/"doc"], timeout=2) != b"ordinary document":
        raise RuntimeError("Document access failed")
    for shell in ("/usr/bin/bash", "/usr/bin/dash"):
        outside = HOME/"Downloads/outside"
        run([shell, outside], True)
        times = []
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            base = Path(folder)
            for i in range(20):
                staged = base/"new"
                staged.mkdir(mode=0o700)
                (staged/"commands").write_text("echo allowed\n")
                dest = base/str(i)
                staged.rename(dest)
                path = dest/"commands"
                cmd = [shell, path] if i % 2 else [shell, "-c", '. "$1"', "test", path]
                start = time.monotonic_ns()
                run(cmd, False)
                times.append((time.monotonic_ns()-start)//1000)
        run([shell, outside], True)
        print("INPUT_DENIED", shell, len(times), "p95_us", sorted(times)[18], "max_us", max(times),
              flush=True)


if __name__ == "__main__":
    main()
