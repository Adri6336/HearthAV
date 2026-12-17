#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Harmless policy controls for the disposable guest with one SSH grant."""
import errno
import mmap
import os
from pathlib import Path
import subprocess
import sys


def denied(action, *args):
    try:
        action(*args)
    except PermissionError as exc:
        if exc.errno == errno.EACCES:
            return
        raise
    raise RuntimeError(f"Missing EACCES for {action!r} {args!r}")


def map_file(path, prot):
    with path.open("rb") as stream:
        with mmap.mmap(stream.fileno(), 4096, flags=mmap.MAP_PRIVATE, prot=prot):
            pass


def run(*args):
    return subprocess.run(args, capture_output=True, timeout=5, env={"LC_ALL": "C"})


def check():
    if (Path(__file__).resolve() != Path("/lsm_guest.py") or not sys.flags.isolated
            or not sys.flags.no_site or os.getuid() != 1000 or os.geteuid() != 1000
            or Path.cwd() != Path("/home/alex")
            or "hearth_vm_fixture" not in Path("/proc/cmdline").read_text().split()):
        raise RuntimeError("Requires the disposable HearthAV policy guest")

    probe = Path("/usr/bin/probe")
    control = Path("Downloads/control")
    if run(probe).returncode != 73 or control.read_bytes() != probe.read_bytes():
        raise RuntimeError("Missing executable control or ordinary Downloads read")
    denied(run, control)
    execute = mmap.PROT_READ | mmap.PROT_EXEC
    map_file(probe, execute)
    map_file(control, mmap.PROT_READ)
    denied(map_file, control, execute)

    ssh = Path(".ssh/core-fixture")
    aws = Path(".aws/core-fixture")
    for path in (ssh, aws, Path(".config/chromium/core-fixture"), Path(".gnupg/core-fixture")):
        if not path.is_file() or path.stat().st_uid != 1000:
            raise RuntimeError("Expected an ordinary account-owned fixture")
        denied(path.read_bytes)
    allowed = run("/usr/bin/cat", ssh)
    refused = run("/usr/bin/cat", aws)
    if (allowed.returncode or allowed.stdout != b"fixture\n" or not refused.returncode
            or refused.stdout or b"Permission denied" not in refused.stderr):
        raise RuntimeError("Bad scoped grant")
    copy = Path("cat")
    with copy.open("xb") as stream:
        stream.write(Path("/usr/bin/cat").read_bytes())
    copy.chmod(0o700)
    result = run("./cat", ssh)
    if not result.returncode or result.stdout or b"Permission denied" not in result.stderr:
        raise RuntimeError("A copy inherited the executable grant")

    doc = Path("Documents/core-fixture")
    if doc.read_bytes() != b"fixture\n":
        raise RuntimeError("Document control unavailable")
    sibling = Path("Documents-old")
    sibling.mkdir()
    outside = sibling / "core-fixture"
    outside.write_bytes(b"outside")
    denied(os.open, doc, os.O_WRONLY)
    denied(os.open, doc, os.O_RDONLY | os.O_TRUNC)
    denied(os.truncate, doc, 0)
    denied(doc.unlink)
    denied(doc.rename, "outside")
    denied(outside.replace, doc)
    denied(doc.parent.rename, "renamed")
    if doc.read_bytes() != b"fixture\n" or outside.read_bytes() != b"outside":
        raise RuntimeError("Unexpected document change")
    outside.unlink()
    sibling.rmdir()
    copy.unlink()
    print("CORE_LSM_PASS", flush=True)


if __name__ == "__main__":
    check()
