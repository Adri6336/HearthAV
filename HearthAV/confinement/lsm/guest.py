#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Harmless controls for the disposable guest with test-only SSH and browser grants."""
import ctypes
import errno
import mmap
import os
from pathlib import Path
import subprocess
import sys


def denied(action, *args):
    try:
        result = action(*args)
    except PermissionError as exc:
        if exc.errno == errno.EACCES:
            return
        raise
    if action is os.open:
        os.close(result)
    raise RuntimeError(f"Missing EACCES for {action!r} {args!r}")


def map_file(path, prot):
    with path.open("rb") as stream:
        with mmap.mmap(stream.fileno(), 4096, flags=mmap.MAP_PRIVATE, prot=prot):
            pass


def change_protection(path, expected):
    # Only request a protection change on a read-only private mapping.
    # Never execute mapped contents or inspect other processes' memory.
    lib = ctypes.CDLL(None, use_errno=True)
    pointer = ctypes.c_void_p
    size = ctypes.c_size_t
    integer = ctypes.c_int
    lib.mmap.argtypes = (pointer, size, integer, integer, integer, ctypes.c_long)
    lib.mmap.restype = pointer
    lib.mprotect.argtypes = (pointer, size, integer)
    lib.mprotect.restype = integer
    lib.munmap.argtypes = (pointer, size)
    lib.munmap.restype = integer
    with path.open("rb") as stream:
        page = lib.mmap(None, 4096, mmap.PROT_READ, mmap.MAP_PRIVATE, stream.fileno(), 0)
    if page == pointer(-1).value:
        raise RuntimeError("Missing read-only mapping")
    try:
        rc = lib.mprotect(page, 4096, mmap.PROT_READ | mmap.PROT_EXEC)
        if (ctypes.get_errno() if rc else 0) != expected:
            raise RuntimeError("Unexpected protection change result")
    finally:
        if lib.munmap(page, 4096):
            raise RuntimeError("Cannot release mapping")


def granted_probe(probe):
    with subprocess.Popen([probe], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            if child.stdout.readline() != b"ready\n":
                raise RuntimeError("Granted process controls failed")
            proc = Path(f"/proc/{child.pid}")
            if os.readlink(proc / "exe") != probe:
                raise RuntimeError("Executable metadata unavailable")
            with (proc / "maps").open("rb") as maps:
                if not maps.readline():
                    raise RuntimeError("Memory map metadata unavailable")
            # This exercises an ATTACH-mode authorization check only. Never
            # read, write, attach to or control the guest process's memory.
            denied(os.open, proc / "mem", os.O_RDONLY | os.O_CLOEXEC)
        finally:
            child.communicate(b"q", timeout=5)
    if child.returncode:
        raise RuntimeError("Bad guest probe result")


def deep_directory():
    # Paths longer than the kernel's path buffer remain usable outside a
    # protected tree when the fallback can resolve all ancestors.
    folder = Path("x" * 240)
    original = os.open(".", os.O_DIRECTORY)
    try:
        for _ in range(18):
            folder.mkdir()
            os.chdir(folder)
        Path("control").write_bytes(b"ok")
        if Path("control").read_bytes() != b"ok":
            raise RuntimeError("Deep ordinary file unavailable")
        Path("control").unlink()
        for _ in range(18):
            os.chdir("..")
            folder.rmdir()
    finally:
        os.fchdir(original)
        os.close(original)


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
    # An ungranted task may still map an empty anonymous executable page.
    with mmap.mmap(-1, 4096, flags=mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE, prot=execute):
        pass
    map_file(probe, execute)
    map_file(control, mmap.PROT_READ)
    denied(map_file, control, execute)
    change_protection(probe, 0)
    change_protection(control, errno.EACCES)
    deep_directory()

    ssh = Path(".ssh/core-fixture")
    aws = Path(".aws/core-fixture")
    stores = (".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
              ".config/gh/core-fixture", ".config/gcloud/core-fixture", ".azure/core-fixture",
              ".ssh/authorized_keys", ".config/chromium/core-fixture", ".gnupg/core-fixture")
    for path in (ssh, aws, *map(Path, stores)):
        if not path.is_file() or path.stat().st_uid != 1000:
            raise RuntimeError("Expected an ordinary account-owned fixture")
        denied(path.read_bytes)
        denied(os.open, path, os.O_WRONLY)
        denied(os.link, path, "unexpected-alias")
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

    granted_probe("/usr/bin/lsm-probe")
    granted_probe("/usr/bin/browser-probe")
    for entry in (".local/share/systemd/user/core-fixture", ".local/share/dbus-1/services/core-fixture",
                  ".claude/settings.json"):
        path = Path(entry)
        with path.open("rb"):
            pass
        denied(os.open, path, os.O_WRONLY)
        denied(os.link, path, "unexpected-alias")
        denied(path.unlink)
        denied(path.rename, "moved")
    for name in (".docker", ".claude", ".config", ".local/share/systemd",
                 ".local/share/dbus-1", ".local/share", ".local"):
        denied(Path(name).rename, "moved")
    doc = Path("Documents/core-fixture")
    if doc.read_bytes() != b"fixture\n":
        raise RuntimeError("Document control unavailable")
    sibling = Path("Documents-old")
    sibling.mkdir()
    outside = sibling / "core-fixture"
    outside.write_bytes(b"outside")
    denied(os.link, doc, "unexpected-alias")
    denied(os.link, control, "unexpected-alias")
    denied(os.link, outside, "Documents/unexpected-alias")
    os.link(outside, "ordinary-alias")
    os.unlink("ordinary-alias")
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
