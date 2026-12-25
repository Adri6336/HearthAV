#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary executable storage and an AppArmor session in a disposable guest."""
import errno
import json
import mmap
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HOME = Path("/home/alex")
ROOT = HOME / "Downloads"
PYTHON = "/usr/lib/hearthav-session/bin/python3"
DENIAL = b"HearthAV: blocked Python execution from Downloads"
SCRIPT = b"print('ran benign control')\n"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=5, **kwargs)


def allowed(args, expected=b"ran benign control\n", code=0):
    result = run(args)
    require(result.returncode == code and result.stdout == expected, f"Unexpected outside result {result}")


def denied(args, *, native=False, **kwargs):
    start = time.monotonic_ns()
    try:
        result = run(args, **kwargs)
    except PermissionError as exc:
        require(native and exc.errno == errno.EACCES, "Unexpected permission error")
    else:
        require(not native and result.returncode > 0 and not result.stdout and DENIAL in result.stderr,
                f"Missing execution denial {result}")
    return (time.monotonic_ns()-start+999)//1000


def mappings(path, data, protected):
    # Map only the benign native control. Never transfer control to the mapping.
    with path.open("rb") as file:
        def mapped(prot):
            with mmap.mmap(file.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=prot) as region:
                require(region[:] == data, "Unexpected file mapping")

        mapped(mmap.PROT_READ)
        try:
            mapped(mmap.PROT_READ | mmap.PROT_EXEC)
        except PermissionError as exc:
            require(protected and exc.errno == errno.EACCES, "Unexpected mmap denial")
        else:
            require(not protected, "Executable mapping permitted inside Downloads")


def check_case(name, data, native, moved):
    times = []
    with tempfile.TemporaryDirectory(dir=HOME) as staging:
        base = Path(staging)
        control = base/name
        control.write_bytes(data)
        control.chmod(0o700 if native else 0o600)
        cmd = [] if native else ["python3"]
        if native:
            allowed([control], b"", 73)
            mappings(control, data, False)
        else:
            allowed([*cmd, control])
        for index in range(10):
            dest = ROOT / f"new-{index}"
            tree = base / "staging"
            parent = tree / "nested" / "private" if moved else tree
            parent.mkdir(parents=True, mode=0o700)
            source = parent/name
            source.write_bytes(data)
            source.chmod(0o700 if native else 0o600)
            target = dest/source.relative_to(tree)
            try:
                if moved:
                    tree.rename(dest)
                else:
                    dest.mkdir(mode=0o700)
                    source.rename(target)
                # No probe, sleep or retry between publication and first use.
                times.append(denied([*cmd, target], native=native))
                if native:
                    mappings(target, data, True)
                # Identical bytes must be readable, even if they look like code.
                allowed(["python3", "-c", "import sys; sys.stdout.buffer.write(open(sys.argv[1],'rb').read())",
                         target], data)
            finally:
                if dest.exists():
                    dest.rename(base/f"done-{index}")
                if tree.exists():
                    tree.rmdir()
    print("SESSION_DENIED", name, "moved" if moved else "new", len(times), "max_us", max(times), flush=True)


def main():
    require(Path(__file__).resolve() == Path("/session.py") and
            "hearth_vm_fixture" in Path("/proc/cmdline").read_text().split()
            and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000 and
            Path.home() == HOME and ROOT.resolve(strict=True) == ROOT and not any(ROOT.iterdir())
            and not os.path.ismount(ROOT) and not os.statvfs(ROOT).f_flag & os.ST_NOEXEC,
            "Expected ordinary Downloads in disposable VM")
    label = Path("/proc/self/attr/apparmor/current").read_text().strip()
    require(label == "hearthav-session-alex (enforce)" and shutil.which("python3") == PYTHON and
            os.path.samefile(PYTHON, "/proc/self/exe"), "Unexpected session or interpreter")
    print("SESSION_ACTIVE", label, sys.executable, flush=True)
    require("session.py" in os.listdir("/"), "Lost access to the ordinary guest filesystem root")
    os.umask(0o077)
    for moved in (False, True):
        check_case("native", (HOME/"outside").read_bytes(), True, moved)
        check_case("script.py", SCRIPT, False, moved)
        check_case("commands", SCRIPT, False, moved)
    with tempfile.TemporaryDirectory(dir=ROOT) as folder, tempfile.TemporaryDirectory(dir=HOME) as sibling:
        src = Path(folder)/"example.py"
        src.write_bytes(SCRIPT)
        alias = Path(sibling)/"alias"
        alias.symlink_to(src)
        denied(["python3", alias])
        denied(["python3.10", src])
        denied(["/usr/bin/bash", "-c", 'python3 "$1"', "fixture", src])
        denied(["/usr/bin/dash", "-c", 'python3 "$1"', "fixture", src])
        denied(["python3", "-IBS", src])
        denied(["/usr/bin/env", "python3", src])
        denied(["python3", "-B", "-c", "import example"], cwd=folder)
        denied(["python3", "-B", "-m", "example"], cwd=folder)
        with src.open("rb") as source:
            denied(["python3", "-"], stdin=source)
        allowed(["python3", "-c", "import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text(),end='')",
                 alias], SCRIPT)
        data = Path(folder)/"data.csv"
        data.write_bytes(b"key,value\nanswer,42\n")
        allowed(["python3", "-c", "import csv,sys; print(list(csv.reader(open(sys.argv[1])))[1][1])", data],
                b"42\n")
        allowed(["/usr/bin/python3", "-c", "import sys; print(open(sys.argv[1]).read(),end='')", src], SCRIPT)
        allowed(["python3.10", "-c", "import sys; print(open(sys.argv[1]).read(),end='')", src], SCRIPT)
    require(not any(ROOT.iterdir()), "Session test left files behind")
    print("SESSION_RESULT", json.dumps(dict(denied_native=20, denied_python=49, allowed_reads=64,
          denied_exec_maps=20, allowed_read_maps=20,
          outside_allowed=6, mountpoint=False, label=label), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
