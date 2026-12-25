#!/usr/bin/hearth-fixture -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the first open in ordinary, unmounted Downloads in the disposable guest."""
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from time import monotonic_ns

HOME = Path("/home/alex")
ROOT = HOME / "Downloads"
OUTSIDE = HOME / "outside"
PYTHON = "/usr/bin/python3"
SIMULATOR = "/usr/bin/hearth-fixture"
ENV = {"HOME": str(HOME), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
REPEATS = 10


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def mount_id(path):
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        rows = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        ident, = (int(line.split()[1]) for line in rows if line.startswith("mnt_id:"))
        return ident
    finally:
        os.close(fd)


def guest_only():
    require(Path(__file__).resolve() == Path("/plain.py") and sys.flags.isolated and sys.flags.no_site
            and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000
            and "hearth_vm_fixture" in Path("/proc/cmdline").read_text().split()
            and os.path.samefile("/proc/self/exe", SIMULATOR) and not os.path.samefile(SIMULATOR, PYTHON)
            and Path.home() == HOME, "Requires the disposable guest simulator")
    require(ROOT.resolve(strict=True) == ROOT and ROOT.stat().st_uid == 1000
            and stat.S_IMODE(ROOT.stat().st_mode) == 0o700 and not any(ROOT.iterdir()),
            "Expected fresh private Downloads")
    require(mount_id(ROOT) == mount_id(HOME) and not os.statvfs(ROOT).f_flag & os.ST_NOEXEC,
            "Expected ordinary executable storage without a Downloads mount")
    require(OUTSIDE.resolve(strict=True) == OUTSIDE and OUTSIDE.is_file()
            and OUTSIDE.read_bytes() == Path("/usr/bin/probe").read_bytes(),
            "Unexpected outside control binary")


def run(argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=5, env=ENV, cwd=HOME)


def allowed(argv, native):
    result = run(argv)
    require((result.returncode, result.stdout) == ((73, b"") if native else (0, b"allowed\n")),
            f"Outside control failed: {result!r}")


def denied(argv, native, read_only):
    start = monotonic_ns()
    try:
        result = run(argv)
    except PermissionError as exc:
        elapsed = monotonic_ns() - start
        require(native and exc.errno == errno.EACCES, "Unexpected launcher denial")
    else:
        elapsed = monotonic_ns() - start
        require(not native and result.returncode > 0 and not result.stdout and
                b"Permission denied" in result.stderr, f"Expected an input denial: {result!r}")
        if argv[0] == PYTHON:
            require(b"[Errno 13]" in result.stderr and
                    (not read_only or b"PermissionError" in result.stderr), "Unexpected Python failure")
    return (elapsed + 999) // 1000


def check(kind, command, name, data):
    native = kind == "native"
    with tempfile.TemporaryDirectory(dir=HOME, prefix=".plain-") as folder:
        base = Path(folder)
        control = base / name
        control.write_bytes(data)
        control.chmod(0o700 if native else 0o600)
        allowed([*command, control], native)
        for placement in ("new", "moved"):
            times = []
            for index in range(REPEATS):
                staged = base / "staged"
                nested = staged / "private" / "nested"
                nested.mkdir(mode=0o700, parents=True)
                source = nested / name
                source.write_bytes(data)
                source.chmod(0o700 if native else 0o600)
                dest = ROOT / f"{base.name.lstrip('.')}-{placement}-{index}"
                target = dest / name if placement == "new" else dest / "private" / "nested" / name
                argv = [*command, target]
                # Prepare outside the protected tree. No settling delay, probe
                # or retry between placement and the first attempted access.
                try:
                    if placement == "new":
                        dest.mkdir(mode=0o700)
                        source.rename(target)
                    else:
                        staged.rename(dest)
                    times.append(denied(argv, native, kind == "python-read"))
                    result = run(["/usr/bin/cat", target])
                    require(result.returncode == 0 and result.stdout == data, "Ordinary read failed")
                finally:
                    if dest.exists():
                        dest.rename(base / f"done-{placement}-{index}")
                if placement == "new":
                    staged.rename(base / f"empty-{index}")
            print("PLAIN_DENIED", kind, placement, len(times), "max_us", max(times), flush=True)
        allowed([*command, control], native)


def scope():
    """Separate path-boundary controls, independent of the placement timings."""
    original = ROOT.stat()
    require(not any(ROOT.iterdir()), "Expected empty Downloads before scope controls")
    cases = [
        ([], "probe", OUTSIDE.read_bytes()),
        ([PYTHON], "example.py", b"print('allowed')\n"),
        (["/usr/bin/bash"], "bash-input", b"echo allowed\n"),
        (["/usr/bin/dash"], "dash-input", b"echo allowed\n"),
    ]
    sibling = HOME / "Downloads-sibling"
    sibling.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(dir=sibling) as folder:
            base = Path(folder)
            with tempfile.TemporaryDirectory(dir=ROOT) as protected:
                target = Path(protected)
                folder_alias = base / "directory-link"
                folder_alias.symlink_to(target, target_is_directory=True)
                for command, name, data in cases:
                    for parent in (base, target):
                        (parent / name).write_bytes(data)
                        (parent / name).chmod(0o600 if command else 0o700)
                    allowed([*command, base / name], not command)
                    file_alias = base / (name + "-link")
                    file_alias.symlink_to(target / name)
                    for alias in (file_alias, folder_alias / name):
                        denied([*command, alias], not command, False)
                        document = run(["/usr/bin/cat", alias])
                        require(document.returncode == 0 and document.stdout == data, "Broken test alias")

            # Keep the original directory outside the automatic cleanup tree.
            # Each case gets a fresh root and is its very first open attempt.
            saved = HOME / f".saved-downloads-{base.name}"
            require(not os.path.lexists(saved), "Unexpected backup path")
            for command, name, data in cases[:2]:
                replacement = base / ("private-" + name)
                replacement.mkdir(mode=0o700)
                (replacement / name).write_bytes(data)
                (replacement / name).chmod(0o600 if command else 0o700)
                argv = [*command, ROOT / name]
                ROOT.rename(saved)
                try:
                    replacement.rename(ROOT)
                    try:
                        denied(argv, not command, False)
                    finally:
                        ROOT.rename(replacement)
                finally:
                    saved.rename(ROOT)
                require(os.path.samestat(original, ROOT.stat()), "Original Downloads was not restored")
                allowed([*command, replacement / name], not command)
    finally:
        sibling.rmdir()
    require(not any(ROOT.iterdir()), "Unexpected scope fixture leftovers")
    print("PLAIN_SCOPE_PASS", json.dumps(dict(sibling_allowed=len(cases), file_alias_denied=len(cases),
          directory_alias_denied=len(cases), alias_reads_allowed=2 * len(cases),
          replacement_native_denied=1, replacement_python_denied=1, moved_out_allowed=2,
          original_restored=True), sort_keys=True), flush=True)


def main():
    guest_only()
    os.umask(0o077)
    allowed([OUTSIDE], True)
    script = b"print('allowed')\n"
    cases = [
        ("native", [], "fixture", OUTSIDE.read_bytes()),
        ("python-py", [PYTHON], "test.py", script),
        ("python-bare", [PYTHON], "commands", script),
        ("python-read", [PYTHON, "-IBS", "-c",
                         "import sys; open(sys.argv[1], 'rb').read(); print('allowed')"],
         "document", b"ordinary text\n"),
    ]
    for shell in ("bash", "dash"):
        exe = "/usr/bin/" + shell
        cases.append((shell, [exe], "commands", b"echo allowed\n"))
        cases.append((shell + "-source", [exe, "-c", '. "$1"', "fixture"], "input.sh", b"echo allowed\n"))
    for case in cases:
        check(*case)
    scope()
    allowed([OUTSIDE], True)
    require(not any(ROOT.iterdir()) and mount_id(ROOT) == mount_id(HOME), "Unexpected guest leftovers or mount")
    total = len(cases) * REPEATS * 2
    print("PLAIN_RESULT", json.dumps(dict(denied=total, cat_allowed=total, outside_allowed=2 * len(cases) + 2,
          new=total // 2, moved=total // 2, empty=True, mountpoint=False), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
