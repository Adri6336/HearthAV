#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""First-use controls in unwrapped guest processes, under two ordinary accounts."""
import errno
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import time


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def concurrency(root, native):
    """Exercise the disposable mounted gate with allowed and denied opens in flight."""
    from concurrent.futures import ThreadPoolExecutor
    old = root.with_name("saved")
    old.mkdir(mode=0o700)
    test = old/"new"
    test.write_bytes(native.read_bytes())
    test.chmod(0o700)
    root.rmdir()
    old.rename(root)
    path = root/"new"
    alias = root.with_name("indirect")
    alias.symlink_to(path)

    def verify(index):
        try:
            result = subprocess.run([native if index%2 else (path if index%4 else alias)],
                                    capture_output=True, timeout=5)
        except PermissionError as exc:
            require(not index%2 and exc.errno == errno.EPERM, "Unexpected stress denial")
            return True
        require(index%2 and result.returncode == 73, "Unexpected stress launch")
        return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        require(sum(pool.map(verify, range(256))) == 128, "Unexpected stress count")
    alias.unlink()
    path.unlink()
    print("SYSTEM_BURST_PASS allowed=128 denied=128", flush=True)


def main():
    uid = os.getuid()
    require("hearth_vm_fixture" in Path("/proc/cmdline").read_text().split()
            and Path(__file__).resolve() == Path("/system_gate.py")
            and uid in (1000, 1001) and os.getresuid() == (uid,)*3
            and os.getresgid() == (uid,)*3, "Requires disposable guest account")
    home = Path(pwd.getpwuid(uid).pw_dir)
    root = home/"Downloads"
    require(home == Path.home() and root.resolve(strict=True) == root and not any(root.iterdir())
            and not os.path.ismount(root) and not os.statvfs(root).f_flag & os.ST_NOEXEC
            and not (Path("/usr/bin/hearthav-session").exists() or Path("/usr/lib/hearthav-lsm").exists()),
            "Expected an ordinary, empty, executable Downloads folder")
    os.umask(0o077)
    native = home/"outside"
    if sys.argv[1:] == ["--burst"] and uid == 1000:
        return concurrency(root, native)
    require(len(sys.argv) == 1, "Unexpected arguments")
    expected = 73 if uid == 1000 else 74  # probe.c distinguishes callers
    site = Path("/usr/lib/hearthav/_hearthav_policy.so").exists()
    data = native.read_bytes()
    script = b"print('benign')\n"
    native_times, script_times = [], []
    reads = 0

    def launch(*args, **kwargs):
        return subprocess.run(args, timeout=5, capture_output=True, **kwargs)

    def check_script(program, *args):
        start = time.monotonic_ns()
        result = launch(program, *args)
        require(result.returncode > 0 and not result.stdout
                and b"HearthAV: blocked Python execution from Downloads" in result.stderr,
                f"Expected an interpreter refusal {result!r}")
        script_times.append((time.monotonic_ns()-start+999)//1000)

    require(launch(native).returncode == expected, "Expected outside fixture to run")
    with tempfile.TemporaryDirectory(dir=home) as tmp:
        base = Path(tmp)
        for moved in (False, True):
            for index in range(10):
                staging = base/"placement"
                directory = staging/"nested"/"private" if moved else staging
                directory.mkdir(parents=True)
                first = directory/"fixture"
                first.write_bytes(data)
                first.chmod(0o700)
                destination = root/"new"
                target = destination/first.relative_to(staging)
                if moved:
                    staging.rename(destination)
                else:
                    destination.mkdir()
                    first.rename(target)
                    staging.rmdir()
                # No sleep, status check or directory walk after publication.
                start = time.monotonic_ns()
                try:
                    launch(target)
                except PermissionError as error:
                    require(error.errno == errno.EPERM, "Wrong denial")
                    native_times.append((time.monotonic_ns()-start+999)//1000)
                else:
                    raise AssertionError("First native launch succeeded")
                require(target.read_bytes() == data, "Read denied or data changed")
                destination.rename(base/f"done-{moved}-{index}")
                if site:
                    directory.mkdir(parents=True)
                    name = "note.py" if index % 2 else "commands"
                    source = directory/name
                    source.write_bytes(script)
                    target = destination/source.relative_to(staging)
                    if moved:
                        staging.rename(destination)
                    else:
                        destination.mkdir()
                        source.rename(target)
                        staging.rmdir()
                    program = ("/usr/bin/python3", "/bin/python3", "python3", "/usr/bin/python3.10")[index%4]
                    check_script(program, target)
                    result = launch(program, "-c", "import sys; print(open(sys.argv[1]).read(),end='')", target)
                    require(result.returncode == 0 and result.stdout == script, "Python data read failed")
                    reads += 1
                    destination.rename(base/f"read-{moved}-{index}")
        if site:
            good = base/"legitimate.py"
            good.write_bytes(script)
            result = launch("/usr/bin/python3", good)
            require(result.returncode == 0 and result.stdout == b"benign\n", "Outside Python failed")
            target = root/"imported.py"
            target.write_bytes(script)
            alias = base/"alias.py"
            alias.symlink_to(target)
            check_script("python3", "-I", alias)
            check_script("python3", "-c", "import sys; sys.path.insert(0,sys.argv[1]); import imported", root)
            read = launch("python3", "-c", "import sys; print(sys.stdin.read(),end='')", input=script)
            require(read.stdout == script and read.returncode == 0, "Ordinary stdin read failed")
            target.unlink()
            # Site processing is optional and cannot cover -S. Verify the
            # expected boundary explicitly with the same harmless fixture.
            moved = base/"saved"
            code = """
import os, sys
root, saved, alternate = sys.argv[1:]
os.rename(root, saved)
try:
    os.symlink(alternate, root)
    import csv
    print('normal import')
finally:
    if os.path.islink(root):
        os.unlink(root)
    os.rename(saved, root)
"""
            other = launch("python3", "-c", code, root, moved, base)
            require(other.returncode == 0 and other.stdout == b"normal import\n", "Redirection broke unrelated Python")
            target.write_bytes(script)
            direct = launch("python3", "-S", target)
            require(direct.returncode == 0 and direct.stdout == b"benign\n", "Unexpected non-site behavior")
            target.unlink()
            print("SYSTEM_PYTHON_SITE_BOUNDARY", uid, flush=True)
    require(not any(root.iterdir()) and launch(native).returncode == expected, "Cleanup or outside control failed")
    print("SYSTEM_RESULT", json.dumps(dict(uid=uid, denied=len(native_times), maximum_us=max(native_times),
          python_denied=len(script_times), python_max_us=max(script_times, default=0),
          python_reads=reads, native_reads=len(native_times)), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
