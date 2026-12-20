#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Direct launch controls inside the throwaway guest only."""
import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def pause_control():
    """Check the rescue deadline with one self-stopping child in this guest."""
    import response
    limit = response.resume.RESCUE_SECONDS
    command = "import signal; signal.raise_signal(signal.SIGSTOP)"
    with subprocess.Popen(["/usr/bin/python3", "-IBS", "-c", command]) as child:
        try:
            pidfd = os.pidfd_open(child.pid)
            try:
                proc = Path("/proc") / str(child.pid) / "stat"
                deadline = time.monotonic() + 2
                while proc.read_bytes().rsplit(b") ", 1)[-1].split()[0] != b"T":
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Test child did not stop")
                    time.sleep(0.01)
                # Leave the pipe open so only the watchdog deadline can rescue
                # this child. Never enumerate or signal other guest processes.
                start = time.monotonic()
                with response.watchdog((pidfd,)) as control:
                    if control.write(b"\x00") != 1 or child.wait(timeout=limit + 4) != 0:
                        raise RuntimeError("Watchdog did not rescue the test child")
                    elapsed = time.monotonic() - start
                if elapsed < limit - 1:
                    raise RuntimeError("Unexpected rescue interval")
                print("WATCHDOG_RESUMED seconds", round(elapsed, 3), flush=True)
            finally:
                os.close(pidfd)
        finally:
            if child.poll() is None:
                child.kill()


def check():
    if os.getuid() != 1000 or "hearth_vm_fixture" not in Path("/proc/cmdline").read_text().split():
        raise SystemExit("Expected disposable guest")
    home = Path("/home/alex")
    inbox = Path("/srv/hearthav/1000/Downloads")
    sys.path.insert(0, "/usr/lib/hearthav")
    import audit
    import scanner
    import response
    if sys.argv[1:] == ["--pause"]:
        pause_control()
        return
    observed, policy = audit._downloads_snapshot()
    print("VOLUME_POLICY", policy, observed, "HEADROOM", response.headroom(), flush=True)
    if sys.argv[1:2] == ["--unsafe"]:
        if scanner.response_root() is not None or policy.get("state") != "unavailable":
            raise SystemExit("Unverified mount accepted")
        print("REFUSED_PROFILE", sys.argv[2], flush=True)
        return
    if scanner.response_root() != inbox or policy.get("state") != "ready":
        raise SystemExit("Managed profile unavailable")
    inbox.chmod(0o750)
    if scanner.response_root() is not None or audit._downloads_snapshot()[1].get("state") != "unavailable":
        raise SystemExit("Unsafe profile accepted")
    inbox.chmod(0o700)
    if subprocess.run([home/"Downloads/control"]).returncode != 73:
        raise SystemExit("Outside launch control failed")
    flags = os.ST_NOEXEC | os.ST_NODEV | os.ST_NOSUID
    if os.statvfs(inbox).f_flag & flags != flags:
        raise SystemExit("Missing policy flags")
    timings = []
    with tempfile.TemporaryDirectory(dir=inbox) as folder:
        base = Path(folder)
        source = base/"fixture"
        shutil.copy("/usr/bin/probe", source)
        for i in range(40):
            where = base/f"new-{i}"
            if i % 2:
                staged = base/"staged"
                (staged/"private").mkdir(mode=0o700, parents=True)
                os.link(source, staged/"private/fixture")
                target = where/"private/fixture"
                staged.rename(where)
            else:
                where.mkdir(mode=0o700)
                target = where/"fixture"
                os.link(source, target)
            # First launch after placement. No polling, settling delay or retries.
            start = time.monotonic_ns()
            try:
                subprocess.run([target])
            except PermissionError as exc:
                if exc.errno != errno.EACCES:
                    raise
            else:
                raise SystemExit("Unexpected direct execution")
            timings.append((time.monotonic_ns()-start)//1000)
    if subprocess.run([home/"Downloads/control"]).returncode != 73:
        raise SystemExit("Outside control changed")
    print("FIRST_LAUNCH_DENIED", len(timings), "p95_us", sorted(timings)[37],
          "max_us", max(timings), flush=True)


if __name__ == "__main__":
    check()
