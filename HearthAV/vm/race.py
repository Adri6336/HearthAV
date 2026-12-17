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
    """Exercise only the pause primitive against a benign child of this test."""
    import response
    with subprocess.Popen(["/usr/bin/sleep", "20"]) as sleeper:
        proc = Path("/proc") / str(sleeper.pid)
        pidfd = os.pidfd_open(sleeper.pid)

        def wait_for(stopped, timeout):
            start = time.monotonic()
            while time.monotonic() - start < timeout:
                state = (proc / "stat").read_bytes().rsplit(b") ", 1)[-1].split()[0]
                if state in ((b"T",) if stopped else (b"R", b"S")):
                    return time.monotonic() - start
                time.sleep(0.01)
            raise RuntimeError("Unexpected pause control state")

        try:
            wait_for(False, 1)
            target = (proc / "exe").resolve(strict=True)
            observed = []

            def wait_for_rescue():
                # The caller remains inside this callback. Only the separate
                # watchdog can resume this test child within the deadline.
                wait_for(True, 1)
                observed.append(wait_for(False, response.PAUSE + 4))

            if not response.timed_pause(pidfd, proc, target, target.stat(), during=wait_for_rescue):
                raise RuntimeError("Unable to pause the benign test child")
            if len(observed) != 1 or observed[0] < response.PAUSE - 1:
                raise RuntimeError("Unexpected rescue interval")
            print("WATCHDOG_RESUMED seconds", round(observed[0], 3), flush=True)
        finally:
            os.close(pidfd)
            sleeper.kill()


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
