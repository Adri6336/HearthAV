#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check guided service shutdown during startup in a disposable QEMU guest only."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

UNIT = "hearthav-desktop.service"
APP = Path.home() / ".local/share/hearthav-desktop/hearthav"
STATE = Path(".local/state/hearthav-desktop")


def control(*args, unit=UNIT):
    return subprocess.check_output(["systemctl", "--user", *args, unit], text=True, timeout=45).strip()


def wait_phase(home, phase, pid, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            report = json.loads((home / STATE / "status.json").read_bytes())
        except FileNotFoundError:
            report = {}
        if report.get("pid") == pid and report.get("phase") == phase:
            return
        time.sleep(.05)
    raise TimeoutError(f"Did not observe {phase} for the current process")


def stop_trial(mode, delay):
    # Deduplication can hide repeated identical errors for 24 hours.
    # Give each run a new home and an empty ledger without modifying installed history.
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".trial-") as tmp:
        home = Path(tmp)
        for folder in ("Downloads", "Desktop", "Documents"):
            (home / folder).mkdir()
        name = "hearth-shutdown-" + os.urandom(8).hex() + ".service"
        subprocess.run(["systemd-run", "--user", "--quiet", "--collect", "--unit=" + name,
                        "--service-type=exec", "--setenv=HOME=" + tmp, "--working-directory=" + tmp,
                        "-p", "KillMode=" + mode, "-p", "TimeoutStopSec=15s", "-p", "NoNewPrivileges=yes",
                        "-p", "Nice=10", "-p", "UMask=0077", "-p", "LimitCORE=0",
                        "/usr/bin/python3", "-IB", APP, "monitor"], check=True, timeout=20)
        try:
            pid = int(control("show", "--value", "-p", "MainPID", unit=name))
            if pid <= 1:
                raise RuntimeError("No scanner main process")
            wait_phase(home, "Loading signatures", pid, 20)
            time.sleep(delay)
            wait_phase(home, "Loading signatures", pid, 1)
        finally:
            start = time.monotonic()
            control("stop", unit=name)
        elapsed = round(time.monotonic() - start, 3)
        wait_phase(home, "Stopped", 0, 5)
        with closing(sqlite3.connect((home / STATE / "history.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            errors = db.execute("SELECT count(*) FROM events WHERE level='error' "
                                "AND reason LIKE 'ClamAV worker stopped.%'").fetchone()[0]
        return dict(mode=mode, delay=delay, stop_seconds=elapsed, worker_errors=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--compare", action="store_true", help="Alternate both modes using this same installation.")
    args = parser.parse_args()
    if (not os.getuid() or os.getuid() != os.geteuid()
            or subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip() not in ("kvm", "qemu")
            or control("is-active") != "active" or control("is-enabled") != "enabled"):
        parser.error("Use a disposable QEMU guest with an active guided scanner")
    selected = control("show", "-p", "KillMode", "--value")
    if selected not in ("control-group", "mixed"):
        parser.error("Unexpected user service shutdown mode")
    modes = ("control-group", "mixed") if args.compare else (selected,)
    results = []
    try:
        control("stop")
        for i, delay in enumerate((1, 2, 4)):
            for mode in (modes[::-1] if i % 2 else modes):
                result = stop_trial(mode, delay)
                results.append(result)
                print(json.dumps(result), flush=True)
    finally:
        control("start")
    wait_phase(Path.home(), "Monitoring", int(control("show", "--value", "-p", "MainPID")), 180)
    print(json.dumps(dict(installed=selected, restarted=True)))
    if any((r["mode"] == selected and r["worker_errors"]) or r["stop_seconds"] >= 15 for r in results):
        raise SystemExit("Unexpected worker error or delayed session shutdown")


if __name__ == "__main__":
    main()
