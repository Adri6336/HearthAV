#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise a private portable installation without requiring systemd.

Copy alongside HearthAV/vm/desktop_lifecycle.py into a disposable, disconnected
QEMU guest. Run as the ordinary user under a fresh Xvfb display for --gtk.
Only a private temporary home and inert fixtures are used.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "desktop_lifecycle.py").is_file()
                       else HERE.parent.parent / "HearthAV/vm"))
import desktop_lifecycle as controls
from desktop_lifecycle import require


def ready(watcher, status):
    start = time.monotonic()
    while watcher.poll() is None and time.monotonic() - start < 150:
        try:
            record = json.loads(status.read_bytes())
        except FileNotFoundError:
            record = {}
        if record.get("phase") == "Monitoring":
            require(record["pid"] == watcher.pid and -2 <= time.time() - record["updated"] <= 30
                    and -3600 <= time.time() - record["db_time"] < 72 * 3600
                    and record["protections"]["auto_quarantine"] is False
                    and record["protections"]["pause_process"] is False
                    and record["audit"]["valid"] is True, "Monitor state")
            require(record["coverage_errors"] == record["event_losses"] == 0 and record["watches"] >= 3,
                    "Incomplete coverage")
            return record
        time.sleep(.1)
    raise RuntimeError("No current portable monitor")


def trial(app, home, gtk):
    display = {k: os.environ[k] for k in ("DISPLAY", "XAUTHORITY") if gtk and k in os.environ}
    require(not gtk or display.get("DISPLAY", "").startswith(":"), "Use a local test display")
    os.environ.clear()
    os.environ.update(display, HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8",
                      GSETTINGS_BACKEND="memory", DBUS_SESSION_BUS_ADDRESS="disabled:")
    os.chdir(home)
    sys.path.insert(0, str(app))
    import ledger
    import scanner
    state = home / ".local/state/hearthav"
    require(scanner.HOME == home and scanner.HERE == app and scanner.STATE == state, "Wrong private profile")
    controls.APP, controls.HOME, controls.STATE = app, home, state
    for name in ("Desktop", "Documents", "Downloads", "Pictures", ".ssh", ".config", ".local/bin"):
        (home / name).mkdir(mode=0o700, parents=True)
    initial = scanner.database_stamp()
    with subprocess.Popen([app / "hearthav", "monitor"], stdin=subprocess.DEVNULL) as watcher:
        try:
            report = ready(watcher, state / "status.json")
            controls.check_live_decoys(report)
            if gtk:
                controls.window_check()
            controls.watched_control()
            controls.manual_controls()
            final = ready(watcher, state / "status.json")
            controls.check_live_decoys(final)
            require(initial == scanner.database_stamp() and report["database"] == final["database"],
                    "Changed definitions")
        finally:
            if watcher.poll() is None:
                watcher.terminate()
                try:
                    watcher.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    watcher.kill()
                    raise
        require(watcher.returncode == 0, "Monitor shutdown")
    require(json.loads((state / "status.json").read_bytes())["phase"] == "Stopped", "Final status")
    with closing(sqlite3.connect((state / "history.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)] and ledger.verify(db)["valid"],
                "History")
        counts = dict(db.execute("SELECT level,count(*) FROM events GROUP BY level"))
        require(counts.get("match") == 4 and not any(counts.get(k) for k in ("limit", "error")),
                "Missing controls or scan interruption")
        require(not db.execute("SELECT 1 FROM activity WHERE actor='automatic'").fetchone(), "Automatic action")
    return dict(kernel=os.uname().release, python=sys.version.split()[0], gtk=gtk, history=True,
                events=counts, controlled_files=5, restore=True, automatic_actions=0,
                engine_sha256=hashlib.sha256((app / "hearth-engine").read_bytes()).hexdigest(),
                worker={k: report.get(k) for k in ("landlock", "engine", "signatures", "database", "live_channel")},
                coverage={k: final[k] for k in ("watches", "coverage_errors", "event_losses")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--gtk", action="store_true")
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    app = args.app.resolve(strict=True)
    require(os.getuid() == os.geteuid() != 0 and
            Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU" and
            os.uname().nodename.startswith("hearth-"), "Requires an ordinary test guest account")
    require(app.is_relative_to(Path.home()) and app.stat().st_uid == os.getuid()
            and not (app / ".desktop-install").exists(), "Use the local portable build")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="portable-", dir=Path.home()) as tmp:
        result = trial(app, Path(tmp), args.gtk)
        os.chdir("/")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
