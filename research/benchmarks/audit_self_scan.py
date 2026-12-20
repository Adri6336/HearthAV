#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Compare manual results with separate trap alerts in an empty disposable guest."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time


def require(value, message):
    if not value:
        raise RuntimeError(message)


def heartbeat(state):
    try:
        return json.loads((state / "status.json").read_bytes())
    except FileNotFoundError:
        return {}


def measure(state):
    status = heartbeat(state)
    traps = status.get("deception") or {}
    uri = (state / "history.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        events = dict(db.execute("SELECT rule_id,count(*) FROM events "
                                 "WHERE rule_id LIKE 'deception.%' GROUP BY rule_id"))
        actions = dict(db.execute("SELECT action,count(*) FROM activity "
                                  "WHERE actor='automatic' GROUP BY action"))
        matches = db.execute("SELECT sha FROM events WHERE level='match' AND rule_id='clamav.match'").fetchall()
    require(status.get("phase") == "Monitoring" and traps.get("active")
            and traps.get("managed_decoys") == 3 and traps.get("coverage_incomplete") is False,
            "Incomplete monitoring or trap coverage")
    require(not actions, "Unexpected automatic action")
    return dict(major=traps.get("major_alert"), events=events, automatic=actions,
                signature_digests=[row[0] for row in matches])


def trial(exe, home, args, index):
    for name in ("Documents", "Downloads", "Pictures", "Desktop", ".local/bin", ".config", ".ssh"):
        (home / name).mkdir(mode=0o700, parents=True)
    notes = {home/"Documents/notes.txt": b"Sample text about a sunny day.\n",
             home/"Downloads/file.txt": b"A note for the team.\n",
             home/"Desktop/file.txt": b"A note for the team.\n"}
    for path, data in notes.items():
        path.write_bytes(data)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "HEARTHAV_BOOT": "0",
           "DBUS_SESSION_BUS_ADDRESS": "disabled:", "GSETTINGS_BACKEND": "memory"}
    state = home / ".local/state/hearthav"
    report = dict(trial=index)

    def scan(label, paths, count, expected):
        outcome = subprocess.run([exe, "scan", *paths], env=env, cwd=home,
                                 capture_output=True, timeout=240, text=True)
        require(outcome.returncode == int(bool(expected)), f"{label} unexpected exit {outcome.returncode}")
        summary = outcome.stdout.strip().splitlines()[-1]
        unit = "file" if count == 1 else "files"
        require(summary == f"Checked {count} {unit} · {len(expected)} signature hits · "
                           "0 heuristic flags · 0 limits · 0 errors", "Unexpected scan totals")
        notice = "A home scan can trigger file traps." in outcome.stdout
        if args.require_notice:
            require(notice == (label == "home"), "Home scan warning not scoped to the home scan")
        # Allow a monitor poll and heartbeat after manual results appear.
        time.sleep(6)
        sample = measure(state)
        require(sample["signature_digests"] == expected, "Signature attribution mismatch")
        report[label] = dict(exit=outcome.returncode, checked=count, home_notice=notice, **sample)

    with tempfile.TemporaryFile() as log:
        child = subprocess.Popen([exe, "monitor"], cwd=home, env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 180
            while heartbeat(state).get("phase") != "Monitoring":
                require(child.poll() is None and time.monotonic() < deadline, "Monitor did not start")
                time.sleep(.25)
            time.sleep(4)
            before = report["before"] = measure(state)
            require(not before["events"] and not before["signature_digests"], "Nonempty baseline")
            scan("quick", [], 2, [])
            scan("home", [home], 6, [])
            if args.signature:
                # The inert EICAR control enters the fixture only after both
                # ordinary scans. The full path is never included in output.
                payload = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$"
                           b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
                control = home / "Documents/confirmation.txt"
                with control.open("xb") as f:
                    f.write(payload)
                notes[control] = payload
                scan("signature", [control], 1, [hashlib.sha256(payload).hexdigest()])
            require(child.poll() is None, "Monitor stopped during measurement")
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=35)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
    require(child.returncode == 0 and heartbeat(state).get("phase") == "Stopped", "Unclean shutdown")
    require(all(path.read_bytes() == data for path, data in notes.items()), "Fixture file changed")
    return dict(shutdown=True, unchanged=len(notes), **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--samples", choices=range(1, 6), type=int, default=1)
    parser.add_argument("--require-notice", action="store_true")
    parser.add_argument("--signature", action="store_true", help="Add an inert EICAR positive after both scans")
    parser.add_argument("scanner", type=Path)
    args = parser.parse_args()
    require(os.getuid() != 0 and os.getuid() == os.geteuid()
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() in (b"kvm", b"qemu"),
            "Use an unprivileged account in a disposable guest")
    exe = args.scanner.resolve(strict=True)
    for index in range(args.samples):
        with tempfile.TemporaryDirectory(prefix="hearth-self-") as temp:
            print(json.dumps(trial(exe, Path(temp).resolve(), args, index), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
