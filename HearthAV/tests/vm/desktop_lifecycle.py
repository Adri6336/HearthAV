#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Post-install assertions for an isolated, disposable desktop preview guest.

Run as the guest's regular user with empty Desktop, Downloads and Documents
folders and no personal SSH keys. Creates temporary inert controls, including
the non-executable EICAR string. Requires a systemd user session, enabled
unified preview and the installer used to provision it.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

HOME = Path.home()
APP = HOME / ".local/share/hearthav-desktop"
STATE = HOME / ".local/state/hearthav-desktop"
MENU = HOME / ".local/share/applications/hearthav-desktop.desktop"
SERVICE = "hearthav-desktop.service"
DECOY_MASKS = (".ssh/id_ed25519_*", ".local/share/.sync-profile-*/credentials.conf", "Documents/*.pdf")
BOOT = Path("/proc/sys/kernel/random/boot_id")
CORE = [Path("/usr/lib/hearthav-core") / name for name in
        ("hearthd", "hearth-recovery", "hearth-scan-worker")]
CORE += [Path("/usr/bin/hearth-ctl"), Path("/usr/lib/systemd/system/hearthd.service"),
         Path("/usr/lib/systemd/system/hearth-recovery.service"), Path("/usr/lib/systemd/system/hearth-gate.service"),
         Path("/usr/lib/sysusers.d/hearthd.conf")]
MARKER = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
          b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, code=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=240)
    require(result.returncode == code, f"{args[0]} returned {result.returncode}: "
            f"{result.stdout[-700:]} {result.stderr[-350:]}")
    return result.stdout.strip()


def zipped(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return buf.getvalue()


def status():
    for _ in range(150):
        try:
            record = json.loads((STATE / "status.json").read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            record = {}
        if (record.get("phase") == "Monitoring" and record.get("pid")
                and str(record["pid"]) == run("systemctl", "--user", "show", "-p", "MainPID", "--value", SERVICE)
                and -2 <= time.time() - record.get("updated", 0) <= 30
                and -3600 <= time.time() - record.get("db_time", 0) < 72 * 3600
                and record.get("signatures", 0) > 0 and record.get("database", 0) > 0):
            return record
        time.sleep(1)
    raise RuntimeError("No fresh monitoring report for the current service PID")


def watched_control(*, automatic=False):
    # Use a fresh name. No manual scan runs until the live event is recorded.
    with tempfile.NamedTemporaryFile(dir=HOME / "Downloads", prefix="hearth-check-",
                                     suffix=".txt", delete=False) as target:
        target.write(MARKER)
    path = Path(target.name)
    try:
        with sqlite3.connect((STATE / "history.sqlite").as_uri() + "?mode=ro", uri=True) as db:
            for _ in range(180 if automatic else 120):
                row = db.execute("SELECT reason, sha, id FROM events WHERE path=? AND level='match'",
                                 (os.fsencode(path),)).fetchone()
                if row:
                    require("eicar" in row[0].lower() and row[1] == hashlib.sha256(MARKER).hexdigest(),
                            "The monitor recorded unexpected evidence")
                    if not automatic:
                        require(path.read_bytes() == MARKER, "The alert-only fixture changed")
                        return row[0]
                    # Do not remove the test sample while the independent
                    # scanner is still checking it. Require this exact event.
                    records = db.execute("SELECT data FROM activity WHERE actor='automatic' "
                                         "AND action='response_quarantined' ORDER BY seq DESC LIMIT 8")
                    if any(json.loads(data).get("event_id") == row[2] for data, in records):
                        require(not path.exists(), "The confirmed download was not isolated")
                        return row[0] + " · automatic quarantine confirmed"
                time.sleep(1)
        if automatic:
            raise RuntimeError("No confirmed automatic quarantine. Check Activity and available memory.")
        raise RuntimeError("No matching background event for the fresh watched path")
    finally:
        if path.exists() and path.read_bytes() == MARKER:
            path.unlink()


def manual_controls():
    with tempfile.TemporaryDirectory(dir=HOME) as folder:
        root = Path(folder)
        note = root / "ordinary.txt"
        note.write_bytes(b"Ordinary meeting notes for Wednesday.\n")
        note.chmod(0o640)
        matched = {"test.txt": MARKER, "sample.zip": zipped("test.txt", MARKER),
                   "nested.zip": zipped("plain.zip", zipped("test.txt", MARKER))}
        for name, body in matched.items():
            (root / name).write_bytes(body)
        report = run(APP / "hearthav", "scan", root, code=1)
        require("Checked 4 files" in report and "3 signature hits" in report and
                "0 heuristic flags" in report and "0 limits" in report and "0 errors" in report and
                all(str(root / name) in report for name in matched) and str(note) not in report,
                f"Unexpected manual report {report}")
        print(report.splitlines()[-1], flush=True)
        digest = hashlib.sha256(note.read_bytes()).hexdigest()
        output = run(APP / "hearthav", "quarantine", note, "--sha256", digest)
        key = output.split()[-1]
        require(not note.exists() and key in run(APP / "hearthav", "vault"), "Isolation failed")
        run(APP / "hearthav", "restore", key)
        require(hashlib.sha256(note.read_bytes()).hexdigest() == digest and note.stat().st_mode & 0o777 == 0o640,
                "Restore changed bytes or permissions")
        print("PASS manual quarantine and restore", flush=True)


def absent():
    unit = HOME / ".config/systemd/user" / SERVICE
    paths = [APP, MENU, unit, unit.parent / "default.target.wants" / SERVICE,
             HOME / "Desktop/HearthAV.desktop", HOME / ".config/autostart/hearthav-bash-inspector.desktop",
             Path("/etc/hearthd"), Path("/usr/lib/hearthav-core"), *CORE]
    leftovers = [str(path) for path in paths if os.path.lexists(path)]
    require(not leftovers, f"Unexpected leftovers {leftovers}")
    for scope, name in [([], "hearthd.service"), ([], "hearth-recovery.service"), ([], "hearth-gate.service"), (["--user"], SERVICE)]:
        result = run("systemctl", *scope, "show", "-p", "LoadState", "--value", name)
        require(result == "not-found", f"Still registered {name}: {result}")
    require((STATE / "history.sqlite").is_file(), "History missing after removal")
    check_removed_decoys()
    with sqlite3.connect((STATE / "history.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        require(db.execute("SELECT 1 FROM events WHERE level='match' AND reason LIKE '%Eicar%' LIMIT 1").fetchone(),
                "Recorded test alerts missing after removal")
    print("PASS removal and retained history", flush=True)


def check_removed_decoys():
    # Read the watched inventory only after the service is gone.
    items = json.loads((STATE / "deception.json").read_text())["data"]["decoys"]
    require(not any(os.path.lexists(row["path"]) for row in items), "Untouched guest decoys left behind")
    # A previous build could drop a registration during reboot, leaving a file outside the log.
    for mask in DECOY_MASKS:
        require(not any(HOME.glob(mask)), f"Residual synthetic file matching {mask}")


def check_live_decoys(report):
    """Observe status and file metadata only. Opening the inventory is itself a trap signal."""
    traps = report.get("deception")
    require(isinstance(traps, dict) and traps.get("active") is True
            and traps.get("coverage_incomplete") is False and traps.get("event_overflows") == 0
            and all(type(traps.get(name)) is int and traps[name] == 3
                    for name in ("managed_decoys", "configured_decoys")),
            "Missing or incomplete live coverage for the three guest decoys")
    for directory in (HOME/".ssh", HOME/"Documents", HOME/".local", HOME/".local/share",
                      HOME/".local/state", STATE):
        require(stat.S_ISDIR(directory.lstat().st_mode), "Unexpected linked guest trap directory")
    for folder in (HOME/".local/share").glob(".sync-profile-*"):
        require(stat.S_ISDIR(folder.lstat().st_mode), "Unexpected guest credential directory")
    expected = [STATE/"deception.json", STATE/"deception.key"]
    for mask in DECOY_MASKS:
        matches = list(HOME.glob(mask))
        require(len(matches) == 1, f"Expected one guest decoy matching {mask}")
        expected.extend(matches)
    for path in expected:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and info.st_size > 0, "Invalid guest decoy or private trap file")


def check_cloud_boot(previous, installed):
    """Check the new guest boot, including jobs outside the installer."""
    require(BOOT.read_text().strip() != previous, "Expected a new guest boot")
    run("timeout", "120", "cloud-init", "status", "--wait")
    for name in ("sockets.target", "cloud-init.target", "clamav-freshclam.service"):
        require(run("systemctl", "is-active", name) == "active", f"Inactive after boot: {name}")
    log = run("sudo", "-n", "journalctl", "-b", "--no-pager", "_PID=1")
    require(log and "ordering cycle" not in log.lower(), "Check PID 1 journal for skipped jobs")
    if installed:
        names = ("hearthd.service", "network-pre.target", "systemd-user-sessions.service")
        start = {name: int(run("systemctl", "show", "--value", "-p", "ActiveEnterTimestampMonotonic", name))
                 for name in names}
        require(0 < start[names[0]] <= min(start[names[1]], start[names[2]]),
                f"Unexpected activation order: {start}")
        print(json.dumps({"activation_us": start}, sort_keys=True), flush=True)
    print("PASS cloud boot order", flush=True)


def window_check():
    import desktop
    window = desktop.Window()
    waiting = {"Checking protection…", "Getting ready to scan…", "Checking startup services",
               "Starting background checks…", "Stopping background checks…"}
    # Repeated controls or live unified sensor telemetry during setup/boot may
    # surface an outstanding EICAR match, saved alerts, or review alert in the overview headline.
    ready = {"Background checks are on", "Checking files in the background",
             "Review a signature match", "Review saved alerts", "Activity needs review"}
    try:
        window.show_all()
        title = ""
        until = time.monotonic() + 40
        while time.monotonic() < until:
            # An active compositor may continuously queue frame callbacks.
            for _ in range(64):
                if not desktop.Gtk.events_pending():
                    break
                desktop.Gtk.main_iteration_do(False)
            title = window.title_line.get_text()
            if window.get_mapped() and not window.loading and title and title not in waiting:
                require(title in ready, f"Unexpected desktop status ({title})")
                print("GTK overview", title, flush=True)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"Timed out waiting for live desktop status ({title})")
    finally:
        window.destroy()
    require(window.closed, "Desktop window did not finish shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--installed", type=Path, metavar="SETUP")
    mode.add_argument("--removed", action="store_true")
    parser.add_argument("--after-cloud-boot", type=str, metavar="PREVIOUS_BOOT_ID",
                        help="Check cloud-init, systemd and activation order after reboot (needs guest sudo)")
    parser.add_argument("--gtk", action="store_true", help="Also open the installed app on the guest display")
    args = parser.parse_args()
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "Use the ordinary guest account")
    require(run("systemd-detect-virt", "--vm") in ("kvm", "qemu"), "Requires a disposable QEMU guest")
    print("Boot", BOOT.read_text().strip(), flush=True)
    if args.after_cloud_boot:
        check_cloud_boot(args.after_cloud_boot, bool(args.installed))
    if args.removed:
        return absent()
    with zipfile.ZipFile(args.installed) as installer:
        for name in ("scanner.py", "hearthav", "deception.py", "monitor.py", "desktop.py",
                     "response.py", "preferences.py", "bash_inspector.py", "bash_gnome.py", "system/bash-extension.js"):
            require((APP / name).read_bytes() == installer.read(name), f"Installed file differs: {name}")
        require(b"".join(path.read_bytes() for path in CORE) == installer.read("core.bin"),
                "Installed system payload differs from the candidate")
    require(MENU.is_file(), "Menu entry missing")
    for scope, name in [([], "hearthd"), (["--user"], SERVICE)]:
        for query, required in (("is-active", "active"), ("is-enabled", "enabled")):
            require(run("systemctl", *scope, query, name) == required, f"{name} is not {required}")
    report = status()
    check_live_decoys(report)
    sys.path.insert(0, str(APP))
    import core_alerts
    core = core_alerts.current_status()
    print(json.dumps({"core": core, **{k: report.get(k) for k in (
        "phase", "engine", "database", "signatures", "landlock", "coverage_errors", "event_losses",
        "watches", "counts")}}, sort_keys=True), flush=True)
    require(core.get("mode") in ("lsm", "cgroup"), "No confirmed unified monitoring")
    require(report["watches"] and report["coverage_errors"] == report["event_losses"] == 0,
            "Background coverage errors")
    if args.gtk:
        window_check()
    import preferences
    settings = preferences.read()
    require(status().get("protections") == settings, "The monitor has not applied the saved settings")
    print("PASS background", watched_control(automatic=settings["auto_quarantine"]), flush=True)
    manual_controls()
    print("PASS desktop lifecycle controls", flush=True)


if __name__ == "__main__":
    main()
