#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Run one real scan from a private Xvfb window on an isolated KVM guest.

Place the guest lifecycle helper alongside this file. Use a portable build
owned by the test account and an unprivileged, loopback-only transient unit.
There is one fresh display, process and temporary HOME per trial. No input
text, clipboard data, raw findings or file paths are included in results.
"""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "desktop_lifecycle.py").is_file()
                       else HERE.parent.parent / "HearthAV/vm"))
from desktop_lifecycle import MARKER, require

CASES = {
    # exit, checked, partial, unreadable files, signature, limit, error, expected label
    "clear": (0, 1, 0, 0, 0, 0, 0, "No new warnings"),
    "marker": (1, 1, 0, 0, 1, 0, 0, "Something needs review"),
    "folder": (2, 0, 0, 0, 0, 0, 1, "No files checked. Scan incomplete"),
    "combined": (2, 3, 1, 1, 1, 1, 2, "Warnings found and scan incomplete"),
}


def scope(app):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename.startswith("hearth-")
            and Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU"
            and {name for _, name in socket.if_nameindex()} == {"lo"}, "Use the isolated test guest")
    require(app.resolve(strict=True) == app and app.is_relative_to(Path.home())
            and app.stat().st_uid == os.getuid() and not (app / ".desktop-install").exists(),
            "Expected a user portable build")
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=app, check=True, timeout=90)


@contextmanager
def display():
    rfd, wfd = os.pipe()
    with os.fdopen(rfd, "rb") as reader, os.fdopen(wfd, "wb") as writer:
        with subprocess.Popen(["Xvfb", "-displayfd", str(wfd), "-nolisten", "tcp",
                               "-screen", "0", "1366x900x24"], pass_fds=(wfd,)) as server:
            try:
                writer.close()
                with selectors.DefaultSelector() as selector:
                    selector.register(reader, selectors.EVENT_READ)
                    require(selector.select(12), "Test display timed out")
                number = reader.readline(10).strip()
                require(number.isdigit() and server.poll() is None, "Test display failed")
                os.environ["DISPLAY"] = ":" + number.decode("ascii")
                yield
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=6)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        raise


def fixture(home, case, quick):
    config = home / ".config"
    config.mkdir()
    root = home / "Téléchargements"
    root.mkdir()
    (config / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
    order = ["clear", "marker", "denied", "folder", "large"] if case == "combined" else [case]
    if quick:
        order.reverse()
    paths = {}
    for item in order:
        path = root / (item + ".txt")
        if item == "folder":
            path.mkdir()
            path.chmod(0)
        elif item == "large":
            with path.open("xb") as f:
                f.truncate(256 * 1024**2 + 1)
            require(path.stat().st_blocks * 512 < 2 << 20, "Sparse fixture not supported")
        else:
            path.write_bytes(MARKER if item == "marker" else b"Minutes for the committee\n")
            if item == "denied":
                path.chmod(0)
        paths[item] = path
    return root, paths


def watch(gtk, predicate, step, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for _ in range(64):
            if not gtk.events_pending():
                break
            gtk.main_iteration_do(False)
        if predicate():
            return
        time.sleep(.025)
    raise RuntimeError("Timed out at " + step)


def desktop_run(app, root, quick):
    import desktop
    window = desktop.Window()
    job = None
    try:
        window.show_all()
        watch(desktop.Gtk, lambda: window.get_mapped() and not window.busy, "desktop startup", 20)
        start = time.monotonic()
        window.start("scan", *([] if quick else [str(root)]))
        job = window.job
        require(job is not None and window.cancel.get_visible(), "No scan process")
        watch(desktop.Gtk, lambda: window.job is None, "desktop scan", 210)
        require(not window.cancel.get_visible(), "Outstanding cancellation control")
        result = (job.returncode, window.result.get_text(), window.result.get_tooltip_text(),
                  window.review_scan.get_visible(), round(time.monotonic() - start, 3))
    finally:
        if job is not None and job.poll() is None:
            job.terminate()
            try:
                job.wait(timeout=12)
            except subprocess.TimeoutExpired:
                job.kill()
                raise
        window.destroy()
    require(window.closed, "Window not closed")
    return result


def test(app, home, case, quick):
    import audit
    import investigation
    import ledger
    import scanner
    exit_code, checked, partial, unreadable, matches, limits, errors, label = CASES[case]
    root, paths = fixture(home, case, quick)
    require(scanner.HOME == home and scanner.HERE == app and scanner.STATE == home / ".local/state/hearthav"
            and root in scanner.desktop_dirs(), "Wrong private roots")
    before = {k: scanner.stamp(p.stat()) for k, p in paths.items()}
    starting = scanner.database_stamp()
    try:
        code, message, tooltip, review, elapsed = desktop_run(app, root, quick)
        require(before == {k: scanner.stamp(p.stat()) for k, p in paths.items()}, "Fixture changed")
        require(starting == scanner.database_stamp(), "Definitions changed")
        if "marker" in paths:
            require(paths["marker"].read_bytes() == MARKER, "Marker changed")
        summary = audit.invoke("hearthav_summary", {})
        triage = audit.invoke("hearthav_triage", {})
        history = audit.invoke("hearthav_activity", {})
        require(history["integrity"]["valid"] and triage["counts"] == summary["counts"]
                and triage["coverage_gaps"] == summary["coverage_gaps"], "Audit mismatch")
        scans = [row for row in history["activity"] if row["action"].startswith("scan_")]
        require([row["action"] for row in scans] == ["scan_started", "scan_completed"], "No completion")
        data = scans[-1]["data"]
        scope = ledger.digest([str(p) for p in (scanner.desktop_dirs() if quick else [root])])
        require(all(row["data"]["scope"] == scope for row in scans), "Wrong scan scope")
        report = Path(investigation.export()["report"]).read_text()
        require(str(home) not in report and "Minutes for the committee" not in report
                and "Téléchargements" not in report, "Unexpected export detail")
        with closing(sqlite3.connect((scanner.STATE / "history.sqlite").as_uri() + "?mode=ro",
                                     uri=True)) as db:
            require(ledger.verify(db)["valid"] and db.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                    "History validation failed")
            require(not db.execute("SELECT 1 FROM activity WHERE actor='automatic'").fetchone(),
                    "Unexpected action")
            signatures = db.execute("SELECT sha FROM events WHERE level='match'").fetchall()
            require(signatures == [(hashlib.sha256(MARKER).hexdigest(),)] * matches, "Signature digest")
        result = dict(case=case, quick=quick, exit=code, review=review, matches_label=label in message,
                      tooltip_count=tooltip.startswith(f"Checked {checked} file"), seconds=elapsed,
                      counts={k: data.get(k, 0) for k in ("checked", "partial", "unchecked",
                                                           "match", "review", "error", "limit")},
                      gaps=summary["coverage_gaps"], history=True, export=True, scope=True, actions=0)
        expected = dict(checked=checked, partial=partial, unchecked=unreadable, match=matches,
                        review=0, error=errors, limit=limits)
        result["verified"] = (code == data["exit_code"] == exit_code and result["matches_label"]
                              and result["tooltip_count"] and review == bool(code)
                              and result["counts"] == expected and result["gaps"] == errors + limits
                              and all(summary["counts"][k] == expected[k]
                                      for k in ("match", "review", "limit", "error")))
        return result
    finally:
        for key in ("folder", "denied"):
            if key in paths:
                paths[key].chmod(0o700 if key == "folder" else 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", required=True, action="store_true")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("app", type=Path)
    parser.add_argument("case", choices=CASES)
    args = parser.parse_args()
    app = args.app.resolve(strict=True)
    scope(app)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix="private-scan-") as folder:
        os.environ.clear()
        os.environ.update(HOME=folder, PATH="/usr/bin:/bin", LANG="C.UTF-8", GDK_BACKEND="x11",
                          GSETTINGS_BACKEND="memory", DBUS_SESSION_BUS_ADDRESS="disabled:",
                          PULSE_SERVER="unix:/absent", NO_AT_BRIDGE="1")
        os.chdir(folder)
        sys.path.insert(0, str(app))
        try:
            with display():
                result = test(app, Path(folder), args.case, args.quick)
        finally:
            os.chdir("/")
    result.update(kernel=os.uname().release, python=sys.version.split()[0],
                  software=hashlib.sha256((app / "SHA256SUMS").read_bytes()).hexdigest())
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
