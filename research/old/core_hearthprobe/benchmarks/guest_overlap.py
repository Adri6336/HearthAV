#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check coexistence of two standard scans in a bounded disposable QEMU guest.

Copy this script and HearthAV/vm/desktop_lifecycle.py to the guest account.
Use --disposable-guest with an absolute path to an unprivileged portable build.
Runs a new, private systemd service per trial. Never changes global VM limits.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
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

LIMITS = (2688, 1536, 1536, 2688)
DIGEST = hashlib.sha256(MARKER).hexdigest()


def scope(limit):
    cgroup, = [s[3:] for s in Path("/proc/self/cgroup").read_text().splitlines()
               if s.startswith("0::")]
    folder = Path("/sys/fs/cgroup") / cgroup.lstrip("/")
    require(folder.name.startswith("hearthav-overlap-") and
            int((folder / "memory.max").read_text()) == limit << 20 and
            int((folder / "memory.swap.max").read_text()) == 0 and
            {name for _, name in socket.if_nameindex()} <= {"lo"}, "Missing isolation")
    return folder


def workers(folder, parent):
    """Process IDs and kernel start times within the transient unit only."""
    result = set()
    for item in (folder / "cgroup.procs").read_text().split():
        try:
            stat = (Path("/proc") / item / "stat").read_text()
        except (ProcessLookupError, FileNotFoundError):
            continue
        prefix, _, suffix = stat.rpartition(")")
        fields = suffix.split()
        if prefix == item + " (hearth-engine" and fields[0] != "Z" and fields[1] == str(parent.pid):
            result.add((int(item), int(fields[19])))
    return result


def counters(folder):
    return {k: int(v) for k, v in map(str.split, (folder / "memory.events").read_text().splitlines())}


def wait_ready(status, watcher, *, starting=False, permit_stop=False):
    start = time.monotonic()
    while watcher.poll() is None and time.monotonic() - start < 150:
        try:
            info = json.loads(status.read_bytes())
        except FileNotFoundError:
            info = {}
        if starting and info.get("phase") == "Loading signatures":
            require(info["pid"] == watcher.pid and not info["protections"]["pause_process"] and
                    not info["protections"]["auto_quarantine"], "Unsafe initial monitor")
            return info, round(time.monotonic() - start, 3)
        if info.get("phase") == "Monitoring" and info.get("engine"):
            require(not starting, "Could not observe the loading phase")
            require(info["pid"] == watcher.pid and info["audit"]["valid"] is True and
                    info["protections"]["pause_process"] is False and
                    info["protections"]["auto_quarantine"] is False and info["watches"] >= 3,
                    "Expected a healthy alert-only monitor")
            return info, round(time.monotonic() - start, 3)
        time.sleep(.05)
    if permit_stop and watcher.poll() is not None:
        return {}, None
    raise RuntimeError("Monitor failed to become ready")


def rows(db, path):
    return db.execute("SELECT level,sha FROM events WHERE path=? ORDER BY id",
                      (os.fsencode(path),)).fetchall()


def arrival(db, watcher, inbox, name, files):
    note = inbox / (name + "-notes.txt")
    marker = inbox / (name + "-control.txt")
    files[note] = b"Ordinary meeting notes.\n"
    files[marker] = MARKER
    note.write_bytes(files[note])
    start = time.monotonic()
    marker.write_bytes(MARKER)
    while time.monotonic() - start < 15:
        found = rows(db, marker)
        if ("match", DIGEST) in found:
            return round(1000 * (time.monotonic() - start), 3)
        if watcher.poll() is not None:
            break
        time.sleep(.025)
    return None


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=12)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise


def trial(build, limit, home, *, starting=False):
    folder = scope(limit)
    before = counters(folder)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8", DBUS_SESSION_BUS_ADDRESS="disabled:")
    os.environ.update(env)
    sys.path.insert(0, str(build))
    import ledger
    import response
    import scanner
    state = home / ".local/state/hearthav"
    require(scanner.HOME == home and scanner.STATE == state and not state.exists(), "Unexpected test home")
    for name in ("Documents", "Desktop", "Downloads", "Requested"):
        (home / name).mkdir()
    inbox = home / "Downloads"
    manual = home / "Requested"
    files = {manual / "control.txt": MARKER, manual / "note.txt": b"Ordinary agenda.\n"}
    for path, data in files.items():
        path.write_bytes(data)
    options = dict(env=env, cwd=home, stdin=subprocess.DEVNULL)
    cli = build / "hearthav"
    status = state / "status.json"
    db_uri = (state / "history.sqlite").as_uri() + "?mode=ro"
    watcher = subprocess.Popen([cli, "monitor"], **options, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        report, elapsed = wait_ready(status, watcher, starting=starting)
        deadline = time.monotonic() + 3
        while starting and not workers(folder, watcher) and time.monotonic() < deadline:
            time.sleep(.01)
        original = workers(folder, watcher)
        require(len(original) == 1 and str(inbox) in report["folders"] and
                str(manual) not in report["folders"], "Missing worker or wrong watched paths")
        with closing(sqlite3.connect(db_uri, uri=True)) as db:
            latencies = []
            if not starting:
                latencies.append(arrival(db, watcher, inbox, "first", files))
                require(latencies[0] is not None, "Initial control missing")
            request_phase = json.loads(status.read_bytes())["phase"]
            require(request_phase == ("Loading signatures" if starting else "Monitoring"), "Wrong phase")
            available = response.headroom() >> 20
            start = time.monotonic()
            job = subprocess.Popen([cli, "scan", manual], **options, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, errors="replace")
            try:
                overlap = False
                while job.poll() is None and time.monotonic() - start < 20:
                    if workers(folder, job):
                        overlap = workers(folder, watcher) == original
                        break
                    time.sleep(.01)
                arrival_at = time.monotonic() - start
                if not starting:
                    latencies.append(arrival(db, watcher, inbox, "second", files))
                output, errors = job.communicate(timeout=160)
            finally:
                stop(job)
            total = time.monotonic() - start
            if starting:
                report, _ = wait_ready(status, watcher, permit_stop=True)
            latencies.append(arrival(db, watcher, inbox, "third", files))
            time.sleep(2)
            alive = watcher.poll() is None
            unchanged = workers(folder, watcher) == original
            phase = json.loads(status.read_bytes())["phase"]
    finally:
        stop(watcher)

    after = counters(folder)
    with closing(sqlite3.connect(db_uri, uri=True)) as db:
        audit = ledger.verify(db)
        require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)] and audit["valid"],
                "Damaged history")
        require(all(path.read_bytes() == data for path, data in files.items()), "Fixture changed")
        # Preserve errors as well as verdicts when a worker dies. No path or
        # free-form message leaves the disposable home.
        findings = []
        for path, data in files.items():
            for level, rule, sha in db.execute(
                    "SELECT level,rule_id,sha FROM events WHERE path=? ORDER BY id", (os.fsencode(path),)):
                findings.append(dict(stage="manual" if path.parent == manual else path.name.split("-")[0],
                                     marker=data == MARKER, level=level, rule=rule,
                                     digest_matches=sha == hashlib.sha256(data).hexdigest()))
        controls = {p: rows(db, p) for p, data in files.items() if data == MARKER}
        hit = controls[manual / "control.txt"] == [("match", DIGEST)]
        manual_actions = [row[0] for row in db.execute(
            "SELECT action FROM activity WHERE actor='manual' AND action LIKE 'scan_%' ORDER BY seq")]
        background_matches = sum(controls[p] == [("match", DIGEST)] for p in controls if p.parent == inbox)
    matched = (job.returncode == 1 and "eicar" in output.lower() and
               "Checked 2 files · 1 signature hits · 0 heuristic flags · 0 limits · 0 errors" in output
               and hit and manual_actions == ["scan_started", "scan_completed"])
    incomplete = (job.returncode == 2 and errors.strip() and not hit and
                  manual_actions == ["scan_started", "scan_interrupted"])
    result = "matched" if matched else "incomplete" if incomplete else "unexpected"
    return dict(limit_mib=limit, engine=report.get("engine"), database=report.get("database"),
                live_channel=bool(report.get("live_channel")), before_manual_mib=available,
                load_s=elapsed, peak_kib=int((folder / "memory.peak").read_text()) >> 10,
                memory={k: v - before[k] for k, v in after.items()}, concurrent_workers=overlap,
                requested_during=request_phase, second_arrival_s=None if starting else round(arrival_at, 3),
                monitor_alive=alive, worker_unchanged=unchanged, monitor_exit=watcher.returncode,
                monitor_phase=phase, monitor_ms=latencies, background_matches=background_matches,
                manual=result, manual_exit=job.returncode, manual_actions=manual_actions,
                manual_memory_message="memory" in errors.lower(), manual_interval_s=round(total, 3),
                ledger_valid=audit["valid"], ordinary_findings=sum(not row["marker"] for row in findings),
                files_unchanged=len(files), findings=findings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--require-continuity", action="store_true", help="Check I96 intervention criteria")
    parser.add_argument("--while-loading", action="store_true", help="Request the scan during initial loading")
    parser.add_argument("build", type=Path)
    parser.add_argument("--limit", type=int, choices=(1536, 2688), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (not os.getuid() or os.getuid() != os.geteuid() or
            subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip() not in ("kvm", "qemu")):
        parser.error("Use an ordinary account in a disposable QEMU guest.")
    build = args.build.resolve(strict=True)
    require((build / "hearthav").is_file() and not (build / ".desktop-install").exists(),
            "Use the unprivileged portable directory")
    if args.limit:
        with tempfile.TemporaryDirectory(prefix="hearth-overlap-", dir="/tmp") as tmp:
            print(json.dumps(trial(build, args.limit, Path(tmp), starting=args.while_loading),
                             sort_keys=True), flush=True)
        return
    results = []
    for limit in LIMITS:
        unit = "hearthav-overlap-" + os.urandom(8).hex()
        task = ["sudo", "-n", "/usr/bin/systemd-run", f"--uid={os.getuid()}", f"--gid={os.getgid()}",
                "--pipe", "--quiet", "--wait", "--collect", "--unit", unit,
                "-p", f"MemoryMax={limit}M", "-p", "MemorySwapMax=0", "-p", "OOMPolicy=continue",
                "-p", "LimitCORE=0", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=400",
                "-p", "PrivateNetwork=yes", "-p", "PrivateTmp=yes",
                "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--disposable-guest",
                str(build), "--limit", str(limit)]
        if args.while_loading:
            task.append("--while-loading")
        result = json.loads(subprocess.check_output(task, text=True, timeout=425))
        print(json.dumps(result, sort_keys=True), flush=True)
        results.append(result)
    for row in results:
        expected = 1 if args.while_loading else 3
        require(row["manual"] != "unexpected", "Manual result did not agree with its journal")
        require(not row["ordinary_findings"] and all(
            item["level"] == "match" and item["rule"] == "clamav.match" and item["digest_matches"]
            for item in row["findings"]), "Unexpected event on a trial file")
        if row["limit_mib"] == 2688:
            require(row["monitor_alive"] and row["worker_unchanged"] and row["monitor_exit"] == 0 and
                    row["manual"] == "matched" and row["concurrent_workers"] and
                    row["background_matches"] == expected and not row["memory"]["oom_kill"], "Ample control failed")
        elif args.require_continuity:
            require(row["monitor_alive"] and row["worker_unchanged"] and row["monitor_exit"] == 0 and
                    row["monitor_phase"] == "Monitoring" and row["background_matches"] == expected and
                    all(x is not None for x in row["monitor_ms"]) and not row["memory"]["oom_kill"] and
                    row["manual"] == "incomplete" and row["manual_memory_message"] and
                    not row["concurrent_workers"], "Intervention failed")


if __name__ == "__main__":
    main()
