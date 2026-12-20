#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""CPU used by a portable foreground monitor between actual observations.

For the disconnected Arch and openSUSE KVM test accounts only. Pass a trusted
portable build directory owned by that account. Run one cell per process
under systemd-run --user --pipe --wait --collect -p PrivateNetwork=yes.
Neither the profile nor the output contains a guest filename or command line.
The regular alert-only monitor provisions its test decoys and local listeners
inside the guest. No desktop display, service, or personal data is required.
"""
import argparse
from collections import Counter
from contextlib import ExitStack, closing, redirect_stdout
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import socket
import resource
import subprocess
import sys
import tempfile
import time
import threading
from unittest.mock import patch


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def scope(root):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename in ("hearth-arch", "hearth-suseefi")
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Expected the unprivileged user in a disposable lab guest")
    require([name for _, name in socket.if_nameindex()] == ["lo"], "Expected an isolated loopback namespace")
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_relative_to(Path.home())
            and root.stat().st_uid == os.getuid() and root.name == "local", "Unexpected build directory")
    subprocess.run(["sha256sum", "--quiet", "--check", "SHA256SUMS"], cwd=root, check=True, timeout=30)


def stop(child):
    if child.poll() is None:
        child.terminate()
    child.wait(timeout=5)


class Timings:
    """Measure selected inclusive CPU times only on the monitor's main thread."""
    def __init__(self):
        self.thread = threading.current_thread()
        self.elapsed = Counter()
        self.calls = Counter()
        self.running = False

    def wrap(self, obj, name):
        fn = getattr(obj, name)
        key = fn.__module__, fn.__qualname__

        @wraps(fn)
        def timed(*args, **kwargs):
            if not self.running or threading.current_thread() is not self.thread:
                return fn(*args, **kwargs)
            before = time.thread_time_ns()
            try:
                return fn(*args, **kwargs)
            finally:
                self.elapsed[key] += time.thread_time_ns() - before
                self.calls[key] += 1
        return patch.object(obj, name, timed)

    def install(self, stack):
        import behavior
        import browser
        import deception
        import events
        import monitor
        import preferences
        for obj, names in (
                (behavior, "risky_origin mapping_rules fd_observations process_identity io_counters"),
                (behavior.Processes, "check inspect_mappings dynamic rapid"),
                (behavior.Startup, "check"), (events, "save"), (monitor.Monitor, "publish handle configure"),
                (browser.Browser, "step"), (deception.DeceptionManager, "poll"),
                (preferences, "snapshot")):
            for name in names.split():
                stack.enter_context(self.wrap(obj, name))

    def summary(self):
        return [dict(module=m, function=f, calls=self.calls[m, f], inclusive_ms=round(value / 1e6, 4))
                for (m, f), value in self.elapsed.most_common()]


def trial(args, home, helpers):
    import events
    import monitor
    import scanner
    import preferences
    require(scanner.HOME == home and scanner.STATE.is_relative_to(home), "Unexpected home")
    for name in ("Desktop", "Documents", "Downloads", "Pictures", ".ssh", ".local/bin", ".config"):
        (home / name).mkdir(mode=0o700, parents=True)
    definitions = scanner.database_stamp()
    report = dict(guest=os.uname().nodename.removeprefix("hearth-"), kernel=os.uname().release,
                  python=sys.version.split()[0], helpers=len(helpers), energy=args.energy,
                  software=hashlib.sha256((args.app / "SHA256SUMS").read_bytes()).hexdigest())
    profile = Timings() if args.profile else None
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$"
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    text = b"Draft notes for the meeting.\n"
    control = home / "Downloads" / "control.txt"
    note = home / "Downloads" / "meeting.txt"
    started = time.monotonic()

    with closing(events.Log(desktop=False)) as log, ExitStack() as instrumentation:
        if profile:
            profile.install(instrumentation)
        if args.energy == "economy":
            preferences.save({"energy": args.energy}, log)
        session = monitor.Monitor(log)
        publish = session.publish
        check = session.worker.check
        ready = deadline = finish = None
        pulses = []
        before = {}
        process_count = []
        control_checks = Counter()

        def measured_check(path, engine):
            check(path, engine)
            if finish is not None:
                control_checks[{note: "note", control: "marker"}.get(path, "other")] += 1

        def observe():
            nonlocal ready, deadline, finish, before
            publish()
            if session.stop:
                return
            now = time.monotonic()
            _, info, generation = session.worker.summary()
            require(now - started <= args.seconds + 260 and not session.event_losses
                    and not session.quick.dropped and not session.coverage_errors
                    and not session.config_error and not session.profile_error and not session.worker.responder
                    and not session.settings["auto_quarantine"] and not session.settings["pause_process"],
                    "Coverage, deadline or settings failure")
            healthy = (session.watch_checked and session.engine_running(info)
                       and scanner.current_definitions(info["db_time"])
                       and session.browser.status.get("state") == "observed" and not session.browser.status.get("gaps")
                       and session.integrity.get("valid") and session.deception is not None
                       and not session.deception.coverage_incomplete and generation == 1)
            if ready is None:
                if not healthy or session.sweeps or session.tasks.load()[1]:
                    return
                require(session.power["economy"] == (args.energy == "economy"), "Unexpected power setting")
                require(all(h.poll() is None for h in helpers), "Helper exited early")
                ready = now
                report.update(engine=info, startup_s=round(now - started, 4),
                              listeners=session.deception.summary()["listener_status"])
                return
            require(healthy, "Monitor became unhealthy")
            if deadline is None:
                if now - ready < 10:
                    return
                before = dict(stats=Counter(session.processes.stats), cpu=time.process_time(),
                              main=time.thread_time(), time=now)
                deadline = now + args.seconds
                if profile:
                    profile.running = True
            if finish is None:
                pulses.append(now)
                process_count.append(session.process_count)
                if now < deadline:
                    return
                if profile:
                    profile.running = False
                elapsed = now - before["time"]
                cpu = time.process_time() - before["cpu"]
                report.update(elapsed_s=round(elapsed, 5), cpu_ms=round(cpu * 1000, 3),
                              main_ms=round((time.thread_time() - before["main"]) * 1000, 3),
                              core_percent=round(100 * cpu / elapsed, 6),
                              peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                              publications=len(pulses), max_interval_s=round(max(
                                  late - early for early, late in zip(pulses, pulses[1:])), 3),
                              visible=[min(process_count), max(process_count)],
                              observations=dict(Counter(session.processes.stats) - before["stats"]))
                require(min(process_count) >= len(helpers) and all(h.poll() is None for h in helpers),
                        "Fixture processes did not persist")
                finish = now
                note.write_bytes(text)
                control.write_bytes(marker)
                return
            require(now - finish < 40, "Final controls not scanned")
            if (control_checks["note"] and control_checks["marker"] and not session.tasks.load()[1]
                    and not session.quick.pending):
                session.stop = True

        session.publish = observe
        session.worker.check = measured_check
        session.run()
        require(finish and not session.worker.is_alive() and not session.quick.is_alive()
                and scanner.database_stamp() == definitions and log.integrity()["valid"], "Incomplete shutdown")
        require(control.read_bytes() == marker and note.read_bytes() == text, "Changed controls")
        rows = list(log.db.execute("SELECT level,rule_id,path,sha FROM events"))
        expected = [("match", "clamav.match", os.fsencode(control), hashlib.sha256(marker).hexdigest())]
        require([r for r in rows if r[2] in (os.fsencode(control), os.fsencode(note))] == expected,
                "Missing or unexpected control verdict")
        require(not any(row[0] in ("limit", "error") for row in rows) and not log.db.execute(
            "SELECT 1 FROM activity WHERE actor='automatic' LIMIT 1").fetchone(), "Coverage or action error")
        report.update(events=Counter(k for k, *_ in rows), control_checks=control_checks,
                      controls_passed=2, verified=True)
    if profile:
        report["profile"] = profile.summary()
        require(all(row["inclusive_ms"] <= report["main_ms"] + 0.01 for row in report["profile"]),
                "Invalid per-thread measurement")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--helpers", type=int, choices=(0, 36), required=True)
    parser.add_argument("--energy", choices=("adaptive", "economy"), required=True)
    parser.add_argument("--seconds", type=int, choices=(30, 65, 120, 128, 180, 300), default=120)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    scope(args.app)
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        os.environ.clear()
        os.environ.update(HOME=folder, LANG="C.UTF-8", PATH="/usr/bin:/bin",
                          HEARTHAV_BOOT="0", DBUS_SESSION_BUS_ADDRESS="disabled:")
        os.chdir(folder)
        sys.path.insert(0, str(args.app))
        helpers = []
        for _ in range(args.helpers):
            child = subprocess.Popen(["/usr/bin/sleep", "600"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(stop, child)
            helpers.append(child)
        with open(os.devnull, "w") as sink, redirect_stdout(sink):
            results = trial(args, Path(folder), helpers)
    print(json.dumps(results, separators=(",", ":"), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
