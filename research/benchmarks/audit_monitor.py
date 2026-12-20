#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""One local live-scanner trial using only a private synthetic inbox."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing, redirect_stdout
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import sys
import tempfile
import threading
import time


def distribution(seconds):
    ordered = sorted(seconds)
    return {str(p): round(1000 * ordered[math.ceil(len(ordered) * p / 100) - 1], 3)
            for p in (50, 95, 100)}


def resources(pid):
    # Only the test driver and its own unreaped signature worker are sampled.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
    return dict(cpu_s=round((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), 3),
                rss_kib=int(fields[21]) * os.sysconf("SC_PAGE_SIZE") // 1024)


def fixture(stage, count):
    from audit_controls import zipped
    eicar = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
             b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    controls = (eicar, zipped("control.txt", eicar), zipped("test.zip", zipped("control.txt", eicar)))
    expected, fingerprint = {}, hashlib.sha256()
    files = []
    for i in range(count):
        block, position = divmod(i, 16)
        text = f"Meeting note {i}. Please remember the library books.\n".encode()
        data = text * (1 + i % 17)
        suffix = ".txt"
        if position == 7:
            depth = block % 3
            data = controls[depth]
            if depth:
                suffix = ".zip"
        path = stage / f"sample-{i:05d}{suffix}"
        path.write_bytes(data)
        files.append(path)
        digest = hashlib.sha256(data).digest()
        fingerprint.update(path.name.encode() + b"\0" + digest)
        if position == 7:
            expected[path.name] = digest.hex()
    return files, expected, fingerprint.hexdigest()


def final_fingerprint(inbox, files):
    fingerprint = hashlib.sha256()
    for path in files:
        digest = hashlib.sha256((inbox / path.name).read_bytes()).digest()
        fingerprint.update(path.name.encode() + b"\0" + digest)
    return fingerprint.hexdigest()


def trial(home, args):
    # Bind HOME before importing any application module. Never attach to
    # the logged-in user's settings, desktop, inbox, processes or services.
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8")
    sys.path[:0] = [str(Path(__file__).resolve().parent), str(args.source.resolve(strict=True))]
    import events
    import monitor
    import scanner
    if scanner.HOME != home or scanner.DESKTOP_INSTALL or not scanner.STATE.is_relative_to(home):
        raise RuntimeError("Use a source checkout and a fresh private home")
    inbox, stage = home / "inbox", home / "new"
    inbox.mkdir()
    stage.mkdir()
    files, expected, fingerprint = fixture(stage, args.files)
    arrivals, matches, completed = {}, {}, {}
    errors = []
    db = scanner.database_stamp()
    snapshots = []
    engines = []
    checks = Counter()
    trace = defaultdict(list)

    if args.sweep_seconds:
        # Change only the interval in this single-use test process. All
        # watchers, file reads, queue decisions and verdicts remain real.
        schedule = monitor.preferences.schedule

        def faster_sweeps(*a, **kw):
            return dict(schedule(*a, **kw), sweep=args.sweep_seconds)

        monitor.preferences.schedule = faster_sweeps

    if args.timeline:
        class MeasuredEngine(scanner.Engine):
            def __enter__(self):
                engines.append(self)
                return super().__enter__()
        monitor.Engine = MeasuredEngine

    class TimedLog(events.Log):
        def emit(self, level, path, reason, sha="", **kw):
            saved = super().emit(level, path, reason, sha, **kw)
            if level == "match" and saved is not False:
                matches.setdefault(Path(path).name, time.monotonic())
            return saved

    with closing(TimedLog()) as log:
        session = monitor.Monitor(log, [inbox], [], startup=(), processes=False, deception_enabled=False)
        check = session.worker.check
        if args.trace:
            submit = session.tasks.submit

            def traced_submit(path, live=False, size=0, **kwargs):
                trace[path.name].append(("live" if live else "sweep", time.monotonic()))
                return submit(path, live, size, **kwargs)

            session.tasks.submit = traced_submit

        def timed(path, engine):
            if args.trace:
                trace[path.name].append(("start", time.monotonic()))
            check(path, engine)
            end = time.monotonic()
            completed.setdefault(path.name, end)
            checks[path.name] += 1
            if args.trace:
                trace[path.name].append(("end", end))

        session.worker.check = timed

        def sample(phase):
            if not args.timeline:
                return
            if len(engines) != 1 or engines[0].proc.poll() is not None:
                raise RuntimeError("The engine changed during this trial")
            counts, _, generation = session.worker.summary()
            item = dict(phase=phase, since_ready_s=round(time.monotonic() - ready, 3),
                        driver=resources(os.getpid()), worker=resources(engines[0].proc.pid),
                        generation=generation, arrivals=len(arrivals), checked=counts.get("checked", 0),
                        matches=len(matches), drops=session.quick.dropped, lost=session.event_losses,
                        watch_errors=session.coverage_errors, pending=session.tasks.load()[1])
            snapshots.append(item)
            print(json.dumps(item), file=sys.stderr, flush=True)

        def run():
            try:
                session.run()
            except BaseException as exc:
                errors.append(exc)

        def wait_for(condition):
            until = time.monotonic() + 180
            while not condition():
                if errors:
                    raise errors[0]
                if not thread.is_alive() or time.monotonic() > until:
                    raise RuntimeError(f"Monitor exited or stalled after {len(completed)} files")
                time.sleep(.005)

        thread = threading.Thread(target=run, daemon=True)
        start = time.monotonic()
        thread.start()
        try:
            wait_for(lambda: session.watch_checked and session.worker.phase == "Monitoring"
                     and session.worker.summary()[2] == 1 and not session.sweeps)
            ready = time.monotonic()
            sample("ready")
            idle_end = ready + args.idle_seconds
            while time.monotonic() < idle_end:
                time.sleep(max(0, min(60, idle_end - time.monotonic())))
                sample("idle")
            next_sample = time.monotonic() + 60
            for path in files:
                if args.timeline and time.monotonic() >= next_sample:
                    sample("arrivals")
                    next_sample += 60
                if errors:
                    raise errors[0]
                target = inbox / path.name
                arrivals[path.name] = time.monotonic()
                path.rename(target)
                if args.interval_ms:
                    time.sleep(args.interval_ms / 1000)
            wait_for(lambda: len(completed) == len(files) and not session.tasks.load()[1]
                     and not session.quick.pending)
            sample("drained")
        finally:
            session.stop = True
            session.reviews.set()
            thread.join(timeout=12)
        if errors:
            raise errors[0]
        if thread.is_alive() or session.worker.is_alive() or session.quick.is_alive():
            raise RuntimeError("Monitor did not stop cleanly")
        counts, engine, generations = session.worker.summary()
        rows = list(log.db.execute("SELECT level,path,sha,reason FROM events ORDER BY id"))
        ledger = log.integrity()
    recorded = {Path(os.fsdecode(p)).name: sha for level, p, sha, _ in rows if level == "match"}
    if (not ledger["valid"] or session.worker.request_id or session.worker.responder is not None
            or scanner.database_stamp() != db or generations != 1 or engine.get("on_demand")
            or session.event_losses or session.quick.dropped or session.coverage_errors
            or completed.keys() != arrivals.keys() or matches.keys() != expected.keys()
            or recorded != expected or counts.get("checked") != sum(checks.values())
            or any(s["watch_errors"] or s["drops"] or s["lost"] for s in snapshots)
            or len(recorded) != sum(level == "match" for level, *_ in rows)
            or any(level in ("error", "limit") for level, *_ in rows) or counts.get("unknown")
            or any(not (inbox / name).is_file() for name in arrivals)
            or final_fingerprint(inbox, files) != fingerprint):
        raise RuntimeError(f"One or more controls failed. {counts=} {len(matches)=} {len(recorded)=}")
    span = max(completed.values()) - min(arrivals.values())
    report = dict(files=len(files), corpus_sha256=fingerprint, interval_ms=args.interval_ms,
                  engine=engine, ready_s=round(ready - start, 3), elapsed_s=round(span, 3),
                  files_per_s=round(len(files) / span, 2), scan=counts,
                  ledger=Counter(level for level, *_ in rows),
                  directory_reviews=sum(level == "review" and os.fsdecode(p) == str(inbox)
                                        for level, p, *_ in rows),
                  ledger_match_ms=distribution(t - arrivals[n] for n, t in matches.items()),
                  full_check_ms=distribution(t - arrivals[n] for n, t in completed.items()))
    for name, who in (("driver", resource.RUSAGE_SELF), ("children", resource.RUSAGE_CHILDREN)):
        usage = resource.getrusage(who)
        report[name] = dict(cpu_s=round(usage.ru_utime + usage.ru_stime, 3),
                            peak_rss_kib=usage.ru_maxrss)
    if snapshots:
        report["timeline"] = snapshots
    report["extra_checks"] = sum(checks.values()) - len(files)
    report["distinct_checked"] = len(checks)
    if args.trace:
        report["sweep_seconds"] = session.power["sweep"]
        report["submissions"] = Counter(label for seq in trace.values() for label, _ in seq
                                        if label in {"live", "sweep"})
        report["rechecked"] = {
            name: [(label, round((t - arrivals[name]) * 1000, 3)) for label, t in trace[name]]
            for name, n in checks.items() if n > 1
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=192, help="48 to 4096")
    parser.add_argument("--interval-ms", type=int, default=0, help="0 to 1000 ms between renames")
    parser.add_argument("--idle-seconds", type=int, default=0, help="Up to 3600 seconds before publishing files")
    parser.add_argument("--timeline", action="store_true", help="Sample owned processes at minute intervals")
    parser.add_argument("--trace", action="store_true", help="Record queue activity for rechecked files")
    parser.add_argument("--sweep-seconds", type=float, default=0,
                        help="Diagnostic only. Override sweep period (0.25 to 60 s) and enable tracing")
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2] / "HearthAV")
    args = parser.parse_args()
    if args.sweep_seconds:
        if not 0.25 <= args.sweep_seconds <= 60:
            parser.error("Expected a sweep interval between 0.25 and 60 seconds")
        args.trace = True
    if (not os.geteuid() or os.getuid() != os.geteuid() or not 48 <= args.files <= 4096
            or not 0 <= args.interval_ms <= 1000 or not 0 <= args.idle_seconds <= 3600):
        parser.error("Use an ordinary user and bounded workload parameters")
    with tempfile.TemporaryDirectory() as private, open(os.devnull, "w") as quiet, redirect_stdout(quiet):
        report = trial(Path(private).resolve(), args)
    print(json.dumps(report, indent=2, sort_keys=True))
    if report["extra_checks"]:
        raise SystemExit("Unexpected repeat checks. See extra_checks in the report.")


if __name__ == "__main__":
    main()
