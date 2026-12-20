#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Measure the portable monitor with and without a busy full scanner.

Run only as the test account in the disconnected discovery guest. Read a
known ordinary large ZIP from the read-only official Mint distribution.
The driver stages only harmless controls in a private inbox. No commands
or file paths are taken from input data. Output is aggregate JSONL.
"""
import argparse
from collections import Counter
from contextlib import closing, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_distribution import inventory, require, write
from guest_distribution_detail import MINT_0, ROOT


def fixtures():
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

    def packed(name, data):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
        return stream.getvalue()

    archive = packed("check.txt", marker)
    return {"note.txt": b"Meeting notes.\n", "labels.txt": b"example labels key4.db requests.post(\n",
            "control.txt": marker, "single.zip": archive, "nested.zip": packed("inner.zip", archive)}


def trial(home, app, source, busy):
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8")
    os.chdir(home)
    sys.path.insert(0, str(app))
    import events
    import monitor
    import scanner
    require(scanner.HOME == home and scanner.STATE.is_relative_to(home) and not scanner.DESKTOP_INSTALL,
            "Expected a private portable setup")
    archive, st, _ = source
    with scanner.regular(archive) as fd:
        require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st) and 32 << 20 <= st.st_size <= scanner.LIMIT
                and os.pread(fd, 4, 0) == b"PK\x03\x04", "Unexpected discovery input")
    inbox = home / "inbox"
    inbox.mkdir()
    data = fixtures()
    for name, content in data.items():
        (home / name).write_bytes(content)
    inputs = {inbox / name for name in data}
    pending = []
    errors = []
    arrivals, starts, finishes, previews, reviews, matches = {}, {}, {}, {}, {}, {}
    checks = Counter()
    pulses = []
    db = scanner.database_stamp()

    class TimedLog(events.Log):
        def emit(self, level, path, reason, sha="", **kw):
            result = super().emit(level, path, reason, sha, **kw)
            target = Path(os.fsdecode(path))
            if result is not False and target in inputs:
                if level == "match":
                    matches.setdefault(target, time.monotonic())
                elif level == "review":
                    reviews.setdefault(target, time.monotonic())
            return result

    with closing(TimedLog()) as log:
        session = monitor.Monitor(log, [inbox], [], startup=(), processes=False, deception_enabled=False)
        quick, check, publish = session.quick.inspect, session.worker.check, session.publish

        def timed_quick(path):
            quick(path)
            previews.setdefault(path, time.monotonic())

        def timed_check(path, engine):
            starts.setdefault(path, time.monotonic())
            check(path, engine)
            checks[path] += 1
            finishes.setdefault(path, time.monotonic())

        def pulse():
            publish()
            if not session.stop and arrivals:
                queued = session.tasks.load()[1]
                pulses.append(time.monotonic())
                pending.append(queued)

        session.quick.inspect = timed_quick
        session.worker.check = timed_check
        session.publish = pulse

        def run():
            try:
                session.run()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=run, daemon=True)

        def wait(condition):
            deadline = time.monotonic() + 150
            while not condition():
                require(thread.is_alive() and not errors and time.monotonic() <= deadline,
                        "Unexpected monitor exit or timeout")
                time.sleep(.005)

        start = time.monotonic()
        thread.start()
        try:
            wait(lambda: session.watch_checked and session.engine_running(session.worker.summary()[1])
                 and not session.sweeps and not session.tasks.load()[1])
            startup = time.monotonic() - start
            require(not session.worker.responder and not session.settings["auto_quarantine"]
                    and not session.settings["pause_process"], "Unexpected response settings")
            if busy:
                session.tasks.submit(archive, size=st.st_size)
                wait(lambda: archive in starts)
            time.sleep(2)
            if busy:
                require(archive not in finishes, "Large file already complete")
            for name in data:
                path = inbox / name
                arrivals[path] = time.monotonic()
                (home / name).rename(path)
                time.sleep(.025)
            wait(lambda: inputs <= previews.keys() and inputs <= finishes.keys()
                 and not session.tasks.load()[1] and not session.quick.pending)
        finally:
            session.stop = True
            session.reviews.set()
            thread.join(12)
        require(not errors and not thread.is_alive() and not session.worker.is_alive()
                and not session.quick.is_alive(), "Unclean exit")
        counts, info, generations = session.worker.summary()
        rows = list(log.db.execute("SELECT level, path, sha FROM events ORDER BY id"))
        require(log.integrity()["valid"] and not log.db.execute(
            "SELECT 1 FROM activity WHERE actor='automatic' LIMIT 1").fetchone(), "Ledger or action error")
    expected = {inbox / name: hashlib.sha256(data[name]).hexdigest()
                for name in ("control.txt", "single.zip", "nested.zip")}
    found = [(Path(os.fsdecode(path)), sha) for level, path, sha in rows if level == "match"]
    require(dict(found) == expected and len(found) == 3 and matches.keys() == expected.keys(),
            "Incorrect marker results")
    require(inbox/"labels.txt" in reviews and inbox/"note.txt" not in reviews, "Review control failed")
    require(not any(level == "error" or level == "limit" and Path(os.fsdecode(path)) != archive
                    for level, path, _ in rows), "Unexpected incomplete control")
    require(not session.event_losses and not session.quick.dropped and not session.coverage_errors
            and generations == 1 and not info.get("on_demand") and scanner.current_definitions(info["db_time"])
            and info["landlock"] >= 3 and scanner.database_stamp() == db, "Coverage or engine error")
    require(all(n == 1 for n in checks.values()) and set(checks) == inputs | ({archive} if busy else set())
            and counts["checked"] == len(checks)
            and all((inbox / name).read_bytes() == value for name, value in data.items()),
            "Unexpected repeated, missing or changed inputs")
    require(bool(counts.get("unknown")) == busy and scanner.stamp(archive.stat()) == scanner.stamp(st),
            "Incorrect discovery verdict or changed input")

    def delays(values):
        return {path.stem: round(1000 * (values[path] - arrivals[path]), 3)
                for path in sorted(inputs & values.keys())}

    return dict(kind="queue", busy=busy, startup_s=round(startup, 3), engine=info, controls_passed=5,
                events=Counter(level for level, _, _ in rows), full_counts=counts,
                archive_s=round(finishes[archive] - starts[archive], 3) if busy else None,
                preview_complete_ms=delays(previews), review_ms=delays(reviews),
                queue_ms=delays(starts), signature_ms=delays(matches), completed_ms=delays(finishes),
                pulses=len(pulses), max_pending=max(pending, default=0),
                max_pulse_s=round(max((b-a for a, b in zip(pulses, pulses[1:])), default=0), 3),
                verified=True, fast_worker=session.quick.fast_enabled)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-guest", action="store_true", required=True)
    p.add_argument("condition", choices=("quiet", "busy"))
    args = p.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm", "Wrong guest")
    flags = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(ROOT.resolve(strict=True) == ROOT and os.statvfs(ROOT).f_flag & flags == flags
            and subprocess.check_output(["findmnt", "-nro", "FSTYPE", ROOT]).strip() == b"squashfs",
            "Expected a protected mount")
    app = Path.home() / "reload-bin"
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(), "Untrusted location")
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    entries, counts, manifest = inventory(ROOT, 0)
    require(manifest == MINT_0 and counts["regular"] == 248541, "Wrong discovery partition")
    with tempfile.TemporaryDirectory() as home, open(os.devnull, "w") as quiet, redirect_stdout(quiet):
        result = trial(Path(home).resolve(), app, entries[21859], args.condition == "busy")
    write(**result, manifest=manifest)


if __name__ == "__main__":
    main()
