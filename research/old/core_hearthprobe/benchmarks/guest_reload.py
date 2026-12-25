#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Observe two normal database reloads in a disconnected disposable VM.

Run as the ordinary tester in the VM's private mount namespace. The external
fixture controller overlays the same three official databases at t=420 and
t=765 s, always with fresh inodes and a read-only bind mount. No edits to
definitions. The two arms can run together. Allow 20 minutes.
"""
import argparse
from collections import Counter
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

DATABASE = Path("/var/lib/clamav")
MARKER = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
          b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
BUILDS = {"original": "reload-old", "candidate": "reload-bin", "shorter-poll": "reload-rapid"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as data:
        for block in iter(lambda: data.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def fingerprint():
    require(os.statvfs(DATABASE).f_flag & os.ST_RDONLY, "Expected read-only test definitions")
    return {name: digest(DATABASE / (name + ".cvd")) for name in ("main", "daily", "bytecode")}


def archive(data):
    temp = io.BytesIO()
    with zipfile.ZipFile(temp, "w") as z:
        z.writestr(zipfile.ZipInfo("item"), data, compress_type=zipfile.ZIP_DEFLATED)
    return temp.getvalue()


def trial(home, arm, stream):
    import events
    import monitor
    import scanner
    require(scanner.HOME == home and scanner.STATE.is_relative_to(home) and
            scanner.database_directory() == DATABASE, "Wrong scanner environment")
    before = fingerprint()
    inbox = home / "inbox"
    inbox.mkdir()
    all_files, expected, arrived, matches = {}, {}, {}, {}
    observed = Counter()
    checks, failures = [], []
    pending = 0
    start = time.monotonic()

    def report(kind, **fields):
        print(json.dumps(dict(arm=arm, kind=kind, at_s=round(time.monotonic() - start, 3),
                              **fields), sort_keys=True, separators=(",", ":")), file=stream, flush=True)

    def publish(batch):
        for i, data in enumerate((b"Workshop notes.\n", MARKER, archive(MARKER), archive(archive(MARKER)))):
            name = f"batch{batch}-{i}" + (".txt" if i < 2 else ".zip")
            path = home / name
            path.write_bytes(data)
            all_files[name] = digest(path)
            if i:
                expected[name] = all_files[name]
            arrived[name] = time.monotonic()
            path.rename(inbox / name)

    class Log(events.Log):
        def emit(self, level, path, reason, sha="", **kwargs):
            saved = super().emit(level, path, reason, sha, **kwargs)
            if level == "match" and saved is not False:
                require("eicar" in reason.lower(), "Unexpected positive")
                matches.setdefault(Path(path).name, time.monotonic())
            return saved

    with closing(Log(desktop=False)) as log:
        session = monitor.Monitor(log, [inbox], [], startup=(), processes=False, deception_enabled=False)
        worker = session.worker
        check = worker.check

        def trace(path, engine):
            generation = worker.summary()[2]
            check(path, engine)
            checks.append((generation, path.name))

        worker.check = trace

        def run():
            try:
                session.run()
            except BaseException as exc:
                failures.append(exc)

        def wait_for(test, seconds):
            nonlocal pending
            until = time.monotonic() + seconds
            while not test():
                if failures:
                    raise failures[0]
                require(thread.is_alive() and time.monotonic() < until, "Monitor exited or timed out")
                pending = max(pending, session.tasks.load()[1])
                time.sleep(.025)

        def drained(generation):
            return (not session.sweeps and not session.tasks.load()[1] and not session.quick.pending
                    and {name for g, name in checks if g == generation} == all_files.keys())

        def sample_status():
            data = json.loads((scanner.STATE / "status.json").read_bytes())
            require(not data["protections"]["auto_quarantine"] and not data["protections"]["pause_process"],
                    "Expected alert-only mode")
            return data

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            wait_for(lambda: session.watch_checked and worker.phase == "Monitoring"
                     and worker.summary()[2] == 1 and not session.sweeps, 160)
            ready = time.monotonic()
            first = worker.summary()[1]
            require(first["landlock"] >= 3 and scanner.current_definitions(first["db_time"]),
                    "No ready, current scanner")
            stamp = scanner.database_stamp()
            publish(1)
            wait_for(lambda: drained(1), 30)
            report("first", scanner=first, definitions=before, checked=len(checks))
            # Wait past an entire production poll with unchanged inodes.
            wait_for(lambda: time.monotonic() - ready > 310, 320)
            require(stamp == scanner.database_stamp() and worker.summary()[2] == 1
                    and len(checks) == 4 and worker.phase == "Monitoring", "Unchanged control failed")
            report("unchanged", learning_paused=sample_status()["learning_paused"])
            for gen in (2, 3):
                wait_for(lambda: scanner.database_stamp() != stamp, 380)
                changed = time.monotonic()
                stamp = scanner.database_stamp()
                require(fingerprint() == before, "Definition bytes changed")
                report("replacement", generation=gen)
                wait_for(lambda: worker.phase == "Loading signatures", 320)
                loading = time.monotonic()
                require(worker.summary()[2] == gen - 1, "Skipped generation")
                time.sleep(.1)
                publish(gen)
                observed.clear()
                pending = 0
                previous = None
                while worker.phase == "Loading signatures":
                    data = sample_status()
                    if data["updated"] != previous and data["phase"] == "Loading signatures" and data.get("engine"):
                        # Count status publications, independent of the driver poll frequency.
                        observed["loaded_fields_during_restart"] += 1
                        observed["paused_during_restart"] += int(data["learning_paused"] is True)
                    previous = data["updated"]
                    pending = max(pending, session.tasks.load()[1])
                    require(time.monotonic() - loading < 160 and thread.is_alive(), "Reload failed")
                    time.sleep(.05)
                reloaded = time.monotonic()
                require(worker.summary()[1:] == (first, gen), "Engine identity or generation changed")
                wait_for(lambda: drained(gen), 45)
                hit = max(matches[p] - arrived[p] for p in expected if p.startswith(f"batch{gen}-"))
                require(matches.keys() == expected.keys(), "Unexpected or missing control match")
                report("reloaded", generation=gen, detection_s=round(loading - changed, 3),
                       loading_s=round(reloaded - loading, 3), max_pending=pending, status=observed,
                       slowest_match_s=round(hit, 3), checks=sum(g == gen for g, _ in checks),
                       distinct=len({name for g, name in checks if g == gen}))
            publish(4)
            wait_for(lambda: drained(3), 45)
            wait_for(lambda: sample_status()["phase"] == "Monitoring", 10)
            require(not session.event_losses and not session.quick.dropped and not session.coverage_errors
                    and not worker.request_id and worker.responder is None, "Coverage or action failure")
        finally:
            session.stop = True
            session.reviews.set()
            thread.join(timeout=12)
        require(not failures and not thread.is_alive() and not worker.is_alive()
                and not session.quick.is_alive(), "Monitor failed to close")
        rows = list(log.db.execute("SELECT level,path,sha FROM events ORDER BY id"))
        recorded = {Path(os.fsdecode(p)).name: sha for kind, p, sha in rows if kind == "match"}
        require(recorded == expected and matches.keys() == expected.keys() and
                sum(k == "match" for k, *_ in rows) == len(expected) and log.integrity()["valid"] and
                not any(k in ("limit", "error") for k, *_ in rows), "Ledger mismatch")
        require(all(digest(inbox / name) == sha for name, sha in all_files.items())
                and before == fingerprint(), "Input changed")
        report("end", files=len(all_files), checks=len(checks), ledger=Counter(k for k, *_ in rows),
               positives=len(matches), counts=worker.summary()[0], intact=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("arm", choices=BUILDS)
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Dedicated unprivileged guest required")
    app = Path.home() / BUILDS[args.arm]
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(), "Bad build")
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    with tempfile.TemporaryDirectory() as work, open(os.devnull, "w") as sink:
        stream = sys.stdout
        os.environ.clear()
        os.environ.update(HOME=work, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(work)
        sys.path.insert(0, str(app))
        with redirect_stdout(sink):
            trial(Path(work), args.arm, stream)


if __name__ == "__main__":
    main()
