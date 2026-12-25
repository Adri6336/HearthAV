#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise ordinary monitor lifecycle in the dedicated disconnected Fedora VM.

Run beside guest_reload.py in a private mount namespace overlaying read-only
copies of the guest's own databases. At the swap_ready signal, the fixture
controller overlays byte-identical copies having fresh inodes at the same path.
The test takes no user files, excludes other watch sources, and uses a fresh
home. All checks run as the guest's ordinary unprivileged account.
"""
import argparse
from collections import Counter
from contextlib import closing, redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from guest_reload import DATABASE, MARKER, archive, digest, fingerprint, require

COUNT = 2400


def create(log, root):
    import monitor
    return monitor.Monitor(log, [root], [], startup=(), processes=False, deception_enabled=False)


def history(log):
    import ledger
    with log.lock, log.db:
        log.db.execute("BEGIN")
        page = ledger.page(log.db, 0, 100)
        require(page["integrity"]["valid"] and not page["has_more"], "Unexpected activity")
    return page["activity"]


def rows(log, name):
    return [r["data"] for r in history(log) if r["action"] == name]


def snapshot(log, status):
    require(status["phase"] == "Stopped" and not status["pid"], "Stop not published")
    want = dict(checked=0, pending=status["pending"], enumerating=int(status["enumerating"]),
                watch_errors=status["coverage_errors"])
    want.update(status["counts"])
    data = {k: v for k, v in rows(log, "monitor_stopped")[-1].items() if k != "policy"}
    require(data == want and all(type(n) is int for n in data.values()), "Stop snapshot mismatch")
    return data


def trial(home, reporter, style):
    import events
    import scanner
    require(scanner.HOME == home and scanner.STATE.is_relative_to(home) and
            scanner.database_directory() == DATABASE, "Wrong test home or database")
    root = home / "arrivals"
    root.mkdir()
    before = fingerprint()
    notes = {f"note{i}.txt": f"Meeting {i}, Tuesday at noon.\n".encode() for i in range(COUNT)}
    for name, data in notes.items():
        (root / name).write_bytes(data)
    denied = root / "note0.txt"
    denied.chmod(0)
    status_file = scanner.STATE / "status.json"

    def status():
        try:
            return json.loads(status_file.read_bytes())
        except FileNotFoundError:
            return {}

    # Stop the first instance via its real handler after it publishes work.
    proc = subprocess.Popen([sys.executable, "-IBS", __file__, "--disposable-guest", "--initial"],
                            stdout=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 30
        while True:
            sampled = status()
            if sampled.get("pid") == proc.pid and sampled["pending"] and sampled["enumerating"]:
                break
            require(proc.poll() is None and time.monotonic() < until, "No queued walk")
            time.sleep(.001)
        proc.send_signal(signal.SIGTERM)
        require(proc.wait(timeout=20) == 0, "First process failed")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    initial = status()
    with closing(events.Log(desktop=False)) as log:
        previous = snapshot(log, initial)
        reporter("early_stop", snapshot=previous, observed_pending=sampled["pending"])
        require(previous["pending"] > 0 and previous["enumerating"] and
                not rows(log, "queue_drained"), "Expected unfinished walk")
        service = create(log, root)
        worker = service.worker
        checks, failures = [], []
        inspect = worker.check

        def traced(path, engine):
            gen = worker.summary()[2]
            inspect(path, engine)
            checks.append((gen, path.name))

        worker.check = traced

        def run():
            try:
                service.run()
            except BaseException as error:
                failures.append(error)

        def wait(test, label, timeout=30):
            until = time.monotonic() + timeout
            while not test():
                if failures:
                    raise failures[0]
                if not thread.is_alive() or time.monotonic() >= until:
                    reporter("timeout", stage=label, counts=worker.summary()[0], pending=service.tasks.load()[1],
                             generation=worker.summary()[2], phase=worker.phase, watches=service.coverage_errors)
                    raise RuntimeError(label)
                time.sleep(.01)

        def idle():
            return not service.sweeps and not service.tasks.load()[1] and not service.quick.pending

        def stable_walk(since):
            return (service.last_full > since and service.watch_checked and idle() and
                    status().get("last_drained") == service.last_full and not status()["pending"])

        def count(name):
            return sum(item == name for _, item in checks)

        def arrival(name, content):
            path = home / name
            with path.open("xb") as output:
                output.write(content)
            path.rename(root / name)

        def save_edits(path, series):
            for n in range(12):
                path.write_text(f"Schedule {series}, revision {n}.\n")
                if style == "settled":
                    wait(lambda: worker.cached(path, scanner.stamp(path.stat())) and idle(), "Settled edit")


        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            wait(lambda: stable_walk(0), "Initial recheck", 180)
            counts, info, generation = worker.summary()
            require(info["landlock"] >= 4 and scanner.current_definitions(info["db_time"]) and
                    generation == 1, "Expected a current sandboxed engine")
            require({n for g, n in checks if g == 1} == notes.keys() and len(checks) == COUNT and
                    counts["checked"] == COUNT - 1 and counts["unknown"] == counts["unchecked"] == 1,
                    "Unexpected initial counters")
            baseline = service.last_full
            reporter("restarted", engine=info, counts=counts, checked_paths=len(checks))
            denied.chmod(0o600)
            wait(lambda: count(denied.name) >= 2 and idle(), "Permission repair")
            edited = root / "revision.txt"
            save_edits(edited, 1)
            arrival("first.txt", MARKER)
            wait(lambda: count(edited.name) and count("first.txt") and idle(), "Repeated revisions")
            wait(lambda: all(worker.cached(p, scanner.stamp(p.stat())) for p in (denied, edited)) and idle(),
                 "Final version of both notes")
            completed = time.time()
            wait(lambda: status()["updated"] >= completed and not status()["pending"], "Live publication")
            require(status()["last_drained"] == baseline and len(rows(log, "queue_drained")) == 1,
                    "Live-only saves changed scheduled checkpoint")
            reporter("edits", saves=12, checks=count(edited.name), counts=worker.summary()[0],
                     checkpoint_unchanged=True)
            retained = home / "prior"
            root.rename(retained)
            root.mkdir()
            arrival("new.txt", b"Workshop notes.\n")
            wait(lambda: service.coverage_errors and service.reset_at is not None, "Watch gap", 5)
            require(not service.watch_checked, "Watch remained current")
            reporter("gap", watch_errors=service.coverage_errors)
            wait(lambda: stable_walk(baseline) and count("new.txt"), "Root recovery")
            require(not service.coverage_errors and len(rows(log, "queue_drained")) == 2, "Root not restored")
            checkpoint = service.last_full
            stamp = scanner.database_stamp()
            reporter("swap_ready", restored=True)
            wait(lambda: scanner.database_stamp() != stamp, "No overlay")
            changed = time.monotonic()
            save_edits(root / "progress.txt", 2)
            wait(lambda: worker.phase == "Loading signatures", "No reload", 40)
            loading = time.monotonic()
            require(worker.summary()[2] == 1, "Old generation expected while loading")
            arrival("second.zip", archive(MARKER))
            arrival("plain.txt", b"Weekend shopping list.\n")
            require(fingerprint() == before, "Different definition bytes")
            wait(lambda: worker.summary()[2] == 2 and stable_walk(checkpoint), "Generation recovery", 180)
            current = {name for g, name in checks if g == 2}
            require(all(worker.cached(p, scanner.stamp(p.stat())) for p in root.iterdir()), "Unverified revision")
            require(current == {p.name for p in root.iterdir()} and len(rows(log, "queue_drained")) == 3
                    and len(rows(log, "engine_loaded")) == 2, "Reload incomplete")
            require(not worker.request_id and worker.responder is None and not service.event_losses
                    and not service.quick.dropped and not service.coverage_errors and
                    not status()["protections"]["auto_quarantine"] and not status()["protections"]["pause_process"],
                    "Unexpected coverage or action")
            reporter("reloaded", detected_s=round(loading-changed, 3), through_checkpoint_s=round(
                time.monotonic()-changed, 3), checks=sum(g == 2 for g, _ in checks), distinct=len(current))
        finally:
            service.stop = True
            service.reviews.set()
            thread.join(timeout=15)
        require(not failures and not thread.is_alive() and not worker.is_alive() and
                not service.quick.is_alive(), "Shutdown incomplete")
        final = snapshot(log, status())
        require(len(rows(log, "monitor_stopped")) == 2 and len(rows(log, "monitor_started")) == 2 and
                {k: v for k, v in rows(log, "monitor_stopped")[0].items() if k != "policy"} == previous,
                "Previous stop changed")
        records = list(log.db.execute("SELECT level,path,reason,sha FROM events ORDER BY id"))
        actual = [(Path(os.fsdecode(p)).name, sha) for level, p, reason, sha in records
                  if level == "match" and "eicar" in reason.lower()]
        levels = Counter(level for level, *_ in records)
        errors = [Path(os.fsdecode(p)).name for level, p, *_ in records if level == "error"]
        diagnostics = [(Path(os.fsdecode(p)).name, reason) for level, p, reason, _ in records if level == "error"]
        reporter("final", counts=final, ledger=levels, checks=len(checks), diagnostics=diagnostics,
                 stable_revisions=True)
        changes = [(name, msg) for name, msg in diagnostics if name in ("progress.txt", "revision.txt")]
        require(all(msg == "File changed during inspection. Rescan required." for _, msg in changes)
                and (style == "burst" or not changes), "Unexplained diagnostic")
        require(levels["match"] == 2 and not levels["limit"] and len(errors) == 2 + len(changes) and
                [n for n in errors if n in (denied.name, root.name)] == [denied.name, root.name] and actual == [
                    ("first.txt", digest(retained / "first.txt")), ("second.zip", digest(root / "second.zip"))],
                "Unexpected evidence")
        notes.update({"first.txt": MARKER, "revision.txt": b"Schedule 1, revision 11.\n"})
        live = {"new.txt": b"Workshop notes.\n", "progress.txt": b"Schedule 2, revision 11.\n",
                "second.zip": archive(MARKER), "plain.txt": b"Weekend shopping list.\n"}
        for folder, items in ((retained, notes), (root, live)):
            require({p.name for p in folder.iterdir()} == items.keys() and
                    all((folder / name).read_bytes() == value for name, value in items.items()), "Input changed")
        require(fingerprint() == before and log.integrity()["valid"], "Integrity mismatch")
        reporter("end", files=len(notes)+len(live), databases=before, intact=True, valid=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--initial", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--style", choices=["burst", "settled"], default="burst")
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-storageqa" and
            subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm" and
            subprocess.check_output(["getenforce"]).strip() == b"Enforcing", "Wrong test guest")
    app = HERE / "arrival-v1/local"
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(), "Unexpected build")
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    sys.path.insert(0, str(app))
    fingerprint()
    if args.initial:
        base = Path.home()
        require(base == Path.cwd() and base.parent == Path("/tmp") and base.name.startswith("hearth-arrivals-")
                and base.stat().st_uid == os.getuid() and base.stat().st_mode & 0o777 == 0o700
                and (base / "arrivals").is_dir(), "Missing private test root")
        import events
        with closing(events.Log(desktop=False)) as log:
            create(log, base / "arrivals").run(install_stop_handlers=True)
        return

    stream = sys.stdout
    started = time.monotonic()

    def report(stage, **fields):
        print(json.dumps(dict(stage=stage, at_s=round(time.monotonic() - started, 3),
                              **fields), sort_keys=True, separators=(",", ":")), file=stream, flush=True)

    report("start", style=args.style, manifest=digest(app / "SHA256SUMS"), kernel=os.uname().release,
           driver=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), selinux="Enforcing")
    with tempfile.TemporaryDirectory(prefix="hearth-arrivals-", dir="/tmp") as work, open(os.devnull, "w") as sink:
        os.environ.clear()
        os.environ.update(HOME=work, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(work)
        with redirect_stdout(sink):
            trial(Path(work), report, args.style)


if __name__ == "__main__":
    main()
