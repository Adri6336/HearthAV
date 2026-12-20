#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Test delayed live scheduling in a disposable KVM guest, as the ordinary user.

Use separate transient user services with MemoryMax=1536M and 2688M.
The primary is paused by the test just before inspecting a generated note.
Only the private queue, actual background engine and private log are used.
The independent backlog test measures a real busy archive and live watches.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_channels import fixture, require
from audit_worker_memory import snapshot


def counters(folder):
    data = (folder / "memory.events").read_text().splitlines()
    return {name: int(count) for name, count in (line.split() for line in data)}


def trial(home, folder, limit):
    import events
    import monitor
    import scanner

    require(scanner.HOME == home and scanner.STATE.is_relative_to(home) and not scanner.DESKTOP_INSTALL,
            "Unexpected installation")
    headroom = monitor.response.headroom()
    require(0 < headroom <= limit, "Missing or inconsistent headroom")
    before = counters(folder)
    initial = scanner.database_stamp()
    blocked = home / "agenda"
    blocked.write_text("Ordinary meeting agenda.\n")
    fixtures = [fixture(home, positive, depth) for depth in range(3) for positive in (0, 1)]
    expected = {os.fsencode(path): hashlib.sha256(data).hexdigest()
                for path, data in fixtures[1::2]}
    tasks = monitor.Queue()
    waiting, resume = threading.Event(), threading.Event()
    complete, assigned, entered = {}, {}, {}
    child = []
    with closing(events.Log(desktop=False)) as log:
        worker = monitor.Scans(tasks, log.emit)
        check = worker.check

        def waiting_check(path, engine):
            if path == blocked:
                child.append(engine.proc)
                waiting.set()
                require(resume.wait(10), "Delayed release")
            else:
                entered[path] = time.monotonic()
                assigned[path] = bool(getattr(engine, "small_only", False))
            check(path, engine)
            complete[path] = time.monotonic()

        worker.check = waiting_check
        tasks.submit(blocked)
        starting = time.monotonic()
        worker.start()

        def until(done, seconds):
            end = time.monotonic() + seconds
            while not done():
                require(worker.is_alive() and not worker.fatal and time.monotonic() <= end,
                        "Startup or scheduling failure")
                time.sleep(.005)

        try:
            until(waiting.is_set, 130)
            load_s = time.monotonic() - starting
            remaining = monitor.response.headroom()
            ready = snapshot(child[0])
            info = worker.summary()[1]
            active = info.get("live_channel") is True
            require(active == (headroom >= 2 * monitor.LIVE_HEADROOM), "Unexpected worker configuration")
            concurrent = active and remaining >= monitor.LIVE_HEADROOM
            due_at = tasks.ready_at
            arrivals = {}
            for path, data in fixtures:
                arrivals[path] = time.monotonic()
                tasks.submit(path, True, len(data))
            if concurrent:
                until(lambda: len(complete) == len(fixtures), 3)
                require(min(entered.values()) >= due_at and all(assigned.values()),
                        "Wrong delay or live assignment")
            else:
                time.sleep(1)
                require(not entered and tasks.load() == (0, 7), "Work moved during pressure")
            resume.set()
            until(lambda: tasks.load() == (0, 0), 10)
            final = snapshot(child[0])
        finally:
            resume.set()
            tasks.finish()
            worker.join(6)
        require(len(child) == 1 and child[0].returncode == 0 and not worker.is_alive()
                and not worker.fatal and not worker.responder and not worker.request_id, "Worker lifecycle error")
        counts, now, generations = worker.summary()
        require(counts == {"checked": 7, "match": 3} and not tasks.take_drops()
                and now == info and generations == 1 and scanner.database_stamp() == initial
                and scanner.current_definitions(info["db_time"]) and info["landlock"] >= 3, "Coverage error")
        rows = list(log.db.execute("SELECT level,path,sha FROM events"))
        require(log.integrity()["valid"] and len(rows) == 3 and
                {p: sha for level, p, sha in rows if level == "match"} == expected, "Evidence error")
    elapsed = [round((complete[path] - arrivals[path])*1000, 3) for path, _ in fixtures]
    require(len(assigned) == len(fixtures) and all(used == concurrent for used in assigned.values())
            and all(path.read_bytes() == data for path, data in fixtures), "Assignment or content changed")
    after = counters(folder)
    require(after["oom"] == before["oom"] and after["oom_kill"] == before["oom_kill"], "Memory pressure")
    return dict(limit_mib=limit >> 20, before_mib=headroom >> 20, loaded_mib=remaining >> 20,
                active=active, concurrent=concurrent, load_s=round(load_s, 4), ready=ready, final=final,
                controls_passed=len(fixtures), checked=7, verified=True, engine=info, elapsed_ms=elapsed,
                memory_events={k: after[k]-v for k, v in before.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    app = args.build
    host = os.uname().nodename
    require(os.getuid() == os.geteuid() != 0 and host in {
        "hearth-storageqa", "hearth-suseefi", "hearth-arch", "hearth-rescueqa", "hearth-debian",
        "hearth-fedora", "hearth-ubuntu", "hearth-jammy", "hearth-resolute"}
        and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm", "Wrong guest")
    require(app.is_absolute() and app.resolve(strict=True) == app and app.is_relative_to(Path.home())
            and app.stat().st_uid == os.getuid(), "Wrong build directory")
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    group = next(line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::/"))
    folder = Path("/sys/fs/cgroup") / Path(group).relative_to("/")
    limit = int((folder / "memory.max").read_text())
    require(limit in {1536 << 20, 2688 << 20}, "Expected a transient service memory limit")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ.clear()
        os.environ.update(HOME=tmp, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        sys.path.insert(0, str(app))
        result = trial(Path(tmp), folder, limit)
    print(json.dumps(dict(result, host=host, kernel=os.uname().release, python=sys.version.split()[0],
                          software=hashlib.sha256((app / "SHA256SUMS").read_bytes()).hexdigest()),
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
