#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded replay of power reads, schedule decisions and benign file checks.

Supply files are synthetic. No system monitor, process inspection, worker
thread, notification, signature engine or device access is needed.
"""
import argparse
from contextlib import ExitStack
from fractions import Fraction
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

TRIALS = 6
REFRESHES = 100


def require(test):
    if not test:
        raise ValueError("Unexpected scheduling or inspection result")


class Probe:
    def __init__(self):
        self.eligible = self.checks = self.capacity = 0
        self.pending = {}

    def rapid(self, now, enabled):
        self.eligible += int(enabled)

    def check(self):
        self.checks += 1
        self.capacity += self.batch
        return 0


class Source:
    def __init__(self, root, reader):
        self.root = root
        self.reader = reader
        self.reads = 0
        (root / "AC").mkdir()
        self.cell = root / "BAT0"
        self.cell.mkdir()
        (self.cell / "scope").write_bytes(b"System\n")

    def choose(self, state):
        (self.cell / "status").write_bytes(b"Discharging\n" if state == "battery" else b"Full\n")
        mouse = self.root / "Mouse"
        mouse.mkdir(exist_ok=True)
        (mouse / "scope").write_bytes(b"Device\n")
        (mouse / "status").write_bytes(b"Discharging\n" if state == "peripheral" else b"Full\n")

    def __call__(self):
        self.reads += 1
        return self.reader(self.root)


def schedule(monitor, home):
    p = monitor.preferences
    source = Source(home, p.battery)
    settings = p.DEFAULTS.copy()
    cases = (("adaptive", "ac"), ("adaptive", "battery"), ("adaptive", "peripheral"),
             ("performance", "battery"), ("economy", "ac"))
    result = {}
    with ExitStack() as stack:
        enter = stack.enter_context
        enter(patch.object(monitor.bh, "Watches", lambda: SimpleNamespace(paths={})))
        enter(patch.object(monitor.bh, "_startup_snapshot", lambda: {}))
        enter(patch.object(p, "snapshot", lambda log: ({"valid": True}, settings)))
        enter(patch.object(p, "battery", source))
        session = monitor.Monitor(None, roots=[], bulk=[], startup=(), processes=False,
                                  deception_enabled=False)
        for trial in range(TRIALS):
            for choice, signal in (cases if not trial % 2 else reversed(cases)):
                key = choice + "_" + signal
                settings = p.validate(dict(energy=choice))
                source.choose(signal)
                session.processes = probe = Probe()
                session.configure()
                source.reads = 0
                start = time.process_time_ns()
                for _ in range(REFRESHES):
                    session.configure()
                elapsed = time.process_time_ns() - start
                session.process_at = 0
                for tick in range(150):
                    session.sample_processes(Fraction(2*tick, 5))
                row = dict(economy=session.power["economy"], source_reads=source.reads,
                           scheduled=probe.checks, rapid_eligible=probe.eligible,
                           mapping_capacity=probe.capacity)
                rows = result.setdefault(key, dict(**row, cpu_ms=[]))
                require(all(rows[k] == v for k, v in row.items()))
                rows["cpu_ms"].append(round(elapsed/1e6, 3))
    return result


class Reader:
    def __init__(self):
        self.calls = 0

    def scan(self, fd):
        self.calls += 1
        require(os.pread(fd, len(self.data)+1, 0) == self.data)


def files(monitor, documents, mode):
    p = monitor.preferences
    tasks = monitor.Queue()
    alerts = []
    worker = monitor.Scans(tasks, lambda *args: alerts.append(args))
    worker.profile = monitor.adaptive.Baseline()
    settings = p.validate(dict(energy=mode))
    power = p.schedule(settings, False)
    worker.configure(settings, power["economy"])
    reader = Reader()
    live = list(documents)[2::4]
    for path, data in documents.items():
        tasks.submit(path, size=len(data))
    for path in live:
        tasks.submit(path, live=True)
    expected = live + [path for path in documents if path not in live]
    cpu = 0
    waits = 0
    for i, name in enumerate(expected):
        path = tasks.next()
        require(path == name)
        reader.data = documents[path]
        start = time.process_time_ns()
        worker.check(path, reader)
        cpu += time.process_time_ns() - start
        if worker.economy and not tasks.live and i+1 < len(expected):
            waits += 1
    require(worker.summary()[0] == {"checked": len(documents)})
    require(not alerts and reader.calls == len(documents) and not tasks.dropped)
    # Changing only the energy setting should retain every completed file.
    other = p.validate(dict(energy="economy" if mode == "performance" else "performance"))
    worker.configure(other, p.schedule(other, False)["economy"])
    require(all(worker.cached(path, monitor.stamp(path.stat())) for path in documents))
    return dict(checked=reader.calls, live_first=len(live), retained=len(worker.cache),
                modeled_inter_file_waits=waits, cpu_ms=round(cpu/1e6, 3))


def replay(monitor, home):
    queue = monitor.Queue()
    queue.submit("Long catalogue", size=2*1024**2)
    queue.submit("Small note", size=512)
    queue.submit("Edited agenda", live=True)
    require([queue.next() for _ in range(3)] == ["Edited agenda", "Small note", "Long catalogue"])
    notes = {}
    for i in range(24):
        path = home / f"Meeting {i+1}.txt"
        data = (f"Library meeting {i+1}\n" +
                "".join(f"Week {j+1}. Set out {j+i+2} chairs for the reading group.\n"
                        for j in range(1+i))).encode()
        path.write_bytes(data)
        notes[path] = data
    result = {}
    modes = ("performance", "economy")
    files(monitor, notes, "performance")  # Separate warm-up, excluded from timings.
    for trial in range(TRIALS):
        for mode in (modes if not trial % 2 else reversed(modes)):
            row = files(monitor, notes, mode)
            cpu = row.pop("cpu_ms")
            entry = result.setdefault(mode, dict(**row, cpu_ms=[]))
            require(all(entry[k] == v for k, v in row.items()))
            entry["cpu_ms"].append(cpu)
    return dict(bytes=sum(map(len, notes.values())), **result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2] / "HearthAV")
    source = parser.parse_args().source.resolve(strict=True)
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Run as an ordinary unprivileged user.")
    require((source / "monitor.py").is_file() and source != Path("/usr/lib/hearthav"))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="energy-") as folder:
        home = Path(folder).resolve()
        os.environ.update(HOME=str(home), HEARTHAV_BOOT="0", XDG_CONFIG_HOME=str(home),
                          XDG_CACHE_HOME=str(home), XDG_STATE_HOME=str(home))
        sys.path.insert(0, str(source))
        import monitor
        require(monitor.preferences.scanner.HOME == home)
        result = dict(python=sys.version.split()[0], trials=TRIALS, refreshes=REFRESHES,
                      schedule=schedule(monitor, home), files=replay(monitor, home))
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
