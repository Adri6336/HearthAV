# SPDX-License-Identifier: GPL-2.0-only
"""Observe normal overlapping work inside an offline disposable guest, without acting."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack, closing
import json
from pathlib import Path
import select
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

# Children operate only inside a disposable guest's private directory.
# The console child acknowledges work over a pipe and never writes a file.
WORKER = r"""
import random, sqlite3, sys, zipfile
from pathlib import Path
role = sys.argv[1]
data = random.Random(8301).randbytes(8192)
if role == 'save':
    Path('save.db').touch(exist_ok=False)
    db = sqlite3.connect('save.db')
    db.execute('create table saves(turn integer primary key, state blob)')
    db.commit()
elif role == 'editor':
    with open('notes.md', 'x') as f:
        f.write('draft')
print('ready', flush=True)
for message in sys.stdin:
    i = int(message)
    if role == 'save':
        db.execute('insert into saves values (?, ?)', (i, data))
        db.commit()
    elif role == 'editor':
        with open('.revision.tmp', 'x') as f:
            f.write('draft' + str(i))
        Path('.revision.tmp').replace('notes.md')
    elif role == 'archive':
        for n in range(12):
            with zipfile.ZipFile(f'backup-{i}-{n}.zip', 'x', zipfile.ZIP_DEFLATED) as out:
                out.writestr('turn.bin', data)
    print('done', flush=True)
"""


def worker(stack: ExitStack, docs: Path, role: str):
    proc = subprocess.Popen([sys.executable, "-IB", "-c", WORKER, role], cwd=docs,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    stack.callback(proc.stdin.close)
    stack.callback(proc.stdout.close)
    stack.callback(proc.wait, timeout=4)
    stack.callback(proc.kill)
    if not select.select([proc.stdout], [], [], 10)[0] or proc.stdout.readline() != "ready\n":
        raise RuntimeError(f"{role} did not start")
    return proc


def cycle(workers, i):
    """Run one tick and bound the wait for an interrupted child."""
    start = time.perf_counter_ns()
    for proc in workers.values():
        proc.stdin.write(f"{i}\n")
        proc.stdin.flush()
    for role, proc in workers.items():
        if not select.select([proc.stdout], [], [], 10)[0] or proc.stdout.readline() != "done\n":
            raise RuntimeError(f"{role} failed to finish cycle {i}")
    return (time.perf_counter_ns() - start) / 1e6


def check_outputs(docs, ticks, archives):
    """Verify every saved payload after the timed section."""
    import random
    import zipfile

    expected = random.Random(8301).randbytes(8192)
    if len(list(docs.glob("backup-*.zip"))) != (12 * ticks if archives else 0):
        raise RuntimeError("archive output count changed")
    if archives:
        for i in range(ticks):
            for n in range(12):
                with zipfile.ZipFile(docs / f"backup-{i}-{n}.zip") as archive:
                    if archive.read("turn.bin") != expected:
                        raise RuntimeError("archive data changed")
    if (docs / "notes.md").read_text() != f"draft{ticks - 1}":
        raise RuntimeError("editor did not complete")
    with closing(sqlite3.connect(f"{(docs / 'save.db').as_uri()}?mode=ro", uri=True)) as db:
        rows = db.execute("select turn, state from saves order by turn").fetchall()
        if rows != [(i, expected) for i in range(ticks)]:
            raise RuntimeError("game save data changed")


def trial(archives: bool, ticks: int, seconds: float):
    # The systemd guest also uses the workers. Only this paired experiment
    # imports the source tree and drives the monitor manually.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
    import _paths  # noqa: F401
    import behavior
    from hearth_immune_ml import LiquidImmuneSentinel
    from hearth_immune_shadow import ShadowJournal
    import monitor

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        docs = root / "Documents"
        docs.mkdir()
        roles = ["save", "editor", "console", "archive" if archives else "standby"]
        workers = {role: worker(stack, docs, role) for role in roles}
        actors = {behavior.process_identity(f"/proc/{p.pid}", str(p.pid)): role
                  for role, p in workers.items()}
        journal = ShadowJournal(root / "shadow", root / "vault", [docs])
        if hasattr(journal, "close"):
            stack.callback(journal.close)
        journal.snapshot_existing_baseline(docs, capture_files=True)
        model = LiquidImmuneSentinel()
        samples = {role: Counter() for role in roles}
        reviews = Counter()

        def record(level, *_args, **_kwargs):
            reviews[level] += 1

        def receive(identity, lineage, features, dt, clean):
            result = model.observe(lineage, features, dt, is_benign_hint=clean, allow_adapt=False)
            counts = samples[actors[identity]]
            counts["samples"] += 1
            counts["burst"] += int(any(features[12:14]))
            counts["entropy"] += int(features[13] > 0)
            counts["recommendations"] += int(result.recommended_level > 0)
            counts["M2"] += int(result.recommended_level == 2)

        # Retain the normal mapping, memory, file, context and model paths.
        # Only the four fixtures participate. No action engine is constructed.
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.watches, mon.roots, mon.reset_at = behavior.Watches(), (), None
        stack.callback(mon.watches.close)
        mon.watches.add(docs, docs)
        mon.burst, mon.processes = behavior.Changes(record), behavior.Processes(record, ())
        mon.immune = SimpleNamespace(shadow=journal, protected_roots=(docs,))
        mon._observe_immune_telemetry, mon._observe_immune_pre_write = receive, None
        mon.deception, mon.startup = None, None
        monitor._bind_immune_observer(mon, True)
        for _ in range(2):
            mon.processes.inspect_mappings(set(actors))
        for counts in samples.values():
            counts.clear()
        reviews.clear()
        cpu, elapsed, work = [], [], []
        for i in range(ticks):
            time.sleep(seconds)
            work.append(cycle(workers, i))
            start, cpu_start = time.perf_counter_ns(), time.process_time_ns()
            mon.handle()
            mon.processes.inspect_mappings(set(actors))
            cpu.append((time.process_time_ns() - cpu_start) / 1e6)
            elapsed.append((time.perf_counter_ns() - start) / 1e6)
        if any(counts["samples"] != ticks for counts in samples.values()):
            raise RuntimeError(f"missing process samples: {samples}")
        if mon.reset_at is not None or not getattr(mon.watches, "drained", True):
            raise RuntimeError("incomplete event coverage")
        check_outputs(docs, ticks, archives)
        return {
            "observations": samples, "alerts": reviews, "ticks": ticks, "seconds": seconds,
            "monitor_cpu_ms_median": round(statistics.median(cpu), 3),
            "monitor_wall_ms_median": round(statistics.median(elapsed), 3),
            "worker_wall_ms_median": round(statistics.median(work), 3),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ticks", type=int, default=12)
    parser.add_argument("--interval", type=float, default=3.0)
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    if not (1 <= args.ticks <= 60 and 0.05 <= args.interval <= 10):
        parser.error("use 1 to 60 ticks with intervals of 0.05 to 10 seconds")
    cases = ("ordinary", "backups")
    for name in reversed(cases) if args.reverse else cases:
        print(json.dumps({name: trial(name == "backups", args.ticks, args.interval)}, sort_keys=True),
              flush=True)
