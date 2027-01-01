#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Pair real inotify, open-descriptor and I/O samples with inert model evaluation."""
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
import _paths  # noqa: F401
import behavior as bh
from hearth_immune_shadow import ShadowJournal
from test_writer_attribution import Replay

# Children work only on existing files named by this driver. They report
# readiness before saving, then stay alive for the second process sample.
_EDITOR = """
import os, sys
from pathlib import Path
extra = [open(os.devnull, 'rb') for _ in range(int(sys.argv[1]))]
case = sys.argv[2]
files = [open(p, 'r+b') for p in sys.argv[3:]]
print('ready', flush=True)
if input() == 'save':
    for i, f in enumerate(files):
        if case in ("displaced", "removed") or case.startswith("single-"):
            original = Path(f.name).with_suffix("")
            if case == "displaced":
                original.rename(original.parent.parent / original.name)
            else:
                original.unlink()
        high = case in ("high-exports", "displaced", "removed", "in-place", "already-dense")
        high = high or case == f"single-{i}"
        f.write(bytes(range(256)) * 16 if high else b'ordinary editor save' * 240)
for f in files:
    f.close()
print('done', flush=True)
input()
"""


def fixture(stack, paths, extra=0, scenario="private"):
    proc = stack.enter_context(subprocess.Popen(
        [sys.executable, "-IB", "-c", _EDITOR, str(extra), scenario, *map(str, paths)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ))
    stack.callback(proc.kill)
    if proc.stdout.readline().strip() != "ready":
        raise RuntimeError("fixture did not open the documents")
    return proc


def save(proc):
    proc.stdin.write("save\n")
    proc.stdin.flush()
    if proc.stdout.readline().strip() != "done":
        raise RuntimeError("fixture did not finish its save")


def wchar(pid):
    counters = Path(f"/proc/{pid}/io").read_text().splitlines()
    return int(dict(line.split(": ") for line in counters)["wchar"])


def sample(trial, actor, delta):
    """Use real process metadata and file channels, keeping non-file inputs fixed."""
    pid, _, exe = actor
    vector = [0.0] * 12
    vector[3], vector[7], vector[8], vector[10] = 0.25, 0.4, bh.adaptive.scale(delta), 0.14
    trial.processes._pending_immune_obs[actor] = (vector, 3.0, True, False, delta)
    trial.processes._dispatch_immune_observation(
        actor, "/proc/" + pid, exe, pid, bh.ExecutableAreas(b""), set(), {},
    )
    return trial.sample


def exercise(directory, scenario, reverse):
    docs = directory / "Documents"
    docs.mkdir()
    export = scenario in ("exports", "high-exports", "displaced", "removed") or scenario.startswith("single-")
    ext = ".txt.export" if export else ".txt"
    batch = [docs / f"live-{i}{ext}" for i in range(6)]
    game = docs / "game.db"
    for path in [*batch, game]:
        path.write_bytes(bytes(range(255, -1, -1)) * 16 if scenario == "already-dense" else b"working draft" * 320)
    if ext == ".txt.export":
        for path in batch:
            path.with_suffix("").write_bytes(b"working draft" * 320)
    journal = ShadowJournal(directory / "shadow", directory / "vault", [docs])
    with ExitStack() as stack:
        if hasattr(journal, "close"):
            stack.callback(journal.close)
        journal.snapshot_existing_baseline(docs, capture_files=True)
        trial = Replay(baseline_ready=getattr(journal, "baseline_matches_path", None),
                       baseline_measure=getattr(journal, "baseline_measure", None))
        watches = bh.Watches()
        stack.callback(watches.close)
        watches.add(docs, docs)
        handles = {
            "batch": fixture(stack, batch, 64 if scenario == "many-fds" else 0, scenario),
            "game": fixture(stack, [game]),
        }
        if scenario == "shared":
            handles["holder"] = fixture(stack, batch)
        order = list(handles)
        if reverse:
            order.reverse()
        actors = {k: bh.process_identity(f"/proc/{p.pid}", str(p.pid)) for k, p in handles.items()}
        starts = {k: wchar(p.pid) for k, p in handles.items()}
        for key in order:
            sample(trial, actors[key], 0)
        for key in reversed(order):
            if key != "holder":
                save(handles[key])
        closed, deleted, moved = set(), set(), set()
        for path, mask in watches.read():
            if path is None:
                raise RuntimeError("watch overflow")
            if mask & bh.CLOSE_WRITE:
                closed.add(path)
            if mask & bh.DELETE:
                deleted.add(path)
            if mask & bh.MOVED_FROM:
                moved.add(path)
            if mask & (bh.CLOSE_WRITE | bh.MOVED_FROM | bh.DELETE):
                trial.burst.record(path, time.monotonic(), mask)
        if closed != set([*batch, game]):
            raise RuntimeError("incomplete close events")
        origins = {p.with_suffix("") for p in batch}
        if moved != (origins if scenario == "displaced" else set()):
            raise RuntimeError("unexpected move events")
        removed = scenario == "removed" or scenario.startswith("single-")
        if deleted != (origins if removed else set()):
            raise RuntimeError("unexpected delete events")
        result = Counter()
        recover = getattr(trial.processes, "recovery_paths", None)
        for key in order:
            delta = wchar(handles[key].pid) - starts[key]
            if key != "holder" and delta <= 0:
                raise RuntimeError("missing process I/O")
            obs = sample(trial, actors[key], delta)
            result[key + "_file_features"] += int(any(obs.x[12:14]))
            result[key + "_entropy"] += int(obs.x[13] > 0)
            result[key + "_recommendations"] += int(obs.level > 0)
        for key in order:
            if recover is not None:
                pid, tick, _ = actors[key]
                candidates = recover(trial.burst, int(pid), int(tick), time.monotonic())
                result[key + "_eligible"] += len(candidates)
                if key == "batch" and game in candidates:
                    raise RuntimeError("independent save appeared in batch recovery paths")
        result["reviews"] += len(trial.alerts)
        result["trials"] += 1
        return result


if __name__ == "__main__":
    counts = {}
    for case in ("private", "shared", "many-fds", "exports", "high-exports",
                 "in-place", "already-dense", "displaced", "removed", "single"):
        counts[case] = Counter()
        for n in range(20):
            with TemporaryDirectory(prefix="hav-writers-") as root:
                pattern = f"single-{(n // 2) % 6}" if case == "single" else case
                counts[case].update(exercise(Path(root), pattern, reverse=bool(n % 2)))
    print(json.dumps(counts, sort_keys=True))
