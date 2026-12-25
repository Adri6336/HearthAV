#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Replay deterministic, synthetic kernel event records through the advisory engine."""
from collections import Counter
import json
import os
from pathlib import Path
import resource
from statistics import median
import sys
import time

_HEARTH = Path(__file__).resolve().parents[1] / "HearthAV"
for _path in (_HEARTH, _HEARTH / "src/unified_core"):
    if _path.is_dir():
        sys.path.insert(0, str(_path))
from core import BinaryStream, CATEGORIES, FRAME, KINDS, Stream


TRIALS = 3
CYCLES = 1024
BATCH = 32
UID = 1000


def encode(record, binary):
    if not binary:
        return json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n"
    category = "local_dns" if record.get("external") is False else record.get("class", "other")
    return FRAME.pack(record["ts"], record.get("start", 0), record.get("pstart", 0),
                      record.get("cgroup", 0), record.get("ino", 0), record.get("count", 0),
                      record.get("pid", 0), record.get("ppid", 0), record.get("dev", 0),
                      KINDS.index(record["kind"]), CATEGORIES.index(category), record["uid"],
                      record.get("comm", "").encode("ascii"))


def trace(group, index, data, expected):
    """Reuse PIDs with fresh start times. Each cycle takes one synthetic second."""
    base = (index + 1) * 1_000_000_000
    pid = 200 + (index % 64) * 16
    ts = base + 1_000_000
    inode = 1000 + index * 100

    def emit(proc, name, kind, category="other", file=0, *, parent=None, signal=None, external=True):
        nonlocal ts
        ts += 1_000_000
        record = dict(v=1, kind=kind, uid=UID, ts=ts, pid=pid+proc, start=base+proc,
                      ppid=1 if parent is None else pid+parent,
                      pstart=1 if parent is None else base+parent, cgroup=42, comm=name,
                      dev=1 if file else 0, ino=inode+file if file else 0)
        record["class"] = category
        if kind in ("connect", "sendmsg"):
            record["external"] = external
        data.append(record)
        if signal:
            expected[signal, pid+proc, base+proc, ts] += 1

    if group == "developer":
        emit(0, "cargo", "exec", file=1)
        emit(0, "cargo", "connect", "tcp")
        emit(1, "cargo", "fork", parent=0)
        emit(1, "rustc", "exec", file=2, parent=0)
        emit(1, "rustc", "io_uring", parent=0)
        for f in range(3, 23):
            emit(1, "rustc", "open", file=f, parent=0)
        emit(1, "rustc", "write", file=23, parent=0)
        emit(1, "rustc", "exit", parent=0)
        emit(0, "cargo", "exit")
        emit(2, "firefox", "exec", file=24)
        emit(2, "firefox", "open", "credential", 25)
        emit(2, "firefox", "sendmsg", "dns", external=False)
        emit(2, "firefox", "sendmsg", "tcp")
        emit(2, "firefox", "write", "download", 26)
        emit(2, "firefox", "exit")
        emit(3, "code", "exec", file=27)
        emit(3, "code", "mprotect")
        emit(3, "code", "anon_exec")
        for _ in range(6):
            emit(3, "code", "write", "document", 28)
        emit(3, "code", "exit")
        # An ordinary shell launching an SSH client does not make the
        # newly executed client an interpreter.
        emit(4, "bash", "exec", "interpreter", 29)
        emit(5, "bash", "fork", parent=4)
        emit(5, "ssh", "exec", file=30, parent=4)
        emit(5, "ssh", "open", "credential", 31, parent=4)
        emit(5, "ssh", "connect", "tcp", parent=4)
        emit(5, "ssh", "exit", parent=4)
        emit(4, "bash", "exit")
        emit(6, "pip", "exec", "interpreter", 32)
        emit(6, "pip", "write", "persistence", 33)
        emit(6, "pip", "exit")
    elif group == "benign_overlap":
        # Legitimate dependency access over SSH and bulk document sync can
        # satisfy the rules. Count these advisories separately and explicitly.
        emit(0, "cargo", "exec", file=1)
        emit(1, "cargo", "fork", parent=0)
        emit(1, "ssh", "exec", file=2, parent=0)
        emit(1, "ssh", "open", "credential", 3, parent=0)
        emit(1, "ssh", "connect", "tcp", parent=0)
        emit(1, "ssh", "exit", parent=0)
        emit(0, "cargo", "exit")
        emit(2, "syncthing", "exec", file=4)
        for f in range(5, 10):
            emit(2, "syncthing", "write", "document", f)
        emit(2, "syncthing", "exit")
        # A data importer can resemble an unknown interpreter reading
        # downloaded input and then doing an ordinary authenticated lookup.
        emit(3, "importer", "open", "download", 11)
        emit(3, "importer", "open", "credential", 12)
        emit(3, "importer", "sendmsg", "dns", external=False)
        emit(3, "importer", "exit")
        # A scripted API client and an intentional authorized_keys update
        # both match even in the absence of download evidence.
        emit(4, "client", "exec", "interpreter", 13)
        emit(4, "client", "open", "credential", 14)
        emit(4, "client", "connect", "tcp")
        emit(4, "client", "exit")
        emit(5, "editor", "rename", "sensitive_persistence", 15)
        emit(5, "editor", "exit")
    else:
        emit(0, "pip", "exec", file=1)
        emit(1, "pip", "fork", parent=0)
        emit(1, "python3", "exec", file=2, parent=0)
        emit(1, "python3", "open", "credential", 3, parent=0)
        ts += 1_000_000
        data.append(dict(v=1, kind="loss", ts=ts, uid=UID, count=7))
        expected["telemetry_loss", 0, 0, ts] += 1
        emit(1, "python3", "exit", parent=0)
        emit(0, "pip", "connect", "dns", external=False, signal="credential_local_dns")
        emit(0, "pip", "sendmsg", "dns", signal="credential_egress")
        emit(0, "pip", "exit")
        emit(2, "curl", "write", "download", 4)
        emit(2, "curl", "exit")
        emit(3, "python3", "open", "other", 4)
        emit(3, "python3", "write", "persistence", 5, signal="persistence_write")
        emit(3, "python3", "exit")
        emit(4, "tool", "memfd")
        emit(4, "tool", "exec", "memfd", 6, signal="memory_execution")
        emit(4, "tool", "exit")
        for f, op in enumerate(("write", "unlink", "truncate", "rename") * 5, 7):
            emit(5, "tool", op, "document", f, signal="document_burst" if f == 26 else None)
        emit(5, "tool", "exit")
        emit(6, "worker", "exec", "user_exec", 12)
        emit(6, "helper", "open", "credential", 13)
        emit(6, "helper", "connect", "tcp", signal="credential_egress")
        emit(6, "helper", "exit")
        emit(7, "tool", "exec", "download", 14)
        emit(7, "tool", "mprotect", signal="memory_execution")
        emit(7, "tool", "exit")
        emit(8, "tool", "ptrace")
        emit(8, "tool", "process_vm_writev", signal="process_interference")
        emit(8, "tool", "exit")
        emit(9, "tool", "userns")
        emit(9, "tool", "io_uring", signal="kernel_activity")
        emit(9, "tool", "module")  # shared cooldown for the same rule
        emit(9, "tool", "exit")
        emit(10, "tool", "exec", "interpreter", 15)
        emit(10, "worker", "open", "credential", 16)
        emit(10, "worker", "sendmsg", "dns", external=False, signal="credential_local_dns")
        emit(11, "worker", "fork", parent=10)
        emit(11, "client", "exec", file=17, parent=10)
        emit(11, "client", "connect", "tcp", parent=10, signal="credential_egress")
        emit(11, "client", "exit", parent=10)
        emit(10, "worker", "exit")
        emit(12, "tool", "write", "sensitive_persistence", 18, signal="persistence_write")
        emit(12, "tool", "exit")


def measure(group, binary):
    stream = BinaryStream(UID) if binary else Stream(UID)
    events = elapsed = missed = extra = targets = 0
    advisories = Counter()
    for start in range(0, CYCLES, BATCH):
        data, expected = [], Counter()
        for i in range(start, start + BATCH):
            trace(group, i, data, expected)
        events += len(data)
        targets += expected.total()
        records = b"".join(encode(record, binary) for record in data)
        results = []
        before = time.perf_counter_ns()
        for offset in range(0, len(records), 16384):
            results.extend(stream.feed(records[offset:offset+16384]))
        elapsed += time.perf_counter_ns() - before
        if stream.partial:
            raise RuntimeError("Truncated fixture batch")
        actual = Counter((a["rule"], a["pid"], a["start"], a["ts"]) for a in results)
        advisories.update(a["rule"] for a in results)
        missed += (expected - actual).total()
        extra += (actual - expected).total()
    return (dict(events=events, expected=targets, missed=missed, extra=extra,
                 advisories=dict(advisories)), round(events * 1e9 / elapsed))


def main():
    if not os.getuid() or os.getuid() != os.geteuid():
        raise SystemExit("Run as an ordinary user.")
    failed = False
    report = dict(python=sys.version.split()[0], trials=TRIALS, cycles_per_trial=CYCLES)
    for group in ("developer", "benign_overlap", "positive"):
        runs = {mode: [measure(group, mode == "binary") for _ in range(TRIALS)]
                for mode in ("jsonl", "binary")}
        metrics = runs["binary"][0][0]
        if any(result != metrics for trials in runs.values() for result, _ in trials):
            raise RuntimeError("Inconsistent results across trials or transports")
        report[group] = dict(metrics)
        for mode, trials in runs.items():
            rates = [rate for _, rate in trials]
            report[group][mode] = dict(events_per_second=rates, median=median(rates))
        failed |= bool(metrics["missed"] or (group != "benign_overlap" and metrics["extra"]))
    report["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
