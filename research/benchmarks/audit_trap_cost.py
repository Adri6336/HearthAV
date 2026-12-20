#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two trusted scoring modules on generated records and a private event log.

No real watchers, attribution, notifications, account files or network services.
The event log is the same version on both arms to isolate scoring cost.
"""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2] / "HearthAV"


def module(path):
    spec = importlib.util.spec_from_file_location("trial_module", path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def records(mod, profile, size, seed):
    if profile == "documents":
        for i in range(size):
            # Two callbacks for each of 48 watched files. Timestamps represent
            # polling batches and never encode a real device or account.
            yield (mod.PILLAR_COLD_REAL, 5000 + i // 32 * 0.025,
                   dict(target_id=str(i // 2 % 48), dir_id=str(i // 16 % 6)))
        return
    pillars = (mod.PILLAR_COLD_REAL, mod.PILLAR_CREDENTIAL, mod.PILLAR_CANARY_MUTATION,
               mod.PILLAR_ACTIVE_TRAP, mod.PILLAR_META_RECON)
    rng = random.Random(seed)
    timely = (0, 0, 0.019, 0.02, 0.5, 5, 29.999, 30, 30.001, 60)
    spaced = (899.999, 900, 900.001, 86399.999, 86400, 86400.001, 259200, 259200.001)
    now = 5000.0
    for i in range(size):
        if profile == "spread":
            now += rng.choice(timely + spaced[:3])
        elif i % 521 < 320:
            now += rng.choice(timely[:6])
        else:
            now += rng.choice(timely + spaced)
        yield (rng.choice(pillars), now,
               dict(target_id=str(rng.randrange(24)) if i % 29 else "",
                    dir_id=str(rng.randrange(7)) if i % 5 else "",
                    tainted=bool(rng.randrange(2)), interactive_human=bool(rng.randrange(2)),
                    total_cold=rng.randrange(1, 4097), armed_cold=rng.randrange(1, 49)))


def equivalence(before, after):
    transitions = 0
    reasons = Counter()
    for seed in (137, 4261):
        for sensitivity in ("sensitive", "balanced", "cautious"):
            for profile, count in (("documents", 960), ("mixed", 1550)):
                left = before.EvidenceEngine(sensitivity)
                right = after.EvidenceEngine(sensitivity)
                for pillar, now, args in records(before, profile, count, seed):
                    first = left.record(pillar, now, **args)
                    second = right.record(pillar, now, **args)
                    if first != second or vars(left) != vars(right):
                        raise AssertionError((seed, sensitivity, profile, transitions))
                    transitions += 1
                    reasons[first["reason_code"]] += 1
    return dict(transitions=transitions, reasons=reasons)


def timed(mod, log, stream):
    engine = mod.EvidenceEngine("balanced")
    manager = object.__new__(mod.DeceptionManager)
    manager.emit = log.emit
    labels = {
        mod.PILLAR_COLD_REAL: ("deception.cold_sweep", mod.COLD_SWEEP, "Dormant file trap"),
        mod.PILLAR_CREDENTIAL: ("deception.credential_read", mod.CREDENTIAL_READ, "Credential trap"),
        mod.PILLAR_CANARY_MUTATION: ("deception.canary_mutation", mod.CANARY_MUTATION, "Decoy file trap"),
        mod.PILLAR_ACTIVE_TRAP: ("deception.active_trap", mod.ACTIVE_TRAP, "Active socket trap"),
        mod.PILLAR_META_RECON: ("deception.meta_recon", mod.META_RECON, "Trap integrity monitor"),
    }
    decisions = []
    start = time.monotonic_ns()
    cpu = time.process_time_ns()
    for pillar, now, args in stream:
        decision = engine.record(pillar, now, **args)
        decisions.append(decision)
        manager._emit_signal(*labels[pillar], decision)
    cpu = time.process_time_ns() - cpu
    elapsed = time.monotonic_ns() - start
    if not log.integrity()["valid"]:
        raise AssertionError("Private history failed verification")
    rows = log.db.execute("SELECT level,reason,rule_id FROM events ORDER BY id").fetchall()
    fingerprint = hashlib.sha256(json.dumps([decisions, rows], sort_keys=True).encode()).hexdigest()
    return (round(cpu / 1e6, 4), round(elapsed / 1e6, 4)), fingerprint, len(rows)


def measure(events, modules, name, count, blocks):
    stream = list(records(modules[0], name, count, 2347))
    expected = None
    pairs = []
    for i in range(-1, blocks):
        for order in ((0, 1), (1, 0)):
            series = [None, None]
            for j in order:
                with tempfile.TemporaryDirectory() as folder, \
                        patch.object(events, "STATE", Path(folder) / "state"), \
                        closing(events.Log(desktop=False)) as log:
                    series[j], key, rows = timed(modules[j], log, stream)
                    if expected is None:
                        expected = key
                    if key != expected:
                        raise AssertionError("History or decision mismatch")
            if i >= 0:
                pairs.append(series)
    median = [round(statistics.median(pair[j][0] for pair in pairs), 4) for j in range(2)]
    return dict(records=count, decision_history_sha256=expected, unique_rows=rows, pairs=pairs,
                cpu_ms=median, paired_cpu_change_percent=round(100 * statistics.median(
                    right[0] / left[0] - 1 for left, right in pairs), 2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--candidate", type=Path, default=ROOT / "deception.py")
    parser.add_argument("--blocks", type=int, choices=range(1, 17), default=5)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, HOME=home):
        sys.path.insert(0, str(ROOT))
        import events
        paths = args.baseline, args.candidate
        modules = [module(p) for p in paths]
        result = dict(source_sha256=[hashlib.sha256(p.read_bytes()).hexdigest() for p in paths],
                      equivalence=equivalence(*modules), python=sys.version.split()[0],
                      order="AB BA blocks after one warm-up block. Columns before and after, CPU and wall ms.")
        for label, name, count in (("first", "documents", 96), ("repeated", "documents", 960),
                                   ("mixed", "mixed", 1024), ("spread", "spread", 512)):
            result[label] = measure(events, modules, name, count, args.blocks)
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
