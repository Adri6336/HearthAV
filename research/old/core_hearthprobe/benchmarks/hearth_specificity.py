# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic, in-memory specificity study. See research/reports/hearth-specificity.md.

Run from a reviewed checkout with Python 3.10. This loads only the local
scoring module. No monitor, watchers, clients, processes or desktop activity.
Output is JSON Lines with one summary followed by the individual cells.
"""
import argparse
from collections import Counter
import importlib.util
import json
from math import comb, log, sqrt
from pathlib import Path
from random import Random


MODULE = Path(__file__).resolve().parents[2] / "HearthAV/deception.py"
THRESHOLDS = {"sensitive": 8.5, "balanced": 10.0, "cautious": 11.5}
SPLITS = {"discovery": ((256, 1024, 3072), 64), "holdout": ((384, 1600, 3840), 160)}
SELECTED = 48
# Interactive, discovery range, holdout range, interval range in seconds, folder width.
# A negative size represents a fixed fraction of the library, zero width one folder.
TASKS = {
    "reference": (True, (1, 1), (1, 1), (0, 0), 0),
    "album": (True, (8, 15), (16, 25), (5, 20), 0),
    "project": (True, (4, 8), (9, 13), (30, 120), 2),
    "workday": (True, (6, 10), (11, 14), (900, 1800), 1),
    "sync": (False, (5, 12), (13, 20), (1, 5), 4),
    "catalog": (False, (-16, -16), (-8, -8), (0.3, 1), 16),
    "archive": (False, (-1, -1), (-1, -1), (0.1, 0.3), 32),
    "organizer": (False, (3, 6), (7, 10), (1200, 2400), 1),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def controls(api):
    """Fixed functional checks, isolated from the ordinary-task benchmark."""
    require(api.THRESHOLDS == THRESHOLDS and api.MAX_COLD_REAL == SELECTED,
            "Configured study parameters changed")
    for setting, threshold in THRESHOLDS.items():
        engine = api.EvidenceEngine(setting)
        require(not engine.total_signals and not engine.major_count and engine.threshold == threshold,
                "Unexpected empty engine state")
        first = engine.record(api.PILLAR_CREDENTIAL, 1000.0, target_id="a",
                              dir_id="first", interactive_human=True)
        require(not first["major"] and not first["emit_major"], "Single interactive control")
        second = engine.record(api.PILLAR_META_RECON, 15400.0, target_id="b",
                               dir_id="second", tainted=True)
        require(second["major"] and second["emit_major"] and len(second["active_pillars"]) == 2,
                "Existing two-category control")
        for pillar in (api.PILLAR_CANARY_MUTATION, api.PILLAR_ACTIVE_TRAP):
            reading = api.EvidenceEngine(setting).record(pillar, 100.0, target_id="t1", dir_id="d1")
            require(reading["major"] and reading["emit_major"]
                    and reading["reason_code"] == "tier_zero_invariant", "Immediate rule control")


def sample(part, name, pool, number):
    """Uniform monitored positions in an invented library. No file operations."""
    prefix = f"hearth-specificity-v1/{part}/{name}/{pool}/{number}/"
    rng = Random(prefix + "task")
    selected = set(Random(prefix + "library").sample(range(pool), SELECTED))
    _, discovery, holdout, gap, width = TASKS[name]
    count = rng.randint(*(holdout if part == "holdout" else discovery))
    if count < 0:
        count = pool // -count
    require(0 < count <= pool and len(selected) == SELECTED, "Invalid library draw")
    interval = rng.uniform(*gap)
    now = 100000.0
    rows = []
    for position in range(count):
        if position in selected:
            rows.append((now, str(position), str(position // (width or count))))
        now += interval * rng.uniform(0.8, 1.2)
    # Probability of at least one sampled position using the complement count.
    expected = 1 - comb(pool - count, SELECTED) / comb(pool, SELECTED)
    return rows, expected


def score(api, rows, pool, interactive, setting):
    engine = api.EvidenceEngine(setting)
    first_reason = None
    for now, doc, folder in rows:
        event = engine.record(api.PILLAR_COLD_REAL, now, target_id=doc, dir_id=folder,
                              interactive_human=interactive, total_cold=max(pool, SELECTED * 10, 200),
                              armed_cold=SELECTED)
        require(event["threshold"] == THRESHOLDS[setting], "Unexpected threshold")
        require(event["reason_code"] in ("below_threshold", "tier_zero_invariant", "wald_sprt",
                                         "vovk_martingale", "fisher_multi_pillar"), "Unknown rule")
        require(event["major"] == (event["reason_code"] != "below_threshold"), "Decision and rule disagree")
        require(not event["emit_major"] or event["major"], "Emission without a decision")
        if event["major"] and first_reason is None:
            require(event["emit_major"], "First major missed")
            first_reason = event["reason_code"]
    require(engine.total_signals == len(rows) and bool(first_reason) == bool(engine.major_count),
            "Engine totals disagree")
    return engine.major_count, first_reason


def cell(api, part, name, pool, n, reasons):
    interactive = TASKS[name][0]
    inputs = exposed = disagreements = 0
    expectation = variance = 0.0
    major = Counter()
    requests = Counter()
    for number in range(n):
        rows, expected = sample(part, name, pool, number)
        inputs += len(rows)
        exposed += bool(rows)
        expectation += expected
        variance += expected * (1 - expected)
        emitted = set()
        for setting in THRESHOLDS:
            count, first = score(api, rows, pool, interactive, setting)
            major[setting] += bool(count)
            requests[setting] += count
            emitted.add(bool(count))
            if first:
                reasons[setting][first] += 1
        disagreements += len(emitted) > 1
    require(abs(exposed - expectation) <= 5 * sqrt(variance), f"Check exposure for {name}/{pool}")
    return dict(task=name, library=pool, tasks=n, inputs=inputs, exposed=exposed,
                expected=round(expectation, 4), major=list(major.values()),
                requests=list(requests.values()), disagreements=disagreements)


def study(api, part):
    controls(api)
    sizes, n = SPLITS[part]
    reasons = {setting: Counter() for setting in THRESHOLDS}
    cells = [cell(api, part, name, pool, n, reasons) for name in TASKS for pool in sizes]
    totals = {key: sum(c[key] for c in cells) for key in ("tasks", "inputs", "exposed", "disagreements")}
    for key in ("major", "requests"):
        totals[key] = [sum(column) for column in zip(*(c[key] for c in cells))]
    yield dict(split=part, settings=list(THRESHOLDS), thresholds=list(THRESHOLDS.values()),
               functional_controls="passed", first_reasons=reasons, totals=totals,
               all_task_mc_bound=round(sqrt(log(40) / (2 * totals["tasks"])), 6))
    yield from cells


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partition", choices=tuple(SPLITS))
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("hearth_specificity_api", MODULE)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    for item in study(api, args.partition):
        print(json.dumps(item, separators=(",", ":")))


if __name__ == "__main__":
    main()
