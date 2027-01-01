#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Replay controlled document changes and background traffic without dispatching actions."""
from collections import Counter
import csv
from itertools import groupby
import json
from pathlib import Path
import random
import statistics
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "HearthAV/tests/monitoring"))
sys.path.insert(0, str(HERE))
import test_writer_attribution as fixture
import alert_rules
from corpus_support import streams

bh = fixture.bh
DOCS = Path("/fixture/home/Documents")
GAME_SAVE = DOCS / "game/save.db"
GAME_ACTOR = ("510", b"8012", "/fixture/bin/game")
REVERT_AT = {"same-batch-restore": 0.0, "restore-950ms": 0.95, "restore-1050ms": 1.05,
             "restore-1950ms": 1.95, "restore-2050ms": 2.05}
LABELS = (".draft", ".editorial", ".final")
MODES = (
    "displaced", "reversed", "mixed", "single-folder-mixed-types",
    "copies", "restored", "withdrawn", "other-folder", "numbered-rotation",
    "backups", "repeat", "one-type-one-folder", "four-documents", "expired", "single-suffix",
    "intentional-batch-rename", "known-rush",
    "varied-displaced", "varied-reversed", "varied-mixed", "varied-single-folder-mixed-types",
    "revision-dates", "intentional-mixed-labels", "varied-restored", "varied-withdrawn",
    "varied-other-folder", "varied-copies", "varied-expired", "varied-four-documents",
    "varied-one-type-one-folder", "same-label-rotation", "four-label-rename",
    "mixed-actual-writes", *REVERT_AT,
)


def reversible_saves(count, at, rng):
    """Move a batch of notes aside, then put the originals back in a different order."""
    pairs, events = [], []
    for i in range(count):
        stem = DOCS / f"group-{i % 2}" / f"doc-{i}.txt"
        pairs.append((stem, stem.with_name(stem.name + "." + chr(97 + i) + "-stage")))
    rng.shuffle(pairs)
    for stem, side in pairs:
        events.extend(((0.0, stem, bh.MOVED_FROM), (0.0, side, bh.MOVED_TO)))
    rng.shuffle(pairs)
    for stem, side in pairs:
        events.extend(((at, side, bh.MOVED_FROM), (at, stem, bh.MOVED_TO)))
    events.extend([(1.0, None, 0), (2.0, None, 0)])  # Empty batches at both candidate deadlines.
    return sorted(events, key=lambda e: e[0])


def scenario(mode, seed):
    """Generate an ordered episode independent of the monitor's decision."""
    rng = random.Random(seed)
    varied = mode.startswith("varied-")
    mode = mode.removeprefix("varied-")
    names = random.Random(1000 + seed)
    events = []
    count = 4 if mode == "four-documents" else rng.randint(5, 7)
    if mode in REVERT_AT:
        return reversible_saves(count, REVERT_AT[mode], rng)
    period = rng.uniform(0.1, 4.0)
    for i in range(count):
        seq = 0 if mode == "repeat" else i
        group = 0 if mode in ("one-type-one-folder", "single-folder-mixed-types") else seq % 2
        ext = ".pdf" if mode == "single-folder-mixed-types" and i % 2 else ".txt"
        stem = DOCS / f"group-{group}" / f"doc-{seq}{ext}"
        extra = {
            "backups": (".tmp", ".bak")[i % 2],
            "numbered-rotation": f".{i}",
            "single-suffix": ".archive",
            "intentional-batch-rename": f".revision-{i}",
            "revision-dates": f".2026-12-{i+1:02}",
            "intentional-mixed-labels": LABELS[i % len(LABELS)],
            "four-label-rename": (*LABELS, ".internal")[i % 4],
            "mixed-actual-writes": LABELS[i % len(LABELS)],
            "same-label-rotation": f".Revision-{i:03d}" if i % 2 else f".revision-{i}",
            "known-rush": ".example",
        }.get(mode, f".part-{seq}")
        if varied:
            extra = "." + "".join(names.choices("abcdefghijklmnopqrstuvwxyz", k=6))
        new = stem.with_name(stem.name + extra)
        if mode == "other-folder":
            new = DOCS / "elsewhere" / new.name
        now = i * (0.2 if mode == "known-rush" else max(1.0, period) if mode == "single-suffix" else period)
        reverse = mode in ("reversed", "mixed-actual-writes") or (mode == "mixed" and rng.randrange(2))
        delay = 3.5 if mode == "expired" else rng.uniform(0.01, 0.45)
        if mode != "copies":
            events.append((now + (delay if reverse else 0), stem, bh.DELETE if reverse else bh.MOVED_FROM))
        events.append((now + (0 if reverse else delay), new, bh.CLOSE_WRITE if reverse else bh.MOVED_TO))
        if mode == "restored":
            events.append((now + 0.65, stem, bh.MOVED_TO))
        if mode == "withdrawn":
            events.append((now + 0.65, new, bh.DELETE))
    return sorted(events, key=lambda e: e[0])


def review_counter(counts):
    """Record actual callback rule IDs, including preexisting bulk warnings."""
    def emit(level, _path, reason):
        if level != "review":
            raise RuntimeError("unexpected action outside review")
        counts[alert_rules.classify(level, reason)[1]] += 1
    return emit


def settle(detector, now):
    """The original monitor has no delayed review callback."""
    if hasattr(detector, "settle"):
        detector.settle(now)


def episode(events):
    reviews = Counter()
    detector = bh.Changes(review_counter(reviews))
    detector._sample_write_entropy = lambda *_: None
    for t, batch in groupby(events, key=lambda e: e[0]):
        for _, path, mask in batch:
            if path is not None:
                detector.record(path, t, mask)
        settle(detector, t)
    settle(detector, events[-1][0] + 3.1)
    return reviews


def episodes(runs):
    """Count episodes with any review separately from individual rule firings."""
    reviewed, by_rule = {}, {}
    for mode in MODES:
        totals = Counter()
        count = 0
        for seed in range(runs):
            reviews = episode(scenario(mode, seed))
            count += bool(reviews)
            totals.update(reviews)
        reviewed[mode], by_rule[mode] = count, dict(totals)
    return dict(episodes_per_mode=runs, episodes_reviewed=reviewed, reviews_by_rule=by_rule)


def game_workload(traces):
    """Replay each count series twice with identical process observations.

    Both games hold the same writable document and record positive process I/O.
    Only the second arm gets an observed close on that document between samples.
    Global review totals and the sampled writer's model outputs are independent.
    """
    arms = ("no_save", "with_save")
    results = {arm: dict(game_saves=0, samples=0, nonzero_rename=0, nonzero_entropy=0,
                         any_burst_feature=0, recommendations=0) for arm in arms}
    reviews = {arm: Counter() for arm in arms}
    rows = background = 0
    for trace in traces:
        trials = {arm: fixture.Replay() for arm in arms}
        for arm, trial in trials.items():
            trial.burst.emit = review_counter(reviews[arm])
            trial.burst._sample_write_entropy = lambda *_: None
        for tick, counts in enumerate(trace):
            if min(counts) < 0 or sum(counts) > 100000:
                raise ValueError("bad count")
            rows += 1
            # Treat each count as one operation on a distinct synthetic name.
            for count, mask in zip(counts, (bh.CLOSE_WRITE, bh.MOVED_TO, bh.DELETE)):
                for _ in range(count):
                    background += 1
                    path = DOCS / f"sample-{background}.txt"
                    for trial in trials.values():
                        trial.burst.record(path, tick + 0.5, mask)
            for arm, trial in trials.items():
                stats = results[arm]
                if arm == "with_save" and tick > 0 and tick % 3 == 0:
                    trial.burst.record(GAME_SAVE, tick + 0.5, bh.CLOSE_WRITE)
                    stats["game_saves"] += 1
                settle(trial.burst, tick + 0.5)
                if tick % 3 == 0:
                    sample = trial.tick(tick + 1, GAME_ACTOR, writable=(str(GAME_SAVE),), wrote=65536)
                    stats["samples"] += 1
                    stats["nonzero_rename"] += int(sample.x[12] > 0)
                    stats["nonzero_entropy"] += int(sample.x[13] > 0)
                    stats["any_burst_feature"] += int(any(sample.x[12:14]))
                    stats["recommendations"] += int(sample.level > 0)
    for arm, counts in reviews.items():
        results[arm].update(review_count=sum(counts.values()), reviews_by_rule=dict(counts))
    return dict(input_rows=rows, background_events=background, **results)


def workload(root):
    """Consume only exported event counts. Each row represents one synthetic second."""
    keys = ("inotify_write_s", "inotify_rename_s", "inotify_unlink_s")
    traces = ((tuple(int(row[k]) for k in keys) for row in csv.DictReader(stream))
              for stream in streams(root, "time_series"))
    return game_workload(traces)


def throughput():
    """Measure Python event processing on prebuilt paths. Exclude any disk reads."""
    # A repeating mix of document saves and ordinary cache file removals.
    events = [(DOCS / f"file-{i}.txt", bh.CLOSE_WRITE) if i % 5 == 0 else
              (DOCS / f"cache-{i}.cache", bh.DELETE) for i in range(4096)]
    durations = []
    for _ in range(6):
        detector = bh.Changes(lambda *_: None)
        detector._sample_write_entropy = lambda *_: None
        start = time.process_time_ns()
        for i, (path, mask) in enumerate(events * 8):
            detector.record(path, i * 0.002, mask)
        durations.append((time.process_time_ns() - start) / (len(events) * 8 * 1000))
    return round(statistics.median(durations[1:]), 3)


if __name__ == "__main__":
    result = {"mixed_writers": fixture.compare(), **episodes(100)}
    # A small reproducible paired control is available without a corpus export.
    result["game_control"] = game_workload([[(2, 1, 1)] * 120])
    result["median_cpu_us_per_event"] = throughput()
    if len(sys.argv) > 1:
        result["synthetic_load"] = workload(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True))
