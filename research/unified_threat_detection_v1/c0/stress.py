"""Size-matched benign JSON batches for Python ingest_raw. No fixture is executable."""

import hashlib
import json
import math
import resource
import time

from hearth_mesh import HearthMeshEngine
from public import SECOND, canonical

SIZES = (96, 128, 256)
COUNT = 100
WARMUP = 10
BUDGET_NS = 250_000_000


def batch(kib, index, twin):
    """Pack whole records to within one record of the target, then pad with JSON whitespace."""
    kind = "simple" if twin else ("fan-in", "repeated", "nested")[index % 3]
    base = {"ts_ns": 61 * SECOND + index, "start_ns": 10 * SECOND, "pid": 10001,
            "plane": "memory", "tactic": "execution", "e_value": 1.0, "cause_key": 20001}
    depth = 5 if kind == "nested" else 0
    width = len(canonical(base)) + 1 + 2 * depth
    size = kib * 1024
    rows = []
    for j in range((size - 1) // width):
        row = dict(base, ts_ns=base["ts_ns"] + j, e_value=1.4 if j % 32 == 0 else 1.0)
        if kind == "fan-in":
            row["pid"] += j % 256
        if kind != "repeated":
            row["cause_key"] += j
        for _ in range(depth):
            row = [row]
        rows.append(row)
    raw = canonical(rows)
    if not size - width < len(raw) <= size:
        raise ValueError("Invalid stress record width")
    return raw.ljust(size), depth


def exercise(raw, depth):
    engine = HearthMeshEngine(mode="adaptive", power="ac")
    levels = bytearray()
    for row in json.loads(raw):
        for _ in range(depth):
            row, = row
        verdict = engine.ingest_raw(row)
        levels.append(verdict.response_level)
    return bytes(levels), engine.stats()


def metrics(samples):
    ordered = sorted(samples)
    ranks = {f"p{q}": ordered[math.ceil(q * len(samples) / 100) - 1] for q in (50, 95, 99)}
    return {**ranks, "max": ordered[-1], "at_or_above_budget": sum(v >= BUDGET_NS for v in samples),
            "rss_hwm_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "elapsed_ns": samples}


def stress():
    results = {}
    timings = {}
    for kib in SIZES:
        for twin in (False, True):
            key = f"{kib}_{'simple' if twin else 'stress'}"
            for i in range(WARMUP):
                exercise(*batch(kib, COUNT + i, twin))
            inputs = hashlib.sha256()
            outputs = hashlib.sha256()
            count = 0
            elapsed = []
            for i in range(COUNT):
                raw, depth = batch(kib, i, twin)
                inputs.update(raw)
                start = time.perf_counter_ns()
                levels, stats = exercise(raw, depth)
                elapsed.append(time.perf_counter_ns() - start)
                count += len(levels)
                outputs.update(canonical([len(levels), stats]))
                outputs.update(levels)
            results[key] = {"fixtures": COUNT, "records": count,
                            "input_sha256": inputs.hexdigest(), "output_sha256": outputs.hexdigest()}
            timings[key] = metrics(elapsed)
    return results, timings
