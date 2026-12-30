"""Fixed-size benign batches and matched simple twins, separate from scored tasks."""

import json
import resource
import time

from wire import answer, canonical, digest

SIZES = (96, 128, 256)
WARMUPS = 10
SAMPLES = 100
LIMIT_NS = 250_000_000


def _event(index, position):
    token = f"x{index:03d}.{position:02d}"
    return {
        "id": token, "op": token, "subject": ["epoch", position + 1, 1],
        "object": ["object", 1], "plane": "integrity", "event_ns": 2, "arrival_ns": 3,
        "phase": "completed", "fact": "object_change", "value": False,
        "origin": token, "parents": [], "cue": None, "coverage": [1, 4], "deps": [],
    }


def _h8(index, stress, single=False):
    width = 40 + index % 9
    count = 1 if single else width + 29
    events = [_event(index, i) for i in range(count)]
    if stress:
        # One join, a 12-report relay chain and 16 redundant deliveries.
        join = events[width]
        join["deps"] = [[e["op"], "handoff"] for e in events[:width]]
        for i in range(width + 1, width + 13):
            events[i] = join | {"id": events[i]["id"], "origin": None,
                                "parents": [events[i - 1]["id"]], "deps": []}
        events[-16:] = events[:16]
        events.reverse()
    return {"api": "adapt", "args": [{"utc_offset_ns": index, "events": events}]}


def _h9(index, stress):
    # Seven bits give distinct deterministic batches for indices 0..109.
    rows = []
    for i in range(7):
        bit = (index >> i) & 1
        effect = ("read", "write")[bit]
        if stress:
            arm = ["branch", "read", "write"]
            program, choices, repeats = ["seq", arm, arm], [bit, bit], 2
        else:
            program, choices, repeats = effect, [], 1
        records = [{"phase": "completed", "effect": effect}] * repeats
        rows.extend((
            {"api": "summarize", "args": [program]},
            {"api": "realize", "args": [program, choices]},
            {"api": "observe", "args": [records]},
        ))
    return rows


def fixture(adapter, kib, shape, index):
    """Fill the byte budget with whole requests. At most one small tail is padding."""
    stress = shape == "stress"
    if adapter == "H8":
        unit = canonical(_h8(index, stress)).rstrip(b"\n")
        tail = canonical(_h8(index, False, single=True)).rstrip(b"\n")
    else:
        unit = b",".join(canonical(row).rstrip(b"\n") for row in _h9(index, stress))
        tail = canonical({"api": "summarize", "args": ["skip"]}).rstrip(b"\n")
    budget = 1024 * kib
    whole, remainder = divmod(budget - 1, len(unit) + 1)
    extra = remainder // (len(tail) + 1)
    data = b"[" + b",".join([unit] * whole + [tail] * extra) + b"]"
    return data.ljust(budget, b" ")


def replay(data):
    """Time decode through canonical output. A short circuit cannot win on speed."""
    start = time.perf_counter_ns()
    replies = [answer(row) for row in json.loads(data)]
    result = canonical(replies)
    elapsed = time.perf_counter_ns() - start
    if not replies or any(r is None or isinstance(r, dict) and r["status"] != "ok" for r in replies):
        raise ValueError(f"Unsupported stress request in {digest(data)}")
    details = {
        "requests": len(replies), "pad_bytes": len(data) - len(data.rstrip(b" ")),
        "input_sha256": digest(data), "output_sha256": digest(result),
    }
    return details, elapsed, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def run():
    """Keep the deterministic corpus separate from each process's raw samples."""
    corpus, timing = {}, {}
    for adapter in ("H8", "H9"):
        for kib in SIZES:
            for shape in ("stress", "simple"):
                key = f"{adapter}-{kib}-{shape}"
                corpus[key], timing[key] = [], []
                for index in range(WARMUPS + SAMPLES):
                    row, elapsed, peak = replay(fixture(adapter, kib, shape, index))
                    corpus[key].append(row)
                    timing[key].append([elapsed, peak])
    return corpus, timing
