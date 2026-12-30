"""H5a, independent fixed-denominator reference. This file imports no HearthAV code."""

from fractions import Fraction
from math import prod

PLANES = ("static", "kernel", "memory", "network", "deception", "intent", "immune", "integrity")
LIMIT = 20
TOLERANCE = Fraction(1, 10**12)


def inputs():
    """Number equiprobable outcomes by an eight-bit mask, static first."""
    for mask in range(256):
        yield tuple(2 * ((mask >> bit) & 1) for bit in range(7, -1, -1))


def exact(values):
    """Use integer arithmetic up to the final division, grouping edges by endpoint."""
    static, kernel, memory, network, deception, intent, immune, _ = values
    edges = kernel * (network + intent + deception + immune) + network * (static + memory)
    return Fraction(4 + sum(values) + 8 * edges + 140 * prod(values), 200)


def references():
    for row in inputs():
        # On this domain alone the floor maps 0 -> 1 and leaves 2 intact.
        yield row, exact(tuple(1 if v == 0 else v for v in row)), exact(row)


def controls():
    """Enumerate all outcomes, including ties and the no-hit shared case."""
    shared = [(v, exact((v,) * 8)) for v in (0, 2)]
    selection = [(a, b, max(a, b)) for a in (0, 2) for b in (0, 2)]
    return {
        "shared_raw": [{"input_each": v, "score": str(s), "crosses": s >= LIMIT}
                       for v, s in shared],
        "shared_crossing_probability": str(Fraction(sum(s >= LIMIT for _, s in shared), 2)),
        "independent_max": [{"inputs": [a, b], "score": m} for a, b, m in selection],
        "maximum_mean": str(Fraction(sum(m for _, _, m in selection), 4)),
    }


def check_reference():
    rows, floor, raw = zip(*references())
    if len(set(rows)) != 256 or any(sum(row) != 256 for row in zip(*rows)):
        raise ValueError("incomplete or unbalanced input domain")
    conditions = {
        "floored expectation": sum(floor) / 256 == Fraction(237571, 12800),
        "floored crossings": sum(s >= LIMIT for s in floor) == 93,
        "raw expectation": sum(raw) / 256 == 1,
        "raw crossings": sum(s >= LIMIT for s in raw) == 1,
        "floor separated": sum(s != t for s, t in zip(floor, raw)) == 255,
        "shared input": controls()["shared_crossing_probability"] == "1/2",
        "maximum": controls()["maximum_mean"] == "3/2",
    }
    for label, passed in conditions.items():
        if not passed:
            raise ValueError(f"reference mismatch in {label}")
