#!/usr/bin/env python3
"""Exhaust finite observation patterns. Counts are logical cases, never frequencies."""
from itertools import product
import json

# (actual coverage, fresh report, last known report), 1 = met, 0 = unmet.
STATES = {
    "good": (1, 1, 1), "bad": (0, 0, 0),
    "absent_good": (1, None, None), "absent_bad": (0, None, None),
    "stale_good": (1, None, 1), "stale_bad": (0, None, 1),
}


def classify(values):
    present = [v for v in values if v is not None]
    return bool(present) and all(present)


def enumerate_cases(size):
    counts = {k: {"false_green": 0, "true_green": 0}
              for k in ("last_available", "fresh_responders", "complete_inventory")}
    fully_met = 0
    total = 0
    for pattern in product(STATES.values(), repeat=size):
        actual, fresh, last = zip(*pattern)
        total += 1
        fully_met += all(actual)
        lower = fresh.count(1)
        upper = lower + fresh.count(None)
        if not lower <= sum(actual) <= upper:
            raise ValueError("bounds failed for truthful observations")
        green = (classify(last), classify(fresh), lower == size)
        for method, decision in zip(counts, green):
            counts[method]["true_green" if all(actual) else "false_green"] += decision
    # Intentionally violate the trustworthy-report assumption for one scope.
    actual = [1] * (size - 1) + [0]
    fresh = [1] * size
    return {"expected_scopes": size, "patterns": total, "all_actually_met": fully_met,
            "decisions": counts, "faulty_fresh_report_counterexample":
            {"actual_met": sum(actual), "reported_met": sum(fresh),
             "complete_inventory_false_green": sum(fresh) == size and sum(actual) < size}}


if __name__ == "__main__":
    print(json.dumps({"states": STATES, "runs": [enumerate_cases(n) for n in (1, 3, 6)]},
                     indent=2, sort_keys=True))
