#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline, paired H4 analysis. No participant data is collected or stored by the desktop."""
import argparse
from collections import Counter
import csv
import json
from math import log, sqrt
from pathlib import Path
import re
from statistics import mean, variance

FIELDS = ("code", "first", "case", "classic_appeal", "chosen_appeal", "classic_correct", "chosen_correct")
PLANNED = 1200
RATINGS = {*"1234567", ""}
ANSWERS = {"0", "1", ""}


def read_rows(source):
    table = csv.reader(source, strict=True)
    if tuple(next(table, ())) != FIELDS:
        raise ValueError("Expected header " + ",".join(FIELDS))
    rows, seen = [], set()
    for line, fields in enumerate(table, start=2):
        if len(fields) != len(FIELDS):
            raise ValueError(f"Bad column count on line {line}")
        code, first, case, a, b, x, y = fields
        if code in seen or not re.fullmatch("[A-Z0-9]{8}", code):
            raise ValueError(f"Duplicate or invalid random code on line {line}")
        if first not in ("classic", "chosen") or case not in ("A", "B"):
            raise ValueError(f"Invalid assignment on line {line}")
        if a not in RATINGS or b not in RATINGS or x not in ANSWERS or y not in ANSWERS:
            raise ValueError(f"Invalid response on line {line}")
        # Conservative endpoints for incomplete, retained rows. Never fabricate
        # a response in the input file. Report the number of such pairs.
        incomplete = "" in (a, b, x, y)
        rows.append((first, case, int(a or 7), int(b or 1), int(x or 1), int(y or 0), incomplete))
        seen.add(code)
    return rows


def paired(values, half_range, threshold):
    """One-sided Maurer–Pontil bound after reflection and scaling to [0, 1]."""
    n = len(values)
    term = log(2 / .025)  # Bonferroni over both endpoints
    penalty = sqrt(2 * variance(values) * term / n) + 7 * (2 * half_range) * term / (3 * (n - 1))
    observed = mean(values)
    lower = max(-half_range, observed - penalty)
    return {"mean_change": observed, "lower_bound": lower, "threshold": threshold,
            "met": lower >= threshold}


def descriptive(rows):
    """Show absolute rates, paired changes and the shape of ordered ratings without a new test."""
    if not rows:
        return {"pairs": 0}
    _, _, a, b, x, y, _ = zip(*rows)
    return {
        "pairs": len(rows),
        "classic_ratings": Counter(a),
        "chosen_ratings": Counter(b),
        "rating_pairs_classic_to_chosen": Counter(f"{u}/{v}" for u, v in zip(a, b)),
        "answer_pairs_classic_to_chosen": Counter(f"{u}/{v}" for u, v in zip(x, y)),
        "appeal_change": mean(b) - mean(a),
        "classic_accuracy": mean(x),
        "chosen_accuracy": mean(y),
        "accuracy_change": mean(y) - mean(x),
    }


def analyze(rows):
    if len(rows) < 2:
        raise ValueError("At least two paired rows are needed")
    first, cases, a, b, x, y, incomplete = zip(*rows)
    arms = Counter(f"{group}/{case}" for group, case in zip(first, cases))
    appeal = paired([v - u for u, v in zip(a, b)], 6, .5)
    response = paired([v - u for u, v in zip(x, y)], 1, -.05)
    return {
        "pairs": len(rows), "incomplete": sum(incomplete), "allocation": arms,
        "means_with_missing_penalty": {"classic": [mean(a), mean(x)], "chosen": [mean(b), mean(y)]},
        "appeal_points": appeal, "critical_accuracy_fraction": response,
        "discordance_with_missing_penalty": {
            "correct_to_wrong": sum(u > v for u, v in zip(x, y)),
            "wrong_to_correct": sum(u < v for u, v in zip(x, y)),
        },
        "incomplete_by_first_condition": Counter(r[0] for r in rows if r[-1]),
        "complete_only": descriptive([r for r in rows if not r[-1]]),
        "complete_by_first_condition": {k: descriptive([r for r in rows if not r[-1] and r[0] == k])
                                        for k in ("classic", "chosen")},
        "numeric_gates_met_at_fixed_n": len(rows) == PLANNED and len(arms) == 4
                                        and appeal["met"] and response["met"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    with parser.parse_args().csv_file.open(encoding="utf-8", newline="") as data:
        print(json.dumps(analyze(read_rows(data)), indent=2, sort_keys=True))
