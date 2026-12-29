#!/usr/bin/env python3
"""Exact sampling without replacement for a fixed hypothetical release impact."""
from fractions import Fraction
from math import ceil, comb, log, log1p, prod
import json

SIZES = (9800, 180, 20)
BUDGET = 100
DESIGNS = {"uniform": None, "minimum_representation": (96, 2, 2), "rare_heavy": (80, 10, 10)}
AFFECTED = {"rare_all": (0, 0, 20), "rare_subset": (0, 0, 5), "middle_subset": (0, 18, 0),
            "common_subset": (100, 0, 0), "mixed": (98, 2, 1)}


def miss(n, k, m, sensitivity):
    """Probability of no signal, averaging independent observation over selected cases."""
    if not (0 <= k <= n and 0 <= m <= n and 0 <= sensitivity <= 1):
        raise ValueError("invalid sampling frame")
    return sum(Fraction(comb(k, j) * comb(n-k, m-j), comb(n, m)) * (1-sensitivity)**j
               for j in range(max(0, m-n+k), min(k, m)+1))


def evaluate(affected, allocation, sensitivity, blind):
    if allocation is None:
        p = miss(sum(SIZES), sum(affected), BUDGET, sensitivity)
    else:
        if sum(allocation) != BUDGET or len(allocation) != len(SIZES):
            raise ValueError("different budget")
        p = prod(miss(n, k, m, sensitivity) for n, k, m in zip(SIZES, affected, allocation))
    # A common observation outage hides all signals, regardless of sample size.
    return float((1-blind) * (1-p))


def summarize():
    scenarios = {"perfect": (1, 0), "partial": (Fraction(4, 5), 0),
                 "partial_shared_outage": (Fraction(4, 5), Fraction(1, 10))}
    results = {}
    for scenario, (sensitivity, blind) in scenarios.items():
        results[scenario] = {
            case: {name: round(evaluate(affected, alloc, sensitivity, blind), 9)
                   for name, alloc in DESIGNS.items()} for case, affected in AFFECTED.items()}
    alpha = 0.05
    return {"sizes": SIZES, "budget": BUDGET, "allocations": DESIGNS, "affected": AFFECTED,
            "p_at_least_one_signal": results,
            "independent_zero_failure_planning": {
                "one_sided_alpha": alpha, "upper_at_100": 1-alpha**(1/100),
                "required_n": {str(r): ceil(log(alpha)/log1p(-r)) for r in (0.01, 0.001, 0.0001)}}}


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2, sort_keys=True))
