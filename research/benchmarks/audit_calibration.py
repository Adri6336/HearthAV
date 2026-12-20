# SPDX-License-Identifier: GPL-2.0-only
"""Repeat a predeclared, offline comparison of benign scoring and numeric helpers.

Both modules must be trusted local Python sources. This script only runs the
scorer, numerical functions and synthetic status methods. No device, socket,
credential, process attribution, service or filesystem monitoring is started.
"""
import argparse
from collections import Counter
from decimal import Decimal as D, localcontext
from fractions import Fraction
import importlib.util
import json
from math import comb, factorial
from pathlib import Path
from unittest.mock import patch

CANDIDATE = Path(__file__).resolve().parents[2] / "HearthAV/deception.py"
LEVELS = ("sensitive", "balanced", "cautious")
RTOL = 1e-11


def module(path):
    spec = importlib.util.spec_from_file_location("hearth_calibration", path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def hyper(total, selected, draws, hits):
    # Enumerate equally likely samples by the number of selected documents.
    numerator = sum(comb(selected, k) * comb(total - selected, draws - k)
                    for k in range(hits, min(selected, draws) + 1))
    return float(Fraction(numerator, comb(total, draws)))


def poisson(rate, hits):
    mean = D(str(rate))
    term = D(1)
    lower = D(0)
    for i in range(hits):
        lower += term
        term *= mean / (i + 1)
    return float(1 - (-mean).exp() * lower)


def fisher(values):
    product = D(1)
    for value in values:
        product *= D(str(value))
    if not product or product == 1:
        return float(product)
    x = -product.ln()
    return float(product * sum(x**j / factorial(j) for j in range(len(values))))


def logistic(weight, prior):
    p = D(str(prior))
    odds = p * D(str(weight)).exp()
    return float(odds / (1 - p + odds))


def numeric_cases(held):
    if held:
        means, counts = (0.005, 0.032, 0.4, 0.98, 1.1), (3, 5, 7, 9, 16, 29)
        populations = ((21, 7, 8), (1201, 29, 12), (1201, 29, 60), (3907, 37, 429))
        vectors = ((0.85,), (1e-18, 0.03), (0.04, 0.002, 0.1), (0.00012,) * 5)
        weights, priors = (-88, -6, 3, 8.5, 11.5), (1e-14, 0.02, 0.9)
    else:
        means, counts = (0, 0.0025, 0.0125, 0.05, 1.0, 1.2), (0, 1, 2, 4, 6, 12, 24, 48)
        populations = ((10, 3, 4), (500, 48, 2), (500, 48, 48), (4096, 48, 24), (4096, 48, 512))
        vectors = ((), (0,), (1, 1), (0.15, 0.011), (0.0001,) * 5, (1e-23, 0.9))
        weights, priors = (-80, 0, 5, 10), (0, 1e-12, 0.005, 1)
    for mean in means:
        for hits in counts:
            yield "poisson_upper_tail_p", (mean, hits), poisson(mean, hits)
    for group in populations:
        for hits in counts:
            yield "hypergeometric_tail_p", (*group, hits), hyper(*group, hits)
    for vector in vectors:
        yield "fisher_combined_p", (vector,), fisher(vector)
    for weight in weights:
        for prior in priors:
            yield "bayesian_posterior", (weight, prior), logistic(weight, prior)


def numeric(api, cases):
    groups = {}
    for name, args, expected in cases:
        result = groups.setdefault(name, dict(cases=0, failures=0, failed_zeros=0,
                                              largest_relative_error=0.0))
        value = getattr(api, name)(*args)
        result["cases"] += 1
        if not expected:
            result["failed_zeros"] += int(value != 0)
            failed = value != 0
        else:
            error = abs(value - expected) / expected
            failed = error > RTOL
            if error > result["largest_relative_error"]:
                result.update(largest_relative_error=error, worst_args=args,
                              reference=expected, calculated=value)
        result["failures"] += int(failed or not 0 <= value <= 1)
    return groups


def traces(held):
    """Deterministic scoring inputs conditional on selected document notifications."""
    n = 7 if held else 6
    interval = 3.75 if held else 2
    tick = 8 if held else 6.25
    stagger = (0, 2, 18, 22, 30, 49, 52, 56) if held else (0, 1, 13, 16, 18, 31, 39, 43.75)
    # Each item is seconds since synthetic session start, file, directory, at desk.
    backup = [(i * interval, i, i // (3 if held else 2), False) for i in range(n)]
    yield "no_selected_document", [], None
    yield "daily_lookup", [(86400 * i, i, 1, True) for i in range(n)], None
    yield "backup", backup, None
    yield "backup_with_duplicate_notifications", [
        (t + dt, file, directory, seat)
        for t, file, directory, seat in backup for dt in (0, 0.125)
    ], None
    yield "backup_with_service_restart", backup, n // 2
    yield "interactive_search", [(i * interval, i, (i // 2 if held else 1), True)
                                 for i in range(n - 2)], None
    yield "periodic_index", [(i * tick, i, 1, False) for i in range(8)], None
    yield "irregular_index", [(t, i, 1, False) for i, t in enumerate(stagger)], None
    yield "duplicate_notifications", [(i * interval, 1, 1, False) for i in range(n)], None


def observation(api, engine, held, seconds, doc, folder, seat):
    return engine.record(api.PILLAR_COLD_REAL, seconds, target_id=f"document-{doc}",
                         dir_id=f"folder-{folder}", interactive_human=seat,
                         total_cold=1201 if held else 500, armed_cold=29 if held else 48)


def workloads(api, held):
    summaries, decisions = {}, {}
    for name, rows, restart in traces(held):
        levels = {}
        for level in LEVELS:
            engine = api.EvidenceEngine(level)
            readings = []
            for position, row in enumerate(rows):
                if position == restart:
                    engine = api.EvidenceEngine(level)
                reading = observation(api, engine, held, *row)
                readings.append(reading)
                decisions[(name, level, position)] = (reading["major"], reading["emit_major"])
            levels[level] = dict(major_events=sum(r["major"] for r in readings),
                                 emissions=sum(r["emit_major"] for r in readings),
                                 cadence_events=sum(r["cadence_bonus"] > 0 for r in readings),
                                 legacy_above_099=sum(r["posterior"] > 0.99 for r in readings),
                                 legacy_peak=max((r["posterior"] for r in readings), default=None))
        summaries[name] = dict(records=len(rows), levels=levels)
    return summaries, decisions


def windows(api, held):
    shift = 0.0005 if held else 0.125
    origins = (7, 98765, 5_000_000) if held else (0, 1000, 1_000_000)
    result = dict(cadence_bonus_by_origin={
        str(origin): round(api.react_cadence_llr([origin + i * 0.02 for i in range(3)])[0], 6)
        for origin in origins})
    for boundary, name in ((30, "repeat"), (300, "cooldown"), (900, "interactive"), (86400, "day")):
        neighbors = []
        for change in (-shift, 0.0, shift):
            engine = api.EvidenceEngine()
            seat = name == "interactive"
            observation(api, engine, held, 0, 1, 1, seat)
            if name in ("cooldown", "interactive"):
                observation(api, engine, held, 0, 2, 1, seat)
            doc = 1 if name == "repeat" else 3
            last = observation(api, engine, held, boundary + change, doc, 1, seat)
            neighbors.append(dict(offset=change, emitted=last["emit_major"],
                                  decayed_score=last["sprt_llr"], running_score=last["martingale_log"]))
        result[name] = neighbors
    engine = api.EvidenceEngine()
    first = observation(api, engine, held, 0, 1, 1, False)
    later = observation(api, engine, held, 5 * 86400, 2, 1, False)
    result["five_day_idle"] = dict(first_running=first["martingale_log"],
                                  next_running=later["martingale_log"],
                                  next_decayed=later["sprt_llr"])
    return result


def status(api, held):
    manager = object.__new__(api.DeceptionManager)
    manager.__dict__.update(manifest=dict(decoys=[], zombies=[]), armed_cold={}, wd_map={},
                            listeners_requested=False, watch_gap=False, event_overflows=0,
                            attribution_timeouts=0, listener_config_current=True)
    manager.engine = api.EvidenceEngine()
    observation(api, manager.engine, held, 0, 2, 1, False)
    before = manager.summary()
    level = "sensitive" if held else "cautious"
    manager.set_sensitivity(level)
    after = manager.summary()
    manager.engine = api.EvidenceEngine(level)
    fresh = manager.summary()
    calls = Counter()
    for name in ("_poll_inotify", "_poll_active_sockets", "refresh_cold_pool"):
        setattr(manager, name, lambda *args, name=name: calls.update([name]))
    with patch.object(api.time, "monotonic", return_value=1.0):
        manager.poll(1.0)
    return dict(before=before["threshold"], expected=api.THRESHOLDS[level], reported=after["threshold"],
                last_decision=after.get("last_decision_threshold"),
                model=after.get("score_model"), calibrated=after.get("score_calibrated"),
                fresh_signals=fresh["total_signals"], fresh_major_count=fresh["major_count"],
                fresh_running=fresh["martingale_log"], empty_poll_callbacks=calls)


def experiment(baseline, candidate, held):
    with localcontext() as context:
        context.prec = 275
        cases = list(numeric_cases(held))
    result = dict(partition="validation" if held else "discovery",
                  relative_tolerance=RTOL, levels=list(LEVELS))
    all_decisions = []
    for key, api in (("baseline", baseline), ("candidate", candidate)):
        counts, decisions = workloads(api, held)
        all_decisions.append(decisions)
        result[key] = dict(numerics=numeric(api, cases), workloads=counts,
                           time_checks=windows(api, held), status=status(api, held))
    old, new = all_decisions
    assert old.keys() == new.keys()
    result["comparison"] = dict(event_pairs=len(old), changed_pairs=sum(old[k] != new[k] for k in old),
                                lost_emissions=sum(old[k][1] and not new[k][1] for k in old))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partition", required=True, choices=("discovery", "validation"))
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, default=CANDIDATE)
    args = parser.parse_args()
    result = experiment(module(args.baseline), module(args.candidate), args.partition == "validation")
    print(json.dumps(result, allow_nan=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
