#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Recompute the worker memory experiments from their path-free observations."""
import argparse
import json
from pathlib import Path
from statistics import median


GROUPS = {"first": 50, "last": 50, "mixed": 150, "largest": 48}


def require(value, detail):
    if not value:
        raise ValueError(detail)


def validate(rows, arms, idle):
    reference, trial = arms
    require(len(rows) == 80 and len({r["manifest"] for r in rows}) == 1, "Expected one inventory")
    require(len({r["software"] for r in rows}) == 2, "Expected two builds")
    for arm in arms:
        require(len({r["software"] for r in rows if r["arm"] == arm}) == 1, "Changed build")
    expected = [(a, g) for a in (reference, trial, trial, reference) for g in GROUPS]
    for i, (arm, group) in enumerate(expected):
        block = rows[5*i:5*i+5]
        require(all((r["arm"], r["group"]) == (arm, group) for r in block), "Changed trial order")
        require([r["kind"] for r in block] == ["worker", "text", "pass", "pass", "end"],
                "Incomplete worker run")
        worker, text, first, second, end = block
        info = worker["engine"]
        require(info["database"] == 28217 and info["signatures"] == 3628218
                and info["landlock"] >= 3 and bool(info.get("live_channel")) == idle,
                "Changed worker configuration")
        require(text["count"] == 256 and end["controls_passed"] == 9, "Missing controls")
        require((first["repeat"], second["repeat"]) == (1, 2)
                and first["files"] == second["files"] == GROUPS[group], "Missing files")
        require(end["retained_kib"] == end["idle"]["RssAnon"] - text["after"]["RssAnon"],
                "Unexpected memory baseline")
        require(("first_after_idle_ms" in end) == ("maintenance_ms" in end) == idle,
                "Inconsistent idle procedure")
    for group in GROUPS:
        passes = [r for r in rows if r["group"] == group and r["kind"] == "pass"]
        require(all(r["outcomes"] == passes[0]["outcomes"] and r["fingerprint"] == passes[0]["fingerprint"]
                    for r in passes), "Observation mismatch")


def arm_measures(rows, group, arm):
    chosen = [r for r in rows if r["arm"] == arm and (group == "text" or r["group"] == group)]
    kind = "text" if group == "text" else "pass"
    scans = [r for r in chosen if r["kind"] == kind]
    values = dict(cpu_s=round(median(r["cpu_s"] for r in scans), 5),
                  peak_kib=max(r["after"]["VmHWM"] for r in scans))
    if kind == "text":
        values["after_slow_median_ms"] = round(median(r["median_ms"] for r in scans), 4)
    else:
        ends = [r for r in chosen if r["kind"] == "end"]
        values.update(retained_kib=median(r["retained_kib"] for r in ends),
                      idle_anon_kib=median(r["idle"]["RssAnon"] for r in ends),
                      after_slow_median_ms=round(median(v for r in scans for v in r["followup_ms"]), 4),
                      last_median_ms=round(median(r["last_ms"] for r in scans), 4))
    return values


def summaries(rows, reference, trial):
    arms = (reference, trial)
    require(arms in (("reload-bin", "trim-slow"), ("live-dual", "trim-idle")), "Unknown pair")
    idle = trial == "trim-idle"
    validate(rows, arms, idle)
    result = {}
    for group in (*GROUPS, "text"):
        measures = {arm: arm_measures(rows, group, arm) for arm in arms}

        def change(name):
            return round(100 * (measures[trial][name] / measures[reference][name] - 1), 3)

        result[group] = dict(cpu_percent_change=change("cpu_s"), peak_percent_change=change("peak_kib"),
                             followup_percent_change=change("after_slow_median_ms"), arms=measures)
    if idle:
        first = {}
        for group in (*GROUPS, "all"):
            ends = [r for r in rows if r["kind"] == "end" and (r["group"] == group or group == "all")]
            before, after = (median(r["first_after_idle_ms"] for r in ends if r["arm"] == a) for a in arms)
            first[group] = dict(reference_ms=round(before, 4), trial_ms=round(after, 4),
                                delta_ms=round(after-before, 4), above_budget=after-before > max(1, .05*before))
        result["idle"] = dict(first_after_idle=first,
                              maximum_maintenance_ms=max(r["maintenance_ms"] for r in rows
                                                         if r["arm"] == trial and r["kind"] == "end"))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    for file in parser.parse_args().files:
        data = json.loads(file.read_text(encoding="utf-8"))
        result = summaries(data["observations"], data["reference"], data["trial"])
        require(result == data["summary"], "Summary mismatch")
        print(file.name, "CPU change %, peak change %, follow-up change %, median idle KiB saved")
        for group in (*GROUPS, "text"):
            group_data = result[group]
            a, b = group_data["arms"].values()
            saved = a["idle_anon_kib"] - b["idle_anon_kib"] if group != "text" else "n/a"
            print(group, group_data["cpu_percent_change"], group_data["peak_percent_change"],
                  group_data["followup_percent_change"], saved)
        if "idle" in result:
            print(json.dumps(result["idle"], sort_keys=True))


if __name__ == "__main__":
    main()
