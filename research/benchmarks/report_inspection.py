#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Recompute preregistered inspection comparisons, or verify a saved report.

Inputs are aggregate logs from guest_inspection.py. Build A is unchanged, B
has two changed text classifiers. Verify identities separately against trusted
builds. Never import the scanner or the measured file corpus in this reader.
"""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import median

STUDIES = {
    "confirmation": [(2, "ABBA"), (5, "BAAB")],
    "replication": [(1, "ABBABAAB"), (4, "BAABABBA")],
}
COSTS = ("python_s", "worker_s", "wall_s", "process_peak_kib", "worker_peak_kib")


def require(value, issue):
    if not value:
        raise ValueError(issue)


def parse(log):
    rows = []
    for line in log.splitlines():
        if line.startswith("TEST "):
            _, _, part, build = line.split()
            rows.append(dict(part=int(part), build=build))
        elif line.strip():
            data = json.loads(line)
            require(rows and data["kind"] not in rows[-1], "Extra row")
            rows[-1][data["kind"]] = data
    return rows


def extract(row, arm, part, builds, worker):
    require(set(row) == {"part", "build", "begin", "pass", "end"}, "Incomplete trial")
    for stage in ("begin", "pass", "end"):
        item = row[stage]
        require(item["kind"] == stage and item["part"] == row["part"] == part, "Unexpected trial")
        require(item["build"] == row["build"] == builds[arm] and item["engine_sha256"] == worker,
                "Unexpected build")
        require(item["panel"] == row["begin"]["panel"] and item["bytes"] == row["begin"]["bytes"],
                "Panel drift")
    record = row["pass"]
    require(row["end"]["passes"] == 1 and row["end"]["controls_passed"] == 6 and
            record["mode"] == "forward" and record["files"] == 1200, "Unusable trial")
    require("profile" not in record and "timings" not in record, "Instrumented run")
    measurements = dict(record, worker_peak_kib=record["worker"]["VmHWM"])
    values = {k: measurements[k] for k in COSTS}
    require(all(isinstance(v, (int, float)) and 0 < v < float("inf") for v in values.values()),
            "Missing measurement")
    return dict(arm=arm, **values)


def summary(rows, study, builds, worker):
    require(len(rows) == sum(len(plan) for _, plan in STUDIES[study]), "Trial count")
    require(set(builds) == set("AB") and builds["A"] != builds["B"], "Expected two arms")
    result = []
    seen = set()
    offset = 0
    for part, plan in STUDIES[study]:
        panel = rows[offset:offset + len(plan)]
        offset += len(plan)
        first = panel[0]["pass"]
        require(first["panel"] not in seen, "Repeated panel")
        seen.add(first["panel"])
        measured = []
        for arm, row in zip(plan, panel):
            measured.append(extract(row, arm, part, builds, worker))
            require(row["begin"]["engine"] == rows[0]["begin"]["engine"], "Database drift")
            for key in ("part", "panel", "bytes", "files", "totals", "decisions"):
                require(row["pass"][key] == first[key], "Evidence changed")
        costs = {}
        for key in COSTS:
            a, b = (median(x[key] for x in measured if x["arm"] == arm) for arm in "AB")
            pairs = [{x["arm"]: x[key] for x in measured[i:i + 2]} for i in range(0, len(plan), 2)]
            costs[key] = dict(A=a, B=b, percent=round(100 * (b / a - 1), 4),
                              pairs_lower=sum(pair["B"] < pair["A"] for pair in pairs))
        def ratio(name):
            return costs[name]["B"] / costs[name]["A"]
        def benefit(name, threshold):
            return ratio(name) <= threshold and (
                study == "confirmation" or costs[name]["pairs_lower"] >= 3)
        goal = benefit("python_s", 0.90) or benefit("wall_s", 0.95)
        acceptable = all(ratio(k) <= 1.05 for k in COSTS if k != "worker_s")
        result.append(dict(part=part, order=plan, median=costs, meets_target=goal,
                           within_cost_limits=acceptable, passes=goal and acceptable))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--study", choices=STUDIES)
    parser.add_argument("--build-a")
    parser.add_argument("--build-b")
    parser.add_argument("--worker")
    args = parser.parse_args()
    if args.study:
        rows = parse(args.source.read_text())
        report = dict(study=args.study, builds={"A": args.build_a, "B": args.build_b},
                      worker=args.worker, trials=rows,
                      harness_sha256=hashlib.sha256(Path(__file__).with_name(
                          "guest_inspection.py").read_bytes()).hexdigest())
    else:
        report = json.loads(args.source.read_text())
    result = summary(report["trials"], report["study"], report["builds"], report["worker"])
    accepted = all(panel["passes"] for panel in result)
    if args.study:
        report.update(panels=result, accepted=accepted)
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        require(result == report["panels"] and accepted is report["accepted"], "Summary mismatch")
        print("Reproduced", report["study"], "accepted", accepted)


if __name__ == "__main__":
    main()
