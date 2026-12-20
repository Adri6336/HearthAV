#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Recalculate the I73 trial summaries from the committed observations.

Run python3 -IB check_idle.py hearth-idle-n1.json [hearth-idle-n2.json ...]
Inputs are local result files. No monitor or process inspection is started.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def scores(study):
    reference, candidate = study["reference"], study["candidate"]
    require(reference != candidate, "Same arm")
    seconds = study.get("window_s", 120)
    require(seconds in (120, 128), "Unknown timing design")
    rows = study["trials"]
    require(len(rows) == 32, "Incomplete trial table")
    results = []
    for guest in ("arch", "suseefi"):
        builds = dict(A=reference, B=candidate) if guest == "arch" else dict(A=candidate, B=reference)
        expected = []
        for block in study["order_arch"].split():
            count, sequence = block.split("/")
            require(sequence in {"ABBA", "BAAB"} and count in {"0", "36"}, "Unexpected block")
            expected.extend((int(count), builds[i]) for i in sequence)
        data = [row for row in rows if row["guest"] == guest]
        require(len(data) == len(expected) == 16, "Wrong number of guest cells")
        software = defaultdict(set)
        observations = defaultdict(list)
        for i, (row, cell) in enumerate(zip(data, expected), 1):
            load = row["helpers"]
            require(row["order"] == i and (load, row["arm"]) == cell, "Wrong order")
            require(row["energy"] == "adaptive" and row["verified"] and row["elapsed_s"] >= seconds,
                    "Wrong timing or incomplete ledger")
            require(row["controls_passed"] == 2 and row["events"] == {"match": 1}
                    and min(row["control_checks"][name] for name in ("marker", "note")) >= 1,
                    "Control disagreement")
            require(row["engine"]["database"] == 28217 and row["engine"]["signatures"] == 3628218,
                    "Changed database")
            require(min(row["visible"]) >= load, "Missing load processes")
            # cpu_ms and elapsed_s were rounded separately for the record.
            require(abs(row["core_percent"] - row["cpu_ms"] / (10 * row["elapsed_s"])) < 1.1e-6,
                    "Inconsistent CPU measurement")
            software[row["arm"]].add(row["software"])
            stats = row["observations"]
            counts = [stats["inspected"], stats.get("rapid_checks", 0), row["publications"]]
            observations[load, row["arm"]].append((row["core_percent"], counts))
        require(all(len(v) == 1 for v in software.values()) and len(set.union(*software.values())) == 2,
                "Changed or indistinguishable builds")
        for load in (0, 36):
            groups = {}
            for arm in (reference, candidate):
                pairs = observations[load, arm]
                require(len(pairs) == 4, "Unbalanced arms")
                values, counts = zip(*pairs)
                groups[arm] = dict(median=median(values), cpu_single_core=list(values),
                                   observed_counts=list(counts))
            change = 100 * (groups[candidate]["median"] / groups[reference]["median"] - 1)
            results.append(dict(guest=guest, helpers=load, observations=groups, change_percent=round(change, 3)))
    return results


def check(study):
    results = scores(study)
    require(study["cells"] == results, "Stored summary does not follow from trials")
    cpu = all(cell["observations"][study["candidate"]]["median"] <=
              cell["observations"][study["reference"]]["median"] * (.90 if cell["helpers"] else 1.05)
              for cell in results)
    require(cpu == study["cpu_gate_met"], "Incorrect CPU decision")
    passes, rapid, publications = (40, 320, 65) if study.get("window_s") == 128 else (38, 300, 61)
    equal_work = all(counts == [passes * (18 if cell["helpers"] else 2), rapid, publications] for cell in results
                     for data in cell["observations"].values() for counts in data["observed_counts"])
    return cpu, equal_work


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    for path in parser.parse_args().files:
        study = json.loads(path.read_text(encoding="utf-8"))
        cpu, observations = check(study)
        print(f"{path.name}  CPU gate {cpu}  expected work {observations}")
        for cell in study["cells"]:
            print(f"  {cell['guest']} +{cell['helpers']}  {cell['change_percent']:+.3f}%")


if __name__ == "__main__":
    main()
