#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Validate both guest_distribution.py streams and summarize paired records.

Pass the two complete guest logs in Mint, Pop!_OS order. Output is JSON.
Pairing uses the path hash only in memory. The output contains no individual
path, path hash, file name, sample or dynamic scanner message.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from statistics import median


ARMS = {"original": "259828d058734bf44a7abdc4a25718d23d794c19",
        "candidate": "1d73fc32074ed6166401234f68558f15a99fdf81"}
IMAGES = {"mint": "ec7a7bf20016d2fcc571f3ab677a153086d190c2a956fd15d85e822f48aabbec",
          "pop": "6be1bc1aec9a623d3c2ef766ef6a985eca24915b2f62f3cf4aff5c1032450e11"}
LEVELS = ("review", "limit", "match", "error")
PARTS = 8


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def trials(lines, distro, *, arms=ARMS):
    """Fail on interrupted, duplicate, unordered or inconsistent observations."""
    start = None
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        require(row["distro"] == distro and row["arm"] in arms and 0 <= row["part"] < PARTS,
                "Unexpected study arm")
        kind = row["kind"]
        if kind == "start":
            require(start is None, "Missing terminal record")
            start = row
            observations = {}
            levels, rules, exclusive = Counter(), Counter(), Counter()
            progress = 0
            continue
        require(start and all(row[key] == start[key] for key in ("arm", "part")), "Mismatched arm")
        if kind == "progress":
            progress += 2000
            require(row["totals"]["checked"] == progress, "Missing progress record")
        elif kind == "finding":
            key = row["subject"]
            require(re.fullmatch("[0-9a-f]{64}", key) and int(key[:2], 16) % PARTS == start["part"]
                    and key not in observations, "Invalid or duplicate record")
            flags, codes = row["levels"], row["rules"]
            require(flags and flags == sorted(set(flags)) and set(flags) <= set(LEVELS), "Invalid verdict")
            require(codes and codes == sorted(set(codes)) and
                    all(re.fullmatch("[a-z0-9._-]{1,96}", code) for code in codes), "Invalid rule")
            observations[key] = ("+".join(flags), tuple(codes), row["digest_present"], row["size"])
            levels.update(flags)
            rules.update(codes)
            exclusive["+".join(flags)] += 1
        else:
            require(kind == "end", "Unknown record or interrupted trial")
            totals = row["totals"]
            require(totals["checked"] // 2000 == progress // 2000, "Unreported progress")
            require(row["controls_passed"] == 6 and row["info"]["database"] == 28217 and
                    row["info"]["signatures"] == 3628218 and row["info"]["landlock"] >= 3,
                    "Definition or control mismatch")
            require(start["selected"] == totals["files"] == totals["checked"] + totals["inaccessible"],
                    "Unaccounted files")
            require(all(totals[k] == levels[k] for k in LEVELS) and row["rules"] == dict(rules),
                    "Inconsistent findings")
            # Empty is counted before opening the file, and can overlap inaccessible.
            empty_clear = totals["checked"] - totals["clean"] - len(observations)
            empty_hit = sum(data[3] == 0 for data in observations.values())
            empty_denied = totals["empty"] - empty_clear - empty_hit
            require(empty_clear >= 0 and 0 <= empty_denied <= totals["inaccessible"], "Invalid empty file count")
            exclusive.update(nonempty_no_finding=totals["clean"], empty_no_finding=empty_clear,
                             inaccessible=totals["inaccessible"])
            require(sum(exclusive.values()) == totals["files"], "Exclusive totals disagree")
            result = dict(row, software=start["software"], manifest=start["manifest"],
                          exclusive=dict(exclusive), inaccessible_empty=empty_denied)
            del result["kind"]
            visible = start["visible"]
            start = None
            yield result, observations, visible
    require(start is None, "Truncated trial")


def transitions(before, after):
    change, added, removed = Counter(), Counter(), Counter()
    changed_rules = changed_digest_presence = 0
    missing = ("no_recorded_finding", (), None, None)
    for key in before.keys() | after.keys():
        a, b = before.get(key, missing), after.get(key, missing)
        if a != missing and b != missing:
            require(a[3] == b[3], "Finding size changed")
            changed_digest_presence += a[2] != b[2]
        change[a[0] + " to " + b[0]] += 1
        added.update(set(b[1]) - set(a[1]))
        removed.update(set(a[1]) - set(b[1]))
        changed_rules += a[1] != b[1]
    return dict(levels=dict(change), added_rules=dict(added), removed_rules=dict(removed),
                changed_rule_sets=changed_rules, changed_digest_presence_on_shared_findings=changed_digest_presence)


def combine(records):
    combined = {}
    for key in ("totals", "rules", "exclusive"):
        counters = Counter()
        for row in records:
            counters.update(row[key])
        combined[key] = dict(counters)
    totals = combined["totals"]
    combined["inaccessible_empty"] = sum(r["inaccessible_empty"] for r in records)
    combined["per_10000_checked"] = {k: round(10000 * totals[k] / totals["checked"], 3)
                                    for k in (*LEVELS, "incomplete")}
    for key in ("parent", "children"):
        combined[key] = dict(cpu_s=round(sum(r[key]["cpu_s"] for r in records), 6),
                             peak_kib=max(r[key]["peak_kib"] for r in records))
    for key in ("scan_s", "startup_s", "total_s", "controls_passed"):
        combined[key] = round(sum(r[key] for r in records), 3)
    return combined


def summarize(lines, distro):
    records = iter(trials(lines, distro))
    pairs, all_runs, builds = [], [], {}
    visible = engine = None
    for part in range(PARTS):
        by_arm = {}
        order = reversed(ARMS) if part % 2 else iter(ARMS)
        for arm in order:
            item = next(records, None)
            require(item is not None, "Incomplete study")
            result, observed, inventory = item
            require(result["part"] == part and result["arm"] == arm, "Changed order")
            visible = visible or inventory
            engine = engine or result["info"]
            require(inventory == visible and result["info"] == engine, "Changed inventory or definitions")
            require(builds.setdefault(arm, result["software"]) == result["software"], "Changed build")
            by_arm[arm] = result, observed
            all_runs.append(result)
        a, b = [by_arm[key][0] for key in ARMS]
        require(a["manifest"] == b["manifest"] and all(a["totals"][key] == b["totals"][key]
                for key in ("bytes", "files", "empty", "inaccessible")), "Unequal inputs")
        pairs.append(dict(part=part, first=next(iter(by_arm)), scan_s_ratio=b["scan_s"] / a["scan_s"],
                          **transitions(*(by_arm[key][1] for key in ARMS))))
    require(next(records, None) is None and len(set(builds.values())) == 2, "Unexpected arm")
    by_build = {arm: combine([r for r in all_runs if r["arm"] == arm]) for arm in ARMS}
    for result in by_build.values():
        require(all(result["totals"][k] == visible[metric] for k, metric in (("files", "regular"),
                    ("bytes", "bytes"))), "Incomplete partition coverage")
    totals = {k: dict(sum((Counter(p[k]) for p in pairs), Counter()))
              for k in ("levels", "added_rules", "removed_rules")}
    for key in ("changed_rule_sets", "changed_digest_presence_on_shared_findings"):
        totals[key] = sum(p[key] for p in pairs)
    return dict(iso_sha256=IMAGES[distro], software=builds, visible=visible, engine=engine,
                builds=by_build, paired_changes=totals, pairs=pairs, trials=all_runs,
                median_partition_time_ratio=round(median(p["scan_s_ratio"] for p in pairs), 6))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mint", type=Path)
    parser.add_argument("pop", type=Path)
    args = parser.parse_args()
    harness = Path(__file__).with_name("guest_distribution.py")
    report = dict(revisions=ARMS, harness_sha256=hashlib.sha256(harness.read_bytes()).hexdigest(),
                  method="Eight read-only partitions by SHA-256 of relative path. Alternate which arm goes first. "
                         "Count a rule at most once per file. A file may have multiple rules and levels. "
                         "No finding on one side does not establish that the file was accessible or safe. "
                         "Paths are counted separately even for identical content. Timing ratios are candidate "
                         "over original. Process CPU includes setup and controls. scan_s excludes both.",
                  inference="These overlapping vendor trees have no malware labels. No false-positive or "
                            "malware sensitivity estimate follows from review rates.")
    for distro in IMAGES:
        with getattr(args, distro).open(encoding="utf-8") as stream:
            report[distro] = summarize(stream, distro)
    require(report["mint"]["software"] == report["pop"]["software"] and
            report["mint"]["engine"] == report["pop"]["engine"], "Different software or database")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
