#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Reconcile every flagged identity against the earlier paired trial."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_distribution_replay import SOURCE, MANIFEST, WORKER
import report_distribution as paired
from report_distribution import require


def classify(a, b):
    """Do not infer a reason for a changed result from its aggregate code."""
    if a == b:
        return "same"
    if not a:
        return "new"
    flags, rules, digest, size = a
    if "coverage.probe" not in rules or "limit" not in flags.split("+"):
        return "unanticipated_change"
    if b is None:
        if flags == "limit" and rules == ("coverage.probe",):
            return "only_probe_limit_removed"
        return "unanticipated_removal"
    if digest != b[2] or size != b[3]:
        return "identity_fields_changed"
    if set(rules) - {"coverage.probe"} == set(b[1]):
        if flags == b[0] or set(flags.split("+")) - {"limit"} == set(b[0].split("+")):
            return "probe_limit_removed_other_evidence_retained"
    return "unanticipated_change"


def compare(earlier, replay, distro):
    checked = paired.summarize(earlier, distro)
    old = [entry for entry in paired.trials(earlier, distro) if entry[0]["arm"] == "candidate"]
    new = list(paired.trials(replay, distro, arms={"integrated"}))
    require(len(new) == len(old) == paired.PARTS, "Missing or additional trial")
    trials = []
    totals = Counter()
    for part, ((first, a, visible), (second, b, other)) in enumerate(zip(old, new)):
        require(visible == other and first["part"] == second["part"] == part
                and first["manifest"] == second["manifest"], "Changed inventory")
        require(first["info"] == second["info"] and second["software"] == MANIFEST,
                "Different build or engine")
        require(all(first["totals"][key] == second["totals"][key]
                    for key in ("bytes", "files", "checked", "empty", "inaccessible"))
                and first["inaccessible_empty"] == second["inaccessible_empty"],
                "Changed access or size")
        changes = Counter(classify(a.get(key), b.get(key)) for key in a.keys() | b.keys())
        totals.update(changes)
        trials.append(dict(integrated=second, paired_observations=dict(changes),
                           transitions=paired.transitions(a, b)))
    aggregate = paired.combine([entry[0] for entry in new])
    expected = {"same", "only_probe_limit_removed", "probe_limit_removed_other_evidence_retained"}
    return dict(iso_sha256=checked["iso_sha256"], prior_manifest=checked["software"]["candidate"],
                inventory=checked["visible"], engine=checked["engine"],
                prior=checked["builds"]["candidate"], integrated=aggregate,
                finding_changes=dict(totals), unexpected=sum(n for key, n in totals.items() if key not in expected),
                trials=trials)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for distro in paired.IMAGES:
        parser.add_argument(distro, type=Path)
        parser.add_argument(distro + "_replay", type=Path)
    args = parser.parse_args()
    source = Path(__file__).with_name("guest_distribution_replay.py")
    report = dict(source=SOURCE, comparison=paired.ARMS["candidate"],
                  manifest=MANIFEST, worker=WORKER,
                  harness_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                  method="Same read-only filesystems and partitioning. Separate guest for Mint, "
                         "same guest for Pop!_OS. Each run has three controls at each end. "
                         "Use earlier paired results for cost comparisons. This pass is not timed "
                         "side by side. Finding transitions compare recorded levels, rule identifiers, "
                         "input sizes and digest presence, not arbitrary explanatory text. "
                         "Equal counts for files without findings do not establish equal identity "
                         "or prove they were clean. The category coverage.probe is broader than TAR.")
    for distro in paired.IMAGES:
        earlier = getattr(args, distro).read_text().splitlines()
        new = getattr(args, distro + "_replay").read_text().splitlines()
        report[distro] = compare(earlier, new, distro)
    for field in ("engine", "prior_manifest"):
        require(report["mint"][field] == report["pop"][field], "Different comparator or engine")
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(any(report[d]["unexpected"] for d in paired.IMAGES))


if __name__ == "__main__":
    sys.exit(main())
