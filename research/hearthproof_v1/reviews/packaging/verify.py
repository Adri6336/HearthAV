#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Regrade the optional builds, fixture inventories, real startup checks and CPython guest."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
import build_matrix as matrix
import site_guest
import startup


def read(name):
    return json.loads((HERE / name).read_bytes())


def compare_inventories(builds, workers, law4, law5):
    """Check the different manifest digests used by each reviewer against both revisions."""
    require = matrix.require
    require([law4["base"], law4["candidate"]] == [law5["baseline"], law5["candidate"]] ==
            builds["revisions"] == [matrix.BASE, matrix.REV] and site_guest.REV == matrix.REV, "revisions")
    require(law5["inputs_sha256"] == matrix.digest(HERE / "law5/inputs.json") and
            law5["replay_sha256"] == matrix.digest(HERE / "law5/replay.py"), "fixture hash")
    for index, rev in enumerate(builds["revisions"]):
        raw = subprocess.check_output(["git", "--no-replace-objects", "show",
                                      rev + ":HearthAV/src/audit_policy/shipping_manifest.json"], cwd=ROOT)
        manifest = json.loads(raw)
        require(hashlib.sha256(raw).hexdigest() == law5["shipping_sha256"] and
                manifest["sha256"] == law4["shipping_sha256"], "shipping manifest")
        require(len(manifest["worker_preloads"]) == law4["worker_preloads"] == 37, "preload roster")
        side = ("before", "after")[index]
        for key, trials in builds["builds"].items():
            review = law4["editions"]["execution" if key == "gate" else key][side]
            require((trials[index]["caches"], trials[index]["files"]) ==
                    (review["checked_caches"], review["files_with_manifest"]), f"Law 4 {key}")
        for name, key in (("ordinary", "ordinary"), ("gate_only", "gate"), ("gate_cpython", "site")):
            seen = law5["runs"][rev][name]
            require(seen["source_count"] == 140 and seen["cache_count"] == seen["all_selected_loads"] ==
                    builds["builds"][key][index]["caches"], f"Law 5 {name}")
        for row in workers["runs"]:
            if row["side"] == side:
                require(row["caches"] == builds["builds"]["site"][index]["caches"] and
                        row["preload_count"] == law4["worker_preloads"], "staged worker")
    print("Verified the common source, launcher and cache counts against both independent reviews")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--followups", action="store_true", help="also replay the two independent fixture suites")
    args = parser.parse_args()
    builds, workers = read("builds.json"), read("startup.json")
    matrix.validate(builds)
    startup.verify(workers)
    compare_inventories(builds, workers, read("law4/results.json"), read("law5/results.json"))
    site_guest.verify(HERE / "guest", site_guest.sources())
    if args.followups:
        sys.path.insert(0, str(HERE.parent))
        import replay
        replay.receipts(HERE / "law4", (("review", "results"),))
        replay.run("packaging/law5/replay.py", "--verify")
        print("Independent Law 4 and Law 5 package receipts reproduced")


if __name__ == "__main__":
    main()
