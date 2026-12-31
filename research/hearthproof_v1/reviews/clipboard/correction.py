#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck the correction with both independent workers and the original public controls."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check
from snapshots import git, require


def law4():
    folder = HERE / "law4"
    script = folder / "review.py"
    expected = json.loads((folder / "results.json").read_bytes())["shared"]
    require(expected["fetch_label_disagreements"] == [4] and len(expected["fetch"]) == 9,
            "unexpected original label discrepancy")
    # Only the helper's fourth answer and its derived disagreement list should change.
    row = expected["fetch"][3]
    require(row["matched"] is False and row["expected"] is True, "wrong correction target")
    row["matched"] = True
    expected["fetch_label_disagreements"] = []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp).resolve()
        for module in runpy.run_path(str(script))["MODULES"]:
            name = f"hearthshell_{module}.py"
            (path / name).write_bytes(git("show", check.CORRECTION + ":" + check.SOURCE + name))
        result = subprocess.check_output([sys.executable, "-IBS", script, path], cwd=path, timeout=30)
    require(check.encode(json.loads(result)) == check.encode(expected), "unexpected Law 4 change")


def law5():
    folder = HERE / "law5"
    worker = runpy.run_path(str(folder / "replay.py"))
    original = json.loads((folder / "results.json").read_bytes())["results"]["after"]
    data = worker["collect"](check.CORRECTION)
    observed = worker["summarize"](*worker["inputs"](), data)
    require(check.encode(observed) == check.encode(original), "unexpected Law 5 change")


if __name__ == "__main__":
    law4()
    law5()
    print("All nine helper labels match. Law 4 and Law 5 public outputs unchanged.", flush=True)
    data = check.schema.read_bounded_json(check.RECEIPT)
    check.verify(data)
    require(check.encode(check.run("outputs", "corrected")) == check.encode(data["outputs"]["after"]),
            "changed public control output")
    print(f"Rechecked all {sum(check.COUNTS.values()):,} controls on {check.CORRECTION[:12]}.")
