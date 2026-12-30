"""Freeze, serialize and verify the reviewer-owned C1 public experiment."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import chain
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import h8_truth
import h9_truth

COUNTS = {"graph": 1024, "defect": 1024, "timing": 64,
          "may": 885, "unsupported": 885, "execution": 2163, "full": 2163, "hidden": 2163}
API_ORDER = ["adapt", "summarize", "realize", "observe"]


def line(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode("ascii")


def digest(values):
    result = sha256()
    for value in values:
        result.update(line(value))
    return result.hexdigest()


def ordered():
    """Separate API batches and independently permute their visible requests."""
    indexed = []
    for index, row in enumerate(chain(h8_truth.finite(), h8_truth.boundaries(), h9_truth.finite())):
        api = row[1]["api"]
        order = sha256(f"hearth-c1-public-order-v1/{api}/{index}".encode()).digest()
        indexed.append((API_ORDER.index(api), order, row))
    rows = [row for _, _, row in sorted(indexed)]
    if Counter(key[0] for key, _, _ in rows) != COUNTS:
        raise ValueError("unexpected public challenge dimensions")
    if len({key for key, _, _ in rows}) != len(rows):
        raise ValueError("duplicate scoring key")
    return rows


def inventory(rows):
    """The reviewer binds complete private scoring records and the public bytes."""
    return {
        "version": 1,
        "base": "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2",
        "files": {name: sha256((HERE / name).read_bytes()).hexdigest()
                  for name in ("challenge.py", "h8_truth.py", "h9_truth.py", "score.py")},
        "counts": COUNTS,
        "batches": dict(Counter(task["api"] for _, task, _ in rows)),
        "rows": len(rows),
        "public_sha256": digest(task for _, task, _ in rows),
        "truth_sha256": digest(rows),
    }


def frozen():
    rows = ordered()
    expected = json.loads((HERE / "manifest.json").read_bytes())
    if line(inventory(rows)) != line(expected):
        raise ValueError("reviewer input or truth differs from the C1 freeze")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="verb", required=True)
    sub.add_parser("verify")
    export = sub.add_parser("export")
    export.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = frozen()
    if args.verb == "export":
        args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
        with (args.output / "challenge.jsonl").open("xb") as stream:
            for _, task, _ in rows:
                stream.write(line(task))
    print(json.dumps(inventory(rows), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
