"""Compare a committed raw JSONL reply stream against the frozen C1 oracle."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from challenge import COUNTS, frozen, line


def read_replies(rows, requests, replies, commitment):
    """Reject mismatched, malformed, duplicate-key and noncanonical transcripts."""
    if sha256(replies).hexdigest() != commitment:
        raise ValueError("reply digest differs from commitment")
    if requests != b"".join(line(task) for _, task, _ in rows):
        raise ValueError("input stream differs from frozen public requests")
    lines = replies.splitlines(keepends=True)
    if len(lines) != len(rows):
        raise ValueError("reply count differs from request count")
    results = {}
    for (key, _, _), raw in zip(rows, lines, strict=True):
        value = json.loads(raw)
        if line(value) != raw:
            raise ValueError(f"noncanonical reply for {key}")
        results[key] = value
    return results


def effects(value):
    return type(value) is list and all(item in ("read", "write") for item in value)


def inclusions(results, n, k, mask):
    """Check across submitted replies, preserving order and repetitions."""
    may = results["may", n]
    run = results["execution", n, k]
    view = results[mask, n, k]
    if not all(effects(value) for value in (may, run, view)):
        return False
    wanted = [e for e in run if mask == "full" or e != "write"]
    return view == wanted and set(view) <= set(run) <= set(may)


def assess(rows, results):
    """Exact comparison first, then consistency of the candidate's own outputs."""
    if set(results) != {key for key, _, _ in rows}:
        raise ValueError("missing or extra scores")
    counts = dict.fromkeys(COUNTS, 0)
    by_plane = Counter()
    by_defect = Counter()
    errors = {}
    for key, task, truth in rows:
        group = key[0]
        if line(results[key]) == line(truth):
            counts[group] += 1
            if group == "graph":
                by_plane[key[1]] += 1
            elif group == "defect":
                by_defect[key[2], key[1]] += 1
        else:
            errors.setdefault(group, {"key": key, "task": task,
                                      "expected": truth, "received": results[key]})
    consistent = {"full": 0, "hidden": 0}
    unions = {}
    for key, _, _ in rows:
        if key[0] != "execution":
            continue
        _, n, k = key
        run = results[key]
        if not effects(run):
            unions[n] = None
        elif unions.setdefault(n, set()) is not None:
            unions[n].update(run)
        for mask in consistent:
            if inclusions(results, n, k, mask):
                consistent[mask] += 1
            else:
                errors.setdefault(mask + "_inclusion", {"program": n, "derivation": k})
    exact_unions = sum(observed is not None and sorted(observed) == results["may", n]
                       for n, observed in unions.items())
    if exact_unions != COUNTS["may"]:
        errors["summary_union"] = {"matched": exact_unions}
    return {
        "all_exact": not errors, "denominators": COUNTS, "exact": counts,
        "graphs_by_plane": dict(by_plane),
        "defects_by_plane_and_kind": {f"{p}/{d}": n for (p, d), n in by_defect.items()},
        "ordered_and_included": consistent, "candidate_summary_unions": exact_unions,
        "first_discrepancy_per_group": errors,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--replies", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="published commitment to raw replies")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = frozen()
    requests = args.input.read_bytes()
    results = read_replies(rows, requests, args.replies.read_bytes(), args.sha256)
    report = assess(rows, results)
    report.update(input_sha256=sha256(requests).hexdigest(), reply_sha256=args.sha256)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(report, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")
    return 0 if report["all_exact"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
