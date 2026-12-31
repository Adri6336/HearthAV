#!/usr/bin/env python3
"""Replay the original static audit separately from the later HearthAudit S0 and S1 runs."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshots import ROOT, git, invoke, pin, require
from grading import encode, schema

SOURCE = "477953c7105cb9da3b920e502ba12dc6462f6ea1"
PUBLICATION = "097cd1e5eeb8b5bb168f5d409d11586b9cd10a2c"
STUDY = "research/auditing-methods"
REFERENCE = f"{STUDY}/reports/hearthav_static_audit_baseline.json"
EVALUATOR = f"{STUDY}/toolkit/audit_schema.py"
INSTRUMENTS = (EVALUATOR, f"{STUDY}/toolkit/audit_stats.py", f"{STUDY}/metrics_catalog.json")
INPUTS = ("HearthAV/docs/generated/codebase_graph.json", "HearthAV/docs/subsystems.json")


def stage(root, revision, paths):
    for name in paths:
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(git("show", f"{revision}:{name}"))


def measure(root, revision):
    """Only the two JSON inputs vary. Keep the old tool and every output in private storage."""
    stage(root, revision, INPUTS)
    output = root / (revision + ".json")
    result = invoke(root, sys.executable, "-IBS", EVALUATOR, "--generate-baseline", "--output", str(output))
    result.check_returncode()
    return schema.read_bounded_json(output)


def confirm(original, replayed):
    """Require the entire original bundle including its input hashes, except the wall clock."""
    require(encode(original) == encode({**replayed, "generated_at_utc": original["generated_at_utc"]}),
            "original static audit did not reproduce")


def rows(report):
    # Each row repeats the whole graph/manifest digest, even for an unchanged metric.
    return {m["id"]: {k: v for k, v in m.items() if k != "reproducibility_hash"}
            for m in report["metrics"]}


def compare(before, after, revision):
    left, right = rows(before), rows(after)
    require(len(before["metrics"]) == len(after["metrics"]) == len(left) == 72
            and left.keys() == right.keys(), "changed static catalogue")

    def describe(bundle, commit):
        return {"commit": commit, "inputs": bundle["inputs"], "verdict": bundle["summary"]["verdict"],
                "positive_sample_size": [m["id"] for m in bundle["metrics"] if m["sample_size"] > 0]}

    return {"reference_commit": PUBLICATION,
            "before": describe(before, SOURCE), "after": describe(after, revision),
            "changed_metrics": {mid: {"before": left[mid], "after": right[mid]} for mid in left
                                if encode(left[mid]) != encode(right[mid])}}


def replay(candidate=None):
    revision = pin(git("rev-parse", "HEAD").decode().strip() if candidate is None else candidate)
    git("merge-base", "--is-ancestor", SOURCE, PUBLICATION)
    git("merge-base", "--is-ancestor", PUBLICATION, "HEAD")
    git("merge-base", "--is-ancestor", revision, "HEAD")
    saved = schema._read_regular_bytes(ROOT / REFERENCE, 1 << 20)
    require(saved == git("show", f"{PUBLICATION}:{REFERENCE}"), "changed original static audit")
    with tempfile.TemporaryDirectory(prefix="static-reference-") as scratch:
        root = Path(scratch)
        stage(root, SOURCE, INSTRUMENTS)
        baseline = measure(root, SOURCE)
        confirm(json.loads(saved), baseline)
        candidate_result = measure(root, revision) if revision != SOURCE else baseline
    return compare(baseline, candidate_result, revision)


def summary(report):
    left, right = report["before"], report["after"]
    return (f"Original static audit reproduced. {left['commit'][:8]} -> {right['commit'][:8]}  "
            f"rows with samples {len(left['positive_sample_size'])} -> {len(right['positive_sample_size'])}  "
            f"changed rows [{', '.join(report['changed_metrics']) or 'none'}]  "
            f"{left['verdict']} -> {right['verdict']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", help="full ancestor commit ID, defaults to the checked-out commit")
    try:
        print(json.dumps(replay(parser.parse_args().candidate), indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
