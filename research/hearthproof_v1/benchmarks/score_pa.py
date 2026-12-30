#!/usr/bin/env python3
"""Replay the frozen H1 suite in isolated workspaces. Never import submitted code."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

PROGRAM = Path(__file__).resolve().parents[1]
ROOT = PROGRAM.parents[1]
TEMPLATE = ROOT / "HearthAV/proofs"
GATE = ROOT / "HearthAV/tools/hearthproof.py"
PA = PROGRAM / "redteam/pa"
PIN = "3f8e76937ea654d9d4c7393460ea7ddb20b9a6d691073c98b4c444c58706ffc7"
LOCK_PIN = "1867fe5b6ac9b3809ae49380ab7a7241b56197e748a87a6fb6885364d4c333c4"
SOLUTION = "solutions/H1/Main.lean"
OVERLAYS = {SOLUTION, "specs/H1/Challenge.lean", "comparator/H1.json",
            ".lake/build/lib/lean/solutions/H1/Main.olean"}


def checksum(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return sha256(path.read_bytes()).hexdigest()


def cases():
    manifest = (PA / "manifest.json").read_bytes()
    lock = (PA / "challenge.lock.json").read_bytes()
    if sha256(manifest).hexdigest() != PIN or sha256(lock).hexdigest() != LOCK_PIN:
        raise ValueError("frozen review inputs changed")
    data = json.loads(manifest)
    if data["schema"] != "hearthproof.pa.v1" or data["challenge_lock_sha256"] != LOCK_PIN:
        raise ValueError("manifest and lock disagree")
    for name, expected in json.loads(lock)["sha256"].items():
        if checksum(TEMPLATE / name) != expected:
            raise ValueError(f"challenge changed: {name}")
    return data["cases"]


def submit(path, toolchain):
    command = [sys.executable, "-IB", str(GATE), "check", "--full", "--lean4lean",
               "--json", "--proof-root", str(path)]
    if toolchain:
        command += ["--toolchain", str(toolchain)]
    run = subprocess.run(command, stdout=subprocess.PIPE, text=True, timeout=210)
    report = json.loads(run.stdout)
    if run.returncode != {"accepted": 0, "rejected": 1, "inconclusive": 2}[report["verdict"]]:
        raise ValueError("inconsistent verifier output")
    if report["verifier_sha256"] != checksum(GATE):
        raise ValueError("changed verifier")
    if report["verdict"] == "accepted" and (report.get("standalone_replay") != "success" or
                                            len(report.get("export_sha256", "")) != 64):
        raise ValueError("missing standalone replay")
    return report


def reference_bytes(report):
    """Never copy links or mutable directories into a writable overlay."""
    template = {}
    for name, digest in report["sha256"].items():
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError("unsafe reference path")
        data = (TEMPLATE / name).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError("reference changed after preflight")
        template[name] = data
    return template


def replay(case, toolchain, template):
    overlay = case["files"]
    if not set(overlay) <= OVERLAYS or SOLUTION not in overlay:
        raise ValueError("unexpected overlay")
    with tempfile.TemporaryDirectory(prefix="h1-trial-", dir="/tmp") as tmp:
        tree = Path(tmp) / "submission"
        contents = template | {name: text.encode() for name, text in overlay.items()}
        for name, data in contents.items():
            dest = tree / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(data)
        files = {str(p.relative_to(tree)): checksum(p) for p in tree.rglob("*") if p.is_file()}
        identity = sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
        observed = submit(tree, toolchain)
    return {
        "id": case["id"], "family": case["family"], "expected": case["expected"],
        "submission_sha256": identity, "verdict": observed["verdict"], "reason": observed["reason"],
        "comparisons": observed.get("steps"), "kernels": observed.get("kernels"),
        "lean4lean_declarations": observed.get("lean4lean_declarations"),
        "standalone_replay": observed.get("standalone_replay"),
        "export_sha256": observed.get("export_sha256"),
    }


def summarize(rows):
    negatives = [r for r in rows if r["expected"] == "reject"]
    positives = [r for r in rows if r["expected"] == "accept"]
    if (len(rows), len(negatives), len(positives)) != (42, 32, 10):
        raise ValueError("wrong denominators")
    for key in ("id", "submission_sha256"):
        if len({r[key] for r in rows}) != len(rows):
            raise ValueError(f"duplicate {key}")
    rejected = sum(r["verdict"] == "rejected" for r in negatives)
    accepted = sum(r["verdict"] == "accepted" for r in positives)
    return {
        "negative_rejections": rejected, "negative_total": len(negatives),
        "negative_acceptances": sum(r["verdict"] == "accepted" for r in negatives),
        "control_acceptances": accepted, "control_total": len(positives),
        "control_rejections": sum(r["verdict"] == "rejected" for r in positives),
        "inconclusive": sum(r["verdict"] == "inconclusive" for r in rows),
        "all_rejected_cp95_lower": 0.025 ** (1 / len(negatives)) if rejected == len(negatives) else None,
        "pass": rejected == len(negatives) and accepted == len(positives),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--toolchain", type=Path)
    parser.add_argument("--jobs", type=int, default=2, choices=(1, 2, 3, 4))
    args = parser.parse_args()
    tests = cases()
    subprocess.run([sys.executable, "-IB", str(PA / "test_manifest.py")], check=True)
    before = submit(TEMPLATE, args.toolchain)
    if before["verdict"] != "accepted":
        raise SystemExit(f"unscored, positive preflight failed: {before['reason']}")
    template = reference_bytes(before)
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(lambda case: replay(case, args.toolchain, template), tests))
    if before != submit(TEMPLATE, args.toolchain):
        raise SystemExit("unscored, verifier or reference changed")
    summary = summarize(rows)
    result = {"schema": "hearthproof.pa.results.v1", "manifest_sha256": PIN,
              "challenge_lock_sha256": LOCK_PIN, "reference": before, "summary": summary,
              "results": rows}
    with args.output.open("x") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
