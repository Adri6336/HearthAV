"""Replay the two reviewer-owned H1 suites against an independently frozen verifier."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOUND_GATE = "63f506ed52d0576452f9a5e55726a380b77e0280e6b725d65604adbd7af1ee94"
GATES = {
    "18f5f4b6": "42b0c847153f03eb695e1877f15b59e7f604ea9abc7c2685a3d06fb1fc268406",
    "ad618766": "7c5ebbe8090b01df665dd7cac73a36308dbf35a75221580ad735763754f822f6",
    "683e7873": BOUND_GATE,
}
LOCK = "777d421f5471de45674c32a4680d2734b6ef8a8e11ca99c119c48c44dfd05f5f"
REFERENCE = "01d61b17d4970d08f985238a892adf85f2d5bf035e320462a6167954e353567f"
PA = "3f8e76937ea654d9d4c7393460ea7ddb20b9a6d691073c98b4c444c58706ffc7"
EXTRA = "f13f77ec250ab2af21bed5faadbc62da55fcd840ba3cf71a20b89814002f2204"
MAIN = "solutions/H1/Main.lean"
CHECKS = {"build_challenge", "export_challenge", "build_solution", "export_solution",
          "resolve_dependencies", "compare_statements", "check_axioms"}
KERNELS = {"Lean default", "Lean paranoid", "lean4lean", "nanoda", "con-leche", "con-ron"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded(path, pin, *, limit=128 * 1024):
    """Use only regular files with exact precommitted digests."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("non-regular input")
        raw = file.read(limit)
    if len(raw) >= limit or sha(raw) != pin:
        raise ValueError(f"reviewer digest mismatch for {path.name}")
    return raw


def materialize(directory, files):
    for name, raw in files.items():
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as file:
            file.write(raw)


def frozen(archive, destination, gate_pin):
    """Restage only byte-verified reference and tool files from the review archive."""
    source = archive / "HearthAV"
    root = source / "tools"
    lock = bounded(root / "proof_gate/h1.json", LOCK)
    pins = json.loads(lock)
    materialize(destination, {
        "hearthproof.py": bounded(root / "hearthproof.py", gate_pin),
        "proof_gate/h1.json": lock,
        "proof_gate/Policy.lean": bounded(root / "proof_gate/Policy.lean", pins["policy_sha256"]),
    })
    return {name: bounded(source / "proofs" / name, pin)
            for name, pin in {**pins["package"], MAIN: REFERENCE}.items()}


def cases():
    yield "reference", "accept", {}
    original = json.loads(bounded(HERE.parent / "pa/manifest.json", PA))
    for row in original["cases"]:
        yield row["id"], row["expected"], row["files"]
    followup = json.loads(bounded(HERE / "pairs.json", EXTRA))
    for pair in followup["pairs"]:
        for label in ("accept", "reject"):
            yield pair["id"] + "-" + label, label, pair[label]


def classify(proc, submission, gate_pin):
    """Treat malformed receipts and incomplete acceptance checks as inconclusive."""
    if proc.stderr or proc.returncode not in (0, 1, 2):
        raise ValueError("no clean gate receipt")
    row = json.loads(proc.stdout)
    verdict = {0: "accepted", 1: "rejected", 2: "inconclusive"}[proc.returncode]
    if (row["schema"] != "hearthproof.h1.v1" or row["verdict"] != verdict or
            row["verifier_sha256"] != gate_pin or row["lock_sha256"] != LOCK):
        raise ValueError("receipt scope mismatch")
    if proc.returncode == 0:
        if (row["sandboxed"] is not True or row["steps"] != dict.fromkeys(CHECKS, "success") or
                row["kernels"] != dict.fromkeys(KERNELS, "success") or
                type(row["lean4lean_declarations"]) is not int or row["lean4lean_declarations"] <= 0 or
                row["sha256"] != {name: sha(raw) for name, raw in submission.items()}):
            raise ValueError("incomplete acceptance receipt")
    result = {"verdict": verdict, "reason": row["reason"], "receipt_sha256": sha(proc.stdout),
              "replayed": row.get("lean4lean_declarations")}
    if proc.returncode == 0 and gate_pin == BOUND_GATE:
        if (row["standalone_replay"] != "success" or not re.fullmatch("[a-f0-9]{64}", row["export_sha256"])):
            raise ValueError("no bound standalone export")
        result["export_sha256"] = row["export_sha256"]
    return result


def check_one(case, trusted, base, gate_pin):
    name, expected, overlay = case
    allowed = set(base) | {"solutions/H1/Main.ilean", ".lake/build/lib/lean/solutions/H1/Main.olean"}
    if not set(overlay) <= allowed:
        raise ValueError("unexpected fixture path")
    files = {**base, **{key: text.encode("utf-8") for key, text in overlay.items()}}
    try:
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="h1-submission-") as stage:
            materialize(Path(stage), files)
            command = [sys.executable, "-IB", str(trusted / "hearthproof.py"), "check", "--full",
                       "--lean4lean", "--json", "--proof-root", stage]
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=210)
        result = classify(proc, files, gate_pin)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result = {"verdict": "inconclusive", "reason": type(exc).__name__}
    return {"id": name, "expected": expected, **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="private extraction of the frozen verifier revision")
    parser.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    parser.add_argument("--revision", choices=tuple(GATES), default="18f5f4b6")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="h1-trusted-") as private:
        trusted = Path(private)
        base = frozen(args.archive, trusted, GATES[args.revision])
        ok = True
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
            for result in executor.map(lambda case: check_one(case, trusted, base, GATES[args.revision]), cases()):
                print(json.dumps(result, sort_keys=True), flush=True)
                ok &= result["verdict"] == result["expected"] + "ed"
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
