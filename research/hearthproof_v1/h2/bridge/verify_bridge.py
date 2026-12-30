#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the seven H2 composition lemmas with the frozen research-only C1 checker."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
DRIVER = ROOT / "research/unified_threat_detection_v1/c1/proofs/verify.py"
DRIVER_SHA = "6e5a783294498316771608bbf6ecc25b1442eded319004bdb1147504f444a052"
SPEC = "6ed4c9379f930900d18f889b156c0583d7aa2259"
PROOFS = "0bc962f1efa36361294c8e7afc8f9d545e7626ca"


def load_checker():
    if DRIVER.is_symlink() or sha256(DRIVER.read_bytes()).hexdigest() != DRIVER_SHA:
        raise ValueError("Unexpected shared proof checker")
    sys.path.insert(0, str(DRIVER.parent))
    import verify
    return verify


def bridge_project(checker, hp, lock):
    """Only the disposable reference declares placeholders for statement comparison."""
    files = {}
    for name in ("lean-toolchain", "lake-manifest.json"):
        raw = checker.pinned(ROOT / "HearthAV/proofs" / name, checker.C0)
        checker.require(checker.sha(raw) == lock["package"][name], name)
        files[name] = raw
    for name in ("H2/Contract.lean", "contract.json"):
        files[name] = checker.pinned(HERE / name, SPEC)
    files["H2/Solution.lean"] = checker.pinned(HERE / "H2/Solution.lean", PROOFS)
    cfg = hp.strict_json(files["contract.json"])
    goals = cfg["theorem_names"]
    checker.require(len(goals) == len(set(goals)) == 7, "wrong bridge goal count")
    checker.require(cfg["permitted_axioms"] == ["propext", "Classical.choice", "Quot.sound"],
                    "unexpected bridge axioms")
    reference = "import H2.Contract\n" + "".join(
        f"theorem {name} : {checker.claim(name)} := by sorry\n" for name in goals)
    files["H2/Challenge.lean"] = reference.encode()
    files["lakefile.toml"] = checker.LAKE.replace(b'"C1"', b'"H2"')
    return files, cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", type=Path, help="trusted Linux x86-64 Lean 4.37.0 directory")
    args = parser.parse_args()
    checker = load_checker()
    hp, lock = checker.host_tools()
    files, cfg = bridge_project(checker, hp, lock)
    receipt = dict(schema="hearthproof.h2.bridge.v1", claims_revision=SPEC, proofs_revision=PROOFS,
                   host_tool_sha256=checker.TOOL_HASH, shared_checker_sha256=DRIVER_SHA,
                   driver_sha256=checker.sha(Path(__file__).read_bytes()),
                   lean_commit=lock["lean_commit"], permitted_axioms=cfg["permitted_axioms"],
                   sha256={key: checker.sha(value) for key, value in files.items()})
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="h2-bridge-") as tmp:
        checker.check(Path(tmp) / "project", hp, files, cfg, lock,
                      (args.toolchain or hp.DEFAULT_LEAN).resolve(strict=True), receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
