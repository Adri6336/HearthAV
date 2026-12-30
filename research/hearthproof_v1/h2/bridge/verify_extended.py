#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck the seven original obligations plus the independent fixed-query corollary."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_bridge as original

SPEC = "8d4e0c2a642c2cc9362f3938cc5cefb7bb6a556c"
PROOFS = "70f74a36dade543fa07766d12cd122ad6e51f115"


def project(checker, hp, lock):
    files, prior = original.bridge_project(checker, hp, lock)
    cfg_raw = checker.pinned(HERE / "fixed.json", SPEC)
    cfg = hp.strict_json(cfg_raw)
    targets = prior["theorem_names"] + ["HearthProof.H2.fixedSubstitution"]
    checker.require(cfg == (prior | {"theorem_names": targets, "solution_module": "H2.FixedSolution",
                                     "challenge_module": "H2.FixedChallenge"}), "bridge scope changed")
    checker.pinned(HERE / "verify_bridge.py", "21eb97e7a59cd01a2453cc92ac32814503a292d7")
    files["contract.json"] = cfg_raw
    files["H2/FixedContract.lean"] = checker.pinned(HERE / "H2/FixedContract.lean", SPEC)
    files["H2/FixedSolution.lean"] = checker.pinned(HERE / "H2/FixedSolution.lean", PROOFS)
    del files["H2/Challenge.lean"]
    reference = "import H2.FixedContract\n" + "".join(
        f"theorem {name} : {checker.claim(name)} := by sorry\n" for name in targets)
    files["H2/FixedChallenge.lean"] = reference.encode()
    return files, cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", type=Path, help="trusted Linux x86-64 Lean 4.37.0 directory")
    args = parser.parse_args()
    checker = original.load_checker()
    hp, lock = checker.host_tools()
    files, cfg = project(checker, hp, lock)
    receipt = dict(schema="hearthproof.h2.bridge.v2", claims_revision=SPEC, proofs_revision=PROOFS,
                   first_claims_revision=original.SPEC, first_proofs_revision=original.PROOFS,
                   driver_sha256=checker.sha(Path(__file__).read_bytes()),
                   host_tool_sha256=checker.TOOL_HASH, shared_checker_sha256=original.DRIVER_SHA,
                   lean_commit=lock["lean_commit"], permitted_axioms=cfg["permitted_axioms"],
                   sha256={key: checker.sha(value) for key, value in files.items()})
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="h2-extended-") as tmp:
        checker.check(Path(tmp) / "project", hp, files, cfg, lock,
                      (args.toolchain or hp.DEFAULT_LEAN).resolve(strict=True), receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
