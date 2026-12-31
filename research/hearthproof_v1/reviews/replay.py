#!/usr/bin/python3 -IBS
"""Replay the independent parser reviews from trusted, frozen Git history."""

import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main():
    """Keep the original absolute miss visible and fail on any changed observation."""
    law4 = HERE / "law4"
    for row in (law4 / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = row.split()
        if hashlib.sha256((law4 / name).read_bytes()).hexdigest() != expected:
            raise SystemExit(f"Law 4 file changed: {name}")
    for script, receipt in (("controls", "inventory"), ("review", "functional"), ("accounting", "accounting")):
        actual = subprocess.check_output(
            [sys.executable, "-IBS", law4 / f"{script}.py"], cwd=ROOT, timeout=180)
        if actual != (law4 / f"{receipt}.json").read_bytes():
            raise SystemExit(f"Law 4 replay differs: {receipt}")
    print("Law 4 reproduced, including the shared 2,048-word expectation miss", flush=True)
    subprocess.run([sys.executable, "-IBS", HERE / "law5_review.py", "--verify"],
                   cwd=ROOT, check=True, timeout=180)


if __name__ == "__main__":
    main()
