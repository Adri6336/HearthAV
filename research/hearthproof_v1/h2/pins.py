"""Immutable H2 inputs. Read bytes once and verify before passing them to CBMC."""

import hashlib
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASELINE = "46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2"
REVIEW = "93917e527942fcbe4e8922a9aab26625bb489f32"
SPEC = "research/hearthproof_v1/h2/review/spec.h"
CBMC_SHA256 = "01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a"
SOURCES = {
    "HearthAV/confinement/lsm/policy.h":
        "7bba447f1e745b9e8aa2937cae1c753f674d532cab24788cfa87afb2c52ca601",
    "HearthAV/confinement/lsm/gate.h":
        "620fb58dba486890c34d9fbd6243d3a381c0824a76c578196173cd48fba47088",
    "research/hearthproof_v1/redteam/pb/cases.json":
        "a1e020d0b01bd195f71801d11bbf42616b3516c804cc157d5d9c1a429ceb442b",
    SPEC: "e49b73e6997cfaef1ef7b910e4b81d92a8b125b7ed745c7b6d1c77be8d38ce9b",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_bytes(data, expected, name):
    if sha(data) != expected:
        raise ValueError(f"H2 pin drift: {name}")
    return data


def load_inputs():
    materials = {}
    for name, expected in SOURCES.items():
        path = ROOT / name
        if name == SPEC and not path.exists():
            # The implementation worktree does not own the independent reviewer files.
            data = subprocess.check_output(["git", "show", f"{REVIEW}:{name}"], cwd=ROOT)
        else:
            data = path.read_bytes()
        materials[path.name] = check_bytes(data, expected, name).decode("ascii")
    return materials


def checker(path):
    path = Path(path).resolve(strict=True)
    check_bytes(path.read_bytes(), CBMC_SHA256, "cbmc")
    version = subprocess.check_output([str(path), "--version"], text=True, timeout=10).strip()
    if version != "6.11.0 (cbmc-6.11.0)":
        raise ValueError("unexpected CBMC version")
    return path, version


if __name__ == "__main__":
    import sys

    _, cbmc_version = checker(sys.argv[1])
    load_inputs()
    print(json.dumps({"cbmc": cbmc_version, "inputs": SOURCES}, indent=2))
