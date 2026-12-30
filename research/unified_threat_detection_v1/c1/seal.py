"""Verify six public C1 runs and publish one deduplicated set of response bytes."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign import OUTPUTS, bind, save
from history import FIXED, FREEZE, fixed, original
from sources import PUBLIC_SHA256, manifest
from wire import canonical, digest

RUNS = ("host-1", "host-2", "guest-direct-1", "guest-phase2-1", "guest-direct-2", "guest-phase2-2")
METADATA = ("manifest.json", "boot-1.json", "boot-2.json", *(f"{run}.json" for run in RUNS))


def commitment(raw):
    """Check all deterministic outputs and their ties to sources, runs and modes."""
    meta = {name: json.loads(raw[name]) for name in METADATA}
    pin = meta["manifest.json"]
    if pin["head"] == FREEZE:
        expected = original()
    elif pin["baseline"] == FIXED:
        expected = fixed(pin["head"])
    else:
        expected = manifest() | {"head": pin["head"]}
    if expected != pin:
        raise ValueError("Source digests differ from the measured harness")
    contents = {name: raw[path] for name, path in OUTPUTS.items()}
    replies = {k: v.decode("ascii") for k, v in contents.items()}
    replies["corpus"] = json.loads(replies["corpus"])
    for run in RUNS:
        info = meta[f"{run}.json"]
        mode = "phase2" if "phase2" in run else "direct"
        actual = bind({"meta": info, **replies}, mode, pin)
        if actual != contents:
            raise ValueError(f"{run}: divergent public results")
        if run.startswith("guest"):
            boot = meta[f"boot-{run[-1]}.json"]
            if (boot["guest_kernel"] != info["kernel"] or boot["exit_code"] != 0
                    or boot["landlock_abi"] < 1 or boot["cpus"] != 2 or boot["memory_mib"] != 2048
                    or info["uid"] != 1000 or info["cpus"] != 2):
                raise ValueError(f"{run}: inconsistent VM metadata")
    return {
        "freeze": FREEZE, "candidate": pin["candidate"], "challenge": pin["challenge"],
        "run_revision": pin["head"], "public_sha256": PUBLIC_SHA256,
        "outputs": {name: {"bytes": len(raw[name]), "sha256": digest(raw[name])}
                    for name in OUTPUTS.values()},
        "run_files": {name: digest(raw[name]) for name in METADATA},
    }


def read(directory):
    return {name: (directory / name).read_bytes() for name in (*OUTPUTS.values(), *METADATA)}


def publish(raw_dir, evidence):
    raw = read(raw_dir)
    seal = commitment(raw)
    if seal["run_revision"] != FREEZE:
        raise ValueError("Only the registered campaign can create the original commitment")
    evidence.mkdir(parents=True, exist_ok=False)
    for name, contents in raw.items():
        save(evidence / name, contents)
    save(evidence / "commitment.json", canonical(seal))


def check(evidence, replay=None):
    actual = commitment(read(evidence))
    if (actual["run_revision"] != FREEZE
            or canonical(actual) != (evidence / "commitment.json").read_bytes()):
        raise ValueError("Evidence does not match the original commitment")
    if replay and commitment(read(replay))["outputs"] != actual["outputs"]:
        raise ValueError("Replay does not match the original outputs")
    return actual["outputs"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--publish", type=Path, help="new evidence from the original run directory")
    group.add_argument("--compare", type=Path, help="additional fresh run directory")
    args = parser.parse_args()
    if args.publish:
        publish(args.publish, args.evidence)
    print(check(args.evidence, args.compare))
