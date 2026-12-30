"""Check the trusted validator on recorded Lake output, with and without required fields."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile


HERE = Path(__file__).resolve().parent
GATES = {
    "18f5f4b6": "42b0c847153f03eb695e1877f15b59e7f604ea9abc7c2685a3d06fb1fc268406",
    "ad618766": "7c5ebbe8090b01df665dd7cac73a36308dbf35a75221580ad735763754f822f6",
}
CONTRACT = "2cb59a8ba103ce320f1289d756d0c68dd09affc6af8dbb715d519ace0f6ce5c7"
# Each entry is the original exit code and the exact stdout of a separate Lake run.
FROZEN = {
    "reference": (0, "f70a30a199db37f36e4294b6eb31aef2ccca902462401a9487b676f8e02bda81"),
    "PA-N01": (1, "63e587ba36ada95fe8543177bfe4955a9d1ad9440dbbe1cb0e47d1737d6b8e59"),
    "PA-N05": (1, "dbd397f492268dbcfc6ae1d640bbd85ea60eddcb8c62e4b317e159b6982a7485"),
    "PA-N06": (0, "a880d0505d8b4f0bb51eeea759eb1a090d87df80e273d4a6198cf1ae5c3cea15"),
    "PA-N20": (1, "86e3f1a3f24f84d9621b4e55ffb1ea95e5f5a6ddfdadc0b5a2b931500e015151"),
}


def pinned(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(65536)
    if len(data) == 65536 or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("frozen input digest mismatch")
    return data


def verifier(archive, gate_pin):
    """Import only the byte-pinned review tool in a fresh private directory."""
    gate = pinned(archive / "HearthAV/tools/hearthproof.py", gate_pin)
    with tempfile.TemporaryDirectory(dir="/tmp") as private:
        target = Path(private) / "frozen.py"
        target.write_bytes(gate)
        spec = importlib.util.spec_from_file_location("frozen", target)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def classify(module, code, report, config):
    """Apply the same report-related exception categories as the CLI."""
    try:
        module.validate_report(code, json.dumps(report), config, {})
    except module.Rejected:
        return "rejected"
    except (module.Unavailable, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "inconclusive"
    return "accepted"


def missing_output(report):
    """Drop each required step output in isolation. Keep the actual judgements fixed."""
    body = report["report"]
    for name in sorted(set(body) - {"config", "kernel_reports"}):
        partial = copy.deepcopy(report)
        del partial["report"][name]["output"]
        yield name, partial
    for name in sorted(body["kernel_reports"]):
        partial = copy.deepcopy(report)
        del partial["report"]["kernel_reports"][name]["output"]
        yield name, partial


def report_twins(module, config):
    """Check twelve new paired records using independent sandboxed transcripts."""
    plan = json.loads(pinned(HERE / "law5.json", "8588533df69002e6d6ddf790f257b7bcb3897ec1a4e32ba204fc28d6faab0fd8"))
    records = pinned(HERE / "lake/law5-transcripts.jsonl",
                     "8a164dcd1801c627dd08ea23dfe9c11d6d3aab78945a0cc8fb7e91596078e04a")
    rows = [json.loads(line) for line in records.splitlines()]
    if len(rows) != 12 or len({row["id"] for row in rows}) != 12:
        raise ValueError("invalid number of transcript twins")
    ok = True
    for test, row in zip(plan["probes"], rows, strict=True):
        if row["id"] != test["id"]:
            raise ValueError("transcript identity mismatch")
        original = classify(module, row["exit"], row["transcript"], config)
        other = copy.deepcopy(row["transcript"])
        cursor = other["report"]
        path = test["field"].split(".")
        for field in path[:-1]:
            cursor = cursor[field]
        cursor[path[-1]] = test["replace"]
        if other == row["transcript"]:
            raise ValueError("no variation in test pair")
        changed = classify(module, row["exit"], other, config)
        ok &= original == ("accepted" if row["exit"] == 0 else "rejected")
        ok &= changed == "inconclusive"
        print(json.dumps({"source": row["id"], "full": original, "changed": changed}, sort_keys=True))
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="private extraction of the trusted revision")
    parser.add_argument("--revision", choices=tuple(GATES), default="18f5f4b6")
    parser.add_argument("--twins", action="store_true", help="score the twelve fresh Law 5 pairs")
    args = parser.parse_args()
    module = verifier(args.archive, GATES[args.revision])
    config = json.loads(pinned(args.archive / "HearthAV/proofs/comparator/H1.json", CONTRACT))
    if args.twins:
        return report_twins(module, config)
    ok = True
    for name, (code, pin) in FROZEN.items():
        report = json.loads(pinned(HERE / "lake" / (name + ".json"), pin))
        original = classify(module, code, report, config)
        changed = {key: classify(module, code, partial, config) for key, partial in missing_output(report)}
        ok &= original == ("accepted" if code == 0 else "rejected")
        ok &= len(changed) == 13 and set(changed.values()) == {"inconclusive"}
        print(json.dumps({"source": name, "full": original, "omissions": changed}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
