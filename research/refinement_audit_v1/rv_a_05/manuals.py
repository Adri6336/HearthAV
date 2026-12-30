#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare offline scanner outcomes on an unchanged local set of system manuals."""

import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(rows):
    encoded = json.dumps(rows, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def scan(path):
    import hearthprobe

    body = path.read_bytes()
    result = hearthprobe.scan_bytes(path.name, body)
    return {
        "path": str(path), "sha256": hashlib.sha256(body).hexdigest(), "size": len(body),
        "detected": result["detected"], "score": result["score"],
        "signals": sorted(s["code"] for s in result["signals"]), "limits": result.get("limits", []),
    }


def rust(cli, paths, *, full_path):
    hints = [str(p) if full_path else p.name for p in paths]
    requests = "".join(json.dumps({"path": str(p), "hint": hint}) + "\n"
                       for p, hint in zip(paths, hints, strict=True))
    raw = subprocess.check_output(
        [str(cli.resolve(strict=True)), "--mode", "hinted", "--manifest-jsonl", "-"],
        input=requests, text=True, timeout=600,
    )
    results = []
    for p, hint, line in zip(paths, hints, raw.splitlines(), strict=True):
        record = json.loads(line)
        if (record["path"] != str(p) or record["hint_name"] != hint or record.get("error")
                or record["size_bytes"] != p.stat().st_size
                or record["bytes_scanned"] != record["size_bytes"]):
            raise ValueError(f"invalid result for {p}")
        del record["elapsed_ms"]
        results.append(record)
    return results


def rust_summary(records):
    return {"flagged": sum(r["detected"] for r in records),
            "limited": sum(r["incomplete"] for r in records), "sha256": digest(records)}


def sample(checkout, cli, jobs):
    for domain in ("scanning", "hearthshell", "immune", "monitoring", "audit_policy"):
        sys.path.insert(0, str(checkout / "HearthAV/src" / domain))
    paths = sorted(p for p in Path("/usr/share/man").glob("man[1-9]/*.gz")
                   if p.is_file() and not p.is_symlink())
    if not paths:
        raise ValueError("no eligible local manuals")
    before = [p.stat() for p in paths]
    rs = rust(cli, paths, full_path=True)
    short = rust(cli, paths, full_path=False)
    differences = sum(dict(a, hint_name=b["hint_name"]) != b for a, b in zip(rs, short, strict=True))
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
        py = list(pool.map(scan, paths, chunksize=16))
    for path, stamp, row, native in zip(paths, before, py, rs, strict=True):
        after = path.stat()
        if (stamp.st_ino != after.st_ino or stamp.st_mtime_ns != after.st_mtime_ns
                or row["size"] != native["size_bytes"] or path.is_symlink()):
            raise ValueError(f"input changed during collection at {path}")
    corpus = "".join(f"{row['sha256']}  {row['path']}\n" for row in py)
    return {
        "count": len(py), "corpus_sha256": hashlib.sha256(corpus.encode()).hexdigest(),
        "python": {"flagged": sum(r["detected"] for r in py),
                   "limited": sum(bool(r["limits"]) for r in py), "sha256": digest(py)},
        "rust": rust_summary(rs),
        "rust_basename": rust_summary(short),
        "rust_hint_differences_excluding_echo": differences,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="trusted local repository root")
    parser.add_argument("cli", type=Path, help="matching trusted probe_cli example")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 9))
    parser.add_argument("--compare", type=Path, help="previous JSON receipt for this machine")
    args = parser.parse_args()
    result = sample(args.checkout.resolve(strict=True), args.cli, args.jobs)
    print(json.dumps(result, sort_keys=True, indent=2))
    if args.compare:
        prior = json.loads(args.compare.read_bytes())
        if prior["corpus_sha256"] != result["corpus_sha256"]:
            raise SystemExit("different manual input sets")
        if prior != result:
            raise SystemExit("scanner outcomes differ, investigate before accepting")


if __name__ == "__main__":
    main()
