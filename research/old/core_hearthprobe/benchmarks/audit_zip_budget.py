#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Time the two short-name ZIP inventory boundaries, without opening an archive file."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import statistics
import time
import tracemalloc
import zipfile


def load(root):
    code = (root / "inspection.py").resolve(strict=True)
    spec = importlib.util.spec_from_file_location("inspection", code)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.archive_inventory, hashlib.sha256(code.read_bytes()).hexdigest()


def document(count):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as out:
        for n in range(count):
            out.writestr(zipfile.ZipInfo(f"pages/part-{n}.txt"), b"A note for the next meeting.\n",
                         compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def measure(verify, data, accepted):
    expected = (False, False) if accepted else None
    args = (-1, len(data), data)
    if verify(*args) != expected:
        raise RuntimeError("Unexpected inventory classification")
    start = time.process_time_ns()
    for _ in range(200):
        if verify(*args) != expected:
            raise RuntimeError("Inventory changed during measurement")
    elapsed = time.process_time_ns() - start
    return round(elapsed / 200 / 1000, 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path, help="Trusted 32-entry source directory")
    parser.add_argument("--candidate", required=True, type=Path, help="Trusted 64-entry source directory")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid():
        parser.error("Use an ordinary account")
    functions, rows = {}, {}
    for label, source in vars(args).items():
        functions[label], revision = load(source)
        rows[label] = {"inspection_sha256": revision, "counts": {}}
    for count in (32, 33, 64, 65):
        data = document(count)
        for label, fn in functions.items():
            fn(-1, len(data), data)
            tracemalloc.start()
            try:
                fn(-1, len(data), data)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            rows[label]["counts"][count] = {"cpu_us": [], "peak_python_bytes": peak}
        for pair in range(8):
            for label in reversed(functions) if pair % 2 else functions:
                times = rows[label]["counts"][count]["cpu_us"]
                times.append(measure(functions[label], data, count <= (32 if label == "baseline" else 64)))
    for row in rows.values():
        for stats in row["counts"].values():
            stats["median_cpu_us"] = round(statistics.median(stats["cpu_us"]), 3)
    print(json.dumps(rows, indent=2, sort_keys=True))
    old, new = (row["counts"][64] for row in rows.values())
    if new["median_cpu_us"] - old["median_cpu_us"] >= 1000 or new["peak_python_bytes"] >= 150*1024:
        raise SystemExit("Inventory cost exceeded the decision rule")


if __name__ == "__main__":
    main()
