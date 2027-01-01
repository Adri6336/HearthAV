#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Measure how many distinct document versions repeated maintenance passes can protect."""
import json
from pathlib import Path
import statistics
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
import _paths  # noqa: F401
from hearth_immune_shadow import ShadowJournal


def exercise(root: Path, count=96, batch=16):
    docs = root / "Documents"
    docs.mkdir()
    paths = [docs / f"draft-{i:03}.txt" for i in range(count)]
    journal = ShadowJournal(root / "shadow", root / "vault", [docs])
    elapsed, results = [], {}
    try:
        for version in ("first", "edited"):
            for path in paths:
                path.write_bytes((version + path.name).encode().ljust(4096, b" "))
            covered = []
            for _ in range(count // batch):
                start = time.process_time_ns()
                n = journal.preserve_clean_directory(docs, allowed_suffixes={".txt"}, max_files=batch)
                elapsed.append((time.process_time_ns() - start) / 1e6)
                if not 0 <= n <= batch:
                    raise RuntimeError("maintenance exceeded the per-directory limit")
                same = 0
                for path in paths:
                    copy = journal._clean_baselines.get(str(path))
                    if copy is not None and Path(copy.shadow_path).read_bytes() == path.read_bytes():
                        same += 1
                covered.append(same)
            results[version] = covered
        results["median_cpu_ms_per_pass"] = round(statistics.median(elapsed), 3)
        return results
    finally:
        if hasattr(journal, "close"):
            journal.close()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp)), sort_keys=True))
