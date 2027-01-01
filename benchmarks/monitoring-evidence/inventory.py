#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Measure completeness before, at and beyond the autostart inventory limit in a VM."""
import argparse
from collections import Counter
import json
from pathlib import Path
import resource
import statistics
import subprocess
import sys
import tempfile
import time

TREE = Path(__file__).resolve().parents[2] / "HearthAV"


def ms(start):
    return round((time.perf_counter() - start) * 1000, 2)


def snapshot(healer):
    paths = (healer._manifest_path, healer._sig_path, healer._anchor_path)
    return tuple(path.read_bytes() for path in paths) if paths[0].exists() else None


def compare(root, count):
    # Never import both implementations into the same interpreter.
    source = TREE / "src/immune"
    sys.path.insert(0, str(source))
    from hearth_immune_persist import PersistenceHealer
    from hearth_immune_verify import PostHealVerifier
    from hi_bindings import HICore
    if Path(sys.modules["hearth_immune_persist"].__file__).parent != source:
        raise RuntimeError("unexpected module origin")
    core = HICore(TREE / "prebuilt/libhi_core.so")
    state = root / "state"
    options = dict(
        home_root=root / "home", sys_root=root / "sys",
        baseline_dir=state / "baseline", vault_dir=state / "vault", core=core,
        mountinfo_path=root / "no-mounts", sign_key=b"t" * 32,
    )
    healer = PersistenceHealer(**options)
    prior = snapshot(healer)
    row = dict(population=count)
    start = time.perf_counter()
    try:
        manifest = healer.capture_baseline(label=f"trial-{count}")
    except ValueError as exc:
        if not hasattr(exc, "code"):
            raise
        row.update(capture=exc.code, captured=None)
    else:
        row.update(capture="published", captured=len(manifest["files"]))
    row["capture_ms"] = ms(start)
    row["unchanged"] = snapshot(healer) == prior if prior else None
    reader = PersistenceHealer(**options)
    start = time.perf_counter()
    row["loaded"] = reader.load_baseline()
    row["load_ms"] = ms(start)
    row["retained"] = len(reader._baseline_files)
    start = time.perf_counter()
    diffs = reader.scan_diffs(full_verify=True)
    row["full_scan_ms"] = ms(start)
    row["diffs"] = dict(Counter(d["kind"] for d in diffs))
    warm = []
    for _ in range(3):
        start = time.perf_counter()
        again = reader.scan_diffs()
        warm.append(ms(start))
        if dict(Counter(d["kind"] for d in again)) != row["diffs"]:
            raise RuntimeError("repeated scan disagrees")
    row["warm_ms_med3"] = statistics.median(warm)
    verifier = PostHealVerifier(
        proc_root=root / "proc", boot_root=root / "boot", bpf_root=root / "bpf",
        mountinfo_path=root / "no-mounts", persist_healer=reader, core=core,
    )
    row["verdict"] = verifier.verify("inventory").verdict.value
    row["rss_peak_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(row, sort_keys=True), flush=True)


def measure():
    """Use one private tree across captures. Each reader starts in a fresh interpreter."""
    rows = []
    with tempfile.TemporaryDirectory(prefix="inventory-lab-") as tmp:
        root = Path(tmp)
        (root / "sys").mkdir()
        (root / "proc").mkdir()
        apps = root / "home/.config/autostart"
        apps.mkdir(parents=True)
        previous = 0
        for n in (4095, 4096, 4097):
            for index in range(previous, n):
                (apps / f"{index:05}.desktop").write_bytes(b"# inert inventory sample\n")
            previous = n
            child = subprocess.run(
                [sys.executable, "-IB", __file__, "--fixture", tmp, "--count", str(n)],
                capture_output=True, check=True, timeout=120, text=True,
            )
            rows.append(json.loads(child.stdout))
            if sum(1 for _ in apps.iterdir()) != n:
                raise RuntimeError("scan modified the fixture")
    print(json.dumps(rows, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--fixture", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--count", type=int, choices=(4095, 4096, 4097), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (args.fixture is None) != (args.count is None):
        parser.error("incomplete fixture")
    if args.fixture is None:
        measure()
    else:
        compare(args.fixture, args.count)
