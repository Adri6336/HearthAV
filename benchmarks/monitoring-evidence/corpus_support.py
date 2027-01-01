#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Measure observable fields and split overlap in an offline ISO lab export."""
from collections import Counter, defaultdict
import csv
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "HearthAV/tests"))
import _paths  # noqa: F401
from hearth_immune_ml import FEATURE_NAMES


def streams(root, group):
    """Check the files selected by the caller against the local inventory."""
    manifest = root / "manifests/MANIFEST.sha256"
    known = {}
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name.startswith("data/" + group + "/"):
            if name in known:
                raise ValueError("duplicate shard")
            known[name] = digest
    actual = {p.relative_to(root).as_posix(): p for p in (root / "data" / group).rglob("*.gz")}
    if not known or known.keys() != actual.keys():
        raise ValueError("missing or extra shard")
    for name in sorted(actual):
        source = actual[name]
        if source.stat().st_size > 32 * 1024**2 or sha256(source.read_bytes()).hexdigest() != known[name]:
            raise ValueError("shard size or checksum differs from inventory")
        with gzip.open(source, "rt", newline="") as stream:
            yield stream


def ambient(root):
    """Group by distribution and relative timestamp, which may span several runs."""
    active = Counter()
    ticks = defaultdict(set)
    pids = set()
    varying = defaultdict(set)
    rows = 0
    for stream in streams(root, "immune_16ch"):
        reader = csv.reader(stream)
        columns = next(reader)
        # This export has two 'threads' and 'sockets' columns. The normalized
        # features are the final 16 fields. Do not silently select the raw fields.
        if tuple(columns[-16:]) != FEATURE_NAMES:
            raise ValueError("different feature schema")
        pid, distro, at = (columns.index(k) for k in ("pid", "distro", "t_rel_s"))
        for row in reader:
            if len(row) != len(columns):
                raise ValueError("misaligned sample")
            key = row[distro], float(row[at])
            ticks[key].add(int(row[pid]))
            pids.add(int(row[pid]))
            values = tuple(map(float, row[-16:]))
            for channel, value in zip(FEATURE_NAMES, values):
                if not 0 <= value <= 1:
                    raise ValueError("unnormalized feature")
                if value:
                    active[channel] += 1
            varying[key].add(values[12])
            rows += 1
    edges = Counter()
    for stream in streams(root, "provenance_edges"):
        for line in stream:
            record = json.loads(line)
            if record["edge_kind"].startswith("file_"):
                edges["file_edges"] += 1
                edges["zero_source_pid"] += int(record["src_pid"] == 0)
    return dict(samples=rows, distinct_distros=len({k[0] for k in ticks}), ticks=len(ticks),
                distinct_pid_counts=dict(Counter(map(len, ticks.values()))),
                pid_min=min(pids), pid_max=max(pids), nonzero=dict(active),
                ticks_with_rename_variation=sum(len(v) > 1 for v in varying.values()), **edges)


def overlap(root):
    """Group the supplied static records by content without loading any file bytes."""
    by_content = {}
    splits = {}
    rows = 0
    for stream in streams(root, "ml_tables"):
        reader = csv.reader(stream)
        columns = next(reader)
        ix, side, split, stratum = (columns.index(c) for c in ("content_sha256", "side", "ml_split", "stratum"))
        for row in reader:
            key = bytes.fromhex(row[ix])
            if len(key) != 32 or row[side] not in ("benign", "redteam"):
                raise ValueError("unexpected static identity or side")
            split_bit = splits.setdefault(row[split], 8 << len(splits))
            flags = 1 if row[side] == "benign" else 2
            if row[stratum] == "redteam_offensive_payload":
                flags |= 4
            by_content[key] = by_content.get(key, 0) | flags | split_bit
            rows += 1
    return dict(rows=rows, unique_hashes=len(by_content), splits=sorted(splits),
                multiple_splits=sum((v >> 3).bit_count() > 1 for v in by_content.values()),
                both_sides=sum(v & 3 == 3 for v in by_content.values()),
                benign_and_payload_label=sum(v & 5 == 5 for v in by_content.values()))


if __name__ == "__main__":
    export = Path(sys.argv[1])
    print(json.dumps(ambient(export / "ambient-data"), sort_keys=True), flush=True)
    if (export / "scan-data").is_dir():
        print(json.dumps(overlap(export / "scan-data"), sort_keys=True))
