#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck coverage.probe findings on the complete distributor samples.

In a dedicated replay VM copy the earlier version of hearthprobe_containers.py
from 1d73fc3 as prior_containers.py beside the guest scripts. Input to stdin
is one partition's original manifest and list of flagged path identifiers.
These identifiers are used for pairing only and never printed.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from guest_distribution import PARTS, inventory, require, write
from guest_distribution_detail import tar_control
from guest_distribution_replay import GUEST, verify

PRIOR = "843c52c9e58b112817db8b650d947098bf649aa54b1d110e42d0078c0338cf3a"
CURRENT = "c3ad17254ad4d52ef1713d12a10fcad09a82a7250bc90f90bdf96857affa47d8"
TAR = {"archive:tar_member_truncated", "archive:tar_header_checksum", "archive:tar_end_unverified"}


def module():
    path = ROOT / "prior_containers.py"
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
            and info.st_size <= 256 * 1024, "Wrong comparison module")
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == PRIOR, "Wrong comparison digest")
    spec = importlib.util.spec_from_file_location("prior_containers", path)
    previous = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = previous
    exec(compile(source, str(path), "exec"), previous.__dict__)
    return previous


def measure(entries, wanted):
    import hearthprobe
    import hearthprobe_containers
    import inspection
    import scanner
    before = module()
    require(hashlib.sha256(Path(hearthprobe_containers.__file__).read_bytes()).hexdigest() == CURRENT,
            "Wrong integrated module")
    partial = ("limit", inspection.PROBE_PARTIAL)
    results, mismatches, headers, retired = Counter(), Counter(), Counter(), Counter()
    for path, st, key in entries:
        if key.hex() not in wanted:
            continue
        with scanner.regular(path) as fd:
            require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Input changed")
            head, data, _ = scanner._samples(path, fd, st)
            with patch.object(hearthprobe, "inspect_containers_and_carve", before.inspect_containers_and_carve):
                old, prior_input = scanner._static(path, fd, st)
                first = hearthprobe.inspect_containers_and_carve(path, data)
            new, current_input = scanner._static(path, fd, st)
            second = hearthprobe.inspect_containers_and_carve(path, data)
            require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Observation changed")
        results["files"] += 1
        results["earlier_probe_limit"] += int(partial in old)
        results["current_probe_limit"] += int(partial in new)
        results["other_observations"] += sum(x != partial for x in old)
        for field in ("signals", "extracted_views"):
            results[field] += len(first[field])
            if first[field] != second[field]:
                mismatches[field] += 1
        if prior_input != current_input:
            mismatches["sample"] += 1
        if partial not in old:
            mismatches["prior_limit_missing"] += 1
        if [x for x in old if x != partial] != [x for x in new if x != partial]:
            mismatches["other_findings"] += 1
        old_limits, new_limits = Counter(first["limits"]), Counter(second["limits"])
        removed = old_limits - new_limits
        if new_limits - old_limits:
            mismatches["new_limits"] += 1
        if removed:
            results["changed_limits"] += 1
            if removed != Counter(TAR):
                mismatches["unexpected_retirement"] += 1
            retired.update({k: n for k, n in removed.items() if k in TAR})
            headers[tar_control(head)] += 1
        if partial not in new and (not removed or new_limits):
            mismatches["missing_limit"] += 1
    require(results["files"] == len(wanted), "Incomplete comparison")
    return dict(measured=results, differences=mismatches, header_control=headers, retired=retired)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("distro", choices=GUEST)
    parser.add_argument("part", type=int, choices=range(PARTS))
    args = parser.parse_args()
    root = Path("/mnt") / (args.distro + "-root")
    app = Path.home() / "distro-reeval"
    verify(args.distro, root, app)
    info = json.load(sys.stdin)
    wanted = set(info["subjects"])
    require(0 < len(wanted) == len(info["subjects"]) and all(
        re.fullmatch("[0-9a-f]{64}", key) and int(key[:2], 16) % PARTS == args.part for key in wanted),
        "Invalid comparison panel")
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(home)
        sys.path.insert(0, str(app))
        entries, _, manifest = inventory(root, args.part)
        require(manifest == info["manifest"], "Changed inventory")
        write(distro=args.distro, part=args.part, manifest=manifest, **measure(entries, wanted))


if __name__ == "__main__":
    main()
