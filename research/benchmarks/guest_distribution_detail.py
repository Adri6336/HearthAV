#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Follow up on aggregate limits and peak RSS in Mint discovery data.

Run in a second isolated Ubuntu VM. Mount the verified Mint image, use
the two approved portable builds, and copy the companion inventory and
worker-memory helpers into the same private benchmark folder. For limits
provide a JSON array of path hashes from the frozen trial's finding rows.
No paths, file contents, or dynamic diagnostic text are reported.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_worker_memory import snapshot
from guest_distribution import controls, inventory, require, write

ROOT = Path("/mnt/mint-root")
ARM = {"original": "reload-old", "candidate": "reload-bin"}
MINT_0 = "a3ef6fabf879059605eb218357e3569057ff7c3e40b8d5dd430450b0b4fbd4c2"


def category(reason):
    key = ":".join(reason.split(":")[:2])
    if key in {
        "archive:member_size_capped", "archive:ratio_exceeded", "archive:sampled",
        "archive:max_depth_reached", "archive:max_members_inspected", "archive:decode_error",
        "archive:truncated_stream", "archive:path_traversal_rejected", "archive:additional_stream_data",
        "archive:decoder_unavailable", "archive:invalid_header", "budget:max_total_extracted",
        "file:read_capped", "file:size_mismatch", "engine:max_stage1_budget", "engine:max_stage3_views",
        "engine:max_extracted_views", "engine:recovered_views_capped", "engine:recovered_bytes_capped",
    }:
        return key
    for kind in ("zip", "tar", "cpio", "ar"):
        if key.startswith("archive:" + kind + "_"):
            return "archive:" + kind + "_format_or_budget"
    return "other"


def diagnostics(scanner, entries, wanted, fields):
    import hearthprobe
    import inspection
    observed = set()
    categories = Counter()
    overlaps = Counter()
    for path, st, key in entries:
        if key.hex() not in wanted:
            continue
        with scanner.regular(path) as fd:
            require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Unstable inventory")
            results, _ = scanner._static(path, fd, st)
            require(("limit", inspection.PROBE_PARTIAL) in results, "Failed to repeat coverage limit")
            head, data, gap = scanner._samples(path, fd, st)
            raw = []
            hearthprobe.inspect_fd(path, fd, st, head, data, gap=gap, limits=raw)
        labels = sorted({category(message) for message in raw})
        require(labels and key not in observed, "Unexplained or duplicate result")
        observed.add(key)
        categories.update(labels)
        overlaps["+".join(labels)] += 1
    require(len(observed) == len(wanted), "Missing requested paths")
    write(**fields, kind="limits", repeated=len(observed), categories=categories, overlaps=overlaps)


def measure(scanner, home, entries, order, fields):
    selected = sorted(entries, key=lambda item: (-item[1].st_size, item[2]))[:48]
    if order == "ascending":
        selected.reverse()
    digest = hashlib.sha256(b"".join(sorted(k for _, _, k in selected))).hexdigest()
    fields = dict(fields, order=order, cohort=digest)
    before = scanner.database_stamp()
    reference = {}
    t = time.monotonic()
    with scanner.Engine() as engine:
        require(scanner.current_definitions(engine.info["db_time"]) and engine.info["landlock"] >= 3,
                "Expected a current confined worker")
        ready = snapshot(engine.proc)
        write(**fields, kind="worker", ready=ready, engine=engine.info, seconds=round(time.monotonic()-t, 3),
              files=len(selected), bytes=sum(st.st_size for _, st, _ in selected))
        controls(scanner, engine, home)
        quiet = snapshot(engine.proc)
        largest = quiet["RssAnon"]
        for repetition in range(3):
            started = time.monotonic()
            at_start = snapshot(engine.proc)
            post = []
            outcomes = Counter()
            for path, st, key in selected:
                try:
                    hits, sha, tag = scanner.inspect_file(path, engine)
                except PermissionError:
                    outcomes["inaccessible"] += 1
                    outcome = None
                else:
                    require(scanner.stamp(st) == tag, "Changed file")
                    outcome = hits, sha
                    outcomes.update({level for level, _ in hits} or {"clear"})
                require(reference.setdefault(key, outcome) == outcome, "Decision drift")
                measured = snapshot(engine.proc)
                largest = max(largest, measured["RssAnon"])
                post.append(measured["RssAnon"] - quiet["RssAnon"])
            end = snapshot(engine.proc)
            write(**fields, kind="pass", repetition=repetition, outcomes=outcomes,
                  seconds=round(time.monotonic()-started, 3), cpu_s=round(end["cpu_s"]-at_start["cpu_s"], 3),
                  anon_delta_kib=post, after=end)
            controls(scanner, engine, home)
        immediate = snapshot(engine.proc)
        time.sleep(60)
        idle = snapshot(engine.proc)
        controls(scanner, engine, home)
        require(engine.db == before == scanner.database_stamp(), "Definition change")
        write(**fields, kind="end", before=quiet, immediate=immediate, idle=idle, controls_passed=15,
              retained_kib=idle["RssAnon"] - quiet["RssAnon"], largest_post_file_kib=largest)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-guest", action="store_true", required=True)
    p.add_argument("arm", choices=ARM)
    task = p.add_mutually_exclusive_group(required=True)
    task.add_argument("--limits", type=Path)
    task.add_argument("--memory", choices=("ascending", "descending"))
    args = p.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Run in the dedicated guest")
    flags = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(ROOT.resolve(strict=True) == ROOT and os.statvfs(ROOT).f_flag & flags == flags and
            subprocess.check_output(["findmnt", "-nro", "FSTYPE", ROOT]).strip() == b"squashfs",
            "Expected a protected mount")
    app = Path.home() / ARM[args.arm]
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(), "Wrong build location")
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    if args.limits:
        data = json.loads(args.limits.read_bytes())
        require(isinstance(data, list) and len(set(data)) == len(data) and 1 <= len(data) <= 30633
                and all(re.fullmatch("[a-f0-9]{64}", x) for x in data), "Invalid panel")
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(home)
        sys.path.insert(0, str(app))
        import scanner
        entries, counts, manifest = inventory(ROOT, 0)
        require(manifest == MINT_0 and counts["regular"] == 248541, "Wrong Mint inventory")
        fields = dict(arm=args.arm, manifest=manifest)
        if args.limits:
            diagnostics(scanner, entries, set(data), fields)
        else:
            measure(scanner, home, entries, args.memory, fields)


if __name__ == "__main__":
    main()
