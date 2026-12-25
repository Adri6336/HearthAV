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
from bisect import bisect_right
import codecs
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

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
        "archive:tar_end_unverified", "archive:tar_header_checksum", "archive:tar_trailing_data",
        "archive:tar_member_truncated", "archive:tar_entries_capped", "archive:ar_bad_header_magic",
        "archive:ar_bad_size", "archive:ar_member_truncated", "archive:ar_record_truncated",
    }:
        return key
    for kind in ("zip", "tar", "cpio", "ar"):
        if key.startswith("archive:" + kind + "_"):
            return "archive:" + kind + "_format_or_budget"
    return "other"


FORMATS = ((b"\x1f\x8b", "gzip"), (b"\xfd7zXZ", "xz"), (b"BZh", "bzip2"),
           (b"!<arch>\n", "ar"), (b"PK\x03\x04", "zip"), (b"\x7fELF", "elf"),
           (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"\x28\xb5\x2f\xfd", "zstd"),
           (b"\xde\x12\x04\x95", "gettext"), (b"\x95\x04\x12\xde", "gettext"),
           (b"SQLite format 3\x00", "sqlite"), (b"\x00\x01\x00\x00", "ttf"), (b"OTTO", "otf"),
           (b"%PDF-", "pdf"), (b"070701", "cpio"), (b"070702", "cpio"))


def tar_control(head):
    """Categorize only header evidence, never extract members or decode a path for output."""
    def header(data):
        try:
            tarfile.TarInfo.frombuf(data, "utf-8", "replace")
        except tarfile.HeaderError:
            return False
        return True

    if header(head[:512]):
        return "standard_initial"
    seen = False
    for token in re.finditer(rb"ustar[\x00 ]", head):
        start = token.start() - 257
        if 0 <= start <= len(head) - 512:
            seen = True
            if header(head[start:start+512]):
                return "standard_embedded"
    return "unconfirmed_marker" if seen else "none_in_sample"


def content_class(path, head):
    """Coarse text controls only. Never return a name or any input bytes."""
    suffix = path.suffix.lower()
    if suffix not in {".desktop", ".xml", ".js", ".json", ".md", ".html", ".txt", ".po",
                      ".mo", ".qm", ".ini", ".py", ".ts", ".css", ".properties", ".svg", ".csv"}:
        suffix = "other"
    if b"\0" in head:
        result = "has_nul"
    else:
        try:
            text = codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
        except UnicodeError:
            result = "non_utf8"
        else:
            result = "utf8_text" if all(c >= " " or c in "\n\r\t\f" for c in text) else "utf8_control"
    return suffix + "/" + result


def diagnostics(scanner, entries, wanted, fields):
    import hearthprobe
    import inspection
    observed = set()
    categories = Counter()
    overlaps = Counter()
    outer = Counter()
    controls = Counter()
    content = Counter()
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
        group = next((name for magic, name in FORMATS if head.startswith(magic)), "other")
        if "archive:tar_member_truncated" in labels:
            controls[group + "/" + tar_control(head)] += 1
            content[content_class(path, head)] += 1
        for label in labels:
            outer[group + "/" + label] += 1
    require(len(observed) == len(wanted), "Missing requested paths")
    write(**fields, kind="limits", repeated=len(observed), categories=categories, overlaps=overlaps,
          outer=outer, header_control=controls, content=content)


def remaining_marker(data, trial):
    """Classify retained uncertainty, without logging content or locations."""
    for match in re.finditer(rb"ustar[\x00 ]", data):
        off = match.start() - 257
        if off < 0 or off + 512 > len(data) or not trial._is_embedded_tar_header(data, off):
            continue
        header = data[off:off+512]
        if header[257:263] != b"ustar " or header[263:265] == b" \0" or trial._tar_checksum_valid(header):
            return "format"
        if trial._parse_tar_size(header[124:136]) >= 0:
            return "numeric_size"
        if b"\0" in header and not trial._in_translation(data, match.start()):
            return "binary"
        try:
            value = header.replace(b"\0", b" ").decode("utf-8")
        except UnicodeDecodeError as exc:
            return "split" if exc.start < 3 or exc.end == len(header) else "encoding"
        if any(not ch.isprintable() and ch not in "\t\r\n\f" for ch in value):
            return "space" if all(ch.isprintable() or ch.isspace() for ch in value) else "control"
        return "numeric_field"
    return "other"


def compare(scanner, entries, wanted, fields, trial):
    """Isolate the container change on the same pinned samples in the same build."""
    import hearthprobe
    import inspection
    partial = ("limit", inspection.PROBE_PARTIAL)
    totals, changed, kept, retired = Counter(), Counter(), Counter(), Counter()
    evidence = Counter()
    marker_limits = {"archive:tar_member_truncated"}
    if fields["arm"] == "candidate":
        marker_limits.update({"archive:tar_header_checksum", "archive:tar_end_unverified"})
    for path, st, key in entries:
        if key.hex() not in wanted:
            continue
        with scanner.regular(path) as fd:
            require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Changed input")
            head, data, _ = scanner._samples(path, fd, st)
            old, old_data = scanner._static(path, fd, st)
            first = hearthprobe.inspect_containers_and_carve(path, data)
            with patch.object(hearthprobe, "inspect_containers_and_carve", trial.inspect_containers_and_carve):
                new, new_data = scanner._static(path, fd, st)
                second = hearthprobe.inspect_containers_and_carve(path, data)
            require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Changed file")
        require(partial in old and old_data == new_data, "Discovery control changed")
        require([x for x in old if x != partial] == [x for x in new if x != partial],
                "Independent observation changed")
        require(first["signals"] == second["signals"], "Signal changed")
        require(first["extracted_views"] == second["extracted_views"], "Member inventory changed")
        before, after = Counter(first["limits"]), Counter(second["limits"])
        removed = before - after
        require(not (after - before) and (not removed or removed == Counter(marker_limits)),
                "Unrelated parser limit changed")
        totals["files"] += 1
        totals["views"] += len(first["extracted_views"])
        totals["signals"] += len(first["signals"])
        totals["other_findings"] += sum(x != partial for x in old)
        totals["partial_after"] += int(partial in new)
        if partial not in new:
            require(removed and not after, "Missing independent limit")
        if "archive:tar_member_truncated" in before:
            require(tar_control(head) == "unconfirmed_marker", "Recognized TAR in discovery cohort")
            label = next((name for magic, name in FORMATS if head.startswith(magic)), content_class(path, head))
            if removed:
                changed[label] += 1
            else:
                kept[label] += 1
                evidence[remaining_marker(data, trial)] += 1
        retired.update(removed)
    require(totals["files"] == len(wanted), "Missing discovery cases")
    write(**fields, kind="comparison", totals=totals, changed=changed, kept=kept,
          retained_evidence=evidence, retired=retired)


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


def survey(scanner, home, entries, fields):
    """Measure a fixed ordinary scan in order. Only the parent reads procfs."""
    expected = dict(bytes=1247964204, checked=30628, clean=29001, empty=1435, files=30633,
                    inaccessible=5, incomplete=125, limit=125, match=0, review=67, error=0)
    totals = Counter(dict.fromkeys(expected, 0))
    before = scanner.database_stamp()
    started = time.monotonic()
    with scanner.Engine() as engine:
        info = dict(engine.info)
        require(scanner.current_definitions(info["db_time"]) and info["landlock"] >= 3,
                "Expected a current confined worker")
        write(**fields, kind="worker", ready=snapshot(engine.proc), engine=info,
              seconds=round(time.monotonic()-started, 3))
        controls(scanner, engine, home)
        quiet = snapshot(engine.proc)
        scan = time.monotonic()
        bands = [0] * 5
        first_growth = None
        for ordinal, (path, st, _) in enumerate(entries, 1):
            totals["files"] += 1
            totals["bytes"] += st.st_size
            totals["empty"] += int(not st.st_size)
            bands[bisect_right((1, 2 << 20, 8 << 20, 32 << 20), st.st_size)] += 1
            try:
                hits, _, tag = scanner.inspect_file(path, engine)
            except PermissionError:
                totals["inaccessible"] += 1
            else:
                require(scanner.stamp(st) == tag, "Changed file")
                levels = {key for key, _ in hits}
                require(levels <= {"match", "review", "error", "limit"}, "Unknown verdict")
                totals["checked"] += 1
                totals.update(levels)
                totals["incomplete"] += int(scanner.incomplete(hits))
                totals["clean"] += int(not hits and st.st_size > 0)
            if ordinal % 50 == 0 or ordinal == len(entries):
                now = snapshot(engine.proc)
                if first_growth is None and now["VmHWM"] >= quiet["VmHWM"] + 128 * 1024:
                    first_growth = ordinal
                write(**fields, kind="window", ordinal=ordinal, bands=bands, worker=now,
                      scan_s=round(time.monotonic()-scan, 3))
                bands = [0] * 5
        seconds = time.monotonic() - scan
        controls(scanner, engine, home)
        immediate = snapshot(engine.proc)
        time.sleep(60)
        idle = snapshot(engine.proc)
        controls(scanner, engine, home)
        require(engine.db == before == scanner.database_stamp() and engine.info == info, "Definition change")
        require(dict(totals) == expected, "Outcome totals changed from frozen discovery scan")
        write(**fields, kind="end", before=quiet, immediate=immediate, idle=idle, totals=totals,
              controls_passed=9, first_hwm_128_mib=first_growth, scan_s=round(seconds, 3),
              retained_kib=idle["RssAnon"] - quiet["RssAnon"])


class TimedScan:
    """Forward the same descriptor once and record only elapsed time and result class."""
    def __init__(self, engine):
        self.engine = engine
        self.seconds = 0.
        self.level = "not_called"

    def scan(self, fd):
        started = time.monotonic()
        result = self.engine.scan(fd)
        self.seconds += time.monotonic() - started
        self.level = result[0] if result else "clear"
        return result


def windows(scanner, home, entries, fields, *, latency=False):
    """Replay survey transition windows with fresh workers in opposite orders."""
    reference = {}
    database = scanner.database_stamp()
    order = [9550, 21900] if latency else [5250, 6250, 10050]
    for reverse in ((False,) if latency else (False, True)):
        for end in (order[::-1] if reverse else order):
            cohort = entries[end-50:end]
            require(len(cohort) == 50, "Incomplete window")
            if reverse:
                cohort = cohort[::-1]
            base = dict(fields, end=end, reverse=reverse)
            t = time.monotonic()
            with scanner.Engine() as engine:
                info = dict(engine.info)
                require(scanner.current_definitions(info["db_time"]) and info["landlock"] >= 3,
                        "Expected a current confined worker")
                write(**base, kind="worker", ready=snapshot(engine.proc), engine=info,
                      seconds=round(time.monotonic()-t, 3))
                controls(scanner, engine, home)
                quiet = snapshot(engine.proc)
                for repetition in (1, 2):
                    totals = Counter()
                    t = time.monotonic()
                    for position, (path, st, key) in enumerate(cohort, 1):
                        timed = TimedScan(engine)
                        wall = 0.
                        try:
                            with scanner.regular(path) as fd:
                                require(scanner.stamp(os.fstat(fd)) == scanner.stamp(st), "Changed file")
                                head = os.pread(fd, 32, 0)
                        except PermissionError:
                            outcome = None
                            fmt = "inaccessible"
                            levels = ["inaccessible"]
                        else:
                            fmt = next((label for magic, label in FORMATS if head.startswith(magic)), "other")
                            started = time.monotonic()
                            hits, sha, tag = scanner.inspect_file(path, timed)
                            wall = time.monotonic() - started
                            require(scanner.stamp(st) == tag, "Changed file")
                            outcome = hits, sha
                            levels = sorted({name for name, _ in hits} or {"clear"})
                            require(set(levels) <= {"clear", "review", "match", "error", "limit"},
                                    "Unknown verdict")
                        require(reference.setdefault(key, outcome) == outcome, "Inconsistent result")
                        totals.update(levels)
                        band = bisect_right((1, 32 << 10, 256 << 10, 2 << 20, 8 << 20, 32 << 20),
                                            st.st_size)
                        write(**base, kind="item", repetition=repetition, position=position, format=fmt,
                              wall_s=round(wall, 6), signature_s=round(timed.seconds, 6), signature=timed.level,
                              band=band, levels=levels, worker=snapshot(engine.proc))
                    write(**base, kind="pass", repetition=repetition, totals=totals,
                          after=snapshot(engine.proc), seconds=round(time.monotonic()-t, 3))
                controls(scanner, engine, home)
                immediate = snapshot(engine.proc)
                time.sleep(60)
                idle = snapshot(engine.proc)
                controls(scanner, engine, home)
                require(engine.db == database == scanner.database_stamp() and engine.info == info,
                        "Definition change")
                write(**base, kind="end", before=quiet, immediate=immediate, idle=idle, controls_passed=9,
                      retained_kib=idle["RssAnon"] - quiet["RssAnon"])
    require(len(reference) == 50 * len(order), "Unexpected overlap")
    sessions = len(order) if latency else 2 * len(order)
    write(**fields, kind="complete", distinct=len(reference), observations=100*sessions, controls_passed=9*sessions)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-guest", action="store_true", required=True)
    p.add_argument("arm", choices=ARM)
    task = p.add_mutually_exclusive_group(required=True)
    task.add_argument("--limits", type=Path)
    task.add_argument("--memory", choices=("ascending", "descending"))
    task.add_argument("--survey", action="store_true")
    task.add_argument("--windows", action="store_true")
    task.add_argument("--latency", action="store_true")
    p.add_argument("--compare", metavar="SHA256",
                   help="For --limits only. Digest of trusted trial_containers.py in the guest home")
    args = p.parse_args()
    if (args.survey or args.windows or args.latency) and args.arm != "candidate":
        p.error("The reference survey applies to the frozen candidate only")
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
    if args.compare:
        require(args.limits and re.fullmatch("[a-f0-9]{64}", args.compare), "Expected panel and digest")
        candidate = Path.home() / "trial_containers.py"
        st = candidate.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                and not st.st_mode & 0o022 and st.st_size <= 256 * 1024, "Invalid guest trial module")
        source = candidate.read_bytes()
        require(hashlib.sha256(source).hexdigest() == args.compare, "Module digest mismatch")
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(home)
        sys.path.insert(0, str(app))
        import scanner
        entries, counts, manifest = inventory(ROOT, 0)
        require(manifest == MINT_0 and counts["regular"] == 248541, "Wrong Mint inventory")
        fields = dict(arm=args.arm, manifest=manifest)
        if args.compare:
            spec = importlib.util.spec_from_file_location("trial_containers", candidate)
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            exec(compile(source, str(candidate), "exec"), module.__dict__)
            compare(scanner, entries, set(data), dict(fields, trial_sha256=args.compare), module)
        elif args.limits:
            diagnostics(scanner, entries, set(data), fields)
        elif args.survey:
            survey(scanner, home, entries, fields)
        elif args.windows or args.latency:
            windows(scanner, home, entries, fields, latency=args.latency)
        else:
            measure(scanner, home, entries, args.memory, fields)


if __name__ == "__main__":
    main()
