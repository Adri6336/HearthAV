#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Python static checks on inert, generated inputs in trusted source trees."""
import argparse
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
import zipfile


def repeated(line, size=524288):
    return (line * (size // len(line) + 1))[:size]


def archive(members, method):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as output:
        for name, data in members:
            output.writestr(zipfile.ZipInfo(name), data, compress_type=method)
    return buf.getvalue()


def fixtures():
    yield "declarations.js", repeated(b"const number = 42;\n")
    yield "arithmetic.py", repeated(b"def compare(a, b):\n    return a > b\n")
    yield "paragraphs.txt", repeated(b"Routine vocabulary and punctuation in a tutorial.\n")
    yield "headings.md", repeated(b"## Documentation of this functionality\n")
    yield "blank.dat", bytes(524288)
    yield "identifiers.py", repeated(b"Science_progress_timeline_26 ")
    names = ("example/.ssh/id_rsa", "example/.git-credentials", "example/.aws/credentials")
    for count in (32, 33):
        members = [(f"entry{i}.txt", repeated(f"Meeting notes from day {i}.\n".encode(), 8192))
                   for i in range(count)]
        yield f"entries-{count}.zip", archive(members, zipfile.ZIP_STORED)
        members[:3] = [(name, data) for name, (_, data) in zip(names, members)]
        yield f"labels-{count}.zip", archive(members, zipfile.ZIP_STORED)
    rng = random.Random(343)
    for method, label in ((zipfile.ZIP_STORED, "stored"), (zipfile.ZIP_DEFLATED, "deflated")):
        members = [(f"note{i}.txt", repeated(f"Journal entry number {i} and a note.\n".encode(), 15360))
                   for i in range(30)]
        yield label + ".zip", archive(members, method)
        members = [(name, rng.randbytes(131072)) for name in names]
        yield "review-" + label + ".zip", archive(members, method)


class Stream(io.BytesIO):
    """The writer has to use data descriptors on this output."""
    def seek(self, *args):
        raise io.UnsupportedOperation

    def seekable(self):
        return False


def zip_matrix():
    import hearthprobe_containers as containers
    rng = random.Random(1512)
    count = 0
    for method, stream, zip64, size, name, comment in itertools.product(
            (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA),
            (False, True), (False, True), (0, 1, 25, 1023, 131072),
            ("lecture-été.txt", "lecture.txt"), (b"", b"lab test")):
        buf = Stream() if stream else io.BytesIO()
        body = rng.randbytes(size)
        item = zipfile.ZipInfo(name)
        item.compress_type = method
        with zipfile.ZipFile(buf, "w") as writer:
            writer.comment = comment
            with writer.open(item, "w", force_zip64=zip64) as member:
                member.write(body)
        with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as reference:
            expected = reference.read(name)
        observations = containers.inspect_containers_and_carve(Path("notes.zip"), buf.getvalue())
        contents = [v for _, v in observations["extracted_views"]]
        if expected != body or contents != ([expected] if size else []) or observations["limits"]:
            raise RuntimeError(f"Unexpected ZIP result in matrix cell {count}")
        count += 1
    return count


def trial(source, matrix):
    sys.path.insert(0, str(source))
    import inspection
    import scanner

    code = hashlib.sha256()
    for module in sorted([source / "scanner.py", source / "inspection.py", *source.glob("hearthprobe*.py")]):
        code.update(os.fsencode(module.name) + b"\0" + hashlib.sha256(module.read_bytes()).digest())
    fingerprint = hashlib.sha256()
    times = {}
    outcomes = {}
    with tempfile.TemporaryDirectory() as directory:
        for name, data in fixtures():
            fingerprint.update(os.fsencode(name) + b"\0" + hashlib.sha256(data).digest())
            path = Path(directory) / name
            path.write_bytes(data)
            with scanner.regular(path) as fd:
                st = os.fstat(fd)
                warmup = scanner.inspect_static(path, fd, st)
                start = time.process_time_ns()
                findings = scanner.inspect_static(path, fd, st)
                elapsed = time.process_time_ns() - start
            expected = []
            resident = getattr(inspection, "_ZIP_RESIDENT_ENTRIES", 32)
            if (name.startswith("review-") or name == "labels-32.zip"
                    or (name == "labels-33.zip" and resident >= 33)):
                expected.append(("review", inspection.ARCHIVE_STORES))
            if name in ("entries-33.zip", "labels-33.zip") and resident < 33:
                expected.append(("limit", inspection.ARCHIVE_PARTIAL))
                if name == "labels-33.zip" and hasattr(inspection, "ARCHIVE_NAMES"):
                    expected.append(("review", inspection.ARCHIVE_NAMES))
            if warmup != findings or findings != expected:
                raise RuntimeError(f"Unexpected findings for {name} in {source}")
            if findings:
                outcomes[name] = [inspection.SIGNALS[msg] for _, msg in findings]
            times[name] = elapsed
    sample = repeated(b"Science_progress_timeline_26 ", 4 * 1024**2)
    tracemalloc.start()
    if list(inspection.literals(sample)):
        raise RuntimeError("Unexpected identifier projection")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    result = dict(cpu_ns=times, literal_peak_bytes=peak, fixture_sha256=fingerprint.hexdigest(),
                  source_sha256=code.hexdigest(), outcomes=outcomes)
    if matrix:
        result["zip_matrix_passed"] = zip_matrix()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2] / "HearthAV",
                        help="Trusted candidate HearthAV source directory")
    parser.add_argument("--baseline", type=Path, help="Trusted original HearthAV source directory")
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--matrix", action="store_true", help="Also check 320 valid ZIP variants per build")
    parser.add_argument("--trial", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or args.rounds < 1:
        parser.error("Run unprivileged with a positive round count.")
    if args.trial:
        print(json.dumps(trial(args.source.resolve(strict=True), args.matrix)))
        return
    sources = {"candidate": args.source}
    if args.baseline:
        sources = {"baseline": args.baseline, **sources}
    observations = {name: [] for name in sources}
    for i in range(args.rounds):
        for name in reversed(sources) if i % 2 else sources:
            command = [sys.executable, "-IB", str(Path(__file__).resolve()), "--trial",
                       "--source", str(sources[name].resolve(strict=True))]
            if args.matrix and i == 0:
                command.append("--matrix")
            observations[name].append(json.loads(subprocess.check_output(command)))
    hashes = {item["fixture_sha256"] for trials in observations.values() for item in trials}
    if len(hashes) != 1:
        raise RuntimeError("Generated inputs changed between trials.")
    report = dict(python=platform.python_version(), architecture=platform.machine(), rounds=args.rounds,
                  fixture_sha256=hashes.pop(), measurements={})
    for name, trials in observations.items():
        if any(t["source_sha256"] != trials[0]["source_sha256"] or t["outcomes"] != trials[0]["outcomes"]
               for t in trials):
            raise RuntimeError("Source or outcomes changed between trials.")
        row = report["measurements"][name] = {
            "source_sha256": trials[0]["source_sha256"],
            "outcomes": trials[0]["outcomes"],
            "cpu_ms": {case: [round(t["cpu_ns"][case] / 1e6, 4) for t in trials]
                       for case in trials[0]["cpu_ns"]},
            "literal_peak_bytes": [t["literal_peak_bytes"] for t in trials],
        }
        row["median_cpu_ms"] = {case: round(statistics.median(values), 4) for case, values in row["cpu_ms"].items()}
        if args.matrix:
            row["zip_matrix_passed"] = trials[0]["zip_matrix_passed"]
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
