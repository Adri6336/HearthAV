#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise trusted, built Rust scanner binaries with generated notes in a private directory."""
import argparse
import bz2
import gzip
import io
import itertools
import json
import lzma
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


CLI = WORKER = None
NOTE = b"Meeting notes for Tuesday.\n"
LABELS = ("example/.ssh/id_ed25519", "example/.aws/credentials",
          "example/profile/key4.db", "example/profile/logins.json")


def zipped(entries, method=zipfile.ZIP_STORED, comment=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.comment = comment
        for name, data in entries:
            archive.writestr(zipfile.ZipInfo(name), data, compress_type=method)
    return buffer.getvalue()


def tar(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries:
            header = tarfile.TarInfo(name)
            header.size = len(data)
            archive.addfile(header, io.BytesIO(data))
    return buffer.getvalue()


def ar(data):
    header = f'{"notes/":<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}`\n'.encode()
    return b"!<arch>\n" + header + data + b"\n" * (len(data) % 2)


def cpio_record(name, data):
    raw = name.encode() + b"\0"
    fields = (1, 0o100600, 0, 0, 1, 1, len(data), 0, 0, 0, 0, len(raw), 0)
    header = b"070701" + b"".join(f"{v:08x}".encode() for v in fields) + raw
    return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)


def cpio(entries):
    return b"".join(cpio_record(name, data) for name, data in entries) + cpio_record("TRAILER!!!", b"")


def cases():
    single = [("notes.txt", NOTE)]
    z = zipped(single, comment=b"release")
    t = tar(single)
    a = ar(NOTE)
    c = cpio(single)
    yield "notes.txt", NOTE, False, False
    yield "ordinary.txt", b"070701 catalog number\n", False, False
    yield "manual.txt", NOTE * 20 + b"Chapter on the ustar format.\n" + NOTE * 19, False, False
    yield "embedded.dat", NOTE + t, False, False
    yield "embedded-sum.dat", NOTE + b"A" + t[1:], False, True
    yield "embedded-names.dat", NOTE + tar([(name, NOTE) for name in LABELS]), True, False
    yield "plain.zip", z, False, False
    yield "empty.zip", zipped([]), False, False
    yield "plain.tar", t, False, False
    yield "plain.cpio", c, False, False
    yield "plain.a", a, False, False
    yield "empty.a", ar(b"")[:8], False, False
    yield "cut.tar", t[:300], False, True
    yield "missing-end.tar", t[:1024], False, True
    yield "missing-end.tar.gz", gzip.compress(t[:1024], mtime=0), False, True
    yield "sum.tar", b"A" + t[1:], False, True
    yield "trailing.tar", t + NOTE, False, True
    yield "short.a", a[:52], False, True
    yield "pad.a", a[:-1], False, True
    yield "short.cpio", c[:54], False, True
    yield "missing-end.cpio", cpio_record("notes.txt", NOTE), False, True
    yield "short.zip", z[:34], False, True
    yield "sum.zip", z.replace(b"Meeting", b"Reading"), False, True
    yield "name.zip", z.replace(b"notes.txt", b"topic.txt", 1), False, True
    for label, offset in (("local-crc", 14), ("central-crc", z.index(b"PK\x01\x02") + 16),
                          ("local-method", 8), ("local-size", 22)):
        inconsistent = bytearray(z)
        inconsistent[offset] ^= 1
        yield label + ".zip", bytes(inconsistent), False, True
    yield "short-comment.zip", z[:-2], False, True
    yield "short-empty.zip", zipped([])[:-1], False, True
    yield "inner-zip.zip", zipped([("notes.zip", z[:4])]), False, True
    for ext, complete in (("gz", gzip.compress(NOTE, mtime=0)),
                          ("bz2", bz2.compress(NOTE)), ("xz", lzma.compress(NOTE))):
        for label, content, gap in (("full", complete, False), ("cut", complete[:8], True)):
            name = f"{label}.{ext}"
            yield name, content, False, gap
            yield f"inside-{name}.zip", zipped([(name, content)]), False, gap
    for ext, make in (("zip", zipped), ("tar", tar), ("cpio", cpio)):
        yield f"empty-labels.{ext}", make([(name, b"") for name in LABELS]), False, False
        yield f"labels.{ext}", make([(name, NOTE) for name in LABELS]), True, False
    labeled = zipped([(name, NOTE) for name in LABELS])
    yield "damaged-labels.zip", labeled.replace(b"Meeting", b"Reading", 1), True, True


class Reporting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if CLI is None:
            raise unittest.SkipTest("Supply local scanner binaries when running this file directly.")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.expected = {}
        for name, data, review, gap in cases():
            (cls.root / name).write_bytes(data)
            cls.expected[name] = (review, gap)

    def query(self, *args, lines=None, status=0, timeout=20):
        result = subprocess.run([CLI, *args], cwd=self.root, input=lines, capture_output=True, timeout=timeout)
        self.assertEqual(result.returncode, status, result.stderr[:256])
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_complete_and_partial_archives(self):
        rows = self.query(*self.expected)
        self.assertEqual([row["path"] for row in rows], list(self.expected))
        for row in rows:
            for mode, verdict in (("hinted", row), ("content", row["content_only"])):
                with self.subTest(path=row["path"], mode=mode):
                    self.assertEqual((verdict["detected"], verdict["incomplete"]), self.expected[row["path"]])
                    self.assertEqual(bool(verdict["coverage_gaps"]), verdict["incomplete"])

    def test_valid_zip_variants(self):
        class Stream(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation

            def seekable(self):
                return False

        rng = random.Random(1512)
        paths = []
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
            with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as reader:
                self.assertEqual(reader.read(name), body)
            path = f"case-{len(paths)}-{method}-{int(stream)}-{int(zip64)}-{size}.zip"
            (self.root / path).write_bytes(buf.getvalue())
            paths.append(path)
        rows = self.query("--content-only", *paths, timeout=180)
        self.assertEqual([row["path"] for row in rows], paths)
        for row in rows:
            with self.subTest(path=row["path"]):
                self.assertFalse(row["incomplete"], row["coverage_gaps"])
                self.assertFalse(row["detected"])

    def test_exact_and_capped_targets(self):
        for mode, limit in itertools.product(("both", "content-only", "hinted"), (8, len(NOTE), 64)):
            with self.subTest(mode=mode, limit=limit):
                row, = self.query("--mode", mode, "--max-bytes", str(limit), "notes.txt")
                self.assertEqual(row["size_bytes"], len(NOTE))
                self.assertEqual(row["bytes_scanned"], min(len(NOTE), limit))
                for verdict in ([row, row["content_only"]] if mode == "both" else [row]):
                    self.assertEqual(verdict["incomplete"], limit < len(NOTE))
                    self.assertEqual(verdict["coverage_gaps"], ["io:max_bytes"] if limit < len(NOTE) else [])

    def test_manifest_identity_and_input_errors(self):
        name = "notes-☕-📗.txt"
        (self.root / name).write_bytes(NOTE)
        fields = {"tag": {"path": "labels.zip"}, "path": name, "hint": "note.txt"}
        target = json.dumps(fields, ensure_ascii=True).encode() + b"\n"
        row, = self.query("--manifest-jsonl", "-", lines=target)
        self.assertEqual((row["path"], row["hint_name"]), (name, "note.txt"))
        self.assertFalse(row["detected"])
        sequence = target + b'{"path":null}\n\xff\n{"path":"a","path":"b"}\nnotes.txt\n'
        rows = self.query("--stdin", lines=sequence, status=2)
        self.assertEqual([row["path"] for row in rows], [name, "notes.txt"])

    def test_target_types_and_byte_names(self):
        (self.root / "link").symlink_to("notes.txt")
        os.mkfifo(self.root / "pipe")
        rows = self.query("link", "pipe", ".", "missing")
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertTrue(row["incomplete"])
            self.assertEqual(row["coverage_gaps"], ["io_error"])
            self.assertTrue(row["content_only"]["incomplete"])
        self.query(b"\xff", status=2)

    def test_output_budget_charged_before_deduplication(self):
        part = random.Random(991).randbytes(512 * 1024)
        for count in (16, 17):
            name = f"repeated-{count}.zip"
            (self.root / name).write_bytes(zipped([(f"part-{i}.dat", part) for i in range(count)]))
            row, = self.query("--content-only", name)
            self.assertEqual(row["incomplete"], count > 16)
            if count > 16:
                self.assertIn("budget:max_total_extracted:8388608", row["coverage_gaps"])

    def test_wrapped_tar_shares_budget_and_repeated_gzip_reuses_work(self):
        data = random.Random(52).randbytes(8192) * 58
        body = tar([("notes.dat", data)])
        for count in (8, 9):
            entries = [(f"day-{i}.tar.gz", gzip.compress(body, mtime=i)) for i in range(count)]
            work = sum(len(gz) + len(body) + len(data) for _, gz in entries)
            self.assertEqual(work > 8 * 1024**2, count == 9)
            path = self.root / f"days-{count}.zip"
            path.write_bytes(zipped(entries))
            row, = self.query("--content-only", path.name)
            self.assertEqual(row["incomplete"], count == 9)
        member = gzip.compress(data, mtime=0)
        repeated = self.root / "same.zip"
        repeated.write_bytes(zipped([(f"part-{i}.gz", member) for i in range(12)]))
        row, = self.query("--content-only", repeated.name)
        self.assertFalse(row["incomplete"], row["coverage_gaps"])

    def test_on_demand_worker_fallback_and_recovery(self):
        if WORKER is None:
            self.skipTest("Optional worker binary not supplied")
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        try:
            import inspection
            import monitor
        finally:
            sys.path.pop(0)

        client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with client, child, patch.object(monitor, "database_stamp", return_value=()), \
                patch.object(monitor, "require_full_scan", return_value=False) as managed, \
                patch.object(monitor, "Engine") as full, monitor.OnDemand() as trial:
            # A disposable local worker with the real protocol and a stub signature pass.
            trial.fast.proc = subprocess.Popen([WORKER], stdin=child, cwd=self.root,
                                               env={"RAYON_NUM_THREADS": "1"})
            child.close()
            client.settimeout(10)
            trial.fast.client = client
            full.return_value.info = {}
            full.return_value.scan.return_value = None
            for name, (review, gap) in [*self.expected.items(), ("notes.txt", (False, False))]:
                with self.subTest(path=name), (self.root / name).open("rb") as handle:
                    findings = []
                    full.return_value.scan.reset_mock()
                    trial.inspect(handle.fileno(), os.fstat(handle.fileno()).st_size, findings)
                    self.assertEqual(full.return_value.scan.called, review or gap)
                    self.assertEqual([level for level, _ in findings],
                                     ["review"] if review else ([] if gap else ["limit"]))
                    if not review and not gap:
                        self.assertEqual(findings, [("limit", inspection.FAST_ONLY)])
                    self.assertIsNone(trial.fast.proc.poll())
            managed.return_value = True
            full.return_value.scan.reset_mock()
            with (self.root / "notes.txt").open("rb") as handle:
                trial.inspect(handle.fileno(), len(NOTE), [])
                full.return_value.scan.assert_called_once()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("worker", type=Path, nargs="?")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid():
        parser.error("Run as an ordinary user.")
    CLI = args.cli.resolve(strict=True)
    WORKER = args.worker.resolve(strict=True) if args.worker else None
    unittest.main(argv=[sys.argv[0]])
