# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged regression tests for offline fan-out, provenance and inspection budgets."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearthprobe
import inspection
import offline_report
from boot_rescue.offline_boot import host, premount
import recovery
import scanner
import test_alloy
import test_archive_stores as archives


class Workers(unittest.TestCase):
    def test_resources_bound_concurrency(self):
        for mib, cores, expected in ((1024, 8, 1), (5000, 12, 1), (8192, 8, 2), (12000, 2, 2), (64000, 16, 6)):
            with patch("builtins.open", return_value=io.StringIO(f"MemAvailable: {mib*1024} kB\n")), \
                    patch.object(os, "sched_getaffinity", return_value=range(cores)):
                self.assertEqual(premount.worker_count(), expected)

    def test_different_databases_abort_before_walk(self):
        channels = [Mock(), Mock()]
        a = json.loads(test_alloy.result())["scanner"]
        with contextlib.ExitStack() as stack, \
                patch.object(recovery, "worker_channel", side_effect=map(contextlib.nullcontext, channels)), \
                patch.object(premount.select, "select", return_value=(channels, [], [])), \
                patch.object(recovery, "packet", side_effect=[a, dict(a, database=6)]):
            with self.assertRaisesRegex(ValueError, "Inconsistent"):
                premount.start_workers(stack, 2, Mock())

    def test_reversed_completion_and_cancel_drain_all_in_flight_matches(self):
        with contextlib.ExitStack() as stack, patch.object(recovery, "CANCELLED", False):
            channels, peers = [], []
            for _ in range(2):
                worker, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
                channels.append(stack.enter_context(worker))
                peers.append(stack.enter_context(peer))
                worker.settimeout(5)
                peer.settimeout(5)
            walk = premount.OfflineWalk(channels, Mock(), {})
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            for name in ("a", "b"):
                (root / name).write_bytes(name.encode())
                with (root / name).open("rb") as file:
                    walk.submit(file.fileno(), "root/" + name, os.fstat(file.fileno()))
            self.assertEqual(len(walk.active), 2)
            def reply(peer, name):
                key, descriptors, _, _ = socket.recv_fds(peer, 100, 1)
                with os.fdopen(descriptors[0], "rb") as stream:
                    self.assertEqual(key, b"root/" + stream.read())
                self.assertEqual(key.decode(), "root/" + name)
                peer.sendall(recovery.encode([name*64, [["match", "Test." + name]]]))
            reply(peers[0], "b")
            walk.receive()
            self.assertEqual(walk.d["submitted"], 1)
            recovery.cancel()
            reply(peers[1], "a")
            directory = os.open(root, recovery.DIR)
            stack.callback(os.close, directory)
            walk.run(directory)
            self.assertFalse(walk.active)
            self.assertEqual([(i["path"], i["reason"]) for i in walk.d["first_matches"]],
                             [("root/b", "Test.b"), ("root/a", "Test.a")])
            self.assertEqual(walk.d["submitted"], 2)
            with self.assertRaisesRegex(ValueError, "Cancelled"):
                recovery.checkpoint()

    def test_worker_deadline_enforced(self):
        # With no remaining healthy workers, timeout fails cleanly.
        walk = premount.OfflineWalk([], Mock(), {})
        expired = Mock()
        walk.active[expired] = (0, None, "test", None)
        with self.assertRaisesRegex(ValueError, "timed out"):
            walk.receive()
        self.assertEqual(walk.d["gaps"], 1)
        self.assertNotIn(expired, walk.idle)
        # With another healthy worker still idle, timeout retires only the dead worker and records a gap.
        healthy = Mock()
        walk2 = premount.OfflineWalk([healthy], Mock(), {})
        expired2 = Mock()
        walk2.active[expired2] = (0, None, "test2", None)
        walk2.receive()
        self.assertEqual(walk2.d["gaps"], 1)
        self.assertEqual(walk2.idle, [healthy])
        self.assertFalse(walk2.active)


class Reference(unittest.TestCase):
    def test_source_match_is_scoped_to_account_owner_content_and_reasons(self):
        account = SimpleNamespace(pw_dir="/home/qa", pw_uid=1009, pw_gid=1010)
        digest = "b"*64
        group = {"scanner.py": [digest, ["rule"]]}
        index = host.installed_sources({"desktop": group, "runtime": group}, account)
        desktop = "root/home/qa/.local/share/hearthav-desktop/scanner.py"
        runtime = "root/usr/lib/hearthav-offline/runtime/scanner.py"
        self.assertEqual(set(index), {desktop, runtime})
        self.assertEqual(index[runtime][:2], [0, 0])
        walk = premount.OfflineWalk([Mock()], Mock(), {}, index)
        st = SimpleNamespace(st_uid=1009, st_gid=1010, st_mode=0o100644, st_nlink=1,
                             st_mtime_ns=2, st_ctime_ns=3, st_size=5)
        findings = [("review", "rule")]
        with patch.object(os, "listxattr", return_value=[]), patch.object(os, "fstat", return_value=st):
            walk.complete(5, desktop, st, digest, findings)
            self.assertEqual((walk.d["sources"], walk.d["reviews"]), (1, 0))
            self.assertEqual(walk.d["first_sources"][0]["reason"], "rule")
            for path in (runtime, desktop.replace("qa", "guest"), "root/tmp/scanner.py"):
                self.assertIsNone(walk.recognized(5, path, st, digest, findings))
            for change in (dict(st_mode=0o100755), dict(st_uid=1011), dict(st_gid=1009)):
                other = SimpleNamespace(**(vars(st) | change))
                self.assertIsNone(walk.recognized(5, desktop, other, digest, findings))
            for extra in ("match", "limit", "error", "review"):
                self.assertIsNone(walk.recognized(5, desktop, st, digest, findings + [(extra, "new")]))
            self.assertIsNone(walk.recognized(5, desktop, st, "a"*64, findings))
        for invalid in (dict(sources=1), dict(first_sources=[]), dict(sources=True, first_sources=[])):
            with self.assertRaises(ValueError):
                offline_report.decode(test_alloy.result(**invalid))

    def test_sources_and_reference_counts_above_limits_cap_examples_and_decode_cleanly(self):
        digest = "d" * 64
        ref_index = {f"root/usr/share/f{i}": [digest, 0o644, ["ref-rule"]] for i in range(offline_report.REFERENCE_LIMIT + 15)}
        src_index = {f"root/home/qa/.local/share/hearthav-desktop/s{i}.py": [1000, 1000, digest, ["src-rule"]]
                     for i in range(offline_report.SOURCE_LIMIT + 10)}
        walk = premount.OfflineWalk([Mock()], Mock(), ref_index, src_index)
        ref_st = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100644, st_nlink=1,
                                 st_mtime_ns=2, st_ctime_ns=3, st_size=5)
        src_st = SimpleNamespace(st_uid=1000, st_gid=1000, st_mode=0o100644, st_nlink=1,
                                 st_mtime_ns=2, st_ctime_ns=3, st_size=5)
        with patch.object(os, "listxattr", return_value=[]):
            with patch.object(os, "fstat", return_value=ref_st):
                for key in ref_index:
                    walk.complete(5, key, ref_st, digest, [("review", "ref-rule")])
            with patch.object(os, "fstat", return_value=src_st):
                for key in src_index:
                    walk.complete(5, key, src_st, digest, [("review", "src-rule")])
        self.assertEqual(walk.d["reference"], offline_report.REFERENCE_LIMIT + 15)
        self.assertEqual(len(walk.d["first_reference"]), offline_report.REFERENCE_LIMIT)
        self.assertEqual(walk.d["sources"], offline_report.SOURCE_LIMIT + 10)
        self.assertEqual(len(walk.d["first_sources"]), offline_report.SOURCE_LIMIT)
        total = walk.d["submitted"]
        payload = test_alloy.result(
            regular=total,
            submitted=total,
            reference=walk.d["reference"],
            first_reference=walk.d["first_reference"],
            sources=walk.d["sources"],
            first_sources=walk.d["first_sources"],
        )
        decoded = offline_report.decode(payload)
        self.assertEqual(decoded["reference"], offline_report.REFERENCE_LIMIT + 15)
        self.assertEqual(len(decoded["first_reference"]), offline_report.REFERENCE_LIMIT)
        self.assertEqual(decoded["sources"], offline_report.SOURCE_LIMIT + 10)
        self.assertEqual(len(decoded["first_sources"]), offline_report.SOURCE_LIMIT)

    def run_case(self, extra=(), *, key="root/usr/test", digest="a"*64, attrs=(), **changes):
        index = {"root/usr/test": ["a"*64, 0o755, ["sample"]]}
        walk = premount.OfflineWalk([Mock()], Mock(), index)
        st = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100755, st_nlink=1,
                             st_mtime_ns=2, st_ctime_ns=3, st_size=5)
        vars(st).update(changes)
        with patch.object(os, "fstat", return_value=st), patch.object(os, "listxattr", return_value=attrs):
            walk.complete(5, key, st, digest, [("review", "sample"), *extra])
        return walk.d

    def test_recognition_preserves_gaps_and_all_evidence(self):
        data = self.run_case([("limit", "limited")])
        self.assertEqual((data["submitted"], data["reviews"], data["reference"], data["gaps"]), (1, 0, 1, 1))
        self.assertEqual(data["first_reference"], [dict(path="root/usr/test", reason="sample", sha256="a"*64)])
        doc = offline_report.decode(test_alloy.result(regular=1, incomplete=True,
                                                      **{k:v for k,v in data.items() if k != "regular"}))
        self.assertIn("Incomplete", offline_report.verdict(doc))
        for bad in (dict(reference=1), dict(first_reference=[]), dict(workers=7),
                    dict(reference=1, first_reference=[dict(path="x", reason="y", sha256="")])):
            with self.assertRaises(ValueError):
                offline_report.decode(test_alloy.result(**bad))

    def test_changes_and_unexpected_verdicts_stay_visible(self):
        for change in (dict(st_uid=1), dict(st_gid=1), dict(st_mode=0o100644), dict(st_nlink=2),
                       dict(attrs=["security.capability"]), dict(digest="b"*64), dict(key="root/home/test"),
                       dict(extra=[("review", "other")]), dict(extra=[("error", "read failed")])):
            with self.subTest(change=change):
                data = self.run_case(**change)
                self.assertGreater(data["reviews"], 0)
                self.assertEqual(data["reference"], 0)
        data = self.run_case([("match", "test")])
        self.assertEqual((data["reviews"], data["matches"], data["reference"]), (1, 1, 0))

    def test_bundled_index_is_scoped_and_bounded(self):
        index = json.loads((premount.HERE / "reference.json").read_bytes())
        self.assertTrue(index)
        self.assertLessEqual(sum(len(r) for _, _, r in index.values()), offline_report.REFERENCE_LIMIT)
        for path, (digest, mode, reasons) in index.items():
            self.assertTrue(path.startswith(("root/usr/", "root/var/lib/apt/lists/", "root/var/lib/dpkg/info/"))
                            or path in {"root/etc/init.d/udev", "root/etc/ssl/certs/ca-certificates.crt",
                                        "root/etc/lvm/profile/command_profile_template.profile",
                                        "root/etc/lvm/profile/metadata_profile_template.profile",
                                        "root/var/lib/fwupd/pki/client.pem"})
            self.assertNotIn("..", Path(path).parts)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertFalse(mode & 0o6022)
            self.assertTrue(reasons)


class ExtraInspection(unittest.TestCase):
    def test_offline_binary_pass_reaches_the_previous_gaps(self):
        # Two inert marker strings, far apart in a sparse binary fixture.
        with tempfile.TemporaryFile() as source:
            source.write(b"MZ")
            source.seek(2 * 1024**2)
            source.write(b"memfd_create")
            source.seek(36 * 1024**2)
            source.write(b"fexecve")
            source.flush()
            fd = source.fileno()
            st = os.fstat(fd)
            with patch.object(hearthprobe, "inspect_fd", return_value=[]):
                original = scanner.inspect_static(Path("sample.bin"), fd, st)
                extended = scanner.inspect_static(Path("sample.bin"), fd, st, offline=True)
            self.assertIn(("limit", inspection.BINARY_GAP), original)
            self.assertNotIn(("limit", inspection.BINARY_GAP), extended)
            self.assertIn(("review", "Binary contains indicators of in-memory execution"), extended)

    def test_oversize_is_never_treated_as_a_full_read(self):
        st = SimpleNamespace(st_mode=0o100644, st_size=scanner.LIMIT + 1)
        with patch.object(scanner, "_samples", return_value=(b"MZ", b"MZ", inspection.OVERSIZE)), \
                patch.object(hearthprobe, "inspect_fd", return_value=[]), \
                patch.object(scanner, "_read_at") as read:
            findings = scanner.inspect_static(Path("large"), -1, st, offline=True)
        read.assert_not_called()
        self.assertIn(("limit", inspection.OVERSIZE), findings)

    def test_locked_directory_checks_names_but_preserves_content_gap(self):
        # Uninterpreted dummy member data. Only the directory is under test.
        blob = bytearray(archives.archive(archives.POSITIVE, compression=zipfile.ZIP_DEFLATED,
                                         label=bytes(range(64))))
        for sig, flag in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            start = 0
            while (pos := blob.find(sig, start)) >= 0:
                blob[pos+flag] |= 1
                start = pos+4
        data = bytes(blob)
        self.assertEqual(inspection.archive_inventory(-1, len(data), data), (True, True))
        self.assertEqual(inspection.archive_inventory(-1, len(data), data, extended=True), (True, True))
        st = SimpleNamespace(st_mode=0o100644, st_size=len(data))
        with patch.object(scanner, "_read_at", return_value=data):
            findings = scanner.inspect_static(Path("test.zip"), -1, st, offline=True)
        self.assertIn(("review", inspection.ARCHIVE_STORES), findings)
        self.assertIn(("limit", inspection.ARCHIVE_LOCKED), findings)
        for kind in ("match", "error", "review", "limit"):
            copy = findings[:]
            scanner.append_offline_signature(copy, (kind, "unrelated"))
            self.assertEqual(copy, [*findings, (kind, "unrelated")])
        reason = ("limit", "ClamAV could not fully inspect this file. Heuristics.Encrypted.Zip")
        scanner.append_offline_signature(findings, reason)
        self.assertEqual(findings, [("review", inspection.ARCHIVE_STORES), reason])
        blob[6] = 0
        self.assertIsNone(inspection.archive_inventory(-1, len(data), bytes(blob), extended=True))

    def test_large_and_streamed_archives_and_corrupt_descriptors(self):
        class Pipe(io.BytesIO):
            def seekable(self):
                return False

            def seek(self, *args):
                raise io.UnsupportedOperation

        stream = Pipe()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in archives.POSITIVE:
                archive.writestr(path, archives.LABEL)
        data = stream.getvalue()
        # Keep the previous 52-entry control, now fully covered in memory.
        resident = archives.archive(archives.POSITIVE + [f"item{i}" for i in range(48)])
        for extended in (False, True):
            self.assertTrue(inspection.archive_stores(-1, len(resident), resident,
                                                      require_complete=True, extended=extended))
        large = archives.archive(archives.POSITIVE + [f"item{i}" for i in range(80)])
        for blob in (data, large):
            self.assertTrue(inspection.archive_stores(-1, len(blob), blob, require_complete=True))
            self.assertTrue(inspection.archive_stores(-1, len(blob), blob, require_complete=True, extended=True))
        for pos in (14, data.index(b"PK\x07\x08"), data.index(b"PK\x07\x08")+5, data.index(b"PK\x07\x08")+9):
            broken = bytearray(data)
            broken[pos] ^= 1
            with self.assertRaises(OSError):
                inspection.archive_stores(-1, len(data), bytes(broken), require_complete=True, extended=True)

    def test_extra_pass_keeps_sample_signals_even_when_read_fails(self):
        st = SimpleNamespace(st_mode=0o100600, st_size=scanner.BINARY_BUDGET + 1)
        with patch.object(scanner, "_samples", return_value=(b"MZ", b"sample", inspection.BINARY_GAP)), \
                patch.object(scanner, "rules", side_effect=lambda p, data, m: [data.decode()]), \
                patch.object(hearthprobe, "inspect_fd", return_value=[]), \
                patch.object(scanner, "_read_at", return_value=b"more") as read:
            old = scanner.inspect_static(Path("example"), -1, st)
            self.assertIn(("limit", inspection.BINARY_GAP), old)
            self.assertEqual(scanner.inspect_static(Path("example"), -1, st, offline=True),
                             [("review", "sample"), ("review", "more")])
            for error in (OSError, MemoryError):
                with self.subTest(error=error):
                    read.side_effect = error
                    self.assertEqual(scanner.inspect_static(Path("example"), -1, st, offline=True), old)
