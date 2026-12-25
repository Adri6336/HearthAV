# SPDX-License-Identifier: GPL-2.0-only
"""Routine offline errors using disposable files and simulated device operations only."""
from contextlib import contextmanager, ExitStack, nullcontext
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline_report as reports
from boot_rescue.offline_boot import host, premount
import recovery
import scanner
import test_alloy

with patch.dict(sys.modules, premount=premount):
    from boot_rescue.rescue import controller as rescue


NOW = 2_000_000_000
INFO = dict(engine="1.5.5", signatures=100, database=5, landlock=3, db_time=NOW)


class ScanModes(unittest.TestCase):
    MODES = ("recovery", "boot", "rescue")

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.home / "root"
        self.root.mkdir()
        self.sample = self.root / "item"
        self.sample.write_bytes(b"inert")
        (self.home / "reference.json").write_text("{}")
        (self.home / "sources.json").write_text('{"desktop":{},"runtime":{}}')
        self.info = INFO.copy()
        self.now = NOW
        self.elapsed = 0
        self.findings = []
        self.terminal = Mock()
        self.live = rescue.Session(Mock(), None)
        self.live.inputs = {"fixture": ((1, 2, 3), "ext4", 0)}
        self.live.send = Mock()
        self.live.next_update = self.live.start = 0

        def substitute(module, attr, **options):
            return stack.enter_context(patch.object(module, attr, **options))

        substitute(recovery, "CANCELLED", new=False)
        substitute(recovery.time, "time", side_effect=lambda: self.now)
        self.mount = substitute(recovery, "mount", side_effect=self.open_fixture)
        substitute(recovery, "source", return_value=(1, 2, 3))
        substitute(recovery, "new_mapping", return_value=("fixture", 2))
        substitute(recovery, "isolated_lvm", return_value="fixture")
        for name in ("trusted", "tool", "notify"):
            substitute(recovery, name)
        substitute(premount, "prepare")
        substitute(premount, "verify_root", return_value=(Path("fixture"), 1))
        substitute(premount, "HERE", new=self.home)
        substitute(premount, "RUN", new=self.home)
        substitute(premount, "worker_count", return_value=1)
        substitute(premount, "start_workers", side_effect=lambda *_: (recovery.greeting(self.info), [Mock()]))
        substitute(rescue, "HERE", new=self.home)
        substitute(rescue, "probe", return_value="ext4")
        substitute(recovery, "analyzer", side_effect=lambda: nullcontext((recovery.greeting(self.info), None)))
        # Keep even the empty mount-point placeholder below the disposable directory.
        create = tempfile.mkdtemp
        substitute(tempfile, "mkdtemp", side_effect=lambda *_a, **_kw: create(dir=self.home))

        def inspect(_channel, fd, key):
            self.now += self.elapsed
            return "", self.findings

        def complete(walk, fd, key, st):
            walk.complete(fd, key, st, *inspect(None, fd, key))

        substitute(recovery, "inspect", side_effect=inspect)
        substitute(premount.OfflineWalk, "submit", new=complete)

    def open_fixture(self, scope, key, *_):
        fd = os.open(self.home / key, recovery.DIR)
        scope.callback(os.close, fd)
        return fd

    def run_mode(self, mode):
        if mode == "boot":
            return premount.inspect("fixture", self.terminal)
        if mode == "rescue":
            return self.live.inspect("fixture", "demo/example")
        return recovery.session(recovery.parse(["--device", "/dev/loop7"]))

    def test_definition_boundaries_match_live_scanner_before_and_after_work(self):
        self.findings = [("match", "Inert finding")]
        for mode in self.MODES:
            for age, elapsed in ((-3601, 0), (-3600, 0), (259199, 0), (259200, 0),
                                 (259201, 1), (259199, 2), (-3601, 2)):
                with self.subTest(mode=mode, age=age, elapsed=elapsed):
                    self.elapsed, self.now = elapsed, NOW
                    self.info["db_time"] = NOW - age
                    current = scanner.current_definitions(self.info["db_time"])
                    report = self.run_mode(mode)
                    stale = not (current and scanner.current_definitions(self.info["db_time"]))
                    self.assertEqual(report["submitted"], 1)
                    self.assertEqual(report["matches"], 1)
                    self.assertEqual(report["gaps"], int(stale))
                    self.assertEqual(report["incomplete"], stale)
                    if stale:
                        self.assertEqual(report["first_gaps"][0]["path"], "definitions")

    def test_missing_and_invalid_definition_metadata_cannot_start_a_walk(self):
        for mode in self.MODES:
            for stamp in (None, 0, -1, True, "unknown"):
                self.info = INFO.copy()
                if stamp is None:
                    del self.info["db_time"]
                else:
                    self.info["db_time"] = stamp
                with self.subTest(mode=mode, stamp=stamp), self.assertRaisesRegex(ValueError, "startup"):
                    self.run_mode(mode)
        self.mount.assert_not_called()

    def test_no_completed_nonempty_file_is_always_a_gap(self):
        self.sample.write_bytes(b"")
        for mode in self.MODES:
            with self.subTest(mode=mode):
                report = self.run_mode(mode)
                self.assertEqual((report["submitted"], report["empty"], report["gaps"]), (0, 1, 1))
                self.assertEqual(report["first_gaps"][0]["path"], "root")
                self.assertTrue(report["incomplete"])

    def test_warn_separately_for_an_empty_second_volume(self):
        (self.home / "boot").mkdir()
        (self.home / "boot" / "item").touch()
        args = recovery.parse(["--device", "/dev/loop7", "--boot", "/dev/loop8"])
        with patch.object(recovery, "source", side_effect=lambda path: (int(path[-1]), 0, 0)):
            report = recovery.session(args)
        self.assertEqual((report["submitted"], report["empty"], report["gaps"]), (1, 1, 1))
        self.assertEqual(report["first_gaps"][0]["path"], "boot")
        self.assertTrue(report["incomplete"])

    def test_incomplete_findings_are_visible_with_their_coverage_gap(self):
        for mode in self.MODES:
            for kind in ("match", "review", "limit", "error"):
                with self.subTest(mode=mode, kind=kind):
                    self.findings = [(kind, "Inert indicator / incomplete: read")]
                    report = self.run_mode(mode)
                    self.assertEqual(report["matches"], int(kind == "match"))
                    self.assertEqual(report["reviews"], int(kind == "review"))
                    self.assertEqual(report["gaps"], 1)
                    self.assertTrue(report["incomplete"])

    def test_worker_receives_cancellation_before_volume_cleanup(self):
        events = []

        @contextmanager
        def analyzer():
            try:
                yield self.info, None
            except ValueError as error:
                events.append(str(error))
                raise
            finally:
                events.append("worker closed")

        def open_volume(scope, key, *_):
            scope.callback(events.append, "volume released")
            return self.open_fixture(scope, key)

        self.mount.side_effect = open_volume
        with patch.object(recovery, "analyzer", side_effect=analyzer), \
             patch.object(recovery.Walk, "walk", side_effect=ValueError("Cancelled")), \
             self.assertRaisesRegex(ValueError, "Cancelled"):
            self.run_mode("recovery")
        self.assertEqual(events, ["Cancelled", "worker closed", "volume released"])

    def test_failed_release_preserves_residual_content_and_the_original_error(self):
        markers = []

        def release():
            raise OSError("Synthetic release failure")

        def open_volume(scope, key, _mapped, _dev, folder):
            marker = folder / "inert-control"
            marker.write_bytes(b"preserve")
            markers.append(marker)
            scope.callback(release)
            return self.open_fixture(scope, key)

        self.mount.side_effect = open_volume
        for mode in self.MODES:
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(OSError, "Synthetic release failure"):
                    self.run_mode(mode)
                self.assertEqual(markers[-1].read_bytes(), b"preserve")
        self.assertEqual(len(markers), 3)

    def test_residual_content_after_apparent_success_blocks_completion(self):
        markers = []

        def open_volume(scope, key, _mapped, _dev, folder):
            marker = folder / "inert-control"
            marker.write_bytes(b"preserve")
            markers.append(marker)
            return self.open_fixture(scope, key)

        self.mount.side_effect = open_volume
        for mode in self.MODES:
            with self.subTest(mode=mode):
                with self.assertRaises(OSError):
                    self.run_mode(mode)
                self.assertEqual(markers[-1].read_bytes(), b"preserve")


class WorkerReplies(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.fd = os.open(self.root, recovery.DIR)
        stack.callback(os.close, self.fd)
        self.good = Mock()
        self.good.gettimeout.return_value = 5
        self.good.recv.return_value = recovery.encode(["a" * 64, [["match", "Inert finding"]]])
        self.failed = Mock()
        self.failed.gettimeout.return_value = 5
        self.failed.recv.return_value = b""
        self.send = stack.enter_context(patch.object(premount.socket, "send_fds",
                                           side_effect=lambda _sock, name, _fds: len(name[0])))
        stack.enter_context(patch.object(recovery, "CANCELLED", False))
        for name in ("first", "second"):
            (self.root / name).write_bytes(b"inert")

    def test_descriptor_shortage_does_not_retire_an_idle_worker(self):
        walk = premount.OfflineWalk([self.good], Mock(), {})
        duplicate = os.dup
        attempts = 0

        def shortage(fd):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError(24, "Temporary shortage")
            return duplicate(fd)

        with patch.object(os, "dup", side_effect=shortage), \
             patch.object(premount.select, "select", return_value=([self.good], [], [])):
            walk.run(self.fd)
        self.assertEqual((walk.d["regular"], walk.d["submitted"], walk.d["matches"], walk.d["gaps"]),
                         (2, 1, 1, 1))
        self.assertEqual(walk.idle, [self.good])
        self.assertFalse(walk.active)

    def active_pair(self):
        walk = premount.OfflineWalk([self.failed, self.good], Mock(), {})
        for name in ("first", "second"):
            with (self.root / name).open("rb") as stream:
                walk.d["regular"] += 1
                walk.submit(stream.fileno(), "root/" + name, os.fstat(stream.fileno()))
        retained = [entry[1] for entry in walk.active.values()]
        recovery.cancel()
        return walk, retained

    def check_failed_pair(self, first_bad, *, timeout=False):
        walk, pinned = self.active_pair()
        order = [self.failed, self.good] if first_bad else [self.good, self.failed]
        if timeout:
            _, fd, key, st = walk.active[self.failed]
            walk.active[self.failed] = (0, fd, key, st)

        def ready(channels, *_args):
            return [item for item in order if item in channels], [], []

        with patch.object(premount.select, "select", side_effect=ready):
            walk.run(self.fd)
        self.assertFalse(walk.active)
        for fd in pinned:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(self.send.call_count, 2)
        self.assertEqual((walk.d["submitted"], walk.d["matches"], walk.d["gaps"]), (1, 1, 1))
        self.assertEqual(walk.d["first_matches"][0]["path"], "root/first")
        self.assertEqual(walk.d["first_gaps"][0]["path"], "root/second")
        self.assertNotIn(self.failed, walk.idle)
        self.assertIn(self.good, walk.idle)

    def test_good_reply_after_closed_worker_remains_visible(self):
        self.check_failed_pair(True)

    def test_good_reply_before_closed_worker_remains_visible(self):
        self.check_failed_pair(False)

    def test_elapsed_deadline_on_one_channel_does_not_erase_another_reply(self):
        self.check_failed_pair(True, timeout=True)
        self.failed.recv.assert_not_called()

    def test_dead_or_retired_worker_not_requeued_and_remaining_files_complete(self):
        # Create 3 files: first triggers self-retiring worker, remaining 2 must still finish!
        (self.root / "third").write_bytes(b"inert")
        retiring = Mock()
        retiring.gettimeout.return_value = 5
        retiring.recv.return_value = recovery.encode(
            ["b" * 64, [["review", "Earlier"], ["error", "Signature worker interrupted. Scan incomplete."]]]
        )
        replacement = Mock()
        replacement.gettimeout.return_value = 5
        replacement.recv.return_value = recovery.encode(["c" * 64, []])

        fleet = Mock()
        fleet.spawn.return_value = replacement
        channels = premount.WorkerChannels([retiring, self.good], fleet=fleet)
        walk = premount.OfflineWalk(channels, Mock(), {})

        def ready(active_channels, *_args):
            return list(active_channels), [], []

        with patch.object(premount.select, "select", side_effect=ready):
            walk.run(self.fd)
        self.assertFalse(walk.active)
        self.assertNotIn(retiring, walk.idle)
        self.assertIn(self.good, walk.idle)
        self.assertIn(replacement, walk.idle)
        fleet.retire.assert_called_once_with(retiring, force_kill=False)
        fleet.spawn.assert_called_once()
        # All 3 files scanned to completion; 1 error gap recorded for the interrupted file.
        self.assertEqual(walk.d["regular"], 3)
        self.assertEqual(walk.d["submitted"], 3)
        self.assertEqual(walk.d["gaps"], 1)

    def test_single_worker_failure_with_no_replacement_still_raises(self):
        walk = premount.OfflineWalk([self.failed], Mock(), {})
        with patch.object(premount.select, "select", side_effect=lambda ch, *_: (list(ch), [], [])), \
                self.assertRaisesRegex(ValueError, "Offline worker failed"):
            walk.run(self.fd)
        self.assertFalse(walk.active)
        self.assertNotIn(self.failed, walk.idle)
        self.assertEqual(walk.d["gaps"], 1)

    def test_unavailable_selector_releases_all_files_without_retrying_forever(self):
        walk, pinned = self.active_pair()
        with patch.object(premount.select, "select", side_effect=OSError("selector failure")) as select, \
             self.assertRaisesRegex(ValueError, "unavailable"):
            walk.run(self.fd)
        select.assert_called_once()
        self.assertEqual(walk.d["gaps"], 2)
        self.assertFalse(walk.active)
        for fd in pinned:
            with self.assertRaises(OSError):
                os.fstat(fd)


class SignatureWorker(unittest.TestCase):
    def fake_worker(self, error=None, *, fail_write=False):
        with ExitStack() as stack:
            file = stack.enter_context(tempfile.TemporaryFile())
            file.write(b"inert")
            file.flush()
            channel = MagicMock()
            engine = MagicMock(info=INFO)
            engine.scan.return_value = None
            engine.scan.side_effect = error
            if fail_write:
                channel.sendall.side_effect = [None, BrokenPipeError("delivery failed")]
            for obj, key, value in ((os, "getresuid", (65534,) * 3),
                                    (os, "getresgid", (65534,) * 3),
                                    (os, "getgroups", []),
                                    (recovery.resource, "setrlimit", None),
                                    (recovery.ctypes, "CDLL", Mock(prctl=lambda *_: 0)),
                                    (scanner, "inspect_static", [("review", "Earlier observation")])):
                stack.enter_context(patch.object(obj, key, return_value=value))
            stack.enter_context(patch.object(recovery.socket, "socket", return_value=nullcontext(channel)))
            stack.enter_context(patch.object(scanner, "Engine", return_value=nullcontext(engine)))
            receive = stack.enter_context(patch.object(recovery.socket, "recv_fds", side_effect=[
                (b"root/item", [os.dup(file.fileno())], 0, None), (b"", [], 0, None)]))
            with patch.object(sys, "path", sys.path.copy()):
                if fail_write:
                    with self.assertRaises(BrokenPipeError):
                        recovery.worker()
                    self.assertEqual(channel.sendall.call_count, 2)
                    return
                status = recovery.worker()
            self.assertEqual(channel.sendall.call_count, 2)
            self.assertEqual(receive.call_count, 1 if error else 2)
            return status, recovery.result(json.loads(channel.sendall.call_args.args[0]))

    def test_failure_delivers_known_evidence_before_retirement(self):
        for error in (OSError("read"), RuntimeError("stopped")):
            with self.subTest(error=error):
                status, (digest, findings) = self.fake_worker(error)
                self.assertEqual(status, 2)
                self.assertTrue(digest)
                self.assertEqual(findings[0], ["review", "Earlier observation"])
                self.assertEqual(findings[1][0], "error")
                self.assertIn("incomplete", findings[1][1])

    def test_ordinary_reply_still_accepts_the_next_request(self):
        status, (_, findings) = self.fake_worker()
        self.assertEqual(status, 0)
        self.assertEqual(findings, [["review", "Earlier observation"]])

    def test_broken_transport_does_not_send_a_second_verdict(self):
        self.fake_worker(fail_write=True)


class ReportValidation(unittest.TestCase):
    def test_cannot_report_clean_with_missing_coverage_or_unsupported_scanner(self):
        for change in (dict(regular=5), dict(empty=1),
                       dict(scanner=INFO | {"engine": ""}), dict(scanner=INFO | {"engine": "bad\\nengine"}),
                       dict(scanner=INFO | {"landlock": 1}), dict(scanner=INFO | {"db_time": 0})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                reports.decode(test_alloy.result(**change))
        valid = reports.decode(test_alloy.result(regular=5, empty=1))
        self.assertIn("No warnings", reports.verdict(valid))

    def test_unfinished_scan_can_record_pending_files_and_findings(self):
        item = dict(path="root/fixture", reason="inert")
        for status in ("failed", "cancelled"):
            for group, word in (("matches", "threats"), ("reviews", "review")):
                with self.subTest(status=status, group=group):
                    change = {group: 1, "first_" + group: [item]}
                    report = reports.decode(test_alloy.result(
                        status=status, partial=True, incomplete=True, regular=6, submitted=2, **change))
                    title = reports.verdict(report)
                    self.assertIn(word, title)
                    self.assertIn("partial", title)
                    self.assertNotIn("No warnings", title)

    def test_complete_walk_with_no_inspections_has_an_explicit_summary(self):
        doc = reports.decode(test_alloy.result(
            submitted=0, gaps=1, incomplete=True, first_gaps=[dict(path="root", reason="Inaccessible")]))
        self.assertIn("No files checked", reports.verdict(doc))
        self.assertIn("incomplete", reports.verdict(doc))


class RescueTransport(unittest.TestCase):
    def test_short_writes_complete_the_single_message(self):
        class ShortPipe(io.BytesIO):
            def write(self, data):
                return super().write(data[:9])

        ui = Mock(stdin=ShortPipe())
        session = rescue.Session(ui, None)
        expected = json.loads(test_alloy.result())
        session.send("result", doc=expected)
        contents = ui.stdin.getvalue()
        self.assertTrue(contents.endswith(b"\n"))
        self.assertEqual(contents.count(b"\n"), 1)
        self.assertEqual(json.loads(contents), dict(event="result", doc=expected))

    def test_stalled_delivery_does_not_spin_or_claim_completion(self):
        for progress in (None, 0):
            ui = Mock()
            ui.stdin.write.return_value = progress
            with self.subTest(progress=progress), self.assertRaises(BrokenPipeError):
                rescue.Session(ui, None).send("progress")
            ui.stdin.write.assert_called_once()
            ui.stdin.flush.assert_not_called()

    def test_bad_replacement_never_displaces_the_last_valid_scan(self):
        session = rescue.Session(Mock(stdin=io.BytesIO()), None)
        session.inputs = {"fixture": ((1, 2, 3), "ext4", 0)}
        session.doc = previous = test_alloy.result()
        invalid = dict(status="complete", message="", scanner=INFO)
        with patch.object(session, "inspect", return_value=invalid), self.assertRaises(ValueError):
            session.scan("fixture", "demo/example")
        self.assertEqual(session.doc, previous)
        self.assertFalse(session.ui.stdin.getvalue())


class ReportCollection(unittest.TestCase):
    def test_same_size_edit_or_replacement_invalidates_read(self):
        for operation in ("edit", "replace", "private", "missing"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "report"
                path.write_bytes(b"abcdef")
                path.chmod(0o600)
                initial = path.stat()
                fstat = os.fstat

                def interrupted(fd):
                    st = fstat(fd)
                    if os.path.samestat(initial, st):
                        if operation == "edit":
                            path.write_bytes(b"fedcba")
                            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
                        elif operation == "replace":
                            replacement = path.with_name("replacement")
                            replacement.write_bytes(b"abcdef")
                            replacement.chmod(0o600)
                            replacement.replace(path)
                        elif operation == "private":
                            path.chmod(0o644)
                        else:
                            path.unlink()
                    return st

                with patch.object(os, "fstat", side_effect=interrupted), self.assertRaises(reports.ReportChanged):
                    reports.read(path, 32, os.getuid())

    def test_unreadable_return_preserves_previous_report_and_receipt_for_retry(self):
        receipt = dict(boot="initial", request="a" * 32, uid=1000)
        for failure in (OSError(5, "read failed"), reports.ReportChanged("in progress")):
            with self.subTest(failure=failure), patch.object(host, "directory"), \
                 patch.object(host, "BOOT_ID") as boot, patch.object(host, "store") as store, \
                 patch.object(host, "cleanup") as cleanup, \
                 patch.object(reports, "read", side_effect=[failure, test_alloy.result()]):
                boot.read_text.return_value = "next"
                with self.assertRaises(type(failure)):
                    host.collect(receipt)
                store.assert_not_called()
                cleanup.assert_not_called()
                host.collect(receipt)
                self.assertEqual(store.call_count, 2)
                self.assertEqual(store.call_args_list[0].args[1], test_alloy.result())
                cleanup.assert_called_once_with(receipt)

    def test_interrupted_receipt_save_does_not_erase_this_request_on_retry(self):
        receipt = dict(boot="initial", request="a" * 32, uid=1000)
        latest = host.STATE / "1000" / "latest.json"
        match = dict(path="example", reason="fixture")
        for partial in (False, True):
            payload = test_alloy.result(status="failed" if partial else "complete",
                                        partial=partial, incomplete=partial,
                                        matches=1, first_matches=[match])
            for retry in (FileNotFoundError(), b"{}"):
                with self.subTest(partial=partial, retry=retry), patch.object(host, "directory"), \
                     patch.object(host, "BOOT_ID") as boot, patch.object(host, "store") as store, \
                     patch.object(host, "cleanup") as cleanup, patch.object(reports, "read") as read:
                    boot.read_text.return_value = "first"
                    read.side_effect = [payload, retry, payload]
                    store.side_effect = [None, OSError(5, "receipt write")]
                    with self.assertRaises(OSError):
                        host.collect(receipt)
                    self.assertEqual(store.call_args_list[0].args, (latest, payload, 1000))
                    self.assertEqual(store.call_args.args[0], host.PENDING)
                    cleanup.assert_not_called()

                    boot.read_text.return_value = "second"
                    store.reset_mock(side_effect=True)
                    host.collect(receipt)
                    self.assertEqual(read.call_args.args, (latest, reports.MAX_REPORT, 1000))
                    store.assert_called_once()
                    self.assertEqual(store.call_args.args[0], host.PENDING)
                    self.assertEqual(json.loads(store.call_args.args[1]), dict(receipt, collected=True))
                    cleanup.assert_called_once_with(receipt)

    def test_rescue_retry_preserves_only_its_own_saved_report(self):
        receipt = dict(boot="initial", request="a" * 32, uid=1000, rescue=True)
        for prior_rescue in (False, True):
            payload = test_alloy.result(origin="rescue") if prior_rescue else test_alloy.result()
            with self.subTest(prior_rescue=prior_rescue), patch.object(host, "directory"), \
                 patch.object(host, "BOOT_ID") as boot, patch.object(host, "store") as store, \
                 patch.object(host, "cleanup") as cleanup, patch.object(reports, "read", return_value=payload), \
                 patch.object(host, "rescue_result", side_effect=FileNotFoundError()):
                boot.read_text.return_value = "next"
                host.collect(receipt)
                self.assertEqual(store.call_count, 1 if prior_rescue else 2)
                self.assertEqual(store.call_args.args[0], host.PENDING)
                self.assertEqual(json.loads(store.call_args.args[1]), dict(receipt, collected=True))
                cleanup.assert_called_once_with(receipt)

    def test_fallback_retains_pending_receipt_if_prior_report_read_is_interrupted(self):
        receipt = dict(boot="initial", request="a" * 32, uid=1000)
        for failure in (OSError(5, "read failed"), reports.ReportChanged("in progress")):
            with self.subTest(failure=failure), patch.object(host, "directory"), \
                 patch.object(host, "BOOT_ID") as boot, patch.object(host, "store") as store, \
                 patch.object(host, "cleanup") as cleanup, \
                 patch.object(reports, "read", side_effect=[FileNotFoundError(), failure]):
                boot.read_text.return_value = "next"
                with self.assertRaises(type(failure)):
                    host.collect(receipt)
                store.assert_not_called()
                cleanup.assert_not_called()

    def test_invalid_or_unrelated_prior_report_does_not_substitute_for_a_missing_scan(self):
        receipt = dict(boot="initial", request="a" * 32, uid=1000)
        for earlier in (b"{}", test_alloy.result(request="b" * 32), test_alloy.result(origin="rescue")):
            with self.subTest(earlier=earlier), patch.object(host, "directory"), \
                 patch.object(host, "BOOT_ID") as boot, patch.object(host, "store") as store, \
                 patch.object(host, "cleanup") as cleanup, \
                 patch.object(reports, "read", side_effect=[FileNotFoundError(), earlier]):
                boot.read_text.return_value = "next"
                host.collect(receipt)
                self.assertEqual(reports.decode(store.call_args_list[0].args[1], receipt["request"])["status"],
                                 "skipped")
                cleanup.assert_called_once_with(receipt)

    def test_absent_return_remains_a_skipped_attempt(self):
        with patch.object(host, "directory"), patch.object(host, "BOOT_ID") as boot, \
             patch.object(host, "store") as store, patch.object(host, "cleanup") as cleanup, \
             patch.object(reports, "read", side_effect=FileNotFoundError()):
            boot.read_text.return_value = "next"
            receipt = dict(boot="initial", request="a" * 32, uid=1000)
            host.collect(receipt)
            self.assertEqual(reports.decode(store.call_args_list[0].args[1])["status"], "skipped")
            cleanup.assert_called_once_with(receipt)


class DesktopExport(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.target = Path(directory.name) / "report.json"
        self.raw = test_alloy.result()
        repository = Mock()
        spec = importlib.util.spec_from_file_location("desktop_export_fixture", _paths.source_path("offline_ui.py"))
        self.ui = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"gi": Mock(repository=repository), "gi.repository": repository,
                                      "alloy": Mock(), "voices": Mock()}):
            spec.loader.exec_module(self.ui)
        self.page = self.ui.Offline.__new__(self.ui.Offline)
        self.page.window = Mock()
        self.page.raw = self.raw
        self.chooser = self.ui.Gtk.FileChooserDialog.return_value
        self.chooser.run.return_value = self.ui.Gtk.ResponseType.ACCEPT
        self.chooser.get_filename.return_value = str(self.target)

    def test_export_pins_the_viewed_report_across_refresh(self):
        def refresh():
            self.page.raw = test_alloy.result(regular=2, submitted=2)
            return self.ui.Gtk.ResponseType.ACCEPT

        self.chooser.run.side_effect = refresh
        self.page.export()
        self.assertEqual(self.target.read_bytes(), self.raw)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.ui.voices.play.assert_called_once_with("report-saved")

    def test_refuse_ignored_private_mode_before_writing(self):
        create = os.open

        def public(*args, **options):
            fd = create(*args, **options)
            os.fchmod(fd, 0o644)
            return fd

        with patch.object(os, "open", side_effect=public), patch.object(os, "write", wraps=os.write) as write:
            self.page.export()
        write.assert_not_called()
        self.assertFalse(self.target.exists())
        self.ui.voices.play.assert_not_called()

    def test_interrupted_export_does_not_block_retry(self):
        with patch.object(os, "fsync", side_effect=OSError("fixture sync")):
            self.page.export()
        self.assertFalse(self.target.exists())
        self.ui.voices.play.assert_not_called()
        self.page.export()
        self.assertEqual(self.target.read_bytes(), self.raw)

    def test_an_existing_destination_is_not_overwritten(self):
        self.target.write_bytes(b"original")
        self.page.export()
        self.assertEqual(self.target.read_bytes(), b"original")
        self.ui.voices.play.assert_not_called()

    def test_unrelated_replacement_is_not_deleted_or_reported_as_our_copy(self):
        def replace(_fd):
            other = self.target.with_name("other")
            other.write_bytes(b"unrelated")
            other.replace(self.target)

        with patch.object(os, "fsync", side_effect=replace):
            self.page.export()
        self.assertEqual(self.target.read_bytes(), b"unrelated")
        self.ui.voices.play.assert_not_called()

    def test_short_writes_are_completed_and_verified(self):
        write = os.write
        with patch.object(os, "write", side_effect=lambda fd, part: write(fd, part[:9])) as put:
            self.page.export()
        self.assertGreater(put.call_count, 1)
        self.assertEqual(self.target.read_bytes(), self.raw)
        self.ui.voices.play.assert_called_once_with("report-saved")

    def test_stalled_write_never_acknowledges_an_empty_report(self):
        with patch.object(os, "write", return_value=0) as put:
            self.page.export()
        put.assert_called_once()
        self.assertFalse(self.target.exists())
        self.ui.voices.play.assert_not_called()

    def test_bad_readback_does_not_confirm_a_save(self):
        with patch.object(os, "pread", return_value=b"unexpected"):
            self.page.export()
        self.ui.voices.play.assert_not_called()

    def test_later_edit_to_the_same_inode_is_preserved(self):
        def edit(fd):
            original = os.fstat(fd)
            self.target.write_bytes(b"new document")
            os.utime(self.target, ns=(original.st_atime_ns, original.st_mtime_ns + 1_000_000_000))

        with patch.object(os, "fsync", side_effect=edit):
            self.page.export()
        self.assertEqual(self.target.read_bytes(), b"new document")
        self.ui.voices.play.assert_not_called()

    def test_large_report_equal_across_readback_blocks(self):
        item = dict(path="root/fixture", reason="a" * 8192)
        self.page.raw = test_alloy.result(reviews=18, first_reviews=[item] * 18)
        reports.decode(self.page.raw)
        with patch.object(os, "pread", wraps=os.pread) as read:
            self.page.export()
        self.assertEqual(read.call_count, 3)
        self.assertEqual(self.target.read_bytes(), self.page.raw)
        self.ui.voices.play.assert_called_once_with("report-saved")

    def test_offline_ui_rejects_barebones_prepare_and_guards_threads(self):
        with self.assertRaises(ValueError):
            self.ui.command("prepare", "-")
        cmd = self.ui.command("rescue", "-")
        self.assertEqual(cmd[-2:], ["rescue", "-"])
        self.assertEqual(self.ui.command("restart", "a" * 32)[-2:], ["restart", "a" * 32])
        self.assertEqual(self.ui.command("cancel", "a" * 32)[-2:], ["cancel", "a" * 32])

        # Refresh rolls back reading flag on Thread.start failure and on exception inside read().
        page = self.ui.Offline.__new__(self.ui.Offline)
        page.window = Mock(offline_busy=False, closed=False, managed=False)
        page.reading = False
        page.home_only = False
        page.root = Path("/nonexistent-hearthav-state")
        page.cancel = Mock()
        page.primary = Mock()
        page.reload = Mock()
        page.stop_run = Mock()
        page.status = Mock()
        page.message = Mock()
        page.spinner = Mock()
        page.progress = Mock()
        page.volume = Mock()
        page.request = ""
        page.rescue_ready = False
        page.rescue_available = False
        page._proc_lock = self.ui.threading.Lock()
        page._active_proc = None
        page._active_cancel = None

        with patch.object(self.ui.threading.Thread, "start", side_effect=RuntimeError("no threads")):
            page.refresh()
        self.assertFalse(page.reading)

        # Exception inside refresh worker still schedules display() and resets reading.
        scheduled = []
        with patch.object(self.ui, "rescue_image_installed", side_effect=RuntimeError("boom")), \
                patch.object(self.ui.GLib, "idle_add", side_effect=lambda fn, *a: scheduled.append((fn, a))):
            def run_inline(target, **_kw):
                t = Mock()
                t.start.side_effect = target
                return t
            with patch.object(self.ui.threading, "Thread", side_effect=run_inline):
                page.refresh()
        self.assertTrue(any(fn == page.display and "boom" in args[0] for fn, args in scheduled))

        # Thread.start failure in run() rolls back window.offline_busy.
        page.finished = Mock(side_effect=lambda *_: setattr(page.window, "offline_busy", False))
        with patch.object(self.ui.threading.Thread, "start", side_effect=RuntimeError("no threads")):
            page.run("rescue")
        self.assertFalse(page.window.offline_busy)
        page.finished.assert_called_once()
        self.assertIs(page.finished.call_args.args[1], False)

        # run() captures sanitized stderr from failing helper process (not DEVNULL).
        captured = []
        page.window.offline_busy = False
        page.finished = Mock(side_effect=lambda *a: (setattr(page.window, "offline_busy", False), captured.append(a)))
        fail_cmd = [sys.executable, "-c", "import sys; sys.stderr.write('pkexec denied access\\n'); sys.exit(126)"]
        with patch.object(self.ui, "command", return_value=fail_cmd), \
                patch.object(self.ui.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
            def run_inline(target, **_kw):
                t = Mock()
                t.start.side_effect = target
                return t
            with patch.object(self.ui.threading, "Thread", side_effect=run_inline):
                page.run("rescue")
        self.assertFalse(page.window.offline_busy)
        self.assertEqual(len(captured), 1)
        self.assertFalse(captured[0][1])
        self.assertIn("pkexec denied access", captured[0][2])

    def test_offline_ui_rescue_only_states_and_cancel_button(self):
        self.assertFalse(hasattr(self.ui.Offline, "mode_console"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            efivars = base / "efivars"
            efivars.mkdir()
            helper = base / "host.py"
            helper.write_text("# stub\n")
            auth = base / "pkexec"
            auth.write_text("# stub\n")
            rescue_dir = base / "rescue"
            rescue_dir.mkdir()
            initrd = rescue_dir / "initrd.img"
            vmlinuz = rescue_dir / "vmlinuz"
            sb = efivars / "SecureBoot"
            loader = efivars / "LoaderInfo"

            with patch.multiple(self.ui, EFIVARS=efivars, HELPER=helper, AUTH=auth,
                                RESCUE=initrd, RESCUE_KERNEL=vmlinuz,
                                SECURE_BOOT=sb, LOADER_INFO=loader), \
                    patch.object(self.ui.subprocess, "check_output", side_effect=OSError("no bootctl")):
                # 1. Unsupported bootloader (GRUB2 / missing LoaderInfo)
                msg = self.ui.platform_issue(False)
                self.assertIn("GRUB2", msg)
                self.assertIn("HearthAV-Rescue-amd64.iso", msg)
                # 2. systemd-boot active, Rescue image missing
                loader.write_bytes(b"\x00\x00\x00\x00" + "systemd-boot 255\x00".encode("utf-16-le"))
                msg = self.ui.platform_issue(False)
                self.assertIn("--install-rescue", msg)
                # 3. Rescue image present, Secure Boot ON
                initrd.write_bytes(b"initrd")
                vmlinuz.write_bytes(b"vmlinuz")
                sb.write_bytes(b"\x06\x00\x00\x00\x01")
                msg = self.ui.platform_issue(False)
                self.assertIn("Secure Boot", msg)
                # 4. Secure Boot OFF -> READY!
                sb.write_bytes(b"\x06\x00\x00\x00\x00")
                self.assertEqual(self.ui.platform_issue(False), "")
                # 5. Missing Secure Boot var -> treated as OFF -> READY!
                sb.unlink()
                self.assertEqual(self.ui.platform_issue(False), "")

        # Verify abort_run() cancels an active run cleanly without freezing offline_busy.
        page = self.ui.Offline.__new__(self.ui.Offline)
        page.window = Mock(offline_busy=False, closed=False, managed=False)
        page.request = ""
        page.primary = Mock()
        page.cancel = Mock()
        page.reload = Mock()
        page.stop_run = Mock()
        page.spinner = Mock()
        page.progress = Mock()
        page.status = Mock()
        page.message = Mock()
        page._proc_lock = self.ui.threading.Lock()
        page._active_proc = None
        page._active_cancel = None
        done_events = []
        done_flag = self.ui.threading.Event()
        page.finished = Mock(side_effect=lambda *a: (setattr(page.window, "offline_busy", False),
                                                     done_events.append(a), done_flag.set()))
        slow_cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
        with patch.object(self.ui, "command", return_value=slow_cmd), \
                patch.object(self.ui.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
            page.run("rescue")
            # Wait briefly until subprocess starts, then click Cancel
            for _ in range(50):
                with page._proc_lock:
                    if page._active_proc is not None:
                        break
                self.ui.time.sleep(0.02)
            page.abort_run()
            self.assertTrue(done_flag.wait(timeout=5), "abort_run did not terminate active helper promptly")
        self.assertFalse(page.window.offline_busy)
        self.assertFalse(done_events[0][1])
        self.assertIn("cancelled", done_events[0][2].lower())
