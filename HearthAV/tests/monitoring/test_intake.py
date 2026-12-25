#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Disposable staging, immutable release decisions and timer responses. No launched files."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import inspection
import intake
import intake_policy
import monitor
import notify
import preferences
import response
import scanner
import vault


class HeldFiles(unittest.TestCase):
    def replace(self, module, name, *args, **kwargs):
        change = patch.object(module, name, *args, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        state = home / ".local/state/hearthav"
        self.path = home / "Downloads" / "item.txt"
        self.path.parent.mkdir()
        self.path.write_bytes(b"inert local fixture\n")
        self.path.chmod(0o600)
        for module in (events, preferences, scanner, vault):
            self.replace(module, "STATE", state)
        self.replace(vault, "VAULT", state / "quarantine")
        self.replace(vault, "HOME", home)
        self.replace(scanner, "HOME", home)
        self.generation = self.replace(guard, "managed_generation", return_value="a"*64)
        self.lease = self.replace(guard, "managed_lease", return_value=True)
        self.grant = self.replace(intake_policy, "_grant", return_value=False)
        self.replace(guard, "verify", return_value=dict(ok=True, manifest="installed"))
        self.replace(guard, "health", return_value=dict(healthy=True, unit_checks_pending=False,
                                                        checked_at=time.time()))
        self.database = self.replace(scanner, "database_stamp", return_value=(("daily.cld", 1),))
        self.factory = self.replace(scanner, "Engine")
        self.engine = self.factory.return_value.__enter__.return_value
        self.engine.db = self.database.return_value
        self.engine.info = dict(database=42, db_time=int(time.time()), signatures=1, engine="1.5.5")
        self.engine.proc.poll.return_value = None
        self.engine.sock.fileno.return_value = 7
        self.engine.scan.return_value = None
        self.log = events.Log()
        self.addCleanup(self.log.close)

    def stage(self, source="browser"):
        self.key = intake.hold(self.path, source)
        self.payload = vault.VAULT / self.key / "payload"
        self.assertFalse(self.path.exists())
        self.assertEqual(self.payload.stat().st_mode & 0o777, 0o400)
        self.assertEqual(next(vault.items())[1]["origin"], source)

    def cli(self, action, expected):
        stream = io.StringIO()
        with redirect_stdout(stream):
            self.assertEqual(intake.cli([action, self.key]), expected)
        return stream.getvalue()

    def test_direct_restore_of_text_needs_fresh_scan(self):
        self.stage("mail")
        self.cli("check", 0)
        self.engine.scan.return_value = ("match", "ClamAV · Test.Inert")
        with self.assertRaisesRegex(ValueError, "remains isolated"):
            vault.restore(self.key)
        self.assertTrue(self.payload.exists())
        self.engine.scan.return_value = None
        self.assertEqual(vault.restore(self.key), self.path)
        self.assertEqual(self.engine.scan.call_count, 3)
        self.grant.assert_not_called()
        self.assertTrue(self.log.integrity()["valid"])

    def test_content_name_identity_generation_and_definitions_are_bound(self):
        self.path = self.path.rename(self.path.with_suffix(".py"))
        self.stage("chat")
        text = self.cli("check", 1)
        token = self.grant.call_args.args[0]
        self.assertIn(token, text)
        self.grant.side_effect = lambda key: token == key
        self.generation.return_value = "b"*64
        with self.assertRaises(ValueError):
            vault.restore(self.key)
        self.generation.return_value = "a"*64
        self.engine.db = self.database.return_value = (("daily.cld", 2),)
        with self.assertRaises(ValueError):
            vault.restore(self.key)
        self.engine.db = self.database.return_value = (("daily.cld", 1),)
        replacement = self.payload.with_name("copy")
        replacement.write_bytes(self.payload.read_bytes())
        replacement.chmod(0o400)
        replacement.replace(self.payload)
        with self.assertRaises(ValueError):
            vault.restore(self.key)
        self.assertNotEqual(self.grant.call_args.args[0], token)
        self.grant.side_effect = None
        self.grant.return_value = True
        self.assertEqual(vault.restore(self.key), self.path)

    def test_native_or_executable_text_requires_independent_approval(self):
        self.path.chmod(0o700)
        self.stage()
        self.cli("check", 1)
        self.grant.side_effect = [True, False]  # revoked in the final transaction
        with self.assertRaisesRegex(ValueError, "decision changed"):
            vault.restore(self.key)
        self.assertTrue(self.payload.exists())

    def test_native_header_and_malformed_text_are_never_automatically_returned(self):
        self.path = self.path.rename(self.path.with_suffix(".bin"))
        self.path.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(64))
        self.stage()
        self.cli("check", 1)
        self.grant.assert_called_once()
        self.assertTrue(self.payload.exists())

    def test_unavailable_policy_expiry_or_database_change_keeps_the_hold(self):
        self.stage()
        for service, failure in ((self.generation, None), (self.database, ()), (self.lease, False)):
            old = service.return_value
            service.return_value = failure
            with self.assertRaises(ValueError):
                vault.restore(self.key)
            service.return_value = old
        self.engine.info["db_time"] = 0
        with self.assertRaises(ValueError):
            vault.restore(self.key)
        self.assertTrue(self.payload.exists())

    def test_lost_lease_during_inspection(self):
        self.stage()
        self.lease.side_effect = [True, False]
        with self.assertRaises(ValueError):
            vault.restore(self.key)
        self.assertTrue(self.payload.exists())

    def test_unknown_or_late_verdict_never_releases(self):
        self.stage()
        self.grant.return_value = True
        for outcome in (("limit", "encrypted"), ("error", "unreadable"), ("review", "review")):
            self.engine.scan.return_value = outcome
            with self.assertRaises(ValueError):
                vault.restore(self.key)
        self.engine.scan.side_effect = TimeoutError()
        self.assertIn("retry", self.cli("check", 2))
        self.grant.assert_not_called()
        self.assertTrue(self.payload.exists())

    def test_unsupported_binary_preview_is_bounded_and_escaped(self):
        self.path.write_bytes(b"\x00\x1b[2J\n" + b" " * 4096 + b"hidden")
        self.stage("archive")
        self.assertIn("incomplete", self.cli("check", 2))
        preview = self.cli("preview", 0)
        self.assertIn(r"\x1b[2J\n", preview)
        self.assertNotIn("\x1b", preview)
        self.assertNotIn("hidden", preview)
        self.assertIn("truncated", preview)

    def test_unsupported_zip_still_gets_full_signatures(self):
        self.path.write_bytes(b"PK\x03\x04partial")
        hits, *_ = scanner.inspect_file(self.path, self.engine)
        self.assertIn(("limit", inspection.ARCHIVE_PARTIAL), hits)
        self.engine.scan.assert_called_once()
        self.stage("archive")
        self.cli("check", 2)
        self.grant.assert_not_called()

    def test_fast_trial_cannot_override_managed_policy(self):
        with patch.object(monitor, "database_stamp", self.database), patch.object(monitor, "Engine") as full:
            full.return_value.info = self.engine.info
            full.return_value.scan.return_value = None
            with monitor.OnDemand() as trial:
                with patch.object(trial.fast, "check", return_value=False):
                    for policy in ("a"*64, ValueError("bad marker")):
                        self.generation.side_effect = policy if isinstance(policy, Exception) else None
                        trial.inspect(4, 64, [])
                    self.generation.side_effect = None
                    self.generation.return_value = None
                    findings = []
                    trial.inspect(4, 64, findings)
                    self.assertEqual(findings, [("limit", inspection.FAST_ONLY)])
                    self.assertEqual(full.return_value.scan.call_count, 2)

    def request(self):
        self.replace(notify, "MANAGED", True)
        self.replace(guard, "LSM", False)
        self.replace(guard, "reader_launcher", return_value=os.readlink("/proc/self/exe"))
        self.replace(notify, "load", return_value=dict(pid=7, updated=time.time(), phase="Monitoring",
                     audit=dict(valid=True), **self.engine.info))
        options = dict(preferences.DEFAULTS, auto_quarantine=True)
        preferences.save(options, self.log)
        self.engine.scan.return_value = ("match", "ClamAV · Inert")
        self.scans = monitor.Scans(monitor.Queue(), self.log.emit)
        self.scans.settings = options
        self.scans.responder = self.log
        self.scans.check(self.path, self.engine)
        self.assertTrue(self.scans.request_id)

    def test_no_desktop_required_for_opted_in_verification(self):
        self.request()
        with patch.object(scanner, "daily_candidate", side_effect=AssertionError("narrow verifier")):
            self.assertEqual(response.managed_run(), 0)
        self.assertFalse(self.path.exists())
        self.assertEqual(len(list(vault.items())), 1)
        self.assertEqual(self.engine.scan.call_count, 2)

    def test_timer_rejects_monitor_reload_despite_fresh_engine_fields(self):
        self.request()
        notify.load.return_value["phase"] = "Loading signatures"
        self.assertEqual(response.managed_run(), 2)
        self.assertTrue(self.path.exists())
        self.assertEqual(list(vault.items()), [])
        self.assertEqual(self.log.recent()[0][1], "limit")

    def test_boot_defers_pending_verification_without_consuming_it(self):
        self.request()
        self.lease.return_value = False
        with patch.object(response, "OnDemand", side_effect=AssertionError("started before admission")):
            self.assertEqual(response.managed_run(), 0)
        self.assertEqual(self.log.db.execute("SELECT claimed FROM responses").fetchone(), (0,))
        self.assertTrue(self.path.exists())
        self.lease.return_value = True
        self.assertEqual(response.managed_run(), 0)
        self.assertFalse(self.path.exists())

    def test_busy_desktop_verifier_cannot_mask_overdue_work(self):
        self.request()
        with response.exclusive():
            self.assertEqual(response.managed_run(), 0)
            with patch.object(time, "time", return_value=time.time()+response.TTL+1):
                self.assertEqual(response.managed_run(), 2)
            self.assertEqual(self.log.db.execute("SELECT claimed FROM responses").fetchone(), (0,))
            self.assertTrue(self.path.exists())
        with patch.object(time, "time", return_value=time.time()+response.TTL+1):
            self.assertEqual(response.managed_run(), 0)
        self.assertIn("expired", self.log.recent()[0][3])

    def test_partial_signature_match_never_requests_action(self):
        self.path.write_bytes(b"PK\x03\x04partial")
        self.engine.scan.return_value = ("match", "ClamAV · Inert")
        scans = monitor.Scans(monitor.Queue(), self.log.emit)
        scans.responder = self.log
        scans.settings = dict(preferences.DEFAULTS, auto_quarantine=True)
        with patch.object(response, "request") as request:
            scans.check(self.path, self.engine)
        request.assert_not_called()
        self.assertEqual(scans.counts["unknown"], 1)
        self.assertEqual(scans.counts["match"], 1)

    def test_managed_timer_rejects_equal_bytes_under_a_new_inode(self):
        self.request()
        other = self.path.with_name("other")
        other.write_bytes(self.path.read_bytes())
        other.chmod(0o600)
        other.replace(self.path)
        self.assertEqual(response.managed_run(), 2)
        self.assertTrue(self.path.exists())

    def test_managed_timer_rejects_generation_change(self):
        self.request()
        self.generation.return_value = "b"*64
        self.assertEqual(response.managed_run(), 2)
        self.assertTrue(self.path.exists())

    def test_managed_expiry_is_visible_without_action(self):
        self.request()
        with patch.object(time, "time", return_value=time.time()+response.TTL+1):
            self.assertEqual(response.managed_run(), 0)
        self.assertEqual(self.log.recent()[0][1], "limit")
        self.assertIn("expired", self.log.recent()[0][3])
        self.assertTrue(self.path.exists())

    def test_telemetry_gaps_pause_both_models_and_age(self):
        m = monitor.Monitor(self.log, roots=[], bulk=[], startup=(), processes=False)
        self.addCleanup(m.watches.close)
        m.integrity = dict(valid=True)
        m.worker.phase = "Monitoring"
        self.replace(m.worker, "is_alive", return_value=True)
        self.replace(m.quick, "is_alive", return_value=True)
        m.problem("inotify", "loss")
        for kind in ("file", "process"):
            m.profile.score(kind, 0, [0.]*12, True, "balanced")
            self.assertEqual(m.profile.models[kind].samples, 0)
        m.coverage_errors = 0
        m.refresh_learning(self.engine.info)
        self.assertTrue(m.profile.paused)
        m.resume_after = 0
        m.refresh_learning(self.engine.info)
        self.assertTrue(m.profile.paused)  # managed service not yet connected
        m.unified.status = dict(file_policy=True)
        m.refresh_learning(self.engine.info)
        self.assertFalse(m.profile.paused)
        m.profile.score("process", 1, [0.]*12, True, "balanced")
        model = m.profile.models["process"]
        self.assertEqual(model.samples, 1)
        m.emit("error", "Kernel sensor", "lost events")
        m.checkpoint_model()
        self.assertEqual(model.age, 0)
        m.resume_after = 0
        m.unified.status = dict(file_policy=True, partial=True)
        m.refresh_learning(self.engine.info)
        self.assertTrue(m.profile.paused)


class GrantTests(unittest.TestCase):
    def test_private_grant_epoch_and_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / "releases"
            folder.mkdir()
            token = "b"*64
            item = folder / token
            now = int(time.time())
            with patch.object(guard, "MANAGED", folder.parent / "managed"), \
                 patch.object(guard, "trusted_parent") as parent, \
                 patch.object(guard, "read_file", wraps=lambda path, *_: path.read_bytes()) as read:
                self.assertFalse(intake._grant(token))
                for expiry, valid in ((str(now+60), True), (str(now-1), False),
                                      (str(now+3600), False), ("malformed", False)):
                    item.write_text(expiry+"\n")
                    self.assertEqual(intake._grant(token), valid)
                read.assert_called_with(item, 16, 0, 0o644)
                parent.side_effect = ValueError("untrusted")
                with self.assertRaises(ValueError):
                    intake._grant(token)


class IntakePolicyClassificationTests(unittest.TestCase):
    def test_pure_findings_and_format_classification(self):
        root = Path("/tmp/user/Downloads")
        txt = root / "note.txt"
        py = root / "tool.py"
        elf = root / "prog.bin"
        other_txt = Path("/tmp/user/Documents/note.txt")

        self.assertEqual(intake_policy.classify_findings([]), None)
        self.assertEqual(intake_policy.classify_findings([("limit", inspection.PROBE_PARTIAL)]), "unknown")
        self.assertEqual(intake_policy.classify_findings([("match", "ClamAV · Inert"), ("limit", inspection.OVERSIZE)]), "unknown")
        self.assertEqual(intake_policy.classify_findings([("match", "ClamAV · Inert")]), "match")
        self.assertEqual(intake_policy.classify_findings([("review", "Rule")]), "review")
        self.assertEqual(intake_policy.classify_findings([("review", "Rule"), ("match", "ClamAV · Inert")]), "match")

        # Bounded clean UTF-8 .txt under Downloads (non-script, non-exec) auto-verifies.
        self.assertEqual(
            intake_policy.classify_held_content([], path=txt, mode=0o600, size=12, data=b"hello world\n", response_root=root),
            "auto_verified",
        )
        # Executable .txt or .txt outside Downloads requires an administrative grant.
        self.assertEqual(
            intake_policy.classify_held_content([], path=txt, mode=0o700, size=12, data=b"hello world\n", response_root=root),
            "needs_grant",
        )
        self.assertEqual(
            intake_policy.classify_held_content([], path=other_txt, mode=0o600, size=12, data=b"hello world\n", response_root=root),
            "needs_grant",
        )
        self.assertEqual(
            intake_policy.classify_held_content([], path=txt, mode=0o600, size=12, data=b"hello world\n", response_root=None),
            "needs_grant",
        )
        # Valid 64-bit ELF and clean .py script require grant; malformed ELF, MZ, non-UTF8, control chars stay unknown.
        self.assertEqual(
            intake_policy.classify_format(elf, mode=0o600, size=64, data=b"\x7fELF\x02\x01\x01" + bytes(57), response_root=root),
            "needs_grant",
        )
        self.assertEqual(
            intake_policy.classify_format(elf, mode=0o600, size=32, data=b"\x7fELF\x02\x01\x01" + bytes(25), response_root=root),
            "unknown",
        )
        self.assertEqual(
            intake_policy.classify_format(py, mode=0o600, size=10, data=b"print(1)\n\n", response_root=root),
            "needs_grant",
        )
        self.assertEqual(
            intake_policy.classify_format(txt, mode=0o600, size=4, data=b"MZ\x90\x00", response_root=root),
            "unknown",
        )
        self.assertEqual(
            intake_policy.classify_format(txt, mode=0o600, size=2, data=b"\xff\xfe", response_root=root),
            "unknown",
        )
        self.assertEqual(
            intake_policy.classify_format(txt, mode=0o600, size=3, data=b"a\x00b", response_root=root),
            "unknown",
        )
        self.assertEqual(
            intake_policy.classify_format(root / "image.png", mode=0o600, size=5, data=b"hello", response_root=root),
            "unknown",
        )


class HeldRestoreBoundaryTests(HeldFiles):
    def test_replacement_destination_refuses_restore_and_keeps_hold(self):
        self.stage("mail")
        self.path.write_bytes(b"newer user file")
        with self.assertRaises(FileExistsError):
            vault.restore(self.key)
        self.assertEqual(self.path.read_bytes(), b"newer user file")
        self.assertTrue(self.payload.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_interrupted_chmod_retracts_restore_into_vault(self):
        self.stage("mail")
        with patch.object(os, "fchmod", side_effect=OSError("fs error")), self.assertRaises(OSError):
            vault.restore(self.key)
        self.assertFalse(self.path.exists())
        self.assertTrue(self.payload.exists())
        self.assertTrue(self.log.integrity()["valid"])
        # Subsequent explicit restore succeeds cleanly.
        self.assertEqual(vault.restore(self.key), self.path)
        self.assertEqual(self.path.read_bytes(), b"inert local fixture\n")


if __name__ == "__main__":
    unittest.main()
