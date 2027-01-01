# SPDX-License-Identifier: GPL-2.0-only
"""Exercise persistence publication, undo reservations and concurrent desktop saves."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
from hearth_immune_ledger import AuditLedger
from hearth_immune_persist import PersistenceHealer
import hearth_immune_restore as restore
from hi_bindings import HIErr, HIError


class RecoveryPublication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="hav_publish_")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "home"
        self.apps = self.home / ".config/autostart"
        self.apps.mkdir(parents=True)
        self.profile = self.home / ".profile"
        self.profile.write_bytes(b"# original\n")
        self.system = self.root / "system"
        self.system.mkdir()
        self.healer = PersistenceHealer(
            home_root=self.home, sys_root=self.system, baseline_dir=self.root / "baseline",
            vault_dir=self.root / "vault", mountinfo_path=self.root / "mountinfo", sign_key=b"k" * 32,
        )
        self.healer.capture_baseline()
        self.core = self.healer._core
        self.ledger = AuditLedger(self.root / "state/ledger.db")
        self.addCleanup(self.ledger.close)

    def _heal(self, incident, target):
        return self.healer.heal(incident, tainted_paths=(target,), ledger=self.ledger)

    def test_save_at_final_link_wins_over_staged_recovery(self):
        target = self.apps / "notes.desktop"
        version = restore.checked_target(self.core, target, None)
        publish = os.link

        def save_first(source, name, **kwargs):
            self.assertEqual(list(self.apps.iterdir()), [])
            self.assertEqual(Path(source).read_bytes(), b"old")
            target.write_bytes(b"new")
            return publish(source, name, **kwargs)

        with patch.object(os, "link", side_effect=save_first) as link:
            with self.assertRaisesRegex(HIError, "TOCTOU"):
                restore.replace_version(self.core, target, b"old", 0o600, version)
            link.assert_called_once()
        self.assertEqual(target.read_bytes(), b"new")
        self.assertEqual(list(self.apps.iterdir()), [target])

    def test_interrupted_stage_leaves_no_partial_file(self):
        target = self.apps / "notes.desktop"
        version = restore.checked_target(self.core, target, None)
        write = os.write

        def short_write(fd, data):
            if len(data) == 3:
                return write(fd, data[:1])
            raise OSError("no space for remaining bytes")

        with patch.object(os, "write", side_effect=short_write):
            with self.assertRaisesRegex(OSError, "no space"):
                restore.replace_version(self.core, target, b"old", 0o600, version)
        self.assertEqual(list(self.apps.iterdir()), [])
        result = restore.replace_version(self.core, target, b"", 0o640, version)
        self.assertEqual(result, hashlib.sha256(b"").hexdigest())
        self.assertEqual(target.read_bytes(), b"")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def test_readonly_parent_preserves_both_modes_and_contents(self):
        target = self.apps / "notes.desktop"
        target.write_bytes(b"new")
        target.chmod(0o444)
        self.addCleanup(self.apps.chmod, 0o700)
        self.apps.chmod(0o555)
        report = self._heal("readonly", target)
        self.assertIn("read-only recovery directory", report.failed_targets[str(target)])
        self.assertEqual(stat.S_IMODE(self.apps.stat().st_mode), 0o555)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o444)
        self.assertEqual(target.read_bytes(), b"new")
        self.assertEqual(self.ledger.list_incident_proofs("readonly"), [])

    def test_unavailable_undo_staging_keeps_original_file_and_ledger(self):
        target = self.apps / "notes.desktop"
        target.write_bytes(b"notes")
        previous = target.stat()
        real_open = os.open

        def unsupported(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError("anonymous files unavailable")
            return real_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=unsupported):
            report = self._heal("unsupported", target)
        self.assertIn("anonymous files unavailable", report.failed_targets[str(target)])
        self.assertTrue(os.path.samestat(target.stat(), previous))
        self.assertEqual(target.read_bytes(), b"notes")
        self.assertEqual(self.ledger.list_incident_proofs("unsupported"), [])
        self.assertEqual(list(self.apps.iterdir()), [target])

    def test_readonly_mount_and_late_replace_error_never_truncate(self):
        self.profile.write_bytes(b"# my change\n")
        with patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            report = self._heal("mount", self.profile)
        self.assertIn(str(self.profile), report.failed_targets)
        self.assertEqual(self.ledger.list_incident_proofs("mount"), [])
        replace = self.core.atomic_replace_file

        def busy_target(path, *args, **kwargs):
            if path == self.profile:
                raise HIError(HIErr.BUSY, "mount busy")
            return replace(path, *args, **kwargs)

        with patch.object(self.core, "atomic_replace_file", side_effect=busy_target):
            report = self._heal("busy", self.profile)
        self.assertIn(str(self.profile), report.failed_targets)
        self.assertEqual(self.profile.read_bytes(), b"# my change\n")
        self.assertEqual(len(self.ledger.list_incident_proofs("busy")), 1)
        self.assertEqual(self.ledger.verified_incident_proofs("busy"), [])

    def test_temporarily_unavailable_parent_does_not_consume_config_undo(self):
        self.profile.write_bytes(b"# new preference\n")
        proof, = self._heal("settings", self.profile).proofs
        self.addCleanup(self.home.chmod, 0o700)
        self.home.chmod(0o555)
        self.assertFalse(self.healer.undo_proof(proof, self.ledger))
        self.assertEqual(self.profile.read_bytes(), b"# original\n")
        self.assertEqual(self.ledger.verified_incident_proofs("settings"), [proof])
        self.home.chmod(0o700)
        with patch.object(restore, "_recovery_stage", side_effect=AssertionError("unexpected staging")):
            self.assertTrue(self.healer.undo_proof(proof, self.ledger))
        self.assertEqual(self.profile.read_bytes(), b"# new preference\n")

    def test_unavailable_anonymous_files_do_not_consume_missing_file_undo(self):
        target = self.apps / "notes.desktop"
        target.write_bytes(b"notes")
        proof, = self._heal("notes", target).proofs
        with patch.object(restore, "_recovery_stage", side_effect=OSError("unsupported volume")):
            self.assertFalse(self.healer.undo_proof(proof, self.ledger))
        self.assertFalse(os.path.lexists(target))
        self.assertEqual(self.ledger.verified_incident_proofs("notes"), [proof])
        self.assertTrue(self.healer.undo_proof(proof, self.ledger))
        self.assertEqual(target.read_bytes(), b"notes")

    def test_quarantine_checks_selected_inode_at_native_unlink(self):
        unlink = self.core.unlink_nosymlink
        for link in (False, True):
            target = self.apps / f"entry-{link}.desktop"
            if link:
                target.symlink_to("original")
            else:
                target.write_bytes(b"original")

            def save_first(path, **kwargs):
                self.assertEqual(kwargs["allow_symlink"], link)
                self.assertTrue(restore.matches_version(kwargs["expected_id"], path.lstat()))
                path.rename(self.root / path.name)
                if link:
                    path.symlink_to("new-name")
                else:
                    path.write_bytes(b"new-name")
                unlink(path, **kwargs)

            with self.subTest(link=link), patch.object(self.core, "unlink_nosymlink", side_effect=save_first):
                report = self._heal(target.name, target)
                self.assertIn("TOCTOU", report.failed_targets[str(target)])
                self.assertEqual(os.readlink(target) if link else target.read_text(), "new-name")
                self.assertEqual(report.proofs, ())
                self.assertEqual(self.ledger.verified_incident_proofs(target.name), [])

    def test_only_confirmed_results_allow_one_undo(self):
        self.profile.write_bytes(b"# manually edited\n")
        app = self.apps / "new.desktop"
        app.write_bytes(b"file")
        link = self.apps / "link.desktop"
        link.symlink_to("new.desktop")
        for target in (self.profile, app, link):
            with self.subTest(name=target.name):
                report = self._heal(target.name, target)
                self.assertFalse(report.failed_targets)
                proof, = report.proofs
                self.assertEqual(self.ledger.verified_incident_proofs(target.name), [proof])
                self.assertTrue(self.healer.undo_proof(proof, self.ledger))
                self.assertEqual(self.ledger.verified_incident_proofs(target.name), [])
                if target == self.profile:
                    self.assertEqual(target.read_bytes(), b"# manually edited\n")
                    target.write_bytes(b"# original\n")
                else:
                    target.unlink()
                self.assertFalse(self.healer.undo_proof(proof, self.ledger))
                if target == self.profile:
                    self.assertEqual(target.read_bytes(), b"# original\n")
                else:
                    self.assertFalse(os.path.lexists(target))

