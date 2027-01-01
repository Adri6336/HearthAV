# SPDX-License-Identifier: GPL-2.0-only
"""Protect later saves and the live monitor's recovery copies on real guest files."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune
from hearth_immune_ledger import AuditLedger
import hearth_immune_restore as restore
from hearth_immune_shadow import ShadowJournal
from hi_bindings import HIError, ShadowBackend


class ConditionalRestore(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hav_restore_")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home, self.system, self.state = [self.root / x for x in ("home", "system", "state")]
        self.docs = self.home / "Documents"
        self.apps = self.home / ".config/autostart"
        self.docs.mkdir(parents=True)
        self.apps.mkdir(parents=True)
        self.system.mkdir()
        self.note = self.docs / "notes.txt"
        self.note.write_bytes(b"first!")
        self.profile = self.home / ".profile"
        self.profile.write_bytes(b"# old\n")
        self.engine = hearth_immune.ImmuneEngine(
            state_dir=self.state, home_root=self.home, sys_root=self.system,
            protected_roots=[self.docs], sign_key=b"f" * 32,
            shadow_backend=ShadowBackend.EXT4_MICRO_JOURNAL,
        )
        self.addCleanup(self.engine.close)
        self.journal = self.engine.shadow
        self.core = self.engine.core
        self.healer = self.engine.persist
        self.healer.capture_baseline()

    def _save(self):
        self.assertTrue(self.journal.record_pre_write(self.note, "fiction", 0)[0])
        self.note.write_bytes(b"second")

    def _rollback(self, *, ledger=None):
        report = self.journal.rollback_lineage("scratch", {"fiction"}, ledger=ledger)
        self.assertEqual(report.failed_files, {})
        self.assertEqual(self.note.read_bytes(), b"first!")
        return report.proofs[0]

    def _new_journal(self):
        journal = ShadowJournal(
            shadow_dir=self.engine.shadow_dir, vault_dir=self.engine.vault_dir,
            protected_roots=[self.docs], backend=ShadowBackend.EXT4_MICRO_JOURNAL,
        )
        self.addCleanup(journal.close)
        return journal

    def test_cleanup_waits_for_last_active_journal(self):
        self._save()
        shadows = list(self.engine.shadow_dir.glob("*.shadow"))
        self.assertEqual(len(shadows), 1)
        other = self._new_journal()
        self.assertTrue(shadows[0].is_file())
        self._rollback()
        self.journal.close()
        self.assertFalse(self.journal.preserve_clean_file(self.note))
        self._new_journal().close()
        self.assertTrue(shadows[0].is_file())
        other.close()
        self._new_journal()
        self.assertFalse(shadows[0].exists())

    def test_passive_clients_leave_live_copies_and_control_socket_alone(self):
        self._save()
        self.engine.start_control_server()
        original = self.engine.control_fd()
        for command in ("status", "verify"):
            with self.subTest(command=command), redirect_stdout(io.StringIO()):
                hearth_immune.cli([
                    "--state-dir", str(self.state), "--home-root", str(self.home),
                    "--sys-root", str(self.system), command,
                ])
            self.assertEqual(original, self.engine.control_fd())
        proof = self._rollback()
        self.assertTrue(self.journal.undo_proof(proof))
        self.assertEqual(self.note.read_bytes(), b"second")

    def _cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(hearth_immune.cli([
                "--state-dir", str(self.state), "--home-root", str(self.home),
                "--sys-root", str(self.system), *args,
            ]), 0, out.getvalue())
        return json.loads(out.getvalue())

    def test_status_lists_only_confirmed_undo_and_cli_supports_other_protected_folders(self):
        pictures = self.home / "Pictures"
        pictures.mkdir()
        image = pictures / "private.jpg"
        image.write_bytes(b"clean")
        journal = ShadowJournal(
            shadow_dir=self.engine.shadow_dir, vault_dir=self.engine.vault_dir,
            protected_roots=[pictures], backend=ShadowBackend.EXT4_MICRO_JOURNAL, core=self.core,
        )
        self.addCleanup(journal.close)
        self.assertTrue(journal.record_pre_write(image, "pictures", 0)[0])
        image.write_bytes(b"later")
        result = journal.rollback_lineage("example", {"pictures"}, ledger=self.engine.ledger)
        self.assertFalse(result.failed_files)
        self.assertEqual(image.read_bytes(), b"clean")
        status = self._cli("status")["incidents"]
        self.assertEqual(status["pending_undo"], [{"incident_id": "example", "files": 1}])
        self.assertNotIn("private.jpg", json.dumps(status))
        self.assertEqual(self._cli("undo", "example")["restored_count"], 1)
        self.assertEqual(image.read_bytes(), b"later")
        self.assertEqual(self._cli("status")["incidents"]["pending_undo"], [])

    def test_undo_preserves_later_document_save_with_same_name_size_and_mtime(self):
        self._save()
        proof = self._rollback()
        st = self.note.stat()
        self.note.write_bytes(b"third!")
        os.utime(self.note, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertFalse(self.journal.undo_proof(proof))
        self.assertEqual(self.note.read_bytes(), b"third!")
        self.assertEqual(Path(proof.undo_vault_path).read_bytes(), b"second")

    def test_undo_preserves_later_permissions_and_missing_documents(self):
        self._save()
        proof = self._rollback()
        self.note.chmod(0o400)
        self.assertFalse(self.journal.undo_proof(proof))
        self.note.unlink()
        self.assertFalse(self.journal.undo_proof(proof))
        self.assertFalse(self.note.exists())

    def test_undo_cannot_unlink_a_newer_save_to_a_recreated_document(self):
        self._save()
        self.note.unlink()
        proof = self._rollback()
        self.assertIsNone(proof.pre_heal_sha256)
        self.note.write_bytes(b"newer")
        self.assertFalse(self.journal.undo_proof(proof))
        self.assertEqual(self.note.read_bytes(), b"newer")
        self.note.write_bytes(b"first!")
        self.assertTrue(self.journal.undo_proof(proof))
        self.assertFalse(self.note.exists())

    def test_missing_observation_is_not_authority_to_remove_a_new_document(self):
        self.note.unlink()
        self.assertFalse(self.journal.record_pre_write(self.note, "fiction", 0)[0])
        self.note.write_bytes(b"newer")
        report = self.journal.rollback_lineage("scratch", {"fiction"})
        self.assertEqual(report.proofs, ())
        self.assertEqual(self.note.read_bytes(), b"newer")

    def test_later_writer_keeps_their_save_or_deletion(self):
        self._save()
        self.assertTrue(self.journal.record_pre_write(self.note, "editor", 0)[0])
        self.note.write_bytes(b"new notes")
        for remove in (False, True):
            if remove:
                self.note.unlink()
            report = self.journal.rollback_lineage("scratch", {"fiction"})
            self.assertEqual(report.proofs, ())
            self.assertEqual(report.conflict_files, (str(self.note),))
            self.assertEqual(report.failed_files[str(self.note)], "later_writer_conflict")
            self.assertEqual(self.note.exists(), not remove)
            if not remove:
                self.assertEqual(self.note.read_bytes(), b"new notes")

    def test_incident_cannot_bind_a_different_inode_or_repair_an_intervening_save(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.assertTrue(journal.baseline_matches_path(self.note))
        self.note.write_bytes(b"second version")
        self.assertFalse(journal.baseline_matches_path(self.note))
        self.assertTrue(journal.bind_baseline_for_lineage(self.note, "scratch", 0))
        temp = self.docs / "new"
        temp.write_bytes(b"parallel edit")
        temp.replace(self.note)
        self.assertFalse(journal.bind_baseline_for_lineage(self.note, "another", 0))
        report = journal.rollback_lineage("scratch", {"scratch"})
        self.assertEqual(report.proofs, ())
        self.assertEqual(report.failed_files[str(self.note)], "changed_after_attribution")
        self.assertEqual(self.note.read_bytes(), b"parallel edit")
        journal.release_baseline_bindings("scratch")
        self.assertFalse(journal._entries)

    def test_target_must_still_match_the_observed_close_at_binding(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.note.write_bytes(b"new data")
        observed = self.note.stat()
        self.assertFalse(journal.bind_baseline_paths((self.note,), "bare", 710))
        self.assertFalse(journal.bind_baseline_paths({self.note: None}, "new", 710))
        self.assertFalse(journal.bind_baseline_paths({self.note: ...}, "invalid", 710))
        self.note.write_bytes(b"later save")
        self.assertEqual(journal.bind_baseline_paths({self.note: observed}, "later", 710), ())
        self.assertTrue(journal.bind_baseline_paths({self.note: self.note.stat()}, "current", 710))
        journal.release_baseline_bindings("current")
        self.note.unlink()
        self.assertFalse(journal.bind_baseline_paths({self.note: observed}, "lost", 710))
        self.assertEqual(journal.bind_baseline_paths({self.note: None}, "gone", 710), (self.note,))
        journal.release_baseline_bindings("gone")

    def test_missing_document_recreated_before_repair_is_preserved(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.note.unlink()
        self.assertTrue(journal.bind_baseline_for_lineage(self.note, "scratch", 0))
        self.note.write_bytes(b"new file")
        report = journal.rollback_lineage("scratch", {"scratch"})
        self.assertEqual(report.failed_files[str(self.note)], "changed_after_attribution")
        self.assertEqual(self.note.read_bytes(), b"new file")

    def test_closed_handle_or_identical_save_cannot_corroborate_a_loss(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        with self.note.open("ab"):
            pass
        self.assertFalse(journal.bind_baseline_paths({self.note: self.note.stat()}, "idle", 710))
        self.note.write_bytes(b"first!")
        self.assertFalse(journal.bind_baseline_paths({self.note: self.note.stat()}, "resave", 710))
        self.note.write_bytes(b"second")
        with patch("hearth_immune_shadow._LIVE_EVIDENCE_LIMIT", 11):
            self.assertFalse(journal.bind_baseline_paths({self.note: self.note.stat()}, "budget", 710))
        self.assertFalse(journal._baseline_bindings)
        self.assertTrue(journal.bind_baseline_paths({self.note: self.note.stat()}, "new", 710))
        journal.release_baseline_bindings("new")

    def test_damaged_recovery_copy_cannot_corroborate_deletion(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.note.unlink()
        saved = Path(journal._clean_baselines[str(self.note)].shadow_path)
        saved.chmod(0o600)
        saved.write_bytes(b"broken")
        self.assertFalse(journal.bind_baseline_paths({self.note: None}, "gone", 710))
        self.assertFalse(journal._baseline_bindings)

    def test_recreation_during_a_later_check_invalidates_the_batch(self):
        journal = self.journal
        other = self.docs / "other.md"
        other.write_bytes(b"original")
        for path in (self.note, other):
            self.assertTrue(journal.preserve_clean_file(path))
            path.unlink()
        confirm = journal._confirmed_change

        def edit_during_check(clean, target, version):
            if target == other:
                self.note.write_bytes(b"new document")
            return confirm(clean, target, version)

        with patch.object(journal, "_confirmed_change", side_effect=edit_during_check):
            self.assertFalse(journal.bind_baseline_paths({self.note: None, other: None}, "batch", 710))
        self.assertFalse(journal._baseline_bindings)
        self.assertEqual(self.note.read_bytes(), b"new document")

    def test_equal_metadata_cannot_authorize_overwrite_of_later_content(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.note.write_bytes(b"second")
        self.assertTrue(journal.bind_baseline_paths({self.note: self.note.stat()}, "live", 710))
        self.note.write_bytes(b"third!")
        # Simulate two same-size saves in one filesystem timestamp interval.
        with patch.object(restore, "matches_version", return_value=True):
            report = journal.rollback_lineage("live", {"live"})
        self.assertEqual(report.failed_files[str(self.note)], "changed_after_attribution")
        self.assertFalse(report.proofs)
        self.assertEqual(self.note.read_bytes(), b"third!")
        self.assertFalse(list(journal.undo_dir.glob("*.undo")))
        journal.release_baseline_bindings("live")

    def test_pinned_old_shadow_remains_charged_until_last_alias_is_released(self):
        journal = self.journal
        self.assertTrue(journal.preserve_clean_file(self.note))
        for lin in ("a", "b"):
            self.assertTrue(journal.bind_baseline_for_lineage(self.note, lin, 0))
        self.note.write_bytes(b"x" * 20)
        self.assertTrue(journal.preserve_clean_file(self.note))
        self.assertEqual(journal.stats()["protected_bytes"], 26)
        journal.release_baseline_bindings("a")
        self.assertEqual(journal.stats()["protected_bytes"], 26)
        journal.release_baseline_bindings("b")
        self.assertEqual(journal.stats()["protected_bytes"], 20)
        self.assertEqual(sum(p.stat().st_size for p in journal.shadow_dir.glob("*.shadow")), 20)

    def test_directory_maintenance_shares_budget_across_names_and_edits(self):
        docs = [self.note] + [self.docs / f"extra-{i}.txt" for i in range(7)]
        journal = self.journal
        options = dict(max_files=2, allowed_suffixes={".txt"})
        for version in (b"original", b"changed"):
            for path in docs:
                path.write_bytes(version)
            for expected in (2, 4, 6, 8):
                self.assertEqual(journal.preserve_clean_directory(self.docs, **options), 2)
                self.assertEqual(sum(journal.baseline_matches_path(p) for p in docs), expected)
        self.assertFalse(journal._sweep_offsets)
        self.assertEqual(journal.preserve_clean_directory(self.system, **options), 0)
        link = self.docs / "alias"
        link.symlink_to(self.docs)
        self.assertEqual(journal.preserve_clean_directory(link, **options), 0)

    def test_failed_copy_also_consumes_a_slot_and_cannot_starve_later_files(self):
        docs = [self.note] + [self.docs / f"extra-{i}.txt" for i in range(3)]
        for path in docs:
            path.write_bytes(b"original")
        with patch.object(self.journal, "preserve_clean_file", return_value=False) as capture:
            for attempts in (2, 4):
                self.journal.preserve_clean_directory(self.docs, allowed_suffixes={".txt"}, max_files=2)
                self.assertEqual(capture.call_count, attempts)
            self.assertEqual({call.args[0] for call in capture.call_args_list}, set(docs))

    def test_startup_inventory_budget_and_document_filter(self):
        self.journal.max_metadata_entries = 64
        (self.docs / "state.db").write_bytes(b"scratch data")
        (self.docs / "outside").symlink_to(self.home)
        self.journal.snapshot_existing_baseline(self.docs, capture_files=True, allowed_suffixes={".txt"})
        self.assertEqual(set(self.journal._clean_baselines), {str(self.note)})
        for i in range(90):
            (self.docs / f"work-{i}.txt").touch()
        self.assertLessEqual(self.journal.snapshot_existing_baseline(self.docs), 64)
        self.assertLessEqual(len(self.journal._protected_origin_paths), 64)

    def test_conflicting_autostart_file_or_link_is_never_replaced_by_undo(self):
        for link in (False, True):
            target = self.apps / f"note-{link}.desktop"
            if link:
                target.symlink_to("original")
            else:
                target.write_bytes(b"original")
            report = self.healer.heal("application", tainted_paths=[target])
            self.assertEqual(report.removed_rogue_files, (str(target),))
            proof = report.proofs[0]
            target.write_bytes(b"new")
            self.assertFalse(self.healer.undo_proof(proof))
            self.assertEqual(target.read_bytes(), b"new")
            target.unlink()
            target.symlink_to("unrelated")
            self.assertFalse(self.healer.undo_proof(proof))
            self.assertEqual(os.readlink(target), "unrelated")
            target.unlink()
            self.assertTrue(self.healer.undo_proof(proof))
            self.assertEqual(os.readlink(target) if link else target.read_text(), "original")

    def test_user_config_edit_after_repair_is_retained(self):
        self.profile.write_bytes(b"# old\n# entry\n")
        report = self.healer.heal("config", tainted_paths=[self.profile])
        self.assertEqual(self.profile.read_bytes(), b"# old\n")
        self.profile.write_bytes(b"# new\n")
        self.assertFalse(self.healer.undo_proof(report.proofs[0]))
        self.assertEqual(self.profile.read_bytes(), b"# new\n")

    def test_edit_during_document_repair_stops_publication(self):
        self._save()
        write = self.journal._write_proof

        def intervene(*args):
            write(*args)
            self.note.write_bytes(b"third!")

        with patch.object(self.journal, "_write_proof", side_effect=intervene):
            report = self.journal.rollback_lineage("scratch", {"fiction"})
        self.assertEqual(report.restored_files, ())
        self.assertIn(str(self.note), report.failed_files)
        self.assertEqual(self.note.read_bytes(), b"third!")

    def test_changes_during_config_repair_stop_publication(self):
        self.profile.write_bytes(b"# old\n# entry\n")
        commit = self.healer._commit_proof

        def intervene(*args):
            commit(*args)
            self.profile.write_bytes(b"# work in progress\n")

        with patch.object(self.healer, "_commit_proof", side_effect=intervene):
            report = self.healer.heal("config", tainted_paths=[self.profile])
        self.assertIn(str(self.profile), report.failed_targets)
        self.assertEqual(report.hunk_reverted_files, ())
        self.assertEqual(self.profile.read_bytes(), b"# work in progress\n")

    def test_native_final_guard_checks_regular_file_and_absence(self):
        version = restore.checked_target(self.core, self.note, hashlib.sha256(b"first!").hexdigest())
        self.note.rename(self.docs / "moved")
        self.note.write_bytes(b"third!")
        with self.assertRaises(HIError):
            restore.replace_version(self.core, self.note, b"second", 0o600, version)
        self.assertEqual(self.note.read_bytes(), b"third!")
        self.note.unlink()
        absent = restore.checked_target(self.core, self.note, None)
        self.note.write_bytes(b"new")
        with self.assertRaises(HIError):
            restore.replace_version(self.core, self.note, b"second", 0o600, absent)
        self.assertEqual(self.note.read_bytes(), b"new")

    def test_proof_and_history_commit_or_fail_together(self):
        self._save()
        proof = self._rollback()
        ledger = AuditLedger(self.root / "history" / "ledger.db")
        self.addCleanup(ledger.close)
        with patch.object(ledger, "_entry_hash", side_effect=OSError("interrupted write")):
            with self.assertRaises(OSError):
                ledger.record_proof(proof)
        self.assertIsNone(ledger.get_proof(proof.proof_id))
        self.assertEqual(ledger.verified_incident_proofs("scratch"), [])
        ledger.record_proof(proof)
        self.assertEqual(ledger.verified_incident_proofs("scratch"), [])
        self.assertEqual(self.engine.incident_status()["pending_undo"], [])
        ledger.mark_applied(proof)
        self.assertEqual(ledger.verified_incident_proofs("scratch"), [proof])

    def test_application_deleted_after_undo_stays_deleted(self):
        target = self.apps / "draft.desktop"
        target.write_bytes(b"original")
        report = self.healer.heal("application", tainted_paths=[target], ledger=self.engine.ledger)
        self.assertEqual(report.removed_rogue_files, (str(target),))
        first = self.engine.undo_incident("application")
        self.assertEqual(first.restored_count, 1)
        self.assertEqual(target.read_bytes(), b"original")
        target.unlink()
        again = self.engine.undo_incident("application")
        self.assertEqual(again.restored_count, 0)
        self.assertFalse(target.exists())

    def test_cross_client_claim_is_single_use_even_if_both_read_before_undo(self):
        ledger = self.engine.ledger
        self._save()
        proof = self._rollback(ledger=ledger)
        other = AuditLedger(ledger.db_path)
        self.addCleanup(other.close)
        self.assertEqual(other.verified_incident_proofs("scratch"), [proof])
        ledger.claim_undo(proof)
        status = self._cli("status")["incidents"]
        self.assertEqual(status["interrupted_undo"], [{"incident_id": "scratch", "files": 1}])
        self.assertEqual(status["pending_undo"], [])
        self.assertFalse(self.journal.undo_proof(proof, ledger=other))
        self.assertEqual(self.note.read_bytes(), b"first!")
        self.assertEqual(other.verified_incident_proofs("scratch"), [])
        self.assertTrue(other.verify_chain()["ok"])

    def test_lost_completion_record_is_visible_but_cannot_authorize_undo(self):
        self._save()
        ledger = self.engine.ledger
        with patch.object(ledger, "mark_applied", side_effect=OSError("full")):
            report = self.journal.rollback_lineage("scratch", {"fiction"}, ledger=ledger)
        self.assertTrue(report.failed_files)
        self.assertEqual(self.note.read_bytes(), b"first!")
        status = self._cli("status")["incidents"]
        self.assertEqual(status["unconfirmed_repairs"], [{"incident_id": "scratch", "files": 1}])
        self.assertEqual(status["pending_undo"], [])
        self.assertEqual(self.engine.undo_incident("scratch").restored_count, 0)
        self.assertEqual(self.note.read_bytes(), b"first!")

    def test_undo_rejects_missing_marker_and_missing_proof(self):
        self._save()
        ledger = self.engine.ledger
        proof = self._rollback(ledger=ledger)
        self.assertEqual(ledger.verified_incident_proofs("scratch"), [proof])
        ledger._conn.execute("DELETE FROM vault_proofs WHERE proof_id = ?", (proof.proof_id,))
        self.assertIsNone(self._cli("status")["incidents"])
        self.assertIsNone(ledger.verified_incident_proofs("scratch"))
        receipt = self.engine.undo_incident("scratch")
        self.assertEqual(receipt.failed, {"ledger": "recovery_history_unverified"})
        self.assertEqual(self.note.read_bytes(), b"first!")

    def test_ledger_failure_preserves_files_even_if_proof_is_intact(self):
        self._save()
        ledger = self.engine.ledger
        proof = self._rollback(ledger=ledger)
        ledger._conn.execute("DELETE FROM ledger_entries WHERE action = 'immune_proof_prepared'")
        self.assertEqual(ledger.get_proof(proof.proof_id), proof)
        self.assertIsNone(ledger.verified_incident_proofs("scratch"))
        self.assertIn("ledger", self.engine.undo_incident("scratch").failed)
        self.assertEqual(self.note.read_bytes(), b"first!")


if __name__ == "__main__":
    unittest.main()
