# SPDX-License-Identifier: GPL-2.0-only
"""A returning document editor retains its later work during incident rollback."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune_shadow as shadow
from hi_bindings import ShadowBackend


class ShadowWriterOrder(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="hav_writers_")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.docs = root / "Documents"
        self.docs.mkdir()
        self.note = self.docs / "draft.txt"
        self.note.write_bytes(b"first draft")
        self.journal = shadow.ShadowJournal(
            shadow_dir=root / "shadow", vault_dir=root / "vault", protected_roots=[self.docs],
            backend=ShadowBackend.EXT4_MICRO_JOURNAL, max_metadata_entries=64,
        )
        self.addCleanup(self.journal.close)

    def _observe(self, path, writer):
        captured, _ = self.journal.record_pre_write(path, writer, 100)
        return captured

    def _edit_before_incident(self):
        self.assertTrue(self._observe(self.note, "editor"))
        self.note.write_bytes(b"approved edits")
        self.assertTrue(self._observe(self.note, "flagged"))
        self.note.write_bytes(b"intermediate version")

    def _assert_conflict(self, report):
        self.assertEqual(report.conflict_files, (str(self.note),))
        self.assertEqual(report.failed_files, {str(self.note): "later_writer_conflict"})
        self.assertNotIn(str(self.note), report.restored_files)
        self.assertTrue(all(p.target_path != str(self.note) for p in report.proofs))

    def test_returning_editor_is_remembered_without_copying_every_save(self):
        self._edit_before_incident()
        for _ in range(256):
            self.assertFalse(self._observe(self.note, "editor"))
        self.note.write_bytes(b"final text")
        self.assertEqual(len(self.journal._histories[str(self.note)].writes), 2)
        self.assertEqual(len(self.journal._entries), 2)
        self.assertEqual(len(list(self.journal.shadow_dir.glob("*.shadow"))), 2)
        report = self.journal.rollback_lineage("save", {"flagged"})
        self._assert_conflict(report)
        self.assertEqual(self.note.read_bytes(), b"final text")

    def test_returning_editor_can_delete_a_document_with_shared_clean_copy(self):
        self.assertTrue(self.journal.preserve_clean_file(self.note))
        self._edit_before_incident()
        self.assertFalse(self._observe(self.note, "editor"))
        self.note.unlink()
        report = self.journal.rollback_lineage("delete", {"flagged"})
        self._assert_conflict(report)
        self.assertFalse(self.note.exists())
        self.assertEqual(len(list(self.journal.shadow_dir.glob("*.shadow"))), 1)

    def test_later_save_outlasts_writer_alias_under_metadata_pressure(self):
        self.assertTrue(self.journal.preserve_clean_file(self.note))
        self._edit_before_incident()
        self.assertFalse(self._observe(self.note, "editor"))
        self.note.write_bytes(b"last approved revision")
        # Displace just the oldest editor alias, retaining the flagged alias.
        for i in range(self.journal.max_metadata_entries - 1):
            self.journal.record_pre_write(self.docs / f"new-{i}", "other", 100, is_new_file=True)
        self.assertEqual(len(self.journal._entries), self.journal.max_metadata_entries)
        self.assertNotIn((str(self.note), "editor"), self.journal._path_lineage_entry)
        self.assertIn((str(self.note), "flagged"), self.journal._path_lineage_entry)
        self._assert_conflict(self.journal.rollback_lineage("pressure", {"flagged"}))
        self.assertEqual(self.note.read_bytes(), b"last approved revision")

    def test_only_repeated_flagged_writes_restore_original_prewrite_copy(self):
        with patch.object(shadow.time, "time", return_value=1000):
            self._edit_before_incident()
            self.assertFalse(self._observe(self.note, "flagged"))
            self.note.write_bytes(b"newer intermediate version")
            report = self.journal.rollback_lineage("repeat", {"flagged"})
        self.assertEqual(report.failed_files, {})
        self.assertEqual(report.restored_files, (str(self.note),))
        self.assertEqual(self.note.read_bytes(), b"approved edits")
        self.assertTrue(self.journal.undo_proof(report.proofs[0]))
        self.assertEqual(self.note.read_bytes(), b"newer intermediate version")

    def test_return_during_another_documents_rollback_is_preserved(self):
        first = self.docs / "budget.txt"
        first.write_bytes(b"original budget")
        self.assertTrue(self._observe(first, "flagged"))
        first.write_bytes(b"intermediate budget")
        self._edit_before_incident()
        write_proof = self.journal._write_proof

        def save_draft(proof, ledger):
            write_proof(proof, ledger)
            if proof.target_path == str(first):
                self.assertFalse(self._observe(self.note, "editor"))
                self.note.write_bytes(b"new work")

        with patch.object(self.journal, "_write_proof", side_effect=save_draft):
            report = self.journal.rollback_lineage("two-files", {"flagged"})
        self._assert_conflict(report)
        self.assertEqual(self.note.read_bytes(), b"new work")
        self.assertEqual(first.read_bytes(), b"original budget")
        self.assertEqual(report.restored_files, (str(first),))

    def test_interleaved_writers_do_not_hide_a_returning_editor(self):
        # The editor's second save is later than the first flagged write,
        # even with another flagged writer and no wall clock advancement.
        with patch.object(shadow.time, "time", return_value=1000):
            self._edit_before_incident()
            self.assertFalse(self._observe(self.note, "editor"))
            self.note.write_bytes(b"fresh draft")
            self.assertTrue(self._observe(self.note, "other"))
            self.assertFalse(self._observe(self.note, "flagged"))
            report = self.journal.rollback_lineage("combined", {"flagged", "other"})
        self._assert_conflict(report)
        self.assertEqual(self.note.read_bytes(), b"fresh draft")

