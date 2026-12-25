# SPDX-License-Identifier: GPL-2.0-only
"""Exercise installer ISO creation with synthetic boot files and a private home."""
from contextlib import ExitStack, redirect_stderr
import gzip
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import rescue_iso


class RescueISO(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.callback(os.umask, os.umask(0o022))
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.home = self.root / "test user"
        self.home.mkdir(mode=0o700)
        self.package = self.root / "hearthav-rescue-image"
        self.package.mkdir()
        self.image = self.root / "original.iso"
        self.layout = self.package / "iso-layout.gz"
        self.output = self.home / "HearthAV-Rescue" / "HearthAV-Rescue-amd64.iso"
        self.checksum = self.output.with_suffix(".iso.sha256")
        stack.enter_context(patch.dict(os.environ, HOME=str(self.home)))
        stack.enter_context(patch.object(rescue_iso, "IMAGE_ROOT", self.package))
        # Distinct, incompressible payloads expose accidental duplicate copies.
        self.initrd = hashlib.shake_256(b"initrd").digest(32768)
        self.kernel = hashlib.shake_256(b"kernel").digest(16384)
        (self.package / "initrd.img").write_bytes(self.initrd)
        (self.package / "vmlinuz").write_bytes(self.kernel)

    def pack(self, gap=b""):
        data = b"ISO header" + self.initrd + gap + self.kernel + b"ISO trailer"
        self.image.write_bytes(data)
        rescue_iso.pack(self.package, self.image)
        self.image.unlink()
        return data

    def assert_export(self, data):
        self.assertEqual(rescue_iso.export(), self.output)
        self.assertEqual(self.output.read_bytes(), data)
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(self.checksum.read_text(encoding="ascii"), f"{digest}  {self.output.name}\n")

    def assert_rejected(self):
        with self.assertRaises((OSError, ValueError)):
            rescue_iso.export()
        if self.output.parent.exists():
            self.assertEqual(list(self.output.parent.iterdir()), [])

    def test_export_recreates_exact_image_and_repeats_without_source_iso(self):
        data = self.pack()
        self.assertLess(self.layout.stat().st_size, len(self.kernel))
        os.umask(0o002)  # Some desktop accounts allow group writes by default.
        self.assert_export(data)
        self.assert_export(data)

    def test_verify_is_read_only_even_for_missing_and_changed_outputs(self):
        data = self.pack()
        with self.assertRaises((OSError, ValueError)):
            rescue_iso.export(verify_only=True)
        self.assertFalse(self.output.parent.exists())
        self.assert_export(data)
        self.assertEqual(rescue_iso.export(verify_only=True), self.output)
        self.checksum.write_bytes(b"altered")
        with self.assertRaises((OSError, ValueError)):
            rescue_iso.export(verify_only=True)
        self.assertEqual(self.checksum.read_bytes(), b"altered")

    def test_installed_layout_must_match_staged_package(self):
        self.pack()
        with self.assertRaisesRegex(ValueError, "selected package"):
            rescue_iso.export(expected_sha="0" * 64)
        self.assertFalse(self.output.parent.exists())

    def test_upgrade_replaces_managed_pair_and_preserves_fat_padding(self):
        self.assert_export(self.pack())
        self.layout.unlink()
        self.kernel = self.kernel[::-1]
        (self.package / "vmlinuz").write_bytes(self.kernel)
        self.assert_export(self.pack(gap=bytes(512)))

    def test_pack_rejects_missing_reordered_and_mismatched_boot_files(self):
        for data in (b"", self.initrd, self.kernel + self.initrd, self.initrd[:-1] + self.kernel):
            with self.subTest(length=len(data)):
                self.image.write_bytes(data)
                with self.assertRaises((OSError, ValueError)):
                    rescue_iso.pack(self.package, self.image)
                self.assertFalse(self.layout.exists())

    def test_legacy_package_and_malformed_layout_do_not_publish(self):
        self.assert_rejected()
        self.pack()
        original = self.layout.read_bytes()
        plain = gzip.decompress(original)
        for bad in (b"not gzip", original[:-5], gzip.compress(b"unknown format"),
                    gzip.compress(b"!" + plain[1:]), gzip.compress(plain[:-1])):
            with self.subTest(length=len(bad)):
                self.layout.write_bytes(bad)
                self.assert_rejected()

    def test_layout_read_is_bounded_after_decompression(self):
        self.pack(gap=bytes(4096))
        with patch.object(rescue_iso, "MAX_LAYOUT", 64):
            self.assert_rejected()

    def test_damaged_and_missing_boot_files_do_not_publish(self):
        self.pack()
        for name in ("initrd.img", "vmlinuz"):
            path = self.package / name
            original = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(original[::-1])
                self.assert_rejected()
                path.unlink()
                self.assert_rejected()
                path.write_bytes(original)

    def test_links_to_other_files_cannot_supply_package_inputs(self):
        self.pack()
        for path in (self.layout, self.package / "initrd.img", self.package / "vmlinuz"):
            with self.subTest(name=path.name):
                copy = self.root / path.name
                path.rename(copy)
                path.symlink_to(copy)
                self.assert_rejected()
                path.unlink()
                copy.rename(path)

    def test_failed_upgrade_keeps_known_good_image_and_checksum(self):
        data = self.pack()
        self.assert_export(data)
        before = self.checksum.read_bytes()
        self.layout.unlink()
        self.pack(gap=b"changed")
        (self.package / "vmlinuz").write_bytes(self.kernel[::-1])
        with self.assertRaises((OSError, ValueError)):
            rescue_iso.export()
        self.assertEqual(self.output.read_bytes(), data)
        self.assertEqual(self.checksum.read_bytes(), before)

    def _fail_checksum(self):
        replace = Path.replace

        def fail(source, target):
            if target == self.checksum:
                raise OSError("checksum rename failed")
            return replace(source, target)

        with patch.object(Path, "replace", fail), self.assertRaisesRegex(OSError, "checksum rename failed"):
            rescue_iso.export()

    def test_failed_checksum_publish_removes_only_new_outputs(self):
        data = self.pack()
        self._fail_checksum()
        self.assertFalse(self.output.parent.exists())
        self.output.parent.mkdir(mode=0o700)
        self._fail_checksum()
        self.assertEqual(list(self.output.parent.iterdir()), [])
        self.assert_export(data)

    def test_failed_checksum_upgrade_restores_both_originals(self):
        old = self.pack()
        self.assert_export(old)
        before = self.checksum.read_bytes()
        self.layout.unlink()
        new = self.pack(gap=b"new version")
        self._fail_checksum()
        self.assertEqual(self.output.read_bytes(), old)
        self.assertEqual(self.checksum.read_bytes(), before)
        self.assertCountEqual(self.output.parent.iterdir(), (self.output, self.checksum))
        self.assert_export(new)

    def test_interrupt_as_rename_returns_restores_both_originals(self):
        old = self.pack()
        self.assert_export(old)
        before = self.checksum.read_bytes()
        self.layout.unlink()
        self.pack(gap=b"new version")
        for method in ("rename", "replace"):
            move = getattr(Path, method)

            def interrupt(source, target):
                result = move(source, target)
                if source == self.checksum or (method == "replace" and target == self.checksum):
                    raise KeyboardInterrupt
                return result

            with self.subTest(method=method), patch.object(Path, method, interrupt), \
                    self.assertRaises(KeyboardInterrupt):
                rescue_iso.export()
            self.assertEqual(self.output.read_bytes(), old)
            self.assertEqual(self.checksum.read_bytes(), before)
            self.assertCountEqual(self.output.parent.iterdir(), (self.output, self.checksum))

    def test_cancel_after_export_restores_pair_and_success_discards_backups(self):
        old = self.pack()
        self.assert_export(old)
        before = self.checksum.read_bytes()
        self.layout.unlink()
        new = self.pack(gap=b"upgrade")
        with self.assertRaises(KeyboardInterrupt), rescue_iso.publication():
            self.assert_export(new)
            self.assertEqual(rescue_iso.export(verify_only=True), self.output)
            raise KeyboardInterrupt
        self.assertEqual(self.output.read_bytes(), old)
        self.assertEqual(self.checksum.read_bytes(), before)
        self.assertCountEqual(self.output.parent.iterdir(), (self.output, self.checksum))
        with rescue_iso.publication():
            self.assert_export(new)
        self.assertCountEqual(self.output.parent.iterdir(), (self.output, self.checksum))
        self.assertEqual(rescue_iso.export(verify_only=True), self.output)

    def test_later_failure_leaves_user_files_in_new_folder(self):
        data = self.pack()
        other = self.output.parent / "notes"
        with self.assertRaisesRegex(ValueError, "service failed"), rescue_iso.publication():
            self.assert_export(data)
            other.write_bytes(b"preserve")
            raise ValueError("service failed")
        self.assertEqual(list(self.output.parent.iterdir()), [other])
        self.assertEqual(other.read_bytes(), b"preserve")

    def test_rollback_does_not_overwrite_changed_files_or_discard_original(self):
        old = self.pack()
        self.assert_export(old)
        self.layout.unlink()
        new = self.pack(gap=b"upgrade")
        log = io.StringIO()
        with redirect_stderr(log), self.assertRaisesRegex(ValueError, "failed"), rescue_iso.publication():
            self.assert_export(new)
            self.output.write_bytes(b"preserve")
            raise ValueError("failed")
        self.assertEqual(self.output.read_bytes(), b"preserve")
        backup, = self.output.parent.glob(".previous-*")
        self.assertEqual((backup / self.output.name).read_bytes(), old)
        self.assertIn(str(backup), log.getvalue())

    def test_backup_directory_replaced_by_symlink_cannot_redirect_cleanup(self):
        self.assert_export(self.pack())
        self.layout.unlink()
        new = self.pack(gap=b"upgrade")
        other = self.root / "unrelated"
        other.mkdir()
        unrelated = other / self.output.name
        unrelated.write_bytes(b"preserve")
        with rescue_iso.publication():
            self.assert_export(new)
            backup, = self.output.parent.glob(".previous-*")
            backup.rename(self.root / "moved")
            backup.symlink_to(other)
        self.assertEqual(unrelated.read_bytes(), b"preserve")
        self.assertTrue(backup.is_symlink())

    def test_unmanaged_or_modified_image_is_never_overwritten(self):
        self.pack()
        self.output.parent.mkdir(mode=0o700)
        self.output.write_bytes(b"user data")
        for stale in (False, True):
            with self.subTest(stale=stale):
                if stale:
                    self.checksum.write_text("0" * 64 + "  " + self.output.name + "\n")
                with self.assertRaises((OSError, ValueError)):
                    rescue_iso.export()
                self.assertEqual(self.output.read_bytes(), b"user data")
                self.assertEqual(self.checksum.exists(), stale)

    def test_destination_directory_symlink_is_not_followed(self):
        self.pack()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.output.parent.symlink_to(elsewhere)
        self.assert_rejected()
        self.assertTrue(self.output.parent.is_symlink())
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_image_and_checksum_symlinks_are_never_overwritten(self):
        self.pack()
        self.output.parent.mkdir(mode=0o700)
        other = self.root / "other"
        other.write_bytes(b"preserve")
        for target in (self.output, self.checksum):
            with self.subTest(name=target.name):
                target.symlink_to(other)
                with self.assertRaises((OSError, ValueError)):
                    rescue_iso.export()
                self.assertEqual(other.read_bytes(), b"preserve")
                self.assertTrue(target.is_symlink())
                target.unlink()
                self.assertEqual(list(self.output.parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
