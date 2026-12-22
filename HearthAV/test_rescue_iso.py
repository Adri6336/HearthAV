# SPDX-License-Identifier: GPL-2.0-only
"""Exercise installer ISO creation with synthetic boot files and a private home."""
from contextlib import ExitStack
import gzip
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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
