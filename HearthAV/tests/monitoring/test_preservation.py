#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged synthetic snapshot fixtures, with the separate-device check tested independently."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import preservation as p


class Copies(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.home = self.base/"home"
        self.docs = self.home/"Documents"
        self.out = self.base/"media"
        for path in (self.home, self.docs, self.out):
            path.mkdir(mode=0o700)
        self.sample = self.docs/"file.txt"
        self.sample.write_bytes(b"version one")
        self.sample.chmod(0o755)
        self.real_parent = p.trusted_parent
        self.real_separate = p.separate
        # Some sandbox namespaces remap root to nobody on / and /tmp.
        for name, kw in [
            ("account_home", dict(return_value=self.home)),
            ("trusted_parent", dict(return_value=True)),
            ("separate", dict(return_value=None)),
        ]:
            mock = patch.object(p, name, **kw)
            mock.start()
            self.addCleanup(mock.stop)

    def create(self):
        row = p.create(self.out)
        return row, Path(row["snapshot"]), row["manifest_sha256"]

    def test_fresh_and_verifiable(self):
        (self.docs/"sub").mkdir()
        (self.docs/"sub"/"tabs\tand\nmore.txt").write_bytes(b"")
        row, snap, digest = self.create()
        self.assertTrue(row["complete"] and row["verified"])
        self.assertEqual(row["files"], 2)
        self.assertEqual(digest, hashlib.sha256((snap/p.MANIFEST).read_bytes()).hexdigest())
        self.assertEqual((snap/"Documents"/"file.txt").stat().st_mode & 0o777, 0o600)
        self.assertEqual(snap.stat().st_mode & 0o777, 0o700)
        self.sample.write_bytes(b"version two")
        row2, newer, pin2 = self.create()
        self.assertNotEqual(snap, newer)
        self.assertNotEqual(pin2, digest)
        self.assertEqual((snap/"Documents"/"file.txt").read_bytes(), b"version one")
        self.assertEqual(row, p.verify(snap, digest))

    def test_localized_source_and_rejected_redirections(self):
        config = self.home / ".config/user-dirs.dirs"
        config.parent.mkdir()
        config.touch(mode=0o600)
        self.docs.rename(self.home / "Unterlagen")
        config.write_text('XDG_DOCUMENTS_DIR="$HOME/Unterlagen"')
        row, snap, _ = self.create()
        self.assertTrue(row["complete"])
        self.assertEqual((snap / "Documents/file.txt").read_bytes(), b"version one")
        for bad in ("$HOME", "$HOME/../elsewhere", "$HOME/.ssh", "/tmp", "$OTHER"):
            config.write_text(f'XDG_DOCUMENTS_DIR="{bad}"')
            with self.assertRaises(ValueError):
                self.create()

    def test_recover_older_version_without_overwriting_newer_documents(self):
        (self.docs/"sub").mkdir()
        (self.docs/"sub"/"second").write_bytes(b"another file")
        _, snap, digest = self.create()
        self.sample.write_bytes(b"version two")
        review = self.base/"private"
        review.mkdir(mode=0o700)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(p.cli(["--recover-copy", digest, str(review), str(snap)]), 0)
        first = Path(json.loads(output.getvalue())["review"])
        second = Path(p.recover_copy(snap, digest, review)["review"])
        self.assertNotEqual(first, second)
        self.assertTrue(p.verify(first, digest)["complete"])
        self.assertEqual((first/"Documents/sub/second").read_bytes(), b"another file")
        self.assertEqual((first/"Documents/file.txt").read_bytes(), b"version one")
        self.assertEqual((first/"Documents/file.txt").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.sample.read_bytes(), b"version two")
        self.assertTrue(p.verify(snap, digest)["complete"])

    def test_final_directory_must_still_be_private_and_at_its_recorded_path(self):
        _, source, digest = self.create()
        sync, write = os.fsync, p.write_manifest
        for recover in (False, True):
            for change in ("before_check", "during_sync", "replacement"):
                with self.subTest(recover=recover, change=change):
                    out = self.base / f"copy-{recover}-{change}"
                    out.mkdir(mode=0o700)

                    def write_manifest(fd, inventory):
                        result = write(fd, inventory)
                        if change == "before_check":
                            os.fchmod(fd, 0o755)
                        return result

                    def changed(fd):
                        sync(fd)
                        target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                        if change == "during_sync" and target.parent == out and (target / p.MANIFEST).exists():
                            os.fchmod(fd, 0o755)
                        if change == "replacement" and target == out:
                            old, = out.iterdir()
                            old.rename(out / "moved")
                            old.mkdir(mode=0o700)

                    with patch.object(p, "write_manifest", side_effect=write_manifest), \
                         patch.object(os, "fsync", side_effect=changed), self.assertRaises(ValueError):
                        if recover:
                            p.recover_copy(source, digest, out)
                        else:
                            p.create(out)
                    self.assertTrue(p.verify(source, digest)["complete"])
                    self.assertEqual(self.sample.read_bytes(), b"version one")

    def test_verify_rejects_replaced_snapshot_path(self):
        _, path, digest = self.create()
        check = p.check

        def replaced(fd, expected):
            result = check(fd, expected)
            self.out.rename(self.base / "moved")
            self.out.mkdir(mode=0o700)
            path.mkdir(mode=0o700)
            return result

        with patch.object(p, "check", side_effect=replaced), self.assertRaises(ValueError):
            p.verify(path, digest)
        self.assertTrue(p.verify(self.base / "moved" / path.name, digest)["complete"])

    def test_manifest_budget_includes_header_before_creating_file(self):
        inv = p.Inventory()
        inv.record("directory", type="directory")
        size = sum(len(row) for row in inv.lines(inv.header()))
        with p.directory(self.out, destination=True) as target:
            with patch.object(p, "MAX_MANIFEST", size - 1), self.assertRaises(ValueError):
                p.write_manifest(target, inv)
            self.assertFalse((self.out / p.MANIFEST).exists())
            with patch.object(p, "MAX_MANIFEST", size):
                p.write_manifest(target, inv)
            self.assertEqual((self.out / p.MANIFEST).stat().st_size, size)

    def test_recover_copy_refuses_partial_changed_or_same_device_source(self):
        _, snap, digest = self.create()
        with patch.object(p, "separate", self.real_separate), self.assertRaises(ValueError):
            p.recover_copy(snap, digest, self.home)
        (self.docs/"link").symlink_to(self.home)
        _, partial, pin = self.create()
        with self.assertRaisesRegex(ValueError, "complete verified"):
            p.recover_copy(partial, pin, self.home)
        (snap/"Documents/file.txt").write_bytes(b"forged")
        with self.assertRaises(ValueError):
            p.recover_copy(snap, digest, self.home)
        self.assertFalse(list(self.home.glob("HearthAV-Review-*")))

    def test_recover_copy_detects_failed_readback(self):
        _, snap, digest = self.create()
        write = p.write_manifest
        def corrupted(directory, inventory):
            pin = write(directory, inventory)
            with p.opened("Documents", p.DIR, directory) as docs:
                with p.opened("file.txt", os.O_WRONLY, docs) as file:
                    os.write(file, b"altered")
            return pin
        with patch.object(p, "write_manifest", side_effect=corrupted), self.assertRaises(ValueError):
            p.recover_copy(snap, digest, self.home)
        self.assertTrue(p.verify(snap, digest)["complete"])

    def test_same_device(self):
        with p.directory(self.home) as home, p.directory(self.docs) as source, p.directory(self.out) as out:
            with self.assertRaises(ValueError):
                self.real_separate(out, home, source)

    def test_directory_policy(self):
        self.assertFalse(self.real_parent(SimpleNamespace(st_uid=0, st_mode=0o777)))
        self.assertFalse(self.real_parent(SimpleNamespace(st_uid=os.getuid()+1, st_mode=0o700)))
        self.assertTrue(self.real_parent(SimpleNamespace(st_uid=0, st_mode=0o1777)))
        self.out.chmod(0o755)
        with self.assertRaises(ValueError):
            self.create()
        with self.assertRaises(ValueError):
            p.create(self.docs)
        with self.assertRaises(ValueError):
            p.create(Path("relative"))
        with self.assertRaises(ValueError):
            p.create(self.base/".."/"absent")
        with self.assertRaises(FileNotFoundError):
            p.create(self.base/"absent")
        with patch.object(p.os, "geteuid", return_value=0), self.assertRaises(ValueError):
            self.create()

    def test_no_follow_roots(self):
        link = self.base/"linked"
        link.symlink_to(self.out)
        with self.assertRaises(OSError):
            p.create(link)
        self.docs.rename(self.home/"renamed")
        self.docs.symlink_to(self.home/"renamed")
        with self.assertRaises(OSError):
            self.create()
        self.assertFalse(list(self.out.iterdir()))

    def test_skipped_entries(self):
        link = self.docs/"link"
        link.symlink_to(self.home)
        os.mkfifo(self.docs/"fifo")
        outside = self.base/"outside"
        outside.write_bytes(b"private")
        os.link(outside, self.docs/"shared")
        row, snap, digest = self.create()
        self.assertTrue(row["verified"])
        self.assertFalse(row["complete"])
        self.assertEqual(row["gaps"], 3)
        self.assertEqual([f.name for f in (snap/"Documents").iterdir()], ["file.txt"])
        self.assertFalse(p.verify(snap, digest)["complete"])

    def test_mounted_child(self):
        with p.directory(self.docs) as docs, patch.object(p, "mount", side_effect=[1, 2]):
            with self.assertRaisesRegex(ValueError, "Nested mount"):
                with p.readable(docs, "file.txt", False):
                    self.fail("crossed mount")

    def test_manifest_and_extra(self):
        _, snap, digest = self.create()
        with self.assertRaises(ValueError):
            p.verify(snap, "0"*64)
        (snap/p.MANIFEST).write_bytes(b"forged")
        with self.assertRaises(ValueError):
            p.verify(snap, digest)
        _, snap, digest = self.create()
        (snap/"unlisted").write_bytes(b"")
        with self.assertRaises(ValueError):
            p.verify(snap, digest)

    def test_tamper_and_links(self):
        _, snap, digest = self.create()
        target = snap/"Documents"/"file.txt"
        target.write_bytes(b"replacement")
        with self.assertRaises(ValueError):
            p.verify(snap, digest)
        target.unlink()
        target.symlink_to(self.sample)
        with self.assertRaises(ValueError):
            p.verify(snap, digest)
        self.assertEqual(self.sample.read_bytes(), b"version one")

    def test_budget_and_empty(self):
        with patch.object(p, "MAX_FILE", 4):
            row, _, _ = self.create()
            self.assertFalse(row["complete"])
        self.sample.unlink()
        row, _, _ = self.create()
        self.assertFalse(row["complete"])

    def test_volatile_source(self):
        transfer = p.transfer

        def changing(fd, size, output=None):
            digest = transfer(fd, size, output)
            if output is not None:
                self.sample.write_bytes(b"changed!")
            return digest

        with patch.object(p, "transfer", side_effect=changing):
            row, _, _ = self.create()
        self.assertFalse(row["complete"])
        self.assertEqual(row["gaps"], 1)

    def test_fresh_directory_collision(self):
        with p.directory(self.out) as dest:
            with p.fresh_dir(dest, "fixed"):
                pass
            with self.assertRaises(FileExistsError):
                with p.fresh_dir(dest, "fixed"):
                    self.fail("reused directory")

    def test_cli(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(p.cli([str(self.out)]), 0)
        result = json.loads(output.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(p.cli(["--verify", result["manifest_sha256"], result["snapshot"]]), 0)
            self.assertEqual(p.cli(["--verify", "no", result["snapshot"]]), 2)


if __name__ == "__main__":
    unittest.main()
