#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Disposable account and simulated mount metadata. No mounts or program launches."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import mountpolicy as policy
import preferences
import preservation
import response
import scanner
import vault


class MountPolicy(unittest.TestCase):
    def replace(self, mod, name, value):
        swap = patch.object(mod, name, value)
        swap.start()
        self.addCleanup(swap.stop)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.home = home = base / "home"
        state = home / ".local/state/hearthav"
        self.replace(policy, "BASE", base / "srv/hearthav")
        self.replace(policy, "user", os.getuid)
        self.root = policy.downloads()
        self.volume = self.root.parent
        self.vault = policy.quarantine()
        for path in (home, home / ".config", home / "Downloads", self.volume, self.root, self.vault):
            path.mkdir(mode=0o700, parents=True)
        self.config = home / ".config/user-dirs.dirs"
        self.config.touch(mode=0o600)
        self.select(self.root)
        self.file = self.root / "private" / "example"
        self.file.parent.mkdir(mode=0o700)
        self.file.write_bytes(b"fixture")
        self.file.chmod(0o750)
        self.sha = hashlib.sha256(b"fixture").hexdigest()
        self.flags = policy.REQUIRED
        self.table = {
            b"1": policy.Entry(b"0", b"8:1", b"/", b"/", b"ext4"),
            b"2": policy.Entry(b"1", b"8:2", b"/", os.fsencode(self.volume), b"ext4"),
        }
        self.replace(policy, "mount_table", lambda: self.table)
        self.replace(os, "fstatvfs", lambda fd: SimpleNamespace(f_flag=self.flags))
        self.replace(policy, "_admin_directory", lambda info: stat.S_ISDIR(info.st_mode))
        for module in (policy, preservation, vault):
            self.replace(module, "mount", self.mount_id)
        for module in (audit, scanner, vault):
            self.replace(module, "HOME", home)
        for module in (audit, events, scanner, vault, preferences):
            self.replace(module, "STATE", state)
        self.replace(vault, "VAULT", state / "quarantine")
        self.log = events.Log()
        self.addCleanup(self.log.close)

    def select(self, path):
        self.config.write_text(f'XDG_DOWNLOAD_DIR="{path}"\n')

    def mount_id(self, fd):
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        return b"2" if path.is_relative_to(self.volume) else b"1"

    def bind(self):
        self.source = self.home.parent / "var/lib/hearthav-inbox"
        self.source.mkdir(mode=0o700, parents=True)
        self.replace(policy, "SOURCE", self.source)
        self.replace(policy, "_searchable", lambda fd: False)
        self.raw_source = os.fsencode(self.source / str(os.getuid()))
        self.table[b"2"] = self.table[b"2"]._replace(device=b"8:1", root=self.raw_source)

    def test_bind_on_existing_storage_with_read_only_service_paths(self):
        self.bind()
        # The original directory under SOURCE is inaccessible. Verification
        # only needs to see the search-restricted parent and the mounted copy.
        self.table[b"3"] = policy.Entry(b"1", b"8:1", b"/home", b"/home", b"ext4")
        self.table[b"4"] = policy.Entry(b"3", b"8:1", b"/home/user/state", b"/home/user/state", b"ext4")
        self.flags |= os.ST_RDONLY
        self.assertEqual(scanner.response_root(), self.root)
        result = audit.invoke("hearthav_security", {})
        self.assertEqual(result["downloads_policy"]["state"], "ready")
        self.assertTrue(result["downloads_mount"]["noexec"])
        self.flags = policy.REQUIRED
        key = vault.isolate(self.file, self.sha)
        self.assertEqual((self.vault / key / "payload").read_bytes(), b"fixture")
        self.assertEqual(vault.restore(key), self.file)

    def test_bind_separate_var_filesystem(self):
        self.bind()
        var = self.source.parent.parent
        self.table[b"3"] = policy.Entry(b"1", b"8:3", b"/", os.fsencode(var), b"xfs")
        self.table[b"2"] = self.table[b"2"]._replace(
            device=b"8:3", root=self.raw_source[len(os.fsencode(var)):], filesystem=b"xfs")

        def separate_var(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            return b"3" if path.is_relative_to(var) else self.mount_id(fd)

        with patch.object(policy, "mount", separate_var):
            self.assertEqual(policy.verify(), b"2")
            self.table[b"2"] = self.table[b"2"]._replace(root=self.raw_source)
            self.assertIsNone(scanner.response_root())

    def test_bind_requires_unsearchable_private_source_parent(self):
        self.bind()
        self.source.chmod(0o750)
        self.unavailable()
        self.source.chmod(0o700)
        with patch.object(policy, "_searchable", return_value=True):
            self.unavailable()
        self.source.rmdir()
        self.source.symlink_to(self.home)
        self.unavailable()

    def test_bind_requires_matching_origin_and_flags(self):
        self.bind()
        entry = self.table[b"2"]
        for changed in (entry._replace(device=b"8:9"), entry._replace(root=self.raw_source + b"1"),
                        entry._replace(filesystem=b"xfs"), entry._replace(root=b"/other")):
            self.table[b"2"] = changed
            self.unavailable()
        self.table[b"2"] = entry
        self.flags ^= os.ST_NOEXEC
        self.unavailable()

    def test_bind_rejects_ancestor_subtree_and_source_aliases(self):
        self.bind()
        for root in (b"/", os.fsencode(self.source.parent), os.fsencode(self.source),
                     self.raw_source, self.raw_source + b"/Downloads"):
            self.table[b"3"] = policy.Entry(b"1", b"8:1", root, b"/other", b"ext4")
            self.unavailable()
        for target in (self.raw_source, self.raw_source + b"/nested"):
            self.table[b"3"] = policy.Entry(b"1", b"8:3", b"/", target, b"xfs")
            self.unavailable()
        self.table[b"3"] = policy.Entry(b"2", b"8:3", b"/", b"/nested", b"xfs")
        self.unavailable()

    def test_bind_rechecks_aliases_before_returning(self):
        self.bind()
        alias = policy.Entry(b"1", b"8:1", self.raw_source, b"/alias", b"ext4")
        with patch.object(policy, "mount_table", side_effect=[self.table, self.table | {b"3": alias}]):
            self.assertIsNone(scanner.response_root())

    def test_snapshot_and_read_only_monitor(self):
        self.assertIn(self.root, scanner.desktop_dirs())
        self.assertEqual(scanner.response_root(), self.root)
        for fs in (b"ext4", b"xfs"):
            self.table[b"2"] = self.table[b"2"]._replace(filesystem=fs)
            self.flags = policy.REQUIRED | os.ST_RDONLY
            self.assertEqual(policy.verify(), b"2")
            result = audit.invoke("hearthav_security", {})
            self.assertEqual(result["downloads_policy"], dict(namespace="caller", state="ready"))
            self.assertEqual(result["downloads_mount"], dict(namespace="caller", state="observed",
                             noexec=True, nodev=True, nosuid=True, mountpoint=False))
            self.assertNotIn(str(self.volume), json.dumps(result))

    def unavailable(self):
        self.assertIsNone(scanner.response_root())
        result = audit.invoke("hearthav_security", {})
        self.assertEqual(result["downloads_policy"]["state"], "unavailable")
        self.assertEqual(result["downloads_mount"]["state"], "unknown")
        with self.assertRaises(ValueError):
            preferences.save({"auto_quarantine": True}, self.log)
        with self.assertRaises(ValueError):
            vault.isolate(self.file, self.sha)
        self.assertTrue(self.file.is_file())
        self.assertFalse(vault.VAULT.exists())

    def test_missing_flags_disable_responses(self):
        for bit in (os.ST_NODEV, os.ST_NOSUID, os.ST_NOEXEC):
            self.flags = policy.REQUIRED ^ bit
            self.unavailable()

    def test_reject_other_target_and_user(self):
        for target in (self.vault, self.root / "private", policy.BASE / "another/Downloads"):
            self.select(target)
            self.unavailable()
        self.select(self.home / "Downloads")
        self.assertEqual(audit.invoke("hearthav_security", {})["downloads_policy"]["state"],
                         "unconfigured")
        with self.assertRaises(ValueError):
            vault.isolate(self.file, self.sha)

    def test_absent_mount_nonlocal_and_bind(self):
        row = self.table[b"2"]
        for bad in (row._replace(filesystem=b"autofs"), row._replace(filesystem=b"nfs4"),
                    row._replace(filesystem=b"tmpfs"), row._replace(root=b"/subtree"),
                    row._replace(parent=b"42"), row._replace(target=b"/elsewhere")):
            self.table[b"2"] = bad
            self.unavailable()
        del self.table[b"2"]
        self.unavailable()

    def test_nested_mount_and_alias(self):
        for other in (policy.Entry(b"2", b"8:3", b"/", b"/submount", b"ext4"),
                      policy.Entry(b"1", b"8:2", b"/", b"/alias", b"ext4")):
            self.table[b"3"] = other
            self.unavailable()

    def test_directory_modes_and_links(self):
        for path in (self.root, self.vault):
            path.chmod(0o750)
            self.unavailable()
            path.chmod(0o700)
        self.vault.rmdir()
        self.vault.symlink_to(self.root)
        self.unavailable()

    def test_automatic_quarantine_and_restore(self):
        options = preferences.save({"auto_quarantine": True}, self.log)
        rule = "ClamAV · Test.Inert"
        self.log.emit("match", self.file, rule, self.sha)
        ident = response.request(self.log, self.file, self.sha, rule, options)
        self.assertGreater(ident, 0)
        engine = SimpleNamespace(info={"db_time": time.time()}, scan=lambda fd: ("match", rule))
        with patch.object(guard, "health", return_value=dict(healthy=True, unit_checks_pending=False)):
            response.handle(self.log, engine, ident)
        self.assertFalse(self.file.exists())
        self.assertFalse(vault.VAULT.exists())
        [(key, info)] = vault.items()
        self.assertEqual(info["path"], str(self.file))
        self.assertEqual((self.vault / key / "payload").stat().st_mode & 0o777, 0o400)
        self.assertFalse(list(scanner.walk(self.vault, self.fail)))
        self.file.write_bytes(b"new")
        with self.assertRaises(FileExistsError):
            vault.restore(key)
        self.assertEqual(self.file.read_bytes(), b"new")
        self.file.unlink()
        self.select(self.home / "Downloads")
        with self.assertRaises(ValueError):
            preferences.read(self.log)
        self.assertEqual(vault.restore(key), self.file)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o750)
        self.assertEqual(self.file.read_bytes(), b"fixture")
        self.assertTrue(self.log.integrity()["valid"])

    def test_consent_and_restore_refuse_changing_mount(self):
        preferences.save({"auto_quarantine": True}, self.log)
        key = vault.isolate(self.file, self.sha)
        self.flags = 0
        with self.assertRaises(ValueError):
            preferences.read(self.log)
        with self.assertRaises(ValueError):
            vault.restore(key)
        self.assertTrue((self.vault / key / "payload").exists())
        self.flags = policy.REQUIRED
        self.assertEqual(vault.restore(key), self.file)

    def test_automatic_requires_post_scan_identity_even_with_authorization(self):
        with self.assertRaises(ValueError):
            vault.isolate(self.file, self.sha, actor="automatic", authorize=lambda db: None)
        self.assertTrue(self.file.exists())
        self.assertFalse(list(vault.items()))

    def test_listing_checks_metadata_and_skips_linked_boxes(self):
        alias = self.vault / ("a" * 32)
        alias.symlink_to(self.file.parent)
        (self.file.parent / "payload").write_bytes(b"fixture")
        self.assertFalse(list(vault.items()))
        key = vault.isolate(self.file, self.sha)
        metadata = self.vault / key / "info.json"
        info = json.loads(metadata.read_text())
        metadata.write_text(json.dumps(info | {"sha": "untrusted text"}))
        with self.assertRaises(ValueError):
            list(vault.items())
        with self.assertRaises(ValueError):
            vault.restore(key)
        self.assertFalse(self.file.exists())

    def test_new_box_replacement_aborts_move(self):
        real_dump = json.dump

        def replace(info, file):
            real_dump(info, file)
            box = Path(os.readlink(f"/proc/self/fd/{file.fileno()}")).parent
            box.rename(self.vault / "old")
            box.mkdir(mode=0o700)

        with patch.object(json, "dump", side_effect=replace), self.assertRaises(ValueError):
            vault.isolate(self.file, self.sha)
        self.assertTrue(self.file.exists())
        self.assertFalse(list(vault.items()))

    def test_identical_replacement_and_mode_change_in_transaction(self):
        def replace(db):
            self.assertTrue(db.in_transaction)
            new = self.file.with_name("replacement")
            new.write_bytes(self.file.read_bytes())
            new.chmod(0o750)
            new.replace(self.file)

        for change in (replace, lambda db: self.file.chmod(0o700)):
            tag = scanner.stamp(self.file.stat())
            with self.assertRaisesRegex(ValueError, "identity changed"):
                vault.isolate(self.file, self.sha, actor="automatic", authorize=change,
                              verified_stamp=tag)
            self.assertEqual(self.file.read_bytes(), b"fixture")
            self.assertFalse(list(vault.items()))
            self.assertTrue(self.log.integrity()["valid"])

    def test_foreign_mount_at_source_or_rename(self):
        for changed in (self.file, self.file.parent):
            def isolated_mount(fd):
                if Path(os.readlink(f"/proc/self/fd/{fd}")) == changed:
                    return b"9"
                return self.mount_id(fd)
            with patch.object(vault, "mount", isolated_mount), self.assertRaises(ValueError):
                vault.isolate(self.file, self.sha)
            self.assertTrue(self.file.exists())
            self.assertFalse(list(vault.items()))


class AdminDirectory(unittest.TestCase):
    def test_root_ownership_and_writes(self):
        for uid, mode, okay in ((0, 0o755, True), (0, 0o777, False), (0, 0o775, False), (1, 0o755, False)):
            info = SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode)
            self.assertEqual(policy._admin_directory(info), okay)


if __name__ == "__main__":
    unittest.main()
