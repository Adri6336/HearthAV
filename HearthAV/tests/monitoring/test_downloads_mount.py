#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Disposable directory metadata and mocked mount flags. Never mounts or executes a file."""
import io
import json
import os
from pathlib import Path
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
import preservation


class DownloadsMount(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.state = self.home / "state"
        self.state.mkdir(mode=0o700)
        self.root = self.home / "Downloads"
        self.root.mkdir(mode=0o700)
        self.config = self.home / ".config/user-dirs.dirs"
        self.config.parent.mkdir(mode=0o700)
        self.config.touch(mode=0o600)
        for attr, value in (("HOME", self.home), ("STATE", self.state)):
            swap = patch.object(audit, attr, value)
            swap.start()
            self.addCleanup(swap.stop)

    def unknown(self):
        self.assertEqual(audit.downloads_mount(),
                         dict(namespace="caller", state="unknown", noexec=None, nosuid=None,
                              nodev=None, mountpoint=None))

    def test_local_snapshot_matches_kernel_if_supported(self):
        result = audit.downloads_mount()
        if result["state"] == "observed":
            flags = os.statvfs(self.root).f_flag
            self.assertEqual(result["noexec"], bool(flags & os.ST_NOEXEC))
            self.assertEqual(result["nodev"], bool(flags & os.ST_NODEV))
            self.assertEqual(result["nosuid"], bool(flags & os.ST_NOSUID))
            self.assertFalse(result["mountpoint"])
        else:
            self.unknown()

    def test_custom_folder_flags_and_bind_mount_id(self):
        folder = self.home / "Téléchargements privés"
        folder.mkdir(mode=0o700)
        self.config.write_text('XDG_DOWNLOAD_DIR="$HOME/' + folder.name + '"\n')

        def mount_id(fd):
            return b"2" if os.readlink(f"/proc/self/fd/{fd}") == str(folder) else b"1"

        with patch.object(audit, "_local_mounts", return_value={b"1", b"2"}), \
                patch.object(preservation, "mount", side_effect=mount_id), \
                patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_NOEXEC | os.ST_NODEV)):
            result = audit.invoke("hearthav_security", {})
            self.assertEqual(result["downloads_mount"],
                             dict(namespace="caller", state="observed", noexec=True,
                                  nosuid=False, nodev=True, mountpoint=True))
            self.assertNotIn(str(self.home), json.dumps(result))
            self.assertNotIn(folder.name, json.dumps(result, ensure_ascii=False))
            self.assertIsNone(result["shield"])

    def test_inherited_flags_do_not_imply_a_dedicated_mount(self):
        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", return_value=b"1"), \
                patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_NOSUID)):
            self.assertEqual(audit.downloads_mount(),
                             dict(namespace="caller", state="observed", noexec=False,
                                  nosuid=True, nodev=False, mountpoint=False))

    def test_unverified_mount_stops_before_metadata_or_descent(self):
        parent = self.home / "external"
        parent.mkdir(mode=0o700)
        self.config.write_text('XDG_DOWNLOAD_DIR="$HOME/external/inbox"\n')
        observed = []
        real_stat = os.fstat

        def mount_id(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            observed.append(path)
            return b"9" if path == parent else b"1"

        def checked_stat(fd):
            self.assertNotEqual(os.readlink(f"/proc/self/fd/{fd}"), str(parent))
            return real_stat(fd)

        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", side_effect=mount_id), \
                patch.object(os, "fstat", side_effect=checked_stat), patch.object(os, "fstatvfs") as fs:
            self.unknown()
            fs.assert_not_called()
            self.assertEqual(observed[-1], parent)

    def test_config_and_folder_must_be_safe(self):
        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", return_value=b"1"), patch.object(os, "fstatvfs") as fs:
            for value in ("$HOME", "/tmp", "$HOME/../outside", "$HOME/.hidden", "$HOME/missing"):
                self.config.write_text(f'XDG_DOWNLOAD_DIR="{value}"\n')
                self.unknown()
            self.config.unlink()
            os.mkfifo(self.config)
            self.unknown()
            self.config.unlink()
            self.root.chmod(0o777)
            self.unknown()
            self.root.rmdir()
            self.root.symlink_to(self.home)
            self.unknown()
            self.root.unlink()
            os.mkfifo(self.root)
            self.unknown()
            fs.assert_not_called()

    def test_config_on_unverified_mount_never_falls_back_to_default(self):
        def mount_id(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            return b"9" if path == self.config.parent else b"1"

        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", side_effect=mount_id), \
                patch.object(os, "pread") as read, patch.object(os, "fstatvfs") as fs:
            self.unknown()
            read.assert_not_called()
            fs.assert_not_called()

    def test_config_changed_during_observation_is_unknown(self):
        def changed(fd):
            self.config.write_text('XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
            return SimpleNamespace(f_flag=os.ST_NOEXEC)

        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", return_value=b"1"), \
                patch.object(os, "fstatvfs", side_effect=changed) as fs:
            self.unknown()
            fs.assert_called_once()

    def test_renamed_during_observation_is_unknown(self):
        def renamed(fd):
            self.root.rename(self.home / "moved")
            return SimpleNamespace(f_flag=os.ST_NOEXEC)
        with patch.object(audit, "_local_mounts", return_value={b"1"}), \
                patch.object(preservation, "mount", return_value=b"1"), \
                patch.object(os, "fstatvfs", side_effect=renamed) as fs:
            self.unknown()
            fs.assert_called_once()

    def test_bounded_mountinfo_filters_nonlocal_filesystems(self):
        filesystems = (b"ext4", b"xfs", b"btrfs", b"tmpfs", b"nfs4", b"fuse.sshfs", b"autofs")
        data = b"".join(b"%d 0 8:1 / /test rw shared:20 - %s host rw\n" % (i, fs)
                        for i, fs in enumerate(filesystems, 1))
        with patch("builtins.open", return_value=io.BytesIO(data)):
            self.assertEqual(audit._local_mounts(), {b"1", b"2", b"3", b"4"})
        for bad in (data[:-1], data * 600, b"x" * 1048576 + b"\n"):
            with patch("builtins.open", return_value=io.BytesIO(bad)), self.assertRaises(ValueError):
                audit._local_mounts()

    def test_heartbeat_reports_rapid_counters_without_raw_fields(self):
        metrics = dict(rapid_checks=8, rapid_probed=7, rapid_alerts=2, rapid_partial=1)
        status = self.state / "status.json"
        status.touch(mode=0o600)
        status.write_text(json.dumps(dict(pid=9, updated=time.time(), pending=0, coverage_errors=0,
                                          mappings=metrics | {"other": "private"})))
        probes = audit.heartbeat()["mapping_probes"]
        self.assertEqual({key: probes[key] for key in metrics}, metrics)
        self.assertNotIn("other", probes)


if __name__ == "__main__":
    unittest.main()
