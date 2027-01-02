# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic adversarial regression tests for HDRAP-v1 Stream S6 monitoring repairs."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import behavior as bh
import deception_attribution as da
import deception_decoys as dd
import hearth_mesh_bridge as hmb


class TestS6HdrapMonitoringRegressions(unittest.TestCase):
    """Verify P1 attribution/behavior restorations and deep-audit hardening."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hav_s6_mon_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _make_flatpak_proc(self, name: str) -> tuple[Path, os.stat_result]:
        pdir = self.root / "proc" / name
        (pdir / "root").mkdir(parents=True)
        (pdir / "mountinfo").write_text(
            "100 99 8:1 /var/lib/flatpak/app/md.obsidian.Obsidian/x86_64/stable/active/files "
            "/app ro,nosuid,nodev - ext4 /dev/sda1 ro\n",
            encoding="utf-8",
        )
        (pdir / "cgroup").write_text(
            "0::/user.slice/user-1000.slice/app-flatpak-md.obsidian.Obsidian-1.scope\n",
            encoding="utf-8",
        )
        bin_f = self.root / f"{name}_bin"
        bin_f.write_bytes(b"\x7fELF")
        bin_f.chmod(0o555)
        return pdir, bin_f.stat()

    def test_flatpak_info_rejects_symlink_and_world_writable_file(self) -> None:
        pdir, st = self._make_flatpak_proc("fp_sym")
        target = self.root / "real_info"
        target.write_text("[Application]\nname=md.obsidian.Obsidian\n", encoding="utf-8")
        (pdir / "root" / ".flatpak-info").symlink_to(target)
        self.assertFalse(da._has_root_flatpak_info(pdir))
        self.assertFalse(da._is_verified_flatpak(pdir, "/app/bin/obsidian", st))

        pdir_ww, st_ww = self._make_flatpak_proc("fp_ww")
        info = pdir_ww / "root" / ".flatpak-info"
        info.write_text("[Application]\nname=md.obsidian.Obsidian\n", encoding="utf-8")
        info.chmod(0o666)
        self.assertFalse(da._has_root_flatpak_info(pdir_ww))
        self.assertFalse(da._is_verified_flatpak(pdir_ww, "/app/bin/obsidian", st_ww))

        pdir_ok, st_ok = self._make_flatpak_proc("fp_ok")
        info_ok = pdir_ok / "root" / ".flatpak-info"
        info_ok.write_text("[Application]\nname=md.obsidian.Obsidian\n", encoding="utf-8")
        info_ok.chmod(0o444)
        self.assertTrue(da._has_root_flatpak_info(pdir_ok))
        self.assertTrue(da._is_verified_flatpak(pdir_ok, "/app/bin/obsidian", st_ok))

    def test_appimage_checks_owner_mode_and_gui_comm(self) -> None:
        pdir = self.root / "proc" / "8001"
        pdir.mkdir(parents=True)
        (pdir / "mountinfo").write_text(
            "101 99 0:55 / /tmp/.mount_Obsidi1 ro,nosuid,nodev - fuse.Obsidian Obsidian ro\n",
            encoding="utf-8",
        )
        ww_st = os.stat_result((stat.S_IFREG | 0o777, 1, 1, 1, os.getuid(), 0, 10, 0, 0, 0))
        bad_uid_st = os.stat_result((stat.S_IFREG | 0o555, 1, 1, 1, os.getuid() + 1, 0, 10, 0, 0, 0))
        ok_user_st = os.stat_result((stat.S_IFREG | 0o555, 1, 1, 1, os.getuid(), 0, 10, 0, 0, 0))
        self.assertFalse(da._is_verified_appimage_mount(pdir, "/tmp/.mount_Obsidi1/obsidian", ww_st))
        self.assertFalse(da._is_verified_appimage_mount(pdir, "/tmp/.mount_Obsidi1/obsidian", bad_uid_st))
        self.assertTrue(da._is_verified_appimage_mount(pdir, "/tmp/.mount_Obsidi1/obsidian", ok_user_st))

        # Non-GUI binary inside a genuine ro fuse.* mount must still fail verification.
        with patch.object(da.os, "readlink", return_value="/tmp/.mount_Obsidi1/cat"), \
                patch.object(da, "_stat_proc_exe", return_value=ok_user_st), \
                patch.object(da.self_identity, "is_hearthav_process", return_value=False):
            ok, _ = da._verify_proc_exe_matches_comm(pdir, "cat")
        self.assertFalse(ok)

    def test_describe_opener_distinguishes_verified_appimage_from_spoof(self) -> None:
        pdir = self.root / "proc" / "8002"
        pdir.mkdir(parents=True)
        (pdir / "comm").write_text("obsidian\n", encoding="utf-8")
        (pdir / "stat").write_text("8002 (obsidian) S " + "0 " * 18 + "12345 0\n", encoding="ascii")
        (pdir / "mountinfo").write_text(
            "101 99 0:55 / /tmp/.mount_Obsidi2 ro,nosuid,nodev - fuse.Obsidian Obsidian ro\n",
            encoding="utf-8",
        )
        ok_st = os.stat_result((stat.S_IFREG | 0o555, 1, 1, 1, os.getuid(), 0, 10, 0, 0, 0))
        with patch.object(da.os, "readlink", return_value="/tmp/.mount_Obsidi2/obsidian"), \
                patch.object(da, "_stat_proc_exe", return_value=ok_st), \
                patch.object(da.self_identity, "is_hearthav_process", return_value=False):
            _pid, comm, tainted = da._describe_opener(8002, pdir)
        self.assertEqual(comm, "obsidian")
        self.assertFalse(tainted)

        # Without fuse.* mountinfo, it must be marked spoofed and tainted.
        (pdir / "mountinfo").write_text("101 99 0:55 / /tmp rw - tmpfs tmpfs rw\n", encoding="utf-8")
        with patch.object(da.os, "readlink", return_value="/tmp/.mount_Obsidi2/obsidian"), \
                patch.object(da, "_stat_proc_exe", return_value=ok_st), \
                patch.object(da.self_identity, "is_hearthav_process", return_value=False):
            _pid, comm_bad, tainted_bad = da._describe_opener(8002, pdir)
        self.assertTrue(tainted_bad)
        self.assertTrue(comm_bad.startswith("spoofed:"))

    def test_interpreter_wrapper_blocks_all_ld_env_vars(self) -> None:
        pdir = self.root / "proc" / "8003"
        pdir.mkdir(parents=True)
        (pdir / "cmdline").write_bytes(b"python3\0/usr/bin/duplicity\0")
        (pdir / "environ").write_bytes(b"LD_DEBUG=libs\0PATH=/usr/bin\0")
        fake_root_st = os.stat_result((stat.S_IFREG | 0o755, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        real_stat = os.stat

        def _stat(p, *a, **kw):
            if str(p) in ("/usr/bin/duplicity", sys.executable):
                return fake_root_st
            return real_stat(p, *a, **kw)

        with patch("deception_attribution.os.stat", side_effect=_stat):
            self.assertFalse(da._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)[0])
            (pdir / "environ").write_bytes(b"LD_ORIGIN_PATH=/tmp/evil\0PATH=/usr/bin\0")
            self.assertFalse(da._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)[0])
            (pdir / "environ").write_bytes(b"PATH=/usr/bin:/bin\0")
            self.assertTrue(da._verify_proc_exe_matches_comm(pdir, "duplicity", exe=sys.executable)[0])

    def test_behavior_tmp_build_rejects_symlink_and_live_missing(self) -> None:
        sym_st = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, os.getuid(), 0, 10, 0, 0, 0))
        other_st = os.stat_result((stat.S_IFREG | 0o755, 1, 1, 1, os.getuid() + 1, 0, 10, 0, 0, 0))
        path = "/tmp/go-build999/b001/exe/main"
        with patch.object(bh.os, "lstat", return_value=sym_st):
            self.assertFalse(bh._verified_tmp_build(path, allow_missing_synthetic=True))
            self.assertFalse(bh._verified_tmp_build(path, allow_missing_synthetic=False, proc_base="/proc/99"))
        with patch.object(bh.os, "lstat", return_value=other_st):
            self.assertFalse(bh._verified_tmp_build(path, allow_missing_synthetic=True))
        with patch.object(bh.os, "lstat", side_effect=FileNotFoundError):
            self.assertTrue(bh._verified_tmp_build(path, allow_missing_synthetic=True))
            self.assertFalse(bh._verified_tmp_build(path, allow_missing_synthetic=False))
            self.assertFalse(bh._verified_tmp_build(path, allow_missing_synthetic=True, proc_base="/proc/99"))

    def test_behavior_ro_fuse_rejects_real_stat_result_without_st_dev(self) -> None:
        path = "/tmp/.mount_TestS6/app"
        real_like = os.stat_result((stat.S_IFREG | 0o555, 1, None, 1, os.getuid(), 0, 10, 0, 0, 0))
        with patch.object(bh.os, "stat", return_value=real_like):
            self.assertFalse(bh._verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=True))
        with patch.object(bh.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())):
            self.assertTrue(bh._verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=False))

    def test_mesh_checkpoint_rejects_malformed_calibrator_and_cleans_temp_file(self) -> None:
        key = b"s6-test-key-" * 3
        for bad_cal in (123, None, {"0": 1.0}, [[0, 1.0]] * (hmb.CALIBRATOR_MAX_SLOTS + 1)):
            payload = json.dumps({"entities": [], "inodes": [], "clusters": [], "calibrator": bad_cal}).encode("utf-8")
            header = struct.pack(hmb._CHECKPOINT_HEADER_FMT, hmb.CHECKPOINT_MAGIC, hmb.CHECKPOINT_VERSION, 0, 1000, len(payload))
            body = header + payload
            blob = body + hmac.new(key, body, hashlib.sha256).digest()
            self.assertIsNone(hmb.verify_and_decode_checkpoint(blob, key))

        cp_dir = self.root / "cp"
        cp_path = cp_dir / "mesh.chk"
        with patch.object(hmb.os, "replace", side_effect=OSError("disk full")):
            self.assertFalse(hmb.atomic_write_checkpoint(cp_path, b"payload"))
        leftovers = list(cp_dir.glob(".hmesh-*.tmp"))
        self.assertEqual(leftovers, [])
        self.assertEqual(hmb._trusted_cue_pid(f"alert PID {os.getpid()}", 0), 0)

    def test_decoy_predicate_handles_recursion_error(self) -> None:
        deep = b"[" * 2000 + b"]" * 2000
        srv = dd.DecoyPredicateServer(self.root)
        fake_sock = MagicMock()
        fake_conn = MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        fake_conn.__exit__.return_value = False
        fake_conn.recv.return_value = deep
        fake_sock.accept.side_effect = [(fake_conn, None), BlockingIOError]
        srv._sock = fake_sock
        with patch.object(dd, "_predicate_peer_cred", return_value=(os.getpid(), os.getuid())), \
                patch.object(srv, "_verify_peer_pid", return_value=True):
            self.assertEqual(srv.poll(now=10.0), 1)
        self.assertTrue(fake_conn.sendall.called)


if __name__ == "__main__":
    unittest.main()
