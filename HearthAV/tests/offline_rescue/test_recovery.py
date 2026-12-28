#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Offline volume tests. No real block device, network, privilege or mount is used."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace as Obj
import unittest
from unittest.mock import call, patch, MagicMock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import recovery as r
import scanner


class OfflineVolume(unittest.TestCase):
    pv = "/dev/mapper/hearthav-" + "a" * 24
    aliases = (pv, "/dev/dm-8")
    pv_row = pv + "|data|1|2048.00|8192.00"
    lv_row = "data|root|linear|0.00|16384.00|16384.00|" + pv + "(1)"

    def test_only_partition_device_inputs(self):
        for name in ("nvme0n1p3", "mmcblk0p2", "loop0", "loop5p1", "sda1", "vdb3", "xvda12"):
            self.assertEqual(r.parse(["--luks", "/dev/" + name, "--lv", "data/root"]).lv, "data/root")
        for name in ("../file", "mapper/unknown", "sda", "sda3/../sdb1", "sdb0", "sda3\n", "tty", "dm-3"):
            with self.assertRaises(ValueError):
                r.parse(["--luks", "/dev/" + name])
        for args in (["--luks", "/dev/sda1", "--esp", "/dev/sda1"],
                     ["--device", "/dev/vda2", "--lv", "data/root"],
                     ["--luks", "/dev/vda1", "--lv", "data/root/.."]):
            with self.assertRaises(ValueError):
                r.parse(args)

    def test_live_or_active_inputs_rejected(self):
        with patch.object(r.os, "lstat", return_value=Obj(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=17)), \
                patch.object(r, "sysblock") as node, patch.object(r.os, "open") as open_device:
            node.return_value.resolve.return_value.name = "sda1"
            node.return_value.__truediv__.return_value.iterdir.return_value = [Path("other-holder")]
            with self.assertRaisesRegex(ValueError, "already in use"):
                r.source("/dev/sda1")
            open_device.assert_not_called()

    def test_only_explicit_readonly_cryptsetup_command(self):
        with contextlib.ExitStack() as stack, patch.object(r, "sysblock") as node, \
                patch.object(r, "run") as run, patch.object(r, "checked_mapping", return_value=5), \
                patch.object(r.os.path, "lexists", return_value=False), patch.object(r, "remove") as remove, \
                patch.object(r, "notify"):
            node.return_value.__truediv__.return_value.read_text.return_value = "32768"
            path, dev = r.new_mapping(stack, 1, encrypted=self.pv)
            name = Path(path).name
            run.assert_called_once_with("cryptsetup", "open", "--type", "luks", "--readonly",
                                        "--disable-external-tokens", "--tries", "3", "--timeout", "60",
                                        self.pv, name,
                                        interactive=True)
            self.assertEqual(dev, 5)
            stack.close()
            remove.assert_called_once_with(name, True)

    def test_failed_authorization_cleans_up_in_reverse_order(self):
        with patch.object(r, "sysblock") as node, patch.object(r, "run") as run, \
                patch.object(r, "checked_mapping", return_value=5), patch.object(r, "notify"), \
                patch.object(r.os.path, "lexists", return_value=False), patch.object(r, "remove") as remove:
            node.return_value.__truediv__.return_value.read_text.return_value = "32768"
            run.side_effect = [None, ValueError("Bad passphrase")]
            with self.assertRaisesRegex(ValueError, "passphrase"), contextlib.ExitStack() as stack:
                raw, dev = r.new_mapping(stack, 1)
                r.new_mapping(stack, dev, encrypted=raw)
            name = run.call_args_list[1].args[-1]
            self.assertEqual(remove.call_args_list, [call(name, True), call(Path(raw).name, False)])
            self.assertIn("--readonly", run.call_args_list[0].args)

    def test_reject_out_of_bounds_mapping(self):
        with patch.object(r, "sysblock") as node, patch.object(r, "run") as run, \
                patch.object(r.os.path, "lexists", return_value=False), contextlib.ExitStack() as stack:
            node.return_value.__truediv__.return_value.read_text.return_value = "100"
            for start, size in ((101, 1), (0, 101), (99, 2), (-1, 5), (1, 0)):
                with self.assertRaises(ValueError):
                    r.new_mapping(stack, 1, offset=start, length=size)
            run.assert_not_called()

    def test_requires_native_tty_and_no_secrets_in_pipes(self):
        with patch("builtins.open", MagicMock()) as op, patch.object(r, "tool", return_value="/usr/sbin/cryptsetup"), \
                patch.object(subprocess, "run", return_value=Obj(returncode=0)) as run:
            tty = op.return_value.__enter__.return_value
            tty.isatty.return_value = False
            with self.assertRaises(ValueError):
                r.run("cryptsetup", "open", interactive=True)
            run.assert_not_called()
            tty.isatty.return_value = True
            r.run("cryptsetup", "open", interactive=True)
            op.assert_called_with("/dev/tty", "r+b", buffering=0)
            for stream in ("stdin", "stdout", "stderr"):
                self.assertIs(run.call_args.kwargs[stream], tty)
            self.assertEqual(run.call_args.kwargs["env"], r.ENV)
            self.assertNotIn("input", run.call_args.kwargs)

    def test_recovery_runtime_is_self_contained(self):
        # The tools ISO and boot companion have no access to the desktop tree.
        with tempfile.TemporaryDirectory() as directory:
            for name in r.RUNTIME:
                (Path(directory)/name).write_bytes(_paths.source_path(name).read_bytes())
            manifest_src = Path(__file__).resolve().parents[2] / "src" / "audit_policy" / "shipping_manifest.json"
            (Path(directory) / "shipping_manifest.json").write_bytes(manifest_src.read_bytes())
            subprocess.run([sys.executable, "-IBS", "-c",
                            'import sys; sys.path.insert(0, "."); import recovery, scanner'],
                           cwd=directory, check=True)

    def test_untrusted_or_writable_media_never_elevates(self):
        st = Obj(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_nlink=1)
        parent = Obj(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        with patch.object(r.subprocess, "Popen") as run, patch.object(Path, "lstat", side_effect=[parent, st]), \
                patch.object(r.os, "statvfs", return_value=Obj(f_flag=0)), self.assertRaises(ValueError):
            r.trusted(Path("/tool"), executable=True, readonly=True)
        with patch.object(r, "media", side_effect=ValueError), self.assertRaises(ValueError):
            r.main(["--device", "/dev/sdb1"])
        run.assert_not_called()

    def test_only_system_mount_tools_allow_distro_setuid(self):
        parent = Obj(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        tool = Obj(st_mode=stat.S_IFREG | 0o4755, st_uid=0, st_nlink=1)

        def check(path, uid, **kwargs):
            p = Path(path)
            with patch.object(r.os, "geteuid", return_value=uid), \
                    patch.object(Path, "lstat", side_effect=[parent]*len(p.parents)+[tool]):
                r.trusted(p, executable=True, mount_tool=True, **kwargs)

        check("/usr/bin/mount", 0)
        check("/bin/umount", 0)
        for path, uid, readonly in (("/mnt/iso/hearth-engine", 0, True), ("/usr/bin/mount", 1000, False),
                                    ("/usr/bin/mount", 0, True), ("/usr/sbin/lvm", 0, False)):
            with self.assertRaises(ValueError):
                check(path, uid, readonly=readonly)
        tool.st_mode |= 0o020
        with self.assertRaises(ValueError):
            check("/usr/bin/mount", 0)

    def test_readonly_mount_must_match_the_device(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(r, "sysblock") as node, \
                patch.object(r, "run") as run, contextlib.ExitStack() as stack:
            node.return_value.__truediv__.return_value.iterdir.return_value = []
            with self.assertRaisesRegex(ValueError, "Unsafe"):
                r.mount(stack, "root", self.pv, -1, Path(tmp))
            stack.close()
            self.assertIn("ro,noload,nosuid,nodev,noexec", run.call_args_list[0].args)
            self.assertIn("umount", run.call_args.args)
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_linear_volume_sector_calculation(self):
        self.assertEqual(r.linear_lv(self.pv_row, self.lv_row, self.aliases, "data/root"),
                         (2048 + 8192, 16384))
        for pv, lv in ((self.pv_row.replace("|1|", "|2|"), self.lv_row),
                       (self.pv_row, self.lv_row.replace("linear", "raid")),
                       (self.pv_row, self.lv_row.replace("16384.00", "16383.99")),
                       (self.pv_row, self.lv_row.replace(self.pv, "/dev/dm-3")),
                       (self.pv_row, self.lv_row + "\n" + self.lv_row),
                       (self.pv_row, self.lv_row.replace("root", "other"))):
            with self.assertRaises(ValueError):
                r.linear_lv(pv, lv, self.aliases, "data/root")

    def test_lvm_autoactivation_preflight(self):
        args = r.parse(["--luks", "/dev/loop0", "--lv", "data/root"])
        with patch.object(r.os.path, "lexists", return_value=True), patch.object(r, "run") as run, \
                patch.object(r, "source") as source, patch.object(r, "new_mapping") as create:
            for bad in ("", "auto_activation_volume_list=[\"data/root\"]", "# auto_activation_volume_list=[]",
                        "auto_activation_volume_list=[]\nother=0"):
                run.return_value = bad
                with self.assertRaisesRegex(ValueError, "autoactivation"):
                    r.session(args)
            run.side_effect = ValueError()
            with self.assertRaisesRegex(ValueError, "autoactivation"):
                r.session(args)
            source.assert_not_called()
            create.assert_not_called()
            run.side_effect = None
            run.return_value = "auto_activation_volume_list = [ ]\n"
            self.assertEqual(r.isolated_lvm(), "autoactivation_disabled")
            run.assert_called_with("lvm", "config", "--typeconfig", "current", "--mergedconfig",
                                   "activation/auto_activation_volume_list", capture=True)
        with patch.object(r.os.path, "lexists", return_value=False), patch.object(r, "run") as run:
            self.assertEqual(r.isolated_lvm(), "absent")
            run.assert_not_called()

    def test_lvm_report_only(self):
        with patch.object(r, "run", side_effect=[self.pv_row, self.lv_row]) as run, \
                patch.object(r.os.path, "realpath", return_value=self.aliases[1]), \
                patch.object(r, "new_mapping") as mapping, contextlib.ExitStack() as stack:
            r.lvm(stack, self.pv, 5, "data/root")
            mapping.assert_called_once_with(stack, 5, offset=10240, length=16384)
            self.assertEqual([c.args[1] for c in run.call_args_list], ["pvs", "lvs"])
            self.assertTrue(all("--readonly" in c.args and "global_filter" in " ".join(c.args)
                                for c in run.call_args_list))

    def test_lvm_auto_discovers_popos_ubuntu_and_debian_layouts(self):
        # Pop!_OS: data/swap + data/root -> selects data/root
        pop_lvs = (
            "data|swap|linear|0.00|8192.00|8192.00|" + self.pv + "(0)\n"
            "data|root|linear|0.00|16384.00|16384.00|" + self.pv + "(1)\n"
        )
        self.assertEqual(r.discover_linear_lvs(self.pv_row, pop_lvs, self.aliases),
                         [("data/root", 2048 + 8192, 16384)])
        # Ubuntu: ubuntu-vg/ubuntu-lv
        ubu_pv = self.pv + "|ubuntu-vg|1|2048.00|8192.00"
        ubu_lvs = "ubuntu-vg|ubuntu-lv|linear|0.00|32768.00|32768.00|" + self.pv + "(0)\n"
        self.assertEqual(r.discover_linear_lvs(ubu_pv, ubu_lvs, self.aliases),
                         [("ubuntu-vg/ubuntu-lv", 2048, 32768)])
        # Debian: debian-vg/swap_1 + debian-vg/root + debian-vg/home -> prioritizes root before home, skips swap
        deb_pv = self.pv + "|debian-vg|1|2048.00|8192.00"
        deb_lvs = (
            "debian-vg|swap_1|linear|0.00|8192.00|8192.00|" + self.pv + "(0)\n"
            "debian-vg|home|linear|0.00|65536.00|65536.00|" + self.pv + "(1)\n"
            "debian-vg|root|linear|0.00|16384.00|16384.00|" + self.pv + "(9)\n"
        )
        cands = r.discover_linear_lvs(deb_pv, deb_lvs, self.aliases)
        self.assertEqual([name for name, _, _ in cands], ["debian-vg/root", "debian-vg/home"])
        with patch.object(r, "run", side_effect=[ubu_pv, ubu_lvs]), \
                patch.object(r.os.path, "realpath", return_value=self.aliases[1]), \
                patch.object(r, "new_mapping", return_value=("/dev/mapper/x", 9)) as mapping, \
                contextlib.ExitStack() as stack:
            r.lvm_auto(stack, self.pv, 5)
            mapping.assert_called_once_with(stack, 5, offset=2048, length=32768)

    def test_rescue_unlock_status_file_and_xorg_failure_vt2_fallback(self):
        from boot_rescue.rescue import unlock_ui
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            status = work / "status"
            unlock_ui.write_status_file(status, 2)
            self.assertEqual(status.stat().st_mode & 0o777, 0o600)
            self.assertEqual(r._read_unlock_status(status), 2)
            # Symlink status file is refused
            link = work / "link"
            link.symlink_to(status)
            with self.assertRaises(OSError):
                unlock_ui.write_status_file(link, 0)
            self.assertIsNone(r._read_unlock_status(link))
            # Parse CLI args with --status-file
            parsed = unlock_ui._parse_args(["--status-file", str(status), "/usr/sbin/cryptsetup",
                                            self.pv, "hearthav-" + "b" * 24, "/dev/nvme0n1p3"])
            self.assertEqual(parsed, ("/usr/sbin/cryptsetup", self.pv, "hearthav-" + "b" * 24,
                                      "/dev/nvme0n1p3", status))

        # Rescue interactive run: 0 succeeds, 1 reports cancelled, 2 reports wrong passphrase, None falls back to VT2!
        rescue_dir = Path("/usr/lib/hearthav-rescue")
        with patch.object(r, "HERE", rescue_dir), \
                patch.object(r, "tool", side_effect=lambda name: "/usr/bin/" + name):
            with patch.object(r, "_rescue_unlock_graphical", return_value=0) as gfx, \
                    patch.object(subprocess, "run", return_value=Obj(returncode=0)) as sub:
                r.run("cryptsetup", "open", self.pv, "hearthav-" + "b" * 24,
                      interactive=True, display_name="/dev/nvme0n1p3")
                gfx.assert_called_once_with("/usr/bin/cryptsetup", ("open", self.pv, "hearthav-" + "b" * 24),
                                            display_name="/dev/nvme0n1p3")
                sub.assert_called_once_with(["/usr/bin/chvt", "1"], env=r.ENV, check=True, timeout=10)
            with patch.object(r, "_rescue_unlock_graphical", return_value=1), \
                    patch.object(subprocess, "run", return_value=Obj(returncode=0)):
                with self.assertRaisesRegex(ValueError, "cancelled"):
                    r.run("cryptsetup", "open", self.pv, "hearthav-" + "b" * 24, interactive=True)
            with patch.object(r, "_rescue_unlock_graphical", return_value=2), \
                    patch.object(subprocess, "run", return_value=Obj(returncode=0)):
                with self.assertRaisesRegex(ValueError, "3 attempts"):
                    r.run("cryptsetup", "open", self.pv, "hearthav-" + "b" * 24, interactive=True)
            with patch.object(r, "_rescue_unlock_graphical", return_value=None), \
                    patch("builtins.open", side_effect=OSError("no tty2")), \
                    patch.object(subprocess, "run", return_value=Obj(returncode=0)) as sub:
                r.run("cryptsetup", "open", self.pv, "hearthav-" + "b" * 24, interactive=True)
                self.assertEqual(sub.call_args_list[0].args[0][:5],
                                 ["/usr/bin/openvt", "-c", "2", "-s", "-w"])
                self.assertEqual(sub.call_args_list[1].args[0], ["/usr/bin/chvt", "1"])

        # _rescue_unlock_graphical returns None when xinit returns 0 WITHOUT writing the status file (Xorg failed!).
        with tempfile.TemporaryDirectory() as tmp:
            fake_dir = Path(tmp)
            (fake_dir / "unlock_ui.py").write_text("# stub\n")
            with patch.object(r, "HERE", fake_dir), \
                    patch.object(r.tempfile, "TemporaryDirectory", return_value=tempfile.TemporaryDirectory(dir=tmp)), \
                    patch.object(Path, "is_file", return_value=True), \
                    patch.object(r, "tool", return_value="/usr/bin/chvt"), \
                    patch.object(subprocess, "run", return_value=Obj(returncode=0)) as sub:
                rc = r._rescue_unlock_graphical("/usr/sbin/cryptsetup",
                                                ("open", self.pv, "hearthav-" + "b" * 24),
                                                display_name="/dev/nvme0n1p3")
                self.assertIsNone(rc)
                xinit_call = sub.call_args_list[-1].args[0]
                self.assertIn("--status-file", xinit_call)
                self.assertIn("/dev/nvme0n1p3", xinit_call)
                chvt_call = sub.call_args_list[-2].args[0]
                self.assertEqual(chvt_call, ["/usr/bin/chvt", "2"])

    def test_pinned_regular_files_only_and_metadata(self):
        def fake(fd, name):
            self.assertEqual(os.pread(fd, 20, 0), b"fixture")
            self.assertTrue(name.startswith("root/etc/"))
            return ("a"*64, [["match", "Inert"], ["review", "Double extension"]])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "etc").mkdir()
            (base / "etc" / "test\nfile\u202e").write_bytes(b"fixture")
            (base / "etc" / "empty").touch()
            (base / "etc" / "link").symlink_to("empty")
            (base / "linkdir").symlink_to("etc")
            os.mkfifo(base / "fifo")
            fd = os.open(tmp, r.DIR)
            try:
                stats = r.Walk(fake)
                stats.walk(fd, "root", os.fstat(fd).st_dev)
                result = stats.d
                self.assertEqual([result[k] for k in ("submitted", "regular", "symlinks", "special",
                                                       "empty", "matches", "reviews", "gaps")],
                                 [1, 2, 2, 1, 1, 1, 1, 0])
                self.assertEqual(result["first_matches"][0]["sha256"], "a"*64)
                self.assertNotIn(b"\n", r.encode(result))
                self.assertIn(b"\\u202e", r.encode(result))
                other = r.Walk(fake)
                other.walk(fd, "root", -1)
                self.assertEqual(other.d["submitted"], 0)
                self.assertTrue(other.d["gaps"])
            finally:
                os.close(fd)

    def test_protected_digest_for_an_unremarkable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc" / "sudoers").write_bytes(b"test")
            fd = os.open(tmp, r.DIR)
            try:
                stats = r.Walk(lambda _fd, _key: ("b"*64, []))
                stats.walk(fd, "root", os.fstat(fd).st_dev)
                self.assertEqual(stats.d["protected_files"]["root/etc/sudoers"]["sha256"], "b"*64)
                self.assertEqual(stats.d["gaps"], 0)
            finally:
                os.close(fd)

    def test_no_success_with_residual_mapping(self):
        with patch.object(r, "active", return_value=True), patch.object(r, "run") as run, \
                patch.object(r.time, "sleep"), patch.object(r, "notify") as warn, self.assertRaises(ValueError):
            r.remove("test", True)
        run.assert_called_once_with("cryptsetup", "close", "test")
        self.assertIn("CRITICAL", warn.call_args.args[0])

    def test_cleanup_stops_worker_before_unmount(self):
        events = []
        args = r.parse(["--device", "/dev/loop7"])

        @contextlib.contextmanager
        def analyzer():
            try:
                yield {"db_time": r.time.time()}, None
            finally:
                events.append("stop")

        def mount(scope, *_):
            scope.callback(events.append, "unmount")
            return 1

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "fake"
            folder.mkdir()
            with patch.object(r, "source", return_value=(7, 123, 456)), patch.object(r, "tool"), \
                    patch.object(r, "isolated_lvm", return_value="autoactivation_disabled"), \
                    patch.object(r, "analyzer", analyzer), patch.object(r, "notify"), \
                    patch.object(r.tempfile, "mkdtemp", return_value=str(folder)), \
                    patch.object(r, "new_mapping", return_value=("test", 9)), \
                    patch.object(r, "mount", side_effect=mount), \
                    patch.object(r.Walk, "walk", side_effect=ValueError("Timeout")), self.assertRaises(ValueError):
                r.session(args)
        self.assertEqual(events, ["stop", "unmount"])

    def test_invalid_reports_and_bounds(self):
        for doc in (["not a digest", []], ["", [["approve", "test"]]], ["", []]*5,
                    ["", [["match", "x"*1025]]], ["", [["limit", "x"]]*65]):
            with self.assertRaises(ValueError):
                r.result(doc)
        for abi in (1, 2, 3):
            r.greeting(dict(engine="1.5.5", signatures=42, database=1, db_time=2, landlock=abi))
        with self.assertRaises(ValueError):
            r.greeting(dict(engine="1.5.5", signatures=42, database=1, db_time=2, landlock=0))
        stats = r.Walk(None)
        for _ in range(300):
            stats.record("gaps", "x", "Error")
        self.assertEqual(stats.d["gaps"], 300)
        self.assertEqual(len(stats.d["first_gaps"]), 256)

    def test_short_circuit_on_non_tty(self):
        with patch.object(r, "media"), patch.object(r.sys.stdin, "isatty", return_value=False), \
                patch.object(r.subprocess, "Popen") as run, self.assertRaisesRegex(ValueError, "terminal"):
            r.main(["--luks", "/dev/sda1"])
        run.assert_not_called()

    def test_worker_protocol_and_static_detection(self):
        # In-memory transport and a temporary inert script. No scanner binary or signature database.
        channel = MagicMock()
        engine = MagicMock()
        engine.info = dict(engine="1.5.5", signatures=1234, database=54, db_time=500, landlock=10)
        engine.scan.return_value = None
        with tempfile.TemporaryFile() as file:
            blob = b"# inert text fixture\nimport note\n"
            file.write(blob)
            file.flush()
            with patch.object(r.os, "getresuid", return_value=(65534,)*3), \
                    patch.object(r.os, "getresgid", return_value=(65534,)*3), \
                    patch.object(r.os, "getgroups", return_value=[]), patch.object(r.resource, "setrlimit"), \
                    patch.object(r.ctypes, "CDLL", return_value=Obj(prctl=lambda *_: 0)), \
                    patch.object(socket, "socket") as sock, patch.object(scanner, "Engine") as scan, \
                    patch.object(socket, "recv_fds", side_effect=[(b"root/test\xe2\x80\xae.py",
                                [os.dup(file.fileno())], 0, None), (b"", [], 0, None)]):
                sock.return_value.__enter__.return_value = channel
                scan.return_value.__enter__.return_value = engine
                try:
                    self.assertEqual(r.worker(), 0)
                finally:
                    del sys.path[0]
                self.assertEqual(r.greeting(json.loads(channel.sendall.call_args_list[0].args[0])), engine.info)
                digest, hits = r.result(json.loads(channel.sendall.call_args.args[0]))
                self.assertEqual(digest, hashlib.sha256(blob).hexdigest())
                self.assertEqual(hits[0][0], "review")
                engine.scan.assert_called_once()

    def test_priority_queues_resist_archive_and_gap_floods(self):
        stats = r.Walk(None)
        for i in range(300):
            stats.record("gaps", f"root/usr/share/java/pkg{i}.jar", "Archive could only be partially inspected")
            stats.record("reviews", f"root/home/user/archive{i}.zip", "Archive partially unpacked")
            stats.record("matches", f"root/tmp/decoy-{i}", "Eicar-Signature")
        stats.record("gaps", "root/etc/sudoers", "Empty protected file")
        stats.record("gaps", "root/boot/vmlinuz-6.8", "Unexpected submount")
        stats.record("reviews", "root/home/user/dropper.pdf.sh", "Double extension")
        stats.record("reviews", "root/etc/systemd/system/backdoor.service", "Suspicious startup unit")
        stats.record("matches", "root/usr/bin/sudo", "Linux.Trojan.Sudo")
        stats.record("matches", "esp/EFI/BOOT/BOOTX64.EFI", "Bootkit.UEFI")
        self.assertEqual(stats.d["gaps"], 302)
        self.assertEqual(stats.d["reviews"], 302)
        self.assertEqual(stats.d["matches"], 302)
        self.assertEqual(len(stats.d["first_gaps"]), r.MAX_DETAILS)
        self.assertEqual(len(stats.d["first_reviews"]), r.MAX_DETAILS)
        self.assertEqual(len(stats.d["first_matches"]), r.MAX_DETAILS)
        gap_paths = {item["path"] for item in stats.d["first_gaps"]}
        review_paths = {item["path"] for item in stats.d["first_reviews"]}
        match_paths = {item["path"] for item in stats.d["first_matches"]}
        self.assertTrue({"root/etc/sudoers", "root/boot/vmlinuz-6.8"} <= gap_paths)
        self.assertTrue({"root/home/user/dropper.pdf.sh", "root/etc/systemd/system/backdoor.service"} <= review_paths)
        self.assertTrue({"root/usr/bin/sudo", "esp/EFI/BOOT/BOOTX64.EFI"} <= match_paths)

    def test_oversize_file_not_double_counted_in_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "big.bin"
            sample.write_bytes(b"x")
            pin = os.open(sample, r.PIN)
            try:
                real_st = os.fstat(pin)
                fake_st = Obj(st_dev=real_st.st_dev, st_ino=real_st.st_ino, st_mode=real_st.st_mode,
                              st_uid=real_st.st_uid, st_gid=real_st.st_gid, st_size=r.MAX_FILE + 1,
                              st_mtime_ns=real_st.st_mtime_ns, st_ctime_ns=real_st.st_ctime_ns)
                stats = r.Walk(lambda _fd, _key: ("", [["limit", "File exceeds 256 MiB"]]))
                with patch.object(r.os, "fstat", return_value=fake_st), \
                        patch.object(r.os.path, "samestat", return_value=True):
                    stats.visit(pin, "root/var/big.bin", fake_st)
                self.assertEqual(stats.d["gaps"], 1)
            finally:
                os.close(pin)

    def test_rfc8259_safe_path_sanitization(self):
        nonutf8_name = os.fsdecode(b"bad\xff\xfe.sh")
        ctrl_name = "ctrl\x1b\x7f\nname.sh"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "etc" / "systemd").mkdir(parents=True)
            (base / "etc" / "systemd" / nonutf8_name).write_bytes(b"fixture")
            (base / "etc" / ctrl_name).write_bytes(b"fixture")
            fd = os.open(tmp, r.DIR)
            try:
                stats = r.Walk(lambda _fd, _key: ("c" * 64, [["match", "Bad\udcffReason\x7f"]]))
                stats.walk(fd, "root", os.fstat(fd).st_dev)
                raw = r.encode(stats.d)
                self.assertNotIn(b"\\udc", raw.lower())
                self.assertNotIn(b"\x7f", raw)
                self.assertTrue(all(0x20 <= b < 0x7f for b in raw))
                parsed = json.loads(raw.decode("ascii"))
                self.assertEqual(parsed["matches"], 2)
                for item in parsed["first_matches"]:
                    item["path"].encode("utf-8", "strict")
                    item["reason"].encode("utf-8", "strict")
                self.assertTrue(any(item["path"].startswith("nonutf8+b64:") for item in parsed["first_matches"]))
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
