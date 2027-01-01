#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic regression tests for multi-distro compatibility, packaging,
trust-boundary hardening, FFI typing, and fire-and-forget UX safety audit fixes
(AUD-016, AUD-022, AUD-023, AUD-024, AUD-028, AUD-029, AUD-030, AUD-040, AUD-041, AUD-042).
"""
import ast
import configparser
import ctypes
import errno
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import bash_gnome
import freshclam_status
import guard
import installer
import managed
import notify
import offline
import package
import portable
import recovery
import script_guest
import setup_core
import setup_desktop


class TestAud022SetupCoreNftAndSelinux(unittest.TestCase):
    def test_nft_resolved_via_which_not_hardcoded(self):
        payload = b'{"nftables":[{"table":{"family":"inet","name":"avfw","handle":9,"comment":"HearthAV unified firewall v1"}}]}'
        with patch.object(setup_core.shutil, "which", return_value="/usr/bin/nft") as which, \
                patch.object(setup_core.subprocess, "check_output", return_value=payload) as check:
            self.assertEqual(setup_core.firewall_handle(), "9")
        which.assert_called_once_with("nft", path=setup_core.SYSTEM_PATH)
        check.assert_called_once_with(["/usr/bin/nft", "-j", "-a", "list", "tables"], timeout=10)

    def test_missing_nft_and_unsupported_kernel_graceful_vs_fail_closed(self):
        disabled_prev = {setup_core.CONFIG / "firewall": b"disabled\n"}
        enabled_prev = {setup_core.CONFIG / "firewall": b"enabled\n"}
        with patch.object(setup_core.shutil, "which", return_value=None):
            with patch.object(setup_core.subprocess, "check_output", side_effect=FileNotFoundError):
                self.assertIsNone(setup_core.firewall_handle())
                self.assertIsNone(setup_core.firewall_handle(disabled_prev))
                with self.assertRaisesRegex(ValueError, "Missing nftables"):
                    setup_core.firewall_handle(enabled_prev)
            err = subprocess.CalledProcessError(1, ["nft"])
            with patch.object(setup_core.subprocess, "check_output", side_effect=err):
                self.assertIsNone(setup_core.firewall_handle())
                self.assertIsNone(setup_core.firewall_handle(disabled_prev))
                with self.assertRaises(subprocess.CalledProcessError):
                    setup_core.firewall_handle(enabled_prev)

    def test_publish_ready_runs_restorecon_and_selinux_bin_t_relabel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            cfg_dir = root / "cfg"
            bin_dir.mkdir()
            cfg_dir.mkdir()
            daemon = bin_dir / "hearthd"
            tmp_daemon = bin_dir / "hearthd.tmp"
            tmp_daemon.write_bytes(b"bin")
            with patch.multiple(setup_core, BIN=bin_dir, CONFIG=cfg_dir, PROGRAMS=(daemon,),
                                USERS=cfg_dir / "users"), \
                    patch.object(setup_core.shutil, "which", side_effect=lambda name, path=None: f"/usr/sbin/{name}"), \
                    patch.object(Path, "is_file", return_value=True), \
                    patch.object(setup_core, "command") as cmd, \
                    patch.object(setup_core, "system"), \
                    patch.object(setup_core, "activate"):
                setup_core.publish_ready({daemon: tmp_daemon})
            calls = [c.args for c in cmd.call_args_list]
            self.assertTrue(any(c[0] == "/usr/sbin/restorecon" for c in calls))
            chcon_calls = [c for c in cmd.call_args_list if c.args[0] == "/usr/sbin/chcon"]
            self.assertEqual(len(chcon_calls), 1)
            self.assertEqual(chcon_calls[0].args, ("/usr/sbin/chcon", "-t", "bin_t", daemon))
            self.assertIs(chcon_calls[0].kwargs.get("check"), False)


class TestAud023GtkLibrsvgAndWaylandSafety(unittest.TestCase):
    def test_alloy_missing_librsvg_returns_fallback_images(self):
        try:
            import alloy
            from gi.repository import GLib
        except (ImportError, ValueError):
            self.skipTest("GTK 3 / PyGObject required")
        err = GLib.Error("Unrecognized image file format")
        fake_gtk = Mock()
        fake_gtk.Image.side_effect = lambda *a, **kw: ("empty-image",)
        fake_gtk.Image.new_from_icon_name.side_effect = lambda name, size: ("themed-image", name)
        fake_gtk.Image.new_from_pixbuf.side_effect = lambda pb: ("pixbuf-image", pb)
        fake_gtk.Box.side_effect = lambda *a, **kw: Mock()
        fake_gtk.Label.side_effect = lambda *a, **kw: Mock()
        with patch.object(alloy, "Gtk", fake_gtk), \
                patch.object(alloy.GdkPixbuf.Pixbuf, "new_from_file_at_scale", side_effect=err), \
                patch.object(alloy.GdkPixbuf.PixbufLoader, "new_with_type", side_effect=err):
            self.assertIsNone(alloy.svg_pixbuf("<rect/>", 16, 16))
            self.assertEqual(alloy.dots(32), ("empty-image",))
            self.assertEqual(alloy.shield(64), ("themed-image", "security-high"))
            self.assertIsNotNone(alloy.header("Test"))
            self.assertIsNotNone(alloy.rail())
        fake_gtk.Image.new_from_pixbuf.assert_not_called()
        fake_gtk.Image.new_from_icon_name.assert_any_call("security-high", fake_gtk.IconSize.DIALOG)

    def test_bash_drawer_zero_monitor_wayland_and_x11_safety(self):
        try:
            import bash_drawer
        except (ImportError, ValueError):
            self.skipTest("GTK 3 / PyGObject required")
        panel = bash_drawer.Drawer.__new__(bash_drawer.Drawer)
        panel.original = ""
        panel.overlay = None
        panel.anchored = False
        panel.report = Mock()
        panel.view = Mock()
        panel.discard = Mock()
        panel.frame = Mock()
        panel.compact = Mock()
        panel.reveal = Mock()
        panel.slide = Mock()
        display = Mock()
        display.get_primary_monitor.return_value = None
        display.get_monitor.return_value = None
        display.get_default_seat.return_value = None
        panel.window = Mock()
        panel.window.get_display.return_value = display
        # Wayland with zero monitors must not crash.
        panel.wayland = True
        panel.present_review()
        panel.compact.assert_called_with(720)
        panel.window.set_default_size.assert_called_with(-1, 720)
        # X11 with no default seat / zero monitors must not crash.
        panel.wayland = False
        panel.present_review()
        panel.compact.assert_called_with(720)
        panel.slide.assert_called_with(True)

    def test_desktop_guards_icon_error_and_zero_monitor(self):
        src = _paths.source_path("desktop.py").read_text(encoding="utf-8")
        self.assertIn("if monitor is not None else None", src)
        self.assertIn("except GLib.Error:", src)

    def test_setup_desktop_catches_setup_ui_glib_error_and_falls_back(self):
        src = _paths.source_path("setup_desktop.py").read_text(encoding="utf-8")
        self.assertIn("except (setup_ui.GLib.Error, OSError, RuntimeError):", src)

    def test_hearthav_gui_missing_gi_prints_clean_message_without_traceback(self):
        # Block gi import in a child process and invoke hearthav gui.
        code = (
            "import builtins, runpy, sys\n"
            "real_import = builtins.__import__\n"
            "def blocked(name, *a, **kw):\n"
            "    if name == 'gi' or name.startswith('gi.'):\n"
            "        raise ModuleNotFoundError(\"No module named 'gi'\")\n"
            "    return real_import(name, *a, **kw)\n"
            "builtins.__import__ = blocked\n"
            "target = sys.argv[1]\n"
            "sys.argv = [target, 'gui']\n"
            "runpy.run_path(target, run_name='__main__')\n"
        )
        res = subprocess.run(
            [sys.executable, "-IB", "-c", code, str(ROOT / "hearthav")],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("GTK 3", res.stderr)
        self.assertNotIn("Traceback", res.stderr)


class TestAud024And042MultiDistroGuardAndOffline(unittest.TestCase):
    def test_guard_remains_stdlib_only(self):
        tree = ast.parse(_paths.source_path("guard.py").read_text(encoding="utf-8"))
        stdlib = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".")[0], stdlib)

    def test_guard_tracks_etc_freshclam_conf(self):
        self.assertIn("etc/freshclam.conf", guard.WATCH)
        self.assertIn("etc/freshclam.conf", guard.SENSITIVE)
        self.assertIn("etc/freshclam.conf", guard.CORE)
        self.assertIn("etc/clamav/freshclam.conf", guard.CORE)

    def _populate(self, root, files, symlinks=()):
        for rel, body in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            path.chmod(0o644)
        for src, dst in symlinks:
            link = root / src
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(dst)
        # Ensure directories have safe 0755 permissions for trusted_parent.
        for d in [root, *(p for p in root.rglob("*") if not p.is_symlink() and p.is_dir())]:
            d.chmod(0o755)

    def test_guard_system_files_covers_fedora_arch_alpine_arm64_without_merged_usr_gaps(self):
        py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
        base_files = {
            f"usr/bin/{py_ver}": b"py",
            "boot/vmlinuz-test": b"kernel",
        }
        base_links = [("usr/bin/python3", py_ver)]
        distros = {
            "fedora_rhel_suse": (
                {
                    **base_files,
                    "usr/lib64/libc.so.6": b"glibc64",
                    "usr/lib64/ld-linux-x86-64.so.2": b"ld64",
                    "usr/lib64/security/pam_unix.so": b"pam64",
                    "usr/libexec/sudo/sudoers.so": b"sudoers",
                    "usr/libexec/polkit-1/polkitd": b"polkitd",
                    "etc/freshclam.conf": b"DatabaseMirror database.clamav.net\n",
                },
                [*base_links, ("lib64", "usr/lib64"), ("lib", "usr/lib")],
                ("usr/lib64/libc.so.6", "usr/lib64/ld-linux-x86-64.so.2",
                 "usr/lib64/security/pam_unix.so", "usr/libexec/sudo/sudoers.so",
                 "usr/libexec/polkit-1/polkitd", "etc/freshclam.conf"),
            ),
            "arch": (
                {
                    **base_files,
                    "usr/lib/libc.so.6": b"glibc",
                    "usr/lib/ld-linux-x86-64.so.2": b"ld",
                    "usr/lib/security/pam_unix.so": b"pam",
                    "usr/lib/sudo/sudoers.so": b"sudoers",
                    "etc/freshclam.conf": b"DatabaseMirror database.clamav.net\n",
                },
                [*base_links, ("lib", "usr/lib"), ("lib64", "usr/lib")],
                ("usr/lib/libc.so.6", "usr/lib/ld-linux-x86-64.so.2",
                 "usr/lib/security/pam_unix.so", "usr/lib/sudo/sudoers.so",
                 "etc/freshclam.conf"),
            ),
            "alpine_musl": (
                {
                    **base_files,
                    "lib/ld-musl-x86_64.so.1": b"musl-x64",
                    "lib/ld-musl-aarch64.so.1": b"musl-arm64",
                    "etc/freshclam.conf": b"DatabaseMirror database.clamav.net\n",
                },
                base_links,
                ("lib/ld-musl-x86_64.so.1", "lib/ld-musl-aarch64.so.1", "etc/freshclam.conf"),
            ),
            "arm64_rpm": (
                {
                    **base_files,
                    "usr/lib64/ld-linux-aarch64.so.1": b"ld-arm64",
                    "usr/lib64/libc.so.6": b"glibc-arm64",
                },
                [*base_links, ("lib64", "usr/lib64")],
                ("usr/lib64/ld-linux-aarch64.so.1", "usr/lib64/libc.so.6"),
            ),
        }
        for name, (files, links, expected) in distros.items():
            with self.subTest(distro=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self._populate(root, files, links)
                records, gaps = guard.system_files(root, {}, owner=os.getuid())
                self.assertEqual(gaps, [], f"unexpected gaps on {name}: {gaps}")
                for key in expected:
                    self.assertIn(key, records)

    def test_guard_flags_rogue_lib_symlink_as_gap(self):
        py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._populate(
                root,
                {f"usr/bin/{py_ver}": b"py", "boot/vmlinuz-test": b"k"},
                [("usr/bin/python3", py_ver), ("lib", "/tmp/evil")],
            )
            _, gaps = guard.system_files(root, {}, owner=os.getuid())
            self.assertTrue(any(g.startswith("lib/") for g in gaps))

    def test_offline_survey_covers_fedora_arch_alpine_without_merged_usr_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            esp = Path(tmp) / "esp"
            self._populate(
                root,
                {
                    "boot/vmlinuz-test": b"kernel",
                    "usr/bin/sh": b"sh",
                    "usr/lib/modules/test/mod.ko": b"mod",
                    "usr/lib64/libc.so.6": b"glibc64",
                    "usr/lib64/ld-linux-aarch64.so.1": b"ld-arm64",
                    "usr/lib64/security/pam_unix.so": b"pam64",
                    "usr/libexec/sudo/sudoers.so": b"sudoers",
                    "usr/libexec/polkit-1/polkitd": b"polkitd",
                    "etc/freshclam.conf": b"conf",
                },
                [("lib64", "usr/lib64"), ("lib", "usr/lib")],
            )
            self._populate(esp, {"EFI/BOOT/bootx64.efi": b"efi"})
            rfd, efd = os.open(root, offline.DIR), os.open(esp, offline.DIR)
            try:
                inv = offline.Survey().scan(rfd, efd)
            finally:
                os.close(rfd)
                os.close(efd)
            self.assertEqual(inv["gaps"], [])
            for expected in (
                "root/usr/lib64/libc.so.6",
                "root/usr/lib64/ld-linux-aarch64.so.1",
                "root/usr/lib64/security/pam_unix.so",
                "root/usr/libexec/sudo/sudoers.so",
                "root/usr/libexec/polkit-1/polkitd",
                "root/etc/freshclam.conf",
            ):
                self.assertIn(expected, inv["entries"])


class TestAud028PackageAndInstallerCompat(unittest.TestCase):
    def test_python_bounds_dynamic_for_310_312_313(self):
        for ver, low, high in (((3, 10), "3.10", "3.11"), ((3, 12), "3.12", "3.13"), ((3, 13), "3.13", "3.14")):
            deps = package.format_depends({"python3": "3.10", "libelf1": "", f"libpython{low}": ""},
                                          bytecode=True, version_info=ver)
            self.assertIn(f"python3 (>= {low})", deps)
            self.assertIn(f"python3 (<< {high})", deps)
            self.assertIn("libelf1t64 | libelf1", deps)
            self.assertIn(f"libpython{low}t64 | libpython{low}", deps)

    def test_installer_version_of_accepts_t64_alternates(self):
        def fake_dpkg(*args, check=True):
            pkg = args[-1]
            if pkg == "libelf1t64":
                return "installed 0.190-1.1build4"
            if pkg == "libpython3.12t64":
                return "installed 3.12.3-1ubuntu0.2"
            return ""

        with patch.object(installer, "run", side_effect=fake_dpkg):
            self.assertEqual(installer.version_of("libelf1"), "0.190-1.1build4")
            self.assertEqual(installer.version_of("libpython3.12"), "3.12.3-1ubuntu0.2")
            self.assertIsNone(installer.version_of("missing-pkg"))

    def test_clamav_floor_dynamic_from_version_and_pc_file(self):
        self.assertEqual(package.clamav_floor("1.4.2"), "1.4")
        self.assertEqual(package.clamav_floor("1.5.5"), "1.5")
        with tempfile.TemporaryDirectory() as tmp:
            pc = Path(tmp) / "libclamav.pc"
            pc.write_text("Name: libclamav\nVersion: 1.5.1\n", encoding="utf-8")
            with patch.dict(os.environ, {"PKG_CONFIG_PATH": tmp}):
                self.assertEqual(package.clamav_floor(), "1.5")
            pc.write_text("Name: libclamav\nVersion: 1.4.3\n", encoding="utf-8")
            with patch.dict(os.environ, {"PKG_CONFIG_PATH": tmp}):
                self.assertEqual(package.clamav_floor(), "1.4")


class TestAud029OfflineConstraintsAndDocs(unittest.TestCase):
    def test_offline_startup_md_documents_1_0_constraints_honestly(self):
        doc = (ROOT / "docs/guides/OFFLINE-STARTUP.md").read_text(encoding="utf-8")
        for term in ("initramfs-tools", "systemd-boot", "ext4", "dpkg", "dracut", "mkinitcpio", "GRUB2", "pacman"):
            self.assertIn(term, doc)

    def test_offline_ui_generalizes_distribution_labels(self):
        src = _paths.source_path("offline_ui.py").read_text(encoding="utf-8")
        self.assertIn("Distribution indicators", src)
        self.assertIn("distribution reference image", src)
        self.assertNotIn("Pop!_OS indicators", src)
        self.assertIn("dracut, mkinitcpio and GRUB2", src)


class TestAud030And040SystemdAndFfi(unittest.TestCase):
    def test_offline_service_hardening(self):
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(ROOT / "boot_rescue/offline_boot/hearthav-offline.service")
        svc = cfg["Service"]
        self.assertEqual(set(svc["CapabilityBoundingSet"].split()),
                         {"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER"})
        self.assertEqual(svc["ProtectSystem"], "strict")
        self.assertEqual(svc["ReadWritePaths"], "/var/lib/hearthav-offline -/boot/efi -/efi -/boot")
        for key in ("PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules",
                    "ProtectKernelLogs", "ProtectControlGroups", "RestrictNamespaces",
                    "RestrictSUIDSGID", "LockPersonality"):
            self.assertEqual(svc[key], "yes", key)
        self.assertEqual(svc["RestrictAddressFamilies"], "AF_UNIX")
        self.assertEqual(svc["SystemCallArchitectures"], "native")
        self.assertIn("@mount", svc["SystemCallFilter"])
        self.assertIn("@module", svc["SystemCallFilter"])

    def test_lsm_service_hardening(self):
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(ROOT / "system/hearthav-lsm@.service")
        svc = cfg["Service"]
        self.assertEqual(svc["ProtectSystem"], "strict")
        self.assertEqual(svc["ProtectHome"], "read-only")
        self.assertEqual(svc["PrivateDevices"], "yes")
        self.assertEqual(svc["ProtectControlGroups"], "yes")
        self.assertEqual(svc["LimitMEMLOCK"], "16M")

    def test_ffi_argtypes_restype_and_use_errno(self):
        self.assertEqual(notify.libc.inotify_init1.argtypes, (ctypes.c_int,))
        self.assertIs(notify.libc.inotify_init1.restype, ctypes.c_int)
        self.assertEqual(notify.libc.inotify_add_watch.argtypes, (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32))
        self.assertIs(notify.libc.inotify_add_watch.restype, ctypes.c_int)
        self.assertEqual(
            script_guest.LIBC.prctl.argtypes,
            (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong),
        )
        self.assertIs(script_guest.LIBC.prctl.restype, ctypes.c_int)
        for mod_name in ("setup_stage.py", "recovery.py", "notify.py", "script_guest.py", "managed.py"):
            src = _paths.source_path(mod_name).read_text(encoding="utf-8")
            self.assertIn("use_errno=True", src, mod_name)
            self.assertIn("argtypes", src, mod_name)
            self.assertIn("restype", src, mod_name)

    def test_managed_musl_sys_renameat2_fallback(self):
        for machine, expected_nr in (("x86_64", 316), ("aarch64", 276), ("riscv64", 276), ("ppc64le", 357)):
            class MuslLibc:
                def __init__(self):
                    self.syscall = Mock(return_value=0)

            fake = MuslLibc()
            with self.subTest(machine=machine), \
                    patch.object(managed.ctypes, "CDLL", return_value=fake), \
                    patch.object(managed.os, "uname", return_value=SimpleNamespace(machine=machine)):
                pub = managed._policy_publisher()
                pub(Path("/etc/hearthd.new"))
            fake.syscall.assert_called_once_with(
                expected_nr, -100, b"/etc/hearthd.new", -100, os.fsencode(managed.CONFIG), 1
            )
            self.assertEqual(
                fake.syscall.argtypes,
                (ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint),
            )
            self.assertIs(fake.syscall.restype, ctypes.c_long)

        # Unsupported architecture without libc.renameat2 fails closed with ENOSYS.
        with patch.object(managed.ctypes, "CDLL", return_value=SimpleNamespace(syscall=Mock())), \
                patch.object(managed.os, "uname", return_value=SimpleNamespace(machine="s390x")):
            with self.assertRaises(OSError) as ctx:
                managed._policy_publisher()
            self.assertEqual(ctx.exception.errno, errno.ENOSYS)


class TestAud016And041UmaskAndHonestCopy(unittest.TestCase):
    def test_harden_umask_tightens_world_write_and_preserves_strict(self):
        prev = os.umask(0o000)
        try:
            setup_desktop._harden_umask()
            after = os.umask(0o077)
            self.assertEqual(after, 0o022)
            setup_desktop._harden_umask()
            still_strict = os.umask(prev)
            self.assertEqual(still_strict, 0o077)
        finally:
            os.umask(prev)

    def test_immune_heal_ui_copy_describes_live_containment_and_cli_controls(self):
        desktop_src = (
            _paths.source_path("desktop.py").read_text(encoding="utf-8")
            + "\n"
            + _paths.source_path("desktop_widgets.py").read_text(encoding="utf-8")
        )
        setup_ui_src = _paths.source_path("setup_ui.py").read_text(encoding="utf-8")
        setup_src = (
            _paths.source_path("setup_desktop.py").read_text(encoding="utf-8")
            + "\n"
            + _paths.source_path("setup_plan.py").read_text(encoding="utf-8")
        )
        for source in (desktop_src, setup_ui_src, setup_src):
            # Require the complete warning in one displayed string. Python
            # joins adjacent string literals across source lines.
            warnings = [node.value for node in ast.walk(ast.parse(source))
                        if isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and "hearthav immune status" in node.value]
            self.assertTrue(any("Unsaved work can be lost" in text and "stop processes" in text
                                and "restore selected documents" in text for text in warnings))
            self.assertNotIn("not active in the", source)
        self.assertIn("behavioral containment", desktop_src)
        self.assertIn("behavioral containment", setup_ui_src)
        self.assertIn("reversible process containment", setup_src)


class TestAud042MultiDistroPolish(unittest.TestCase):
    def test_freshclam_status_accepts_extended_states_and_opensuse_probe(self):
        suse_reply = (
            "Id=freshclam.service\nLoadState=loaded\nUnitFileState=enabled-runtime\nActiveState=active\n\n"
            "Id=freshclam.timer\nLoadState=loaded\nUnitFileState=indirect\nActiveState=inactive\n"
        )
        not_found = "\n\n".join(
            f"Id={u}\nLoadState=not-found\nUnitFileState=\nActiveState=inactive"
            for u in freshclam_status.UNITS
        )
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if freshclam_status.SUSE_UPDATER in cmd:
                return Mock(returncode=0, stdout=suse_reply)
            return Mock(returncode=0, stdout=not_found)

        with patch.object(freshclam_status.platform, "freedesktop_os_release",
                          return_value={"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse"}), \
                patch.object(freshclam_status.subprocess, "run", side_effect=fake_run):
            states = freshclam_status.read_units()
        self.assertEqual(len(calls), 2)
        self.assertTrue(states[freshclam_status.UPDATER].enabled)
        self.assertTrue(states[freshclam_status.UPDATER].active)
        self.assertTrue(states[freshclam_status.UPDATER].available)
        self.assertTrue(states[freshclam_status.TIMER].available)
        self.assertFalse(states[freshclam_status.TIMER].enabled)

    def test_el9_family_and_dnf_unified_elfutils_libelf(self):
        for info in (
            {"ID": "rhel", "VERSION_ID": "9.4"},
            {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.5"},
            {"ID": "almalinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.4"},
        ):
            self.assertEqual(setup_desktop.family(info), "dnf-el9")
        for kind in ("dnf", "dnf-el9", "dnf-el10"):
            self.assertIn("elfutils-libelf", setup_desktop.UNIFIED_PACKAGES[kind])

    def test_install_sh_and_build_setup_probe_python_versions(self):
        install_sh = (ROOT / "install.sh").read_text(encoding="utf-8")
        build_setup = (ROOT / "packaging/build-setup.py").read_text(encoding="utf-8")
        for text in (install_sh, build_setup):
            for candidate in ("/usr/bin/python3", "/usr/bin/python3.13", "/usr/bin/python3.12",
                              "/usr/bin/python3.11", "/usr/bin/python3.10"):
                self.assertIn(candidate, text)
            self.assertIn("(3, 10)", text)
            self.assertIn('[ "$uid" = "0" ]', text)
        self.assertIn("sys.executable", build_setup)

    def test_bash_gnome_esm_versions(self):
        for ver, expected in (
            (42, ["42"]),
            (44, ["44"]),
            (45, ["45", "46", "47", "48", "49"]),
            (47, ["45", "46", "47", "48", "49"]),
            (50, ["45", "46", "47", "48", "49", "50"]),
        ):
            buf = io.BytesIO()
            bash_gnome.bundle(buf, ver, True)
            with zipfile.ZipFile(buf) as zf:
                meta = json.loads(zf.read("metadata.json"))
            self.assertEqual(meta["shell-version"], expected)

    def test_web_md_documents_lib64_and_sandboxed_firefox(self):
        doc = (ROOT / "docs/guides/WEB.md").read_text(encoding="utf-8")
        self.assertIn("/usr/lib64/mozilla/native-messaging-hosts/", doc)
        self.assertIn("Snap", doc)
        self.assertIn("Flatpak", doc)
        self.assertIn("org.freedesktop.portal.WebExtensions", doc)

    def test_bash_gnome_remove_cleans_preview_and_rejects_foreign(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            ext_dir = home / ".local/share/gnome-shell/extensions" / bash_gnome.UUID
            ext_dir.mkdir(parents=True, mode=0o700)
            buf = io.BytesIO()
            bash_gnome.bundle(buf, 46, True)
            with zipfile.ZipFile(buf) as zf:
                for name in ("extension.js", "metadata.json"):
                    p = ext_dir / name
                    p.write_bytes(zf.read(name))
                    p.chmod(0o600)
            with patch.object(Path, "home", return_value=home), \
                 patch.object(bash_gnome, "directory", return_value=ext_dir), \
                 patch.object(bash_gnome, "_disable", return_value=True) as disable_mock:
                self.assertTrue(bash_gnome.remove(preview=True))
                disable_mock.assert_called_once()
                self.assertFalse(ext_dir.exists())
                # Second call is a safe no-op
                self.assertFalse(bash_gnome.remove(preview=True))

            # Foreign extra file inside extension directory must be rejected fail-closed
            ext_dir.mkdir(parents=True, mode=0o700)
            (ext_dir / "foreign.txt").write_text("keep", encoding="utf-8")
            with patch.object(Path, "home", return_value=home), \
                 patch.object(bash_gnome, "directory", return_value=ext_dir):
                with self.assertRaises(ValueError):
                    bash_gnome.remove(preview=True)
                self.assertTrue((ext_dir / "foreign.txt").exists())

    def test_uninstall_sh_probes_python_and_supports_guided_desktop_removal(self):
        uninstall_sh = (ROOT / "uninstall.sh").read_text(encoding="utf-8")
        self.assertIn("find_python", uninstall_sh)
        self.assertIn(".local/share/hearthav-desktop/.desktop-install", uninstall_sh)
        self.assertIn("setup_desktop.py", uninstall_sh)
        self.assertIn("--remove", uninstall_sh)
        self.assertIn("installer.py", uninstall_sh)
        res = subprocess.run(["/bin/sh", "-n", str(ROOT / "uninstall.sh")], capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
