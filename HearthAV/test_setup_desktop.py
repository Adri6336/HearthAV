# SPDX-License-Identifier: GPL-2.0-only
"""Offline installer checks. Never contact a service, package manager or registry."""
import argparse
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import setup_desktop as setup
import setup_core as core
import steam

IMAGE = "sha256:" + "e" * 64


class Plans(unittest.TestCase):
    def test_distribution_routing(self):
        for name, like, expected in (("steamos", "arch", "steam"), ("steamos", "debian", "steam"),
                                     ("ubuntu", "debian", "apt"), ("debian", "", "apt"),
                                     ("fedora", "", "dnf"), ("pop", "ubuntu debian", "apt"),
                                     ("derivative", "fedora", "dnf")):
            with self.subTest(name=name):
                self.assertEqual(setup.family({"ID": name, "ID_LIKE": like}), expected)
        for info, atomic in (({"ID": "other"}, False), ({"ID": "fedora"}, True),
                             ({"ID": "fedora", "VARIANT_ID": "silverblue"}, False)):
            with self.assertRaises(ValueError):
                setup.family(info, atomic)

    def test_manager_actions_are_fixed_and_only_for_missing_packages(self):
        with patch.object(setup, "service", return_value=False), patch.object(
                setup, "missing", side_effect=[["libclamav-dev"], ["clamav-devel"]]):
            apt = setup.native_plan("apt")[1]
            dnf = setup.native_plan("dnf")[1]
        self.assertEqual(apt[0], ["/usr/bin/apt-get", "update"])
        self.assertEqual(apt[1], ["/usr/bin/apt-get", "-y", "--no-remove", "install", "libclamav-dev"])
        self.assertEqual(dnf[0], ["/usr/bin/dnf", "-y", "install", "clamav-devel"])
        for plan in (apt, dnf):
            self.assertEqual(plan[-1], [setup.SYSTEMCTL, "enable", "--now", setup.UPDATER])
        with patch.object(setup, "missing", return_value=[]), patch.object(
                setup, "service", side_effect=lambda q, unit: unit == setup.UPDATER):
            self.assertEqual(setup.native_plan("dnf"), ([], []))

    def test_debian_package_enables_competing_boot_jobs(self):
        guide = Mock(ui=True)
        with patch.object(setup, "service", return_value=True), patch.object(
                setup.guard, "definitions", return_value=[]), patch.object(setup, "run") as run:
            setup.prepare_native(guide, [["/usr/bin/apt-get", "install", "clamav-freshclam"],
                                         [setup.SYSTEMCTL, "enable", "--now", setup.UPDATER]])
        self.assertEqual([call.args[0][1:] for call in run.call_args_list[1:]], [
            [setup.SYSTEMCTL, "disable", "--now", setup.TIMER, setup.ONCE],
            [setup.SYSTEMCTL, "start", setup.UPDATER]])

    def test_fedora_uses_clamav_dependency_for_openssl(self):
        self.assertIn("clamav-devel", setup.PACKAGES["dnf"])
        self.assertNotIn("openssl-devel", setup.PACKAGES["dnf"])

    def test_no_competing_updater(self):
        with patch.object(setup, "missing", return_value=[]), patch.object(
                setup, "service", side_effect=lambda q, unit: unit == setup.TIMER):
            with patch.object(setup.guard, "definitions", return_value=[]):
                self.assertEqual(setup.native_plan("apt")[1], [])
                setup.prepare_native(Mock(), [])
            with patch.object(setup.guard, "definitions", return_value=["daily_database_age"]), \
                    self.assertRaisesRegex(ValueError, "scheduled"):
                setup.native_plan("apt")

    def test_steam_app_has_no_network_and_updater_has_no_home(self):
        with patch.dict(os.environ, {"WAYLAND_DISPLAY": "", "DISPLAY": ":1", "XAUTHORITY": "/missing"}):
            gui = steam.run(IMAGE, "hearthav", "gui", app=Path("/test"), database=steam.DATABASE, display=True)
        self.assertIn("--network=none", gui)
        self.assertIn("--userns=keep-id", gui)
        self.assertIn("--cap-drop=all", gui)
        self.assertIn(f"{steam.DATABASE}:/var/lib/clamav:ro", gui)
        self.assertIn(f"{Path.home()}:{Path.home()}:rw", gui)
        update = steam.updater(IMAGE)
        self.assertEqual(update.count("-v"), 1)
        self.assertIn(f"{steam.DATABASE}:/var/lib/clamav:rw", update)
        self.assertNotIn("--network=none", update)
        with self.assertRaises(ValueError):
            steam.updater("--privileged")


class Install(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name) / "Test User"
        self.home.mkdir(mode=0o700)
        self.app = self.home/".local/share/hearthav-desktop"
        self.entry = self.app.parent/"applications/hearthav-desktop.desktop"
        self.guide = Mock(ui=None)
        self.args = argparse.Namespace(check=False, remove=False)
        for context in (patch.dict(os.environ, HOME=str(self.home)),
                        patch.multiple(setup, APP=self.app, SHORTCUT=self.entry),
                        patch.object(steam, "DATABASE", self.app.parent/"hearthav-definitions"),
                        patch.object(setup, "preflight", return_value=("apt", "Test Linux")),
                        patch.object(setup, "current_options", return_value=setup.Options()),
                        patch.object(setup, "supported", return_value=False),
                        patch.object(setup, "native_plan", return_value=([], [])),
                        patch.object(setup, "service", return_value=True),
                        patch.object(setup.guard, "definitions", return_value=[]),
                        patch.object(setup.subprocess, "run", side_effect=AssertionError("Unexpected process"))):
            context.start()
            self.addCleanup(context.stop)

    def test_cancel_and_check_do_not_write_files(self):
        self.guide.message.return_value = False
        setup.main(self.guide, self.args)
        self.assertEqual(list(self.home.iterdir()), [])
        self.args.check = True
        with redirect_stdout(io.StringIO()) as out:
            setup.main(self.guide, self.args)
        self.assertIn(setup.guard.RELEASE, out.getvalue())
        self.assertIn("No changes made", out.getvalue())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_unified_recommended_and_existing_choices_preserved(self):
        setup.supported.return_value = True
        self.guide.wizard = True
        with patch.object(setup, "install") as install:
            setup.main(self.guide, self.args)
            self.assertEqual(install.call_args.args[-1], setup.Options(True, True))
            setup.native_plan.assert_called_with("apt", True)
            with patch.object(setup, "existing", return_value=True):
                setup.main(self.guide, self.args)
                self.assertEqual(install.call_args.args[-1], setup.Options())
            self.args.scanner_only = True
            setup.main(self.guide, self.args)
            self.assertEqual(install.call_args.args[-1], setup.Options())

    def test_failed_core_activation_restores_app_and_user_service(self):
        with patch.object(setup, "run"):
            setup.main(self.guide, self.args)
        (self.app/"desktop.py").write_text("old version")
        setup.supported.return_value = True
        self.args.unified = True
        with patch.object(setup, "run"), patch.object(setup, "watch") as watch, patch.object(
                setup, "admin_core", side_effect=ValueError("declined")):
            def toggle(value):
                path = setup.unit_path()
                if value:
                    path.parent.mkdir(parents=True)
                    path.write_text(setup.WATCH)
                else:
                    path.unlink()
            watch.side_effect = toggle
            with self.assertRaisesRegex(ValueError, "declined"):
                setup.main(self.guide, self.args)
        self.assertFalse(setup.unit_path().exists())
        self.assertEqual((self.app/"desktop.py").read_text(), "old version")
        self.assertTrue(setup.existing())

    def test_desktop_permissions_and_icon(self):
        folder = self.home/"Desktop"
        folder.mkdir()
        folder.chmod(0o775)
        with patch.object(setup, "personal_group", return_value=False), self.assertRaises(ValueError):
            setup.check_folder(folder)
        with patch.object(setup, "personal_group", return_value=True):
            setup.change_icon(True, False)
            self.assertEqual(setup.desktop_path().read_text(), setup.shortcut(False))
            setup.change_icon(False, False)
            folder.chmod(0o777)
            with self.assertRaises(ValueError):
                setup.check_folder(folder)

    def test_launchers_and_rollback_preserve_private_data(self):
        private = self.home/".local/state/hearthav-desktop/quarantine"
        private.mkdir(parents=True)
        (private/"fixture").write_text("keep")
        with patch.object(setup, "run") as run:
            setup.main(self.guide, self.args)
            self.assertEqual(run.call_count, 2)
            self.assertIn("scanner.test_engine(require_current=True)", run.call_args.args[0][-2])
        self.assertTrue(setup.existing())
        self.assertIn(f'Exec="{self.app}/hearthav" gui', self.entry.read_text())
        self.assertTrue(os.access(self.app/"hearthav", os.X_OK))
        (self.app/"desktop.py").write_text("original")
        with patch.object(setup, "run", side_effect=[None, ValueError("scanner failed")]):
            with self.assertRaisesRegex(ValueError, "scanner failed"):
                setup.main(self.guide, self.args)
        self.assertEqual((self.app/"desktop.py").read_text(), "original")
        with patch.object(setup, "run"), patch.object(Path, "replace", side_effect=OSError("shortcut error")):
            with self.assertRaisesRegex(OSError, "shortcut error"):
                setup.main(self.guide, self.args)
        self.assertEqual((self.app/"desktop.py").read_text(), "original")
        self.args.remove = True
        setup.main(self.guide, self.args)
        self.assertFalse(self.entry.exists() or self.app.exists())
        self.assertEqual((private/"fixture").read_text(), "keep")

    def test_steam_uses_only_rootless_podman(self):
        def build(command, *args, **kw):
            self.assertEqual(command[0], "/usr/bin/podman")
            if command[1] == "build":
                target = command[command.index("--iidfile")+1]
                target.write_text(IMAGE)
                self.assertEqual([p.name for p in command[-1].iterdir()], ["Containerfile"])
                self.assertIn("FROM docker.io/library/debian:trixie-slim", (command[-1]/"Containerfile").read_text())
        setup.preflight.return_value = ("steam", "SteamOS")
        with patch.object(setup, "run", side_effect=build) as run:
            setup.main(self.guide, self.args)
            self.assertEqual(run.call_count, 4)
        setup.native_plan.assert_not_called()
        setup.service.assert_not_called()
        self.assertIn("steam.py", self.entry.read_text())
        self.assertTrue(setup.existing())

    def test_never_replace_or_remove_unrecognized_files(self):
        self.app.mkdir(parents=True)
        self.args.remove = True
        other = self.app/"other"
        other.write_text("unrelated")
        (self.app/setup.MARKER).write_text(setup.STAMP)
        with self.assertRaises(ValueError):
            setup.main(self.guide, self.args)
        self.assertTrue(other.exists())

    def test_symlinked_output_or_shortcut_is_rejected(self):
        self.entry.parent.mkdir(parents=True)
        self.entry.symlink_to(self.home/"missing")
        with self.assertRaises(ValueError):
            setup.existing()
        self.entry.unlink()
        self.app.symlink_to(self.home)
        with self.assertRaises(ValueError):
            setup.existing()


class Bundle(unittest.TestCase):
    def test_core_is_pinned_to_fixed_paths_sizes_and_hashes(self):
        parts = [str(i).encode() for i in range(len(core.FILES))]
        pins = [(len(data), core.digest(data)) for data in parts]
        blob = b"".join(parts)
        self.assertEqual(core.decode(io.BytesIO(blob), pins), dict(zip(core.FILES, parts)))
        for damaged in (blob[:-1], blob+b"x", b"x"+blob[1:]):
            with self.assertRaises(ValueError):
                core.decode(io.BytesIO(damaged), pins)

    def test_receipt_binds_account_settings_and_code(self):
        files = {path: b"fixture" for path in (*core.FILES, *core.SETTINGS)}
        receipt = core.receipt(files, 1000)
        self.assertNotEqual(core.receipt(files, 1001), receipt)
        for path in files:
            self.assertNotEqual(core.receipt({**files, path: b"changed"}, 1000), receipt)

    def test_foreign_firewall_is_never_selected(self):
        with patch.object(core.subprocess, "check_output", return_value=
                          b'{"nftables":[{"table":{"name":"avfw","family":"inet","handle":2}}]}'):
            with self.assertRaisesRegex(ValueError, "Unrecognized"):
                core.firewall_handle()

    def test_one_file_runs_from_any_folder_without_the_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp)/"HearthAV Setup.run"
            second = Path(tmp)/"second.run"
            for dest in (first, second):
                subprocess.run([sys.executable, "-IB", ROOT/"build-setup.py", dest], check=True, cwd="/")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            for cmd in ([first], ["/bin/sh", first]):
                result = subprocess.run([*cmd, "--help"], env={"HOME": tmp}, cwd="/",
                                        check=True, capture_output=True)
                self.assertIn(b"--check", result.stdout)
                self.assertIn(b"--remove", result.stdout)


if __name__ == "__main__":
    unittest.main()
