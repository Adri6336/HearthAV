# SPDX-License-Identifier: GPL-2.0-only
"""System-package transitions with disposable homes and simulated OS calls."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deception
import guard
import installer


class Migration(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.receipt = self.home/"etc/hearthd/desktop.json"
        context = patch.object(installer, "GUIDED_RECEIPT", self.receipt)
        context.start()
        self.addCleanup(context.stop)

    def test_guided_installation_must_be_resolved_first(self):
        for path in (self.home/".local/share/hearthav-desktop",
                     self.home/".config/systemd/user/hearthav-desktop.service",
                     self.home/".local/share/applications/hearthav-desktop.desktop", self.receipt):
            with self.subTest(component=path.name):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                with self.assertRaisesRegex(ValueError, "guided"):
                    installer.legacy_layout(self.home)
                path.unlink()
                path.symlink_to(self.home/"missing")
                with self.assertRaisesRegex(ValueError, "guided"):
                    installer.legacy_layout(self.home)
                path.unlink()
        installer.legacy_layout(self.home)

    def test_recheck_legacy_launcher_after_setup_delays(self):
        entry = self.home/".local/share/applications/hearthav.desktop"
        entry.parent.mkdir(parents=True)
        command = f"Exec={self.home}/.local/bin/hearthav gui\n"
        entry.write_text(command)
        layout = installer.legacy_layout(self.home)
        edited = command + "Name=My custom shortcut\n"
        entry.write_text(edited)
        with patch.object(installer, "session") as session:
            with self.assertRaisesRegex(ValueError, "changed"):
                installer.migrate(layout)
            session.assert_not_called()
            self.assertEqual(entry.read_text(), edited)
            installer.migrate(installer.legacy_layout(self.home))
            session.assert_called_once_with("daemon-reload")
        self.assertEqual(Path(str(entry)+".v1-disabled").read_text(), edited)
        self.assertFalse(entry.exists())


class SystemLifecycle(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        self.home = Path(directory.name)
        self.state = self.home/".local/state/hearthav"
        (self.home/"Documents").mkdir()
        self.monitor = "hearthav-monitor@test.service"
        self.os_run = Mock()
        self.session = Mock()
        self.admin = Mock()
        for context in (patch.dict(os.environ, HOME=str(self.home)), patch.object(sys, "argv", ["installer", "install"]),
                        patch.object(subprocess, "run", self.os_run), patch.object(guard, "SESSION", False),
                        patch.object(installer, "account", return_value=(self.home, self.monitor)),
                        patch.multiple(installer, session=self.session, admin=self.admin, check_gates_stopped=Mock(),
                                       version_of=Mock(return_value=None), inventory=Mock(), dependencies=Mock(),
                                       trusted_package=Mock(return_value=b"fixture"), legacy_layout=Mock(),
                                       state_folder=Mock(return_value=self.state), receipt=Mock(),
                                       prepare_definitions=Mock(), staged_install=Mock(), activate=Mock()),
                        patch("builtins.print")):
            context.start()
            self.addCleanup(context.stop)

    def install(self):
        # Model a systemd host without touching its services.
        original = Path.is_dir
        with patch.object(Path, "is_dir", new=lambda p: str(p) == "/run/systemd/system" or original(p)):
            installer.main()

    def decoys(self):
        return set(self.home.glob(".ssh/id_*")) | set(self.home.glob(".local/share/.sync-profile-*/credentials.conf")) \
            | set(self.home.glob("Documents/*.pdf"))

    def test_early_failure_never_provisions_decoys(self):
        for step in (self.os_run, installer.prepare_definitions, installer.staged_install):
            with self.subTest(step=step):
                step.side_effect = subprocess.CalledProcessError(1, ["mock"])
                with self.assertRaises(subprocess.CalledProcessError):
                    self.install()
                self.assertFalse(self.decoys())
                self.assertFalse((self.state/deception.STATE_FILE).exists())
                step.side_effect = None
        installer.activate.assert_not_called()

    def test_provision_after_package_and_before_activation(self):
        def stage(_):
            self.assertFalse(self.decoys())

        def activate(*_):
            self.assertEqual(len(self.decoys()), 3)
            manifest = deception._load_manifest(self.state, deception._stored_key(self.state))
            self.assertEqual(Path(manifest["unix_socket"]).parent, self.state)
            raise ValueError("stop before live health check")

        installer.staged_install.side_effect = stage
        installer.activate.side_effect = activate
        with self.assertRaisesRegex(ValueError, "stop before"):
            self.install()

    def test_boot_endpoint_migration_preserves_prior_files_on_failure(self):
        original = deception.provision(self.home, self.state)
        self.assertEqual(Path(original["unix_socket"]).parent, self.home/".cache")
        previous = {path: path.read_bytes() for path in self.decoys()}
        key = deception._stored_key(self.state)
        with patch.object(deception, "_save_manifest", side_effect=OSError("failed")), self.assertRaises(OSError):
            deception.provision(self.home, self.state, boot_service=True)
        self.assertEqual(deception._load_manifest(self.state, key), original)
        self.assertEqual({path: path.read_bytes() for path in self.decoys()}, previous)
        with patch.object(deception, "_create_exclusive", return_value=None):
            self.assertEqual(deception.provision(self.home, self.state, boot_service=True), original)
        updated = deception.provision(self.home, self.state, boot_service=True)
        self.assertEqual(Path(updated["unix_socket"]).parent, self.state)
        self.assertEqual(len(self.decoys()), 3)
        config, = self.decoys() - set(previous)
        self.assertIn(os.fsencode(updated["unix_socket"]), config.read_bytes())
        self.assertEqual(deception.provision(self.home, self.state, boot_service=True), updated)
        self.assertEqual(deception.cleanup(self.state), 3)

    def test_boot_endpoint_migration_preserves_independent_edits(self):
        original = deception.provision(self.home, self.state)
        config = Path(next(i["path"] for i in original["decoys"] if i["role"] == "config_cred"))
        save = deception._save_manifest

        def publish(*args):
            config.write_bytes(b"personal file")
            save(*args)

        with patch.object(deception, "_save_manifest", side_effect=publish):
            updated = deception.provision(self.home, self.state, boot_service=True)
        self.assertEqual(Path(updated["unix_socket"]).parent, self.state)
        self.assertEqual(deception.cleanup(self.state), 3)
        self.assertEqual(config.read_bytes(), b"personal file")

    def test_boot_monitor_attempts_only_the_permitted_unix_listener(self):
        manifest = deception.provision(self.home, self.state, boot_service=True)
        endpoint = Path(manifest["unix_socket"])
        unix = Mock()
        unix.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)
        with patch.dict(os.environ, HEARTHAV_BOOT="1"), patch.object(
                deception.socket, "socket", return_value=unix) as create, patch.object(
                deception, "_socket_identity", return_value=(1, 2, 3)):
            manager = deception.DeceptionManager(Mock(), home=self.home, state_dir=self.state)
            try:
                create.assert_called_once_with(deception.socket.AF_UNIX, deception.socket.SOCK_STREAM)
                unix.bind.assert_called_once_with(str(endpoint))
                status = manager.summary()
                self.assertEqual(status["listener_status"], {"tcp": "unsupported", "unix": "active"})
                self.assertEqual(status["active_listeners"], 1)
                self.assertEqual(status["requested_listeners"], 1)
                self.assertFalse(status["coverage_incomplete"])
                self.assertEqual(status["managed_decoys"], 3)
            finally:
                manager.close()
            self.assertFalse(endpoint.exists())
            create.side_effect = PermissionError("unavailable")
            manager = deception.DeceptionManager(Mock(), home=self.home, state_dir=self.state)
            self.addCleanup(manager.close)
            status = manager.summary()
            self.assertEqual(status["listener_status"], {"tcp": "unsupported", "unix": "unavailable"})
            self.assertEqual(status["active_listeners"], 0)
            self.assertEqual(status["requested_listeners"], 1)
            self.assertTrue(status["coverage_incomplete"])
            self.assertEqual(status["managed_decoys"], 3)

    def test_boot_listener_collision_preserves_config_when_home_is_read_only(self):
        manifest = deception.provision(self.home, self.state, boot_service=True)
        endpoint = Path(manifest["unix_socket"])
        endpoint.write_bytes(b"unrelated")
        unix = Mock()
        unix.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)
        with patch.dict(os.environ, HEARTHAV_BOOT="1"), patch.object(
                deception.socket, "socket", return_value=unix), patch.object(
                deception, "_socket_identity", return_value=(1, 2, 3)), patch.object(
                os, "pwrite", side_effect=PermissionError("read-only home")):
            for _ in range(2):
                manager = deception.DeceptionManager(Mock(), home=self.home, state_dir=self.state)
                try:
                    status = manager.summary()
                    self.assertTrue(status["coverage_incomplete"])
                    self.assertFalse(status["listener_config_current"])
                    self.assertEqual(status["active_listeners"], 1)
                finally:
                    manager.close()
                self.assertEqual(endpoint.read_bytes(), b"unrelated")
                self.assertEqual(deception._load_manifest(self.state, manager.key), manifest)
            endpoint.unlink()
            manager = deception.DeceptionManager(Mock(), home=self.home, state_dir=self.state)
            self.assertTrue(manager.summary()["listener_config_current"])
            self.assertFalse(manager.summary()["coverage_incomplete"])
            manager.close()

    def test_successful_uninstall_cleans_only_unchanged_installer_decoys(self):
        deception.provision(self.home, self.state)
        edited, = (self.home/"Documents").glob("*.pdf")
        edited.write_bytes(b"updated document")
        saved = self.state/"history.sqlite"
        saved.write_bytes(b"private history")
        self.admin.side_effect = ValueError("leave installed")
        with self.assertRaisesRegex(ValueError, "leave installed"):
            installer.remove(self.monitor, self.home)
        self.assertEqual(len(self.decoys()), 3)
        self.admin.side_effect = None
        installer.remove(self.monitor, self.home)
        self.session.assert_any_call("stop", installer.RELAY, "hearthav-bash-inspector.service")
        self.assertEqual(self.decoys(), {edited})
        self.assertEqual(edited.read_bytes(), b"updated document")
        self.assertEqual(saved.read_bytes(), b"private history")
        self.os_run.assert_not_called()
