# SPDX-License-Identifier: GPL-2.0-only
"""System-package transitions with disposable homes and simulated OS calls."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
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

    def test_orbit_only_after_a_new_system_install_passes_health_checks(self):
        self.os_run.return_value.returncode = 0
        ready = dict(healthy=True, unit_checks_pending=False, manifest="fixture")
        with patch.object(installer.time, "sleep"), patch.object(guard, "health") as health, \
                patch.object(installer.voices, "play") as play:
            health.return_value = dict(ready, unit_checks_pending=True)
            with self.assertRaisesRegex(ValueError, "Health checks"):
                self.install()
            play.assert_not_called()

            health.return_value = ready
            self.install()
            play.assert_called_once_with("install-ready")
            play.reset_mock()
            installer.version_of.return_value = "4.1.0~rc2~dev6.4"
            self.install()
            play.assert_not_called()

    def test_provision_after_package_and_before_activation(self):
        def stage(_):
            self.assertFalse(self.decoys())

        def activate(*_):
            self.assertFalse(self.decoys())
            installer.restart_monitor(self.monitor, self.home)
            self.admin.assert_called_once_with("systemctl", "restart", installer.GUARD, self.monitor)
            self.assertEqual(len(self.decoys()), 3)
            manifest = deception._load_manifest(self.state, deception._stored_key(self.state))
            self.assertEqual(Path(manifest["unix_socket"]).parent, self.state)
            raise ValueError("stop before live health check")

        installer.staged_install.side_effect = stage
        installer.activate.side_effect = activate
        with self.assertRaisesRegex(ValueError, "stop before"):
            self.install()

    def test_foreground_monitor_blocks_package_changes_before_authorization(self):
        deception.provision(self.home, self.state)
        with (self.state/"monitor.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ValueError, "foreground"):
                self.install()
            self.os_run.assert_not_called()
            installer.staged_install.assert_not_called()
            with patch.object(installer, "run", return_value="inactive"), self.assertRaisesRegex(ValueError, "foreground"):
                installer.restart_monitor(self.monitor, self.home)
            self.admin.assert_not_called()

    def test_busy_monitor_releases_inventory_before_boot_migration(self):
        deception.provision(self.home, self.state)
        notify = Mock()
        with (self.state/"monitor.lock").open("ab") as lock, patch.object(installer, "run", return_value="active"):
            fcntl.flock(lock, fcntl.LOCK_EX)
            mgr = deception.DeceptionManager(notify, home=self.home, state_dir=self.state, active_sockets=False)
            self.addCleanup(mgr.close)

            def service(_, action, *units):
                if action == "stop":
                    mgr._poll_inotify(100)
                    notify.assert_not_called()
                    mgr.close()
                    fcntl.flock(lock, fcntl.LOCK_UN)
                else:
                    self.assertFalse(deception.inventory_busy(self.state))
                    saved = deception._load_manifest(self.state, mgr.key)
                    self.assertEqual(Path(saved["unix_socket"]).parent, self.state)

            self.admin.side_effect = service
            installer.restart_monitor(self.monitor, self.home)
        self.assertEqual(self.admin.call_args_list, [call("systemctl", "stop", self.monitor),
                                                     call("systemctl", "restart", installer.GUARD, self.monitor)])

    def test_failed_stop_and_busy_retry_still_request_service_restart(self):
        original = deception.provision(self.home, self.state)
        with (self.state/"monitor.lock").open("ab") as lock, patch.object(installer, "run", return_value="active"):
            fcntl.flock(lock, fcntl.LOCK_EX)
            for error in (subprocess.CalledProcessError(1, ["fixture"]), None):
                self.admin.reset_mock()
                self.admin.side_effect = (error, None)
                with self.subTest(error=error), self.assertRaises(type(error) if error else deception.MonitorActive):
                    installer.restart_monitor(self.monitor, self.home)
                self.assertEqual(self.admin.call_args_list, [call("systemctl", "stop", self.monitor),
                                                             call("systemctl", "restart", installer.GUARD, self.monitor)])
        self.assertEqual(deception._load_manifest(self.state, deception._stored_key(self.state)), original)

    def test_publication_error_during_busy_upgrade_preserves_inventory_and_reports_gap(self):
        original = deception.provision(self.home, self.state)
        with (self.state/"monitor.lock").open("ab") as lock, patch.object(installer, "run", return_value="active"), \
                patch.object(deception.deception_decoys, "_save_manifest", side_effect=OSError("temporary failure")):
            fcntl.flock(lock, fcntl.LOCK_EX)

            def service(_, action, *units):
                if action == "stop":
                    fcntl.flock(lock, fcntl.LOCK_UN)

            self.admin.side_effect = service
            installer.restart_monitor(self.monitor, self.home)
        installer.receipt.assert_called_once_with("decoys_incomplete")
        self.assertEqual(self.admin.call_args_list[-1], call("systemctl", "restart", installer.GUARD, self.monitor))
        self.assertEqual(deception._load_manifest(self.state, deception._stored_key(self.state)), original)
        self.assertEqual(len(self.decoys()), 3)

    def test_boot_endpoint_migration_preserves_prior_files_on_failure(self):
        original = deception.provision(self.home, self.state)
        self.assertEqual(Path(original["unix_socket"]).parent, self.home/".cache")
        previous = {path: path.read_bytes() for path in self.decoys()}
        key = deception._stored_key(self.state)
        with patch.object(deception.deception_decoys, "_save_manifest", side_effect=OSError("failed")), self.assertRaises(OSError):
            deception.provision(self.home, self.state, boot_service=True)
        self.assertEqual(deception._load_manifest(self.state, key), original)
        self.assertEqual({path: path.read_bytes() for path in self.decoys()}, previous)
        with patch.object(deception.deception_decoys, "_create_exclusive", return_value=None):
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

        with patch.object(deception.deception_decoys, "_save_manifest", side_effect=publish):
            updated = deception.provision(self.home, self.state, boot_service=True)
        self.assertEqual(Path(updated["unix_socket"]).parent, self.state)
        self.assertEqual(deception.cleanup(self.state), 3)
        self.assertEqual(config.read_bytes(), b"personal file")

    def test_boot_monitor_attempts_only_the_permitted_unix_listener(self):
        manifest = deception.provision(self.home, self.state, boot_service=True)
        endpoint = Path(manifest["unix_socket"])
        tcp = Mock()
        tcp.getsockname.return_value = ("127.0.0.1", int(manifest["tcp_port"]))
        unix = Mock()
        unix.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)

        real_socket = deception.socket.socket

        def make_sock(family, stype, *a, **kw):
            if family == deception.socket.AF_INET:
                raise PermissionError(1, "AF_INET restricted")
            if (stype & deception.socket.SOCK_SEQPACKET) == deception.socket.SOCK_SEQPACKET:
                return real_socket(family, stype, *a, **kw)
            return unix

        with patch.dict(os.environ, HEARTHAV_BOOT="1"), patch.object(
                deception.socket, "socket", side_effect=make_sock) as create, patch.object(
                deception, "_socket_identity", return_value=(1, 2, 3)):
            manager = deception.DeceptionManager(Mock(), home=self.home, state_dir=self.state)
            try:
                self.assertGreaterEqual(create.call_count, 2)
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

        real_socket = deception.socket.socket

        def make_sock(family, stype, *a, **kw):
            if family == deception.socket.AF_INET:
                raise PermissionError(1, "AF_INET restricted")
            if (stype & deception.socket.SOCK_SEQPACKET) == deception.socket.SOCK_SEQPACKET:
                return real_socket(family, stype, *a, **kw)
            return unix

        with patch.dict(os.environ, HEARTHAV_BOOT="1"), patch.object(
                deception.socket, "socket", side_effect=make_sock), patch.object(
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

    def test_quiesce_stops_active_guard_and_monitor_before_dpkg_and_restores_on_failure(self):
        states = {installer.GUARD: "active", self.monitor: "active"}
        with patch.object(installer, "run", side_effect=lambda *a, **kw: states.get(a[-1], "inactive")):
            stopped = installer.quiesce_services(self.monitor, "4.1.0~rc2~dev6.4")
        self.assertEqual(stopped, [installer.GUARD, self.monitor])
        self.admin.assert_called_once_with("systemctl", "stop", installer.GUARD, self.monitor)

        # Fresh install (installed=None) performs no stop calls.
        self.admin.reset_mock()
        self.assertEqual(installer.quiesce_services(self.monitor, None), [])
        self.admin.assert_not_called()

        # On staged_install failure during upgrade, stopped services are restarted.
        self.admin.reset_mock()
        installer.version_of.return_value = "4.1.0~rc2~dev6.4"
        installer.staged_install.side_effect = subprocess.CalledProcessError(1, ["dpkg"])
        with patch.object(installer, "quiesce_services", return_value=[installer.GUARD, self.monitor]), \
                self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.admin.assert_called_with("systemctl", "start", installer.GUARD, self.monitor)


class HardeningLifecycle(unittest.TestCase):
    def test_debian13_freshclam_once_timer_allowed_without_competing_daemon(self):
        import freshclam_status as updates
        timer_only = {
            updates.UPDATER: updates.Unit(False, False, available=True),
            updates.TIMER: updates.Unit(True, True, available=True),
            updates.ONCE: updates.Unit(False, False, available=True),
        }
        with patch.object(installer, "read_units", return_value=timer_only):
            self.assertEqual(installer.check_update_schedule(), "timer")
        with patch.object(installer, "read_units", return_value=timer_only), \
                patch.object(installer, "check_units") as check_units, \
                patch.object(installer, "admin") as admin_mock, \
                patch.object(installer, "receipt") as receipt_mock, \
                patch.object(installer, "run", return_value="active"), \
                patch.object(guard, "definitions", return_value=[]):
            installer.prepare_definitions()
        check_units.assert_called_once_with(None, updater=updates.TIMER)
        admin_mock.assert_called_once_with("systemctl", "enable", "--now", updates.TIMER)
        receipt_mock.assert_called_once_with("definitions_present")

    def test_guard_dynamic_python_tag_authorized_rebuild_and_unprivileged_restricted_paths(self):
        # 1. Dynamic CPython bytecode tag matches active interpreter (not hardcoded cpython-310).
        expected_tag = sys.implementation.cache_tag or f"cpython-{sys.version_info.major}{sys.version_info.minor}"
        self.assertEqual(guard._PY_TAG, expected_tag)
        self.assertEqual(guard._PY_VERSION, f"{sys.version_info.major}.{sys.version_info.minor}")

        # 2. Authorized same-version rebuild transition clears manifest_drift while rejecting bad records.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trans = root / guard.PKG_TRANSITION
            trans.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            trans.parent.chmod(0o755)
            before, after = "a" * 64, "b" * 64
            now = int(installer.time.clock_gettime(installer.time.CLOCK_BOOTTIME))
            trans.write_text(f"{before} {after} {now} {now + 120}\n")
            trans.chmod(0o644)
            self.assertTrue(guard.approved_package_transition(before, after, root, os.getuid()))
            self.assertFalse(guard.approved_package_transition(after, before, root, os.getuid()))
            # Expired window rejected
            trans.write_text(f"{before} {after} 1 2\n")
            self.assertFalse(guard.approved_package_transition(before, after, root, os.getuid()))
            # Valid transition lets advance() enroll new manifest without manifest_drift
            trans.write_text(f"{before} {after} {now} {now + 120}\n")
            prev = {"version": guard.RELEASE, "manifest": before, "problems": [], "failures": [],
                    "snapshot": {"entries": {}, "gaps": []}}
            with patch.object(guard, "verify", return_value={"ok": True, "manifest": after, "failures": []}), \
                    patch.object(guard, "verify_core", return_value={"manifest": None, "failures": []}), \
                    patch.object(guard, "report"):
                insp = guard.inspect_packages(prev, root, os.getuid())
                self.assertTrue(insp["manifest_approved"])
                state, public = guard.advance(prev, insp, [], {"entries": {}, "gaps": []}, 100)
            self.assertTrue(public["healthy"])
            self.assertNotIn("manifest_drift", public["problems"])
            self.assertEqual(state["manifest"], after)

        # 3. Unprivileged PermissionError on root-only 0600/0700 watch/boot files is tracked as restricted.
        if os.geteuid() != 0:
            import stat as _stat
            fake_root_dir = Mock(st_mode=_stat.S_IFDIR | 0o750, st_uid=0, st_gid=0)
            fake_root_file = Mock(st_mode=_stat.S_IFREG | 0o440, st_uid=0, st_gid=0, st_nlink=1)
            fake_boot_file = Mock(st_mode=_stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1)
            fake_user_file = Mock(st_mode=_stat.S_IFREG | 0o600, st_uid=os.getuid(), st_gid=os.getgid(), st_nlink=1)
            self.assertTrue(guard._is_expected_restricted_watch("etc/sudoers.d", fake_root_dir))
            self.assertTrue(guard._is_expected_restricted_watch("etc/sudoers", fake_root_file))
            self.assertTrue(guard._is_expected_restricted_watch("etc/polkit-1/rules.d", fake_root_dir))
            self.assertFalse(guard._is_expected_restricted_watch("etc/cron.d", fake_root_dir))
            self.assertFalse(guard._is_expected_restricted_watch("etc/sudoers", fake_user_file))
            self.assertTrue(guard._is_expected_restricted_system_file("boot/vmlinuz-6.12", fake_boot_file, 0))
            self.assertFalse(guard._is_expected_restricted_system_file("boot/vmlinuz-6.12", fake_user_file, 0))
            self.assertFalse(guard._is_expected_restricted_system_file("usr/bin/sudo", fake_boot_file, 0))
