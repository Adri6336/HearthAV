#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Lifecycle regressions with disposable home/state directories and mock sockets."""
from contextlib import nullcontext, redirect_stdout
import fcntl
import io
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import deception as d


class DecoySafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "home"
        self.state = Path(tmp.name) / "state"
        (self.home / "Documents").mkdir(parents=True)
        self.manifest = d.provision(self.home, self.state)
        self.config = Path(next(i["path"] for i in self.manifest["decoys"] if i["role"] == "config_cred"))
        self.socket_path = Path(self.manifest["unix_socket"])
        self.emit = Mock()

    def manager(self, *sockets):
        with patch.object(d.socket, "socket", side_effect=sockets):
            mgr = d.DeceptionManager(self.emit, home=self.home, state_dir=self.state, active_sockets=bool(sockets))
        self.addCleanup(mgr.close)
        return mgr

    def test_both_binds_denied_close_all_listeners(self):
        tcp, unix = Mock(), Mock()
        tcp.bind.side_effect = unix.bind.side_effect = PermissionError("denied")
        mgr = self.manager(tcp, unix)
        self.assertEqual(mgr.summary()["active_listeners"], 0)
        self.assertEqual(mgr.summary()["requested_listeners"], 2)
        self.assertEqual(mgr.summary()["listener_status"], {"tcp": "unavailable", "unix": "unavailable"})
        self.assertTrue(mgr.summary()["coverage_incomplete"])
        mgr.close()
        self.assertEqual(mgr.summary()["listener_status"], {"tcp": "disabled", "unix": "disabled"})
        tcp.close.assert_called_once_with()
        unix.close.assert_called_once_with()

    def test_failed_private_file_publication_preserves_state_and_cleans_temporary(self):
        target = self.state/d.STATE_FILE
        before = {p: p.read_bytes() for p in self.state.iterdir()}
        for operation in ("fchmod", "fsync", "replace"):
            with self.subTest(operation=operation), patch.object(d.os, operation, side_effect=OSError("fixture")), \
                    self.assertRaises(OSError):
                d._safe_write_private(target, b"new state")
            self.assertEqual({p: p.read_bytes() for p in self.state.iterdir()}, before)

        def replaced(source, destination, *, src_dir_fd=None, dst_dir_fd=None):
            src_path = self.state / source if src_dir_fd is not None else Path(source)
            src_path.unlink()
            src_path.write_bytes(b"independent file")
            raise OSError("simulated rename error")

        with patch.object(d.os, "replace", side_effect=replaced), self.assertRaises(OSError):
            d._safe_write_private(target, b"new state")
        replacement, = set(self.state.iterdir()) - before.keys()
        self.assertEqual(replacement.read_bytes(), b"independent file")
        self.assertEqual(target.read_bytes(), before[target])

    def test_short_decoy_write_discards_only_original_partial_bytes(self):
        path = self.home/"new"
        write = os.write
        with patch.object(d.os, "write", side_effect=lambda fd, data: write(fd, data[:2])), self.assertRaises(OSError):
            d._create_exclusive(self.home, path, b"fixture", 0o600)
        self.assertFalse(path.exists())

        def edit(fd, data):
            write(fd, b"user change")
            raise OSError("interrupted")

        with patch.object(d.os, "write", side_effect=edit), self.assertRaises(OSError):
            d._create_exclusive(self.home, path, b"fixture", 0o600)
        self.assertEqual(path.read_bytes(), b"user change")

    def test_failed_manifest_discards_only_untouched_new_files(self):
        home = self.home/"pending"
        state = self.state/"pending"
        (home/"Documents").mkdir(parents=True)
        created = set()

        def fail(_state, _key, manifest):
            paths = {item["role"]: Path(item["path"]) for item in manifest["decoys"]}
            paths["ssh_cred"].write_bytes(b"local edit")
            config = paths["config_cred"]
            replacement = config.with_suffix(".other")
            replacement.write_bytes(config.read_bytes())
            replacement.replace(config)
            raise OSError("fixture")

        with patch.object(d.deception_decoys, "_save_manifest", side_effect=fail), self.assertRaises(OSError):
            d.provision(home, state, created=created)
        self.assertEqual(created, set())
        key, = (home/".ssh").glob("id_*")
        self.assertEqual(key.read_bytes(), b"local edit")
        self.assertEqual(len(list(home.glob(".local/share/.sync-profile-*/credentials.conf"))), 1)
        self.assertEqual(list((home/"Documents").iterdir()), [])

    def test_failed_upgrade_keeps_previous_manifest_and_decoys(self):
        home = self.home/"upgrade"
        state = self.state/"upgrade"
        home.mkdir()
        initial = d.provision(home, state)
        paths = [Path(item["path"]) for item in initial["decoys"]] + [state/d.STATE_FILE]
        original = {p: (p.stat().st_ino, p.read_bytes()) for p in paths}
        (home/"Documents").mkdir()
        with patch.object(d.deception_decoys, "_save_manifest", side_effect=OSError("full")), self.assertRaises(OSError):
            d.provision(home, state)
        self.assertEqual(list((home/"Documents").iterdir()), [])
        self.assertEqual({p: (p.stat().st_ino, p.read_bytes()) for p in paths}, original)
        self.assertEqual(len(d.provision(home, state)["decoys"]), 3)

    def test_failure_creating_second_decoy_rolls_back_the_first(self):
        home = self.home/"partial"
        state = self.state/"partial"
        home.mkdir()
        create = d._create_exclusive

        def fail_after_first(base, path, content, mode):
            if path.name == "credentials.conf":
                raise OSError("incomplete")
            return create(base, path, content, mode)

        with patch.object(d.deception_decoys, "_create_exclusive", side_effect=fail_after_first), self.assertRaises(OSError):
            d.provision(home, state)
        self.assertFalse(list((home/".ssh").glob("id_*")))
        self.assertFalse((state/d.STATE_FILE).exists())

    def test_private_file_type_is_checked_before_read_open(self):
        special = self.state/"fixture"
        os.mkfifo(special, 0o600)
        real_open = os.open

        def checked_open(path, flags, *args, **kwargs):
            if Path(path) == special:
                self.assertTrue(flags & os.O_PATH)
            return real_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=checked_open), self.assertRaises(ValueError):
            d._safe_read_private(special)

    def test_bad_existing_state_is_preserved_for_review(self):
        for issue in ("missing key", "short key", "changed key", "malformed state"):
            with self.subTest(issue=issue):
                home = self.home/issue
                state = self.state/issue
                home.mkdir()
                d.provision(home, state)
                key = state/d.KEY_FILE
                if issue == "missing key":
                    key.unlink()
                elif issue == "short key":
                    key.write_bytes(b"short")
                elif issue == "changed key":
                    key.write_bytes(b"0"*32)
                else:
                    (state/d.STATE_FILE).write_bytes(b"incomplete")
                before = {p: p.read_bytes() for p in state.iterdir()}
                with self.assertRaises(ValueError):
                    d.provision(home, state)
                saved = home/"retired"
                saved.write_bytes(b"inert")
                with self.assertRaises(ValueError):
                    d.retire_credential(saved, state)
                self.assertEqual(d.cleanup(state), 0)
                self.assertEqual({p: p.read_bytes() for p in state.iterdir()}, before)
                self.assertEqual(len(list((home/".ssh").glob("id_*"))), 1)

    def test_repeated_provision_does_not_republish_unchanged_state(self):
        with patch.object(d, "_safe_write_private", side_effect=AssertionError("redundant write")):
            self.assertEqual(d.provision(self.home, self.state), self.manifest)

    def cli(self, state, report, *args):
        import events
        import scanner
        with patch.multiple(scanner, HOME=self.home, STATE=state), patch.object(events, "STATE", state), \
                patch.object(events, "status", return_value=report), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(d.cli(list(args)), 0)
        return out.getvalue()

    def test_status_never_provisions_or_reuses_inactive_heartbeat(self):
        absent = self.state/"empty"
        status = json.loads(self.cli(absent, {}, "status"))
        self.assertFalse(status["active"])
        self.assertEqual(status["configured_decoys"], 0)
        self.assertFalse(absent.exists())
        stale = {"active": False, "deception": {"active": True, "managed_decoys": 100}}
        status = json.loads(self.cli(self.state, stale, "status"))
        self.assertFalse(status["active"])
        self.assertEqual(status["managed_decoys"], 0)
        self.assertEqual(status["configured_decoys"], 3)

    def test_live_status_does_not_open_watched_private_files(self):
        live = {"active": True, "managed_decoys": 3}
        with patch.object(d, "_stored_key", side_effect=AssertionError("unexpected read")):
            status = json.loads(self.cli(self.state, {"active": True, "deception": live}, "status"))
            self.assertEqual(status, live)
            unavailable = json.loads(self.cli(self.state, {"active": True, "deception": {}}, "status"))
            self.assertFalse(unavailable["active"])

    def test_maintenance_never_reads_traps_while_the_monitor_holds_its_lock(self):
        retired = self.home/"retired"
        retired.write_bytes(b"inert")
        with (self.state/"monitor.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            mgr = self.manager()
            with patch.object(d, "_stored_key", side_effect=AssertionError("watched read")):
                with self.assertRaises(d.MonitorActive):
                    d.provision(self.home, self.state)
                with self.assertRaises(d.MonitorActive):
                    d.retire_credential(retired, self.state)
                self.assertEqual(d.cleanup(self.state), 0)
                status = json.loads(self.cli(self.state, {}, "status"))
                self.assertFalse(status["active"])
                self.assertIn("busy", status["note"])
            mgr._poll_inotify(time.monotonic())
            self.emit.assert_not_called()
            mgr.close()
        self.assertEqual(d.provision(self.home, self.state), self.manifest)
        self.assertEqual(d.cleanup(self.state), 3)

    def test_maintenance_refuses_changed_or_special_lock(self):
        lock = self.state/"monitor.lock"
        lock.unlink()
        os.mkfifo(lock, 0o600)
        with self.assertRaisesRegex(ValueError, "monitor lock"):
            d.provision(self.home, self.state)
        lock.unlink()
        os.link(self.config, lock)
        with self.assertRaisesRegex(ValueError, "monitor lock"):
            d.provision(self.home, self.state)
        self.assertEqual(d.cleanup(self.state), 0)

    def test_retire_reports_configuration_until_monitor_starts(self):
        retired = self.home/"retired"
        retired.write_bytes(b"inert")
        self.assertIn("restart", self.cli(self.state, {}, "retire", str(retired)))
        saved = json.loads(self.cli(self.state, {}, "status"))
        self.assertEqual(saved["configured_zombie_credentials"], 1)
        self.assertEqual(saved["zombie_credentials"], 0)
        self.assertEqual(self.manager().summary()["zombie_credentials"], 1)

    def test_unavailable_watches_do_not_report_live_file_protection(self):
        for operation in ("inotify_init1", "inotify_add_watch"):
            self.emit.reset_mock()
            with self.subTest(operation=operation), patch.object(d._libc, operation, return_value=-1):
                mgr = self.manager()
                status = mgr.summary()
                self.assertFalse(status["active"])
                self.assertTrue(status["coverage_incomplete"])
                self.assertEqual(status["managed_decoys"], 0)
                self.assertEqual(status["configured_decoys"], 3)
                self.assertFalse(status["major_alert"])
                self.emit.assert_called_once_with("error", "Intrusion traps", d.WATCH_GAP,
                                                  rule_id="coverage.trap_watches")
                mgr.close()

    def test_lost_watch_and_read_failure_update_live_counts(self):
        mgr = self.manager()
        self.assertEqual(mgr.summary()["requested_listeners"], 0)
        self.assertEqual(mgr.summary()["listener_status"], {"tcp": "disabled", "unix": "disabled"})
        self.assertFalse(mgr.summary()["coverage_incomplete"])
        wd = next(wd for wd, meta in mgr.wd_map.items() if meta["path"] == self.config)
        mgr._handle_inotify_event(wd, d.IN_IGNORED, 100)
        status = mgr.summary()
        self.assertTrue(status["active"])
        self.assertTrue(status["coverage_incomplete"])
        self.assertEqual(status["managed_decoys"], 2)
        with patch.object(os, "read", side_effect=OSError("simulated failure")):
            mgr._poll_inotify(101)
        self.assertEqual(mgr.select_fds(), [])
        self.assertFalse(mgr.summary()["active"])
        self.assertEqual(mgr.summary()["managed_decoys"], 0)
        self.assertEqual(self.emit.call_count, 1)
        mgr.close()
        replacement = self.manager()
        self.assertFalse(replacement.summary()["coverage_incomplete"])
        self.assertEqual(replacement.summary()["managed_decoys"], 3)
        replacement.close()
        self.assertFalse(replacement.summary()["active"])
        self.assertEqual(replacement.summary()["managed_decoys"], 0)

    def test_queue_overflow_reports_coverage_once_without_triggering_alarm(self):
        import alert_rules
        mgr = self.manager()
        overflow = d._INOTIFY_HDR.pack(-1, d.IN_Q_OVERFLOW, 0, 0)
        ordinary = d._INOTIFY_HDR.pack(1, d.IN_ACCESS, 0, 0)
        with patch.object(os, "read", side_effect=[overflow+ordinary+overflow, BlockingIOError]), \
                patch.object(mgr, "_handle_inotify_event") as handle:
            mgr._poll_inotify(100)
        handle.assert_called_once_with(1, d.IN_ACCESS, 100, None)
        status = mgr.summary()
        self.assertTrue(status["coverage_incomplete"])
        self.assertEqual(status["event_overflows"], 2)
        self.assertEqual(status["total_signals"], 0)
        self.assertFalse(status["major_alert"])
        self.emit.assert_called_once_with("error", "Intrusion traps", d.EVENT_LOSS,
                                          rule_id="coverage.trap_events")
        for reason in (d.EVENT_LOSS, d.WATCH_GAP):
            self.assertEqual(alert_rules.classify("error", reason)[:3], ("coverage", d.SIGNALS[reason], reason))

    def test_busy_file_queue_yields_without_discarding_records(self):
        mgr = self.manager()
        queue = io.BytesIO(b"".join(d._INOTIFY_HDR.pack(i, d.IN_ACCESS, 0, 0) for i in range(65)))
        with patch.object(os, "read", side_effect=lambda fd, size: queue.read(size)), \
                patch.object(mgr, "_handle_inotify_event") as handle:
            for expected in (32, 64, 65):
                mgr._poll_inotify(100)
                self.assertEqual(handle.call_count, expected)
            self.assertEqual([call.args[0] for call in handle.call_args_list], list(range(65)))
        self.assertEqual(mgr.summary()["event_overflows"], 0)

    def test_busy_listeners_share_cycles_and_close_unattributed_connections(self):
        mgr = self.manager()
        mgr.tcp_sock, mgr.unix_sock = Mock(), Mock()
        clients = [Mock() for _ in range(128)]
        for client in clients[64:]:
            client.getsockopt.return_value = b""
        mgr.tcp_sock.accept.side_effect = [(c, ("127.0.0.1", 1)) for c in clients[:64]] + [BlockingIOError]
        mgr.unix_sock.accept.side_effect = [(c, "") for c in clients[64:]] + [BlockingIOError]
        with patch.object(d, "_attribute_loopback_peer", side_effect=PermissionError("unavailable")):
            for cycle in range(1, 9):
                mgr._poll_active_sockets(100)
                self.assertEqual(mgr.tcp_sock.accept.call_count, 8*cycle)
                self.assertEqual(mgr.unix_sock.accept.call_count, 8*cycle)
                self.assertEqual(mgr.summary()["total_signals"], 16*cycle)
            mgr._poll_active_sockets(100)
        for client in clients:
            client.close.assert_called_once_with()
        self.assertEqual(mgr.summary()["total_signals"], 128)

    def test_attribution_deadline_is_shared_without_losing_underlying_events(self):
        mgr = self.manager()
        wd = next(wd for wd, meta in mgr.wd_map.items() if meta["path"] == self.config)
        events = d._INOTIFY_HDR.pack(wd, d.IN_ACCESS, 0, 0) * 2
        client = Mock()
        mgr.tcp_sock = Mock()
        mgr.tcp_sock.accept.side_effect = [(client, ("127.0.0.1", 1)), BlockingIOError]
        proc = Mock(path="/proc/1234567")
        proc.name = "1234567"
        proc.stat.return_value.st_uid = os.getuid()
        fds = itertools.repeat(Mock(path="/proc/1234567/fd/1"), 10000)
        clock = itertools.count()
        with patch.object(os, "scandir", side_effect=[nullcontext([proc]), nullcontext(fds)]), \
                patch.object(os, "readlink", return_value="/tmp/inert") as lookup, \
                patch.object(os, "read", return_value=events), \
                patch.object(d, "_seat_recently_active", return_value=False), \
                patch.object(d, "_timeshift_backup_active", return_value=False), \
                patch.object(time, "monotonic", side_effect=lambda: next(clock)*0.001), \
                patch.object(mgr, "refresh_cold_pool"):
            mgr.poll(100)
        self.assertGreater(lookup.call_count, 0)
        self.assertLessEqual(lookup.call_count, d.ATTRIBUTION_SECONDS * 1000)
        client.close.assert_called_once_with()
        status = mgr.summary()
        self.assertEqual(status["attribution_timeouts"], 3)
        self.assertEqual(status["total_signals"], 3)
        self.assertEqual(status["event_overflows"], 0)

    def test_listen_failure_retires_only_own_socket(self):
        tcp, unix = Mock(), Mock()
        tcp.listen.side_effect = unix.listen.side_effect = OSError("simulated listen failure")
        unix.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)
        with patch.object(d, "_socket_identity", return_value=(1, 2, 3)):
            mgr = self.manager(tcp, unix)
        self.assertFalse(self.socket_path.exists())
        self.assertEqual(mgr.summary()["active_listeners"], 0)
        tcp.close.assert_called_once_with()
        unix.close.assert_called_once_with()

    def test_socket_collision_and_later_replacement_survive_close_and_cleanup(self):
        tcp, unix = Mock(), Mock()
        tcp.getsockname.return_value = ("127.0.0.1", self.manifest["tcp_port"])
        self.socket_path.write_bytes(b"existing")
        unix.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)
        with patch.object(d, "_socket_identity", return_value=(1, 2, 3)):
            mgr = self.manager(tcp, unix)
        self.assertTrue(mgr.unix_path)
        replacement = Path(mgr.unix_path)
        self.assertNotEqual(replacement, self.socket_path)
        replacement.write_bytes(b"replacement")
        with patch.object(d, "_socket_identity", return_value=(1, 4, 5)):
            mgr.close()
            mgr.close()
            d.cleanup(self.state)
        self.assertEqual(self.socket_path.read_bytes(), b"existing")
        self.assertEqual(replacement.read_bytes(), b"replacement")
        unix.close.assert_called_once_with()

    def test_fallback_keeps_identity_updates_both_credentials_and_watches_final_files(self):
        ino = self.config.stat().st_ino
        tcp, unix = Mock(), Mock()
        tcp.bind.side_effect = [OSError("busy"), None]
        tcp.getsockname.return_value = ("127.0.0.1", 30001)
        unix.bind.side_effect = PermissionError("denied")
        mgr = self.manager(tcp, unix)
        self.assertEqual(mgr.summary()["active_listeners"], 1)
        self.assertEqual(self.config.stat().st_ino, ino)
        self.assertIn(self.config, [meta["path"] for meta in mgr.wd_map.values()])
        mgr._poll_inotify(time.monotonic())
        self.emit.assert_not_called()
        with patch.object(d, "_attribute_open_path", return_value=(None, "", False)), \
                patch.object(d, "_seat_recently_active", return_value=True):
            self.assertIn(b"127.0.0.1:30001", self.config.read_bytes())
            mgr._poll_inotify(time.monotonic())
        self.assertIn("deception.credential_read", [call.kwargs["rule_id"] for call in self.emit.call_args_list])
        mgr.close()
        saved = d._load_manifest(self.state, mgr.key)
        self.assertEqual(saved["tcp_port"], 30001)
        for item in saved["decoys"]:
            if item["role"] == "config_cred":
                self.assertIn(b"127.0.0.1:30001", Path(item["path"]).read_bytes())
            elif item["role"] == "ssh_cred":
                # Kerckhoffs-compliant SSH decoys emit pure valid OpenSSH Ed25519 keys with no static endpoint header tell.
                self.assertTrue(Path(item["path"]).read_bytes().startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertEqual(d.cleanup(self.state), 3)

    def test_update_and_uninstall_preserve_edited_configuration(self):
        mgr = self.manager()
        self.config.write_bytes(b"user-edited")
        mgr.tcp_port = mgr.manifest["tcp_port"] = 30001
        mgr._sync_endpoint_in_cred_decoy()
        self.assertEqual(self.config.read_bytes(), b"user-edited")
        mgr.close()
        self.assertEqual(d.cleanup(self.state), 2)
        self.assertEqual(self.config.read_bytes(), b"user-edited")

    def test_partial_endpoint_update_retries_after_restart(self):
        tcp, unix = Mock(), Mock()
        tcp.getsockname.return_value = ("127.0.0.1", 30001)
        unix.bind.side_effect = PermissionError("denied")
        write = os.pwrite

        def update(fd, content, offset):
            if b"endpoint = http://127.0.0.1:" in content or b"service_endpoint" in content:
                raise PermissionError("temporary error")
            return write(fd, content, offset)

        with patch.object(os, "pwrite", side_effect=update):
            mgr = self.manager(tcp, unix)
            self.assertFalse(mgr.summary()["listener_config_current"])
            mgr.close()
        saved = d._load_manifest(self.state, mgr.key)
        self.assertEqual(saved["tcp_port"], 30001)
        self.assertNotIn(b"127.0.0.1:30001", self.config.read_bytes())
        second = self.manager(tcp, unix)
        self.assertTrue(second.summary()["listener_config_current"])
        second.close()
        self.assertIn(b"127.0.0.1:30001", self.config.read_bytes())
        self.assertEqual(d.cleanup(self.state), 3)

    def test_cleanup_preserves_identical_copy_and_shared_files(self):
        copy = self.config.with_name("saved")
        copy.write_bytes(self.config.read_bytes())
        copy.chmod(0o600)
        copy.replace(self.config)
        doc = Path(next(i["path"] for i in self.manifest["decoys"] if i["role"] == "doc_ransom"))
        os.link(doc, doc.with_suffix(".copy"))
        self.assertEqual(d.cleanup(self.state), 1)
        self.assertTrue(doc.exists())
        self.assertTrue(self.config.exists())

    def test_provision_leaves_linked_folders_alone(self):
        home = self.home / "alternate"
        other = self.home / "other"
        home.mkdir()
        other.mkdir()
        for name in (".ssh", ".cache", ".local", "Documents"):
            (home / name).symlink_to(other)
        manifest = d.provision(home, self.state / "alternate")
        self.assertEqual(list(other.iterdir()), [])
        self.assertEqual(manifest["decoys"], [])
        self.assertEqual(manifest["unix_socket"], "")

    def test_old_records_without_ctime_still_require_content_and_identity(self):
        key = d._ensure_host_key(self.state)
        for item in self.manifest["decoys"]:
            item.pop("ctime_ns", None)
        d._save_manifest(self.state, key, self.manifest)
        self.config.write_bytes(b"personal")
        mgr = self.manager()
        self.assertNotIn(self.config, [meta["path"] for meta in mgr.wd_map.values()])
        self.assertEqual(d.cleanup(self.state), 2)
        self.assertEqual(self.config.read_bytes(), b"personal")

    def test_upgrade_then_device_renumber_preserves_all_watches_and_cleanup(self):
        key = d._ensure_host_key(self.state)
        original = {Path(item["path"]) for item in self.manifest["decoys"]}
        for item in self.manifest["decoys"]:
            item.pop("fsid", None)
            item.pop("ctime_ns")
        d._save_manifest(self.state, key, self.manifest)
        with patch.object(d.os, "fstatvfs", return_value=Mock(f_fsid=9876)):
            d.provision(self.home, self.state)
            upgraded = d._load_manifest(self.state, key)
            for item in upgraded["decoys"]:
                self.assertEqual(item["fsid"], 9876)
                self.assertEqual(item["ctime_ns"], Path(item["path"]).stat().st_ctime_ns)
                item["dev"] += 1  # Previous boot's device number for the same subvolume.
            d._save_manifest(self.state, key, upgraded)
            mgr = self.manager()
            self.assertTrue(original <= {meta["path"] for meta in mgr.wd_map.values()})
            mgr.close()
            current = d._load_manifest(self.state, key)
            self.assertEqual({Path(i["path"]) for i in current["decoys"]}, original)
            for item in current["decoys"]:
                self.assertEqual(item["dev"], Path(item["path"]).stat().st_dev)
            self.assertEqual(len(list((self.home/"Documents").glob("*.pdf"))), 1)
            self.assertEqual(d.cleanup(self.state), 3)
        self.assertFalse(any(p.exists() for p in original))

    def test_renumbered_records_require_complete_identity_and_digest(self):
        original = dict(self.manifest["decoys"][0], fsid=9876)
        previous = dict(original, dev=original["dev"] + 1)
        with patch.object(d.os, "fstatvfs", return_value=Mock(f_fsid=9876)):
            for changes in (dict(ctime_ns=previous["ctime_ns"] + 1), dict(ino=previous["ino"] + 1),
                            dict(fsid=555), dict(sha256="0"*64), dict(managed=False)):
                with self.subTest(changes=changes):
                    item = previous | changes
                    self.assertFalse(d._untouched(item))
                    self.assertEqual(item["dev"], previous["dev"])
            for field in ("ctime_ns", "fsid", "dev"):
                item = previous.copy()
                del item[field]
                self.assertFalse(d._untouched(item))
            self.assertFalse(d._untouched(dict(original, fsid=555)))
        with patch.object(d.os, "fstatvfs", side_effect=OSError("unsupported")):
            self.assertFalse(d._untouched(previous))
            self.assertFalse(d._untouched(dict(previous, fsid=0)))
        self.assertFalse(d._current_record(previous))

    def test_direct_removal_after_device_renumber_leaves_edited_file(self):
        with patch.object(d.os, "fstatvfs", return_value=Mock(f_fsid=9876)):
            home = self.home/"other"
            state = self.state/"other"
            (home/"Documents").mkdir(parents=True)
            manifest = d.provision(home, state)
            for item in manifest["decoys"]:
                self.assertEqual(item["fsid"], 9876)
                item["dev"] += 1
            edited = Path(manifest["decoys"][0]["path"])
            edited.write_text("user edit")
            d._save_manifest(state, d._ensure_host_key(state), manifest)
            self.assertEqual(d.cleanup(state), 2)
            self.assertEqual(edited.read_text(), "user edit")

    def test_replacements_inherit_neither_retired_nor_cold_watches(self):
        retired = self.home / "retired"
        retired.write_bytes(b"inert")
        d.retire_credential(retired, self.state)
        replacement = self.home / "saved"
        replacement.write_bytes(b"new")
        replacement.replace(retired)
        mgr = self.manager()
        self.assertEqual(mgr.summary()["zombie_credentials"], 0)
        self.assertNotIn(retired, [meta["path"] for meta in mgr.wd_map.values()])
        docs = self.home / "Documents"
        docs.mkdir(exist_ok=True)
        cold = docs / "document"
        cold.write_bytes(b"ordinary " * 200)
        old = time.time() - d.COLD_AGE_SECONDS - 3600
        os.utime(cold, (old, old))
        mgr.observe_candidate(cold, cold.stat())
        self.assertIn(str(cold), mgr.cold_candidates)
        replacement.write_bytes(b"new")
        replacement.replace(cold)
        self.assertEqual(mgr.refresh_cold_pool(time.monotonic(), force=True), 0)
        self.assertNotIn(str(cold), mgr.cold_candidates)


if __name__ == "__main__":
    unittest.main()
