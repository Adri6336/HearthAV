#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded defensive tests. Temporary fixtures only. No real processes are modified."""
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import behavior
import events
import freshclam_status as updates
import guard
import installer
import ledger
import monitor
import notify
import scanner

UNIT = "hearthav-monitor@vmtest.service"
ZERO = "0"*64


class Resilience(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root/"state"
        for module in (events, audit):
            swap = patch.object(module, "STATE", self.state)
            swap.start()
            self.addCleanup(swap.stop)

    def open_log(self):
        log = events.Log()
        self.addCleanup(log.close)
        return log

    def test_slow_initial_download(self):
        # The observed fresh download took longer than the old 180-second installer limit.
        checks = [["main_database_missing"]]*46 + [[]]
        with patch.object(installer, "check_units") as units, patch.object(installer,"admin") as admin, \
                patch.object(installer, "check_update_schedule") as schedules, \
                patch.object(installer, "run", return_value="active"), patch.object(installer,"receipt"), \
                patch.object(guard,"definitions",side_effect=checks), patch("time.sleep") as wait, \
                patch("builtins.print"):
            installer.prepare_definitions()
            self.assertEqual(wait.call_count,46)
            units.assert_called_once_with(None)
            self.assertEqual(schedules.call_count, 2)
            admin.assert_called_once_with("systemctl","enable","--now",installer.UPDATER)

    def test_system_updater_stops_for_review_before_any_conflict(self):
        absent = updates.Unit(False, False, available=False)
        ordinary = {updates.UPDATER: updates.Unit(True, True), updates.TIMER: absent, updates.ONCE: absent}
        for job in (updates.TIMER, updates.ONCE):
            for enabled, running in ((True, False), (False, True), (True, True)):
                competing = {**ordinary, job: updates.Unit(enabled, running)}
                with self.subTest(job=job, enabled=enabled, running=running), \
                        patch.object(installer, "check_units"), patch.object(installer, "admin") as admin, \
                        patch.object(installer, "read_units", return_value=competing), \
                        patch.object(installer, "run", return_value="active"), patch.object(installer, "receipt"), \
                        patch.object(guard, "definitions", return_value=[]), self.assertRaisesRegex(ValueError, "FreshClam"):
                    installer.prepare_definitions()
                admin.assert_not_called()
        changed = {**ordinary, updates.TIMER: updates.Unit(True, True)}
        with patch.object(installer, "check_units"), patch.object(installer, "admin") as admin, \
                patch.object(installer, "read_units", side_effect=(ordinary, changed)), \
                patch.object(installer, "run", return_value="active"), patch.object(installer, "receipt") as receipt, \
                patch.object(guard, "definitions", return_value=[]), self.assertRaisesRegex(ValueError, "FreshClam"):
            installer.prepare_definitions()
        admin.assert_called_once_with("systemctl", "enable", "--now", updates.UPDATER)
        receipt.assert_not_called()

    def test_refreshes_sudo_after_wait_before_staging(self):
        actions = []
        def run(command, **kwargs):
            self.assertEqual(command[0], "/usr/bin/sudo")
            actions.append(command[1])
        def stage(blob):
            actions.append("stage")
            raise ValueError("test complete")
        with patch.object(sys, "argv", ["installer", "install"]), patch.object(os, "umask"), \
             patch.object(installer, "account", return_value=(Path.home(), UNIT)), \
             patch.object(Path, "is_dir", return_value=True), patch.object(guard, "SESSION", False), \
             patch.multiple(installer, session=lambda *a: None, version_of=lambda *a: None,
                            inventory=lambda *a: None, trusted_package=lambda _: b"fixture",
                            dependencies=lambda: None, legacy_layout=lambda *_: None, state_folder=lambda *a: self.state,
                            receipt=lambda *a, **kw: None, prepare_definitions=lambda: actions.append("wait"),
                            staged_install=stage), patch.object(installer.subprocess, "run", side_effect=run), \
             patch("builtins.print"), self.assertRaisesRegex(ValueError, "test complete"):
            installer.main()
        self.assertEqual(actions, ["-v", "wait", "-v", "stage", "-k"])

    def test_missing_signatures_timeout_and_stopped_updater(self):
        with patch.object(installer,"check_units"), patch.object(installer,"admin"), \
                patch.object(installer, "check_update_schedule"), \
                patch.object(installer,"run",return_value="active") as service, \
                patch.object(guard,"definitions",return_value=["daily_database_missing"]), \
                patch("time.sleep") as wait, patch("builtins.print"):
            with self.assertRaisesRegex(ValueError,"ten minutes"):
                installer.prepare_definitions()
            self.assertEqual(wait.call_count,120)
            service.return_value = "inactive"
            with self.assertRaisesRegex(ValueError,"FreshClam stopped"):
                installer.prepare_definitions()
            self.assertEqual(wait.call_count,120)

    def test_survey_shares_capacity_and_stays_below_root(self):
        config = self.root / "tree/etc"
        for folder in ("clamav", "cron.d", "pam.d", "systemd/system"):
            (config / folder).mkdir(parents=True)
        link = self.root / "alias"
        link.symlink_to(self.root)
        (config / "ssh").symlink_to(self.root)
        for name in ("ld.so.preload", "sudoers", "cron.d/job", "pam.d/policy", "systemd/system/service"):
            (config / name).write_bytes(b"configuration")
        for i in range(4100):
            (config / "clamav" / str(i)).touch()
        result = guard.snapshot(link / "tree")
        self.assertIn("entry_limit", result["gaps"])
        self.assertIn("etc/ssh/sshd_config", result["gaps"])
        self.assertLessEqual(len(result["entries"]), 4096)
        for name in ("ld.so.preload", "sudoers", "cron.d/job", "pam.d/policy", "systemd/system/service"):
            self.assertIn("etc/" + name, result["entries"])

    def test_mirror_recovers_pin_without_trusting_invalid_state(self):
        path = self.root / "checkpoint.json"
        pin, _ = guard.evaluate(None, UNIT, self.status(), 100)
        state = dict(snapshot=dict(entries={}, gaps=[]), problems=[], audit_anchor=pin)
        with patch.object(guard, "PERSIST", path), patch.object(guard, "report"):
            self.assertEqual(guard.load_checkpoint(), {})
            guard.save_checkpoint(state)
            path.write_bytes(b"bad")
            recovered = guard.load_checkpoint()
            self.assertEqual(recovered["audit_anchor"], pin)
            self.assertEqual(guard._checkpoint(path), recovered)
            path.write_bytes(path.read_bytes().replace(b'"sequence": 7', b'"sequence": 8'))
            self.assertEqual(guard.load_checkpoint()["audit_anchor"], pin)
            path.write_bytes(b"bad")
            path.with_suffix(".backup").write_bytes(b"bad")
            invalid = guard.load_checkpoint()
            self.assertTrue(invalid["corrupt"])
            guard.save_checkpoint(invalid)
            self.assertEqual(path.read_bytes(), b"bad")

    def test_monotonic_freshness_across_clock_changes_and_reboots(self):
        clock = dict(boot_id="fixture", monotonic=100.)
        health = dict(clock, checked_at=1, healthy=True)
        status = dict(clock, updated=1, pid=17, started=10000, audit={"valid": True},
                      phase="Monitoring", on_demand=True)
        with patch.object(guard, "heartbeat", return_value=clock):
            for now in (-100, 5000):
                self.assertEqual(notify.issues(health, status, now), "")
            clock["monotonic"] += 50
            self.assertEqual(notify.issues(health, status, 2), "Scanner heartbeat missing")
            clock["boot_id"] = "other"
            self.assertFalse(guard.fresh(health, "checked_at", 90, 2))

    def test_retention_waits_for_guard_and_catches_up(self):
        log = self.open_log()
        pin = log.integrity()
        with patch.object(ledger, "RETENTION", 50):
            for unavailable in (False, True):
                with patch.object(guard, "local_anchor", return_value=pin,
                                  side_effect=ValueError if unavailable else None), log.db as db:
                    db.execute("BEGIN IMMEDIATE")
                    for _ in range(200):
                        ledger.add(db, "scan_started", "manual")
            with patch.object(guard, "local_anchor", return_value=pin):
                new = log.integrity()
                self.assertTrue(new["valid"])
                self.assertLessEqual(new["retained_after"], pin["sequence"])
            with patch.object(guard, "local_anchor", return_value=new), log.db as db:
                db.execute("BEGIN IMMEDIATE")
                for _ in range(100):
                    ledger.add(db, "scan_started", "manual")
            self.assertEqual(log.integrity()["retained_after"], new["sequence"])

    def test_concurrent_change_during_reader_verification_rechecked(self):
        first, other = self.open_log(), self.open_log()
        verify = ledger.verify
        def interfere(db):
            result = verify(db)
            if result["valid"]:
                with other.db:
                    other.db.execute("UPDATE activity SET actor='changed' WHERE seq=1")
            return result
        with patch.object(ledger, "verify", side_effect=interfere), first.db:
            self.assertEqual(first.begin_verified()["issue"], "chain_break")

    def test_malformed_guard_anchor(self):
        for pin in ({}, {"sequence":1}, [1], {"sequence":-1,"database":1,"instance":ZERO,"head":ZERO}):
            self.assertFalse(guard.valid_anchor(pin))
            self.assertEqual(guard.evaluate(pin, UNIT, self.status(),100)[1],"checkpoint_invalid")
        self.assertEqual(guard.evaluate(None, UNIT, self.status(seq=2**63),100)[1],"monitor_status_invalid")

    def test_untrusted_checkpoint_never_hides_approved_evidence(self):
        log = self.open_log()
        match = ("match",self.root/"fixture","signature test","a"*64)
        log.emit(*match)
        token = audit.invoke("hearthav_get_event",{"id":1})["decision"]["review_token"]
        log.decide(1,token,True)
        self.assertFalse(log.recent())
        with patch.object(guard,"local_anchor",side_effect=ValueError("missing checkpoint")):
            self.assertTrue(log.open_matches(0))
            self.assertTrue(log.recent())
            self.assertEqual(audit.invoke("hearthav_summary",{})["total"],1)
            self.assertTrue(log.emit(*match))
            self.assertEqual(log.integrity()["issue"],"checkpoint_unavailable")
        with patch.object(guard,"local_anchor",return_value={"sequence":200,"head":ZERO}):
            self.assertTrue(log.open_matches(0))
            self.assertEqual(log.integrity()["issue"],"checkpoint_mismatch")

    def test_monitor_status_round_trip(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.settimeout(1)
            name = str(self.root/"notification")
            receiver.bind(name)
            with patch.dict(os.environ, HEARTHAV_BOOT="1", NOTIFY_SOCKET=name):
                monitor.heartbeat({"valid":True,"sequence":7,"head":"a"*64},{"database":28212})
            packet = receiver.recv(512).decode("ascii")
        lines = packet.splitlines()
        self.assertEqual(lines[0], "WATCHDOG=1")
        self.assertEqual(len(lines),2)
        pin, issue = guard.evaluate(None, UNIT, lines[1].removeprefix("STATUS="), time.monotonic())
        self.assertIsNone(issue)
        self.assertEqual(pin["sequence"],7)
        self.assertEqual(pin["database"],28212)

    def status(self, seq=7, head="a"*64, base=0, proof=ZERO, version=9):
        return f"HAV1 100 {version} {seq} {head} {base} {proof}"

    def test_stall_and_bad_status(self):
        self.assertEqual(guard.evaluate(None,UNIT,self.status(),136)[1],"monitor_stalled")
        self.assertEqual(guard.evaluate(None,UNIT,self.status(),98)[1],"monitor_stalled")
        self.assertEqual(guard.evaluate(None,UNIT,"bad status",100)[1],"monitor_status_missing")
        self.assertEqual(guard.evaluate(None,UNIT,self.status(seq=0),100)[1],"activity_integrity")

    def test_rollbacks_preserve_pin(self):
        pin, _ = guard.evaluate(None,UNIT,self.status(),100)
        for sample, expected in [(self.status(seq=5),"activity_rollback"),
                                 (self.status(head="b"*64),"activity_rollback"),
                                 (self.status(version=4),"definitions_rollback"),
                                 (self.status(seq=8),"checkpoint_unconfirmed")]:
            self.assertEqual(guard.evaluate(pin, UNIT, sample, 102),(pin, expected))
        self.assertEqual(guard.evaluate(pin,"another",self.status(),101)[1],"monitor_identity_changed")

    def test_proof_advances_anchor_and_keeps_version_on_reload(self):
        pin, _ = guard.evaluate(None,UNIT,self.status(),100)
        newer = self.status(seq=10,head="b"*64,base=7,proof="a"*64,version=10)
        result, issue = guard.evaluate(pin,UNIT,newer,105)
        self.assertIsNone(issue)
        self.assertEqual(result["sequence"],10)
        self.assertEqual(result["database"],10)
        self.assertEqual(guard.evaluate(result, UNIT, self.status(10,"b"*64,version=0),105)[0],result)

    def test_previously_valid_snapshot_rejected(self):
        log = self.open_log()
        old = self.root/"old.db"
        import sqlite3
        db = sqlite3.connect(old)
        log.db.backup(db)
        log.record("scan_started","manual")
        pin = log.integrity()
        self.addCleanup(db.close)
        self.assertTrue(ledger.verify(db)["valid"])
        with patch.object(guard,"local_anchor",return_value=pin):
            self.assertEqual(ledger.verify(db)["issue"],"checkpoint_mismatch")
            current = log.integrity()
            self.assertTrue(current["valid"])
            self.assertEqual(current["verified_head"],pin["head"])

    def test_live_history_replacement(self):
        log = self.open_log()
        name = self.state/"history.sqlite"
        shutil.copy(name, self.state/"substitute")
        os.replace(self.state/"substitute",name)
        self.assertEqual(log.integrity()["issue"],"history_replaced")
        self.assertFalse(log.trust_approvals)

    def test_sensitive_change_and_redaction(self):
        directory = self.root/"etc/modprobe.d"
        directory.mkdir(parents=True)
        check = dict(ok=True, manifest="a"*64, failures=[])
        with patch.object(guard,"report") as report:
            state, public = guard.advance({},check,[],guard.snapshot(self.root),10)
            self.assertIsNone(public["last_sensitive_change"])
            (directory/"fixture.txt").write_text("test comment\n")
            state, public = guard.advance(state,check,[],guard.snapshot(self.root),20)
            self.assertEqual(public["last_sensitive_change"],20)
            self.assertNotIn("fixture", json.dumps(public))
            self.assertTrue(any(call.args == (2,"sensitive_configuration_changed") for call in report.call_args_list))
            _, public = guard.advance(state,check,[],guard.snapshot(self.root),30)
            self.assertEqual(public["last_sensitive_change"],20)

    def test_upgrade_baselines_new_paths(self):
        old = dict(version="2.0.1",snapshot={"entries":{},"gaps":[]})
        current = dict(entries={"etc/modprobe.d":"a"*64},gaps=[])
        check = dict(ok=True,manifest="b"*64,failures=[])
        with patch.object(guard,"report"):
            _, public = guard.advance(old,check,[],current,20)
        self.assertIsNone(public["last_change"])
        self.assertIsNone(public["last_sensitive_change"])

    def test_sensitive_alert_retries_without_a_second_normal_notification(self):
        health = dict(healthy=True,checked_at=999,last_sensitive_change=998,last_change=998)
        status = dict(pid=17,updated=999,started=999,phase="Loading signatures",audit={"valid":True})
        cursor = {}
        with patch.object(notify,"send",side_effect=[False,True]) as send:
            for i in range(3):
                notify.alarms(cursor,health,status,1000+i)
            self.assertEqual(send.call_count,2)
            self.assertTrue(send.call_args.args[0])
            self.assertEqual(cursor["sensitive"],998)

    def test_mapping_metadata_and_privacy(self):
        data = b"00000000-00001000 r-xp 0000 00:00 123 /tmp/fixture.so\n"
        self.assertEqual(behavior.mapping_rules(data,"/usr/bin/idle"),{behavior.TEMP_MAPPING})
        self.assertFalse(behavior.mapping_rules(data,"/tmp/fixture.so"))
        self.assertFalse(behavior.mapping_rules(data.replace(b"r-xp",b"r--p"),"/usr/bin/idle"))
        self.assertFalse(behavior.mapping_rules(data.replace(b"/tmp/",b"/usr/lib/"),"/usr/bin/idle"))
        self.assertFalse(behavior.mapping_rules(b"0000-0010 rwxp 0000 00:00 0 [heap]\n","/usr/bin/idle"))
        # Keep the home case distinct even when the suite runs with HOME under /tmp.
        deleted = data.replace(b"/tmp/fixture.so", b"/home/fixture/private.so (deleted)")
        with patch.object(behavior, "HOME", Path("/home/fixture")):
            self.assertEqual(behavior.mapping_rules(deleted,"/usr/bin/idle"),{behavior.DELETED_MAPPING})
        log = self.open_log()
        log.emit("review", "/usr/bin/idle", behavior.TEMP_MAPPING+" (PID 42)")
        response = audit.invoke("hearthav_get_event",{"id":1})
        self.assertIn("process.temporary_mapping",json.dumps(response))
        self.assertNotIn("/usr/bin/idle",json.dumps(response))

    def test_desktop_persistence_coverage(self):
        self.assertIn(scanner.HOME/".local/share/gnome-shell/extensions",scanner.STARTUP)
        self.assertIn(scanner.HOME/".local/share/dbus-1/services",scanner.STARTUP)
        self.assertIn("etc/NetworkManager/dispatcher.d",guard.WATCH)


if __name__ == "__main__":
    unittest.main(verbosity=2)
