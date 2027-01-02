# SPDX-License-Identifier: GPL-2.0-only
"""Process lifetime and release checks, using only the test's own disposable guest children."""
from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, PropertyMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune as immune
import hearth_immune_ipc as ipc
import hearth_immune_reflex as reflex
from hi_bindings import HIError, HIErr, ResponseLevel, ThreatSignal, TrustLevel


def _state(pid):
    info = reflex._read_proc_stat_fields(Path("/proc"), pid)
    return info[0] if info else None


class LifetimeBoundResponse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hav-lifetime-")
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.home = root / "home"
        self.system = root / "system"
        self.home.mkdir()
        self.system.mkdir()
        self.child = subprocess.Popen(
            [sys.executable, "-IB", "-c", "import time;print('ready', flush=True);time.sleep(30)"],
            stdout=subprocess.PIPE, start_new_session=True,
        )
        self.addCleanup(self.child.stdout.close)
        self.addCleanup(self.child.wait, timeout=4)
        self.addCleanup(self.child.kill)
        self.assertEqual(self.child.stdout.readline(), b"ready\n")
        self.pid = self.child.pid
        self.engine = self._engine()
        self.reflex = self.engine.reflex
        self.start = self.reflex.live_starts([self.pid])[self.pid]
        self.sample = ThreatSignal(
            incident_id="incident", lineage_id="fixture", pids=(self.pid,),
            expected_start_ticks=self.start, score=0.8, corroborated=False, detector_sources=("fixture",),
        )

    def _engine(self, *, passive=False, state=None):
        engine = immune.ImmuneEngine(
            state_dir=state or self.root / "state", home_root=self.home, sys_root=self.system,
            protected_roots=[self.home], sign_key=b"k" * 32, manage_shadows=not passive,
            preferences={"watch_processes": True, "immune_heal": True},
        )
        self.addCleanup(engine.close, save_checkpoint=False)
        return engine

    def _wait_for(self, stopped):
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and (_state(self.pid) == "T") != stopped:
            time.sleep(0.005)
        self.assertIsNone(self.child.poll())
        self.assertEqual(_state(self.pid) == "T", stopped)

    def test_missing_or_changed_lifetime_and_nonfinite_scores_are_inert(self):
        for field, values in (
            ("expected_start_ticks", (0, self.start + 1, True, -1)),
            ("score", (float("nan"), float("inf"), True, -0.1, 1.5)),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    rep = self.engine.handle_signal(replace(self.sample, **{field: value}))
                    self.assertEqual(rep.final_response, ResponseLevel.M0)
        self.assertFalse(self.reflex.has_active_containment())
        self._wait_for(False)

    def test_lifetime_changes_during_ledger_check_or_evidence_collection(self):
        real = reflex._read_proc_stat_fields
        def changed(root, pid):
            state, parent, group, start = real(root, pid)
            return state, parent, group, start + 1
        with patch.object(reflex, "_read_proc_stat_fields", side_effect=changed):
            self.assertEqual(self.engine.handle_signal(self.sample).final_response, ResponseLevel.M0)
        with (
            patch.object(self.engine.core, "kill_group_antirespawn") as evict,
            patch.object(self.engine.persist, "heal") as repair,
        ):
            def lose_lifetime():
                self.reflex._frozen["incident"].starttimes[self.pid] += 1
                return False
            with patch.object(
                type(self.engine.circuit_breaker), "is_open", new_callable=PropertyMock, side_effect=lose_lifetime,
            ):
                rep = self.engine.handle_signal(replace(self.sample, corroborated=True))
                self.assertEqual(rep.final_response, ResponseLevel.M2)
            evict.assert_not_called()
            repair.assert_not_called()
        self.assertFalse(self.reflex.thaw_m2("incident"))
        self._wait_for(True)

    def test_disabled_policy_does_not_pause_even_on_offline_escalation(self):
        self.engine.preferences["immune_heal"] = False
        rep = self.engine.handle_signal(replace(self.sample, trust_hint=TrustLevel.L3))
        self.assertEqual(rep.final_response, ResponseLevel.M5)
        self.assertIsNone(rep.containment)
        self.assertFalse(json.loads(Path(rep.m5_manifest_path).read_bytes())["containment_active"])
        self._wait_for(False)

    def _peer_monitor(self):
        import behavior
        import deception
        import monitor

        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.log, mon.reviews, mon.lost_evidence = Mock(), Mock(), Mock()
        mon.immune, mon.mesh = self.engine, None
        trap = mon.deception = object.__new__(deception.DeceptionManager)
        trap.engine = deception.EvidenceEngine(sensitivity="cautious")
        trap.emit, trap.tcp_sock = mon.emit, None
        mon.processes = behavior.Processes(mon.emit, downloads=(), report_identity=True)
        mon.settings, mon._immune_ml_levels = {"learn": False}, {}
        mon.burst = behavior.Changes(mon.emit)
        monitor._bind_immune_observer(mon, True)
        return mon

    def test_real_local_peer_without_document_loss_can_be_released_intact(self):
        mon = self._peer_monitor()
        trap = mon.deception
        path = self.root / "private.sock"
        # Keep an unrelated live child in the same user session as a negative control.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            listener.listen(1)
            listener.setblocking(False)
            trap.unix_sock = listener
            peer = subprocess.Popen(
                [sys.executable, "-IB", "-c", """
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.connect(sys.argv[1])
    print("ready", flush=True)
    print(input(), flush=True)
""", str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True,
            )
            self.addCleanup(peer.stdin.close)
            self.addCleanup(peer.stdout.close)
            self.addCleanup(peer.wait, timeout=4)
            self.addCleanup(peer.kill)
            self.assertEqual(peer.stdout.readline(), b"ready\n")
            trap._poll_active_sockets(time.monotonic())
            mon.lost_evidence.assert_called_once_with()
            status = self._status()["incidents"]
            self.assertEqual(len(status["active_holds"]), 1)
            hold = status["active_holds"][0]
            self.assertEqual((hold["level"], hold["pids"]), ("M2", [peer.pid]))
            self.assertFalse(status["pending_undo"])
            self._wait_for(False)
            self.assertTrue(self.engine.thaw_incident(hold["incident_id"]))
            data, _ = peer.communicate(b"resumed\n", timeout=3)
            self.assertEqual((peer.returncode, data), (0, b"resumed\n"))
            self.assertEqual(self._status()["incidents"]["active_holds"], [])

    def test_two_private_edits_and_local_peer_restore_only_the_observed_documents(self):
        import behavior

        mon = self._peer_monitor()
        docs = self.home / "Documents"
        docs.mkdir()
        draft, obsolete, other = (docs / name for name in ("draft.txt", "old.txt", "other.txt"))
        self.engine.persist.capture_baseline()
        for p in (draft, obsolete, other):
            p.write_bytes(b"private fixture")
            self.assertTrue(self.engine.shadow.preserve_clean_file(p))
        watches = behavior.Watches()
        self.addCleanup(watches.close)
        watches.add(docs, docs)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(self.root / "editor.sock"))
        listener.listen(1)
        listener.setblocking(False)
        mon.deception.unix_sock = listener
        peer = subprocess.Popen(
            [sys.executable, "-IB", "-c", """
from pathlib import Path
import socket, sys
with open("draft.txt", "r+b") as draft, open("old.txt", "r+b") as old:
    print("ready", flush=True)
    assert input() == "edit"
    draft.write(b"changed")
    Path("old.txt").unlink()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.connect(sys.argv[1])
    print("done", flush=True)
    input()
""", listener.getsockname()], cwd=docs, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            start_new_session=True, text=True,
        )
        self.addCleanup(peer.stdin.close)
        self.addCleanup(peer.stdout.close)
        self.addCleanup(peer.wait, timeout=4)
        self.addCleanup(peer.kill)
        self.assertEqual(peer.stdout.readline(), "ready\n")
        identity = behavior.process_identity(f"/proc/{peer.pid}", str(peer.pid))
        # Use real mappings, handle samples and IO deltas for this process alone.
        procs = mon.processes
        procs.inspect_mappings({identity})
        procs.inspect_mappings({identity})
        self.assertIn(identity, procs._recovery_targets)
        peer.stdin.write("edit\n")
        peer.stdin.flush()
        self.assertEqual(peer.stdout.readline(), "done\n")
        other.write_bytes(b"unrelated later save")
        mon.watches, mon.roots, mon.reset_at = watches, (), None
        mon.handle()
        self.assertTrue(watches.drained)
        procs.inspect_mappings({identity})
        eligible = procs.recovery_paths(mon.burst, peer.pid, int(identity[1]), time.monotonic())
        self.assertEqual(set(eligible), {draft, obsolete})
        with patch.object(self.engine.core, "kill_group_antirespawn",
                          side_effect=AssertionError("unexpected group expansion")):
            mon.deception._poll_active_sockets(time.monotonic())
        self.assertEqual(peer.wait(timeout=2), -signal.SIGKILL)
        self._wait_for(False)
        self.assertEqual(draft.read_bytes(), b"private fixture")
        self.assertEqual(obsolete.read_bytes(), b"private fixture")
        self.assertEqual(other.read_bytes(), b"unrelated later save")
        incidents = self._status()["incidents"]
        self.assertFalse(incidents["active_holds"])
        self.assertEqual(len(incidents["pending_undo"]), 1)
        action = incidents["pending_undo"][0]
        self.assertEqual(action["files"], 2)
        self.assertFalse(incidents["unconfirmed_repairs"])
        draft.write_bytes(b"newer than the restoration")
        receipt = self.engine.undo_incident(action["incident_id"])
        self.assertEqual(receipt.restored_count, 1)
        self.assertTrue(receipt.failed)
        self.assertEqual(draft.read_bytes(), b"newer than the restoration")
        self.assertFalse(obsolete.exists())
        self.assertEqual(other.read_bytes(), b"unrelated later save")

    def _status(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(immune.cli([
                "--state-dir", str(self.engine.state_dir), "--home-root", str(self.home),
                "--sys-root", str(self.system), "status",
            ]), 0)
        return json.loads(out.getvalue())

    def test_throttle_freeze_resume_preserves_priority_and_retires_old_damper(self):
        priority = os.getpriority(os.PRIO_PROCESS, self.pid)
        first = self.engine.handle_signal(replace(self.sample, incident_id="throttle", score=0.49))
        self.assertEqual(first.final_response, ResponseLevel.M1)
        damper = self.reflex._throttled["throttle"].thread
        self.assertTrue(damper.is_alive())
        self.assertEqual(os.getpriority(os.PRIO_PROCESS, self.pid), priority)
        second = self.engine.handle_signal(self.sample)
        self.assertEqual(second.final_response, ResponseLevel.M2)
        self.assertFalse(damper.is_alive())
        self._wait_for(True)
        client = self._engine(passive=True)
        self.assertEqual(self._status()["incidents"]["active_holds"], [
            {"incident_id": "incident", "level": "M2", "pids": [self.pid], "processes": 1}
        ])
        self.assertFalse(client.thaw_incident("throttle"))
        for _ in range(6):
            time.sleep(0.01)
            self.assertEqual(_state(self.pid), "T")
        self.assertTrue(client.thaw_incident("incident"))
        self._wait_for(False)
        self.assertEqual(self._status()["incidents"]["active_holds"], [])
        self.assertFalse(client.thaw_incident("throttle"))
        self.assertEqual(os.getpriority(os.PRIO_PROCESS, self.pid), priority)

    def test_failed_fallback_resume_keeps_the_hold_visible_and_retryable(self):
        self.engine.handle_signal(self.sample)
        self._wait_for(True)
        client = self._engine(passive=True)
        with patch.object(client.core, "pidfd_signal", side_effect=HIError(HIErr.IO, "fixture")):
            self.assertFalse(client.thaw_incident("incident"))
        self._wait_for(True)
        self.assertEqual(client.incident_status()["active_holds"][0]["incident_id"], "incident")
        self.assertTrue(client.thaw_incident("incident"))
        self._wait_for(False)

    def test_releasing_one_of_two_holds_keeps_learning_frozen(self):
        other = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        self.addCleanup(other.wait, timeout=4)
        self.addCleanup(other.kill)
        other_start = self.reflex.live_starts([other.pid])[other.pid]
        self.engine.handle_signal(self.sample)
        self.engine.handle_signal(replace(
            self.sample, incident_id="second", pids=(other.pid,), expected_start_ticks=other_start,
        ))
        reopened = self._engine()
        self.assertTrue(reopened.ml_sentinel.telemetry_summary()["frozen"])
        self.assertFalse(reopened.update_behavioral_baseline("fixture", 1))
        self.assertTrue(reopened.rollback_behavioral_baseline("unrelated"))
        self.assertTrue(reopened.ml_sentinel.telemetry_summary()["frozen"])
        self.assertEqual({r["incident_id"] for r in self.engine.incident_status()["active_holds"]},
                         {"incident", "second"})
        self.assertTrue(self.engine.thaw_incident("incident"))
        self.assertFalse(self.engine.update_behavioral_baseline("fixture", 1))
        self.assertTrue(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        self.assertTrue(self.engine.thaw_incident("second"))
        self.assertTrue(self.engine.update_behavioral_baseline("fixture", 1))
        self.assertFalse(self.engine.ml_sentinel.telemetry_summary()["frozen"])

    def test_explicit_dismissal_is_limited_to_one_lifetime_and_one_writer_window(self):
        incident = f"ml-{self.pid}-{self.start}-42"
        self.engine.handle_signal(replace(self.sample, incident_id=incident, score=0.45))
        clock = ipc._boottime_ns()
        self.engine._released.clock = lambda: clock
        self.assertTrue(self.engine.thaw_incident(incident, mark_false_positive=True))
        self._wait_for(False)
        reopened = self._engine()
        self.assertEqual(reopened._released.level("fixture", (self.pid,), self.start), 1)
        for pid, ticks, lineage in ((self.pid, self.start + 1, "fixture"), (self.pid + 1, self.start, "fixture"),
                                    (self.pid, self.start, "different"), (self.pid, None, "fixture")):
            self.assertEqual(reopened._released.level(lineage, (pid,), ticks), 0)
        vector = [0.0] * 16
        mild = SimpleNamespace(recommended_level=1, score=0.4, threshold_m1=0.35,
                               threshold_m2=0.7, top_factors=(), lineage_id="fixture")
        strong = SimpleNamespace(**(vars(mild) | {"recommended_level": 2, "score": 0.9}))
        opts = dict(pids=(self.pid,), expected_start_ticks=self.start, allow_adapt=True, is_benign_hint=True)
        with (patch.object(reopened.ml_sentinel, "observe", side_effect=[mild, strong, mild, mild]) as observe,
              patch.object(reopened, "handle_signal") as action):
            reopened._released.clock = lambda: clock + 14_999_999_999
            score, receipt = reopened.assess_telemetry("fixture", vector, 3, **opts)
            self.assertEqual(score.recommended_level, 1)
            self.assertIsNone(receipt)
            action.assert_not_called()
            self.assertFalse(observe.call_args.kwargs["allow_adapt"])
            self.assertFalse(observe.call_args.kwargs["is_benign_hint"])
            reopened.assess_telemetry("fixture", vector, 3, **opts)
            reopened.assess_telemetry("fixture", vector, 3, corroborated=True, **opts)
            self.assertEqual(action.call_count, 2)
            reopened._released.clock = lambda: clock + 15_000_000_000
            reopened.assess_telemetry("fixture", vector, 3, **opts)
            self.assertEqual(action.call_count, 3)
            self.assertTrue(observe.call_args.kwargs["allow_adapt"])

    def test_plain_thaw_or_unverified_record_cannot_dismiss_future_observations(self):
        incident = f"ml-{self.pid}-{self.start}-100"
        self.engine.handle_signal(replace(self.sample, incident_id=incident))
        self.assertTrue(self.engine.thaw_incident(incident))
        _, events = self.engine.ledger.list_thaws_since(0)
        state = self.engine._released
        event = dict(events[-1], mark_false_positive=True, thaw_nonce=state.nonce(incident, True, 2))
        state.remember(event, self.engine._sign_key)
        self.assertEqual(state.level("fixture", (self.pid,), self.start), 0)

    def test_clean_shutdown_ends_m1_without_checkpointing_a_permanent_learning_pause(self):
        other = self._engine()
        other.handle_signal(replace(self.sample, score=0.45))
        self.assertTrue(other.ml_sentinel.telemetry_summary()["frozen"])
        other.close()
        self._wait_for(False)
        reopened = self._engine()
        self.assertFalse(reopened.ml_sentinel.telemetry_summary()["frozen"])
        self.assertEqual(reopened.incident_status()["active_holds"], [])

    def test_natural_m1_exit_retires_the_damper_without_a_user_thaw(self):
        child = subprocess.Popen(
            [sys.executable, "-IB", "-c", "print('ready', flush=True); input()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True,
        )
        self.addCleanup(child.wait, timeout=4)
        self.addCleanup(child.kill)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.stdin.close)
        self.assertEqual(child.stdout.readline(), b"ready\n")
        start = self.reflex.live_starts([child.pid])[child.pid]
        mild = SimpleNamespace(recommended_level=1, score=0.45, threshold_m1=0.35,
                               threshold_m2=0.7, top_factors=(), lineage_id="fixture")
        with patch.object(self.engine.ml_sentinel, "observe", return_value=mild):
            _, report = self.engine.assess_telemetry(
                "fixture", [0.0] * 16, 3.0, incident_id="incident", pids=(child.pid,),
                expected_start_ticks=start,
            )
        self.assertEqual(report.final_response, ResponseLevel.M1)
        worker = self.reflex._throttled["incident"].thread
        self.assertTrue(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        child.communicate(b"finish\n", timeout=5)
        self.assertEqual(child.returncode, 0)
        self.engine.checkpoint_ml()
        worker.join(timeout=1)
        self.assertFalse(worker.is_alive())
        self.assertFalse(self.reflex.has_active_containment())
        self.assertTrue(self.engine.update_behavioral_baseline("after_exit", 1))
        self.assertFalse(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        self.assertEqual(self.engine.ledger.latest_thaw_seq(), 0)
        self.engine.close()
        self.assertFalse(self._engine().ml_sentinel.telemetry_summary()["frozen"])

    def test_m2_exit_after_shutdown_retires_only_the_signed_hold(self):
        self.engine.handle_signal(self.sample)
        self._wait_for(True)
        self.engine.close()
        self.child.kill()
        self.child.wait(timeout=4)
        passive = self._engine(passive=True)
        self.assertTrue(passive.ml_sentinel.telemetry_summary()["frozen"])
        self.assertFalse(passive.incident_status()["active_holds"])
        with patch.object(self.engine.core, "pidfd_signal") as send:
            reopened = self._engine()
            self.assertFalse(reopened.ml_checkpoint_error)
            self.assertFalse(reopened.ml_sentinel.telemetry_summary()["frozen"])
            self.assertTrue(reopened.update_behavioral_baseline("after_exit", 1))
            self.assertEqual(reopened.ledger.latest_thaw_seq(), 0)
            send.assert_not_called()

    def test_exited_process_does_not_release_another_held_application(self):
        other = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        self.addCleanup(other.wait, timeout=4)
        self.addCleanup(other.kill)
        start = self.reflex.live_starts([other.pid])[other.pid]
        self.engine.handle_signal(self.sample)
        self.engine.handle_signal(replace(
            self.sample, incident_id="other", pids=(other.pid,), expected_start_ticks=start,
        ))
        self.child.kill()
        self.child.wait(timeout=4)
        self.engine.checkpoint_ml()
        self.assertTrue(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        self.assertEqual(_state(other.pid), "T")
        self.assertTrue(self.engine.thaw_incident("other"))
        self.assertFalse(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        self.assertFalse(self.reflex.has_active_containment())

    def test_unknown_process_or_ledger_does_not_retire_a_signed_pause(self):
        self.engine.handle_signal(self.sample)
        self._wait_for(True)
        with (patch.object(reflex, "_read_proc_stat_fields", return_value=None),
              patch.object(reflex.os, "pidfd_open", side_effect=PermissionError, create=True)):
            checkpoint = self.engine.checkpoint_ml()
        self.assertTrue(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        self.assertTrue(self.reflex.has_active_containment())
        self.child.kill()
        self.child.wait(timeout=4)
        with patch.object(self.engine.ledger, "_verify_snapshot", return_value={"ok": False}):
            self.engine.checkpoint_ml()
            self.assertTrue(self.engine.ml_sentinel.telemetry_summary()["frozen"])
        # A valid but newly initialized ledger cannot explain a signed pause.
        empty = self.root / "other-state"
        copy = empty / "ml" / checkpoint.name
        copy.parent.mkdir(mode=0o700, parents=True)
        empty.chmod(0o700)
        copy.write_bytes(checkpoint.read_bytes())
        copy.chmod(0o600)
        reopened = self._engine(state=empty)
        self.assertFalse(reopened.ml_checkpoint_error)
        self.assertTrue(reopened.ml_sentinel.telemetry_summary()["frozen"])
        self.assertFalse(reopened.update_behavioral_baseline("unknown", 1))
        self.assertIsNone(reopened.incident_status())
        with patch.object(immune, "_load_or_create_immune_key", return_value=b"k" * 32):
            status = immune._existing_client(self.home, empty, self.system, "status")
            self.addCleanup(status.close, save_checkpoint=False)
            self.assertIsNone(status.incident_status())

    def test_reboot_requires_valid_boot_ids_before_retiring_a_signed_pause(self):
        self.engine.handle_signal(self.sample)
        self._wait_for(True)
        self.engine.close()
        self.child.kill()
        self.child.wait(timeout=4)
        for boot in ("", "invalid", "00000000-0000-0000-0000-000000000000"):
            with self.subTest(boot=boot), patch.object(immune, "_read_boot_id", return_value=boot):
                self.assertTrue(self._engine().ml_sentinel.telemetry_summary()["frozen"])
        with (patch.object(immune, "_read_boot_id", return_value="bba8bc23-5048-4225-ab2a-cc611f926f8a"),
              patch.object(reflex.HomeostaticReflex, "_lifetime_ended") as lookup):
            self.assertFalse(self._engine().ml_sentinel.telemetry_summary()["frozen"])
            lookup.assert_not_called()

    def test_an_earlier_unexplained_pause_survives_a_temporary_hold_and_restart(self):
        self.engine.ml_sentinel.freeze_calibration()
        self.engine.handle_signal(self.sample)
        self.assertIsNone(self.engine.ml_sentinel.hold_receipt)
        self.child.kill()
        self.child.wait(timeout=4)
        self.engine.close()
        reopened = self._engine()
        self.assertFalse(reopened.ml_checkpoint_error)
        self.assertTrue(reopened.ml_sentinel.telemetry_summary()["frozen"])
        self.assertFalse(reopened.update_behavioral_baseline("unexplained", 1))

    def test_job_control_stop_does_not_become_a_hearthav_hold(self):
        self.child.send_signal(signal.SIGSTOP)
        self._wait_for(True)
        for score in (0.45, 0.8):
            reply = self.engine.handle_signal(replace(self.sample, score=score))
            self.assertEqual(reply.final_response, ResponseLevel.M0)
        self.assertFalse(self.engine.thaw_incident("incident"))
        self._wait_for(True)

    def test_reversible_freeze_leaves_unobserved_child_responsive(self):
        self._check_launcher_helper(corroborated=False)

    def test_eviction_of_launcher_leaves_unobserved_child_responsive(self):
        self._check_launcher_helper(corroborated=True)

    def _check_launcher_helper(self, *, corroborated):
        # Run an isolated launcher's child in its process group. Give
        # the test direct pipes to check the child while its parent sleeps.
        program = """
import os, subprocess, sys
child = subprocess.Popen([sys.executable, '-IB', '-c',
    'import os,sys;print(os.getpid(),flush=True);print(input(),flush=True)'])
child.wait()
"""
        with subprocess.Popen(
            [sys.executable, "-IB", "-c", program], start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as launcher:
            peer = int(launcher.stdout.readline())
            self.assertEqual(os.getpgid(peer), launcher.pid)
            observed = self.reflex.live_starts([launcher.pid])
            try:
                with patch.object(self.engine.core, "kill_group_antirespawn",
                                  side_effect=AssertionError("unexpected group expansion")):
                    report = self.engine.handle_signal(replace(
                        self.sample, pids=(launcher.pid,), expected_start_ticks=observed[launcher.pid],
                        corroborated=corroborated,
                    ))
                self.assertEqual(report.containment.response_level,
                                 ResponseLevel.M3 if corroborated else ResponseLevel.M2)
                self.assertEqual(report.containment.affected_pids, (launcher.pid,))
                launcher.stdin.write(b"still running\n")
                launcher.stdin.flush()
                import select
                readable, _, _ = select.select([launcher.stdout], [], [], 2)
                self.assertTrue(readable)
                self.assertEqual(launcher.stdout.readline(), b"still running\n")
                if corroborated:
                    self.assertEqual(launcher.wait(timeout=2), -signal.SIGKILL)
                else:
                    self.assertEqual(_state(launcher.pid), "T")
                    self.assertTrue(self.engine.thaw_incident("incident"))
            finally:
                launcher.stdin.close()
                if launcher.poll() is None:
                    os.killpg(launcher.pid, signal.SIGCONT)
                launcher.wait(timeout=2)

    def test_legacy_foreign_boot_and_reused_pid_receipts_cannot_resume(self):
        client = self._engine(passive=True)
        self.child.send_signal(signal.SIGSTOP)
        self._wait_for(True)
        for case, fields in (
            ("legacy", {}),
            ("boot", {"boot_id": "previous-boot", "start_ticks": {str(self.pid): self.start}}),
            ("reuse", {"boot_id": ipc.read_boot_id(), "start_ticks": {str(self.pid): self.start + 1}}),
        ):
            self.engine.ledger.add(
                "immune_frozen", "immune", incident_id=case, pids=[self.pid], backend="pidfd_fallback", **fields
            )
            self.assertFalse(client.thaw_incident(case))
            self.assertEqual(client.incident_status()["active_holds"], [])
            self._wait_for(True)

    def test_unknown_exclusion_and_failed_signal_cannot_authorize_repair(self):
        for fn in ("is_esys_pid", "pidfd_signal"):
            with (
                patch.object(self.engine.core, fn, side_effect=HIError(HIErr.IO, "fixture")),
                patch.object(self.engine.core, "kill_group_antirespawn") as evict,
                patch.object(self.engine.persist, "heal") as repair,
            ):
                rep = self.engine.handle_signal(replace(self.sample, corroborated=True))
                self.assertEqual(rep.final_response, ResponseLevel.M0)
                evict.assert_not_called()
                repair.assert_not_called()
        self._wait_for(False)

    def test_failed_eviction_retains_thaw_and_blocks_repair(self):
        send = self.engine.core.pidfd_signal

        def deny_eviction(pid, sig, ticks, root):
            if sig == signal.SIGKILL:
                raise HIError(HIErr.IO, "fixture")
            return send(pid, sig, ticks, root)

        with (
            patch.object(self.engine.core, "pidfd_signal", side_effect=deny_eviction) as attempt,
            patch.object(self.engine.core, "kill_group_antirespawn") as group,
            patch.object(self.engine.persist, "heal") as repair,
        ):
            rep = self.engine.handle_signal(replace(self.sample, corroborated=True))
            self.assertEqual(rep.final_response, ResponseLevel.M2)
            attempt.assert_any_call(self.pid, signal.SIGKILL, self.start, Path("/proc"))
            self.assertEqual(rep.status, immune.HealStatus.EVICTION_UNCONFIRMED)
            self.assertEqual(rep.containment.backend, "eviction_unconfirmed")
            group.assert_not_called()
            repair.assert_not_called()
        self._wait_for(True)
        self.assertTrue(self.engine.thaw_incident("incident"))
        self._wait_for(False)

    def test_failed_and_noop_eviction_do_not_charge_breaker_strike(self):
        # 1. No-op eviction (no live PIDs) must not charge breaker strike.
        with patch.object(self.engine.circuit_breaker, "record_m3_execution") as rec:
            self.engine.handle_signal(
                replace(self.sample, incident_id="inc-noop", pids=(), expected_start_ticks=None, corroborated=True),
            )
            rec.assert_not_called()

        # 2. Failed eviction must not charge breaker strike.
        send = self.engine.core.pidfd_signal

        def deny_kill(pid, sig, ticks, root):
            if sig == signal.SIGKILL:
                raise HIError(HIErr.IO, "fixture")
            return send(pid, sig, ticks, root)

        with (
            patch.object(self.engine.core, "pidfd_signal", side_effect=deny_kill),
            patch.object(self.engine.circuit_breaker, "record_m3_execution") as rec,
        ):
            rep = self.engine.handle_signal(replace(self.sample, corroborated=True))
            self.assertEqual(rep.status, immune.HealStatus.EVICTION_UNCONFIRMED)
            rec.assert_not_called()
        self.assertEqual(self.engine.circuit_breaker._m3_events, [])
        self._wait_for(True)

        # 3. Confirmed live M3 eviction DOES charge breaker strike.
        with patch.object(self.engine.circuit_breaker, "record_m3_execution", wraps=self.engine.circuit_breaker.record_m3_execution) as rec:
            rep_ok = self.engine.handle_signal(replace(self.sample, corroborated=True))
            self.assertEqual(rep_ok.containment.response_level, ResponseLevel.M3)
            self.assertTrue(rep_ok.containment.affected_pids)
            rec.assert_called_once()
        self.assertEqual(len(self.engine.circuit_breaker._m3_events), 1)
        self.assertEqual(self.child.wait(timeout=2), -signal.SIGKILL)

    def test_unconfirmed_exit_does_not_promise_reversible_containment(self):
        mon = self._peer_monitor()
        with (
            patch.object(self.reflex, "_lifetime_ended", return_value=False),
            patch.object(self.engine.shadow, "rollback_lineage") as restore,
        ):
            report = self.engine.handle_signal(replace(self.sample, corroborated=True))
        self.assertEqual(self.child.wait(timeout=2), -signal.SIGKILL)
        self.assertEqual(report.status, immune.HealStatus.EVICTION_UNCONFIRMED)
        restore.assert_not_called()
        mon._emit_immune_receipt(report, "editor", self.pid, immune)
        call = mon.log.emit.call_args
        self.assertEqual(call.kwargs["rule_id"], "immune.eviction_unconfirmed")
        self.assertIn("No repair ran", call.args[2])
        self.assertIn("may have exited", call.args[2])

    def test_receipt_failure_releases_a_hold(self):
        with patch.object(self.engine.ledger, "add", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                self.engine.handle_signal(self.sample)
        self.assertFalse(self.reflex.has_active_containment())
        self._wait_for(False)

    def test_fifo_is_not_an_authentication_key(self):
        private = self.root / "private"
        private.mkdir()
        os.mkfifo(private / ipc.IMMUNE_KEY_NAME, 0o600)
        with self.assertRaises(ValueError):
            ipc.load_or_create_thaw_key(private, broker_path=self.root / "missing")


class PassiveHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hav-history-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.system = self.root / "sys"
        self.home.mkdir()
        self.system.mkdir()
        self.state = self.root / "state with spaces"
        self.database = self.state / "ledger.db"

    def _cli(self, *args, code=0):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = immune.cli([
                "--state-dir", str(self.state), "--home-root", str(self.home),
                "--sys-root", str(self.system), *args,
            ])
        self.assertEqual(rc, code, out.getvalue())
        return json.loads(out.getvalue())

    def _unavailable(self, expected):
        for _ in range(2):
            info = self._cli("status")
            self.assertEqual(info["ledger_state"], expected)
            self.assertFalse(info["ledger_valid"])
            self.assertIsNone(info["incidents"])
            self.assertEqual(self._cli("verify", code=2)["ledger_state"], expected)

    def test_fresh_and_missing_history_are_distinct_and_neither_is_created(self):
        self._unavailable("uninitialized")
        self.assertFalse(self.state.exists())
        self.state.mkdir(mode=0o700)
        self._unavailable("uninitialized")
        (self.state / "vault").mkdir()
        self._unavailable("missing")
        for command in (("thaw", "example"), ("undo", "example"), ("reset-breaker",)):
            self.assertEqual(self._cli(*command, code=2)["ledger_state"], "missing")
        self.assertEqual(list(self.state.iterdir()), [self.state / "vault"])

    def test_invalid_or_empty_database_stays_intact(self):
        self.state.mkdir(mode=0o700)
        for content in (b"", b"damaged history"):
            self.database.write_bytes(content)
            self._unavailable("unavailable")
            self.assertEqual(self.database.read_bytes(), content)

    def test_locked_database_and_read_only_clients(self):
        ledger = immune.AuditLedger(self.database)
        self.addCleanup(ledger.close)
        ledger.add("immune_verified", "fixture")
        with patch.object(sqlite3, "connect", side_effect=sqlite3.OperationalError("busy")):
            self._unavailable("unavailable")
        for command in ("status", "verify"):
            client = immune._existing_client(self.home, self.state, self.system, command)
            self.assertIsNotNone(client)
            self.addCleanup(client.close, save_checkpoint=False)
            with self.assertRaises(sqlite3.OperationalError):
                client.ledger.add("immune_verified", "client")
        info = self._cli("status")
        self.assertEqual(info["ledger_state"], "verified")
        self.assertTrue(info["ledger_valid"])
        self.assertEqual(ledger.verify_chain()["count"], 1)

    def test_oversized_containment_row_raises_instead_of_truncating(self):
        ledger = immune.AuditLedger(self.database)
        self.addCleanup(ledger.close)
        many = list(range(100, 900))
        with self.assertRaisesRegex(ValueError, "exceeds"):
            ledger.add(
                "immune_frozen", "immune", incident_id="huge", boot_id="11111111-1111-4111-8111-111111111111",
                pids=many, start_ticks={str(p): p for p in many}, backend="pidfd_fallback",
            )
        self.assertEqual(ledger.verify_chain()["count"], 0)

    def test_prior_boot_thawed_hold_does_not_revive_after_reboot(self):
        key = b"k" * 32
        boot1 = "11111111-1111-4111-8111-111111111111"
        boot2 = "22222222-2222-4222-8222-222222222222"
        ledger = immune.AuditLedger(self.database)
        self.addCleanup(ledger.close)
        ledger.add(
            "immune_frozen", "immune", incident_id="inc-b1", boot_id=boot1,
            pids=[4242], start_ticks={"4242": 99}, backend="cgroup_v2",
        )
        nonce = "a" * 32
        mac = ipc.compute_thaw_ledger_mac(
            key, boot1, "inc-b1", nonce, mark_false_positive=False, lineage_id="",
        )
        ledger.add(
            "immune_thawed", "user", incident_id="inc-b1", boot_id=boot1,
            thaw_nonce=nonce, mark_false_positive=False, lineage_id="", auth_mac=mac,
        )
        with patch.object(ipc, "read_boot_id", return_value=boot2):
            self.assertIsNone(ledger.find_incident_containment("inc-b1", sign_key=key))
        # A Boot-1 thaw receipt cannot close a Boot-2 hold sharing the same incident ID.
        ledger.add(
            "immune_frozen", "immune", incident_id="inc-b1", boot_id=boot2,
            pids=[5252], start_ticks={"5252": 100}, backend="pidfd_fallback",
        )
        ledger.add(
            "immune_thawed", "user", incident_id="inc-b1", boot_id=boot1,
            thaw_nonce=nonce, mark_false_positive=False, lineage_id="", auth_mac=mac,
        )
        with patch.object(ipc, "read_boot_id", return_value=boot2):
            active = ledger.find_incident_containment("inc-b1", sign_key=key)
            self.assertIsNotNone(active)
            self.assertEqual(active["boot_id"], boot2)
            self.assertEqual(active["pids"], [5252])

    def test_resolved_hold_receipt_unfreezes_ml_on_restart(self):
        state = self.root / "resolved_state"
        home = self.root / "resolved_home"
        system = self.root / "resolved_sys"
        home.mkdir()
        system.mkdir()
        opts = dict(
            state_dir=state, home_root=home, sys_root=system, protected_roots=[],
            sign_key=b"k" * 32, preferences={"watch_processes": True, "immune_heal": True},
        )
        eng = immune.ImmuneEngine(**opts)
        child = subprocess.Popen(
            [sys.executable, "-IB", "-c", "import time;print('ready', flush=True);time.sleep(30)"],
            stdout=subprocess.PIPE, start_new_session=True,
        )
        try:
            self.assertEqual(child.stdout.readline(), b"ready\n")
            start = eng.reflex.live_starts([child.pid])[child.pid]
            sig = ThreatSignal(
                incident_id="res-1", lineage_id="lin-1", pids=(child.pid,),
                score=0.8, corroborated=False, detector_sources=("fixture",),
                expected_start_ticks=start,
            )
            eng.handle_signal(sig)
            self.assertTrue(eng.ml_sentinel.telemetry_summary()["frozen"])
            self.assertIsNotNone(eng.ml_sentinel.hold_receipt)
            receipt = eng.ml_sentinel.hold_receipt
            # Simulate crash after thaw was recorded in ledger but before checkpoint cleared.
            self.assertTrue(eng.thaw_incident("res-1"))
            eng.ml_sentinel.freeze_calibration(hold_receipt=receipt)
            eng.close()
            reopened = immune.ImmuneEngine(**opts)
            try:
                reopened._resume_learning_if_clear(resume=False)
                self.assertFalse(reopened.ml_sentinel.telemetry_summary()["frozen"])
            finally:
                reopened.close(save_checkpoint=False)
        finally:
            child.stdout.close()
            child.kill()
            child.wait(timeout=4)

    def test_ml_checkpoint_rejects_fifo_without_blocking(self):
        fifo = self.root / "immune-ml-v1.json"
        os.mkfifo(fifo)
        sentinel = immune.LiquidImmuneSentinel(state_dir=self.root, sign_key=b"s" * 32)
        with self.assertRaises((OSError, ValueError)):
            sentinel.load_state(self.root, b"s" * 32)

    def test_partial_baseline_deletion_and_dangling_symlink_report_poisoned(self):
        home = self.root / "p_home"
        system = self.root / "p_sys"
        home.mkdir()
        system.mkdir()
        healer = immune.PersistenceHealer(
            home_root=home, sys_root=system,
            baseline_dir=self.root / "p_base", vault_dir=self.root / "p_vault",
            sign_key=b"b" * 32,
        )
        healer.capture_baseline()
        healer._manifest_path.unlink()
        fresh = immune.PersistenceHealer(
            home_root=home, sys_root=system,
            baseline_dir=self.root / "p_base", vault_dir=self.root / "p_vault",
            sign_key=b"b" * 32,
        )
        self.assertFalse(fresh.load_baseline())
        self.assertEqual([d["kind"] for d in fresh.scan_diffs()], ["baseline_poisoned"])
        fresh._manifest_path.symlink_to(self.root / "missing-target")
        self.assertFalse(fresh.load_baseline())
        self.assertEqual([d["kind"] for d in fresh.scan_diffs()], ["baseline_poisoned"])

    def test_rwc_ledger_rejects_symlink_or_hardlink(self):
        self.state.mkdir(mode=0o700)
        real = self.state / "real.db"
        real.write_bytes(b"data")
        link = self.state / "link.db"
        link.symlink_to(real)
        with self.assertRaisesRegex(ValueError, "Unsafe incident history path"):
            immune.AuditLedger(link, mode="rwc")
        hard = self.state / "hard.db"
        os.link(real, hard)
        with self.assertRaisesRegex(ValueError, "Unsafe incident history path"):
            immune.AuditLedger(hard, mode="rwc")


if __name__ == "__main__":
    unittest.main()
