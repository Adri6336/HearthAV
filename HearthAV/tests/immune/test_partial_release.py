# SPDX-License-Identifier: GPL-2.0-only
"""Release only the test's disposable guest children, including after a transient failure."""
from contextlib import ExitStack
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune as immune
import hearth_immune_reflex as reflex
from hi_bindings import HIError, HIErr, ResponseLevel, ThreatSignal


class PartialRelease(unittest.TestCase):
    incident = "two-documents"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hav-release-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("home", "system"):
            (self.root / name).mkdir()
        self.children = []
        for _ in range(2):
            child = subprocess.Popen(
                [sys.executable, "-IB", "-c", "import time; print('ready', flush=True); time.sleep(30)"],
                start_new_session=True, stdout=subprocess.PIPE,
            )
            self.addCleanup(child.stdout.close)
            self.addCleanup(child.wait, timeout=4)
            self.addCleanup(child.kill)
            self.assertEqual(child.stdout.readline(), b"ready\n")
            self.children.append(child)
        self.pids = tuple(child.pid for child in self.children)
        self.session = ExitStack()
        self.addCleanup(self.session.close)
        self._open_engine(passive=False)
        self.starts = self.engine.reflex.live_starts(self.pids)
        self.assertEqual(tuple(self.starts), self.pids)

    def _open_engine(self, *, passive):
        self.session.close()
        self.engine = immune.ImmuneEngine(
            state_dir=self.root / "state", home_root=self.root / "home", sys_root=self.root / "system",
            protected_roots=[self.root / "home"], sign_key=b"k" * 32, manage_shadows=not passive,
            preferences={"watch_processes": True, "immune_heal": True},
        )
        self.session.callback(self.engine.close, save_checkpoint=False)

    def _wait(self, *stopped):
        deadline = time.monotonic() + 2.0
        while True:
            states = [reflex._read_proc_stat_fields(Path("/proc"), pid) for pid in self.pids]
            for i, fields in enumerate(states):
                self.assertIsNone(self.children[i].poll())
                self.assertEqual(fields[3], self.starts[self.pids[i]])
            actual = tuple(fields[0] == "T" for fields in states)
            if actual == stopped or time.monotonic() >= deadline:
                self.assertEqual(actual, stopped)
                return
            time.sleep(0.003)

    def _hold(self, *, periodic=False):
        result = self.engine.handle_signal(ThreatSignal(
            incident_id=self.incident, lineage_id="fixture", pids=self.pids, score=0.45 if periodic else 0.85,
            corroborated=False, detector_sources=("fixture",),
        ))
        self.assertEqual(result.final_response, ResponseLevel.M1 if periodic else ResponseLevel.M2)
        self.assertEqual(result.containment.backend, "pidfd_fallback")
        self.assertEqual(result.containment.affected_pids, self.pids)
        self._wait(True, True)

    def _release_with_one_fault(self):
        send = self.engine.core.pidfd_signal
        calls = []

        def fail_once(pid, sig, start, proc_root):
            self.assertEqual(sig, signal.SIGCONT)
            self.assertEqual(start, self.starts[pid])
            calls.append(pid)
            if pid == self.pids[1] and calls.count(pid) == 1:
                raise HIError(HIErr.IO, "transient fixture")
            send(pid, sig, start, proc_root)

        with patch.object(self.engine.core, "pidfd_signal", side_effect=fail_once):
            self.assertFalse(self.engine.thaw_incident(self.incident))
        self.assertEqual(calls, list(self.pids))
        self._wait(False, True)
        self.assertEqual(self.engine.ledger.latest_thaw_seq(), 0)
        pending = self.engine.ledger.find_incident_containment(self.incident, sign_key=b"k" * 32)
        self.assertEqual(pending["pids"], [self.pids[1]])

    def _retry(self, *, first_stopped=False):
        with patch.object(self.engine.core, "pidfd_signal", wraps=self.engine.core.pidfd_signal) as send:
            self.assertTrue(self.engine.thaw_incident(self.incident))
            send.assert_called_once_with(self.pids[1], signal.SIGCONT, self.starts[self.pids[1]], Path("/proc"))
        self._wait(first_stopped, False)
        self.assertFalse(self.engine.reflex.held_starts(self.incident))
        self.assertFalse(self.engine.incident_status()["active_holds"])

    def test_local_retry_owns_only_the_child_still_paused_by_this_incident(self):
        self._hold()
        self._release_with_one_fault()
        self.assertEqual(self.engine.reflex.held_starts(self.incident), {self.pids[1]: self.starts[self.pids[1]]})
        # A later shell stop on the released child belongs to the shell.
        self.children[0].send_signal(signal.SIGSTOP)
        self._wait(True, True)
        self._retry(first_stopped=True)

    def test_partial_release_survives_restart_and_a_second_passive_client(self):
        self._hold()
        self._open_engine(passive=True)
        self._release_with_one_fault()
        # A new client must honor the previous release even when both PIDs
        # are stopped again and neither process has changed identity.
        self.children[0].send_signal(signal.SIGSTOP)
        self._wait(True, True)
        self._open_engine(passive=True)
        held = self.engine.incident_status()["active_holds"]
        self.assertEqual([row["pids"] for row in held], [[self.pids[1]]])
        self._retry(first_stopped=True)

    def test_failed_m1_release_ends_the_pulse_worker_and_keeps_the_failed_target(self):
        send = self.engine.core.pidfd_signal
        waiting, expired = threading.Event(), threading.Event()

        def park_at_stop(pid, sig, start, proc_root):
            send(pid, sig, start, proc_root)
            if sig == signal.SIGSTOP and pid == self.pids[1]:
                waiting.set()
                if not self.engine.reflex._throttled[self.incident].stop_event.wait(timeout=5):
                    expired.set()

        with patch.object(self.engine.core, "pidfd_signal", side_effect=park_at_stop):
            self._hold(periodic=True)
            self.assertTrue(waiting.wait(timeout=2))
        worker = self.engine.reflex._throttled[self.incident]
        self._release_with_one_fault()
        self.assertFalse(expired.is_set())
        self.assertTrue(worker.stop_event.is_set())
        self.assertFalse(worker.thread.is_alive())
        self.assertEqual(self.engine.reflex.held_starts(self.incident), {self.pids[1]: self.starts[self.pids[1]]})
        self._retry()

    def test_running_m1_phase_can_be_released_without_an_extra_signal(self):
        release = self.engine.reflex.thaw_pids_cross_process
        with patch.object(self.engine.core, "pidfd_signal") as send:
            self.assertFalse(release(self.pids, self.starts))
            self.assertTrue(release(self.pids, self.starts, periodic=True))
            self.assertFalse(release(self.pids, {pid: tick + 1 for pid, tick in self.starts.items()}, periodic=True))
            send.assert_not_called()

    def test_traced_sibling_does_not_receive_a_continue_signal(self):
        self._hold()
        read = reflex._read_proc_stat_fields

        def traced(root, pid):
            info = read(root, pid)
            return ("t", *info[1:]) if pid == self.pids[0] else info

        with patch.object(reflex, "_read_proc_stat_fields", side_effect=traced):
            self._retry(first_stopped=False)
        self._wait(True, False)

    def test_sibling_resumes_during_exclusion_check(self):
        self._hold()
        protected = self.engine.esys_guard.is_protected_pid

        def resume_while_checking(pid):
            if pid == self.pids[0]:
                self.children[0].send_signal(signal.SIGCONT)
                self._wait(False, True)
            return protected(pid)

        with patch.object(self.engine.esys_guard, "is_protected_pid", side_effect=resume_while_checking):
            self._retry()

    def test_immediate_release_waits_for_a_just_submitted_stop(self):
        self._hold()
        state = self.engine.reflex._owned_state
        pending_reads = [True, True]

        def pending(pid, start):
            if pid == self.pids[0] and pending_reads:
                pending_reads.pop()
                return "S"
            return state(pid, start)

        with patch.object(self.engine.reflex, "_owned_state", side_effect=pending):
            self.assertTrue(self.engine.thaw_incident(self.incident))
        self._wait(False, False)


if __name__ == "__main__":
    unittest.main()
