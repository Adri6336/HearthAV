# SPDX-License-Identifier: GPL-2.0-only
"""Delayed desktop observations may describe a file after its process has gone."""
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import behavior as bh
import hearth_mesh_bridge as bridge
import hearth_mesh_rules as rules
import monitor
import self_identity


class DelayedResult(unittest.TestCase):
    """Real process and file identity with inert inspection and response callbacks."""

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.verdict = rules.MeshVerdict(response_level=3, rule_id="mesh.r3_corroborated")
        self.mon = SimpleNamespace(
            mesh=SimpleNamespace(mode="adaptive", ingest=Mock(return_value=self.verdict)),
            immune=SimpleNamespace(handle_signal=Mock()),
        )
        self.sent = self.stack.enter_context(patch.object(bridge, "send_mesh_obs_ipc"))
        self.stack.enter_context(patch.object(self_identity, "is_hearthav_process", return_value=False))

    def _child(self):
        script = (
            "import os, sys\n"
            "print('ready', flush=True)\n"
            "if sys.stdin.readline().strip() == 'change':\n"
            "    os.execl('/usr/bin/sleep', 'sleep', '30')\n"
        )
        proc = self.stack.enter_context(subprocess.Popen(
            [sys.executable, "-IB", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ))
        self.stack.callback(proc.kill)
        self.assertEqual(proc.stdout.readline(), b"ready\n")
        return proc

    def _probe_during(self, pid, path, action):
        inspecting, release = threading.Event(), threading.Event()

        def probe(_path):
            inspecting.set()
            release.wait(timeout=3)
            return {"e_deep": 6.0}

        def completed(*args):
            bridge.handle_deep_probe_result(self.mon, *args)

        worker = bridge.DeepProbeWorker(
            on_result=completed, probe_fn=probe,
            power_fn=lambda: SimpleNamespace(on_ac=True, cpu_temp_c=35.0),
        )
        try:
            self.assertTrue(worker.submit(pid, path))
            self.assertTrue(inspecting.wait(timeout=3))
            action()
        finally:
            release.set()
            worker.close(timeout=3)
        self.assertFalse(worker._inflight)
        return worker

    def _assert_anonymous(self):
        self.sent.assert_called_once()
        obs = self.sent.call_args.args[0]
        self.assertEqual((obs.pid, obs.start_ns), (0, 0))
        self.assertGreater(obs.artifact_ino, 0)
        self.mon.mesh.ingest.assert_called_once_with(obs)
        self.mon.immune.handle_signal.assert_not_called()

    def test_unchanged_process_retains_original_ticks(self):
        proc = self._child()
        start = bridge.read_proc_start_ticks(proc.pid)
        self.assertGreater(start, 0)
        self._probe_during(proc.pid, Path(sys.executable).resolve(), lambda: None)
        obs = self.sent.call_args.args[0]
        self.assertEqual((obs.pid, obs.start_ns), (proc.pid, start))
        self.mon.immune.handle_signal.assert_called_once()
        signal = self.mon.immune.handle_signal.call_args.args[0]
        self.assertEqual(signal.pids, (proc.pid,))
        self.assertEqual(signal.expected_start_ticks, start)
        self.assertFalse(signal.corroborated or signal.canary_tripped)

    def test_process_exits_during_inspection(self):
        proc = self._child()

        def finish():
            proc.stdin.close()
            proc.wait(timeout=2)

        self._probe_during(proc.pid, Path(sys.executable).resolve(), finish)
        self._assert_anonymous()

    def test_new_executable_with_same_pid_and_start_ticks(self):
        proc = self._child()
        start = bridge.read_proc_start_ticks(proc.pid)
        original = Path(sys.executable).resolve()

        def change():
            proc.stdin.write(b"change\n")
            proc.stdin.flush()
            for _ in range(200):
                if not original.samefile(f"/proc/{proc.pid}/exe"):
                    break
                time.sleep(0.005)
            self.assertFalse(original.samefile(f"/proc/{proc.pid}/exe"))
            self.assertEqual(bridge.read_proc_start_ticks(proc.pid), start)

        self._probe_during(proc.pid, original, change)
        self._assert_anonymous()

    def test_same_executable_different_process_lifetime(self):
        proc = self._child()
        with patch.object(bridge, "read_proc_start_ticks", return_value=12345) as read_start:
            def reuse():
                read_start.return_value += 1

            self._probe_during(proc.pid, Path(sys.executable).resolve(), reuse)
        self._assert_anonymous()

    def test_recheck_after_fusion_before_dispatch(self):
        proc = self._child()

        def ingest(_obs):
            proc.stdin.close()
            proc.wait(timeout=2)
            return self.verdict

        self.mon.mesh.ingest.side_effect = ingest
        self._probe_during(proc.pid, Path(sys.executable).resolve(), lambda: None)
        self.assertEqual(self.sent.call_args.args[0].pid, proc.pid)
        self.mon.immune.handle_signal.assert_not_called()

    def test_unbound_file_stays_anonymous(self):
        path = self.root / "notes"
        path.write_bytes(b"ordinary file")
        self._probe_during(os.getpid(), path, lambda: None)
        self._assert_anonymous()

    def test_replaced_or_edited_artifact_discards_the_stale_result(self):
        for replace in (False, True):
            with self.subTest(replace=replace):
                path = self.root / "notes"
                path.write_bytes(b"draft")

                def change():
                    if replace:
                        path.rename(path.with_suffix(".bak"))
                    path.write_bytes(b"new text")

                worker = self._probe_during(os.getpid(), path, change)
                self.assertEqual((worker.completed, worker.dropped), (0, 1))
                self.sent.assert_not_called()
                self.mon.mesh.ingest.assert_not_called()

    def test_legacy_callback_with_only_an_inode_cannot_assign_a_pid(self):
        proc = self._child()
        path = Path(sys.executable).resolve()
        st = path.stat()
        bridge.handle_deep_probe_result(self.mon, proc.pid, path, (st.st_dev, st.st_ino), {})
        self._assert_anonymous()

    def test_unknown_artifact_never_shares_an_opaque_key_or_leaves_the_monitor(self):
        for key in ((0, 0), (4, -1), (-1, 8), (2, True)):
            bridge.handle_deep_probe_result(self.mon, 5112, Path("unknown"), key, {})
            obs = self.mon.mesh.ingest.call_args.args[0]
            self.assertEqual((obs.pid, obs.artifact_ino, obs.cause_key), (0, 0, 0))
        self.sent.assert_not_called()


class ProcessReview(unittest.TestCase):
    """An earlier process review can survive a log or fusion delay as evidence only."""

    actor = ("9876543", b"31001", "/fixture/bin/editor")
    pid, start = int(actor[0]), int(actor[1])

    def test_receipt_displays_generated_ids_and_preserves_pid_suffix(self):
        import hearth_immune
        for incident in ("ml-99-322-15", "mesh-99-322-15", "live-99-322-15", "private/name\n"):
            receipt = SimpleNamespace(status=hearth_immune.HealStatus.FROZEN_M2, incident_id=incident)
            self.mon._emit_immune_receipt(receipt, "test", 99, hearth_immune)
            call = self.mon.log.emit.call_args
            self.assertEqual(call.kwargs["rule_id"], "immune.ml_frozen")
            self.assertTrue(call.args[2].endswith(" (PID 99)"))
            self.assertEqual(incident in call.args[2], "/" not in incident)

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.live = self.actor
        self.mon = monitor.Monitor.__new__(monitor.Monitor)
        self.mon.log, self.mon.reviews = Mock(), Mock()
        self.verdict = rules.MeshVerdict(response_level=3, rule_id="mesh.r3_corroborated_stasis")
        self.mon.mesh = SimpleNamespace(mode="adaptive", ingest=Mock(return_value=self.verdict))
        self.mon.immune = SimpleNamespace(handle_signal=Mock(return_value=SimpleNamespace(status=None)))
        self.procs = bh.Processes(self.mon.emit, (), report_identity=True)
        self.context = {"pid": self.pid, "exe": self.actor[2]}
        self.stack.enter_context(patch.object(bh, "_process_exe_context", return_value=self.context))
        self.stack.enter_context(patch.object(bh, "same_process", side_effect=lambda ident: self.live == ident))
        self.stack.enter_context(patch.object(self_identity, "is_hearthav_process", return_value=False))
        self.read_start = self.stack.enter_context(patch.object(bridge, "read_proc_start_ticks",
                                                               side_effect=AssertionError("reparsed PID")))

    def _review(self, *, identity=actor, rule="mem.reflective_elf"):
        self.procs._emit_process_review("/fixture", self.actor[2], self.actor[0], "Review", rule, identity=identity)
        self.mon.log.emit.assert_called_with(
            "review", self.actor[2], f"Review (PID {self.pid})", rule_id=rule, context=self.context,
        )
        return self.mon.mesh.ingest.call_args.args[0]

    def test_matching_live_actor_keeps_the_observed_lifetime(self):
        obs = self._review()
        self.assertEqual((obs.pid, obs.start_ns), (self.pid, self.start))
        self.mon.immune.handle_signal.assert_called_once()
        sig = self.mon.immune.handle_signal.call_args.args[0]
        self.assertEqual((sig.pids, sig.expected_start_ticks), ((self.pid,), self.start))
        self.assertFalse(sig.corroborated or sig.canary_tripped)

    def test_log_delay_cannot_reassign_the_review_to_a_new_actor(self):
        for changed in (None, (self.actor[0], b"31002", self.actor[2]), (*self.actor[:2], "/fixture/bin/other")):
            with self.subTest(changed=changed):
                self.live = self.actor
                self.mon.log.emit.side_effect = lambda *a, **kw: setattr(self, "live", changed)
                with patch.object(bridge, "read_verified_proc_exe", side_effect=AssertionError("fresh exe")):
                    for rule in ("process.mapping_origin", "mem.reflective_elf"):
                        obs = self._review(rule=rule)
                        self.assertEqual((obs.pid, obs.start_ns), (0, 0))
                self.mon.immune.handle_signal.assert_not_called()

    def test_missing_observation_cannot_be_reconstructed_from_text_or_context(self):
        obs = self._review(identity=None)
        self.assertEqual((obs.pid, obs.start_ns), (0, 0))
        self.mon.immune.handle_signal.assert_not_called()

    def test_observed_identity_must_describe_the_process_being_reviewed(self):
        for sample in (("9876542", *self.actor[1:]), (*self.actor[:2], "/fixture/bin/other")):
            self.live = sample
            obs = self._review(identity=sample)
            self.assertEqual((obs.pid, obs.start_ns), (0, 0))
        self.mon.immune.handle_signal.assert_not_called()

    def test_changed_actor_after_fusion_receives_neither_response_nor_cue(self):
        def ingest(_obs):
            self.live = (*self.actor[:2], "/fixture/bin/other")
            cue = rules.CueCommand(rules.CUE_MEM_INSPECT, target_pid=self.pid)
            return rules.MeshVerdict(response_level=3, rule_id=self.verdict.rule_id, cues=(cue,))

        self.mon.mesh.ingest.side_effect = ingest
        with patch.object(bridge, "_execute_desktop_cue") as execute:
            obs = self._review()
            self.assertEqual((obs.pid, obs.start_ns), (self.pid, self.start))
            execute.assert_not_called()
        self.mon.immune.handle_signal.assert_not_called()

    def test_traps_and_high_risk_alerts_do_not_refresh_clean_copies_before_recovery(self):
        prep = rules.CueCommand(rules.CUE_IMMUNE_PRE_SHADOW)
        inspect = rules.CueCommand(rules.CUE_MEM_INSPECT, target_pid=self.pid)
        actor = (self.pid, self.start, self.actor[2])
        for rule, level, planes, preserve in (
            ("deception.major", 2, (), False),
            ("process.mapping_origin", 2, (rules.PLANE_DECEPTION,), False),
            ("process.mapping_origin", 3, (), False),
            ("process.mapping_origin", 2, (), True),
        ):
            with (
                self.subTest(rule=rule, level=level, planes=planes),
                patch.object(bridge, "recent_attributed_proc", return_value=actor[:2]),
                patch.object(bridge, "_execute_desktop_cue") as execute,
            ):
                self.mon.mesh.ingest.return_value = rules.MeshVerdict(
                    response_level=level, active_planes=planes, cues=(prep, inspect),
                )
                bridge.dispatch_monitor_signal(
                    self.mon, "review", self.actor[2], "Review", rule,
                    allow_response=False, observed_process=lambda: actor,
                )
                kinds = [c.args[1] for c in execute.call_args_list]
                self.assertEqual(kinds, [prep.cue_kind, inspect.cue_kind] if preserve else [inspect.cue_kind])

    def test_stale_trap_cannot_queue_work_for_the_next_process(self):
        inspect = rules.CueCommand(rules.CUE_MEM_INSPECT, target_pid=self.pid)
        self.mon.mesh.ingest.return_value = rules.MeshVerdict(response_level=2, cues=(inspect,))
        with (
            patch.object(bridge, "recent_attributed_proc", side_effect=[(self.pid, self.start), None]),
            patch.object(bridge, "_execute_desktop_cue") as execute,
        ):
            bridge.dispatch_monitor_signal(self.mon, "review", "Trap", "Review", "deception.canary")
            execute.assert_not_called()

    def test_mesh_heals_only_on_r4_even_if_observation_is_a_verified_trap(self):
        self.read_start.side_effect = None
        self.read_start.return_value = self.start
        with patch.object(bridge, "recent_attributed_proc", return_value=(self.pid, self.start)):
            for plane in (rules.PLANE_DECEPTION, rules.PLANE_MEMORY):
                trap = plane == rules.PLANE_DECEPTION
                obs = rules.MeshObservation(ts_ns=1, plane=plane, tactic=rules.TAC_IMPACT, e_value=9.0,
                                            pid=self.pid, start_ns=self.start, verified_trap=trap)
                for level in (3, 4, 5):
                    with self.subTest(plane=plane, level=level):
                        verdict = rules.MeshVerdict(response_level=level, rule_id=f"mesh.r{level}")
                        handle = self.mon.immune.handle_signal
                        handle.reset_mock()
                        self.assertEqual(bridge.dispatch_mesh_immune_response(self.mon, verdict, obs), level < 5)
                        if level == 5:
                            handle.assert_not_called()
                            continue
                        handle.assert_called_once()
                        sig = handle.call_args.args[0]
                        self.assertEqual(sig.expected_start_ticks, self.start)
                        self.assertEqual(sig.corroborated, level == 4)
                        self.assertEqual(sig.canary_tripped, level == 4 and trap)
                        self.assertGreaterEqual(sig.score, 0.7)


if __name__ == "__main__":
    unittest.main()
