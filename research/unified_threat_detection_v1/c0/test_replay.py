"""Regression checks for the production boundaries sampled by the public fixture."""

import json
import sys
import unittest
from unittest.mock import patch

from public import PLANES, canonical
from sources import DAEMON, MESH, MONITORING, ROOT, extracts, source_hashes

sys.path.insert(0, str(MONITORING))
import hearth_mesh_bridge as bridge
from inputs import TARGET, boundaries, intent, make_inputs
from mesh_replay import replay


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = make_inputs()

    def test_sources_and_extracts(self):
        self.assertIn(str((MESH / "tests.rs").relative_to(ROOT)), source_hashes())
        parser = extracts()["C0_PARSER"]
        self.assertIn(parser.split("\n", 1)[1], (DAEMON / "mesh_orch.rs").read_text())
        self.assertNotIn("apply_mesh_cut_the_fuse", parser)
        self.assertIn("def send_mesh_obs_ipc(", (MONITORING / "hearth_mesh_bridge.py").read_text())

    def test_no_live_reads_or_sends(self):
        with patch.object(bridge, "read_verified_proc_exe", side_effect=AssertionError), \
             patch.object(bridge.socket, "socket", side_effect=AssertionError):
            self.assertEqual(make_inputs(), self.data)
            self.assertEqual(intent(tier=1), [])
            for rule in ("", "mesh.none", "cue.mem_inspect", "wall.mesh_egress_hold",
                         "intent", "unsupported"):
                self.assertIsNone(bridge.observation_from_alert(
                    rule, "", **TARGET, read_proc_exe_fn=lambda _: ""))

    def test_wire_and_controls(self):
        frames = self.data["frames"]
        for p in PLANES:
            self.assertEqual(json.loads(frames[p])["plane"], p)
            self.assertEqual(len(frames[p].encode()), len(canonical(json.loads(frames[p]))))
            self.assertLessEqual(len(frames[p]), 512)
        for pair in ("sender_precision", "event_time", "physical", "cue", "loss"):
            self.assertEqual(frames[pair + ".0"], frames[pair + ".1"])
        for pair in ("cause", "generation", "object_token", "deputy"):
            self.assertNotEqual(frames[pair + ".0"], frames[pair + ".1"])
        self.assertEqual(self.data["side"]["fallback_ticks"][0]["start_ns"], 37)

    def test_later_response(self):
        example, = replay(self.data["side"]["deputy.1"])
        self.assertEqual((example["selector"]["level"], example["final"]["level"]), (0, 2))
        cluster = replay(self.data["side"]["cluster"])
        self.assertEqual(cluster[1]["final"]["rule"], "mesh.r3_cluster_swarm")
        self.assertLess(cluster[1]["selector"]["level"], 3)

    def test_identity_echo_loss_and_time(self):
        side = self.data["side"]
        self.assertEqual(replay(side["physical.1"])[0]["final"]["rule"], "mesh.echo_rejected")
        self.assertEqual([r["final"]["frozen"] for r in replay(side["loss_recovery"])],
                         [True, True, False])
        self.assertEqual([r["py_bridge"] for r in boundaries()], [True, True, False])
        self.assertEqual(len({canonical(replay(t)[-1]) for t in self.data["transfer"]}), 1)
