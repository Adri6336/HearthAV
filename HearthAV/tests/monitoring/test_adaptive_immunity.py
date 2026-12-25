#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic vectors and inert strings only. No ClamAV database or network needed."""
import copy
import json
from pathlib import Path
import random
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import adaptive as a
import events
import monitor
import scanner


NORMAL = [0., 1., 0., .3, .55] + [0.] * 7
PAIR = [0., 1., 0., .3, .55, 1., 0., 1., 0., 0., 0., 0.]


def warmed():
    profile = a.Baseline()
    model = profile.models["file"]
    for _ in range(a.WARM):
        model.observe(NORMAL, True, "balanced")
    model.age = float(a.MIN_AGE)
    return profile


def features(data, name="example.py", mode=0o644):
    return a.file_features(Path(name), data, SimpleNamespace(st_size=len(data), st_mode=mode))


class FileContext(unittest.TestCase):
    def test_samples_include_middle_and_end_of_supplied_buffer(self):
        data = bytearray(b" " * scanner.SAMPLE)
        mid = len(data) // 2
        data[mid:mid+7] = b"KEY4.DB"
        data[-24:] = b"https://example.invalid/"
        with patch.object(a, "entropy", wraps=a.entropy) as measure:
            vector = features(bytes(data))
            self.assertLessEqual(len(measure.call_args.args[0]), 16384)
        self.assertEqual((vector[5], vector[7]), (1., 1.))
        binary = features(b"\x7fELF" + bytes(data), "x.bin", 0o755)
        self.assertEqual((binary[0], binary[5], binary[7]), (1., 1., 1.))

    def test_no_token_joined_across_a_gap(self):
        data = b" " * 8188 + b"key4" + b" " * 8192 + b".db " + b" " * 16380
        self.assertEqual(features(data)[7], 0.)

    def test_local_service_management_keeps_the_regular_threshold(self):
        local = features(b"labels subprocess.run and systemctl --user")
        self.assertEqual((local[6], local[8]), (1., 1.))
        self.assertFalse(a._corroborated_file(local))
        self.assertTrue(a._corroborated_file(features(b"labels systemctl --user and b64decode")))

    def test_pair_lowers_threshold_without_overriding_loss(self):
        p = warmed()
        m = p.models["file"]
        ordinary, loss, threshold, _ = m.observe(PAIR, False, "balanced")
        self.assertFalse(ordinary)
        self.assertLess(loss, threshold)
        self.assertTrue(p.score("file", 1, PAIR, False, "balanced"))
        last = p.summary()["file"]["last"]
        self.assertTrue(last["corroborated"])
        self.assertTrue({"remote", "secrets"}.issubset(last["factors"]))
        self.assertEqual(last["threshold"], a.THRESHOLDS["balanced"][1])
        self.assertEqual(m.samples, a.WARM)
        # A matching context alone cannot produce a review.
        m = a.Model()
        m.samples, m.age = a.WARM, float(a.MIN_AGE)
        for row, target in zip(m.decoder, PAIR):
            row[:] = [0.] * a.H + [8. if target == 1. else -8. if target == 0. else 0.]
        self.assertFalse(m.observe(PAIR, True, "balanced", corroborated=True)[0])
        self.assertEqual(m.samples, a.WARM)

    def test_synthetic_controls_and_rate_limit(self):
        p = warmed()
        rng = random.Random(760)
        for index in range(250):
            x = NORMAL.copy()
            x[3] += rng.uniform(-.05, .05)
            x[4] += rng.uniform(-.05, .05)
            self.assertFalse(p.score("file", index, x, False, "balanced"))
        for index in (1, 5, 7):
            x = PAIR.copy()
            x[index] = 0.
            self.assertFalse(p.score("file", ("control", index), x, False, "balanced"))
        self.assertTrue(p.score("file", 250, PAIR, False, "balanced"))
        self.assertFalse(p.score("file", 251, PAIR, False, "balanced"))
        self.assertEqual(p.models["file"].alerts, 2)

    def test_monitor_opt_out_and_advisory_only(self):
        found = []
        worker = monitor.Scans(monitor.Queue(), lambda *args: found.append(args))
        worker.profile = warmed()
        worker.settings = dict(worker.settings, learn=False, auto_quarantine=True)
        worker.responder = object()
        engine = SimpleNamespace(scan=lambda fd: None)
        with tempfile.TemporaryDirectory() as folder, patch.object(monitor.response, "request") as request:
            path = Path(folder) / "demo.py"
            path.write_bytes(b" " * 32000 + b"labels key4.db and https://example.invalid")
            worker.check(path, engine)
            self.assertFalse(found)
            self.assertFalse(worker.profile.seen)
            worker.settings["learn"] = True
            worker.check(path, engine)
            self.assertEqual([row[:3] for row in found], [("review", path, a.ALERT)])
            self.assertEqual(len(found[0][3]), 64)
            request.assert_not_called()


class Training(unittest.TestCase):
    def test_repeated_group_reserves_space_and_expires(self):
        with patch.object(a.time, "monotonic", return_value=10.) as clock:
            p = a.Baseline()
            for i in range(500):
                p.score("file", i, NORMAL, True, "balanced")
            self.assertEqual(p.used["file"], a.FILE_GROUP_LIMIT)
            for i in range(500):
                vector = NORMAL.copy()
                vector[3] = (i % 9) / 8
                p.score("file", ("other", i), vector, True, "balanced")
            self.assertEqual(p.used["file"], 64)
            self.assertEqual(sum(p.file_groups.values()), 64)
            clock.return_value += 60
            p.score("file", 0, NORMAL, True, "balanced")
            self.assertEqual(sum(p.file_groups.values()), 1)
            self.assertEqual(p.models["file"].samples, 65)

    def test_suspicious_or_ineligible_files_cannot_train_during_warmup(self):
        p = a.Baseline()
        for index in range(5, a.D):
            vector = NORMAL.copy()
            vector[index] = 1.
            self.assertFalse(p.score("file", index, vector, True, "balanced"))
        self.assertFalse(p.score("file", 20, PAIR, True, "balanced"))
        self.assertFalse(p.score("file", 21, NORMAL, False, "balanced"))
        self.assertFalse(p.dirty or p.used or p.file_groups)
        self.assertEqual(p.models["file"].samples, 0)

    def test_warmed_model_learns_single_low_risk_cues_only(self):
        p = warmed()
        for index in range(5, a.D):
            vector = NORMAL.copy()
            vector[index] = 1.
            before = p.models["file"].samples
            p.score("file", index, vector, True, "balanced")
            self.assertEqual(p.models["file"].samples - before, int(index in (5, 6, 9, 10)))
        before = p.models["file"].samples
        p.score("file", 13, PAIR, True, "balanced")
        p.score("file", 14, NORMAL, False, "balanced")
        self.assertEqual(p.models["file"].samples, before)

    def test_outliers_pay_no_training_cost_before_or_after_age_gate(self):
        p = a.Baseline()
        model = p.models["process"]
        for _ in range(a.WARM):
            model.observe([0.] * a.D, True, "balanced")
        before = copy.deepcopy(vars(model))
        self.assertFalse(p.score("process", 1, [1.] * a.D, True, "balanced"))
        self.assertEqual(vars(model), before)
        self.assertFalse(p.dirty)
        model.age = float(a.MIN_AGE)
        self.assertTrue(p.score("process", 2, [1.] * a.D, True, "balanced"))
        self.assertFalse(p.used)
        self.assertEqual(model.samples, a.WARM)
        self.assertEqual(model.encoder, before["encoder"])
        for index in range(64):
            p.score("process", 3 + index, [0.] * a.D, True, "balanced")
        self.assertEqual(model.samples, a.WARM + 64)

    def test_invalid_features_never_consume_quota_or_identity(self):
        p = a.Baseline()
        for value in (float("nan"), float("inf"), -1., 1.1):
            with self.assertRaises(ValueError):
                p.score("file", 1, [value] * a.D, True, "balanced")
        self.assertFalse(p.seen or p.used or p.file_groups)

    def test_checkpoint_stays_compatible_and_private(self):
        p = a.Baseline()
        p.score("file", "private path", NORMAL, True, "balanced")
        with patch.object(events, "save") as save, patch.object(a, "_load_or_create_key", return_value=b"k"*32):
            p.checkpoint(False)
            save.assert_not_called()
            p.checkpoint(True)
        name, envelope = save.call_args.args
        state = envelope["state"]
        self.assertTrue(a.verify_state(state, envelope["mac"], b"k"*32))
        self.assertEqual(name, "baseline-v1.json")
        self.assertEqual(set(state), {"models", "guards"})
        self.assertEqual(set(state["models"]), {"file", "process"})
        self.assertEqual(set(state["guards"]), {"file", "process"})
        self.assertEqual(set(state["models"]["file"]),
                         {"encoder", "decoder", "age", "alerts", "samples", "mean", "variance"})
        raw = json.dumps(state)
        self.assertNotIn("private path", raw)
        self.assertEqual(a.Baseline(json.loads(raw)["models"]).summary(), p.summary())


if __name__ == "__main__":
    unittest.main()
