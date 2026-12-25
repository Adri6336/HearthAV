#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Replay ordinary local activity against the production learning and checkpoint paths."""
import copy
import json
from pathlib import Path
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
import preferences


def features(name, text, mode=0o644):
    return a.file_features(Path(name), text, SimpleNamespace(st_size=len(text), st_mode=mode))


def routine(i):
    text = f"Minutes for account {i}, forecast columns A-D. Budget review.\n".encode()
    return features("minutes.md" if i % 2 else "report.txt", text * (1 + i % 30))


def process(i):
    return [0., 0., 0., a.scale((i % 8) + 9, 9), 0., 0., 0., a.scale(i % 31 * 256),
            a.scale(i % 17 * 1024), a.scale(i % 4, 6), a.scale(i % 6 + 1, 8), 0.]


def documents():
    for count in range(1, 9):
        for name, line, mode in (
            ("report.txt", b"West storefront.\n", 0o644),
            ("minutes.md", b"## Field notes\n- as needed\n", 0o644),
            ("help.md", b"Website https://example.invalid/\n", 0o644),
            ("app.desktop", b"[Desktop Entry]\nName=Example\n", 0o644),
            ("values.py", b"from math import sqrt\n", 0o644),
            ("math.py", b"def area(side): return side * side\n", 0o755),
            ("values.js", b"export const length = 20\n", 0o644),
            ("log.txt", b"Entries for revision 13\n", 0o644),
        ):
            yield features(name, line * count, mode)


class Restart(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.now = 1.
        for hook in (patch.object(events, "STATE", self.directory),
                     patch.object(preferences, "STATE", self.directory),
                     patch.object(a.time, "monotonic", lambda: self.now)):
            hook.start()
            self.addCleanup(hook.stop)
        self.profile = a.Baseline()

    def saved(self):
        return preferences.private_json(a.MODEL, 65536)

    def epoch(self, minute):
        for i in range(16):
            j = minute * 16 + i
            self.profile.score("file", j, routine(j), True, "balanced")
            self.profile.score("process", j, process(j), True, "balanced")
        self.now += 60
        if (minute + 1) % 3 == 0 or minute == 39:
            self.profile.checkpoint(True)

    def test_replay_before_and_after_warmup(self):
        examples = {"file": list(documents()), "process": [process(1000 + i) for i in range(64)]}
        for minute in range(60):
            self.epoch(minute)
            if minute + 1 not in (3, 30, 40, 60):
                continue
            restored = a.Baseline.from_disk(self.saved())
            with self.subTest(minute=minute + 1):
                self.assertEqual(restored.summary(), self.profile.summary())
                self.assertEqual(restored.drift_telemetry(), self.profile.drift_telemetry())
                for kind, vectors in examples.items():
                    live = self.profile.models[kind]
                    other = restored.models[kind]
                    self.assertEqual(live.anchor_weights, other.anchor_weights)
                    for sensitivity in a.THRESHOLDS:
                        before = live.alerts
                        for vec in vectors:
                            self.assertEqual(live.observe(vec, False, sensitivity),
                                             other.observe(vec, False, sensitivity))
                        self.assertEqual(live.alerts, other.alerts)
                        live.alerts = other.alerts = before
        # Continue through a drift-window rollover. The same fresh, eligible
        # observations must produce identical training decisions and weights.
        for j in range(80):
            if j % 16 == 0:
                self.now += 60
            for kind, vector in (("file", routine(j)), ("process", process(j))):
                args = (kind, ("new", j), vector, True, "balanced")
                self.assertEqual(restored.score(*args), self.profile.score(*args))
        for kind in examples:
            self.assertEqual(vars(restored.models[kind]), vars(self.profile.models[kind]))
        self.assertEqual(restored.drift_telemetry(), self.profile.drift_telemetry())

    def test_learning_candidates_and_returned_reviews_are_distinct(self):
        for minute in range(40):
            self.epoch(minute)
        for profile in (self.profile, a.Baseline.from_disk(self.saved())):
            m = profile.models["file"]
            before = m.samples, m.alerts
            reviews = sum(profile.score("file", ("example", i), x, False, "balanced")
                          for i, x in enumerate(documents()))
            self.assertEqual(m.samples, before[0])
            self.assertEqual(m.alerts - before[1], 16)
            self.assertEqual(reviews, 1)
            self.assertFalse(any(profile.score("process", ("example", i), process(i), False, "balanced")
                                 for i in range(64)))

    def test_monitor_observer_replays_the_same_learning_and_review_counts(self):
        import monitor

        templates = (
            ("notes.md", b"# Meeting notes\n- Tea and coffee\n", 0o644),
            ("stock.txt", b"Record 123, quantity 4, value 100\n", 0o644),
            ("help.md", b"Project homepage https://example.invalid/\n", 0o644),
            ("chart.py", b"def scale(width): return width * 5\n", 0o644),
            ("grid.js", b"export const columns = 24\n", 0o644),
            ("sheet.desktop", b"[Desktop Entry]\nName=Worksheet\n", 0o644),
            ("summary.py", b"def total(values): return sum(values)\n", 0o755),
            ("draft.txt", b"Latest plan for the week\n", 0o644),
        )
        all_types = tuple(range(len(templates)))
        worker = monitor.Scans(monitor.Queue(), self.fail)
        worker.settings = dict(preferences.DEFAULTS, learn=True, sensitivity="balanced")

        def replay(profile, minutes, stream):
            worker.profile = profile
            model = profile.models["file"]
            before = model.samples, model.alerts
            reviews = 0
            for minute in range(minutes):
                for j in range(16):
                    i = minute * 16 + j
                    name, text, mode = templates[stream[i % len(stream)]]
                    data = text * (1 + (i // len(stream)) % 15)
                    st = SimpleNamespace(st_dev=4, st_ino=i + 1, st_ctime_ns=int(self.now * 1e9),
                                         st_mode=mode, st_size=len(data))
                    reviews += worker.observe(Path(name), data, st, True) == a.ALERT
                self.now += 60
                if (minute + 1) % 3 == 0:
                    profile.checkpoint(True)
            return model.samples - before[0], model.alerts - before[1], reviews

        for label, stream in (("notes", (0, 1, 7)), ("mixed", all_types), ("source", (3, 4, 6))):
            with self.subTest(profile=label):
                live = a.Baseline()
                self.assertEqual(replay(live, 30, stream)[1:], (0, 0))
                self.assertTrue(live.models["file"].ready())
                restored = a.Baseline.from_disk(self.saved())
                start = self.now
                expected = replay(live, 8, all_types)
                self.now = start
                self.assertEqual(replay(restored, 8, all_types), expected)
                self.assertEqual(restored.summary(), live.summary())

    def test_reuse_calibration_until_the_next_accepted_observation(self):
        model = self.profile.models["process"]
        for i in range(150):
            model.observe(process(i), True, "balanced")
        guard = a._aux(model)
        self.assertEqual(len(guard.loss_window), a.ROBUST_WINDOW)
        expected = guard.robust_stats(model.mean, model.variance)
        with patch("builtins.sorted", side_effect=AssertionError("redundant calibration sort")):
            self.assertEqual(guard.robust_stats(model.mean, model.variance), expected)
        before = model.samples
        model.observe(process(151), True, "balanced")
        self.assertEqual(model.samples, before + 1)
        reference = a._GuardState()
        reference.loss_window.extend(guard.loss_window)
        self.assertEqual(guard.robust_stats(model.mean, model.variance),
                         reference.robust_stats(model.mean, model.variance))

    def test_paused_or_disabled_time_does_not_age_a_cold_profile(self):
        self.epoch(0)
        self.profile.pause(True)
        self.now += 3600
        self.profile.checkpoint(True)
        self.profile.pause(False)
        self.now += 3600
        self.profile.checkpoint(False)
        self.assertFalse((self.directory / a.MODEL).exists())
        self.now += 60
        self.profile.checkpoint(True)
        restarted = a.Baseline.from_disk(self.saved())
        self.assertEqual(restarted.models["file"].age, 60.)
        self.assertEqual(restarted.drift_telemetry(), self.profile.drift_telemetry())
        self.assertFalse(restarted.seen or restarted.used or restarted.last_alert or restarted.last_score)

    def test_v2_disk_migration_preserves_numeric_profiles(self):
        for minute in range(30):
            self.epoch(minute)
        models = {k: vars(m) for k, m in self.profile.models.items()}
        key = a._load_or_create_key(self.directory, create=True)
        envelope = {"version": 2, "state": models, "mac": a.sign_state(models, key)}
        events.save(a.MODEL, envelope)
        restored = a.Baseline.from_disk(self.saved())
        self.assertEqual(self.profile.summary(), restored.summary())
        self.assertTrue(restored.dirty)
        restored.checkpoint(False)
        self.assertEqual(self.saved(), envelope)
        with patch.object(events, "save", side_effect=OSError("no space")), self.assertRaises(OSError):
            restored.checkpoint(True)
        self.assertEqual(self.saved(), envelope)
        self.assertTrue(restored.dirty)
        restored.checkpoint(True)
        current = self.saved()
        self.assertEqual(current["version"], 3)
        self.assertEqual(current["state"]["models"], models)
        self.assertEqual(a.Baseline.from_disk(current).summary(), restored.summary())
        self.assertEqual(restored.drift_telemetry()["file"]["window_samples"], 0)

    def test_v3_semantic_validation_and_private_bound(self):
        for minute in range(3):
            self.epoch(minute)
        saved = self.saved()
        self.assertEqual(saved["version"], 3)
        self.assertNotIn("minutes.md", json.dumps(saved))
        key = a._load_or_create_key(self.directory)
        for field, value in (("loss_window", [0.] * 129), ("loss_window", [True]),
                             ("anchor_frozen", True), ("window_updates", 64),
                             ("drift_clamped_updates", -1), ("peak_drift_l2", 1.),
                             ("unexpected", "field")):
            with self.subTest(field=field):
                altered = copy.deepcopy(saved)
                altered["state"]["guards"]["file"][field] = value
                with self.assertRaises(ValueError):
                    a.Baseline.from_disk(altered)
                altered["mac"] = a.sign_state(altered["state"], key)
                with self.assertRaises(ValueError):
                    a.Baseline.from_disk(altered)

    def test_clamped_drift_and_calibration_weights_survive_restart(self):
        model = self.profile.models["process"]
        for i in range(600):
            model.observe(process(i), True, "balanced")
            if i + 1 == a.WARM:
                model.age = float(a.MIN_AGE)
        self.profile.checkpoint(True)
        saved = self.saved()
        restored = a.Baseline.from_disk(saved)
        telemetry = restored.drift_telemetry()["process"]
        self.assertGreater(telemetry["drift_clamped_updates"], 0)
        self.assertLessEqual(telemetry["anchor_drift_l2"], a.MAX_ANCHOR_DRIFT_L2)
        self.assertEqual(telemetry, model.drift_telemetry())
        key = a._load_or_create_key(self.directory)
        for field in ("anchor_encoder", "window_decoder"):
            with self.subTest(field=field):
                altered = copy.deepcopy(saved)
                altered["state"]["guards"]["process"][field][0][0] = 8.
                altered["mac"] = a.sign_state(altered["state"], key)
                with self.assertRaises(ValueError):
                    a.Baseline.from_disk(altered)
        # Restored weights must not alias either the reader or another load.
        other = a.Baseline.from_disk(saved)
        restored.models["process"].observe(process(42), True, "balanced")
        self.assertEqual(vars(other.models["process"]), vars(model))
        self.assertEqual(a.Baseline.from_disk(saved).drift_telemetry(), self.profile.drift_telemetry())

    def test_long_lived_full_models_fit_the_private_loader(self):
        # Long JSON float representations and two full loss windows with
        # every matrix present. No sample identities or vectors persisted.
        for model in self.profile.models.values():
            for i in range(a.WARM):
                model.observe(process(i), True, "balanced")
            model.age = 100. * 366 * 86400
            for matrix in (model.encoder, model.decoder):
                for row in matrix:
                    row[:] = [-2.2250738585072014e-308] * len(row)
            model.observe(process(1), False, "balanced")
        self.profile.checkpoint(True)
        self.assertLess((self.directory / a.MODEL).stat().st_size, 65536)
        restored = a.Baseline.from_disk(self.saved())
        self.assertEqual(restored.drift_telemetry(), self.profile.drift_telemetry())
        self.assertEqual(restored.summary(), self.profile.summary())


if __name__ == "__main__":
    unittest.main()
