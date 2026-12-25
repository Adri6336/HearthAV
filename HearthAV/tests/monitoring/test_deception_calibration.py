# SPDX-License-Identifier: GPL-2.0-only
"""Numerical references and synthetic scoring controls. No active manager."""
from contextlib import redirect_stdout
import io
from itertools import combinations
import json
import math
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import deception as d


class NumericalHelpers(unittest.TestCase):
    def test_hypergeometric_tail_matches_all_small_finite_populations(self):
        # Enumerating the actual subsets is independent of the production formula.
        for total in range(8):
            for draws in range(total + 1):
                samples = list(combinations(range(total), draws))
                for armed in range(total + 1):
                    counts = [sum(item < armed for item in sample) for sample in samples]
                    for hits in range(total + 2):
                        expected = sum(x >= hits for x in counts) / len(samples)
                        self.assertEqual(d.hypergeometric_tail_p(total, armed, draws, hits), expected,
                                         (total, armed, draws, hits))

    def test_hypergeometric_tail_below_policy_floor(self):
        self.assertEqual(d.hypergeometric_tail_p(500, 48, 48, 48), 1 / math.comb(500, 48))
        self.assertEqual(d.hypergeometric_tail_p(10, 3, 0, 1), 0.0)

    def test_poisson_tail_does_not_subtract_nearly_equal_values(self):
        for rate, hits, expected in ((0.0025, 4, 1.6243523467546413e-12),
                                     (0.0125, 6, 5.241733612647546e-15),
                                     (0.0025, 48, 1.014257085604019e-186)):
            value = d.poisson_upper_tail_p(rate, hits)
            self.assertTrue(math.isclose(value, expected, rel_tol=1e-11), (rate, hits, value))
        self.assertEqual(d.poisson_upper_tail_p(0.0, 1), 0.0)
        self.assertEqual(d.poisson_upper_tail_p(0.0, 0), 1.0)

    def test_poisson_both_sides_of_the_mean(self):
        # Adjacent upper tails differ by exactly the mass at the lower count.
        for rate in (0.05, 1.0, 8.0):
            for hits in range(15):
                p = d.poisson_upper_tail_p(rate, hits)
                q = d.poisson_upper_tail_p(rate, hits + 1)
                self.assertTrue(0 <= q <= p <= 1)
                mass = math.exp(-rate) * rate**hits / math.factorial(hits)
                self.assertTrue(math.isclose(p - q, mass, rel_tol=1e-11), (rate, hits))

    def test_combination_formula_does_not_clip_inputs_or_output(self):
        self.assertEqual(d.fisher_combined_p([]), 1.0)
        self.assertEqual(d.fisher_combined_p([1, 1]), 1.0)
        self.assertEqual(d.fisher_combined_p([1, 0]), 0.0)
        product = 1e-23 * 0.9
        self.assertTrue(math.isclose(d.fisher_combined_p([1e-23, 0.9]),
                                     product * (1 - math.log(product)), rel_tol=1e-11))

    def test_log_odds_respect_neutral_evidence_and_certain_priors(self):
        for prior in (0.0, 1e-12, 0.005, 1 - 1e-12, 1.0):
            self.assertEqual(d.bayesian_posterior(0.0, prior), prior)
        self.assertEqual(d.bayesian_posterior(80.0, 0.0), 0.0)
        self.assertEqual(d.bayesian_posterior(-80.0, 1.0), 1.0)
        self.assertTrue(math.isclose(d.bayesian_posterior(-80.0, 1e-12),
                                     1.80485138784722e-47, rel_tol=1e-11))

    def test_invalid_model_parameters_do_not_invent_probabilities(self):
        for routine, args in ((d.hypergeometric_tail_p, (3, 4, 2, 1)),
                              (d.hypergeometric_tail_p, (3, 2, 4, 1)),
                              (d.poisson_upper_tail_p, (-1, 1)),
                              (d.poisson_upper_tail_p, (math.nan, 1)),
                              (d.fisher_combined_p, ([0.4, 1.2],)),
                              (d.bayesian_posterior, (0, math.nan))):
            with self.subTest(routine=routine.__name__, args=args), self.assertRaises(ValueError):
                routine(*args)

    def test_fixed_interactive_weights_skip_unused_model_calculations(self):
        engine = d.EvidenceEngine()
        with patch.object(d.deception_evidence, "hypergeometric_tail_p", wraps=d.hypergeometric_tail_p) as hyper, \
             patch.object(d.deception_evidence, "poisson_upper_tail_p", wraps=d.poisson_upper_tail_p) as poisson:
            for documents, folders in ((1, 1), (1, 2), (2, 1)):
                value = engine._calibrate(d.PILLAR_COLD_REAL, interactive_human=True,
                                          distinct_targets=documents, distinct_dirs=folders)
                self.assertEqual(value, (0.6, 0.5, False))
            hyper.assert_not_called()
            poisson.assert_not_called()
            engine._calibrate(d.PILLAR_COLD_REAL, interactive_human=True, distinct_targets=2, distinct_dirs=2)
            hyper.assert_called_once()
            poisson.assert_called_once()

    def test_scoring_proxy_keeps_finite_weight_when_document_pool_rotates(self):
        # A window may span multiple groups of monitored files.
        score, weight, immediate = d.EvidenceEngine()._calibrate(
            d.PILLAR_COLD_REAL, distinct_targets=7, distinct_dirs=5, total_cold=6, armed_cold=3)
        self.assertEqual((score, weight, immediate), (14.0, 1e-12, True))


class Timing(unittest.TestCase):
    def test_short_weight_plateau_and_first_decayed_point(self):
        # Recompute the original cap independently, including just outside
        # the window where the first point must lose its boost.
        end = d.FAST_WINDOW_SECONDS
        self.assertGreaterEqual(1.05 * math.exp(-end / d.DECAY_TAU_SECONDS), 1.0)
        for interval in (0.0, end - 1, end, math.nextafter(end, math.inf), end + 1,
                         d.DECAY_TAU_SECONDS, 3 * d.DECAY_TAU_SECONDS):
            engine = d.EvidenceEngine()
            engine.record(d.PILLAR_CANARY_MUTATION, 0.0, target_id="one")
            result = engine.record(d.PILLAR_CANARY_MUTATION, interval, target_id="two")
            llr = math.log(.92 / 1e-5)
            weight = math.exp(-interval / d.DECAY_TAU_SECONDS)
            if interval <= end:
                weight = min(1., weight * 1.05)
            self.assertEqual(result["sprt_llr"], round(llr * weight + llr, 3), interval)
            self.assertTrue(result["major"])

    def test_repeat_still_preserves_immediate_alert_and_raw_window_eviction(self):
        engine = d.EvidenceEngine()
        first = engine.record(d.PILLAR_ACTIVE_TRAP, 0., target_id="one")
        for i in range(1, engine.events.maxlen + 1):
            repeat = engine.record(d.PILLAR_ACTIVE_TRAP, i * .01, target_id="one")
            self.assertEqual(repeat["reason_code"], "tier_zero_invariant")
            self.assertTrue(repeat["major"])
            self.assertFalse(repeat["emit_major"])
            self.assertEqual(repeat["martingale_log"], first["martingale_log"])
        self.assertEqual(engine.total_signals, engine.events.maxlen + 1)
        self.assertEqual(repeat["sprt_llr"], 0.)
        self.assertEqual(repeat["active_pillars"], [])

    def test_repeat_check_expires_at_thirty_seconds(self):
        for elapsed, counted in ((29.999, False), (30., True), (30.001, True)):
            engine = d.EvidenceEngine()
            engine.record(d.PILLAR_CANARY_MUTATION, 0.0, target_id="one")
            engine.record(d.PILLAR_CREDENTIAL, 1.0, target_id="one")
            engine.record(d.PILLAR_CANARY_MUTATION, elapsed, target_id="one")
            self.assertEqual(engine.events[-1]["llr"] > 0, counted)

    def test_inclusive_twenty_milliseconds_is_stable_across_clock_origins(self):
        baseline = d.react_cadence_llr([0.0, 0.02, 0.04])
        self.assertGreater(baseline[0], 0)
        for offset in (0, 1_000, 1_000_000):
            self.assertEqual(d.react_cadence_llr([offset + i * 0.02 for i in range(3)]), baseline)
            for delta in (0.0, 0.019999, 60.000001):
                self.assertEqual(d.react_cadence_llr([offset + i * delta for i in range(3)]), (0.0, 1.0))

    def test_duplicate_bursts_preserve_weight_and_count_raw_notifications(self):
        engine = d.EvidenceEngine()
        first = engine.record(d.PILLAR_COLD_REAL, 0.0, target_id="doc", dir_id="drawer")
        for dt in (0.2, 0.5, 3.0, 7.0, 14.0):
            value = engine.record(d.PILLAR_COLD_REAL, dt, target_id="doc", dir_id="drawer")
            self.assertEqual((value["sprt_llr"], value["martingale_log"]),
                             (first["sprt_llr"], first["martingale_log"]))
            self.assertFalse(value["emit_major"])
        self.assertEqual(engine.total_signals, 6)


class ScoringStatus(unittest.TestCase):
    def setUp(self):
        self.manager = object.__new__(d.DeceptionManager)
        self.manager.__dict__.update(
            manifest=dict(decoys=[], zombies=[]), armed_cold={}, wd_map={}, cold_candidates={},
            listeners_requested=False, watch_gap=False, event_overflows=0, attribution_timeouts=0,
            listener_config_current=True, emit=Mock(), engine=d.EvidenceEngine())

    def test_new_session_distinguishes_no_events_from_a_risk_estimate(self):
        first = self.manager.summary()
        self.assertEqual(first["score_model"], "heuristic")
        self.assertFalse(first["score_calibrated"])
        self.assertIsNone(first["last_decision_score"])
        self.assertIsNone(first["last_decision_emitted_major"])
        self.assertIsNone(first["last_decision_threshold"])
        self.assertIsNone(first["last_decision_sensitivity"])
        self.assertEqual(first["score_scope"], "monitor_session")
        self.assertIn("posterior", first["score_note"])
        self.assertEqual(first["posterior"], d.PRIOR_INTRUSION)
        self.assertEqual(first["major_count"], 0)

    def test_change_of_settings_preserves_last_decision_and_updates_live_threshold(self):
        value = self.manager.engine.record(d.PILLAR_COLD_REAL, 10.0, target_id="synthetic-document")
        self.manager.set_sensitivity("cautious")
        status = self.manager.summary()
        self.assertEqual(status["sensitivity"], "cautious")
        self.assertFalse(status["last_decision_emitted_major"])
        self.assertEqual(status["threshold"], 11.5)
        self.assertEqual(status["last_decision_threshold"], 10.0)
        self.assertEqual(status["last_decision_sensitivity"], "balanced")
        self.assertEqual(status["last_decision_score"], value["score"])
        self.assertEqual(status["last_decision_score"], value["sprt_llr"])
        self.assertNotIn("synthetic-document", json.dumps(status))
        for key in ("sprt_llr", "martingale_log", "fisher_neg_log_p", "posterior"):
            self.assertEqual(status[key], value[key])
        self.manager.engine.record(d.PILLAR_COLD_REAL, 20.0, target_id="second")
        self.assertEqual(self.manager.summary()["last_decision_threshold"], 11.5)
        self.assertTrue(self.manager.summary()["last_decision_emitted_major"])

    def test_legacy_score_in_live_report_is_labeled_without_rewriting_record(self):
        previous = {"active": True, "posterior": 0.998}
        output = io.StringIO()
        with patch.dict(sys.modules, events=Mock(status=lambda: {"active": True, "deception": previous})), \
             redirect_stdout(output):
            self.assertEqual(d.cli(["status"]), 0)
        report = json.loads(output.getvalue())
        self.assertFalse(report["score_calibrated"])
        self.assertEqual(report["posterior"], 0.998)
        self.assertNotIn("score_calibrated", previous)

    def test_observed_doc_activity_has_correct_labels_and_unchanged_severity(self):
        # Single real dormant document open + write stays advisory (AUD-015: no single-file MAJOR_ALERT)
        item = dict(path=Path("synthetic-document"), role="cold_real", pillar=d.PILLAR_COLD_REAL,
                    dir_id="group", target_id="document")
        decoy = dict(path=Path("synthetic-decoy"), role="doc_ransom", pillar=d.PILLAR_CANARY_MUTATION,
                     dir_id="group", target_id="decoy")
        self.manager.wd_map = {1: item, 2: decoy}
        self.manager.armed_cold = {"file": item}
        with patch.object(d, "_attribute_open_path", return_value=(None, "", False)), \
             patch.object(d, "_seat_recently_active", return_value=False):
            self.manager._handle_inotify_event(1, d.IN_OPEN, 10.0)
            self.manager._handle_inotify_event(1, d.IN_CLOSE_WRITE, 20.0)
            self.manager._handle_inotify_event(2, d.IN_CLOSE_WRITE, 30.0)
        events = self.manager.emit.call_args_list
        self.assertEqual([(call.args[0], call.kwargs["rule_id"]) for call in events], [
            ("review", "deception.cold_sweep"),
            ("review", "deception.canary_mutation"),
            ("review", "deception.canary_mutation"),
            ("match", "deception.major"),
        ])
        self.assertNotIn("multiple", events[0].args[2].lower())
        self.assertNotIn("decoy", " ".join(events[1].args[1:]).lower())
        self.assertNotIn("confidence", events[3].args[2].lower())
        for call in events:
            self.assertNotIn("synthetic-document", str(call))
            self.assertNotIn("synthetic-decoy", str(call))
        for phrase in ("disconnect", "full scan", "offline scan"):
            self.assertIn(phrase, events[3].args[2].lower())

    def test_previous_descriptions_still_map_to_the_same_ids(self):
        import alert_rules
        old = {
            "High-confidence intrusion trap threshold reached. Disconnect from the network immediately, "
            "run a full scan, and run an offline scan from trusted recovery media.": "major",
            "Multiple dormant files were accessed outside normal interactive activity.": "cold_sweep",
            "A protected decoy file was modified, renamed, or deleted.": "canary_mutation",
            "A decoy credential or retired key was read.": "credential_read",
            "Anti-monitoring or trap-discovery reconnaissance was detected.": "meta_recon",
        }
        for message, suffix in old.items():
            rule = "deception." + suffix
            self.assertEqual(alert_rules.SIGNALS[message], rule)
            self.assertNotEqual(alert_rules.DESCRIPTIONS[rule], message)
        self.assertEqual(alert_rules.DESCRIPTIONS["deception.major"], d.MAJOR_ALERT)
