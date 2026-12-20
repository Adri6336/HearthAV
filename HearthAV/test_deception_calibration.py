# SPDX-License-Identifier: GPL-2.0-only
"""Numerical references and synthetic scoring controls. No active manager."""
from itertools import combinations
import math
import unittest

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

    def test_scoring_proxy_keeps_finite_weight_when_document_pool_rotates(self):
        # A window may span multiple groups of monitored files.
        score, weight, immediate = d.EvidenceEngine()._calibrate(
            d.PILLAR_COLD_REAL, distinct_targets=7, distinct_dirs=5, total_cold=6, armed_cold=3)
        self.assertEqual((score, weight, immediate), (14.0, 1e-12, True))


class Timing(unittest.TestCase):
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
