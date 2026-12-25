#!/usr/bin/env python3
"""Independent unit tests for stats_eval.py against exact mathematical references."""

from __future__ import annotations

import itertools
import math
import unittest

import stats_eval as se


class TestBetaAndBinomial(unittest.TestCase):
    def test_regularized_incomplete_beta_closed_forms(self) -> None:
        # I_x(1, 1) == x
        for x in (0.0, 0.1, 0.37, 0.5, 0.89, 1.0):
            self.assertAlmostEqual(se.regularized_incomplete_beta(x, 1.0, 1.0), x, places=13)
        # I_x(a, 1) == x^a
        for a in (0.5, 2.0, 5.0, 17.0):
            self.assertAlmostEqual(se.regularized_incomplete_beta(0.4, a, 1.0), 0.4 ** a, places=13)
        # I_x(1, b) == 1 - (1 - x)^b
        for b in (0.5, 3.0, 10.0):
            self.assertAlmostEqual(
                se.regularized_incomplete_beta(0.3, 1.0, b), 1.0 - (0.7 ** b), places=13
            )
        # Symmetry: I_x(a, b) + I_{1-x}(b, a) == 1
        for a, b, x in ((2.5, 7.5, 0.22), (15.0, 4.0, 0.81), (100.0, 100.0, 0.5)):
            lhs = se.regularized_incomplete_beta(x, a, b)
            rhs = se.regularized_incomplete_beta(1.0 - x, b, a)
            self.assertAlmostEqual(lhs + rhs, 1.0, places=13)
        # I_0.5(a, a) == 0.5
        for a in (1.0, 3.5, 25.0, 250.0):
            self.assertAlmostEqual(se.regularized_incomplete_beta(0.5, a, a), 0.5, places=13)

    def test_binomial_cdf_against_direct_sum(self) -> None:
        for n in (1, 10, 50, 120):
            for p in (0.05, 0.3, 0.5, 0.85):
                for k in (0, n // 4, n // 2, n - 1, n):
                    direct = sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(k + 1))
                    self.assertAlmostEqual(se.binomial_cdf(k, n, p), direct, places=12)


class TestClopperPearson(unittest.TestCase):
    def test_zero_and_all_success_closed_forms(self) -> None:
        # One-sided 95% UCB for k=0, n=100: 1 - 0.05^(1/100) = 0.029513049...
        self.assertAlmostEqual(
            se.clopper_pearson_ucb(0, 100, alpha=0.05),
            1.0 - (0.05 ** (1.0 / 100.0)),
            places=12,
        )
        # Two-sided 95% CI for k=0, n=100: [0.0, 1 - 0.025^(1/100)]
        lcb, ucb = se.clopper_pearson_ci(0, 100, alpha=0.05)
        self.assertEqual(lcb, 0.0)
        self.assertAlmostEqual(ucb, 1.0 - (0.025 ** (1.0 / 100.0)), places=12)

        # One-sided 95% LCB for k=50, n=50: 0.05^(1/50) = 0.941844923...
        self.assertAlmostEqual(
            se.clopper_pearson_lcb(50, 50, alpha=0.05),
            0.05 ** (1.0 / 50.0),
            places=12,
        )
        self.assertEqual(se.clopper_pearson_ucb(50, 50, alpha=0.05), 1.0)

    def test_defining_tail_equations(self) -> None:
        # Verify exact Clopper-Pearson tail identities across small and large n:
        # P(X >= k | p_L) == alpha_tail and P(X <= k | p_U) == alpha_tail
        cases = [(1, 10), (5, 10), (9, 10), (3, 100), (47, 50), (998, 1000), (0, 500), (500, 500)]
        for k, n in cases:
            for two_sided in (False, True):
                tail = 0.025 if two_sided else 0.05
                lcb = se.clopper_pearson_lcb(k, n, alpha=0.05, two_sided=two_sided)
                ucb = se.clopper_pearson_ucb(k, n, alpha=0.05, two_sided=two_sided)
                self.assertLessEqual(lcb, k / n)
                self.assertGreaterEqual(ucb, k / n)
                if k > 0:
                    p_ge_k = 1.0 - se.binomial_cdf(k - 1, n, lcb)
                    self.assertAlmostEqual(p_ge_k, tail, places=10)
                if k < n:
                    p_le_k = se.binomial_cdf(k, n, ucb)
                    self.assertAlmostEqual(p_le_k, tail, places=10)

    def test_known_reference_ci(self) -> None:
        # Reference: binom.test(5, 10, conf.level=0.95) in R / scipy:
        # [0.1870860284474045, 0.8129139715525955]
        lcb, ucb = se.clopper_pearson_ci(5, 10, alpha=0.05)
        self.assertAlmostEqual(lcb, 0.1870860284474, places=9)
        self.assertAlmostEqual(ucb, 0.8129139715526, places=9)
        # Symmetry: lcb + ucb == 1 when k = n/2
        self.assertAlmostEqual(lcb + ucb, 1.0, places=12)

    def test_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            se.clopper_pearson_ucb(-1, 10)
        with self.assertRaises(ValueError):
            se.clopper_pearson_ucb(11, 10)
        with self.assertRaises(ValueError):
            se.clopper_pearson_ucb(0, 0)
        with self.assertRaises(ValueError):
            se.clopper_pearson_lcb(1, 10, alpha=1.0)


class TestPoissonUCB(unittest.TestCase):
    def test_zero_events_exact(self) -> None:
        # Exact 1-sided 95% UCB for k=0 is -ln(0.05) = 2.995732273553991
        self.assertAlmostEqual(se.poisson_ucb(0, alpha=0.05), -math.log(0.05), places=12)
        # 10,000 device-days, per 1,000 device-days -> 0.2995732... (< 1.0 gate G8!)
        rate = se.poisson_ucb(0, exposure=10_000, alpha=0.05, scale=1_000)
        self.assertAlmostEqual(rate, (-math.log(0.05) / 10_000.0) * 1_000.0, places=12)
        self.assertLess(rate, 1.0)

        # Two-sided 95% upper bound for k=0 is -ln(0.025) = 3.6888794541139363
        self.assertAlmostEqual(
            se.poisson_ucb(0, alpha=0.05, two_sided=True), -math.log(0.025), places=12
        )

    def test_defining_poisson_tail_and_chi2_table(self) -> None:
        # Known exact 1-sided 95% Poisson UCBs = 0.5 * chi2_{2(k+1), 0.95}:
        # k=0: 2.99573227, k=1: 4.74386452, k=2: 6.29579362, k=5: 10.51303491, k=10: 16.96221923
        refs = {
            0: 2.99573227355,
            1: 4.74386451839,
            2: 6.29579362205,
            5: 10.51303491119,
            10: 16.96221923415,
        }
        for k, expected in refs.items():
            got = se.poisson_ucb(k, alpha=0.05)
            self.assertAlmostEqual(got, expected, places=7)
            # Check exact Poisson CDF equals 0.05 at lambda = got
            self.assertAlmostEqual(se.poisson_cdf(k, got), 0.05, places=9)

        # Also check large k = 150
        lam_150 = se.poisson_ucb(150, alpha=0.05)
        self.assertAlmostEqual(se.poisson_cdf(150, lam_150), 0.05, places=9)

    def test_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            se.poisson_ucb(-1)
        with self.assertRaises(ValueError):
            se.poisson_ucb(0, exposure=0.0)


class TestFisherExact(unittest.TestCase):
    def test_lady_tasting_tea_and_canonical_tables(self) -> None:
        # Lady tasting tea: [[4, 0], [0, 4]]:
        # P(X=4) = 1/70; two-sided includes X=0 (1/70) + X=4 (1/70) = 2/70 = 1/35
        self.assertAlmostEqual(se.fisher_exact_p(4, 0, 0, 4, "greater"), 1.0 / 70.0, places=13)
        self.assertAlmostEqual(se.fisher_exact_p(4, 0, 0, 4, "two-sided"), 2.0 / 70.0, places=13)
        self.assertAlmostEqual(se.fisher_exact_p(4, 0, 0, 4, "less"), 1.0, places=13)

        # Classic Wikipedia / R example: [[1, 9], [11, 3]]
        # Exact two-sided p = 0.0027594561852200836
        self.assertAlmostEqual(se.fisher_exact_p(1, 9, 11, 3, "two-sided"), 0.00275945618522, places=11)
        # One-sided less: P(X<=1) = (C(10,0)*C(14,12) + C(10,1)*C(14,11)) / C(24,12) = 0.00137972809...
        self.assertAlmostEqual(se.fisher_exact_p(1, 9, 11, 3, "less"), 0.00137972809261, places=11)

        # Perfectly balanced table: [[10, 10], [10, 10]] -> p == 1.0
        self.assertAlmostEqual(se.fisher_exact_p(10, 10, 10, 10, "two-sided"), 1.0, places=13)

        # Large-N E1-like table (150 vs 150, 0 vs 150 disruption): must not overflow float!
        p_large = se.fisher_exact_p(150, 0, 1, 149, "two-sided")
        self.assertLess(p_large, 1e-80)
        self.assertGreater(p_large, 0.0)

        # Very large N=2000 table to prove zero int->float overflow
        p_huge = se.fisher_exact_p(999, 1, 500, 500, "two-sided")
        self.assertLess(p_huge, 1e-100)


class TestMannWhitneyU(unittest.TestCase):
    def test_exact_against_bruteforce_permutations(self) -> None:
        # Compare exact DP p-value against exhaustive combination enumeration for n1=4, n2=5
        x = [1.0, 2.0, 4.0, 7.0]
        y = [3.0, 5.0, 6.0, 8.0, 9.0]
        res = se.mann_whitney_u(x, y)
        self.assertEqual(res.method, "exact")

        # Exhaustive exact distribution of U1 over all C(9, 4) = 126 rank subsets
        n1, n2 = len(x), len(y)
        u1_vals = []
        for subset in itertools.combinations(range(1, n1 + n2 + 1), n1):
            u1_vals.append(sum(subset) - n1 * (n1 + 1) / 2.0)
        # Two-sided exact p = P(U1 <= min(u1, u2) or U1 >= max(u1, u2))
        u_lo = min(res.u1, res.u2)
        u_hi = max(res.u1, res.u2)
        extreme = sum(1 for v in u1_vals if v <= u_lo or v >= u_hi)
        expected_p = min(1.0, extreme / len(u1_vals))
        self.assertAlmostEqual(res.p_value, expected_p, places=13)

    def test_complete_separation_exact_and_asymptotic(self) -> None:
        # Completely separated small sample (n1=5, n2=5): U=0, exact p = 2 / C(10,5) = 2/252
        res_small = se.mann_whitney_u([1, 2, 3, 4, 5], [10, 11, 12, 13, 14])
        self.assertEqual(res_small.method, "exact")
        self.assertEqual(res_small.u_stat, 0.0)
        self.assertAlmostEqual(res_small.p_value, 2.0 / math.comb(10, 5), places=13)

        # Larger sample (n1=30, n2=30): asymptotic p << 1e-9
        res_large = se.mann_whitney_u(list(range(30)), list(range(100, 130)))
        self.assertEqual(res_large.method, "asymptotic")
        self.assertEqual(res_large.u_stat, 0.0)
        self.assertLess(res_large.p_value, 1e-10)

    def test_ties_and_identical_samples(self) -> None:
        # All identical values -> p == 1.0
        res_eq = se.mann_whitney_u([5.0] * 10, [5.0] * 10)
        self.assertEqual(res_eq.p_value, 1.0)
        self.assertEqual(res_eq.method, "asymptotic")

        # Tied separated samples -> p < 0.001
        res_tied = se.mann_whitney_u([0.0] * 25 + [1.0] * 5, [5.0] * 25 + [1.0] * 5)
        self.assertEqual(res_tied.method, "asymptotic")
        self.assertLess(res_tied.p_value, 1e-6)


class TestPercentiles(unittest.TestCase):
    def test_percentile_summary_exact(self) -> None:
        data = list(range(1, 101))  # 1..100
        s = se.percentile_summary(data)
        self.assertEqual(s.count, 100)
        self.assertEqual(s.min, 1.0)
        self.assertEqual(s.max, 100.0)
        self.assertAlmostEqual(s.mean, 50.5, places=12)
        self.assertAlmostEqual(s.p50, 50.5, places=12)
        self.assertAlmostEqual(s.p95, 95.05, places=12)
        self.assertAlmostEqual(s.p99, 99.01, places=12)

        # Single element
        s1 = se.percentile_summary([42.0])
        self.assertEqual(s1.p50, 42.0)
        self.assertEqual(s1.p95, 42.0)
        self.assertEqual(s1.p99, 42.0)
        self.assertEqual(s1.stdev, 0.0)

        with self.assertRaises(ValueError):
            se.percentile_summary([])


if __name__ == "__main__":
    unittest.main(verbosity=2)
