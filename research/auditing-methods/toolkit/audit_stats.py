#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency statistical metrology & non-compensatory audit math engine.

Implements exact finite-sample confidence intervals, base-rate PPV projections,
anytime-valid Ville supermartingale verification, calibration metrics,
Subjective Logic epistemic/dissonance decomposition, Good-Turing/Chao1 unseen
failure estimators, distribution-free order-statistic quantiles, POT-GPD tail
bounds, exact McNemar paired tests, Cohen's kappa, and veto-gated aggregation.

Pure Python 3 standard library — deterministic and runnable inside air-gapped
minimal Linux or KVM environments.
"""
from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

__all__ = [
    "anti_goodhart_divergence",
    "base_rate_ppv",
    "brier_score",
    "chao1_unseen_lower_bound",
    "clopper_pearson_ci",
    "cohens_kappa",
    "expected_calibration_error",
    "expected_decision_utility",
    "good_turing_unseen_prob",
    "max_fpr_for_target_ppv",
    "mcnemar_exact_pvalue",
    "non_compensatory_aggregate",
    "order_statistic_quantile_ci",
    "pot_gpd_tail_quantile",
    "required_sample_size_proportion",
    "required_sample_size_zero_failures",
    "rule_of_three_upper",
    "subjective_logic_metrics",
    "verify_ville_bound",
    "wilson_ci",
]


def _log_comb(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def _binom_pmf(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0 if k == 0 else 0.0
    if p >= 1.0:
        return 1.0 if k == n else 0.0
    return math.exp(_log_comb(n, k) + k * math.log(p) + (n - k) * math.log(1.0 - p))


def _binom_cdf(k: int, n: int, p: float) -> float:
    """Exact P(X <= k) for X ~ Binomial(n, p), numerically stable via logs."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    # Sum smaller tail using log-sum-exp for precision on large n.
    if k < n - k:
        log_terms = [
            _log_comb(n, i) + i * math.log(p) + (n - i) * math.log(1.0 - p)
            for i in range(0, k + 1)
        ]
        m = max(log_terms)
        return min(1.0, math.exp(m + math.log(sum(math.exp(t - m) for t in log_terms))))
    log_terms = [
        _log_comb(n, i) + i * math.log(p) + (n - i) * math.log(1.0 - p)
        for i in range(k + 1, n + 1)
    ]
    m = max(log_terms)
    sf = min(1.0, math.exp(m + math.log(sum(math.exp(t - m) for t in log_terms))))
    return max(0.0, 1.0 - sf)


def _binom_sf(k: int, n: int, p: float) -> float:
    """Exact P(X >= k) for X ~ Binomial(n, p)."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    return max(0.0, min(1.0, 1.0 - _binom_cdf(k - 1, n, p)))


def _inv_norm_cdf(p: float) -> float:
    """Acklam's rational approximation to standard normal quantile (|err| < 1.15e-9)."""
    if not (0.0 < p < 1.0):
        raise ValueError("p must lie strictly in (0, 1)")
    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )
    plow = 0.02425
    phigh = 1.0 - plow
    if p < plow:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p > phigh:
        q = math.sqrt(-2.0 * math.log(1.0 - p))
        return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    q = p - 0.5
    r = q * q
    return (
        (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q
    ) / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)


def clopper_pearson_ci(
    k: int, n: int, alpha: float = 0.05, one_sided: bool = False
) -> tuple[float, float]:
    """Exact Clopper-Pearson binomial confidence interval via CDF bisection.

    Args:
        k: Observed successes/failures count (0 <= k <= n).
        n: Total independent trials (n >= 1).
        alpha: Significance level in (0, 1). Defaults to 0.05 (95% CI).
        one_sided: If True, returns (0.0, upper) with exact (1-alpha) upper
            bound (useful for zero-failure error ceilings k=0).

    Returns:
        Tuple (low, high) within [0.0, 1.0].
    """
    if n < 1 or k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie strictly in (0, 1)")

    tail = alpha if one_sided else alpha / 2.0

    # Lower bound: solve P(X >= k | p) = tail (decreasing in p? No, increasing in p).
    if one_sided or k == 0:
        low = 0.0
    elif k == n:
        low = tail ** (1.0 / n)
    else:
        lo, hi = 0.0, k / n
        for _ in range(96):
            mid = 0.5 * (lo + hi)
            if _binom_sf(k, n, mid) < tail:
                lo = mid
            else:
                hi = mid
        low = 0.5 * (lo + hi)

    # Upper bound: solve P(X <= k | p) = tail (decreasing in p).
    if k == n:
        high = 1.0
    elif k == 0:
        high = 1.0 - tail ** (1.0 / n)
    else:
        lo, hi = k / n, 1.0
        for _ in range(96):
            mid = 0.5 * (lo + hi)
            if _binom_cdf(k, n, mid) > tail:
                lo = mid
            else:
                hi = mid
        high = 0.5 * (lo + hi)

    return (max(0.0, min(1.0, low)), max(0.0, min(1.0, high)))


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Wilson score two-sided confidence interval for a binomial proportion."""
    if n < 1 or k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie strictly in (0, 1)")
    z = _inv_norm_cdf(1.0 - alpha / 2.0)
    z2 = z * z
    phat = k / n
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    return (max(0.0, center - half), min(1.0, center + half))


def rule_of_three_upper(n: int, alpha: float = 0.05) -> float:
    """Asymptotic zero-failure upper bound -ln(alpha)/n (exact ~0.05 -> 3/n)."""
    if n < 1:
        raise ValueError("n must be >= 1")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie strictly in (0, 1)")
    return min(1.0, -math.log(alpha) / n)


def required_sample_size_zero_failures(max_rate: float, alpha: float = 0.05) -> int:
    """Minimum N so k=0 failures guarantees true rate <= max_rate at (1-alpha)."""
    if not (0.0 < max_rate < 1.0):
        raise ValueError("max_rate must lie strictly in (0, 1)")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie strictly in (0, 1)")
    return int(math.ceil(math.log(alpha) / math.log(1.0 - max_rate)))


def required_sample_size_proportion(
    p0: float, p1: float, alpha: float = 0.05, power: float = 0.80, two_sided: bool = False
) -> int:
    """Sample size N per hypothesis test comparing H0: p=p0 vs H1: p=p1."""
    if not (0.0 < p0 < 1.0 and 0.0 < p1 < 1.0 and p0 != p1):
        raise ValueError("p0 and p1 must be distinct probabilities in (0, 1)")
    if not (0.0 < alpha < 1.0 and 0.5 < power < 1.0):
        raise ValueError("alpha in (0,1) and power in (0.5,1) required")
    z_alpha = _inv_norm_cdf(1.0 - (alpha / 2.0 if two_sided else alpha))
    z_beta = _inv_norm_cdf(power)
    num = z_alpha * math.sqrt(p0 * (1.0 - p0)) + z_beta * math.sqrt(p1 * (1.0 - p1))
    return int(math.ceil((num / (p1 - p0)) ** 2))


def base_rate_ppv(tpr: float, fpr: float, prevalence: float) -> float:
    """Exact Bayesian Positive Predictive Value accounting for prevalence pi."""
    if not (0.0 <= tpr <= 1.0 and 0.0 <= fpr <= 1.0 and 0.0 <= prevalence <= 1.0):
        raise ValueError("tpr, fpr, prevalence must lie in [0, 1]")
    num = prevalence * tpr
    den = num + (1.0 - prevalence) * fpr
    if den == 0.0:
        return 0.0
    return num / den


def max_fpr_for_target_ppv(tpr: float, prevalence: float, target_ppv: float) -> float:
    """Maximum admissible FPR to achieve PPV >= target_ppv (Theorem 2)."""
    if not (0.0 < tpr <= 1.0 and 0.0 < prevalence < 1.0 and 0.0 < target_ppv < 1.0):
        raise ValueError("tpr in (0,1], prevalence & target_ppv in (0,1) required")
    return min(1.0, (prevalence / (1.0 - prevalence)) * ((1.0 - target_ppv) / target_ppv) * tpr)


def expected_decision_utility(
    tpr: float, fpr: float, prevalence: float, cost_fn: float, cost_fp: float
) -> float:
    """Expected loss per event; compare to baseline do-nothing loss (pi * cost_fn)."""
    if cost_fn < 0.0 or cost_fp < 0.0:
        raise ValueError("costs must be non-negative")
    return prevalence * (1.0 - tpr) * cost_fn + (1.0 - prevalence) * fpr * cost_fp


def verify_ville_bound(
    e_paths: Sequence[Sequence[float]], threshold: float = 20.0, alpha: float = 0.05
) -> dict[str, Any]:
    """Verify Ville's inequality P_H0(sup_t E_t >= threshold) <= 1/threshold."""
    if not e_paths:
        raise ValueError("e_paths must be non-empty")
    if threshold <= 1.0:
        raise ValueError("threshold must be > 1.0")
    theoretical_bound = 1.0 / threshold
    crossings = 0
    for path in e_paths:
        if any((not math.isfinite(val)) or val < 0.0 for val in path):
            raise ValueError("e-process values must be finite and non-negative")
        if any(val >= threshold for val in path):
            crossings += 1
    n = len(e_paths)
    empirical_rate = crossings / n
    ci_low, ci_high = clopper_pearson_ci(crossings, n, alpha=alpha, one_sided=True)
    return {
        "n_trials": n,
        "threshold": threshold,
        "crossings": crossings,
        "empirical_alpha_hat": empirical_rate,
        "ci_upper_95": ci_high,
        "ci_low": ci_low,
        "theoretical_bound": theoretical_bound,
        "point_passes": empirical_rate <= theoretical_bound,
        "strict_ci_passes": ci_high <= theoretical_bound,
    }


def brier_score(probs: Sequence[float], labels: Sequence[int]) -> float:
    """Strictly proper quadratic Brier score (lower is better; 0.0 is perfect)."""
    if len(probs) != len(labels) or not probs:
        raise ValueError("probs and labels must have equal non-zero length")
    total = 0.0
    for p, y in zip(probs, labels):
        if not (0.0 <= p <= 1.0) or y not in (0, 1):
            raise ValueError("probs must be in [0,1] and labels in {0,1}")
        total += (p - y) ** 2
    return total / len(probs)


def expected_calibration_error(
    probs: Sequence[float], labels: Sequence[int], n_bins: int = 10
) -> float:
    """Equal-width Expected Calibration Error (ECE) over [0, 1]."""
    if len(probs) != len(labels) or not probs:
        raise ValueError("probs and labels must have equal non-zero length")
    if n_bins < 2:
        raise ValueError("n_bins must be >= 2")
    bins: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p, y in zip(probs, labels):
        if not (0.0 <= p <= 1.0) or y not in (0, 1):
            raise ValueError("probs must be in [0,1] and labels in {0,1}")
        idx = min(n_bins - 1, int(p * n_bins))
        bins[idx].append((p, y))
    n = len(probs)
    ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        avg_conf = sum(p for p, _ in bucket) / len(bucket)
        avg_acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_acc - avg_conf)
    return ece


def subjective_logic_metrics(
    belief: float, disbelief: float, uncertainty: float, base_rate: float = 0.5
) -> dict[str, float]:
    """Validate Subjective Logic binomial opinion (b,d,u,a) and compute dissonance.

    Implements Josang, Cho & Chen (FUSION 2018) dissonance for binomial opinions:
    diss = sum_i [ b_i * sum_{j != i} b_j * Bal(b_j, b_i) / sum_{j != i} b_j ]
    where Bal(x, y) = 1 - |x - y| / (x + y).
    """
    vals = (belief, disbelief, uncertainty, base_rate)
    if any((not math.isfinite(v)) or v < 0.0 or v > 1.0 for v in vals):
        raise ValueError("All opinion components must be finite in [0, 1]")
    if abs((belief + disbelief + uncertainty) - 1.0) > 1e-6:
        raise ValueError("belief + disbelief + uncertainty must equal 1.0")
    projected_prob = belief + base_rate * uncertainty
    if belief == 0.0 or disbelief == 0.0:
        dissonance = 0.0
    else:
        bal = 1.0 - abs(belief - disbelief) / (belief + disbelief)
        dissonance = (belief + disbelief) * bal
    return {
        "belief": belief,
        "disbelief": disbelief,
        "vacuity": uncertainty,
        "base_rate": base_rate,
        "projected_probability": projected_prob,
        "dissonance": max(0.0, min(1.0, dissonance)),
    }


def good_turing_unseen_prob(counts: Mapping[str, int]) -> float:
    """Good-Turing probability mass f1 / N of discovering a brand-new failure class."""
    pos_counts = [c for c in counts.values() if c > 0]
    total = sum(pos_counts)
    if total == 0:
        return 1.0  # Total ignorance before any observation.
    f1 = sum(1 for c in pos_counts if c == 1)
    return f1 / total


def chao1_unseen_lower_bound(counts: Mapping[str, int]) -> float:
    """Chao1 nonparametric lower bound on still-undiscovered discrete failure classes."""
    pos_counts = [c for c in counts.values() if c > 0]
    f1 = sum(1 for c in pos_counts if c == 1)
    f2 = sum(1 for c in pos_counts if c == 2)
    if f2 > 0:
        return (f1 * f1) / (2.0 * f2)
    return (f1 * (f1 - 1)) / 2.0


def order_statistic_quantile_ci(
    samples: Sequence[float], q: float = 0.99, alpha: float = 0.05
) -> dict[str, Any]:
    """Exact distribution-free confidence interval for the q-th population quantile."""
    if not samples:
        raise ValueError("samples must be non-empty")
    if not (0.0 < q < 1.0 and 0.0 < alpha < 1.0):
        raise ValueError("q and alpha must lie strictly in (0, 1)")
    s = sorted(float(x) for x in samples)
    n = len(s)
    # Find largest r in [1..n] with P(Bin(n,q) <= r-1) <= alpha/2
    low_idx = 0
    for r in range(1, n + 1):
        if _binom_cdf(r - 1, n, q) <= alpha / 2.0:
            low_idx = r - 1
    # Find smallest u in [1..n] with P(Bin(n,q) <= u-1) >= 1 - alpha/2
    high_idx = n - 1
    bounded_upper = False
    for u in range(1, n + 1):
        if _binom_cdf(u - 1, n, q) >= 1.0 - alpha / 2.0:
            high_idx = u - 1
            bounded_upper = True
            break
    est_idx = min(n - 1, max(0, int(math.ceil(q * n)) - 1))
    return {
        "n": n,
        "q": q,
        "estimate": s[est_idx],
        "ci_low": s[low_idx],
        "ci_high": s[high_idx],
        "upper_bounded": bounded_upper,
    }


def pot_gpd_tail_quantile(
    samples: Sequence[float],
    threshold_quantile: float = 0.90,
    target_quantile: float = 0.9999,
) -> dict[str, float]:
    """Peaks-Over-Threshold GPD extreme tail quantile via Probability-Weighted Moments.

    Follows Hosking & Wallis (1987) PWM estimator for Pickands-Balkema-de Haan
    Generalized Pareto excesses above threshold u.
    """
    if len(samples) < 30:
        raise ValueError("At least 30 samples required for POT-GPD tail estimation")
    if not (0.5 <= threshold_quantile < target_quantile < 1.0):
        raise ValueError("Require 0.5 <= threshold_quantile < target_quantile < 1.0")
    s = sorted(float(x) for x in samples)
    n = len(s)
    u_idx = int(math.floor(threshold_quantile * (n - 1)))
    u = s[u_idx]
    excesses = sorted(x - u for x in s if x > u)
    k = len(excesses)
    if k < 10:
        return {
            "threshold": u,
            "n_excesses": float(k),
            "shape_xi": 0.0,
            "scale_sigma": 0.0,
            "target_quantile": target_quantile,
            "estimated_value": s[-1],
            "degenerate": 1.0,
        }
    # PWM estimators a0 and a1 (Hosking & Wallis 1987):
    a0 = sum(excesses) / k
    a1 = sum(((k - 1 - i) / (k - 1)) * y for i, y in enumerate(excesses)) / k
    denom = a0 - 2.0 * a1
    if denom <= 1e-12:
        xi = 0.0
        sigma = max(a0, 1e-12)
    else:
        xi = 2.0 - a0 / denom
        xi = max(-0.49, min(0.95, xi))  # Guard extreme finite-sample divergence.
        sigma = max(1e-12, 2.0 * a0 * a1 / denom)
    p_u = k / n
    tail_ratio = p_u / (1.0 - target_quantile)
    if abs(xi) < 1e-6:
        q_val = u + sigma * math.log(tail_ratio)
    else:
        q_val = u + (sigma / xi) * (tail_ratio ** xi - 1.0)
    return {
        "threshold": u,
        "n_excesses": float(k),
        "shape_xi": xi,
        "scale_sigma": sigma,
        "target_quantile": target_quantile,
        "estimated_value": q_val,
        "degenerate": 0.0,
    }


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar p-value for discordant pairs (b, c)."""
    if b < 0 or c < 0:
        raise ValueError("Discordant counts b and c must be non-negative")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # Exact two-sided probability: 2 * P(Bin(n, 0.5) <= k), capped at 1.0.
    p = 2.0 * _binom_cdf(k, n, 0.5)
    return min(1.0, p)


def cohens_kappa(confusion_matrix: Sequence[Sequence[int]]) -> float:
    """Cohen's chance-corrected inter-auditor agreement kappa."""
    k = len(confusion_matrix)
    if k < 2 or any(len(row) != k for row in confusion_matrix):
        raise ValueError("confusion_matrix must be square with size >= 2")
    total = sum(sum(row) for row in confusion_matrix)
    if total <= 0:
        raise ValueError("confusion_matrix total count must be positive")
    po = sum(confusion_matrix[i][i] for i in range(k)) / total
    pe = 0.0
    for i in range(k):
        row_sum = sum(confusion_matrix[i])
        col_sum = sum(confusion_matrix[r][i] for r in range(k))
        pe += (row_sum / total) * (col_sum / total)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    return (po - pe) / (1.0 - pe)


def anti_goodhart_divergence(internal_score: float, redteam_score: float) -> float:
    """Absolute drop from internal dev score to SHA-256-disjoint Red-Team score."""
    return max(0.0, float(internal_score) - float(redteam_score))


def non_compensatory_aggregate(
    metric_results: Sequence[Mapping[str, Any]],
    max_veto_uncertainty: float = 0.15,
    max_mean_uncertainty: float = 0.25,
) -> dict[str, Any]:
    """Compute non-compensatory, veto-gated, uncertainty-aware audit verdict.

    Each item in metric_results requires:
      - id (str)
      - direction ('higher_is_better' | 'lower_is_better' | 'exact_zero' | 'bounded_interval')
      - is_veto (bool)
      - value (float)
      - ci_low (float)
      - ci_high (float)
      - epistemic_u (float in [0, 1])
      - target_pass (bool) — True if adverse CI bound meets target gate
      - veto_pass (bool) — True if adverse CI bound satisfies veto floor
    """
    if not metric_results:
        return {
            "verdict": "EPISTEMICALLY_INCONCLUSIVE",
            "veto_failures": [],
            "target_misses": [],
            "high_uncertainty_vetos": [],
            "mean_epistemic_u": 1.0,
            "domain_count": 0,
            "evaluated_count": 0,
        }

    veto_failures: list[str] = []
    target_misses: list[str] = []
    high_u_vetos: list[str] = []
    u_values: list[float] = []
    domains: set[str] = set()

    for item in metric_results:
        mid = str(item["id"])
        u = float(item["epistemic_u"])
        if not (0.0 <= u <= 1.0):
            raise ValueError(f"{mid}: epistemic_u must lie in [0, 1], got {u}")
        u_values.append(u)
        if "domain_id" in item:
            domains.add(str(item["domain_id"]))
        is_veto = bool(item.get("is_veto", False))
        # Only test veto breach when observation actually measured it (u < 1.0).
        if is_veto and u < 1.0 and not bool(item.get("veto_pass", False)):
            veto_failures.append(mid)
        if is_veto and u > max_veto_uncertainty:
            high_u_vetos.append(mid)
        if not bool(item.get("target_pass", False)):
            target_misses.append(mid)

    mean_u = sum(u_values) / len(u_values)
    if veto_failures:
        verdict = "FALSIFIED"
    elif high_u_vetos or mean_u > max_mean_uncertainty:
        verdict = "EPISTEMICALLY_INCONCLUSIVE"
    elif not target_misses:
        verdict = "VERIFIED"
    else:
        verdict = "CONDITIONALLY_VERIFIED"

    return {
        "verdict": verdict,
        "veto_failures": sorted(veto_failures),
        "high_uncertainty_vetos": sorted(high_u_vetos),
        "target_misses": sorted(target_misses),
        "mean_epistemic_u": round(mean_u, 6),
        "max_epistemic_u": round(max(u_values), 6),
        "domain_count": len(domains),
        "evaluated_count": len(metric_results),
    }
