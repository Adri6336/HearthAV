#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency statistical metrology & non-compensatory audit math engine.

Implements exact finite-sample confidence intervals (via regularized incomplete
beta / Lentz continued fraction for O(1)-scaling precision up to large n),
base-rate PPV projections, elder non-intrusiveness utility, Conformal Risk
Control (Angelopoulos et al., ICLR 2024), anytime-valid betting martingales
(Waudby-Smith & Ramdas, JRSS-B 2024), sequential change-point e-detectors
(Shin, Ramdas & Rinaldo, 2024), calibration metrics, Subjective Logic
epistemic/dissonance decomposition, Good-Turing/Chao1 unseen failure
estimators, distribution-free order-statistic quantiles, POT-GPD tail bounds,
exact McNemar paired tests, Cohen's kappa, and dual-scope veto-gated verdicts.

Pure Python 3 standard library — deterministic and runnable inside air-gapped
minimal Linux or KVM environments.
"""
from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

DEFAULT_EXTERNAL_ONLY_IDS: frozenset[str] = frozenset(
    {"AM-11", "AM-50", "AM-53", "AM-56", "AM-72"}
)

_MAX_EVALUE = 1e300

__all__ = [
    "DEFAULT_EXTERNAL_ONLY_IDS", "anti_goodhart_divergence", "base_rate_ppv",
    "betting_martingale_eprocess", "brier_score", "chao1_unseen_lower_bound",
    "clopper_pearson_ci", "cohens_kappa", "conformal_risk_control_lambda",
    "dual_scope_aggregate", "elder_non_intrusiveness_utility",
    "expected_calibration_error", "expected_decision_utility",
    "good_turing_unseen_prob", "max_fpr_for_target_ppv", "mcnemar_exact_pvalue",
    "non_compensatory_aggregate", "order_statistic_quantile_ci",
    "pot_gpd_tail_quantile", "required_sample_size_proportion",
    "required_sample_size_zero_failures", "rule_of_three_upper",
    "sequential_regression_edetector", "subjective_logic_metrics",
    "verify_ville_bound", "wilson_ci",
]


def _require_real(value: Any, name: str) -> float:
    """Validate that value is a finite real number and not a bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a real number, not {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return fval


def _require_int(value: Any, name: str) -> int:
    """Validate that value is an integer and not a bool."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, not {type(value).__name__}")
    return value


def _require_prob(value: Any, name: str, *, strict: bool = False) -> float:
    fval = _require_real(value, name)
    if strict:
        if not (0.0 < fval < 1.0):
            raise ValueError(f"{name} must lie strictly in (0, 1), got {fval}")
    elif not (0.0 <= fval <= 1.0):
        raise ValueError(f"{name} must lie in [0, 1], got {fval}")
    return fval


def _beta_cf(a: float, b: float, x: float) -> float:
    """Modified Lentz continued fraction for the incomplete beta function."""
    max_iter = 500
    eps = 1e-15
    fpmin = 1e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= eps:
            return h
    return h


def _reg_inc_beta(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b) for a, b > 0, x in [0, 1]."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        front = math.exp(log_bt) if log_bt > -745.0 else 0.0
        return max(0.0, min(1.0, front * _beta_cf(a, b, x) / a))
    front = math.exp(log_bt) if log_bt > -745.0 else 0.0
    return max(0.0, min(1.0, 1.0 - front * _beta_cf(b, a, 1.0 - x) / b))


def _binom_cdf(k: int, n: int, p: float) -> float:
    """Exact P(X <= k) for X ~ Binomial(n, p) via regularized incomplete beta."""
    if k < 0 or p >= 1.0:
        return 0.0 if (k < 0 or k < n) else 1.0
    if k >= n or p <= 0.0:
        return 1.0
    return _reg_inc_beta(float(n - k), float(k + 1), 1.0 - p)


def _inv_norm_cdf(p: float) -> float:
    """Acklam's rational approximation to standard normal quantile (|err| < 1.15e-9)."""
    p = _require_prob(p, "p", strict=True)
    a = (-3.969683028665376e01, 2.209460984245205e02, -2.759285104469687e02,
         1.383577518672690e02, -3.066479806614716e01, 2.506628277459239e00)
    b = (-5.447609879822406e01, 1.615858368580409e02, -1.556989798598866e02,
         6.680131188771972e01, -1.328068155288572e01)
    c = (-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e00,
         -2.549732539343734e00, 4.374664141464968e00, 2.938163982698783e00)
    d = (7.784695709041462e-03, 3.224671290700398e-01,
         2.445134137142996e00, 3.754408661907416e00)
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


def _bisect_inc_beta(a: float, b: float, target: float, lo: float, hi: float) -> float:
    """Invert monotonically increasing I_x(a, b) = target on [lo, hi]."""
    for _ in range(96):
        mid = 0.5 * (lo + hi)
        if _reg_inc_beta(a, b, mid) < target:
            lo = mid
        else:
            hi = mid
        if hi - lo <= 1e-15:
            break
    return 0.5 * (lo + hi)


def clopper_pearson_ci(
    k: int, n: int, alpha: float = 0.05, one_sided: bool = False
) -> tuple[float, float]:
    """Exact Clopper-Pearson binomial CI using regularized incomplete beta.

    Fast and numerically exact even for large n (e.g. n = 100,000+) without
    O(n) summation loops.
    """
    k = _require_int(k, "k")
    n = _require_int(n, "n")
    if n < 1 or k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    alpha = _require_prob(alpha, "alpha", strict=True)
    tail = alpha if one_sided else alpha / 2.0

    if one_sided or k == 0:
        low = 0.0
    elif k == n:
        low = math.exp(math.log(tail) / n)
    else:
        low = _bisect_inc_beta(float(k), float(n - k + 1), tail, 0.0, k / n)

    if k == n:
        high = 1.0
    elif k == 0:
        high = -math.expm1(math.log(tail) / n)
    else:
        high = 1.0 - _bisect_inc_beta(
            float(n - k), float(k + 1), tail, 0.0, (n - k) / n
        )

    return (max(0.0, min(1.0, low)), max(0.0, min(1.0, high)))


def wilson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Wilson score two-sided confidence interval for a binomial proportion."""
    k = _require_int(k, "k")
    n = _require_int(n, "n")
    if n < 1 or k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    alpha = _require_prob(alpha, "alpha", strict=True)
    z = _inv_norm_cdf(1.0 - alpha / 2.0)
    z2 = z * z
    phat = k / n
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    return (max(0.0, center - half), min(1.0, center + half))


def rule_of_three_upper(n: int, alpha: float = 0.05) -> float:
    """Asymptotic zero-failure upper bound -ln(alpha)/n."""
    n = _require_int(n, "n")
    if n < 1:
        raise ValueError("n must be >= 1")
    alpha = _require_prob(alpha, "alpha", strict=True)
    return min(1.0, -math.log(alpha) / n)


def required_sample_size_zero_failures(max_rate: float, alpha: float = 0.05) -> int:
    """Minimum N so k=0 failures guarantees true rate <= max_rate at (1-alpha)."""
    max_rate = _require_prob(max_rate, "max_rate", strict=True)
    alpha = _require_prob(alpha, "alpha", strict=True)
    return int(math.ceil(math.log(alpha) / math.log1p(-max_rate)))


def required_sample_size_proportion(
    p0: float,
    p1: float,
    alpha: float = 0.05,
    power: float = 0.80,
    two_sided: bool = False,
) -> int:
    """Sample size N per hypothesis test comparing H0: p=p0 vs H1: p=p1."""
    p0 = _require_prob(p0, "p0", strict=True)
    p1 = _require_prob(p1, "p1", strict=True)
    if p0 == p1:
        raise ValueError("p0 and p1 must be distinct probabilities in (0, 1)")
    alpha = _require_prob(alpha, "alpha", strict=True)
    power = _require_real(power, "power")
    if not (0.5 < power < 1.0):
        raise ValueError("power must lie strictly in (0.5, 1)")
    z_alpha = _inv_norm_cdf(1.0 - (alpha / 2.0 if two_sided else alpha))
    z_beta = _inv_norm_cdf(power)
    num = z_alpha * math.sqrt(p0 * (1.0 - p0)) + z_beta * math.sqrt(p1 * (1.0 - p1))
    return int(math.ceil((num / (p1 - p0)) ** 2))


def base_rate_ppv(tpr: float, fpr: float, prevalence: float) -> float:
    """Exact Bayesian Positive Predictive Value accounting for prevalence pi."""
    tpr = _require_prob(tpr, "tpr")
    fpr = _require_prob(fpr, "fpr")
    prevalence = _require_prob(prevalence, "prevalence")
    num = prevalence * tpr
    den = num + (1.0 - prevalence) * fpr
    if den == 0.0:
        return 0.0
    return num / den


def max_fpr_for_target_ppv(tpr: float, prevalence: float, target_ppv: float) -> float:
    """Maximum admissible FPR to achieve PPV >= target_ppv."""
    tpr = _require_real(tpr, "tpr")
    if not (0.0 < tpr <= 1.0):
        raise ValueError("tpr must lie in (0, 1]")
    prevalence = _require_prob(prevalence, "prevalence", strict=True)
    target_ppv = _require_prob(target_ppv, "target_ppv", strict=True)
    return min(
        1.0,
        (prevalence / (1.0 - prevalence)) * ((1.0 - target_ppv) / target_ppv) * tpr,
    )


def expected_decision_utility(
    tpr: float, fpr: float, prevalence: float, cost_fn: float, cost_fp: float
) -> float:
    """Expected loss per event; compare to baseline do-nothing loss (pi * cost_fn)."""
    tpr = _require_prob(tpr, "tpr")
    fpr = _require_prob(fpr, "fpr")
    prevalence = _require_prob(prevalence, "prevalence")
    cost_fn = _require_real(cost_fn, "cost_fn")
    cost_fp = _require_real(cost_fp, "cost_fp")
    if cost_fn < 0.0 or cost_fp < 0.0:
        raise ValueError("costs must be non-negative")
    return prevalence * (1.0 - tpr) * cost_fn + (1.0 - prevalence) * fpr * cost_fp


def elder_non_intrusiveness_utility(
    tpr: float,
    fpr: float,
    prevalence: float,
    cost_fn: float,
    cost_fp: float,
    alert_fatigue_penalty: float = 0.0,
) -> dict[str, float]:
    """Decision-theoretic utility penalizing false-alarm fatigue on ordinary users."""
    tpr = _require_prob(tpr, "tpr")
    fpr = _require_prob(fpr, "fpr")
    prevalence = _require_prob(prevalence, "prevalence")
    cost_fn = _require_real(cost_fn, "cost_fn")
    cost_fp = _require_real(cost_fp, "cost_fp")
    penalty = _require_real(alert_fatigue_penalty, "alert_fatigue_penalty")
    if cost_fn < 0.0 or cost_fp < 0.0 or penalty < 0.0:
        raise ValueError("costs and alert_fatigue_penalty must be non-negative")
    effective_fp_cost = cost_fp + penalty
    expected_loss = expected_decision_utility(
        tpr, fpr, prevalence, cost_fn, effective_fp_cost
    )
    do_nothing_loss = prevalence * cost_fn
    false_alarm_burden = (1.0 - prevalence) * fpr * effective_fp_cost
    utility_gain = do_nothing_loss - expected_loss
    return {
        "ppv": base_rate_ppv(tpr, fpr, prevalence),
        "expected_loss": expected_loss,
        "do_nothing_loss": do_nothing_loss,
        "utility_gain": utility_gain,
        "false_alarm_burden": false_alarm_burden,
        "alert_fatigue_penalty": penalty,
        "beats_do_nothing": 1.0 if expected_loss < do_nothing_loss else 0.0,
    }


def conformal_risk_control_lambda(
    cal_scores: Sequence[float],
    cal_losses: Sequence[float],
    target_risk: float,
    b_max: float = 1.0,
) -> dict[str, Any]:
    """Finite-sample Conformal Risk Control threshold (Angelopoulos et al., ICLR 2024).

    Assumes action triggers when score >= lambda with non-increasing loss
    L_i(lambda) = loss_i * 1[score_i >= lambda], bounded in [0, b_max].
    Selects the smallest threshold lambda satisfying (n * R_hat + B) / (n + 1) <= target_risk.
    """
    if len(cal_scores) != len(cal_losses) or not cal_scores:
        raise ValueError("cal_scores and cal_losses must have equal non-zero length")
    b_max = _require_real(b_max, "b_max")
    if b_max <= 0.0:
        raise ValueError("b_max must be strictly positive")
    target_risk = _require_real(target_risk, "target_risk")
    if not (0.0 <= target_risk <= b_max):
        raise ValueError("target_risk must lie in [0, b_max]")

    pairs: list[tuple[float, float]] = []
    for s_raw, l_raw in zip(cal_scores, cal_losses):
        s_val = _require_real(s_raw, "cal_score")
        l_val = _require_real(l_raw, "cal_loss")
        if not (0.0 <= l_val <= b_max):
            raise ValueError(f"cal_loss {l_val} outside [0, {b_max}]")
        pairs.append((s_val, l_val))

    pairs.sort(key=lambda item: item[0])
    n = len(pairs)
    suffix_loss = [0.0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suffix_loss[i] = suffix_loss[i + 1] + pairs[i][1]

    candidates: list[tuple[float, int, float]] = []
    i = 0
    while i < n:
        score = pairs[i][0]
        candidates.append((score, n - i, suffix_loss[i]))
        while i < n and pairs[i][0] == score:
            i += 1

    for score, active_count, loss_sum in candidates:
        emp_risk = loss_sum / n
        upper_risk = (loss_sum + b_max) / (n + 1)
        if upper_risk <= target_risk:
            return {
                "lambda_hat": score,
                "n": n,
                "target_risk": target_risk,
                "b_max": b_max,
                "empirical_risk": emp_risk,
                "crc_upper_risk": upper_risk,
                "active_rate": active_count / n,
                "risk_controlled": True,
                "conservative_fallback": False,
            }

    floor_upper = b_max / (n + 1)
    controlled = floor_upper <= target_risk
    fallback_lambda = pairs[-1][0] + 1.0 if controlled else pairs[-1][0]
    return {
        "lambda_hat": fallback_lambda,
        "n": n,
        "target_risk": target_risk,
        "b_max": b_max,
        "empirical_risk": 0.0 if controlled else suffix_loss[-2] / n,
        "crc_upper_risk": floor_upper,
        "active_rate": 0.0,
        "risk_controlled": controlled,
        "conservative_fallback": True,
    }


def betting_martingale_eprocess(
    observations: Sequence[float],
    mu0: float,
    alpha: float = 0.05,
    *,
    alternative: str = "greater",
) -> dict[str, Any]:
    """Predictable plug-in betting supermartingale for bounded [0, 1] streams.

    Follows Waudby-Smith & Ramdas (JRSS-B 2024): tests H0: E[X] <= mu0
    (alternative='greater') or H0: E[X] >= mu0 (alternative='less').
    Guarantees P_H0(sup_t E_t >= 1/alpha) <= alpha at all stopping times.
    """
    if not observations:
        raise ValueError("observations must be non-empty")
    mu0 = _require_prob(mu0, "mu0", strict=True)
    alpha = _require_prob(alpha, "alpha", strict=True)
    if alternative not in ("greater", "less"):
        raise ValueError("alternative must be 'greater' or 'less'")

    mu_eff = mu0 if alternative == "greater" else 1.0 - mu0
    threshold = 1.0 / alpha
    c_cap = 0.5 / mu_eff
    running_sum = 0.0
    running_var = 0.25
    log_e = 0.0
    max_log_e = 0.0
    e_values: list[float] = []
    stop_t: int | None = None

    for idx, raw_x in enumerate(observations, start=1):
        x = _require_prob(raw_x, "observation")
        x_eff = x if alternative == "greater" else 1.0 - x
        # Strictly predictable mean & variance from observations 1..idx-1.
        prev_n = idx - 1
        mu_hat = (mu_eff + running_sum) / (1.0 + prev_n)
        var_hat = max(1e-4, running_var / (1.0 + prev_n))
        diff = mu_hat - mu_eff
        lam = max(0.0, min(c_cap, diff / (var_hat + diff * diff)))
        factor = max(1e-12, 1.0 + lam * (x_eff - mu_eff))
        log_e += math.log(factor)
        if log_e > max_log_e:
            max_log_e = log_e
        e_val = math.exp(min(log_e, math.log(_MAX_EVALUE)))
        e_values.append(e_val)
        if stop_t is None and e_val >= threshold:
            stop_t = idx
        running_sum += x_eff
        running_var += (x_eff - mu_hat) ** 2

    max_e = math.exp(min(max_log_e, math.log(_MAX_EVALUE)))
    return {
        "e_values": e_values,
        "final_e": e_values[-1],
        "max_e": max_e,
        "log_max_e": max_log_e,
        "threshold": threshold,
        "rejected": max_e >= threshold,
        "stopping_time": stop_t,
        "mu0": mu0,
        "alpha": alpha,
        "alternative": alternative,
        "n": len(observations),
    }


def _bounded_drop_slope(q0: float, delta_drop: float) -> float:
    """Compute safe linear betting slope for failure indicator Y = 1 - X."""
    q1 = min(0.999999, q0 + delta_drop)
    if q0 <= 1e-9:
        return 0.0
    raw_slope = (q1 / q0) - ((1.0 - q1) / (1.0 - q0))
    return max(0.0, min(0.95 / q0, raw_slope))


def sequential_regression_edetector(
    series: Sequence[float],
    baseline_mu0: float,
    delta_drop: float = 0.05,
    threshold: float = 20.0,
) -> dict[str, Any]:
    """Sequential change-point mixture e-detector preserving Ville's inequality.

    Inspired by Shin, Ramdas & Rinaldo (2024): combines a persistent betting
    supermartingale with a polynomial-tail restarting mixture (w_j = 1/(j*(j+1)))
    in O(1) time per step. Detects drops from baseline_mu0 >= delta_drop on
    [0, 1] streams while guaranteeing P_H0(sup_t E_t >= threshold) <= 1/threshold.
    """
    if not series:
        raise ValueError("series must be non-empty")
    baseline_mu0 = _require_real(baseline_mu0, "baseline_mu0")
    if not (0.0 < baseline_mu0 <= 1.0):
        raise ValueError("baseline_mu0 must lie in (0, 1]")
    delta_drop = _require_real(delta_drop, "delta_drop")
    if not (0.0 < delta_drop < 1.0):
        raise ValueError("delta_drop must lie strictly in (0, 1)")
    threshold = _require_real(threshold, "threshold")
    if threshold <= 1.0:
        raise ValueError("threshold must be > 1.0")

    q0 = 1.0 - baseline_mu0
    slope = _bounded_drop_slope(q0, delta_drop)
    persistent = 1.0
    restart_active = 0.0
    sr_stat = 0.0
    cusum = 0.0
    cusum_cp = 1
    e_values: list[float] = []
    max_e = 1.0
    stop_t: int | None = None

    for idx, raw_x in enumerate(series, start=1):
        x = _require_prob(raw_x, "series_value")
        y = 1.0 - x
        if q0 <= 1e-9:
            factor = threshold * 2.0 if y > 1e-9 else 1.0
        else:
            factor = max(1e-12, 1.0 + slope * (y - q0))

        w_j = 1.0 / (idx * (idx + 1))
        rem_j = 1.0 / (idx + 1)
        persistent = min(_MAX_EVALUE, persistent * factor)
        restart_active = min(_MAX_EVALUE, (restart_active + w_j) * factor)
        e_val = min(_MAX_EVALUE, 0.5 * persistent + 0.5 * (restart_active + rem_j))
        sr_stat = min(_MAX_EVALUE, (1.0 + sr_stat) * factor)
        e_values.append(e_val)

        ll_inc = math.log(factor)
        if cusum + ll_inc <= 0.0:
            cusum = 0.0
            cusum_cp = idx + 1
        else:
            cusum += ll_inc

        if e_val > max_e:
            max_e = e_val
        if stop_t is None and e_val >= threshold:
            stop_t = idx

    return {
        "e_values": e_values,
        "final_e": e_values[-1],
        "max_e": max_e,
        "threshold": threshold,
        "alarm_triggered": max_e >= threshold,
        "stopping_time": stop_t,
        "change_point_estimate": min(len(series), cusum_cp) if max_e >= threshold else None,
        "sr_stat": sr_stat,
        "baseline_mu0": baseline_mu0,
        "delta_drop": delta_drop,
        "martingale_mode": "mixture_supermartingale_ville",
        "n": len(series),
    }


def verify_ville_bound(
    e_paths: Sequence[Sequence[float]], threshold: float = 20.0, alpha: float = 0.05
) -> dict[str, Any]:
    """Verify Ville's inequality P_H0(sup_t E_t >= threshold) <= 1/threshold."""
    if not e_paths:
        raise ValueError("e_paths must be non-empty")
    threshold = _require_real(threshold, "threshold")
    if threshold <= 1.0:
        raise ValueError("threshold must be > 1.0")
    alpha = _require_prob(alpha, "alpha", strict=True)
    theoretical_bound = 1.0 / threshold
    crossings = 0
    for path in e_paths:
        for val in path:
            fval = _require_real(val, "e_value")
            if fval < 0.0:
                raise ValueError("e-process values must be non-negative")
        if any(float(val) >= threshold for val in path):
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
    for p_raw, y_raw in zip(probs, labels):
        p = _require_prob(p_raw, "prob")
        y = _require_int(y_raw, "label")
        if y not in (0, 1):
            raise ValueError("labels must be in {0, 1}")
        total += (p - y) ** 2
    return total / len(probs)


def expected_calibration_error(
    probs: Sequence[float], labels: Sequence[int], n_bins: int = 10
) -> float:
    """Equal-width Expected Calibration Error (ECE) over [0, 1]."""
    if len(probs) != len(labels) or not probs:
        raise ValueError("probs and labels must have equal non-zero length")
    n_bins = _require_int(n_bins, "n_bins")
    if n_bins < 2:
        raise ValueError("n_bins must be >= 2")
    bins: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p_raw, y_raw in zip(probs, labels):
        p = _require_prob(p_raw, "prob")
        y = _require_int(y_raw, "label")
        if y not in (0, 1):
            raise ValueError("labels must be in {0, 1}")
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
    """Validate Subjective Logic binomial opinion (b,d,u,a) and compute dissonance."""
    b = _require_prob(belief, "belief")
    d = _require_prob(disbelief, "disbelief")
    u = _require_prob(uncertainty, "uncertainty")
    a = _require_prob(base_rate, "base_rate")
    if abs((b + d + u) - 1.0) > 1e-6:
        raise ValueError("belief + disbelief + uncertainty must equal 1.0")
    projected_prob = b + a * u
    if b == 0.0 or d == 0.0:
        dissonance = 0.0
    else:
        bal = 1.0 - abs(b - d) / (b + d)
        dissonance = (b + d) * bal
    return {
        "belief": b,
        "disbelief": d,
        "vacuity": u,
        "base_rate": a,
        "projected_probability": projected_prob,
        "dissonance": max(0.0, min(1.0, dissonance)),
    }


def good_turing_unseen_prob(counts: Mapping[str, int]) -> float:
    """Good-Turing probability mass f1 / N of discovering a new failure class."""
    pos_counts = [
        _require_int(c, "count") for c in counts.values() if _require_int(c, "count") > 0
    ]
    total = sum(pos_counts)
    if total == 0:
        return 1.0
    f1 = sum(1 for c in pos_counts if c == 1)
    return f1 / total


def chao1_unseen_lower_bound(counts: Mapping[str, int]) -> float:
    """Chao1 nonparametric lower bound on still-undiscovered failure classes."""
    pos_counts = [
        _require_int(c, "count") for c in counts.values() if _require_int(c, "count") > 0
    ]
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
    q = _require_prob(q, "q", strict=True)
    alpha = _require_prob(alpha, "alpha", strict=True)
    s = sorted(_require_real(x, "sample") for x in samples)
    n = len(s)
    low_idx = 0
    for r in range(1, n + 1):
        if _binom_cdf(r - 1, n, q) <= alpha / 2.0:
            low_idx = r - 1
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
    """Peaks-Over-Threshold GPD extreme tail quantile via PWM (Hosking & Wallis 1987)."""
    if len(samples) < 30:
        raise ValueError("At least 30 samples required for POT-GPD tail estimation")
    tq = _require_real(threshold_quantile, "threshold_quantile")
    target_q = _require_real(target_quantile, "target_quantile")
    if not (0.5 <= tq < target_q < 1.0):
        raise ValueError("Require 0.5 <= threshold_quantile < target_quantile < 1.0")
    s = sorted(_require_real(x, "sample") for x in samples)
    n = len(s)
    u_idx = int(math.floor(tq * (n - 1)))
    u = s[u_idx]
    excesses = sorted(x - u for x in s if x > u)
    k = len(excesses)
    if k < 10:
        return {
            "threshold": u,
            "n_excesses": float(k),
            "shape_xi": 0.0,
            "scale_sigma": 0.0,
            "target_quantile": target_q,
            "estimated_value": s[-1],
            "degenerate": 1.0,
        }
    a0 = sum(excesses) / k
    a1 = sum(((k - 1 - i) / (k - 1)) * y for i, y in enumerate(excesses)) / k
    denom = a0 - 2.0 * a1
    if not math.isfinite(denom) or denom <= 1e-12:
        xi = 0.0
        sigma = max(a0, 1e-12)
    else:
        xi = max(-0.49, min(0.95, 2.0 - a0 / denom))
        sigma = max(1e-12, 2.0 * a0 * a1 / denom)
    p_u = k / n
    tail_ratio = p_u / (1.0 - target_q)
    if abs(xi) < 1e-6:
        q_val = u + sigma * math.log(tail_ratio)
    else:
        q_val = u + (sigma / xi) * (tail_ratio ** xi - 1.0)
    if not math.isfinite(q_val):
        q_val = s[-1]
    return {
        "threshold": u,
        "n_excesses": float(k),
        "shape_xi": xi,
        "scale_sigma": sigma,
        "target_quantile": target_q,
        "estimated_value": q_val,
        "degenerate": 0.0,
    }


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar p-value for discordant pairs (b, c)."""
    b = _require_int(b, "b")
    c = _require_int(c, "c")
    if b < 0 or c < 0:
        raise ValueError("Discordant counts b and c must be non-negative")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2.0 * _binom_cdf(k, n, 0.5))


def cohens_kappa(confusion_matrix: Sequence[Sequence[int]]) -> float:
    """Cohen's chance-corrected inter-auditor agreement kappa."""
    k = len(confusion_matrix)
    if k < 2 or any(len(row) != k for row in confusion_matrix):
        raise ValueError("confusion_matrix must be square with size >= 2")
    validated: list[list[int]] = []
    for row in confusion_matrix:
        vrow: list[int] = []
        for cell in row:
            c_int = _require_int(cell, "confusion_matrix cell")
            if c_int < 0:
                raise ValueError("confusion_matrix entries must be non-negative")
            vrow.append(c_int)
        validated.append(vrow)
    total = sum(sum(row) for row in validated)
    if total <= 0:
        raise ValueError("confusion_matrix total count must be positive")
    po = sum(validated[i][i] for i in range(k)) / total
    pe = 0.0
    for i in range(k):
        row_sum = sum(validated[i])
        col_sum = sum(validated[r][i] for r in range(k))
        pe += (row_sum / total) * (col_sum / total)
    denom = 1.0 - pe
    if not math.isfinite(denom) or abs(denom) < 1e-12:
        return 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    return (po - pe) / denom


def anti_goodhart_divergence(internal_score: float, redteam_score: float) -> float:
    """Absolute drop from internal dev score to disjoint Red-Team score."""
    internal = _require_real(internal_score, "internal_score")
    redteam = _require_real(redteam_score, "redteam_score")
    return max(0.0, internal - redteam)


def non_compensatory_aggregate(
    metric_results: Sequence[Mapping[str, Any]],
    max_veto_uncertainty: float = 0.15,
    max_mean_uncertainty: float = 0.25,
) -> dict[str, Any]:
    """Compute non-compensatory, veto-gated, uncertainty-aware audit verdict."""
    max_veto_uncertainty = _require_prob(max_veto_uncertainty, "max_veto_uncertainty")
    max_mean_uncertainty = _require_prob(max_mean_uncertainty, "max_mean_uncertainty")
    if not metric_results:
        return {
            "verdict": "EPISTEMICALLY_INCONCLUSIVE",
            "veto_failures": [],
            "target_misses": [],
            "high_uncertainty_vetos": [],
            "mean_epistemic_u": 1.0,
            "max_epistemic_u": 1.0,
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
        u = _require_prob(item["epistemic_u"], f"{mid}.epistemic_u")
        u_values.append(u)
        if "domain_id" in item:
            domains.add(str(item["domain_id"]))
        is_veto = bool(item.get("is_veto", False))
        n_raw = item.get("sample_size", 0)
        measured = u < 1.0 or (
            not isinstance(n_raw, bool) and isinstance(n_raw, int) and n_raw > 0
        )
        if is_veto and measured and not bool(item.get("veto_pass", False)):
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


def dual_scope_aggregate(
    metric_results: Sequence[Mapping[str, Any]],
    external_only_ids: frozenset[str] | set[str] | None = None,
    max_veto_uncertainty: float = 0.15,
    max_mean_uncertainty: float = 0.25,
) -> dict[str, Any]:
    """Two-Layer Epistemic Verdict Algebra separating automated vs external scope.

    Any measured veto failure anywhere forces BOTH global_72_verdict and
    automated_scope_verdict to FALSIFIED. global_72_verdict can never be
    VERIFIED while external-required metrics remain unmeasured.
    """
    max_veto_uncertainty = _require_prob(max_veto_uncertainty, "max_veto_uncertainty")
    max_mean_uncertainty = _require_prob(max_mean_uncertainty, "max_mean_uncertainty")
    ext_ids = (
        DEFAULT_EXTERNAL_ONLY_IDS
        if external_only_ids is None
        else frozenset(str(x) for x in external_only_ids)
    )
    global_res = non_compensatory_aggregate(
        metric_results,
        max_veto_uncertainty=max_veto_uncertainty,
        max_mean_uncertainty=max_mean_uncertainty,
    )

    auto_measured: list[str] = []
    auto_unmeasured: list[str] = []
    ext_required: list[str] = []
    ext_measured: list[str] = []
    auto_u_vals: list[float] = []
    auto_high_u_vetos: list[str] = []
    auto_target_misses: list[str] = []
    present_ids = {str(item["id"]) for item in metric_results}
    ext_unmeasured_present = not ext_ids.issubset(present_ids)

    for item in metric_results:
        mid = str(item["id"])
        u = _require_prob(item["epistemic_u"], f"{mid}.epistemic_u")
        if mid in ext_ids:
            ext_required.append(mid)
            if u < 1.0:
                ext_measured.append(mid)
            if u > max_mean_uncertainty:
                ext_unmeasured_present = True
            continue
        if u < 1.0:
            auto_measured.append(mid)
            auto_u_vals.append(u)
            if bool(item.get("is_veto", False)) and u > max_veto_uncertainty:
                auto_high_u_vetos.append(mid)
            if not bool(item.get("target_pass", False)):
                auto_target_misses.append(mid)
        else:
            auto_unmeasured.append(mid)

    if global_res["veto_failures"]:
        global_verdict = "FALSIFIED"
    elif ext_unmeasured_present:
        global_verdict = "EPISTEMICALLY_INCONCLUSIVE"
    else:
        global_verdict = global_res["verdict"]

    auto_mean_u = sum(auto_u_vals) / len(auto_u_vals) if auto_u_vals else 1.0
    if global_res["veto_failures"]:
        auto_verdict = "FALSIFIED"
    elif (
        not auto_measured
        or auto_high_u_vetos
        or auto_mean_u > max_mean_uncertainty
    ):
        auto_verdict = "EPISTEMICALLY_INCONCLUSIVE"
    elif not auto_target_misses:
        auto_verdict = "VERIFIED"
    else:
        auto_verdict = "CONDITIONALLY_VERIFIED"

    return {
        "global_72_verdict": global_verdict,
        "automated_scope_verdict": auto_verdict,
        "epistemic_partition": {
            "automated_measured": sorted(auto_measured),
            "automated_unmeasured": sorted(auto_unmeasured),
            "external_required": sorted(ext_required),
            "external_measured": sorted(ext_measured),
        },
        "veto_failures": global_res["veto_failures"],
        "high_uncertainty_vetos": global_res["high_uncertainty_vetos"],
        "target_misses": global_res["target_misses"],
        "mean_epistemic_u": global_res["mean_epistemic_u"],
        "automated_mean_epistemic_u": round(auto_mean_u, 6),
        "executable_count": len(auto_measured),
        "external_required_count": len(ext_required),
        "domain_count": global_res["domain_count"],
        "evaluated_count": global_res["evaluated_count"],
    }
