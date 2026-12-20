#!/usr/bin/env python3
"""Exact Statistical Verification Engine for HearthImmune (Pure Python 3.10+ stdlib).

Zero third-party dependencies (no numpy/scipy). Provides exact small-sample and
asymptotic statistical bounds required for HearthImmune Experiments E1-E8:
  - Regularized incomplete beta function I_x(a, b) via Lentz's continued fraction
  - Exact Clopper-Pearson binomial confidence bounds & intervals
  - Exact Poisson upper confidence bound (rate & count forms)
  - Exact Fisher's 2x2 contingency test (exact math.comb integer ordering)
  - Exact (small-sample DP) & tie-corrected asymptotic Mann-Whitney U test
  - Deterministic Type-7 percentile summary (p50, p95, p99, mean, max, etc.)
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Literal, Sequence

__all__ = [
    "MannWhitneyResult",
    "PercentileSummary",
    "regularized_incomplete_beta",
    "binomial_cdf",
    "clopper_pearson_lcb",
    "clopper_pearson_ucb",
    "clopper_pearson_ci",
    "poisson_cdf",
    "poisson_ucb",
    "fisher_exact_p",
    "mann_whitney_u",
    "percentile",
    "percentile_summary",
]


# ---------------------------------------------------------------------------
# Special Functions: Regularized Incomplete Beta & Incomplete Gamma Helpers
# ---------------------------------------------------------------------------

def _betacf(a: float, b: float, x: float, max_iter: int = 400, eps: float = 3.0e-15) -> float:
    """Evaluates continued fraction for regularized incomplete beta I_x(a, b)
    using modified Lentz's method (DLMF 8.17.22 / Numerical Recipes)."""
    fpmin = 1.0e-300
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
        # Even step
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        # Odd step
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
        if abs(delta - 1.0) < eps:
            break

    return h


def regularized_incomplete_beta(x: float, a: float, b: float) -> float:
    """Computes the regularized incomplete beta function I_x(a, b) for 0 <= x <= 1, a > 0, b > 0."""
    if a <= 0.0 or b <= 0.0:
        raise ValueError(f"Beta parameters must be positive (got a={a}, b={b})")
    if x < 0.0 or x > 1.0:
        raise ValueError(f"x must be in [0, 1] (got x={x})")
    if x == 0.0:
        return 0.0
    if x == 1.0:
        return 1.0

    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    # Guard against underflow of exp(log_bt)
    bt = 0.0 if log_bt < -745.0 else math.exp(log_bt)

    if x < (a + 1.0) / (a + b + 2.0):
        val = bt * _betacf(a, b, x) / a
    else:
        val = 1.0 - bt * _betacf(b, a, 1.0 - x) / b

    return min(1.0, max(0.0, val))


def binomial_cdf(k: int, n: int, p: float) -> float:
    """Exact Binomial CDF P(X <= k | n, p) for X ~ Binomial(n, p)."""
    if n < 0:
        raise ValueError(f"n must be >= 0 (got {n})")
    if p < 0.0 or p > 1.0:
        raise ValueError(f"p must be in [0, 1] (got {p})")
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p == 0.0:
        return 1.0
    if p == 1.0:
        return 0.0
    # Exact identity: P(X <= k | n, p) = 1 - I_p(k + 1, n - k) = I_{1-p}(n - k, k + 1)
    return regularized_incomplete_beta(1.0 - p, float(n - k), float(k + 1))


# ---------------------------------------------------------------------------
# 1. Exact Clopper-Pearson Confidence Bounds & Intervals
# ---------------------------------------------------------------------------

def _validate_binomial_args(k: int, n: int, alpha: float) -> None:
    if not isinstance(k, int) or not isinstance(n, int):
        raise TypeError("k and n must be integers")
    if n <= 0:
        raise ValueError(f"n must be > 0 (got {n})")
    if k < 0 or k > n:
        raise ValueError(f"k must satisfy 0 <= k <= n (got k={k}, n={n})")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1) (got {alpha})")


def clopper_pearson_lcb(
    k: int,
    n: int,
    alpha: float = 0.05,
    *,
    two_sided: bool = False,
    tol: float = 1e-13,
) -> float:
    """Exact Clopper-Pearson lower confidence bound for binomial proportion k / n.

    Args:
        k: Observed number of successes (0 <= k <= n).
        n: Total number of independent Bernoulli trials (n > 0).
        alpha: Significance level (default 0.05 for 95% confidence).
        two_sided: If False (default), computes one-sided (1 - alpha) LCB using tail `alpha`.
                   If True, computes the lower endpoint of the two-sided (1 - alpha) CI
                   using tail `alpha / 2`.
        tol: Bisection convergence tolerance.

    Returns:
        Exact lower bound p_L in [0.0, 1.0].
    """
    _validate_binomial_args(k, n, alpha)
    tail = alpha / 2.0 if two_sided else alpha
    if k == 0:
        return 0.0
    if k == n:
        return float(tail ** (1.0 / n))

    # Solve P(X >= k | p) = I_p(k, n - k + 1) = tail.
    # I_p(k, n - k + 1) is strictly increasing in p on [0, 1].
    lo, hi = 0.0, k / n
    a, b = float(k), float(n - k + 1)
    for _ in range(120):
        mid = 0.5 * (lo + hi)
        if regularized_incomplete_beta(mid, a, b) < tail:
            lo = mid
        else:
            hi = mid
        if hi - lo <= tol:
            break
    return 0.5 * (lo + hi)


def clopper_pearson_ucb(
    k: int,
    n: int,
    alpha: float = 0.05,
    *,
    two_sided: bool = False,
    tol: float = 1e-13,
) -> float:
    """Exact Clopper-Pearson upper confidence bound for binomial proportion k / n.

    Args:
        k: Observed number of successes (0 <= k <= n).
        n: Total number of independent Bernoulli trials (n > 0).
        alpha: Significance level (default 0.05 for 95% confidence).
        two_sided: If False (default), computes one-sided (1 - alpha) UCB using tail `alpha`.
                   If True, computes the upper endpoint of the two-sided (1 - alpha) CI
                   using tail `alpha / 2`.
        tol: Bisection convergence tolerance.

    Returns:
        Exact upper bound p_U in [0.0, 1.0].
    """
    _validate_binomial_args(k, n, alpha)
    tail = alpha / 2.0 if two_sided else alpha
    if k == n:
        return 1.0
    if k == 0:
        return float(1.0 - (tail ** (1.0 / n)))

    # Solve P(X <= k | p) = I_{1-p}(n - k, k + 1) = tail
    # Equivalently I_p(k + 1, n - k) = 1 - tail (strictly increasing in p).
    target = 1.0 - tail
    lo, hi = k / n, 1.0
    a, b = float(k + 1), float(n - k)
    for _ in range(120):
        mid = 0.5 * (lo + hi)
        if regularized_incomplete_beta(mid, a, b) < target:
            lo = mid
        else:
            hi = mid
        if hi - lo <= tol:
            break
    return 0.5 * (lo + hi)


def clopper_pearson_ci(
    k: int,
    n: int,
    alpha: float = 0.05,
) -> tuple[float, float]:
    """Exact two-sided (1 - alpha) Clopper-Pearson confidence interval (lcb, ucb)."""
    lcb = clopper_pearson_lcb(k, n, alpha=alpha, two_sided=True)
    ucb = clopper_pearson_ucb(k, n, alpha=alpha, two_sided=True)
    return (lcb, ucb)


# ---------------------------------------------------------------------------
# 2. Exact Poisson Upper Confidence Bound
# ---------------------------------------------------------------------------

def _gamma_q_cf(a: float, x: float, max_iter: int = 400, eps: float = 3.0e-15) -> float:
    """Upper regularized incomplete gamma Q(a, x) via Lentz's continued fraction (x >= a + 1)."""
    fpmin = 1.0e-300
    b = x + 1.0 - a
    c = 1.0 / fpmin
    d = 1.0 / b
    h = d
    for i in range(1, max_iter + 1):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < fpmin:
            d = fpmin
        c = b + an / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if log_pref < -745.0:
        return 0.0
    return min(1.0, max(0.0, math.exp(log_pref) * h))


def _gamma_p_series(a: float, x: float, max_iter: int = 400, eps: float = 3.0e-15) -> float:
    """Lower regularized incomplete gamma P(a, x) via series expansion (x < a + 1)."""
    if x == 0.0:
        return 0.0
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(max_iter):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) < abs(total) * eps:
            break
    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if log_pref < -745.0:
        return 0.0
    return min(1.0, max(0.0, total * math.exp(log_pref)))


def poisson_cdf(k: int, lam: float) -> float:
    """Exact Poisson CDF P(X <= k | lambda) = Q(k + 1, lambda)."""
    if not isinstance(k, int):
        raise TypeError("k must be an integer")
    if lam < 0.0:
        raise ValueError(f"lam must be >= 0 (got {lam})")
    if k < 0:
        return 0.0
    if lam == 0.0:
        return 1.0
    a = float(k + 1)
    if lam < a + 1.0:
        return 1.0 - _gamma_p_series(a, lam)
    return _gamma_q_cf(a, lam)


def poisson_ucb(
    k: int,
    exposure: float = 1.0,
    alpha: float = 0.05,
    *,
    scale: float = 1.0,
    two_sided: bool = False,
    tol: float = 1e-12,
) -> float:
    """Exact Poisson upper confidence bound for observed count k over exposure.

    Solves P(X <= k | lambda_U) = tail (where tail = alpha for one-sided UCB,
    or alpha/2 if two_sided=True), and returns (lambda_U / exposure) * scale.

    Example:
        0 OS lockouts in 10,000 device-days, rate per 1,000 device-days:
        poisson_ucb(0, exposure=10_000, alpha=0.05, scale=1_000) == 0.299573...

    Args:
        k: Observed non-negative integer event count.
        exposure: Exposure denominator (e.g., device-days; must be > 0).
        alpha: Significance level (default 0.05 for 95% confidence).
        scale: Output rate multiplier (e.g., 1000.0 for "per 1,000 device-days").
        two_sided: If True, uses tail = alpha / 2 (upper end of two-sided CI).
        tol: Relative bisection tolerance.

    Returns:
        Exact upper confidence bound on event rate (or mean count if exposure=scale=1).
    """
    if not isinstance(k, int) or k < 0:
        raise ValueError(f"k must be a non-negative integer (got {k})")
    if exposure <= 0.0:
        raise ValueError(f"exposure must be > 0 (got {exposure})")
    if scale <= 0.0:
        raise ValueError(f"scale must be > 0 (got {scale})")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1) (got {alpha})")

    tail = alpha / 2.0 if two_sided else alpha
    if k == 0:
        lam_u = -math.log(tail)
        return (lam_u / exposure) * scale

    # Bracket lambda_U where poisson_cdf(k, lambda) == tail.
    # poisson_cdf(k, lam) is strictly decreasing in lam.
    lo = float(k)
    hi = max(float(k) + 1.0, float(k) + 6.0 * math.sqrt(float(k + 1)) + 10.0)
    while poisson_cdf(k, hi) > tail:
        hi *= 2.0

    for _ in range(150):
        mid = 0.5 * (lo + hi)
        if poisson_cdf(k, mid) > tail:
            lo = mid
        else:
            hi = mid
        if (hi - lo) <= tol * max(1.0, hi):
            break

    lam_u = 0.5 * (lo + hi)
    return (lam_u / exposure) * scale


# ---------------------------------------------------------------------------
# 3. Exact Fisher's 2x2 Exact Test
# ---------------------------------------------------------------------------

def _log_comb(n: int, k: int) -> float:
    """Exact log(C(n, k)) using math.comb (Python handles big ints cleanly in math.log)."""
    if k < 0 or k > n:
        return float("-inf")
    return math.log(math.comb(n, k))


def fisher_exact_p(
    a: int,
    b: int,
    c: int,
    d: int,
    alternative: Literal["two-sided", "less", "greater"] = "two-sided",
) -> float:
    """Exact Fisher's 2x2 contingency test p-value using math.comb.

    Contingency table:
        [[a, b],
         [c, d]]

    For two-sided tests, sums exact hypergeometric probabilities of all tables
    with fixed marginals whose exact numerator C(r1, x) * C(r2, c1 - x) is <=
    that of the observed table (matching R's fisher.test and scipy.stats.fisher_exact,
    with exact arbitrary-precision integer comparison to eliminate float tie jitter).
    """
    vals = (a, b, c, d)
    if any(not isinstance(v, int) or v < 0 for v in vals):
        raise ValueError(f"All 2x2 table entries must be non-negative integers (got {vals})")
    if alternative not in ("two-sided", "less", "greater"):
        raise ValueError(f"Invalid alternative: {alternative!r}")

    r1 = a + b
    r2 = c + d
    c1 = a + c
    total = r1 + r2
    if total == 0 or r1 == 0 or r2 == 0 or c1 == 0 or (b + d) == 0:
        return 1.0

    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    log_denom = _log_comb(total, c1)

    if alternative == "less":
        p_sum = 0.0
        for x in range(lo, a + 1):
            p_sum += math.exp(_log_comb(r1, x) + _log_comb(r2, c1 - x) - log_denom)
        return min(1.0, max(0.0, p_sum))

    if alternative == "greater":
        p_sum = 0.0
        for x in range(a, hi + 1):
            p_sum += math.exp(_log_comb(r1, x) + _log_comb(r2, c1 - x) - log_denom)
        return min(1.0, max(0.0, p_sum))

    # Two-sided exact test using exact integer comparison of numerators
    obs_num = math.comb(r1, a) * math.comb(r2, c1 - a)
    p_sum = 0.0
    for x in range(lo, hi + 1):
        num = math.comb(r1, x) * math.comb(r2, c1 - x)
        if num <= obs_num:
            p_sum += math.exp(math.log(num) - log_denom)
    return min(1.0, max(0.0, p_sum))


# ---------------------------------------------------------------------------
# 4. Exact & Asymptotic Mann-Whitney U Test
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MannWhitneyResult:
    u1: float
    u2: float
    u_stat: float
    z_score: float | None
    p_value: float
    method: str  # "exact" | "asymptotic"
    n1: int
    n2: int
    rank_biserial: float


def _exact_mwu_cdf(u_int: int, n1: int, n2: int) -> float:
    """Exact P(U <= u_int) under H0 with no ties via DP count table."""
    max_u = n1 * n2
    if u_int < 0:
        return 0.0
    if u_int >= max_u:
        return 1.0

    # dp[k][s] = number of subsets of size k from {1..m} whose elements offset-sum to s.
    # Classic Mann-Whitney recurrence: count(i, j, u) = count(i-1, j, u-j) + count(i, j-1, u)
    # Use rolling 2D DP over i in 0..n1, j in 0..n2, capped at u_int.
    limit = min(u_int, max_u)
    prev = [[0] * (limit + 1) for _ in range(n2 + 1)]
    for j in range(n2 + 1):
        prev[j][0] = 1

    for i in range(1, n1 + 1):
        curr = [[0] * (limit + 1) for _ in range(n2 + 1)]
        curr[0][0] = 1
        for j in range(1, n2 + 1):
            row = curr[j]
            row_left = curr[j - 1]
            row_up = prev[j]
            for u in range(limit + 1):
                val = row_left[u]
                if u >= j:
                    val += row_up[u - j]
                row[u] = val
        prev = curr

    favorable = sum(prev[n2][: limit + 1])
    total = math.comb(n1 + n2, n1)
    return min(1.0, max(0.0, favorable / total))


def mann_whitney_u(
    x: Sequence[float],
    y: Sequence[float],
    *,
    continuity_correction: bool = True,
    exact_threshold: int = 400,
) -> MannWhitneyResult:
    """Computes two-sided Mann-Whitney U test (exact DP for small untied samples,
    tie-corrected asymptotic normal approximation otherwise).

    Args:
        x: First sample (non-empty numeric sequence).
        y: Second sample (non-empty numeric sequence).
        continuity_correction: Apply 0.5 continuity correction in asymptotic mode.
        exact_threshold: Max n1 * n2 for exact DP computation when no ties exist.

    Returns:
        MannWhitneyResult with u1, u2, u_stat=min(u1, u2), z_score, p_value, method,
        and rank-biserial correlation r = 1 - 2*U2/(n1*n2) = (u1 - u2)/(n1*n2).
    """
    n1 = len(x)
    n2 = len(y)
    if n1 == 0 or n2 == 0:
        raise ValueError("Both samples x and y must be non-empty")

    # Combine and sort to assign average ranks
    combined: list[tuple[float, int]] = [(float(v), 0) for v in x] + [(float(v), 1) for v in y]
    combined.sort(key=lambda item: item[0])

    n_total = n1 + n2
    rank_sum_x = 0.0
    tie_sizes: list[int] = []

    i = 0
    while i < n_total:
        j = i + 1
        while j < n_total and combined[j][0] == combined[i][0]:
            j += 1
        count = j - i
        if count > 1:
            tie_sizes.append(count)
        # Average 1-based rank for indices i..j-1 is (i + 1 + j) / 2.0
        avg_rank = 0.5 * (i + 1 + j)
        for idx in range(i, j):
            if combined[idx][1] == 0:
                rank_sum_x += avg_rank
        i = j

    u1 = rank_sum_x - n1 * (n1 + 1) / 2.0
    u2 = float(n1 * n2) - u1
    u_stat = min(u1, u2)
    rank_biserial = (u1 - u2) / float(n1 * n2)

    has_ties = len(tie_sizes) > 0
    if not has_ties and (n1 * n2) <= exact_threshold:
        u_int = int(round(u_stat))
        cdf_tail = _exact_mwu_cdf(u_int, n1, n2)
        p_val = min(1.0, 2.0 * cdf_tail)
        return MannWhitneyResult(
            u1=u1,
            u2=u2,
            u_stat=u_stat,
            z_score=None,
            p_value=p_val,
            method="exact",
            n1=n1,
            n2=n2,
            rank_biserial=rank_biserial,
        )

    # Asymptotic normal approximation with exact tie correction
    mu = 0.5 * n1 * n2
    tie_term = sum(t * t * t - t for t in tie_sizes)
    if n_total <= 1:
        var = 0.0
    else:
        var = (n1 * n2 / 12.0) * ((n_total + 1.0) - tie_term / (n_total * (n_total - 1.0)))

    if var <= 0.0:
        return MannWhitneyResult(
            u1=u1,
            u2=u2,
            u_stat=u_stat,
            z_score=0.0,
            p_value=1.0,
            method="asymptotic",
            n1=n1,
            n2=n2,
            rank_biserial=rank_biserial,
        )

    sigma = math.sqrt(var)
    diff = abs(u1 - mu)
    if continuity_correction:
        diff = max(0.0, diff - 0.5)
    z = diff / sigma
    p_val = math.erfc(z / math.sqrt(2.0))
    return MannWhitneyResult(
        u1=u1,
        u2=u2,
        u_stat=u_stat,
        z_score=z,
        p_value=min(1.0, max(0.0, p_val)),
        method="asymptotic",
        n1=n1,
        n2=n2,
        rank_biserial=rank_biserial,
    )


# ---------------------------------------------------------------------------
# 5. Percentile Summary
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PercentileSummary:
    count: int
    min: float
    p50: float
    p95: float
    p99: float
    mean: float
    max: float
    stdev: float

    def to_dict(self) -> dict[str, float | int]:
        return {
            "count": self.count,
            "min": self.min,
            "p50": self.p50,
            "p95": self.p95,
            "p99": self.p99,
            "mean": self.mean,
            "max": self.max,
            "stdev": self.stdev,
        }


def percentile(values: Sequence[float], q: float) -> float:
    """Computes q-th percentile (0 <= q <= 100) using linear interpolation (Type 7)."""
    if not values:
        raise ValueError("Cannot compute percentile of empty sequence")
    if q < 0.0 or q > 100.0:
        raise ValueError(f"Percentile q must be in [0, 100] (got {q})")
    s = sorted(float(v) for v in values)
    n = len(s)
    if n == 1:
        return s[0]
    pos = (q / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    frac = pos - lo
    return s[lo] + frac * (s[hi] - s[lo])


def percentile_summary(values: Sequence[float]) -> PercentileSummary:
    """Computes count, min, p50, p95, p99, mean, max, and sample stdev."""
    if not values:
        raise ValueError("Cannot compute percentile_summary of empty sequence")
    s = sorted(float(v) for v in values)
    n = len(s)
    mean = sum(s) / n
    if n > 1:
        var = sum((v - mean) ** 2 for v in s) / (n - 1)
        stdev = math.sqrt(var)
    else:
        stdev = 0.0

    def _p(q: float) -> float:
        if n == 1:
            return s[0]
        pos = (q / 100.0) * (n - 1)
        lo = int(math.floor(pos))
        hi = int(math.ceil(pos))
        if lo == hi:
            return s[lo]
        return s[lo] + (pos - lo) * (s[hi] - s[lo])

    return PercentileSummary(
        count=n,
        min=s[0],
        p50=_p(50.0),
        p95=_p(95.0),
        p99=_p(99.0),
        mean=mean,
        max=s[-1],
        stdev=stdev,
    )
