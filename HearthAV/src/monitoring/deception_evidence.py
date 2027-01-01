# SPDX-License-Identifier: GPL-2.0-only
"""Pure statistical and heuristic evidence scoring engine for intrusion traps."""
from collections import deque
import math
import time

from trap_alerts import (
    ACTIVE_TRAP, CANARY_MUTATION, COLD_SWEEP, CREDENTIAL_READ, MAJOR_ALERT,
    META_RECON,
)

DECAY_TAU_SECONDS = 86400.0        # Time constant for weighted event points
MAX_COLD_REAL = 48
FAST_WINDOW_SECONDS = 900.0        # 15-minute burst window
MAJOR_COOLDOWN_SECONDS = 300.0     # Re-alert cooldown unless a new pillar fires
VOVK_EPSILON = 0.7                 # Fixed exponent for the running score
PRIOR_INTRUSION = 0.005            # Legacy display transform parameter
BACKGROUND_COLD_RATE_PER_HR = 0.05 # Assumed rate for a count feature

# Policy thresholds in heuristic points. No statistical error bound is implied.
THRESHOLDS = {
    "sensitive": 8.5,
    "balanced": 10.0,
    "cautious": 11.5,
}

# Keep legacy field names in status output for existing clients.
SCORE_LABELS = {
    "score_model": "heuristic",
    "score_calibrated": False,
    "score_scope": "monitor_session",
    "score_note": ("Scores describe the last event, if any, in this monitor session. "
                   "The legacy posterior field is a transformed score. "
                   "No intrusion probability or false alarm rate is estimated."),
}

PILLAR_COLD_REAL = "cold_real"
PILLAR_CREDENTIAL = "credential"
PILLAR_CANARY_MUTATION = "canary_mutation"
PILLAR_META_RECON = "meta_recon"
PILLAR_ACTIVE_TRAP = "active_trap"


# ---------------------------------------------------------------------------
# Distribution formulas for scoring features, evaluated as floating point.
# Their input assumptions are separate from the alert policy below.
# ---------------------------------------------------------------------------
def hypergeometric_tail_p(total_cold: int, armed_cold: int, touched_total: int, armed_hits: int) -> float:
    """Upper tail for a uniform sample without replacement from a fixed pool."""
    n, k, draws = total_cold, armed_cold, touched_total
    if not 0 <= k <= n or not 0 <= draws <= n:
        raise ValueError("Invalid population or sample size")
    lower, upper = max(0, k + draws - n), min(k, draws)
    if armed_hits <= lower:
        return 1.0
    if armed_hits > upper:
        return 0.0

    # Count placements of the smaller set, usually at most 48 selected files.
    # The shorter tail can be subtracted *before* division without cancellation.
    k, draws = min(k, draws), max(k, draws)
    denominator = math.comb(n, k)
    complement = armed_hits - lower <= upper - armed_hits
    start, end = (lower, armed_hits) if complement else (armed_hits, upper + 1)
    term = numerator = math.comb(draws, start) * math.comb(n - draws, k - start)
    # The next placement count follows from the ratio of adjacent binomial
    # coefficients. Divide only after both factors have been multiplied in.
    for x in range(start, end - 1):
        term = term * (draws - x) * (k - x) // ((x + 1) * (n - draws - k + x + 1))
        numerator += term
    if complement:
        numerator = denominator - numerator
    return numerator / denominator


def poisson_upper_tail_p(rate_lambda: float, hits: int) -> float:
    """Upper tail under a Poisson count model with the given nonnegative mean."""
    lam = float(rate_lambda)
    if not math.isfinite(lam) or lam < 0:
        raise ValueError("Invalid Poisson mean")
    if hits <= 0:
        return 1.0
    if hits == 1:
        return -math.expm1(-lam)
    if not lam:
        return 0.0

    # Start at the requested boundary and sum towards the nearer tail. Never
    # subtract a CDF near one to recover a small positive upper tail.
    upper = hits > lam
    k = hits if upper else hits - 1
    term = total = math.exp(k * math.log(lam) - lam - math.lgamma(k + 1))
    while term:
        if upper:
            k += 1
            term *= lam / k
        else:
            term *= k / lam
            k -= 1
        if total + term == total:
            break
        total += term
    return total if upper else 1.0 - total


def fisher_combined_p(p_values) -> float:
    """Fisher survival formula. Its test interpretation requires independent
    uniform null p-values, which the alert engine does not establish.
    """
    ps = [float(value) for value in p_values]
    if any(not 0.0 <= p <= 1.0 for p in ps):
        raise ValueError("Invalid probability")
    if not ps:
        return 1.0
    if len(ps) == 1:
        return ps[0]
    if 0.0 in ps:
        return 0.0
    half_x = -math.fsum(math.log(p) for p in ps)
    if not half_x:
        return 1.0
    # Erlang survival exp(-t) * sum(t**j / j!). Combine in log space so
    # an underflowing exp(-t) does not prematurely discard a nonzero tail.
    log_t = math.log(half_x)
    terms = [j * log_t - math.lgamma(j + 1) - half_x for j in range(len(ps))]
    peak = max(terms)
    log_tail = peak + math.log(math.fsum(math.exp(t - peak) for t in terms))
    return math.exp(min(0.0, log_tail))


def bayesian_posterior(llr_nats: float, prior: float = PRIOR_INTRUSION) -> float:
    """Log-odds update for a supplied prior and finite log likelihood ratio.

    Applying this formula to heuristic points yields a display score only.
    """
    if not 0.0 <= prior <= 1.0 or not math.isfinite(llr_nats):
        raise ValueError("Invalid prior or log likelihood ratio")
    if prior in (0.0, 1.0) or llr_nats == 0.0:
        return float(prior)
    log_odds = math.log(prior) - math.log1p(-prior) + llr_nats
    if log_odds >= 0.0:
        return 1.0 / (1.0 + math.exp(-log_odds))
    z = math.exp(log_odds)
    return z / (1.0 + z)


def react_cadence_llr(timestamps) -> tuple[float, float]:
    """Return a timing bonus and its heuristic weight for a burst or regular job.

    Ordinary scheduled backups and indexing can exhibit the same pattern.
    Timestamps alone do not identify the actor or its intent.
    """
    if len(timestamps) < 3:
        return 0.0, 1.0
    deltas = []
    for a, b in zip(timestamps, timestamps[1:]):
        delta = b - a
        if 0.0 < delta < 0.02:
            # Each monotonic timestamp is rounded to the nearest representable
            # float. At long uptimes an inclusive 20 ms interval can look short.
            if 0.02 - delta <= (math.ulp(a) + math.ulp(b)) / 2:
                delta = 0.02
        if 0.02 <= delta <= 60.0:
            deltas.append(delta)
    if len(deltas) < 2:
        return 0.0, 1.0
    mean = sum(deltas) / len(deltas)
    if mean <= 0.0:
        return 0.0, 1.0
    var = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    cv = math.sqrt(var) / mean
    # Score bursts and regular intervals separately.
    if mean < 1.0 and len(deltas) >= 2:
        p = max(1e-4, 0.02 / (1.0 + len(deltas)))
        return min(3.5, -math.log(p) * 0.55), p
    if 1.0 <= mean <= 25.0 and cv < 0.35 and len(deltas) >= 3:
        p = max(5e-4, 0.03 * (cv + 0.05))
        return min(3.0, -math.log(p) * 0.45), p
    return 0.0, 1.0


# ---------------------------------------------------------------------------
# Alert scoring
# ---------------------------------------------------------------------------
class EvidenceEngine:
    """Session-local alert scores and immediate action rules.

    Legacy names are retained in status and reason codes. Component scores
    use configured weights, a limited event window and overlapping inputs.
    Taking the maximum of these scores does not produce a likelihood ratio,
    a test with a known error rate or a calibrated probability.
    """

    def __init__(self, sensitivity: str = "balanced"):
        self.sensitivity = sensitivity if sensitivity in THRESHOLDS else "balanced"
        self.events = deque(maxlen=256)
        self.martingale_log = 0.0
        self.last_martingale_at: float | None = None
        self.last_major_at = -1e9
        self.last_major_pillars = frozenset()
        self.major_count = 0
        self.total_signals = 0
        self.last_decision = {
            "major": False,
            "emit_major": False,
            "score": 0.0,
            "sensitivity": self.sensitivity,
            "sprt_llr": 0.0,
            "martingale_log": 0.0,
            "fisher_neg_log_p": 0.0,
            "posterior": PRIOR_INTRUSION,
            "threshold": self.threshold,
            "active_pillars": [],
            "reason_code": "quiet",
        }

    @property
    def threshold(self) -> float:
        return THRESHOLDS.get(self.sensitivity, THRESHOLDS["balanced"])

    def set_sensitivity(self, sensitivity: str) -> None:
        if sensitivity in THRESHOLDS:
            self.sensitivity = sensitivity

    def _calibrate(
        self,
        pillar: str,
        *,
        interactive_human: bool = False,
        tainted: bool = False,
        distinct_targets: int = 1,
        distinct_dirs: int = 1,
        total_cold: int = 500,
        armed_cold: int = MAX_COLD_REAL,
        window_hours: float = 1.0,
        cli_dev_read: bool = False,
    ) -> tuple[float, float, bool]:
        """Return log-scale points, a heuristic weight and the immediate alert flag."""
        if pillar == PILLAR_CANARY_MUTATION:
            # Policy requests an immediate alert for a monitored write or change.
            p0 = 1e-5
            llr = math.log(0.92 / p0)  # ~11.43 nats
            return llr, p0, True

        if pillar == PILLAR_ACTIVE_TRAP:
            # Connection to a local trap listener.
            p0 = 5e-6
            llr = math.log(0.95 / p0)  # ~12.15 nats
            return llr, p0, True

        if pillar == PILLAR_CREDENTIAL:
            if tainted or not interactive_human:
                # Non-interactive / idle / headless / scripted / tainted read of decoy cred
                p0 = 2e-4 if distinct_targets == 1 else 2e-5
                llr = math.log(0.85 / p0)  # ~8.35 nats (1 hit), ~10.66 nats (2+ hits)
                return llr, p0, distinct_targets >= 2
            # A single interactive access alone remains below all major thresholds.
            p0 = 0.012 if distinct_targets == 1 else 3e-4
            llr = math.log(0.80 / p0)  # ~4.20 nats (1 hit), ~7.89 nats (2+ hits)
            return llr, p0, False

        if pillar == PILLAR_META_RECON:
            if tainted or distinct_targets >= 2:
                p0 = 1.5e-4
                llr = math.log(0.85 / p0)  # ~8.64 nats
                return llr, p0, distinct_targets >= 3
            p0 = 8e-4
            llr = math.log(0.75 / p0)  # ~6.84 nats
            return llr, p0, False

        if pillar == PILLAR_COLD_REAL:
            if (interactive_human and not tainted and
                    (distinct_targets <= 1 or (distinct_targets <= 2 and distinct_dirs <= 1))):
                # These lookups have fixed points and do not need the distribution formulas.
                return 0.6, 0.50, False
            # The denominator and draw count are proxies. Keep them inside the
            # model's domain even if the monitored set rotated during the window.
            pool = max(1, total_cold, armed_cold)
            draws = min(pool, max(distinct_targets, distinct_dirs * 2))
            p_pois = poisson_upper_tail_p(BACKGROUND_COLD_RATE_PER_HR * max(0.05, window_hours), distinct_targets)
            p_hyp = hypergeometric_tail_p(pool, max(1, armed_cold), draws, distinct_targets)
            # Non-interactive / idle / multi-directory cold sweep
            context_factor = 0.12 if (not interactive_human or tainted) else 0.5
            dir_factor = 0.35 ** max(0, distinct_dirs - 1)
            p0 = max(1e-12, min(0.5, min(p_pois, p_hyp) * context_factor * dir_factor))
            llr = min(14.0, max(1.5, math.log(0.85 / p0)))
            return llr, p0, distinct_targets >= 3 and ((not interactive_human and not cli_dev_read) or tainted)

        return 1.0, 0.25, False

    def record(
        self,
        pillar: str,
        now: float,
        *,
        target_id: str = "",
        dir_id: str = "",
        interactive_human: bool = False,
        tainted: bool = False,
        total_cold: int = 500,
        armed_cold: int = MAX_COLD_REAL,
        cli_dev_read: bool = False,
    ) -> dict:
        """Apply the current alert policy to one observed event."""
        self.total_signals += 1

        # Prune stale events beyond 3 * DECAY_TAU (72h)
        cutoff = now - 3.0 * DECAY_TAU_SECONDS
        while self.events and self.events[0]["ts"] < cutoff:
            self.events.popleft()

        # Count distinct targets/dirs for this pillar within the correlation horizon.
        # Use 15 minutes for interactive dormant-file lookups and 24 hours otherwise.
        horizon = FAST_WINDOW_SECONDS if (pillar == PILLAR_COLD_REAL and interactive_human and not tainted) else DECAY_TAU_SECONDS
        recent_same = [e for e in self.events if e["pillar"] == pillar and (now - e["ts"]) < horizon]
        targets = {e["target_id"] for e in recent_same if e["target_id"]}
        dirs = {e["dir_id"] for e in recent_same if e["dir_id"]}
        if target_id:
            targets.add(target_id)
        if dir_id:
            dirs.add(dir_id)
        distinct_targets = max(1, len(targets))
        distinct_dirs = max(1, len(dirs))
        span_hours = (
            max(0.05, (now - min(e["ts"] for e in recent_same)) / 3600.0)
            if recent_same else 0.25
        )

        llr, p0, tier_zero = self._calibrate(
            pillar,
            interactive_human=interactive_human,
            tainted=tainted,
            distinct_targets=distinct_targets,
            distinct_dirs=distinct_dirs,
            total_cold=total_cold,
            armed_cold=armed_cold,
            window_hours=span_hours,
            cli_dev_read=cli_dev_read,
        )

        # Rapid repeats remain in the raw event count but add no points.
        duplicate_burst = any(
            e["pillar"] == pillar and target_id and e["target_id"] == target_id and (now - e["ts"]) < 30.0
            for e in self.events
        )
        effective_llr = 0.0 if duplicate_burst else llr
        effective_p = 1.0 if duplicate_burst else p0

        self.events.append({
            "ts": now,
            "pillar": pillar,
            "target_id": target_id,
            "dir_id": dir_id,
            "llr": effective_llr,
            "p": effective_p,
            "tier_zero": tier_zero,
            "interactive": interactive_human,
            "tainted": tainted,
        })

        # Time-weighted event score.
        sprt_llr = 0.0
        pillar_min_p: dict[str, float] = {}
        non_interactive_ts = []
        for ev in self.events:
            # Repeats still occupy their window position and count toward
            # target history. They contribute neither points nor cadence.
            if ev["llr"] == 0.0 and ev["p"] == 1.0:
                continue
            age = now - ev["ts"]
            # Throughout the 15-minute window, 1.05 * exp(-age/86400)
            # exceeds 1. The original capped weight is exactly one.
            weight = 1.0 if age <= FAST_WINDOW_SECONDS else math.exp(-age / DECAY_TAU_SECONDS)
            sprt_llr += ev["llr"] * weight
            if ev["p"] < 1.0 and age <= DECAY_TAU_SECONDS:
                prev = pillar_min_p.get(ev["pillar"], 1.0)
                if ev["p"] < prev:
                    pillar_min_p[ev["pillar"]] = ev["p"]
            if (not ev["interactive"] or ev["tainted"]) and age <= FAST_WINDOW_SECONDS and ev["llr"] > 0:
                non_interactive_ts.append(ev["ts"])

        # Include regular or clustered non-interactive observations.
        cadence_bonus, _ = react_cadence_llr(non_interactive_ts)
        sprt_llr += cadence_bonus

        # Clipped running score with idle exponential decay so isolated benign
        # events separated by days cannot accumulate monotonically forever.
        if self.last_martingale_at is not None and now > self.last_martingale_at:
            idle_dt = now - self.last_martingale_at
            if idle_dt > FAST_WINDOW_SECONDS:
                self.martingale_log *= math.exp(-(idle_dt - FAST_WINDOW_SECONDS) / DECAY_TAU_SECONDS)
                if self.martingale_log < 1e-6:
                    self.martingale_log = 0.0
        if not duplicate_burst:
            step = math.log(VOVK_EPSILON) + (VOVK_EPSILON - 1.0) * math.log(max(1e-15, effective_p))
            self.martingale_log = max(0.0, min(50.0, self.martingale_log + step))
            self.last_martingale_at = now

        # Fisher formula applied to per-category minima as a combination score.
        active_pillars = sorted(pillar_min_p.keys())
        p_fisher = fisher_combined_p(pillar_min_p.values())
        fisher_neg_log_p = -math.log(max(1e-15, p_fisher))

        # Legacy display transform. The decision uses the original component scores.
        combined_evidence = max(sprt_llr, self.martingale_log, fisher_neg_log_p if len(active_pillars) >= 2 else 0.0)
        posterior = bayesian_posterior(combined_evidence)
        threshold = self.threshold

        # Preserve legacy reason codes for the immediate and threshold rules.
        reason_code = "below_threshold"
        crossed = False
        if tier_zero:
            crossed = True
            reason_code = "tier_zero_invariant"
        elif sprt_llr >= threshold:
            crossed = True
            reason_code = "wald_sprt"
        elif self.martingale_log >= threshold:
            crossed = True
            reason_code = "vovk_martingale"
        elif len(active_pillars) >= 2 and fisher_neg_log_p >= threshold:
            crossed = True
            reason_code = "fisher_multi_pillar"

        pillar_set = frozenset(active_pillars)
        new_pillar_joined = bool(pillar_set - self.last_major_pillars)
        emit_major = False
        if crossed and (
            (now - self.last_major_at) >= MAJOR_COOLDOWN_SECONDS
            or new_pillar_joined
            or self.major_count == 0
        ):
            emit_major = True
            self.last_major_at = now
            self.last_major_pillars = pillar_set
            self.major_count += 1

        self.last_decision = {
            "major": crossed,
            "emit_major": emit_major,
            "score": round(combined_evidence, 3),
            "sensitivity": self.sensitivity,
            "sprt_llr": round(sprt_llr, 3),
            "martingale_log": round(self.martingale_log, 3),
            "fisher_neg_log_p": round(fisher_neg_log_p, 3),
            "posterior": round(posterior, 6),
            "threshold": threshold,
            "active_pillars": active_pillars,
            "reason_code": reason_code,
            "cadence_bonus": round(cadence_bonus, 3),
        }
        return dict(self.last_decision)
