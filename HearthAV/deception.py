# SPDX-License-Identifier: GPL-2.0-only
"""Local file and endpoint monitoring with heuristic alerts.

The monitor can observe selected dormant documents, protected decoys,
local listener connections and some activity involving monitoring data.
Available sources depend on the host, permissions and service policy.

Signals can share causes. A backup or search may touch several monitored
files. The thresholds prioritize review, with immediate alerts for some
events. Neither scores nor timing establish compromise, actor identity or
a false alarm rate. Keep raw contents and private watch paths out of
alerts, status output and redacted audit exports.
"""
from collections import OrderedDict, deque
from contextlib import ExitStack, contextmanager, suppress
import ctypes
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import tempfile
import time

import self_identity

# ---------------------------------------------------------------------------
# Fixed alert vocabulary (registered in alert_rules.py; excluded from MCP
# mark-safe so an AI/MCP agent cannot suppress its own trap alerts).
# ---------------------------------------------------------------------------
MAJOR_ALERT = (
    "Major intrusion trap alert. Disconnect from the network immediately, "
    "run a full scan, and run an offline scan from trusted recovery media."
)
CANARY_MUTATION = "A monitored file was opened for writing, changed, moved, or deleted."
CREDENTIAL_READ = "Activity involved a monitored credential file or multiple credential stores."
COLD_SWEEP = "A monitored dormant file was accessed."
ACTIVE_TRAP = "A process connected to an internal decoy endpoint."
META_RECON = "Activity involving monitoring data or inspection tools needs review."
WATCH_GAP = "Some intrusion trap files are no longer monitored. Check the monitor and restart it."
EVENT_LOSS = "The intrusion trap event queue overflowed. File activity may have been missed."

SIGNALS = {
    # Register historical messages first so the current descriptions below
    # remain canonical in alert_rules while earlier journal records still resolve.
    "High-confidence intrusion trap threshold reached. Disconnect from the network immediately, "
    "run a full scan, and run an offline scan from trusted recovery media.": "deception.major",
    "A protected decoy file was modified, renamed, or deleted.": "deception.canary_mutation",
    "A decoy credential or retired key was read.": "deception.credential_read",
    "Multiple dormant files were accessed outside normal interactive activity.": "deception.cold_sweep",
    "Anti-monitoring or trap-discovery reconnaissance was detected.": "deception.meta_recon",
    MAJOR_ALERT: "deception.major",
    CANARY_MUTATION: "deception.canary_mutation",
    CREDENTIAL_READ: "deception.credential_read",
    COLD_SWEEP: "deception.cold_sweep",
    ACTIVE_TRAP: "deception.active_trap",
    META_RECON: "deception.meta_recon",
    WATCH_GAP: "coverage.trap_watches",
    EVENT_LOSS: "coverage.trap_events",
}

HOME_SCAN_NOTICE = (
    "A home scan can trigger file traps. Review separate monitor alerts in Activity "
    "even if the scan finds no signatures."
)
MAJOR_NOTICE = (
    "Disconnect from the network immediately. Keep flagged files closed. "
    "Traps reached the major alert threshold. Review Activity. Run a full scan and an offline "
    "scan from trusted recovery media. Backups, scans and indexing can trigger file traps."
)
MAJOR_GUIDANCE = (
    "Disconnect from the network immediately. Review all warnings in Activity and keep flagged "
    "files closed. Run a full scan (hearthav scan ~), then an offline scan from trusted recovery "
    "media before reconnecting. Use a clean device for any password changes. Home scans, backups "
    "and indexing can trigger file traps. A file access event alone cannot identify the reader "
    "or confirm compromise."
)

# Linux inotify constants (x86_64/arm64/riscv64/ppc64le UAPI)
IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_DONT_FOLLOW = 0x02000000
IN_ISDIR = 0x40000000

MUTATION_MASK = IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
READ_MASK = IN_OPEN | IN_ACCESS
CRED_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW
RANSOM_WATCH_MASK = MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW
COLD_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_DONT_FOLLOW
META_WATCH_MASK = READ_MASK | MUTATION_MASK | IN_ATTRIB | IN_DONT_FOLLOW

_INOTIFY_HDR = struct.Struct("iIII")
_libc = ctypes.CDLL(None, use_errno=True)
_libc.inotify_init1.argtypes = (ctypes.c_int,)
_libc.inotify_init1.restype = ctypes.c_int
_libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
_libc.inotify_add_watch.restype = ctypes.c_int
_libc.inotify_rm_watch.argtypes = (ctypes.c_int, ctypes.c_int)
_libc.inotify_rm_watch.restype = ctypes.c_int

# Timing, capacity and scoring constants
STATE_FILE = "deception.json"
KEY_FILE = "deception.key"
MAX_STATE_BYTES = 262144
# One batch per readiness check. Unread records stay queued for select().
INOTIFY_BATCH_BYTES = 32 * _INOTIFY_HDR.size
ACCEPTS_PER_LISTENER = 8
ATTRIBUTION_SECONDS = 0.025
COLD_AGE_SECONDS = 30 * 86400
MAX_COLD_REAL = 48
MAX_CANDIDATES = 4096
MAX_DISARMED_COLD = 4096
TIMESHIFT_CACHE_TTL_SECONDS = 5.0
RECON_CYCLE_SECONDS = 10.0
RECON_ECONOMY_CYCLE_SECONDS = 30.0
RECON_BATCH_SIZE = 24
RECON_ECONOMY_BATCH_SIZE = 12
RECON_TIME_BUDGET_SECONDS = 0.012
DECAY_TAU_SECONDS = 86400.0        # Time constant for weighted event points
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

# Benign desktop indexers / thumbnailers / login keyrings / backup tools / HearthAV tools ignored on read-only hits
BENIGN_READER_NAMES = frozenset({
    "tracker-miner-f", "tracker-extract", "localsearch-3", "localsearch-ext",
    "baloo_file", "baloo_file_extr", "tumblerd", "hearth-scan-wor", "hearth-engine",
    "hearth-ctl", "hearthd", "hearthav",
    "timeshift", "timeshift-gtk", "timeshift-launc",
    "rsync", "borg", "restic", "deja-dup", "duplicity", "rclone", "syncthing",
    "gnome-keyring-d", "gcr-ssh-agent", "ssh-agent", "gpg-agent", "seahorse", "keepassxc",
    "gvfsd", "gvfsd-metadata", "gvfsd-trash", "xdg-desktop-por",
    "gnome-shell", "nautilus", "cosmic-files", "dolphin", "thunar", "nemo",
})
INTERACTIVE_GUI_NAMES = frozenset({
    "evince", "okular", "libreoffice", "soffice.bin", "nautilus", "dolphin",
    "thunar", "nemo", "eog", "loupe", "gwenview", "gimp", "code", "gedit",
    "gnome-text-edit", "kate", "mousepad", "xdg-open", "firefox", "chromium",
    "chrome", "brave", "vivaldi-bin", "cosmic-files", "cosmic-edit", "zathura",
    "xreader", "atril", "shotwell", "darktable", "geeqie", "vlc", "mpv",
    "obsidian", "zed", "zed-editor", "cursor", "sublime_text", "blender",
    "inkscape", "krita",
})
# Legitimate system monitors excluded from /proc scraping false alarms (still checked on AV targets)
_SYSTEM_MONITOR_NAMES = frozenset({
    "htop", "btop", "top", "ps", "pgrep", "pkill", "lsof", "gnome-system-mo",
    "systemd-cgtop", "ksysguard", "plasma-systemmo", "missioncenter", "resources",
})
RECON_BINARIES = frozenset({
    "bpftool", "filefrag", "lsattr", "debugfs", "linpeas", "linpeas.sh", "pspy", "pspy64",
})
RECON_TARGETS = (
    "/sys/kernel/security/lsm",
    "/proc/kallsyms",
    "/etc/hearthd",
    "/var/lib/hearthd",
    "/run/hearthd",
)
CRED_DIR_MARKERS = ("/.ssh/", "/.aws/", "/.kube/", "/.gnupg/", "/.mozilla/", "/.config/gcloud/", "/.docker/")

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
            return llr, p0, distinct_targets >= 3 and (not interactive_human or tainted)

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


# ---------------------------------------------------------------------------
# Minimal Realistic Organic Decoy Content Generators (No Static Templates!)
# ---------------------------------------------------------------------------
def _derive(secret_key: bytes, label: str, nbytes: int = 16) -> bytes:
    return hmac.new(secret_key, label.encode("utf-8"), hashlib.sha256).digest()[:nbytes]


def _derive_hex(secret_key: bytes, label: str, chars: int = 8) -> str:
    return _derive(secret_key, label, (chars + 1) // 2).hex()[:chars]


def _ssh_decoy_content(secret_key: bytes, endpoint: str) -> bytes:
    """Syntactically realistic OpenSSH private key block (never valid anywhere)."""
    # Deterministic per-host pseudo-random base64 payload (valid PEM envelope, ~1.8 KiB)
    import base64
    chunks = [hmac.new(secret_key, f"ssh-body-{i}".encode(), hashlib.sha256).digest() for i in range(42)]
    raw = b"openssh-key-v1\x00" + b"".join(chunks)
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    tag = _derive_hex(secret_key, "ssh-comment", 6)
    header = f"# legacy jump key - sync endpoint {endpoint} (ref-{tag})\n"
    body = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"
    return (header + body).encode("ascii")


def _cred_config_content(secret_key: bytes, tcp_port: int, unix_sock: str) -> bytes:
    """Realistic credential/service config embedding per-host active local traps."""
    tok1 = _derive_hex(secret_key, "tok1", 32)
    tok2 = _derive_hex(secret_key, "tok2", 24)
    profile = _derive_hex(secret_key, "profile", 6)
    text = (
        f"[ops_{profile}]\n"
        f"service_endpoint = http://127.0.0.1:{tcp_port}/v1/session\n"
        f"agent_socket = {unix_sock}\n"
        f"api_token = hrt_{tok1}\n"
        f"backup_secret = {tok2}\n"
        f"# Rotation note: verify endpoint health before rotating archived keys.\n"
    )
    return text.encode("utf-8")


def _pdf_decoy_content(secret_key: bytes) -> bytes:
    """Valid minimal PDF-1.7 document (~18 KiB, realistic moderate entropy)."""
    title_id = _derive_hex(secret_key, "pdf-title", 8)
    # Build varied readable text stream so entropy sits in realistic 4.2-5.4 range
    words = ("summary", "quarter", "archive", "record", "review", "ledger", "invoice",
             "schedule", "notes", "account", "report", "balance", "reference", "project")
    body_lines = [f"BT /F1 11 Tf 48 760 Td (Document Reference {title_id}) Tj"]
    seed = _derive(secret_key, "pdf-seed", 32)
    for row in range(280):
        h = hashlib.sha256(seed + struct.pack("<I", row)).digest()
        line = " ".join(words[b % len(words)] for b in h[:8]) + f" {int.from_bytes(h[8:10], 'little'):04d}"
        body_lines.append(f"0 -14 Td ({line}) Tj")
    body_lines.append("ET\n")
    stream = "\n".join(body_lines).encode("ascii")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
        (f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
         + stream + b"endstream\nendobj\n"),
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _sample_organic_doc_name(docs_dir: Path, secret_key: bytes) -> str:
    """Derive a plausible filename blending with the host's Documents directory.

    Never uses static words like 'canary', 'honeypot', or 'bait'.
    """
    tag = _derive_hex(secret_key, "doc-name", 6)
    year = time.localtime().tm_year
    stems = []
    try:
        with os.scandir(docs_dir) as it:
            for entry in it:
                if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.name)
                if p.suffix.lower() in (".pdf", ".docx", ".xlsx", ".txt", ".md") and 3 <= len(p.stem) <= 32:
                    stems.append(p.stem)
                if len(stems) >= 32:
                    break
    except OSError:
        pass
    if stems:
        # Match user's separator style (underscore, hyphen, or space)
        sample = stems[int(tag[:2], 16) % len(stems)]
        sep = "-" if "-" in sample else "_" if "_" in sample else " "
        return f"archive{sep}{year}{sep}{tag[:4]}.pdf"
    return f"notes_{year}_{tag[:4]}.pdf"


# ---------------------------------------------------------------------------
# Private Key & Manifest Persistence (0600, O_NOFOLLOW, HMAC-Verified)
# ---------------------------------------------------------------------------
@contextmanager
def _new_file(fd: int, name: str, data: bytes, mode: int, *, parent=None):
    """Own an exclusively created descriptor until its contents are published."""
    written = 0
    try:
        os.fchmod(fd, mode)
        written = os.write(fd, data)
        if written != len(data):
            raise OSError("Incomplete decoy write")
        st = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (st.st_nlink != 1 or not os.path.samestat(st, current)
                or st.st_ctime_ns != current.st_ctime_ns or st.st_size != len(data)
                or stat.S_IMODE(st.st_mode) != mode or os.pread(fd, len(data) + 1, 0) != data):
            raise OSError("Decoy file changed during publication")
        yield st
    except BaseException:
        # The original descriptor stays open through cleanup. An edit or a
        # different object at this name must survive even on a failed write.
        with suppress(OSError):
            st = os.fstat(fd)
            if (st.st_nlink == 1 and st.st_size == written
                    and os.pread(fd, len(data) + 1, 0) == data[:written]):
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(st, current) and st.st_ctime_ns == current.st_ctime_ns:
                    os.unlink(name, dir_fd=parent)
        raise
    finally:
        os.close(fd)


def _safe_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    with _new_file(fd, name, data, mode):
        os.fsync(fd)
        os.replace(name, path)


def _safe_read_private(path: Path, limit: int = MAX_STATE_BYTES) -> bytes:
    import guard
    mode = stat.S_IMODE(path.lstat().st_mode)
    if mode & 0o077:
        raise ValueError("Unsafe private deception state file")
    return guard.read_file(path, limit, os.getuid(), mode)


def _stored_key(state_dir: Path) -> bytes | None:
    try:
        raw = _safe_read_private(state_dir / KEY_FILE, 128)
    except FileNotFoundError:
        if os.path.lexists(state_dir / STATE_FILE):
            raise ValueError("The existing intrusion trap inventory is missing its verification key.") from None
        return None
    if len(raw) != 32:
        raise ValueError("The intrusion trap verification key needs review.")
    return raw


def _ensure_host_key(state_dir: Path) -> bytes:
    existing = _stored_key(state_dir)
    if existing is not None:
        return existing
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state_dir / KEY_FILE
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with _new_file(fd, str(path), key, 0o600):
        os.fsync(fd)
    return key


INODE_INDEX_FILE = "decoy-inodes.json"
INODE_INDEX_KEY_FILE = "decoy-inodes.key"


def _ensure_inode_index_key(state_dir: Path) -> bytes:
    """Return an unwatched 32-byte HMAC key for the pathless decoy inode index."""
    path = state_dir / INODE_INDEX_KEY_FILE
    try:
        raw = _safe_read_private(path, 128)
        if len(raw) == 32:
            return raw
    except (FileNotFoundError, OSError, ValueError):
        pass
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    _safe_write_private(path, key, 0o600)
    return key


def _save_inode_index(state_dir: Path, payload: dict) -> None:
    """Publish an unwatched, pathless HMAC-signed (dev, ino, ctime_ns) index for scanners.

    Cross-process scans (hearthav scan ~) consult this index instead of opening the
    inotify-watched deception.json / deception.key tripwire files, preventing false
    deception.meta_recon alarms while exposing zero decoy paths.
    """
    entries = []
    for group in ("decoys", "zombies"):
        for item in payload.get(group, ()):
            if not isinstance(item, dict):
                continue
            dev, ino = item.get("dev"), item.get("ino")
            ctime_ns = item.get("ctime_ns")
            if type(dev) is int and type(ino) is int:
                entries.append([dev, ino, ctime_ns if type(ctime_ns) is int else None])
            if len(entries) >= 64:
                break
        if len(entries) >= 64:
            break
    key = _ensure_inode_index_key(state_dir)
    body = json.dumps({"entries": entries}, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({"v": 1, "mac": mac, "data": {"entries": entries}}, ensure_ascii=True, sort_keys=True).encode("ascii")
    path = state_dir / INODE_INDEX_FILE
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            return
    _safe_write_private(path, envelope, 0o600)


def _save_manifest(state_dir: Path, key: bytes, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    envelope = json.dumps({"v": 1, "mac": mac, "data": payload}, ensure_ascii=True, sort_keys=True).encode("ascii")
    if len(envelope) > MAX_STATE_BYTES:
        raise ValueError("The intrusion trap inventory is too large.")
    path = state_dir / STATE_FILE
    unchanged = False
    with suppress(FileNotFoundError):
        if _safe_read_private(path) == envelope:
            unchanged = True
    if not unchanged:
        _safe_write_private(path, envelope, 0o600)
    with suppress(OSError, ValueError):
        _save_inode_index(state_dir, payload)


def _load_manifest(state_dir: Path, key: bytes) -> dict | None:
    try:
        raw = _safe_read_private(state_dir / STATE_FILE)
        env = json.loads(raw.decode("ascii"))
        if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
            raise ValueError
        body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        mac = env.get("mac")
        if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
            raise ValueError
        return env["data"]
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError):
        raise ValueError("The intrusion trap inventory could not be verified. Review the saved state.") from None


@contextmanager
def _decoy_parent(home: Path, path: Path):
    """Prepare only real directories beneath the selected home."""
    import scanner as _sc
    relative = path.parent.relative_to(home)
    if ".." in relative.parts:
        raise ValueError("Unexpected decoy directory")
    with ExitStack() as stack:
        parent = _sc.pinned(home)
        stack.callback(os.close, parent)
        for name in relative.parts:
            flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                child = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=parent)
                child = os.open(name, flags, dir_fd=parent)
            parent = child
            stack.callback(os.close, parent)
        yield parent


def _filesystem_id(fd: int) -> int:
    """Record the pinned filesystem when available. Zero never permits rebinding."""
    try:
        return os.fstatvfs(fd).f_fsid
    except (OSError, AttributeError):
        return 0


def _create_exclusive(home: Path, path: Path, content: bytes, mode: int) -> tuple[int, int, int, int] | None:
    """Create a decoy file exclusively (O_CREAT|O_EXCL|O_NOFOLLOW). Never overwrite."""
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_decoy_parent(home, path))
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path.name, flags, mode, dir_fd=parent)
        except OSError:
            return None
        with _new_file(fd, path.name, content, mode, parent=parent) as st:
            return st.st_dev, st.st_ino, st.st_ctime_ns, _filesystem_id(fd)


def _record_matches(item: dict, st: os.stat_result, *, fsid: int | None = None) -> bool:
    # Btrfs can assign a different device number to a subvolume on reboot.
    # Only the managed-file path supplies a pinned fsid and verifies the digest.
    if fsid is not None and item.get("fsid") and item["fsid"] != fsid:
        return False
    if item.get("dev") != st.st_dev:
        if (not fsid or item.get("fsid") != fsid or type(item.get("dev")) is not int
                or type(item.get("ctime_ns")) is not int or item.get("managed") is not True):
            return False
    # Older manifests recorded only the device and inode. Also bind new
    # entries to ctime so that inode reuse and permission changes retire them.
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
            and st.st_ino == item.get("ino")
            and item.get("ctime_ns", st.st_ctime_ns) == st.st_ctime_ns)


def _current_record(item: dict) -> bool:
    try:
        return _record_matches(item, Path(item["path"]).lstat())
    except OSError:
        return False


@contextmanager
def _managed_file(item: dict, *, update: bool = False):
    """Check one bounded, single-link file before any update or removal."""
    import scanner as _sc
    if item.get("managed") is not True or item.get("role") not in ("ssh_cred", "config_cred", "doc_ransom"):
        raise ValueError("Not a managed decoy")
    path = Path(item["path"])
    with ExitStack() as stack:
        parent = _sc.pinned(path.parent)
        stack.callback(os.close, parent)
        pin = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, pin)
        st = os.fstat(pin)
        fsid = _filesystem_id(pin)
        if not _record_matches(item, st, fsid=fsid) or st.st_size > 65536:
            raise ValueError("Decoy identity changed")
        flags = os.O_RDWR if update else os.O_RDONLY
        fd = os.open(f"/proc/self/fd/{pin}", flags | os.O_CLOEXEC | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        raw = os.pread(fd, st.st_size + 1, 0)
        if (len(raw) != st.st_size or hashlib.sha256(raw).hexdigest() != item.get("sha256")
                or _sc.stamp(os.fstat(fd)) != _sc.stamp(st)
                or _sc.stamp(path.lstat()) != _sc.stamp(st)
                or _sc.stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != _sc.stamp(st)):
            raise ValueError("Decoy changed")
        # Migrate legacy records and refresh the live device only after all
        # checks succeed. Provisioning persists the authenticated manifest.
        item.update(dev=st.st_dev, ctime_ns=st.st_ctime_ns, fsid=fsid)
        yield fd, parent


def _untouched(item: dict) -> bool:
    try:
        with _managed_file(item):
            return True
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Standard Installation Provisioner & Clean Uninstaller
# ---------------------------------------------------------------------------
class MonitorActive(ValueError):
    """Another process is using the same account's monitored inventory."""


@contextmanager
def _maintenance(state_dir: Path, *, create: bool = True, readonly: bool = False):
    """Coordinate maintenance with the existing exclusive lock in monitor.serve."""
    path = state_dir / "monitor.lock"
    if create:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        pin = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if not create:
            yield
            return
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    else:
        try:
            info = os.fstat(pin)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077):
                raise ValueError("Review the HearthAV monitor lock before continuing.")
            fd = os.open(f"/proc/self/fd/{pin}", (os.O_RDONLY if readonly else os.O_RDWR) | os.O_CLOEXEC)
        finally:
            os.close(pin)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_SH if readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MonitorActive("The monitor is active. Change trap settings only while it is stopped.") from None
        if not os.path.samestat(os.fstat(fd), path.lstat()):
            raise ValueError("The HearthAV monitor lock changed.")
        yield
    finally:
        os.close(fd)


def inventory_busy(state_dir: Path) -> bool:
    """Preview maintenance eligibility without creating or reading watched files."""
    try:
        with _maintenance(state_dir, create=False, readonly=True):
            return False
    except MonitorActive:
        return True


def provision(home: Path | None = None, state_dir: Path | None = None, *, created: set | None = None,
              boot_service: bool = False) -> dict:
    """Provision per-host traps without overwriting existing user files."""
    import scanner as _sc
    home = Path(home) if home is not None else _sc.HOME
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    with _maintenance(state_dir):
        return _provision(home, state_dir, created=created, boot_service=boot_service)


def _provision(home: Path, state_dir: Path, *, created: set | None = None, boot_service: bool = False) -> dict:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {
        "created_at": int(time.time()),
        "decoys": [],
        "zombies": [],
        "cold_real": [],
        "unix_socket": "",
        "tcp_port": 0,
    }

    # The packaged boot unit permits writes only inside its private state.
    # Keep existing desktop and portable listener locations unchanged.
    original = manifest.get("unix_socket", "")
    socket_dir = state_dir if boot_service else home/".cache"
    if not original or (boot_service and Path(original).parent == home/".cache"):
        sock_tag = _derive_hex(key, "unix-sock", 10)
        sock_path = socket_dir / f".session-sync-{sock_tag}.sock"
        try:
            with _decoy_parent(home, sock_path):
                manifest["unix_socket"] = str(sock_path)
        except OSError:
            manifest["unix_socket"] = original

    # Reserve a random high loopback port hint (re-bound dynamically at monitor startup)
    if not manifest.get("tcp_port"):
        port_seed = int.from_bytes(_derive(key, "tcp-port", 2), "big")
        manifest["tcp_port"] = 35000 + (port_seed % 24000)

    # Never adopt an unrelated replacement or an edited file as another trap.
    decoys = [item for item in manifest.get("decoys", []) if _untouched(item)]
    retained = len(decoys)
    existing_roles = {item["role"] for item in decoys}
    manifest["zombies"] = [item for item in manifest.get("zombies", []) if _current_record(item)]

    ssh_tag = _derive_hex(key, "ssh-key-name", 6)
    cfg_tag = _derive_hex(key, "cfg-dir", 6)
    endpoint = f"127.0.0.1:{manifest['tcp_port']}"

    replaced = None
    with ExitStack() as rollback:
        def add(role, pillar, path, content, mode):
            ident = _create_exclusive(home, path, content, mode)
            if ident is None:
                return False
            dev, ino, ctime_ns, fsid = ident
            item = {
                "role": role, "pillar": pillar, "path": str(path), "managed": True,
                "dev": dev, "ino": ino, "ctime_ns": ctime_ns, "fsid": fsid,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
            rollback.callback(_remove_untouched, item)
            decoys.append(item)
            return True

        if "ssh_cred" not in existing_roles:
            add("ssh_cred", PILLAR_CREDENTIAL, home/".ssh"/f"id_ed25519_{ssh_tag}",
                _ssh_decoy_content(key, endpoint), 0o600)
        if "config_cred" not in existing_roles:
            add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{cfg_tag}"/"credentials.conf",
                _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600)
        elif boot_service and original != manifest["unix_socket"]:
            # Migrate an untouched legacy config through a separate file. Keep
            # the old one until the new inventory has been published.
            old = next(item for item in decoys if item["role"] == "config_cred")
            tag = _derive_hex(key, "cfg-dir-state", 6)
            if add("config_cred", PILLAR_CREDENTIAL, home/".local/share"/f".sync-profile-{tag}"/"credentials.conf",
                   _cred_config_content(key, manifest["tcp_port"], manifest["unix_socket"]), 0o600):
                decoys.remove(old)
                retained -= 1
                replaced = old
            else:
                manifest["unix_socket"] = original
        docs = home/"Documents"
        if "doc_ransom" not in existing_roles and docs.is_dir() and not docs.is_symlink():
            add("doc_ransom", PILLAR_CANARY_MUTATION, docs/_sample_organic_doc_name(docs, key),
                _pdf_decoy_content(key), 0o644)

        manifest["decoys"] = decoys
        _save_manifest(state_dir, key, manifest)
        rollback.pop_all()
    if replaced is not None:
        _remove_untouched(replaced)
    if created is not None:
        created.update((item["path"], item["dev"], item["ino"]) for item in decoys[retained:])
    return manifest


def _remove_untouched(item: dict) -> bool:
    try:
        with _managed_file(item) as (_, parent):
            os.unlink(Path(item["path"]).name, dir_fd=parent)
    except (OSError, ValueError):
        return False
    return True


def cleanup(state_dir: Path | None = None, *, only: set | None = None) -> int:
    """Remove untouched decoys, optionally restricted to one install's creations."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    try:
        with _maintenance(state_dir, create=False):
            return _cleanup(state_dir, only)
    except (OSError, ValueError):
        return 0


def _cleanup(state_dir: Path, only: set | None) -> int:
    key = _stored_key(state_dir)
    manifest = _load_manifest(state_dir, key) if key is not None else None
    if not manifest:
        return 0
    removed = 0
    for item in manifest.get("decoys", []):
        if only is not None and (item["path"], item["dev"], item["ino"]) not in only:
            continue
        if _remove_untouched(item):
            removed += 1
    return removed


def retire_credential(path: Path, state_dir: Path | None = None) -> dict:
    """Arm an existing real retired/revoked user credential as a Pillar-2 zombie trap."""
    import scanner as _sc
    state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
    target = Path(path).expanduser().resolve(strict=True)
    st = target.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise ValueError("Retired credential trap must be one unshared regular file owned by your account.")
    with _maintenance(state_dir):
        return _retire_credential(target, st, state_dir)


def _retire_credential(target: Path, st: os.stat_result, state_dir: Path) -> dict:
    key = _ensure_host_key(state_dir)
    manifest = _load_manifest(state_dir, key) or {"created_at": int(time.time()), "decoys": []}
    zombies = [z for z in manifest.get("zombies", []) if z.get("path") != str(target)]
    entry = {
        "role": "zombie_cred",
        "pillar": PILLAR_CREDENTIAL,
        "path": str(target),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "ctime_ns": st.st_ctime_ns,
        "managed": False,
    }
    zombies.append(entry)
    manifest["zombies"] = zombies[-32:]
    _save_manifest(state_dir, key, manifest)
    return entry


# ---------------------------------------------------------------------------
# Caller Attribution, Seat-Activity Check & Active Canary Listeners
# ---------------------------------------------------------------------------
def _gui_session_active() -> bool:
    """Return True when a same-account Wayland or X11 graphical session is active."""
    wayland = os.environ.get("WAYLAND_DISPLAY", "").strip()
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if wayland and runtime_dir:
        sock = Path(runtime_dir) / wayland
        try:
            st = sock.lstat()
            if st.st_uid == os.getuid() and stat.S_ISSOCK(st.st_mode):
                return True
        except OSError:
            pass
    display = os.environ.get("DISPLAY", "").strip()
    if display.startswith(":"):
        num = display[1:].split(".", 1)[0]
        if num.isdecimal():
            try:
                if stat.S_ISSOCK(Path(f"/tmp/.X11-unix/X{num}").lstat().st_mode):
                    return True
            except OSError:
                pass
    if os.environ.get("XDG_SESSION_TYPE", "").strip().lower() in ("wayland", "x11"):
        try:
            ufile = Path(f"/run/systemd/users/{os.getuid()}")
            if ufile.is_file() and "STATE=active" in ufile.read_text(encoding="ascii", errors="ignore"):
                return True
        except OSError:
            pass
    return False


def _seat_recently_active(window_seconds: float = 45.0, *, gui_app: bool = False) -> bool:
    """Use same-account terminal timestamps or active GUI session as a hint.
    This cannot establish human input."""
    now = time.time()
    # Check active pseudo-terminals owned by current UID
    try:
        uid = os.getuid()
        pts = Path("/dev/pts")
        if pts.is_dir():
            with os.scandir(pts) as it:
                for entry in it:
                    if not entry.name.isdecimal():
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_uid == uid and 0 <= (now - st.st_mtime) <= window_seconds:
                            return True
                    except OSError:
                        continue
    except OSError:
        pass
    if gui_app and _gui_session_active():
        return True
    return False


class _AttributionExpired(Exception):
    """The current monitor iteration has no time left for optional PID lookups."""


def _check_attribution_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise _AttributionExpired


# Trusted system binary prefixes for verifying BENIGN_READER_NAMES / INTERACTIVE_GUI_NAMES
# against kernel-resolved /proc/<pid>/exe (blocks PR_SET_NAME comm spoofing).
# Note: /app/ (Flatpak) and /tmp/.mount_* (AppImage) are verified explicitly via mountinfo/sandbox checks.
_TRUSTED_EXE_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/opt/",
    "/snap/",
    "/var/lib/flatpak/",
)
# Legitimate distro wrapper/launcher comm -> real root-owned binary basename mappings.
_KNOWN_WRAPPER_EXES: dict[str, tuple[str, ...]] = {
    "libreoffice": ("soffice.bin", "oosplash", "sh", "dash", "bash"),
    "firefox": ("firefox-bin", "firefox", "firefox-esr"),
    "chromium": ("chrome", "chromium", "chromium-browser"),
    "chromium-browse": ("chrome", "chromium", "chromium-browser"),
    "xdg-open": ("dash", "sh", "bash"),
    "timeshift-launc": ("bash", "sh", "dash"),
    "gnome-keyring-d": ("gnome-keyring-daemon",),
    "cosmic-files": ("cosmic-files",),
    "code": ("code",),
    "deja-dup": ("deja-dup", "duplicity", "python3"),
    "duplicity": ("python3",),
}
_INTERPRETER_BASES = frozenset({"python3", "sh", "dash", "bash", "perl", "ruby"})
_INTERPRETER_WRAPPER_SCRIPTS: dict[str, tuple[str, ...]] = {
    "duplicity": ("/usr/bin/duplicity", "/bin/duplicity"),
    "deja-dup": ("/usr/bin/duplicity", "/bin/duplicity", "/usr/bin/deja-dup"),
    "timeshift-launc": ("/usr/bin/timeshift-launcher", "/bin/timeshift-launcher"),
    "xdg-open": ("/usr/bin/xdg-open", "/bin/xdg-open"),
    "libreoffice": (
        "/usr/bin/libreoffice",
        "/usr/lib/libreoffice/program/soffice",
        "/usr/bin/soffice",
    ),
}
_HEARTH_READER_NAMES = frozenset({"hearth-engine", "hearth-scan-wor", "hearth-ctl", "hearthd", "hearthav"})
_HEARTH_EXE_DIR = Path(__file__).resolve().parent
_TIMESHIFT_CACHE: dict[str, tuple[float, bool]] = {}


def _is_hearthav_process(proc_dir: Path) -> bool:
    """Anchored check: return True only for a verified HearthAV component (never unanchored suffixes)."""
    return self_identity.is_hearthav_process(proc_dir)


def _is_interpreter_base(exe_base: str) -> bool:
    return exe_base in _INTERPRETER_BASES or exe_base.startswith("python3.")


def _stat_proc_exe(proc_dir: Path, exe: str) -> os.stat_result | None:
    """Stat /proc/<pid>/exe directly so mount-namespace paths (Flatpak /app/...) resolve."""
    exe_link = proc_dir / "exe"
    live_link: str | None = None
    with suppress(OSError):
        live_link = os.readlink(exe_link)
    if live_link == exe:
        try:
            return os.stat(exe_link)
        except OSError:
            pass
    try:
        return os.stat(exe)
    except OSError:
        if live_link is not None:
            with suppress(OSError):
                return os.stat(exe_link)
        return None


def _mountinfo_entries_full(proc_dir: Path) -> list[tuple[str, str, set[str], str]]:
    """Parse bounded /proc/<pid>/mountinfo lines into (mount_root, mount_point, opts, fstype)."""
    entries: list[tuple[str, str, set[str], str]] = []
    try:
        with open(proc_dir / "mountinfo", "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(524288)
    except OSError:
        return entries
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lcols = left.split()
        rcols = right.split()
        if len(lcols) < 6 or not rcols:
            continue
        mroot = lcols[3].replace("\\040", " ")
        mp = lcols[4].replace("\\040", " ")
        opts = set(lcols[5].split(","))
        fstype = rcols[0]
        entries.append((mroot, mp, opts, fstype))
    return entries


def _mountinfo_entries(proc_dir: Path) -> list[tuple[str, set[str], str]]:
    """Parse bounded /proc/<pid>/mountinfo lines into (mount_point, opts, fstype)."""
    return [(mp, opts, fstype) for _mroot, mp, opts, fstype in _mountinfo_entries_full(proc_dir)]


def _is_genuine_flatpak_app_root(mount_root: str) -> tuple[bool, bool]:
    """Return (is_valid_flatpak_root, is_system_flatpak) for a mountinfo column-4 root path."""
    if not mount_root or not mount_root.startswith("/") or "\x00" in mount_root:
        return False, False
    p = Path(mount_root)
    if ".." in p.parts or p.name != "files":
        return False, False
    sys_prefix = "/var/lib/flatpak/app/"
    if mount_root.startswith(sys_prefix):
        rel = mount_root[len(sys_prefix):].strip("/")
        if len(rel.split("/")) >= 3:
            return True, True
        return False, False
    home = self_identity._passwd_home()
    if home is not None:
        user_prefixes = [f"{home}/.local/share/flatpak/app/"]
        if home.name:
            user_prefixes.append(f"/{home.name}/.local/share/flatpak/app/")
        for upref in user_prefixes:
            if mount_root.startswith(upref):
                rel = mount_root[len(upref):].strip("/")
                if len(rel.split("/")) >= 3:
                    return True, False
    return False, False


def _in_flatpak_cgroup(proc_dir: Path) -> bool:
    """Return True iff /proc/<pid>/cgroup places the process inside a Flatpak systemd scope."""
    try:
        raw = (proc_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in raw.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        hier, controllers, cg_path = parts
        if not ((hier == "0" and controllers == "") or "name=systemd" in controllers.split(",")):
            continue
        unit = cg_path.rstrip("/").rsplit("/", 1)[-1]
        if unit.startswith("app-flatpak-") and unit.endswith((".scope", ".service")):
            return True
    return False


def _has_root_bwrap_ancestor(proc_dir: Path) -> bool:
    """Walk up to 6 parent hops checking for a root-owned bubblewrap sandbox launcher."""
    proc_root = proc_dir.parent
    cur = proc_dir
    for _ in range(6):
        try:
            raw_stat = (cur / "stat").read_text(encoding="ascii", errors="ignore")
        except OSError:
            return False
        rparen = raw_stat.rfind(")")
        if rparen < 0:
            return False
        fields = raw_stat[rparen + 2:].split()
        if len(fields) < 2 or not fields[1].isdecimal():
            return False
        ppid = int(fields[1])
        if ppid <= 1:
            return False
        pdir = proc_root / str(ppid)
        try:
            pexe = os.readlink(pdir / "exe")
            if pexe in ("/usr/bin/bwrap", "/bin/bwrap", "/usr/libexec/flatpak-bwrap"):
                pst = os.stat(pdir / "exe")
                if stat.S_ISREG(pst.st_mode) and pst.st_uid == 0 and not (pst.st_mode & 0o022):
                    return True
        except OSError:
            pass
        cur = pdir
    return False


def _is_verified_flatpak(proc_dir: Path, exe: str, exe_st: os.stat_result) -> bool:
    """Verify /app/... process runs inside a genuine Flatpak sandbox with anchored mount root."""
    if not exe.startswith("/app/"):
        return False
    if not stat.S_ISREG(exe_st.st_mode) or (exe_st.st_mode & 0o002):
        return False
    mounts = _mountinfo_entries_full(proc_dir)
    valid_app_mount = False
    is_sys_flatpak = False
    for mroot, mp, opts, _ft in mounts:
        if (mp == "/app" or (mp.startswith("/app/") and exe.startswith(mp.rstrip("/") + "/"))) and "ro" in opts:
            ok_root, is_sys = _is_genuine_flatpak_app_root(mroot)
            if ok_root:
                valid_app_mount = True
                is_sys_flatpak = is_sys_flatpak or is_sys
    if not valid_app_mount:
        return False
    has_flatpak_info = False
    with suppress(OSError):
        fi_st = os.stat(proc_dir / "root" / ".flatpak-info")
        has_flatpak_info = stat.S_ISREG(fi_st.st_mode)
    if not has_flatpak_info:
        has_flatpak_info = any(mp == "/.flatpak-info" for _mroot, mp, _opts, _ft in mounts)
    if not has_flatpak_info:
        return False
    if _in_flatpak_cgroup(proc_dir):
        return True
    return is_sys_flatpak and exe_st.st_uid == 0 and not (exe_st.st_mode & 0o022)


def _is_verified_appimage_mount(
    proc_dir: Path, exe: str, exe_st: os.stat_result | None = None
) -> bool:
    """Verify /tmp/.mount_<app>/... is backed by a read-only FUSE mount in mountinfo."""
    if not exe.startswith("/tmp/.mount_"):
        return False
    parts = exe.split("/")
    if len(parts) < 4 or parts[1] != "tmp" or not parts[2].startswith(".mount_"):
        return False
    mount_prefix = f"/tmp/{parts[2]}"
    if exe_st is not None:
        if not stat.S_ISREG(exe_st.st_mode) or (exe_st.st_mode & 0o002):
            return False
    for mp, opts, fstype in _mountinfo_entries(proc_dir):
        if mp == mount_prefix and "ro" in opts and fstype.startswith("fuse."):
            return True
    return False


def _verify_interpreter_wrapper(proc_dir: Path, comm: str, exe_base: str) -> bool:
    """Verify #! interpreter wrappers execute the exact root-owned packaged script cleanly."""
    allowed_scripts = _INTERPRETER_WRAPPER_SCRIPTS.get(comm)
    if not allowed_scripts:
        return False
    try:
        with open(proc_dir / "cmdline", "rb") as fh:
            raw_cmd = fh.read(65536)
    except OSError:
        return False
    raw_parts = self_identity._parse_raw_cmdline(raw_cmd)
    if raw_parts is None or len(raw_parts) < 2:
        return False
    argv = [p.decode("utf-8", errors="surrogateescape") for p in raw_parts]
    is_python = exe_base == "python3" or exe_base.startswith("python3.")
    is_shell = exe_base in ("sh", "dash", "bash")
    if not (is_python or is_shell):
        return False
    safe_flags = {"I", "E", "s", "S", "u", "P", "B", "O"} if is_python else {"e", "u"}

    script_arg: str | None = None
    for arg in argv[1:]:
        if not arg:
            return False
        if arg == "--":
            continue
        if arg.startswith("-"):
            if len(arg) < 2 or arg.startswith("--") or not set(arg[1:]).issubset(safe_flags):
                return False
            continue
        script_arg = arg
        break
    if script_arg is None or script_arg not in allowed_scripts:
        return False

    try:
        sst = os.stat(script_arg)
        resolved = str(Path(script_arg).resolve())
    except OSError:
        return False
    if (
        not stat.S_ISREG(sst.st_mode)
        or sst.st_uid != 0
        or (sst.st_mode & 0o022)
        or not resolved.startswith(("/usr/", "/bin/", "/lib/"))
    ):
        return False

    # Reject environment-based interpreter hijacking (fail closed if environ unreadable).
    try:
        with open(proc_dir / "environ", "rb") as fh:
            raw_env = fh.read(262144)
    except OSError:
        return False
    for item in raw_env.split(b"\0"):
        if not item:
            continue
        key_b, _sep, _val = item.partition(b"=")
        key = key_b.decode("ascii", errors="ignore")
        if key in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
            return False
        if is_python and key.startswith("PYTHON"):
            return False
        if is_shell and (
            key in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "CDPATH")
            or key.startswith("BASH_FUNC_")
        ):
            return False
    return True


def _verify_proc_exe_matches_comm(proc_dir: Path, comm: str, exe: str | None = None) -> tuple[bool, str]:
    """Verify /proc/<pid>/exe matches a claimed benign reader, GUI viewer, or system monitor comm."""
    if self_identity.is_hearthav_process(proc_dir):
        if exe is None:
            with suppress(OSError):
                exe = os.readlink(proc_dir / "exe")
        return True, (Path(exe).name if exe else comm)
    if exe is None:
        try:
            exe = os.readlink(proc_dir / "exe")
        except OSError:
            return False, ""
    if not exe or not exe.startswith("/") or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return False, ""
    exe_path = Path(exe)
    exe_base = exe_path.name
    st = _stat_proc_exe(proc_dir, exe)
    if st is None:
        return False, exe_base
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o002):
        return False, exe_base
    name_matches = exe_base[:15] == comm[:15]
    if not name_matches:
        allowed_targets = _KNOWN_WRAPPER_EXES.get(comm, ())
        name_matches = any(
            exe_base == target or (target == "python3" and exe_base.startswith("python3."))
            for target in allowed_targets
        )
    if not name_matches:
        return False, exe_base
    if _is_interpreter_base(exe_base):
        if not _verify_interpreter_wrapper(proc_dir, comm, exe_base):
            return False, exe_base
    if exe.startswith("/app/"):
        if comm not in INTERACTIVE_GUI_NAMES:
            return False, exe_base
        return _is_verified_flatpak(proc_dir, exe, st), exe_base
    if exe.startswith("/tmp/.mount_"):
        return _is_verified_appimage_mount(proc_dir, exe, st), exe_base
    if exe.startswith(_TRUSTED_EXE_PREFIXES) and st.st_uid == 0 and not (st.st_mode & 0o022):
        return True, exe_base
    if comm in _HEARTH_READER_NAMES and st.st_uid in (0, os.getuid()):
        try:
            if exe_path.resolve().parent == _HEARTH_EXE_DIR:
                return True, exe_base
        except OSError:
            pass
    return False, exe_base


def _timeshift_backup_active(deadline: float | None = None) -> bool:
    """Detect an active root-owned Timeshift backup session via /run/timeshift/<pid> and /proc/<pid>."""
    now = time.monotonic()
    if deadline is not None and now >= deadline:
        return False
    base = Path("/run/timeshift")
    cache_key = str(base)
    cached = _TIMESHIFT_CACHE.get(cache_key)
    if cached is not None and 0.0 <= (now - cached[0]) < TIMESHIFT_CACHE_TTL_SECONDS:
        return cached[1]
    active = False
    try:
        st = base.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            _TIMESHIFT_CACHE[cache_key] = (now, False)
            return False
        if deadline is not None and time.monotonic() >= deadline:
            return False
        with os.scandir(base) as it:
            for entry in it:
                if deadline is not None and time.monotonic() >= deadline:
                    return False
                if not entry.name.isdecimal():
                    continue
                try:
                    est = entry.stat(follow_symlinks=False)
                    if not stat.S_ISDIR(est.st_mode) or est.st_uid != 0 or (est.st_mode & 0o022):
                        continue
                    proc_dir = Path("/proc") / entry.name
                    pst = proc_dir.lstat()
                    if pst.st_uid != 0:
                        continue
                    comm = (proc_dir / "comm").read_text(errors="ignore").strip()
                    if comm in ("timeshift", "timeshift-gtk", "timeshift-launc"):
                        # Verify executable when readable (root /proc/<pid>/exe may be EACCES from user UID)
                        exe_ok = True
                        with suppress(PermissionError):
                            exe_tgt = os.readlink(proc_dir / "exe")
                            exe_base = Path(exe_tgt).name
                            exe_ok = (
                                exe_tgt.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"))
                                and (
                                    exe_base in ("timeshift", "timeshift-gtk", "timeshift-launcher")
                                    or (comm == "timeshift-launc" and exe_base in ("bash", "sh", "dash"))
                                )
                            )
                        if exe_ok:
                            active = True
                            break
                except OSError:
                    continue
    except OSError:
        active = False
    _TIMESHIFT_CACHE[cache_key] = (now, active)
    return active


def _attribute_open_path(target_path: Path, deadline: float | None = None) -> tuple[int | None, str, bool]:
    """Best-effort same-UID /proc attribution for an inotify event.

    Returns (pid, comm, is_tainted_or_headless).
    """
    _check_attribution_time(deadline)
    my_pid = os.getpid()
    uid = os.getuid()
    target_str = str(target_path)
    try:
        with os.scandir("/proc") as proc_it:
            for entry in proc_it:
                _check_attribution_time(deadline)
                if not entry.name.isdecimal():
                    continue
                pid = int(entry.name)
                try:
                    if entry.stat().st_uid != uid:
                        continue
                    with os.scandir(Path(entry.path) / "fd") as fd_it:
                        for fd_ent in fd_it:
                            _check_attribution_time(deadline)
                            try:
                                if os.readlink(fd_ent.path) == target_str:
                                    proc_dir = Path(entry.path)
                                    if pid == my_pid or self_identity.is_hearthav_process(proc_dir):
                                        return pid, "hearthav", False
                                    comm = (proc_dir / "comm").read_text(errors="ignore").strip()
                                    exe = ""
                                    try:
                                        exe = os.readlink(proc_dir / "exe")
                                    except OSError:
                                        pass
                                    exe_st = _stat_proc_exe(proc_dir, exe) if exe else None
                                    is_appimage = bool(
                                        exe
                                        and exe.startswith("/tmp/.mount_")
                                        and _is_verified_appimage_mount(proc_dir, exe, exe_st)
                                    )
                                    tainted = (
                                        (
                                            exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:"))
                                            and not is_appimage
                                        )
                                        or "/Downloads/" in exe
                                        or exe.endswith(" (deleted)")
                                    )
                                    if comm in BENIGN_READER_NAMES or comm in INTERACTIVE_GUI_NAMES:
                                        verified, exe_base = _verify_proc_exe_matches_comm(proc_dir, comm, exe)
                                        if not verified:
                                            # Only avoid poisoning as spoofed/tainted for non-interpreter
                                            # verified system/Flatpak/AppImage executables.
                                            trusted_sys = False
                                            if not _is_interpreter_base(exe_base) and exe:
                                                if exe.startswith("/app/") and exe_st is not None:
                                                    trusted_sys = (
                                                        comm in INTERACTIVE_GUI_NAMES
                                                        and _is_verified_flatpak(proc_dir, exe, exe_st)
                                                    )
                                                elif is_appimage:
                                                    trusted_sys = True
                                                elif exe.startswith(_TRUSTED_EXE_PREFIXES) and exe_st is not None:
                                                    trusted_sys = (
                                                        stat.S_ISREG(exe_st.st_mode)
                                                        and exe_st.st_uid == 0
                                                        and not (exe_st.st_mode & 0o022)
                                                    )
                                            if not trusted_sys:
                                                tainted = True
                                                comm = f"spoofed:{exe_base or 'unknown'}"
                                            else:
                                                # Legitimate distro wrapper/launcher: do not grant
                                                # benign exemption blindly, but do NOT poison as tainted.
                                                comm = exe_base or comm
                                    return pid, comm, tainted
                            except OSError:
                                continue
                except OSError:
                    continue
    except OSError:
        pass
    return None, "", False


def _attribute_loopback_peer(local_port: int, peer_port: int,
                             deadline: float | None = None) -> tuple[int | None, str]:
    """Match a loopback TCP client ephemeral port to its same-UID PID via /proc/net/tcp."""
    _check_attribution_time(deadline)
    want_local = f"0100007F:{peer_port:04X}"
    want_remote = f"0100007F:{local_port:04X}"
    target_inode = None
    try:
        with open("/proc/net/tcp", "r", encoding="ascii", errors="ignore") as f:
            next(f, None)
            for line in f:
                _check_attribution_time(deadline)
                cols = line.split()
                if len(cols) >= 10 and cols[1] == want_local and cols[2] == want_remote:
                    target_inode = f"socket:[{cols[9]}]"
                    break
    except OSError:
        return None, ""
    if not target_inode:
        return None, ""
    uid = os.getuid()
    my_pid = os.getpid()
    try:
        with os.scandir("/proc") as proc_it:
            for entry in proc_it:
                _check_attribution_time(deadline)
                if not entry.name.isdecimal() or int(entry.name) == my_pid:
                    continue
                try:
                    if entry.stat().st_uid != uid:
                        continue
                    with os.scandir(Path(entry.path) / "fd") as fd_it:
                        for fd_ent in fd_it:
                            _check_attribution_time(deadline)
                            try:
                                if os.readlink(fd_ent.path) == target_inode:
                                    comm = (Path(entry.path) / "comm").read_text(errors="ignore").strip()
                                    return int(entry.name), comm
                            except OSError:
                                continue
                except OSError:
                    continue
    except OSError:
        pass
    return None, ""


# ---------------------------------------------------------------------------
# Continuous Low-Overhead Deception Manager (Integrated Into monitor.py)
# ---------------------------------------------------------------------------
def _socket_identity(path: Path) -> tuple[int, int, int]:
    st = path.lstat()
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise OSError("Unexpected local socket")
    return st.st_dev, st.st_ino, st.st_ctime_ns


def _remove_socket(path: Path, identity: tuple[int, int, int] | None) -> None:
    with suppress(OSError):
        if identity is not None and _socket_identity(path) == identity:
            path.unlink()


class DeceptionManager:
    """Integrate trap watches and available listeners into the monitor loop.

    The monitor selects on these descriptors without a dedicated polling
    thread. It also performs periodic work when no trap events arrive.
    """

    def __init__(
        self,
        emit,
        *,
        home: Path | None = None,
        state_dir: Path | None = None,
        sensitivity: str = "balanced",
        active_sockets: bool = True,
    ):
        import scanner as _sc
        self.emit = emit
        self.home = Path(home) if home is not None else _sc.HOME
        self.state_dir = Path(state_dir) if state_dir is not None else _sc.STATE
        self.engine = EvidenceEngine(sensitivity=sensitivity)
        self.boot_service = (os.environ.get("HEARTHAV_BOOT") == "1"
                             and self.state_dir == self.home/".local/state/hearthav")
        self.key = _ensure_host_key(self.state_dir)
        # monitor.serve already holds the exclusive monitor lock until shutdown.
        self.manifest = _provision(self.home, self.state_dir, boot_service=self.boot_service)

        self.inotify_fd = _libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.inotify_fd < 0:
            self.inotify_fd = None

        self.wd_map: dict[int, dict] = {}
        self.watch_gap = False
        self.event_overflows = 0
        self.attribution_timeouts = 0
        self.cold_candidates: OrderedDict[str, tuple[int, int, float]] = OrderedDict()
        self.armed_cold: dict[str, dict] = {}
        self.disarmed_cold: OrderedDict[str, None] = OrderedDict()
        self.last_cold_rearm = 0.0
        self.last_recon_check = 0.0
        self.recon_reported: dict[tuple[int, str], float] = {}
        self._recon_queue: list[tuple[int, str]] = []

        self.tcp_sock: socket.socket | None = None
        self.unix_sock: socket.socket | None = None
        self.tcp_port = 0
        self.unix_path = ""
        self._unix_identity = None

        # Finish writing endpoints and metadata before installing watches.
        # Monitor our final files without treating setup as a mutation.
        self.listeners_requested = bool(active_sockets)
        self.listener_config_current = True
        try:
            if active_sockets:
                self._start_active_listeners()
            with suppress(OSError, ValueError):
                _save_inode_index(self.state_dir, self.manifest)
            self._arm_manifest_watches()
            self._arm_meta_watches()
            if len(self.wd_map) < len(self.manifest["decoys"]) + len(self.manifest["zombies"]) + 2:
                self._report_watch_gap()
        except BaseException:
            self.close()
            raise

    def _disarm_cold_path(self, key: str) -> None:
        if isinstance(self.disarmed_cold, OrderedDict):
            self.disarmed_cold[key] = None
            self.disarmed_cold.move_to_end(key)
            while len(self.disarmed_cold) > MAX_DISARMED_COLD:
                self.disarmed_cold.popitem(last=False)
        else:
            self.disarmed_cold.add(key)

    def _report_watch_gap(self) -> None:
        if not self.watch_gap:
            self.watch_gap = True
            self.emit("error", "Intrusion traps", WATCH_GAP, rule_id=SIGNALS[WATCH_GAP])

    def set_sensitivity(self, sensitivity: str) -> None:
        self.engine.set_sensitivity(sensitivity)

    def _add_watch(self, path: Path, mask: int, meta: dict) -> int | None:
        if self.inotify_fd is None:
            return None
        try:
            wd = _libc.inotify_add_watch(self.inotify_fd, os.fsencode(path), mask)
            if wd >= 0:
                self.wd_map[wd] = meta
                return wd
        except OSError:
            pass
        return None

    def _arm_manifest_watches(self) -> None:
        for item in self.manifest.get("decoys", []) + self.manifest.get("zombies", []):
            p = Path(item["path"])
            if not _current_record(item):
                continue
            pillar = item.get("pillar", PILLAR_CREDENTIAL)
            mask = RANSOM_WATCH_MASK if pillar == PILLAR_CANARY_MUTATION else CRED_WATCH_MASK
            self._add_watch(p, mask, {
                "path": p,
                "pillar": pillar,
                "role": item.get("role", "decoy"),
                "dev": item.get("dev"),
                "ino": item.get("ino"),
                "target_id": hashlib.sha256(os.fsencode(p)).hexdigest()[:16],
                "dir_id": hashlib.sha256(os.fsencode(p.parent)).hexdigest()[:16],
            })

    def _arm_meta_watches(self) -> None:
        for fname in (STATE_FILE, KEY_FILE):
            p = self.state_dir / fname
            if p.exists():
                dev = ino = None
                with suppress(OSError):
                    st = p.lstat()
                    dev, ino = st.st_dev, st.st_ino
                self._add_watch(p, META_WATCH_MASK, {
                    "path": p,
                    "pillar": PILLAR_META_RECON,
                    "role": "meta_state",
                    "dev": dev,
                    "ino": ino,
                    "target_id": f"meta:{fname}",
                    "dir_id": "meta:state",
                })

    def _start_tcp_listener(self) -> bool:
        """Return whether binding selected a new loopback port."""
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setblocking(False)
            preferred = int(self.manifest.get("tcp_port") or 0)
            try:
                s.bind(("127.0.0.1", preferred))
            except OSError:
                s.bind(("127.0.0.1", 0))
            s.listen(8)
            self.tcp_port = s.getsockname()[1]
            self.tcp_sock = s
            if self.tcp_port != preferred:
                self.manifest["tcp_port"] = self.tcp_port
                return True
        except OSError:
            if s is not None:
                with suppress(OSError):
                    s.close()
        return False

    def _start_active_listeners(self) -> None:
        # The packaged boot unit restricts address families to AF_UNIX.
        changed = not self.boot_service and self._start_tcp_listener()
        sock_path = self.manifest.get("unix_socket")
        if sock_path:
            p = Path(sock_path)
            u = identity = None
            try:
                # An existing endpoint might belong to another running process.
                if os.path.lexists(p):
                    p = p.with_name(f".session-sync-{secrets.token_hex(5)}.sock")
                with _decoy_parent(self.home, p):
                    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    u.setblocking(False)
                    u.bind(str(p))
                identity = _socket_identity(p)
                os.chmod(p, 0o600, follow_symlinks=False)
                secured = _socket_identity(p)
                if secured[:2] != identity[:2]:
                    raise OSError("Local socket changed")
                identity = secured
                u.listen(8)
                self.unix_sock = u
                self.unix_path = str(p)
                self._unix_identity = identity
                if self.unix_path != sock_path:
                    self.manifest["unix_socket"] = self.unix_path
                    changed = True
            except (OSError, ValueError, NotImplementedError):
                if u is not None:
                    with suppress(OSError):
                        u.close()
                _remove_socket(p, identity)
        # A previous endpoint change can have succeeded for only one file.
        # Check saved digests even if this bind selected the preferred port.
        self._sync_endpoint_in_cred_decoy(changed)

    def _sync_endpoint_in_cred_decoy(self, changed: bool = True) -> None:
        port = self.manifest["tcp_port"]
        self.listener_config_current = True
        written = False
        for item in self.manifest.get("decoys", []):
            if item.get("role") == "config_cred":
                content = _cred_config_content(self.key, port, self.manifest.get("unix_socket", ""))
            elif item.get("role") == "ssh_cred":
                content = _ssh_decoy_content(self.key, f"127.0.0.1:{port}")
            else:
                continue
            digest = hashlib.sha256(content).hexdigest()
            if item.get("sha256") == digest:
                continue
            try:
                # Write only through the checked descriptor, never replace
                # the current pathname with an unconditional rename.
                with _managed_file(item, update=True) as (fd, _):
                    if os.pwrite(fd, content, 0) != len(content):
                        raise OSError("Incomplete endpoint update")
                    os.ftruncate(fd, len(content))
                    item["ctime_ns"] = os.fstat(fd).st_ctime_ns
                    item["sha256"] = digest
                    written = True
            except (OSError, ValueError):
                self.listener_config_current = False
        # Preserve the previous endpoint when no updates could be made.
        # Persist successful partial writes so they remain verifiable.
        if written or (changed and self.listener_config_current):
            try:
                _save_manifest(self.state_dir, self.key, self.manifest)
            except (OSError, ValueError):
                self.listener_config_current = False

    def select_fds(self) -> list[int]:
        """Return non-blocking kernel FDs to include in monitor.py's select() loop."""
        fds = []
        if self.inotify_fd is not None:
            fds.append(self.inotify_fd)
        if self.tcp_sock is not None:
            fds.append(self.tcp_sock.fileno())
        if self.unix_sock is not None:
            fds.append(self.unix_sock.fileno())
        return fds

    def observe_candidate(self, path: Path, info: os.stat_result) -> None:
        """Passively catalog organic cold user files strictly inside Documents or Pictures."""
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            return
        if not (1024 <= info.st_size <= 64 * 1024 * 1024):
            return
        # Never arm cold traps inside active scan roots (Downloads, Desktop, .local/bin)
        # or hidden dot-directories / git repositories.
        allowed_roots = (self.home / "Documents", self.home / "Pictures")
        if not any(path.is_relative_to(r) for r in allowed_roots):
            return
        try:
            rel_parts = path.relative_to(self.home).parts
        except ValueError:
            return
        if any(part.startswith(".") for part in rel_parts):
            return
        key_str = str(path)
        if key_str in self.disarmed_cold:
            return
        # Skip managed synthetic decoys so cold pool stays 100% real user files
        if any(item.get("path") == key_str for item in self.manifest.get("decoys", [])):
            return
        now = time.time()
        age = min(now - info.st_mtime, now - info.st_atime)
        if age < COLD_AGE_SECONDS:
            return
        self.cold_candidates[key_str] = (info.st_dev, info.st_ino, info.st_mtime)
        if len(self.cold_candidates) > MAX_CANDIDATES:
            self.cold_candidates.popitem(last=False)

    def scan_cold_roots(self, roots, limit: int = 512) -> None:
        """Bounded metadata-only scan (stat only, zero file reads) to discover cold real files."""
        seen = 0
        for root in roots:
            root_path = Path(root)
            if not root_path.is_dir() or root_path.is_symlink():
                continue
            queue = deque([(root_path, 0)])
            while queue and seen < limit:
                folder, depth = queue.popleft()
                try:
                    with os.scandir(folder) as it:
                        for entry in it:
                            if seen >= limit:
                                break
                            if entry.name.startswith("."):
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            seen += 1
                            p = Path(entry.path)
                            if stat.S_ISDIR(st.st_mode) and depth < 2:
                                queue.append((p, depth + 1))
                            elif stat.S_ISREG(st.st_mode):
                                self.observe_candidate(p, st)
                except OSError:
                    continue

    def refresh_cold_pool(self, now: float, force: bool = False) -> int:
        """Secretly arm up to MAX_COLD_REAL organic cold user files using host HMAC."""
        if not force and (now - self.last_cold_rearm) < 60.0:
            return len(self.armed_cold)
        self.last_cold_rearm = now
        slots = MAX_COLD_REAL - len(self.armed_cold)
        if self.inotify_fd is None or slots <= 0:
            return len(self.armed_cold)
        if len(self.cold_candidates) < MAX_COLD_REAL:
            self.scan_cold_roots((self.home / "Documents", self.home / "Pictures"))
        if not self.cold_candidates:
            return len(self.armed_cold)

        # Rank the candidate files using the per-host key.
        scored = []
        for path_str, (dev, ino, _mtime) in list(self.cold_candidates.items()):
            if path_str in self.disarmed_cold or path_str in self.armed_cold:
                continue
            rank = hmac.new(self.key, f"cold:{dev}:{ino}".encode(), hashlib.sha256).digest()
            scored.append((rank, path_str))
        scored.sort(key=lambda pair: pair[0])

        for _rank, path_str in scored[:slots]:
            p = Path(path_str)
            dev, ino, mtime = self.cold_candidates[path_str]
            try:
                st = p.lstat()
            except OSError:
                self.cold_candidates.pop(path_str, None)
                continue
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or (st.st_dev, st.st_ino, st.st_mtime) != (dev, ino, mtime)
                    or time.time() - max(st.st_mtime, st.st_atime) < COLD_AGE_SECONDS):
                self.cold_candidates.pop(path_str, None)
                continue
            meta = {
                "path": p,
                "pillar": PILLAR_COLD_REAL,
                "role": "cold_real",
                "dev": dev,
                "ino": ino,
                "target_id": hashlib.sha256(os.fsencode(p)).hexdigest()[:16],
                "dir_id": hashlib.sha256(os.fsencode(p.parent)).hexdigest()[:16],
            }
            wd = self._add_watch(p, COLD_WATCH_MASK, meta)
            if wd is not None:
                meta["wd"] = wd
                self.armed_cold[path_str] = meta
        return len(self.armed_cold)

    def _emit_signal(self, rule_id: str, reason: str, subject: str, decision: dict, pid: int | None = None) -> None:
        self.last_attributed_pid = pid
        suffix = f" (PID {pid})" if pid else ""
        self.emit("review", subject, reason + suffix, rule_id=rule_id)
        if decision.get("emit_major"):
            self.emit("match", "HearthAV Deception", MAJOR_ALERT, rule_id="deception.major")

    def _handle_inotify_event(self, wd: int, mask: int, now: float, deadline: float | None = None) -> None:
        meta = self.wd_map.get(wd)
        if not meta:
            return
        if mask & IN_IGNORED:
            self.wd_map.pop(wd, None)
            if meta["pillar"] == PILLAR_COLD_REAL:
                self.armed_cold.pop(str(meta["path"]), None)
                self.cold_candidates.pop(str(meta["path"]), None)
            else:
                self._report_watch_gap()
            return
        pillar = meta["pillar"]
        path: Path = meta["path"]

        is_mutation = bool(mask & MUTATION_MASK)
        is_read = bool(mask & READ_MASK)

        # Layer 1 Operation Gating: Ransomware canaries NEVER alert on read-only!
        if pillar == PILLAR_CANARY_MUTATION and not is_mutation:
            return
        if not is_mutation and not is_read and not (mask & IN_ATTRIB):
            return

        # In-process self-read suppression (defeats async inotify /proc/fd close races).
        if not is_mutation:
            dev, ino, ctime_ns = meta.get("dev"), meta.get("ino"), meta.get("ctime_ns")
            if dev is None or ino is None or ctime_ns is None:
                with suppress(OSError):
                    st = path.lstat()
                    dev, ino, ctime_ns = st.st_dev, st.st_ino, st.st_ctime_ns
            if (dev is not None and ino is not None
                    and self_identity.is_recent_self_read(dev, ino, ctime_ns)):
                return

        attribution_timed_out = False
        try:
            pid, comm, tainted = _attribute_open_path(path, deadline)
        except _AttributionExpired:
            self.attribution_timeouts += 1
            attribution_timed_out = True
            pid, comm, tainted = None, "", False
        if pid is not None and (pid == os.getpid() or self_identity.is_hearthav_process(pid)) and not is_mutation:
            return
        # Cross-process verified HearthAV scan lease (hearthav scan ~ / preserve)
        # suppresses read-only cold-file races without ever allowing mutations or meta-recon.
        if (
            not is_mutation
            and not tainted
            and not comm
            and pillar == PILLAR_COLD_REAL
            and self_identity.has_active_scan_lease(getattr(self, "state_dir", None), allow_grace=True)
        ):
            return
        # Never exempt BENIGN_READER_NAMES on PILLAR_CREDENTIAL or PILLAR_META_RECON decoys.
        if (
            pillar == PILLAR_COLD_REAL
            and comm in BENIGN_READER_NAMES
            and not is_mutation
            and not tainted
        ):
            return
        if (
            pillar == PILLAR_CREDENTIAL
            and not comm
            and not is_mutation
            and not tainted
            and not attribution_timed_out
            and _timeshift_backup_active(deadline)
        ):
            return

        seat_active = _seat_recently_active()
        gui_interactive = bool(comm) and (comm in INTERACTIVE_GUI_NAMES) and _gui_session_active()
        # Require an attributed, exe-verified interactive GUI viewer; never treat
        # unattributed or timed-out accesses (`not comm`) as interactive human reads.
        interactive_human = (
            (not tainted)
            and (not attribution_timed_out)
            and bool(comm)
            and (comm in INTERACTIVE_GUI_NAMES)
            and (seat_active or gui_interactive)
        )

        # Pillar 1: Cold real-asset interactive human auto-disarm on single benign GUI read
        if pillar == PILLAR_COLD_REAL and not is_mutation:
            decision = self.engine.record(
                PILLAR_COLD_REAL,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=interactive_human,
                tainted=tainted,
                total_cold=max(len(self.cold_candidates), len(self.armed_cold) * 10, 200),
                armed_cold=max(1, len(self.armed_cold)),
            )
            if interactive_human and not decision["major"]:
                # Normal human opened 1 old file at the desk -> silently disarm & rotate!
                self._disarm_cold_path(str(path))
                self.armed_cold.pop(str(path), None)
                if self.inotify_fd is not None:
                    _libc.inotify_rm_watch(self.inotify_fd, wd)
                self.wd_map.pop(wd, None)
                return
            self._emit_signal("deception.cold_sweep", COLD_SWEEP, "Dormant file trap", decision, pid)
            return

        # Mutation on a real user dormant file: NEVER tier_zero on a single file edit/rename!
        # Route through PILLAR_COLD_REAL so multi-file or multi-pillar corroboration is required.
        if is_mutation and pillar == PILLAR_COLD_REAL:
            decision = self.engine.record(
                PILLAR_COLD_REAL,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=interactive_human,
                tainted=tainted,
                total_cold=max(len(self.cold_candidates), len(self.armed_cold) * 10, 200),
                armed_cold=max(1, len(self.armed_cold)),
            )
            self._emit_signal("deception.canary_mutation", CANARY_MUTATION, "Dormant file trap", decision, pid)
            return

        # Mutation on synthetic managed ransomware canary -> tier_zero immediate major alert
        if is_mutation and pillar == PILLAR_CANARY_MUTATION:
            decision = self.engine.record(
                PILLAR_CANARY_MUTATION,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=False,
                tainted=tainted,
            )
            self._emit_signal("deception.canary_mutation", CANARY_MUTATION, "Decoy file trap", decision, pid)
            return

        # Pillar 2: Credential decoy / zombie key read or tamper
        if pillar == PILLAR_CREDENTIAL:
            is_managed_decoy = meta.get("role") in ("ssh_cred", "config_cred")
            eff_pillar = (
                PILLAR_CANARY_MUTATION
                if (is_mutation and is_managed_decoy)
                else PILLAR_CREDENTIAL
            )
            decision = self.engine.record(
                eff_pillar,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=interactive_human and not is_mutation,
                tainted=tainted,
            )
            rule = "deception.canary_mutation" if is_mutation else "deception.credential_read"
            msg = CANARY_MUTATION if is_mutation else CREDENTIAL_READ
            self._emit_signal(rule, msg, "Credential trap", decision, pid)
            return

        # Pillar 4: Anti-AV / private state probe
        if pillar == PILLAR_META_RECON:
            decision = self.engine.record(
                PILLAR_META_RECON,
                now,
                target_id=meta["target_id"],
                dir_id=meta["dir_id"],
                interactive_human=False,
                tainted=tainted,
            )
            self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", decision, pid)

    def _poll_inotify(self, now: float, deadline: float | None = None) -> None:
        if self.inotify_fd is None:
            return
        try:
            buf = os.read(self.inotify_fd, INOTIFY_BATCH_BYTES)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            buf = b""
        if not buf:
            self._close_watches()
            self._report_watch_gap()
            return
        pos = 0
        while pos + _INOTIFY_HDR.size <= len(buf):
            wd, mask, _cookie, length = _INOTIFY_HDR.unpack_from(buf, pos)
            pos += _INOTIFY_HDR.size + length
            if mask & IN_Q_OVERFLOW:
                self.event_overflows += 1
                if self.event_overflows == 1:
                    self.emit("error", "Intrusion traps", EVENT_LOSS, rule_id=SIGNALS[EVENT_LOSS])
                continue
            self._handle_inotify_event(wd, mask, now, deadline)

    def _poll_active_sockets(self, now: float, deadline: float | None = None) -> None:
        # 1. Loopback TCP canary connections
        if self.tcp_sock is not None:
            for _ in range(ACCEPTS_PER_LISTENER):
                try:
                    conn, addr = self.tcp_sock.accept()
                except OSError:
                    break
                peer_port = addr[1] if isinstance(addr, tuple) and len(addr) >= 2 else 0
                pid = None
                try:
                    with suppress(OSError):
                        pid, _comm = _attribute_loopback_peer(self.tcp_port, peer_port, deadline)
                except _AttributionExpired:
                    self.attribution_timeouts += 1
                finally:
                    with suppress(OSError):
                        conn.close()
                decision = self.engine.record(
                    PILLAR_ACTIVE_TRAP,
                    now,
                    target_id=f"tcp:{self.tcp_port}:{pid or 0}",
                    dir_id="net:loopback",
                    interactive_human=False,
                    tainted=True,
                )
                self._emit_signal("deception.active_trap", ACTIVE_TRAP, "Active network trap", decision, pid)

        # 2. Hidden Unix domain canary socket connections (exact SO_PEERCRED PID!)
        if self.unix_sock is not None:
            for _ in range(ACCEPTS_PER_LISTENER):
                try:
                    conn, _ = self.unix_sock.accept()
                except OSError:
                    break
                pid = None
                try:
                    with suppress(OSError, struct.error):
                        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        pid = struct.unpack("3i", creds)[0]
                finally:
                    with suppress(OSError):
                        conn.close()
                decision = self.engine.record(
                    PILLAR_ACTIVE_TRAP,
                    now,
                    target_id=f"unix:{pid or 0}",
                    dir_id="net:unix",
                    interactive_human=False,
                    tainted=True,
                )
                self._emit_signal("deception.active_trap", ACTIVE_TRAP, "Active socket trap", decision, pid)

    def inspect_process_recon(
        self, now: float, *, economy: bool = False, max_pids: int | None = None
    ) -> None:
        """Detect anti-AV/forensic recon and multi-store credential sweeping in /proc.

        Paces /proc fd inspection in bounded batches per tick to avoid main-loop stalls.
        """
        queue = getattr(self, "_recon_queue", None)
        if queue is None:
            queue = []
            self._recon_queue = queue
        uid = os.getuid()
        my_pid = os.getpid()
        interval = RECON_ECONOMY_CYCLE_SECONDS if economy else RECON_CYCLE_SECONDS
        if not queue:
            if (now - self.last_recon_check) < interval:
                return
            self.last_recon_check = now
            # Prune old dedup entries
            for k in [k for k, ts in self.recon_reported.items() if now - ts > 300.0]:
                del self.recon_reported[k]
            try:
                with os.scandir("/proc") as proc_it:
                    for entry in proc_it:
                        if not entry.name.isdecimal():
                            continue
                        pid = int(entry.name)
                        if pid == my_pid:
                            continue
                        try:
                            if entry.stat().st_uid != uid:
                                continue
                        except OSError:
                            continue
                        queue.append((pid, entry.path))
            except OSError:
                return

        batch_limit = (
            max(1, int(max_pids))
            if max_pids is not None
            else (RECON_ECONOMY_BATCH_SIZE if economy else RECON_BATCH_SIZE)
        )
        deadline = time.monotonic() + RECON_TIME_BUDGET_SECONDS
        inspected = 0
        while queue and inspected < batch_limit:
            if inspected > 0 and time.monotonic() >= deadline:
                break
            pid, proc_path = queue.pop(0)
            inspected += 1
            proc_dir = Path(proc_path)
            try:
                if proc_dir.stat().st_uid != uid:
                    continue
                if _is_hearthav_process(proc_dir):
                    continue
                comm = (proc_dir / "comm").read_text(errors="ignore").strip()
            except OSError:
                continue
            exe_base = ""
            if comm in BENIGN_READER_NAMES:
                verified, exe_base = _verify_proc_exe_matches_comm(proc_dir, comm)
                # Never skip CRED_DIR_MARKERS / RECON_TARGETS checks for interpreter processes
                # verified purely from /proc/<pid>/cmdline.
                if verified and not _is_interpreter_base(exe_base):
                    continue
            else:
                try:
                    exe_base = Path(os.readlink(proc_dir / "exe")).name
                except OSError:
                    exe_base = ""

            # 1. Known forensic/BPF anti-honeypot binary check (bpftool, filefrag, lsattr, linpeas, pspy)
            recon_name = comm if comm in RECON_BINARIES else (exe_base if exe_base in RECON_BINARIES else "")
            if recon_name:
                key = (pid, "recon_bin")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_META_RECON,
                        now,
                        target_id=f"bin:{recon_name}:{pid}",
                        dir_id="meta:binary",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", dec, pid)
                continue

            # 2. Inspect open FDs for anti-AV targets, multi-PID /proc scraping, or multi-store cred sweep
            proc_scrapes = set()
            cred_stores = set()
            hit_av_target = False
            try:
                with os.scandir(proc_dir / "fd") as fd_it:
                    for idx, fd_ent in enumerate(fd_it):
                        if idx >= 128:
                            break
                        try:
                            target = os.readlink(fd_ent.path)
                        except OSError:
                            continue
                        if any(target.startswith(prefix) for prefix in RECON_TARGETS):
                            hit_av_target = True
                        if target.startswith("/proc/") and target.endswith(("/environ", "/maps", "/cmdline")):
                            parts = target.split("/")
                            if len(parts) >= 4 and parts[2].isdecimal() and int(parts[2]) != pid:
                                proc_scrapes.add(parts[2])
                        for marker in CRED_DIR_MARKERS:
                            if marker in target:
                                cred_stores.add(marker)
            except OSError:
                continue

            verified_sysmon = False
            if comm in _SYSTEM_MONITOR_NAMES:
                verified_sysmon, _ = _verify_proc_exe_matches_comm(proc_dir, comm)
            if hit_av_target or (len(proc_scrapes) >= 8 and not verified_sysmon):
                key = (pid, "meta_fd")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_META_RECON,
                        now,
                        target_id=f"fd:{pid}:{int(hit_av_target)}:{len(proc_scrapes)}",
                        dir_id="meta:proc",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.meta_recon", META_RECON, "Trap integrity monitor", dec, pid)

            if len(cred_stores) >= 3:
                key = (pid, "cred_sweep")
                if key not in self.recon_reported:
                    self.recon_reported[key] = now
                    dec = self.engine.record(
                        PILLAR_CREDENTIAL,
                        now,
                        target_id=f"sweep:{pid}:{len(cred_stores)}",
                        dir_id="cred:multi",
                        interactive_human=False,
                        tainted=True,
                    )
                    self._emit_signal("deception.credential_read", CREDENTIAL_READ, "Credential trap", dec, pid)

    def poll(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        deadline = time.monotonic() + ATTRIBUTION_SECONDS
        self._poll_inotify(now, deadline)
        self._poll_active_sockets(now, deadline)
        self.refresh_cold_pool(now)

    def _listener_status(self) -> dict:
        protocols = {"tcp": "disabled", "unix": "disabled"}
        if self.listeners_requested:
            protocols["tcp"] = ("unsupported" if self.boot_service else
                                "active" if self.tcp_sock is not None else "unavailable")
            protocols["unix"] = "active" if self.unix_sock is not None else "unavailable"
        return protocols

    @property
    def coverage_incomplete(self) -> bool:
        """Do not require unsupported boot listeners or count missing optional attribution as loss."""
        return (self.watch_gap or bool(self.event_overflows) or not self.listener_config_current
                or "unavailable" in self._listener_status().values())

    def summary(self) -> dict:
        """Privacy-safe status summary for status.json, CLI, and GUI (zero paths/secrets)."""
        dec = self.engine.last_decision
        protocols = self._listener_status()
        listeners = sum(state == "active" for state in protocols.values())
        roles = [meta["role"] for meta in self.wd_map.values()]
        return {
            "active": bool(self.wd_map or listeners),
            "coverage_incomplete": self.coverage_incomplete,
            "event_overflows": self.event_overflows,
            "attribution_timeouts": self.attribution_timeouts,
            "configured_decoys": len(self.manifest["decoys"]),
            "configured_zombie_credentials": len(self.manifest["zombies"]),
            "configured_listeners": int(bool(self.manifest.get("tcp_port"))) + int(bool(self.manifest.get("unix_socket"))),
            "requested_listeners": sum(state in ("active", "unavailable") for state in protocols.values()),
            "listener_status": protocols,
            "listener_config_current": self.listener_config_current,
            "managed_decoys": sum(role in ("ssh_cred", "config_cred", "doc_ransom") for role in roles),
            "zombie_credentials": roles.count("zombie_cred"),
            "armed_cold_files": len(self.armed_cold),
            "active_listeners": listeners,
            **SCORE_LABELS,
            "sensitivity": self.engine.sensitivity,
            "threshold": self.engine.threshold,
            "last_decision_threshold": dec["threshold"] if self.engine.total_signals else None,
            "last_decision_sensitivity": dec["sensitivity"] if self.engine.total_signals else None,
            "last_decision_score": dec["score"] if self.engine.total_signals else None,
            "last_decision_emitted_major": dec["emit_major"] if self.engine.total_signals else None,
            "sprt_llr": dec["sprt_llr"],
            "martingale_log": dec["martingale_log"],
            "fisher_neg_log_p": dec["fisher_neg_log_p"],
            "posterior": dec["posterior"],
            "active_pillars": list(dec["active_pillars"]),
            "major_alert": bool(dec["major"]),
            "major_count": self.engine.major_count,
            "total_signals": self.engine.total_signals,
        }

    def _close_watches(self) -> None:
        if self.inotify_fd is not None:
            try:
                os.close(self.inotify_fd)
            except OSError:
                pass
            self.inotify_fd = None
        self.wd_map.clear()
        self.armed_cold.clear()

    def close(self) -> None:
        self._close_watches()
        self.listeners_requested = False
        for attr in ("tcp_sock", "unix_sock"):
            sock = getattr(self, attr, None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                setattr(self, attr, None)
        if self.unix_path:
            _remove_socket(Path(self.unix_path), self._unix_identity)
            self.unix_path = ""
            self._unix_identity = None


# ---------------------------------------------------------------------------
# CLI Entrypoint (`hearthav decoy status | retire <path> | provision`)
# ---------------------------------------------------------------------------
def cli(argv: list[str]) -> int:
    import argparse
    import events as _events
    parser = argparse.ArgumentParser(prog="hearthav decoy", description="Inspect or manage local intrusion traps")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="show trap coverage and uncalibrated alert scores")
    sub.add_parser("provision", help="ensure standard per-host traps are initialized")
    retire = sub.add_parser("retire", help="register an existing retired credential file as a zombie trap")
    retire.add_argument("path", help="path to a retired credential file owned by your account")
    args = parser.parse_args(argv)
    if args.action == "provision":
        manifest = provision()
        print(json.dumps({
            "managed_decoys": len(manifest.get("decoys", [])),
            "zombie_credentials": len(manifest.get("zombies", [])),
            "active_listeners_configured": int(bool(manifest.get("tcp_port"))) + int(bool(manifest.get("unix_socket"))),
        }, indent=2, sort_keys=True))
        return 0
    if args.action == "retire":
        retire_credential(Path(args.path))
        print("Saved retired credential trap. Start or restart the monitor to activate it.")
        return 0
    report = _events.status()
    if report.get("active") is True:
        # Reading the private inventory during live monitoring can itself generate a signal.
        status = report.get("deception")
        if not isinstance(status, dict) or not status:
            status = {"active": False, "note": "The running monitor has no intrusion trap report."}
        elif "posterior" in status and "score_model" not in status:
            # Older monitor still running after an update.
            status = {**status, **SCORE_LABELS}
    else:
        try:
            with _maintenance(_events.STATE, create=False, readonly=True):
                key = _stored_key(_events.STATE)
                manifest = (_load_manifest(_events.STATE, key) if key else None) or {}
        except MonitorActive:
            print(json.dumps({"active": False, "note": "The monitor is busy. No current trap report is available."}))
            return 0
        status = {
            "active": False,
            "managed_decoys": 0,
            "zombie_credentials": 0,
            "configured_decoys": len(manifest.get("decoys", [])),
            "configured_zombie_credentials": len(manifest.get("zombies", [])),
            "note": "No live report. Start the HearthAV monitor to activate trap watching.",
        }
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0
