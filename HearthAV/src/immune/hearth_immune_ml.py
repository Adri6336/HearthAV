# SPDX-License-Identifier: GPL-2.0-only
"""Battery-efficient 4-pillar sparse globally-monotone liquid sentinel for HearthImmune.

Zero-dependency Python 3.10+ stdlib implementation uniting:
  1. Zero-Equilibrium Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP
     Liquid Sentinel (M10f, 150 non-zero UINT8 weights, 81.48% sparse, 804 B):
     - Structured C. elegans NCP pillar sparsity (Lechner et al., Nature
       Machine Intelligence 2020) isolates 4 behavioral circuits (Origin/
       Fileless, Encryption/Destruction, Credential/Exfil, Persistence/LOTL)
       with 4 orthogonal Pillar-2 timescale sub-circuits so unrelated benign
       signals never cross-talk or sum across pillars.
     - Zero-Anchored Lyapunov-Stable Fast Units (`a_f(0) == 0` identically) +
       Dual-Scale Exact Closed-Form Bateman Liquid ODE dynamics (Hasani et al.,
       AAAI 2021 & Nature Machine Intelligence 2022; Feng et al.,
       arXiv:2410.01201, 2024; Gu & Dao, COLM 2024): 8 Fast-Reflex + 5 dt-
       Integrated Slow-Drip + 7 Event-Counted Stage-1 Latch units + Dual-Scale
       Exact Bateman Integrators (Theorem 2': discretization-invariant, 100%
       monotone, strictly non-growing on pure idle, bounding 1..5-job periodic
       benign daemons to M0 across all idle gaps while catching continuous,
       stride-4/6, and 10-25 cycle hourly/suspend trickle ransomware).
     - Strict Global Feature Monotonicity (You et al., NeurIPS 2017): zero
       anti-monotonic denominators, zero negative weights, zero narrow step
       cliffs — non-decreasing across ALL 16 telemetry channels.
  2. Exact-Tau Risk-Weighted Delta-LIF Gate (Neil et al., ICML 2017; Horowitz,
     IEEE ISSCC 2014): skips >90% of calm and post-work idle daemon ticks with
     exact analytical Bateman/exponential ODE decay while waking on any threat.
  3. Non-Starving 3-Tier Bounded Lineage Cache (_cold/_latch/_hot with per-
     family diversity on BOTH hot and latch tiers) + Sliding-TTL Per-Item-
     Capped Scoped Encryption Swarm (eliminating solo cron self-detonation and
     1-tick cross-daemon weaponization) + Digit-Required Suffix Normalization
     + Zero-Gap 256 KiB SHA-256 Lineage Canonicalization.
  4. Anchor-Bounded Safe Conformal PID (Angelopoulos et al., NeurIPS 2023;
     Gibbs & Candes, JMLR 2024) + Slow-Decay Anytime-Valid e-Process (Ramdas
     et al., Statistical Science 2023) + strictly-typed atomic HMAC checkpoints.

Safety Invariant:
  ML scores alone are strictly capped at M1 (reversible CPU throttle) or M2
  (reversible stasis). Destructive M3 eviction and M4 healing ALWAYS require
  independent corroboration or a canary trigger inside ImmuneEngine.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import time
from typing import Any, Sequence


def _boottime_now() -> float:
    """Return monotonic seconds including suspend time (CLOCK_BOOTTIME when available)."""
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()

FEATURE_NAMES: tuple[str, ...] = (
    "download",
    "volatile",
    "deleted",
    "executable_maps",
    "writable_code",
    "private_code",
    "mapped_temp",
    "read_delta",
    "write_delta",
    "sockets",
    "threads",
    "new_code",
    "rename_unlink_rate",
    "write_entropy_shift",
    "persist_surface_touch",
    "cred_or_decoy_touch",
)
D_IN = len(FEATURE_NAMES)
H_FAST = 8
H_SLOW_DT = 7
H_SLOW_EVT = 7
H_SLOW = H_SLOW_DT + H_SLOW_EVT
H_DIM = H_FAST + H_SLOW
R_DIM = 15
CHECKPOINT_NAME = "immune-ml-v1.json"
CHECKPOINT_VERSION = 1
MAX_CHECKPOINT_BYTES = 16384

# Anchor-bounded Conformal PID guardrails (prevents boiling-frog threshold blinding)
DEFAULT_ANCHOR_M1 = 0.35
DEFAULT_ANCHOR_M2 = 0.70
MAX_PID_UPWARD_SHIFT = 0.05
MAX_PID_DOWNWARD_SHIFT = 0.04
MAX_LINEAGES = 512

_EXPECTED_STATE_KEYS: frozenset[str] = frozenset({
    "anchor_m1",
    "anchor_m2",
    "q_m1",
    "pid_integral",
    "pid_prev_err",
    "frozen",
    "quarantined_adapt",
    "anchor_sha256",
})

_FAMILY_SUFFIX_RE = re.compile(r"(?:[_:-](?:pid[_:-]?|w[_:-]?)?(?=[0-9a-fA-F]*[0-9])[0-9a-fA-F]{1,12})+$")

# Benign-jitter L1 weights for truly calm daemons (all security channels near-zero)
_CALM_DELTA_W: tuple[float, ...] = (
    1.0, 1.0, 1.0, 0.40, 1.0, 0.50, 1.0, 0.35,
    0.45, 0.55, 0.35, 1.0, 1.0, 1.0, 1.0, 1.0,
)

# Embedded 81.48%-sparse strictly non-negative UINT8 weights from Session 4 H7h
# (M10f zero-equilibrium dual-scale Bateman 4-pillar NCP liquid sentinel; 804 B L1d).
_NNZ_WEIGHTS: int = 150
_SC_FH: float = 0.0092706
_Q_FH_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((1, 57), (2, 103), (3, 89), (4, 133)),
    ((1, 151), (2, 83), (3, 114), (4, 100)),
    ((7, 225),),
    ((7, 255), (8, 71)),
    ((6, 122),),
    ((6, 167),),
    ((1, 115), (2, 141), (5, 35), (6, 50), (11, 38), (12, 50), (13, 88)),
    ((1, 82), (2, 96), (5, 38), (6, 46), (11, 40), (12, 47), (13, 110)),
)
_B_FH: tuple[float, ...] = (
    -1.14877, -1.19438, -0.33909, -1.06027, -1.83892, -1.88488, -2.49674, -2.47114,
)
_SC_FZ: float = 0.0071989
_Q_FZ_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((1, 99), (2, 77), (3, 93), (4, 78)),
    ((1, 191), (2, 104), (3, 218), (4, 149)),
    ((7, 149),),
    ((7, 109), (8, 140)),
    ((6, 212),),
    ((6, 255),),
    ((1, 63), (2, 89), (5, 37), (6, 24), (11, 31), (12, 38), (13, 31)),
    ((1, 75), (2, 71), (5, 32), (6, 20), (11, 50), (12, 65), (13, 14)),
)
_B_FZ: tuple[float, ...] = (
    2.04474, 2.00989, 1.68558, 1.76239, 2.19990, 2.14593, -0.43103, -0.51163,
)
_TAU_F: tuple[float, ...] = (
    1.25620, 1.38830, 1.79458, 1.87153, 1.16012, 1.19866, 3.99074, 4.08604,
)
_SC_S: float = 0.0090369
_Q_S_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((7, 172), (9, 83), (10, 48)),
    (),
    (),
    ((14, 237),),
    ((14, 255),),
    ((11, 5), (12, 31), (13, 31)),
    ((11, 15), (12, 35), (13, 39)),
    ((1, 86), (2, 96), (3, 114), (4, 183)),
    ((1, 64), (2, 144), (3, 80), (4, 78)),
    ((7, 238), (8, 64), (9, 49)),
    ((15, 23),),
    ((15, 31),),
    ((0, 192), (1, 87), (2, 110), (5, 92)),
    ((11, 51), (12, 252), (13, 101)),
)
_C_S: tuple[float, ...] = (
    0.03140, 0.00400, 0.00400, 0.00133, 0.00130, 0.00181, 0.00541,
    0.00946, 0.01004, 0.04913, 0.03104, 0.03236, 0.02344, 0.01363,
)
_ALPHA_S: tuple[float, ...] = (
    5.03037, 4.65434, 4.65434, 5.39903, 5.41619, 2.43321, 1.82610,
    5.23228, 5.05791, 3.13757, 3.63332, 2.79497, 4.60515, 4.95631,
)
_BETA_S: tuple[float, ...] = (
    0.06537, 0.06694, 0.06694, 0.03988, 0.03888, 0.04565, 0.04619,
    0.38091, 0.37040, 0.97472, 0.23072, 0.21125, 0.41827, 0.24333,
)
_TAU_S: tuple[float, ...] = (
    200.95, 189.80, 44387.68, 6465.09, 6511.79, 1214.35, 1233.34,
    8183.37, 8225.74, 108.91, 8737.31, 8732.25, 8614.03, 6814.14,
)
_SC_R1: float = 0.0201051
_Q_R1_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 148), (1, 111), (15, 109), (16, 177)),
    ((0, 190), (1, 184), (15, 172), (16, 109)),
    ((0, 187), (1, 169), (15, 149), (16, 72)),
    ((2, 193), (3, 127)),
    ((8, 141),),
    ((9, 143),),
    ((10, 255),),
    ((4, 149), (5, 152), (11, 14), (12, 26), (18, 98), (19, 99)),
    ((4, 124), (5, 122), (11, 46), (12, 73), (18, 61), (19, 107)),
    ((4, 143), (5, 140), (11, 60), (12, 51), (18, 135), (19, 47)),
    ((4, 74), (5, 107), (11, 175), (12, 184), (18, 49), (19, 39)),
    ((6, 41), (7, 89), (13, 76), (14, 64), (20, 81), (21, 59)),
    ((6, 70), (7, 65), (13, 60), (14, 68), (20, 76), (21, 60)),
    ((6, 55), (7, 39), (13, 37), (14, 58), (20, 89), (21, 78)),
    ((6, 81), (7, 147), (13, 36), (14, 78), (20, 84), (21, 39)),
)
_B_R1: tuple[float, ...] = (
    -0.19708, -0.17734, -0.19321, -0.49504, -0.67290, -1.06524, -1.62917, -1.32199,
    -1.07380, -1.22058, -1.23233, -1.52531, -1.51722, -1.55718, -1.48713,
)
_W_R2: tuple[float, ...] = (
    3.44060, 3.49582, 3.64878, 5.24093, 6.25892, 4.75903, 6.50537, 3.03981,
    2.35542, 3.09393, 2.29333, 1.95700, 1.94243, 1.88907, 2.14395,
)
_B_R2: float = -4.50902

# Pre-dequantized sparse synapse tables for ultra-fast CPython inner loops (<1 KiB canonical)
_WFH_SP: tuple[tuple[tuple[int, float], ...], ...] = tuple(
    tuple((j, q * _SC_FH) for j, q in row) for row in _Q_FH_SP
)
_WFZ_SP: tuple[tuple[tuple[int, float], ...], ...] = tuple(
    tuple((j, q * _SC_FZ) for j, q in row) for row in _Q_FZ_SP
)
_WS_SP: tuple[tuple[tuple[int, float], ...], ...] = tuple(
    tuple((j, q * _SC_S) for j, q in row) for row in _Q_S_SP
)
_WR1_SP: tuple[tuple[tuple[int, float], ...], ...] = tuple(
    tuple((i, q * _SC_R1) for i, q in row) for row in _Q_R1_SP
)
# Zero-equilibrium fast-unit baseline offsets (guarantees a_f(0) == 0.0 identically on idle ticks!)
_SIG_BF: tuple[float, ...] = tuple(1.0 / (1.0 + math.exp(-b)) for b in _B_FH)
_INV_1M_SIG_BF: tuple[float, ...] = tuple(1.0 / (1.0 - s + 1e-6) for s in _SIG_BF)

MODEL_INT8_BYTES: int = (
    (_NNZ_WEIGHTS * 2) + (H_FAST * 12) + (H_SLOW * 16) + (R_DIM * 8) + 64
)


@dataclass(frozen=True)
class TelemetryAssessment:
    """Immutable, sanitized assessment emitted per process telemetry tick."""

    lineage_id: str
    score: float
    raw_prob: float
    recommended_level: int  # Strictly 0 (M0), 1 (M1), or 2 (M2) — never M3+ autonomously
    e_value: float
    threshold_m1: float
    threshold_m2: float
    skipped_quiescent: bool
    state_norm: float
    top_factors: tuple[str, ...]


class _LineageState:
    __slots__ = (
        "family",
        "h",
        "u_mid",
        "u_lat",
        "last_active_x",
        "signed_drift",
        "last_score",
        "peak_score",
        "slow_norm",
        "e_val",
        "quiescent_streak",
        "ticks_seen",
        "enc_ticks",
        "last_enc_ts",
        "last_obs_ts",
        "ent_write_acc",
    )

    def __init__(self, family: str) -> None:
        self.family: str = family
        self.h: list[float] = [0.0] * H_DIM
        self.u_mid: float = 0.0
        self.u_lat: float = 0.0
        self.last_active_x: list[float] | None = None
        self.signed_drift: list[float] = [0.0] * D_IN
        self.last_score: float = 0.0
        self.peak_score: float = 0.0
        self.slow_norm: float = 0.0
        self.e_val: float = 1.0
        self.quiescent_streak: int = 0
        self.ticks_seen: int = 0
        self.enc_ticks: int = 0
        self.last_enc_ts: float = 0.0
        self.last_obs_ts: float | None = None
        self.ent_write_acc: float = 0.0


def _sigmoid(v: float) -> float:
    if v >= 20.0:
        return 1.0
    if v <= -20.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-v))


def _softplus(v: float) -> float:
    if v > 20.0:
        return v
    if v < -20.0:
        return 0.0
    return math.log1p(math.exp(v))


def _canonical_lineage_id(lineage_id: Any) -> str:
    """Return a deterministic, collision-resistant lineage key <= 96 chars.

    Full SHA-256 hashes EVERY byte up to 256 KiB (64x Linux PATH_MAX, 2x Linux
    MAX_ARG_STRLEN, zero unhashed gaps); strings > 256 KiB hash head+tail
    256 KiB in O(1) <= 150 us.
    """
    raw = str(lineage_id) if lineage_id else "default"
    n = len(raw)
    if n <= 96:
        return raw
    if n <= 262144:
        sample = raw
    else:
        sample = f"{n}:{raw[:131072]}|{raw[-131072:]}"
    digest = hashlib.sha256(sample.encode("utf-8", errors="surrogateescape")).hexdigest()[:31]
    return f"{raw[:64]}#{digest}"


def _lineage_family(canonical_key: str) -> str:
    """Extract normalized lineage family prefix (strips trailing worker/PID counters)."""
    base = canonical_key.split("#", 1)[0]
    stripped = _FAMILY_SUFFIX_RE.sub("", base)
    return (stripped or base)[:64]


def sanitize_telemetry(features: Sequence[Any], dt_seconds: Any) -> tuple[list[float], float]:
    """Fail-safe bounded sanitization for untrusted/corrupted feature vectors and dt."""
    xv = [0.0] * D_IN
    if isinstance(features, (list, tuple)):
        limit = min(D_IN, len(features))
        for i in range(limit):
            val = features[i]
            if type(val) in (int, float) and math.isfinite(val):
                xv[i] = 0.0 if val < 0.0 else (1.0 if val > 1.0 else float(val))
    dt_f = float(dt_seconds) if type(dt_seconds) in (int, float) and math.isfinite(dt_seconds) else 3.0
    dt_f = max(0.05, min(600.0, dt_f))
    return xv, dt_f


def _project_phi(x: list[float]) -> list[float]:
    """100% smooth, cliff-free, globally-monotone projection phi(x_t) in [0, 1]^16.

    Every component is provably non-decreasing in ALL 16 input features with
    zero write_delta division, zero negative socket terms, zero narrow ent/ren
    step cliffs, and zero cred <= 0.49 dead-zones.
    """
    dl, vol, dele = x[0], x[1], x[2]
    w_code, p_code, m_tmp = x[4], x[5], x[6]
    sock, thr, new_c = x[9], x[10], x[11]
    ren, ent, pers, cred = x[12], x[13], x[14], x[15]

    untrusted = vol if vol > dele else dele
    orig_max = dl if dl > untrusted else untrusted
    exec_max = max(w_code, p_code, m_tmp, thr)
    dl_drop_syn = min(1.0, 2.0 * dl * m_tmp * max(ren, w_code, new_c, pers))
    fileless_syn = max(untrusted * exec_max, dl_drop_syn)
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    enc_p = ren * ent
    enc_fast = math.sqrt(min(1.0, max(0.0, (enc_p - 0.123) / 0.12)))
    enc_act = min(1.0, max(0.0, (enc_p - 0.015) / 0.065))
    ent_eff = min(1.0, max(0.0, (ent - 0.081) / 0.045))
    ren_eff = min(1.0, max(0.0, (ren - 0.012) / 0.033))
    enc_dur = (ren_eff ** 0.75) * (ent_eff ** 0.75)
    enc_prod = min(1.0, 4.0 * enc_p)

    pers_dur = min(1.0, pers / 0.035) ** 0.75
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    cred_stage = min(1.0, max(0.0, (cred - 0.18) / 0.57))

    return [
        dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
        enc_fast, enc_act, enc_dur, enc_prod, pers, pers_dur, pers_net,
        cred_net, cred_stage,
    ]


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _sign_payload(obj: Any, key: bytes) -> str:
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("Invalid HMAC key for immune ML checkpoint")
    return hmac.new(bytes(key), _canonical_bytes(obj), hashlib.sha256).hexdigest()


def _verify_payload(obj: Any, tag: Any, key: bytes) -> bool:
    return (
        isinstance(tag, str)
        and tag.isascii()
        and len(tag) == 64
        and hmac.compare_digest(_sign_payload(obj, key), tag)
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _strict_finite_float(val: Any, name: str, lo: float, hi: float) -> float:
    """Strictly validate a finite numeric field (rejects bool, str, NaN, Inf, OOB)."""
    if type(val) not in (int, float):
        raise ValueError(f"Checkpoint field {name} must be a finite number")
    out = float(val)
    if not (math.isfinite(out) and lo - 1e-9 <= out <= hi + 1e-9):
        raise ValueError(f"Checkpoint field {name} out of valid bounds")
    return max(lo, min(hi, out))


def _top_contributing_factors(xv: Sequence[float], phi: Sequence[float]) -> tuple[str, ...]:
    """Return top-3 active behavioral features pushing the monotone assessment upward."""
    weights: tuple[tuple[float, int], ...] = (
        (phi[7] * 1.5 + phi[8] * 1.3 + phi[10] * 0.9 + xv[12] * 0.3, 12),
        (phi[7] * 1.3 + phi[8] * 1.1 + phi[10] * 0.8 + xv[13] * 0.3, 13),
        (phi[14] * 1.4 + phi[15] * 1.4 + xv[15] * 0.5, 15),
        (phi[13] * 1.4 + phi[12] * 0.9 + xv[14] * 0.4, 14),
        (phi[3] * 1.3 + xv[1] * 1.0, 1),
        (phi[3] * 1.1 + xv[2] * 1.0, 2),
        (xv[0] * 1.0, 0),
        (phi[4] * 1.1, 4),
        (phi[5] * 1.0 + xv[6] * 0.3, 6),
        (phi[6] * 0.5 + phi[13] * 0.5 + phi[14] * 0.5, 9),
    )
    scored = [(w, idx) for w, idx in weights if w > 0.02 and xv[idx] > 0.0]
    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    return tuple(FEATURE_NAMES[idx] for _, idx in scored[:3])


class LiquidImmuneSentinel:
    """Battery-efficient 4-pillar sparse globally-monotone liquid sentinel for HearthImmune.

    Maintains a per-family diversity-protected two-tier bounded lineage cache,
    a wall-clock-decayed non-weaponizable encryption swarm detector, an anchor-
    bounded safe Conformal PID calibrator, and a slow-decay anytime-valid e-process.
    """

    def __init__(
        self,
        *,
        state_dir: Path | None = None,
        sign_key: bytes | None = None,
        max_lineages: int = MAX_LINEAGES,
        anchor_m1: float = DEFAULT_ANCHOR_M1,
        anchor_m2: float = DEFAULT_ANCHOR_M2,
    ) -> None:
        self._lock = threading.RLock()
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self._sign_key = bytes(sign_key) if sign_key is not None else None
        self.max_lineages = max(16, int(max_lineages))
        self._latch_cap = max(4, self.max_lineages // 4)
        self._hot_cap = max(8, self.max_lineages - self._latch_cap - max(4, self.max_lineages // 8))
        self._protected_cap = self._hot_cap + self._latch_cap

        self._anchor_m1 = max(0.20, min(0.60, float(anchor_m1)))
        self._anchor_m2 = max(self._anchor_m1 + 0.20, min(0.90, float(anchor_m2)))
        self._q_m1 = self._anchor_m1
        self._pid_integral = 0.0
        self._pid_prev_err = 0.0
        self._frozen = False
        self._hold_receipt: str | None = None
        self._quarantined_adapt = 0

        self._lineages: OrderedDict[str, _LineageState] = OrderedDict()
        self._hot_keys: OrderedDict[str, None] = OrderedDict()
        self._latch_keys: OrderedDict[str, None] = OrderedDict()
        self._cold_keys: OrderedDict[str, None] = OrderedDict()
        self._hot_by_family: dict[str, OrderedDict[str, None]] = {}
        self._latch_by_family: dict[str, OrderedDict[str, None]] = {}

        # Sliding-TTL per-item-capped scoped encryption swarm buckets (key -> (last_ts, capped_contrib))
        self._swarm_enc_by_family: OrderedDict[str, OrderedDict[str, tuple[float, float]]] = OrderedDict()
        self._swarm_untrusted_enc: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._swarm_global_enc_fams: OrderedDict[str, tuple[float, float]] = OrderedDict()

        self._total_ticks = 0
        self._skipped_ticks = 0
        self._anchor_sha256 = hashlib.sha256(
            _canonical_bytes({"anchor_m1": self._anchor_m1, "anchor_m2": self._anchor_m2, "b_r2": _B_R2})
        ).hexdigest()

    @staticmethod
    def _bucket_live_level(
        active: OrderedDict[str, tuple[float, float]],
        now: float,
        window_sec: float,
        tau_sec: float,
    ) -> float:
        lvl = 0.0
        for ts, c in active.values():
            dt = now - ts
            if dt <= window_sec:
                lvl += c * math.exp(-max(0.0, dt) / tau_sec)
        return lvl

    @property
    def _swarm_enc(self) -> float:
        """Peak live decayed encryption swarm level across scoped family/untrusted/storm buckets."""
        now = _boottime_now()
        best = max(
            self._bucket_live_level(self._swarm_untrusted_enc, now, 90.0, 90.0),
            self._bucket_live_level(self._swarm_global_enc_fams, now, 60.0, 60.0),
        )
        for entry in self._swarm_enc_by_family.values():
            v = self._bucket_live_level(entry, now, 90.0, 90.0)
            if v > best:
                best = v
        return best

    @staticmethod
    def _is_active_hot(st: _LineageState) -> bool:
        return st.e_val > 1.15 or st.peak_score >= 0.16

    @staticmethod
    def _is_dormant_latch(st: _LineageState) -> bool:
        return st.slow_norm >= 0.03 or st.u_lat >= 0.0012 or st.peak_score >= 0.12

    def _remove_hot_locked(self, key: str, st: _LineageState | None) -> None:
        self._hot_keys.pop(key, None)
        if st is not None:
            fam_bucket = self._hot_by_family.get(st.family)
            if fam_bucket is not None:
                fam_bucket.pop(key, None)
                if not fam_bucket:
                    self._hot_by_family.pop(st.family, None)

    def _remove_latch_locked(self, key: str, st: _LineageState | None) -> None:
        self._latch_keys.pop(key, None)
        if st is not None:
            fam_bucket = self._latch_by_family.get(st.family)
            if fam_bucket is not None:
                fam_bucket.pop(key, None)
                if not fam_bucket:
                    self._latch_by_family.pop(st.family, None)

    def _evict_one_locked(self) -> None:
        """3-tier non-starving eviction with per-family diversity on BOTH hot and latch tiers."""
        if self._cold_keys and len(self._hot_keys) <= self._hot_cap and len(self._latch_keys) <= self._latch_cap:
            victim, _ = self._cold_keys.popitem(last=False)
            self._lineages.pop(victim, None)
            return
        if self._hot_keys and (len(self._hot_keys) > self._hot_cap or (not self._cold_keys and len(self._latch_keys) <= self._latch_cap)):
            biggest_fam = max(self._hot_by_family, key=lambda f: len(self._hot_by_family[f]), default="")
            fam_bucket = self._hot_by_family.get(biggest_fam)
            if fam_bucket is not None and len(fam_bucket) > 1:
                victim, _ = fam_bucket.popitem(last=False)
                if not fam_bucket:
                    self._hot_by_family.pop(biggest_fam, None)
                self._hot_keys.pop(victim, None)
                self._lineages.pop(victim, None)
                return
            victim = min(
                self._hot_keys,
                key=lambda k: (
                    self._lineages[k].e_val,
                    self._lineages[k].peak_score,
                    self._lineages[k].slow_norm,
                ),
            )
            st_v = self._lineages.pop(victim, None)
            self._remove_hot_locked(victim, st_v)
            return
        if self._latch_keys and (len(self._latch_keys) > self._latch_cap or not self._cold_keys):
            biggest_fam = max(self._latch_by_family, key=lambda f: len(self._latch_by_family[f]), default="")
            fam_bucket = self._latch_by_family.get(biggest_fam)
            if fam_bucket is not None and len(fam_bucket) > 1:
                victim, _ = fam_bucket.popitem(last=False)
                if not fam_bucket:
                    self._latch_by_family.pop(biggest_fam, None)
                self._latch_keys.pop(victim, None)
                self._lineages.pop(victim, None)
                return
            # Per-pillar latch diversity: never let a multi-family flood on one pillar evict another pillar's Stage-1 latch!
            pillar_buckets: dict[int, list[str]] = {0: [], 1: [], 2: [], 3: []}
            for k in self._latch_keys:
                lin = self._lineages[k]
                h = lin.h
                u_eff = min(1.0, 26.0 * lin.u_lat)
                p_scores = (
                    max(h[H_FAST + 7], h[H_FAST + 8]),
                    max(h[H_FAST + 0], h[H_FAST + 1], h[H_FAST + 2], h[H_FAST + 9], u_eff),
                    max(h[H_FAST + 3], h[H_FAST + 4], h[H_FAST + 10], h[H_FAST + 11]),
                    max(h[H_FAST + 5], h[H_FAST + 6], h[H_FAST + 12], h[H_FAST + 13]),
                )
                dom_p = max(range(4), key=lambda idx: p_scores[idx])
                pillar_buckets[dom_p].append(k)
            biggest_p = max(pillar_buckets, key=lambda idx: len(pillar_buckets[idx]))
            cand_keys = pillar_buckets[biggest_p] if len(pillar_buckets[biggest_p]) > 1 else list(self._latch_keys)
            victim = min(
                cand_keys,
                key=lambda k: (
                    max(self._lineages[k].slow_norm, min(1.0, 26.0 * self._lineages[k].u_lat)),
                    self._lineages[k].peak_score,
                ),
            )
            st_v = self._lineages.pop(victim, None)
            self._remove_latch_locked(victim, st_v)
            return
        if self._cold_keys:
            victim, _ = self._cold_keys.popitem(last=False)
            self._lineages.pop(victim, None)
            return
        if self._lineages:
            victim, st_v = self._lineages.popitem(last=False)
            self._cold_keys.pop(victim, None)
            self._remove_latch_locked(victim, st_v)
            self._remove_hot_locked(victim, st_v)

    def _sync_tier_locked(self, key: str, st: _LineageState) -> None:
        if self._is_active_hot(st):
            self._cold_keys.pop(key, None)
            self._remove_latch_locked(key, st)
            self._hot_keys[key] = None
            self._hot_keys.move_to_end(key)
            fb = self._hot_by_family.setdefault(st.family, OrderedDict())
            fb[key] = None
            fb.move_to_end(key)
        elif self._is_dormant_latch(st):
            self._cold_keys.pop(key, None)
            self._remove_hot_locked(key, st)
            self._latch_keys[key] = None
            self._latch_keys.move_to_end(key)
            lb = self._latch_by_family.setdefault(st.family, OrderedDict())
            lb[key] = None
            lb.move_to_end(key)
        else:
            self._remove_hot_locked(key, st)
            self._remove_latch_locked(key, st)
            self._cold_keys[key] = None
            self._cold_keys.move_to_end(key)

    def _get_or_create_lineage(self, key: str) -> _LineageState:
        st = self._lineages.get(key)
        if st is not None:
            self._lineages.move_to_end(key)
            if key in self._hot_keys:
                self._hot_keys.move_to_end(key)
            elif key in self._latch_keys:
                self._latch_keys.move_to_end(key)
            elif key in self._cold_keys:
                self._cold_keys.move_to_end(key)
            return st
        while len(self._lineages) >= self.max_lineages:
            self._evict_one_locked()
        st = _LineageState(_lineage_family(key))
        self._lineages[key] = st
        self._cold_keys[key] = None
        return st

    def reset_lineage(self, lineage_id: str) -> None:
        key = _canonical_lineage_id(lineage_id)
        with self._lock:
            st = self._lineages.pop(key, None)
            self._cold_keys.pop(key, None)
            self._remove_latch_locked(key, st)
            self._remove_hot_locked(key, st)

    def set_sign_key(self, sign_key: bytes | None) -> None:
        """Bind or update the 32-byte HMAC key used for checkpoint authentication."""
        with self._lock:
            self._sign_key = bytes(sign_key) if sign_key is not None else None

    @property
    def hold_receipt(self) -> str | None:
        """Return the ledger receipt only when process containment caused the pause."""
        with self._lock:
            return self._hold_receipt

    def freeze_calibration(self, *, hold_receipt: str | None = None) -> None:
        """Freeze online Conformal PID adaptation during an active incident (W2-7)."""
        with self._lock:
            # A new hold must not convert an unexplained or offline pause
            # into one that can expire automatically.
            if not self._frozen or self._hold_receipt is not None:
                self._hold_receipt = hold_receipt
            self._frozen = True

    def unfreeze_calibration(self) -> None:
        """Resume online Conformal PID adaptation after an incident is thawed."""
        with self._lock:
            self._frozen = False
            self._hold_receipt = None

    def rollback_calibration(self) -> None:
        """Roll back Conformal PID & swarm state to the immutable clean anchor (W2-7)."""
        with self._lock:
            self._q_m1 = self._anchor_m1
            self._pid_integral = 0.0
            self._pid_prev_err = 0.0
            self._frozen = False
            self._hold_receipt = None
            self._swarm_enc_by_family.clear()
            self._swarm_untrusted_enc.clear()
            self._swarm_global_enc_fams.clear()

    def _should_skip_quiescent(
        self, st: _LineageState, xv: list[float], dt_f: float, *, is_benign_hint: bool = False
    ) -> bool:
        """Cliff-free risk-weighted Delta-LIF gate: skips calm & post-work idle ticks."""
        if st.last_active_x is None:
            return False
        if st.last_score >= 0.14 or st.e_val > 1.2:
            return False
        # Widen rename_unlink_rate gate strictly for verified trusted-origin quiet ticks
        # (prevents routine benign doc/SQLite renames from breaking calm-skip without dulling ransomware wake).
        trusted_quiet = (
            is_benign_hint
            and xv[0] <= 0.02
            and xv[1] <= 0.02
            and xv[2] <= 0.02
            and xv[13] <= 0.030
        )
        ren_limit = 0.080 if trusted_quiet else 0.010
        if (
            xv[0] > 0.02 or xv[1] > 0.02 or xv[2] > 0.02 or xv[4] > 0.05
            or xv[6] > 0.04 or xv[9] > 0.25 or xv[11] > 0.05
            or xv[12] > ren_limit or xv[13] > 0.030 or xv[14] > 0.010 or xv[15] > 0.010
        ):
            return False
        wl1 = 0.0
        drift_l1 = 0.0
        ref = st.last_active_x
        sd = st.signed_drift
        for j in range(D_IN):
            diff = xv[j] - ref[j]
            w = _CALM_DELTA_W[j]
            wl1 += w * abs(diff)
            nv = 0.85 * sd[j] + w * diff
            sd[j] = nv
            drift_l1 += abs(nv)
        bit_identical = wl1 < 1e-6 and drift_l1 < 1e-6
        mild_jitter = wl1 < 0.10 and drift_l1 < 0.22 and dt_f <= 300.0
        if (bit_identical or mild_jitter) and st.quiescent_streak < 24:
            st.quiescent_streak += 1
            return True
        st.quiescent_streak = 0
        return False

    def _liquid_step(self, st: _LineageState, phi: list[float], dt_f: float) -> float:
        """Exact closed-form sparse 4-pillar active-gated dual-stage monotone liquid transition."""
        dt_w = math.log1p(dt_f / 2.0)
        dt_eff = min(dt_f, 15.0) / 10.0
        h_prev = st.h
        h_next = [0.0] * H_DIM

        # 1. Fast-Reflex Liquid-CT units (0..H_FAST-1, sparse pillar synapses)
        for i in range(H_FAST):
            ha = _B_FH[i]
            for j, w in _WFH_SP[i]:
                v = phi[j]
                if v != 0.0:
                    ha += w * v
            za = _B_FZ[i]
            for j, w in _WFZ_SP[i]:
                v = phi[j]
                if v != 0.0:
                    za += w * v
            rate = _softplus(za) / _TAU_F[i]
            z = 1.0 - math.exp(-min(25.0, dt_w * rate))
            af = max(0.0, (_sigmoid(ha) - _SIG_BF[i]) * _INV_1M_SIG_BF[i])
            h_next[i] = (1.0 - z) * h_prev[i] + z * af

        # 2. Slow-Memory units: dt-integrated + event latches + Dual-Scale Exact Bateman (k=1 u_mid, k=2 u_long)
        h9_prev = h_prev[H_FAST + 9]
        eta_9 = 0.0
        slow_max = 0.0
        for k in range(H_SLOW):
            if k in (1, 2):
                continue
            sa = -_C_S[k]
            for j, w in _WS_SP[k]:
                v = phi[j]
                if v != 0.0:
                    sa += w * v
            drv = math.tanh(_ALPHA_S[k] * sa) if sa > 0.0 else 0.0
            dec = math.exp(-dt_f / _TAU_S[k]) * h_prev[H_FAST + k]
            if k < H_SLOW_DT:
                eta = 1.0 - math.exp(-dt_eff * _BETA_S[k] * drv)
            else:
                eta = _BETA_S[k] * drv
                if k == 9:
                    eta_9 = eta
            nv = dec + (1.0 - dec) * eta
            h_next[H_FAST + k] = nv
            if nv > slow_max:
                slow_max = nv

        # Theorem 2': Dual-Scale Exact Closed-Form Continuous-Time Bateman Integrator (100% monotone, zero dt-chunking error)
        lam_9 = math.exp(-dt_f / _TAU_S[9])
        lam_m = math.exp(-dt_f / _TAU_S[1])
        lam_u = math.exp(-dt_f / _TAU_S[2])
        bat_m = (_TAU_S[9] / (_TAU_S[1] - _TAU_S[9])) * (lam_m - lam_9)
        bat_u = (_TAU_S[9] / (_TAU_S[2] - _TAU_S[9])) * (lam_u - lam_9)
        u_mid_next = min(1.0, lam_m * st.u_mid + bat_m * h9_prev + 0.5 * (1.0 - lam_m) * eta_9)
        u_lat_next = min(1.0, lam_u * st.u_lat + bat_u * h9_prev + 0.5 * (1.0 - lam_u) * eta_9)
        st.u_mid = u_mid_next
        st.u_lat = u_lat_next
        enc_gate = phi[8] if phi[8] > phi[9] else phi[9]
        u_mid_g = enc_gate * u_mid_next
        u_conf = enc_gate * min(1.0, 26.0 * u_lat_next)
        h_next[H_FAST + 1] = u_mid_g
        h_next[H_FAST + 2] = u_conf
        if u_mid_g > slow_max:
            slow_max = u_mid_g
        if u_conf > slow_max:
            slow_max = u_conf

        st.h = h_next
        st.slow_norm = slow_max

        # 3. 4-Pillar Isolated Monotone ReLU Conjunction Readout
        logit = _B_R2
        for m in range(R_DIM):
            acc = _B_R1[m]
            for i, w in _WR1_SP[m]:
                hv = h_next[i]
                if hv > 1e-6:
                    acc += w * hv
            if acc > 0.0:
                logit += _W_R2[m] * acc
        return _sigmoid(logit)

    @staticmethod
    def _step_swarm_bucket(
        active: OrderedDict[str, tuple[float, float]],
        item_key: str,
        enc_act: float,
        now: float,
        *,
        window_sec: float = 90.0,
        tau_sec: float = 90.0,
        min_distinct: int = 2,
        lvl_floor: float = 1.15,
        per_item_cap: float = 0.85,
    ) -> float:
        """Sliding-TTL per-item-capped concurrent swarm aggregator (zero solo cron detonation)."""
        stale = [k for k, (ts, _) in active.items() if now - ts > window_sec]
        for k in stale:
            active.pop(k, None)
        prev = active.get(item_key)
        if prev is not None:
            c_old = prev[1] * math.exp(-max(0.0, now - prev[0]) / tau_sec)
        else:
            c_old = 0.0
        c_new = min(per_item_cap, c_old + enc_act)
        active[item_key] = (now, c_new)
        active.move_to_end(item_key)
        while len(active) > 64:
            active.popitem(last=False)
        if len(active) < min_distinct:
            return 0.0
        lvl = 0.0
        for ts, c in active.values():
            lvl += c * math.exp(-max(0.0, now - ts) / tau_sec)
        if lvl >= lvl_floor:
            return min(0.45, 0.25 * (lvl - (lvl_floor - 0.50)))
        return 0.0

    def _update_enc_swarm_locked(self, key: str, st: _LineageState, phi: list[float]) -> float:
        """Sliding-TTL per-item-capped family, untrusted-origin, & concurrent-storm (>=5 fams) swarm."""
        enc_act = max(phi[7], phi[10])  # smooth enc_fast / enc_prod = min(1, 4*ren*ent)
        if enc_act < 0.25:
            return 0.0
        now = _boottime_now()
        if now - st.last_enc_ts > 60.0:
            st.enc_ticks = 1
        else:
            st.enc_ticks = min(1000, st.enc_ticks + 1)
        st.last_enc_ts = now

        family = st.family
        fam_entry = self._swarm_enc_by_family.get(family)
        if fam_entry is None:
            if len(self._swarm_enc_by_family) >= 64:
                self._swarm_enc_by_family.popitem(last=False)
            fam_entry = OrderedDict()
            self._swarm_enc_by_family[family] = fam_entry
        else:
            self._swarm_enc_by_family.move_to_end(family)
        bonus = self._step_swarm_bucket(
            fam_entry, key, enc_act, now, window_sec=90.0, tau_sec=90.0, min_distinct=2, lvl_floor=1.15, per_item_cap=0.85
        )

        # Untrusted-origin cross-family bucket applies ONLY when download/volatile/deleted > 0.5
        is_untrusted = max(phi[0], phi[1], phi[2]) > 0.5
        if is_untrusted:
            u_bonus = self._step_swarm_bucket(
                self._swarm_untrusted_enc, key, enc_act, now, window_sec=90.0, tau_sec=90.0, min_distinct=2, lvl_floor=1.15, per_item_cap=0.85
            )
            if u_bonus > bonus:
                bonus = u_bonus

        # Coordinated concurrent multi-family storm: >=5 distinct families within 60s.
        # Gate bonus so an innocent 1-tick clean-origin daemon (enc_ticks==1, phi[7]==0) is NEVER weaponized
        # during <=5-family storms, while >=6 concurrent encrypting families within 60s triggers storm containment!
        g_bonus = self._step_swarm_bucket(
            self._swarm_global_enc_fams,
            family,
            enc_act,
            now,
            window_sec=60.0,
            tau_sec=60.0,
            min_distinct=5,
            lvl_floor=2.20,
            per_item_cap=0.85,
        )
        if g_bonus > bonus and (
            st.enc_ticks >= 2
            or phi[7] > 0.0
            or is_untrusted
            or (len(self._swarm_global_enc_fams) >= 6 and enc_act >= 0.45)
        ):
            bonus = g_bonus
        return bonus

    def _update_conformal_pid(self, st: _LineageState, raw_prob: float, eff_score: float) -> None:
        """Safe anchor-bounded Conformal PID: quarantines threats & prevents floor collapse."""
        if self._frozen:
            return
        if max(raw_prob, eff_score) >= self._anchor_m1 - 0.03 or st.e_val > 1.25:
            self._quarantined_adapt += 1
            return
        # Called only under allow_adapt and is_benign_hint: allow gentle bounded
        # upward adaptation on elevated-normal verified benign ticks while keeping
        # q_m1 strictly within [anchor_m1 - MAX_PID_DOWNWARD_SHIFT, anchor_m1 + MAX_PID_UPWARD_SHIFT].
        if eff_score >= 0.14:
            err = eff_score - 0.14
            nxt_int = min(0.20, max(0.0, self._pid_integral * 0.98 + 0.02 * err))
            step = 0.004 * err + 0.008 * nxt_int
            lo = self._anchor_m1 - MAX_PID_DOWNWARD_SHIFT
            hi = self._anchor_m1 + MAX_PID_UPWARD_SHIFT
            nxt_q = max(lo, min(hi, self._q_m1 + step))
            if nxt_q < hi:
                self._pid_integral = nxt_int
            self._pid_prev_err = err
            self._q_m1 = nxt_q
            return
        self._pid_integral *= 0.95
        self._pid_prev_err = 0.0
        if self._q_m1 > self._anchor_m1:
            self._q_m1 = max(self._anchor_m1, self._q_m1 - 0.0005)

    def observe(
        self,
        lineage_id: str,
        features: Sequence[Any],
        dt_seconds: float,
        *,
        allow_adapt: bool = False,
        is_benign_hint: bool = False,
        obs_ts: float | None = None,
    ) -> TelemetryAssessment:
        """Evaluate one continuous-time process observation (thread-safe, O(1) bounded)."""
        xv, dt_f = sanitize_telemetry(features, dt_seconds)
        key = _canonical_lineage_id(lineage_id)
        with self._lock:
            st = self._get_or_create_lineage(key)
            if obs_ts is not None and math.isfinite(obs_ts):
                if st.last_obs_ts is not None:
                    if obs_ts <= st.last_obs_ts:
                        dt_f = 0.0
                    else:
                        dt_f = max(0.1, min(3600.0, float(obs_ts - st.last_obs_ts)))
                        st.last_obs_ts = float(obs_ts)
                else:
                    st.last_obs_ts = float(obs_ts)
            st.ticks_seen += 1
            self._total_ticks += 1

            if self._should_skip_quiescent(st, xv, dt_f, is_benign_hint=is_benign_hint):
                self._skipped_ticks += 1
                f_dec = math.exp(-dt_f / 120.0)
                s_dec_e = math.exp(-dt_f / 3600.0)
                h_cur = st.h
                h9_prev = h_cur[H_FAST + 9]
                for i in range(H_FAST):
                    h_cur[i] *= f_dec
                slow_max = 0.0
                for k in range(H_SLOW):
                    if k in (1, 2):
                        nv = 0.0
                    else:
                        nv = h_cur[H_FAST + k] * math.exp(-dt_f / _TAU_S[k])
                    h_cur[H_FAST + k] = nv
                    if nv > slow_max:
                        slow_max = nv
                lam_9 = math.exp(-dt_f / _TAU_S[9])
                lam_m = math.exp(-dt_f / _TAU_S[1])
                lam_u = math.exp(-dt_f / _TAU_S[2])
                bat_m = (_TAU_S[9] / (_TAU_S[1] - _TAU_S[9])) * (lam_m - lam_9)
                bat_u = (_TAU_S[9] / (_TAU_S[2] - _TAU_S[9])) * (lam_u - lam_9)
                st.u_mid = min(1.0, lam_m * st.u_mid + bat_m * h9_prev)
                st.u_lat = min(1.0, lam_u * st.u_lat + bat_u * h9_prev)
                st.slow_norm = slow_max
                st.ent_write_acc *= math.exp(-dt_f / 1800.0)
                st.e_val = max(1.0, 1.0 + (st.e_val - 1.0) * s_dec_e)
                snorm = max((abs(v) for v in h_cur), default=0.0)
                m2_thr = min(0.76, max(self._anchor_m2, self._q_m1 + 0.35))
                return TelemetryAssessment(
                    lineage_id=key,
                    score=round(st.last_score * f_dec, 5),
                    raw_prob=round(st.last_score * f_dec, 5),
                    recommended_level=0,
                    e_value=round(st.e_val, 4),
                    threshold_m1=round(self._q_m1, 5),
                    threshold_m2=round(m2_thr, 5),
                    skipped_quiescent=True,
                    state_norm=round(snorm, 5),
                    top_factors=(),
                )

            st.last_active_x = xv
            st.signed_drift = [0.0] * D_IN
            st.quiescent_streak = 0

            phi = _project_phi(xv)
            raw_prob = self._liquid_step(st, phi, dt_f)
            if dt_f > 0.0:
                ent_hi = max(0.0, (xv[13] - 0.93) / 0.07)
                drive = ent_hi * (1.0 + 10.0 * min(0.05, xv[12]))
                st.ent_write_acc = min(
                    1.0,
                    math.exp(-dt_f / 1800.0) * st.ent_write_acc + (1.0 - math.exp(-min(dt_f, 15.0) / 45.0)) * drive,
                )
            if st.ent_write_acc > 0.35:
                raw_prob = min(1.0, raw_prob + min(0.55, (st.ent_write_acc - 0.35) * 0.90))
            swarm_bonus = self._update_enc_swarm_locked(key, st, phi)
            if swarm_bonus > 0.0:
                raw_prob = min(1.0, raw_prob + swarm_bonus)

            gamma_dt = math.exp(-dt_f / 3600.0)
            if raw_prob > 0.20 and max(phi) >= 0.05:
                bet = 1.0 + 4.5 * (raw_prob - 0.20)
                st.e_val = min(
                    1000.0,
                    max(1.0, 1.0 + (st.e_val - 1.0) * gamma_dt * bet + (bet - 1.0) * 1.5),
                )
            else:
                st.e_val = max(1.0, 1.0 + (st.e_val - 1.0) * gamma_dt)
            e_boost = min(0.28, 0.08 * math.log(st.e_val))
            eff_score = min(1.0, raw_prob + e_boost) if raw_prob >= 0.21 else raw_prob

            if allow_adapt and is_benign_hint:
                self._update_conformal_pid(st, raw_prob, eff_score)

            st.last_score = eff_score
            if eff_score > st.peak_score:
                st.peak_score = eff_score
            self._sync_tier_locked(key, st)

            m1_thr = self._q_m1
            m2_thr = min(0.76, max(self._anchor_m2, m1_thr + 0.35))
            rec_level = 2 if eff_score >= m2_thr else (1 if eff_score >= m1_thr else 0)
            snorm = max((abs(v) for v in st.h), default=0.0)
            factors = _top_contributing_factors(xv, phi) if rec_level >= 1 else ()

            return TelemetryAssessment(
                lineage_id=key,
                score=round(eff_score, 5),
                raw_prob=round(raw_prob, 5),
                recommended_level=rec_level,
                e_value=round(st.e_val, 4),
                threshold_m1=round(m1_thr, 5),
                threshold_m2=round(m2_thr, 5),
                skipped_quiescent=False,
                state_norm=round(snorm, 5),
                top_factors=factors,
            )

    def checkpoint_state(self, state_dir: Path | None = None, sign_key: bytes | None = None) -> Path:
        """Atomically persist HMAC-authenticated calibration state (0600, O_NOFOLLOW)."""
        target_dir = Path(state_dir) if state_dir is not None else self.state_dir
        key = bytes(sign_key) if sign_key is not None else self._sign_key
        if target_dir is None or key is None:
            raise ValueError("state_dir and sign_key are required to checkpoint immune ML state")
        if target_dir.is_symlink():
            raise ValueError("Refusing symlinked immune ML directory")
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dir_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            dst = os.fstat(dir_fd)
            if dst.st_uid != os.getuid():
                raise ValueError("Immune ML directory not owned by caller")
            if stat.S_IMODE(dst.st_mode) != 0o700:
                os.fchmod(dir_fd, 0o700)
            with self._lock:
                payload = {
                    "anchor_m1": self._anchor_m1,
                    "anchor_m2": self._anchor_m2,
                    "q_m1": self._q_m1,
                    "pid_integral": self._pid_integral,
                    "pid_prev_err": self._pid_prev_err,
                    "frozen": self._frozen,
                    "quarantined_adapt": self._quarantined_adapt,
                    "anchor_sha256": self._anchor_sha256,
                }
                if self._hold_receipt is not None:
                    payload["hold_receipt"] = self._hold_receipt
                envelope = {
                    "version": CHECKPOINT_VERSION,
                    "state": payload,
                    "mac": _sign_payload(payload, key),
                }
            raw = _canonical_bytes(envelope) + b"\n"
            dest = target_dir / CHECKPOINT_NAME
            fd, tmp = tempfile.mkstemp(prefix=".mltmp-", dir=str(target_dir))
            fd_open = True
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(raw)
                written = 0
                while written < len(raw):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write saving immune ML checkpoint")
                    written += n
                os.fsync(fd)
                os.close(fd)
                fd_open = False
                os.replace(Path(tmp).name, CHECKPOINT_NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.fsync(dir_fd)
            except Exception:
                if fd_open:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                Path(tmp).unlink(missing_ok=True)
                raise
            return dest
        finally:
            os.close(dir_fd)

    def load_state(self, state_dir: Path | None = None, sign_key: bytes | None = None) -> bool:
        """Fail-closed atomic load of HMAC-authenticated calibration state."""
        target_dir = Path(state_dir) if state_dir is not None else self.state_dir
        key = bytes(sign_key) if sign_key is not None else self._sign_key
        if target_dir is None or key is None:
            raise ValueError("state_dir and sign_key are required to load immune ML state")
        dir_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            dst = os.fstat(dir_fd)
            if dst.st_uid != os.getuid() or (dst.st_mode & 0o077):
                raise ValueError("Unsafe immune ML checkpoint directory")
            fd = os.open(CHECKPOINT_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != os.getuid()
                or (st.st_mode & 0o077)
                or st.st_size > MAX_CHECKPOINT_BYTES
            ):
                raise ValueError("Unsafe immune ML checkpoint file")
            raw = os.pread(fd, MAX_CHECKPOINT_BYTES + 1, 0)
        finally:
            os.close(fd)
        try:
            obj = json.loads(raw.decode("ascii"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Malformed immune ML checkpoint JSON") from exc

        if (
            type(obj) is not dict
            or obj.keys() != {"version", "state", "mac"}
            or type(obj["version"]) is not int
            or obj["version"] != CHECKPOINT_VERSION
            or type(obj["state"]) is not dict
            or not _verify_payload(obj["state"], obj["mac"], key)
        ):
            raise ValueError("Immune ML checkpoint authentication failed")

        s = obj["state"]
        if frozenset(s) - {"hold_receipt"} != _EXPECTED_STATE_KEYS:
            raise ValueError("Immune ML checkpoint schema mismatch")
        receipt = s.get("hold_receipt")
        if "hold_receipt" in s and (s["frozen"] is not True or type(receipt) is not str
                                    or not re.fullmatch(r"[0-9a-f]{64}", receipt)):
            raise ValueError("Invalid signed hold receipt")
        if type(s["anchor_sha256"]) is not str or not hmac.compare_digest(s["anchor_sha256"], self._anchor_sha256):
            raise ValueError("Immune ML checkpoint anchor mismatch")

        a_m1 = _strict_finite_float(s["anchor_m1"], "anchor_m1", 0.20, 0.60)
        a_m2 = _strict_finite_float(s["anchor_m2"], "anchor_m2", a_m1 + 0.20, 0.90)
        if abs(a_m1 - self._anchor_m1) > 1e-9 or abs(a_m2 - self._anchor_m2) > 1e-9:
            raise ValueError("Immune ML checkpoint anchor values mismatch")
        lo = self._anchor_m1 - MAX_PID_DOWNWARD_SHIFT
        hi = self._anchor_m1 + MAX_PID_UPWARD_SHIFT
        q_m1 = _strict_finite_float(s["q_m1"], "q_m1", lo, hi)
        pid_int = _strict_finite_float(s["pid_integral"], "pid_integral", -0.20, 0.20)
        pid_prev = _strict_finite_float(s["pid_prev_err"], "pid_prev_err", -1.0, 1.0)
        if type(s["frozen"]) is not bool:
            raise ValueError("Immune ML checkpoint frozen field must be bool")
        frozen_v = s["frozen"]
        if type(s["quarantined_adapt"]) is not int or not (0 <= s["quarantined_adapt"] <= 10**9):
            raise ValueError("Immune ML checkpoint quarantined_adapt must be non-negative int")
        quar_v = s["quarantined_adapt"]

        with self._lock:
            self._q_m1 = q_m1
            self._pid_integral = pid_int
            self._pid_prev_err = pid_prev
            self._frozen = frozen_v
            self._hold_receipt = receipt
            self._quarantined_adapt = quar_v
        return True

    def telemetry_summary(self) -> dict[str, Any]:
        with self._lock:
            skip_pct = (100.0 * self._skipped_ticks / self._total_ticks) if self._total_ticks else 0.0
            return {
                "architecture": "delta_lif_uint8_4pillar_smooth_dual_stage_ncp_liquid_ct",
                "model_bytes": MODEL_INT8_BYTES,
                "nnz_weights": _NNZ_WEIGHTS,
                "active_lineages": len(self._lineages),
                "protected_lineages": len(self._hot_keys) + len(self._latch_keys),
                "max_lineages": self.max_lineages,
                "total_ticks": self._total_ticks,
                "skipped_ticks": self._skipped_ticks,
                "wakeup_skip_pct": round(skip_pct, 2),
                "threshold_m1": round(self._q_m1, 5),
                "anchor_m1": round(self._anchor_m1, 5),
                "frozen": self._frozen,
                "quarantined_adapt": self._quarantined_adapt,
                "anchor_sha256": self._anchor_sha256,
            }


class LiquidImmuneAdapter:
    """Thin benchmark/verification adapter wrapping production LiquidImmuneSentinel."""

    name = "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID"

    def __init__(self) -> None:
        self.sentinel = LiquidImmuneSentinel()
        self._proc_id = "p0"

    def reset(self, proc_id: str = "p0") -> None:
        self._proc_id = str(proc_id)
        self.sentinel.reset_lineage(self._proc_id)

    def freeze_baseline(self) -> None:
        self.sentinel.freeze_calibration()

    def rollback_baseline(self) -> None:
        self.sentinel.rollback_calibration()

    def step(
        self,
        x: Sequence[Any],
        dt: float,
        *,
        allow_adapt: bool = False,
        is_benign_hint: bool = False,
    ) -> dict[str, Any]:
        res = self.sentinel.observe(
            self._proc_id, x, dt, allow_adapt=allow_adapt, is_benign_hint=is_benign_hint
        )
        return {
            "score": res.score,
            "response_level": res.recommended_level,
            "skipped": res.skipped_quiescent,
            "e_value": res.e_value,
            "state_norm": res.state_norm,
            "top_factors": list(res.top_factors),
        }

    def op_profiles(self) -> tuple[Any, Any]:
        """Return Horowitz (2014) OpProfiles for benchmarking without importing research code."""
        from types import SimpleNamespace

        nnz = _NNZ_WEIGHTS
        active = SimpleNamespace(
            fp32_muls=H_FAST * 3 + H_SLOW * 4 + R_DIM + 16,
            fp32_adds=H_FAST * 3 + H_SLOW * 3 + R_DIM * 2 + 14,
            int8_muls=nnz,
            int8_adds=0,
            int32_adds=nnz,
            transcendentals=3 * H_FAST + 2 * H_SLOW + H_SLOW_DT + 2,
            weight_bytes_read=nnz * 2 + (H_FAST * 12) + (H_SLOW * 16) + (R_DIM * 8),
            model_working_set_bytes=MODEL_INT8_BYTES + 256,
        )
        skip = SimpleNamespace(
            fp32_muls=D_IN + H_DIM,
            fp32_adds=D_IN * 2,
            int8_muls=0,
            int8_adds=0,
            int32_adds=0,
            transcendentals=2,
            weight_bytes_read=0,
            model_working_set_bytes=MODEL_INT8_BYTES + 256,
        )

        def _energy(p: Any) -> float:
            comp = (
                p.fp32_muls * 3.7 + p.fp32_adds * 0.9
                + p.int8_muls * 0.2 + p.int8_adds * 0.03
                + p.int32_adds * 0.1 + p.transcendentals * 12.0
            )
            words = max(0, (p.weight_bytes_read + 3) // 4)
            lines = max(1, (words + 7) // 8) if words > 0 else 0
            per_line = 5.0 if p.model_working_set_bytes <= 32768 else 640.0
            return comp + lines * per_line

        active.energy_pj = lambda: _energy(active)
        skip.energy_pj = lambda: _energy(skip)
        return active, skip
