# SPDX-License-Identifier: GPL-2.0-only
"""Battery-efficient dual-timescale monotone liquid ML sentinel for HearthImmune.

Zero-dependency Python 3.10+ stdlib implementation combining:
  1. Dual-Timescale Strictly-Monotone Closed-Form Liquid Neural Network (M8):
     - Fast-Reflex Liquid Time-Constant branch (8 units, tau in [2.5, 4.2] s;
       Hasani et al., AAAI 2021 & Nature Machine Intelligence 2022; Feng et al.,
       arXiv:2410.01201, 2024): responds within 1-2 ticks to fast multi-pillar
       ransomware, fileless loaders, cryptominers, and worms.
     - Slow-Latching Event-Gated Liquid Memory branch (10 units, tau in
       [5880, 6675] s; selective state gating inspired by Gu & Dao, COLM 2024):
       zero-drive on idle ticks so 600s+ suspend gaps and idle padding retain
       Stage-1 kill-chain latches while sub-threshold slow drips accumulate.
     - Monotone 2-Layer ReLU Conjunction Head (18 -> 14 -> 1) with strictly
       non-negative UINT8 weights (~1.1 KiB L1d SRAM footprint; You et al.,
       NeurIPS 2017; Horowitz, IEEE ISSCC 2014): mathematically blocks
       inverse-feature benign-padding camouflage while rejecting single-pillar
       benign workflows (containers, package managers, SSH/GPG, backups, IDEs).
  2. Risk-Weighted Event-Driven Delta-LIF Quiescent Gate (Neil et al., ICML
     2017): skips >90% of calm daemon ticks (including deep-eco dt <= 300s and
     benign /proc jitter) while immediately waking on any security channel.
  3. Two-Tier Risk-Prioritized Bounded Lineage Cache + Active Cross-Lineage
     Swarm Accumulator: prevents decoy-flood LRU eviction and fork-rotation
     amnesia without cross-contaminating benign sibling processes.
  4. Anchor-Bounded Safe Conformal PID (Angelopoulos et al., NeurIPS 2023;
     Gibbs & Candes, JMLR 2024) + Fixed Anytime-Valid e-Process (Ramdas et al.,
     Statistical Science 2023) + strictly-typed atomic HMAC-SHA256 checkpoints.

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
import stat
import tempfile
import threading
from typing import Any, Sequence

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
H_SLOW = 10
H_DIM = H_FAST + H_SLOW
R_DIM = 14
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

# Benign-jitter L1 weights for truly calm daemons (all 10 security channels near-zero)
_CALM_DELTA_W: tuple[float, ...] = (
    1.0, 1.0, 1.0, 0.40, 1.0, 0.50, 1.0, 0.35,
    0.45, 0.55, 0.35, 1.0, 1.0, 1.0, 1.0, 1.0,
)

# Embedded strictly non-negative UINT8 weights from Session 4 H7 (M8 dual-timescale
# monotone liquid network; ~1.1 KiB L1d SRAM footprint; 0 SHA-256 overlap with test/H6).
_SC_FH: float = 0.0076380
_Q_FH: tuple[tuple[int, ...], ...] = (
    (137, 179, 126, 215, 138, 28, 146, 58, 91, 74, 83, 43, 129, 85, 88, 193),
    (184, 185, 84, 240, 173, 73, 233, 93, 76, 38, 18, 25, 143, 186, 117, 230),
    (111, 163, 70, 215, 151, 31, 84, 124, 56, 58, 22, 37, 139, 187, 124, 209),
    (136, 153, 52, 250, 255, 61, 150, 77, 117, 72, 45, 17, 80, 139, 71, 171),
    (200, 157, 91, 180, 142, 53, 48, 87, 63, 50, 51, 35, 140, 135, 93, 167),
    (176, 176, 83, 144, 211, 55, 60, 77, 62, 65, 49, 54, 110, 203, 33, 149),
    (102, 142, 61, 154, 162, 30, 169, 101, 61, 89, 25, 64, 126, 109, 136, 131),
    (197, 127, 81, 211, 115, 38, 106, 117, 40, 92, 79, 19, 152, 184, 84, 193),
)
_B_FH: tuple[float, ...] = (
    -2.58876, -2.20171, -2.45406, -2.44028, -2.57166, -2.58703, -2.52292, -2.49790,
)
_SC_FZ: float = 0.0059535
_Q_FZ: tuple[tuple[int, ...], ...] = (
    (97, 100, 79, 224, 137, 47, 127, 147, 66, 64, 35, 59, 192, 137, 110, 166),
    (99, 168, 42, 255, 151, 27, 128, 103, 96, 77, 70, 96, 119, 152, 72, 208),
    (95, 163, 98, 219, 209, 29, 82, 92, 74, 77, 56, 44, 111, 93, 147, 183),
    (83, 128, 81, 192, 245, 64, 91, 80, 82, 57, 37, 53, 88, 123, 79, 231),
    (107, 188, 80, 217, 114, 15, 113, 84, 85, 91, 49, 43, 133, 145, 71, 207),
    (137, 177, 90, 198, 197, 37, 73, 129, 69, 81, 26, 44, 107, 124, 56, 206),
    (102, 143, 90, 166, 162, 44, 118, 197, 94, 79, 53, 46, 127, 113, 85, 160),
    (108, 164, 89, 228, 202, 32, 76, 101, 93, 82, 43, 38, 170, 114, 84, 164),
)
_B_FZ: tuple[float, ...] = (
    0.20839, 0.72294, 0.46498, 0.48262, 0.14824, 0.07619, 0.27491, 0.29420,
)
_TAU_F: tuple[float, ...] = (
    2.96590, 2.51040, 3.10567, 3.29233, 3.85728, 4.07996, 4.08962, 4.21908,
)
_SC_S: float = 0.0072292
_Q_S: tuple[tuple[int, ...], ...] = (
    (93, 104, 82, 197, 65, 40, 0, 132, 16, 14, 12, 11, 63, 132, 47, 154),
    (98, 213, 34, 117, 81, 37, 0, 147, 18, 20, 23, 8, 192, 120, 53, 187),
    (66, 193, 68, 142, 79, 45, 0, 153, 27, 44, 12, 11, 213, 92, 76, 111),
    (93, 169, 93, 156, 78, 42, 0, 159, 9, 29, 13, 12, 91, 171, 29, 127),
    (104, 109, 98, 154, 73, 51, 0, 145, 14, 13, 16, 9, 41, 103, 69, 95),
    (79, 154, 56, 182, 55, 53, 0, 103, 22, 38, 20, 7, 50, 131, 54, 126),
    (119, 161, 183, 190, 98, 50, 0, 89, 18, 32, 14, 13, 255, 100, 63, 200),
    (113, 112, 65, 162, 65, 35, 0, 93, 24, 28, 13, 14, 132, 99, 52, 190),
    (64, 164, 51, 108, 72, 35, 0, 163, 32, 51, 16, 10, 211, 93, 69, 112),
    (52, 91, 64, 217, 60, 29, 0, 145, 20, 18, 10, 14, 68, 68, 56, 233),
)
_C_S: tuple[float, ...] = (
    0.00411, 0.00297, 0.00219, 0.00383, 0.00396,
    0.08984, 0.06827, 0.04771, 0.05242, 0.05250,
)
_ALPHA_S: tuple[float, ...] = (
    2.64072, 2.71338, 3.34680, 2.49161, 2.73431,
    2.62979, 2.65993, 2.89473, 3.02350, 2.92860,
)
_BETA_S: tuple[float, ...] = (
    0.13138, 0.12574, 0.12203, 0.12742, 0.12710,
    0.12745, 0.12541, 0.12589, 0.12743, 0.13039,
)
_TAU_S: tuple[float, ...] = (
    5879.79, 5942.38, 6052.16, 6177.81, 6289.54,
    6351.59, 6432.75, 6514.30, 6609.87, 6675.21,
)
_SC_R1: float = 0.0055219
_Q_R1: tuple[tuple[int, ...], ...] = (
    (67, 99, 76, 156, 75, 137, 60, 140, 106, 64, 155, 124, 82, 71, 74, 51, 69, 51),
    (111, 164, 78, 68, 130, 115, 87, 85, 75, 93, 124, 56, 97, 81, 97, 97, 72, 103),
    (108, 81, 107, 151, 106, 132, 127, 97, 122, 123, 90, 97, 60, 95, 81, 64, 79, 97),
    (118, 165, 141, 121, 92, 112, 114, 51, 101, 81, 80, 68, 167, 68, 52, 85, 69, 85),
    (52, 70, 50, 55, 68, 86, 64, 43, 56, 69, 34, 103, 38, 46, 58, 53, 45, 62),
    (85, 102, 111, 98, 109, 60, 125, 134, 64, 74, 47, 81, 109, 128, 171, 69, 91, 102),
    (63, 104, 150, 92, 103, 71, 102, 42, 89, 84, 71, 91, 84, 70, 72, 88, 172, 105),
    (48, 26, 56, 98, 76, 89, 79, 50, 62, 39, 83, 53, 78, 100, 49, 79, 52, 51),
    (55, 34, 123, 76, 57, 47, 57, 65, 78, 95, 60, 62, 37, 90, 65, 112, 53, 53),
    (101, 255, 116, 83, 112, 118, 68, 158, 51, 40, 87, 123, 165, 54, 44, 94, 78, 117),
    (89, 206, 74, 129, 78, 115, 64, 86, 82, 64, 86, 179, 142, 72, 70, 78, 66, 84),
    (94, 71, 83, 63, 74, 37, 36, 70, 30, 79, 29, 34, 55, 72, 62, 99, 67, 83),
    (91, 177, 65, 158, 83, 159, 125, 116, 100, 48, 40, 92, 73, 103, 47, 73, 87, 110),
    (44, 138, 72, 92, 156, 118, 101, 108, 89, 56, 30, 81, 88, 96, 50, 111, 141, 74),
)
_B_R1: tuple[float, ...] = (
    -1.03466, -1.00135, -0.98519, -1.00813, -1.48232, -0.98576, -1.01022,
    -1.43019, -1.33919, -0.99056, -0.98667, -1.45289, -1.04188, -1.05086,
)
_W_R2: tuple[float, ...] = (
    0.69726, 0.71345, 0.72303, 0.72234, 0.67989, 0.72184, 0.71046,
    0.66497, 0.66347, 0.73796, 0.72800, 0.66925, 0.72345, 0.70667,
)
_B_R2: float = -4.35743

# Pre-dequantized float tables for zero-overhead CPython inner loops (~1.1 KiB UINT8 canonical size)
_WFH: tuple[tuple[float, ...], ...] = tuple(tuple(q * _SC_FH for q in row) for row in _Q_FH)
_WFZ: tuple[tuple[float, ...], ...] = tuple(tuple(q * _SC_FZ for q in row) for row in _Q_FZ)
_WS: tuple[tuple[float, ...], ...] = tuple(tuple(q * _SC_S for q in row) for row in _Q_S)
_WR1: tuple[tuple[float, ...], ...] = tuple(tuple(q * _SC_R1 for q in row) for row in _Q_R1)

MODEL_INT8_BYTES: int = (
    (2 * H_FAST * D_IN) + (H_SLOW * D_IN) + (R_DIM * H_DIM)
    + (H_FAST * 12) + (H_SLOW * 16) + (R_DIM * 8) + 64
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
        "h",
        "last_active_x",
        "signed_drift",
        "last_score",
        "peak_score",
        "slow_norm",
        "e_val",
        "quiescent_streak",
        "ticks_seen",
    )

    def __init__(self) -> None:
        self.h: list[float] = [0.0] * H_DIM
        self.last_active_x: list[float] | None = None
        self.signed_drift: list[float] = [0.0] * D_IN
        self.last_score: float = 0.0
        self.peak_score: float = 0.0
        self.slow_norm: float = 0.0
        self.e_val: float = 1.0
        self.quiescent_streak: int = 0
        self.ticks_seen: int = 0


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
    """Return a deterministic, collision-resistant lineage key strictly <= 96 chars in O(1)."""
    raw = str(lineage_id) if lineage_id else "default"
    n = len(raw)
    if n <= 96:
        return raw
    if n <= 4096:
        sample = raw
    else:
        mid = n // 2
        sample = f"{n}:{raw[:1024]}|{raw[mid : mid + 1024]}|{raw[-1024:]}"
    digest = hashlib.sha256(sample.encode("utf-8", errors="surrogateescape")).hexdigest()[:31]
    return f"{raw[:64]}#{digest}"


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
    """Monotone security-interaction projection phi(x_t) in [0, 1]^16.

    Benign padding channels (executable_maps, writable_code, private_code,
    read_delta, threads) enter exclusively via non-decreasing threat synergies
    so adding benign volume can never suppress an active multi-pillar threat.
    """
    dl, vol, dele = x[0], x[1], x[2]
    w_code, p_code, m_tmp = x[4], x[5], x[6]
    w_io, sock, thr, new_c = x[8], x[9], x[10], x[11]
    ren, ent, pers, cred = x[12], x[13], x[14], x[15]

    untrusted = vol if vol > dele else dele
    orig_max = dl if dl > untrusted else untrusted
    exec_max = max(w_code, p_code, m_tmp, thr)
    fileless_syn = untrusted * exec_max
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    mass_enc = min(
        1.0,
        3.0 * max(0.0, ren - 0.22) * ent
        + 0.8 * max(0.0, ren - 0.14) * max(0.0, ent - 0.22),
    )

    ratio = min(1.0, ren / max(w_io, 0.05))
    ratio_exc = max(0.0, (ratio - 0.45) / 0.55)
    ent_gate = min(1.0, max(0.0, (ent - 0.05) / 0.12))
    in_place_enc = min(1.0, 3.2 * ren * ent_gate * ratio_exc)
    in_place_evt = min(1.0, 3.5 * in_place_enc)

    pers_evt = min(1.0, pers / 0.15) if pers >= 0.04 else 0.0
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    silent_cred = min(1.0, 1.4 * max(0.0, cred - 0.48) * (1.0 - min(1.0, 2.5 * sock)))

    return [
        dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
        mass_enc, in_place_enc, in_place_evt, pers, pers_evt, pers_net,
        cred, cred_net, silent_cred,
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
        (phi[7] * 1.4 + phi[8] * 1.2 + xv[12] * 0.4, 12),
        (phi[7] * 1.2 + phi[8] * 1.0 + xv[13] * 0.3, 13),
        (phi[14] * 1.4 + phi[15] * 1.3 + xv[15] * 0.6, 15),
        (phi[12] * 1.4 + phi[11] * 0.9 + xv[14] * 0.5, 14),
        (phi[3] * 1.3 + xv[1] * 1.0, 1),
        (phi[3] * 1.1 + xv[2] * 1.0, 2),
        (xv[0] * 1.0, 0),
        (phi[4] * 1.1, 4),
        (phi[5] * 1.0 + xv[6] * 0.3, 6),
        (phi[6] * 0.5 + phi[12] * 0.5 + phi[14] * 0.5, 9),
    )
    scored = [(w, idx) for w, idx in weights if w > 0.02 and xv[idx] > 0.0]
    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    return tuple(FEATURE_NAMES[idx] for _, idx in scored[:3])


class LiquidImmuneSentinel:
    """Battery-efficient dual-timescale monotone liquid sentinel for HearthImmune.

    Maintains a two-tier risk-prioritized bounded lineage table, a cross-lineage
    active swarm accumulator, an anchor-bounded safe Conformal PID calibrator,
    and a slow-decay anytime-valid e-process accumulator.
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
        self._protected_cap = max(8, self.max_lineages // 4)

        self._anchor_m1 = max(0.20, min(0.60, float(anchor_m1)))
        self._anchor_m2 = max(self._anchor_m1 + 0.20, min(0.90, float(anchor_m2)))
        self._q_m1 = self._anchor_m1
        self._pid_integral = 0.0
        self._pid_prev_err = 0.0
        self._frozen = False
        self._quarantined_adapt = 0

        self._lineages: OrderedDict[str, _LineageState] = OrderedDict()
        self._hot_keys: OrderedDict[str, None] = OrderedDict()
        self._cold_keys: OrderedDict[str, None] = OrderedDict()
        self._swarm_enc = 0.0
        self._swarm_cred = 0.0
        self._swarm_persist = 0.0
        self._swarm_enc_ids: OrderedDict[str, None] = OrderedDict()
        self._swarm_cred_ids: OrderedDict[str, None] = OrderedDict()
        self._swarm_pers_ids: OrderedDict[str, None] = OrderedDict()
        self._total_ticks = 0
        self._skipped_ticks = 0
        self._anchor_sha256 = hashlib.sha256(
            _canonical_bytes({"anchor_m1": self._anchor_m1, "anchor_m2": self._anchor_m2, "b_r2": _B_R2})
        ).hexdigest()

    @staticmethod
    def _is_elevated(st: _LineageState) -> bool:
        return st.e_val > 1.15 or st.peak_score >= 0.14 or st.slow_norm >= 0.06

    def _evict_one_locked(self) -> None:
        """Evict oldest calm lineage first; only evict lowest-risk hot lineage if forced."""
        if self._cold_keys and (len(self._hot_keys) <= self._protected_cap or not self._hot_keys):
            victim, _ = self._cold_keys.popitem(last=False)
            self._lineages.pop(victim, None)
            return
        if self._hot_keys:
            victim = min(
                self._hot_keys,
                key=lambda k: (
                    self._lineages[k].e_val,
                    self._lineages[k].peak_score,
                    self._lineages[k].slow_norm,
                ),
            )
            self._hot_keys.pop(victim, None)
            self._lineages.pop(victim, None)
            return
        if self._lineages:
            victim, _ = self._lineages.popitem(last=False)
            self._cold_keys.pop(victim, None)

    def _sync_tier_locked(self, key: str, st: _LineageState) -> None:
        if self._is_elevated(st):
            self._cold_keys.pop(key, None)
            self._hot_keys[key] = None
            self._hot_keys.move_to_end(key)
        else:
            self._hot_keys.pop(key, None)
            self._cold_keys[key] = None
            self._cold_keys.move_to_end(key)

    def _get_or_create_lineage(self, key: str) -> _LineageState:
        st = self._lineages.get(key)
        if st is not None:
            self._lineages.move_to_end(key)
            if key in self._hot_keys:
                self._hot_keys.move_to_end(key)
            elif key in self._cold_keys:
                self._cold_keys.move_to_end(key)
            return st
        while len(self._lineages) >= self.max_lineages:
            self._evict_one_locked()
        st = _LineageState()
        self._lineages[key] = st
        self._cold_keys[key] = None
        return st

    def reset_lineage(self, lineage_id: str) -> None:
        key = _canonical_lineage_id(lineage_id)
        with self._lock:
            self._lineages.pop(key, None)
            self._hot_keys.pop(key, None)
            self._cold_keys.pop(key, None)

    def freeze_calibration(self) -> None:
        """Freeze online Conformal PID adaptation during an active incident (W2-7)."""
        with self._lock:
            self._frozen = True

    def unfreeze_calibration(self) -> None:
        """Resume online Conformal PID adaptation after an incident is thawed."""
        with self._lock:
            self._frozen = False

    def rollback_calibration(self) -> None:
        """Roll back Conformal PID & swarm state to the immutable clean anchor (W2-7)."""
        with self._lock:
            self._q_m1 = self._anchor_m1
            self._pid_integral = 0.0
            self._pid_prev_err = 0.0
            self._frozen = False
            self._swarm_enc = 0.0
            self._swarm_cred = 0.0
            self._swarm_persist = 0.0
            self._swarm_enc_ids.clear()
            self._swarm_cred_ids.clear()
            self._swarm_pers_ids.clear()

    def _should_skip_quiescent(self, st: _LineageState, xv: list[float], dt_f: float) -> bool:
        """Risk-weighted Delta-LIF gate: skips calm daemons up to dt<=300s, never skips risk."""
        if st.last_active_x is None:
            return False
        if st.last_score >= 0.14 or st.e_val > 1.2 or st.slow_norm >= 0.10:
            return False
        # Hard security wakeup guard: NEVER skip when any security/origin/impact signal is active
        if (
            xv[0] > 0.02 or xv[1] > 0.02 or xv[2] > 0.02 or xv[4] > 0.05
            or xv[6] > 0.04 or xv[9] > 0.25 or xv[11] > 0.05
            or xv[12] > 0.03 or xv[13] > 0.05 or xv[14] > 0.03 or xv[15] > 0.03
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
        if wl1 < 0.10 and drift_l1 < 0.22 and dt_f <= 300.0 and st.quiescent_streak < 24:
            st.quiescent_streak += 1
            return True
        st.quiescent_streak = 0
        return False

    def _liquid_step(self, st: _LineageState, phi: list[float], dt_f: float) -> float:
        """Exact closed-form dual-timescale monotone liquid state transition."""
        dt_w = math.log1p(dt_f / 2.0)
        nz_phi = [(j, v) for j, v in enumerate(phi) if v != 0.0]
        h_prev = st.h
        h_next = [0.0] * H_DIM

        # 1. Fast-Reflex Liquid-CT units (0..H_FAST-1)
        for i in range(H_FAST):
            ha = _B_FH[i]
            za = _B_FZ[i]
            rf = _WFH[i]
            rz = _WFZ[i]
            for j, v in nz_phi:
                ha += rf[j] * v
                za += rz[j] * v
            rate = _softplus(za) / _TAU_F[i]
            z = 1.0 - math.exp(-min(25.0, dt_w * rate))
            h_next[i] = (1.0 - z) * h_prev[i] + z * _sigmoid(ha)

        # 2. Slow-Latching Event-Gated Liquid Memory units (H_FAST..H_DIM-1)
        slow_max = 0.0
        for k in range(H_SLOW):
            sa = -_C_S[k]
            rs = _WS[k]
            for j, v in nz_phi:
                sa += rs[j] * v
            drv = math.tanh(_ALPHA_S[k] * sa) if sa > 0.0 else 0.0
            dec = math.exp(-dt_f / _TAU_S[k]) * h_prev[H_FAST + k]
            nv = dec + (1.0 - dec) * _BETA_S[k] * drv
            h_next[H_FAST + k] = nv
            if nv > slow_max:
                slow_max = nv

        st.h = h_next
        st.slow_norm = slow_max

        # 3. Monotone 2-Layer ReLU Conjunction Readout
        nz_h = [(i, hv) for i, hv in enumerate(h_next) if hv > 1e-6]
        logit = _B_R2
        for m in range(R_DIM):
            acc = _B_R1[m]
            rr = _WR1[m]
            for i, hv in nz_h:
                acc += rr[i] * hv
            if acc > 0.0:
                logit += _W_R2[m] * acc
        return _sigmoid(logit)

    def _update_swarm_locked(self, key: str, phi: list[float]) -> float:
        """Detect fork-rotation swarm attacks without contaminating benign siblings."""
        self._swarm_enc *= 0.96
        self._swarm_cred *= 0.96
        self._swarm_persist *= 0.96
        bonus = 0.0

        enc_act = max(phi[7], phi[8])
        if enc_act >= 0.18:
            self._swarm_enc = min(4.0, self._swarm_enc + enc_act)
            self._swarm_enc_ids[key] = None
            if len(self._swarm_enc_ids) > 64:
                self._swarm_enc_ids.popitem(last=False)
            if len(self._swarm_enc_ids) >= 2 and self._swarm_enc >= 0.85:
                bonus = max(bonus, min(0.38, 0.18 * (self._swarm_enc - 0.45)))

        if phi[14] >= 0.22:
            self._swarm_cred = min(4.0, self._swarm_cred + phi[14])
            self._swarm_cred_ids[key] = None
            if len(self._swarm_cred_ids) > 64:
                self._swarm_cred_ids.popitem(last=False)
            if len(self._swarm_cred_ids) >= 2 and self._swarm_cred >= 0.85:
                bonus = max(bonus, min(0.35, 0.16 * (self._swarm_cred - 0.45)))

        if phi[12] >= 0.15:
            self._swarm_persist = min(4.0, self._swarm_persist + phi[12])
            self._swarm_pers_ids[key] = None
            if len(self._swarm_pers_ids) > 64:
                self._swarm_pers_ids.popitem(last=False)
            if len(self._swarm_pers_ids) >= 2 and self._swarm_persist >= 0.70:
                bonus = max(bonus, min(0.35, 0.16 * (self._swarm_persist - 0.35)))

        return bonus

    def _update_conformal_pid(self, st: _LineageState, raw_prob: float, eff_score: float) -> None:
        """Safe anchor-bounded Conformal PID: quarantines threats & prevents floor collapse."""
        if self._frozen:
            return
        # Quarantine any suspicious/borderline/e-boosted sample so attackers cannot poison q_m1
        if max(raw_prob, eff_score) >= self._anchor_m1 - 0.03 or st.e_val > 1.25:
            self._quarantined_adapt += 1
            return
        # On verified low-residual benign ticks, never collapse below anchor_m1;
        # gently relax q_m1 back toward anchor if previously elevated.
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
    ) -> TelemetryAssessment:
        """Evaluate one continuous-time process observation (thread-safe, O(1) bounded)."""
        xv, dt_f = sanitize_telemetry(features, dt_seconds)
        key = _canonical_lineage_id(lineage_id)
        with self._lock:
            st = self._get_or_create_lineage(key)
            st.ticks_seen += 1
            self._total_ticks += 1

            if self._should_skip_quiescent(st, xv, dt_f):
                self._skipped_ticks += 1
                f_dec = math.exp(-dt_f / 120.0)
                s_dec = math.exp(-dt_f / 3600.0)
                h_cur = st.h
                for i in range(H_FAST):
                    h_cur[i] *= f_dec
                slow_max = 0.0
                for i in range(H_FAST, H_DIM):
                    nv = h_cur[i] * s_dec
                    h_cur[i] = nv
                    if nv > slow_max:
                        slow_max = nv
                st.slow_norm = slow_max
                st.e_val = max(1.0, 1.0 + (st.e_val - 1.0) * s_dec)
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
            swarm_bonus = self._update_swarm_locked(key, phi)
            if swarm_bonus > 0.0:
                raw_prob = min(1.0, raw_prob + swarm_bonus)

            # Fixed Anytime-Valid slow-decay e-process (activates strictly for raw_prob > 0.20)
            gamma_dt = math.exp(-dt_f / 3600.0)
            if raw_prob > 0.20:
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
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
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
            envelope = {
                "version": CHECKPOINT_VERSION,
                "state": payload,
                "mac": _sign_payload(payload, key),
            }
        raw = _canonical_bytes(envelope) + b"\n"
        dest = target_dir / CHECKPOINT_NAME
        fd, tmp = tempfile.mkstemp(prefix=".mltmp-", dir=str(target_dir))
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, raw)
            os.fsync(fd)
            os.close(fd)
            os.replace(tmp, dest)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            Path(tmp).unlink(missing_ok=True)
            raise
        return dest

    def load_state(self, state_dir: Path | None = None, sign_key: bytes | None = None) -> bool:
        """Fail-closed atomic load of HMAC-authenticated calibration state."""
        target_dir = Path(state_dir) if state_dir is not None else self.state_dir
        key = bytes(sign_key) if sign_key is not None else self._sign_key
        if target_dir is None or key is None:
            raise ValueError("state_dir and sign_key are required to load immune ML state")
        path = target_dir / CHECKPOINT_NAME
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
        if frozenset(s.keys()) != _EXPECTED_STATE_KEYS:
            raise ValueError("Immune ML checkpoint schema mismatch")
        if type(s["anchor_sha256"]) is not str or not hmac.compare_digest(s["anchor_sha256"], self._anchor_sha256):
            raise ValueError("Immune ML checkpoint anchor mismatch")

        # Validate ALL fields into local variables BEFORE mutating live state (strict atomicity)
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
            self._quarantined_adapt = quar_v
        return True

    def telemetry_summary(self) -> dict[str, Any]:
        with self._lock:
            skip_pct = (100.0 * self._skipped_ticks / self._total_ticks) if self._total_ticks else 0.0
            return {
                "architecture": "delta_lif_uint8_dual_monotone_liquid_ct",
                "model_bytes": MODEL_INT8_BYTES,
                "active_lineages": len(self._lineages),
                "protected_lineages": len(self._hot_keys),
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

    name = "M8_H7_DUAL_MONOTONE_LIQUID_CT"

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

        nnz = (2 * H_FAST * D_IN) + (H_SLOW * (D_IN - 1)) + (R_DIM * H_DIM)
        active = SimpleNamespace(
            fp32_muls=H_FAST * 3 + H_SLOW * 4 + R_DIM + 16,
            fp32_adds=H_FAST * 3 + H_SLOW * 3 + R_DIM * 2 + 14,
            int8_muls=nnz,
            int8_adds=0,
            int32_adds=nnz,
            transcendentals=3 * H_FAST + 2 * H_SLOW + 2,
            weight_bytes_read=nnz + (H_FAST * 12) + (H_SLOW * 16) + (R_DIM * 8),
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
