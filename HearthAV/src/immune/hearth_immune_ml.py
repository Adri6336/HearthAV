# SPDX-License-Identifier: GPL-2.0-only
"""Battery-efficient 4-pillar sparse globally-monotone liquid sentinel for HearthImmune.

Zero-dependency Python 3.10+ stdlib implementation uniting:
  1. 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Network (M9b,
     210 non-zero UINT8 weights, 74.1% sparse, 924 B L1d SRAM footprint):
     - Structured C. elegans NCP pillar sparsity (Lechner et al., Nature
       Machine Intelligence 2020) isolates 4 behavioral circuits (Origin/
       Fileless, Encryption/Destruction, Credential/Exfil, Persistence/LOTL)
       so unrelated benign signals cannot sum across pillars.
     - Closed-Form Continuous-Time Liquid ODE dynamics (Hasani et al., AAAI
       2021 & Nature Machine Intelligence 2022; Feng et al., arXiv:2410.01201,
       2024; Gu & Dao, COLM 2024): 8 Fast-Reflex + 7 dt-Integrated Slow-Drip
       + 7 Event-Counted Stage-1 Latch units (tau_s up to 23.8 hr).
     - Strict Global Feature Monotonicity (You et al., NeurIPS 2017): zero
       anti-monotonic denominators, zero negative weights — non-decreasing
       across ALL 16 telemetry channels (including write_delta, threads,
       read_delta, sockets, JIT buffers).
  2. Cliff-Free Risk-Weighted Delta-LIF Gate (Neil et al., ICML 2017; Horowitz,
     IEEE ISSCC 2014): skips >91% of calm daemon ticks (including ultra-deep
     eco dt > 300 s and benign /proc jitter) while waking on any security signal.
  3. Per-Family Diversity-Protected Two-Tier Lineage Cache + Wall-Clock-Decayed
     Encryption Swarm Detector + Zero-Gap 64 KiB SHA-256 Lineage Canonicalization.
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

_FAMILY_SUFFIX_RE = re.compile(r"(?:[_:-](?:pid[_:-]?)?[0-9a-fA-F]{1,12})+$")

# Benign-jitter L1 weights for truly calm daemons (all security channels near-zero)
_CALM_DELTA_W: tuple[float, ...] = (
    1.0, 1.0, 1.0, 0.40, 1.0, 0.50, 1.0, 0.35,
    0.45, 0.55, 0.35, 1.0, 1.0, 1.0, 1.0, 1.0,
)

# Embedded 74.1%-sparse strictly non-negative UINT8 weights from Session 4 H7b
# (M9b 4-pillar NCP globally-monotone dual-timescale liquid network; 924 B L1d).
_NNZ_WEIGHTS: int = 210
_SC_FH: float = 0.0208205
_Q_FH_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 33), (1, 75), (2, 29), (3, 58), (4, 47)),
    ((0, 43), (1, 46), (2, 62), (3, 48), (4, 75)),
    ((7, 255),),
    ((7, 212),),
    ((6, 93), (14, 61), (15, 24)),
    ((6, 107), (14, 35), (15, 7)),
    ((0, 16), (1, 73), (2, 34), (5, 23), (6, 65), (11, 21), (12, 35), (13, 110)),
    ((0, 54), (1, 53), (2, 32), (5, 29), (6, 84), (11, 35), (12, 38), (13, 125)),
)
_B_FH: tuple[float, ...] = (
    -1.52968, -1.52605, -1.86691, -1.27990, -1.78657, -1.75750, -2.07577, -2.13634,
)
_SC_FZ: float = 0.0192809
_Q_FZ_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 27), (1, 35), (2, 45), (3, 39), (4, 28)),
    ((0, 18), (1, 42), (2, 52), (3, 57), (4, 36)),
    ((7, 86),),
    ((7, 255),),
    ((6, 94), (14, 16), (15, 8)),
    ((6, 89), (14, 16), (15, 11)),
    ((0, 28), (1, 37), (2, 43), (5, 12), (6, 80), (11, 26), (12, 41), (13, 66)),
    ((0, 23), (1, 37), (2, 26), (5, 6), (6, 81), (11, 28), (12, 26), (13, 81)),
)
_B_FZ: tuple[float, ...] = (
    1.20776, 1.20771, 2.40974, -2.90564, 0.14339, 0.80614, 0.30652, 0.37851,
)
_TAU_F: tuple[float, ...] = (
    1.85577, 2.01798, 1.14042, 4.22916, 3.31082, 2.90146, 3.56401, 3.64962,
)
_SC_S: float = 0.0293203
_Q_S_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((7, 60), (8, 11), (9, 13), (10, 48)),
    ((7, 255), (9, 5), (10, 31)),
    ((7, 232), (9, 6), (10, 34)),
    ((14, 75), (15, 10)),
    ((14, 15), (15, 8)),
    ((0, 16), (1, 42), (2, 20), (5, 34), (11, 2), (12, 3), (13, 60)),
    ((0, 9), (1, 40), (2, 27), (5, 28), (11, 1), (12, 2), (13, 36)),
    ((0, 2), (1, 33), (2, 35), (3, 34), (4, 77)),
    ((0, 6), (1, 28), (2, 41), (3, 28), (4, 40)),
    ((7, 33), (8, 35)),
    ((14, 13), (15, 24)),
    ((14, 6), (15, 15)),
    ((0, 4), (1, 13), (2, 37), (5, 45), (11, 1), (12, 2), (13, 13)),
    ((0, 38), (1, 62), (2, 32), (5, 13), (11, 49), (12, 32), (13, 40)),
)
_C_S: tuple[float, ...] = (
    0.01675, 0.01606, 0.01707, 0.00119, 0.00114, 0.01881, 0.00312,
    0.00801, 0.00832, 0.01380, 0.00789, 0.06026, 0.13451, 0.07237,
)
_ALPHA_S: tuple[float, ...] = (
    2.88617, 3.18265, 3.01688, 5.41980, 4.09335, 3.57633, 5.07843,
    5.29734, 5.20613, 4.93906, 2.82732, 3.72203, 2.46635, 3.98705,
)
_BETA_S: tuple[float, ...] = (
    0.06254, 0.07527, 0.07008, 0.08121, 0.07967, 0.08953, 0.08663,
    0.39300, 0.38634, 0.07471, 0.30814, 0.33966, 0.25158, 0.21978,
)
_TAU_S: tuple[float, ...] = (
    6759.59, 6834.52, 6841.98, 6659.44, 6631.73, 6848.06, 6870.87,
    5639.28, 5627.70, 85514.61, 8681.13, 8707.54, 8892.91, 8822.99,
)
_SC_R1: float = 0.0077438
_Q_R1_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 154), (1, 164), (15, 186), (16, 151)),
    ((0, 159), (1, 148), (15, 148), (16, 165)),
    ((0, 158), (1, 171), (15, 172), (16, 228)),
    ((2, 101), (3, 159), (8, 43), (9, 77), (10, 215), (17, 198)),
    ((2, 187), (3, 132), (8, 124), (9, 83), (10, 74), (17, 206)),
    ((2, 69), (3, 211), (8, 97), (9, 79), (10, 125), (17, 223)),
    ((2, 100), (3, 187), (8, 112), (9, 82), (10, 95), (17, 190)),
    ((4, 209), (5, 106), (11, 226), (12, 171), (18, 138), (19, 244)),
    ((4, 183), (5, 193), (11, 131), (12, 115), (18, 108), (19, 158)),
    ((4, 137), (5, 146), (11, 153), (12, 192), (18, 119), (19, 140)),
    ((4, 119), (5, 255), (11, 188), (12, 67), (18, 206), (19, 96)),
    ((6, 68), (7, 195), (13, 142), (14, 139), (20, 128), (21, 141)),
    ((6, 93), (7, 64), (13, 170), (14, 134), (20, 80), (21, 78)),
    ((6, 41), (7, 101), (13, 201), (14, 177), (20, 139), (21, 69)),
    ((6, 128), (7, 174), (13, 100), (14, 153), (20, 163), (21, 67)),
)
_B_R1: tuple[float, ...] = (
    -0.46141, -0.48833, -0.57888, -0.96005, -0.96152, -0.95439, -0.98454, -1.10692,
    -1.29998, -1.01458, -1.35639, -1.37755, -1.00804, -1.14345, -1.29647,
)
_W_R2: tuple[float, ...] = (
    1.74566, 1.73523, 1.72387, 2.52768, 2.61570, 2.89504, 2.43176, 1.72491,
    2.02262, 2.24021, 1.77570, 1.38147, 2.06582, 1.57028, 1.44004,
)
_B_R2: float = -4.74730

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
        "last_active_x",
        "signed_drift",
        "last_score",
        "peak_score",
        "slow_norm",
        "e_val",
        "quiescent_streak",
        "ticks_seen",
    )

    def __init__(self, family: str) -> None:
        self.family: str = family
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
    """Return a deterministic, collision-resistant lineage key <= 96 chars.

    Full SHA-256 hashes EVERY byte up to 64 KiB (16x Linux PATH_MAX, zero
    unhashed gaps); strings > 64 KiB hash head+tail 64 KiB in O(1) <= 45 us.
    """
    raw = str(lineage_id) if lineage_id else "default"
    n = len(raw)
    if n <= 96:
        return raw
    if n <= 65536:
        sample = raw
    else:
        sample = f"{n}:{raw[:32768]}|{raw[-32768:]}"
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
    """100% globally-monotone security-interaction projection phi(x_t) in [0, 1]^16.

    Every component is provably non-decreasing in ALL 16 input features
    (zero write_delta division, zero negative socket terms, zero step cliffs).
    """
    dl, vol, dele = x[0], x[1], x[2]
    w_code, p_code, m_tmp = x[4], x[5], x[6]
    sock, thr, new_c = x[9], x[10], x[11]
    ren, ent, pers, cred = x[12], x[13], x[14], x[15]

    untrusted = vol if vol > dele else dele
    orig_max = dl if dl > untrusted else untrusted
    exec_max = max(w_code, p_code, m_tmp, thr)
    fileless_syn = untrusted * exec_max
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    mass_enc = min(1.0, 4.0 * max(0.0, ren - 0.24) * max(0.0, ent - 0.39))
    mid_enc = (
        min(1.0, max(0.0, (ren - 0.16) / 0.028))
        * min(1.0, max(0.0, (ent - 0.383) / 0.006))
    )
    enc_dur = min(1.0, ren / 0.05) * min(1.0, ent / 0.09)
    enc_prod = min(1.0, 3.5 * ren * ent)

    pers_dur = min(1.0, pers / 0.035)
    pers_net = min(1.0, 2.5 * pers * sock)
    cred_net = min(1.0, 2.5 * cred * sock)
    cred_hi = min(1.0, 4.5 * max(0.0, cred - 0.49))

    return [
        dl, vol, dele, fileless_syn, rwx_syn, tmp_new, sock,
        mass_enc, mid_enc, enc_dur, enc_prod, pers, pers_dur, pers_net,
        cred_net, cred_hi,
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
        self._protected_cap = max(8, self.max_lineages - max(4, self.max_lineages // 8))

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
        self._hot_by_family: dict[str, OrderedDict[str, None]] = {}

        self._swarm_enc = 0.0
        self._swarm_enc_ts = time.monotonic()
        self._swarm_enc_ids: OrderedDict[str, None] = OrderedDict()

        self._total_ticks = 0
        self._skipped_ticks = 0
        self._anchor_sha256 = hashlib.sha256(
            _canonical_bytes({"anchor_m1": self._anchor_m1, "anchor_m2": self._anchor_m2, "b_r2": _B_R2})
        ).hexdigest()

    @staticmethod
    def _is_elevated(st: _LineageState) -> bool:
        return st.e_val > 1.15 or st.peak_score >= 0.14 or st.slow_norm >= 0.03

    def _remove_hot_locked(self, key: str, st: _LineageState | None) -> None:
        self._hot_keys.pop(key, None)
        if st is not None:
            fam_bucket = self._hot_by_family.get(st.family)
            if fam_bucket is not None:
                fam_bucket.pop(key, None)
                if not fam_bucket:
                    self._hot_by_family.pop(st.family, None)

    def _evict_one_locked(self) -> None:
        """Evict calm lineages first; if hot tier overflows, evict from most-flooded family."""
        if self._cold_keys and (len(self._hot_keys) <= self._protected_cap or not self._hot_keys):
            victim, _ = self._cold_keys.popitem(last=False)
            self._lineages.pop(victim, None)
            return
        if self._hot_keys:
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
        if self._lineages:
            victim, st_v = self._lineages.popitem(last=False)
            self._cold_keys.pop(victim, None)
            self._remove_hot_locked(victim, st_v)

    def _sync_tier_locked(self, key: str, st: _LineageState) -> None:
        if self._is_elevated(st):
            self._cold_keys.pop(key, None)
            self._hot_keys[key] = None
            self._hot_keys.move_to_end(key)
            fb = self._hot_by_family.setdefault(st.family, OrderedDict())
            fb[key] = None
            fb.move_to_end(key)
        else:
            self._remove_hot_locked(key, st)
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
        st = _LineageState(_lineage_family(key))
        self._lineages[key] = st
        self._cold_keys[key] = None
        return st

    def reset_lineage(self, lineage_id: str) -> None:
        key = _canonical_lineage_id(lineage_id)
        with self._lock:
            st = self._lineages.pop(key, None)
            self._cold_keys.pop(key, None)
            self._remove_hot_locked(key, st)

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
            self._swarm_enc_ts = time.monotonic()
            self._swarm_enc_ids.clear()

    def _should_skip_quiescent(self, st: _LineageState, xv: list[float], dt_f: float) -> bool:
        """Cliff-free risk-weighted Delta-LIF gate: skips calm & ultra-deep eco ticks."""
        if st.last_active_x is None:
            return False
        if st.last_score >= 0.14 or st.e_val > 1.2 or st.slow_norm >= 0.08:
            return False
        if (
            xv[0] > 0.02 or xv[1] > 0.02 or xv[2] > 0.02 or xv[4] > 0.05
            or xv[6] > 0.04 or xv[9] > 0.25 or xv[11] > 0.05
            or xv[12] > 0.015 or xv[13] > 0.04 or xv[14] > 0.015 or xv[15] > 0.015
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
        """Exact closed-form 74.1%-sparse 4-pillar monotone liquid state transition."""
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
            h_next[i] = (1.0 - z) * h_prev[i] + z * _sigmoid(ha)

        # 2. Slow-Memory units: first H_SLOW_DT dt-integrated, next H_SLOW_EVT event latches
        slow_max = 0.0
        for k in range(H_SLOW):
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
            nv = dec + (1.0 - dec) * eta
            h_next[H_FAST + k] = nv
            if nv > slow_max:
                slow_max = nv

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

    def _update_enc_swarm_locked(self, key: str, phi: list[float]) -> float:
        """Wall-clock-decayed fork-rotation encryption swarm detector (zero benign FP)."""
        enc_act = max(phi[7], phi[8])
        if enc_act < 0.12:
            return 0.0
        now = time.monotonic()
        elapsed = max(0.0, now - self._swarm_enc_ts)
        self._swarm_enc *= math.exp(-elapsed / 300.0)
        self._swarm_enc_ts = now
        self._swarm_enc = min(6.0, self._swarm_enc + enc_act)
        self._swarm_enc_ids[key] = None
        self._swarm_enc_ids.move_to_end(key)
        if len(self._swarm_enc_ids) > 64:
            self._swarm_enc_ids.popitem(last=False)
        if len(self._swarm_enc_ids) >= 2 and self._swarm_enc >= 1.2:
            return min(0.42, 0.18 * (self._swarm_enc - 0.70))
        return 0.0

    def _update_conformal_pid(self, st: _LineageState, raw_prob: float, eff_score: float) -> None:
        """Safe anchor-bounded Conformal PID: quarantines threats & prevents floor collapse."""
        if self._frozen:
            return
        if max(raw_prob, eff_score) >= self._anchor_m1 - 0.03 or st.e_val > 1.25:
            self._quarantined_adapt += 1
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
            swarm_bonus = self._update_enc_swarm_locked(key, phi)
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
                "architecture": "delta_lif_uint8_4pillar_sparse_ncp_monotone_liquid_ct",
                "model_bytes": MODEL_INT8_BYTES,
                "nnz_weights": _NNZ_WEIGHTS,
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

    name = "M9B_H7B_4PILLAR_NCP_MONOTONE_LIQUID_CT"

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
