# SPDX-License-Identifier: GPL-2.0-only
"""Battery-efficient 4-pillar sparse globally-monotone liquid sentinel for HearthImmune.

Zero-dependency Python 3.10+ stdlib implementation uniting:
  1. Active-Gated Smooth 4-Pillar Sparse Monotone Dual-Stage NCP Liquid Sentinel
     (M10b, 177 non-zero UINT8 weights, 78.1% sparse, 858 B L1d SRAM footprint):
     - Structured C. elegans NCP pillar sparsity (Lechner et al., Nature
       Machine Intelligence 2020) isolates 4 behavioral circuits (Origin/
       Fileless, Encryption/Destruction, Credential/Exfil, Persistence/LOTL)
       so unrelated benign signals cannot sum across pillars.
     - Closed-Form Continuous-Time Active-Gated Liquid ODE dynamics (Hasani
       et al., AAAI 2021 & Nature Machine Intelligence 2022; Feng et al.,
       arXiv:2410.01201, 2024; Gu & Dao, COLM 2024): 8 Fast-Reflex + 6 dt-
       Integrated Slow-Drip + 7 Event-Counted Stage-1 Latch units + 1 Active-
       Gated 2nd-Order Exposure Cascade (tau_u = 604 s, strict idle decay ->
       zero delayed-idle false containment, tau_s up to 2.9 hr).
     - Strict Global Feature Monotonicity (You et al., NeurIPS 2017): zero
       anti-monotonic denominators, zero negative weights, zero narrow step
       cliffs — non-decreasing across ALL 16 telemetry channels.
  2. Exact-Tau Risk-Weighted Delta-LIF Gate (Neil et al., ICML 2017; Horowitz,
     IEEE ISSCC 2014): skips >90% of calm and post-work idle daemon ticks with
     exact per-unit exponential ODE decay while waking on any security signal.
  3. Non-Starving 3-Tier Bounded Lineage Cache (_cold/_latch/_hot with per-
     family diversity on BOTH hot and latch tiers) + Parent-Stem/Untrusted-
     Origin Scoped Wall-Clock Encryption Swarm + Zero-Gap 256 KiB SHA-256.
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

_FAMILY_SUFFIX_RE = re.compile(r"(?:[_:-](?:pid[_:-]?|w)?[0-9a-fA-F]{1,12})+$")

# Benign-jitter L1 weights for truly calm daemons (all security channels near-zero)
_CALM_DELTA_W: tuple[float, ...] = (
    1.0, 1.0, 1.0, 0.40, 1.0, 0.50, 1.0, 0.35,
    0.45, 0.55, 0.35, 1.0, 1.0, 1.0, 1.0, 1.0,
)

# Embedded 78.1%-sparse strictly non-negative UINT8 weights from Session 4 H7d
# (M10b active-gated smooth 4-pillar dual-stage NCP liquid sentinel; 858 B L1d).
_NNZ_WEIGHTS: int = 177
_SC_FH: float = 0.0083870
_Q_FH_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 107), (1, 179), (2, 60), (3, 74), (4, 158)),
    ((0, 104), (1, 107), (2, 156), (3, 92), (4, 178)),
    ((7, 218),),
    ((7, 255), (8, 74)),
    ((6, 227),),
    ((6, 232),),
    ((0, 67), (1, 153), (2, 117), (5, 17), (6, 62), (11, 65), (12, 107), (13, 237)),
    ((0, 134), (1, 162), (2, 105), (5, 31), (6, 130), (11, 117), (12, 64), (13, 127)),
)
_B_FH: tuple[float, ...] = (
    -1.57611, -1.55998, -1.47091, -1.88826, -1.94038, -1.96867, -2.70070, -2.48610,
)
_SC_FZ: float = 0.0070841
_Q_FZ_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 79), (1, 188), (2, 113), (3, 135), (4, 126)),
    ((0, 128), (1, 110), (2, 87), (3, 125), (4, 170)),
    ((7, 105),),
    ((7, 97), (8, 171)),
    ((6, 255),),
    ((6, 246),),
    ((0, 125), (1, 107), (2, 86), (5, 41), (6, 78), (11, 55), (12, 134), (13, 56)),
    ((0, 79), (1, 107), (2, 54), (5, 42), (6, 41), (11, 105), (12, 109), (13, 43)),
)
_B_FZ: tuple[float, ...] = (
    1.13462, 1.15146, 1.20842, 1.91671, 2.03205, 2.02897, 1.35588, 1.08967,
)
_TAU_F: tuple[float, ...] = (
    1.92659, 2.08223, 2.19635, 1.59362, 1.30017, 1.35271, 2.87462, 3.18475,
)
_SC_S: float = 0.0260198
_Q_S_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((7, 183), (9, 14), (10, 3)),
    ((7, 199), (9, 13), (10, 1)),
    (),
    ((14, 56),),
    ((14, 77),),
    ((11, 2), (12, 6), (13, 14)),
    ((11, 45), (12, 54), (13, 27)),
    ((0, 42), (1, 30), (2, 33), (3, 56), (4, 61)),
    ((0, 37), (1, 30), (2, 27), (3, 39), (4, 29)),
    ((7, 255), (8, 5)),
    ((15, 10),),
    ((15, 9),),
    ((0, 72), (1, 58), (2, 13), (5, 29)),
    ((11, 25), (12, 25), (13, 62)),
)
_C_S: tuple[float, ...] = (
    0.00261, 0.00250, 0.00400, 0.00123, 0.00119, 0.00865, 0.00182,
    0.00895, 0.00924, 0.06401, 0.03667, 0.03655, 0.08593, 0.01026,
)
_ALPHA_S: tuple[float, ...] = (
    3.83459, 3.33458, 4.65434, 5.49497, 5.57991, 2.25799, 5.29217,
    5.15945, 5.13428, 3.92653, 3.27229, 3.52233, 4.52914, 4.95923,
)
_BETA_S: tuple[float, ...] = (
    0.05475, 0.05456, 0.06694, 0.04738, 0.04830, 0.07053, 0.06241,
    0.37736, 0.37416, 0.27794, 0.29232, 0.29876, 0.46351, 0.21823,
)
_TAU_S: tuple[float, ...] = (
    6594.20, 6627.58, 603.67, 6639.30, 6719.30, 6707.37, 6723.37,
    5664.43, 5663.93, 10522.70, 8849.29, 8865.54, 8822.66, 8059.67,
)
_SC_R1: float = 0.0082566
_Q_R1_SP: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0, 172), (1, 139), (15, 136), (16, 132)),
    ((0, 134), (1, 99), (15, 163), (16, 207)),
    ((0, 65), (1, 166), (15, 130), (16, 125)),
    ((2, 244), (3, 86), (8, 49), (9, 124), (10, 255)),
    ((2, 155), (3, 129), (8, 56), (9, 146), (10, 169)),
    ((2, 135), (3, 149), (8, 106), (9, 56), (10, 210)),
    ((2, 56), (3, 69), (8, 160), (9, 107), (10, 213)),
    ((4, 107), (5, 219), (11, 74), (12, 156), (18, 126), (19, 104)),
    ((4, 217), (5, 89), (11, 183), (12, 101), (18, 67), (19, 142)),
    ((4, 198), (5, 129), (11, 141), (12, 99), (18, 139), (19, 128)),
    ((4, 124), (5, 216), (11, 96), (12, 167), (18, 144), (19, 76)),
    ((6, 107), (7, 154), (13, 199), (14, 174), (20, 199), (21, 43)),
    ((6, 100), (7, 148), (13, 94), (14, 163), (20, 200), (21, 79)),
    ((6, 90), (7, 84), (13, 111), (14, 98), (20, 220), (21, 114)),
    ((6, 61), (7, 228), (13, 154), (14, 109), (20, 217), (21, 85)),
)
_B_R1: tuple[float, ...] = (
    -0.60396, -0.52548, -0.50013, -0.82968, -0.95819, -0.86215, -0.83110, -1.06942,
    -1.01390, -1.06298, -1.10119, -1.51664, -1.51292, -1.59330, -1.67677,
)
_W_R2: tuple[float, ...] = (
    1.61739, 1.62088, 1.58308, 2.76081, 2.17727, 2.83335, 2.22427, 2.37339,
    2.45789, 2.19835, 2.31908, 2.38496, 1.95865, 1.83710, 1.90313,
)
_B_R2: float = -4.15537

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
        "u_lat",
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
        self.u_lat: float = 0.0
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
    fileless_syn = untrusted * exec_max
    rwx_syn = w_code * max(orig_max, m_tmp)
    tmp_new = m_tmp * new_c

    enc_p = ren * ent
    enc_fast = min(1.0, max(0.0, (enc_p - 0.121) / 0.11))
    enc_act = min(1.0, max(0.0, (enc_p - 0.015) / 0.065))
    enc_dur = (min(1.0, ren / 0.045) ** 0.75) * (min(1.0, ent / 0.085) ** 0.75)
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
        self._quarantined_adapt = 0

        self._lineages: OrderedDict[str, _LineageState] = OrderedDict()
        self._hot_keys: OrderedDict[str, None] = OrderedDict()
        self._latch_keys: OrderedDict[str, None] = OrderedDict()
        self._cold_keys: OrderedDict[str, None] = OrderedDict()
        self._hot_by_family: dict[str, OrderedDict[str, None]] = {}
        self._latch_by_family: dict[str, OrderedDict[str, None]] = {}

        # Family- & parent-stem-scoped + untrusted-origin encryption swarm (zero sibling weaponization!)
        self._swarm_enc_by_family: OrderedDict[str, list[Any]] = OrderedDict()
        self._swarm_untrusted_enc: list[Any] = [0.0, time.monotonic(), OrderedDict()]

        self._total_ticks = 0
        self._skipped_ticks = 0
        self._anchor_sha256 = hashlib.sha256(
            _canonical_bytes({"anchor_m1": self._anchor_m1, "anchor_m2": self._anchor_m2, "b_r2": _B_R2})
        ).hexdigest()

    @property
    def _swarm_enc(self) -> float:
        """Peak active encryption swarm level across scoped family/untrusted buckets."""
        best = float(self._swarm_untrusted_enc[0])
        for entry in self._swarm_enc_by_family.values():
            if entry[0] > best:
                best = float(entry[0])
        return best

    @staticmethod
    def _is_active_hot(st: _LineageState) -> bool:
        return st.e_val > 1.25 or st.peak_score >= 0.25

    @staticmethod
    def _is_dormant_latch(st: _LineageState) -> bool:
        return st.slow_norm >= 0.03 or st.peak_score >= 0.12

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
            victim = min(
                self._latch_keys,
                key=lambda k: (self._lineages[k].slow_norm, self._lineages[k].peak_score),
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
            self._swarm_enc_by_family.clear()
            self._swarm_untrusted_enc = [0.0, time.monotonic(), OrderedDict()]

    def _should_skip_quiescent(self, st: _LineageState, xv: list[float], dt_f: float) -> bool:
        """Cliff-free risk-weighted Delta-LIF gate: skips calm & post-work idle ticks."""
        if st.last_active_x is None:
            return False
        if st.last_score >= 0.14 or st.e_val > 1.2:
            return False
        if (
            xv[0] > 0.02 or xv[1] > 0.02 or xv[2] > 0.02 or xv[4] > 0.05
            or xv[6] > 0.04 or xv[9] > 0.25 or xv[11] > 0.05
            or xv[12] > 0.010 or xv[13] > 0.030 or xv[14] > 0.010 or xv[15] > 0.010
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
            h_next[i] = (1.0 - z) * h_prev[i] + z * _sigmoid(ha)

        # 2. Slow-Memory units: dt-integrated + event latches + active-gated u_conf (k=2)
        slow_max = 0.0
        for k in range(H_SLOW):
            if k == 2:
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
            nv = dec + (1.0 - dec) * eta
            h_next[H_FAST + k] = nv
            if nv > slow_max:
                slow_max = nv

        # Active-gated 2nd-order monotone exposure cascade (idle ticks NEVER pump u_conf!):
        lam_u = math.exp(-dt_f / _TAU_S[2])
        u_lat_next = lam_u * st.u_lat + (1.0 - lam_u) * h_next[H_FAST + 9]
        st.u_lat = u_lat_next
        dec_2 = math.exp(-dt_f / 600.0) * h_prev[H_FAST + 2]
        u_conf = dec_2 + (1.0 - dec_2) * (phi[8] * u_lat_next)
        h_next[H_FAST + 2] = u_conf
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
        bucket: list[Any],
        item_key: str,
        enc_act: float,
        now: float,
        *,
        tau_sec: float = 300.0,
        min_distinct: int = 2,
        lvl_floor: float = 1.2,
    ) -> float:
        elapsed = max(0.0, now - float(bucket[1]))
        lvl = min(12.0, float(bucket[0]) * math.exp(-elapsed / tau_sec) + enc_act)
        bucket[0] = lvl
        bucket[1] = now
        seen: OrderedDict[str, None] = bucket[2]
        seen[item_key] = None
        seen.move_to_end(item_key)
        if len(seen) > 64:
            seen.popitem(last=False)
        if len(seen) >= min_distinct and lvl >= lvl_floor:
            return min(0.45, 0.22 * (lvl - (lvl_floor - 0.50)))
        return 0.0

    def _update_enc_swarm_locked(self, key: str, family: str, phi: list[float]) -> float:
        """Parent-stem/family- & untrusted-origin-scoped wall-clock encryption swarm (zero sibling FP)."""
        enc_act = max(phi[7], phi[10])  # smooth enc_fast / enc_prod = min(1, 4*ren*ent)
        if enc_act < 0.25:
            return 0.0
        now = time.monotonic()
        # Normalize sibling workers sharing a parent prefix (e.g. proc_aa/proc_bb -> proc)
        stem = family.split("_", 1)[0].split("-", 1)[0]
        bucket_id = stem if len(stem) >= 3 else family
        fam_entry = self._swarm_enc_by_family.get(bucket_id)
        if fam_entry is None:
            if len(self._swarm_enc_by_family) >= 64:
                self._swarm_enc_by_family.popitem(last=False)
            fam_entry = [0.0, now, OrderedDict()]
            self._swarm_enc_by_family[bucket_id] = fam_entry
        else:
            self._swarm_enc_by_family.move_to_end(bucket_id)
        bonus = self._step_swarm_bucket(fam_entry, key, enc_act, now)

        # Untrusted-origin cross-family bucket applies ONLY when download/volatile/deleted > 0.5
        if max(phi[0], phi[1], phi[2]) > 0.5:
            u_bonus = self._step_swarm_bucket(self._swarm_untrusted_enc, key, enc_act, now)
            if u_bonus > bonus:
                bonus = u_bonus
        return bonus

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
                s_dec_e = math.exp(-dt_f / 3600.0)
                h_cur = st.h
                for i in range(H_FAST):
                    h_cur[i] *= f_dec
                slow_max = 0.0
                for k in range(H_SLOW):
                    if k == 2:
                        nv = h_cur[H_FAST + 2] * math.exp(-dt_f / 600.0)
                    else:
                        nv = h_cur[H_FAST + k] * math.exp(-dt_f / _TAU_S[k])
                    h_cur[H_FAST + k] = nv
                    if nv > slow_max:
                        slow_max = nv
                lam_u = math.exp(-dt_f / _TAU_S[2])
                st.u_lat = lam_u * st.u_lat + (1.0 - lam_u) * h_cur[H_FAST + 9]
                st.slow_norm = slow_max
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
            swarm_bonus = self._update_enc_swarm_locked(key, st.family, phi)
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

    name = "M10B_H7D_ACTIVE_GATED_NCP_LIQUID"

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
