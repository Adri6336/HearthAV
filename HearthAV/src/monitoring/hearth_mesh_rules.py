# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules, catalogs, config validator, and privacy redactor for HearthMesh v1.

Zero GTK, zero network I/O, zero reverse imports. Maintains 100% rule and cue
catalog parity with the zero-unsafe Rust core (`hearth-fusion::mesh`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import stat
from typing import Any

# Canonical orthogonal observation planes (100% parity with Rust Plane::ALL)
PLANE_STATIC = "static"
PLANE_KERNEL = "kernel"
PLANE_MEMORY = "memory"
PLANE_NETWORK = "network"
PLANE_DECEPTION = "deception"
PLANE_INTENT = "intent"
PLANE_IMMUNE = "immune"
PLANE_INTEGRITY = "integrity"

ORTHOGONAL_PLANES: frozenset[str] = frozenset({
    PLANE_STATIC,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_DECEPTION,
    PLANE_INTENT,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
})

# Canonical MITRE-aligned tactics
TAC_RECON = "recon"
TAC_INITIAL_ACCESS = "initial_access"
TAC_EXECUTION = "execution"
TAC_PERSISTENCE = "persistence"
TAC_PRIV_ESC = "priv_esc"
TAC_DEFENSE_EVASION = "defense_evasion"
TAC_CREDENTIAL = "credential"
TAC_LATERAL = "lateral"
TAC_EXFIL_C2 = "exfil_c2"
TAC_IMPACT = "impact"

VALID_TACTICS: frozenset[str] = frozenset({
    TAC_RECON,
    TAC_INITIAL_ACCESS,
    TAC_EXECUTION,
    TAC_PERSISTENCE,
    TAC_PRIV_ESC,
    TAC_DEFENSE_EVASION,
    TAC_CREDENTIAL,
    TAC_LATERAL,
    TAC_EXFIL_C2,
    TAC_IMPACT,
})

# Canonical cross-subsystem cues (100% parity with Rust MESH_CUE_CATALOG)
CUE_MEM_INSPECT = "cue.mem_inspect"
CUE_PROBE_SCAN = "cue.probe_scan"
CUE_WALL_EGRESS_SCRUTINY = "cue.wall_egress_scrutiny"
CUE_WALL_EGRESS_HOLD = "cue.wall_egress_hold"
CUE_WALL_WATCH_IOC = "cue.wall_watch_ioc"
CUE_IMMUNE_PRE_SHADOW = "cue.immune_pre_shadow"
CUE_DECEPTION_ARM_LURE = "cue.deception_arm_lure"
CUE_FREEZE_LEARNERS = "cue.freeze_learners"

MESH_CUE_CATALOG: tuple[str, ...] = (
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_WATCH_IOC,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_DECEPTION_ARM_LURE,
    CUE_FREEZE_LEARNERS,
)

# Canonical static rule catalog (100% parity with Rust MESH_RULE_CATALOG)
MESH_RULE_CATALOG: dict[str, dict[str, str]] = {
    "mesh.r1_silent_cue": {
        "level": "R1",
        "summary": "HearthMesh silently cued a targeted orthogonal check on a borderline process.",
    },
    "mesh.r2_defensive_prep": {
        "level": "R2",
        "summary": "HearthMesh detected correlated multi-plane risk and prepared silent pre-write protection.",
    },
    "mesh.r3_corroborated_stasis": {
        "level": "R3",
        "summary": "HearthMesh corroborated a multi-plane threat across independent defenses and recommended reversible containment.",
    },
    "mesh.r4_corroborated_heal": {
        "level": "R4",
        "summary": "HearthMesh verified a high-confidence cross-plane intrusion eligible for reversible active healing.",
    },
    "mesh.r5_crossview_offline": {
        "level": "R5",
        "summary": "HearthMesh detected kernel/cross-view integrity divergence; offline HearthBoot recovery is advised.",
    },
    "mesh.shadow_advisory": {
        "level": "R2",
        "summary": "HearthMesh (observe-only) noted corroborated multi-plane activity for review.",
    },
    "mesh.esys_advisory_only": {
        "level": "R2",
        "summary": "HearthMesh observed corroborated activity on a protected system component; containment withheld for safety.",
    },
}

VALID_MESH_MODES: frozenset[str] = frozenset({"off", "shadow", "adaptive", "strict"})
VALID_POWER_PROFILES: frozenset[str] = frozenset({"battery", "ac"})
VALID_EDGE_KINDS: frozenset[str] = frozenset({
    "",
    "file_write",
    "file_read",
    "clipboard",
    "clipboard_exec",
    "inbound_srv",
    "spawn",
})

# Contextual benign-role discounting (NoDoze / Conformal Risk Control)
# NEVER discounts verified honeyfiles or hard integrity invariants.
ROLE_DISCOUNT: dict[str, float] = {
    "build": 0.45,
    "browser": 0.42,
    "backup": 0.40,
    "pkg": 0.35,
    "gaming": 0.42,
    "ide": 0.45,
    "server": 0.48,
    "pwdmgr": 0.42,
    "container": 0.45,
}

ESYS_PROTECTED_ROLES: frozenset[str] = frozenset({"esys", "compositor", "init", "hearthav"})

CUE_ENERGY_COST: dict[str, float] = {
    CUE_FREEZE_LEARNERS: 0.05,
    CUE_WALL_WATCH_IOC: 0.10,
    CUE_WALL_EGRESS_SCRUTINY: 0.15,
    CUE_WALL_EGRESS_HOLD: 0.15,
    CUE_DECEPTION_ARM_LURE: 0.35,
    CUE_IMMUNE_PRE_SHADOW: 0.40,
    CUE_MEM_INSPECT: 1.00,
    CUE_PROBE_SCAN: 2.20,
}

# Constants shared with Rust hearth-fusion::mesh
TAU_FAST_SECS: float = 120.0
TAU_SLOW_SECS: float = 86_400.0
PER_PLANE_LOG_CAP: float = 2.15
MAX_PLANE_E: float = 50.0
R1_LOG_THRESH: float = 1.35
R2_LOG_THRESH: float = 2.45
R3_LOG_THRESH: float = 3.65
R4_LOG_THRESH: float = 5.40
HOP_ATTENUATION: float = 0.78
COALESCE_WINDOW_NS: int = 25_000_000
ENTITY_CUE_COOLDOWN_NS: int = 10_000_000_000
BATTERY_BUCKET_CAP: float = 12.0
BATTERY_REFILL_PER_SEC: float = 0.35
AC_BUCKET_CAP: float = 32.0
AC_REFILL_PER_SEC: float = 1.50
MAX_U64: int = (1 << 64) - 1
_SYSFS_MAX_BYTES: int = 64
_AC_TYPES: frozenset[str] = frozenset({"mains", "usb", "usb_pd", "usb_c", "usb_dcp", "usb_cdp"})


@dataclass(frozen=True, slots=True)
class MeshObservation:
    """Sanitized, zero-PII cross-plane observation accepted by HearthMeshEngine."""

    ts_ns: int
    plane: str
    tactic: str
    e_value: float
    pid: int = 0
    start_ns: int = 0
    lineage_id: int = 0
    artifact_ino: int = 0
    peer_hash: int = 0
    cause_key: int = 0
    edge_kind: str = ""
    target_lineage: int = 0
    benign_role: str = ""
    hard_invariant: bool = False
    verified_trap: bool = False
    cue_nonce: int = 0
    independent_physical: bool = True
    telemetry_loss: bool = False


@dataclass(frozen=True, slots=True)
class CueCommand:
    """Privacy-safe surgical cue emitted to wake or inform a companion subsystem."""

    cue_kind: str
    target_pid: int = 0
    target_lineage: int = 0
    target_artifact: int = 0
    target_peer: int = 0
    ts_ns: int = 0
    origin_plane: str = ""
    cue_nonce: int = 0
    coalesced: bool = False


@dataclass(frozen=True, slots=True)
class MeshVerdict:
    """Immutable cohesive verdict returned for one observation."""

    response_level: int = 0
    log_e_total: float = 0.0
    active_planes: tuple[str, ...] = ()
    tactic_count: int = 0
    rule_id: str = "mesh.none"
    cues: tuple[CueCommand, ...] = field(default_factory=tuple)
    learning_frozen: bool = False
    skipped_fastpath: bool = False


def sanitize_e_value(value: Any) -> float:
    """Fail-closed finite non-negative clamp for untrusted e-values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 1.0
    if not math.isfinite(value) or value < 0.0:
        return 1.0
    return min(float(value), 1000.0)


def sanitize_u64(value: Any, *, maximum: int = (1 << 62)) -> int:
    """Fail-closed bounded non-negative integer conversion."""
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    if value < 0:
        return 0
    return min(value, maximum)


def validate_mesh_config(cfg: Any) -> dict[str, Any]:
    """Fail-closed validation of HearthMesh policy configuration."""
    if not isinstance(cfg, dict):
        return {"mode": "shadow", "power": "battery", "valid": False}
    mode = cfg.get("mode", "shadow")
    power = cfg.get("power", "battery")
    if not isinstance(mode, str) or mode not in VALID_MESH_MODES:
        return {"mode": "shadow", "power": "battery", "valid": False}
    if not isinstance(power, str) or power not in VALID_POWER_PROFILES:
        return {"mode": "shadow", "power": "battery", "valid": False}
    return {"mode": mode, "power": power, "valid": True}


def redact_mesh_summary(verdict: MeshVerdict, stats: dict[str, Any] | None = None) -> dict[str, Any]:
    """Produce a strictly PII-free, BigInt-safe telemetry dictionary for UI/MCP."""
    rule_id = verdict.rule_id if verdict.rule_id in MESH_RULE_CATALOG else "mesh.none"
    summary_text = (
        MESH_RULE_CATALOG[rule_id]["summary"]
        if rule_id in MESH_RULE_CATALOG
        else "No corroborated multi-plane activity."
    )
    planes = tuple(p for p in verdict.active_planes if p in ORTHOGONAL_PLANES)
    cues = tuple(c.cue_kind for c in verdict.cues if c.cue_kind in MESH_CUE_CATALOG)
    out: dict[str, Any] = {
        "response_level": max(0, min(5, int(verdict.response_level))),
        "log_e_total": round(verdict.log_e_total if math.isfinite(verdict.log_e_total) else 0.0, 4),
        "active_planes": planes,
        "tactic_count": max(0, min(16, int(verdict.tactic_count))),
        "rule_id": rule_id,
        "summary": summary_text,
        "cues": cues,
        "learning_frozen": bool(verdict.learning_frozen),
    }
    if isinstance(stats, dict):
        safe_stats: dict[str, int | bool] = {}
        for key in ("total_events", "fastpath_skipped", "cold_entities", "latch_entities",
                    "cues_emitted", "coalesced_wake_bursts", "cues_clamped"):
            val = stats.get(key, 0)
            if isinstance(val, int) and not isinstance(val, bool):
                safe_stats[key] = max(0, min(val, MAX_U64))
        safe_stats["learning_frozen"] = bool(stats.get("learning_frozen", False))
        out["stats"] = safe_stats
    return out


def _read_sysfs_bounded(path: Path) -> str:
    """Read at most 64 bytes from a regular sysfs attribute without following symlinks."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        raw = os.read(fd, _SYSFS_MAX_BYTES)
    except OSError:
        return ""
    finally:
        os.close(fd)
    return raw.decode("ascii", errors="ignore").strip().lower()


def detect_mesh_power_profile(power_supply_root: Path | None = None) -> str:
    """Detect AC vs Battery posture safely (supports USB-C PD, dual batteries, ignores HID devices)."""
    root = power_supply_root if power_supply_root is not None else Path("/sys/class/power_supply")
    try:
        entries = sorted(os.scandir(root), key=lambda e: e.name)
    except OSError:
        return "battery"
    saw_system_battery = False
    any_discharging = False
    for entry in entries[:32]:
        base = root / entry.name
        scope = _read_sysfs_bounded(base / "scope")
        if scope == "device":
            continue
        ptype = _read_sysfs_bounded(base / "type")
        if ptype in _AC_TYPES and _read_sysfs_bounded(base / "online") == "1":
            return "ac"
        if ptype == "battery":
            saw_system_battery = True
            if _read_sysfs_bounded(base / "status") == "discharging":
                any_discharging = True
    if saw_system_battery and any_discharging:
        return "battery"
    return "ac" if not saw_system_battery else "ac"
