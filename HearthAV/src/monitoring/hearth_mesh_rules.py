# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules, catalogs, config validator, and privacy redactor for HearthMesh v2.

Zero GTK, zero network I/O, zero reverse imports. Maintains 100% rule, cue,
role, and threshold catalog parity with the zero-unsafe Rust core (`hearth-fusion::mesh`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import stat
import time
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
CUE_DEEP_PROBE = "cue.deep_probe"

MESH_CUE_CATALOG: tuple[str, ...] = (
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_WATCH_IOC,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_DECEPTION_ARM_LURE,
    CUE_FREEZE_LEARNERS,
    CUE_DEEP_PROBE,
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
    "mesh.r3_cluster_swarm": {
        "level": "R3",
        "summary": "HearthMesh corroborated a multi-process session swarm across independent defenses and tactics.",
    },
    "mesh.r4_corroborated_heal": {
        "level": "R4",
        "summary": "HearthMesh verified a high-confidence cross-plane intrusion eligible for reversible active healing.",
    },
    "mesh.r5_crossview_offline": {
        "level": "R5",
        "summary": "HearthMesh detected kernel/cross-view integrity divergence; offline HearthBoot recovery is advised.",
    },
    "mesh.shadow_cue": {
        "level": "R1",
        "summary": "HearthMesh (observe-only) noted borderline activity eligible for silent cueing.",
    },
    "mesh.shadow_advisory": {
        "level": "R2",
        "summary": "HearthMesh (observe-only) noted corroborated multi-plane activity for review.",
    },
    "mesh.esys_advisory_only": {
        "level": "R2",
        "summary": "HearthMesh observed corroborated activity on a protected system component; containment withheld for safety.",
    },
    "mesh.echo_rejected": {
        "level": "R0",
        "summary": "HearthMesh rejected a non-physical derived observation to preserve anti-echo independence.",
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
# NEVER discounts verified honeyfiles, hard integrity invariants, or non-JIT memory shellcode.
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

# Exact canonical E_sys role matching Rust BenignRole::Esys (100% parity).
ESYS_PROTECTED_ROLES: frozenset[str] = frozenset({"esys"})
JIT_BENIGN_ROLES: frozenset[str] = frozenset({"browser", "gaming", "ide"})

CUE_ENERGY_COST: dict[str, float] = {
    CUE_FREEZE_LEARNERS: 0.05,
    CUE_WALL_WATCH_IOC: 0.10,
    CUE_WALL_EGRESS_SCRUTINY: 0.15,
    CUE_WALL_EGRESS_HOLD: 0.15,
    CUE_DECEPTION_ARM_LURE: 0.35,
    CUE_IMMUNE_PRE_SHADOW: 0.40,
    CUE_MEM_INSPECT: 1.00,
    CUE_PROBE_SCAN: 2.20,
    CUE_DEEP_PROBE: 4.50,
}

CUE_TOKEN_COST: dict[str, float] = {
    CUE_FREEZE_LEARNERS: 0.35,
    CUE_WALL_WATCH_IOC: 0.35,
    CUE_WALL_EGRESS_SCRUTINY: 0.35,
    CUE_WALL_EGRESS_HOLD: 0.35,
    CUE_DECEPTION_ARM_LURE: 0.35,
    CUE_IMMUNE_PRE_SHADOW: 0.35,
    CUE_MEM_INSPECT: 1.00,
    CUE_PROBE_SCAN: 1.00,
    CUE_DEEP_PROBE: 1.50,
}

# Constants shared 1:1 with Rust hearth-fusion::mesh (HearthMesh v2)
FIXED_MEMORY_BUDGET_BYTES: int = 655_360
MAX_CLUSTER_HOT: int = 64
MAX_CLUSTER_COLD: int = 64
MAX_CLUSTER_RECORDS: int = 16
MAX_CLUSTER_CONTRIB_PER_PID: float = 2.0
CLUSTER_TTL_NS: int = 86_400_000_000_000
CLUSTER_HIGH_SALIENCE_TACTICS: frozenset[str] = frozenset({
    TAC_CREDENTIAL,
    TAC_PERSISTENCE,
    TAC_DEFENSE_EVASION,
    TAC_EXFIL_C2,
    TAC_IMPACT,
})
AI_CADENCE_HIGH_SALIENCE_TACTICS: frozenset[str] = frozenset({
    TAC_CREDENTIAL,
    TAC_PERSISTENCE,
    TAC_EXFIL_C2,
    TAC_DEFENSE_EVASION,
})
PLANE_ORD: dict[str, int] = {
    PLANE_STATIC: 0, PLANE_KERNEL: 1, PLANE_MEMORY: 2, PLANE_NETWORK: 3,
    PLANE_DECEPTION: 4, PLANE_INTENT: 5, PLANE_IMMUNE: 6, PLANE_INTEGRITY: 7,
}
TACTIC_ORD: dict[str, int] = {
    TAC_RECON: 0, TAC_INITIAL_ACCESS: 1, TAC_EXECUTION: 2, TAC_PERSISTENCE: 3,
    TAC_PRIV_ESC: 4, TAC_DEFENSE_EVASION: 5, TAC_CREDENTIAL: 6, TAC_LATERAL: 7,
    TAC_EXFIL_C2: 8, TAC_IMPACT: 9,
}
TAINT_MEMFD: int = 1 << 0
TAINT_DOWNLOAD: int = 1 << 1
TAINT_AGENT: int = 1 << 2
TAINT_IO_URING: int = 1 << 3
TAINT_HIGH_RISK: int = TAINT_MEMFD | TAINT_DOWNLOAD | TAINT_AGENT
CHECKPOINT_MAX_BYTES: int = 32_768
CHECKPOINT_VERSION: int = 2
CHECKPOINT_MAGIC: bytes = b"HMESHV2\0"
BETA_FWD: float = 0.30
BETA_REV: float = 0.08
W_NULL: float = 0.02
W_AVG: float = 0.04
W_PAIR: float = 0.04
W_PROD: float = 0.70
COHERENT_PAIRS: tuple[tuple[str, str], ...] = (
    (PLANE_NETWORK, PLANE_KERNEL),
    (PLANE_MEMORY, PLANE_NETWORK),
    (PLANE_INTENT, PLANE_KERNEL),
    (PLANE_STATIC, PLANE_NETWORK),
    (PLANE_DECEPTION, PLANE_KERNEL),
    (PLANE_KERNEL, PLANE_IMMUNE),
)
FORWARD_TACTIC_PAIRS: dict[str, frozenset[str]] = {
    TAC_RECON: frozenset({TAC_CREDENTIAL, TAC_INITIAL_ACCESS, TAC_LATERAL, TAC_EXFIL_C2}),
    TAC_INITIAL_ACCESS: frozenset({TAC_EXECUTION, TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE}),
    TAC_EXECUTION: frozenset({TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE, TAC_PRIV_ESC, TAC_IMPACT}),
    TAC_PRIV_ESC: frozenset({TAC_DEFENSE_EVASION, TAC_CREDENTIAL, TAC_PERSISTENCE, TAC_IMPACT}),
    TAC_DEFENSE_EVASION: frozenset({TAC_PERSISTENCE, TAC_CREDENTIAL, TAC_EXFIL_C2, TAC_IMPACT}),
    TAC_CREDENTIAL: frozenset({TAC_EXFIL_C2, TAC_LATERAL, TAC_PERSISTENCE}),
    TAC_PERSISTENCE: frozenset({TAC_EXFIL_C2, TAC_IMPACT, TAC_LATERAL}),
}
CALIBRATOR_MAX_SLOTS: int = 32
CALIBRATOR_MIN: float = 0.85
CALIBRATOR_MAX: float = 1.15
CONFUSED_DEPUTY_ROLES: frozenset[str] = frozenset({"ide", "build", "browser", "container"})
ORDERED_PLANES: tuple[str, ...] = (
    PLANE_STATIC,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_DECEPTION,
    PLANE_INTENT,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
)
CUE_TARGET_PLANE: dict[str, str] = {
    CUE_MEM_INSPECT: PLANE_MEMORY,
    CUE_PROBE_SCAN: PLANE_STATIC,
    CUE_DEEP_PROBE: PLANE_STATIC,
    CUE_WALL_EGRESS_SCRUTINY: PLANE_NETWORK,
    CUE_WALL_EGRESS_HOLD: PLANE_NETWORK,
    CUE_WALL_WATCH_IOC: PLANE_NETWORK,
    CUE_IMMUNE_PRE_SHADOW: PLANE_IMMUNE,
    CUE_DECEPTION_ARM_LURE: PLANE_DECEPTION,
}
TAU_FAST_SECS: float = 120.0
TAU_SLOW_SECS: float = 86_400.0
TAU_DECEPTION_SLOW_SECS: float = 259_200.0
PER_PLANE_LOG_CAP: float = 2.15
MAX_PLANE_E: float = 50.0
CAUSE_RING_SLOTS: int = 16
MAX_SLOTS_PER_PLANE: int = 6
R1_LOG_THRESH: float = 1.05
R2_LOG_THRESH: float = 1.95
R3_LOG_THRESH: float = 2.65
R4_LOG_THRESH: float = 3.95
R1_LOG_THRESH_STRICT: float = 0.90
R2_LOG_THRESH_STRICT: float = 1.70
R3_LOG_THRESH_STRICT: float = 2.30
R4_LOG_THRESH_STRICT: float = 3.45
HOP_ATTENUATION: float = 0.78
HOP_ATTENUATION_TAINTED: float = 0.90
COALESCE_WINDOW_NS: int = 25_000_000
ENTITY_CUE_COOLDOWN_NS: int = 10_000_000_000
GLOBAL_FREEZE_COOLDOWN_NS: int = 60_000_000_000
TELEMETRY_LOSS_RECOVERY_NS: int = 60_000_000_000
BRIDGE_SKEW_TOLERANCE_NS: int = 50_000_000
UNVERIFIED_PID_TTL_NS: int = 3_000_000_000
BATTERY_BUCKET_CAP: float = 12.0
BATTERY_REFILL_PER_SEC: float = 0.35
AC_BUCKET_CAP: float = 32.0
AC_REFILL_PER_SEC: float = 1.50
EMERGENCY_BUCKET_CAP_BATTERY: float = 6.0
EMERGENCY_REFILL_BATTERY: float = 0.15
EMERGENCY_RESERVE_FLOOR_BATTERY: float = 2.0
EMERGENCY_BUCKET_CAP_AC: float = 16.0
EMERGENCY_REFILL_AC: float = 0.50
EMERGENCY_RESERVE_FLOOR_AC: float = 6.0
ISSUED_NONCE_RING_SIZE: int = 64
MAX_U64: int = (1 << 64) - 1
_SYSFS_MAX_BYTES: int = 64
_AC_TYPES: frozenset[str] = frozenset({"mains", "usb", "usb_pd", "usb_c", "usb_dcp", "usb_cdp"})
_TRUSTED_BIN_PREFIXES: tuple[str, ...] = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/bin/",
    "/sbin/",
    "/lib/systemd/",
)
_VERIFIED_BASENAME_ROLES: dict[str, str] = {
    "systemd": "esys",
    "gnome-shell": "esys",
    "kwin_wayland": "esys",
    "kwin_x11": "esys",
    "sway": "esys",
    "Xorg": "esys",
    "pipewire": "esys",
    "wireplumber": "esys",
    "dbus-daemon": "esys",
    "dbus-broker": "esys",
    "hearthd": "esys",
    "apt": "pkg",
    "apt-get": "pkg",
    "dpkg": "pkg",
    "dpkg-query": "pkg",
    "flatpak": "pkg",
    "dnf": "pkg",
    "pacman": "pkg",
    "zypper": "pkg",
    "rpm": "pkg",
    "cargo": "build",
    "rustc": "build",
    "gcc": "build",
    "g++": "build",
    "cc1": "build",
    "cc1plus": "build",
    "collect2": "build",
    "as": "build",
    "ar": "build",
    "ranlib": "build",
    "clang": "build",
    "clang++": "build",
    "cc": "build",
    "ld": "build",
    "make": "build",
    "ninja": "build",
    "git": "build",
    "cmake": "build",
    "firefox": "browser",
    "firefox-esr": "browser",
    "chromium": "browser",
    "chromium-browser": "browser",
    "google-chrome": "browser",
    "borg": "backup",
    "restic": "backup",
    "rsync": "backup",
    "timeshift": "backup",
    "podman": "container",
    "docker": "container",
    "dockerd": "container",
    "containerd": "container",
    "rust-analyzer": "ide",
    "clangd": "ide",
    "code": "ide",
    "keepassxc": "pwdmgr",
    "gpg": "pwdmgr",
    "gpg-agent": "pwdmgr",
    "steam": "gaming",
    "gamescope": "gaming",
}


def mode_thresholds(mode: str) -> tuple[float, float, float, float]:
    """Return `(r1, r2, r3, r4)` log-e thresholds matching Rust `MeshMode::thresholds`."""
    if mode == "strict":
        return (R1_LOG_THRESH_STRICT, R2_LOG_THRESH_STRICT, R3_LOG_THRESH_STRICT, R4_LOG_THRESH_STRICT)
    return (R1_LOG_THRESH, R2_LOG_THRESH, R3_LOG_THRESH, R4_LOG_THRESH)


_FLATPAK_SNAP_BROWSER_PREFIXES: tuple[str, ...] = (
    "/var/lib/flatpak/app/org.mozilla.firefox/",
    "/var/lib/flatpak/app/com.google.Chrome/",
    "/var/lib/flatpak/app/org.chromium.Chromium/",
    "/var/lib/flatpak/app/com.brave.Browser/",
    "/snap/firefox/",
    "/snap/chromium/",
    "/snap/brave/",
)
_GAMING_RUNTIME_PREFIXES: tuple[str, ...] = (
    "/var/lib/flatpak/app/com.valvesoftware.Steam/",
    "/usr/share/steam/",
    "/usr/lib/steam/",
    "/usr/lib/gamescope/",
)
_RUNTIME_BROWSER_BASES: frozenset[str] = frozenset({
    "firefox", "firefox-bin", "firefox-esr", "chromium", "chromium-browser",
    "google-chrome", "chrome", "brave", "brave-browser",
})
_RUNTIME_GAMING_BASES: frozenset[str] = frozenset({
    "steam", "gamescope", "proton", "wine64-preloader",
})


def classify_verified_benign_role(exe_path: str) -> str:
    """Classify a canonical system binary path into a verified benign role (100% parity with Rust).

    Strictly rejects user-writable prefixes (`/tmp/`, `/home/`, `/var/tmp/`) and non-canonical
    paths (`..`, `//`, `/./`, NUL bytes, or trailing `/`).
    """
    if (
        not isinstance(exe_path, str)
        or not exe_path
        or ".." in exe_path
        or "//" in exe_path
        or "/./" in exe_path
        or "\x00" in exe_path
        or exe_path.endswith("/")
    ):
        return ""
    base = exe_path.rsplit("/", 1)[-1]
    if exe_path.startswith(_FLATPAK_SNAP_BROWSER_PREFIXES) and base in _RUNTIME_BROWSER_BASES:
        return "browser"
    if exe_path.startswith(_GAMING_RUNTIME_PREFIXES) and base in _RUNTIME_GAMING_BASES:
        return "gaming"
    if not exe_path.startswith(_TRUSTED_BIN_PREFIXES):
        return ""
    if exe_path.startswith("/usr/lib/hearthav/") or exe_path == "/usr/sbin/hearthd":
        return "esys"
    return _VERIFIED_BASENAME_ROLES.get(base, "")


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
    epistemic_u: float = -1.0
    delta_u_exp: float = -1.0
    dissonance: float = 0.0
    session_key: int = 0
    taint_flags: int = 0
    out_of_envelope: bool = False


@dataclass(frozen=True, slots=True)
class PowerTelemetry:
    """Sanitized power, battery SoC, thermal, and C0-piggyback telemetry."""

    on_ac: bool = True
    soc_frac: float = 1.0
    cpu_temp_c: float = 45.0
    nvme_temp_c: float = 38.0
    c0_piggyback: bool = False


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


def sanitize_u64(value: Any, *, maximum: int = MAX_U64) -> int:
    """Fail-closed bounded non-negative 64-bit integer conversion (full Rust u64 parity)."""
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
    """Detect AC vs Battery posture safely (supports USB-C PD, dual batteries, ignores HID devices).

    Fails safe to `"battery"` when a system battery is present without an online AC adapter
    or explicit `"charging"` status (including `"unknown"` or `"not charging"` battery states).
    """
    root = power_supply_root if power_supply_root is not None else Path("/sys/class/power_supply")
    try:
        entries = sorted(os.scandir(root), key=lambda e: e.name)
    except OSError:
        return "battery"
    saw_system_battery = False
    any_discharging = False
    any_charging = False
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
            bstatus = _read_sysfs_bounded(base / "status")
            if bstatus == "discharging":
                any_discharging = True
            elif bstatus == "charging":
                any_charging = True
    if not saw_system_battery:
        return "ac"
    if any_charging and not any_discharging:
        return "ac"
    return "battery"


REVOCABLE_PERSIST_ROLES: frozenset[str] = frozenset({
    "build",
    "ide",
    "browser",
    "container",
    "backup",
    "pwdmgr",
    "gaming",
    "server",
})
REVOCABLE_CRED_ROLES: frozenset[str] = REVOCABLE_PERSIST_ROLES | frozenset({"pkg"})


def can_grant_esys(ent: Any, pid: int) -> bool:
    """Return True iff `ent` is eligible to hold `E_sys` non-lockout protection (`RC-03`).

    PID 1 and already-protected `E_sys` entities retain protection, while an already-active,
    latched, or discount-revoked non-`E_sys` entity cannot hijack `E_sys` mid-compromise.
    """
    if pid == 1 or ent.esys_protected:
        return True
    return (
        ent.last_pid == 0
        and not ent.latched
        and ent.active_planes_cached == 0
        and ent.peak_log_e_q == 0
        and not ent.discount_revoked
        and not ent.hard_integrity
        and not ent.hard_canary
    )


def has_strong_prior_tactic(
    ent: Any,
    exclude_plane: str,
    tactic: str,
    role: str,
    now_ns: int,
) -> bool:
    """Return True iff another orthogonal plane carries live `tactic` with restored e >= 4.0."""
    d = ROLE_DISCOUNT.get(role, 1.0)
    for p_name in ORTHOGONAL_PLANES:
        if p_name == exclude_plane:
            continue
        ev, ptacs = ent.plane_effective_e(p_name, now_ns)
        if ev <= 1.15 or tactic not in ptacs:
            continue
        orig_e = (1.0 + max(0.0, ev - 1.0) / d) if (not ent.discount_revoked and 0.0 < d < 1.0) else ev
        if orig_e >= 3.9:
            return True
    return False


def repoint_pid_indices(
    pid_index_cold: Any,
    pid_index_latch: dict[tuple[int, int], tuple[int, int]],
    old_lineage: int,
    canonical_key: int,
) -> None:
    """Repoint any PID index entries referencing `old_lineage` to `canonical_key` (`RC-02`)."""
    for k, (ek, ws) in list(pid_index_cold.items()):
        if ek == old_lineage:
            pid_index_cold[k] = (canonical_key, ws)
    for k, (ek, seq) in list(pid_index_latch.items()):
        if ek == old_lineage:
            pid_index_latch[k] = (canonical_key, seq)


def find_pid_entities(
    pid: int,
    start_ns: int,
    synth_key: int,
    pid_index_latch: dict[tuple[int, int], tuple[int, int]],
    pid_index_cold: Any,
    latch: dict[int, Any],
    cold: Any,
) -> list[Any]:
    """Return active entity states associated with `(pid, start_ns)` for role sync (`RC-03`)."""
    pk = (pid, start_ns)
    le = pid_index_latch.get(pk)
    ce = pid_index_cold.get(pk)
    mapped = le[0] if le is not None else (ce[0] if ce is not None else None)
    if mapped is not None:
        ent = latch.get(mapped) or cold.get(mapped)
        if ent is not None:
            return [ent]
    ent = latch.get(synth_key) or cold.get(synth_key)
    if ent is not None:
        return [ent]
    return [
        e for tbl in (latch, cold) for e in tbl.values()
        if e.last_pid == pid and e.last_start_ns == start_ns
    ]


def sanitize_raw_benign_role(raw_role: Any, pid: int) -> str:
    """Fail-closed role filter for untrusted ingest_raw() dicts (strips inline E_sys unless pid == 1)."""
    if not isinstance(raw_role, str) or not raw_role:
        return ""
    if raw_role in ESYS_PROTECTED_ROLES:
        return raw_role if pid == 1 else ""
    return raw_role if raw_role in ROLE_DISCOUNT else ""


def _same_user_and_mnt_ns(pid: int) -> bool:
    """Verify target process shares host user and mount namespaces (fail closed)."""
    try:
        return (
            os.readlink(f"/proc/{pid}/ns/user") == os.readlink("/proc/self/ns/user")
            and os.readlink(f"/proc/{pid}/ns/mnt") == os.readlink("/proc/self/ns/mnt")
        )
    except OSError:
        return False


def read_verified_proc_exe(pid: int) -> str:
    """Read /proc/<pid>/exe and verify namespace, path hygiene, and inode match."""
    if pid <= 1 or not _same_user_and_mnt_ns(pid):
        return ""
    proc_dir = f"/proc/{pid}"
    exe_link = f"{proc_dir}/exe"
    try:
        target = os.readlink(exe_link)
        if (
            not target
            or not target.startswith("/")
            or "\x00" in target
            or target.endswith(" (deleted)")
            or "/../" in target
            or target.endswith("/..")
        ):
            return ""
        st_link = os.stat(exe_link)
        st_path = os.stat(target)
    except OSError:
        return ""
    if (
        not os.path.samestat(st_link, st_path)
        or not stat.S_ISREG(st_link.st_mode)
        or st_link.st_uid != 0
        or (st_link.st_mode & 0o022) != 0
    ):
        return ""
    return target


def should_revoke_benign_discount(
    role: str,
    plane: str,
    tactic: str,
    e_raw: float,
    pre_tactics: set[str],
    pre_planes: int,
    is_new_plane: bool,
    prior_kernel_cred: bool,
    *,
    strong_prior_cred: bool = False,
    strong_prior_persist: bool = False,
    sibling_cred_persist: bool = False,
) -> bool:
    """Return True when a compromised BenignRole must immediately lose contextual discounting."""
    if role not in REVOCABLE_CRED_ROLES:
        return False
    if e_raw >= 3.2 and is_new_plane and tactic == TAC_EXFIL_C2 and (
        strong_prior_cred or strong_prior_persist or sibling_cred_persist
    ):
        return True
    if e_raw < 3.5:
        return False
    if role in REVOCABLE_PERSIST_ROLES and tactic == TAC_PERSISTENCE:
        return True
    has_prior_cred = TAC_CREDENTIAL in pre_tactics
    has_prior_exfil = TAC_EXFIL_C2 in pre_tactics
    if (has_prior_cred and tactic == TAC_EXFIL_C2) or (has_prior_exfil and tactic == TAC_CREDENTIAL):
        return True
    if plane == PLANE_KERNEL and tactic == TAC_CREDENTIAL and e_raw >= 5.0 and pre_planes >= 1 and is_new_plane:
        return True
    return prior_kernel_cred and is_new_plane


def restore_discounted_entity_evidence(ent: Any, role: str, now_ns: int) -> None:
    """Undo prior BenignRole contextual discounting on live non-exempt slots upon revocation."""
    d = ROLE_DISCOUNT.get(role, 1.0)
    if d >= 1.0 or d <= 0.0:
        return
    is_jit = role in JIT_BENIGN_ROLES

    def _skip(plane: str, ev: float) -> bool:
        if plane == PLANE_INTEGRITY:
            return True
        if plane == PLANE_DECEPTION and (ent.hard_canary or ev >= 7.0):
            return True
        if plane == PLANE_MEMORY:
            if not is_jit and ev >= 3.5:
                return True
            if is_jit and ev >= 1.0 + 6.0 * d:
                return True
        return False

    for p_name, pe in ent.planes.items():
        pe.decay_to(
            now_ns,
            tau_slow=(TAU_DECEPTION_SLOW_SECS if p_name == PLANE_DECEPTION else TAU_SLOW_SECS),
        )
        if pe.last_ts_ns > 0:
            ev = max(pe.fast_e, pe.slow_e)
            if ev > 1.05 and not _skip(p_name, ev):
                pe.fast_e = min(1.0 + max(0.0, pe.fast_e - 1.0) / d, MAX_PLANE_E)
                pe.slow_e = min(1.0 + max(0.0, pe.slow_e - 1.0) / d, MAX_PLANE_E)
    for slot in ent.cause_slots:
        if slot.cause_key > 0:
            ev = slot.effective_e(now_ns)
            if ev > 1.05 and not _skip(slot.plane, ev):
                slot.peak_e = min(1.0 + (ev - 1.0) / d, MAX_PLANE_E)
                slot.last_ts_ns = now_ns


def _path_is_writable_mount(path: Path, *, statvfs_fn: Any = os.statvfs) -> bool:
    """True when path (or nearest existing ancestor) is on a writable non-ST_RDONLY mount."""
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    try:
        lst = probe.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        return False
    if stat.S_ISREG(lst.st_mode) and lst.st_nlink != 1:
        return False
    try:
        st = statvfs_fn(str(probe))
    except OSError:
        return False
    if bool(st.f_flag & getattr(os, "ST_RDONLY", 1)):
        return False
    return os.access(str(probe), os.W_OK)


def scoped_heal_writable(
    home_root: Path,
    state_dir: Path | None = None,
    *,
    statvfs_fn: Any = os.statvfs,
) -> bool:
    """True when immune state and >=1 scoped heal target are genuinely healable even if home_root is ST_RDONLY."""
    state_candidates = [p for p in (
        state_dir,
        home_root / ".local/state/hearthav",
        home_root / ".local/state/hearthav-desktop",
    ) if p is not None]
    if not any(_path_is_writable_mount(p, statvfs_fn=statvfs_fn) for p in state_candidates):
        return False
    heal_targets = (
        home_root / ".config/autostart",
        home_root / ".config/systemd/user",
        home_root / ".config/fish",
        home_root / ".ssh",
        home_root / "Documents",
        home_root / ".bashrc",
    )
    return any(_path_is_writable_mount(p, statvfs_fn=statvfs_fn) for p in heal_targets)


def wall_alert_evidence(rule_id: str) -> tuple[str, str, float, str] | None:
    """Map a wall.*/fw.* alert rule to (plane, tactic, e_value, edge_kind) with Rust parity."""
    if rule_id in ("wall.mesh_egress_hold", "wall.mesh_egress_scrutiny", "wall.mesh_watch_ioc"):
        return None
    if rule_id == "wall.agentic_turn_taking":
        return (PLANE_NETWORK, TAC_EXFIL_C2, 4.0, "")
    if rule_id == "fw.feed":
        return (PLANE_NETWORK, TAC_EXFIL_C2, 5.4, "")
    if rule_id.startswith("wall.inbound."):
        return (PLANE_NETWORK, TAC_INITIAL_ACCESS, 5.2, "inbound_srv")
    if "blocked" in rule_id or "isolated" in rule_id:
        return (PLANE_NETWORK, TAC_EXFIL_C2, 5.2, "")
    if rule_id == "wall.cloud_metadata":
        return (PLANE_NETWORK, TAC_CREDENTIAL, 4.8, "")
    if rule_id in ("wall.private_network_fanout", "wall.admin_service", "wall.control_plane"):
        return (PLANE_NETWORK, TAC_LATERAL, 4.0, "")
    if rule_id in (
        "wall.ssh_on_web",
        "wall.tls_on_ssh",
        "wall.tls_stack_mismatch",
        "wall.ssh_stack_mismatch",
        "wall.covert_protocol",
    ):
        return (PLANE_NETWORK, TAC_DEFENSE_EVASION, 3.8, "")
    if rule_id in (
        "wall.asymmetric_egress",
        "wall.sustained_egress",
        "wall.dns_tunnel",
        "wall.interactive_cadence",
        "wall.periodic_egress",
        "wall.multi_destination_cadence",
        "wall.beacon",
        "wall.credential_egress",
    ):
        return (PLANE_NETWORK, TAC_EXFIL_C2, 3.8, "")
    return (PLANE_NETWORK, TAC_EXFIL_C2, 3.4, "")


def sanitize_alert_role(benign_role: str, exe: str, pid: int, read_proc_exe_fn: Any) -> str:
    """Resolve an alert's benign/E_sys role while rejecting spoofed inline E_sys assertions."""
    if benign_role in ESYS_PROTECTED_ROLES:
        if pid == 1:
            return "esys"
        verified_exe = classify_verified_benign_role(exe) if exe else ""
        if verified_exe == "esys":
            return "esys"
        if not exe and pid > 1 and classify_verified_benign_role(read_proc_exe_fn(pid)) == "esys":
            return "esys"
        return ""
    role = benign_role if benign_role in ROLE_DISCOUNT else ""
    if not role and exe:
        role = classify_verified_benign_role(exe)
    if not role and pid > 1:
        role = classify_verified_benign_role(read_proc_exe_fn(pid))
    return role


def mesh_boottime_ns() -> int:
    """Return CLOCK_BOOTTIME nanoseconds (survives suspend/resume) for HearthMesh v2."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def sanitize_unit_opt(value: Any) -> float:
    """Clamp optional unit interval float to [0.0, 1.0]; return -1.0 when unset or non-finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return -1.0
    fv = float(value)
    if not math.isfinite(fv) or fv < 0.0:
        return -1.0
    return min(fv, 1.0)


def sanitize_unit(value: Any, default: float = 0.0) -> float:
    """Clamp float to [0.0, 1.0]; return `default` when non-finite or invalid."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    fv = float(value)
    if not math.isfinite(fv):
        return default
    return min(max(fv, 0.0), 1.0)


def _sanitize_temp(value: Any, default: float, *, hi: float = 120.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    fv = float(value)
    if not math.isfinite(fv) or fv < -20.0 or fv > hi:
        return default
    return fv


def is_forward_tactic_pair(prev_tactic: str, new_tactic: str) -> bool:
    """Return True iff `(prev_tactic -> new_tactic)` follows a forward kill-chain edge."""
    return new_tactic in FORWARD_TACTIC_PAIRS.get(prev_tactic, ())


def hop_attenuation_for_taint(taint_flags: int) -> float:
    """Return taint-conditioned causal hop attenuation matching DESIGN_CONTRACT.md."""
    flags = sanitize_u64(taint_flags, maximum=0xFFFF_FFFF)
    return HOP_ATTENUATION_TAINTED if (flags & TAINT_HIGH_RISK) != 0 else HOP_ATTENUATION


def apply_ai_cadence_boost(
    plane: str,
    tactic: str,
    e_value: float,
    taint_flags: int,
    factors: Any,
) -> tuple[float, int]:
    """Boost high-salience e-value by 1.25x (capped at MAX_PLANE_E) and tag TAINT_AGENT on `fusion.ai_cadence`."""
    salient = tactic in AI_CADENCE_HIGH_SALIENCE_TACTICS or plane == PLANE_MEMORY
    if not salient or not factors:
        return e_value, taint_flags
    if any((item[0] if isinstance(item, (tuple, list)) and item else item) == "fusion.ai_cadence" for item in factors):
        return min(sanitize_e_value(e_value) * 1.25, MAX_PLANE_E), taint_flags | TAINT_AGENT
    return e_value, taint_flags


def find_spawn_parent(
    target_lineage: int,
    entity_key: int,
    latch: dict[int, Any],
    cold: Any,
    pid_index_latch: dict[tuple[int, int], tuple[int, int]],
    pid_index_cold: Any,
) -> Any:
    """Resolve `EdgeKind::Spawn` parent by direct lineage key or zero-ABI `(ppid, pstart)` fallback."""
    parent = latch.get(target_lineage) or cold.get(target_lineage)
    if parent is not None:
        return parent
    for idx_map in (pid_index_latch, pid_index_cold):
        for (pid, start_ns), (ek, _) in idx_map.items():
            if start_ns > 0 and (start_ns ^ ((pid & 0xFFFF_FFFF) << 32)) == target_lineage:
                return None if ek == entity_key else (latch.get(ek) or cold.get(ek))
    return None


def eval_cluster_summary(records: list[Any], eff_fn: Any) -> tuple[float, int, int, int, tuple[str, ...]]:
    """Evaluate SessionCluster with deterministic sort, per-PID cap, `> 0.05` floor, and D1 tactic martingale."""
    live: list[tuple[float, Any]] = []
    for rec in records:
        if rec.pid <= 1 or rec.plane not in PLANE_ORD or rec.tactic not in CLUSTER_HIGH_SALIENCE_TACTICS:
            continue
        eff_le = eff_fn(rec)
        if eff_le > 0.05:
            live.append((eff_le, rec))
    live.sort(
        key=lambda pair: (
            -pair[0],
            -pair[1].ts_ns,
            PLANE_ORD[pair[1].plane],
            TACTIC_ORD[pair[1].tactic],
            pair[1].cause_key,
        )
    )
    pid_used: dict[int, float] = {}
    tactics: set[str] = set()
    pids: set[int] = set()
    plane_tac: dict[str, dict[str, tuple[int, float]]] = {}
    for eff_le, rec in live:
        used = pid_used.get(rec.pid, 0.0)
        rem = max(0.0, MAX_CLUSTER_CONTRIB_PER_PID - used)
        pid_used[rec.pid] = min(MAX_CLUSTER_CONTRIB_PER_PID, used + eff_le)
        pids.add(rec.pid)
        contrib = min(eff_le, rem)
        if contrib <= 0.05:
            continue
        tactics.add(rec.tactic)
        bucket = plane_tac.setdefault(rec.plane, {})
        prev = bucket.get(rec.tactic)
        bucket[rec.tactic] = (rec.ts_ns, contrib) if prev is None else (min(prev[0], rec.ts_ns), max(prev[1], contrib))
    cap_e = math.exp(PER_PLANE_LOG_CAP)
    plane_e: dict[str, float] = {}
    for pl, tmap in plane_tac.items():
        ordered = sorted(((ts, TACTIC_ORD[t], t, math.exp(c)) for t, (ts, c) in tmap.items()), key=lambda x: (x[0], x[1]))
        prev_ts, _, prev_t, run = ordered[0]
        run = min(run, cap_e)
        for ts, _, cur_t, ev in ordered[1:]:
            if max(0, ts - prev_ts) <= CLUSTER_TTL_NS:
                beta = BETA_FWD if is_forward_tactic_pair(prev_t, cur_t) else BETA_REV
                run = min(max(run * (1.0 + beta * (ev - 1.0)), ev), cap_e)
            else:
                run = min(max(run, ev), cap_e)
            prev_t = cur_t
            prev_ts = max(prev_ts, ts)
        plane_e[pl] = math.exp(min(math.log(run), PER_PLANE_LOG_CAP))
    log_e = convex_mixture_log_e(plane_e) if plane_e else 0.0
    return log_e, len(plane_e), len(tactics), len(pids), tuple(sorted(plane_e))


def convex_mixture_log_e(
    plane_e: dict[str, float],
    *,
    exempt_planes: frozenset[str] = frozenset(),
) -> float:
    """Compute exact log-sum-exp convex subset mixture across all 8 orthogonal planes.

    W_NULL=0.02, W_AVG=0.04, W_PAIR=0.04*6 (0.24), W_PROD=0.70 (exact sum 1.00).
    Strictly preserves Ville's anytime-valid inequality under H_0 (E[e_p] <= 1).
    """
    cap_e = math.exp(PER_PLANE_LOG_CAP)
    eff: dict[str, float] = {}
    for p_name in ORDERED_PLANES:
        raw = plane_e.get(p_name, 1.0)
        if not isinstance(raw, (int, float)) or isinstance(raw, bool) or not math.isfinite(raw):
            raw = 1.0
        elif raw < 0.0:
            raw = 0.0
        eff[p_name] = float(raw) if p_name in exempt_planes else min(float(raw), cap_e)

    log_eff = {p_name: (math.log(val) if val > 0.0 else -math.inf) for p_name, val in eff.items()}
    log_terms = [math.log(W_NULL)]
    max_le = max(log_eff.values())
    if math.isfinite(max_le):
        log_avg = (
            max_le
            + math.log(sum(math.exp(lp - max_le) for lp in log_eff.values() if math.isfinite(lp)))
            - math.log(len(ORDERED_PLANES))
        )
        log_terms.append(math.log(W_AVG) + log_avg)
    for pa, pb in COHERENT_PAIRS:
        la, lb = log_eff[pa], log_eff[pb]
        if math.isfinite(la) and math.isfinite(lb):
            log_terms.append(math.log(W_PAIR) + la + lb)
    log_prod = 0.0
    all_pos = True
    for p_name in ORDERED_PLANES:
        lp = log_eff[p_name]
        if not math.isfinite(lp):
            all_pos = False
            break
        log_prod += lp
    if all_pos:
        log_terms.append(math.log(W_PROD) + log_prod)
    max_t = max(log_terms)
    return max_t + math.log(sum(math.exp(t - max_t) for t in log_terms))


_POWER_CACHE_LOCK: tuple[float, PowerTelemetry] | None = None


def read_power_telemetry(
    power_supply_root: Path | None = None,
    thermal_root: Path | None = None,
    nvme_root: Path | None = None,
    *,
    c0_piggyback: bool = False,
    now_s: float | None = None,
    min_interval_s: float = 60.0,
) -> PowerTelemetry:
    """Opportunistic, hardened stdlib sysfs reader cached >= 60 s (zero poll timers)."""
    global _POWER_CACHE_LOCK
    custom_roots = power_supply_root is not None or thermal_root is not None or nvme_root is not None
    ts = time.clock_gettime(time.CLOCK_BOOTTIME) if now_s is None else float(now_s)
    if not custom_roots and _POWER_CACHE_LOCK is not None:
        cached_at, cached = _POWER_CACHE_LOCK
        if 0.0 <= ts - cached_at < max(60.0, min_interval_s):
            if cached.c0_piggyback == bool(c0_piggyback):
                return cached
            return PowerTelemetry(
                on_ac=cached.on_ac,
                soc_frac=cached.soc_frac,
                cpu_temp_c=cached.cpu_temp_c,
                nvme_temp_c=cached.nvme_temp_c,
                c0_piggyback=bool(c0_piggyback),
            )

    ps_root = power_supply_root if power_supply_root is not None else Path("/sys/class/power_supply")
    on_ac = True
    soc_frac = 1.0
    try:
        entries = sorted(os.scandir(ps_root), key=lambda e: e.name)
    except OSError:
        entries = []
        on_ac = False
        soc_frac = 0.80
    saw_sys_bat = False
    any_discharging = False
    any_charging = False
    ac_online = False
    bat_caps: list[float] = []
    for entry in entries[:32]:
        base = ps_root / entry.name
        if _read_sysfs_bounded(base / "scope") == "device":
            continue
        ptype = _read_sysfs_bounded(base / "type")
        if ptype in _AC_TYPES and _read_sysfs_bounded(base / "online") == "1":
            ac_online = True
        elif ptype == "battery":
            saw_sys_bat = True
            bstatus = _read_sysfs_bounded(base / "status")
            if bstatus == "discharging":
                any_discharging = True
            elif bstatus == "charging":
                any_charging = True
            cap_raw = _read_sysfs_bounded(base / "capacity")
            if cap_raw.isdigit():
                bat_caps.append(min(max(int(cap_raw) / 100.0, 0.0), 1.0))
    if ac_online or (not saw_sys_bat and entries):
        on_ac = True
    elif any_charging and not any_discharging:
        on_ac = True
    elif saw_sys_bat:
        on_ac = False
    if bat_caps:
        soc_frac = sum(bat_caps) / len(bat_caps)
    else:
        soc_frac = 1.0 if on_ac else 0.80

    cpu_temp = 45.0
    t_root = thermal_root if thermal_root is not None else Path("/sys/class/thermal")
    try:
        t_entries = sorted(os.scandir(t_root), key=lambda e: e.name)
    except OSError:
        t_entries = []
    cpu_candidates: list[float] = []
    for entry in t_entries[:32]:
        if not entry.name.startswith("thermal_zone"):
            continue
        base = t_root / entry.name
        ztype = _read_sysfs_bounded(base / "type")
        raw_t = _read_sysfs_bounded(base / "temp")
        if not raw_t.lstrip("-").isdigit():
            continue
        temp_c = int(raw_t) / 1000.0
        if 0.0 <= temp_c <= 130.0 and any(k in ztype for k in ("x86_pkg", "cpu", "tctl", "core", "acpitz")):
            cpu_candidates.append(temp_c)
    if cpu_candidates:
        cpu_temp = max(cpu_candidates)

    nvme_temp = 38.0
    n_root = nvme_root if nvme_root is not None else Path("/sys/class/hwmon")
    try:
        n_entries = sorted(os.scandir(n_root), key=lambda e: e.name)
    except OSError:
        n_entries = []
    nvme_candidates: list[float] = []
    for entry in n_entries[:32]:
        base = n_root / entry.name
        if "nvme" not in _read_sysfs_bounded(base / "name"):
            continue
        raw_t = _read_sysfs_bounded(base / "temp1_input")
        if not raw_t.lstrip("-").isdigit():
            continue
        temp_c = int(raw_t) / 1000.0
        if 0.0 <= temp_c <= 110.0:
            nvme_candidates.append(temp_c)
    if nvme_candidates:
        nvme_temp = max(nvme_candidates)

    snap = PowerTelemetry(
        on_ac=on_ac,
        soc_frac=soc_frac,
        cpu_temp_c=cpu_temp,
        nvme_temp_c=nvme_temp,
        c0_piggyback=bool(c0_piggyback),
    )
    if not custom_roots:
        _POWER_CACHE_LOCK = (ts, snap)
    return snap


def shadow_price_lambda(
    telemetry: PowerTelemetry | None = None,
    *,
    power: str = "battery",
    strict_mode: bool = False,
) -> float:
    """Compute smooth thermal/SoC/C0-piggyback shadow price lambda_eff (DESIGN_CONTRACT §5.1)."""
    if telemetry is None:
        on_ac = power == "ac"
        soc = 1.0 if on_ac else 0.80
        cpu_t, nvme_t, piggy = 45.0, 38.0, False
    else:
        on_ac = bool(telemetry.on_ac)
        soc = sanitize_unit(telemetry.soc_frac, 1.0 if on_ac else 0.80)
        cpu_t = _sanitize_temp(telemetry.cpu_temp_c, 45.0, hi=120.0)
        nvme_t = _sanitize_temp(telemetry.nvme_temp_c, 38.0, hi=110.0)
        piggy = bool(telemetry.c0_piggyback)
    if on_ac:
        lam = 0.14 if strict_mode else 0.18
    else:
        lam = (0.28 if strict_mode else 0.35) + 0.65 * ((1.0 - soc) ** 2)
    cpu_over = max(0.0, (cpu_t - (85.0 if on_ac else 75.0)) / 10.0)
    nvme_over = max(0.0, (nvme_t - (68.0 if on_ac else 60.0)) / 10.0)
    lam += min(0.60, 0.30 * cpu_over + 0.30 * nvme_over)
    return lam * (0.20 if piggy else 1.00)


def cue_mi_factor(cue_kind: str, tactic: str = "", plane: str = "") -> float:
    """Return sensor-tactic mutual information factor (1.0..1.6) matching DESIGN_CONTRACT §5.2."""
    if cue_kind == CUE_DEEP_PROBE:
        return 1.55 if plane == PLANE_STATIC else 1.35
    if cue_kind == CUE_MEM_INSPECT:
        return 1.35 if plane in (PLANE_NETWORK, PLANE_KERNEL, PLANE_STATIC, PLANE_DECEPTION) else 1.10
    if cue_kind == CUE_WALL_EGRESS_SCRUTINY:
        return 1.30 if tactic in (TAC_CREDENTIAL, TAC_EXFIL_C2) else 1.10
    if cue_kind == CUE_IMMUNE_PRE_SHADOW:
        return 1.45 if (tactic in (TAC_IMPACT, TAC_DEFENSE_EVASION) or plane == PLANE_DECEPTION) else 1.10
    if cue_kind == CUE_PROBE_SCAN:
        return 1.20
    return 1.10


def compute_evsi_cue(
    cue_kind: str,
    log_e: float,
    e_value: float,
    *,
    epistemic_u: float = -1.0,
    delta_u_exp: float = -1.0,
    dissonance: float = 0.0,
    tactic: str = "",
    plane: str = "",
    active_planes: frozenset[str] | set[str] | tuple[str, ...] = (),
    power: str = "battery",
    strict_mode: bool = False,
    telemetry: PowerTelemetry | None = None,
) -> float:
    """Compute exact EVSI-Cue v2 net score across all 9 cues (DESIGN_CONTRACT §5.2)."""
    if (
        isinstance(log_e, bool)
        or not isinstance(log_e, (int, float))
        or not math.isfinite(log_e)
    ):
        return -1.0
    ev = sanitize_e_value(e_value)
    l_star = R3_LOG_THRESH_STRICT if strict_mode else R3_LOG_THRESH
    x = max(-60.0, min(60.0, float(log_e) - l_star))
    p = 1.0 / (1.0 + math.exp(-x))
    u_opt = sanitize_unit_opt(epistemic_u)
    u_eff = u_opt if u_opt >= 0.0 else (0.65 if 1.5 <= ev < 5.0 else 0.25)
    du_opt = sanitize_unit_opt(delta_u_exp)
    du_eff = du_opt if du_opt >= 0.0 else min(max(u_eff * 0.85, 0.05), 1.0)
    diss = sanitize_unit(dissonance, 0.0)
    u_gap = 4.0 * p * (1.0 - p) + 1.40 * u_eff + 0.80 * diss
    target_plane = CUE_TARGET_PLANE.get(cue_kind, "")
    deep_escalation = cue_kind == CUE_DEEP_PROBE and plane == PLANE_STATIC and ev < 5.0
    novelty = (
        1.0
        if ((not target_plane) or (target_plane not in active_planes) or deep_escalation or diss > 0.35)
        else 0.15
    )
    mi = cue_mi_factor(cue_kind, tactic, plane)
    lam_eff = shadow_price_lambda(telemetry, power=power, strict_mode=strict_mode)
    cost = CUE_ENERGY_COST.get(cue_kind, 1.0)
    return (u_gap * du_eff * novelty * mi) - lam_eff * cost


def compute_deep_probe_voi(
    log_e: float,
    u_fast: float,
    delta_u_exp: float,
    power: str = "battery",
    strict_mode: bool = False,
    gamma: float = 1.60,
    *,
    dissonance: float = 0.0,
    telemetry: PowerTelemetry | None = None,
    active_static: bool = False,
) -> float:
    """Compute EVSI-Cue v2 net score for escalating a file to HearthProbe Deep v1."""
    del gamma
    for val in (log_e, u_fast, delta_u_exp):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            return -1.0
    active = (PLANE_STATIC,) if active_static else ()
    return compute_evsi_cue(
        CUE_DEEP_PROBE,
        float(log_e),
        math.exp(min(max(float(log_e), 0.0), 6.0)),
        epistemic_u=float(u_fast),
        delta_u_exp=float(delta_u_exp),
        dissonance=dissonance,
        plane=PLANE_STATIC,
        active_planes=active,
        power=power,
        strict_mode=strict_mode,
        telemetry=telemetry,
    )


def should_emit_deep_probe(
    obs: Any,
    log_e: float,
    u_fast: float,
    delta_u_exp: float,
    power: str,
    strict_mode: bool,
    *,
    telemetry: PowerTelemetry | None = None,
    active_planes: frozenset[str] | set[str] | tuple[str, ...] = (),
) -> bool:
    """Return True when a static/grey-zone observation justifies a DeepProbe EVSI escalation."""
    if obs is None or not getattr(obs, "independent_physical", True):
        return False
    plane = getattr(obs, "plane", "")
    e_val = sanitize_e_value(getattr(obs, "e_value", 1.0))
    artifact_ino = sanitize_u64(getattr(obs, "artifact_ino", 0))
    obs_u = sanitize_unit_opt(getattr(obs, "epistemic_u", -1.0))
    obs_du = sanitize_unit_opt(getattr(obs, "delta_u_exp", -1.0))
    obs_diss = sanitize_unit(getattr(obs, "dissonance", 0.0), 0.0)
    eff_u = obs_u if obs_u >= 0.0 else u_fast
    eff_du = obs_du if obs_du >= 0.0 else delta_u_exp
    is_grey_static = plane == PLANE_STATIC and 1.0 <= e_val < 5.0
    is_uncertain_artifact = (
        artifact_ino > 0
        and isinstance(eff_u, (int, float))
        and not isinstance(eff_u, bool)
        and math.isfinite(eff_u)
        and eff_u > 0.0
    )
    if not (is_grey_static or is_uncertain_artifact):
        return False
    return compute_evsi_cue(
        CUE_DEEP_PROBE,
        log_e,
        e_val,
        epistemic_u=eff_u,
        delta_u_exp=eff_du,
        dissonance=obs_diss,
        tactic=str(getattr(obs, "tactic", "")),
        plane=str(plane),
        active_planes=active_planes,
        power=power,
        strict_mode=strict_mode,
        telemetry=telemetry,
    ) > 0.0


def _pin_deep_probe_target(target_pid: int) -> Path | None:
    """Resolve /proc/<pid>/exe only when in the same user/mnt namespace and matching host inode."""
    if not _same_user_and_mnt_ns(target_pid):
        return None
    exe_link = f"/proc/{target_pid}/exe"
    try:
        proc_exe = os.readlink(exe_link)
        if not proc_exe or "\x00" in proc_exe or proc_exe.endswith(" (deleted)"):
            return None
        proc_st = os.stat(exe_link)
        st = os.lstat(proc_exe)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or not os.path.samestat(proc_st, st):
        return None
    return Path(proc_exe)


def execute_deep_probe_cue(monitor: Any, target_pid: int) -> None:
    """Defensively submit a `cue.deep_probe` escalation via bounded monitor worker (no raw thread storm).

    Pins `/proc/<pid>/exe`, skips `(deleted)`/missing/non-regular executables, and safely
    no-ops when `hearthprobe_deep` or `monitor.submit_deep_probe` is unavailable.
    """
    if isinstance(target_pid, bool) or not isinstance(target_pid, int) or target_pid <= 1:
        return
    target = _pin_deep_probe_target(target_pid)
    if target is None:
        return
    submit_deep = getattr(monitor, "submit_deep_probe", None)
    if callable(submit_deep):
        try:
            submit_deep(target_pid, target)
        except TypeError:
            try:
                import importlib
                deep_mod = importlib.import_module("hearthprobe_deep")
                deep_probe_file = getattr(deep_mod, "deep_probe_file", None)
            except ImportError:
                return
            if not callable(deep_probe_file):
                return
            cb = getattr(monitor, "on_deep_probe_result", None)

            def _run() -> None:
                try:
                    verdict = deep_probe_file(target)
                except (OSError, ValueError, RuntimeError, TypeError):
                    return
                if callable(cb):
                    try:
                        cb(target_pid, target, verdict)
                    except (OSError, ValueError, RuntimeError, TypeError):
                        pass

            try:
                submit_deep(_run)
            except (OSError, ValueError, RuntimeError, TypeError):
                pass
        except (OSError, ValueError, RuntimeError):
            pass
