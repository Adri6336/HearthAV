# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules, catalogs, config validator, and privacy redactor for HearthMesh v1.

Zero GTK, zero network I/O, zero reverse imports. Maintains 100% rule, cue,
role, and threshold catalog parity with the zero-unsafe Rust core (`hearth-fusion::mesh`).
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

# Constants shared 1:1 with Rust hearth-fusion::mesh
TAU_FAST_SECS: float = 120.0
TAU_SLOW_SECS: float = 86_400.0
PER_PLANE_LOG_CAP: float = 2.15
MAX_PLANE_E: float = 50.0
CAUSE_RING_SLOTS: int = 16
MAX_SLOTS_PER_PLANE: int = 6
R1_LOG_THRESH: float = 1.35
R2_LOG_THRESH: float = 2.45
R3_LOG_THRESH: float = 3.65
R4_LOG_THRESH: float = 5.40
R1_LOG_THRESH_STRICT: float = 1.15
R2_LOG_THRESH_STRICT: float = 2.10
R3_LOG_THRESH_STRICT: float = 3.15
R4_LOG_THRESH_STRICT: float = 4.80
HOP_ATTENUATION: float = 0.78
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
    "flatpak": "pkg",
    "dnf": "pkg",
    "pacman": "pkg",
    "zypper": "pkg",
    "rpm": "pkg",
    "cargo": "build",
    "rustc": "build",
    "gcc": "build",
    "g++": "build",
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
    if not exe_path.startswith(_TRUSTED_BIN_PREFIXES):
        return ""
    if exe_path.startswith("/usr/lib/hearthav/") or exe_path == "/usr/sbin/hearthd":
        return "esys"
    base = exe_path.rsplit("/", 1)[-1]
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


def read_verified_proc_exe(pid: int) -> str:
    """Read /proc/<pid>/exe and verify it resolves to a root-owned, non-writable regular file."""
    if pid <= 1:
        return ""
    exe_link = f"/proc/{pid}/exe"
    try:
        target = os.readlink(exe_link)
        if not target or "\x00" in target or target.endswith(" (deleted)"):
            return ""
        st = os.stat(exe_link)
    except OSError:
        return ""
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:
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
) -> bool:
    """Return True when a compromised BenignRole must immediately lose contextual discounting."""
    if role not in REVOCABLE_CRED_ROLES:
        return False
    if e_raw >= 3.2 and is_new_plane and tactic == TAC_EXFIL_C2 and (strong_prior_cred or strong_prior_persist):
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
        pe.decay_to(now_ns)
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
    if rule_id in ("wall.asymmetric_egress", "wall.sustained_egress", "wall.dns_tunnel"):
        return (PLANE_NETWORK, TAC_EXFIL_C2, 4.5, "")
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
        "wall.interactive_cadence",
        "wall.periodic_egress",
        "wall.multi_destination_cadence",
        "wall.beacon",
        "wall.credential_egress",
    ):
        return (PLANE_NETWORK, TAC_EXFIL_C2, 3.6, "")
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


def _mesh_voi_lambda(power: str, strict_mode: bool) -> float:
    """Return VoI energy price lambda matching Rust `hearth-fusion::mesh::voi`."""
    if power == "battery":
        return 0.40 if strict_mode else 0.55
    return 0.18 if strict_mode else 0.25


def compute_deep_probe_voi(
    log_e: float,
    u_fast: float,
    delta_u_exp: float,
    power: str = "battery",
    strict_mode: bool = False,
    gamma: float = 1.60,
) -> float:
    """Compute net Value-of-Information for escalating a file to HearthProbe Deep v1.

    Parity formula with Rust `VoiGovernor::try_emit_deep_cue`:
        (max(0, log_e) + gamma * clamp(u_fast, 0, 1)) * clamp(delta_u_exp, 0, 1) - lambda * 4.50
    """
    le = float(log_e) if isinstance(log_e, (int, float)) and not isinstance(log_e, bool) and math.isfinite(log_e) else 0.0
    uf = float(u_fast) if isinstance(u_fast, (int, float)) and not isinstance(u_fast, bool) and math.isfinite(u_fast) else 0.0
    du = float(delta_u_exp) if isinstance(delta_u_exp, (int, float)) and not isinstance(delta_u_exp, bool) and math.isfinite(delta_u_exp) else 0.0
    gm = float(gamma) if isinstance(gamma, (int, float)) and not isinstance(gamma, bool) and math.isfinite(gamma) else 1.60
    le_pos = max(0.0, le)
    uf_c = min(max(uf, 0.0), 1.0)
    du_c = min(max(du, 0.0), 1.0)
    gm_c = max(0.0, gm)
    lam = _mesh_voi_lambda(power, bool(strict_mode))
    return (le_pos + gm_c * uf_c) * du_c - lam * CUE_ENERGY_COST[CUE_DEEP_PROBE]


def should_emit_deep_probe(
    obs: Any,
    log_e: float,
    u_fast: float,
    delta_u_exp: float,
    power: str,
    strict_mode: bool,
) -> bool:
    """Return True when a static/grey-zone observation justifies a DeepProbe VoI escalation."""
    if obs is None or not getattr(obs, "independent_physical", True):
        return False
    plane = getattr(obs, "plane", "")
    e_val = sanitize_e_value(getattr(obs, "e_value", 1.0))
    artifact_ino = sanitize_u64(getattr(obs, "artifact_ino", 0))
    is_grey_static = plane == PLANE_STATIC and 1.0 <= e_val < 5.0
    is_uncertain_artifact = artifact_ino > 0 and isinstance(u_fast, (int, float)) and not isinstance(u_fast, bool) and math.isfinite(u_fast) and u_fast > 0.0
    if not (is_grey_static or is_uncertain_artifact):
        return False
    return compute_deep_probe_voi(log_e, u_fast, delta_u_exp, power=power, strict_mode=strict_mode) > 0.0


def execute_deep_probe_cue(monitor: Any, target_pid: int) -> None:
    """Defensively execute a `cue.deep_probe` escalation for `target_pid` without blocking.

    Pins `/proc/<pid>/exe`, skips `(deleted)`/missing/non-regular executables, and safely
    no-ops when `hearthprobe_deep` is not installed yet.
    """
    if isinstance(target_pid, bool) or not isinstance(target_pid, int) or target_pid <= 1:
        return
    try:
        import importlib
        deep_mod = importlib.import_module("hearthprobe_deep")
        deep_probe_file = getattr(deep_mod, "deep_probe_file", None)
    except ImportError:
        return
    if not callable(deep_probe_file):
        return
    try:
        proc_exe = os.readlink(f"/proc/{target_pid}/exe")
    except OSError:
        return
    if not proc_exe or "\x00" in proc_exe or proc_exe.endswith(" (deleted)"):
        return
    try:
        st = os.stat(proc_exe)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        return
    target = Path(proc_exe)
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

    submit_deep = getattr(monitor, "submit_deep_probe", None)
    if callable(submit_deep):
        try:
            submit_deep(_run)
        except (OSError, ValueError, RuntimeError, TypeError):
            pass
        return
    import threading
    try:
        threading.Thread(target=_run, name="hearthprobe-deep-cue", daemon=True).start()
    except (OSError, RuntimeError):
        pass
