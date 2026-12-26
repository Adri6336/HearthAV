# SPDX-License-Identifier: GPL-2.0-only
"""HearthWall v2 adaptive firewall policy, battery-profile & plain-English telemetry bridge.

Pure unprivileged Layer-1/2 helper for HearthAV desktop, CLI, and audit views:
  - Validates typed HearthWall v2 adaptive inbound firewall settings fail-closed
    (no shell commands, file paths, non-string keys, or incoherent battery/AC caps).
  - Detects laptop AC vs. battery power state via symlink-safe (`O_NOFOLLOW`),
    size-bounded (`<= 64 B`) reads of `/sys/class/power_supply`, ignoring peripheral
    wireless device batteries (`scope=Device`, e.g. mice/keyboards).
  - Maps static `hearth-wall::inbound` rule labels to plain-English explanations
    and MITRE ATT&CK Linux reconnaissance/defense tags with zero IP or payload PII,
    never crashing on malformed/non-hashable/NaN/Inf telemetry inputs (`RC-14`).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import stat
from typing import Any

VALID_MODES = frozenset({"off", "shadow", "adaptive", "strict"})
VALID_POWER_PROFILES = frozenset({"auto", "battery", "ac"})
MAX_SYSFS_ENTRIES = 64
MAX_SYSFS_READ_BYTES = 64

# Static, privacy-safe rule catalog aligned 1:1 with HearthAV/core/crates/hearth-wall/src/inbound/
INBOUND_RULE_CATALOG: dict[str, dict[str, str]] = {
    "wall.etrw_port_scan": {
        "title": "Port scan blocked",
        "severity": "medium",
        "mitre": "T1046",
        "summary": "A remote host probed multiple closed ports in a short window; HearthWall v2 absorbed or deceived the probe without exposing active services.",
    },
    "wall.slow_apt_recon": {
        "title": "Low-and-slow APT reconnaissance detected",
        "severity": "high",
        "mitre": "T1595.001",
        "summary": "A remote peer probed distinct closed ports slowly over hours to evade standard rate limits; detected via dual-scale continuous-time e-TRW tracking.",
    },
    "wall.distributed_prefix_sweep": {
        "title": "Coordinated subnet sweep detected",
        "severity": "high",
        "mitre": "T1595.001",
        "summary": "Multiple addresses in the same IPv4 /24-/20 or IPv6 /64-/48 prefix coordinated probes across closed ports; normal open-service users remain unaffected.",
    },
    "wall.stealth_os_fingerprint_scan": {
        "title": "Stealth TCP flag / OS fingerprint scan blocked",
        "severity": "high",
        "mitre": "T1595.002",
        "summary": "Non-standard TCP flag combinations (NULL, FIN, XMAS, Maimon, or anomalous stack-fingerprinting options) were dropped before reaching local sockets.",
    },
    "wall.lan_lateral_recon": {
        "title": "Local-network lateral movement probe detected",
        "severity": "critical",
        "mitre": "T1046",
        "summary": "A device on your local network probed administrative ports (such as SSH, SMB, RDP, or Docker); check other devices on your Wi-Fi or LAN.",
    },
    "wall.neighbor_conflict": {
        "title": "ARP / Neighbor spoofing conflict blocked",
        "severity": "critical",
        "mitre": "T1557.002",
        "summary": "A frame claimed a pinned local gateway or neighbor IP using an unexpected hardware MAC address and was dropped at ingress.",
    },
    "wall.ndp_neighbor_conflict": {
        "title": "IPv6 Neighbor Discovery spoofing blocked",
        "severity": "critical",
        "mitre": "T1557.002",
        "summary": "An IPv6 NDP advertisement conflicted with a pinned router/neighbor link-layer address and was dropped.",
    },
    "wall.quarantined_peer_drop": {
        "title": "Verified attacker traffic dropped",
        "severity": "high",
        "mitre": "T1046",
        "summary": "Subsequent packets from a cryptographically verified hostile peer were dropped during its bounded quarantine window.",
    },
    "wall.udp_service_recon": {
        "title": "Unsolicited UDP service scan detected",
        "severity": "medium",
        "mitre": "T1046",
        "summary": "Repeated unsolicited UDP probes hit closed service ports while legitimate WebRTC, gaming, DNS, and LAN discovery traffic stayed uninterrupted.",
    },
    "wall.normalization_evasion_drop": {
        "title": "Malformed firewall-evasion packet dropped",
        "severity": "high",
        "mitre": "T1205",
        "summary": "An evasive packet (illegal TCP flags, IPv6 RH0, excessive extension headers, IPv4-mapped IPv6, or tiny TCP fragment) was dropped inline.",
    },
    "wall.service_preauth_probe": {
        "title": "Exposed service pre-authentication probing blocked",
        "severity": "high",
        "mitre": "T1110",
        "summary": "Repeated aborted pre-authentication connection probes hit an open service without disrupting authenticated users.",
    },
    "wall.service_cve_probe": {
        "title": "Vulnerability / secret-path probe blocked",
        "severity": "high",
        "mitre": "T1190",
        "summary": "An automated request probed sensitive paths (such as .env, .git, or CGI traversal) against a local listening service.",
    },
    "wall.service_ja4_scanner": {
        "title": "Automated TLS scanner client blocked",
        "severity": "medium",
        "mitre": "T1595.002",
        "summary": "Repeated automated scanner TLS fingerprints probed an exposed local service.",
    },
    "wall.protocol_confusion_split": {
        "title": "Split-packet protocol smuggling blocked",
        "severity": "high",
        "mitre": "T1571",
        "summary": "A peer sent a mismatched or split protocol banner to an exposed local service port.",
    },
    "wall.slowloris_exhaustion": {
        "title": "Slowloris connection exhaustion blocked",
        "severity": "high",
        "mitre": "T1499.002",
        "summary": "A peer held many concurrent stalled partial-header requests open against an exposed service.",
    },
    "wall.mirage_handshake_verified": {
        "title": "Confirmed attacker trapped by Cryptographic Mirage",
        "severity": "high",
        "mitre": "T1046",
        "summary": "A non-spoofed scanner completed a stateless SipHash-2-4 SYN-cookie handshake on a closed port, proving return-routability and entering a zero-window tarpit.",
    },
    "wall.mirage_exploit_capture": {
        "title": "Active exploit probe captured on Phantom Decoy",
        "severity": "critical",
        "mitre": "T1190",
        "summary": "A cryptographically verified attacker sent an active exploit payload to a zero-socket closed-port phantom decoy; the peer was quarantined with zero impact on real services.",
    },
}


@dataclass(frozen=True)
class AdaptiveWallConfig:
    """Validated, fail-closed HearthWall v2 adaptive inbound configuration."""

    mode: str = "shadow"
    power_profile: str = "auto"
    deception_enabled: bool = True
    mirage_tx_cap_battery_pps: int = 8
    mirage_tx_cap_ac_pps: int = 64
    slow_scan_tau_hours: int = 24
    max_fixed_memory_kib: int = 512

    def effective_power_profile(self, *, power_supply_root: Path = Path("/sys/class/power_supply")) -> str:
        """Resolve `auto` power profile via symlink-safe Linux sysfs (`battery` or `ac`)."""
        if self.power_profile in ("battery", "ac"):
            return self.power_profile
        return detect_linux_power_profile(power_supply_root=power_supply_root)


def validate_config(raw: dict[str, Any] | None) -> AdaptiveWallConfig:
    """Validate untrusted settings dictionary fail-closed into `AdaptiveWallConfig`."""
    if raw is None:
        return AdaptiveWallConfig()
    if not isinstance(raw, dict):
        raise ValueError("Adaptive firewall config must be a mapping")
    if not all(isinstance(k, str) for k in raw.keys()):
        raise ValueError("Adaptive firewall config keys must all be strings")
    allowed_keys = {
        "mode",
        "power_profile",
        "deception_enabled",
        "mirage_tx_cap_battery_pps",
        "mirage_tx_cap_ac_pps",
        "slow_scan_tau_hours",
        "max_fixed_memory_kib",
    }
    unknown = set(raw.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"Unknown adaptive firewall fields: {sorted(unknown)}")

    mode = raw.get("mode", "shadow")
    if not isinstance(mode, str) or mode not in VALID_MODES:
        raise ValueError("Invalid adaptive firewall mode")
    power_profile = raw.get("power_profile", "auto")
    if not isinstance(power_profile, str) or power_profile not in VALID_POWER_PROFILES:
        raise ValueError("Invalid adaptive firewall power_profile")
    deception = raw.get("deception_enabled", True)
    if not isinstance(deception, bool):
        raise ValueError("deception_enabled must be boolean")

    def _int_bound(key: str, default: int, lo: int, hi: int) -> int:
        val = raw.get(key, default)
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            raise ValueError(f"{key} must be an integer in [{lo}, {hi}]")
        return val

    bat_pps = _int_bound("mirage_tx_cap_battery_pps", 8, 1, 16)
    ac_pps = _int_bound("mirage_tx_cap_ac_pps", 64, 1, 128)
    if bat_pps > ac_pps:
        raise ValueError("mirage_tx_cap_battery_pps must not exceed mirage_tx_cap_ac_pps")

    return AdaptiveWallConfig(
        mode=mode,
        power_profile=power_profile,
        deception_enabled=deception,
        mirage_tx_cap_battery_pps=bat_pps,
        mirage_tx_cap_ac_pps=ac_pps,
        slow_scan_tau_hours=_int_bound("slow_scan_tau_hours", 24, 1, 48),
        max_fixed_memory_kib=_int_bound("max_fixed_memory_kib", 512, 256, 1024),
    )


def _read_sysfs_attr_bounded(path: Path) -> str | None:
    """Read at most 64 bytes from a regular sysfs attribute without following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = os.read(fd, MAX_SYSFS_READ_BYTES)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return raw.decode("ascii", errors="ignore").strip().lower()


def detect_linux_power_profile(*, power_supply_root: Path = Path("/sys/class/power_supply")) -> str:
    """Detect whether the Linux host is on AC mains (`ac`) or system battery (`battery`).

    Reads up to 64 sysfs entries with `O_NOFOLLOW`/`O_NONBLOCK` and a 64-byte cap,
    ignores peripheral wireless batteries (`scope == "device"`), and recognizes both
    barrel AC (`Mains`) and USB-C PD chargers (`USB_PD`/`USB_C`/battery `Charging`) (`RC-14`, `RC-21`).
    """
    if not power_supply_root.is_dir():
        return "ac"
    saw_system_battery = False
    saw_battery_external_powered = False
    saw_battery_discharging = False
    saw_external_online = False
    try:
        entries = sorted(power_supply_root.iterdir())[:MAX_SYSFS_ENTRIES]
    except OSError:
        return "battery"
    for entry in entries:
        kind = _read_sysfs_attr_bounded(entry / "type")
        if kind is None:
            continue
        if kind == "battery":
            scope = _read_sysfs_attr_bounded(entry / "scope")
            if scope == "device":
                continue  # Wireless mouse / keyboard / headset peripheral battery
            saw_system_battery = True
            status = _read_sysfs_attr_bounded(entry / "status")
            if status in ("charging", "full", "not charging"):
                saw_battery_external_powered = True
            elif status == "discharging":
                saw_battery_discharging = True
        elif kind in ("mains", "usb_pd", "usb_c", "usb_pd_drp", "usb_dcp", "usb_cdp", "usb_aca"):
            online = _read_sysfs_attr_bounded(entry / "online")
            if online == "1":
                saw_external_online = True
        elif kind == "usb":
            online = _read_sysfs_attr_bounded(entry / "online")
            if online == "1":
                usb_type = _read_sysfs_attr_bounded(entry / "usb_type") or ""
                if any(tok in usb_type for tok in ("[pd]", "[pd_drp]", "[pd_pps]", "[dcp]", "[cdp]")):
                    saw_external_online = True
    if saw_external_online:
        return "ac"
    if saw_system_battery:
        if saw_battery_external_powered and not saw_battery_discharging:
            return "ac"
        return "battery"
    return "ac"


def describe_inbound_rule(rule: Any) -> dict[str, str]:
    """Return strictly static, privacy-safe desktop metadata for an inbound rule label.

    Non-string, unhashable, unknown, or oversized labels never crash or echo input (`RC-14`).
    """
    if isinstance(rule, str) and len(rule) <= 128:
        entry = INBOUND_RULE_CATALOG.get(rule)
        if entry is not None:
            return dict(entry)
    return {
        "title": "Inbound network defense event",
        "severity": "low",
        "mitre": "T1046",
        "summary": "HearthWall v2 recorded a bounded local network defense observation.",
    }


def redact_inbound_telemetry(rule: Any, score: Any, level: Any) -> dict[str, Any]:
    """Build a strictly redacted desktop/MCP advisory record with zero raw IP/payload PII."""
    info = describe_inbound_rule(rule)
    safe_rule = (
        rule
        if isinstance(rule, str) and len(rule) <= 128 and rule in INBOUND_RULE_CATALOG
        else "wall.inbound_observation"
    )
    bounded_score = 0
    if isinstance(score, int) and not isinstance(score, bool):
        bounded_score = max(0, min(100, score))
    elif isinstance(score, float) and math.isfinite(score):
        bounded_score = max(0, min(100, int(score)))
    safe_level = (
        level
        if isinstance(level, str) and level in ("pass", "observe", "throttle", "sever", "freeze")
        else "observe"
    )
    return {
        "rule": safe_rule,
        "title": info["title"],
        "severity": info["severity"],
        "mitre": info["mitre"],
        "summary": info["summary"],
        "score": bounded_score,
        "level": safe_level,
    }
