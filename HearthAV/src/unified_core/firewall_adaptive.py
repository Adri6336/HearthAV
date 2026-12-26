# SPDX-License-Identifier: GPL-2.0-only
"""HearthWall v2 adaptive firewall policy, battery-profile & plain-English telemetry bridge.

Pure unprivileged Layer-1/2 helper for HearthAV desktop, CLI, and audit views:
  - Validates typed HearthWall v2 adaptive inbound firewall settings fail-closed
    (no shell commands, file paths, or raw peer inputs accepted).
  - Detects laptop AC vs. battery power state via read-only `/sys/class/power_supply`
    so `EB-Mirage` radio-tail budgets scale automatically without polling timers.
  - Maps static `hearth-wall::inbound` rule labels to plain-English explanations
    and MITRE ATT&CK Linux reconnaissance/defense tags with zero IP or payload PII.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

VALID_MODES = frozenset({"off", "shadow", "adaptive", "strict"})
VALID_POWER_PROFILES = frozenset({"auto", "battery", "ac"})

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
        "summary": "Multiple addresses in the same IPv4 /24 or IPv6 /64 prefix coordinated probes across closed ports; normal open-service users remain unaffected.",
    },
    "wall.stealth_os_fingerprint_scan": {
        "title": "Stealth TCP flag / OS fingerprint scan blocked",
        "severity": "high",
        "mitre": "T1595.002",
        "summary": "Non-standard TCP flag combinations (NULL, FIN, XMAS, or anomalous stack-fingerprinting options) were dropped before reaching local sockets.",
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
        "summary": "A peer sent a mismatched protocol banner split across tiny TCP segments to an open service port.",
    },
    "wall.slowloris_exhaustion": {
        "title": "Slowloris connection exhaustion blocked",
        "severity": "high",
        "mitre": "T1499.002",
        "summary": "A peer opened many stalled partial-header requests against an exposed service to exhaust slots at low packet rate.",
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
    slow_scan_tau_hours: int = 6
    max_fixed_memory_kib: int = 512

    def effective_power_profile(self, *, power_supply_root: Path = Path("/sys/class/power_supply")) -> str:
        """Resolve `auto` power profile via read-only Linux sysfs (`battery` or `ac`)."""
        if self.power_profile in ("battery", "ac"):
            return self.power_profile
        return detect_linux_power_profile(power_supply_root=power_supply_root)


def validate_config(raw: dict[str, Any] | None) -> AdaptiveWallConfig:
    """Validate untrusted settings dictionary fail-closed into `AdaptiveWallConfig`."""
    if raw is None:
        return AdaptiveWallConfig()
    if not isinstance(raw, dict):
        raise ValueError("Adaptive firewall config must be a mapping")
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

    return AdaptiveWallConfig(
        mode=mode,
        power_profile=power_profile,
        deception_enabled=deception,
        mirage_tx_cap_battery_pps=_int_bound("mirage_tx_cap_battery_pps", 8, 1, 16),
        mirage_tx_cap_ac_pps=_int_bound("mirage_tx_cap_ac_pps", 64, 1, 128),
        slow_scan_tau_hours=_int_bound("slow_scan_tau_hours", 6, 1, 24),
        max_fixed_memory_kib=_int_bound("max_fixed_memory_kib", 512, 256, 1024),
    )


def detect_linux_power_profile(*, power_supply_root: Path = Path("/sys/class/power_supply")) -> str:
    """Detect whether the Linux host is on AC mains (`ac`) or battery (`battery`).

    Reads at most 16 sysfs entries safely without executing subprocesses or
    network calls. Defaults to `battery` (conservative energy cap) if a battery
    is present and no mains supply reports `online == 1`; defaults to `ac` on
    desktops/servers with no battery entries.
    """
    if not power_supply_root.is_dir():
        return "ac"
    saw_battery = False
    saw_mains_online = False
    try:
        entries = sorted(power_supply_root.iterdir())[:16]
    except OSError:
        return "battery"
    for entry in entries:
        type_file = entry / "type"
        try:
            kind = type_file.read_text(encoding="ascii", errors="ignore").strip().lower()
        except OSError:
            continue
        if kind == "battery":
            saw_battery = True
        elif kind == "mains":
            try:
                online = (entry / "online").read_text(encoding="ascii", errors="ignore").strip()
            except OSError:
                continue
            if online == "1":
                saw_mains_online = True
    if saw_mains_online:
        return "ac"
    return "battery" if saw_battery else "ac"


def describe_inbound_rule(rule: str) -> dict[str, str]:
    """Return strictly static, privacy-safe desktop metadata for an inbound rule label.

    Unknown or malformed labels never echo caller input back into UI or audit logs.
    """
    entry = INBOUND_RULE_CATALOG.get(rule)
    if entry is not None:
        return dict(entry)
    return {
        "title": "Inbound network defense event",
        "severity": "low",
        "mitre": "T1046",
        "summary": "HearthWall v2 recorded a bounded local network defense observation.",
    }


def redact_inbound_telemetry(rule: str, score: int, level: str) -> dict[str, Any]:
    """Build a strictly redacted desktop/MCP advisory record with zero raw IP/payload PII."""
    info = describe_inbound_rule(rule)
    safe_rule = rule if rule in INBOUND_RULE_CATALOG else "wall.inbound_observation"
    bounded_score = max(0, min(100, int(score))) if not isinstance(score, bool) else 0
    safe_level = level if level in ("pass", "observe", "throttle", "sever", "freeze") else "observe"
    return {
        "rule": safe_rule,
        "title": info["title"],
        "severity": info["severity"],
        "mitre": info["mitre"],
        "summary": info["summary"],
        "score": bounded_score,
        "level": safe_level,
    }
