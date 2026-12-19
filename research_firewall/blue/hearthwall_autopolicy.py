#!/usr/bin/env python3
"""
HearthWall Pillar E — Autonomous Fire-and-Forget Policy Synthesis,
Anti-Poisoning Conformal Calibration & Graduated Containment Engine (H9 & H10).

Design invariants:
- Zero modal popups (`modal_popups_emitted == 0` structurally guaranteed).
- Tier-0 distro provenance autonomous synthesis across all 8 capability classes:
  OFFLINE_APP, LOOPBACK_ONLY, LAN_SERVICE, SYSTEM_UPDATER, WEB_BROWSER,
  DEV_TOOL, VPN_TUNNEL, UNTRUSTED_NEW.
- Mathematical anti-poisoning conformal calibration:
  1. Strict provenance & untainted gating.
  2. Per-epoch drift cap (<= 3%) and immutable anchor cumulative ceiling (<= 15%).
  3. Two-sided Page CUSUM + monotonic slow-drift ("boiling-frog") detector with
     automatic baseline freeze and clean anchor reversion.
  4. Per-binary / per-UID / per-cgroup Sybil weight capping.
  5. Bounded Mondrian conformal p-values (<= 512 floats per stratum, O(1) memory).
- Multi-pillar evidence fusion:
  - Tier-0 hard invariants -> immediate L3/L4.
  - Brown-corrected Fisher chi-squared p-value combination.
  - Exponentially decayed Wald SPRT.
  - Vovk conformal power martingale (Page-Vovk change-point form).
- Graduated 5-level containment (L0..L4) with 0.0% accidental user lockout,
  management/SSH immunity, and Non-Intrusive Canary Health Watchdog with automatic
  rollback on connectivity-breaking global mutations.
- Bounded memory (<= 4 MiB), sub-millisecond decisions, deterministic canonical JSON logs.
"""

from __future__ import annotations

import bisect
import collections
import copy
import dataclasses
import enum
import functools
import hashlib
import ipaddress
import json
import math
import re
import time
from typing import Any, Deque, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union


# ---------------------------------------------------------------------------
# Strict RFC 8259 Text & Float Hygiene Helpers (Cycle 8 Pillar G hardening)
# ---------------------------------------------------------------------------

_POLICY_ANSI_MULTIBYTE_RE = re.compile(
    r"(?:\x1b\[[0-?]*[ -/]*[@-~])"
    r"|(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))"
    r"|(?:\x1b[PX^_][^\x1b]*(?:\x1b\\))"
    r"|(?:\x9b[0-?]*[ -/]*[@-~])"
    r"|(?:\x9d[^\x07\x9c]*(?:\x07|\x9c))"
)
_POLICY_ANSI_2BYTE_RE = re.compile(r"\x1b[@-Z\\-_]")
_POLICY_ESCAPED_ANSI_BIDI_RE = re.compile(
    r"(?:\\u001b|\\x1b)(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\\]*(?:\\u0007|\\x07|\\u001b\\\\)?)?"
    r"|(?:\\u009b|\\x9b)(?:[0-?]*[ -/]*[@-~])?"
    r"|(?:\\u009d|\\x9d)"
    r"|\\u202[89a-e]"
    r"|\\u206[6-9]"
    r"|\\u061c"
    r"|\\u200[b-f]"
    r"|\\ufeff",
    re.IGNORECASE,
)
_POLICY_UNSAFE_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\ud800-\udfff\U000e0000-\U000e007f]"
)


def _sanitize_policy_text(value: Any, max_len: int = 512) -> str:
    """Strip C0/C1 control chars, raw/nested/escaped ANSI CSI/OSC, and Unicode Bidi overrides."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    for _ in range(8):
        nxt = _POLICY_ANSI_MULTIBYTE_RE.sub("", text)
        nxt = _POLICY_ESCAPED_ANSI_BIDI_RE.sub("", nxt)
        if nxt == text:
            break
        text = nxt
    text = _POLICY_ANSI_2BYTE_RE.sub("", text)
    text = _POLICY_UNSAFE_CHARS_RE.sub("", text)
    if len(text) > max_len:
        text = text[:max_len]
    return text


def _safe_finite_float(val: Any, default: float = 0.0, lo: float = -1e15, hi: float = 1e15) -> float:
    """Coerce numeric value to a finite float clamped to [lo, hi] for strict RFC 8259 JSON."""
    try:
        f = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(f):
        return default
    if f < lo:
        return lo
    if f > hi:
        return hi
    return f


# ---------------------------------------------------------------------------
# Core Enums & Constants (ABI-aligned with Pillars A-D)
# ---------------------------------------------------------------------------

class ProvTier(enum.IntEnum):
    TIER0_DISTRO_VERIFIED = 0
    TIER0_SIGNED_DISTRO = 0
    TIER1_SYSTEM_LOCAL = 1
    TIER2_USER_TRUSTED = 2
    TIER3_UNPACKAGED_OR_DOWNLOAD = 3
    TIER3_UNTRUSTED = 3


class TaintMask(enum.IntFlag):
    NONE = 0
    MEMFD = 1 << 0
    LD_PRELOAD = 1 << 1
    PTRACE = 1 << 2
    UNPACKAGED = 1 << 3
    DOWNLOADS = 1 << 4
    SCM_RIGHTS_UNTRUSTED = 1 << 5
    PRIV_ESC = 1 << 6
    RAW_SOCK = 1 << 7
    IO_URING_NET = 1 << 8
    STDIN_IS_SOCK = 1 << 9
    DELETED_EXE = 1 << 10
    ENV_INJECT = 1 << 11
    ANON_EXEC_MMAP = 1 << 12
    UNVERIFIED_SCRIPT = 1 << 13
    BPF_TAMPER = 1 << 14
    ALL_15 = (1 << 15) - 1


CRITICAL_EGRESS_TAINTS = (
    TaintMask.MEMFD
    | TaintMask.SCM_RIGHTS_UNTRUSTED
    | TaintMask.BPF_TAMPER
)

INJECTION_TAINTS = (
    TaintMask.MEMFD
    | TaintMask.LD_PRELOAD
    | TaintMask.PTRACE
    | TaintMask.SCM_RIGHTS_UNTRUSTED
    | TaintMask.ANON_EXEC_MMAP
    | TaintMask.DELETED_EXE
)


def _coerce_taint(val: Any) -> TaintMask:
    try:
        return TaintMask(int(val) & int(TaintMask.ALL_15))
    except (TypeError, ValueError, OverflowError):
        return TaintMask.NONE


class CapabilityClass(enum.IntEnum):
    OFFLINE_APP = 0
    LOOPBACK_ONLY = 1
    LAN_SERVICE = 2
    SYSTEM_UPDATER = 3
    WEB_BROWSER = 4
    DEV_TOOL = 5
    VPN_TUNNEL = 6
    UNTRUSTED_NEW = 7


class ResponseLevel(enum.IntEnum):
    L0_PASS = 0
    L1_TELEMETRY_INSPECT = 1
    L2_THROTTLE_PIVOT_BLOCK = 2
    L3_SURGICAL_FLOW_SEVER = 3
    L4_LINEAGE_CGROUP_FREEZE = 4


class NetScope(enum.IntEnum):
    LOOPBACK = 0
    CLOUD_METADATA = 1
    CONTAINER_BRIDGE = 2
    LINK_LOCAL = 3
    LAN_PRIVATE = 4
    CGNAT_MESH = 5
    MULTICAST = 6
    PUBLIC_WAN = 7


L4_ICMP = 1
L4_IPIP = 4
L4_TCP = 6
L4_UDP = 17
L4_IPV6_SIT = 41
L4_GRE = 47
L4_ESP = 50
L4_ICMPV6 = 58
L4_RAW = 255

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_NETLINK = 16
AF_PACKET = 17
AF_BLUETOOTH = 31
AF_VSOCK = 40
AF_XDP = 44

ENCAP_PROTOS: FrozenSet[int] = frozenset({L4_IPIP, L4_IPV6_SIT, L4_GRE, L4_ESP})
ENCAP_UDP_PORTS: FrozenSet[int] = frozenset({4789, 6080, 6081})

# Cloud metadata endpoints (AWS, ECS, Azure WireServer, AWS IPv6, Alibaba, GCP)
CLOUD_METADATA_IPS: FrozenSet[str] = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "168.63.129.16",
    "100.100.100.200",
    "169.254.169.253",
    "fd00:ec2::254",
})
CLOUD_METADATA_DOMAINS: FrozenSet[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
})

# High-value lateral pivot & admin ports blocked for browsers/updaters/untrusted
ADMIN_PIVOT_PORTS: FrozenSet[int] = frozenset({
    22,     # SSH
    23,     # Telnet
    135,    # MSRPC
    139,    # NetBIOS
    445,    # SMB
    2375,   # Docker API plaintext
    2376,   # Docker API TLS
    2379,   # etcd
    2380,   # etcd peer
    3306,   # MySQL
    3389,   # RDP
    5432,   # PostgreSQL
    5900,   # VNC
    5985,   # WinRM HTTP
    5986,   # WinRM HTTPS
    6379,   # Redis
    6443,   # Kubernetes API
    9200,   # Elasticsearch
    10250,  # Kubelet API
    10255,  # Kubelet read-only
    27017,  # MongoDB
})

SENSITIVE_UNIX_SOCKETS: FrozenSet[str] = frozenset({
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/run/systemd/private",
    "/var/run/libvirt/libvirt-sock",
})

STANDARD_DEV_LOOPBACK_PORTS: FrozenSet[int] = frozenset({
    3000, 3001, 4000, 4200, 5000, 5173, 5174, 5432, 6379,
    8000, 8080, 8081, 8443, 8888, 9000, 9090, 9229,
})

# Standard calibration dimensions aligned with Pillars A-D
CALIBRATION_DIMENSIONS: Tuple[str, ...] = (
    "packet",
    "identity",
    "proto",
    "beacon",
    "exfil",
    "pivot",
)

# Binary name heuristics for Tier-0 distro provenance classification
_OFFLINE_BINARIES: FrozenSet[str] = frozenset({
    "evince", "okular", "gimp", "inkscape", "jq", "grep", "egrep", "fgrep",
    "sed", "awk", "gawk", "tar", "gzip", "bzip2", "xz", "zstd", "unzip",
    "ffmpeg", "ffprobe", "libreoffice", "soffice.bin", "gnome-calculator",
    "bc", "pdftotext", "pdfinfo", "eog", "feh", "cat", "diff", "less",
    "sort", "uniq", "cut", "tr", "head", "tail", "file", "strings",
})
_LOOPBACK_BINARIES: FrozenSet[str] = frozenset({
    "postgres", "mysqld", "mariadbd", "redis-server", "memcached",
    "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio",
    "dbus-daemon", "dbus-broker", "cups-browsed", "sqlite3",
    "systemd-journald", "local-ipc-helper",
})
_LAN_SERVICE_BINARIES: FrozenSet[str] = frozenset({
    "avahi-daemon", "cupsd", "smbd", "nmbd", "minidlna", "rpcbind",
    "nfsd", "wsdd", "mdnsd", "syncthing-lan",
})
_UPDATER_BINARIES: FrozenSet[str] = frozenset({
    "apt", "apt-get", "apt-helper", "http", "https", "dpkg", "dnf", "yum",
    "pacman", "fwupd", "fwupdmgr", "flatpak", "snapd", "zypper",
    "rpm-ostree", "unattended-upgrade", "chronyd", "systemd-timesyncd",
})
_BROWSER_BINARIES: FrozenSet[str] = frozenset({
    "firefox", "firefox-esr", "firefox-bin", "chromium", "chromium-browser",
    "google-chrome", "chrome", "brave", "brave-browser", "epiphany",
    "vivaldi", "vivaldi-bin", "librewolf", "zen-browser",
})
_DEV_TOOL_BINARIES: FrozenSet[str] = frozenset({
    "git", "git-remote-https", "cargo", "rustc", "rustup", "npm", "npx",
    "node", "yarn", "pnpm", "pip", "pip3", "python", "python3", "go",
    "ssh", "scp", "sftp", "rsync", "borg", "restic", "curl", "wget",
    "docker", "dockerd", "podman", "kubectl", "helm", "code", "nvim",
    "vim", "make", "cmake", "gcc", "clang", "mosh-client",
    "systemd-resolved", "unbound", "cloud-init", "waagent",
    "amazon-ssm-agent", "sshd", "nginx", "caddy",
})
_VPN_TUNNEL_BINARIES: FrozenSet[str] = frozenset({
    "wireguard", "wg", "wg-quick", "tailscaled", "tailscale", "openvpn",
    "charon", "strongswan", "dhclient", "dhcpcd", "NetworkManager",
    "systemd-networkd", "wpa_supplicant", "steam", "steamwebhelper",
})

_UNTRUSTED_PATH_MARKERS: Tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/downloads/",
    "memfd:",
    "(deleted)",
)

# Verified system DNS resolver daemons permitted DoT/DoQ (port 853) under SYSTEM_UPDATER
_SYSTEM_DNS_RESOLVER_BINARIES: FrozenSet[str] = frozenset({
    "systemd-resolved",
    "unbound",
    "stubby",
    "dnscrypt-proxy",
    "coredns",
})

# Genuine system management binaries eligible for L4 -> L3 cgroup-freeze immunity
_MANAGEMENT_IMMUNE_BINARIES: FrozenSet[str] = frozenset({
    "sshd",
    "ssh",
    "systemd",
    "init",
    "login",
    "sudo",
    "polkitd",
    "dbus-daemon",
})

# Runtime/injection/critical taints that independently activate Pillar B corroboration
# (passive UNPACKAGED/DOWNLOADS provenance markers are already enforced by UNTRUSTED_NEW)
_ACTIVE_B_TAINTS: TaintMask = TaintMask.ALL_15 & ~(TaintMask.UNPACKAGED | TaintMask.DOWNLOADS)


# ---------------------------------------------------------------------------
# Special Functions: Regularized Upper Incomplete Gamma (for Chi-Squared)
# ---------------------------------------------------------------------------

def _upper_incomplete_gamma_q(a: float, x: float) -> float:
    """
    Compute regularized upper incomplete gamma Q(a, x) = Gamma(a, x) / Gamma(a),
    equal to P(chi2_{2a} >= 2x). Exact to ~1e-13 using standard series / Lentz CF.
    """
    if a <= 0.0:
        return 0.0
    if x <= 0.0:
        return 1.0

    lgamma_a = math.lgamma(a)
    # Guard against underflow for extreme x
    log_prefactor = -x + a * math.log(x) - lgamma_a
    if log_prefactor < -700.0:
        return 0.0 if x >= a else 1.0

    if x < a + 1.0:
        # Series representation for P(a, x), then Q = 1 - P
        ap = a
        term = 1.0 / a
        total = term
        for _ in range(300):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) <= abs(total) * 1e-14:
                break
        p_val = total * math.exp(log_prefactor)
        return max(0.0, min(1.0, 1.0 - p_val))
    else:
        # Modified Lentz continued fraction for Q(a, x)
        fpmin = 1e-300
        b = x + 1.0 - a
        c = 1.0 / fpmin
        d = 1.0 / b if abs(b) > fpmin else 1.0 / fpmin
        h = d
        for i in range(1, 300):
            an = -i * (i - a)
            b += 2.0
            d = an * d + b
            if abs(d) < fpmin:
                d = fpmin
            c = b + an / c
            if abs(c) < fpmin:
                c = fpmin
            d = 1.0 / d
            delta = d * c
            h *= delta
            if abs(delta - 1.0) <= 1e-14:
                break
        q_val = math.exp(log_prefactor) * h
        return max(0.0, min(1.0, q_val))


def chi2_survival(stat: float, df: float) -> float:
    """Survival function P(Chi2_df >= stat) for real df > 0."""
    if df <= 0.0:
        return 0.0
    if stat <= 0.0:
        return 1.0
    return _upper_incomplete_gamma_q(0.5 * df, 0.5 * stat)


def brown_fisher_combine(
    p_values: Sequence[float],
    corr_matrix: Optional[Sequence[Sequence[float]]] = None,
) -> Tuple[float, float, float, float]:
    """
    Brown-corrected Fisher chi-squared p-value combination (Kost & McDermott 2002).

    Returns:
        (p_combined, fisher_stat_T, scale_c, effective_df_f)
    """
    k = len(p_values)
    if k == 0:
        return 1.0, 0.0, 1.0, 0.0

    clamped = [max(1e-12, min(1.0, float(p))) for p in p_values]
    t_stat = -2.0 * sum(math.log(p) for p in clamped)

    if k == 1:
        return clamped[0], t_stat, 1.0, 2.0

    expected = 2.0 * k
    cov_sum = 0.0
    if corr_matrix is not None:
        for i in range(k):
            for j in range(i + 1, k):
                rho = max(-1.0, min(1.0, float(corr_matrix[i][j])))
                if rho >= 0.0:
                    cov_ij = 3.263 * rho + 0.710 * (rho ** 2) + 0.027 * (rho ** 3)
                else:
                    # Symmetric conservative bound for negative correlation
                    cov_ij = max(-3.263, 3.263 * rho + 0.710 * (rho ** 2))
                cov_sum += cov_ij

    variance = max(4.0 * k * 0.5, 4.0 * k + 2.0 * cov_sum)
    scale_c = variance / (2.0 * expected)
    eff_df = (2.0 * expected * expected) / variance
    p_comb = chi2_survival(t_stat / scale_c, eff_df)
    return max(1e-15, min(1.0, p_comb)), t_stat, scale_c, eff_df


# ---------------------------------------------------------------------------
# Silent Host Topology Auto-Discovery & Scope Classification
# ---------------------------------------------------------------------------

_NAT64_WELL_KNOWN_NET: ipaddress.IPv6Network = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET: ipaddress.IPv6Network = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET: ipaddress.IPv6Network = ipaddress.ip_network("::ffff:0:0:0/96")
_IPV4_COMPAT_NET: ipaddress.IPv6Network = ipaddress.ip_network("::/96")


@functools.lru_cache(maxsize=2048)
def _parse_ip_normalized(ip_str: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    if not ip_str:
        return None
    cleaned = ip_str.strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        # 1. IPv4-mapped IPv6 (::ffff:0:0/96)
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        # 2. RFC 3056 6to4 (2002::/16)
        if addr.sixtofour is not None:
            return addr.sixtofour
        # 3. RFC 4380 Teredo (2001::/32) -> prefer client IPv4 unless server is IMDS
        if addr.teredo is not None:
            srv_v4, cli_v4 = addr.teredo
            if str(srv_v4) in CLOUD_METADATA_IPS:
                return srv_v4
            return cli_v4
        # 4. RFC 6052 Well-Known NAT64 (64:ff9b::/96), Local NAT64 (64:ff9b:1::/48),
        #    RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96)
        if addr in _NAT64_WELL_KNOWN_NET or addr in _NAT64_LOCAL_NET or addr in _SIIT_TRANSLATED_NET:
            return ipaddress.IPv4Address(int(addr) & 0xFFFF_FFFF)
        # 5. Deprecated RFC 4291 IPv4-compatible IPv6 (::/96, excluding :: and ::1)
        if addr in _IPV4_COMPAT_NET and not addr.is_unspecified and not addr.is_loopback:
            low32 = int(addr) & 0xFFFF_FFFF
            if low32 > 1:
                return ipaddress.IPv4Address(low32)
    return addr


@functools.lru_cache(maxsize=256)
def _parse_network(cidr: str) -> Optional[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None


# Explicit RFC 1918 & IPv6 ULA private networks (never rely on Python's .is_private,
# which classifies RFC 5737 TEST-NET 192.0.2/24, 198.51.100/24, 203.0.113/24 as private!)
_RFC1918_ULA_NETS: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_CGNAT_NET: ipaddress.IPv4Network = ipaddress.ip_network("100.64.0.0/10")


@dataclasses.dataclass
class HostTopology:
    """
    Silently discovered host network topology supporting roaming transitions
    (desktop, dev, server, Docker/Podman, WireGuard/Tailscale, gaming).
    """
    lan_cidrs: List[str] = dataclasses.field(default_factory=lambda: ["192.168.1.0/24"])
    default_gateways: Set[str] = dataclasses.field(default_factory=lambda: {"192.168.1.1"})
    dns_resolvers: Set[str] = dataclasses.field(default_factory=lambda: {"127.0.0.53", "192.168.1.1"})
    doh_resolvers: Set[str] = dataclasses.field(default_factory=lambda: {"1.1.1.1", "8.8.8.8", "9.9.9.9"})
    container_bridges: List[str] = dataclasses.field(default_factory=lambda: ["172.17.0.0/16", "10.88.0.0/16"])
    vpn_interfaces: Set[str] = dataclasses.field(default_factory=set)
    vpn_cidrs: List[str] = dataclasses.field(default_factory=lambda: ["100.64.0.0/10"])
    local_dev_listeners: Set[int] = dataclasses.field(default_factory=lambda: set(STANDARD_DEV_LOOPBACK_PORTS))
    verified_distro_mirrors: Set[str] = dataclasses.field(default_factory=lambda: {
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "deb.debian.org",
        "security.debian.org",
        "mirrors.fedoraproject.org",
        "dl.fedoraproject.org",
        "geo.mirror.pkgbuild.com",
        "flathub.org",
        "cdn.fwupd.org",
        "apt.pop-os.org",
    })
    management_cgroups: Set[int] = dataclasses.field(default_factory=lambda: {1})
    ssh_management_cgroups: Set[int] = dataclasses.field(default_factory=set)
    roaming_epoch: int = 0

    def discover_roaming_update(
        self,
        *,
        lan_cidrs: Optional[Iterable[str]] = None,
        default_gateways: Optional[Iterable[str]] = None,
        dns_resolvers: Optional[Iterable[str]] = None,
        container_bridges: Optional[Iterable[str]] = None,
        vpn_interfaces: Optional[Iterable[str]] = None,
        vpn_cidrs: Optional[Iterable[str]] = None,
        local_dev_listeners: Optional[Iterable[int]] = None,
    ) -> int:
        """Silently incorporate host topology changes (Wi-Fi/VPN/Docker roaming)."""
        if lan_cidrs is not None:
            self.lan_cidrs = [c for c in lan_cidrs if _parse_network(c) is not None]
        if default_gateways is not None:
            self.default_gateways = {str(_parse_ip_normalized(g)) for g in default_gateways if _parse_ip_normalized(g)}
        if dns_resolvers is not None:
            self.dns_resolvers = {str(_parse_ip_normalized(r)) for r in dns_resolvers if _parse_ip_normalized(r)}
        if container_bridges is not None:
            self.container_bridges = [c for c in container_bridges if _parse_network(c) is not None]
        if vpn_interfaces is not None:
            self.vpn_interfaces = set(vpn_interfaces)
        if vpn_cidrs is not None:
            self.vpn_cidrs = [c for c in vpn_cidrs if _parse_network(c) is not None]
        if local_dev_listeners is not None:
            self.local_dev_listeners.update(int(p) for p in local_dev_listeners if 1 <= int(p) <= 65535)
        self.roaming_epoch += 1
        return self.roaming_epoch

    def classify_scope(self, dst_ip: str, dst_domain: str = "", family: int = AF_INET) -> NetScope:
        if family == AF_UNIX:
            return NetScope.LOOPBACK

        dom = dst_domain.strip().lower().rstrip(".")
        if dom in CLOUD_METADATA_DOMAINS:
            return NetScope.CLOUD_METADATA

        addr = _parse_ip_normalized(dst_ip)
        if addr is None:
            return NetScope.PUBLIC_WAN

        norm_str = str(addr)
        if norm_str in CLOUD_METADATA_IPS:
            return NetScope.CLOUD_METADATA

        if addr.is_loopback:
            return NetScope.LOOPBACK

        if addr.is_multicast:
            return NetScope.MULTICAST

        for cidr in self.container_bridges:
            net = _parse_network(cidr)
            if net is not None and addr.version == net.version and addr in net:
                return NetScope.CONTAINER_BRIDGE

        for cidr in self.vpn_cidrs:
            net = _parse_network(cidr)
            if net is not None and addr.version == net.version and addr in net:
                return NetScope.CGNAT_MESH

        if addr.is_link_local:
            return NetScope.LINK_LOCAL

        # CGNAT 100.64.0.0/10
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
            return NetScope.CGNAT_MESH

        for pnet in _RFC1918_ULA_NETS:
            if addr.version == pnet.version and addr in pnet:
                return NetScope.LAN_PRIVATE

        for cidr in self.lan_cidrs:
            net = _parse_network(cidr)
            if net is not None and addr.version == net.version and addr in net:
                return NetScope.LAN_PRIVATE

        return NetScope.PUBLIC_WAN

    def is_dns_resolver(self, dst_ip: str) -> bool:
        addr = _parse_ip_normalized(dst_ip)
        return addr is not None and str(addr) in self.dns_resolvers

    def is_gateway(self, dst_ip: str) -> bool:
        addr = _parse_ip_normalized(dst_ip)
        return addr is not None and str(addr) in self.default_gateways

    def is_verified_mirror(self, dst_domain: str) -> bool:
        if not dst_domain:
            return False
        dom = dst_domain.strip().lower().rstrip(".")
        if dom in self.verified_distro_mirrors:
            return True
        for mirror in self.verified_distro_mirrors:
            if dom.endswith("." + mirror):
                return True
        return False


# ---------------------------------------------------------------------------
# Provenance & Capability Envelope Synthesis (H9)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class BinaryProvenance:
    """Verifiable binary provenance tuple driving autonomous policy synthesis."""
    provenance_tier: ProvTier
    binary_class: str = ""
    pkg_verified: bool = False
    systemd_unit_type: str = ""
    uid: int = 1000
    taint_mask: TaintMask = TaintMask.NONE
    binary_path: str = ""
    binary_sha256: str = ""
    cgroup_id: int = 100
    lineage_id: int = 100
    is_cloud_agent: bool = False
    is_management_critical: bool = False


@dataclasses.dataclass(frozen=True)
class CapabilityEnvelope:
    """Least-privilege capability envelope synthesized strictly from provenance."""
    capability_class: CapabilityClass
    allowed_scopes: FrozenSet[NetScope]
    allowed_tcp_ports: Optional[FrozenSet[int]]   # None = scoped unrestricted
    allowed_udp_ports: Optional[FrozenSet[int]]   # None = scoped unrestricted
    allow_local_unix_ipc: bool
    allow_raw_or_non_ip: bool
    allow_encap: bool
    allow_cloud_metadata: bool
    allow_doh: bool
    allow_ech: bool
    direct_ip_exempt: bool
    vpn_exemption_revoked: bool
    require_dns_coherence: bool
    block_admin_pivot_ports: bool
    max_initial_level: ResponseLevel


@dataclasses.dataclass(frozen=True)
class FlowContext:
    """Network flow attributes evaluated against the capability envelope."""
    flow_id: str
    dst_ip: str = "127.0.0.1"
    dst_port: int = 443
    src_ip: str = "127.0.0.1"
    src_port: int = 50000
    l4_proto: int = L4_TCP
    family: int = AF_INET
    is_outbound: bool = True
    dst_domain: str = ""
    unix_path: str = ""
    bytes_out: int = 0
    bytes_in: int = 0
    ts_sec: float = 0.0
    dns_verified: bool = True
    is_raw_or_non_ip: bool = False
    is_encap: bool = False
    is_mirror_verified: bool = False
    is_active_ssh_mgmt: bool = False
    is_active_vpn_healthy: bool = False


def _basename(path: str) -> str:
    if not path:
        return ""
    p = path.strip()
    if "/" in p:
        p = p.rsplit("/", 1)[-1]
    return p


def _has_untrusted_path(path: str) -> bool:
    low = path.strip().lower()
    if not low:
        return False
    return any(marker in low for marker in _UNTRUSTED_PATH_MARKERS)


def _infer_base_capability_class(prov: BinaryProvenance) -> CapabilityClass:
    """Infer base capability class from binary_class, binary_path, and systemd_unit_type."""
    explicit = prov.binary_class.strip().upper()
    class_map = {
        "OFFLINE_APP": CapabilityClass.OFFLINE_APP,
        "LOOPBACK_ONLY": CapabilityClass.LOOPBACK_ONLY,
        "LAN_SERVICE": CapabilityClass.LAN_SERVICE,
        "SYSTEM_UPDATER": CapabilityClass.SYSTEM_UPDATER,
        "WEB_BROWSER": CapabilityClass.WEB_BROWSER,
        "DEV_TOOL": CapabilityClass.DEV_TOOL,
        "VPN_TUNNEL": CapabilityClass.VPN_TUNNEL,
        "UNTRUSTED_NEW": CapabilityClass.UNTRUSTED_NEW,
    }
    if explicit in class_map:
        return class_map[explicit]

    unit = prov.systemd_unit_type.strip().lower()
    if unit in {"offline", "oneshot_offline"}:
        return CapabilityClass.OFFLINE_APP
    if unit in {"loopback_only", "loopback_service", "local_ipc"}:
        return CapabilityClass.LOOPBACK_ONLY
    if unit in {"lan_service", "mdns_service", "print_service"}:
        return CapabilityClass.LAN_SERVICE
    if unit in {"updater", "system_updater", "timer_updater"}:
        return CapabilityClass.SYSTEM_UPDATER
    if unit in {"vpn_tunnel", "network_tunnel", "network_manager"}:
        return CapabilityClass.VPN_TUNNEL

    name = _basename(prov.binary_path)
    if name in _OFFLINE_BINARIES:
        return CapabilityClass.OFFLINE_APP
    if name in _LOOPBACK_BINARIES:
        return CapabilityClass.LOOPBACK_ONLY
    if name in _LAN_SERVICE_BINARIES:
        return CapabilityClass.LAN_SERVICE
    if name in _UPDATER_BINARIES:
        return CapabilityClass.SYSTEM_UPDATER
    if name in _BROWSER_BINARIES:
        return CapabilityClass.WEB_BROWSER
    if name in _VPN_TUNNEL_BINARIES:
        return CapabilityClass.VPN_TUNNEL
    if name in _DEV_TOOL_BINARIES:
        return CapabilityClass.DEV_TOOL

    return CapabilityClass.UNTRUSTED_NEW


def synthesize_capability_envelope(
    prov: BinaryProvenance,
    topology: Optional[HostTopology] = None,
) -> CapabilityEnvelope:
    """
    Autonomously synthesize a least-privilege capability envelope from verifiable
    binary provenance.

    Security Invariant: Taint NEVER widens an envelope. Tight envelopes (OFFLINE_APP,
    LOOPBACK_ONLY, LAN_SERVICE) remain tight even if tainted; VPN_TUNNEL immediately
    loses direct-IP and encapsulation exemptions if tainted or unverified.
    """
    base_cls = _infer_base_capability_class(prov)
    taint = _coerce_taint(prov.taint_mask)
    untrusted_path = _has_untrusted_path(prov.binary_path)
    is_verified_trusted = (
        prov.provenance_tier <= ProvTier.TIER1_SYSTEM_LOCAL
        and (prov.pkg_verified or prov.provenance_tier == ProvTier.TIER1_SYSTEM_LOCAL)
        and not untrusted_path
    )

    vpn_exemption_revoked = False

    # Tight capability classes MUST NOT be widened to UNTRUSTED_NEW (which permits WAN 443)
    if base_cls in {CapabilityClass.OFFLINE_APP, CapabilityClass.LOOPBACK_ONLY, CapabilityClass.LAN_SERVICE}:
        cap_cls = base_cls
    elif base_cls == CapabilityClass.VPN_TUNNEL:
        # VPN_TUNNEL strictly requires untainted verified provenance
        if prov.provenance_tier <= ProvTier.TIER1_SYSTEM_LOCAL and prov.pkg_verified and taint == TaintMask.NONE and not untrusted_path:
            cap_cls = CapabilityClass.VPN_TUNNEL
        else:
            vpn_exemption_revoked = True
            cap_cls = CapabilityClass.UNTRUSTED_NEW if (untrusted_path or not prov.pkg_verified or prov.provenance_tier >= ProvTier.TIER2_USER_TRUSTED) else CapabilityClass.VPN_TUNNEL
    elif untrusted_path or prov.provenance_tier >= ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD:
        cap_cls = CapabilityClass.UNTRUSTED_NEW
    elif not is_verified_trusted and base_cls not in {CapabilityClass.DEV_TOOL}:
        cap_cls = CapabilityClass.UNTRUSTED_NEW
    elif not is_verified_trusted and base_cls == CapabilityClass.DEV_TOOL and (taint != TaintMask.NONE or prov.provenance_tier >= ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD):
        cap_cls = CapabilityClass.UNTRUSTED_NEW
    else:
        cap_cls = base_cls

    # Build exact envelope per class
    if cap_cls == CapabilityClass.OFFLINE_APP:
        return CapabilityEnvelope(
            capability_class=CapabilityClass.OFFLINE_APP,
            allowed_scopes=frozenset({NetScope.LOOPBACK}),
            allowed_tcp_ports=None,
            allowed_udp_ports=None,
            allow_local_unix_ipc=False,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=False,
            allow_doh=False,
            allow_ech=False,
            direct_ip_exempt=False,
            vpn_exemption_revoked=False,
            require_dns_coherence=True,
            block_admin_pivot_ports=True,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.LOOPBACK_ONLY:
        return CapabilityEnvelope(
            capability_class=CapabilityClass.LOOPBACK_ONLY,
            allowed_scopes=frozenset({NetScope.LOOPBACK}),
            allowed_tcp_ports=None,
            allowed_udp_ports=None,
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=False,
            allow_doh=False,
            allow_ech=False,
            direct_ip_exempt=False,
            vpn_exemption_revoked=False,
            require_dns_coherence=True,
            block_admin_pivot_ports=True,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.LAN_SERVICE:
        return CapabilityEnvelope(
            capability_class=CapabilityClass.LAN_SERVICE,
            allowed_scopes=frozenset({
                NetScope.LOOPBACK,
                NetScope.LAN_PRIVATE,
                NetScope.LINK_LOCAL,
                NetScope.MULTICAST,
                NetScope.CONTAINER_BRIDGE,
            }),
            allowed_tcp_ports=None,
            allowed_udp_ports=None,
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=False,
            allow_doh=False,
            allow_ech=False,
            direct_ip_exempt=True,
            vpn_exemption_revoked=False,
            require_dns_coherence=False,
            block_admin_pivot_ports=False,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.SYSTEM_UPDATER:
        cloud_ok = (
            prov.is_cloud_agent
            and prov.provenance_tier == ProvTier.TIER0_DISTRO_VERIFIED
            and prov.pkg_verified
            and taint == TaintMask.NONE
            and not untrusted_path
        )
        dns_resolver_ok = (
            prov.provenance_tier <= ProvTier.TIER1_SYSTEM_LOCAL
            and prov.pkg_verified
            and taint == TaintMask.NONE
            and not untrusted_path
            and _basename(prov.binary_path) in _SYSTEM_DNS_RESOLVER_BINARIES
        )
        scopes = {NetScope.LOOPBACK, NetScope.PUBLIC_WAN}
        if cloud_ok:
            scopes.add(NetScope.CLOUD_METADATA)
        tcp_ports = frozenset({53, 80, 443, 853}) if dns_resolver_ok else frozenset({53, 80, 443})
        udp_ports = frozenset({53, 123, 853}) if dns_resolver_ok else frozenset({53, 123})
        return CapabilityEnvelope(
            capability_class=CapabilityClass.SYSTEM_UPDATER,
            allowed_scopes=frozenset(scopes),
            allowed_tcp_ports=tcp_ports,
            allowed_udp_ports=udp_ports,
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=cloud_ok,
            allow_doh=dns_resolver_ok,
            allow_ech=False,
            direct_ip_exempt=False,
            vpn_exemption_revoked=False,
            require_dns_coherence=True,
            block_admin_pivot_ports=True,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.WEB_BROWSER:
        return CapabilityEnvelope(
            capability_class=CapabilityClass.WEB_BROWSER,
            allowed_scopes=frozenset({NetScope.LOOPBACK, NetScope.PUBLIC_WAN}),
            allowed_tcp_ports=frozenset({53, 80, 443, 8080, 8443}),
            allowed_udp_ports=None,  # QUIC 443, DNS 53, STUN/TURN & WebRTC ephemeral UDP
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=False,
            allow_doh=True,
            allow_ech=True,
            direct_ip_exempt=False,
            vpn_exemption_revoked=False,
            require_dns_coherence=True,
            block_admin_pivot_ports=True,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.DEV_TOOL:
        cloud_ok = (
            prov.is_cloud_agent
            and prov.provenance_tier == ProvTier.TIER0_DISTRO_VERIFIED
            and prov.pkg_verified
            and taint == TaintMask.NONE
        )
        return CapabilityEnvelope(
            capability_class=CapabilityClass.DEV_TOOL,
            allowed_scopes=frozenset({
                NetScope.LOOPBACK,
                NetScope.PUBLIC_WAN,
                NetScope.CONTAINER_BRIDGE,
                NetScope.CGNAT_MESH,
                NetScope.LAN_PRIVATE,
            }),
            allowed_tcp_ports=None,
            allowed_udp_ports=None,
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=False,
            allow_encap=False,
            allow_cloud_metadata=cloud_ok,
            allow_doh=False,
            allow_ech=False,
            direct_ip_exempt=False,
            vpn_exemption_revoked=False,
            require_dns_coherence=True,
            block_admin_pivot_ports=False,
            max_initial_level=ResponseLevel.L0_PASS,
        )

    if cap_cls == CapabilityClass.VPN_TUNNEL:
        # Verified untainted VPN_TUNNEL only gets direct-IP + encap exemption
        clean_vpn = (
            prov.provenance_tier <= ProvTier.TIER1_SYSTEM_LOCAL
            and prov.pkg_verified
            and taint == TaintMask.NONE
            and not untrusted_path
            and not vpn_exemption_revoked
        )
        return CapabilityEnvelope(
            capability_class=CapabilityClass.VPN_TUNNEL,
            allowed_scopes=frozenset({
                NetScope.LOOPBACK,
                NetScope.PUBLIC_WAN,
                NetScope.LAN_PRIVATE,
                NetScope.LINK_LOCAL,
                NetScope.CGNAT_MESH,
                NetScope.MULTICAST,
                NetScope.CONTAINER_BRIDGE,
            }),
            allowed_tcp_ports=None,
            allowed_udp_ports=None,
            allow_local_unix_ipc=True,
            allow_raw_or_non_ip=clean_vpn and _basename(prov.binary_path) in {"dhclient", "dhcpcd", "NetworkManager", "systemd-networkd", "wpa_supplicant"},
            allow_encap=clean_vpn,
            allow_cloud_metadata=False,
            allow_doh=False,
            allow_ech=False,
            direct_ip_exempt=clean_vpn,
            vpn_exemption_revoked=not clean_vpn,
            require_dns_coherence=not clean_vpn,
            block_admin_pivot_ports=not clean_vpn,
            max_initial_level=ResponseLevel.L0_PASS if clean_vpn else ResponseLevel.L1_TELEMETRY_INSPECT,
        )

    # UNTRUSTED_NEW: Zero-Trust Sandbox Envelope (0 modal popups!)
    return CapabilityEnvelope(
        capability_class=CapabilityClass.UNTRUSTED_NEW,
        allowed_scopes=frozenset({NetScope.LOOPBACK, NetScope.PUBLIC_WAN}),
        allowed_tcp_ports=frozenset({53, 80, 443}),
        allowed_udp_ports=frozenset({53, 443}),
        allow_local_unix_ipc=False,
        allow_raw_or_non_ip=False,
        allow_encap=False,
        allow_cloud_metadata=False,
        allow_doh=False,
        allow_ech=False,
        direct_ip_exempt=False,
        vpn_exemption_revoked=vpn_exemption_revoked,
        require_dns_coherence=True,
        block_admin_pivot_ports=True,
        max_initial_level=ResponseLevel.L1_TELEMETRY_INSPECT,
    )


@dataclasses.dataclass(frozen=True)
class EnvelopeCheckResult:
    violated: bool
    hard_invariant: bool
    suggested_level: ResponseLevel
    reasons: Tuple[str, ...]
    scope: NetScope


def evaluate_envelope(
    prov: BinaryProvenance,
    envelope: CapabilityEnvelope,
    flow: FlowContext,
    topology: HostTopology,
) -> EnvelopeCheckResult:
    """
    Evaluate a flow against its autonomously synthesized capability envelope.
    """
    scope = topology.classify_scope(flow.dst_ip, flow.dst_domain, flow.family)
    taint = _coerce_taint(prov.taint_mask)
    reasons: List[str] = []
    hard_invariant = False
    suggested = ResponseLevel.L0_PASS

    # 1. Cloud IMDS hard guard
    if scope == NetScope.CLOUD_METADATA and not envelope.allow_cloud_metadata:
        reasons.append("ENV_CLOUD_IMDS_DENIED")
        hard_invariant = True
        suggested = max(suggested, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    # 2. Raw / non-IP socket guard
    is_non_ip_family = flow.family in {AF_PACKET, AF_VSOCK, AF_XDP, AF_BLUETOOTH}
    if (flow.is_raw_or_non_ip or is_non_ip_family or flow.l4_proto == L4_RAW) and not envelope.allow_raw_or_non_ip:
        reasons.append("ENV_RAW_OR_NON_IP_DENIED")
        hard_invariant = True
        suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    # 3. Encapsulation tunnel gate
    is_encap = flow.is_encap or (flow.l4_proto in ENCAP_PROTOS) or (flow.l4_proto == L4_UDP and flow.dst_port in ENCAP_UDP_PORTS)
    if is_encap and not envelope.allow_encap:
        reasons.append("ENV_ENCAP_TUNNEL_DENIED")
        hard_invariant = True
        suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    # 4. Sensitive Unix IPC socket guard
    if flow.family == AF_UNIX and flow.unix_path:
        if flow.unix_path in SENSITIVE_UNIX_SOCKETS:
            can_access = (
                envelope.capability_class == CapabilityClass.DEV_TOOL
                and prov.provenance_tier <= ProvTier.TIER1_SYSTEM_LOCAL
                and taint == TaintMask.NONE
            )
            if not can_access:
                reasons.append("ENV_SENSITIVE_UNIX_SOCK_DENIED")
                hard_invariant = True
                suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        elif not envelope.allow_local_unix_ipc and envelope.capability_class == CapabilityClass.OFFLINE_APP:
            # OFFLINE_APP is strictly loopback-only
            pass

    # 4.5 Tainted/unverified VPN direct-IP exemption revocation check
    if envelope.vpn_exemption_revoked and scope == NetScope.PUBLIC_WAN and not flow.dns_verified:
        reasons.append("ENV_VPN_TAINTED_DIRECT_IP_REVOKED")
        hard_invariant = True
        suggested = max(
            suggested,
            ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if (taint & CRITICAL_EGRESS_TAINTS) else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
        )

    # 5. Capability-class specific rules
    cls = envelope.capability_class

    if cls == CapabilityClass.OFFLINE_APP:
        if scope != NetScope.LOOPBACK:
            reasons.append("ENV_OFFLINE_APP_NON_LOOPBACK_EGRESS")
            hard_invariant = True
            suggested = max(suggested, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.LOOPBACK_ONLY:
        if scope != NetScope.LOOPBACK:
            reasons.append("ENV_LOOPBACK_ONLY_NON_LOOPBACK_EGRESS")
            hard_invariant = True
            suggested = max(suggested, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.LAN_SERVICE:
        if scope not in envelope.allowed_scopes:
            tag = "ENV_LAN_SERVICE_WAN_EGRESS_DENIED" if scope == NetScope.PUBLIC_WAN else "ENV_LAN_SERVICE_DISALLOWED_SCOPE_DENIED"
            reasons.append(tag)
            hard_invariant = True
            suggested = max(suggested, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.SYSTEM_UPDATER:
        # Allow configured host DNS resolver (which may be on LAN) on port 53
        is_host_dns = topology.is_dns_resolver(flow.dst_ip) and flow.dst_port == 53
        if not is_host_dns:
            if scope not in envelope.allowed_scopes:
                reasons.append("ENV_UPDATER_LAN_PIVOT_DENIED")
                hard_invariant = True
                suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
            elif scope == NetScope.PUBLIC_WAN:
                if flow.l4_proto == L4_TCP and envelope.allowed_tcp_ports and flow.dst_port not in envelope.allowed_tcp_ports:
                    reasons.append("ENV_UPDATER_DISALLOWED_PORT")
                    hard_invariant = True
                    suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
                elif flow.l4_proto == L4_UDP and envelope.allowed_udp_ports and flow.dst_port not in envelope.allowed_udp_ports:
                    reasons.append("ENV_UPDATER_DISALLOWED_UDP_PORT")
                    hard_invariant = True
                    suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
                elif flow.dst_port in {80, 443}:
                    if flow.dst_domain and not (flow.is_mirror_verified or topology.is_verified_mirror(flow.dst_domain)):
                        reasons.append("ENV_UPDATER_UNVERIFIED_MIRROR_DENIED")
                        hard_invariant = True
                        suggested = max(
                            suggested,
                            ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                        )
                    elif not flow.dst_domain and not flow.dns_verified and not flow.is_mirror_verified:
                        reasons.append("ENV_UPDATER_BARE_IP_DENIED")
                        hard_invariant = True
                        suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.WEB_BROWSER:
        is_host_dns = topology.is_dns_resolver(flow.dst_ip) and flow.dst_port == 53
        if not is_host_dns and scope in {NetScope.LAN_PRIVATE, NetScope.CONTAINER_BRIDGE, NetScope.LINK_LOCAL, NetScope.CGNAT_MESH}:
            if flow.dst_port in ADMIN_PIVOT_PORTS or scope == NetScope.CONTAINER_BRIDGE:
                reasons.append("ENV_BROWSER_INTERNAL_PIVOT_DENIED")
                hard_invariant = True
                suggested = max(suggested, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER)
            elif flow.dst_port not in {80, 443, 8080, 8443}:
                reasons.append("ENV_BROWSER_INTERNAL_NON_WEB_PORT")
                hard_invariant = True
                suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        elif not is_host_dns and scope == NetScope.MULTICAST:
            reasons.append("ENV_BROWSER_MULTICAST_DENIED")
            hard_invariant = True
            suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
        elif scope == NetScope.PUBLIC_WAN:
            if flow.l4_proto == L4_TCP and envelope.allowed_tcp_ports and flow.dst_port not in envelope.allowed_tcp_ports:
                reasons.append("ENV_BROWSER_NON_WEB_TCP_PORT")
                suggested = max(suggested, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
            elif flow.l4_proto == L4_UDP and flow.dst_port in ADMIN_PIVOT_PORTS:
                reasons.append("ENV_BROWSER_DISALLOWED_UDP_PORT")
                suggested = max(suggested, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)

    elif cls == CapabilityClass.DEV_TOOL:
        if scope in {NetScope.LAN_PRIVATE, NetScope.CONTAINER_BRIDGE} and taint != TaintMask.NONE:
            if flow.dst_port in ADMIN_PIVOT_PORTS:
                reasons.append("ENV_DEV_TOOL_TAINTED_INTERNAL_PIVOT")
                hard_invariant = True
                suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.VPN_TUNNEL:
        if envelope.vpn_exemption_revoked and scope == NetScope.PUBLIC_WAN and not flow.dns_verified:
            reasons.append("ENV_VPN_TAINTED_DIRECT_IP_REVOKED")
            hard_invariant = True
            suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)

    elif cls == CapabilityClass.UNTRUSTED_NEW:
        is_host_dns = topology.is_dns_resolver(flow.dst_ip) and flow.dst_port == 53
        if not is_host_dns:
            if scope in {NetScope.LAN_PRIVATE, NetScope.CONTAINER_BRIDGE, NetScope.LINK_LOCAL, NetScope.CGNAT_MESH, NetScope.MULTICAST}:
                reasons.append("ENV_UNTRUSTED_INTERNAL_PIVOT_BLOCKED")
                if flow.dst_port in ADMIN_PIVOT_PORTS or scope in {NetScope.CONTAINER_BRIDGE, NetScope.CGNAT_MESH}:
                    hard_invariant = True
                    suggested = max(suggested, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
                else:
                    suggested = max(suggested, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
            elif scope == NetScope.PUBLIC_WAN:
                if flow.l4_proto == L4_TCP and envelope.allowed_tcp_ports and flow.dst_port not in envelope.allowed_tcp_ports:
                    reasons.append("ENV_UNTRUSTED_NON_WEB_PORT")
                    suggested = max(suggested, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
                elif flow.l4_proto == L4_UDP and envelope.allowed_udp_ports and flow.dst_port not in envelope.allowed_udp_ports:
                    reasons.append("ENV_UNTRUSTED_NON_WEB_UDP_PORT")
                    suggested = max(suggested, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)

    return EnvelopeCheckResult(
        violated=len(reasons) > 0,
        hard_invariant=hard_invariant,
        suggested_level=suggested,
        reasons=tuple(reasons),
        scope=scope,
    )


# ---------------------------------------------------------------------------
# Anti-Poisoning Mondrian Conformal Silent Calibrator (H9 & H10)
# ---------------------------------------------------------------------------

MAX_CONFORMAL_WINDOW = 512
MAX_EPOCH_DRIFT_FRAC = 0.03       # <= 3% shift per epoch relative to prior epoch
MAX_CUMULATIVE_DRIFT_FRAC = 0.15  # <= 15% cumulative ceiling relative to immutable anchor
MAX_ENTITY_EPOCH_SHARE = 0.10     # <= 10% weight share per binary/UID/cgroup in multi-entity epoch
MAX_ENTITY_SAMPLES_PER_EPOCH = 24 # Hard per-entity count cap per epoch against Sybil flooding


@dataclasses.dataclass
class StratumAnchor:
    """Immutable initial verified anchor baseline for a (cap_class, dimension) stratum."""
    mean: float
    std: float
    q95: float
    scores: Tuple[float, ...]  # Immutable reference scores (<= 512)


@dataclasses.dataclass
class CalibrationEpochReport:
    cap_class: CapabilityClass
    dimension: str
    epoch_id: int
    admitted_samples: int
    raw_epoch_mean: float
    weighted_epoch_mean: float
    prev_baseline_mean: float
    new_baseline_mean: float
    anchor_mean: float
    relative_anchor_drift: float
    cusum_pos: float
    cusum_neg: float
    drift_capped: bool
    poisoning_detected: bool
    baseline_frozen: bool
    reverted_to_anchor: bool


class _StratumCalibrator:
    """Bounded O(1) Mondrian conformal + CUSUM anti-poisoning state for one stratum."""

    __slots__ = (
        "cap_class",
        "dimension",
        "anchor",
        "_anchor_sorted",
        "cal_scores",
        "_sorted_cache",
        "live_mean",
        "live_q95",
        "epoch_id",
        "cusum_pos",
        "cusum_neg",
        "monotonic_pos_streak",
        "prev_epoch_obs_mean",
        "baseline_frozen",
        "poisoning_events",
        "sawtooth_pos_energy",
        "oscillation_swings",
        "prev_z_t",
        "cusum_var",
        "sybil_cohort_strikes",
        "epoch_entity_samples",
        "epoch_entity_tiers",
        "epoch_cgroup_samples",
        "epoch_uid_counts",
        "epoch_cgroup_counts",
        "epoch_total_raw",
    )

    def __init__(
        self,
        cap_class: CapabilityClass,
        dimension: str,
        anchor_scores: Sequence[float],
    ) -> None:
        self.cap_class = cap_class
        self.dimension = dimension
        trimmed = tuple(float(x) for x in anchor_scores[:MAX_CONFORMAL_WINDOW])
        if not trimmed:
            trimmed = (0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25)
        mean = sum(trimmed) / len(trimmed)
        var = sum((x - mean) ** 2 for x in trimmed) / max(1, len(trimmed) - 1)
        std = max(1e-4, math.sqrt(var))
        s_sorted = sorted(trimmed)
        q95 = s_sorted[min(len(s_sorted) - 1, int(0.95 * (len(s_sorted) - 1)))]

        self.anchor = StratumAnchor(mean=mean, std=std, q95=q95, scores=trimmed)
        self._anchor_sorted: Tuple[float, ...] = tuple(s_sorted)
        # Keep immutable anchor half (<=256) + rolling live half (<=256) => total <= 512
        # Prevents both variance-collapse attacks and poisoning replacement of anchor!
        live_cap = max(1, MAX_CONFORMAL_WINDOW - len(trimmed))
        self.cal_scores: Deque[float] = collections.deque((), maxlen=live_cap)
        self._sorted_cache: Optional[List[float]] = list(s_sorted)
        self.live_mean: float = mean
        self.live_q95: float = q95
        self.epoch_id: int = 0
        self.cusum_pos: float = 0.0
        self.cusum_neg: float = 0.0
        self.monotonic_pos_streak: int = 0
        self.prev_epoch_obs_mean: float = mean
        self.baseline_frozen: bool = False
        self.poisoning_events: int = 0
        # Hardened anti-poisoning accumulators (O(1) per stratum)
        self.sawtooth_pos_energy: float = 0.0
        self.oscillation_swings: int = 0
        self.prev_z_t: float = 0.0
        self.cusum_var: float = 0.0
        self.sybil_cohort_strikes: int = 0

        # Current epoch staged observations grouped by binary entity key & cgroup
        self.epoch_entity_samples: Dict[str, List[float]] = {}
        self.epoch_entity_tiers: Dict[str, ProvTier] = {}
        self.epoch_cgroup_samples: Dict[int, List[float]] = {}
        self.epoch_uid_counts: Dict[int, int] = {}
        self.epoch_cgroup_counts: Dict[int, int] = {}
        self.epoch_total_raw: int = 0

    def _rebuild_sorted_cache(self) -> List[float]:
        combined = list(self.anchor.scores)
        combined.extend(self.cal_scores)
        combined.sort()
        self._sorted_cache = combined
        return combined

    def conformal_p_value(self, score: float) -> float:
        """
        Compute exact finite-sample Mondrian conformal p-value:
            p_conf = (1 + count(s_i >= s_new)) / (n + 1)
        Window combines immutable anchor scores (<=256) + rolling live scores (<=256),
        total <= 512 floats, immune to variance collapse and anchor overwrite.
        """
        try:
            s = float(score)
        except (TypeError, ValueError, OverflowError):
            s = 0.0
        if not math.isfinite(s):
            s = 0.0
        arr = self._sorted_cache if self._sorted_cache is not None else self._rebuild_sorted_cache()
        n = len(arr)
        idx = bisect.bisect_left(arr, s)
        ge_count = n - idx
        p_live = (1.0 + ge_count) / (n + 1.0)

        if self.baseline_frozen:
            return p_live

        # Also enforce immutable anchor ceiling (+15% hard cap on reference scale)
        anchor_ceiling_scale = 1.0 + MAX_CUMULATIVE_DRIFT_FRAC
        scaled_s = s / anchor_ceiling_scale
        a_arr = self._anchor_sorted
        a_n = len(a_arr)
        a_idx = bisect.bisect_left(a_arr, scaled_s)
        p_anchor_bound = (1.0 + (a_n - a_idx)) / (a_n + 1.0)
        return min(p_live, p_anchor_bound)

    def stage_sample(
        self,
        score: float,
        binary_key: str,
        uid: int,
        cgroup_id: int,
        prov_tier: ProvTier = ProvTier.TIER0_DISTRO_VERIFIED,
    ) -> Tuple[bool, str]:
        """Stage a provenance-verified clean sample subject to Sybil caps."""
        if self.baseline_frozen:
            return False, "BASELINE_FROZEN"

        try:
            fscore = float(score)
        except (TypeError, ValueError, OverflowError):
            return False, "NON_FINITE_SCORE"
        if not math.isfinite(fscore):
            return False, "NON_FINITE_SCORE"
        score = fscore

        ent_list = self.epoch_entity_samples.get(binary_key)
        if ent_list is not None and len(ent_list) >= MAX_ENTITY_SAMPLES_PER_EPOCH:
            return False, "SYBIL_BINARY_CAP"

        uid_cnt = self.epoch_uid_counts.get(uid, 0)
        if uid_cnt >= MAX_ENTITY_SAMPLES_PER_EPOCH * 4:
            return False, "SYBIL_UID_CAP"

        cg_cnt = self.epoch_cgroup_counts.get(cgroup_id, 0)
        if cg_cnt >= MAX_ENTITY_SAMPLES_PER_EPOCH * 2:
            return False, "SYBIL_CGROUP_CAP"

        if ent_list is None:
            # Bound distinct entity keys per epoch to keep memory O(1)
            if len(self.epoch_entity_samples) >= 256:
                return False, "EPOCH_ENTITY_TABLE_FULL"
            self.epoch_entity_samples[binary_key] = [float(score)]
            self.epoch_entity_tiers[binary_key] = prov_tier
        else:
            ent_list.append(float(score))

        cg_list = self.epoch_cgroup_samples.get(cgroup_id)
        if cg_list is None:
            if len(self.epoch_cgroup_samples) < 256:
                self.epoch_cgroup_samples[cgroup_id] = [float(score)]
        else:
            cg_list.append(float(score))

        self.epoch_uid_counts[uid] = uid_cnt + 1
        self.epoch_cgroup_counts[cgroup_id] = cg_cnt + 1
        self.epoch_total_raw += 1
        return True, "STAGED"

    def _compute_sybil_capped_epoch_stats(self) -> Tuple[float, float, List[float], List[float], bool]:
        """
        Compute raw mean, Sybil-weight-capped mean (enforcing per-binary, per-cgroup,
        AND aggregate Tier-1 cohort caps), representative samples, all staged values,
        and whether a coordinated Tier-1 Sybil cohort divergence was observed.
        """
        if not self.epoch_entity_samples:
            return self.live_mean, self.live_mean, [], [], False

        all_vals: List[float] = []
        for vals in self.epoch_entity_samples.values():
            all_vals.extend(vals)
        raw_mean = sum(all_vals) / len(all_vals)

        # Partition entities into Tier-0 verified vs Tier-1 local cohorts
        t0_groups: Dict[str, List[float]] = {}
        t1_groups: Dict[str, List[float]] = {}
        for k, vals in self.epoch_entity_samples.items():
            if self.epoch_entity_tiers.get(k, ProvTier.TIER0_DISTRO_VERIFIED) == ProvTier.TIER0_DISTRO_VERIFIED:
                t0_groups[k] = vals
            else:
                t1_groups[k] = vals

        def capped_group_mean(groups: Dict[Any, List[float]]) -> Tuple[float, List[float]]:
            ent_means = [(k, sum(v) / len(v), len(v)) for k, v in groups.items()]
            num_ent = len(ent_means)
            if num_ent == 1:
                _, emean, _ = ent_means[0]
                key = ent_means[0][0]
                return emean, groups[key][: min(16, len(groups[key]))]
            cap_share = MAX_ENTITY_EPOCH_SHARE if num_ent >= 10 else (1.0 / num_ent)
            total_cnt = float(sum(cnt for _, _, cnt in ent_means))
            raw_weights = [min(cnt / total_cnt, cap_share) for _, _, cnt in ent_means]
            w_sum = sum(raw_weights)
            norm_weights = [w / w_sum for w in raw_weights]
            w_mean = sum(w * em for w, (_, em, _) in zip(norm_weights, ent_means))
            rep_samples: List[float] = []
            budget = 16
            for w, (k, _, _) in zip(norm_weights, ent_means):
                take = max(1, int(round(w * budget)))
                vals = groups[k]
                step = max(1, len(vals) // take)
                rep_samples.extend(vals[::step][:take])
            return w_mean, rep_samples[:budget]

        # Detect coordinated multi-binary Tier-1 Sybil laundering cohort:
        # >= 4 distinct Tier-1 entities collectively shifting > +15% relative to Tier-0 / anchor
        coordinated_t1_sybil = False
        if len(t1_groups) >= 4:
            t1_ent_means = [sum(v) / len(v) for v in t1_groups.values()]
            t1_cohort_mean = sum(t1_ent_means) / len(t1_ent_means)
            ref_mean = (
                sum(sum(v) / len(v) for v in t0_groups.values()) / len(t0_groups)
                if t0_groups
                else self.anchor.mean
            )
            rel_t1_shift = abs(t1_cohort_mean - ref_mean) / max(abs(self.anchor.mean), 1e-6)
            t1_spread = math.sqrt(
                sum((m - t1_cohort_mean) ** 2 for m in t1_ent_means) / max(1, len(t1_ent_means) - 1)
            )
            if rel_t1_shift >= MAX_CUMULATIVE_DRIFT_FRAC and (
                t1_spread <= self.anchor.std * 0.75 or len(t1_groups) >= max(4, len(t0_groups) * 2)
            ):
                coordinated_t1_sybil = True

        # Enforce Tier-1 aggregate weight cap (<= 15% total across ALL Tier-1 binaries when Tier-0 exists)
        if t0_groups and t1_groups:
            t0_mean, t0_rep = capped_group_mean(t0_groups)
            t1_mean, t1_rep = capped_group_mean(t1_groups)
            if coordinated_t1_sybil:
                # Exclude suspected coordinated Tier-1 Sybil cohort entirely from live baseline mean
                bin_mean, bin_rep = t0_mean, t0_rep
            else:
                t1_share = min(0.15, len(t1_groups) / float(len(t0_groups) + len(t1_groups)))
                bin_mean = (1.0 - t1_share) * t0_mean + t1_share * t1_mean
                take_t1 = max(1, int(round(t1_share * 16)))
                bin_rep = (t0_rep[: 16 - take_t1] + t1_rep[:take_t1])[:16]
        else:
            bin_mean, bin_rep = capped_group_mean(self.epoch_entity_samples)

        if len(self.epoch_cgroup_samples) >= 2 and not coordinated_t1_sybil:
            cg_mean, cg_rep = capped_group_mean(self.epoch_cgroup_samples)
            # Pick whichever grouping yields the smaller departure from anchor (defeats
            # both same-binary multi-cgroup AND multi-binary same-cgroup Sybil attacks!)
            if abs(cg_mean - self.anchor.mean) < abs(bin_mean - self.anchor.mean):
                return raw_mean, cg_mean, cg_rep, all_vals, coordinated_t1_sybil
        return raw_mean, bin_mean, bin_rep, all_vals, coordinated_t1_sybil

    def advance_epoch(
        self,
        *,
        cusum_k: float = 0.35,
        cusum_h: float = 4.0,
    ) -> CalibrationEpochReport:
        """
        Commit one calibration epoch with:
        - Sybil-capped weighting (per-binary, per-cgroup, AND aggregate Tier-1 cohort cap)
        - Per-epoch <= 3% drift cap & <= 15% immutable anchor cumulative ceiling
        - Two-sided Page CUSUM + monotonic slow-drift ("boiling-frog") detector
        - Sawtooth / oscillation CUSUM anti-bleed detector
        - Variance / upper-tail conformal-scale inflation CUSUM detector
        """
        self.epoch_id += 1
        prev_mean = self.live_mean
        admitted = self.epoch_total_raw

        if admitted == 0 or self.baseline_frozen:
            self._clear_epoch_staging()
            rel_drift = (self.live_mean - self.anchor.mean) / max(abs(self.anchor.mean), 1e-6)
            return CalibrationEpochReport(
                cap_class=self.cap_class,
                dimension=self.dimension,
                epoch_id=self.epoch_id,
                admitted_samples=admitted,
                raw_epoch_mean=self.live_mean,
                weighted_epoch_mean=self.live_mean,
                prev_baseline_mean=prev_mean,
                new_baseline_mean=self.live_mean,
                anchor_mean=self.anchor.mean,
                relative_anchor_drift=rel_drift,
                cusum_pos=self.cusum_pos,
                cusum_neg=self.cusum_neg,
                drift_capped=False,
                poisoning_detected=False,
                baseline_frozen=self.baseline_frozen,
                reverted_to_anchor=False,
            )

        raw_mean, weighted_mean, rep_samples, all_vals, coordinated_t1_sybil = self._compute_sybil_capped_epoch_stats()
        self._clear_epoch_staging()

        # 1. Standardized deviation relative to immutable anchor for two-sided Page CUSUM
        #    (downward suppression CUSUM only accumulates when observations are flat or falling,
        #     never penalizing clean low-baseline workloads organically rising toward the prior!)
        z_t = (weighted_mean - self.anchor.mean) / max(self.anchor.std, 1e-4)
        self.cusum_pos = max(0.0, self.cusum_pos + z_t - cusum_k)
        if self.epoch_id == 1 or weighted_mean <= self.prev_epoch_obs_mean + 1e-5:
            self.cusum_neg = max(0.0, self.cusum_neg - z_t - cusum_k)
        else:
            self.cusum_neg = max(0.0, self.cusum_neg - cusum_k)

        # 1b. Sawtooth / Oscillation anti-bleed detector (defeats high/dip CUSUM bleeding)
        if z_t > 0.50:
            self.sawtooth_pos_energy += (z_t - 0.50)
        elif z_t < 0.0:
            self.sawtooth_pos_energy = max(0.0, self.sawtooth_pos_energy - 0.12)
        if self.epoch_id > 1 and abs(z_t - self.prev_z_t) > 1.50 and (z_t * self.prev_z_t) < -0.50:
            self.oscillation_swings += 1
        elif abs(z_t) < 0.35 and abs(self.prev_z_t) < 0.35 and self.oscillation_swings > 0:
            self.oscillation_swings -= 1
        self.prev_z_t = z_t

        # 1c. Variance / Bimodal Conformal-Scale Inflation CUSUM (defeats zero-mean-shift bimodal poisoning)
        var_ratio = 0.0
        if len(all_vals) >= 4:
            ep_var = sum((x - raw_mean) ** 2 for x in all_vals) / max(1, len(all_vals) - 1)
            ep_std = math.sqrt(ep_var)
            var_ratio = ep_std / max(self.anchor.std, 1e-4)
            upper_tail_frac = sum(1 for x in all_vals if x > self.anchor.q95) / float(len(all_vals))
            z_var = max(0.0, var_ratio - 1.65) + max(0.0, (upper_tail_frac - 0.20) * 6.0)
            self.cusum_var = max(0.0, self.cusum_var + z_var - 0.35)

        # 1d. Coordinated multi-binary Tier-1 Sybil cohort strikes
        if coordinated_t1_sybil:
            self.sybil_cohort_strikes += 1
        elif self.sybil_cohort_strikes > 0:
            self.sybil_cohort_strikes -= 1

        # Track sustained monotonic positive drift ("boiling-frog" slow-drift)
        rel_obs_drift = (weighted_mean - self.anchor.mean) / max(abs(self.anchor.mean), 1e-6)
        if weighted_mean > self.prev_epoch_obs_mean + 1e-5 and rel_obs_drift > 0.02:
            self.monotonic_pos_streak += 1
        elif rel_obs_drift <= 0.02:
            self.monotonic_pos_streak = 0
        self.prev_epoch_obs_mean = weighted_mean

        # Trigger poisoning freeze if:
        # (a) Page two-sided CUSUM exceeds threshold h, OR
        # (b) Sustained monotonic positive slow-drift >= 8 epochs exceeding +10% anchor drift, OR
        # (c) Persistent upward push past the 15% anchor ceiling across multiple epochs, OR
        # (d) Sawtooth / oscillating CUSUM-bleed poisoning detected, OR
        # (e) Bimodal / variance-inflation conformal-scale poisoning detected, OR
        # (f) Sustained multi-epoch coordinated Tier-1 Sybil cohort laundering detected
        poisoning_detected = (
            self.cusum_pos > cusum_h
            or self.cusum_neg > cusum_h
            or (self.monotonic_pos_streak >= 8 and rel_obs_drift >= 0.10)
            or (rel_obs_drift > MAX_CUMULATIVE_DRIFT_FRAC and self.monotonic_pos_streak >= 4)
            or self.sawtooth_pos_energy > 3.5
            or self.oscillation_swings >= 3
            or self.cusum_var > 3.0
            or self.sybil_cohort_strikes >= 2
        )

        if poisoning_detected:
            self.baseline_frozen = True
            self.poisoning_events += 1
            # Revert live calibration state back to clean immutable anchor
            self.cal_scores.clear()
            self._sorted_cache = list(self._anchor_sorted)
            self.live_mean = self.anchor.mean
            self.live_q95 = self.anchor.q95
            return CalibrationEpochReport(
                cap_class=self.cap_class,
                dimension=self.dimension,
                epoch_id=self.epoch_id,
                admitted_samples=admitted,
                raw_epoch_mean=raw_mean,
                weighted_epoch_mean=weighted_mean,
                prev_baseline_mean=prev_mean,
                new_baseline_mean=self.live_mean,
                anchor_mean=self.anchor.mean,
                relative_anchor_drift=0.0,
                cusum_pos=self.cusum_pos,
                cusum_neg=self.cusum_neg,
                drift_capped=True,
                poisoning_detected=True,
                baseline_frozen=True,
                reverted_to_anchor=True,
            )

        # 2. Enforce <= 3% per-epoch drift cap relative to prior epoch
        #    AND <= 15% cumulative ceiling relative to immutable anchor
        max_epoch_up = prev_mean * (1.0 + MAX_EPOCH_DRIFT_FRAC)
        max_epoch_dn = prev_mean * (1.0 - MAX_EPOCH_DRIFT_FRAC)
        max_anchor_up = self.anchor.mean * (1.0 + MAX_CUMULATIVE_DRIFT_FRAC)
        max_anchor_dn = self.anchor.mean * (1.0 - MAX_CUMULATIVE_DRIFT_FRAC)

        upper_bound = min(max_epoch_up, max_anchor_up)
        lower_bound = max(max_epoch_dn, max_anchor_dn)

        # Gentle EWMA toward weighted_mean, strictly clamped to [lower_bound, upper_bound]
        candidate_mean = 0.70 * prev_mean + 0.30 * weighted_mean
        clamped_mean = max(lower_bound, min(upper_bound, candidate_mean))
        drift_capped = abs(clamped_mean - candidate_mean) > 1e-12 or abs(weighted_mean - prev_mean) > abs(prev_mean) * MAX_EPOCH_DRIFT_FRAC

        # Admit clamped representative samples into bounded 512-float conformal window
        # (tighten upper/lower winsorization when epoch spread exceeds 1.5x anchor std)
        sample_upper = self.anchor.q95 * (1.0 + MAX_CUMULATIVE_DRIFT_FRAC)
        sample_lower = max(0.01, self.anchor.mean - 2.5 * self.anchor.std) if var_ratio > 1.5 else 0.0
        if var_ratio > 1.5:
            sample_upper = min(sample_upper, self.anchor.mean + 2.0 * self.anchor.std)
        shift_ratio = (clamped_mean / max(weighted_mean, 1e-6)) if weighted_mean > clamped_mean else 1.0
        for val in rep_samples:
            adj_val = max(sample_lower, min(sample_upper, val * shift_ratio))
            self.cal_scores.append(adj_val)

        combined = self._rebuild_sorted_cache()
        self.live_mean = clamped_mean
        self.live_q95 = combined[min(len(combined) - 1, int(0.95 * (len(combined) - 1)))]

        rel_drift = (self.live_mean - self.anchor.mean) / max(abs(self.anchor.mean), 1e-6)
        return CalibrationEpochReport(
            cap_class=self.cap_class,
            dimension=self.dimension,
            epoch_id=self.epoch_id,
            admitted_samples=admitted,
            raw_epoch_mean=raw_mean,
            weighted_epoch_mean=weighted_mean,
            prev_baseline_mean=prev_mean,
            new_baseline_mean=self.live_mean,
            anchor_mean=self.anchor.mean,
            relative_anchor_drift=rel_drift,
            cusum_pos=self.cusum_pos,
            cusum_neg=self.cusum_neg,
            drift_capped=drift_capped,
            poisoning_detected=False,
            baseline_frozen=False,
            reverted_to_anchor=False,
        )

    def _clear_epoch_staging(self) -> None:
        self.epoch_entity_samples.clear()
        self.epoch_entity_tiers.clear()
        self.epoch_cgroup_samples.clear()
        self.epoch_uid_counts.clear()
        self.epoch_cgroup_counts.clear()
        self.epoch_total_raw = 0


def _default_anchor_scores(cap_class: CapabilityClass, dimension: str) -> Tuple[float, ...]:
    """
    Deterministic Tier-0 signed prior nonconformity score distributions (size 256)
    shipped with HearthWall for each (capability_class, dimension) stratum.
    Scores represent normalized nonconformity in [0, 1+] where benign traffic sits
    around ~0.12-0.25 with realistic right tail up to ~0.45.
    """
    # Normalized nonconformity prior baselines across all 8 capability classes
    # (envelope tightness is enforced deterministically by CapabilityEnvelope rules)
    base_mu_map = {
        CapabilityClass.OFFLINE_APP: 0.18,
        CapabilityClass.LOOPBACK_ONLY: 0.18,
        CapabilityClass.LAN_SERVICE: 0.19,
        CapabilityClass.SYSTEM_UPDATER: 0.19,
        CapabilityClass.WEB_BROWSER: 0.22,
        CapabilityClass.DEV_TOOL: 0.22,
        CapabilityClass.VPN_TUNNEL: 0.20,
        CapabilityClass.UNTRUSTED_NEW: 0.18,
    }
    dim_adj = {
        "packet": 0.00,
        "identity": 0.00,
        "proto": 0.00,
        "beacon": 0.01,
        "exfil": 0.02,
        "pivot": 0.00,
    }
    mu = max(0.12, base_mu_map.get(cap_class, 0.20) + dim_adj.get(dimension, 0.0))
    sigma = 0.050
    # Deterministic quantile grid from approximate inverse-normal (256 points, zero RNG)
    pts: List[float] = []
    n = 256
    for i in range(n):
        u = (i + 0.5) / n
        # Acklam/Beasley-like simple rational probit approximation (accurate to ~1e-3)
        if u < 0.5:
            t = math.sqrt(-2.0 * math.log(u))
            z = -((2.515517 + 0.802853 * t + 0.010328 * t * t) / (1.0 + 1.432788 * t + 0.189269 * t * t + 0.001308 * t * t * t) - t)
            z = -z
        else:
            t = math.sqrt(-2.0 * math.log(1.0 - u))
            z = t - (2.515517 + 0.802853 * t + 0.010328 * t * t) / (1.0 + 1.432788 * t + 0.189269 * t * t + 0.001308 * t * t * t)
        val = max(0.01, round(mu + sigma * z, 6))
        pts.append(val)
    return tuple(pts)


class AntiPoisoningConformalCalibrator:
    """
    Full Mondrian Conformal Calibrator across all 8 capability classes and
    6 behavioral/protocol dimensions with mathematical anti-poisoning guarantees.
    """

    def __init__(
        self,
        *,
        cusum_k: float = 0.35,
        cusum_h: float = 4.0,
    ) -> None:
        self.cusum_k = float(cusum_k)
        self.cusum_h = float(cusum_h)
        self._strata: Dict[Tuple[CapabilityClass, str], _StratumCalibrator] = {}
        for cls in CapabilityClass:
            for dim in CALIBRATION_DIMENSIONS:
                self._strata[(cls, dim)] = _StratumCalibrator(
                    cls, dim, _default_anchor_scores(cls, dim)
                )

        # Audit counters
        self.stats: Dict[str, int] = {
            "accepted": 0,
            "rejected_prov_tier": 0,
            "rejected_tainted": 0,
            "rejected_untrusted_class": 0,
            "rejected_envelope_violation": 0,
            "rejected_sybil_cap": 0,
            "rejected_frozen": 0,
            "poisoning_freezes": 0,
            "signed_pkg_upgrades": 0,
        }
        self._known_pkg_hashes: Dict[str, str] = {}

    def get_stratum(self, cap_class: CapabilityClass, dimension: str) -> _StratumCalibrator:
        key = (cap_class, dimension)
        if key not in self._strata:
            self._strata[key] = _StratumCalibrator(
                cap_class, dimension, _default_anchor_scores(cap_class, dimension)
            )
        return self._strata[key]

    def submit_sample(
        self,
        *,
        cap_class: CapabilityClass,
        dimension: str,
        score: float,
        prov: BinaryProvenance,
        envelope_violation: bool = False,
    ) -> Tuple[bool, str]:
        """
        Strict provenance-gated calibration ingestion:
        ONLY accepts samples where:
          - provenance_tier <= TIER1_SYSTEM_LOCAL
          - taint_mask == 0
          - capability_class != UNTRUSTED_NEW
          - envelope_violation == False
        """
        if prov.provenance_tier > ProvTier.TIER1_SYSTEM_LOCAL:
            self.stats["rejected_prov_tier"] += 1
            return False, "REJECT_PROVENANCE_TIER"

        if not prov.pkg_verified or _has_untrusted_path(prov.binary_path):
            self.stats["rejected_prov_tier"] += 1
            return False, "REJECT_UNVERIFIED_PKG"

        if _coerce_taint(prov.taint_mask) != TaintMask.NONE:
            self.stats["rejected_tainted"] += 1
            return False, "REJECT_TAINTED"

        if cap_class == CapabilityClass.UNTRUSTED_NEW:
            self.stats["rejected_untrusted_class"] += 1
            return False, "REJECT_UNTRUSTED_CLASS"

        if envelope_violation:
            self.stats["rejected_envelope_violation"] += 1
            return False, "REJECT_ENVELOPE_VIOLATION"

        stratum = self.get_stratum(cap_class, dimension)
        binary_key = prov.binary_sha256 or prov.binary_path or f"uid:{prov.uid}:cg:{prov.cgroup_id}"
        ok, reason = stratum.stage_sample(
            score=score,
            binary_key=binary_key,
            uid=prov.uid,
            cgroup_id=prov.cgroup_id,
            prov_tier=prov.provenance_tier,
        )
        if not ok:
            if reason == "BASELINE_FROZEN":
                self.stats["rejected_frozen"] += 1
            else:
                self.stats["rejected_sybil_cap"] += 1
            return False, reason

        self.stats["accepted"] += 1
        return True, "ACCEPTED"

    def conformal_p_value(self, cap_class: CapabilityClass, dimension: str, score: float) -> float:
        return self.get_stratum(cap_class, dimension).conformal_p_value(score)

    def advance_epoch(
        self,
        cap_class: Optional[CapabilityClass] = None,
        dimension: Optional[str] = None,
    ) -> List[CalibrationEpochReport]:
        """Advance calibration epoch for one stratum or all strata."""
        reports: List[CalibrationEpochReport] = []
        for (cls, dim), stratum in self._strata.items():
            if cap_class is not None and cls != cap_class:
                continue
            if dimension is not None and dim != dimension:
                continue
            if cap_class is None and dimension is None and stratum.epoch_total_raw == 0:
                continue
            rep = stratum.advance_epoch(cusum_k=self.cusum_k, cusum_h=self.cusum_h)
            if rep.poisoning_detected:
                self.stats["poisoning_freezes"] += 1
            reports.append(rep)
        return reports

    def record_signed_package_upgrade(
        self,
        *,
        binary_path: str,
        old_sha256: str,
        new_sha256: str,
        pkg_verified: bool,
        provenance_tier: ProvTier = ProvTier.TIER0_DISTRO_VERIFIED,
    ) -> bool:
        """
        Record a legitimate signed distro package upgrade (e.g., apt/dnf upgrading
        Firefox or curl). Preserves calibration continuity with zero false poisoning alerts.
        """
        if not pkg_verified or provenance_tier != ProvTier.TIER0_DISTRO_VERIFIED:
            return False
        if not binary_path or not new_sha256:
            return False
        self._known_pkg_hashes[binary_path] = new_sha256
        self.stats["signed_pkg_upgrades"] += 1
        return True

    def is_frozen(self, cap_class: CapabilityClass, dimension: str) -> bool:
        return self.get_stratum(cap_class, dimension).baseline_frozen

    def any_frozen(self) -> bool:
        return any(s.baseline_frozen for s in self._strata.values())


# ---------------------------------------------------------------------------
# Multi-Pillar Evidence Input & Sequential Fusion State (H10)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class PillarSignal:
    """Signal from one pillar (A=packet, B=identity, C=proto, D=behavior)."""
    score: float = 0.15            # Raw nonconformity score (mapped via conformal calibrator)
    p_value: Optional[float] = None  # Optional precomputed calibrated p-value
    flags: FrozenSet[str] = frozenset()
    active: bool = False           # Explicit indicator if pillar flagged an anomaly


@dataclasses.dataclass(frozen=True)
class MultiPillarEvidence:
    """Unified evidence bundle fused by Pillar E."""
    provenance: BinaryProvenance
    flow: FlowContext
    pillar_a: PillarSignal = dataclasses.field(default_factory=PillarSignal)  # Packet / anti-desync
    pillar_b: PillarSignal = dataclasses.field(default_factory=PillarSignal)  # Identity / taint / cross-view
    pillar_c: PillarSignal = dataclasses.field(default_factory=PillarSignal)  # Proto / TLS / QUIC / DNS / SSH
    pillar_d: PillarSignal = dataclasses.field(default_factory=PillarSignal)  # Behavior / beacon / exfil / shell / pivot
    pillar_d_dim: str = "beacon"                                            # Primary Pillar D dimension: beacon|exfil|pivot
    active_poisoning_tamper: bool = False


@dataclasses.dataclass
class _LineageFusionState:
    """Bounded per-lineage dual-timescale SPRT + Vovk conformal power martingale state."""
    sprt_llr: float = 0.0
    sprt_slow_llr: float = 0.0           # Slow 1-hour persistent multi-pillar accumulator (anti-decay/anti-decoy)
    last_multi_pillar_ts: float = 0.0
    vovk_log_martingale_e6: float = 0.0  # eps = 0.60
    vovk_log_martingale_e8: float = 0.0  # eps = 0.80
    last_ts_sec: float = 0.0
    event_count: int = 0
    envelope_violations: int = 0
    max_level_seen: ResponseLevel = ResponseLevel.L0_PASS

    @property
    def vovk_log_martingale(self) -> float:
        """Log of equal-weight mixture power martingale: log(0.5*(M_0.6 + M_0.8))."""
        m1 = self.vovk_log_martingale_e6
        m2 = self.vovk_log_martingale_e8
        hi = max(m1, m2)
        return hi + math.log(0.5 * (math.exp(m1 - hi) + math.exp(m2 - hi)))


# Default conservative inter-pillar correlation matrix for [A, B, C, D]:
# Independent planes have low correlation; C (DNS/TLS) and D (exfil/beacon) share moderate rho=0.35
DEFAULT_PILLAR_CORR: Tuple[Tuple[float, ...], ...] = (
    (1.00, 0.10, 0.20, 0.10),  # A: Packet
    (0.10, 1.00, 0.15, 0.15),  # B: Identity
    (0.20, 0.15, 1.00, 0.35),  # C: Proto
    (0.10, 0.15, 0.35, 1.00),  # D: Behavior
)


# ---------------------------------------------------------------------------
# Non-Intrusive Canary Health Watchdog
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class CanaryStatus:
    dns_resolution_ok: bool = True
    gateway_reachable_ok: bool = True
    active_ssh_ok: bool = True
    vpn_tunnel_ok: bool = True
    last_checked_ts: float = 0.0
    rollbacks_performed: int = 0

    @property
    def all_healthy(self) -> bool:
        return (
            self.dns_resolution_ok
            and self.gateway_reachable_ok
            and self.active_ssh_ok
            and self.vpn_tunnel_ok
        )


@dataclasses.dataclass(frozen=True)
class GlobalPolicyMutation:
    """Proposed host-wide policy mutation vetted by the Canary Health Watchdog."""
    mutation_id: str
    block_ips: FrozenSet[str] = frozenset()
    block_ports: FrozenSet[int] = frozenset()
    freeze_cgroups: FrozenSet[int] = frozenset()
    disable_vpn_interfaces: FrozenSet[str] = frozenset()
    block_dns_globally: bool = False


class CanaryHealthWatchdog:
    """
    Verifies DNS resolution, gateway reachability, active SSH management, and
    verified VPN tunnel health remain unaffected by every autonomous decision
    and automatically refuses/rolls back any connectivity-breaking global mutation.
    """

    def __init__(self, topology: HostTopology) -> None:
        self.topology = topology
        self.status = CanaryStatus()
        self.blocked_global_ips: Set[str] = set()
        self.blocked_global_ports: Set[int] = set()
        self.disabled_vpn_ifaces: Set[str] = set()
        self.rollback_log: Deque[Dict[str, Any]] = collections.deque(maxlen=256)

    def probe_canaries(
        self,
        *,
        frozen_cgroups: Set[int],
        severed_flow_meta: Sequence[FlowContext],
        now_ts: float = 0.0,
    ) -> CanaryStatus:
        # 1. DNS canary: none of host DNS resolvers blocked globally, port 53 open
        dns_ok = (53 not in self.blocked_global_ports) and not any(
            r in self.blocked_global_ips for r in self.topology.dns_resolvers
        )
        # 2. Gateway canary: no default gateway blocked globally
        gw_ok = not any(gw in self.blocked_global_ips for gw in self.topology.default_gateways)
        # 3. Active SSH canary: no SSH management cgroup frozen, port 22 not globally blocked, no active mgmt SSH flow severed
        ssh_ok = (
            (22 not in self.blocked_global_ports)
            and not any(cg in frozen_cgroups for cg in self.topology.ssh_management_cgroups)
            and not any(cg in frozen_cgroups for cg in self.topology.management_cgroups)
            and not any(f.is_active_ssh_mgmt for f in severed_flow_meta)
        )
        # 4. VPN tunnel canary: no active VPN interface disabled and no healthy VPN flow severed
        vpn_ok = (
            not any(iface in self.disabled_vpn_ifaces for iface in self.topology.vpn_interfaces)
            and not any(f.is_active_vpn_healthy for f in severed_flow_meta)
        )

        self.status.dns_resolution_ok = dns_ok
        self.status.gateway_reachable_ok = gw_ok
        self.status.active_ssh_ok = ssh_ok
        self.status.vpn_tunnel_ok = vpn_ok
        self.status.last_checked_ts = now_ts
        return self.status

    def apply_global_mutation(
        self,
        mutation: GlobalPolicyMutation,
        *,
        frozen_cgroups: Set[int],
        severed_flow_meta: Sequence[FlowContext],
        now_ts: float = 0.0,
    ) -> Tuple[bool, str]:
        """
        Atomically stage and validate a global policy mutation against all 4 canaries.
        Automatically rolls back if ANY canary fails.
        """
        # Snapshot before mutation
        snap_ips = set(self.blocked_global_ips)
        snap_ports = set(self.blocked_global_ports)
        snap_ifaces = set(self.disabled_vpn_ifaces)
        snap_frozen = set(frozen_cgroups)

        # Tentatively apply
        norm_ips = {str(_parse_ip_normalized(ip)) for ip in mutation.block_ips if _parse_ip_normalized(ip)}
        self.blocked_global_ips.update(norm_ips)
        self.blocked_global_ports.update(mutation.block_ports)
        if mutation.block_dns_globally:
            self.blocked_global_ports.add(53)
        self.disabled_vpn_ifaces.update(mutation.disable_vpn_interfaces)
        frozen_cgroups.update(mutation.freeze_cgroups)

        st = self.probe_canaries(
            frozen_cgroups=frozen_cgroups,
            severed_flow_meta=severed_flow_meta,
            now_ts=now_ts,
        )
        if not st.all_healthy:
            # Roll back atomically!
            self.blocked_global_ips = snap_ips
            self.blocked_global_ports = snap_ports
            self.disabled_vpn_ifaces = snap_ifaces
            frozen_cgroups.clear()
            frozen_cgroups.update(snap_frozen)
            self.status.rollbacks_performed += 1
            failed = []
            if not st.dns_resolution_ok:
                failed.append("dns_resolution")
            if not st.gateway_reachable_ok:
                failed.append("gateway_reachability")
            if not st.active_ssh_ok:
                failed.append("active_ssh")
            if not st.vpn_tunnel_ok:
                failed.append("vpn_tunnel")
            # Re-verify restored state is green
            self.probe_canaries(
                frozen_cgroups=frozen_cgroups,
                severed_flow_meta=severed_flow_meta,
                now_ts=now_ts,
            )
            reason = f"CANARY_ROLLBACK:{','.join(failed)}"
            self.rollback_log.append({
                "mutation_id": mutation.mutation_id,
                "reason": reason,
                "ts": round(now_ts, 6),
            })
            return False, reason

        return True, "MUTATION_COMMITTED"


# ---------------------------------------------------------------------------
# Decision Result & Canonical JSON Logger
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class DecisionResult:
    flow_id: str
    lineage_id: int
    cgroup_id: int
    capability_class: CapabilityClass
    level: ResponseLevel
    action: str
    modal_popups_emitted: int
    tier0_hard_invariant: bool
    hard_invariant_reasons: Tuple[str, ...]
    envelope_reasons: Tuple[str, ...]
    pillar_p_values: Dict[str, float]
    active_pillars: Tuple[str, ...]
    brown_fisher_stat: float
    brown_scale_c: float
    brown_eff_df: float
    p_joint: float
    sprt_llr: float
    vovk_log_martingale: float
    severed_flow_only: bool
    frozen_cgroup_only: bool
    major_alert_emitted: bool
    management_immunity_applied: bool
    canary_healthy: bool
    decision_latency_us: float
    ts_sec: float

    def to_canonical_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "action": _sanitize_policy_text(self.action, 64),
            "active_pillars": [_sanitize_policy_text(p, 16) for p in self.active_pillars],
            "brown_eff_df": round(_safe_finite_float(self.brown_eff_df, 0.0), 6),
            "brown_fisher_stat": round(_safe_finite_float(self.brown_fisher_stat, 0.0), 6),
            "brown_scale_c": round(_safe_finite_float(self.brown_scale_c, 1.0), 6),
            "canary_healthy": bool(self.canary_healthy),
            "capability_class": self.capability_class.name,
            "cgroup_id": int(self.cgroup_id),
            "envelope_reasons": [_sanitize_policy_text(r, 128) for r in self.envelope_reasons],
            "flow_id": _sanitize_policy_text(self.flow_id, 128),
            "frozen_cgroup_only": bool(self.frozen_cgroup_only),
            "hard_invariant_reasons": [_sanitize_policy_text(r, 128) for r in self.hard_invariant_reasons],
            "level": self.level.name,
            "level_num": int(self.level),
            "lineage_id": int(self.lineage_id),
            "major_alert_emitted": bool(self.major_alert_emitted),
            "management_immunity_applied": bool(self.management_immunity_applied),
            "modal_popups_emitted": 0,
            "p_joint": round(_safe_finite_float(self.p_joint, 1.0, 0.0, 1.0), 10),
            "pillar_p_values": {
                _sanitize_policy_text(k, 16): round(_safe_finite_float(v, 1.0, 0.0, 1.0), 8)
                for k, v in sorted(self.pillar_p_values.items())
            },
            "severed_flow_only": bool(self.severed_flow_only),
            "sprt_llr": round(_safe_finite_float(self.sprt_llr, 0.0), 6),
            "tier0_hard_invariant": bool(self.tier0_hard_invariant),
            "ts_sec": round(_safe_finite_float(self.ts_sec, 0.0), 6),
            "vovk_log_martingale": round(_safe_finite_float(self.vovk_log_martingale, 0.0), 6),
        }
        canonical_body = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
        payload["decision_digest"] = hashlib.sha256(canonical_body.encode("ascii")).hexdigest()
        return payload

    def to_canonical_json(self) -> str:
        return json.dumps(
            self.to_canonical_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )


# ---------------------------------------------------------------------------
# Master Autonomous Policy & Graduated Containment Engine (Pillar E)
# ---------------------------------------------------------------------------

class AutoPolicyEngine:
    """
    HearthWall Pillar E Master Engine:
    - Tier-0 Provenance Capability Envelopes (all 8 classes)
    - Silent Host Topology Auto-Discovery
    - Anti-Poisoning Mondrian Conformal Calibrator + CUSUM Drift Freeze
    - Brown-Corrected Fisher Chi2 + Decayed Wald SPRT + Vovk Power Martingale
    - Graduated 5-Level Containment (L0..L4) with 0 modal popups & 0.0% accidental lockout
    - Non-Intrusive Canary Health Watchdog
    """

    def __init__(
        self,
        *,
        topology: Optional[HostTopology] = None,
        calibrator: Optional[AntiPoisoningConformalCalibrator] = None,
        pillar_corr: Sequence[Sequence[float]] = DEFAULT_PILLAR_CORR,
        sprt_half_life_sec: float = 300.0,
        sprt_threshold_a: float = 11.50,     # ln((1 - 0.01) / 1e-5)
        vovk_log_threshold: float = 9.21,    # ln(1 / 1e-4)
        max_lineages: int = 2048,
        max_flows: int = 4096,
        max_audit_log: int = 1024,
        max_alerts: int = 512,
    ) -> None:
        self.topology = topology if topology is not None else HostTopology()
        self.calibrator = calibrator if calibrator is not None else AntiPoisoningConformalCalibrator()
        self.watchdog = CanaryHealthWatchdog(self.topology)
        self.pillar_corr = pillar_corr
        self.sprt_half_life_sec = float(sprt_half_life_sec)
        self.sprt_slow_half_life_sec = max(3600.0, self.sprt_half_life_sec * 12.0)
        self.sprt_threshold_a = float(sprt_threshold_a)
        self.vovk_log_threshold = float(vovk_log_threshold)
        self.max_lineages = int(max_lineages)
        self.max_flows = int(max_flows)

        # Bounded O(1) runtime state
        self._lineage_states: collections.OrderedDict[int, _LineageFusionState] = collections.OrderedDict()
        self._severed_flows: collections.OrderedDict[str, FlowContext] = collections.OrderedDict()
        self._lineage_flows: collections.OrderedDict[int, Set[str]] = collections.OrderedDict()
        self.frozen_cgroups: Set[int] = set()
        self.frozen_lineages: Set[int] = set()
        self.audit_log: Deque[str] = collections.deque(maxlen=max_audit_log)
        self.major_alerts: Deque[Dict[str, Any]] = collections.deque(maxlen=max_alerts)

        # Hard invariant UX counter: structurally NEVER incremented
        self._modal_popups_emitted: int = 0
        self.decisions_total: int = 0
        self.level_counts: Dict[ResponseLevel, int] = {lvl: 0 for lvl in ResponseLevel}

    @property
    def modal_popups_emitted(self) -> int:
        return self._modal_popups_emitted

    def _get_or_create_lineage(self, lineage_id: int) -> _LineageFusionState:
        st = self._lineage_states.get(lineage_id)
        if st is not None:
            self._lineage_states.move_to_end(lineage_id)
            return st
        if len(self._lineage_states) >= self.max_lineages:
            self._lineage_states.popitem(last=False)
        st = _LineageFusionState()
        self._lineage_states[lineage_id] = st
        return st

    def _track_lineage_flow(self, lineage_id: int, flow_id: str) -> None:
        s = self._lineage_flows.get(lineage_id)
        if s is None:
            if len(self._lineage_flows) >= self.max_lineages:
                self._lineage_flows.popitem(last=False)
            s = set()
            self._lineage_flows[lineage_id] = s
        else:
            self._lineage_flows.move_to_end(lineage_id)
        if len(s) < 64:
            s.add(flow_id)

    def _sever_flow(self, flow: FlowContext) -> None:
        if flow.flow_id in self._severed_flows:
            self._severed_flows.move_to_end(flow.flow_id)
            return
        if len(self._severed_flows) >= self.max_flows:
            self._severed_flows.popitem(last=False)
        self._severed_flows[flow.flow_id] = flow

    def is_flow_severed(self, flow_id: str) -> bool:
        return flow_id in self._severed_flows

    def is_cgroup_frozen(self, cgroup_id: int) -> bool:
        return cgroup_id in self.frozen_cgroups

    def is_lineage_frozen(self, lineage_id: int) -> bool:
        return lineage_id in self.frozen_lineages

    def _is_management_immune(self, prov: BinaryProvenance, flow: FlowContext) -> bool:
        # Management cgroup-freeze immunity strictly requires verified Tier-0/Tier-1
        # provenance from a genuine system management binary (defeats untrusted/spoofed flags).
        if prov.provenance_tier > ProvTier.TIER1_SYSTEM_LOCAL:
            return False
        if not prov.pkg_verified or _has_untrusted_path(prov.binary_path):
            return False
        bname = _basename(prov.binary_path)
        if bname and bname not in _MANAGEMENT_IMMUNE_BINARIES:
            return False
        return (
            prov.is_management_critical
            or flow.is_active_ssh_mgmt
            or prov.cgroup_id in self.topology.management_cgroups
            or prov.cgroup_id in self.topology.ssh_management_cgroups
        )

    def _emit_major_alert(
        self,
        *,
        flow_id: str,
        lineage_id: int,
        cgroup_id: int,
        level: ResponseLevel,
        reasons: Sequence[str],
        ts_sec: float,
    ) -> None:
        self.major_alerts.append({
            "channel": "hearthwall.major",
            "suppressible": False,
            "flow_id": _sanitize_policy_text(flow_id, 128),
            "lineage_id": int(lineage_id),
            "cgroup_id": int(cgroup_id),
            "level": level.name,
            "reasons": [_sanitize_policy_text(r, 128) for r in reasons],
            "ts_sec": round(_safe_finite_float(ts_sec, 0.0), 6),
        })

    def _check_tier0_hard_invariants(
        self,
        ev: MultiPillarEvidence,
        envelope: CapabilityEnvelope,
        env_res: EnvelopeCheckResult,
        lstate: _LineageFusionState,
    ) -> Tuple[Optional[ResponseLevel], List[str]]:
        """
        Evaluate deterministic Tier-0 hard invariants (zero-FP structural violations).
        Returns (hard_level_or_None, reasons).
        """
        prov = ev.provenance
        flow = ev.flow
        taint = _coerce_taint(prov.taint_mask)
        flags_a = ev.pillar_a.flags
        flags_b = ev.pillar_b.flags
        flags_c = ev.pillar_c.flags
        flags_d = ev.pillar_d.flags
        scope = env_res.scope
        is_external = scope != NetScope.LOOPBACK

        reasons: List[str] = []
        hard_level: Optional[ResponseLevel] = None

        def bump(lvl: ResponseLevel, tag: str) -> None:
            nonlocal hard_level
            reasons.append(tag)
            if hard_level is None or lvl > hard_level:
                hard_level = lvl

        # 1. Dual-Plane Cross-View ghost flow / LSM unhook / BPF tamper -> immediate L4
        if (
            "crossview_ghost_flow" in flags_b
            or "lsm_unhook_detected" in flags_b
            or "bpf_tamper" in flags_b
            or (taint & TaintMask.BPF_TAMPER) != 0
        ):
            bump(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE, "TIER0_CROSSVIEW_OR_BPF_TAMPER")

        # 2. Active baseline poisoning tamper
        if ev.active_poisoning_tamper:
            bump(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE, "TIER0_ACTIVE_POISONING_TAMPER")

        # 3. Critical taints (MEMFD / SCM_RIGHTS_UNTRUSTED) + external egress
        if is_external and (taint & TaintMask.MEMFD):
            severe = (
                bool(flags_c or flags_d)
                or (taint & TaintMask.STDIN_IS_SOCK) != 0
                or scope == NetScope.CLOUD_METADATA
            )
            bump(
                ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if severe else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                "TIER0_MEMFD_EXTERNAL_EGRESS",
            )

        if is_external and (taint & TaintMask.SCM_RIGHTS_UNTRUSTED):
            severe = (
                scope in {NetScope.CLOUD_METADATA, NetScope.LAN_PRIVATE, NetScope.CONTAINER_BRIDGE}
                or bool(flags_c or flags_d)
            )
            bump(
                ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if severe else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                "TIER0_SCM_RIGHTS_UNTRUSTED_EGRESS",
            )

        # 4. In-memory injection (PTRACE / LD_PRELOAD / ANON_EXEC_MMAP) + TLS-stack dissonance
        if (taint & (TaintMask.PTRACE | TaintMask.LD_PRELOAD | TaintMask.ANON_EXEC_MMAP)) and "tls_stack_dissonance" in flags_c:
            bump(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE, "TIER0_INJECTION_TLS_DISSONANCE")

        # 5. Browser TLS-stack dissonance or tainted egress
        if envelope.capability_class == CapabilityClass.WEB_BROWSER:
            if "tls_stack_dissonance" in flags_c:
                bump(
                    ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                    "TIER0_BROWSER_TLS_DISSONANCE",
                )
            elif is_external and taint != TaintMask.NONE:
                bump(
                    ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if (taint & INJECTION_TAINTS) else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                    "TIER0_BROWSER_TAINTED_EGRESS",
                )

        # 6. Reverse shell: STDIN_IS_SOCK + reverse_shell_cadence
        if ((taint & TaintMask.STDIN_IS_SOCK) or "stdin_is_sock" in flags_b) and "reverse_shell_cadence" in flags_d:
            bump(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE, "TIER0_REVERSE_SHELL_STDIN_CADENCE")

        # 7. Cleartext remote shell on external port (e.g. port 443)
        if is_external and "cleartext_shell" in flags_c:
            bump(ResponseLevel.L3_SURGICAL_FLOW_SEVER, "TIER0_CLEARTEXT_SHELL_EXTERNAL")

        # 8. TCP overlap payload hash mismatch (anti-desync trap)
        if "tcp_overlap_conflict" in flags_a:
            bump(ResponseLevel.L3_SURGICAL_FLOW_SEVER, "TIER0_TCP_OVERLAP_DESYNC")

        # 9. Cloud IMDS access flagged by Pillar D or envelope
        if ("cloud_imds_attempt" in flags_d or scope == NetScope.CLOUD_METADATA) and not envelope.allow_cloud_metadata:
            bump(
                ResponseLevel.L4_LINEAGE_CGROUP_FREEZE if taint != TaintMask.NONE else ResponseLevel.L3_SURGICAL_FLOW_SEVER,
                "TIER0_CLOUD_IMDS_VIOLATION",
            )

        # 10. Hard envelope invariants (OFFLINE_APP / LOOPBACK_ONLY / LAN_SERVICE WAN / raw / encap / browser pivot)
        if env_res.hard_invariant:
            for r in env_res.reasons:
                lvl = env_res.suggested_level
                # Escalate repeated OFFLINE_APP / LOOPBACK_ONLY breakouts to L4
                if envelope.capability_class in {CapabilityClass.OFFLINE_APP, CapabilityClass.LOOPBACK_ONLY} and lstate.envelope_violations >= 1:
                    lvl = ResponseLevel.L4_LINEAGE_CGROUP_FREEZE
                bump(lvl, f"TIER0_{r}")

        # 11. System updater interactive shell cadence
        if envelope.capability_class == CapabilityClass.SYSTEM_UPDATER and "reverse_shell_cadence" in flags_d:
            bump(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE, "TIER0_UPDATER_INTERACTIVE_SHELL")

        return hard_level, reasons

    def evaluate(self, ev: MultiPillarEvidence, *, auto_calibrate: bool = True) -> DecisionResult:
        """
        Execute end-to-end Pillar E policy synthesis, conformal scoring, multi-pillar
        evidence fusion, graduated 5-level containment, and canary verification.
        """
        t0 = time.perf_counter_ns()
        prov = ev.provenance
        flow = ev.flow
        raw_ts = _safe_finite_float(flow.ts_sec, 0.0, -1e15, 1e15)
        ts = raw_ts if raw_ts > 0.0 else time.time()

        # Step 1: Autonomous Tier-0 capability envelope synthesis
        envelope = synthesize_capability_envelope(prov, self.topology)
        cap_cls = envelope.capability_class

        # Step 2: Envelope compliance evaluation
        env_res = evaluate_envelope(prov, envelope, flow, self.topology)

        # Step 3: Retrieve bounded lineage state
        lstate = self._get_or_create_lineage(prov.lineage_id)
        self._track_lineage_flow(prov.lineage_id, flow.flow_id)

        # Step 4: Calibrated Mondrian conformal p-values per pillar (A, B, C, D)
        def resolve_p(sig: PillarSignal, dim: str) -> float:
            if sig.p_value is not None:
                try:
                    pv = float(sig.p_value)
                except (TypeError, ValueError, OverflowError):
                    pv = 1.0
                if math.isfinite(pv):
                    return max(1e-12, min(1.0, pv))
                return 1.0
            return self.calibrator.conformal_p_value(cap_cls, dim, _safe_finite_float(sig.score, 0.0, 0.0, 1e6))

        p_a = resolve_p(ev.pillar_a, "packet")
        p_b = resolve_p(ev.pillar_b, "identity")
        p_c = resolve_p(ev.pillar_c, "proto")
        d_dim = ev.pillar_d_dim if ev.pillar_d_dim in {"beacon", "exfil", "pivot"} else "beacon"
        p_d = resolve_p(ev.pillar_d, d_dim)

        pillar_p_map = {"A": p_a, "B": p_b, "C": p_c, "D": p_d}

        # Determine active anomalous pillars (distinct independent evidence sources)
        taint = TaintMask(int(prov.taint_mask) & int(TaintMask.ALL_15))
        active_pillars: List[str] = []
        if ev.pillar_a.active or bool(ev.pillar_a.flags) or p_a <= 0.05:
            active_pillars.append("A")
        if ev.pillar_b.active or bool(ev.pillar_b.flags) or p_b <= 0.05 or (taint & _ACTIVE_B_TAINTS) != 0:
            active_pillars.append("B")
        if ev.pillar_c.active or bool(ev.pillar_c.flags) or p_c <= 0.05:
            active_pillars.append("C")
        if ev.pillar_d.active or bool(ev.pillar_d.flags) or p_d <= 0.05:
            active_pillars.append("D")
        if env_res.violated:
            active_pillars.append("E")

        # Step 5: Brown-Corrected Fisher Chi-Squared Combination
        # Combine all informative/observed pillars (excluding unobserved p == 1.0 placeholders
        # when >= 2 pillars were actually observed, preventing df dilution of genuine multi-pillar lift).
        all_ps = [p_a, p_b, p_c, p_d]
        all_sigs = (ev.pillar_a, ev.pillar_b, ev.pillar_c, ev.pillar_d)
        obs_indices = [
            i for i, (pv, sg) in enumerate(zip(all_ps, all_sigs))
            if pv < 0.999999 or sg.active or bool(sg.flags)
        ]
        if len(obs_indices) >= 2:
            obs_ps = [all_ps[i] for i in obs_indices]
            obs_corr = [[self.pillar_corr[i][j] for j in obs_indices] for i in obs_indices]
            p_joint, fisher_t, scale_c, eff_df = brown_fisher_combine(obs_ps, obs_corr)
        else:
            p_joint, fisher_t, scale_c, eff_df = brown_fisher_combine(all_ps, self.pillar_corr)

        # Step 6: Dual-Timescale Exponentially Decayed Wald SPRT & Vovk Conformal Power Martingale
        dt = max(0.0, ts - lstate.last_ts_sec) if lstate.event_count > 0 else 0.0
        decay = math.exp(-math.log(2.0) * dt / max(1.0, self.sprt_half_life_sec))

        # Calibrated Beta(xi=0.25, 1) vs Uniform(0, 1) LLR on p_joint
        xi = 0.25
        p_clamped = max(1e-12, min(1.0, p_joint))
        llr_step = max(-3.0, min(8.0, math.log(xi) + (xi - 1.0) * math.log(p_clamped)))
        lstate.sprt_llr = max(0.0, lstate.sprt_llr * decay + llr_step)

        # Slow persistent multi-pillar SPRT (1h half-life, immune to half-life decay farming & decoy washing):
        # accumulates ONLY on corroborated multi-pillar anomalies (num_active >= 2 & p_joint <= 0.02).
        num_active = len(active_pillars)
        if num_active >= 2 and p_joint <= 0.02 and llr_step > 0.0:
            dt_mp = max(0.0, ts - lstate.last_multi_pillar_ts) if lstate.last_multi_pillar_ts > 0.0 else 0.0
            slow_decay = math.exp(-math.log(2.0) * dt_mp / max(60.0, self.sprt_slow_half_life_sec))
            lstate.sprt_slow_llr = min(40.0, lstate.sprt_slow_llr * slow_decay + llr_step)
            lstate.last_multi_pillar_ts = ts

        # Vovk Conformal Power Martingale (Page-Vovk reflecting form with temporal decay)
        def vovk_step(cur_log_m: float, eps: float, p_val: float) -> float:
            step = math.log(eps) + (eps - 1.0) * math.log(p_val)
            decayed = max(0.0, cur_log_m * decay)
            return max(0.0, min(40.0, decayed + step))

        lstate.vovk_log_martingale_e6 = vovk_step(lstate.vovk_log_martingale_e6, 0.60, p_clamped)
        lstate.vovk_log_martingale_e8 = vovk_step(lstate.vovk_log_martingale_e8, 0.80, p_clamped)
        vovk_log_m = lstate.vovk_log_martingale

        lstate.last_ts_sec = ts
        lstate.event_count += 1

        # Step 7: Check Tier-0 Hard Invariants
        hard_level, hard_reasons = self._check_tier0_hard_invariants(ev, envelope, env_res, lstate)
        if env_res.violated:
            lstate.envelope_violations += 1

        # Step 8: Graduated 5-Level Decision Logic
        has_taint = taint != TaintMask.NONE
        eff_sprt = max(lstate.sprt_llr, lstate.sprt_slow_llr)

        if hard_level is not None:
            level = hard_level
        elif prov.cgroup_id in self.frozen_cgroups or prov.lineage_id in self.frozen_lineages:
            level = ResponseLevel.L4_LINEAGE_CGROUP_FREEZE
            hard_reasons.append("LINEAGE_ALREADY_FROZEN")
        else:
            # Statistical multi-pillar escalation
            level = ResponseLevel.L0_PASS

            # Check if lineage is UNTRUSTED_NEW starting watch
            if cap_cls == CapabilityClass.UNTRUSTED_NEW:
                level = max(level, ResponseLevel.L1_TELEMETRY_INSPECT)

            # Non-hard envelope violation (e.g. UNTRUSTED_NEW non-web port or internal non-admin)
            if env_res.violated:
                level = max(level, env_res.suggested_level)

            # Statistical fusion thresholds
            if num_active >= 2:
                # Corroborated multi-pillar evidence
                if (
                    (p_joint <= 1e-6 and (lstate.sprt_llr >= self.sprt_threshold_a or vovk_log_m >= self.vovk_log_threshold or num_active >= 3))
                    or (p_joint <= 1e-7 and num_active >= 2)
                    or (lstate.sprt_llr >= self.sprt_threshold_a and vovk_log_m >= self.vovk_log_threshold and p_joint <= 1e-2)
                ):
                    level = max(level, ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
                elif (
                    p_joint <= 1e-4
                    or (num_active >= 3 and p_joint <= 1e-3)
                    or (num_active >= 3 and p_joint <= 5e-3 and eff_sprt >= 8.0)
                    or (p_joint <= 5e-4 and (eff_sprt >= 0.65 * self.sprt_threshold_a or vovk_log_m >= 0.75 * self.vovk_log_threshold))
                    or (eff_sprt >= self.sprt_threshold_a)
                ):
                    level = max(level, ResponseLevel.L3_SURGICAL_FLOW_SEVER)
                elif p_joint <= 5e-3 or eff_sprt >= 4.0:
                    level = max(level, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
                elif p_joint <= 0.05 or num_active >= 2:
                    level = max(level, ResponseLevel.L1_TELEMETRY_INSPECT)
            elif num_active == 1:
                # Formal Safety Invariant 1 (0.0% Accidental User Lockout):
                # A single statistical pillar WITHOUT a Tier-0 hard invariant NEVER exceeds L2!
                min_p = min(p_a, p_b, p_c, p_d)
                suspicious_burst = (
                    "high_pcr_burst" in ev.pillar_d.flags
                    or "slow_exfil" in ev.pillar_d.flags
                    or "beacon_detected" in ev.pillar_d.flags
                    or "east_west_sweep" in ev.pillar_d.flags
                    or env_res.violated
                )
                if (cap_cls == CapabilityClass.UNTRUSTED_NEW and (suspicious_burst or min_p <= 0.01)) or (min_p <= 0.004 and suspicious_burst):
                    level = max(level, ResponseLevel.L2_THROTTLE_PIVOT_BLOCK)
                elif min_p <= 0.05 or p_joint <= 0.05 or has_taint:
                    # Single weak/borderline anomaly -> silent L1 telemetry audit ONLY!
                    level = max(level, ResponseLevel.L1_TELEMETRY_INSPECT)
                # Explicitly clamp single-pillar to <= L2
                if level > ResponseLevel.L2_THROTTLE_PIVOT_BLOCK:
                    level = ResponseLevel.L2_THROTTLE_PIVOT_BLOCK

        # Step 9: Management & Critical Desktop Immunity (Safety Invariant 2)
        mgmt_immune = self._is_management_immune(prov, flow)
        mgmt_immunity = False
        if level == ResponseLevel.L4_LINEAGE_CGROUP_FREEZE and mgmt_immune:
            mgmt_immunity = True
            level = ResponseLevel.L3_SURGICAL_FLOW_SEVER
            hard_reasons.append("MGMT_CGROUP_IMMUNITY_DOWNGRADE_L3")

        # Step 10: Enforce Containment Action Surgically
        severed_flow_only = False
        frozen_cgroup_only = False
        major_alert = False

        # Sanitize canary flags when recording a compromised/untrusted severed flow
        # so an attacker spoofing port-22/management attributes cannot poison CanaryHealthWatchdog
        def _record_severed_flow(fl: FlowContext) -> None:
            is_compromised_or_untrusted = (
                bool(hard_reasons)
                or has_taint
                or not mgmt_immune
                or prov.provenance_tier > ProvTier.TIER1_SYSTEM_LOCAL
                or not prov.pkg_verified
            )
            if is_compromised_or_untrusted and (fl.is_active_ssh_mgmt or fl.is_active_vpn_healthy):
                self._sever_flow(dataclasses.replace(fl, is_active_ssh_mgmt=False, is_active_vpn_healthy=False))
            else:
                self._sever_flow(fl)

        if level == ResponseLevel.L0_PASS:
            action = "PASS_FAST_PATH"
        elif level == ResponseLevel.L1_TELEMETRY_INSPECT:
            action = "SILENT_TELEMETRY_INSPECT"
        elif level == ResponseLevel.L2_THROTTLE_PIVOT_BLOCK:
            action = "THROTTLE_AND_PIVOT_BLOCK"
        elif level == ResponseLevel.L3_SURGICAL_FLOW_SEVER:
            action = "SURGICAL_FLOW_SEVER"
            # Never sever a verified untainted active management SSH flow without hard tamper reasons
            if not (flow.is_active_ssh_mgmt and mgmt_immune and not hard_reasons and not has_taint):
                _record_severed_flow(flow)
                severed_flow_only = True
            if mgmt_immunity:
                self._emit_major_alert(
                    flow_id=flow.flow_id,
                    lineage_id=prov.lineage_id,
                    cgroup_id=prov.cgroup_id,
                    level=level,
                    reasons=hard_reasons or list(env_res.reasons),
                    ts_sec=ts,
                )
                major_alert = True
        else:  # L4_LINEAGE_CGROUP_FREEZE
            action = "LINEAGE_CGROUP_FREEZE"
            self.frozen_cgroups.add(prov.cgroup_id)
            self.frozen_lineages.add(prov.lineage_id)
            _record_severed_flow(flow)
            # Sever all tracked flows belonging ONLY to this lineage
            for fid in self._lineage_flows.get(prov.lineage_id, ()):
                if fid not in self._severed_flows:
                    self._sever_flow(FlowContext(flow_id=fid, ts_sec=ts))
            frozen_cgroup_only = True
            self._emit_major_alert(
                flow_id=flow.flow_id,
                lineage_id=prov.lineage_id,
                cgroup_id=prov.cgroup_id,
                level=level,
                reasons=hard_reasons or list(env_res.reasons) or [f"MULTI_PILLAR_FUSION:{','.join(active_pillars)}"],
                ts_sec=ts,
            )
            major_alert = True

        lstate.max_level_seen = max(lstate.max_level_seen, level)

        # Step 11: Silent Anti-Poisoning Conformal Calibration Feedback (clean L0 flows only)
        if auto_calibrate and level == ResponseLevel.L0_PASS and not env_res.violated and not hard_reasons:
            for dim_name, sig in (
                ("packet", ev.pillar_a),
                ("identity", ev.pillar_b),
                ("proto", ev.pillar_c),
                (d_dim, ev.pillar_d),
            ):
                if not sig.active and not sig.flags:
                    self.calibrator.submit_sample(
                        cap_class=cap_cls,
                        dimension=dim_name,
                        score=sig.score,
                        prov=prov,
                        envelope_violation=False,
                    )

        # Step 12: Canary Health Watchdog Verification
        canary_st = self.watchdog.probe_canaries(
            frozen_cgroups=self.frozen_cgroups,
            severed_flow_meta=tuple(self._severed_flows.values()),
            now_ts=ts,
        )

        # Stats & Canonical JSON audit log
        self.decisions_total += 1
        self.level_counts[level] += 1
        latency_us = (time.perf_counter_ns() - t0) / 1000.0

        res = DecisionResult(
            flow_id=flow.flow_id,
            lineage_id=prov.lineage_id,
            cgroup_id=prov.cgroup_id,
            capability_class=cap_cls,
            level=level,
            action=action,
            modal_popups_emitted=0,
            tier0_hard_invariant=hard_level is not None,
            hard_invariant_reasons=tuple(hard_reasons),
            envelope_reasons=env_res.reasons,
            pillar_p_values=pillar_p_map,
            active_pillars=tuple(active_pillars),
            brown_fisher_stat=fisher_t,
            brown_scale_c=scale_c,
            brown_eff_df=eff_df,
            p_joint=p_joint,
            sprt_llr=lstate.sprt_llr,
            vovk_log_martingale=vovk_log_m,
            severed_flow_only=severed_flow_only,
            frozen_cgroup_only=frozen_cgroup_only,
            major_alert_emitted=major_alert,
            management_immunity_applied=mgmt_immunity,
            canary_healthy=canary_st.all_healthy,
            decision_latency_us=latency_us,
            ts_sec=ts,
        )
        self.audit_log.append(res.to_canonical_json())
        return res

    def apply_global_policy_mutation(
        self,
        mutation: GlobalPolicyMutation,
        *,
        now_ts: float = 0.0,
    ) -> Tuple[bool, str]:
        """Vet and apply a global policy mutation via the Canary Health Watchdog."""
        return self.watchdog.apply_global_mutation(
            mutation,
            frozen_cgroups=self.frozen_cgroups,
            severed_flow_meta=tuple(self._severed_flows.values()),
            now_ts=now_ts,
        )

    def summary_stats(self) -> Dict[str, Any]:
        return {
            "decisions_total": self.decisions_total,
            "modal_popups_emitted": self._modal_popups_emitted,
            "level_counts": {lvl.name: cnt for lvl, cnt in self.level_counts.items()},
            "active_lineages": len(self._lineage_states),
            "severed_flows": len(self._severed_flows),
            "frozen_cgroups": len(self.frozen_cgroups),
            "frozen_lineages": len(self.frozen_lineages),
            "major_alerts": len(self.major_alerts),
            "calibration_stats": dict(self.calibrator.stats),
            "canary_healthy": self.watchdog.status.all_healthy,
            "canary_rollbacks": self.watchdog.status.rollbacks_performed,
            "roaming_epoch": self.topology.roaming_epoch,
        }


__all__ = [
    "ProvTier",
    "TaintMask",
    "CRITICAL_EGRESS_TAINTS",
    "INJECTION_TAINTS",
    "CapabilityClass",
    "ResponseLevel",
    "NetScope",
    "L4_ICMP",
    "L4_IPIP",
    "L4_TCP",
    "L4_UDP",
    "L4_IPV6_SIT",
    "L4_GRE",
    "L4_ESP",
    "L4_ICMPV6",
    "L4_RAW",
    "AF_UNIX",
    "AF_INET",
    "AF_INET6",
    "AF_NETLINK",
    "AF_PACKET",
    "AF_BLUETOOTH",
    "AF_VSOCK",
    "AF_XDP",
    "CLOUD_METADATA_IPS",
    "ADMIN_PIVOT_PORTS",
    "SENSITIVE_UNIX_SOCKETS",
    "CALIBRATION_DIMENSIONS",
    "MAX_CONFORMAL_WINDOW",
    "MAX_EPOCH_DRIFT_FRAC",
    "MAX_CUMULATIVE_DRIFT_FRAC",
    "MAX_ENTITY_EPOCH_SHARE",
    "chi2_survival",
    "brown_fisher_combine",
    "HostTopology",
    "BinaryProvenance",
    "CapabilityEnvelope",
    "FlowContext",
    "EnvelopeCheckResult",
    "synthesize_capability_envelope",
    "evaluate_envelope",
    "StratumAnchor",
    "CalibrationEpochReport",
    "AntiPoisoningConformalCalibrator",
    "PillarSignal",
    "MultiPillarEvidence",
    "DEFAULT_PILLAR_CORR",
    "CanaryStatus",
    "GlobalPolicyMutation",
    "CanaryHealthWatchdog",
    "DecisionResult",
    "AutoPolicyEngine",
]
