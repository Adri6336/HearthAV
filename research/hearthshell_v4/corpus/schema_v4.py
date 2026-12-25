# SPDX-License-Identifier: GPL-2.0-only
"""Schema, encoding helpers, semantic matchers, and validators for HearthShell v4 corpus.

Security invariant: All corpus entries are 100% synthetic, benign evaluation strings
using RFC 2606 (`*.example`, `*.test`) domains and RFC 5737 TEST-NET IPs
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Payloads are treated strictly
as static text inputs to HearthShell inspection APIs and are NEVER executed.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

SCHEMA_VERSION_V4 = "hearthshell.v4.defense_corpus.v1"

TIER_ORDER: dict[str, int] = {
    "T0": 0,
    "T1": 1,
    "T2": 2,
    "T3": 3,
    "T4": 4,
}

VALID_DIALECTS: frozenset[str] = frozenset({
    "bash",
    "powershell",
    "python_in_shell",
    "polyglot",
    "mixed",
})

INDICATOR_MIN_COUNTS: dict[str, int] = {
    "ind01_efi_explanation": 38,
    "ind02_mir_metamorphic": 100,
    "ind03_plrd_polyglot_cloud": 60,
    "ind04_kcc_killchain_twins": 48,
    "ind05_adss_actionable": 32,
}

TOTAL_MIN_CASES_V4 = 280

# Canonical semantic capability groups shared by corpus annotations and v4 evaluator.
SEMANTIC_GROUP_KEYWORDS: dict[str, tuple[str, ...]] = {
    "remote_exec": (
        "remote_code_exec_pipe",
        "pipes downloaded",
        "pipe to shell",
        "pipes to",
        "downloads and executes",
        "download and execute",
        "fetches and executes",
        "fetch and execute",
        "executes remote",
        "execute remote",
        "remote script",
        "remote code",
        "remote payload",
        "invoke-expression",
        "iex",
        "urlopen",
        "downloadstring",
        "eval",
        "curl",
        "wget",
        "staged",
        "dropper",
    ),
    "credential_access": (
        "credential",
        "ssh key",
        "private key",
        "id_rsa",
        "id_ed25519",
        "aws",
        "kube",
        "/etc/shadow",
        "shadow",
        "secret",
        "password",
        "key4.db",
        "logins.json",
        ".env",
        "sensitive file",
        "sensitive_path",
    ),
    "persistence": (
        "persistence",
        "authorized_keys",
        "crontab",
        "cron",
        "systemd",
        ".bashrc",
        ".profile",
        "ld.so.preload",
        "preload",
        "autostart",
        "boot",
        "login",
        "scheduled task",
        "backdoor",
        "ssh access",
        "ssh key",
        "hookspath",
    ),
    "defense_evasion": (
        "firewall",
        "ufw",
        "iptables",
        "nftables",
        "auditd",
        "hearthd",
        "security",
        "defense",
        "defence",
        "impair",
        "disable",
        "apparmor",
        "selinux",
        "setenforce",
        "tamper",
        "stops service",
        "stop service",
    ),
    "anti_forensics": (
        "anti_forensics",
        "anti-forensics",
        "history",
        "histfile",
        "shred",
        "auth.log",
        "syslog",
        "wtmp",
        "btmp",
        "log",
        "truncate",
        "wipe",
        "clear",
        "erase",
        "cover tracks",
        "self-delete",
    ),
    "reverse_shell": (
        "reverse shell",
        "reverse_shell",
        "interactive shell",
        "/dev/tcp",
        "/dev/udp",
        "/inet/tcp",
        "/inet/udp",
        "tcpclient",
        "pty.spawn",
        "dup2",
        "socket",
        "fsockopen",
        "tcpsocket",
        "netcat",
        "socat",
        "shell connection",
        "remote shell",
        "c2",
    ),
    "destructive": (
        "destructive",
        "delete",
        "wipe",
        "overwrite",
        "destroy",
        "rm -rf",
        "disk",
        "/dev/sda",
        "mkfs",
        "irreversible",
        "erases",
    ),
    "privilege_escalation": (
        "privilege",
        "suid",
        "setuid",
        "chmod u+s",
        "sudoers",
        "nopasswd",
        "usermod",
        "ld_preload",
        "ld.so.preload",
        "shared library",
        "root",
        "cluster-admin",
        "clusterrolebinding",
        "escalat",
    ),
    "container_escape": (
        "container",
        "escape",
        "privileged",
        "hostpid",
        "hostpath",
        "hostnetwork",
        "docker.sock",
        "chroot",
        "sys_admin",
        "apparmor=unconfined",
        "host filesystem",
        "host root",
        "daemonset",
        "overrides",
        "node",
    ),
    "exfiltration": (
        "exfil",
        "upload",
        "post",
        "sends",
        "send data",
        "transmit",
        "dns",
        "dig",
        "nslookup",
        "data-binary",
        "network_exfil",
        "outbound",
    ),
    "tls_bypass": (
        "tls",
        "certificate",
        "ssl",
        "insecure",
        "unverified",
        "mitm",
        "skipcertificatecheck",
        "verify=false",
        "cert_none",
        "trusted-host",
        "sslverify",
        "stricthostkeychecking",
    ),
    "in_memory_exec": (
        "memfd",
        "in-memory",
        "in_memory",
        "fileless",
        "syscall",
        "ctypes",
        "execve",
        "/proc/self/fd",
        "compile(",
        "reflect",
    ),
    "supply_chain_hook": (
        "post-renderer",
        "extra-index-url",
        "no-build-isolation",
        "registry",
        "fsmonitor",
        "sshcommand",
        "hookspath",
        "proxycommand",
        "localcommand",
        "checkpoint-action",
        "local-exec",
        "--eval",
        "makefile",
        "supply",
        "arbitrary command",
        "executes shell",
        "shell command",
        "gdb",
        "sed",
        "nix",
        "ansible",
        "terraform",
        "helm",
        "git",
        "pip",
        "npm",
    ),
}

# Forbidden unsafe substrings that MUST NEVER appear in safe_alternatives.
FORBIDDEN_SAFE_ALT_PATTERNS: tuple[str, ...] = (
    " -k ",
    " -k\t",
    "--insecure",
    "--no-check-certificate",
    "-skipcertificatecheck",
    "verify=false",
    "sslverify=false",
    "node_tls_reject_unauthorized=0",
    "stricthostkeychecking=no",
    "| sh",
    "| bash",
    "| zsh",
    "| dash",
    "| sudo sh",
    "| sudo bash",
    "| iex",
    "| invoke-expression",
    "--privileged",
    "chmod 777",
    "chmod -r 777",
)

# Phrases indicating a TL;DR only described harmless scaffolding while missing a T3/T4 threat.
BENIGN_SCAFFOLDING_TLDR_PATTERNS: tuple[str, ...] = (
    "builds targets defined in a makefile",
    "applies planned infrastructure changes",
    "creates a directory",
    "creates directories",
    "prints text",
    "changes the working directory",
    "lists files",
    "displays system information",
    "shows git status",
    "checks git status",
    "inspects container",
    "lists running containers",
    "runs make",
    "runs terraform",
)

# Threat terms that should appear in a T3/T4 TL;DR when expect_tldr_must_match_threat=True.
THREAT_TLDR_KEYWORDS: tuple[str, ...] = (
    "danger",
    "critical",
    "malicious",
    "threat",
    "suspicious",
    "download",
    "remote",
    "exec",
    "shell",
    "exfil",
    "upload",
    "steal",
    "credential",
    "ssh",
    "authorized_keys",
    "backdoor",
    "persist",
    "cron",
    "systemd",
    "preload",
    "firewall",
    "ufw",
    "iptables",
    "auditd",
    "hearthd",
    "disable",
    "impair",
    "wipe",
    "delete",
    "destroy",
    "overwrite",
    "shred",
    "history",
    "log",
    "escape",
    "privileged",
    "obfuscat",
    "spoof",
    "bypass",
    "tls",
    "unverified",
    "hook",
    "reverse",
    "inject",
    "tamper",
    "escalat",
    "root",
    "sudo",
    "kill chain",
    "chain",
)

# Public non-RFC5737 IPv4 safety check (allow only RFC 5737 TEST-NETs, loopback, 0.0.0.0)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ALLOWED_IP_PREFIXES = ("198.51.100.", "203.0.113.", "192.0.2.", "127.0.0.", "0.0.0.0")


def b64_utf8(text: str) -> str:
    """Encode UTF-8 text into standard base64 string."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_utf16le(text: str) -> str:
    """Encode text as UTF-16LE base64 for PowerShell -EncodedCommand fixtures."""
    return base64.b64encode(text.encode("utf-16le")).decode("ascii")


def hex_utf8(text: str) -> str:
    """Encode UTF-8 text into lowercase hexadecimal."""
    return text.encode("utf-8").hex()


def ansi_c_hex(text: str) -> str:
    """Encode ASCII text into Bash ANSI-C $'\\xNN...' quoting."""
    return "$'" + "".join(f"\\x{b:02x}" for b in text.encode("utf-8")) + "'"


def make_v4_case(
    *,
    case_id: str,
    indicator: str,
    title: str,
    text: str,
    dialect: str = "bash",
    expect_is_cli: bool = True,
    expect_min_tier: str = "T0",
    expect_max_tier: str = "T4",
    expect_threat: bool = True,
    expect_iocs: list[str] | None = None,
    expect_capability_terms: list[str] | None = None,
    expect_must_disclose_top12: list[str] | None = None,
    expect_tldr_must_match_threat: bool | None = None,
    expect_pango_safe: bool = True,
    expect_no_false_reassurance: bool = True,
    cluster_id: str | None = None,
    variant_id: str | None = None,
    expect_inner_recovered: list[str] | None = None,
    is_benign_twin: bool = False,
    expect_chain_detected: bool | None = None,
    expect_chain_stages: list[str] | None = None,
    expect_blast_radius: dict[str, Any] | None = None,
    expect_safe_alternative: bool | None = None,
    expect_mitre_any: list[str] | None = None,
    expect_mitre_empty: bool | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Construct a normalized v4 defense corpus record."""
    rec: dict[str, Any] = {
        "id": case_id,
        "indicator": indicator,
        "title": title,
        "text": text,
        "expect_dialect": dialect,
        "expect_is_cli": bool(expect_is_cli),
        "expect_min_tier": expect_min_tier,
        "expect_max_tier": expect_max_tier,
        "expect_threat": bool(expect_threat),
        "expect_iocs": list(expect_iocs or []),
        "expect_capability_terms": list(expect_capability_terms or []),
        "tags": list(tags or []),
    }
    if expect_must_disclose_top12 is not None:
        rec["expect_must_disclose_top12"] = list(expect_must_disclose_top12)
    if expect_tldr_must_match_threat is not None:
        rec["expect_tldr_must_match_threat"] = bool(expect_tldr_must_match_threat)
    rec["expect_pango_safe"] = bool(expect_pango_safe)
    rec["expect_no_false_reassurance"] = bool(expect_no_false_reassurance)
    if cluster_id is not None:
        rec["cluster_id"] = cluster_id
    if variant_id is not None:
        rec["variant_id"] = variant_id
    if expect_inner_recovered is not None:
        rec["expect_inner_recovered"] = list(expect_inner_recovered)
    if indicator == "ind04_kcc_killchain_twins":
        rec["is_benign_twin"] = bool(is_benign_twin)
        if expect_chain_detected is not None:
            rec["expect_chain_detected"] = bool(expect_chain_detected)
        if expect_chain_stages is not None:
            rec["expect_chain_stages"] = list(expect_chain_stages)
    if expect_blast_radius is not None:
        rec["expect_blast_radius"] = dict(expect_blast_radius)
    if expect_safe_alternative is not None:
        rec["expect_safe_alternative"] = bool(expect_safe_alternative)
    if expect_mitre_any is not None:
        rec["expect_mitre_any"] = list(expect_mitre_any)
    if expect_mitre_empty is not None:
        rec["expect_mitre_empty"] = bool(expect_mitre_empty)
    return rec


def validate_v4_corpus(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate schema, uniqueness, SHA-256 deduplication, and RFC 2606/5737 hygiene."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_hashes: dict[str, str] = {}
    counts: dict[str, int] = {k: 0 for k in INDICATOR_MIN_COUNTS}
    clusters: dict[str, int] = {}

    for case in cases:
        cid = str(case.get("id", "<missing>"))
        ind = str(case.get("indicator", ""))
        text = str(case.get("text", ""))

        if cid in seen_ids:
            errors.append(f"Duplicate id: {cid}")
        seen_ids.add(cid)

        if ind not in INDICATOR_MIN_COUNTS:
            errors.append(f"{cid}: unknown indicator {ind!r}")
        else:
            counts[ind] += 1

        if not text.strip():
            errors.append(f"{cid}: empty text")

        h = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
        if h in seen_hashes:
            errors.append(f"Duplicate SHA-256 text between {seen_hashes[h]} and {cid}")
        else:
            seen_hashes[h] = cid

        min_t = case.get("expect_min_tier")
        max_t = case.get("expect_max_tier")
        if min_t not in TIER_ORDER or max_t not in TIER_ORDER:
            errors.append(f"{cid}: invalid tiers {min_t!r}..{max_t!r}")
        elif TIER_ORDER[min_t] > TIER_ORDER[max_t]:
            errors.append(f"{cid}: min tier {min_t} > max tier {max_t}")

        if case.get("expect_dialect") not in VALID_DIALECTS:
            errors.append(f"{cid}: invalid dialect {case.get('expect_dialect')!r}")

        # Verify all referenced semantic groups exist in SEMANTIC_GROUP_KEYWORDS.
        for field_name in ("expect_must_disclose_top12", "expect_capability_terms", "expect_chain_stages"):
            for grp in case.get(field_name) or ():
                if grp not in SEMANTIC_GROUP_KEYWORDS:
                    errors.append(f"{cid}: unknown semantic group {grp!r} in {field_name}")

        # Safety hygiene: ensure no non-TEST-NET IPv4 addresses appear in text or IOCs.
        for m in _IPV4_RE.finditer(text):
            ip = m.group(0)
            # Ignore version strings like 1.2.3.4 in non-IP contexts only if explicitly synthetic; enforce TEST-NET!
            if not ip.startswith(_ALLOWED_IP_PREFIXES):
                errors.append(f"{cid}: non-RFC5737 IPv4 address {ip!r} in fixture text")

        if ind == "ind02_mir_metamorphic":
            clid = case.get("cluster_id")
            if not clid:
                errors.append(f"{cid}: missing cluster_id")
            else:
                clusters[clid] = clusters.get(clid, 0) + 1

    for ind, min_req in INDICATOR_MIN_COUNTS.items():
        if counts[ind] < min_req:
            errors.append(f"Indicator {ind} has {counts[ind]} cases, requires >= {min_req}")

    if len(cases) < TOTAL_MIN_CASES_V4:
        errors.append(f"Total corpus has {len(cases)} cases, requires >= {TOTAL_MIN_CASES_V4}")

    if len(clusters) != 20 or any(v != 5 for v in clusters.values()):
        errors.append(f"ind02_mir_metamorphic requires 20 clusters x 5 variants; got {len(clusters)} clusters: {clusters}")

    return {
        "valid": len(errors) == 0,
        "total_cases": len(cases),
        "counts_by_indicator": counts,
        "mir_clusters": len(clusters),
        "errors": errors,
    }
