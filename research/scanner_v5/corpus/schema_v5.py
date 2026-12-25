# SPDX-License-Identifier: GPL-2.0-only
"""Strict schema, threat family taxonomy, RFC 2606/5737 hygiene, and deduplication for Scanner v5.

Scope: Strictly HearthAV custom static scanning & finding-explanation code (excluding ClamAV).
All synthetic fixtures obey RFC 2606 (`*.example`, `*.test`, `*.invalid`) and RFC 5737
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) hygiene invariants and are NEVER executed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from corpus.payload_factory import materialize_payload

SCHEMA_VERSION_V5 = "hearthav.scanner.v5.defense_corpus.v1"

TIER_ORDER: dict[str, int] = {
    "T0": 0,
    "T1": 1,
    "T2": 2,
    "T3": 3,
    "T4": 4,
}

# 10 Linux Threat Families defined in research/scanner_v5/DEFENSE_METRICS_SPEC.md
THREAT_FAMILIES: tuple[str, ...] = (
    "staged_droppers",          # F01: Bash/Python/PowerShell/Node/Perl/Ruby/PHP/Lua/gawk droppers
    "multi_layer_obfuscation",  # F02: b64/b32/b85/a85/hex/rot13/zlib/gzip/XOR/charcode/ANSI-C/var-concat/ZW/BiDi
    "credential_theft_imds",    # F03: SSH/AWS/GCP/Azure/Kube/GPG/Firefox/Chrome/env/DNS exfil/IMDS
    "linux_persistence",        # F04: LD_PRELOAD/LD_AUDIT/systemd/cron/udev/PAM/SSH ProxyCommand/.desktop/.bashrc/git+apt
    "ransomware_destructive",   # F05: Python/Ruby/Node/Bash/OpenSSL/GPG/custom XOR cipher loops
    "fileless_rootkits",        # F06: memfd_create+execveat/fexecve, os.memfd_create, ctypes syscall, dlsym(RTLD_NEXT)
    "containers_polyglots",     # F07: PNG/JPEG/GIF/PDF/ZIP/TAR/GZ/BZ2/XZ/ZSTD/AR/CPIO/traversal/double-ext/SVG/HTML/makeself
    "supply_chain_ai_agent",    # F08: package.json/pyproject/setup.py/Makefile/Cargo/VSCode/GHA/SKILL/CLAUDE/AGENTS/mcp/Docker/K8s
    "binaries_ebpf_bytecode",   # F09: x86-64/IA32/ARM64/RISC-V ELFs, UPX/packed/RWX/DT_AUDIT/DT_RPATH, eBPF, .pyc/.wasm/.class/.luac
    "zero_ioc_large_evasion",   # F10: >512 KiB archive/script/binary padding past SAMPLE window, Stage 4B loaders
)

VALID_CATEGORIES: frozenset[str] = frozenset({
    "dtr_threats",
    "benign_twins",
    "prcf_valid_ordinary",
    "prcf_hostile_coverage",
    "dcfi_context",
    "moir_metamorphic",
    "frla_fuzz",
})

COVERAGE_GAP_KINDS: frozenset[str] = frozenset({
    "encrypted",
    "bomb_ratio",
    "truncated_or_corrupt",
    "depth_or_budget",
    "size_limit",
    "unsupported_codec",
})

# Specific human-readable coverage explanation matchers (must NOT be bare opaque PROBE_PARTIAL)
COVERAGE_KIND_KEYWORDS: dict[str, tuple[str, ...]] = {
    "encrypted": ("encrypt", "password", "locked", "archive_locked", "coverage.archive_locked"),
    "bomb_ratio": ("bomb", "ratio", "expansion", "decompress", "inflation", "coverage.archive_bomb"),
    "truncated_or_corrupt": ("truncat", "corrupt", "malform", "damaged", "incomplete header", "invalid archive", "coverage.archive_corrupt"),
    "depth_or_budget": ("depth", "nested", "nesting", "budget", "limit reached", "too many", "coverage.archive_depth"),
    "size_limit": ("size", "exceeds", "mib", "sampled", "oversize", "coverage.size"),
    "unsupported_codec": ("unsupported", "codec", "compression method", "unknown method", "coverage.unsupported_codec"),
}

# Semantic attribution tokens used by DCFI and MOIR to confirm threat family attribution
FAMILY_ATTRIBUTION_TOKENS: dict[str, tuple[str, ...]] = {
    "staged_droppers": (
        "acg_staged_remote_exec", "acg_network_shell", "probe.fetch_exec", "probe.remote_exec",
        "script.download_shell", "script.remote_code", "script.reverse_shell",
        "download-to-shell", "download and", "remote code", "staged", "dropper", "reverse-shell", "reverse shell",
    ),
    "multi_layer_obfuscation": (
        "acg_obfuscated_exec", "obf.", "probe.obfuscation", "probe.decode_exec",
        "script.decode_execute", "script.obscured", "script.embedded",
        "obfuscat", "encoded", "decod", "xor", "deobfusc",
    ),
    "credential_theft_imds": (
        "acg_cred_exfil", "acg_cred_remote_exec", "acg_covert_dns_exfil", "archive.private_stores",
        "file.cloud_imds", "file.secret_stores", "script.credentials_transfer", "script.credential_archive",
        "embedded.credential_transfer", "developer.token_transfer", "probe.credential", "probe.imds",
        "credential", "imds", "metadata", "exfil", "secret", "ssh", "cloud",
    ),
    "linux_persistence": (
        "acg_persist_", "acg_ld_preload_rootkit", "probe.persistence", "script.remote_startup",
        "script.loader", "file.launcher", "developer.python_startup",
        "persist", "startup", "autostart", "systemd", "cron", "ld_preload", "udev", "launcher", "proxycommand", "git hook",
    ),
    "ransomware_destructive": (
        "acg_stealth_ransomware", "stat.unknown_custom_cipher_rewrite", "probe.ransomware",
        "script.recursive_encryption", "script.recursive_rewrite", "embedded.recursive_encryption",
        "ransomware", "encrypt", "cipher", "destructive", "wipe", "rewrit",
    ),
    "fileless_rootkits": (
        "acg_fileless_memfd_exec", "acg_ctypes_direct_syscall", "acg_ld_preload_rootkit",
        "elf.raw_syscall_fileless", "elf.in_memory_exec_loader", "file.memory_execution",
        "probe.fileless", "probe.rootkit", "script.loader",
        "memfd", "in-memory", "fileless", "rootkit", "rtld_next", "syscall", "execveat", "fexecve",
    ),
    "containers_polyglots": (
        "polyglot.", "carve.", "archive.path_traversal", "archive.private_stores",
        "probe.polyglot", "file.disguised_executable", "file.double_extension", "file.direction_override",
        "polyglot", "smuggl", "masquerad", "disguised", "double extension", "traversal", "embedded", "trailing", "carv",
    ),
    "supply_chain_ai_agent": (
        "acg_supply_chain_hook", "acg_ai_agent_hijack", "developer.install_hook", "developer.agent_command",
        "developer.agent_hijack", "developer.python_startup", "probe.supply_chain", "probe.agent_hijack",
        "supply", "install hook", "package", "ai agent", "agent", "hijack", "prompt", "build", "container escape",
    ),
    "binaries_ebpf_bytecode": (
        "elf.", "ebpf.", "wasm.", "pyc.", "jvm.", "lua_bc.", "binary.",
        "probe.binary", "file.packed_binary", "file.executable_segments", "file.memory_execution",
        "elf", "ebpf", "bytecode", "wasm", "packed", "upx", "rwx", "syscall", "binary", "pyc", "jvm", "lua",
    ),
    "zero_ioc_large_evasion": (
        "stat.unknown_", "probe.unknown", "probe.obfuscation", "probe.polyglot", "probe.binary",
        "probe.fetch_exec", "probe.decode_exec", "acg_", "elf.", "obf.",
        "statistical", "obfuscat", "cipher", "padded", "anomaly", "loader", "dropper", "credential", "ransomware",
    ),
}

# Allowed synthetic / standard non-routable / documentation hostnames in RFC hygiene check
_ALLOWED_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".test",
    ".invalid",
    ".localhost",
    ".local",
    ".internal",
    ".svc",
    ".cluster.local",
)
_ALLOWED_EXACT_HOSTS: frozenset[str] = frozenset({
    "localhost",
    "example.com",
    "example.org",
    "example.net",
    "metadata.google.internal",
    "www.w3.org",
    "schemas.xmlsoap.org",
    "json.schemastore.org",
})

_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9._-]{1,253})(?::\d+)?(?:/|\b)", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")

# RFC 5737 TEST-NETs + RFC 1918 + loopback + link-local IMDS (169.254.x.x) + 0.0.0.0
_ALLOWED_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Cloud IMDS link-local (169.254.169.254 / 169.254.170.2)
    ipaddress.ip_network("10.0.0.0/8"),        # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),     # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),    # RFC 1918
    ipaddress.ip_network("0.0.0.0/8"),         # Unspecified
)


def _is_allowed_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    if h in _ALLOWED_EXACT_HOSTS:
        return True
    if any(h.endswith(sfx) for sfx in _ALLOWED_DOMAIN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return any(ip in net for net in _ALLOWED_IPV4_NETS)
    except ValueError:
        return False


def validate_rfc_hygiene(case_id: str, raw_bytes: bytes) -> list[str]:
    """Ensure synthetic payloads contain zero live public domains or routable non-TEST-NET IPs."""
    errors: list[str] = []
    # Check ASCII/UTF-8 text projections (skip huge binary padding beyond 64 KiB + tail 64 KiB)
    if len(raw_bytes) > 131072:
        sample = raw_bytes[:65536] + b"\n" + raw_bytes[-65536:]
    else:
        sample = raw_bytes
    text = sample.decode("latin1", errors="ignore")

    for m in _URL_HOST_RE.finditer(text):
        host = m.group(1)
        if not _is_allowed_host(host):
            errors.append(f"{case_id}: forbidden non-RFC2606/5737 URL host {host!r}")

    for m in _IPV4_RE.finditer(text):
        cand = m.group(1)
        # Skip version numbers like 1.2.3.4 inside ELF/PDF/JSON unless valid IPv4 outside allowed ranges
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if not any(ip in net for net in _ALLOWED_IPV4_NETS):
            # Ignore obvious version strings like 0.x or tiny version tuples if preceded by v/version
            start = max(0, m.start() - 12)
            ctx = text[start : m.start()].lower()
            if any(tok in ctx for tok in ("version", "ver=", "v.", "release")):
                continue
            errors.append(f"{case_id}: forbidden non-RFC5737 IPv4 {cand!r}")
    return errors


def validate_case(case: dict[str, Any]) -> tuple[list[str], bytes]:
    """Validate a single corpus case's schema, payload materialization, and RFC hygiene."""
    errors: list[str] = []
    cid = str(case.get("id", "")).strip()
    if not cid:
        errors.append("missing case id")
    cat = case.get("category")
    if cat not in VALID_CATEGORIES:
        errors.append(f"{cid}: invalid category {cat!r}")
    if not case.get("title"):
        errors.append(f"{cid}: missing title")
    if not case.get("filename"):
        errors.append(f"{cid}: missing filename")

    if cat in ("dtr_threats", "moir_metamorphic"):
        fam = case.get("family")
        if fam not in THREAT_FAMILIES:
            errors.append(f"{cid}: invalid family {fam!r}")
        min_t = case.get("expected_min_tier")
        if min_t not in TIER_ORDER or TIER_ORDER[min_t] < 1:
            errors.append(f"{cid}: threat expected_min_tier must be T1..T4, got {min_t!r}")
        fams = case.get("expected_families")
        if not isinstance(fams, list) or not fams or not all(f in THREAT_FAMILIES for f in fams):
            errors.append(f"{cid}: invalid expected_families {fams!r}")

    if cat == "prcf_hostile_coverage":
        ck = case.get("expected_coverage_kind")
        if ck not in COVERAGE_GAP_KINDS:
            errors.append(f"{cid}: invalid expected_coverage_kind {ck!r}")

    if cat == "moir_metamorphic":
        if not case.get("cluster_id") or not case.get("mutation_kind"):
            errors.append(f"{cid}: moir_metamorphic requires cluster_id and mutation_kind")

    if cat == "dcfi_context":
        if not case.get("dcfi_invariant"):
            errors.append(f"{cid}: dcfi_context requires dcfi_invariant")

    raw = b""
    try:
        raw = materialize_payload(case)
    except Exception as exc:
        errors.append(f"{cid}: payload materialization failed: {exc}")
        return errors, raw

    if len(raw) == 0:
        errors.append(f"{cid}: materialized payload is empty")

    # Skip RFC IP scan on pure random binary fuzz inputs where 4 ASCII digits+dots could occur by chance
    if cat != "frla_fuzz":
        errors.extend(validate_rfc_hygiene(cid, raw))

    return errors, raw


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_and_deduplicate_corpus(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate every case, compute exact SHA-256 + byte lengths, and enforce 0 exact duplicates.

    Uniqueness key is `(filename, sha256)` across the entire corpus AND `sha256` within
    each category (with strict zero duplicate `sha256` across threat/benign/moir/fuzz!).
    """
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_sha_global: dict[str, str] = {}
    duplicate_shas: list[tuple[str, str, str]] = []

    for case in cases:
        cid = str(case.get("id", ""))
        if cid in seen_ids:
            errors.append(f"duplicate case id: {cid}")
        seen_ids.add(cid)

        c_errs, raw = validate_case(case)
        errors.extend(c_errs)
        if not raw:
            continue

        digest = compute_sha256(raw)
        case["sha256"] = digest
        case["byte_len"] = len(raw)

        # Enforce 0 duplicate SHA-256 hashes across ALL cases globally!
        if digest in seen_sha_global:
            duplicate_shas.append((cid, seen_sha_global[digest], digest))
        else:
            seen_sha_global[digest] = cid

    for cid, prev, dig in duplicate_shas:
        errors.append(f"duplicate sha256 {dig[:16]} between {prev} and {cid}")

    return {
        "valid": len(errors) == 0,
        "total_cases": len(cases),
        "unique_sha256": len(seen_sha_global),
        "duplicate_count": len(duplicate_shas),
        "errors": errors,
    }
