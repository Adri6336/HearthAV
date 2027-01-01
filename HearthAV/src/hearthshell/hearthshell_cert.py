# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Deterministic TLS Certificate & Transport Judgment Engine (H8).

Provides two cleanly separated layers:
1. Offline Transport & TLS-Weakening Analyzer (`analyze_command_tls_posture`) —
   performs zero network, filesystem, or subprocess I/O so it runs safely inside
   the Phase-2 Landlock+seccomp confined sandbox worker. Detects TLS verification
   bypasses, rogue custom CA bundles, system CA-store tampering, deprecated weak
   TLS protocols, SSH host-key disables, and URL transport/provenance hazards.
2. Opt-In Live X.509 Certificate Inspector (`inspect_url_tls`) — strictly
   SSRF-firewalled by default (blocking loopback, RFC1918, link-local/IMDS,
   CGNAT, raw IP literals, and non-443/8443 ports). Performs strict TLS >= 1.2
   WebPKI verification and, on handshake rejection, a read-only metadata-only
   diagnostic handshake (`getpeercert(binary_form=True)` only, never reading any
   HTTP body) parsed via `/usr/bin/openssl x509` with a clean environment.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import posixpath
import re
from typing import Any
import urllib.parse

import hearthshell_lex as hs_lex
import hearthshell_url_policy as hs_url_policy

_is_ip_literal_any_format = hs_url_policy.is_ip_literal_any_format

_CLEAN_OPENSSL_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".lan", ".corp")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_TRUSTED_CA_PREFIXES = (
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
    "/usr/share/ca-certificates",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
    "/etc/ca-certificates/extracted",
)
_URL_EXTRACT_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>`|;&()]{3,240}", re.IGNORECASE)
_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|\n])+")
_CURL_VAL_FLAGS = frozenset({
    "-o", "-H", "-d", "-F", "-T", "-u", "-A", "-e", "-b", "-c", "-x", "-w",
    "-K", "-m", "-E", "--cacert", "--capath", "--cert", "--key", "--output",
    "--header", "--data", "--data-raw", "--data-binary", "--proxy", "--user",
    "--user-agent", "--referer", "--cookie", "--cookie-jar", "--config",
    "--tls-max", "--proto", "--resolve", "--connect-to",
})
_REMOTE_EXEC_AMPLIFIER_RE = re.compile(
    r"(?:\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|da|k|z)?sh\b"
    r"|\|\s*(?:iex|invoke-expression)\b"
    r"|\|\s*(?:python[23]?|perl|ruby|pwsh|node)\b"
    r"|\bexec\s*\([^)]*urlopen\b"
    r"|\bInvoke-Expression\b|\biex\b)",
    re.IGNORECASE,
)

# Language & tool TLS bypass regexes (linear, bounded, zero backtracking traps)
_RE_POWERSHELL_SKIP = re.compile(r"(?:^|\s)-SkipCertificateCheck(?:\s|$|[;)|\"'])", re.IGNORECASE)
_RE_POWERSHELL_CALLBACK = re.compile(
    r"\b(?:ServerCertificateValidationCallback|TrustAllCertsPolicy)\b", re.IGNORECASE
)
_RE_POWERSHELL_SPM_WEAK = re.compile(
    r"\bServicePointManager\b[^\n]{0,160}(?:ServerCertificateValidationCallback|CertificatePolicy|TrustAll)",
    re.IGNORECASE,
)
_RE_POWERSHELL_WEAK_TLS = re.compile(
    r"\bSecurityProtocol\b[^\n]{0,120}\b(?:Ssl3|Tls\b)(?!1[23])", re.IGNORECASE
)
_RE_PY_VERIFY_FALSE = re.compile(r"\bverify\s*=\s*False\b")
_RE_PY_UNVERIFIED_CTX = re.compile(r"\b_create_unverified_context\b")
_RE_PY_CERT_NONE = re.compile(r"\b(?:ssl\.)?CERT_NONE\b")
_RE_PY_VERIFY_MODE_ZERO = re.compile(r"\bverify_mode\s*=\s*0\b")
_RE_PY_NO_HOSTNAME = re.compile(r"\bcheck_hostname\s*=\s*False\b")
_RE_PY_HTTPSVERIFY = re.compile(r"\bPYTHONHTTPSVERIFY\s*=\s*['\"]?0\b")
_RE_NODE_TLS_ZERO = re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b")
_RE_NODE_REJECT_FALSE = re.compile(r"\brejectUnauthorized\s*:\s*false\b")
_RE_GIT_ENV_NOVERIFY = re.compile(r"\bGIT_SSL_NO_VERIFY\s*=\s*['\"]?(?:1|true|yes)\b", re.IGNORECASE)
_RE_GIT_CFG_NOVERIFY = re.compile(r"\bhttp\.sslVerify\s*(?:=|\s+)\s*(?:false|0)\b", re.IGNORECASE)
_RE_PIP_TRUSTED_HOST_FLAG = re.compile(r"(?:^|\s)--trusted-host(?:\s|=|$)")
_RE_PIP_TRUSTED_HOST_ENV = re.compile(r"\bPIP_TRUSTED_HOST\s*=\s*\S+")
_RE_SSH_NO_STRICT = re.compile(r"\bStrictHostKeyChecking\s*=\s*(?:no|off)\b", re.IGNORECASE)
_RE_SSH_NULL_HOSTS = re.compile(r"\bUserKnownHostsFile\s*=\s*/dev/null\b", re.IGNORECASE)
_RE_ARIA2_NOVERIFY = re.compile(r"--check-certificate(?:\s*=\s*|\s+)false\b", re.IGNORECASE)
_RE_WGET_NOVERIFY = re.compile(r"(?:^|\s)--no-check-certificate(?:\s|$)")
_RE_WGET_WEAK_TLS = re.compile(
    r"--secure-protocol(?:\s*=\s*|\s+)(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b", re.IGNORECASE
)
_RE_ENV_CA_OVERRIDE = re.compile(
    r"\b(SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS|AWS_CA_BUNDLE|GIT_SSL_CAINFO)\s*=\s*['\"]?([^\s'\"`;&|]+)"
)
_RE_CA_STORE_WRITE = re.compile(
    r"(?:/usr/local/share/ca-certificates/|/etc/pki/ca-trust/source/anchors/|/etc/ca-certificates/trust-source/anchors/)",
    re.IGNORECASE,
)
_RE_CA_UPDATE_CMD = re.compile(
    r"(?:^|[;&|\s])(?:sudo\s+)?(?:update-ca-certificates|update-ca-trust|trust\s+anchor)\b"
)
_RE_CERT_FILE_FLAG = re.compile(
    r"(?:--cacert|--capath|--ca-certificate|--ca-directory)(?:\s*=\s*|\s+)['\"]?([^\s'\"`;&|]+)"
)


def _safe(text: str, max_len: int = 160) -> str:
    if not text:
        return ""
    s = str(text)[: max_len * 2]
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


def _has_ca_path_traversal(path_str: str) -> bool:
    p = path_str.strip().strip("'\"")
    if not p or "\x00" in p or "\\" in p:
        return True
    return ".." in p.split("/")


def _is_untrusted_ca_path(path_str: str) -> bool:
    p = path_str.strip().strip("'\"")
    if not p or not p.startswith("/") or _has_ca_path_traversal(p):
        return True
    norm = posixpath.normpath(p)
    if _has_ca_path_traversal(norm):
        return True
    for pfx in _TRUSTED_CA_PREFIXES:
        pfx_clean = pfx.rstrip("/")
        if norm == pfx_clean or norm.startswith(pfx_clean + "/"):
            return False
    return True


def _extract_urls_bounded(command_text: str, extra_urls: list[str] | None = None, limit: int = 16) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in extra_urls or ():
        u = str(raw).strip().rstrip(".,);'\"")
        if u and u not in seen:
            seen.add(u)
            out.append(u)
            if len(out) >= limit:
                return out
    for m in _URL_EXTRACT_RE.finditer(command_text or ""):
        u = m.group(0).rstrip(".,);'\"")
        if u and u not in seen:
            seen.add(u)
            out.append(u)
            if len(out) >= limit:
                break
    return out


def _scan_curl_and_axel_segments(
    command_text: str,
    add_finding: Any,
) -> tuple[bool, bool]:
    """Inspect per-command tokens for curl/axel TLS-disable and weak-TLS flags."""
    tls_disabled = False
    weak_tls = False
    for seg in _SEGMENT_SPLIT_RE.split(command_text):
        words = [w.strip("'\"") for w in seg.strip().split() if w.strip("'\"")]
        if not words:
            continue
        # Skip leading env assignments and sudo/env/command wrappers
        idx = 0
        while idx < len(words) and (
            "=" in words[idx] and not words[idx].startswith("-")
            or words[idx] in ("sudo", "env", "command", "nohup", "timeout", "time")
        ):
            idx += 1
        if idx >= len(words):
            continue
        cmd = words[idx].rsplit("/", 1)[-1].lower()
        if cmd not in ("curl", "axel"):
            continue
        i = idx + 1
        while i < len(words):
            word = words[i]
            if word == "--":
                break
            if cmd == "curl" and word in _CURL_VAL_FLAGS:
                if word == "--tls-max" and i + 1 < len(words) and words[i + 1] in ("1.0", "1.1"):
                    weak_tls = True
                    add_finding(
                        "weak_tls_protocol",
                        "MEDIUM",
                        f"Forces deprecated weak TLS protocol (`curl --tls-max {words[i + 1]}`).",
                        f"curl --tls-max {words[i + 1]}",
                    )
                i += 2
                continue
            if word in ("-k", "--insecure", "--proxy-insecure", "--ssl-no-revoke"):
                tls_disabled = True
                add_finding(
                    "tls_verify_disabled",
                    "HIGH",
                    f"`{cmd} {word}` disables TLS certificate verification (vulnerable to MITM attacks).",
                    f"{cmd} {word}",
                )
            elif word.startswith("-") and not word.startswith("--") and len(word) > 1:
                short_body = word[1:]
                if short_body.isalnum() and "k" in short_body:
                    tls_disabled = True
                    add_finding(
                        "tls_verify_disabled",
                        "HIGH",
                        f"`{cmd} {word}` includes `-k`, which disables TLS certificate verification (vulnerable to MITM attacks).",
                        f"{cmd} {word}",
                    )
                if cmd == "curl" and short_body in ("2", "3"):
                    weak_tls = True
                    add_finding(
                        "weak_tls_protocol",
                        "MEDIUM",
                        f"`curl {word}` forces deprecated SSLv{short_body} protocol.",
                        f"curl {word}",
                    )
            elif cmd == "curl" and (
                word in ("--tlsv1.0", "--tlsv1.1", "--sslv2", "--sslv3")
                or word in ("--tls-max=1.0", "--tls-max=1.1")
            ):
                weak_tls = True
                add_finding(
                    "weak_tls_protocol",
                    "MEDIUM",
                    f"`curl {word}` permits or forces deprecated weak TLS/SSL protocol.",
                    f"curl {word}",
                )
            i += 1
    return tls_disabled, weak_tls


def _scan_language_and_ca_patterns(command_text: str, add_finding: Any) -> dict[str, bool]:
    """Scan command text for cross-tool/language TLS bypasses, rogue CAs, and weak TLS."""
    flags = {
        "tls_disabled": False,
        "rogue_ca": False,
        "ca_store_install": False,
        "weak_tls_protocol": False,
        "ssh_host_key_disabled": False,
    }
    low = command_text.lower()
    if "curl" in low or "axel" in low:
        curl_dis, curl_weak = _scan_curl_and_axel_segments(command_text, add_finding)
        flags["tls_disabled"] |= curl_dis
        flags["weak_tls_protocol"] |= curl_weak

    checks: tuple[tuple[str, re.Pattern[str], str, str, str, str], ...] = (
        ("no-check-certificate", _RE_WGET_NOVERIFY, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`wget --no-check-certificate` disables TLS certificate verification (vulnerable to MITM)."),
        ("check-certificate", _RE_ARIA2_NOVERIFY, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`aria2c --check-certificate=false` disables TLS certificate verification."),
        ("skipcertificatecheck", _RE_POWERSHELL_SKIP, "tls_disabled", "tls_verify_disabled", "HIGH",
         "PowerShell `-SkipCertificateCheck` disables TLS certificate verification."),
        ("cert", _RE_POWERSHELL_CALLBACK, "tls_disabled", "tls_verify_disabled", "HIGH",
         "PowerShell overrides certificate validation (`ServerCertificateValidationCallback` / `TrustAllCertsPolicy`)."),
        ("servicepointmanager", _RE_POWERSHELL_SPM_WEAK, "tls_disabled", "tls_verify_disabled", "HIGH",
         "PowerShell `ServicePointManager` disables TLS certificate validation."),
        ("verify", _RE_PY_VERIFY_FALSE, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Python `verify=False` disables TLS certificate verification (vulnerable to MITM)."),
        ("_create_unverified_context", _RE_PY_UNVERIFIED_CTX, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Python `ssl._create_unverified_context` disables TLS certificate verification."),
        ("cert_none", _RE_PY_CERT_NONE, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Python `ssl.CERT_NONE` disables TLS certificate verification."),
        ("verify_mode", _RE_PY_VERIFY_MODE_ZERO, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Python `verify_mode = 0` disables TLS certificate verification."),
        ("check_hostname", _RE_PY_NO_HOSTNAME, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Python `check_hostname = False` disables TLS hostname verification."),
        ("pythonhttpsverify", _RE_PY_HTTPSVERIFY, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`PYTHONHTTPSVERIFY=0` disables Python HTTPS certificate verification."),
        ("node_tls_reject_unauthorized", _RE_NODE_TLS_ZERO, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`NODE_TLS_REJECT_UNAUTHORIZED=0` disables Node.js TLS certificate verification globally."),
        ("rejectunauthorized", _RE_NODE_REJECT_FALSE, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Node.js `rejectUnauthorized: false` disables TLS certificate verification."),
        ("git_ssl_no_verify", _RE_GIT_ENV_NOVERIFY, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`GIT_SSL_NO_VERIFY=true` disables Git TLS certificate verification."),
        ("sslverify", _RE_GIT_CFG_NOVERIFY, "tls_disabled", "tls_verify_disabled", "HIGH",
         "Git `http.sslVerify=false` disables Git TLS certificate verification."),
        ("trusted-host", _RE_PIP_TRUSTED_HOST_FLAG, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`pip --trusted-host` bypasses TLS certificate verification for package downloads."),
        ("pip_trusted_host", _RE_PIP_TRUSTED_HOST_ENV, "tls_disabled", "tls_verify_disabled", "HIGH",
         "`PIP_TRUSTED_HOST` bypasses TLS certificate verification for pip package installs."),
        ("secure-protocol", _RE_WGET_WEAK_TLS, "weak_tls_protocol", "weak_tls_protocol", "MEDIUM",
         "`wget --secure-protocol` forces deprecated weak TLS/SSL protocol."),
        ("securityprotocol", _RE_POWERSHELL_WEAK_TLS, "weak_tls_protocol", "weak_tls_protocol", "MEDIUM",
         "PowerShell `SecurityProtocol` enables deprecated weak SSLv3/TLS 1.0 protocol."),
        ("stricthostkeychecking", _RE_SSH_NO_STRICT, "ssh_host_key_disabled", "ssh_host_key_disabled", "MEDIUM",
         "SSH `StrictHostKeyChecking=no` disables host-key verification (vulnerable to SSH MITM)."),
        ("userknownhostsfile", _RE_SSH_NULL_HOSTS, "ssh_host_key_disabled", "ssh_host_key_disabled", "MEDIUM",
         "SSH `UserKnownHostsFile=/dev/null` discards host-key verification history."),
    )
    for hint, pat, key, code, sev, msg in checks:
        if hint not in low:
            continue
        m = pat.search(command_text)
        if m:
            flags[key] = True
            add_finding(code, sev, msg, _safe(m.group(0), 80))

    if "--ca" in low:
        for m in _RE_CERT_FILE_FLAG.finditer(command_text):
            ca_path = m.group(1)
            if _is_untrusted_ca_path(ca_path):
                flags["rogue_ca"] = True
                trav = " (path traversal detected)" if _has_ca_path_traversal(ca_path) else ""
                add_finding(
                    "rogue_custom_ca",
                    "HIGH",
                    f"Uses custom/untrusted Certificate Authority file `{_safe(ca_path, 96)}`{trav} (`--cacert`/`--ca-certificate`), overriding system root trust.",
                    _safe(m.group(0), 100),
                )
    if "cert" in low or "ca_bundle" in low or "cainfo" in low:
        for m in _RE_ENV_CA_OVERRIDE.finditer(command_text):
            var_name, ca_path = m.group(1), m.group(2)
            if _is_untrusted_ca_path(ca_path):
                flags["rogue_ca"] = True
                trav = " (path traversal detected)" if _has_ca_path_traversal(ca_path) else ""
                add_finding(
                    "rogue_custom_ca",
                    "HIGH",
                    f"`{var_name}` points to custom/untrusted Certificate Authority `{_safe(ca_path, 96)}`{trav}, overriding system root trust.",
                    _safe(m.group(0), 100),
                )
    if ("ca-cert" in low or "ca-trust" in low or "trust" in low) and (
        _RE_CA_STORE_WRITE.search(command_text) or _RE_CA_UPDATE_CMD.search(command_text)
    ):
        flags["rogue_ca"] = True
        flags["ca_store_install"] = True
        add_finding(
            "rogue_ca_store_install",
            "CRITICAL",
            "Installs or updates a custom root Certificate Authority in the system trust store.",
            "ca_trust_store_modification",
        )
    return flags


def analyze_command_tls_posture(
    command_text: str,
    urls: list[str] | None = None,
) -> dict[str, Any]:
    """Analyze a command's offline TLS & transport security posture with zero I/O."""
    text = str(command_text or "")
    extracted = _extract_urls_bounded(text, extra_urls=urls)
    findings: list[dict[str, Any]] = []
    cert_flags: list[str] = []
    seen_codes: set[tuple[str, str]] = set()

    def _add(code: str, severity: str, summary: str, evidence: str) -> None:
        key = (code, evidence)
        if key in seen_codes:
            return
        seen_codes.add(key)
        if code not in cert_flags:
            cert_flags.append(code)
        findings.append({
            "code": code,
            "severity": severity,
            "summary": summary,
            "evidence": evidence,
        })

    flags = _scan_language_and_ca_patterns(text, _add)
    plaintext_transport = False
    external_plaintext = False
    p0_url_issues = False

    for u in extracted:
        uc = hs_url_policy.classify_url_offline(u, blocked_host=False)
        parsed = hs_url_policy.safe_urlsplit(u)
        if parsed is None:
            _add(
                "untrusted_url_origin",
                "HIGH",
                "URL has malformed syntax or invalid host/IPv6 literal (P0).",
                _safe(hs_url_policy.redact_url_for_display(u), 120),
            )
            continue
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = hs_url_policy.safe_url_port(parsed)
        display_u = _safe(hs_url_policy.redact_url_for_display(u), 120)
        if scheme in ("http", "ftp", "tftp"):
            plaintext_transport = True
            if host not in _LOOPBACK_HOSTS:
                external_plaintext = True
            _add(
                "plaintext_transport",
                "HIGH" if host not in _LOOPBACK_HOSTS else "LOW",
                f"Uses unencrypted plaintext `{scheme.upper()}` transport to `{_safe(host, 80)}` (no TLS authentication or encryption).",
                display_u,
            )
        if uc.get("tier") == "P0" and scheme == "https":
            p0_url_issues = True
            _add(
                "untrusted_url_origin",
                "HIGH",
                str(uc.get("reason", "URL failed offline provenance checks (P0).")),
                display_u,
            )
        if scheme == "https" and port is not None and port not in (443, 8443):
            _add(
                "non_standard_port",
                "LOW",
                f"HTTPS URL `{_safe(host, 80)}` uses non-standard port `{port}`.",
                f"{host}:{port}",
            )

    text_low = text.lower()
    has_remote_exec = (
        ("|" in text or "exec" in text_low or "invoke-expression" in text_low or "iex" in text_low)
        and bool(_REMOTE_EXEC_AMPLIFIER_RE.search(text))
    )
    sev_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    severity = "NONE"
    for f in findings:
        if sev_order.get(f["severity"], 0) > sev_order[severity]:
            severity = f["severity"]

    min_tier = 0
    if (flags["tls_disabled"] or flags["rogue_ca"]) and has_remote_exec:
        min_tier = 4
        severity = "CRITICAL"
    elif flags["ca_store_install"]:
        min_tier = 4
        severity = "CRITICAL"
    elif flags["tls_disabled"] or flags["rogue_ca"]:
        min_tier = 3
        if sev_order[severity] < sev_order["HIGH"]:
            severity = "HIGH"
    elif external_plaintext:
        min_tier = 4 if has_remote_exec else 3
        if sev_order[severity] < sev_order["HIGH"]:
            severity = "HIGH"
    elif flags["weak_tls_protocol"] or flags["ssh_host_key_disabled"]:
        min_tier = 2
        if sev_order[severity] < sev_order["MEDIUM"]:
            severity = "MEDIUM"
    elif p0_url_issues and has_remote_exec:
        min_tier = 4
        severity = "CRITICAL"

    if min_tier >= 3:
        grade_offline = "F"
    elif min_tier == 2:
        grade_offline = "D"
    elif findings:
        grade_offline = "C"
    elif extracted:
        grade_offline = "B"
    else:
        grade_offline = "N/A"

    return {
        "schema_version": "hearthshell.cert.offline.v1",
        "tls_disabled": bool(flags["tls_disabled"]),
        "rogue_ca": bool(flags["rogue_ca"]),
        "ca_store_install": bool(flags["ca_store_install"]),
        "weak_tls_protocol": bool(flags["weak_tls_protocol"]),
        "plaintext_transport": plaintext_transport,
        "ssh_host_key_disabled": bool(flags["ssh_host_key_disabled"]),
        "cert_flags": cert_flags,
        "findings": findings,
        "severity": severity,
        "recommended_min_tier": min_tier,
        "cert_grade_offline": grade_offline,
        "plain_english_steps": [f["summary"] for f in findings[:8]],
        "urls_analyzed": [_safe(u, 200) for u in extracted],
    }


# ============================================================================
# Strict SSRF Pre-Flight Validation (Loopback Test Mode Strictly Isolated)
# ============================================================================

def _ip_is_forbidden_ssrf(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def validate_tls_target(
    url: str,
    *,
    resolve_dns: bool = True,
    _allow_loopback_test: bool = False,
) -> tuple[bool, str, list[str]]:
    """Enforce SSRF firewall before opening any TLS inspection socket."""
    parsed = hs_url_policy.safe_urlsplit(str(url).strip())
    if parsed is None:
        return False, "Refusing malformed URL.", []
    if parsed.scheme.lower() != "https":
        return False, "Refusing non-HTTPS URL (plaintext transport is rejected).", []
    if parsed.username is not None or parsed.password is not None:
        return False, "Refusing URL with embedded credentials.", []
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or not host.isascii():
        return False, "Refusing empty or non-ASCII hostname.", []

    port = hs_url_policy.safe_url_port(parsed)
    if port is None:
        if ":" in parsed.netloc.rsplit("]", 1)[-1]:
            return False, "Refusing URL with invalid or out-of-range port.", []
        port = 443

    # Explicitly isolated loopback-only test exception (for air-gapped KVM PKI lab).
    # NEVER permits RFC1918, IMDS (169.254.169.254), CGNAT, or non-loopback raw IPs.
    if _allow_loopback_test and host in _LOOPBACK_HOSTS:
        if not (1 <= port <= 65535):
            return False, f"Invalid loopback test port `{port}`.", []
        connect_ip = "127.0.0.1" if host == "localhost" else host
        return True, "ok", [connect_ip]

    if host in ("localhost", "metadata.google.internal", "metadata") or any(
        host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES
    ):
        return False, f"SSRF firewall blocked internal hostname `{host}`.", []

    is_ip_lit, canon_ip = _is_ip_literal_any_format(host)
    if is_ip_lit:
        if canon_ip and _ip_is_forbidden_ssrf(canon_ip):
            return False, f"SSRF firewall blocked private/internal IP literal `{host}` ({canon_ip}).", []
        return False, f"Refusing direct/non-canonical IP literal `{host}` (requires verified domain name).", []

    if port not in (443, 8443):
        return False, f"Refusing non-standard HTTPS port `{port}`.", []

    resolved_ips: list[str] = []
    if resolve_dns:
        import socket
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"DNS resolution failed for `{host}`: {exc}", []
        for _fam, _type, _proto, _canon, sockaddr in infos:
            ip_str = str(sockaddr[0])
            if _ip_is_forbidden_ssrf(ip_str):
                return False, f"SSRF firewall blocked resolved internal IP `{ip_str}` for `{host}`.", []
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
        if not resolved_ips:
            return False, f"No public IP addresses resolved for `{host}`.", []

    return True, "ok", resolved_ips


# ============================================================================
# X.509 DER Parsing via `/usr/bin/openssl` (Clean Env, Zero Shell)
# ============================================================================

def _parse_dn_fields(dn_line: str) -> dict[str, str]:
    out = {"CN": "", "O": "", "OU": "", "C": "", "raw": dn_line.strip()}
    for part in re.split(r",\s*(?=[A-Za-z0-9.]+\s*=)", dn_line.strip()):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        key = k.strip().upper()
        val = v.strip()
        if key in ("CN", "O", "OU", "C") and not out[key]:
            out[key] = val
    return out


def _parse_openssl_time(ts_str: str) -> datetime | None:
    s = " ".join(ts_str.strip().split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(s, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_x509_der_openssl(der_bytes: bytes) -> dict[str, Any]:
    """Parse DER-encoded X.509 certificate metadata via `/usr/bin/openssl x509`."""
    sha256_fp = ":".join(
        hashlib.sha256(der_bytes).hexdigest().upper()[i:i + 2] for i in range(0, 64, 2)
    )
    empty_dn = {"CN": "", "O": "", "OU": "", "C": "", "raw": ""}
    base: dict[str, Any] = {
        "subject": dict(empty_dn),
        "issuer": dict(empty_dn),
        "san_dns": [],
        "san_ip": [],
        "not_before": "",
        "not_after": "",
        "days_remaining": None,
        "is_expired": False,
        "is_not_yet_valid": False,
        "is_self_signed": False,
        "key_algorithm": "UNKNOWN",
        "key_bits": None,
        "weak_key": False,
        "sig_algorithm": "",
        "weak_signature": False,
        "sha256_fingerprint": sha256_fp,
        "parse_ok": False,
    }
    openssl_bin = "/usr/bin/openssl"
    if not der_bytes or not os.path.isfile(openssl_bin):
        return base

    import subprocess
    try:
        proc = subprocess.run(
            [openssl_bin, "x509", "-inform", "DER", "-noout", "-text", "-fingerprint", "-sha256"],
            input=der_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_CLEAN_OPENSSL_ENV,
            cwd="/",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return base
    if proc.returncode != 0:
        return base

    text = proc.stdout.decode("utf-8", errors="replace")
    base["parse_ok"] = True

    m_subj = re.search(r"^\s*Subject:\s*(.+)$", text, re.MULTILINE)
    if m_subj:
        base["subject"] = _parse_dn_fields(m_subj.group(1))
    m_iss = re.search(r"^\s*Issuer:\s*(.+)$", text, re.MULTILINE)
    if m_iss:
        base["issuer"] = _parse_dn_fields(m_iss.group(1))

    if base["subject"]["raw"] and base["subject"]["raw"] == base["issuer"]["raw"]:
        base["is_self_signed"] = True

    m_nb = re.search(r"^\s*Not Before\s*:\s*(.+)$", text, re.MULTILINE)
    m_na = re.search(r"^\s*Not After\s*:\s*(.+)$", text, re.MULTILINE)
    now = datetime.now(timezone.utc)
    if m_nb:
        base["not_before"] = m_nb.group(1).strip()
        dt_nb = _parse_openssl_time(base["not_before"])
        if dt_nb is not None and now < dt_nb:
            base["is_not_yet_valid"] = True
    if m_na:
        base["not_after"] = m_na.group(1).strip()
        dt_na = _parse_openssl_time(base["not_after"])
        if dt_na is not None:
            delta_days = int((dt_na - now).total_seconds() // 86400)
            base["days_remaining"] = delta_days
            if now > dt_na:
                base["is_expired"] = True

    # SAN extraction (supports optional `critical` qualifier per RFC 5280)
    m_san = re.search(r"X509v3 Subject Alternative Name:\s*(?:critical\s*)?\n\s*(.+)", text)
    if m_san:
        for item in m_san.group(1).split(","):
            entry = item.strip()
            if entry.startswith("DNS:"):
                base["san_dns"].append(entry[4:].strip())
            elif entry.startswith("IP Address:"):
                base["san_ip"].append(entry[11:].strip())
            elif entry.startswith("IP:"):
                base["san_ip"].append(entry[3:].strip())

    # Public key algorithm & bit length
    m_pk_alg = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    pk_alg_raw = m_pk_alg.group(1).lower() if m_pk_alg else ""
    m_bits = re.search(r"Public-Key:\s*\((\d+)\s+bit\)", text)
    modulus_bits = int(m_bits.group(1)) if m_bits else None
    if "rsa" in pk_alg_raw:
        base["key_algorithm"] = "RSA"
        base["key_bits"] = modulus_bits
        if modulus_bits is not None and modulus_bits < 2048:
            base["weak_key"] = True
    elif "ecpublickey" in pk_alg_raw or "ecdsa" in pk_alg_raw:
        base["key_algorithm"] = "ECDSA"
        base["key_bits"] = modulus_bits
        if modulus_bits is not None and modulus_bits < 256:
            base["weak_key"] = True
    elif "ed25519" in pk_alg_raw:
        base["key_algorithm"] = "Ed25519"
        base["key_bits"] = 256
    elif "ed448" in pk_alg_raw:
        base["key_algorithm"] = "Ed448"
        base["key_bits"] = 448
    elif "dsa" in pk_alg_raw:
        base["key_algorithm"] = "DSA"
        base["key_bits"] = modulus_bits
        if modulus_bits is not None and modulus_bits < 2048:
            base["weak_key"] = True

    # Signature algorithm
    m_sig = re.search(r"Signature Algorithm:\s*(\S+)", text)
    if m_sig:
        sig_alg = m_sig.group(1).strip()
        base["sig_algorithm"] = sig_alg
        low_sig = sig_alg.lower()
        if any(w in low_sig for w in ("md5", "md4", "md2", "sha1")):
            base["weak_signature"] = True

    m_fp = re.search(r"sha256 Fingerprint=([0-9A-Fa-f:]+)", text)
    if m_fp:
        base["sha256_fingerprint"] = m_fp.group(1).upper()

    return base


# ============================================================================
# Opt-In Live X.509 Certificate Inspector
# ============================================================================

def _host_matches_san_or_cn(expected_host: str, parsed: dict[str, Any]) -> bool:
    exp = expected_host.lower().rstrip(".")
    for ip_val in parsed.get("san_ip") or ():
        if ip_val.lower() == exp:
            return True
    for dns_val in parsed.get("san_dns") or ():
        d = dns_val.lower().rstrip(".")
        if d == exp:
            return True
        if d.startswith("*.") and "." in exp:
            suffix = d[1:]
            if exp.endswith(suffix) and exp.count(".") == d.count("."):
                return True
    if not parsed.get("san_dns") and not parsed.get("san_ip"):
        cn = str((parsed.get("subject") or {}).get("CN", "")).lower().rstrip(".")
        if cn == exp:
            return True
    return False


def _diagnostic_cert_probe(
    connect_ip: str,
    port: int,
    server_hostname: str,
    timeout_s: float,
) -> tuple[bytes | None, str, str]:
    """Read-only diagnostic TLS handshake ONLY to retrieve peer DER cert bytes.

    Never sends an HTTP request or reads any response body over unverified TLS.
    """
    import socket
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((connect_ip, port), timeout=timeout_s) as raw:
            raw.settimeout(timeout_s)
            with ctx.wrap_socket(raw, server_hostname=server_hostname) as tls:
                der = tls.getpeercert(binary_form=True)
                ver = str(tls.version() or "")
                ciph = str((tls.cipher() or ("",))[0])
                return der, ver, ciph
    except (OSError, ssl.SSLError):
        return None, "", ""


def _classify_cert_failure(
    strict_error: str,
    parsed: dict[str, Any],
    expected_host: str,
) -> tuple[str, list[str]]:
    err_low = strict_error.lower()
    findings: list[str] = []

    if parsed.get("weak_key") or "key too small" in err_low:
        bits = parsed.get("key_bits")
        alg = parsed.get("key_algorithm", "key")
        findings.append(f"Weak cryptographic public key ({alg} {bits or '<2048'}-bit); fails modern TLS security level.")
        return "weak_key", findings
    if parsed.get("is_expired") or "certificate has expired" in err_low:
        findings.append(f"X.509 certificate expired on `{parsed.get('not_after') or 'unknown date'}`.")
        return "expired", findings
    if parsed.get("is_not_yet_valid") or "not yet valid" in err_low:
        findings.append(f"X.509 certificate is not yet valid (Not Before: `{parsed.get('not_before') or 'unknown'}`).")
        return "not_yet_valid", findings
    if (
        "hostname mismatch" in err_low
        or "ip address mismatch" in err_low
        or "doesn't match" in err_low
        or (parsed.get("parse_ok") and not _host_matches_san_or_cn(expected_host, parsed))
    ):
        findings.append(
            f"Certificate SAN/CN does not match target host `{_safe(expected_host, 80)}` "
            f"(cert CN=`{_safe((parsed.get('subject') or {}).get('CN', ''), 80)}`)."
        )
        return "hostname_mismatch", findings
    if parsed.get("is_self_signed") or "self-signed" in err_low or "self signed" in err_low:
        findings.append("Certificate is self-signed and not trusted by any system Certificate Authority.")
        return "self_signed", findings
    if parsed.get("weak_signature"):
        findings.append(f"Certificate uses deprecated weak signature algorithm `{parsed.get('sig_algorithm')}`.")
        return "weak_signature", findings
    if "verify failed" in err_low or "unable to get local issuer" in err_low or "unknown ca" in err_low:
        findings.append("Certificate chain could not be verified against a trusted Certificate Authority.")
        return "untrusted_ca", findings

    findings.append(f"TLS handshake or verification failed: {_safe(strict_error, 140)}")
    return "connection_error", findings


def format_cert_summary(cert_report: dict[str, Any]) -> str:
    """Return a concise single-line plain-English certificate summary for UI/CLI."""
    status = str(cert_report.get("status", "unknown"))
    grade = str(cert_report.get("cert_grade", "F"))
    subj = cert_report.get("subject") if isinstance(cert_report.get("subject"), dict) else {}
    iss = cert_report.get("issuer") if isinstance(cert_report.get("issuer"), dict) else {}
    org = subj.get("O") or subj.get("CN") or cert_report.get("host") or "unknown"
    issuer_label = iss.get("O") or iss.get("CN") or "untrusted"
    tls_ver = cert_report.get("tls_version") or "no TLS"
    days = cert_report.get("days_remaining")
    days_txt = f", {days}d left" if isinstance(days, int) and days >= 0 else (", EXPIRED" if cert_report.get("is_expired") else "")
    if cert_report.get("verified") and status == "valid":
        return f"Cert Grade {grade} (VALID) · Org: {org} · Issuer: {issuer_label} · {tls_ver}{days_txt}"
    return f"Cert Grade {grade} ({status.upper()}) · Org: {org} · Issuer: {issuer_label} · {tls_ver}{days_txt}"


def _build_cert_report(
    raw_url: str,
    host: str,
    port: int,
    scheme: str,
    *,
    status: str,
    verified: bool,
    cert_tier: str,
    cert_grade: str,
    findings: list[str],
    parsed_cert: dict[str, Any] | None = None,
    tls_version: str = "",
    cipher_name: str = "",
    error: str = "",
) -> dict[str, Any]:
    """Assemble a normalized, display-safe X.509 certificate judgment dictionary."""
    pc = parsed_cert or {}
    rep: dict[str, Any] = {
        "schema_version": "hearthshell.cert.v1",
        "url": _safe(hs_url_policy.redact_url_for_display(raw_url), 200),
        "host": _safe(host, 120),
        "port": port,
        "scheme": scheme,
        "verified": verified,
        "status": status,
        "cert_tier": cert_tier,
        "cert_grade": cert_grade,
        "subject": pc.get("subject") or {"CN": "", "O": "", "OU": "", "C": "", "raw": ""},
        "issuer": pc.get("issuer") or {"CN": "", "O": "", "OU": "", "C": "", "raw": ""},
        "san_dns": list(pc.get("san_dns") or []),
        "san_ip": list(pc.get("san_ip") or []),
        "not_before": str(pc.get("not_before") or ""),
        "not_after": str(pc.get("not_after") or ""),
        "days_remaining": pc.get("days_remaining"),
        "is_expired": bool(pc.get("is_expired", False)),
        "is_not_yet_valid": bool(pc.get("is_not_yet_valid", False)),
        "is_self_signed": bool(pc.get("is_self_signed", False)),
        "key_algorithm": str(pc.get("key_algorithm") or "UNKNOWN"),
        "key_bits": pc.get("key_bits"),
        "weak_key": bool(pc.get("weak_key", False)),
        "sig_algorithm": str(pc.get("sig_algorithm") or ""),
        "weak_signature": bool(pc.get("weak_signature", False)),
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "sha256_fingerprint": str(pc.get("sha256_fingerprint") or ""),
        "findings": findings,
        "error": _safe(error, 180) if error else "",
    }
    rep["plain_english_summary"] = format_cert_summary(rep)
    return rep


def _grade_valid_cert(parsed_cert: dict[str, Any], tls_version: str) -> tuple[str, str, list[str]]:
    """Assign C2/C3 tier and A..B grade for a strictly verified certificate."""
    subj_org = str((parsed_cert.get("subject") or {}).get("O") or "")
    days_left = parsed_cert.get("days_remaining")
    findings: list[str] = []
    if isinstance(days_left, int) and days_left < 30:
        findings.append(f"Certificate expires soon ({days_left} days remaining).")
    if tls_version == "TLSv1.3" and subj_org:
        cert_tier, cert_grade = "C3", "A"
    elif subj_org:
        cert_tier, cert_grade = "C3", "A-"
    elif tls_version == "TLSv1.3":
        cert_tier, cert_grade = "C2", "A-"
    else:
        cert_tier, cert_grade = "C2", "B"
    if isinstance(days_left, int) and days_left < 14 and cert_grade == "A":
        cert_grade = "A-"
    return cert_tier, cert_grade, findings


def inspect_url_tls(
    url: str,
    *,
    timeout_s: float = 5.0,
    _allow_loopback_test: bool = False,
    _ca_bundle: str | None = None,
    _sni_override: str | None = None,
) -> dict[str, Any]:
    """Inspect a URL's live TLS certificate with strict SSRF firewall and DER analysis."""
    raw_url = str(url).strip()
    parsed_url = hs_url_policy.safe_urlsplit(raw_url)
    if parsed_url is None:
        return _build_cert_report(
            raw_url, "", 0, "",
            status="invalid_url", verified=False, cert_tier="C0", cert_grade="F",
            findings=["Malformed URL syntax rejected before opening any network socket."],
        )
    scheme = (parsed_url.scheme or "").lower()
    host = (parsed_url.hostname or "").lower().rstrip(".")
    port = hs_url_policy.safe_url_port(parsed_url) or (443 if scheme == "https" else 80)

    if scheme in ("http", "ftp", "tftp"):
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="plaintext_http", verified=False, cert_tier="C0", cert_grade="F",
            findings=[f"Unencrypted plaintext `{scheme.upper()}` URL provides zero TLS authentication or encryption."],
        )

    ok_ssrf, ssrf_err, ips = validate_tls_target(
        raw_url, resolve_dns=True, _allow_loopback_test=_allow_loopback_test
    )
    if not ok_ssrf:
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="ssrf_blocked", verified=False, cert_tier="C0", cert_grade="F",
            findings=[ssrf_err], error=ssrf_err,
        )

    import socket
    import ssl
    cafile = _ca_bundle if (_allow_loopback_test and _ca_bundle) else None
    sni_host = _sni_override if (_allow_loopback_test and _sni_override) else host
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    strict_ok = False
    strict_error = ""
    der_bytes: bytes | None = None
    tls_version = ""
    cipher_name = ""

    try:
        with socket.create_connection((ips[0], port), timeout=timeout_s) as raw:
            raw.settimeout(timeout_s)
            with ctx.wrap_socket(raw, server_hostname=sni_host) as tls:
                strict_ok = True
                der_bytes = tls.getpeercert(binary_form=True)
                tls_version = str(tls.version() or "")
                cipher_name = str((tls.cipher() or ("",))[0])
    except ssl.SSLError as exc:
        strict_error = f"{type(exc).__name__}: {exc}"
    except OSError as exc:
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="connection_error", verified=False, cert_tier="C0", cert_grade="F",
            findings=[f"Could not connect to `{_safe(host, 80)}:{port}`: {_safe(str(exc), 120)}"],
            error=str(exc),
        )

    if not strict_ok:
        der_bytes, tls_version, cipher_name = _diagnostic_cert_probe(ips[0], port, sni_host, timeout_s)
    parsed_cert = parse_x509_der_openssl(der_bytes) if der_bytes else {}

    if not strict_ok:
        status, findings = _classify_cert_failure(strict_error, parsed_cert, sni_host)
        return _build_cert_report(
            raw_url, host, port, scheme,
            status=status, verified=False, cert_tier="C0", cert_grade="F",
            findings=findings, parsed_cert=parsed_cert,
            tls_version=tls_version, cipher_name=cipher_name, error=strict_error,
        )

    if parsed_cert.get("weak_key"):
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="weak_key", verified=False, cert_tier="C0", cert_grade="F",
            findings=[f"Weak public key ({parsed_cert.get('key_algorithm')} {parsed_cert.get('key_bits')}-bit)."],
            parsed_cert=parsed_cert, tls_version=tls_version, cipher_name=cipher_name,
        )
    if parsed_cert.get("weak_signature"):
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="weak_signature", verified=False, cert_tier="C1", cert_grade="D",
            findings=[f"Weak signature algorithm `{parsed_cert.get('sig_algorithm')}`."],
            parsed_cert=parsed_cert, tls_version=tls_version, cipher_name=cipher_name,
        )
    if parsed_cert.get("is_expired"):
        return _build_cert_report(
            raw_url, host, port, scheme,
            status="expired", verified=False, cert_tier="C0", cert_grade="F",
            findings=[f"Certificate expired on `{parsed_cert.get('not_after')}`."],
            parsed_cert=parsed_cert, tls_version=tls_version, cipher_name=cipher_name,
        )

    cert_tier, cert_grade, findings = _grade_valid_cert(parsed_cert, tls_version)
    return _build_cert_report(
        raw_url, host, port, scheme,
        status="valid", verified=True, cert_tier=cert_tier, cert_grade=cert_grade,
        findings=findings, parsed_cert=parsed_cert,
        tls_version=tls_version, cipher_name=cipher_name,
    )
