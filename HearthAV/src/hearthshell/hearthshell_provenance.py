# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell v2 Certified Provider & Supply-Chain Provenance Engine (P0-P5).

Provides:
- Offline URL reputation, typosquatting, punycode/IDN homoglyph, plaintext HTTP,
  shortener, and HearthAV signed `web_reputation` blocklist classification (`P0-P2`).
- Strict multi-tenant hosting cap (`raw.githubusercontent.com`, `github.com`, `gitlab.com`,
  S3, pastebin, etc. are NEVER trusted as P2+ official providers without cryptographic
  artifact attestation).
- SSRF & privacy pre-flight firewall blocking loopback, RFC1918, link-local/cloud IMDS
  (`169.254.169.254`, `100.100.100.200`), CGNAT, ULA, and embedded credentials.
- Explicit opt-in isolated HTTPS fetcher (`allow_network=False` default) with TLS >= 1.2
  WebPKI verification, hop-by-hop redirect audit, streaming SHA-256, and dual-profile
  anti-cloaking probe (`SERVER_CLOAKING_DETECTED` -> P0 / D4 CRITICAL).
- Cryptographic provenance verifiers: Sigstore / GitHub Artifact Attestation / PyPI PEP 740
  DSSE bundles (`verify_sigstore_bundle`), Ed25519 (`generation.verify_signature`),
  `SHA256SUMS` digest matching, and optional detached OpenPGP (`gpgv`).
- Materialize-and-Pin staging (`stage_verified_artifact` + `build_pinned_command`) that
  eliminates `curl | sh` TOCTOU races permanently.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import time
from typing import Any
import urllib.parse

import hearthshell_binary_explain as hs_bin
import hearthshell_lex as hs_lex
from hearthshell_url_policy import (
    MULTI_TENANT_HOSTS,
    OFFICIAL_PROVIDERS,
    ProviderEntry,
    URL_SHORTENERS,
    _HIGH_ENTROPY_VAL_RE,
    _HOST_TO_PROVIDER,
    _PROV_RANK,
    _SENSITIVE_QUERY_KEYS,
    _TYPOSQUAT_TARGETS,
    _detect_typosquat,
    _has_sensitive_query_tokens,
    _is_multi_tenant,
    _levenshtein,
    _safe,
    check_web_reputation_blocklist as _check_web_reputation_blocklist,
    classify_url_offline,
    redact_url_for_display,
    safe_url_port,
    safe_urlsplit,
    summarize_url_provenance,
)

MAX_SCRIPT_FETCH_BYTES = 4 * 1024 * 1024    # 4 MiB script cap
MAX_BINARY_FETCH_BYTES = 64 * 1024 * 1024   # 64 MiB binary cap
MAX_REDIRECT_HOPS = 5
DEFAULT_CONNECT_TIMEOUT_S = 5.0
DEFAULT_READ_TIMEOUT_S = 15.0
MAX_MULTI_HOP_DEPTH = 2

_URL_IN_TEXT_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,220}")
_CLEAN_OPENSSL_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}

# Explicit trusted SLSA builder allowlist for P5 consideration (HS-5).
TRUSTED_SLSA_BUILDERS: frozenset[str] = frozenset({
    "https://github.com/actions/runner/github-hosted",
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml",
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_container_slsa3.yml",
    "https://github.com/pypa/gh-action-pypi-publish",
})


# ============================================================================
# Hard SSRF & Privacy Pre-Flight Firewall
# ============================================================================

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".lan", ".corp")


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


def validate_fetch_url(
    url: str,
    *,
    resolve_dns: bool = True,
    _allow_loopback_test: bool = False,
) -> tuple[bool, str, list[str]]:
    """Enforce hard SSRF & transport pre-flight checks before any network socket opens."""
    import hearthshell_cert as hs_cert
    return hs_cert.validate_tls_target(
        url,
        resolve_dns=resolve_dns,
        _allow_loopback_test=_allow_loopback_test,
    )


# ============================================================================
# Explicit Opt-In Isolated HTTPS Fetcher & Anti-Cloaking Probe
# ============================================================================

def _single_https_get(
    url: str,
    *,
    user_agent: str,
    max_bytes: int,
    timeout_s: float = DEFAULT_READ_TIMEOUT_S,
) -> dict[str, Any]:
    """Perform a single SSRF-guarded, TLS>=1.2, hop-by-hop audited HTTPS GET."""
    import http.client
    import socket
    import ssl
    current = url
    redirect_chain: list[str] = []
    cert_meta: dict[str, Any] = {}

    for _hop in range(MAX_REDIRECT_HOPS + 1):
        ok, err, ips = validate_fetch_url(current, resolve_dns=True)
        if not ok:
            return {"ok": False, "error": err, "redirect_chain": redirect_chain}

        parsed = safe_urlsplit(current)
        if parsed is None:
            return {"ok": False, "error": "Malformed URL.", "redirect_chain": redirect_chain}
        host = (parsed.hostname or "").lower()
        port = safe_url_port(parsed) or 443
        req_path = parsed.path or "/"
        if parsed.query:
            req_path += "?" + parsed.query

        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True

        # Connect directly to the SSRF-validated IP while verifying TLS SNI/hostname!
        raw_sock = None
        tls_sock = None
        try:
            raw_sock = socket.create_connection((ips[0], port), timeout=DEFAULT_CONNECT_TIMEOUT_S)
            raw_sock.settimeout(timeout_s)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            peer = tls_sock.getpeercert() or {}
            cert_meta = {
                "subject": str(peer.get("subject", ""))[:180],
                "issuer": str(peer.get("issuer", ""))[:180],
                "not_after": str(peer.get("notAfter", ""))[:60],
                "tls_version": str(tls_sock.version() or ""),
            }
            conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
            conn.sock = tls_sock
            conn.request(
                "GET",
                req_path,
                headers={
                    "Host": host,
                    "User-Agent": user_agent,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status = int(resp.status)
            content_type = str(resp.getheader("Content-Type", ""))
            location = resp.getheader("Location")
            if status in (301, 302, 303, 307, 308) and location:
                next_url = urllib.parse.urljoin(current, location)
                redirect_chain.append(next_url)
                conn.close()
                current = next_url
                continue
            if status != 200:
                conn.close()
                return {
                    "ok": False,
                    "status": status,
                    "error": f"HTTP {status} from `{_safe(host, 80)}`.",
                    "final_url": current,
                    "redirect_chain": redirect_chain,
                    "cert": cert_meta,
                }
            buf = bytearray()
            h = hashlib.sha256()
            deadline = time.monotonic() + timeout_s
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    conn.close()
                    return {"ok": False, "error": "Download timed out.", "final_url": current, "redirect_chain": redirect_chain}
                sock = getattr(conn, "sock", None)
                if sock is not None and hasattr(sock, "settimeout"):
                    try:
                        sock.settimeout(max(0.05, rem))
                    except OSError:
                        pass
                reader = getattr(resp, "read1", None)
                chunk = reader(65536) if callable(reader) else resp.read(65536)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_bytes:
                    conn.close()
                    return {
                        "ok": False,
                        "error": f"Remote artifact exceeded size cap ({max_bytes} bytes).",
                        "final_url": current,
                        "redirect_chain": redirect_chain,
                    }
                buf.extend(chunk)
                h.update(chunk)
            conn.close()
            return {
                "ok": True,
                "status": status,
                "final_url": current,
                "redirect_chain": redirect_chain,
                "content_type": content_type[:120],
                "size_bytes": len(buf),
                "sha256": h.hexdigest(),
                "data": bytes(buf),
                "cert": cert_meta,
            }
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            try:
                if tls_sock is not None:
                    tls_sock.close()
                elif raw_sock is not None:
                    raw_sock.close()
            except OSError:
                pass
            return {
                "ok": False,
                "error": f"Isolated HTTPS fetch failed: {type(exc).__name__}: {exc}",
                "final_url": current,
                "redirect_chain": redirect_chain,
            }

    return {"ok": False, "error": f"Exceeded maximum redirect hops ({MAX_REDIRECT_HOPS}).", "redirect_chain": redirect_chain}


def detect_server_cloaking(body_curl: bytes, body_browser: bytes) -> dict[str, Any]:
    """Compare dual-profile downloads to detect `curl | sh` server-side UA cloaking."""
    sha_curl = hashlib.sha256(body_curl).hexdigest()
    sha_browser = hashlib.sha256(body_browser).hexdigest()
    if sha_curl == sha_browser:
        return {"cloaked": False, "sha256_curl": sha_curl, "sha256_browser": sha_browser}

    # Check whether curl got a script/binary while browser got an HTML decoy page
    curl_head = body_curl[:512].lstrip().lower()
    brow_head = body_browser[:512].lstrip().lower()
    browser_html_decoy = brow_head.startswith((b"<!doctype html", b"<html")) and not curl_head.startswith((b"<!doctype html", b"<html"))
    # Even two different scripts with different tokens/commands indicate server-side cloaking!
    return {
        "cloaked": True,
        "browser_html_decoy": browser_html_decoy,
        "sha256_curl": sha_curl,
        "sha256_browser": sha_browser,
        "reason": (
            "SERVER CLOAKING DETECTED: Server returned executable script/payload to `curl` but an HTML page to a browser!"
            if browser_html_decoy
            else "SERVER CLOAKING DETECTED: Server returned different payloads for `curl` vs browser User-Agent!"
        ),
    }


def fetch_url_isolated(
    url: str,
    *,
    allow_network: bool = False,
    expect_binary: bool = False,
    probe_cloaking: bool = True,
) -> dict[str, Any]:
    """Explicit opt-in isolated HTTPS downloader. Refuses network access unless `allow_network=True`."""
    if not allow_network:
        return {
            "ok": False,
            "network_disabled": True,
            "error": "Outbound network fetch is disabled by default; pass allow_network=True (or --fetch-remote) to opt in.",
        }
    cap = MAX_BINARY_FETCH_BYTES if expect_binary else MAX_SCRIPT_FETCH_BYTES
    first = _single_https_get(url, user_agent="curl/8.5.0", max_bytes=cap)
    if not first.get("ok"):
        return first

    cloaking: dict[str, Any] = {
        "cloaked": False,
        "probe_incomplete": False,
        "sha256_curl": first["sha256"],
        "sha256_browser": first["sha256"],
    }
    # Dual-profile cloaking probe for scripts/installers (skip for huge binaries > 4 MiB)
    if probe_cloaking and first["size_bytes"] <= MAX_SCRIPT_FETCH_BYTES:
        second = _single_https_get(
            url,
            user_agent="Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0",
            max_bytes=MAX_SCRIPT_FETCH_BYTES,
        )
        if second.get("ok"):
            cloaking = detect_server_cloaking(first["data"], second["data"])
            cloaking["probe_incomplete"] = False
        else:
            cloaking["probe_incomplete"] = True
            cloaking["probe_error"] = _safe(str(second.get("error", "Browser-UA probe failed")), 160)

    first["cloaking"] = cloaking
    return first


# ============================================================================
# Cryptographic Provenance Verifiers (Sigstore / Ed25519 / SHA256SUMS / GPG)
# ============================================================================

def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii") + b" " + pt + b" "
        + str(len(payload)).encode("ascii") + b" " + payload
    )


def _parse_openssl_cert_time(val: str) -> int | None:
    """Parse an OpenSSL `notBefore`/`notAfter` UTC timestamp string into Unix epoch seconds."""
    import calendar
    s = " ".join(val.strip().split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            st = time.strptime(s, fmt)
            return int(calendar.timegm(st))
        except ValueError:
            continue
    return None


def _extract_x509_claims(cert_pem: bytes, tdir: Path) -> dict[str, Any]:
    """Extract issuer, SAN, and validity timestamps directly from a verified X.509 certificate."""
    import subprocess
    cert_f = tdir / "cert.pem"
    res = subprocess.run(
        ["/usr/bin/openssl", "x509", "-in", str(cert_f), "-noout", "-dates", "-text"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=_CLEAN_OPENSSL_ENV, cwd="/", timeout=5, check=True,
    )
    txt = res.stdout.decode("utf-8", errors="replace")
    not_before: int | None = None
    not_after: int | None = None
    san = ""
    issuer = ""
    lines = txt.splitlines()
    for idx, line in enumerate(lines):
        ls = line.strip()
        if ls.startswith("notBefore="):
            not_before = _parse_openssl_cert_time(ls.split("=", 1)[1])
        elif ls.startswith("notAfter="):
            not_after = _parse_openssl_cert_time(ls.split("=", 1)[1])
        elif "X509v3 Subject Alternative Name:" in ls and idx + 1 < len(lines):
            san_line = lines[idx + 1].strip()
            for part in san_line.split(","):
                p = part.strip()
                if p.startswith("URI:"):
                    san = p[4:].strip()
                    break
                if not san and (p.startswith("email:") or p.startswith("DNS:")):
                    san = p.split(":", 1)[1].strip()
        elif (
            ("1.3.6.1.4.1.57264.1.8:" in ls or "1.3.6.1.4.1.57264.1.1:" in ls)
            and idx + 1 < len(lines)
            and not issuer
        ):
            nxt = lines[idx + 1].strip()
            # OpenSSL prints DER UTF8String/IA5String either directly or prefixed with `..` / `.`.
            m_url = re.search(r"https?://[^\s,]+", nxt)
            if m_url:
                issuer = m_url.group(0).strip()
            elif nxt:
                issuer = nxt.lstrip(".").strip()
    return {
        "issuer": issuer,
        "san": san,
        "not_before": not_before,
        "not_after": not_after,
    }


def _resolve_fulcio_ca_pem(
    root_ca_pem: bytes | None,
    ca_bundle_path: Path | None,
) -> bytes | None:
    """Resolve an explicit or pinned Fulcio root CA bundle; never trust self-signed certs."""
    if root_ca_pem:
        raw = bytes(root_ca_pem)
        if b"-----BEGIN CERTIFICATE-----" in raw and b"PRIVATE KEY-----" not in raw:
            return raw
        return None
    candidates: list[Path] = []
    if ca_bundle_path is not None:
        candidates.append(ca_bundle_path)
    candidates.extend((
        Path("/usr/share/hearthav/fulcio.pem"),
        Path("/usr/share/hearthav/sigstore/fulcio_v1.crt.pem"),
    ))
    for p in candidates:
        try:
            if p.is_file():
                data = p.read_bytes()
                if b"-----BEGIN CERTIFICATE-----" in data and b"PRIVATE KEY-----" not in data:
                    return data
        except OSError:
            continue
    return None


def _openssl_verify_cert_chain_and_sig(
    cert_pem: bytes,
    message: bytes,
    sig_bytes: bytes,
    *,
    ca_pem: bytes,
    chain_pems: list[bytes] | None = None,
    attime: int | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify leaf X.509 cert against trusted Fulcio CA, extract cert claims, and verify DSSE sig."""
    import subprocess
    import tempfile
    if not Path("/usr/bin/openssl").is_file():
        return False, "OpenSSL verifier unavailable.", {}
    try:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cert_f = tdir / "cert.pem"
            ca_f = tdir / "ca.pem"
            pub_f = tdir / "pub.pem"
            msg_f = tdir / "msg.bin"
            sig_f = tdir / "sig.bin"
            cert_f.write_bytes(cert_pem)
            ca_f.write_bytes(ca_pem)
            msg_f.write_bytes(message)
            sig_f.write_bytes(sig_bytes)

            verify_cmd = ["/usr/bin/openssl", "verify", "-CAfile", str(ca_f)]
            if attime is not None:
                verify_cmd.extend(["-attime", str(int(attime))])
            if chain_pems:
                untrusted_f = tdir / "chain.pem"
                untrusted_f.write_bytes(b"\n".join(chain_pems) + b"\n")
                verify_cmd.extend(["-untrusted", str(untrusted_f)])
            verify_cmd.append(str(cert_f))

            v_res = subprocess.run(
                verify_cmd,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=_CLEAN_OPENSSL_ENV, cwd="/", timeout=5, check=False,
            )
            if v_res.returncode != 0:
                return False, "Fulcio X.509 certificate chain validation failed (untrusted or self-signed certificate).", {}

            claims = _extract_x509_claims(cert_pem, tdir)

            pub_res = subprocess.run(
                ["/usr/bin/openssl", "x509", "-in", str(cert_f), "-pubkey", "-noout"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=_CLEAN_OPENSSL_ENV, cwd="/", timeout=5, check=True,
            )
            pub_f.write_bytes(pub_res.stdout)
            subprocess.run(
                ["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(pub_f), "-signature", str(sig_f), str(msg_f)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=_CLEAN_OPENSSL_ENV, cwd="/", timeout=5, check=True,
            )
            return True, "verified", claims
    except (OSError, subprocess.SubprocessError):
        return False, "Cryptographic signature verification against certificate public key failed.", {}


def _der_or_pem_to_pem(raw: bytes) -> bytes:
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return raw
    return (
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(raw)
        + b"-----END CERTIFICATE-----\n"
    )


def _extract_rekor_integrated_time(vm: dict[str, Any]) -> tuple[int | None, str | None]:
    """Extract required Rekor `integratedTime` from `verificationMaterial.tlogEntries`."""
    tlog_entries = vm.get("tlogEntries")
    if not isinstance(tlog_entries, list) or not tlog_entries or not isinstance(tlog_entries[0], dict):
        return None, "Sigstore bundle missing Rekor transparency log entry (`tlogEntries`)."
    raw_t = tlog_entries[0].get("integratedTime")
    if raw_t is None or not str(raw_t).isdigit():
        return None, "Sigstore Rekor entry missing valid `integratedTime`."
    try:
        val = int(raw_t)
    except ValueError:
        return None, "Sigstore Rekor entry has invalid `integratedTime`."
    if val <= 0:
        return None, "Sigstore Rekor entry missing valid `integratedTime`."
    return val, None


def _evaluate_slsa_builder_tier(
    stmt: dict[str, Any],
    *,
    issuer: str,
    san: str,
    expected_issuer: str | None,
    expected_san_prefix: str | None,
) -> dict[str, Any]:
    """Compute provenance tier (P4 vs P5) using allowlisted builder.id, repo match, and Rekor SET state."""
    pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
    run_details = pred.get("runDetails") if isinstance(pred.get("runDetails"), dict) else {}
    builder_obj = run_details.get("builder") if isinstance(run_details.get("builder"), dict) else (
        pred.get("builder") if isinstance(pred.get("builder"), dict) else {}
    )
    builder_id = str(builder_obj.get("id") or "").strip()
    builder_trusted = builder_id.split("@", 1)[0] in TRUSTED_SLSA_BUILDERS
    repo_identity_matched = bool(
        expected_issuer
        and expected_san_prefix
        and issuer == expected_issuer
        and san.startswith(expected_san_prefix)
    )
    rekor_set_verified = False  # Offline Rekor SET/inclusion signature not verified here
    has_slsa = "slsa.dev/provenance" in str(stmt.get("predicateType", ""))
    tier = "P5" if (has_slsa and builder_trusted and repo_identity_matched and rekor_set_verified) else "P4"
    return {
        "tier": tier,
        "rekor_set_verified": rekor_set_verified,
        "builder_id": _safe(builder_id, 140),
        "builder_trusted": builder_trusted,
        "repo_identity_matched": repo_identity_matched,
    }


def verify_sigstore_bundle(
    artifact_sha256: str,
    bundle_data: bytes | dict[str, Any],
    *,
    expected_issuer: str | None = None,
    expected_san_prefix: str | None = None,
    require_crypto_sig: bool = True,
    root_ca_pem: bytes | None = None,
    ca_bundle_path: Path | None = None,
) -> dict[str, Any]:
    """Validate a Sigstore / GitHub Artifact Attestation / PEP 740 DSSE bundle (fail-closed)."""
    target_digest = artifact_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", target_digest):
        return {"verified": False, "tier": "P1", "reason": "Invalid target SHA-256 digest."}

    try:
        bundle = json.loads(bundle_data.decode("utf-8")) if isinstance(bundle_data, (bytes, bytearray)) else bundle_data
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"verified": False, "tier": "P1", "reason": "Malformed Sigstore JSON bundle."}
    if not isinstance(bundle, dict):
        return {"verified": False, "tier": "P1", "reason": "Sigstore bundle is not a JSON object."}

    dsse = bundle.get("dsseEnvelope")
    if not isinstance(dsse, dict):
        return {"verified": False, "tier": "P1", "reason": "Missing `dsseEnvelope` in Sigstore bundle."}
    payload_type = str(dsse.get("payloadType", ""))
    if "in-toto" not in payload_type:
        return {"verified": False, "tier": "P1", "reason": f"Unsupported DSSE payloadType `{_safe(payload_type, 60)}`."}
    try:
        payload_bytes = base64.b64decode(str(dsse.get("payload", "")), validate=True)
        stmt = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return {"verified": False, "tier": "P1", "reason": "Failed to decode in-toto DSSE payload."}
    if not isinstance(stmt, dict):
        return {"verified": False, "tier": "P1", "reason": "Decoded in-toto statement is invalid."}

    # 1. Subject SHA-256 binding
    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or not subjects:
        return {"verified": False, "tier": "P1", "reason": "In-toto statement contains no subjects."}
    digest_matched = any(
        isinstance(s, dict)
        and isinstance(s.get("digest"), dict)
        and str(s["digest"].get("sha256", "")).lower() == target_digest
        for s in subjects
    )
    if not digest_matched:
        return {"verified": False, "tier": "P1", "reason": "Attestation subject SHA-256 does NOT match downloaded artifact!"}

    # 2. Require Rekor transparency log entry & integratedTime (fail closed when empty)
    vm = bundle.get("verificationMaterial") or {}
    integrated_time, tlog_err = _extract_rekor_integrated_time(vm)
    if tlog_err is not None or integrated_time is None:
        return {"verified": False, "tier": "P1", "reason": tlog_err or "Missing Rekor `integratedTime`."}

    cert_obj = vm.get("certificate") if isinstance(vm.get("certificate"), dict) else {}
    raw_cert_b64 = cert_obj.get("rawBytes")
    sigs = dsse.get("signatures") if isinstance(dsse.get("signatures"), list) else []

    ca_pem = _resolve_fulcio_ca_pem(root_ca_pem, ca_bundle_path)
    if not (raw_cert_b64 and sigs and isinstance(sigs[0], dict) and sigs[0].get("sig")):
        if require_crypto_sig:
            return {"verified": False, "tier": "P1", "reason": "Sigstore bundle missing verifiable certificate/signature bytes."}
        return {"verified": False, "tier": "P1", "reason": "Cannot assign P4/P5 without a verified Fulcio X.509 certificate and signature."}
    if ca_pem is None:
        return {"verified": False, "tier": "P1", "reason": "No pinned or provided Fulcio CA bundle available to validate X.509 certificate chain."}

    chain_pems: list[bytes] = []
    raw_chain = vm.get("x509CertificateChain") or vm.get("certificateChain") or {}
    if isinstance(raw_chain, dict) and isinstance(raw_chain.get("certificates"), list):
        for c_ent in raw_chain["certificates"]:
            if isinstance(c_ent, dict) and c_ent.get("rawBytes"):
                try:
                    chain_pems.append(_der_or_pem_to_pem(base64.b64decode(str(c_ent["rawBytes"]), validate=True)))
                except Exception:
                    return {"verified": False, "tier": "P1", "reason": "Invalid base64 certificate in chain."}

    try:
        cert_raw = base64.b64decode(str(raw_cert_b64), validate=True)
        sig_raw = base64.b64decode(str(sigs[0]["sig"]), validate=True)
        cert_pem = _der_or_pem_to_pem(cert_raw)
        pae = _dsse_pae(payload_type, payload_bytes)
        # Never backdate OpenSSL verification using an unverified unsigned Rekor `integratedTime`
        # (prevents expired Fulcio certs from being promoted to P4 without a verified SET).
        ok_sig, sig_err, cert_claims = _openssl_verify_cert_chain_and_sig(
            cert_pem, pae, sig_raw, ca_pem=ca_pem, chain_pems=chain_pems, attime=None
        )
        if not ok_sig:
            return {"verified": False, "tier": "P1", "reason": sig_err}
    except Exception:
        return {"verified": False, "tier": "P1", "reason": "Invalid base64 certificate or DSSE signature."}

    # Extract issuer, SAN, and validity strictly from the VERIFIED X.509 certificate
    # (NEVER trust unsigned JSON `verificationMaterial.certificateClaims`!)
    issuer = str(cert_claims.get("issuer") or "")
    san = str(cert_claims.get("san") or "")
    not_before = cert_claims.get("not_before")
    not_after = cert_claims.get("not_after")

    # 3. Enforce Rekor timestamp within Fulcio short-lived certificate window
    if isinstance(not_before, int) and isinstance(not_after, int):
        if not (not_before <= integrated_time <= not_after):
            return {
                "verified": False,
                "tier": "P1",
                "reason": "Rekor transparency log integratedTime falls outside Fulcio certificate validity window.",
            }

    # 4. Enforce exact OIDC issuer & repository/SAN scoping (NEVER accept wildcard/wrong repo!)
    if expected_issuer and issuer != expected_issuer:
        return {
            "verified": False,
            "tier": "P1",
            "reason": f"OIDC issuer mismatch: got `{_safe(issuer, 80)}`, expected `{_safe(expected_issuer, 80)}`.",
        }
    if expected_san_prefix and not san.startswith(expected_san_prefix):
        return {
            "verified": False,
            "tier": "P1",
            "reason": f"Signer identity mismatch: got `{_safe(san, 100)}`, expected prefix `{_safe(expected_san_prefix, 100)}`.",
        }
    if not san:
        return {"verified": False, "tier": "P1", "reason": "Verified X.509 certificate lacks verifiable SAN identity."}

    # 5. Award P5 ONLY when SLSA provenance has an allowlisted builder.id, exact
    #    expected issuer + SAN repo match, AND offline Rekor SET verification.
    meta = _evaluate_slsa_builder_tier(
        stmt,
        issuer=issuer,
        san=san,
        expected_issuer=expected_issuer,
        expected_san_prefix=expected_san_prefix,
    )
    tier = str(meta["tier"])
    return {
        "verified": True,
        "tier": tier,
        "crypto_verified": True,
        "ca_chain_verified": True,
        "rekor_set_verified": meta["rekor_set_verified"],
        "builder_id": meta["builder_id"],
        "builder_trusted": meta["builder_trusted"],
        "repo_identity_matched": meta["repo_identity_matched"],
        "signer_identity": _safe(san, 140),
        "issuer": _safe(issuer, 120),
        "rekor_integrated_time": integrated_time,
        "predicate_type": _safe(str(stmt.get("predicateType", "")), 100),
        "reason": f"Verified Sigstore/in-toto attestation bound to `{_safe(san, 100)}` ({tier}).",
    }


def verify_ed25519_signature(public_key_hex: str, data: bytes, signature: bytes) -> dict[str, Any]:
    """Verify an Ed25519 signature using HearthAV's `generation.verify_signature`."""
    import subprocess
    import generation
    try:
        pub_raw = bytes.fromhex(public_key_hex.strip())
        if len(pub_raw) != 32:
            return {"verified": False, "tier": "P1", "reason": "Invalid Ed25519 public key length."}
        generation.verify_signature(generation.PUBLIC_PREFIX + pub_raw, data, signature)
        return {"verified": True, "tier": "P3", "reason": "Ed25519 publisher signature verified cleanly (P3)."}
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return {"verified": False, "tier": "P1", "reason": f"Ed25519 signature rejected: {exc}"}


def verify_sha256sums(artifact_sha256: str, filename: str, sums_text: str) -> dict[str, Any]:
    """Check whether `artifact_sha256` matches an entry in a GNU `SHA256SUMS` file."""
    target = artifact_sha256.strip().lower()
    base = Path(filename).name
    for line in sums_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, fname = parts[0].lower(), parts[1].lstrip("*").strip()
        if Path(fname).name == base:
            if digest == target:
                return {"verified": True, "matched_name": base, "reason": f"SHA-256 matches `{_safe(base, 60)}` in SHA256SUMS."}
            return {"verified": False, "matched_name": base, "reason": f"SHA-256 MISMATCH against `{_safe(base, 60)}` in SHA256SUMS!"}
    return {"verified": False, "matched_name": None, "reason": f"`{_safe(base, 60)}` not listed in SHA256SUMS."}


def verify_detached_gpg(data: bytes, sig_bytes: bytes, keyring: Path) -> dict[str, Any]:
    """Verify a detached OpenPGP signature against an explicit trusted keyring via `/usr/bin/gpgv`."""
    import subprocess
    import tempfile
    gpgv = Path("/usr/bin/gpgv")
    if not gpgv.is_file() or not keyring.is_file():
        return {"verified": False, "tier": "P1", "reason": "gpgv or trusted keyring unavailable."}
    try:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            msg = tdir / "payload"
            sig = tdir / "payload.asc"
            msg.write_bytes(data)
            sig.write_bytes(sig_bytes)
            subprocess.run(
                [str(gpgv), "--keyring", str(keyring), str(sig), str(msg)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=_CLEAN_OPENSSL_ENV, cwd="/", timeout=10, check=True,
            )
            return {"verified": True, "tier": "P3", "reason": "Detached OpenPGP signature verified against trusted keyring (P3)."}
    except (OSError, subprocess.SubprocessError):
        return {"verified": False, "tier": "P1", "reason": "Detached OpenPGP signature verification failed."}


# ============================================================================
# Materialize-and-Pin (Eliminates `curl | sh` TOCTOU Permanently)
# ============================================================================

def stage_verified_artifact(
    data: bytes,
    *,
    stage_dir: Path | None = None,
) -> dict[str, Any]:
    """Write an inspected artifact atomically to private mode-0400 storage keyed by SHA-256."""
    import secrets
    sha = hashlib.sha256(data).hexdigest()
    root = stage_dir or (Path.home() / ".local" / "state" / "hearthav" / "staged")
    if os.path.islink(root):
        raise ValueError("Unsafe staged artifact directory (symlink)")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(root, dir_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError("Unsafe staged artifact directory") from exc
        raise
    dest = root / sha
    try:
        dir_st = os.fstat(dir_fd)
        if dir_st.st_uid != os.getuid():
            raise ValueError("Unsafe staged artifact directory owner")
        os.fchmod(dir_fd, 0o700)

        try:
            existing_fd = os.open(sha, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            existing_fd = -1
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("Unsafe pre-existing staged artifact path") from exc
            raise
        if existing_fd >= 0:
            try:
                st = os.fstat(existing_fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    raise ValueError("Unsafe pre-existing staged artifact path")
                h = hashlib.sha256()
                while True:
                    chunk = os.read(existing_fd, 65536)
                    if not chunk:
                        break
                    h.update(chunk)
                if h.hexdigest() != sha:
                    raise ValueError("Pre-existing staged artifact checksum mismatch")
            finally:
                os.close(existing_fd)
            return {"path": str(dest), "sha256": sha, "size_bytes": len(data)}

        tmp_name = f".hs-stage-{secrets.token_hex(12)}"
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(tmp_name, tmp_flags, 0o400, dir_fd=dir_fd)
        try:
            os.fchmod(fd, 0o400)
            view = memoryview(data)
            off = 0
            while off < len(view):
                w = os.write(fd, view[off:])
                if w <= 0:
                    raise OSError("Short write staging artifact")
                off += w
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_name, sha, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except Exception:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
    finally:
        os.close(dir_fd)
    return {"path": str(dest), "sha256": sha, "size_bytes": len(data)}


def build_pinned_command(staged_path: str, sha256: str, *, runner: str = "bash") -> str:
    """Generate a TOCTOU-immune hash-pinned command referencing the verified staged artifact."""
    if "\n" in staged_path or "\r" in staged_path:
        raise ValueError("Refusing staged path containing newline characters.")
    if "\n" in sha256 or "\r" in sha256:
        raise ValueError("Refusing SHA-256 digest containing newline characters.")
    quoted = shlex.quote(staged_path)
    quoted_sum = shlex.quote(f"{sha256}  {staged_path}")
    if runner == "verify":
        return f"printf '%s\\n' {quoted_sum} | sha256sum -c"
    if runner == "sh":
        return f"printf '%s\\n' {quoted_sum} | sha256sum -c && sh {quoted}"
    safe_runner = runner if runner in ("bash", "python3") else "bash"
    return f"sha256sum -c <<< {quoted_sum} && {safe_runner} {quoted}"


# ============================================================================
# End-to-End URL Inspection (Offline + Opt-In Isolated Download & Deep Analysis)
# ============================================================================

def _apply_redirect_downgrade(result: dict[str, Any], offline: dict[str, Any], final_url: str) -> None:
    """Downgrade tier and clear certified_provider on any lowering redirect and refresh host metadata."""
    orig_host = str(offline.get("host") or "").lower().rstrip(".")
    final_offline = classify_url_offline(final_url)
    final_host = str(final_offline.get("host") or "").lower().rstrip(".")
    cur_rank = _PROV_RANK.get(str(result["tier"]), 1)
    final_rank = _PROV_RANK.get(str(final_offline.get("tier", "P1")), 1)
    if final_rank < cur_rank:
        prev_tier = str(result["tier"])
        result["tier"] = final_offline["tier"]
        result["certified_provider"] = False
        new_offline = {**offline, "certified_provider": False}
        if final_host != orig_host:
            new_offline.update(
                host=final_offline.get("host", ""),
                provider_name=final_offline.get("provider_name"),
                multi_tenant=bool(final_offline.get("multi_tenant", False)),
            )
        result["offline"] = new_offline
        result["summary_steps"].append(
            f"Redirect destination downgraded source from {prev_tier} to {final_offline['tier']}: {final_offline['reason']}"
        )
    elif final_host != orig_host:
        result["offline"] = {
            **offline,
            "host": final_offline.get("host", ""),
            "provider_name": final_offline.get("provider_name"),
            "multi_tenant": bool(final_offline.get("multi_tenant", False)),
            "certified_provider": bool(result.get("certified_provider", False)) and bool(final_offline.get("certified_provider", False)),
        }


def _pin_staged_artifact(
    result: dict[str, Any], raw_bytes: bytes, sha: str, stage_dir: Path | None
) -> None:
    """Stage verified artifact locally and attach hash-pinned script or verify-only command."""
    staged = stage_verified_artifact(raw_bytes, stage_dir=stage_dir)
    result["staged"] = staged
    is_script = result["artifact_kind"] == "script_or_text"
    result["pinned_command"] = build_pinned_command(
        staged["path"],
        staged["sha256"],
        runner="bash" if is_script else "verify",
    )
    result["integrity_level"] = 0  # Hash-pinned! Eliminates TOCTOU!
    note_tail = "" if is_script else " Verify checksum before extracting or running."
    result["summary_steps"].append(
        f"Staged hash-pinned local copy at `{_safe(staged['path'], 120)}` (SHA-256 `{sha[:16]}...`).{note_tail}"
    )


def inspect_remote_url(
    url: str,
    *,
    allow_network: bool = False,
    pin_stage: bool = False,
    stage_dir: Path | None = None,
    script_analyzer: Any | None = None,
    binary_analyzer: Any | None = None,
    _depth: int = 0,
) -> dict[str, Any]:
    """Classify a URL's provider certification and optionally fetch + deeply inspect its artifact."""
    offline = classify_url_offline(url)
    result: dict[str, Any] = {
        "schema_version": "hearthshell.provenance.v2",
        "offline": offline,
        "tier": offline["tier"],
        "certified_provider": bool(offline.get("certified_provider", False)),
        "fetched": False,
        "cloaking_detected": False,
        "cloaking_probe_incomplete": False,
        "limited": False,
        "confined_parser": False,
        "sha256": None,
        "artifact_kind": None,
        "script_analysis": None,
        "binary_analysis": None,
        "secondary_urls": [],
        "staged": None,
        "pinned_command": None,
        "payload_level": -1,
        "integrity_level": 2,  # Unpinned remote fetch by default (TOCTOU risk)
        "summary_steps": [offline["reason"]],
    }

    if not allow_network:
        return result

    # Never fetch P0 hostile/plaintext/shortener/SSRF URLs automatically
    if offline["tier"] == "P0":
        result["integrity_level"] = 4 if offline.get("typosquat_of") else 2
        result["summary_steps"].append("Refused automatic download because the source failed pre-flight provenance checks (P0).")
        return result

    fetched = fetch_url_isolated(url, allow_network=True, expect_binary=True, probe_cloaking=True)
    if not fetched.get("ok"):
        result["fetch_error"] = _safe(str(fetched.get("error", "Download failed")), 180)
        result["summary_steps"].append(f"Remote download did not complete: {result['fetch_error']}")
        return result

    raw_bytes: bytes = fetched["data"]
    sha = str(fetched["sha256"])
    result["fetched"] = True
    result["sha256"] = sha
    result["size_bytes"] = len(raw_bytes)
    result["final_url"] = _safe(redact_url_for_display(str(fetched.get("final_url", url))), 200)
    result["redirect_chain"] = [_safe(redact_url_for_display(u), 200) for u in fetched.get("redirect_chain", [])]
    result["tls_cert"] = fetched.get("cert", {})

    # Re-classify final redirect destination if origin changed or tier dropped
    _apply_redirect_downgrade(result, offline, str(fetched.get("final_url", url)))

    # Anti-cloaking verdict
    cloak = fetched.get("cloaking") or {}
    if cloak.get("cloaked"):
        result["cloaking_detected"] = True
        result["tier"] = "P0"
        result["certified_provider"] = False
        result["offline"] = {**result["offline"], "certified_provider": False}
        result["integrity_level"] = 4
        result["payload_level"] = 4
        result["summary_steps"].insert(0, str(cloak.get("reason", "SERVER CLOAKING DETECTED!")))
        return result
    if cloak.get("probe_incomplete"):
        result["cloaking_probe_incomplete"] = True
        probe_err = _safe(str(cloak.get("probe_error", "second check failed")), 140)
        result["summary_steps"].append(
            f"Anti-cloaking check was incomplete (browser User-Agent request failed: {probe_err})."
        )

    # Inspect artifact content (binary/archive vs shell script)
    _fp = safe_urlsplit(str(fetched.get("final_url", url)))
    fname = Path(_fp.path if _fp is not None else "").name or "download.bin"
    is_binary_or_archive = (
        raw_bytes.startswith((b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"!<arch>\n"))
        or (len(raw_bytes) >= 265 and raw_bytes[257:262] == b"ustar")
    )

    if is_binary_or_archive:
        result["artifact_kind"] = "binary_or_archive"
        if binary_analyzer is not None:
            bin_rep = binary_analyzer(raw_bytes, fname)
            result["confined_parser"] = True
        else:
            bin_rep = hs_bin.explain_binary_bytes(raw_bytes, filename=fname)
        if bin_rep.get("limited"):
            result["limited"] = True
        result["binary_analysis"] = bin_rep
        result["payload_level"] = int(bin_rep.get("payload_level", 1))
        result["summary_steps"].append(
            f"Inspected downloaded `{_safe(fname, 60)}` (`{sha[:12]}...`, {bin_rep['payload_code']}): {bin_rep['summary']}"
        )
    else:
        result["artifact_kind"] = "script_or_text"
        used_custom_script_analyzer = script_analyzer is not None
        if script_analyzer is None:
            import hearthshell_translate as hs_translate
            script_analyzer = lambda b: hs_translate.analyze_pillar_c(b, serialize_ast=False)
        s_rep = script_analyzer(raw_bytes)
        result["confined_parser"] = used_custom_script_analyzer
        if s_rep.get("limited") or s_rep.get("truncated_over_256kib"):
            result["limited"] = True
        s_hr = s_rep.get("hearthroom") if isinstance(s_rep.get("hearthroom"), dict) else {}
        s_tldr = str(s_hr.get("tldr") or s_rep.get("headline") or "").strip()
        s_tier_num = int(s_rep.get("tier_num", 0))
        extracted_urls = list((s_rep.get("extracted_iocs") or {}).get("urls") or [])
        result["script_analysis"] = {
            "tier": str(s_rep.get("tier", "T0")),
            "tier_num": s_tier_num,
            "tldr": s_tldr,
            "steps": [str(x) for x in (s_rep.get("plain_english_steps") or [])[:10]],
            "urls": extracted_urls[:12],
            "confined_worker_pid": s_rep.get("confined_worker_pid"),
        }
        # Map script analysis tier to payload level
        result["payload_level"] = min(4, max(0, s_tier_num))
        result["summary_steps"].append(
            f"Inspected downloaded script `{_safe(fname, 60)}` (`{sha[:12]}...`, {result['script_analysis']['tier']}): {s_tldr}"
        )

        # Multi-hop installer tracing: use worker-extracted URLs when confined (avoid raw regex on untrusted bytes)
        if _depth < MAX_MULTI_HOP_DEPTH:
            sec_urls: list[str] = []
            if used_custom_script_analyzer:
                for raw_u in extracted_urls:
                    u = str(raw_u).rstrip(".,);'\"")
                    if u and u != url and u not in sec_urls and "$" not in u:
                        sec_urls.append(u)
                    if len(sec_urls) >= 6:
                        break
            else:
                text = raw_bytes.decode("utf-8", errors="replace")
                for m in _URL_IN_TEXT_RE.finditer(text):
                    u = m.group(0).rstrip(".,);'\"")
                    if u != url and u not in sec_urls and "$" not in u:
                        sec_urls.append(u)
                    if len(sec_urls) >= 6:
                        break
            for su in sec_urls:
                su_off = classify_url_offline(su)
                result["secondary_urls"].append(su_off)
                if su_off["tier"] == "P0":
                    result["summary_steps"].append(
                        f"Downloaded script references a hostile/insecure secondary URL: `{su_off['url']}` ({su_off['reason']})"
                    )

    if pin_stage and result["tier"] != "P0" and result["payload_level"] <= 2:
        _pin_staged_artifact(result, raw_bytes, sha, stage_dir)

    return result
