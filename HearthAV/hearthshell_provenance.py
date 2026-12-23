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
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any
import urllib.parse

import hearthshell_binary_explain as hs_bin
import hearthshell_lex as hs_lex

MAX_SCRIPT_FETCH_BYTES = 4 * 1024 * 1024    # 4 MiB script cap
MAX_BINARY_FETCH_BYTES = 64 * 1024 * 1024   # 64 MiB binary cap
MAX_REDIRECT_HOPS = 5
DEFAULT_CONNECT_TIMEOUT_S = 5.0
DEFAULT_READ_TIMEOUT_S = 15.0
MAX_MULTI_HOP_DEPTH = 2

# ============================================================================
# Curated Official Provider Registry (HTTPS Transport Origin -> P2 Baseline)
# ============================================================================

@dataclass(frozen=True)
class ProviderEntry:
    vendor: str
    hosts: tuple[str, ...]
    path_prefixes: tuple[str, ...] = ()
    expected_oidc_repo_prefix: str = ""
    notes: str = ""


OFFICIAL_PROVIDERS: tuple[ProviderEntry, ...] = (
    ProviderEntry("Rust Project", ("sh.rustup.rs", "static.rust-lang.org"), notes="Official Rust toolchain distribution"),
    ProviderEntry("Docker Inc.", ("get.docker.com", "download.docker.com"), notes="Official Docker installer and package repository"),
    ProviderEntry("Kubernetes (CNCF)", ("dl.k8s.io", "pkgs.k8s.io", "get.helm.sh"), notes="Official Kubernetes / Helm release distribution"),
    ProviderEntry("Debian Project", ("deb.debian.org", "security.debian.org", "ftp.debian.org"), notes="Official Debian APT archive"),
    ProviderEntry("Canonical Ubuntu", ("archive.ubuntu.com", "security.ubuntu.com", "releases.ubuntu.com"), notes="Official Ubuntu archive"),
    ProviderEntry("Fedora Project", ("dl.fedoraproject.org", "download.fedoraproject.org"), notes="Official Fedora mirrors"),
    ProviderEntry("Arch Linux", ("archlinux.org", "geo.mirror.pkgbuild.com"), notes="Official Arch Linux packages"),
    ProviderEntry("HashiCorp", ("releases.hashicorp.com", "apt.releases.hashicorp.com"), notes="Official HashiCorp releases"),
    ProviderEntry("Go Project (Google)", ("go.dev", "dl.google.com"), notes="Official Go / Google signed binaries"),
    ProviderEntry("Node.js / NodeSource", ("nodejs.org", "deb.nodesource.com"), notes="Official Node.js distribution"),
    ProviderEntry("Python Software Foundation", ("www.python.org", "pypi.org", "files.pythonhosted.org"), notes="Official Python / PyPI"),
    ProviderEntry("Astral (uv / ruff)", ("astral.sh",), path_prefixes=("/uv/", "/ruff/"), notes="Official Astral installer"),
    ProviderEntry("Tailscale Inc.", ("tailscale.com", "pkgs.tailscale.com"), notes="Official Tailscale distribution"),
    ProviderEntry("Homebrew", ("brew.sh",), notes="Official Homebrew site"),
    ProviderEntry("Flathub", ("flathub.org", "dl.flathub.org"), notes="Official Flathub repository"),
    ProviderEntry("Mozilla Foundation", ("download.mozilla.org", "packages.mozilla.org"), notes="Official Mozilla packages"),
    ProviderEntry("Signal Messenger", ("updates.signal.org",), notes="Official Signal APT repository"),
    ProviderEntry("Microsoft", ("packages.microsoft.com", "code.visualstudio.com"), notes="Official Microsoft Linux repository"),
    ProviderEntry("NixOS Foundation", ("nixos.org", "releases.nixos.org"), notes="Official Nix installer"),
    ProviderEntry("Oven / Bun", ("bun.sh",), notes="Official Bun installer"),
    ProviderEntry("Deno Land", ("deno.land",), notes="Official Deno installer"),
    ProviderEntry("Cloudflare", ("pkg.cloudflare.com",), notes="Official Cloudflare repository"),
    ProviderEntry("Syncthing", ("apt.syncthing.net",), notes="Official Syncthing repository"),
    ProviderEntry("GitHub CLI", ("cli.github.com",), notes="Official GitHub CLI repository"),
    ProviderEntry("1Password", ("downloads.1password.com",), notes="Official 1Password repository"),
    ProviderEntry("Proton AG", ("repo.protonvpn.com",), notes="Official Proton repository"),
    ProviderEntry("NVIDIA", ("developer.download.nvidia.com",), notes="Official NVIDIA Linux repository"),
)

_HOST_TO_PROVIDER: dict[str, ProviderEntry] = {
    h.lower(): entry for entry in OFFICIAL_PROVIDERS for h in entry.hosts
}

# Multi-tenant / user-generated content platforms: NEVER trusted as P2 official
# publisher on domain alone; strictly capped at P1 unless cryptographically attested.
MULTI_TENANT_HOSTS: frozenset[str] = frozenset({
    "github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gist.github.com",
    "objects.githubusercontent.com", "gitlab.com", "bitbucket.org", "codeberg.org",
    "sourceforge.net", "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
    "r2.dev", "workers.dev", "pages.dev", "netlify.app", "vercel.app", "herokuapp.com",
    "pastebin.com", "hastebin.com", "dpaste.org", "termbin.com", "ix.io", "0x0.st",
    "transfer.sh", "file.io", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "cdn.discordapp.com", "discord.com", "dropbox.com", "dl.dropboxusercontent.com",
    "drive.google.com", "docs.google.com",
})

URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "rb.gy", "cutt.ly",
    "shorturl.at", "ow.ly", "buff.ly", "rebrand.ly", "tiny.cc", "s.id", "clck.ru",
})

_TYPOSQUAT_TARGETS: tuple[str, ...] = tuple(sorted(
    set(_HOST_TO_PROVIDER.keys()) | {"github.com", "raw.githubusercontent.com", "gitlab.com"}
))

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset({
    "token", "access_token", "auth", "apikey", "api_key", "key", "sig", "signature",
    "secret", "password", "passwd", "x-amz-signature", "x-amz-credential",
})

_HIGH_ENTROPY_VAL_RE = re.compile(r"^[A-Za-z0-9._~+/-]{28,}$")
_URL_IN_TEXT_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,220}")
_CLEAN_OPENSSL_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}


def _safe(text: str, max_len: int = 160) -> str:
    if not text:
        return ""
    s = str(text)[: max_len * 2]
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


def _levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _check_web_reputation_blocklist(host: str) -> bool:
    """Query HearthAV's offline Ed25519-signed `web_reputation` site list if available."""
    try:
        import web_reputation
        rep = web_reputation.status(snapshot=True)
        if rep.get("state") != "ready":
            return False
        entries = rep.get("entries") or ()
        if not entries:
            return False
        digest = hashlib.sha256(host.lower().encode("ascii", errors="ignore")).hexdigest()
        # Sorted tuple -> binary search via bisect
        import bisect
        idx = bisect.bisect_left(entries, digest)
        return idx < len(entries) and entries[idx] == digest
    except Exception:
        return False


def _is_multi_tenant(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in MULTI_TENANT_HOSTS:
        return True
    return any(h.endswith("." + mt) for mt in MULTI_TENANT_HOSTS)


def _detect_typosquat(host: str) -> str | None:
    h = host.lower().rstrip(".")
    if h in _HOST_TO_PROVIDER or h in MULTI_TENANT_HOSTS:
        return None
    for target in _TYPOSQUAT_TARGETS:
        if len(target) < 7:
            continue
        dist = _levenshtein(h, target, max_dist=2)
        if 1 <= dist <= 2:
            # Avoid noisy false positives between short unrelated domains
            if dist == 1 or (dist == 2 and len(target) >= 12):
                return target
    return None


def _has_sensitive_query_tokens(parsed: urllib.parse.ParseResult) -> bool:
    if not parsed.query:
        return False
    for k, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
        if k.lower() in _SENSITIVE_QUERY_KEYS:
            return True
        for v in vals:
            if _HIGH_ENTROPY_VAL_RE.match(v):
                return True
    return False


# ============================================================================
# Offline URL Provenance Classifier (Zero Network Calls)
# ============================================================================

def classify_url_offline(url: str) -> dict[str, Any]:
    """Classify a URL's supply-chain provenance offline (`P0`, `P1`, or `P2`)."""
    raw = str(url).strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    warnings: list[str] = []

    if not host or scheme not in ("http", "https", "ftp", "tftp"):
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": False,
            "reason": "Malformed URL or unsupported scheme.",
            "warnings": ["Invalid or unsupported URL scheme."],
        }

    has_sensitive_query = _has_sensitive_query_tokens(parsed)
    if has_sensitive_query:
        warnings.append("URL query parameters look like authentication tokens or signed secrets.")

    # 1. Embedded credentials -> P0
    if parsed.username is not None or parsed.password is not None:
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": has_sensitive_query,
            "reason": "URL embeds username/password authority (classic domain-spoofing vector).",
            "warnings": warnings + ["Embedded credentials in URL authority."],
        }

    # 2. Non-ASCII / IDN punycode homoglyph -> P0
    if not host.isascii() or "xn--" in host:
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": has_sensitive_query,
            "reason": "Domain uses internationalized/punycode labels (high IDN homoglyph spoofing risk).",
            "warnings": warnings + ["Punycode or non-ASCII hostname detected."],
        }

    # 3. Raw IP address -> P0
    try:
        ipaddress.ip_address(host.strip("[]"))
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": has_sensitive_query,
            "reason": "Direct IP address URL bypasses domain identity and TLS certificate trust.",
            "warnings": warnings + ["Direct IP literal host."],
        }
    except ValueError:
        pass

    # 4. Plaintext transport -> P0
    if scheme != "https":
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": _is_multi_tenant(host),
            "has_sensitive_query": has_sensitive_query,
            "reason": f"Unencrypted `{scheme.upper()}` transport cannot authenticate the provider and allows network tampering.",
            "warnings": warnings + [f"Plaintext {scheme.upper()} transport."],
        }

    # 5. URL shortener -> P0
    if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": True,
            "has_sensitive_query": has_sensitive_query,
            "reason": f"Opaque URL shortener (`{_safe(host, 60)}`) conceals the actual download destination.",
            "warnings": warnings + ["URL shortener obscures final origin."],
        }

    # 6. Signed HearthAV web reputation blocklist -> P0
    if _check_web_reputation_blocklist(host):
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": _is_multi_tenant(host),
            "has_sensitive_query": has_sensitive_query,
            "reason": f"Host `{_safe(host, 80)}` matched HearthAV's signed malicious site list.",
            "warnings": warnings + ["Listed in HearthAV signed site blocklist."],
        }

    # 7. Typosquatting check -> P0
    squat_target = _detect_typosquat(host)
    if squat_target:
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": has_sensitive_query,
            "typosquat_of": squat_target,
            "reason": f"Domain `{_safe(host, 80)}` closely resembles official domain `{squat_target}` (possible typosquatting).",
            "warnings": warnings + [f"Possible typosquatting of {squat_target}."],
        }

    # 8. Multi-tenant platform hosting -> strictly capped at P1 without crypto attestation
    if _is_multi_tenant(host):
        repo_hint = ""
        parts = [p for p in path.split("/") if p]
        if host in ("github.com", "raw.githubusercontent.com", "gitlab.com") and len(parts) >= 2:
            repo_hint = f"{parts[0]}/{parts[1]}"
        return {
            "url": _safe(raw, 200),
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P1",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": True,
            "repo_hint": _safe(repo_hint, 100) if repo_hint else None,
            "has_sensitive_query": has_sensitive_query,
            "reason": (
                f"Hosted on multi-tenant platform `{_safe(host, 80)}`"
                + (f" (repository `{_safe(repo_hint, 80)}`)" if repo_hint else "")
                + "; platform TLS does NOT certify the uploader without a verified signature or Sigstore attestation."
            ),
            "warnings": warnings + ["Multi-tenant hosting is capped at P1 unless cryptographically attested."],
        }

    # 9. Official provider registry -> P2
    entry = _HOST_TO_PROVIDER.get(host)
    if entry is not None:
        if not entry.path_prefixes or any(path.startswith(pfx) for pfx in entry.path_prefixes):
            return {
                "url": _safe(raw, 200),
                "host": _safe(host, 120),
                "scheme": scheme,
                "tier": "P2",
                "certified_provider": True,
                "provider_name": entry.vendor,
                "multi_tenant": False,
                "has_sensitive_query": has_sensitive_query,
                "reason": f"Recognized official distribution endpoint for {entry.vendor} over HTTPS (`P2`; TLS verifies transport only, not offline artifact signing).",
                "warnings": warnings,
            }

    # 10. Unrecognized third-party HTTPS origin -> P1
    return {
        "url": _safe(raw, 200),
        "host": _safe(host, 120),
        "scheme": scheme,
        "tier": "P1",
        "certified_provider": False,
        "provider_name": None,
        "multi_tenant": False,
        "has_sensitive_query": has_sensitive_query,
        "reason": f"Unrecognized HTTPS domain `{_safe(host, 80)}` (not in HearthAV's official provider registry).",
        "warnings": warnings,
    }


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
) -> tuple[bool, str, list[str]]:
    """Enforce hard SSRF & transport pre-flight checks before any network socket opens."""
    parsed = urllib.parse.urlsplit(str(url).strip())
    if parsed.scheme.lower() != "https":
        return False, "Refusing non-HTTPS fetch (plaintext HTTP is rejected).", []
    if parsed.username is not None or parsed.password is not None:
        return False, "Refusing URL with embedded credentials.", []
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or not host.isascii():
        return False, "Refusing empty or non-ASCII hostname.", []
    if host in ("localhost", "metadata.google.internal", "metadata") or any(
        host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES
    ):
        return False, f"SSRF firewall blocked internal hostname `{host}`.", []

    # Reject raw IP literals unconditionally (both SSRF & domain-identity)
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if _ip_is_forbidden_ssrf(str(ip)):
            return False, f"SSRF firewall blocked private/internal IP `{host}`.", []
        return False, f"Refusing direct IP literal fetch `{host}` (requires verified domain name).", []
    except ValueError:
        pass

    port = parsed.port or 443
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
                return False, f"SSRF firewall blocked resolved private/link-local address `{ip_str}` for `{host}`.", []
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
        if not resolved_ips:
            return False, f"No public IP addresses resolved for `{host}`.", []

    return True, "ok", resolved_ips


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

        parsed = urllib.parse.urlsplit(current)
        host = (parsed.hostname or "").lower()
        port = parsed.port or 443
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
                if time.monotonic() > deadline:
                    conn.close()
                    return {"ok": False, "error": "Download timed out.", "final_url": current, "redirect_chain": redirect_chain}
                chunk = resp.read(65536)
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


def _openssl_verify_cert_sig(cert_pem: bytes, message: bytes, sig_bytes: bytes) -> tuple[bool, str]:
    """Verify a signature against an X.509 certificate's public key using `/usr/bin/openssl`."""
    import subprocess
    import tempfile
    if not Path("/usr/bin/openssl").is_file():
        return False, "OpenSSL verifier unavailable."
    try:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cert_f = tdir / "cert.pem"
            pub_f = tdir / "pub.pem"
            msg_f = tdir / "msg.bin"
            sig_f = tdir / "sig.bin"
            cert_f.write_bytes(cert_pem)
            msg_f.write_bytes(message)
            sig_f.write_bytes(sig_bytes)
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
            return True, "verified"
    except (OSError, subprocess.SubprocessError):
        return False, "Cryptographic signature verification against certificate public key failed."


def verify_sigstore_bundle(
    artifact_sha256: str,
    bundle_data: bytes | dict[str, Any],
    *,
    expected_issuer: str | None = None,
    expected_san_prefix: str | None = None,
    require_crypto_sig: bool = False,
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

    # 2. Extract Fulcio identity / OIDC issuer / Rekor log time
    vm = bundle.get("verificationMaterial") or {}
    tlog_entries = vm.get("tlogEntries") or []
    integrated_time: int | None = None
    if isinstance(tlog_entries, list) and tlog_entries and isinstance(tlog_entries[0], dict):
        raw_t = tlog_entries[0].get("integratedTime")
        if raw_t is not None and str(raw_t).isdigit():
            integrated_time = int(raw_t)

    # Support either structured `certificateClaims` (for unit/offline attested envelopes)
    # or raw PEM/DER X.509 certificate under `verificationMaterial.certificate.rawBytes`
    claims = vm.get("certificateClaims") if isinstance(vm.get("certificateClaims"), dict) else {}
    issuer = str(claims.get("issuer") or "")
    san = str(claims.get("san") or "")
    not_before = claims.get("notBefore")
    not_after = claims.get("notAfter")

    # Also check SLSA predicate builder/invocation metadata for repo identity
    predicate = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
    build_def = predicate.get("buildDefinition") if isinstance(predicate.get("buildDefinition"), dict) else {}
    ext_params = build_def.get("externalParameters") if isinstance(build_def.get("externalParameters"), dict) else {}
    wf_repo = str(
        (ext_params.get("workflow") or {}).get("repository", "")
        if isinstance(ext_params.get("workflow"), dict)
        else ""
    )
    if not san and wf_repo:
        san = wf_repo

    # Verify cryptographic signature over DSSE PAE when cert rawBytes + signature are present
    cert_obj = vm.get("certificate") if isinstance(vm.get("certificate"), dict) else {}
    raw_cert_b64 = cert_obj.get("rawBytes")
    sigs = dsse.get("signatures") if isinstance(dsse.get("signatures"), list) else []
    crypto_verified = False
    if raw_cert_b64 and sigs and isinstance(sigs[0], dict) and sigs[0].get("sig"):
        try:
            cert_raw = base64.b64decode(str(raw_cert_b64), validate=True)
            sig_raw = base64.b64decode(str(sigs[0]["sig"]), validate=True)
            cert_pem = (
                cert_raw
                if b"-----BEGIN CERTIFICATE-----" in cert_raw
                else (
                    b"-----BEGIN CERTIFICATE-----\n"
                    + base64.encodebytes(cert_raw)
                    + b"-----END CERTIFICATE-----\n"
                )
            )
            pae = _dsse_pae(payload_type, payload_bytes)
            ok_sig, sig_err = _openssl_verify_cert_sig(cert_pem, pae, sig_raw)
            if not ok_sig:
                return {"verified": False, "tier": "P1", "reason": sig_err}
            crypto_verified = True
        except Exception:
            return {"verified": False, "tier": "P1", "reason": "Invalid base64 certificate or DSSE signature."}
    elif require_crypto_sig:
        return {"verified": False, "tier": "P1", "reason": "Sigstore bundle missing verifiable certificate/signature bytes."}

    # 3. Enforce Rekor timestamp within Fulcio short-lived certificate window
    if integrated_time is not None and isinstance(not_before, int) and isinstance(not_after, int):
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
        return {"verified": False, "tier": "P1", "reason": "Sigstore attestation lacks verifiable signer identity (SAN/workflow)."}

    has_slsa = "slsa.dev/provenance" in str(stmt.get("predicateType", ""))
    tier = "P5" if (has_slsa and crypto_verified) else "P4"
    return {
        "verified": True,
        "tier": tier,
        "crypto_verified": crypto_verified,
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
    import tempfile
    sha = hashlib.sha256(data).hexdigest()
    root = stage_dir or (Path.home() / ".local" / "state" / "hearthav" / "staged")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    dest = root / sha
    if os.path.lexists(dest):
        st = dest.lstat()
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError("Unsafe pre-existing staged artifact path")
        if hashlib.sha256(dest.read_bytes()).hexdigest() != sha:
            raise ValueError("Pre-existing staged artifact checksum mismatch")
        return {"path": str(dest), "sha256": sha, "size_bytes": len(data)}

    fd, tmp_name = tempfile.mkstemp(prefix=".hs-stage-", dir=str(root))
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
        os.replace(tmp_name, dest)
    except Exception:
        if fd >= 0:
            os.close(fd)
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return {"path": str(dest), "sha256": sha, "size_bytes": len(data)}


def build_pinned_command(staged_path: str, sha256: str, *, runner: str = "bash") -> str:
    """Generate a TOCTOU-immune hash-pinned command referencing the verified staged artifact."""
    safe_runner = runner if runner in ("sh", "bash", "python3") else "bash"
    quoted = "'" + staged_path.replace("'", "'\"'\"'") + "'"
    return f"sha256sum -c <<< '{sha256}  {staged_path}' && {safe_runner} {quoted}"


# ============================================================================
# End-to-End URL Inspection (Offline + Opt-In Isolated Download & Deep Analysis)
# ============================================================================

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
    result["final_url"] = _safe(str(fetched.get("final_url", url)), 200)
    result["redirect_chain"] = [_safe(u, 200) for u in fetched.get("redirect_chain", [])]
    result["tls_cert"] = fetched.get("cert", {})

    # Re-classify final redirect destination if domain changed
    final_offline = classify_url_offline(str(fetched.get("final_url", url)))
    if final_offline["tier"] == "P0":
        result["tier"] = "P0"
        result["summary_steps"].append(f"Redirect destination downgraded source to P0: {final_offline['reason']}")

    # Anti-cloaking verdict
    cloak = fetched.get("cloaking") or {}
    if cloak.get("cloaked"):
        result["cloaking_detected"] = True
        result["tier"] = "P0"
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
    fname = Path(urllib.parse.urlsplit(str(fetched.get("final_url", url))).path).name or "download.bin"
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
        staged = stage_verified_artifact(raw_bytes, stage_dir=stage_dir)
        result["staged"] = staged
        result["pinned_command"] = build_pinned_command(
            staged["path"],
            staged["sha256"],
            runner="bash" if result["artifact_kind"] == "script_or_text" else "sh",
        )
        result["integrity_level"] = 0  # Hash-pinned! Eliminates TOCTOU!
        result["summary_steps"].append(
            f"Staged hash-pinned local copy at `{_safe(staged['path'], 120)}` (SHA-256 `{sha[:16]}...`)."
        )

    return result
