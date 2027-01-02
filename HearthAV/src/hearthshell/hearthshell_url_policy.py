# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell offline URL provenance classification rules (`P0`-`P2`).

Separated from network fetching, binary explanation and report rendering so
HearthShell translation and the Phase-2 confined sandbox worker can classify
parsed URLs using only bounded local evidence and zero network access.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
import hashlib
import ipaddress
import re
import socket
from typing import Any, Callable, Iterable
import urllib.parse

import hearthshell_lex as hs_lex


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
    ProviderEntry("Python Software Foundation", ("www.python.org",), notes="Official Python distribution"),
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
    "objects.githubusercontent.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org",
    "codeberg.org", "sourceforge.net", "huggingface.co", "ghcr.io",
    "jsdelivr.net", "unpkg.com", "esm.sh",
    "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
    "cloudflarestorage.com", "b-cdn.net", "r2.dev", "workers.dev", "pages.dev",
    "netlify.app", "vercel.app", "herokuapp.com", "fly.dev", "onrender.com",
    "railway.app", "supabase.co", "firebaseapp.com", "web.app",
    "pastebin.com", "hastebin.com", "dpaste.org", "termbin.com", "ix.io", "0x0.st",
    "paste.rs", "rentry.co", "catbox.moe", "gofile.io", "pixeldrain.com",
    "mediafire.com", "mega.nz", "transfer.sh", "file.io",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "cdn.discordapp.com", "discord.com", "dropbox.com", "dl.dropboxusercontent.com",
    "drive.google.com", "docs.google.com", "pypi.org", "files.pythonhosted.org",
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
_PROV_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}
MAX_OFFLINE_URLS = 16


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


_CACHED_BLOCKLIST_ENTRIES: tuple[str, ...] | None = None


def preload_web_reputation_cache() -> bool:
    """Pre-import `web_reputation` and cache its verified blocklist snapshot before Phase-2 lockdown."""
    global _CACHED_BLOCKLIST_ENTRIES
    try:
        import web_reputation
        rep = web_reputation.status(snapshot=True)
        if rep.get("state") == "ready":
            entries = tuple(rep.get("entries") or ())
            _CACHED_BLOCKLIST_ENTRIES = entries
            return True
    except Exception:
        pass
    return False


def safe_urlsplit(url: str) -> urllib.parse.SplitResult | None:
    """Parse a URL with `urllib.parse.urlsplit`, returning None on ValueError."""
    try:
        return urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return None


def safe_url_port(parsed: urllib.parse.SplitResult | None) -> int | None:
    """Extract `.port` safely from a SplitResult, returning None on invalid/out-of-range ports."""
    if parsed is None:
        return None
    try:
        return parsed.port
    except ValueError:
        return None


def check_web_reputation_blocklist(host: str) -> bool:
    """Query HearthAV's offline Ed25519-signed `web_reputation` site list if available."""
    try:
        entries = _CACHED_BLOCKLIST_ENTRIES
        if entries is None:
            import web_reputation
            rep = web_reputation.status(snapshot=True)
            if rep.get("state") != "ready":
                return False
            entries = rep.get("entries") or ()
        if not entries:
            return False
        labels = host.lower().rstrip(".").split(".")
        if len(labels) > 12:
            labels = labels[-12:]
        candidates = (
            [labels[0]] if len(labels) == 1
            else [".".join(labels[i:]) for i in range(len(labels) - 1)]
        )
        for cand in candidates:
            digest = hashlib.sha256(cand.encode("ascii", errors="ignore")).hexdigest()
            idx = bisect.bisect_left(entries, digest)
            if idx < len(entries) and entries[idx] == digest:
                return True
        return False
    except Exception:
        return False


def _is_multi_tenant(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in MULTI_TENANT_HOSTS:
        return True
    return any(h.endswith("." + mt) for mt in MULTI_TENANT_HOSTS)


def _is_single_transposition(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diffs = [i for i, (ca, cb) in enumerate(zip(a, b)) if ca != cb]
    return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]


def _detect_typosquat(host: str) -> str | None:
    h = host.lower().rstrip(".")
    if h in _HOST_TO_PROVIDER or h in MULTI_TENANT_HOSTS:
        return None
    if any(h.endswith("." + target) for target in _TYPOSQUAT_TARGETS):
        return None
    h_dotted = h.replace("-", ".")
    h_no_tld = h_dotted.rsplit(".", 1)[0] if "." in h_dotted else h_dotted
    for target in _TYPOSQUAT_TARGETS:
        if len(target) < 5:
            continue
        # Catch hyphenated / TLD-appended vendor impersonations (e.g. sh.rustup-rs.com -> sh.rustup.rs)
        if h_dotted == target or h_no_tld == target:
            return target
        if len(h_no_tld) >= 5 and "." in target and (
            _levenshtein(h_no_tld, target, max_dist=1) == 1 or _is_single_transposition(h_no_tld, target)
        ):
            return target
        if _is_single_transposition(h, target):
            return target
        if len(target) < 7:
            continue
        dist = _levenshtein(h, target, max_dist=2)
        if 1 <= dist <= 2:
            # Avoid noisy false positives between short unrelated domains
            if dist == 1 or (dist == 2 and len(target) >= 12):
                return target
    return None


def _has_sensitive_query_tokens(parsed: urllib.parse.SplitResult) -> bool:
    if not parsed.query:
        return False
    for k, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
        if k.lower() in _SENSITIVE_QUERY_KEYS:
            return True
        for v in vals:
            if _HIGH_ENTROPY_VAL_RE.match(v):
                return True
    return False


def redact_url_for_display(raw_url: str) -> str:
    """Mask embedded URL passwords and sensitive query token values for safe reporting."""
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return raw

    netloc = parsed.netloc
    if parsed.password is not None and "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        user_part = userinfo.split(":", 1)[0]
        netloc = f"{user_part}:<redacted>@{hostport}"

    query = parsed.query
    if query:
        redacted_pairs: list[str] = []
        changed = False
        for part in query.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                k_dec = urllib.parse.unquote_plus(k).lower()
                v_dec = urllib.parse.unquote_plus(v)
                if k_dec in _SENSITIVE_QUERY_KEYS or _HIGH_ENTROPY_VAL_RE.match(v_dec):
                    redacted_pairs.append(f"{k}=<redacted>")
                    changed = True
                else:
                    redacted_pairs.append(part)
            else:
                redacted_pairs.append(part)
        if changed:
            query = "&".join(redacted_pairs)

    if netloc == parsed.netloc and query == parsed.query:
        return raw
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$")


def _is_ip_literal_any_format(host: str) -> tuple[bool, str | None]:
    """Detect canonical IPv4/IPv6 and non-canonical hex/decimal/octal/short IPv4 literals.

    Pure in-memory check (zero DNS or network syscalls; safe under Phase-2 confinement).
    Returns `(is_ip_literal, canonical_ip_or_none)`.
    """
    h = (host or "").strip().rstrip(".")
    if not h:
        return False, None
    bare = h[1:-1] if (h.startswith("[") and h.endswith("]")) else h
    bare_no_zone = bare.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(bare_no_zone)
        return True, str(ip_obj)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(bare)
        return True, socket.inet_ntoa(packed)
    except OSError:
        pass
    labels = bare.split(".")
    if labels and all(_NUMERIC_IP_LABEL_RE.match(lbl) for lbl in labels):
        return True, None
    if len(labels) >= 2 and labels[-1].isdigit():
        return True, None
    return False, None


is_ip_literal_any_format = _is_ip_literal_any_format


def classify_url_offline(url: str, *, blocked_host: bool | None = None) -> dict[str, Any]:
    """Classify a URL's supply-chain provenance offline (`P0`, `P1`, or `P2`).

    When `blocked_host` is supplied explicitly, performs pure classification
    without consulting `web_reputation`. Never fetches or resolves URLs.
    """
    raw = str(url).strip()
    display_url = _safe(redact_url_for_display(raw), 200)
    parsed = safe_urlsplit(raw)
    if parsed is None:
        return {
            "url": display_url,
            "host": "",
            "scheme": "",
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": False,
            "reason": "Malformed URL syntax.",
            "warnings": ["Malformed URL syntax."],
        }
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    warnings: list[str] = []

    if not host or scheme not in ("http", "https", "ftp", "tftp"):
        return {
            "url": display_url,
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
            "url": display_url,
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
            "url": display_url,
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

    # 3. Raw or non-canonical IP address (hex/decimal/octal/short IPv4, IPv6) -> P0
    is_ip_lit, canon_ip = _is_ip_literal_any_format(host)
    if is_ip_lit:
        canon_note = f" (resolves to {canon_ip})" if canon_ip and canon_ip != host.strip("[]") else ""
        return {
            "url": display_url,
            "host": _safe(host, 120),
            "scheme": scheme,
            "tier": "P0",
            "certified_provider": False,
            "provider_name": None,
            "multi_tenant": False,
            "has_sensitive_query": has_sensitive_query,
            "reason": f"Direct IP address URL{canon_note} bypasses domain identity and TLS certificate trust.",
            "warnings": warnings + ["Direct IP literal host."],
        }

    # 4. Plaintext transport -> P0
    if scheme != "https":
        return {
            "url": display_url,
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
            "url": display_url,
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
    is_blocked = check_web_reputation_blocklist(host) if blocked_host is None else bool(blocked_host)
    if is_blocked:
        return {
            "url": display_url,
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
            "url": display_url,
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
            "url": display_url,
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

    # 9. Official provider registry -> P2 (standard HTTPS port 443 only)
    entry = _HOST_TO_PROVIDER.get(host)
    if entry is not None:
        if not entry.path_prefixes or any(path.startswith(pfx) for pfx in entry.path_prefixes):
            try:
                https_port = parsed.port
            except ValueError:
                https_port = -1
            if https_port in (None, 443):
                return {
                    "url": display_url,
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
            port_lbl = "invalid" if https_port == -1 else str(https_port)
            return {
                "url": display_url,
                "host": _safe(host, 120),
                "scheme": scheme,
                "tier": "P1",
                "certified_provider": False,
                "provider_name": entry.vendor,
                "multi_tenant": False,
                "has_sensitive_query": has_sensitive_query,
                "reason": f"Official provider host `{_safe(host, 80)}` requested over non-standard HTTPS port ({port_lbl}); downgraded from `P2` to `P1`.",
                "warnings": warnings + [f"Non-standard HTTPS port ({port_lbl}) on official provider host."],
            }

    # 10. Unrecognized third-party HTTPS origin -> P1
    return {
        "url": display_url,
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


def summarize_url_provenance(
    urls: Iterable[str],
    *,
    max_urls: int = MAX_OFFLINE_URLS,
    classifier: Callable[[str], dict[str, Any]] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Deterministically classify up to `max_urls` sorted unique URLs and pick the worst tier.

    Returns `("N/A", [])` when no URLs are present, and falls back to `"P1"` on
    classifier exceptions while preserving any prior bounded results.
    """
    candidates = sorted(set(urls))[:max_urls]
    if not candidates:
        return "N/A", []
    fn = classify_url_offline if classifier is None else classifier
    prov_tier = "N/A"
    url_provenance: list[dict[str, Any]] = []
    worst_rank = 99
    try:
        for u in candidates:
            uc = fn(u)
            url_provenance.append(uc)
            tier = str(uc.get("tier", "P1"))
            r = _PROV_RANK.get(tier, 1)
            if r < worst_rank:
                worst_rank = r
                prov_tier = tier
    except Exception:
        if worst_rank > 1:
            prov_tier = "P1"
    return prov_tier, url_provenance
