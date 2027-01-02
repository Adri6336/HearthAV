# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Opt-In Recursive Remote Command-Chain Expander (H9).

Safely expands multi-stage remote installer chains (`curl | bash`, nested stage-2
scripts, and remote binary downloads) WITHOUT EVER executing fetched bytes:
- Fail-closed default (`allow_network=False`) performs zero network I/O and returns
  Stage-0 local analysis + offline TLS posture + `expansion_available` indicator.
- Explicit opt-in (`allow_network=True`) audits TLS certificates at every redirect
  hop via `hearthshell_cert.inspect_url_tls`, detects HTTPS->HTTP downgrades and
  cross-organization certificate swaps, runs dual-profile User-Agent anti-cloaking
  probes (`curl` vs Firefox), inspects fetched payloads inside the Phase-2 confined
  worker (or direct static analyzer), recursively expands secondary download URLs up
  to `max_depth=3` with cycle protection, and fuses a non-compensatory holistic
  rating + hash-pinned safe command + plain-English stage-by-stage disclosure.
"""

from __future__ import annotations

from collections import deque
import hashlib
from pathlib import Path
import re
import time
from typing import Any
import urllib.parse
import zlib

import hearthshell_binary_explain as hs_bin
import hearthshell_cert as hs_cert
import hearthshell_lex as hs_lex
import hearthshell_provenance as hs_prov
import hearthshell_rating as hs_rating
import hearthshell_url_policy as hs_url_policy

MAX_REDIRECT_HOPS = 5
MAX_SCRIPT_BYTES = hs_prov.MAX_SCRIPT_FETCH_BYTES
MAX_BINARY_BYTES = hs_prov.MAX_BINARY_FETCH_BYTES
DEFAULT_TIMEOUT_S = 10.0
CURL_UA = "curl/8.5.0"
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
_URL_FALLBACK_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>`|;&()]{4,240}", re.IGNORECASE)
_BINARY_MAGICS = (
    b"\x7fELF",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"!<arch>\n",
)


def _safe(text: str, max_len: int = 180) -> str:
    if not text:
        return ""
    s = str(text)[: max_len * 2]
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    return rendered[:max_len] + ("..." if len(rendered) > max_len else "")


def _is_binary_payload(raw_bytes: bytes) -> bool:
    if raw_bytes.startswith(_BINARY_MAGICS):
        return True
    return len(raw_bytes) >= 265 and raw_bytes[257:262] == b"ustar"


def _is_text_content_type(content_type: str) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if not ct:
        return False
    if ct.startswith("text/"):
        return True
    return any(
        tok in ct
        for tok in ("shellscript", "x-sh", "javascript", "json", "xml", "powershell", "python", "x-script")
    )


def _read_http_chunk(resp: Any, deadline: float, size: int = 65536) -> bytes | None:
    rem = deadline - time.monotonic()
    if rem <= 0:
        return None
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        try:
            sock.settimeout(max(0.05, rem))
        except OSError:
            pass
    reader = getattr(resp, "read1", None)
    return reader(size) if callable(reader) else resp.read(size)


def _read_bounded_http_body(
    resp: Any,
    *,
    status: int,
    content_type: str,
    content_encoding: str,
    max_bytes: int,
    timeout_s: float,
) -> dict[str, Any]:
    """Incrementally read an HTTP response with hard streaming byte & gzip-bomb caps."""
    script_cap = min(max_bytes, MAX_SCRIPT_BYTES)
    is_text_ct = _is_text_content_type(content_type)
    effective_cap = script_cap if is_text_ct else max_bytes
    enc = (content_encoding or "").strip().lower()

    # Fail fast on declared Content-Length exceeding cap before reading body.
    cl_raw = str(resp.getheader("Content-Length", "") or "").strip()
    if cl_raw.isdigit() and int(cl_raw) > effective_cap:
        return {
            "ok": False,
            "status": status,
            "stream_capped": True,
            "error": f"Remote artifact exceeded cap ({effective_cap} bytes; Content-Length={cl_raw}).",
        }

    buf = bytearray()
    h = hashlib.sha256()
    deadline = time.monotonic() + timeout_s
    first_chunk = True

    # Hostile or unexpected Content-Encoding: gzip/deflate (we requested identity).
    # Decompress incrementally with hard memory + expansion-ratio bounds.
    if enc in ("gzip", "x-gzip", "deflate"):
        wbits = (zlib.MAX_WBITS | 32) if "gzip" in enc else zlib.MAX_WBITS
        decomp = zlib.decompressobj(wbits)
        comp_total = 0
        try:
            while True:
                chunk = _read_http_chunk(resp, deadline, 65536)
                if chunk is None:
                    return {"ok": False, "status": status, "error": "Remote fetch timed out."}
                if not chunk:
                    break
                comp_total += len(chunk)
                if comp_total > effective_cap:
                    return {
                        "ok": False,
                        "status": status,
                        "stream_capped": True,
                        "error": f"Remote compressed stream exceeded cap ({effective_cap} bytes).",
                    }
                remaining = script_cap - len(buf) + 1
                piece = decomp.decompress(chunk, max(1, remaining))
                if piece:
                    buf.extend(piece)
                    h.update(piece)
                if (
                    len(buf) > script_cap
                    or bool(decomp.unconsumed_tail)
                    or (len(buf) > 256 * 1024 and len(buf) / max(1, comp_total) > 20.0)
                ):
                    return {
                        "ok": False,
                        "status": status,
                        "stream_capped": True,
                        "decompression_bomb": True,
                        "error": (
                            f"Hostile Content-Encoding: {enc} decompression bomb detected "
                            f"(exceeded cap {script_cap} bytes or safe expansion ratio)."
                        ),
                    }
            tail = decomp.flush(max(1, script_cap - len(buf) + 1))
            if tail:
                buf.extend(tail)
                h.update(tail)
            if len(buf) > script_cap or (len(buf) > 256 * 1024 and len(buf) / max(1, comp_total) > 20.0):
                return {
                    "ok": False,
                    "status": status,
                    "stream_capped": True,
                    "decompression_bomb": True,
                    "error": (
                        f"Hostile Content-Encoding: {enc} decompression bomb detected "
                        f"(exceeded cap {script_cap} bytes or safe expansion ratio)."
                    ),
                }
        except zlib.error as exc:
            return {
                "ok": False,
                "status": status,
                "decompression_bomb": True,
                "error": f"Corrupt or hostile Content-Encoding: {enc} stream ({exc}).",
            }
        return {
            "ok": True,
            "status": status,
            "content_type": content_type[:120],
            "size_bytes": len(buf),
            "sha256": h.hexdigest(),
            "data": bytes(buf),
            "stream_capped": False,
            "decompression_bomb": False,
        }

    while True:
        chunk = _read_http_chunk(resp, deadline, 65536)
        if chunk is None:
            return {"ok": False, "status": status, "error": "Remote fetch timed out."}
        if not chunk:
            break
        if first_chunk:
            first_chunk = False
            if not is_text_ct and not _is_binary_payload(chunk):
                effective_cap = min(effective_cap, script_cap)
        if len(buf) + len(chunk) > effective_cap:
            return {
                "ok": False,
                "status": status,
                "stream_capped": True,
                "error": f"Remote artifact exceeded cap ({effective_cap} bytes; oversized stream aborted).",
            }
        buf.extend(chunk)
        h.update(chunk)

    return {
        "ok": True,
        "status": status,
        "content_type": content_type[:120],
        "size_bytes": len(buf),
        "sha256": h.hexdigest(),
        "data": bytes(buf),
        "stream_capped": False,
        "decompression_bomb": False,
    }


def _analyze_script_static(
    raw_bytes: bytes,
    *,
    script_analyzer: Any | None = None,
    broker: Any | None = None,
    is_stage0: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Run Pillar C script analysis via confined worker when available (never executes code)."""
    if broker is not None:
        if is_stage0:
            text = raw_bytes.decode("utf-8", errors="replace")
            return broker.inspect(text, compact=False), True
        return broker.inspect_script(raw_bytes), True
    if script_analyzer is not None:
        return script_analyzer(raw_bytes), True
    import hearthshell_translate as hs_translate
    return hs_translate.analyze_pillar_c(raw_bytes, serialize_ast=False), False


def _extract_download_urls(
    report: dict[str, Any],
    raw_text: str | None,
    *,
    parent_url: str | None = None,
    limit: int = 8,
    allow_raw_regex: bool = True,
) -> list[str]:
    """Extract remote download/exec URLs while skipping upload-only exfil endpoints."""
    exfil_only: set[str] = set()
    dl_or_exec: set[str] = set()
    for eff in report.get("effects") or ():
        if not isinstance(eff, dict):
            continue
        etype = str(eff.get("effect_type", ""))
        for tgt in eff.get("targets") or ():
            s = str(tgt).strip().rstrip(".,);'\"")
            if not s.startswith(("http://", "https://", "ftp://")):
                continue
            if etype == "NETWORK_EXFIL_UPLOAD":
                exfil_only.add(s)
            elif etype in ("NETWORK_DOWNLOAD", "REMOTE_CODE_EXEC_PIPE", "PACKAGE_OR_REPO_CHANGE"):
                dl_or_exec.add(s)
    exfil_only -= dl_or_exec

    out: list[str] = []
    seen: set[str] = set()

    def _push(candidate: str) -> None:
        u = str(candidate).strip().rstrip(".,);'\"")
        if not u or u == parent_url or u in seen or u in exfil_only or "$" in u:
            return
        if not u.lower().startswith(("http://", "https://", "ftp://")):
            return
        seen.add(u)
        out.append(u)

    for u in sorted(dl_or_exec):
        _push(u)
        if len(out) >= limit:
            return out
    for u in (report.get("extracted_iocs") or {}).get("urls") or ():
        _push(str(u))
        if len(out) >= limit:
            return out
    if allow_raw_regex and raw_text:
        for m in _URL_FALLBACK_RE.finditer(raw_text):
            _push(m.group(0))
            if len(out) >= limit:
                break
    return out


def _resolve_loopback_cert(
    url: str,
    *,
    timeout_s: float,
    _allow_loopback_test: bool,
    _ca_bundle: str | None,
    _sni_override: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Inspect URL TLS cert; in loopback test mode allow IP-SAN match when CN differs from default SNI."""
    parsed = hs_url_policy.safe_urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".") if parsed is not None else ""
    cert = hs_cert.inspect_url_tls(
        url,
        timeout_s=timeout_s,
        _allow_loopback_test=_allow_loopback_test,
        _ca_bundle=_ca_bundle,
        _sni_override=_sni_override,
    )
    effective_sni = _sni_override if (_allow_loopback_test and _sni_override) else host
    if (
        _allow_loopback_test
        and _sni_override
        and host in ("127.0.0.1", "::1")
        and cert.get("status") == "hostname_mismatch"
        and host in (cert.get("san_ip") or ())
        and str((cert.get("subject") or {}).get("CN") or "") not in ("", _sni_override)
    ):
        cert_ip = hs_cert.inspect_url_tls(
            url,
            timeout_s=timeout_s,
            _allow_loopback_test=True,
            _ca_bundle=_ca_bundle,
            _sni_override=None,
        )
        if cert_ip.get("verified"):
            return cert_ip, host
    return cert, effective_sni


def _single_verified_https_get(
    url: str,
    *,
    user_agent: str,
    max_bytes: int,
    timeout_s: float,
    _allow_loopback_test: bool,
    _ca_bundle: str | None,
    effective_sni: str | None,
) -> dict[str, Any]:
    """Perform one verified TLS >= 1.2 HTTP GET without following redirects automatically."""
    import http.client
    import socket
    import ssl

    ok_ssrf, ssrf_err, ips = hs_cert.validate_tls_target(
        url, resolve_dns=True, _allow_loopback_test=_allow_loopback_test
    )
    if not ok_ssrf:
        return {"ok": False, "status": 0, "error": ssrf_err}

    parsed = hs_url_policy.safe_urlsplit(url)
    if parsed is None:
        return {"ok": False, "status": 0, "error": "Malformed URL."}
    host = (parsed.hostname or "").lower().rstrip(".")
    port = hs_url_policy.safe_url_port(parsed) or 443
    req_path = parsed.path or "/"
    if parsed.query:
        req_path += "?" + parsed.query

    cafile = _ca_bundle if (_allow_loopback_test and _ca_bundle) else None
    sni = effective_sni or host
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ips[0], port), timeout=min(timeout_s, 5.0))
        raw_sock.settimeout(timeout_s)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni)
        conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
        conn.sock = tls_sock
        conn.request(
            "GET",
            req_path,
            headers={
                "Host": f"{host}:{port}" if port not in (80, 443) else host,
                "User-Agent": user_agent,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status = int(resp.status)
        location = resp.getheader("Location")
        content_type = str(resp.getheader("Content-Type", ""))
        content_encoding = str(resp.getheader("Content-Encoding", ""))
        if status in (301, 302, 303, 307, 308) and location:
            conn.close()
            return {"ok": True, "status": status, "location": urllib.parse.urljoin(url, location), "data": b""}
        body_res = _read_bounded_http_body(
            resp,
            status=status,
            content_type=content_type,
            content_encoding=content_encoding,
            max_bytes=max_bytes,
            timeout_s=timeout_s,
        )
        conn.close()
        if not body_res.get("ok"):
            return body_res
        if status != 200:
            return {"ok": False, "status": status, "error": f"HTTP {status} from `{_safe(host, 80)}`."}
        return body_res
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        try:
            if tls_sock is not None:
                tls_sock.close()
            elif raw_sock is not None:
                raw_sock.close()
        except OSError:
            pass
        return {"ok": False, "status": 0, "error": f"TLS/HTTP fetch failed: {type(exc).__name__}: {exc}"}


def _fetch_browser_ua_probe(
    start_url: str,
    *,
    timeout_s: float,
    _allow_loopback_test: bool,
    _ca_bundle: str | None,
    _sni_override: str | None,
) -> dict[str, Any]:
    """Run the secondary browser-UA GET following verified HTTPS redirects for anti-cloaking."""
    current = start_url
    for hop_idx in range(MAX_REDIRECT_HOPS + 1):
        parsed = hs_url_policy.safe_urlsplit(current)
        if parsed is None or parsed.scheme.lower() != "https":
            return {"ok": False, "error": "Downgraded during browser-UA probe."}
        hop_sni_in = _sni_override if hop_idx == 0 else None
        cert, eff_sni = _resolve_loopback_cert(
            current,
            timeout_s=timeout_s,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            _sni_override=hop_sni_in,
        )
        if not cert.get("verified"):
            return {"ok": False, "error": f"TLS unverified on browser probe ({cert.get('status')})."}
        res = _single_verified_https_get(
            current,
            user_agent=BROWSER_UA,
            max_bytes=MAX_SCRIPT_BYTES,
            timeout_s=timeout_s,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            effective_sni=eff_sni,
        )
        if not res.get("ok"):
            return res
        if res.get("location"):
            current = str(res["location"])
            continue
        return res
    return {"ok": False, "error": "Exceeded redirect cap on browser-UA probe."}


def _build_downgrade_cert(
    start_url: str,
    prev_url: str,
    cur_url: str,
    cur_scheme: str,
    hop_certs: list[dict[str, Any]],
) -> dict[str, Any]:
    parsed = hs_url_policy.safe_urlsplit(cur_url)
    empty_dn = {"CN": "", "O": "", "OU": "", "C": "", "raw": ""}
    red_start = hs_url_policy.redact_url_for_display(start_url)
    red_prev = hs_url_policy.redact_url_for_display(prev_url)
    red_cur = hs_url_policy.redact_url_for_display(cur_url)
    dg_cert: dict[str, Any] = {
        "schema_version": "hearthshell.cert.v1",
        "url": _safe(red_start, 200),
        "host": _safe(parsed.hostname or "", 120) if parsed is not None else "",
        "port": hs_url_policy.safe_url_port(parsed) or 80,
        "scheme": cur_scheme,
        "verified": False,
        "status": "https_to_http_downgrade",
        "cert_tier": "C0",
        "cert_grade": "F",
        "subject": hop_certs[0]["subject"] if hop_certs else dict(empty_dn),
        "issuer": hop_certs[0]["issuer"] if hop_certs else dict(empty_dn),
        "downgraded_from": _safe(red_prev, 200),
        "downgraded_to": _safe(red_cur, 200),
        "tls_version": "",
        "findings": [
            f"CRITICAL: HTTPS (`{_safe(red_prev, 120)}`) redirected to unencrypted plaintext `{cur_scheme.upper()}` (`{_safe(red_cur, 120)}`)!"
        ],
        "error": "HTTPS-to-HTTP redirect downgrade detected",
    }
    dg_cert["plain_english_summary"] = hs_cert.format_cert_summary(dg_cert)
    return dg_cert


def _synthesize_primary_cert(
    start_url: str,
    hop_certs: list[dict[str, Any]],
    *,
    downgrade_detected: bool,
    cross_org_redirect: bool,
    cross_org_pair: tuple[str, str] | None,
    cloaking: dict[str, Any],
    _allow_loopback_test: bool,
) -> dict[str, Any]:
    if downgrade_detected and hop_certs:
        return dict(hop_certs[-1])
    if not hop_certs:
        return hs_cert.inspect_url_tls(start_url, _allow_loopback_test=_allow_loopback_test)
    primary = dict(hop_certs[0])
    if cloaking.get("cloaked"):
        primary["status"] = "cloaking_detected"
        primary["cert_tier"] = "C0"
        primary["cert_grade"] = "F"
        primary["cloaking_detected"] = True
        primary["findings"] = list(primary.get("findings") or []) + [
            str(cloaking.get("reason", "Server-side User-Agent cloaking detected!"))
        ]
        primary["plain_english_summary"] = hs_cert.format_cert_summary(primary)
    elif cross_org_redirect and cross_org_pair is not None:
        org_a, org_b = cross_org_pair
        primary["status"] = "cross_org_redirect"
        primary["cert_tier"] = "C1"
        primary["cert_grade"] = "C"
        primary["cross_org_redirect"] = True
        primary["cross_org_from"] = org_a
        primary["cross_org_to"] = org_b
        primary["findings"] = list(primary.get("findings") or []) + [
            f"Redirected across distinct certificate organizations: `{org_a}` -> `{org_b}`."
        ]
        primary["plain_english_summary"] = hs_cert.format_cert_summary(primary)
    return primary


def _fetch_and_audit_hop_chain(
    start_url: str,
    *,
    timeout_s: float,
    _allow_loopback_test: bool,
    _ca_bundle: str | None,
    _sni_override: str | None,
) -> dict[str, Any]:
    """Audit TLS certs across every redirect hop, detect downgrade/cross-org/cloaking, and fetch body."""
    current = start_url
    prev_scheme = ""
    prev_url = ""
    redirect_chain: list[str] = [start_url]
    hop_certs: list[dict[str, Any]] = []
    orgs_seen: list[tuple[str, str]] = []
    downgrade_detected = False
    cross_org_redirect = False
    cross_org_pair: tuple[str, str] | None = None
    final_body: bytes | None = None
    final_sha = ""
    fetch_error = ""
    stream_capped = False
    decompression_bomb = False

    for hop_idx in range(MAX_REDIRECT_HOPS + 1):
        _cp = hs_url_policy.safe_urlsplit(current)
        cur_scheme = (_cp.scheme or "").lower() if _cp is not None else ""
        if prev_scheme == "https" and cur_scheme in ("http", "ftp", "tftp"):
            downgrade_detected = True
            hop_certs.append(_build_downgrade_cert(start_url, prev_url, current, cur_scheme, hop_certs))
            fetch_error = "Refused payload after HTTPS-to-HTTP downgrade redirect."
            break

        cert, eff_sni = _resolve_loopback_cert(
            current,
            timeout_s=timeout_s,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            _sni_override=_sni_override if hop_idx == 0 else None,
        )
        hop_certs.append(cert)

        org = str((cert.get("subject") or {}).get("O") or "").strip()
        if cert.get("verified") and org:
            if orgs_seen and orgs_seen[0][0].lower() != org.lower():
                cross_org_redirect = True
                cross_org_pair = (orgs_seen[0][0], org)
            orgs_seen.append((org, current))

        if not cert.get("verified"):
            fetch_error = f"Refused unverified TLS download ({cert.get('status', 'invalid')})."
            break

        resp = _single_verified_https_get(
            current,
            user_agent=CURL_UA,
            max_bytes=MAX_BINARY_BYTES,
            timeout_s=timeout_s,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            effective_sni=eff_sni,
        )
        if not resp.get("ok"):
            fetch_error = str(resp.get("error") or "Download failed")
            stream_capped = bool(resp.get("stream_capped"))
            decompression_bomb = bool(resp.get("decompression_bomb"))
            break
        if resp.get("location"):
            prev_scheme, prev_url, current = cur_scheme, current, str(resp["location"])
            redirect_chain.append(current)
            continue
        final_body, final_sha = resp["data"], str(resp["sha256"])
        break
    else:
        fetch_error = f"Exceeded maximum redirect hops ({MAX_REDIRECT_HOPS})."

    cloaking: dict[str, Any] = {"cloaked": False, "probe_incomplete": False}
    if final_body is not None and not downgrade_detected and len(final_body) <= MAX_SCRIPT_BYTES:
        browser_res = _fetch_browser_ua_probe(
            start_url,
            timeout_s=timeout_s,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            _sni_override=_sni_override,
        )
        if browser_res.get("ok"):
            cloaking = hs_prov.detect_server_cloaking(final_body, browser_res["data"])
            cloaking["probe_incomplete"] = False
        else:
            cloaking["probe_incomplete"] = True
            cloaking["probe_error"] = _safe(str(browser_res.get("error", "browser probe failed")), 140)

    primary_cert = _synthesize_primary_cert(
        start_url,
        hop_certs,
        downgrade_detected=downgrade_detected,
        cross_org_redirect=cross_org_redirect,
        cross_org_pair=cross_org_pair,
        cloaking=cloaking,
        _allow_loopback_test=_allow_loopback_test,
    )
    return {
        "ok": final_body is not None and not downgrade_detected,
        "start_url": start_url,
        "final_url": current,
        "redirect_chain": redirect_chain,
        "primary_cert": primary_cert,
        "hop_certs": hop_certs,
        "downgrade_detected": downgrade_detected,
        "cross_org_redirect": cross_org_redirect,
        "cross_org_pair": cross_org_pair,
        "cloaking": cloaking,
        "data": final_body,
        "sha256": final_sha,
        "stream_capped": stream_capped,
        "decompression_bomb": decompression_bomb,
        "error": fetch_error,
    }


def _inspect_stage_payload(
    raw_bytes: bytes,
    final_url: str,
    *,
    script_analyzer: Any | None,
    binary_analyzer: Any | None,
    broker: Any | None,
) -> dict[str, Any]:
    """Statically inspect fetched script or binary bytes (strictly never executing them)."""
    _fp = hs_url_policy.safe_urlsplit(final_url)
    fname = Path(_fp.path if _fp is not None else "").name or "remote_payload"
    if _is_binary_payload(raw_bytes):
        if broker is not None:
            brep = broker.inspect_binary(raw_bytes, filename=fname)
            confined = True
        elif binary_analyzer is not None:
            brep = binary_analyzer(raw_bytes, fname)
            confined = True
        else:
            brep = hs_bin.explain_binary_bytes(raw_bytes, filename=fname)
            confined = False
        pl = int(brep.get("payload_level", 1))
        return {
            "artifact_kind": "binary_or_archive",
            "filename": _safe(fname, 80),
            "confined_parser": confined,
            "limited": bool(brep.get("limited")),
            "tier": f"T{min(4, max(0, pl))}",
            "tier_num": min(4, max(0, pl)),
            "payload_level": pl,
            "tldr": str(brep.get("summary") or f"Inspected binary `{_safe(fname, 60)}`."),
            "steps": [str(x) for x in (brep.get("plain_english") or [])[:8]],
            "non_pipe_threats": [str(brep.get("summary") or "Suspicious binary")] if pl >= 3 else [],
            "pipe_urls": [],
            "secondary_urls": [],
            "binary_analysis": brep,
            "script_analysis": None,
        }

    srep, confined = _analyze_script_static(
        raw_bytes, script_analyzer=script_analyzer, broker=broker, is_stage0=False
    )
    s_hr = srep.get("hearthroom") if isinstance(srep.get("hearthroom"), dict) else {}
    s_tldr = str(s_hr.get("tldr") or srep.get("headline") or "").strip()
    s_tier_num = int(srep.get("tier_num", 0))
    non_pipe_threats: list[str] = []
    pipe_urls: list[str] = []
    for eff in srep.get("effects") or ():
        if not isinstance(eff, dict):
            continue
        etype = str(eff.get("effect_type", ""))
        if etype == "REMOTE_CODE_EXEC_PIPE":
            for tgt in eff.get("targets") or ():
                if str(tgt).startswith(("http://", "https://", "ftp://")):
                    pipe_urls.append(str(tgt).rstrip(".,);'\""))
        elif eff.get("is_threat"):
            non_pipe_threats.append(str(eff.get("summary") or etype))
    raw_text = None if confined else raw_bytes.decode("utf-8", errors="replace")
    sec_urls = _extract_download_urls(srep, raw_text, parent_url=final_url, allow_raw_regex=not confined)
    return {
        "artifact_kind": "script_or_text",
        "filename": _safe(fname, 80),
        "confined_parser": confined,
        "limited": bool(srep.get("limited") or srep.get("truncated_over_256kib")),
        "tier": str(srep.get("tier", "T0")),
        "tier_num": s_tier_num,
        "payload_level": min(4, max(0, s_tier_num)),
        "tldr": s_tldr,
        "steps": [str(x) for x in (srep.get("plain_english_steps") or [])[:10]],
        "non_pipe_threats": non_pipe_threats,
        "pipe_urls": pipe_urls,
        "secondary_urls": sec_urls,
        "script_analysis": {
            "tier": str(srep.get("tier", "T0")),
            "tier_num": s_tier_num,
            "tldr": s_tldr,
            "steps": [str(x) for x in (srep.get("plain_english_steps") or [])[:10]],
            "urls": list((srep.get("extracted_iocs") or {}).get("urls") or [])[:12],
            "confined_worker_pid": srep.get("confined_worker_pid"),
        },
        "binary_analysis": None,
    }


_CERT_STATUS_PRIORITY = {
    "https_to_http_downgrade": 0,
    "cloaking_detected": 1,
    "self_signed": 2,
    "expired": 3,
    "hostname_mismatch": 4,
    "untrusted_ca": 5,
    "plaintext_http": 6,
    "weak_key": 7,
    "weak_signature": 8,
    "cross_org_redirect": 9,
    "ssrf_blocked": 10,
    "connection_error": 11,
    "valid": 99,
}


def _summarize_cert_and_stages(
    stage0_report: dict[str, Any],
    certificates: list[dict[str, Any]],
    chain_stages: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize worst certificate status and resolved vs threatening remote stages."""
    any_cert_failed = any(not bool(c.get("verified", False)) for c in certificates)
    worst_status = "valid" if certificates else ""
    worst_grade = "A" if certificates else ""
    for c in certificates:
        st = str(c.get("status", "connection_error")).lower()
        if _CERT_STATUS_PRIORITY.get(st, 50) < _CERT_STATUS_PRIORITY.get(worst_status, 99):
            worst_status = st
            worst_grade = str(c.get("cert_grade", "F"))

    fetched_urls = {str(st.get("url", "")) for st in chain_stages if st.get("fetched")}
    any_non_pipe_threat = False
    any_unresolved_pipe = False
    any_limited = bool(stage0_report.get("limited") or stage0_report.get("truncated_over_256kib"))
    any_cloak_incomplete = False
    max_clean_stage_tier = 0
    max_payload_level = -1

    for st in chain_stages:
        if st.get("stage_depth", 0) == 0:
            continue
        any_limited |= bool(st.get("limited"))
        any_cloak_incomplete |= bool((st.get("cloaking") or {}).get("probe_incomplete"))
        if not st.get("fetched"):
            any_unresolved_pipe = True
            if st.get("decompression_bomb"):
                any_non_pipe_threat = True
                max_payload_level = 4
            continue
        if st.get("non_pipe_threats"):
            any_non_pipe_threat = True
            max_payload_level = 4
            continue
        p_urls = st.get("pipe_urls") or []
        if any(pu not in fetched_urls for pu in p_urls):
            any_unresolved_pipe = True
            max_payload_level = max(max_payload_level, 3)
        else:
            s_lvl = 1 if (st.get("tier_num", 0) >= 1 or p_urls) else 0
            max_payload_level = max(max_payload_level, s_lvl)
            max_clean_stage_tier = max(
                max_clean_stage_tier, min(2, max(1 if p_urls else 0, int(st.get("tier_num", 0))))
            )

    return {
        "any_cert_failed": any_cert_failed,
        "worst_status": worst_status,
        "worst_grade": worst_grade,
        "any_non_pipe_threat": any_non_pipe_threat,
        "any_unresolved_pipe": any_unresolved_pipe,
        "any_limited": any_limited,
        "any_cloak_incomplete": any_cloak_incomplete,
        "max_clean_stage_tier": max_clean_stage_tier,
        "max_payload_level": max_payload_level,
    }


def _fuse_chain_rating(
    *,
    stage0_report: dict[str, Any],
    offline_posture: dict[str, Any],
    certificates: list[dict[str, Any]],
    chain_stages: list[dict[str, Any]],
    cloaking_detected: bool,
    downgrade_detected: bool,
    cross_org_redirect: bool,
    pinned_commands: list[str],
    _allow_loopback_test: bool,
) -> dict[str, Any]:
    """Compute holistic non-compensatory rating across Stage 0, all hops, and all certs."""
    effect_types = list(stage0_report.get("effect_types") or [])
    stage0_has_rce = "REMOTE_CODE_EXEC_PIPE" in effect_types
    stage0_tier = int(stage0_report.get("tier_num", 0))
    stage0_uses_admin = bool((stage0_report.get("system_changes") or {}).get("uses_admin_privileges"))
    s = _summarize_cert_and_stages(stage0_report, certificates, chain_stages)

    prov_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5, "N/A": 9}
    url_provs = [u for u in (stage0_report.get("url_provenance") or []) if isinstance(u, dict)]
    chosen_prov = min((str(u.get("tier", "P1")) for u in url_provs), key=lambda t: prov_order.get(t, 1)) if url_provs else "N/A"
    if (
        _allow_loopback_test
        and certificates
        and not s["any_cert_failed"]
        and not downgrade_detected
        and not cloaking_detected
        and not cross_org_redirect
    ):
        chosen_prov = "P2"
    if downgrade_detected or cloaking_detected or s["any_cert_failed"]:
        chosen_prov = "P0"

    tls_weakened = bool(
        offline_posture.get("tls_disabled")
        or offline_posture.get("rogue_ca")
        or offline_posture.get("weak_tls_protocol")
        or offline_posture.get("ssh_host_key_disabled")
    )
    integrity_level = int(((stage0_report.get("rating") or {}).get("axes") or {}).get("integrity", {}).get("level", 0))
    if cloaking_detected:
        integrity_level = 4
    elif pinned_commands and not s["any_cert_failed"] and not downgrade_detected and not cross_org_redirect:
        integrity_level = 0
    elif certificates:
        integrity_level = max(integrity_level, 2 if stage0_has_rce else 1)

    coverage = "LIMITED" if s["any_limited"] else ("PARTIAL" if s["any_cloak_incomplete"] else "HIGH")
    base_tier = stage0_tier
    if (
        not stage0_has_rce
        and certificates
        and not s["any_cert_failed"]
        and not downgrade_detected
        and not cloaking_detected
        and not cross_org_redirect
        and not s["any_non_pipe_threat"]
        and not s["any_unresolved_pipe"]
        and not tls_weakened
    ):
        base_tier = max(1, s["max_clean_stage_tier"])
    elif s["any_non_pipe_threat"]:
        base_tier = 4
    elif s["any_unresolved_pipe"]:
        base_tier = max(base_tier, 3)

    intent_level = max(base_tier, 2 if stage0_uses_admin else 0)
    if (
        stage0_has_rce
        and bool(pinned_commands)
        and not s["any_cert_failed"]
        and not s["any_non_pipe_threat"]
        and not s["any_unresolved_pipe"]
        and not s["any_cloak_incomplete"]
        and chosen_prov in ("P2", "P3", "P4", "P5")
        and s["max_payload_level"] in (0, 1)
    ):
        intent_level = 2

    return hs_rating.compute_holistic_rating(
        hs_rating.RatingInputs(
            base_tier_num=base_tier,
            intent_level=intent_level,
            provenance_tier=chosen_prov,
            payload_level=s["max_payload_level"],
            integrity_level=integrity_level,
            coverage=coverage,
            has_remote_exec=stage0_has_rce,
            is_hash_pinned=bool(pinned_commands),
            cert_status=s["worst_status"],
            cert_grade=s["worst_grade"],
            tls_weakened=tls_weakened,
            cross_org_redirect=cross_org_redirect,
            downgrade_detected=downgrade_detected,
        )
    )


def _build_offline_chain_result(
    stage0_report: dict[str, Any],
    stage0_entry: dict[str, Any],
    stage0_urls: list[str],
    offline_posture: dict[str, Any],
) -> dict[str, Any]:
    """Return fail-closed zero-network Stage-0 result when `allow_network=False`."""
    rating0 = stage0_report.get("rating") or {}
    return {
        "schema_version": "hearthshell.chain_expand.v1",
        "allow_network": False,
        "expanded": False,
        "expansion_available": bool(stage0_urls),
        "remote_urls": stage0_urls,
        "prompt_hint": (
            "Remote URL(s) detected. Opt in to inspect TLS certificates and expand remote scripts safely without running them."
            if stage0_urls
            else ""
        ),
        "tls_posture_offline": offline_posture,
        "certificates": [],
        "chain_stages": [stage0_entry],
        "expanded_hops": 0,
        "cloaking_detected": False,
        "downgrade_detected": False,
        "cross_org_redirect": False,
        "pinned_commands": [],
        "disclosure_steps": [str(s) for s in (stage0_report.get("plain_english_steps") or [])[:12]],
        "disclosure_badges": {},
        "tier": str(stage0_report.get("tier", "T0")),
        "tier_num": int(stage0_report.get("tier_num", 0)),
        "grade": str(rating0.get("grade", "?")),
        "verdict": str(stage0_report.get("verdict", "SAFE")),
        "rating": rating0,
    }


def _record_hop_disclosure(
    url: str,
    depth: int,
    hop_res: dict[str, Any],
    disclosure_steps: list[str],
    disclosure_badges: dict[str, tuple[str, str]],
) -> tuple[bool, bool, bool]:
    """Append plain-English certificate and anti-cloaking disclosure rows for one hop."""
    pcert = hop_res["primary_cert"]
    dg = bool(hop_res["downgrade_detected"])
    co = bool(hop_res["cross_org_redirect"])
    cl = bool((hop_res.get("cloaking") or {}).get("cloaked"))

    if dg:
        msg = (
            f"Stage {depth} HTTPS->HTTP downgrade detected: "
            f"`{_safe(hs_url_policy.redact_url_for_display(url), 100)}` redirected to plaintext "
            f"`{_safe(hs_url_policy.redact_url_for_display(hop_res['final_url']), 100)}`."
        )
        disclosure_steps.append(msg)
        disclosure_badges[msg] = ("CERT ALERT", "danger")
    elif co and hop_res["cross_org_pair"]:
        org_a, org_b = hop_res["cross_org_pair"]
        msg = f"Stage {depth} redirected across distinct certificate organizations: `{org_a}` -> `{org_b}`."
        disclosure_steps.append(msg)
        disclosure_badges[msg] = ("CERT ALERT", "danger")
    elif not pcert.get("verified"):
        msg = f"Stage {depth} TLS certificate rejected ({pcert.get('status', 'invalid')}): {pcert.get('plain_english_summary', '')}"
        disclosure_steps.append(msg)
        disclosure_badges[msg] = ("CERT ALERT", "danger")
    else:
        msg = f"Stage {depth} TLS verified: {pcert.get('plain_english_summary', '')}"
        disclosure_steps.append(msg)
        disclosure_badges[msg] = ("CERT OK", "safe")

    if cl:
        cmsg = str((hop_res.get("cloaking") or {}).get("reason") or "SERVER CLOAKING DETECTED: curl vs browser UA returned different payloads!")
        disclosure_steps.append(cmsg)
        disclosure_badges[cmsg] = ("CLOAKED", "danger")
    return dg, co, cl


def _maybe_pin_chain_artifact(
    *,
    pin_stage: bool,
    stage_dir: Path | None,
    stage_raw_payloads: list[tuple[str, bytes, str]],
    certificates: list[dict[str, Any]],
    chain_stages: list[dict[str, Any]],
    cloaking_detected: bool,
    downgrade_detected: bool,
    cross_org_redirect: bool,
    disclosure_steps: list[str],
) -> list[str]:
    if (
        not pin_stage
        or not stage_raw_payloads
        or cloaking_detected
        or downgrade_detected
        or cross_org_redirect
        or not all(bool(c.get("verified")) for c in certificates)
        or any(st.get("non_pipe_threats") for st in chain_stages if st.get("stage_depth", 0) > 0)
    ):
        return []
    staged = hs_prov.stage_verified_artifact(stage_raw_payloads[0][1], stage_dir=stage_dir)
    cmd = hs_prov.build_pinned_command(staged["path"], staged["sha256"], runner="bash")
    disclosure_steps.append(
        f"Staged hash-pinned local copy at `{_safe(staged['path'], 120)}` (SHA-256 `{staged['sha256'][:16]}...`)."
    )
    return [cmd]


def expand_command_chain(
    command_text: str,
    *,
    allow_network: bool = False,
    max_depth: int = 3,
    max_urls: int = 8,
    pin_stage: bool = False,
    stage_dir: Path | None = None,
    script_analyzer: Any | None = None,
    binary_analyzer: Any | None = None,
    broker: Any | None = None,
    _allow_loopback_test: bool = False,
    _ca_bundle: str | None = None,
    _sni_override: str | None = None,
) -> dict[str, Any]:
    """Inspect Stage 0 and optionally audit TLS certificates & recursively expand remote scripts."""
    cmd_str = str(command_text or "")
    stage0_report, stage0_confined = _analyze_script_static(
        cmd_str.encode("utf-8", errors="replace"),
        script_analyzer=script_analyzer,
        broker=broker,
        is_stage0=True,
    )
    offline_posture = stage0_report.get("tls_assessment") or hs_cert.analyze_command_tls_posture(
        cmd_str, urls=list((stage0_report.get("extracted_iocs") or {}).get("urls") or ())
    )
    bound_depth = max(1, min(int(max_depth), 4))
    bound_urls = max(1, min(int(max_urls), 16))
    stage0_urls = _extract_download_urls(stage0_report, cmd_str, limit=bound_urls, allow_raw_regex=True)
    display_stage0_urls = [hs_url_policy.redact_url_for_display(u) for u in stage0_urls]
    stage0_entry: dict[str, Any] = {
        "stage_depth": 0,
        "url": None,
        "kind": "command",
        "tier": str(stage0_report.get("tier", "T0")),
        "tier_num": int(stage0_report.get("tier_num", 0)),
        "tldr": str(stage0_report.get("tldr") or stage0_report.get("headline") or ""),
        "urls": display_stage0_urls,
        "confined_parser": stage0_confined,
    }
    if not allow_network:
        return _build_offline_chain_result(stage0_report, stage0_entry, display_stage0_urls, offline_posture)

    queue: deque[tuple[str, int, str | None]] = deque((u, 1, None) for u in stage0_urls[:bound_urls])
    visited: set[str] = set()
    certificates: list[dict[str, Any]] = []
    chain_stages: list[dict[str, Any]] = [stage0_entry]
    disclosure_steps: list[str] = []
    disclosure_badges: dict[str, tuple[str, str]] = {}
    pinned_commands: list[str] = []
    stage_raw_payloads: list[tuple[str, bytes, str]] = []
    cloaking_detected = downgrade_detected = cross_org_redirect = False
    expanded_hops = 0

    while queue and len(visited) < bound_urls:
        url, depth, parent_url = queue.popleft()
        if url in visited or depth > bound_depth:
            continue
        visited.add(url)

        hop_res = _fetch_and_audit_hop_chain(
            url,
            timeout_s=DEFAULT_TIMEOUT_S,
            _allow_loopback_test=_allow_loopback_test,
            _ca_bundle=_ca_bundle,
            _sni_override=_sni_override if depth == 1 else None,
        )
        certificates.append(hop_res["primary_cert"])
        dg, co, cl = _record_hop_disclosure(url, depth, hop_res, disclosure_steps, disclosure_badges)
        downgrade_detected |= dg
        cross_org_redirect |= co
        cloaking_detected |= cl

        stage_node: dict[str, Any] = {
            "stage_depth": depth,
            "url": _safe(hs_url_policy.redact_url_for_display(url), 200),
            "final_url": _safe(hs_url_policy.redact_url_for_display(hop_res["final_url"]), 200),
            "parent_url": _safe(hs_url_policy.redact_url_for_display(parent_url), 200) if parent_url else None,
            "redirect_chain": [_safe(hs_url_policy.redact_url_for_display(u), 200) for u in hop_res["redirect_chain"]],
            "fetched": bool(hop_res["ok"]),
            "stream_capped": bool(hop_res.get("stream_capped")),
            "decompression_bomb": bool(hop_res.get("decompression_bomb")),
            "sha256": hop_res["sha256"] or None,
            "certificate": hop_res["primary_cert"],
            "cloaking": hop_res.get("cloaking") or {},
            "error": _safe(hop_res["error"], 180) if hop_res["error"] else "",
        }
        if not hop_res["ok"] and hop_res.get("error"):
            err_msg = f"Stage {depth} fetch aborted: {_safe(hop_res['error'], 160)}"
            disclosure_steps.append(err_msg)
            disclosure_badges[err_msg] = (
                "STREAM CAP" if hop_res.get("stream_capped") else "FETCH ALERT",
                "danger",
            )
        if hop_res["ok"] and hop_res["data"] is not None:
            expanded_hops += 1
            raw_payload: bytes = hop_res["data"]
            stage_raw_payloads.append((hop_res["final_url"], raw_payload, hop_res["sha256"]))
            insp = _inspect_stage_payload(
                raw_payload,
                hop_res["final_url"],
                script_analyzer=script_analyzer,
                binary_analyzer=binary_analyzer,
                broker=broker,
            )
            stage_node.update(insp)
            st_role = "danger" if (insp["non_pipe_threats"] or insp["tier_num"] >= 3) else ("caution" if insp["tier_num"] == 2 else "info")
            st_msg = f"Stage {depth} (`{insp['filename']}`, `{hop_res['sha256'][:12]}...`): {insp['tldr']}"
            disclosure_steps.append(st_msg)
            disclosure_badges[st_msg] = (f"STAGE {depth}", st_role)
            for nt in insp["non_pipe_threats"][:4]:
                nt_msg = f"Stage {depth} threat: {nt}"
                disclosure_steps.append(nt_msg)
                disclosure_badges[nt_msg] = ("REMOTE EXEC", "danger")
            if depth < bound_depth and insp["artifact_kind"] == "script_or_text":
                for sec_u in insp["secondary_urls"]:
                    if sec_u not in visited and len(visited) + len(queue) < bound_urls:
                        queue.append((sec_u, depth + 1, hop_res["final_url"]))
        chain_stages.append(stage_node)

    pinned_commands = _maybe_pin_chain_artifact(
        pin_stage=pin_stage,
        stage_dir=stage_dir,
        stage_raw_payloads=stage_raw_payloads,
        certificates=certificates,
        chain_stages=chain_stages,
        cloaking_detected=cloaking_detected,
        downgrade_detected=downgrade_detected,
        cross_org_redirect=cross_org_redirect,
        disclosure_steps=disclosure_steps,
    )

    final_rating = _fuse_chain_rating(
        stage0_report=stage0_report,
        offline_posture=offline_posture,
        certificates=certificates,
        chain_stages=chain_stages,
        cloaking_detected=cloaking_detected,
        downgrade_detected=downgrade_detected,
        cross_org_redirect=cross_org_redirect,
        pinned_commands=pinned_commands,
        _allow_loopback_test=_allow_loopback_test,
    )
    return {
        "schema_version": "hearthshell.chain_expand.v1",
        "allow_network": True,
        "expanded": True,
        "expansion_available": bool(stage0_urls),
        "remote_urls": display_stage0_urls,
        "tls_posture_offline": offline_posture,
        "certificates": certificates,
        "chain_stages": chain_stages,
        "expanded_hops": expanded_hops,
        "cloaking_detected": cloaking_detected,
        "downgrade_detected": downgrade_detected,
        "cross_org_redirect": cross_org_redirect,
        "pinned_commands": pinned_commands,
        "disclosure_steps": disclosure_steps,
        "disclosure_badges": disclosure_badges,
        "tier": str(final_rating["tier"]),
        "tier_num": int(final_rating["tier_num"]),
        "grade": str(final_rating["grade"]),
        "verdict": str(final_rating["verdict"]),
        "rating": final_rating,
    }
