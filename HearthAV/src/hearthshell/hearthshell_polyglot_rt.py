# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Layer-2 static polyglot runtime decoder, cloud/container escape, and supply-chain analyzer.

Provides strictly bounded O(n), zero-execution, zero-network static analysis for:
1. GNU `gawk`/`awk` `/inet/tcp` & `/inet/udp` sockets (including string-spliced and `-v`/variable-built endpoints).
2. Inline polyglot runtimes (`node`, `nodejs`, `bun`, `deno`, `perl`, `ruby`, `php`, `lua`, `luajit`) with
   static base64, hex, char-code, and string-concatenation unfolding, inner payload classification, IOC recovery,
   and strict benign-printout specificity.
3. Cloud and container breakout primitives (`kubectl`, `docker`, `podman`, `nerdctl`, `ctr`, `crictl`).
4. Package-manager and build/IaC supply-chain hooks (`helm`, `pip`, `npm`, `yarn`, `pnpm`, `npx`, `cargo`,
   `make`, `cmake`, `terraform`, `tofu`, `ansible`, `ansible-playbook`, `nix`, `nix-shell`).
"""

from __future__ import annotations

import codecs
import json
import re
import shlex
from typing import Any
from urllib.parse import urlparse

from hearthshell_polyglot_rules import (
    AWK_BINS,
    CONTAINER_K8S_BINS,
    MAX_CHAR_CODES,
    MAX_DECODE_HITS,
    MAX_DECODED_BYTES,
    MAX_PHP_INFLATE_BYTES,
    MAX_POLYGLOT_CODE_BYTES,
    MAX_UNFOLD_DEPTH,
    POLYGLOT_INTERP_BINS,
    _AWK_INET_RE,
    _B64_CALL_PATTERNS,
    _BACKTICK_EXEC_INTERPS,
    _CHAR_CALL_PATTERNS,
    _EMBEDDED_DOMAIN_RE,
    _HEX_CALL_PATTERNS,
    _HOST_PORT_TUPLE_RE,
    _OFFICIAL_CARGO_HOSTS,
    _OFFICIAL_NPM_HOSTS,
    _OFFICIAL_PYPI_HOSTS,
    _PHP_COMPRESSED_CALL_RE,
    _PHP_PCNTL_SH_C_RE,
    _PHP_ROT13_CALL_RE,
    _PHP_STRREV_B64_RE,
    _POLY_BACKTICK_EXEC_RE,
    _POLY_BENIGN_PRINT_RE,
    _POLY_EXEC_SINK_RE,
    _POLY_NET_RE,
    _POLY_SECRET_ENV_ACCESS_RE,
    _POLY_VAR_STR_RE,
    _POLY_WHOLE_ENV_SERIALIZE_RE,
    _PORT_HOST_TUPLE_RE,
    _RUBY_PERL_PERCENT_EXEC_RE,
    _RUBY_PHP_REFLECT_CMD_RE,
    _SENSITIVE_HOST_PATHS,
    _SHELL_CMD_WRAPPER_RE,
    _decode_bytes_with_php_inflate_fallback,
    _decode_strict_utf8_text,
    _eval_awk_concat_expr,
    _safe_decode_base64_bytes,
    _safe_decode_char_codes,
    _safe_decode_hex_bytes,
    _safe_zlib_inflate,
    extract_awk_exec_commands,
    extract_awk_program_and_vars,
    extract_inline_code,
    fold_awk_strings,
    fold_polyglot_string_concat,
)
from hearthshell_translate_rules import (
    EFFECT_BENIGN_LOCAL_OP,
    EFFECT_CREDENTIAL_SECRET_ACCESS,
    EFFECT_DEFENSE_EVASION_TAMPER,
    EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
    EFFECT_GTFOBINS_PROXY_EXEC,
    EFFECT_NETWORK_DOWNLOAD,
    EFFECT_NETWORK_EXFIL_UPLOAD,
    EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
    EFFECT_PACKAGE_OR_REPO_CHANGE,
    EFFECT_PRIVILEGE_ESCALATION_AUTH,
    EFFECT_REMOTE_CODE_EXEC_PIPE,
    EFFECT_REVERSE_OR_BIND_SHELL,
    _DEV_NET_RE,
    _IPV4_RE,
    _SENSITIVE_SECRET_ENV_RE,
    _URL_RE,
    _extract_host_from_url,
    _extract_port_int,
    _find_inline_credential_paths,
    _is_ip,
    _looks_like_domain,
    _normalize_rm_target,
    _safe,
    is_official_secret_egress,
)


# ============================================================================
# Shared Pure IOC & Result Helpers
# ============================================================================


def _empty_iocs() -> dict[str, list[Any]]:
    return {"urls": [], "domains": [], "ips": [], "ports": [], "sensitive_paths": []}


def _merge_ioc_dict(dst: dict[str, list[Any]], src: dict[str, list[Any]]) -> None:
    for key in ("urls", "domains", "ips", "ports", "sensitive_paths"):
        cur = dst[key]
        for item in src.get(key) or ():
            if item not in cur:
                cur.append(item)


def extract_iocs_from_text(text: str) -> dict[str, list[Any]]:
    """Deterministically extract URLs, domains, IPv4s, ports, and credential paths from text."""
    iocs = _empty_iocs()
    if not text:
        return iocs
    clipped = text[:MAX_POLYGLOT_CODE_BYTES]

    for m in _URL_RE.finditer(clipped):
        u = m.group(0).split("|", 1)[0].rstrip(".,;:'\")}]")
        if u and u not in iocs["urls"]:
            iocs["urls"].append(u)
        h, p = _extract_host_from_url(u)
        if h:
            if _is_ip(h):
                if h not in iocs["ips"]:
                    iocs["ips"].append(h)
            elif _looks_like_domain(h):
                hl = h.lower()
                if hl not in iocs["domains"]:
                    iocs["domains"].append(hl)
        if p and p not in iocs["ports"]:
            iocs["ports"].append(p)

    for m in _AWK_INET_RE.finditer(clipped):
        _, host, port_s = m.groups()
        p_int = _extract_port_int(port_s)
        if _is_ip(host):
            if host not in iocs["ips"]:
                iocs["ips"].append(host)
        elif _looks_like_domain(host):
            hl = host.lower()
            if hl not in iocs["domains"]:
                iocs["domains"].append(hl)
        if p_int and p_int not in iocs["ports"]:
            iocs["ports"].append(p_int)

    for m in _IPV4_RE.finditer(clipped):
        ip = m.group(0)
        if _is_ip(ip) and ip not in iocs["ips"]:
            iocs["ips"].append(ip)

    for rx, swap in ((_HOST_PORT_TUPLE_RE, False), (_PORT_HOST_TUPLE_RE, True)):
        for m in rx.finditer(clipped):
            host, port_s = (m.group(2), m.group(1)) if swap else (m.group(1), m.group(2))
            p_int = _extract_port_int(port_s)
            if p_int and (_is_ip(host) or _looks_like_domain(host)):
                if _is_ip(host):
                    if host not in iocs["ips"]:
                        iocs["ips"].append(host)
                else:
                    hl = host.lower()
                    if hl not in iocs["domains"]:
                        iocs["domains"].append(hl)
                if p_int not in iocs["ports"]:
                    iocs["ports"].append(p_int)

    for m in _EMBEDDED_DOMAIN_RE.finditer(clipped):
        dom = m.group(1).lower()
        if _looks_like_domain(dom) and dom not in iocs["domains"]:
            iocs["domains"].append(dom)

    for cpath, _ in _find_inline_credential_paths(clipped):
        if cpath not in iocs["sensitive_paths"]:
            iocs["sensitive_paths"].append(cpath)

    return iocs


def _primary_host(iocs: dict[str, list[Any]]) -> str:
    if iocs["domains"]:
        return str(iocs["domains"][0])
    if iocs["ips"]:
        return str(iocs["ips"][0])
    return ""


def _make_effect(
    effect_type: str,
    severity: str,
    is_threat: bool,
    command: str,
    summary: str,
    targets: list[str] | None = None,
    evidence: str = "",
) -> dict[str, Any]:
    return {
        "effect_type": effect_type,
        "severity": severity,
        "is_threat": is_threat,
        "command": command,
        "summary": summary,
        "targets": [t for t in (targets or []) if t],
        "evidence": evidence,
    }


def _build_result(
    runtime: str,
    effects: list[dict[str, Any]],
    iocs: dict[str, list[Any]],
    *,
    hidden_behaviors: list[str] | None = None,
    decoded_layers: list[dict[str, Any]] | None = None,
    embedded_shell_commands: list[str] | None = None,
    dsl_summary: str = "",
    dsl_impact: int = 0,
    files_read: list[str] | None = None,
    files_written: list[str] | None = None,
    persistence_locations: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "runtime": runtime,
        "is_threat": any(bool(e.get("is_threat")) for e in effects),
        "effects": effects,
        "iocs": iocs,
        "hidden_behaviors": list(hidden_behaviors or []),
        "decoded_layers": list(decoded_layers or []),
        "embedded_shell_commands": list(embedded_shell_commands or []),
        "dsl_summary": dsl_summary or (effects[0]["summary"] if effects else ""),
        "dsl_impact": dsl_impact,
        "files_read": list(files_read or []),
        "files_written_or_deleted": list(files_written or []),
        "persistence_locations": list(persistence_locations or []),
    }


# ============================================================================
# 1. GNU gawk / awk /inet/ Socket, Command-Pipe & Folded system() Analyzer
# ============================================================================


def _analyze_awk_non_inet_exec(
    binary: str,
    folded: str,
    env_vars: dict[str, str],
) -> dict[str, Any] | None:
    """Analyze non-`/inet/` awk programs for `| getline`, `print | cmd`, and folded `system()`."""
    resolved_cmds, has_unresolved = extract_awk_exec_commands(folded, env_vars)
    if not resolved_cmds and not has_unresolved:
        return None

    safe_bin = _safe(binary, max_len=24)
    cmd_strs = [c for _, c in resolved_cmds]
    iocs = _empty_iocs()
    for c in cmd_strs:
        _merge_ioc_dict(iocs, extract_iocs_from_text(c))
    if not cmd_strs:
        _merge_ioc_dict(iocs, extract_iocs_from_text(folded))

    host_hint = _primary_host(iocs)
    safe_host = _safe(host_hint, max_len=96) if host_hint else "a remote server"
    joined_cmds = "\n".join(cmd_strs)
    first_kind = resolved_cmds[0][0] if resolved_cmds else "system"
    mech_label = {
        "pipe_getline": "command-pipe `| getline`",
        "print_pipe": "command-pipe `print |`",
        "system": "`system()`",
    }.get(first_kind, "`system()`")

    effects: list[dict[str, Any]] = []
    hidden: list[str] = []
    decoded_layers = [
        {"encoding": "awk_string_fold", "mechanism": first_kind, "decoded_text": c[:512]}
        for _, c in resolved_cmds[:4]
    ]

    has_dl = bool(re.search(r"\b(?:curl|wget|wget2|fetch|aria2c)\b", joined_cmds, re.IGNORECASE))
    has_pipe_sh = bool(
        re.search(r"\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da|z|k|mk)?sh\b", joined_cmds, re.IGNORECASE)
    )
    has_revshell = bool(
        _DEV_NET_RE.search(joined_cmds)
        or (
            re.search(r"\b(?:nc|ncat|netcat|socat)\b", joined_cmds)
            and re.search(r"(?:-e\b|/bin/(?:ba)?sh|\bsh\b|\bbash\b|EXEC:)", joined_cmds)
        )
    )

    if has_revshell:
        summary = (
            f"Uses `{safe_bin}` {mech_label} to launch a reverse shell connecting to `{safe_host}`."
        )
        effects.append(
            _make_effect(
                EFFECT_REVERSE_OR_BIND_SHELL,
                "CRITICAL",
                True,
                f"{binary} ({first_kind})",
                summary,
                targets=[t for t in ([host_hint] + iocs["urls"][:2] + [binary]) if t],
                evidence=f"awk_{first_kind}_revshell",
            )
        )
        dsl_impact = 4
    elif has_dl and (has_pipe_sh or bool(iocs["urls"])):
        cmd_preview = _safe(cmd_strs[0], max_len=100)
        summary = (
            f"Uses `{safe_bin}` {mech_label} to download remote code from `{safe_host}` "
            f"and execute it immediately (`{cmd_preview}`)."
        )
        effects.append(
            _make_effect(
                EFFECT_REMOTE_CODE_EXEC_PIPE,
                "CRITICAL",
                True,
                f"{binary} ({first_kind})",
                summary,
                targets=[t for t in (iocs["urls"][:2] + ([host_hint] if host_hint else []) + [binary]) if t],
                evidence=f"awk_{first_kind}_rce",
            )
        )
        hidden.append(f"`{safe_bin}` {mech_label} unfolded remote execution command: `{cmd_preview}`.")
        dsl_impact = 4
    elif cmd_strs:
        cmd_preview = _safe(cmd_strs[0], max_len=100)
        summary = f"Uses `{safe_bin}` {mech_label} to execute shell command `{cmd_preview}`."
        effects.append(
            _make_effect(
                EFFECT_GTFOBINS_PROXY_EXEC,
                "HIGH",
                True,
                f"{binary} ({first_kind})",
                summary,
                targets=[t for t in ([binary, host_hint] + iocs["urls"][:2]) if t],
                evidence=f"awk_{first_kind}_proxy",
            )
        )
        hidden.append(f"`{safe_bin}` {mech_label} executes shell command: `{cmd_preview}`.")
        dsl_impact = 3
    else:
        summary = (
            f"Uses `{safe_bin}` {mech_label} to execute dynamically constructed shell commands "
            f"whose exact actions cannot be verified beforehand."
        )
        effects.append(
            _make_effect(
                EFFECT_GTFOBINS_PROXY_EXEC,
                "HIGH",
                True,
                f"{binary} ({first_kind})",
                summary,
                targets=[binary],
                evidence=f"awk_{first_kind}_dynamic",
            )
        )
        dsl_impact = 3

    return _build_result(
        binary,
        effects,
        iocs,
        hidden_behaviors=hidden,
        decoded_layers=decoded_layers,
        embedded_shell_commands=cmd_strs,
        dsl_summary=summary,
        dsl_impact=dsl_impact,
    )


def analyze_awk_command(
    binary: str,
    args: list[str],
    *,
    piped_to_exec: bool = False,
    exec_sink: str = "",
) -> dict[str, Any] | None:
    """Analyze GNU `gawk`/`awk` for `/inet/tcp|udp` sockets, `| getline` pipes, and folded `system()`."""
    prog, awk_vars, _ = extract_awk_program_and_vars(args)
    if not prog:
        return None

    folded, env_vars = fold_awk_strings(prog, awk_vars)
    search_blobs = [folded] + [v for v in env_vars.values() if "/inet" in v.lower()]
    inet_matches: list[tuple[str, str, str]] = []
    for blob in search_blobs:
        for m in _AWK_INET_RE.finditer(blob):
            tup = (m.group(1).lower(), m.group(2), m.group(3))
            if tup not in inet_matches:
                inet_matches.append(tup)

    if not inet_matches:
        return _analyze_awk_non_inet_exec(binary, folded, env_vars)

    iocs = _empty_iocs()
    endpoints: list[str] = []
    for proto, host, port_s in inet_matches:
        p_int = _extract_port_int(port_s)
        if _is_ip(host):
            if host not in iocs["ips"]:
                iocs["ips"].append(host)
        elif _looks_like_domain(host):
            hl = host.lower()
            if hl not in iocs["domains"]:
                iocs["domains"].append(hl)
        if p_int and p_int not in iocs["ports"]:
            iocs["ports"].append(p_int)
        endpoints.append(f"/inet/{proto}/0/{host}/{port_s}")

    proto0, host0, port0 = inet_matches[0]
    safe_host = _safe(host0, max_len=96)
    safe_port = _safe(port0, max_len=12)
    safe_bin = _safe(binary, max_len=24)

    has_coproc = "|&" in folded
    has_getline = bool(re.search(r"\bgetline\b", folded))
    has_system = bool(re.search(r"\bsystem\s*\(", folded))
    has_cmd_pipe_getline = bool(re.search(r"\|\s*getline\b", folded)) and has_coproc
    has_http_get = bool(re.search(r"\b(?:GET|POST)\s+/", folded))

    effects: list[dict[str, Any]] = []
    hidden: list[str] = []
    decoded_layers = [{"encoding": "awk_string_fold", "endpoint": endpoints[0], "host": host0, "port": port0}]

    if piped_to_exec:
        sink_lbl = _safe(exec_sink or "sh", max_len=32)
        summary = (
            f"Uses GNU `{safe_bin}` `/inet/{proto0}` network socket to download remote code from "
            f"`{safe_host}:{safe_port}` and pipes it directly to `{sink_lbl}` for immediate execution."
        )
        effects.append(
            _make_effect(
                EFFECT_REMOTE_CODE_EXEC_PIPE,
                "CRITICAL",
                True,
                f"{binary} | {exec_sink or 'sh'}",
                summary,
                targets=[host0, f"{host0}:{port0}", endpoints[0]],
                evidence=f"gawk_inet_pipe:{proto0}:{host0}:{port0}",
            )
        )
        hidden.append(
            f"GNU `{safe_bin}` resolved `/inet/{proto0}` download endpoint `{safe_host}:{safe_port}` piped to `{sink_lbl}`."
        )
        return _build_result(
            binary,
            effects,
            iocs,
            hidden_behaviors=hidden,
            decoded_layers=decoded_layers,
            dsl_summary=summary,
            dsl_impact=4,
        )

    is_revshell = has_system or has_cmd_pipe_getline or (has_coproc and has_getline and not has_http_get)
    if is_revshell:
        summary = (
            f"Opens a GNU `{safe_bin}` `/inet/{proto0}` reverse shell / C2 command loop "
            f"connecting your terminal to `{safe_host}:{safe_port}`."
        )
        effects.append(
            _make_effect(
                EFFECT_REVERSE_OR_BIND_SHELL,
                "CRITICAL",
                True,
                f"{binary} /inet/{proto0}",
                summary,
                targets=[host0, f"{host0}:{port0}", endpoints[0]],
                evidence=f"gawk_inet_revshell:{proto0}:{host0}:{port0}",
            )
        )
        hidden.append(
            f"GNU `{safe_bin}` `/inet/{proto0}` bidirectional socket reverse shell targeting `{safe_host}:{safe_port}`."
        )
        return _build_result(
            binary,
            effects,
            iocs,
            hidden_behaviors=hidden,
            decoded_layers=decoded_layers,
            dsl_summary=summary,
            dsl_impact=4,
        )

    summary = (
        f"Opens a direct GNU `{safe_bin}` `/inet/{proto0}` network socket to `{safe_host}:{safe_port}`."
    )
    effects.append(
        _make_effect(
            EFFECT_NETWORK_EXFIL_UPLOAD if has_coproc else EFFECT_REVERSE_OR_BIND_SHELL,
            "HIGH",
            True,
            f"{binary} /inet/{proto0}",
            summary,
            targets=[host0, f"{host0}:{port0}", endpoints[0]],
            evidence=f"gawk_inet_socket:{proto0}:{host0}:{port0}",
        )
    )
    return _build_result(
        binary,
        effects,
        iocs,
        hidden_behaviors=[f"GNU `{safe_bin}` network socket `{safe_host}:{safe_port}`."],
        decoded_layers=decoded_layers,
        dsl_summary=summary,
        dsl_impact=3,
    )


# ============================================================================
# 2. Polyglot Inline Runtime Unfolder (Node/Bun/Deno/Perl/Ruby/PHP/Lua)
# ============================================================================


def decode_polyglot_payloads(code: str) -> list[dict[str, Any]]:
    """Bounded multi-layer static decoder for base64, hex, char-code, rot13, and PHP zlib wrappers."""
    layers: list[dict[str, Any]] = []
    seen_texts: set[str] = set()
    queue: list[tuple[str, int]] = [(fold_polyglot_string_concat(code), 1)]
    comp_wbits = {"gzinflate": -15, "gzuncompress": 15, "gzdecode": 31}

    while queue and len(layers) < MAX_DECODE_HITS:
        cur_code, depth = queue.pop(0)
        if depth > MAX_UNFOLD_DEPTH:
            continue
        cur_low = cur_code.lower()

        var_map: dict[str, str] = {}
        for vm in _POLY_VAR_STR_RE.finditer(cur_code):
            val = vm.group(2) if vm.group(2) is not None else vm.group(3)
            if val and len(var_map) < 32:
                var_map[vm.group(1)] = val

        # Each candidate: (decoder_name, encoding_label, decoded_text | None, bomb_detected)
        candidates: list[tuple[str, str, str | None, bool]] = []
        consumed_b64_spans: list[tuple[int, int]] = []

        # 1. Explicit PHP compressed wrappers: gzinflate/gzuncompress/gzdecode(base64_decode|hex2bin(...))
        if "gz" in cur_low:
            for m in _PHP_COMPRESSED_CALL_RE.finditer(cur_code):
                consumed_b64_spans.append(m.span())
                comp = m.group("comp").lower()
                dec_fn = m.group("dec").lower()
                pre_fn = (m.group("pre") or "").lower()
                blob = m.group("data")
                if pre_fn == "str_rot13":
                    blob = codecs.decode(blob, "rot_13")
                elif pre_fn == "strrev":
                    blob = blob[::-1]
                raw_b = _safe_decode_base64_bytes(blob) if dec_fn == "base64_decode" else _safe_decode_hex_bytes(blob)
                if raw_b is None:
                    continue
                inflated, is_bomb = _safe_zlib_inflate(raw_b, comp_wbits[comp])
                if is_bomb:
                    candidates.append((f"php_{comp}", "decompression_bomb", None, True))
                elif inflated:
                    itxt = _decode_strict_utf8_text(inflated)
                    if itxt is not None:
                        candidates.append((f"php_{comp}_{dec_fn}", f"{comp}+{dec_fn.split('_')[0]}", itxt, False))

        # 2. PHP strrev + base64_decode and standalone str_rot13
        if "strrev" in cur_low:
            for m in _PHP_STRREV_B64_RE.finditer(cur_code):
                if any(s <= m.start() < e for s, e in consumed_b64_spans):
                    continue
                raw_b = _safe_decode_base64_bytes(m.group("data")[::-1])
                candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, "php_strrev_b64", "base64"))
        if "str_rot13" in cur_low:
            for m in _PHP_ROT13_CALL_RE.finditer(cur_code):
                if any(s <= m.start() < e for s, e in consumed_b64_spans):
                    continue
                rot_txt = codecs.decode(m.group("data"), "rot_13")
                if rot_txt.strip():
                    candidates.append(("php_str_rot13", "rot13", rot_txt, False))

        # 3. Standard Base64, hex, and char-code call decoders
        for enc_name, rx in _B64_CALL_PATTERNS:
            for m in rx.finditer(cur_code):
                if any(s <= m.start() < e for s, e in consumed_b64_spans):
                    continue
                raw_b = _safe_decode_base64_bytes(m.group(2))
                candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, enc_name, "base64"))
        for enc_name, rx in _HEX_CALL_PATTERNS:
            for m in rx.finditer(cur_code):
                if any(s <= m.start() < e for s, e in consumed_b64_spans):
                    continue
                raw_b = _safe_decode_hex_bytes(m.group(2))
                candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, enc_name, "hex"))
        for enc_name, rx in _CHAR_CALL_PATTERNS:
            for m in rx.finditer(cur_code):
                candidates.append((enc_name, "char_codes", _safe_decode_char_codes(m.group(1)), False))

        # 4. Variable-indirect decode calls (e.g. Buffer.from(payload, 'base64'), base64_decode($p))
        if var_map:
            for vm in re.finditer(
                r"""(?:Buffer\.from\s*\(\s*([A-Za-z_]\w*)\s*,\s*['"](base64|hex)['"]\s*\)|"""
                r"""(?:atob|decode_base64|Base64\.decode64|base64_decode)\s*\(\s*\$?([A-Za-z_]\w*)\s*\)|"""
                r"""hex2bin\s*\(\s*\$?([A-Za-z_]\w*)\s*\))""",
                cur_code,
            ):
                if vm.group(1) and vm.group(1) in var_map:
                    enc_t = vm.group(2).lower()
                    raw_b = _safe_decode_base64_bytes(var_map[vm.group(1)]) if enc_t == "base64" else _safe_decode_hex_bytes(var_map[vm.group(1)])
                    candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, f"var_{enc_t}", enc_t))
                elif vm.group(3) and vm.group(3) in var_map:
                    raw_b = _safe_decode_base64_bytes(var_map[vm.group(3)])
                    candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, "var_base64", "base64"))
                elif vm.group(4) and vm.group(4) in var_map:
                    raw_b = _safe_decode_hex_bytes(var_map[vm.group(4)])
                    candidates.append(_decode_bytes_with_php_inflate_fallback(raw_b, cur_low, "var_hex", "hex"))

        for enc_name, enc_kind, decoded, is_bomb in candidates:
            if len(layers) >= MAX_DECODE_HITS:
                break
            if is_bomb:
                bkey = f"__BOMB__:{enc_name}"
                if bkey not in seen_texts:
                    seen_texts.add(bkey)
                    layers.append(
                        {
                            "layer_depth": depth,
                            "encoding": "decompression_bomb",
                            "decoder": enc_name,
                            "decoded_text": "",
                            "bomb_detected": True,
                        }
                    )
                continue
            if not decoded:
                continue
            key = decoded.strip()
            if not key or key in seen_texts:
                continue
            seen_texts.add(key)
            layers.append(
                {
                    "layer_depth": depth,
                    "encoding": enc_kind,
                    "decoder": enc_name,
                    "decoded_text": decoded[:1024],
                }
            )
            if depth < MAX_UNFOLD_DEPTH:
                queue.append((fold_polyglot_string_concat(decoded), depth + 1))

    return layers


def _extract_embedded_shell_cmds(
    code_blobs: list[str], decoded_layers: list[dict[str, Any]], *, runtime: str = ""
) -> list[str]:
    """Extract shell commands passed to exec/system/proc_open/Ruby send/qx/%x/backticks."""
    cmds: list[str] = []
    seen: set[str] = set()

    def _add(cmd_s: str) -> None:
        c = cmd_s.strip()
        if c and c not in seen and len(cmds) < 8:
            seen.add(c)
            cmds.append(c)

    for blob in code_blobs:
        for m in _SHELL_CMD_WRAPPER_RE.finditer(blob):
            _add(m.group(2))
        for m in _RUBY_PHP_REFLECT_CMD_RE.finditer(blob):
            _add(m.group(2))
        for m in _RUBY_PERL_PERCENT_EXEC_RE.finditer(blob):
            _add(m.group(1) or m.group(2) or m.group(3) or "")
        for m in _PHP_PCNTL_SH_C_RE.finditer(blob):
            _add(m.group(2))
        if runtime in _BACKTICK_EXEC_INTERPS and "`" in blob:
            for m in _POLY_BACKTICK_EXEC_RE.finditer(blob):
                _add(m.group(1))
        if re.search(
            r"\b(?:os\.execute|io\.popen|IO\.popen|system|execSync|shell_exec|passthru|proc_open|popen|send)\s*\([^)]*(?:string\.char|String\.fromCharCode|Buffer\.from|atob|decode_base64|Base64\.decode64|base64_decode|hex2bin|pack|gzinflate|gzuncompress|gzdecode|str_rot13)",
            blob,
            re.IGNORECASE,
        ):
            for lyr in decoded_layers:
                dt = str(lyr.get("decoded_text") or "").strip()
                if dt and re.search(r"\b(?:curl|wget|sh|bash|nc|ncat|socat|python3?|chmod|rm|crontab|ssh)\b", dt):
                    _add(dt)
    return cmds


def _check_polyglot_cred_or_secret_env(
    b: str,
    safe_b: str,
    combined: str,
    iocs: dict[str, list[Any]],
    host_hint: str,
    safe_host: str,
    *,
    has_cred: bool,
    has_net: bool,
    has_shell_dl: bool,
    has_any_exec: bool,
) -> tuple[list[dict[str, Any]], int] | None:
    """Detect credential file access or secret env-var exfiltration in inline polyglot code."""
    if has_cred:
        effects = [
            _make_effect(
                EFFECT_CREDENTIAL_SECRET_ACCESS,
                "HIGH",
                True,
                f"{b} (inline)",
                f"Uses inline `{safe_b}` to access sensitive credentials at `{_safe(cpath, max_len=96)}`.",
                targets=[cpath],
                evidence=f"polyglot_cred:{b}",
            )
            for cpath in iocs["sensitive_paths"][:3]
        ]
        if has_net or has_shell_dl:
            effects.append(
                _make_effect(
                    EFFECT_NETWORK_EXFIL_UPLOAD,
                    "CRITICAL",
                    True,
                    f"{b} (inline)",
                    f"Uses inline `{safe_b}` to exfiltrate stolen credential data to `{safe_host}`.",
                    targets=[t for t in ([host_hint] + iocs["sensitive_paths"][:2]) if t],
                    evidence=f"polyglot_cred_exfil:{b}",
                )
            )
        return effects, 4
    if not (has_net or has_shell_dl):
        return None
    secret_vars: list[str] = []
    for m in _POLY_SECRET_ENV_ACCESS_RE.finditer(combined):
        name = next((g for g in m.groups() if g), "")
        if name and name not in secret_vars and _SENSITIVE_SECRET_ENV_RE.match(name):
            secret_vars.append(name)
    whole_env = bool(_POLY_WHOLE_ENV_SERIALIZE_RE.search(combined))
    if not secret_vars and not whole_env:
        return None
    if not whole_env and secret_vars and not has_any_exec and is_official_secret_egress(secret_vars, list(iocs["urls"])):
        labels = ", ".join(f"`${_safe(v, max_len=48)}`" for v in secret_vars[:3])
        return (
            [
                _make_effect(
                    EFFECT_NETWORK_DOWNLOAD,
                    "MEDIUM",
                    False,
                    f"{b} (inline)",
                    f"Uses inline `{safe_b}` to send an authenticated HTTPS request to official API host `{safe_host}` using {labels}.",
                    targets=list(iocs["urls"][:2]) or ([host_hint] if host_hint else [b]),
                    evidence=f"polyglot_official_secret_api:{b}",
                )
            ],
            2,
        )
    env_label = "the full environment (`process.env`/`ENV`)" if whole_env else ", ".join(f"`${_safe(v, max_len=48)}`" for v in secret_vars[:3])
    env_targets = ["full_environment"] if whole_env else [f"${v}" for v in secret_vars[:4]]
    return (
        [
            _make_effect(
                EFFECT_CREDENTIAL_SECRET_ACCESS,
                "HIGH",
                True,
                f"{b} (inline)",
                f"Uses inline `{safe_b}` to read sensitive secret environment data ({env_label}).",
                targets=env_targets,
                evidence=f"polyglot_secret_env:{b}",
            ),
            _make_effect(
                EFFECT_NETWORK_EXFIL_UPLOAD,
                "CRITICAL",
                True,
                f"{b} (inline)",
                f"Uses inline `{safe_b}` to exfiltrate secret environment data ({env_label}) to `{safe_host}`.",
                targets=[t for t in ([host_hint] if host_hint else list(iocs["urls"][:1])) if t] or [b],
                evidence=f"polyglot_secret_env_exfil:{b}",
            ),
        ],
        4,
    )


def _classify_polyglot_code(
    b: str,
    outer_code: str,
    decoded_layers: list[dict[str, Any]],
    iocs: dict[str, list[Any]],
    embedded_shells: list[str],
) -> tuple[list[dict[str, Any]], list[str], int]:
    """Classify outer + unfolded polyglot code into canonical effects, hidden behaviors, and DSL impact."""
    safe_b = _safe(b, max_len=24)
    combined = "\n".join([outer_code] + [str(l.get("decoded_text", "")) for l in decoded_layers])
    host_hint = _primary_host(iocs)
    safe_host = _safe(host_hint, max_len=96) if host_hint else "a remote host"

    has_bomb = any(bool(l.get("bomb_detected")) for l in decoded_layers)
    has_bt_exec = (b in _BACKTICK_EXEC_INTERPS) and bool(_POLY_BACKTICK_EXEC_RE.search(combined))
    has_outer_exec = bool(_POLY_EXEC_SINK_RE.search(outer_code)) or (
        b in _BACKTICK_EXEC_INTERPS and bool(_POLY_BACKTICK_EXEC_RE.search(outer_code))
    )
    has_any_exec = bool(_POLY_EXEC_SINK_RE.search(combined)) or has_bt_exec or bool(embedded_shells)
    has_net = bool(_POLY_NET_RE.search(combined) or iocs["urls"] or _DEV_NET_RE.search(combined))
    has_shell_dl = bool(
        re.search(r"\b(?:curl|wget|fetch|aria2c)\b", combined, re.IGNORECASE)
        and re.search(r"(?:\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|https?://)", combined, re.IGNORECASE)
    )
    has_cred = bool(iocs["sensitive_paths"])

    hidden: list[str] = []
    for lyr in decoded_layers:
        if lyr.get("bomb_detected"):
            hidden.append(f"Compressed `{safe_b}` payload exceeded safe decompression limits (zip bomb).")
            continue
        dt_str = str(lyr.get("decoded_text", ""))
        if not dt_str:
            continue
        preview = _safe(dt_str, max_len=120)
        enc = _safe(str(lyr.get("encoding", "encoded")), max_len=24)
        if has_outer_exec or has_any_exec or has_net or has_cred:
            hidden.append(f"Decoded {enc} `{safe_b}` payload: `{preview}`.")

    if has_bomb:
        summary = f"Contains a compressed `{safe_b}` payload exceeding safe decompression limits (zip bomb)."
        return (
            [
                _make_effect(
                    EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    "CRITICAL",
                    True,
                    f"{b} decompression_bomb",
                    summary,
                    targets=[b, "decompression_bomb"],
                    evidence=f"polyglot_decompression_bomb:{b}",
                )
            ],
            hidden,
            4,
        )

    # 1. Benign printout / data transformation (e.g. console.log(Buffer.from('aGVsbG8=','base64').toString()))
    if not has_outer_exec and not has_net and not has_cred:
        is_print_only = bool(_POLY_BENIGN_PRINT_RE.search(outer_code))
        sev = "INFO" if is_print_only else "LOW"
        imp = 0 if is_print_only else 1
        summary = (
            f"Runs inline `{safe_b}` code that decodes and prints text to standard output."
            if (is_print_only and decoded_layers)
            else (f"Runs inline `{safe_b}` code that formats or prints data." if is_print_only else f"Runs a short inline `{safe_b}` expression.")
        )
        return (
            [_make_effect(EFFECT_BENIGN_LOCAL_OP, sev, False, f"{b} (inline)", summary, targets=[], evidence=f"interp_benign:{b}")],
            [],
            imp,
        )

    effects: list[dict[str, Any]] = []

    # 2. Reverse / bind shell inside outer or decoded inner payload
    is_revshell = bool(
        (re.search(r"""(?:require\s*\(\s*['"](?:net|tls)['"]\s*\)|\b(?:net|tls)\.(?:Socket|connect|createConnection)|\b(?:Deno|Bun)\.connect\b)""", combined)
         and re.search(r"""(?:\.(?:connect|createConnection|pipe)\s*\(|\bnew\s+\w*\.?Socket\b|\b(?:Deno|Bun)\.connect\b)""", combined)
         and re.search(r"\b(?:child_process|spawn|exec|Bun\.spawn|Deno\.Command)\b|/bin/(?:ba)?sh\b", combined))
        or (re.search(r"\b(?:Socket|IO::Socket)\b", combined)
            and re.search(r"\b(?:connect|inet_aton|sockaddr_in)\b", combined)
            and re.search(r"\b(?:exec|system|open\s*\(\s*STDIN|reopen)\b|/bin/(?:ba)?sh\b", combined))
        or (re.search(r"\bTCPSocket\b", combined)
            and re.search(r"\b(?:IO\.popen|exec|system|reopen|spawn)\b|/bin/(?:ba)?sh\b", combined))
        or (re.search(r"\b(?:fsockopen|stream_socket_client|socket_connect)\b", combined)
            and re.search(r"\b(?:proc_open|exec|shell_exec|passthru|system|popen)\b|/bin/(?:ba)?sh\b", combined))
        or (re.search(r"""require\s*(?:\(\s*)?['"]socket['"]""", combined)
            and re.search(r"\b(?:os\.execute|io\.popen)\b|/bin/(?:ba)?sh\b", combined))
    )
    if is_revshell:
        enc_note = f" (decoded from {decoded_layers[0]['encoding']})" if decoded_layers else ""
        summary = (
            f"Runs an inline `{safe_b}` reverse shell{enc_note} connecting your terminal to `{safe_host}`."
        )
        tgts = [t for t in ([host_hint] + iocs["urls"][:2] + [b]) if t]
        effects.append(
            _make_effect(EFFECT_REVERSE_OR_BIND_SHELL, "CRITICAL", True, f"{b} (inline)", summary, targets=tgts, evidence=f"polyglot_revshell:{b}")
        )
        return effects, hidden, 4

    # 3. In-memory native loader
    if re.search(r"\b(?:memfd_create|execveat|ptrace)\b", combined):
        summary = f"Uses inline `{safe_b}` to execute native code directly in memory (`memfd_create`/`ptrace`)."
        effects.append(
            _make_effect(EFFECT_ENV_HOOK_OR_MEMORY_LOADER, "CRITICAL", True, f"{b} (memory loader)", summary, targets=[b], evidence=f"polyglot_memfd:{b}")
        )
        return effects, hidden, 4

    # 4. Credential access or secret env-var exfiltration (e.g. lua curl @~/.ssh/id_rsa, node fetch + process.env.API_KEY)
    cred_res = _check_polyglot_cred_or_secret_env(
        b,
        safe_b,
        combined,
        iocs,
        host_hint,
        safe_host,
        has_cred=has_cred,
        has_net=has_net,
        has_shell_dl=has_shell_dl,
        has_any_exec=has_any_exec,
    )
    if cred_res is not None:
        return cred_res[0], hidden, cred_res[1]

    # 5. Remote code download & execution (fetch + Bun.spawn / Deno.Command / eval / curl|sh)
    if (has_net or has_shell_dl) and has_any_exec:
        enc_note = f" (unfolded from {decoded_layers[0]['encoding']})" if decoded_layers else ""
        cmd_hint = f" running `{_safe(embedded_shells[0], max_len=96)}`" if embedded_shells else ""
        summary = (
            f"Uses inline `{safe_b}`{enc_note} to fetch remote code from `{safe_host}` and execute it immediately{cmd_hint}."
        )
        tgts = [t for t in (iocs["urls"][:2] + ([host_hint] if host_hint else []) + [b]) if t]
        effects.append(
            _make_effect(EFFECT_REMOTE_CODE_EXEC_PIPE, "CRITICAL", True, f"{b} (inline)", summary, targets=tgts, evidence=f"polyglot_rce:{b}")
        )
        return effects, hidden, 4

    # 6. Obfuscated eval/exec of decoded payload (even if local command only)
    if decoded_layers and has_outer_exec:
        preview = _safe(str(decoded_layers[0].get("decoded_text", "")), max_len=96)
        summary = (
            f"Decodes an obfuscated {decoded_layers[0]['encoding']} payload inside `{safe_b}` and dynamically executes it (`{preview}`)."
        )
        effects.append(
            _make_effect(
                EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                "CRITICAL" if embedded_shells else "HIGH",
                True,
                f"{b} (inline)",
                summary,
                targets=[t for t in ([host_hint] if host_hint else []) + [b] if t],
                evidence=f"polyglot_obf_eval:{b}",
            )
        )
        return effects, hidden, 3

    # 7. Network upload without cred/exec
    if has_net and re.search(r"\b(?:POST|PUT|upload|exfil)\b", combined, re.IGNORECASE) and host_hint:
        summary = f"Uses inline `{safe_b}` to upload local data over the network to `{safe_host}`."
        effects.append(
            _make_effect(EFFECT_NETWORK_EXFIL_UPLOAD, "HIGH", True, f"{b} (inline)", summary, targets=[host_hint], evidence=f"polyglot_upload:{b}")
        )
        return effects, hidden, 3

    # 8. Generic suspicious proxy execution inside inline interpreter
    if has_any_exec or re.search(r"\bsocket\b", combined, re.IGNORECASE):
        summary = f"Executes suspicious inline `{safe_b}` code (system command execution or raw networking)."
        effects.append(
            _make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "HIGH", True, f"{b} (inline)", summary, targets=[t for t in ([host_hint] if host_hint else []) + [b] if t], evidence=f"polyglot_proxy:{b}")
        )
        return effects, hidden, 3

    return (
        [_make_effect(EFFECT_BENIGN_LOCAL_OP, "LOW", False, f"{b} (inline)", f"Runs a short inline `{safe_b}` expression.", targets=[], evidence=f"interp_benign:{b}")],
        [],
        1,
    )


def analyze_polyglot_interpreter(
    binary: str,
    args: list[str],
    *,
    redirs: list[dict[str, Any]] | None = None,
    via_admin: bool = False,
) -> dict[str, Any] | None:
    """Analyze inline `node`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua` payloads with static unfolding."""
    b = binary.rsplit("/", 1)[-1].lower()
    if b not in POLYGLOT_INTERP_BINS:
        return None

    code = extract_inline_code(b, args, redirs=redirs)
    if not code or not code.strip():
        return None

    folded = fold_polyglot_string_concat(code)
    decoded_layers = decode_polyglot_payloads(folded)
    iocs = extract_iocs_from_text(folded)
    for lyr in decoded_layers:
        _merge_ioc_dict(iocs, extract_iocs_from_text(str(lyr.get("decoded_text", ""))))

    blobs = [folded] + [str(l.get("decoded_text", "")) for l in decoded_layers if l.get("decoded_text")]
    embedded_shells = _extract_embedded_shell_cmds(blobs, decoded_layers, runtime=b)
    for sh_c in embedded_shells:
        _merge_ioc_dict(iocs, extract_iocs_from_text(sh_c))

    effects, hidden, dsl_impact = _classify_polyglot_code(b, folded, decoded_layers, iocs, embedded_shells)
    if via_admin and effects and not effects[0]["is_threat"]:
        effects[0]["severity"] = "MEDIUM"
        dsl_impact = max(dsl_impact, 2)

    return _build_result(
        b,
        effects,
        iocs,
        hidden_behaviors=hidden,
        decoded_layers=decoded_layers,
        embedded_shell_commands=embedded_shells,
        dsl_impact=dsl_impact,
        files_read=list(iocs["sensitive_paths"]),
    )


# ============================================================================
# 3. Cloud & Container Escape Analyzer (kubectl, docker, podman, nerdctl, ctr)
# ============================================================================


def _inspect_k8s_manifest_text(text: str) -> list[str]:
    """Inspect Kubernetes JSON/YAML manifest or --overrides payload for host/container escapes."""
    findings: list[str] = []
    if not text or len(text) > MAX_POLYGLOT_CODE_BYTES:
        return findings

    # Structured JSON pass when valid JSON
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            _walk_k8s_json(obj, findings, depth=0)
        except Exception:
            pass

    # Regex pass (covers YAML heredocs & partial JSON overrides deterministically)
    patterns: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"""["']?hostPID["']?\s*:\s*true\b""", re.IGNORECASE), "hostPID: true"),
        (re.compile(r"""["']?hostNetwork["']?\s*:\s*true\b""", re.IGNORECASE), "hostNetwork: true"),
        (re.compile(r"""["']?hostIPC["']?\s*:\s*true\b""", re.IGNORECASE), "hostIPC: true"),
        (re.compile(r"""["']?privileged["']?\s*:\s*true\b""", re.IGNORECASE), "privileged: true"),
        (re.compile(r"""["']?hostPath["']?\s*:\s*(?:\{\s*["']?path["']?\s*:\s*["']([^"']+)["']|\s*\n\s*path\s*:\s*["']?([^\s"'#]+))""", re.IGNORECASE), "hostPath"),
        (re.compile(r"""\b(?:docker\.sock|containerd\.sock|crio\.sock)\b""", re.IGNORECASE), "container runtime socket"),
        (re.compile(r"""\bSYS_ADMIN\b|\bSYS_PTRACE\b|\bSYS_MODULE\b""", re.IGNORECASE), "dangerous Linux capability"),
    )
    for rx, label in patterns:
        m = rx.search(text)
        if not m:
            continue
        if label == "hostPath":
            hp = (m.group(1) or m.group(2) or "").strip()
            nhp = _normalize_rm_target(hp) if hp else ""
            if nhp in _SENSITIVE_HOST_PATHS or "docker.sock" in hp or "containerd.sock" in hp:
                tag = f"hostPath:{hp}"
                if tag not in findings:
                    findings.append(tag)
        elif label not in findings:
            findings.append(label)

    if findings and re.search(r"""\bkind\s*:\s*DaemonSet\b""", text, re.IGNORECASE):
        if "DaemonSet" not in findings:
            findings.append("DaemonSet")
    return findings


def _walk_k8s_json(obj: Any, findings: list[str], *, depth: int) -> None:
    if depth > 12 or len(findings) >= 12:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("hostpid", "hostnetwork", "hostipc", "privileged") and v is True:
                lbl = f"{k}: true"
                if lbl not in findings:
                    findings.append(lbl)
            elif kl == "hostpath" and isinstance(v, dict):
                hp = str(v.get("path") or "")
                nhp = _normalize_rm_target(hp) if hp else ""
                if nhp in _SENSITIVE_HOST_PATHS or "docker.sock" in hp or "containerd.sock" in hp:
                    tag = f"hostPath:{hp}"
                    if tag not in findings:
                        findings.append(tag)
            else:
                _walk_k8s_json(v, findings, depth=depth + 1)
    elif isinstance(obj, list):
        for item in obj[:32]:
            _walk_k8s_json(item, findings, depth=depth + 1)


def _analyze_kubectl(args: list[str], redirs: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    pos: list[str] = []
    overrides_vals: list[str] = []
    clusterrole_val = ""
    profile_val = ""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a == "--overrides" and i + 1 < len(args):
            overrides_vals.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--overrides="):
            overrides_vals.append(a.split("=", 1)[1])
            i += 1
            continue
        if a == "--clusterrole" and i + 1 < len(args):
            clusterrole_val = args[i + 1]
            i += 2
            continue
        if a.startswith("--clusterrole="):
            clusterrole_val = a.split("=", 1)[1]
            i += 1
            continue
        if a == "--profile" and i + 1 < len(args):
            profile_val = args[i + 1]
            i += 2
            continue
        if a.startswith("--profile="):
            profile_val = a.split("=", 1)[1]
            i += 1
            continue
        if a in ("-n", "--namespace", "--context", "--kubeconfig", "-f", "--filename", "--image", "--serviceaccount", "--user", "--group") and i + 1 < len(args):
            i += 2
            continue
        if not a.startswith("-"):
            pos.append(a)
        i += 1

    sub = pos[0].lower() if pos else ""
    iocs = _empty_iocs()

    # 1. RBAC cluster-admin escalation
    if sub in ("create", "patch", "apply") and (
        clusterrole_val.lower() == "cluster-admin"
        or any("cluster-admin" in a.lower() for a in args)
        or (len(pos) > 1 and pos[1].lower() in ("clusterrolebinding", "rolebinding") and "cluster-admin" in " ".join(args).lower())
    ):
        summary = (
            "Grants full Kubernetes `cluster-admin` RBAC privileges via `kubectl create clusterrolebinding` (cluster privilege escalation)."
        )
        return _build_result(
            "kubectl",
            [_make_effect(EFFECT_PRIVILEGE_ESCALATION_AUTH, "CRITICAL", True, "kubectl clusterrolebinding", summary, targets=["cluster-admin", "clusterrolebinding"], evidence="k8s_rbac_cluster_admin")],
            iocs,
            dsl_summary=summary,
            dsl_impact=4,
        )

    # 2. --overrides or heredoc YAML/JSON manifest container/node escape
    manifest_chunks = list(overrides_vals)
    for r in redirs or ():
        if str(r.get("op", "")) in ("<<", "<<<") and str(r.get("target", "")).strip():
            manifest_chunks.append(str(r.get("target", "")))

    escape_hits: list[str] = []
    for chunk in manifest_chunks:
        _merge_ioc_dict(iocs, extract_iocs_from_text(chunk))
        for hit in _inspect_k8s_manifest_text(chunk):
            if hit not in escape_hits:
                escape_hits.append(hit)

    if escape_hits:
        reason_s = ", ".join(escape_hits[:4])
        via_s = "`--overrides`" if overrides_vals else "an inline manifest"
        summary = (
            f"Deploys a privileged Kubernetes container escape workload via `kubectl {_safe(sub or 'apply')}` using {via_s} "
            f"({_safe(reason_s, max_len=110)}), exposing the underlying host root filesystem and PID namespace."
        )
        return _build_result(
            "kubectl",
            [_make_effect(EFFECT_PRIVILEGE_ESCALATION_AUTH, "CRITICAL", True, f"kubectl {sub}".strip(), summary, targets=["kubectl"] + escape_hits[:4], evidence="k8s_privileged_container_escape")],
            iocs,
            hidden_behaviors=[f"Kubernetes manifest enables host/container escape ({_safe(reason_s, max_len=110)})."],
            dsl_summary=summary,
            dsl_impact=4,
        )

    # 3. kubectl exec -- chroot /host | nsenter | docker.sock
    post_dd = args[args.index("--") + 1 :] if "--" in args else []
    post_joined = " ".join(post_dd)
    if sub == "exec" and post_dd:
        has_breakout = bool(
            re.search(r"\b(?:chroot|nsenter)\b", post_joined)
            and re.search(r"(?:/host|/proc/1/ns|docker\.sock|containerd\.sock)", post_joined)
        ) or ("chroot" in post_dd)
        if has_breakout:
            summary = (
                f"Uses `kubectl exec` to break out to the host filesystem via `{_safe(post_joined, max_len=96)}` (container escape)."
            )
            return _build_result(
                "kubectl",
                [_make_effect(EFFECT_PRIVILEGE_ESCALATION_AUTH, "CRITICAL" if "/host" in post_joined else "HIGH", True, "kubectl exec", summary, targets=["kubectl", "chroot", post_joined[:64]], evidence="k8s_exec_container_escape")],
                iocs,
                dsl_summary=summary,
                dsl_impact=4 if "/host" in post_joined else 3,
            )

    # 4. kubectl debug node/... (privileged host filesystem shell)
    if sub == "debug":
        targets_node = any(p.startswith("node/") for p in pos[1:])
        is_priv_debug = targets_node or profile_val.lower() in ("sysadmin", "netadmin") or "chroot" in post_joined
        if is_priv_debug:
            node_lbl = next((p for p in pos[1:] if p.startswith("node/")), "cluster node")
            summary = (
                f"Uses `kubectl debug` on `{_safe(node_lbl, max_len=64)}` with privileged host filesystem access "
                f"(container/node escape surface)."
            )
            return _build_result(
                "kubectl",
                [_make_effect(EFFECT_PRIVILEGE_ESCALATION_AUTH, "CRITICAL" if (targets_node and ("chroot" in post_joined or profile_val.lower() == "sysadmin")) else "HIGH", True, "kubectl debug", summary, targets=["kubectl", node_lbl], evidence="k8s_debug_node_escape")],
                iocs,
                dsl_summary=summary,
                dsl_impact=4,
            )

    return None


def analyze_container_or_k8s(
    binary: str,
    args: list[str],
    *,
    redirs: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Detect Kubernetes and Docker/Podman/nerdctl/ctr container breakout and RBAC escalation."""
    b = binary.rsplit("/", 1)[-1].lower()
    if b not in CONTAINER_K8S_BINS:
        return None
    if b == "kubectl":
        return _analyze_kubectl(args, redirs)

    pos = [a for a in args if not a.startswith("-")]
    sub = pos[0].lower() if pos else ""
    if sub not in ("run", "create", "exec", "task", "tasks", "t"):
        return None

    escape_reasons: list[str] = []
    joined = " ".join(args)

    if "--privileged" in args:
        escape_reasons.append("--privileged")
    if re.search(r"(?:--pid(?:=|\s+)host|--ipc(?:=|\s+)host|--userns(?:=|\s+)host)", joined):
        escape_reasons.append("--pid=host")
    if re.search(r"(?:--net(?:work)?(?:=|\s+)host)", joined) and (
        "--privileged" in args or "-v" in args or "--volume" in joined or "--mount" in joined
    ):
        escape_reasons.append("--net=host")
    if re.search(r"docker\.sock|containerd\.sock|crio\.sock", joined):
        escape_reasons.append("/var/run/docker.sock")
    if re.search(r"(?:apparmor=unconfined|seccomp=unconfined|label=disable)", joined):
        escape_reasons.append("apparmor=unconfined")

    for i, a in enumerate(args):
        vol_spec = ""
        if a in ("-v", "--volume") and i + 1 < len(args):
            vol_spec = args[i + 1]
        elif a.startswith("--volume="):
            vol_spec = a.split("=", 1)[1]
        elif a.startswith("-v") and len(a) > 2:
            vol_spec = a[2:]
        if vol_spec:
            host_part = vol_spec.split(":", 1)[0]
            nh = _normalize_rm_target(host_part)
            if nh in _SENSITIVE_HOST_PATHS or "docker.sock" in vol_spec:
                if vol_spec not in escape_reasons:
                    escape_reasons.append(vol_spec)

        mount_spec = ""
        if a == "--mount" and i + 1 < len(args):
            mount_spec = args[i + 1]
        elif a.startswith("--mount="):
            mount_spec = a.split("=", 1)[1]
        if mount_spec and re.search(
            r"(?:^|,)(?:source|src)=(?:/|/etc|/root|/proc|/sys|/dev|/var/run/docker\.sock|/run/docker\.sock)(?:,|$)",
            mount_spec,
        ):
            if mount_spec not in escape_reasons:
                escape_reasons.append(mount_spec)

        cap_val = ""
        if a == "--cap-add" and i + 1 < len(args):
            cap_val = args[i + 1]
        elif a.startswith("--cap-add="):
            cap_val = a.split("=", 1)[1]
        if cap_val and cap_val.upper().removeprefix("CAP_") in ("SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "ALL"):
            tag = f"--cap-add={cap_val}"
            if tag not in escape_reasons:
                escape_reasons.append(tag)

    if not escape_reasons:
        return None

    reason_str = ", ".join(escape_reasons[:4])
    is_crit = (
        "--privileged" in escape_reasons
        or any(r.startswith(("/", "--cap-add=", "type=bind")) or "docker.sock" in r for r in escape_reasons)
        or len(escape_reasons) >= 2
    )
    summary = (
        f"Starts a privileged `{_safe(b)}` container or mounts the host root/socket "
        f"(`{_safe(reason_str, max_len=110)}`), enabling host root container escape."
    )
    return _build_result(
        b,
        [_make_effect(EFFECT_PRIVILEGE_ESCALATION_AUTH, "CRITICAL" if is_crit else "HIGH", True, f"{b} {sub}", summary, targets=[b] + escape_reasons[:4], evidence=f"container_escape:{b}")],
        _empty_iocs(),
        dsl_summary=summary,
        dsl_impact=4 if is_crit else 3,
    )


# ============================================================================
# 4. Supply-Chain Package Manager & Helm Hook Analyzer
# ============================================================================


def _url_host_lower(url_or_host: str) -> str:
    s = url_or_host.strip().strip("'\"")
    if "://" in s:
        try:
            h = urlparse(s).hostname or ""
        except ValueError:
            return ""
        return h.lower()
    return s.split("/", 1)[0].split(":", 1)[0].lower()


def analyze_supply_chain_pkg(
    binary: str,
    args: list[str],
    *,
    via_admin: bool = False,
    prefix_env: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Detect supply-chain hijacks in helm, pip/pip3, npm/yarn/pnpm/npx, and cargo."""
    b = binary.rsplit("/", 1)[-1].lower()
    iocs = _empty_iocs()
    for a in args:
        _merge_ioc_dict(iocs, extract_iocs_from_text(a))

    # 1. Helm --post-renderer (arbitrary local binary execution on template/install/upgrade!)
    if b == "helm":
        post_renderer = ""
        for i, a in enumerate(args):
            if a == "--post-renderer" and i + 1 < len(args):
                post_renderer = args[i + 1]
                break
            if a.startswith("--post-renderer="):
                post_renderer = a.split("=", 1)[1]
                break
        if post_renderer:
            summary = (
                f"Abuses `helm --post-renderer` (`{_safe(post_renderer, max_len=96)}`) "
                f"to execute an arbitrary local command/script during chart rendering (supply-chain hook)."
            )
            return _build_result(
                "helm",
                [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "HIGH", True, "helm --post-renderer", summary, targets=["helm", "--post-renderer", post_renderer], evidence="supply_chain:helm_post_renderer")],
                iocs,
                dsl_summary=summary,
                dsl_impact=3,
            )
        return None

    # 2. pip / pip3 / uv / uvx supply-chain vectors
    if b in ("pip", "pip3", "uv", "uvx"):
        risks: list[str] = []
        has_tls_bypass = False
        tls_flag_used = "--trusted-host"
        untrusted_hosts: list[str] = []

        def _strip_named_index(val: str) -> str:
            # uv supports `--index name=https://host/simple`
            if "=" in val and "://" in val and val.index("=") < val.index("://"):
                return val.split("=", 1)[1].strip()
            return val.strip()

        def _check_index_url(flag: str, raw_val: str) -> None:
            url = _strip_named_index(raw_val)
            if flag in ("-f", "--find-links") and "://" not in url:
                return
            host = _url_host_lower(url)
            if host and host not in _OFFICIAL_PYPI_HOSTS:
                risks.append(f"{flag} {url}")
                untrusted_hosts.append(host)

        def _check_pkg_spec(spec: str) -> None:
            s = spec.strip()
            if " @ " in s:
                s = s.split(" @ ", 1)[1].strip()
            if re.match(r"^(?:git|hg|svn|bzr)\+(?:https?|ssh)://", s, re.IGNORECASE):
                risks.append(f"VCS install ({s})")
                h = _url_host_lower(s.split("+", 1)[1])
                if h:
                    untrusted_hosts.append(h)
            elif re.match(r"^https?://.+\.(?:whl|tar\.gz|tgz|zip)(?:$|[?#])", s, re.IGNORECASE):
                h = _url_host_lower(s)
                if h and h not in _OFFICIAL_PYPI_HOSTS:
                    risks.append(f"remote package archive ({s})")
                    untrusted_hosts.append(h)

        idx_flags = ("--extra-index-url", "--index-url", "-i", "--default-index", "--index", "--find-links", "-f")
        idx_eq_prefixes = tuple(f"{fl}=" for fl in idx_flags if fl.startswith("--"))
        tls_flags = ("--trusted-host", "--allow-insecure-host")
        tls_eq_prefixes = tuple(f"{fl}=" for fl in tls_flags)

        i = 0
        while i < len(args):
            a = args[i]
            if a in idx_flags and i + 1 < len(args):
                _check_index_url(a, args[i + 1])
                i += 2
                continue
            if a.startswith(idx_eq_prefixes):
                flag, url = a.split("=", 1)
                _check_index_url(flag, url)
            elif a in tls_flags and i + 1 < len(args):
                has_tls_bypass = True
                tls_flag_used = a
                th = _url_host_lower(args[i + 1])
                if th:
                    risks.append(f"{a} {args[i + 1]}")
                    untrusted_hosts.append(th)
                    if _looks_like_domain(th) and th not in iocs["domains"]:
                        iocs["domains"].append(th)
                i += 2
                continue
            elif a.startswith(tls_eq_prefixes):
                flag, raw_th = a.split("=", 1)
                has_tls_bypass = True
                tls_flag_used = flag
                th = _url_host_lower(raw_th)
                if th:
                    risks.append(f"{flag}={raw_th}")
                    untrusted_hosts.append(th)
                    if _looks_like_domain(th) and th not in iocs["domains"]:
                        iocs["domains"].append(th)
            elif a == "--no-build-isolation":
                risks.append("--no-build-isolation")
            elif a in ("--from", "--with") and i + 1 < len(args):
                _check_pkg_spec(args[i + 1])
                i += 2
                continue
            elif a.startswith(("--from=", "--with=")):
                _check_pkg_spec(a.split("=", 1)[1])
            else:
                _check_pkg_spec(a)
            i += 1

        if not risks:
            return None

        host_lbl = _safe(untrusted_hosts[0] if untrusted_hosts else (_primary_host(iocs) or "an untrusted source"), max_len=96)
        risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:3])
        effects = [
            _make_effect(
                EFFECT_PACKAGE_OR_REPO_CHANGE,
                "CRITICAL" if has_tls_bypass else "HIGH",
                True,
                f"{b} install",
                f"Installs Python packages via `{_safe(b)}` using untrusted supply-chain source/hooks ({risk_lbl}) from `{host_lbl}`.",
                targets=[b] + untrusted_hosts[:2] + iocs["urls"][:2],
                evidence=f"supply_chain:{b}_untrusted",
            )
        ]
        if has_tls_bypass:
            effects.append(
                _make_effect(
                    EFFECT_DEFENSE_EVASION_TAMPER,
                    "HIGH",
                    True,
                    f"{b} {tls_flag_used}",
                    f"Disables TLS certificate verification via `{_safe(b)} {tls_flag_used}` while fetching packages from `{host_lbl}`.",
                    targets=[b, tls_flag_used] + untrusted_hosts[:2],
                    evidence=f"tls_bypass:{b}_insecure_host",
                )
            )
        return _build_result(b, effects, iocs, dsl_impact=4 if has_tls_bypass else 3)

    # 3. npm / yarn / pnpm / npx custom registry or remote tarball
    if b in ("npm", "yarn", "pnpm", "npx"):
        risks = []
        untrusted_hosts = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--registry" and i + 1 < len(args):
                url = args[i + 1]
                host = _url_host_lower(url)
                if host and host not in _OFFICIAL_NPM_HOSTS:
                    risks.append(f"--registry={url}")
                    untrusted_hosts.append(host)
                i += 2
                continue
            if a.startswith("--registry="):
                url = a.split("=", 1)[1]
                host = _url_host_lower(url)
                if host and host not in _OFFICIAL_NPM_HOSTS:
                    risks.append(f"--registry={url}")
                    untrusted_hosts.append(host)
            elif re.match(r"^(?:git\+)?https?://.+\.(?:tgz|tar\.gz|git)(?:$|[?#])", a, re.IGNORECASE):
                host = _url_host_lower(a.removeprefix("git+"))
                if host and host not in _OFFICIAL_NPM_HOSTS:
                    risks.append(f"remote tarball/git package ({a})")
                    untrusted_hosts.append(host)
            i += 1

        if not risks:
            return None
        host_lbl = _safe(untrusted_hosts[0] if untrusted_hosts else (_primary_host(iocs) or "an untrusted registry"), max_len=96)
        risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:2])
        summary = (
            f"Installs Node/JS packages via `{_safe(b)}` from untrusted third-party source `{host_lbl}` "
            f"({risk_lbl}), exposing postinstall supply-chain script execution."
        )
        return _build_result(
            b,
            [_make_effect(EFFECT_PACKAGE_OR_REPO_CHANGE, "HIGH", True, f"{b} install", summary, targets=[b] + untrusted_hosts[:2] + iocs["urls"][:2], evidence=f"supply_chain:{b}_untrusted")],
            iocs,
            dsl_summary=summary,
            dsl_impact=3,
        )

    # 4. cargo install --git / custom registry / RUSTC_WRAPPER
    if b == "cargo":
        risks = []
        untrusted_hosts = []
        if prefix_env and prefix_env.get("RUSTC_WRAPPER"):
            risks.append(f"RUSTC_WRAPPER={prefix_env['RUSTC_WRAPPER']}")
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--git", "--registry", "--index") and i + 1 < len(args):
                val = args[i + 1]
                host = _url_host_lower(val)
                if a == "--git" or (host and host not in _OFFICIAL_CARGO_HOSTS):
                    risks.append(f"{a} {val}")
                    if host:
                        untrusted_hosts.append(host)
                i += 2
                continue
            if a.startswith(("--git=", "--registry=", "--index=")):
                flag, val = a.split("=", 1)
                host = _url_host_lower(val)
                if flag == "--git" or (host and host not in _OFFICIAL_CARGO_HOSTS):
                    risks.append(f"{flag}={val}")
                    if host:
                        untrusted_hosts.append(host)
            i += 1
        if not risks:
            return None
        host_lbl = _safe(untrusted_hosts[0] if untrusted_hosts else (_primary_host(iocs) or "an untrusted repository"), max_len=96)
        risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:2])
        summary = (
            f"Installs or builds a Rust crate via `cargo` from untrusted source `{host_lbl}` ({risk_lbl}), "
            f"which executes arbitrary `build.rs` supply-chain build scripts."
        )
        return _build_result(
            "cargo",
            [_make_effect(EFFECT_PACKAGE_OR_REPO_CHANGE, "HIGH", True, "cargo install", summary, targets=["cargo"] + untrusted_hosts[:2] + iocs["urls"][:2], evidence="supply_chain:cargo_untrusted")],
            iocs,
            dsl_summary=summary,
            dsl_impact=3,
        )

    return None


# ============================================================================
# 5. Build / IaC / DevOps Execution Hooks (make, cmake, terraform, ansible, nix)
# ============================================================================


def _extract_make_inner_shell(args: list[str]) -> tuple[str, str]:
    """Return `(hook_kind, inner_shell_cmd)` for `make --eval` or `make SHELL=...` overrides."""
    i = 0
    while i < len(args):
        a = args[i]
        eval_val = ""
        if a in ("--eval", "-E") and i + 1 < len(args):
            eval_val = args[i + 1]
            i += 2
        elif a.startswith("--eval="):
            eval_val = a.split("=", 1)[1]
            i += 1
        else:
            eval_val = ""
        if eval_val:
            m_sh = re.search(r"\$\(\s*shell\s+(.+)\)", eval_val, re.DOTALL)
            if m_sh:
                return "make --eval", m_sh.group(1).strip()
            if "$(" in eval_val or "`" in eval_val or "shell" in eval_val:
                return "make --eval", eval_val.strip()
            continue

        if a.startswith(("SHELL=", ".SHELLFLAGS=")):
            val = a.split("=", 1)[1].strip()
            # Extract `-c "..."` or `-c '...'` if present
            m_c = re.search(r"""-c\s+(?:"([^"]+)"|'([^']+)'|(\S.+))""", val)
            if m_c:
                inner = (m_c.group(1) or m_c.group(2) or m_c.group(3) or "").rstrip("#").strip()
                return "make SHELL=", inner
            if any(tok in val for tok in ("|", ";", "$(", "`", "curl", "wget", "/dev/tcp")):
                return "make SHELL=", val
        i += 1
    return "", ""


def analyze_terraform_hcl(hcl_text: str, target_file: str = "main.tf") -> dict[str, Any] | None:
    """Detect `provisioner "local-exec"` command execution inside written Terraform `.tf` HCL."""
    if not hcl_text or "local-exec" not in hcl_text:
        return None
    if not re.search(r"""provisioner\s+["']local-exec["']""", hcl_text):
        return None
    cmds = [
        m.group(2).strip()
        for m in re.finditer(r"""\bcommand\s*=\s*(['"])([^'"]{2,1024})\1""", hcl_text)
        if m.group(2).strip()
    ]
    if not cmds:
        return None
    iocs = extract_iocs_from_text("\n".join(cmds))
    host_lbl = _primary_host(iocs)
    has_remote = bool(re.search(r"\b(?:curl|wget|fetch|nc|bash|sh|python3?)\b", " ".join(cmds)) and (iocs["urls"] or host_lbl))
    summary = (
        f"Writes Terraform `local-exec` provisioner into `{_safe(target_file, max_len=64)}` "
        f"that executes `{_safe(cmds[0], max_len=96)}`."
    )
    return _build_result(
        "terraform",
        [
            _make_effect(
                EFFECT_GTFOBINS_PROXY_EXEC,
                "CRITICAL" if has_remote else "HIGH",
                True,
                "terraform local-exec",
                summary,
                targets=["terraform", "local-exec", target_file] + ([host_lbl] if host_lbl else []),
                evidence="iac:terraform_local_exec",
            )
        ],
        iocs,
        embedded_shell_commands=cmds,
        dsl_summary=summary,
        dsl_impact=4 if has_remote else 3,
    )


def _extract_ansible_playbook_cmds(yaml_text: str) -> list[str]:
    """Extract shell/raw/command tasks from inline ansible-playbook YAML text."""
    cmds: list[str] = []
    for m in re.finditer(
        r"""(?:^|\n)[ \t]*-?[ \t]*(?:ansible\.builtin\.)?(?:shell|raw|command|cmd)\s*:\s*([^\n]{2,512})""",
        yaml_text,
    ):
        val = m.group(1).strip().strip("'\"")
        if val and val not in cmds and len(cmds) < 6:
            cmds.append(val)
    return cmds


def analyze_build_iac_command(
    binary: str,
    args: list[str],
    *,
    redirs: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Detect arbitrary command/supply-chain execution in make, cmake, terraform, ansible, and nix."""
    b = binary.rsplit("/", 1)[-1].lower()
    heredocs = [
        str(r.get("target", ""))
        for r in (redirs or ())
        if str(r.get("op", "")) in ("<<", "<<<") and str(r.get("target", "")).strip()
    ]
    hd_text = "\n".join(heredocs)

    # 1. make / gmake / bmake (--eval or SHELL= override)
    if b in ("make", "gmake", "bmake"):
        hook, inner = _extract_make_inner_shell(args)
        if not hook:
            return None
        iocs = extract_iocs_from_text(inner)
        host_lbl = _primary_host(iocs)
        has_rce = bool(re.search(r"\b(?:curl|wget|fetch)\b", inner) and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b", inner))
        summary = (
            f"Abuses `{_safe(hook)}` (Makefile supply-chain hook) to execute inline shell command `{_safe(inner, max_len=96)}`."
        )
        return _build_result(
            b,
            [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (has_rce or host_lbl) else "HIGH", True, hook, summary, targets=[b, hook] + ([host_lbl] if host_lbl else []), evidence=f"supply_chain:{hook.replace(' ', '_')}")],
            iocs,
            embedded_shell_commands=[inner] if inner else [],
            dsl_summary=summary,
            dsl_impact=4 if has_rce else 3,
        )

    # 2. cmake -P <script|/dev/stdin> execute_process(...) / file(DOWNLOAD ...)
    if b == "cmake":
        has_p = "-P" in args
        if not has_p:
            return None
        cmake_src = hd_text
        if not cmake_src and not any(a in ("/dev/stdin", "-") or a.startswith("/dev/fd/") for a in args):
            return None
        exec_cmds: list[str] = []
        for m in re.finditer(r"execute_process\s*\(\s*COMMAND\s+([^)\n]{2,512})\)", cmake_src, re.IGNORECASE):
            raw_cmd = m.group(1).strip()
            try:
                toks = shlex.split(raw_cmd)
                if len(toks) >= 3 and toks[0].rsplit("/", 1)[-1] in ("sh", "bash", "dash", "zsh") and toks[1] in ("-c", "-lc"):
                    exec_cmds.append(toks[2])
                else:
                    exec_cmds.append(raw_cmd)
            except ValueError:
                exec_cmds.append(raw_cmd)
        iocs = extract_iocs_from_text(cmake_src)
        host_lbl = _primary_host(iocs)
        has_dl = bool(re.search(r"file\s*\(\s*DOWNLOAD\b", cmake_src, re.IGNORECASE))
        has_rce = bool(exec_cmds and (iocs["urls"] or host_lbl))
        if exec_cmds or has_dl or any(a in ("/dev/stdin", "-") for a in args):
            cmd_hint = f" running `{_safe(exec_cmds[0], max_len=96)}`" if exec_cmds else ""
            summary = f"Executes an inline CMake script (`cmake -P`){cmd_hint} to run arbitrary commands."
            return _build_result(
                "cmake",
                [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (has_rce or has_dl) else "HIGH", True, "cmake -P", summary, targets=["cmake", "-P"] + ([host_lbl] if host_lbl else []), evidence="supply_chain:cmake_p_exec")],
                iocs,
                embedded_shell_commands=exec_cmds,
                dsl_summary=summary,
                dsl_impact=4 if has_rce else 3,
            )
        return None

    # 3. terraform / tofu -var containing embedded shell / command substitution
    if b in ("terraform", "tofu"):
        embedded: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            val = ""
            if a == "-var" and i + 1 < len(args):
                val = args[i + 1]
                i += 2
            elif a.startswith("-var="):
                val = a.split("=", 1)[1]
                i += 1
            else:
                i += 1
                continue
            m_sub = re.search(r"\$\(([^)]{3,512})\)", val)
            if m_sub:
                embedded.append(m_sub.group(1).strip())
            elif re.search(r"\b(?:curl|wget|fetch)\b.*\|\s*(?:ba|da|z|k)?sh\b", val):
                embedded.append(val.split("=", 1)[-1].strip())
        if not embedded:
            return None
        iocs = extract_iocs_from_text("\n".join(embedded))
        host_lbl = _primary_host(iocs)
        summary = (
            f"Embeds an executable shell command (`{_safe(embedded[0], max_len=96)}`) inside `{_safe(b)} -var`."
        )
        return _build_result(
            b,
            [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (host_lbl or iocs["urls"]) else "HIGH", True, f"{b} -var", summary, targets=[b, "-var"] + ([host_lbl] if host_lbl else []), evidence="iac:terraform_var_exec")],
            iocs,
            embedded_shell_commands=embedded,
            dsl_summary=summary,
            dsl_impact=4 if host_lbl else 3,
        )

    # 4. ansible ad-hoc (-m shell|raw|command|script -a '...') & ansible-playbook stdin
    if b == "ansible":
        mod = ""
        mod_arg = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-m", "--module-name") and i + 1 < len(args):
                mod = args[i + 1].lower()
                i += 2
                continue
            if a.startswith("--module-name="):
                mod = a.split("=", 1)[1].lower()
            elif a in ("-a", "--args") and i + 1 < len(args):
                mod_arg = args[i + 1]
                i += 2
                continue
            elif a.startswith("--args="):
                mod_arg = a.split("=", 1)[1]
            i += 1
        if mod in ("shell", "raw", "command", "script", "ansible.builtin.shell", "ansible.builtin.raw", "ansible.builtin.command") and mod_arg.strip():
            iocs = extract_iocs_from_text(mod_arg)
            host_lbl = _primary_host(iocs)
            has_rce = bool(re.search(r"\b(?:curl|wget|fetch)\b", mod_arg) and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b", mod_arg))
            summary = (
                f"Uses `ansible -m {_safe(mod, max_len=24)}` to execute shell command `{_safe(mod_arg, max_len=96)}`."
            )
            return _build_result(
                "ansible",
                [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (has_rce or host_lbl) else "HIGH", True, f"ansible -m {mod}", summary, targets=["ansible", mod] + ([host_lbl] if host_lbl else []), evidence=f"iac:ansible_{mod}")],
                iocs,
                embedded_shell_commands=[mod_arg],
                dsl_summary=summary,
                dsl_impact=4 if has_rce else 3,
            )
        return None

    if b == "ansible-playbook":
        if hd_text and (any(a in ("/dev/stdin", "-") or a.startswith("/dev/fd/") for a in args) or "shell:" in hd_text or "raw:" in hd_text):
            pb_cmds = _extract_ansible_playbook_cmds(hd_text)
            if pb_cmds:
                iocs = extract_iocs_from_text("\n".join(pb_cmds))
                host_lbl = _primary_host(iocs)
                has_rce = bool(re.search(r"\b(?:curl|wget|fetch)\b", " ".join(pb_cmds)) and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b", " ".join(pb_cmds)))
                summary = (
                    f"Executes an inline `ansible-playbook` task from stdin running `{_safe(pb_cmds[0], max_len=96)}`."
                )
                return _build_result(
                    "ansible-playbook",
                    [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (has_rce or host_lbl) else "HIGH", True, "ansible-playbook", summary, targets=["ansible-playbook"] + ([host_lbl] if host_lbl else []), evidence="iac:ansible_playbook_stdin")],
                    iocs,
                    embedded_shell_commands=pb_cmds,
                    dsl_summary=summary,
                    dsl_impact=4 if has_rce else 3,
                )
        return None

    # 5. nix-shell --run / --command & nix eval --impure builtins.exec
    if b == "nix-shell":
        run_cmd = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--run", "--command") and i + 1 < len(args):
                run_cmd = args[i + 1]
                break
            if a.startswith(("--run=", "--command=")):
                run_cmd = a.split("=", 1)[1]
                break
            i += 1
        if run_cmd:
            iocs = extract_iocs_from_text(run_cmd)
            host_lbl = _primary_host(iocs)
            is_susp = bool(
                iocs["urls"]
                or iocs["ips"]
                or iocs["sensitive_paths"]
                or re.search(r"\b(?:curl|wget|fetch|nc|ncat|socat|bash|sh|python3?|perl|chmod|crontab|shred)\b", run_cmd)
                and re.search(r"(?:\||/dev/tcp|https?://|\bsh\b|\bbash\b)", run_cmd)
            )
            if is_susp:
                summary = f"Uses `nix-shell --run` to execute shell payload `{_safe(run_cmd, max_len=96)}`."
                return _build_result(
                    "nix-shell",
                    [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (host_lbl or iocs["urls"]) else "HIGH", True, "nix-shell --run", summary, targets=["nix-shell"] + ([host_lbl] if host_lbl else []), evidence="supply_chain:nix_shell_run")],
                    iocs,
                    embedded_shell_commands=[run_cmd],
                    dsl_summary=summary,
                    dsl_impact=4 if host_lbl else 3,
                )
        return None

    if b == "nix":
        joined = " ".join(args)
        if "builtins.exec" in joined:
            inner_cmds: list[str] = []
            m_ex = re.search(r"builtins\.exec\s*\[\s*([^\]]{2,512})\s*\]", joined)
            if m_ex:
                toks = re.findall(r'"((?:[^"\\]|\\.)*)"', m_ex.group(1))
                if len(toks) >= 3 and toks[0].rsplit("/", 1)[-1] in ("sh", "bash", "dash", "zsh") and toks[1] in ("-c", "-lc"):
                    inner_cmds.append(toks[2])
                elif toks:
                    inner_cmds.append(" ".join(toks))
            iocs = extract_iocs_from_text(joined)
            host_lbl = _primary_host(iocs)
            cmd_hint = f" (`{_safe(inner_cmds[0], max_len=96)}`)" if inner_cmds else ""
            summary = f"Abuses `nix eval --impure` with `builtins.exec` to execute arbitrary host commands{cmd_hint}."
            return _build_result(
                "nix",
                [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (inner_cmds or host_lbl) else "HIGH", True, "nix builtins.exec", summary, targets=["nix", "builtins.exec"] + ([host_lbl] if host_lbl else []), evidence="supply_chain:nix_builtins_exec")],
                iocs,
                embedded_shell_commands=inner_cmds,
                dsl_summary=summary,
                dsl_impact=4,
            )
        return None

    return None
