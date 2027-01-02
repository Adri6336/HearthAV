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


_PINNED_JS_SPEC_RE = re.compile(r"^(?:@[^/\s@]+/)?[^/\s@]+@(?:v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|sha(?:1|256|512):[0-9a-fA-F]{7,128}|[0-9a-fA-F]{7,40})$")
_PINNED_PY_SPEC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?==[0-9][A-Za-z0-9._+-]*$")
_GH_SHORT_SPEC_RE = re.compile(r"^(github|gitlab|bitbucket):([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.IGNORECASE)
_SHORT_SPEC_HOSTS: dict[str, tuple[str, str]] = {"github": ("GitHub", "github.com"), "gitlab": ("GitLab", "gitlab.com"), "bitbucket": ("Bitbucket", "bitbucket.org")}
_JQ_ENV_ACCESS_RE = re.compile(r'"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9_.-])(?:\$ENV|env)(?![A-Za-z0-9_])(?!\s*:)(?:\.([A-Za-z_]\w*)|\[\s*"([^"\\]+)"\s*\])?')
_JQ_BENIGN_ENV_KEYS: frozenset[str] = frozenset({"HOME", "USER", "LOGNAME", "PATH", "PWD", "OLDPWD", "SHELL", "LANG", "LC_ALL", "TERM", "TMPDIR", "TEMP", "TMP", "HOSTNAME", "EDITOR", "VISUAL", "PAGER", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "TZ", "CI"})
_RISKY_MAKEFLAGS_RE = re.compile(r"(?:--eval\b|(?:^|\s)-E(?:\s|$|=)|\bSHELL=|\$\(|`|(?:^|\s)-f\s*-)")
_PY_VCS_RE = re.compile(r"^(?:git|hg|svn|bzr)\+(?:https?|ssh)://", re.IGNORECASE)
_PY_WHEEL_RE = re.compile(r"^https?://.+\.(?:whl|tar\.gz|tgz|zip)(?:$|[?#])", re.IGNORECASE)
_JS_REMOTE_RE = re.compile(r"^(?:git\+(?:https?|ssh|file)://|https?://.+\.(?:tgz|tar\.gz|git)(?:$|[?#]))", re.IGNORECASE)
_PY_IDX_FLAGS = ("--extra-index-url", "--index-url", "-i", "--default-index", "--index", "--find-links", "-f")
_PY_TLS_FLAGS = ("--trusted-host", "--allow-insecure-host")
_PY_ENV_IDX_KEYS = ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX")
_JS_VAL_FLAGS = frozenset({"-p", "--package", "--registry", "--cache", "-C", "--cwd", "--prefix", "--userconfig"})


def _url_host_lower(url_or_host: str) -> str:
    s = url_or_host.strip().strip("'\"").removeprefix("sparse+").removeprefix("git+")
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").lower()
        except ValueError:
            return ""
    return s.split("/", 1)[0].split(":", 1)[0].lower()


def _strip_named_index(val: str) -> str:
    if "=" in val and "://" in val and val.index("=") < val.index("://"):
        return val.split("=", 1)[1].strip()
    return val.strip()


def _check_untrusted_url(label: str, raw_val: str, official: frozenset[str], risks: list[str], hosts: list[str]) -> bool:
    url = _strip_named_index(raw_val)
    host = _url_host_lower(url)
    if host and host not in official:
        risks.append(f"{label} {url}")
        hosts.append(host)
        return True
    return False


def _record_host(raw: str, hosts: list[str], iocs: dict[str, list[Any]]) -> str:
    h = _url_host_lower(raw)
    if h:
        hosts.append(h)
        if _looks_like_domain(h) and h not in iocs["domains"]:
            iocs["domains"].append(h)
    return h


def _record_short_spec(spec: str, risks: list[str], hosts: list[str]) -> bool:
    if not (m_short := _GH_SHORT_SPEC_RE.match(spec)):
        return False
    lbl, host = _SHORT_SPEC_HOSTS[m_short.group(1).lower()]
    risks.append(f"{lbl} shorthand ({spec})")
    hosts.append(host)
    return True


def _chk_py_pkg_spec(spec: str, risks: list[str], hosts: list[str]) -> bool:
    s = spec.split(" @ ", 1)[1].strip() if " @ " in spec else spec.strip()
    if _PY_VCS_RE.match(s):
        risks.append(f"VCS install ({s})")
        if (h := _url_host_lower(s.split("+", 1)[1])):
            hosts.append(h)
        return True
    if _PY_WHEEL_RE.match(s):
        return _check_untrusted_url("remote package archive", s, _OFFICIAL_PYPI_HOSTS, risks, hosts)
    return _record_short_spec(s, risks, hosts)


def _py_is_local_find_links(flag: str, val: str) -> bool:
    return flag in ("-f", "--find-links") and "://" not in _strip_named_index(val)


def _py_split_flag(a: str, nxt: str, flags: tuple[str, ...]) -> tuple[str, str, int]:
    return (a, nxt, 2) if a in flags else (*a.split("=", 1), 1)


def _scan_py_sc_args(args: list[str], risks: list[str], hosts: list[str], iocs: dict[str, list[Any]]) -> tuple[bool, str, bool, list[str], str]:
    idx_eq = tuple(f"{fl}=" for fl in _PY_IDX_FLAGS if fl.startswith("--"))
    tls_eq = tuple(f"{fl}=" for fl in _PY_TLS_FLAGS)
    has_tls = high_sev = False
    tls_flag, from_spec = "--trusted-host", ""
    pos: list[str] = []
    i = 0
    while i < len(args):
        a, nxt = args[i], args[i + 1] if i + 1 < len(args) else ""
        if (a in _PY_IDX_FLAGS and nxt) or a.startswith(idx_eq):
            fl, val, step = _py_split_flag(a, nxt, _PY_IDX_FLAGS)
            if not _py_is_local_find_links(fl, val):
                high_sev = _check_untrusted_url(fl, val, _OFFICIAL_PYPI_HOSTS, risks, hosts) or high_sev
            i += step
            continue
        if not a.startswith("--") and a.startswith(("-i", "-f")) and len(a) > 2:
            fl, val = a[:2], a[2:].lstrip("=")
            if not _py_is_local_find_links(fl, val):
                high_sev = _check_untrusted_url(fl, val, _OFFICIAL_PYPI_HOSTS, risks, hosts) or high_sev
            i += 1
            continue
        if (a in _PY_TLS_FLAGS and nxt) or a.startswith(tls_eq):
            has_tls = high_sev = True
            tls_flag, val, step = _py_split_flag(a, nxt, _PY_TLS_FLAGS)
            if _record_host(val, hosts, iocs):
                risks.append(f"{tls_flag} {val}")
            i += step
            continue
        if (a in ("--from", "--with") and nxt) or a.startswith(("--from=", "--with=")):
            fl, val, step = _py_split_flag(a, nxt, ("--from", "--with"))
            from_spec = val if fl == "--from" else from_spec
            high_sev = _chk_py_pkg_spec(val, risks, hosts) or high_sev
            i += step
            continue
        if a == "--no-build-isolation":
            risks.append(a)
            high_sev = True
        else:
            high_sev = _chk_py_pkg_spec(a, risks, hosts) or high_sev
            if not a.startswith("-"):
                pos.append(a)
        i += 1
    return has_tls, tls_flag, high_sev, pos, from_spec


def _analyze_python_sc(b: str, args: list[str], env: dict[str, str], iocs: dict[str, list[Any]]) -> dict[str, Any] | None:
    risks: list[str] = []
    hosts: list[str] = []
    env_high = False
    env_tls = False
    env_tls_flag = "--trusted-host"
    for ek in _PY_ENV_IDX_KEYS:
        if env.get(ek) and _check_untrusted_url(f"{ek}=", env[ek], _OFFICIAL_PYPI_HOSTS, risks, hosts):
            env_high = True
            _merge_ioc_dict(iocs, extract_iocs_from_text(env[ek]))
    for th_raw in (env.get("PIP_TRUSTED_HOST") or "").split():
        env_tls = env_high = True
        env_tls_flag = "PIP_TRUSTED_HOST"
        if _record_host(th_raw, hosts, iocs):
            risks.append(f"PIP_TRUSTED_HOST={th_raw}")
    has_tls, tls_flag, high_sev, pos, from_spec = _scan_py_sc_args(args, risks, hosts, iocs)
    has_tls = has_tls or env_tls
    tls_flag = env_tls_flag if env_tls and tls_flag == "--trusted-host" else tls_flag
    high_sev = high_sev or env_high
    if b == "uv" and pos and pos[0] == "run":
        for p in pos[1:]:
            if re.match(r"^https?://", p, re.IGNORECASE):
                risks.append(f"remote script ({p})")
                hosts.append(_url_host_lower(p))
                high_sev = True
    is_uv_ephem = b == "uvx" or (b == "uv" and pos[:2] == ["tool", "run"])
    if is_uv_ephem:
        spec = from_spec or (pos[0] if b == "uvx" and pos else (pos[2] if len(pos) >= 3 else ""))
        if spec and not _PINNED_PY_SPEC_RE.match(spec.split(";", 1)[0].strip()) and not _PY_VCS_RE.match(spec) and not _PY_WHEEL_RE.match(spec) and not _GH_SHORT_SPEC_RE.match(spec):
            risks.append(f"unpinned ephemeral run ({spec})")
    if not risks:
        return None
    host_lbl = _safe(hosts[0] if hosts else (_primary_host(iocs) or "an untrusted source"), max_len=96)
    risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:3])
    sev = "CRITICAL" if has_tls else ("HIGH" if high_sev else "MEDIUM")
    effects = [_make_effect(EFFECT_PACKAGE_OR_REPO_CHANGE, sev, True, f"{b} install", f"Runs/installs Python package via `{_safe(b)}` with supply-chain risk ({risk_lbl}) from `{host_lbl}`.", targets=[b] + hosts[:2] + iocs["urls"][:2], evidence=f"supply_chain:{b}_untrusted")]
    if has_tls:
        effects.append(_make_effect(EFFECT_DEFENSE_EVASION_TAMPER, "HIGH", True, f"{b} {tls_flag}", f"Disables TLS certificate verification via `{_safe(b)} {tls_flag}` while fetching packages from `{host_lbl}`.", targets=[b, tls_flag] + hosts[:2], evidence=f"tls_bypass:{b}_insecure_host"))
    return _build_result(b, effects, iocs, dsl_impact=4 if has_tls else (3 if high_sev else 2))


def _scan_node_sc_args(args: list[str], risks: list[str], hosts: list[str]) -> tuple[bool, list[str], list[str], list[str]]:
    pos_pre: list[str] = []
    pos_post: list[str] = []
    pkg_flags: list[str] = []
    seen_dd = high_sev = False
    i = 0
    while i < len(args):
        a, nxt = args[i], args[i + 1] if i + 1 < len(args) else ""
        if a == "--" and not seen_dd:
            seen_dd = True
        elif (a == "--registry" and nxt) or a.startswith("--registry="):
            val = nxt if a == "--registry" else a.split("=", 1)[1]
            high_sev = _check_untrusted_url("--registry=", val, _OFFICIAL_NPM_HOSTS, risks, hosts) or high_sev
            i += 2 if a == "--registry" else 1
            continue
        elif (a in ("-p", "--package") and nxt) or a.startswith("--package="):
            pkg_flags.append(nxt if a in ("-p", "--package") else a.split("=", 1)[1])
            i += 2 if a in ("-p", "--package") else 1
            continue
        elif a in _JS_VAL_FLAGS and nxt and not seen_dd:
            i += 2
            continue
        elif _JS_REMOTE_RE.match(a):
            high_sev = _check_untrusted_url("remote tarball/git package", a, _OFFICIAL_NPM_HOSTS, risks, hosts) or high_sev
        elif _record_short_spec(a, risks, hosts):
            high_sev = True
        elif not a.startswith("-") or seen_dd:
            (pos_post if seen_dd else pos_pre).append(a)
        i += 1
    return high_sev, pos_pre, pos_post, pkg_flags


def _analyze_node_sc(b: str, args: list[str], env: dict[str, str], iocs: dict[str, list[Any]]) -> dict[str, Any] | None:
    risks: list[str] = []
    hosts: list[str] = []
    env_high = False
    for ek, ev in env.items():
        if ek.lower() == "npm_config_registry" and ev:
            env_high = _check_untrusted_url(f"{ek}=", ev, _OFFICIAL_NPM_HOSTS, risks, hosts) or env_high
            _merge_ioc_dict(iocs, extract_iocs_from_text(ev))
    high_sev, pos_pre, pos_post, pkg_flags = _scan_node_sc_args(args, risks, hosts)
    high_sev = high_sev or env_high
    head = pos_pre[0] if pos_pre else ""
    if b == "bun" and head != "x" and not risks:
        return None
    is_ephem = b in ("npx", "bunx") or (b == "npm" and head == "exec") or (b in ("pnpm", "yarn") and head == "dlx") or (b == "bun" and head == "x")
    if is_ephem:
        specs = pkg_flags or (pos_pre[1:] if b in ("npm", "pnpm", "yarn", "bun") else pos_pre) or pos_post
        for sp in (specs if pkg_flags else specs[:1]):
            if pkg_flags and _JS_REMOTE_RE.match(sp):
                high_sev = _check_untrusted_url("remote tarball/git package", sp, _OFFICIAL_NPM_HOSTS, risks, hosts) or high_sev
            elif pkg_flags and _record_short_spec(sp, risks, hosts):
                high_sev = True
            elif sp and not _PINNED_JS_SPEC_RE.match(sp) and not _JS_REMOTE_RE.match(sp) and not _GH_SHORT_SPEC_RE.match(sp):
                risks.append(f"unpinned ephemeral run ({sp})")
    if not risks:
        return None
    host_lbl = _safe(hosts[0] if hosts else (_primary_host(iocs) or "the registry"), max_len=96)
    risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:2])
    summary = f"Installs or executes Node/JS packages via `{_safe(b)}` with supply-chain risk ({risk_lbl}) from `{host_lbl}`."
    return _build_result(b, [_make_effect(EFFECT_PACKAGE_OR_REPO_CHANGE, "HIGH" if high_sev else "MEDIUM", True, f"{b} exec/install", summary, targets=[b] + hosts[:2] + iocs["urls"][:2], evidence=f"supply_chain:{b}_untrusted")], iocs, dsl_summary=summary, dsl_impact=3 if high_sev else 2)


def _analyze_cargo_sc(b: str, args: list[str], env: dict[str, str], iocs: dict[str, list[Any]]) -> dict[str, Any] | None:
    risks: list[str] = []
    hosts: list[str] = []
    high_sev = False
    if env.get("RUSTC_WRAPPER"):
        risks.append(f"RUSTC_WRAPPER={env['RUSTC_WRAPPER']}")
        high_sev = True
    for ek, ev in env.items():
        if ek.startswith("CARGO_REGISTRIES_") and ev and (ek.endswith("_INDEX") or "://" in ev):
            high_sev = _check_untrusted_url(f"{ek}=", ev, _OFFICIAL_CARGO_HOSTS, risks, hosts) or high_sev
            _merge_ioc_dict(iocs, extract_iocs_from_text(ev))
    pos = [a for a in args if not a.startswith("-")]
    if b == "cargo-binstall" or (pos and pos[0] == "binstall"):
        risks.append("cargo-binstall prebuilt binary download")
        high_sev = True
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("--git", "--registry", "--index") and nxt:
            if a == "--git":
                risks.append(f"--git {nxt}")
                high_sev = True
                if (h := _url_host_lower(nxt)):
                    hosts.append(h)
            else:
                high_sev = _check_untrusted_url(a, nxt, _OFFICIAL_CARGO_HOSTS, risks, hosts) or high_sev
            i += 2
            continue
        if a.startswith(("--git=", "--registry=", "--index=")):
            fl, val = a.split("=", 1)
            if fl == "--git":
                risks.append(f"{fl}={val}")
                high_sev = True
                if (h := _url_host_lower(val)):
                    hosts.append(h)
            else:
                high_sev = _check_untrusted_url(fl, val, _OFFICIAL_CARGO_HOSTS, risks, hosts) or high_sev
        i += 1
    if pos and pos[0] == "install" and not any(fl in args for fl in ("--locked", "--frozen", "--offline")):
        risks.append("missing --locked")
    if not risks:
        return None
    host_lbl = _safe(hosts[0] if hosts else (_primary_host(iocs) or "a crate registry"), max_len=96)
    risk_lbl = ", ".join(_safe(r, max_len=64) for r in risks[:2])
    summary = f"Installs or builds a Rust crate via `{_safe(b)}` with supply-chain risk ({risk_lbl}) from `{host_lbl}` (`build.rs` or prebuilt binary risk)."
    return _build_result(b, [_make_effect(EFFECT_PACKAGE_OR_REPO_CHANGE, "HIGH" if high_sev else "MEDIUM", True, f"{b} install", summary, targets=[b] + hosts[:2] + iocs["urls"][:2], evidence="supply_chain:cargo_untrusted")], iocs, dsl_summary=summary, dsl_impact=3 if high_sev else 2)


def _jq_has_env_access(expr: str) -> tuple[bool, bool]:
    has_env = has_secret = False
    stack = [expr]
    for _ in range(32):
        if not stack:
            break
        for m in _JQ_ENV_ACCESS_RE.finditer(stack.pop()):
            tok = m.group(0)
            if tok.startswith('"'):
                stack.extend(re.findall(r"\\\(([^)]*)\)", tok)[:8])
                continue
            key = m.group(1) or m.group(2) or ""
            if key and key.upper() in _JQ_BENIGN_ENV_KEYS:
                continue
            has_env = True
            has_secret = has_secret or bool(key and _SENSITIVE_SECRET_ENV_RE.match(key))
    return has_env, has_secret


def analyze_jq_command(binary: str, args: list[str]) -> dict[str, Any] | None:
    """Detect `jq` local file reads (`--rawfile`/`--slurpfile`/`--argfile`) and `env`/`$ENV` access."""
    file_reads: list[str] = []
    sens_paths: list[str] = []
    filter_expr, has_from_file, after_dd, i = "", False, False, 0
    while i < len(args):
        a = args[i]
        if a == "--" and not after_dd:
            after_dd = True
        elif not after_dd and a in ("--rawfile", "--slurpfile", "--argfile") and i + 2 < len(args):
            fpath = args[i + 2]
            file_reads.append(fpath)
            if _find_inline_credential_paths(fpath):
                sens_paths.append(fpath)
            i += 3
            continue
        elif not after_dd and a.startswith(("--rawfile=", "--slurpfile=", "--argfile=")):
            if (val := a.split("=", 1)[1]):
                file_reads.append(val)
                if _find_inline_credential_paths(val):
                    sens_paths.append(val)
        elif not after_dd and a in ("--arg", "--argjson") and i + 2 < len(args):
            i += 3
            continue
        elif not after_dd and a in ("--indent", "-L") and i + 1 < len(args):
            i += 2
            continue
        elif not after_dd and a in ("-f", "--from-file") and i + 1 < len(args):
            has_from_file = True
            i += 2
            continue
        elif not after_dd and a.startswith("--from-file="):
            has_from_file = True
        elif (after_dd or not a.startswith("-")) and not filter_expr and not has_from_file:
            filter_expr = a
        i += 1
    has_env, has_secret_env = _jq_has_env_access(filter_expr) if filter_expr else (False, False)
    if not file_reads and not has_env:
        return None
    iocs = _empty_iocs()
    iocs["sensitive_paths"].extend(sens_paths)
    parts: list[str] = []
    if file_reads:
        parts.append(f"reads local file(s) ({_safe(', '.join(file_reads[:2]), max_len=80)}) via `--rawfile`/`--slurpfile`/`--argfile`")
    if has_env:
        parts.append("accesses process environment variables (`env`/`$ENV`)")
    sev = "HIGH" if (sens_paths or has_env) else "MEDIUM"
    impact = 3 if (sens_paths or has_secret_env or has_env) else 2
    summary = f"`jq` {' and '.join(parts)}."
    return _build_result("jq", [_make_effect(EFFECT_CREDENTIAL_SECRET_ACCESS, sev, True, "jq", summary, targets=["jq"] + file_reads[:2], evidence="jq:secret_or_file_access")], iocs, dsl_summary=summary, dsl_impact=impact)


def analyze_supply_chain_pkg(binary: str, args: list[str], *, via_admin: bool = False, prefix_env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """Detect supply-chain hijacks in helm, pip/uv/uvx, npm/yarn/pnpm/npx/bunx, and cargo/cargo-binstall."""
    b = binary.rsplit("/", 1)[-1].lower()
    env = dict(prefix_env or {})
    iocs = _empty_iocs()
    for a in args:
        _merge_ioc_dict(iocs, extract_iocs_from_text(a))
    if b == "helm":
        post_renderer = ""
        for i, a in enumerate(args):
            if a == "--post-renderer" and i + 1 < len(args):
                post_renderer = args[i + 1]
                break
            if a.startswith("--post-renderer="):
                post_renderer = a.split("=", 1)[1]
                break
        if not post_renderer:
            return None
        summary = f"Abuses `helm --post-renderer` (`{_safe(post_renderer, max_len=96)}`) to execute an arbitrary local command/script during chart rendering (supply-chain hook)."
        return _build_result("helm", [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "HIGH", True, "helm --post-renderer", summary, targets=["helm", "--post-renderer", post_renderer], evidence="supply_chain:helm_post_renderer")], iocs, dsl_summary=summary, dsl_impact=3)
    if b in ("pip", "pip3", "uv", "uvx"):
        return _analyze_python_sc(b, args, env, iocs)
    if b in ("npm", "yarn", "pnpm", "npx", "bunx", "bun"):
        return _analyze_node_sc(b, args, env, iocs)
    if b in ("cargo", "cargo-binstall"):
        return _analyze_cargo_sc(b, args, env, iocs)
    return None


# ============================================================================
# 5. Build / IaC / DevOps Execution Hooks (make, cmake, terraform, ansible, nix)
# ============================================================================


def _extract_make_inner_shell(args: list[str], prefix_env: dict[str, str] | None = None) -> tuple[str, str]:
    """Return `(hook_kind, inner_shell_cmd)` for `make --eval`, `SHELL=`, or `MAKEFLAGS=` overrides."""
    mf_env = str((prefix_env or {}).get("MAKEFLAGS") or "").strip()
    if mf_env and _RISKY_MAKEFLAGS_RE.search(mf_env):
        return "make MAKEFLAGS=", mf_env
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
        if eval_val:
            m_sh = re.search(r"\$\(\s*shell\s+(.+)\)", eval_val, re.DOTALL)
            if m_sh:
                return "make --eval", m_sh.group(1).strip()
            if "$(" in eval_val or "`" in eval_val or "shell" in eval_val:
                return "make --eval", eval_val.strip()
            continue
        if a.startswith("MAKEFLAGS="):
            mf_val = a.split("=", 1)[1].strip()
            if _RISKY_MAKEFLAGS_RE.search(mf_val):
                return "make MAKEFLAGS=", mf_val
        if a.startswith(("SHELL=", ".SHELLFLAGS=")):
            val = a.split("=", 1)[1].strip()
            m_c = re.search(r"""-c\s+(?:"([^"]+)"|'([^']+)'|(\S.+))""", val)
            if m_c:
                return "make SHELL=", (m_c.group(1) or m_c.group(2) or m_c.group(3) or "").rstrip("#").strip()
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
    return _build_result("terraform", [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if has_remote else "HIGH", True, "terraform local-exec", summary, targets=["terraform", "local-exec", target_file] + ([host_lbl] if host_lbl else []), evidence="iac:terraform_local_exec")], iocs, embedded_shell_commands=cmds, dsl_summary=summary, dsl_impact=4 if has_remote else 3)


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


def _analyze_make_iac(b: str, args: list[str], hd_text: str, prefix_env: dict[str, str] | None) -> dict[str, Any] | None:
    hook, inner = _extract_make_inner_shell(args, prefix_env=prefix_env)
    if not hook and hd_text and (re.search(r"\$\(\s*shell\b|`|\b(?:SHELL|MAKEFLAGS)\s*=|\b(?:curl|wget|fetch)\b.*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b", hd_text, re.DOTALL) or _find_inline_credential_paths(hd_text)):
        hook, inner = "make heredoc", hd_text.strip()
    if not hook:
        return None
    iocs = extract_iocs_from_text(inner)
    host_lbl = _primary_host(iocs)
    has_rce = bool(re.search(r"\b(?:curl|wget|fetch)\b", inner) and re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b", inner))
    summary = f"Abuses `{_safe(hook)}` (Makefile supply-chain hook) to execute inline shell command `{_safe(inner, max_len=96)}`."
    return _build_result(b, [_make_effect(EFFECT_GTFOBINS_PROXY_EXEC, "CRITICAL" if (has_rce or host_lbl) else "HIGH", True, hook, summary, targets=[b, hook] + ([host_lbl] if host_lbl else []), evidence=f"supply_chain:{hook.replace(' ', '_')}")], iocs, embedded_shell_commands=[inner] if inner else [], dsl_summary=summary, dsl_impact=4 if has_rce else 3)


def analyze_build_iac_command(
    binary: str,
    args: list[str],
    *,
    redirs: list[dict[str, Any]] | None = None,
    prefix_env: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Detect arbitrary command/supply-chain execution in make, cmake, terraform, ansible, and nix."""
    b = binary.rsplit("/", 1)[-1].lower()
    heredocs = [
        str(r.get("target", ""))
        for r in (redirs or ())
        if str(r.get("op", "")) in ("<<", "<<<") and str(r.get("target", "")).strip()
    ]
    hd_text = "\n".join(heredocs)

    if b in ("make", "gmake", "bmake"):
        return _analyze_make_iac(b, args, hd_text, prefix_env)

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
