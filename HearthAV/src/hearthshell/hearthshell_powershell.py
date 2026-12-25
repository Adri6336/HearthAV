# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic static PowerShell-on-Linux parser, deobfuscator, and threat translator (H5).

Zero execution, zero eval/exec, zero filesystem or network I/O. Every transformation
is strictly bounded (max 6 deobfuscation layers, max 64 KiB string cap, bounded
decompression against gzip/deflate zip bombs) and safe under Phase-2 Landlock+seccomp.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from hearthshell_deobf_env import (
    _DecompressionBombError,
    _safe_decompress_stream,
)
from hearthshell_translate_rules import (
    EFFECT_BENIGN_LOCAL_OP,
    EFFECT_CREDENTIAL_SECRET_ACCESS,
    EFFECT_DEFENSE_EVASION_TAMPER,
    EFFECT_DESTRUCTIVE_LOCAL_OP,
    EFFECT_NETWORK_DOWNLOAD,
    EFFECT_NETWORK_EXFIL_UPLOAD,
    EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
    EFFECT_PERSISTENCE_INSTALL,
    EFFECT_PRIVILEGE_ESCALATION_AUTH,
    EFFECT_REMOTE_CODE_EXEC_PIPE,
    EFFECT_REVERSE_OR_BIND_SHELL,
    _CRITICAL_RM_ROOTS,
    _IPV4_RE,
    _LOG_HISTORY_PATH_RE,
    _SUDOERS_PATH_RE,
    _URL_RE,
    _extract_host_from_url,
    _extract_port_int,
    _find_inline_credential_paths,
    _is_ip,
    _looks_like_domain,
    _match_credential_path,
    _match_persistence_path,
    _normalize_rm_target,
    _safe,
)

from hearthshell_powershell_rules import (
    MAX_PS_DEOBF_LAYERS,
    MAX_PS_FOLD_STR_LEN,
    MAX_PS_INPUT_LEN,
    MAX_PS_OPS_PER_LAYER,
    _BENIGN_PS_CMDLETS,
    _KNOWN_PS_CMDLETS,
    _PS_ALIAS_RE,
    _PS_B64_BARE_RE,
    _PS_B64_ENC_RE,
    _PS_BACKTICK_WORD_RE,
    _PS_CALL_OP_RE,
    _PS_CHAR_ADD_RE,
    _PS_CHAR_ARR_RE,
    _PS_CONCAT_CHAIN_RE,
    _PS_CURL_WGET_PSFLAG_RE,
    _PS_DOTNET_FILE_HEAD_RE,
    _PS_DOWNLOAD_ALIASES,
    _PS_DQ_BT_OBF_RE,
    _PS_DQ_VALID_ESCAPES,
    _PS_EMBEDDED_POSIX_BINS,
    _PS_EMBEDDED_PY_RE,
    _PS_EMBEDDED_SHELL_BINS,
    _PS_EXEC_ALIASES,
    _PS_FMT_OP_RE,
    _PS_GCM_RE,
    _PS_GZIP_STREAM_RE,
    _PS_QSTR_COMPILED_RE,
    _PS_QSTR_RE,
    _PS_QUOTE_SPLIT_RE,
    _PS_REMOVE_CMDLETS,
    _PS_REPLACE_RE,
    _PS_REV_SLICE_RE,
    _PS_SCRIPTBLOCK_RE,
    _PS_UNQUOTED_BT_RE,
    _PS_VAR_ASSIGN_RE,
    _PS_WRITE_CMDLETS,
    _PWSH_BINARIES,
    _PWSH_LINE_RE,
    _STANDALONE_PS_RE,
)


# ============================================================================
# Detection & Invocation Flag Unwrapping
# ============================================================================


def is_powershell_command(binary: str) -> bool:
    """Return True if `binary` invokes PowerShell (`pwsh`, `powershell`, `powershell.exe`)."""
    if not binary:
        return False
    base = binary.rsplit("/", 1)[-1].lower()
    return base in _PWSH_BINARIES


def looks_like_standalone_powershell(text: str) -> bool:
    """Return True if `text` is a standalone PowerShell script or cmdlet pipeline."""
    if not text:
        return False
    stripped = text[:MAX_PS_INPUT_LEN].strip()
    if not stripped:
        return False
    # If it is a Bash command invoking pwsh/powershell (e.g. `pwsh -c ...`, `git log | pwsh -c ...`),
    # handle via `extract_pwsh_invocations_from_text` rather than standalone mode.
    if _PWSH_LINE_RE.search(stripped):
        return False
    # Avoid misclassifying pure Bash scripts with shebang `#!/bin/bash`
    if stripped.startswith("#!") and "pwsh" not in stripped.splitlines()[0].lower():
        return False
    return bool(_STANDALONE_PS_RE.search(stripped))


def _unquote_ps(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _decode_b64_ps_command(b64_text: str) -> tuple[str | None, str]:
    """Decode PowerShell `-EncodedCommand` UTF-16LE Base64 (with UTF-8 fallback)."""
    cleaned = re.sub(r"\s+", "", b64_text.strip().strip("'\""))
    if not cleaned or len(cleaned) > MAX_PS_INPUT_LEN:
        return None, "empty_or_oversize_b64"
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw = base64.b64decode(cleaned, validate=False)
    except Exception:
        return None, "invalid_base64"
    if not raw:
        return None, "empty_decoded_bytes"

    # Primary: UTF-16LE (standard PowerShell -EncodedCommand encoding)
    if len(raw) >= 2 and len(raw) % 2 == 0:
        try:
            dec16 = raw.decode("utf-16-le")
            # Sanity check: UTF-16LE ASCII/Unicode scripts should have high printable ratio
            printable = sum(1 for ch in dec16 if ch in "\r\n\t" or 0x20 <= ord(ch) <= 0x7E)
            if dec16.strip() and printable / max(1, len(dec16)) >= 0.70:
                return dec16.strip("\x00"), ""
        except UnicodeDecodeError:
            pass

    # Fallback: UTF-8 (for malformed/hand-crafted Linux scripts passing UTF-8 base64)
    try:
        dec8 = raw.decode("utf-8")
        if dec8.strip():
            return dec8, "utf8_fallback"
    except UnicodeDecodeError:
        pass
    return raw.decode("utf-8", errors="replace"), "lossy_utf8_fallback"


def _match_ps_flag(tok: str, full_name: str, min_prefix: int = 1) -> bool:
    """Case-insensitive PowerShell parameter prefix matcher (`-e`, `-enc`, `-EnCoDeDcOmMaNd`)."""
    if not tok.startswith("-") or len(tok) < 2:
        return False
    flag = tok.lstrip("-").lower()
    target = full_name.lower()
    if len(flag) < min_prefix or len(flag) > len(target):
        return False
    return target.startswith(flag)


def unwrap_pwsh_invocation(argv: list[str], stdin_text: str = "") -> dict[str, Any]:
    """Parse `pwsh`/`powershell` argv flags and decode `-EncodedCommand` / `-Command` / stdin."""
    args = list(argv[1:]) if argv and is_powershell_command(argv[0]) else list(argv)
    script_text = ""
    encoded_command = False
    decoded_from_b64 = False
    file_target = ""
    reads_stdin = False
    evasion_flags: list[str] = []
    decode_error = ""

    i = 0
    while i < len(args):
        tok = args[i]
        low = tok.lower()
        # Special short PowerShell aliases: -ec == -EncodedCommand, -ep == -ExecutionPolicy
        if low in ("-ec", "-e") or _match_ps_flag(tok, "encodedcommand", min_prefix=2):
            encoded_command = True
            if i + 1 < len(args):
                dec, err = _decode_b64_ps_command(args[i + 1])
                if dec is not None:
                    script_text = dec
                    decoded_from_b64 = True
                else:
                    script_text = args[i + 1]
                decode_error = err
                i += 2
                continue
            i += 1
            continue
        if low in ("-c", "-command") or _match_ps_flag(tok, "command", min_prefix=1):
            if i + 1 < len(args):
                if args[i + 1] == "-":
                    reads_stdin = True
                    script_text = stdin_text
                else:
                    script_text = " ".join(args[i + 1 :])
                break
            i += 1
            continue
        if low in ("-f", "-file") or _match_ps_flag(tok, "file", min_prefix=1):
            if i + 1 < len(args):
                file_target = args[i + 1]
                i += 2
                continue
            i += 1
            continue
        if low in ("-ep", "-ex") or _match_ps_flag(tok, "executionpolicy", min_prefix=2):
            val = args[i + 1] if i + 1 < len(args) else ""
            if val.lower() in ("bypass", "unrestricted"):
                evasion_flags.append(f"-ExecutionPolicy {val}")
            i += 2 if i + 1 < len(args) else 1
            continue
        if low in ("-w", "-win") or _match_ps_flag(tok, "windowstyle", min_prefix=1):
            val = args[i + 1] if i + 1 < len(args) else ""
            if val.lower() in ("hidden", "minimized"):
                evasion_flags.append(f"-WindowStyle {val}")
            i += 2 if i + 1 < len(args) else 1
            continue
        if (
            _match_ps_flag(tok, "noprofile", min_prefix=3)
            or _match_ps_flag(tok, "noninteractive", min_prefix=4)
            or _match_ps_flag(tok, "nologo", min_prefix=3)
            or _match_ps_flag(tok, "noexit", min_prefix=3)
            or _match_ps_flag(tok, "sta", min_prefix=3)
            or _match_ps_flag(tok, "mta", min_prefix=3)
        ):
            i += 1
            continue
        if tok == "-":
            reads_stdin = True
            if stdin_text:
                script_text = stdin_text
            i += 1
            continue
        if not tok.startswith("-") and not script_text and not file_target:
            if tok.lower().endswith(".ps1"):
                file_target = tok
            else:
                script_text = " ".join(args[i:])
                break
        i += 1

    if not script_text and not file_target and stdin_text.strip():
        reads_stdin = True
        script_text = stdin_text

    return {
        "script_text": script_text[:MAX_PS_INPUT_LEN],
        "encoded_command": encoded_command,
        "decoded_from_b64": decoded_from_b64,
        "file_target": file_target,
        "reads_stdin": reads_stdin,
        "evasion_flags": evasion_flags,
        "decode_error": decode_error,
    }


def _tokenize_pwsh_raw_line(rest: str) -> list[str]:
    """Tokenize raw `pwsh` argument string WITHOUT Bash `$var` or backtick expansion."""
    # Strip trailing shell redirections like `>/dev/null 2>&1 &`
    cleaned = re.sub(r"\s+(?:[0-9]*>>?|[0-9]*>&[0-9]+)\s*\S*(?:\s+[0-9]*>&[0-9]+|\s*&)*\s*$", "", rest).strip()
    if not cleaned:
        return []
    tokens: list[str] = []
    n = len(cleaned)
    i = 0
    while i < n and len(tokens) < 64:
        while i < n and cleaned[i].isspace():
            i += 1
        if i >= n:
            break
        # Check if previous token was `-c`/`-command`: grab rest of outer quoted string verbatim!
        if tokens and (tokens[-1].lower() in ("-c", "-command") or _match_ps_flag(tokens[-1], "command", 2)):
            ch = cleaned[i]
            if ch in ('"', "'"):
                # Match outer quote to the LAST matching quote on the line (handles unescaped inner quotes!)
                last_q = cleaned.rfind(ch)
                raw_payload = cleaned[i + 1 : last_q] if last_q > i else cleaned[i + 1 :]
                if ch == '"' and '\\"' in raw_payload:
                    # POSIX shell double-quote unescaping of `\"` -> `"` (preserves valid inner Python/Bash quotes)
                    raw_payload = re.sub(r'(?<!\\)\\"', '"', raw_payload)
                tokens.append(raw_payload)
                break
            tokens.append(cleaned[i:])
            break
        ch = cleaned[i]
        if ch in ('"', "'"):
            j = i + 1
            while j < n and cleaned[j] != ch:
                if ch == '"' and cleaned[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            tokens.append(cleaned[i + 1 : j])
            i = j + 1
        else:
            j = i
            while j < n and not cleaned[j].isspace():
                j += 1
            tokens.append(cleaned[i:j])
            i = j
    return tokens


def extract_pwsh_invocations_from_text(text: str) -> list[dict[str, Any]]:
    """Extract raw `pwsh`/`powershell` invocations verbatim from a shell snippet."""
    if not text:
        return []
    text = text[:MAX_PS_INPUT_LEN]
    out: list[dict[str, Any]] = []
    # Check heredoc forms: pwsh - <<'EOF' ... EOF
    hd_re = re.compile(
        r"(?P<bin>\b(?:pwsh|powershell(?:\.exe)?))\b(?P<flags>[^\n]*?)<<-?\s*['\"]?(?P<delim>[A-Za-z_][A-Za-z0-9_]*)['\"]?\s*\n"
        r"(?P<body>.*?)\n(?P=delim)(?:\s|$)",
        re.IGNORECASE | re.DOTALL,
    )
    consumed_spans: list[tuple[int, int]] = []
    for m in hd_re.finditer(text):
        consumed_spans.append(m.span())
        bin_name = m.group("bin")
        flag_toks = _tokenize_pwsh_raw_line(m.group("flags"))
        inv = unwrap_pwsh_invocation([bin_name] + flag_toks, stdin_text=m.group("body"))
        inv["binary"] = bin_name
        inv["via_admin"] = bool(re.search(r"\b(?:sudo|doas|pkexec)\b", text[: m.start()].splitlines()[-1] if text[: m.start()] else ""))
        out.append(inv)

    for m in _PWSH_LINE_RE.finditer(text):
        if any(s <= m.start() < e for s, e in consumed_spans):
            continue
        bin_name = m.group("bin")
        rest = m.group("rest")
        toks = _tokenize_pwsh_raw_line(rest)
        if not toks:
            continue
        inv = unwrap_pwsh_invocation([bin_name] + toks)
        if not inv["script_text"] and not inv["file_target"] and not inv["encoded_command"]:
            continue
        prefix_segment = text[m.start() : m.start("bin")]
        inv["binary"] = bin_name
        inv["via_admin"] = bool(re.search(r"\b(?:sudo|doas|pkexec)\b", prefix_segment))
        out.append(inv)
    return out


# ============================================================================
# Static PowerShell Deobfuscator (Strictly Bounded, Up to 6 Layers)
# ============================================================================


def _strip_ps_backticks(text: str) -> tuple[str, bool]:
    """Single-pass O(n) strip of PowerShell obfuscation backticks in cmdlets and strings."""
    if "`" not in text:
        return text, False
    # Fast path: no quotes at all -> pure-C substitution (no Python per-match callbacks)
    if "'" not in text and '"' not in text:
        res, cnt = _PS_UNQUOTED_BT_RE.subn(r"\1", text)
        return res, cnt > 0

    changed = False

    def _clean_ident(m: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return m.group(0).replace("`", "")

    def _clean_dq(m: re.Match[str]) -> str:
        nonlocal changed
        nxt = m.group(1)
        if nxt.lower() not in _PS_DQ_VALID_ESCAPES:
            changed = True
            return nxt
        return m.group(0)

    parts = _PS_QUOTE_SPLIT_RE.split(text)
    for idx, seg in enumerate(parts):
        if "`" not in seg:
            continue
        if idx % 2 == 0:
            cleaned, cnt = _PS_UNQUOTED_BT_RE.subn(r"\1", seg)
            if cnt:
                changed = True
                parts[idx] = cleaned
        elif seg[0] == '"':
            cleaned = _PS_DQ_BT_OBF_RE.sub(_clean_dq, seg)
            if "`" in cleaned:
                cleaned = _PS_BACKTICK_WORD_RE.sub(_clean_ident, cleaned)
            parts[idx] = cleaned
        else:
            parts[idx] = _PS_BACKTICK_WORD_RE.sub(_clean_ident, seg)
    return "".join(parts), changed


def _fold_ps_char_exprs(text: str) -> tuple[str, bool]:
    """Evaluate `[char]105+[char]101+[char]120` and `([char[]](105,101,120) -join '')`."""
    changed = False

    def _nums_to_str(nums_blob: str) -> str | None:
        chars: list[str] = []
        for tok in nums_blob.split(","):
            t = tok.strip()
            if not t:
                continue
            try:
                val = int(t, 16) if t.lower().startswith("0x") else int(t, 10)
            except ValueError:
                return None
            if not (0 <= val <= 0x10FFFF) or len(chars) >= 4096:
                return None
            chars.append(chr(val))
        return "".join(chars) if chars else None

    def _repl_char_add(m: re.Match[str]) -> str:
        nonlocal changed
        nums = re.findall(r"\[char\]\s*(0x[0-9a-fA-F]{1,4}|\d{1,5})", m.group(0), re.IGNORECASE)
        s = _nums_to_str(",".join(nums))
        if s is None:
            return m.group(0)
        changed = True
        return "'" + s.replace("'", "''") + "'"

    def _repl_char_arr(m: re.Match[str]) -> str:
        nonlocal changed
        nums = m.group("nums1") or m.group("nums2") or ""
        s = _nums_to_str(nums)
        if s is None:
            return m.group(0)
        changed = True
        return "'" + s.replace("'", "''") + "'"

    out = _PS_CHAR_ADD_RE.sub(_repl_char_add, text)
    out = _PS_CHAR_ARR_RE.sub(_repl_char_arr, out)
    return out, changed


def _fold_ps_format_ops(text: str) -> tuple[str, bool]:
    """Evaluate PowerShell format expressions `'{1}{0}' -f 'ex','i'` -> `'iex'`."""
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        fmt = _unquote_ps(m.group("fmt"))
        raw_args = re.findall(_PS_QSTR_RE, m.group("args"))
        vals = [_unquote_ps(a) for a in raw_args]

        def _sub_idx(im: re.Match[str]) -> str:
            idx = int(im.group(1))
            return vals[idx] if 0 <= idx < len(vals) else im.group(0)

        rendered = re.sub(r"\{(\d{1,2})\}", _sub_idx, fmt)
        if rendered != fmt:
            changed = True
            return "'" + rendered.replace("'", "''") + "'"
        return m.group(0)

    out = _PS_FMT_OP_RE.sub(_repl, text)
    return out, changed


def _fold_ps_reverse_and_replace(text: str) -> tuple[str, list[str]]:
    """Evaluate reversed array slices (`'...'[-1..-N] -join ''`) and `-replace`."""
    tags: list[str] = []

    def _repl_rev(m: re.Match[str]) -> str:
        s = _unquote_ps(m.group("s"))
        n = min(int(m.group("n")), len(s))
        if n <= 0:
            return m.group(0)
        rev = s[::-1][:n]
        tags.append("OBF_PS_REVERSE_JOIN")
        return "'" + rev.replace("'", "''") + "'"

    def _repl_replace(m: re.Match[str]) -> str:
        src = _unquote_ps(m.group("src"))
        pat = _unquote_ps(m.group("pat"))
        rep = _unquote_ps(m.group("rep"))
        op = m.group("op").lower()
        if not pat or len(pat) > 128:
            return m.group(0)
        flags = 0 if op == "creplace" else re.IGNORECASE
        # Use literal re.escape if pat contains no regex metachars or safe simple pattern
        try:
            res = re.sub(re.escape(pat), rep, src, flags=flags)
        except re.error:
            return m.group(0)
        if res != src:
            tags.append("OBF_PS_REPLACE")
            return "'" + res.replace("'", "''") + "'"
        return m.group(0)

    out = _PS_REV_SLICE_RE.sub(_repl_rev, text)
    out = _PS_REPLACE_RE.sub(_repl_replace, out)
    return out, tags


def _fold_ps_concat(text: str) -> tuple[str, bool]:
    """Single-pass O(n) fold of adjacent quoted string concat chains (`'i'+'e'+'x'` -> `'iex'`)."""
    if "+" not in text:
        return text, False
    changed = False

    def _repl_chain(m: re.Match[str]) -> str:
        nonlocal changed
        chunks = _PS_QSTR_COMPILED_RE.findall(m.group(0))
        if len(chunks) < 2:
            return m.group(0)
        buf: list[str] = []
        total_len = 0
        for ch in chunks:
            val = _unquote_ps(ch)
            if total_len + len(val) > MAX_PS_FOLD_STR_LEN:
                rem = MAX_PS_FOLD_STR_LEN - total_len
                if rem > 0:
                    buf.append(val[:rem])
                break
            buf.append(val)
            total_len += len(val)
        changed = True
        return "'" + "".join(buf).replace("'", "''") + "'"

    out = _PS_CONCAT_CHAIN_RE.sub(_repl_chain, text)
    return out, changed


def _glob_match_ci(pattern: str, candidate: str) -> bool:
    """Linear-time case-insensitive `*`/`?` glob matcher (zero regex backtracking)."""
    p = pattern.lower()
    s = candidate.lower()
    pi = si = 0
    star_p = -1
    star_s = 0
    while si < len(s):
        if pi < len(p) and (p[pi] == "?" or p[pi] == s[si]):
            pi += 1
            si += 1
        elif pi < len(p) and p[pi] == "*":
            star_p = pi
            star_s = si
            pi += 1
        elif star_p != -1:
            pi = star_p + 1
            star_s += 1
            si = star_s
        else:
            return False
    while pi < len(p) and p[pi] == "*":
        pi += 1
    return pi == len(p)


def _resolve_ps_gcm_and_calls(text: str) -> tuple[str, list[str]]:
    """Resolve `(Get-Command i*e-e*n)` wildcards and `&('iex')` call-operator obfuscation."""
    tags: list[str] = []

    def _repl_gcm(m: re.Match[str]) -> str:
        pat = m.group("pat")
        matches = [c for c in _KNOWN_PS_CMDLETS if _glob_match_ci(pat, c)]
        if matches:
            tags.append("OBF_PS_GET_COMMAND_WILDCARD")
            return matches[0]
        return m.group(0)

    out = _PS_GCM_RE.sub(_repl_gcm, text)

    def _repl_call(m: re.Match[str]) -> str:
        cmd = _unquote_ps(m.group("cmd")).strip()
        if cmd and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", cmd):
            tags.append("OBF_PS_CALL_OPERATOR")
            return cmd
        return m.group(0)

    out = _PS_CALL_OP_RE.sub(_repl_call, out)
    # Also simplify `& Invoke-Expression (...)` -> `Invoke-Expression (...)`
    out = re.sub(
        r"(?<!\w)[&.]\s+\(?\s*(Invoke-Expression|iex|Invoke-RestMethod|irm|Invoke-WebRequest|iwr|"
        r"Add-Content|Set-Content|Out-File|Start-Process|Get-Content|Remove-Item|ac|sc|ri|del)\s*\)?",
        r"\1",
        out,
        flags=re.IGNORECASE,
    )
    return out, tags


_PS_SPLAT_HEAD_RE = re.compile(
    r"(?<!\w)\$(?P<name>[A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*@(?P<open>[\{\(])"
)
_PS_SPLAT_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_'\"@])@(?P<name>[A-Za-z_][A-Za-z0-9_]{0,31})(?![A-Za-z0-9_\(\{])"
)
_PS_ENV_HOME_PREFIX_RE = re.compile(r"^\$\{?env:HOME\}?", re.IGNORECASE)


def _extract_balanced_delim(
    text: str, start_idx: int, open_ch: str, close_ch: str, *, max_scan: int = 4096
) -> tuple[str, int] | None:
    """Extract balanced `{...}` or `(...)` body respecting quotes in O(n) bounded time."""
    depth = 1
    in_sq = False
    in_dq = False
    end = min(len(text), start_idx + max_scan)
    i = start_idx
    while i < end and depth > 0:
        ch = text[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "`" and in_dq and i + 1 < end:
            i += 2
            continue
        elif not in_sq and not in_dq:
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[start_idx:i], i + 1
        i += 1
    return None


def _render_ps_hashtable_splat(body: str) -> str:
    """Convert PowerShell `@{ Key = Val; ... }` body into `-Key Val ...` tokens (capped)."""
    entries: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    depth = 0
    for idx, ch in enumerate(body):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if ch in ("(", "{", "["):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}", "]"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch in (";", "\n") and depth == 0:
                item = "".join(buf).strip()
                if item:
                    entries.append(item)
                    if len(entries) >= 32:
                        buf.clear()
                        break
                buf.clear()
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail and len(entries) < 32:
        entries.append(tail)

    rendered: list[str] = []
    for entry in entries:
        eq = entry.find("=")
        if eq <= 0:
            continue
        key = _unquote_ps(entry[:eq].strip())
        val = entry[eq + 1 :].strip()
        if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,47}", key):
            continue
        vlow = val.lower()
        if vlow == "$true":
            rendered.append(f"-{key}")
        elif vlow == "$false":
            rendered.append(f"-{key}:$false")
        elif val:
            rendered.append(f"-{key} {val}")
    return " ".join(rendered)


def _expand_ps_splatting(text: str, splats: dict[str, str]) -> tuple[str, bool]:
    """Resolve PowerShell hashtable (`$p=@{...}; cmd @p`) and array (`$a=@(...); cmd @a`) splatting."""
    if "@" not in text:
        return text, False
    count = 0
    for m in _PS_SPLAT_HEAD_RE.finditer(text):
        count += 1
        if count > 32:
            break
        vname = m.group("name").lower()
        open_ch = m.group("open")
        close_ch = "}" if open_ch == "{" else ")"
        extracted = _extract_balanced_delim(text, m.end(), open_ch, close_ch)
        if extracted is None:
            continue
        body, _ = extracted
        if open_ch == "{":
            rendered = _render_ps_hashtable_splat(body)
        else:
            items = _extract_balanced_call_args(body + ")", 0, max_scan=2048)[:32]
            rendered = " ".join(it for it in items if it)
        if rendered:
            splats[vname] = rendered[:4096]

    if not splats:
        return text, False

    changed = False
    subs = 0

    def _repl_splat(m: re.Match[str]) -> str:
        nonlocal changed, subs
        vname = m.group("name").lower()
        if vname in splats and subs < 64:
            changed = True
            subs += 1
            return splats[vname]
        return m.group(0)

    out = _PS_SPLAT_REF_RE.sub(_repl_splat, text)
    return out, changed


def _decode_ps_b64_and_streams(text: str) -> tuple[str, list[str], list[str], bool]:
    """Decode `FromBase64String` + `Encoding.GetString` and `GzipStream`/`DeflateStream`."""
    tags: list[str] = []
    decoded_layers: list[str] = []
    bomb_detected = False

    def _decode_b64_bytes(raw_quoted: str) -> bytes | None:
        b64_s = re.sub(r"\s+", "", _unquote_ps(raw_quoted))
        if not b64_s:
            return None
        pad = (-len(b64_s)) % 4
        if pad:
            b64_s += "=" * pad
        try:
            return base64.b64decode(b64_s, validate=False)
        except Exception:
            return None

    # 1. [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('...'))
    def _repl_b64_enc(m: re.Match[str]) -> str:
        enc_name = m.group("enc").lower()
        raw = _decode_b64_bytes(m.group("b64"))
        if not raw:
            return m.group(0)
        py_enc = {"utf8": "utf-8", "ascii": "ascii", "unicode": "utf-16-le", "utf32": "utf-32-le"}.get(
            enc_name, "utf-8"
        )
        try:
            dec = raw.decode(py_enc, errors="replace")
        except Exception:
            dec = raw.decode("utf-8", errors="replace")
        if dec.strip():
            tags.append("OBF_PS_FROMBASE64")
            decoded_layers.append(dec)
            return "'" + dec.replace("'", "''") + "'"
        return m.group(0)

    out = _PS_B64_ENC_RE.sub(_repl_b64_enc, text)

    # 2. IO.Compression.GzipStream / DeflateStream + FromBase64String
    m_stream = _PS_GZIP_STREAM_RE.search(out)
    if m_stream:
        kind = "gzip" if m_stream.group("kind").lower() == "gzipstream" else "deflate_raw"
        for m_b64 in _PS_B64_BARE_RE.finditer(out):
            raw = _decode_b64_bytes(m_b64.group("b64"))
            if not raw:
                continue
            try:
                decomp = _safe_decompress_stream(raw, kind)
            except _DecompressionBombError:
                bomb_detected = True
                tags.append("OBF_DECOMPRESSION_BOMB")
                continue
            if decomp:
                dec_txt = decomp.decode("utf-8", errors="replace").strip("\x00")
                if dec_txt.strip():
                    tags.append("OBF_PS_GZIP_STREAM" if kind == "gzip" else "OBF_PS_DEFLATE_STREAM")
                    decoded_layers.append(dec_txt)
                    out = out + "\n" + dec_txt

    return out, tags, decoded_layers, bomb_detected


def _substitute_ps_vars_and_aliases(
    text: str, variables: dict[str, str], aliases: dict[str, str]
) -> tuple[str, bool]:
    """Track simple `$var = '...'` assignments & `sal`/`Set-Alias` bindings and inline them."""
    changed = False
    for m in _PS_VAR_ASSIGN_RE.finditer(text):
        vname = m.group("name").lower()
        vval = _unquote_ps(m.group("val"))
        if vname not in ("_", "psversiontable", "input", "env", "args") and len(vval) <= 4096:
            variables[vname] = vval

    for m in _PS_ALIAS_RE.finditer(text):
        aliases[m.group("alias").lower()] = m.group("target")

    cur = text
    # Substitute known variables only where NOT on the LHS of `$var =`
    for vname, vval in sorted(variables.items(), key=lambda kv: -len(kv[0])):
        pat = re.compile(rf"(?<!\w)\${re.escape(vname)}(?![A-Za-z0-9_])(?!\s*=)", re.IGNORECASE)
        quoted_val = "'" + vval.replace("'", "''") + "'"

        def _sub_var(m: re.Match[str], qv: str = quoted_val, rv: str = vval) -> str:
            nonlocal changed
            changed = True
            # If preceded by `& ` or `iex ` or `-Uri ` or `irm `, use bare value when safe
            prefix = cur[max(0, m.start() - 14) : m.start()].lower()
            if re.search(r"(?:[&.]\s*\(?\s*|-uri\s+|irm\s+|iwr\s+|iex\s+|invoke-expression\s+)$", prefix):
                return rv if rv.startswith(("http://", "https://")) or re.fullmatch(r"[A-Za-z0-9_.-]+", rv) else qv
            return qv

        cur = pat.sub(_sub_var, cur)

    # Substitute alias invocations at command positions
    for aname, target in aliases.items():
        apat = re.compile(rf"(?:^|[;|&\n]\s*){re.escape(aname)}(?=\s|$)", re.IGNORECASE)
        nxt = apat.sub(lambda m, t=target: m.group(0)[: len(m.group(0)) - len(aname)] + t, cur)
        if nxt != cur:
            changed = True
            cur = nxt
    return cur, changed


def deobfuscate_powershell(script: str, *, max_layers: int = MAX_PS_DEOBF_LAYERS) -> dict[str, Any]:
    """Bounded iterative static PowerShell deobfuscator (up to 6 layers, zero exec)."""
    cur = (script or "")[:MAX_PS_INPUT_LEN]
    layers: list[dict[str, Any]] = []
    tags: set[str] = set()
    variables: dict[str, str] = {}
    aliases: dict[str, str] = {}
    splats: dict[str, str] = {}
    bomb_detected = False

    for layer_idx in range(1, min(max_layers, MAX_PS_DEOBF_LAYERS) + 1):
        prev = cur
        layer_transforms: list[str] = []

        if "`" in cur:
            cur, bt_changed = _strip_ps_backticks(cur)
            if bt_changed:
                tags.add("OBF_PS_BACKTICK")
                layer_transforms.append("strip_backticks")

        low_cur = cur.lower()
        if "[char" in low_cur or "[int[]" in low_cur:
            cur, ch_changed = _fold_ps_char_exprs(cur)
            if ch_changed:
                tags.add("OBF_PS_CHAR_ARRAY")
                layer_transforms.append("fold_char_array")
                low_cur = cur.lower()

        if "-f " in low_cur or "-cf " in low_cur or "-if " in low_cur or "-f\t" in low_cur:
            cur, fmt_changed = _fold_ps_format_ops(cur)
            if fmt_changed:
                tags.add("OBF_PS_FORMAT_OP")
                layer_transforms.append("eval_format_op")
                low_cur = cur.lower()

        if ".." in cur or "replace" in low_cur:
            cur, rr_tags = _fold_ps_reverse_and_replace(cur)
            if rr_tags:
                tags.update(rr_tags)
                layer_transforms.append("eval_reverse_replace")
                low_cur = cur.lower()

        if "+" in cur:
            cur, cat_changed = _fold_ps_concat(cur)
            if cat_changed:
                tags.add("OBF_PS_STRING_CONCAT")
                layer_transforms.append("fold_concat")
                low_cur = cur.lower()

        if "$" in cur or "sal " in low_cur or "alias" in low_cur or variables or aliases:
            cur, var_changed = _substitute_ps_vars_and_aliases(cur, variables, aliases)
            if var_changed:
                layer_transforms.append("inline_vars_aliases")
                if "+" in cur:
                    cur, cat2 = _fold_ps_concat(cur)
                    if cat2:
                        tags.add("OBF_PS_STRING_CONCAT")
                low_cur = cur.lower()

        if "@" in cur or splats:
            cur, splat_changed = _expand_ps_splatting(cur, splats)
            if splat_changed:
                layer_transforms.append("expand_splatting")
                low_cur = cur.lower()

        if "&" in cur or "." in cur or "gcm" in low_cur or "get-command" in low_cur:
            cur, call_tags = _resolve_ps_gcm_and_calls(cur)
            if call_tags:
                tags.update(call_tags)
                layer_transforms.append("resolve_gcm_callop")
                low_cur = cur.lower()

        decoded_chunks: list[str] = []
        if "frombase64" in low_cur or "gzipstream" in low_cur or "deflatestream" in low_cur:
            cur, b64_tags, decoded_chunks, bomb = _decode_ps_b64_and_streams(cur)
            if bomb:
                bomb_detected = True
            if b64_tags:
                tags.update(b64_tags)
                layer_transforms.append("decode_b64_stream")
                low_cur = cur.lower()

        # Unwrap `('<inner>') | iex` or `iex '<inner>'` into runnable script text
        if "iex" in low_cur or "invoke-expression" in low_cur:
            m_iex_str = re.search(
                rf"(?:\(\s*(?P<s1>{_PS_QSTR_RE})\s*\)\s*\|\s*(?:iex|Invoke-Expression)\b|"
                rf"\b(?:iex|Invoke-Expression)\s+(?P<s2>{_PS_QSTR_RE}))",
                cur,
                re.IGNORECASE,
            )
            if m_iex_str:
                inner = _unquote_ps(m_iex_str.group("s1") or m_iex_str.group("s2") or "")
                if inner.strip() and inner not in cur[m_iex_str.end() :]:
                    cur = cur + "\n" + inner
                    layer_transforms.append("unwrap_iex_string")

        if cur != prev or decoded_chunks:
            layers.append(
                {
                    "layer": layer_idx,
                    "transforms": layer_transforms or ["normalize"],
                    "text": cur[:8192],
                }
            )
            cur = cur[:MAX_PS_INPUT_LEN]
        else:
            break

    return {
        "deobfuscated_script": cur,
        "layers": layers,
        "obfuscation_tags": sorted(tags),
        "variables": dict(sorted(variables.items())),
        "aliases": dict(sorted(aliases.items())),
        "bomb_detected": bomb_detected,
    }


# ============================================================================
# Deterministic PowerShell-on-Linux Threat & Effect Translator
# ============================================================================


def _extract_ps_iocs(text: str) -> dict[str, Any]:
    """Extract URLs, domains, IPs, ports, and sensitive paths from PowerShell text."""
    urls: set[str] = set()
    domains: set[str] = set()
    ips: set[str] = set()
    ports: set[int] = set()
    sensitive_paths: set[str] = set()

    for m in _URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:'\")}]`")
        urls.add(u)
        host, port = _extract_host_from_url(u)
        if host:
            if _is_ip(host):
                ips.add(host)
            elif _looks_like_domain(host):
                domains.add(host.lower())
        if port:
            ports.add(port)

    for m in _IPV4_RE.finditer(text):
        ip = m.group(0)
        if _is_ip(ip):
            ips.add(ip)

    # TCPClient('198.51.100.70', 4444)
    for m in re.finditer(r"""['"]([A-Za-z0-9.-]+)['"]\s*,\s*([0-9]{1,5})\b""", text):
        h, p_s = m.group(1), m.group(2)
        p_int = _extract_port_int(p_s)
        if p_int:
            ports.add(p_int)
        if _is_ip(h):
            ips.add(h)
        elif _looks_like_domain(h):
            domains.add(h.lower())

    for cpath, _ in _find_inline_credential_paths(text):
        sensitive_paths.add(cpath)

    return {
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ips": sorted(ips),
        "ports": sorted(ports),
        "sensitive_paths": sorted(sensitive_paths),
    }


def _detect_ps_rce_and_download(
    combined: str,
    iocs: dict[str, Any],
    source_binary: str,
    effects: list[dict[str, Any]],
    hidden: list[str],
    embedded_shell: list[str],
) -> bool:
    """Detect PowerShell download-and-execute cradles, DownloadFile staging, and Start-Process."""
    emitted = False
    hosts = iocs["domains"] + iocs["ips"]
    target_label = _safe(hosts[0], max_len=96) if hosts else "a remote server"
    url_targets = iocs["urls"] or hosts

    has_web_fetch = bool(
        re.search(
            r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b|"
            r"\b(?:Net\.WebClient|System\.Net\.WebClient)\b.*\b(?:DownloadString|DownloadData|OpenRead)\b|"
            r"\b(?:HttpClient)\b.*\b(?:GetStringAsync|GetByteArrayAsync)\b",
            combined,
            re.IGNORECASE | re.DOTALL,
        )
    )
    has_exec_sink = bool(
        re.search(
            r"\b(?:iex|Invoke-Expression)\b|"
            r"\[\s*(?:System\.Management\.Automation\.)?scriptblock\s*\]::Create\b|"
            r"\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:bash|sh|dash|zsh|python3?|perl|pwsh)\b",
            combined,
            re.IGNORECASE,
        )
    )
    has_download_file = bool(
        re.search(r"\bDownloadFile\s*\(", combined, re.IGNORECASE)
    )
    has_exec_dropped = bool(
        re.search(r"\bchmod\s+\+x\b|(?:/tmp/|/dev/shm/|/var/tmp/)\S+", combined)
        and (has_download_file or re.search(r"-OutFile\b", combined, re.IGNORECASE))
    )

    if has_web_fetch and has_exec_sink:
        sink_m = re.search(
            r"\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(bash|sh|python3?|pwsh|iex|Invoke-Expression)\b|"
            r"\b(Invoke-Expression|iex|scriptblock)\b",
            combined,
            re.IGNORECASE,
        )
        sink_name = sink_m.group(1) or sink_m.group(2) if sink_m else "Invoke-Expression"
        extra_toks: list[str] = [sink_name]
        for marker in ("DownloadString", "HttpClient", "scriptblock", "Invoke-Expression", "iex", "bash", "sh", "python3"):
            if re.search(rf"\b{re.escape(marker)}\b", combined, re.IGNORECASE) and marker not in extra_toks:
                extra_toks.append(marker)
        effects.append(
            {
                "effect_type": EFFECT_REMOTE_CODE_EXEC_PIPE,
                "severity": "CRITICAL",
                "is_threat": True,
                "command": f"{source_binary} -> {sink_name}",
                "summary": (
                    f"Uses PowerShell to download remote code from `{target_label}` "
                    f"and immediately execute it via `{_safe(sink_name)}`."
                ),
                "targets": url_targets + extra_toks[:5],
                "evidence": f"ps_download_exec:{sink_name}",
            }
        )
        hidden.append(f"PowerShell download-and-execute cradle contacting `{target_label}` via `{_safe(sink_name)}`.")
        emitted = True

    elif has_download_file and has_exec_dropped:
        effects.append(
            {
                "effect_type": EFFECT_REMOTE_CODE_EXEC_PIPE,
                "severity": "CRITICAL",
                "is_threat": True,
                "command": f"{source_binary} DownloadFile",
                "summary": (
                    f"Uses PowerShell `WebClient.DownloadFile` to download a payload from `{target_label}`, "
                    f"mark it executable, and run it locally."
                ),
                "targets": url_targets + ["DownloadFile"],
                "evidence": "ps_download_file_exec",
            }
        )
        emitted = True

    # Start-Process launching /bin/bash or shell payload
    m_sp = re.search(
        r"\bStart-Process\b[^\n;]*?(?:-FilePath\s+)?['\"]?(/[^\s'\";]+|bash|sh|pwsh|python3?)['\"]?"
        r"(?:[^\n;]*?-ArgumentList\s+(?P<arglist>[^\n;]+))?",
        combined,
        re.IGNORECASE,
    )
    if m_sp:
        sp_bin = m_sp.group(1)
        sp_args = m_sp.group("arglist") or ""
        inner_shell = ""
        # Extract `-c`, `'curl ...'` argument payload
        arg_lits = [_unquote_ps(x) for x in re.findall(_PS_QSTR_RE, sp_args)]
        if len(arg_lits) >= 2 and arg_lits[0] in ("-c", "-lc"):
            inner_shell = arg_lits[1]
        elif arg_lits:
            inner_shell = " ".join(arg_lits)
        if inner_shell:
            embedded_shell.append(inner_shell)
        if re.search(r"\b(?:curl|wget|bash|sh|nc|python3?)\b", inner_shell, re.IGNORECASE) or (
            sp_bin.endswith(("/bash", "/sh", "bash", "sh")) and bool(inner_shell)
        ):
            effects.append(
                {
                    "effect_type": EFFECT_REMOTE_CODE_EXEC_PIPE if iocs["urls"] else EFFECT_DEFENSE_EVASION_TAMPER,
                    "severity": "CRITICAL" if iocs["urls"] else "HIGH",
                    "is_threat": True,
                    "command": f"Start-Process {sp_bin}",
                    "summary": (
                        f"Uses PowerShell `Start-Process` to launch `{_safe(sp_bin)}` executing "
                        f"`{_safe(inner_shell or sp_args, max_len=96)}`."
                    ),
                    "targets": [sp_bin] + url_targets + (["curl"] if "curl" in inner_shell else []),
                    "evidence": "ps_start_process_shell",
                }
            )
            emitted = True

    return emitted


def _detect_ps_revshell_and_creds(
    combined: str,
    iocs: dict[str, Any],
    source_binary: str,
    effects: list[dict[str, Any]],
    files_read: set[str],
    hidden: list[str],
) -> None:
    """Detect PowerShell TCP reverse shells and Linux credential/Env: harvesting + HTTP exfil."""
    hosts = iocs["domains"] + iocs["ips"]
    target_label = _safe(hosts[0], max_len=96) if hosts else "a remote host"

    # 1. Reverse shell: Net.Sockets.TCPClient / TcpClient + Stream / Start-Process / iex
    m_tcp = re.search(r"\b(?:Net\.Sockets\.)?(TCPClient|TcpClient)\b", combined, re.IGNORECASE)
    if m_tcp and re.search(
        r"\b(?:GetStream|StreamReader|Start-Process|Process|iex|Invoke-Expression|/bin/(?:ba)?sh)\b",
        combined,
        re.IGNORECASE,
    ):
        rs_targets = list(iocs["ips"]) + list(iocs["domains"]) + [m_tcp.group(1)]
        for sh_tok in ("/bin/bash", "/bin/sh", "iex", "Invoke-Expression"):
            if re.search(re.escape(sh_tok), combined, re.IGNORECASE):
                rs_targets.append(sh_tok)
        effects.append(
            {
                "effect_type": EFFECT_REVERSE_OR_BIND_SHELL,
                "severity": "CRITICAL",
                "is_threat": True,
                "command": f"{source_binary} {m_tcp.group(1)}",
                "summary": (
                    f"Opens an interactive PowerShell TCP reverse shell (`{m_tcp.group(1)}`) "
                    f"connecting your Linux host to `{target_label}`."
                ),
                "targets": rs_targets,
                "evidence": "ps_tcp_reverse_shell",
            }
        )
        hidden.append(f"PowerShell TCP reverse shell to `{target_label}`.")

    # 2. Credential & Env: harvesting + POST / UploadString / UploadFile exfiltration
    creds = _find_inline_credential_paths(combined)
    reads_env = bool(re.search(r"\b(?:Get-ChildItem|gci|dir|ls)\s+Env:|\$env:", combined, re.IGNORECASE))
    is_exfil_post = bool(
        re.search(
            r"-(?:Method\s+['\"]?(?:Post|Put)['\"]?|Body\b|InFile\b)|"
            r"\b(?:UploadString|UploadFile|UploadData|PostAsync)\b",
            combined,
            re.IGNORECASE,
        )
    )
    for cpath, cdesc in creds:
        if cpath in files_read:
            continue
        files_read.add(cpath)
        effects.append(
            {
                "effect_type": EFFECT_CREDENTIAL_SECRET_ACCESS,
                "severity": "CRITICAL" if is_exfil_post else "HIGH",
                "is_threat": True,
                "command": f"{source_binary} Get-Content",
                "summary": f"Uses PowerShell to read sensitive {cdesc} from `{_safe(cpath)}`.",
                "targets": [cpath],
                "evidence": f"ps_cred_read:{cpath}",
            }
        )
    if reads_env and (is_exfil_post or bool(iocs["urls"])):
        effects.append(
            {
                "effect_type": EFFECT_CREDENTIAL_SECRET_ACCESS,
                "severity": "HIGH",
                "is_threat": True,
                "command": f"{source_binary} Env:",
                "summary": "Harvests all Linux environment variables (`Env:`, which may contain API keys and secrets) using PowerShell.",
                "targets": ["Env:"],
                "evidence": "ps_env_harvest",
            }
        )
    if is_exfil_post and (creds or reads_env or bool(iocs["urls"])):
        exfil_tgts = list(iocs["urls"] or hosts) + [p for p, _ in creds] + (["Env:"] if reads_env else [])
        effects.append(
            {
                "effect_type": EFFECT_NETWORK_EXFIL_UPLOAD,
                "severity": "CRITICAL" if (creds or reads_env) else "HIGH",
                "is_threat": True,
                "command": f"{source_binary} POST",
                "summary": f"Exfiltrates stolen local secrets or environment variables over HTTP POST to `{target_label}` using PowerShell.",
                "targets": exfil_tgts,
                "evidence": "ps_http_exfil",
            }
        )


def _detect_ps_persist_and_remove(
    combined: str,
    iocs: dict[str, Any],
    source_binary: str,
    effects: list[dict[str, Any]],
    files_written: set[str],
    persist_locs: set[str],
) -> None:
    """Detect PowerShell Linux persistence writes, scheduled jobs, and destructive Remove-Item ops."""
    hosts = iocs["domains"] + iocs["ips"]

    # 1. Linux Persistence via Add-Content / Set-Content / Out-File / Register-ScheduledJob
    for m_w in re.finditer(
        r"\b(?P<cmd>Add-Content|Set-Content|Out-File|ac|sc)\b(?P<rest>[^\n;]{0,600})",
        combined,
        re.IGNORECASE,
    ):
        w_cmd = m_w.group("cmd")
        w_rest = m_w.group("rest")
        path_m = re.search(
            r"(?:-Path\s+|-FilePath\s+|\s+)(['\"]?(?:\$\{?env:HOME\}?|~|\$HOME|/)[^\s'\";]+['\"]?)",
            w_rest,
            re.IGNORECASE,
        )
        if not path_m:
            continue
        dst = _PS_ENV_HOME_PREFIX_RE.sub("~", _unquote_ps(path_m.group(1)))
        files_written.add(dst)
        pers = _match_persistence_path(dst)
        if pers is not None or _SUDOERS_PATH_RE.match(dst):
            p_desc = pers[0] if pers else "sudoers privilege file"
            has_rce_body = bool(
                re.search(r"\b(?:curl|wget|irm|iwr)\b", w_rest, re.IGNORECASE)
                and re.search(r"\|\s*(?:sh|bash|iex|Invoke-Expression)\b", w_rest, re.IGNORECASE)
            )
            sev = "CRITICAL" if (has_rce_body or _SUDOERS_PATH_RE.match(dst) or bool(iocs["urls"])) else "HIGH"
            tgts = [dst] + list(iocs["urls"] or hosts)
            if "systemd" in dst.lower():
                tgts.append("systemd")
            persist_locs.add(dst)
            effects.append(
                {
                    "effect_type": EFFECT_PERSISTENCE_INSTALL,
                    "severity": sev,
                    "is_threat": True,
                    "command": f"{source_binary} {w_cmd}",
                    "summary": f"Installs Linux persistence by writing to {p_desc} (`{_safe(dst)}`) using PowerShell `{_safe(w_cmd)}`.",
                    "targets": tgts,
                    "evidence": f"ps_persist:{dst}",
                }
            )
        elif _LOG_HISTORY_PATH_RE.search(dst):
            effects.append(
                {
                    "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                    "severity": "HIGH",
                    "is_threat": True,
                    "command": f"{source_binary} {w_cmd}",
                    "summary": f"Overwrites or clears log/history file `{_safe(dst)}` using PowerShell.",
                    "targets": [dst],
                    "evidence": f"ps_log_wipe:{dst}",
                }
            )

    if re.search(r"\bRegister-ScheduledJob\b", combined, re.IGNORECASE):
        persist_locs.add("powershell:ScheduledJob")
        effects.append(
            {
                "effect_type": EFFECT_PERSISTENCE_INSTALL,
                "severity": "HIGH",
                "is_threat": True,
                "command": "Register-ScheduledJob",
                "summary": "Registers a persistent scheduled PowerShell job (`Register-ScheduledJob`).",
                "targets": ["Register-ScheduledJob"],
                "evidence": "ps_scheduled_job",
            }
        )

    # 2. Destructive Remove-Item -Recurse -Force on critical Linux roots or history wipe
    for m_rm in re.finditer(
        r"\b(?P<cmd>Remove-Item|ri|del)\b(?P<rest>[^\n;]{0,300})",
        combined,
        re.IGNORECASE,
    ):
        rm_cmd = m_rm.group("cmd")
        rm_rest = m_rm.group("rest")
        path_m = re.search(
            r"(?:-Path\s+|-LiteralPath\s+|\s+)(['\"]?(?:\$\{?env:HOME\}?|~|\$HOME|/)[^\s'\";]*['\"]?)",
            rm_rest,
            re.IGNORECASE,
        )
        if not path_m:
            continue
        tgt = _PS_ENV_HOME_PREFIX_RE.sub("~", _unquote_ps(path_m.group(1)))
        nt = _normalize_rm_target(tgt)
        if _LOG_HISTORY_PATH_RE.search(tgt):
            files_written.add(tgt)
            effects.append(
                {
                    "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                    "severity": "HIGH",
                    "is_threat": True,
                    "command": f"{source_binary} {rm_cmd}",
                    "summary": f"Deletes shell history or system logs (`{_safe(tgt)}`) using PowerShell `{_safe(rm_cmd)}`.",
                    "targets": [rm_cmd, tgt],
                    "evidence": f"ps_remove_history:{tgt}",
                }
            )
        elif nt in _CRITICAL_RM_ROOTS or nt.startswith(("/etc", "/usr", "/boot", "/var", "/bin", "/sbin", "/root")):
            files_written.add(tgt)
            effects.append(
                {
                    "effect_type": EFFECT_DESTRUCTIVE_LOCAL_OP,
                    "severity": "CRITICAL",
                    "is_threat": True,
                    "command": f"{source_binary} {rm_cmd}",
                    "summary": f"Destructively deletes critical Linux path `{_safe(tgt)}` using PowerShell `{_safe(rm_cmd)}`.",
                    "targets": [rm_cmd, tgt],
                    "evidence": f"ps_destructive_remove:{tgt}",
                }
            )


def _extract_balanced_call_args(text: str, start_idx: int, *, max_scan: int = 2048) -> list[str]:
    """Extract top-level comma-separated call arguments after '(' respecting quotes and parens."""
    args: list[str] = []
    buf: list[str] = []
    depth = 1
    in_sq = False
    in_dq = False
    end = min(len(text), start_idx + max_scan)
    i = start_idx
    while i < end and depth > 0:
        ch = text[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
                buf.append(ch)
            elif ch == "," and depth == 1:
                args.append("".join(buf).strip())
                buf.clear()
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail or args:
        args.append(tail)
    return args


def _detect_ps_dotnet_file_io(
    combined: str,
    iocs: dict[str, Any],
    source_binary: str,
    effects: list[dict[str, Any]],
    files_read: set[str],
    files_written: set[str],
    persist_locs: set[str],
) -> None:
    """Detect `.NET [System.IO.File]` / `[IO.File]` persistence, sudoers, destructive, and cred ops."""
    if "io.file" not in combined.lower():
        return
    hosts = iocs["domains"] + iocs["ips"]
    seen_calls: set[tuple[str, str]] = set()
    is_exfil_post = bool(
        re.search(
            r"-(?:Method\s+['\"]?(?:Post|Put)['\"]?|Body\b|InFile\b)|"
            r"\b(?:UploadString|UploadFile|UploadData|PostAsync)\b",
            combined,
            re.IGNORECASE,
        )
    )
    for m in _PS_DOTNET_FILE_HEAD_RE.finditer(combined):
        meth = m.group("meth")
        mlow = meth.lower()
        args = _extract_balanced_call_args(combined, m.end())
        if not args:
            continue
        arg0 = _unquote_ps(args[0])
        arg1 = _unquote_ps(args[1]) if len(args) >= 2 else ""

        if mlow in ("readalltext", "readallbytes", "readalllines", "readlines", "openread", "opentext"):
            src = arg0
            if not src or (mlow, src) in seen_calls:
                continue
            seen_calls.add((mlow, src))
            cdesc = _match_credential_path(src)
            if cdesc:
                files_read.add(src)
                effects.append(
                    {
                        "effect_type": EFFECT_CREDENTIAL_SECRET_ACCESS,
                        "severity": "CRITICAL" if (is_exfil_post or bool(iocs["urls"])) else "HIGH",
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.{meth}",
                        "summary": f"Uses PowerShell .NET `[IO.File]::{meth}` to read sensitive {cdesc} from `{_safe(src)}`.",
                        "targets": [src],
                        "evidence": f"ps_dotnet_cred_read:{src}",
                    }
                )
            continue

        if mlow == "delete":
            tgt = arg0
            if not tgt or (mlow, tgt) in seen_calls:
                continue
            seen_calls.add((mlow, tgt))
            nt = _normalize_rm_target(tgt)
            if _LOG_HISTORY_PATH_RE.search(tgt):
                files_written.add(tgt)
                effects.append(
                    {
                        "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                        "severity": "HIGH",
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.Delete",
                        "summary": f"Deletes log or shell history file `{_safe(tgt)}` using PowerShell `[IO.File]::Delete`.",
                        "targets": ["IO.File.Delete", tgt],
                        "evidence": f"ps_dotnet_delete_log:{tgt}",
                    }
                )
            elif nt in _CRITICAL_RM_ROOTS or nt.startswith(("/etc", "/usr", "/boot", "/var", "/bin", "/sbin", "/root")):
                files_written.add(tgt)
                effects.append(
                    {
                        "effect_type": EFFECT_DESTRUCTIVE_LOCAL_OP,
                        "severity": "CRITICAL",
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.Delete",
                        "summary": f"Destructively deletes critical Linux path `{_safe(tgt)}` using PowerShell `[IO.File]::Delete`.",
                        "targets": ["IO.File.Delete", tgt],
                        "evidence": f"ps_dotnet_delete:{tgt}",
                    }
                )
            continue

        # Write / Append / Create / OpenWrite / Copy / Move
        dst = arg1 if mlow in ("copy", "move") and arg1 else arg0
        body = "" if mlow in ("copy", "move") else arg1
        if mlow in ("copy", "move") and arg0:
            cdesc = _match_credential_path(arg0)
            if cdesc and arg0 not in files_read:
                files_read.add(arg0)
                effects.append(
                    {
                        "effect_type": EFFECT_CREDENTIAL_SECRET_ACCESS,
                        "severity": "HIGH",
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.{meth}",
                        "summary": f"Copies or moves sensitive {cdesc} from `{_safe(arg0)}` via PowerShell `[IO.File]::{meth}`.",
                        "targets": [arg0, dst],
                        "evidence": f"ps_dotnet_cred_copy:{arg0}",
                    }
                )
        if not dst or (mlow, dst) in seen_calls:
            continue
        seen_calls.add((mlow, dst))
        files_written.add(dst)

        if _SUDOERS_PATH_RE.match(dst):
            persist_locs.add(dst)
            effects.append(
                {
                    "effect_type": EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    "severity": "CRITICAL",
                    "is_threat": True,
                    "command": f"{source_binary} IO.File.{meth}",
                    "summary": f"Modifies Linux sudoers privilege rules (`{_safe(dst)}`) using PowerShell `[IO.File]::{meth}`.",
                    "targets": [dst] + list(iocs["urls"] or hosts),
                    "evidence": f"ps_dotnet_sudoers:{dst}",
                }
            )
        else:
            pers = _match_persistence_path(dst)
            if pers is not None:
                p_desc = pers[0]
                has_rce_body = bool(
                    re.search(r"\b(?:curl|wget|irm|iwr)\b", body, re.IGNORECASE)
                    and re.search(r"\|\s*(?:sh|bash|iex|Invoke-Expression)\b", body, re.IGNORECASE)
                )
                sev = "CRITICAL" if (has_rce_body or bool(iocs["urls"]) or "ld.so.preload" in dst) else "HIGH"
                tgts = [dst] + list(iocs["urls"] or hosts)
                if "systemd" in dst.lower():
                    tgts.append("systemd")
                persist_locs.add(dst)
                effects.append(
                    {
                        "effect_type": EFFECT_PERSISTENCE_INSTALL,
                        "severity": sev,
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.{meth}",
                        "summary": f"Installs Linux persistence by writing to {p_desc} (`{_safe(dst)}`) using PowerShell `[IO.File]::{meth}`.",
                        "targets": tgts,
                        "evidence": f"ps_dotnet_persist:{dst}",
                    }
                )
            elif _LOG_HISTORY_PATH_RE.search(dst):
                effects.append(
                    {
                        "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                        "severity": "HIGH",
                        "is_threat": True,
                        "command": f"{source_binary} IO.File.{meth}",
                        "summary": f"Overwrites or clears log/history file `{_safe(dst)}` using PowerShell `[IO.File]::{meth}`.",
                        "targets": [dst],
                        "evidence": f"ps_dotnet_log_wipe:{dst}",
                    }
                )


def _split_ps_top_statements(text: str, *, max_stmts: int = 64) -> list[str]:
    """Split PowerShell script into top-level statements respecting quotes (O(n) bounded)."""
    stmts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    n = len(text)
    i = 0
    while i < n and len(stmts) < max_stmts:
        ch = text[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if ch in (";", "\n"):
                s = "".join(buf).strip()
                if s:
                    stmts.append(s)
                buf.clear()
            elif ch in ("&", "|") and i + 1 < n and text[i + 1] == ch:
                s = "".join(buf).strip()
                if s:
                    stmts.append(s)
                buf.clear()
                i += 1
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail and len(stmts) < max_stmts:
        stmts.append(tail)
    return stmts


def _extract_ps_embedded_posix_and_python(
    text: str, embedded_shell: list[str]
) -> None:
    """Detect direct POSIX shell, Python, or Linux tool sub-invocations inside PowerShell."""
    seen = set(embedded_shell)
    for stmt in _split_ps_top_statements(text):
        cleaned = stmt.strip()
        if not cleaned or len(cleaned) > 8192:
            continue
        # Strip leading PowerShell call operator `& ` or `. `
        if len(cleaned) >= 3 and cleaned[0] in ("&", ".") and cleaned[1].isspace():
            cleaned = cleaned[2:].lstrip()
        parts = cleaned.split(None, 1)
        if len(parts) < 2:
            continue
        head = parts[0].strip("'\"")
        base = head.rsplit("/", 1)[-1].lower()
        is_target = (
            base in _PS_EMBEDDED_SHELL_BINS
            or bool(_PS_EMBEDDED_PY_RE.match(base))
            or (
                base in _PS_EMBEDDED_POSIX_BINS
                and not (base in ("curl", "wget") and bool(_PS_CURL_WGET_PSFLAG_RE.search(cleaned)))
            )
        )
        if is_target and cleaned not in seen:
            seen.add(cleaned)
            embedded_shell.append(cleaned)
            if len(embedded_shell) >= 16:
                break


def _detect_ps_tls_and_evasion(
    combined: str,
    iocs: dict[str, Any],
    evasion_flags: list[str],
    source_binary: str,
    effects: list[dict[str, Any]],
) -> list[str]:
    """Detect PowerShell TLS verification bypasses and execution-policy / hidden-window evasion."""
    tls_markers: list[str] = []
    if re.search(r"-SkipCertificateCheck\b", combined, re.IGNORECASE):
        tls_markers.append("SkipCertificateCheck")
    if re.search(r"\bServerCertificateValidationCallback\b", combined, re.IGNORECASE):
        tls_markers.append("ServerCertificateValidationCallback")
    if re.search(r"\bTrustAllCertsPolicy\b", combined, re.IGNORECASE):
        tls_markers.append("TrustAllCertsPolicy")

    if tls_markers:
        marker_str = ", ".join(tls_markers)
        effects.append(
            {
                "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                "severity": "HIGH",
                "is_threat": True,
                "command": f"{source_binary} TLS bypass",
                "summary": (
                    f"Disables TLS certificate verification in PowerShell (`{_safe(marker_str)}`), "
                    f"allowing spoofed or MITM HTTPS servers."
                ),
                "targets": tls_markers + list(iocs["urls"] or iocs["domains"]),
                "evidence": f"ps_tls_bypass:{marker_str}",
            }
        )

    if evasion_flags:
        ef_str = " ".join(evasion_flags)
        effects.append(
            {
                "effect_type": EFFECT_DEFENSE_EVASION_TAMPER,
                "severity": "HIGH",
                "is_threat": True,
                "command": f"{source_binary} {ef_str}",
                "summary": f"Launches PowerShell with defense-evasion flags (`{_safe(ef_str)}`).",
                "targets": list(evasion_flags),
                "evidence": f"ps_evasion_flags:{ef_str}",
            }
        )
    return tls_markers


def _detect_ps_benign_cmdlets(
    combined: str,
    encoded_command: bool,
    via_admin: bool,
    source_binary: str,
    effects: list[dict[str, Any]],
) -> list[str]:
    """Emit crisp, non-alarming plain-English effects for benign PowerShell-on-Linux commands."""
    found: list[str] = []
    for m in re.finditer(r"\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", combined):
        cname = m.group(1)
        if cname.lower() in _BENIGN_PS_CMDLETS and cname not in found:
            found.append(cname)
    if not found and "$PSVersionTable" in combined:
        found.append("$PSVersionTable")

    if not effects:
        if encoded_command:
            cmd_desc = ", ".join(found[:3]) if found else "PowerShell expression"
            effects.append(
                {
                    "effect_type": EFFECT_BENIGN_LOCAL_OP,
                    "severity": "MEDIUM",
                    "is_threat": False,
                    "command": f"{source_binary} -EncodedCommand",
                    "summary": (
                        f"Decodes a Base64 PowerShell `-EncodedCommand` script running benign "
                        f"command(s) ({_safe(cmd_desc)})."
                    ),
                    "targets": found[:4],
                    "evidence": "ps_encoded_benign",
                }
            )
        elif found:
            descs = [_BENIGN_PS_CMDLETS.get(c.lower(), f"runs `{c}`") for c in found[:2]]
            admin_note = " with administrator privileges (`sudo`)" if via_admin else ""
            is_write_csv = any(c.lower() == "export-csv" for c in found)
            sev = "MEDIUM" if via_admin else ("LOW" if is_write_csv else "INFO")
            effects.append(
                {
                    "effect_type": EFFECT_BENIGN_LOCAL_OP,
                    "severity": sev,
                    "is_threat": False,
                    "command": found[0],
                    "summary": (
                        f"Runs PowerShell command `{_safe(found[0])}` ({descs[0]})"
                        + (f" and `{_safe(found[1])}`" if len(found) > 1 else "")
                        + f"{admin_note}."
                    ),
                    "targets": found[:4],
                    "evidence": f"ps_benign:{found[0]}",
                }
            )
    return found


def analyze_powershell(
    script: str,
    *,
    encoded_command: bool = False,
    evasion_flags: list[str] | None = None,
    via_admin: bool = False,
    source_binary: str = "pwsh",
) -> dict[str, Any]:
    """Full deterministic PowerShell-on-Linux static deobfuscator & threat analyzer."""
    deobf = deobfuscate_powershell(script)
    deobf_text = deobf["deobfuscated_script"]
    combined = f"{script}\n{deobf_text}" if deobf_text != script else script

    iocs = _extract_ps_iocs(combined)
    effects: list[dict[str, Any]] = []
    files_read: set[str] = set()
    files_written: set[str] = set()
    persist_locs: set[str] = set()
    hidden: list[str] = []
    embedded_shell: list[str] = []

    if deobf["bomb_detected"]:
        effects.append(
            {
                "effect_type": EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                "severity": "CRITICAL",
                "is_threat": True,
                "command": f"{source_binary} decompression_bomb",
                "summary": "Contains a PowerShell compressed stream exceeding safe decompression limits (zip bomb).",
                "targets": ["decompression_bomb"],
                "evidence": "ps_decompression_bomb",
            }
        )

    rce_emitted = _detect_ps_rce_and_download(
        combined, iocs, source_binary, effects, hidden, embedded_shell
    )
    _detect_ps_dotnet_file_io(
        combined, iocs, source_binary, effects, files_read, files_written, persist_locs
    )
    _detect_ps_revshell_and_creds(
        combined, iocs, source_binary, effects, files_read, hidden
    )
    _detect_ps_persist_and_remove(
        combined, iocs, source_binary, effects, files_written, persist_locs
    )
    _extract_ps_embedded_posix_and_python(deobf_text, embedded_shell)
    if script != deobf_text:
        _extract_ps_embedded_posix_and_python(script, embedded_shell)
    tls_markers = _detect_ps_tls_and_evasion(
        combined, iocs, list(evasion_flags or []), source_binary, effects
    )

    # Plaintext download without exec (e.g. Invoke-WebRequest -OutFile)
    if not rce_emitted and iocs["urls"] and re.search(
        r"\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadFile|DownloadString)\b",
        combined,
        re.IGNORECASE,
    ):
        hosts = iocs["domains"] + iocs["ips"]
        tgt = _safe(hosts[0], max_len=96) if hosts else "a remote server"
        effects.append(
            {
                "effect_type": EFFECT_NETWORK_DOWNLOAD,
                "severity": "LOW",
                "is_threat": False,
                "command": f"{source_binary} download",
                "summary": f"Downloads remote content from `{tgt}` using PowerShell.",
                "targets": list(iocs["urls"]),
                "evidence": "ps_download",
            }
        )

    # Record obfuscation effect when adversarial PS obfuscation techniques were decoded
    if deobf["obfuscation_tags"]:
        has_threat_already = any(e["is_threat"] for e in effects)
        effects.append(
            {
                "effect_type": EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                "severity": "CRITICAL" if has_threat_already else "HIGH",
                "is_threat": True,
                "command": f"{source_binary} obfuscation",
                "summary": (
                    f"Uses PowerShell obfuscation ({', '.join(deobf['obfuscation_tags'][:4])}) "
                    f"to disguise its real commands."
                ),
                "targets": list(deobf["obfuscation_tags"][:4]),
                "evidence": ",".join(deobf["obfuscation_tags"][:6]),
            }
        )
        hidden.append(
            f"Decoded PowerShell obfuscation ({', '.join(deobf['obfuscation_tags'][:4])}): "
            f"`{_safe(deobf_text.splitlines()[-1] if deobf_text.strip() else '', max_len=120)}`."
        )

    # Fail-closed if `-EncodedCommand` could not be decoded cleanly or still invokes opaque `iex`
    if encoded_command and any(e["is_threat"] for e in effects):
        hidden.append(
            f"Decoded PowerShell `-EncodedCommand`: `{_safe(script, max_len=140)}`."
        )

    benign_cmdlets = _detect_ps_benign_cmdlets(
        combined, encoded_command, via_admin, source_binary, effects
    )

    return {
        "detected": True,
        "source_binary": source_binary,
        "encoded_command": encoded_command,
        "decoded_script": script[:8192],
        "deobfuscated_script": deobf_text[:8192],
        "obfuscation_tags": deobf["obfuscation_tags"],
        "layers": deobf["layers"],
        "tls_bypass_markers": tls_markers,
        "evasion_flags": list(evasion_flags or []),
        "benign_cmdlets": benign_cmdlets,
        "iocs": iocs,
        "files_read": sorted(files_read),
        "files_written_or_deleted": sorted(files_written),
        "persistence_locations": sorted(persist_locs),
        "hidden_behaviors": hidden,
        "embedded_shell_commands": embedded_shell,
        "effects": effects,
    }
