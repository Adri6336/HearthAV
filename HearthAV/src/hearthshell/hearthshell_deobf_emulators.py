# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar B safe static emulators (printf, tr, sed, awk, xxd, Python/Perl/JS/Ruby)."""

from __future__ import annotations

import ast as py_ast
import base64
import binascii
import codecs
import re
from dataclasses import dataclass, field
from typing import Any

import hearthshell_parser as hs_parser
from hearthshell_deobf_env import (
    AbsEnv,
    AbsVal,
    BENIGN_EVAL_ALLOWLIST,
    CANONICAL_LINUX_BINARIES,
    ENV_HOOK_CATALOG,
    MAX_BRACE_EXPANSIONS,
    MAX_DECOMPRESSED_BYTES,
    MAX_DECOMPRESSION_RATIO,
    MAX_EVAL_STEPS,
    MAX_EXTRACTED_ARTIFACTS,
    MAX_FUNC_CALL_DEPTH,
    MAX_NAMEREF_DEPTH,
    MAX_PRINTF_WIDTH,
    MAX_STRING_LEN,
    MAX_UNWRAP_LAYERS,
    _ARITH_EMBED_HINT_RE,
    _ArithEvaluator,
    _BASE64_DIGITS,
    _BASH_FUNC_RE,
    _BENIGN_SOURCE_PATHS,
    _CANONICAL_BASENAMES,
    _CORE_LINUX_TOOLS,
    _DecompressionBombError,
    _EMBEDDED_INTERPRETERS,
    _IDENT_RE,
    _REMOTE_FETCH_CMDS,
    _RUNTIME_PROBE_CMDS,
    _SBIN_ONLY_TOOLS,
    _SCRIPT_BEARING_ENV_HOOKS,
    _SENSITIVE_SHADOW_COMMANDS,
    _SHELL_INTERPRETERS,
    _UNTRUSTED_PATH_PREFIXES,
    _WRAPPER_CMDS,
    _build_canonical_binary_catalog,
    _cap_str,
    _compile_bash_glob,
    _glob_fullmatch,
    _glob_nfa_step,
    _glob_prefix_match_len,
    _glob_tok_matches,
    _match_path_glob,
    _parse_bash_int_literal,
    _reverse_compiled_glob,
    _safe_decompress_stream,
    _safe_int_token,
    _to_int64,
    bash_case_modify,
    bash_pattern_subst,
    bash_strip_affix,
    resolve_static_command_glob,
    split_posix_ifs,
)


# ============================================================================
# GNU echo -e / printf / Data-Transform Pipeline Emulators (Pure Python)
# ============================================================================


def _decode_echo_e_escapes(s: str) -> tuple[str, bool]:
    """Exact GNU echo -e escape semantics (RS-04: octal REQUIRES leading \\0NNN)."""
    out: list[str] = []
    i = 0
    n = len(s)
    stop = False
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = s[i + 1]
        if nxt == "c":
            stop = True
            break
        simple = {
            "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
            "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\",
        }
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt == "0":
            j = i + 2
            while j < n and j < i + 5 and s[j] in "01234567":
                j += 1
            val = int(s[i + 2 : j], 8) if j > i + 2 else 0
            out.append(chr(val & 0xFF))
            i = j
            continue
        if nxt == "x":
            j = i + 2
            while j < n and j < i + 4 and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                out.append(chr(int(s[i + 2 : j], 16) & 0xFF))
                i = j
                continue
        if nxt in ("u", "U"):
            maxd = 4 if nxt == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + maxd and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                cp = int(s[i + 2 : j], 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                i = j
                continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out), stop


def _decode_printf_escapes(s: str) -> str:
    """Exact GNU printf format-string escapes (RS-04: \\NNN octal without leading 0)."""
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = s[i + 1]
        simple = {
            "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
            "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
            "\\": "\\", '"': '"', "'": "'",
        }
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt in "01234567":
            j = i + 1
            while j < n and j < i + 4 and s[j] in "01234567":
                j += 1
            out.append(chr(int(s[i + 1 : j], 8) & 0xFF))
            i = j
            continue
        if nxt == "x":
            j = i + 2
            while j < n and j < i + 4 and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                out.append(chr(int(s[i + 2 : j], 16) & 0xFF))
                i = j
                continue
        if nxt in ("u", "U"):
            maxd = 4 if nxt == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + maxd and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                cp = int(s[i + 2 : j], 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                i = j
                continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out)


def _safe_int_dec(raw: str, default: int | None = None, base: int = 10, max_digits: int = 18) -> int | None:
    """Parse an untrusted integer token safely with bounded digit length."""
    t = raw.strip()
    if not t:
        return default
    digits = t[1:] if t[0] in ("+", "-") else t
    if not digits or len(digits) > max_digits:
        return default
    try:
        return int(t, base)
    except ValueError:
        return default


def _emulate_printf(fmt: str, args: list[str]) -> str:
    """Emulate GNU printf format string application with width cap."""
    out: list[str] = []
    arg_idx = 0
    passes = 0
    spec_re = re.compile(r"%([-+# 0']*)(\d*)(?:\.(\d*))?([%sbdioxXucfgq])")

    def _get_arg() -> str:
        nonlocal arg_idx
        if arg_idx < len(args):
            a = args[arg_idx]
            arg_idx += 1
            return a
        return ""

    def _to_int_arg(raw: str) -> int:
        if not raw:
            return 0
        if len(raw) >= 2 and raw[0] in ("'", '"'):
            return ord(raw[1])
        try:
            v = _safe_int_dec(raw, default=0, base=0, max_digits=18)
            return v if v is not None else 0
        except ValueError:
            return 0

    while passes < 256:
        passes += 1
        start_arg_idx = arg_idx
        i = 0
        n = len(fmt)
        stopped = False
        while i < n:
            if fmt[i] == "%":
                m = spec_re.match(fmt, i)
                if m:
                    flags, w_str, p_str, conv = m.groups()
                    w_val = _safe_int_dec(w_str, default=MAX_PRINTF_WIDTH) if w_str else 0
                    p_val = _safe_int_dec(p_str, default=MAX_PRINTF_WIDTH) if p_str else None
                    width = min(w_val if w_val is not None else MAX_PRINTF_WIDTH, MAX_PRINTF_WIDTH)
                    prec = min(p_val if p_val is not None else MAX_PRINTF_WIDTH, MAX_PRINTF_WIDTH) if p_str else None
                    i = m.end()
                    if conv == "%":
                        out.append("%")
                        continue
                    a = _get_arg()
                    if conv == "s":
                        val = a[:prec] if prec is not None else a
                    elif conv == "b":
                        val, stop_b = _decode_echo_e_escapes(a)
                        out.append(val)
                        if stop_b:
                            stopped = True
                            break
                        continue
                    elif conv == "c":
                        val = a[0] if a else ""
                    elif conv in ("d", "i", "u"):
                        val = str(_to_int_arg(a))
                    elif conv == "x":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "x")
                    elif conv == "X":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "X")
                    elif conv == "o":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "o")
                    elif conv == "q":
                        val = "'" + a.replace("'", "'\\''") + "'"
                    else:
                        val = a
                    if width > len(val):
                        pad = "0" if ("0" in flags and "-" not in flags and conv in "diuxXo") else " "
                        val = val.ljust(width, pad) if "-" in flags else val.rjust(width, pad)
                    out.append(val)
                    continue
            if fmt[i] == "\\":
                # Decode single escape sequence
                j = i + 1
                if j < n:
                    nxt = fmt[j]
                    if nxt in "01234567":
                        k = j
                        while k < n and k < j + 3 and fmt[k] in "01234567":
                            k += 1
                        out.append(chr(int(fmt[j:k], 8) & 0xFF))
                        i = k
                        continue
                    if nxt == "x":
                        k = j + 1
                        while k < n and k < j + 3 and fmt[k] in "0123456789abcdefABCDEF":
                            k += 1
                        if k > j + 1:
                            out.append(chr(int(fmt[j + 1 : k], 16) & 0xFF))
                            i = k
                            continue
                    if nxt in ("u", "U"):
                        maxd = 4 if nxt == "u" else 8
                        k = j + 1
                        while k < n and k < j + 1 + maxd and fmt[k] in "0123456789abcdefABCDEF":
                            k += 1
                        if k > j + 1:
                            cp = int(fmt[j + 1 : k], 16)
                            out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                            i = k
                            continue
                    out.append(_decode_printf_escapes(fmt[i : i + 2]))
                    i += 2
                    continue
            out.append(fmt[i])
            i += 1
        if stopped or arg_idx >= len(args) or arg_idx == start_arg_idx:
            break
    return _cap_str("".join(out))


def _expand_tr_set(spec: str) -> str:
    """Expand POSIX tr character set (ranges a-z, classes [:lower:], escapes)."""
    classes = {
        "[:lower:]": "abcdefghijklmnopqrstuvwxyz",
        "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "[:digit:]": "0123456789",
        "[:alpha:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "[:alnum:]": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "[:space:]": " \t\n\r\v\f",
        "[:blank:]": " \t",
        "[:xdigit:]": "0123456789ABCDEFabcdef",
    }
    s = spec
    for k, v in classes.items():
        if k in s:
            s = s.replace(k, v)
    # Decode basic escapes first
    chars: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            esc = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
            if nxt in esc:
                chars.append(esc[nxt])
                i += 2
                continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and s[j] in "01234567":
                    j += 1
                chars.append(chr(int(s[i + 1 : j], 8) & 0xFF))
                i = j
                continue
            chars.append(nxt)
            i += 2
            continue
        chars.append(s[i])
        i += 1
    # Expand a-z ranges
    out: list[str] = []
    i = 0
    m = len(chars)
    while i < m:
        if i + 2 < m and chars[i + 1] == "-":
            lo, hi = ord(chars[i]), ord(chars[i + 2])
            if lo <= hi and (hi - lo) <= 256:
                out.extend(chr(c) for c in range(lo, hi + 1))
                i += 3
                continue
        out.append(chars[i])
        i += 1
    return "".join(out)


def _emulate_tr(data: str, argv: list[str]) -> str | None:
    delete = False
    squeeze = False
    complement = False
    sets: list[str] = []
    end_opts = False
    for arg in argv[1:]:
        if not end_opts and arg == "--":
            end_opts = True
            continue
        if not end_opts and arg.startswith("-") and len(arg) > 1:
            for fl in arg[1:]:
                if fl == "d":
                    delete = True
                elif fl == "s":
                    squeeze = True
                elif fl in ("c", "C"):
                    complement = True
        else:
            sets.append(arg)
    if not sets:
        return None
    s1 = _expand_tr_set(sets[0])
    s1_set = set(s1)
    if delete:
        if complement:
            res = "".join(ch for ch in data if ch in s1_set)
        else:
            res = "".join(ch for ch in data if ch not in s1_set)
        if squeeze and len(sets) >= 2:
            sq = set(_expand_tr_set(sets[1]))
            res = _squeeze_chars(res, sq)
        return res
    if len(sets) < 2:
        if squeeze:
            return _squeeze_chars(data, s1_set)
        return None
    s2 = _expand_tr_set(sets[1])
    if not s2:
        return None
    if complement:
        # Complement translation: map all chars NOT in s1 to last char of s2
        rep = s2[-1]
        res = "".join(ch if ch in s1_set else rep for ch in data)
    else:
        if len(s2) < len(s1):
            s2 = s2 + s2[-1] * (len(s1) - len(s2))
        table = {a: b for a, b in zip(s1, s2)}
        res = "".join(table.get(ch, ch) for ch in data)
    if squeeze:
        res = _squeeze_chars(res, set(s2))
    return res


def _squeeze_chars(s: str, sq: set[str]) -> str:
    out: list[str] = []
    prev: str | None = None
    for ch in s:
        if ch in sq and ch == prev:
            continue
        out.append(ch)
        prev = ch
    return "".join(out)


def _tcl_braces_to_shell_quotes(text: str) -> str:
    """Convert top-level Tcl brace-quoted arguments `{...}` into shell single-quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_dquote = False
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            i += 2
            continue
        if ch == '"':
            in_dquote = not in_dquote
            out.append(ch)
            i += 1
            continue
        if not in_dquote and ch == "{" and (i == 0 or text[i - 1] in " \t"):
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            if depth == 0:
                inner = text[i + 1 : j - 1]
                out.append("'" + inner.replace("'", "'\"'\"'") + "'")
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_expect_shell_cmds(script: str) -> list[str]:
    """Extract spawned/executed shell commands from an `expect -c` Tcl script."""
    stmts: list[str] = []
    buf: list[str] = []
    in_dquote = False
    brace_depth = 0
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "\\" and i + 1 < n:
            buf.append(script[i : i + 2])
            i += 2
            continue
        if not in_dquote and ch == "{":
            brace_depth += 1
            buf.append(ch)
            i += 1
            continue
        if not in_dquote and ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if brace_depth == 0 and ch == '"':
            in_dquote = not in_dquote
            buf.append(ch)
            i += 1
            continue
        if brace_depth == 0 and not in_dquote and ch in ";\n":
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)

    extracted: list[str] = []
    _expect_flags = frozenset({
        "-noecho", "-ignore", "-open", "-pty", "-nottyinit", "-nottycopy",
        "-console", "-keepnewline", "--",
    })
    for stmt in stmts:
        m = re.match(r"^(spawn|exec|system)\s+(.+)$", stmt, re.DOTALL)
        if not m:
            continue
        verb, rest = m.group(1), m.group(2).strip()
        if verb == "system":
            if (len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"') or (
                len(rest) >= 2 and rest[0] == "{" and rest[-1] == "}"
            ):
                rest = rest[1:-1]
            if rest.strip():
                extracted.append(rest.strip())
            continue
        # Strip leading Tcl/Expect flags (-noecho, -ignore SIGHUP, -keepnewline, --)
        rest_conv = _tcl_braces_to_shell_quotes(rest)
        parts = rest_conv.split()
        idx = 0
        while idx < len(parts):
            tok = parts[idx]
            if tok == "--":
                idx += 1
                break
            if tok == "-ignore" and idx + 1 < len(parts):
                idx += 2
                continue
            if tok in _expect_flags:
                idx += 1
                continue
            break
        if idx < len(parts):
            # Re-slice rest_conv starting at the first non-flag token preserving quotes
            cmd_tail = rest_conv
            for _ in range(idx):
                cmd_tail = cmd_tail.lstrip()
                sp = cmd_tail.find(" ")
                tb = cmd_tail.find("\t")
                cut = min(x for x in (sp, tb, len(cmd_tail)) if x >= 0)
                cmd_tail = cmd_tail[cut:].lstrip()
            if cmd_tail.strip():
                extracted.append(cmd_tail.strip())
    if not extracted and script.strip():
        extracted.append(_tcl_braces_to_shell_quotes(script.strip()))
    return extracted


_SED_MAX_OPS = 16
_SED_MAX_LINE_LEN = 8192
_SED_MAX_PAT_LEN = 256
_SED_MAX_BRACE_REPEAT = 32
_SED_MAX_BRANCH_PRODUCT = 32
_SED_MAX_CHOICE_POINTS = 4


class _SedBudgetExceeded(Exception):
    pass


def _is_safe_sed_regex(py_pat: str) -> tuple[bool, int]:
    """Validate that a translated sed regex cannot trigger ReDoS backtracking.

    Computes a conservative multiplicative backtracking branching product across
    ALL choice operators (`?`, `|`, `{lo,hi}` with hi > lo, and `*`/`+`/`{lo,}`),
    rejecting any pattern whose branching product exceeds 32 or total choice
    points exceeds 4 (in addition to banning nested quantifiers, backreferences,
    and >= 2 unbounded quantifiers).

    Returns (is_safe, unbounded_quantifier_count).
    """
    if not py_pat or len(py_pat) > _SED_MAX_PAT_LEN:
        return (False, 0)
    in_class = False
    # Each stack frame: [has_quant: bool, branch_count: int, has_inner_alt: bool]
    stack: list[list[Any]] = []
    top_branches = 1
    unbounded_count = 0
    brace_repeat_budget = 0
    branch_product = 1
    choice_points = 0
    i = 0
    n = len(py_pat)
    prev_was_quant = False

    def _add_choice(factor: int) -> bool:
        nonlocal branch_product, choice_points
        choice_points += 1
        if choice_points > _SED_MAX_CHOICE_POINTS:
            return False
        branch_product *= factor
        if branch_product > _SED_MAX_BRANCH_PRODUCT:
            return False
        return True

    while i < n:
        ch = py_pat[i]
        if ch == "\\":
            if i + 1 >= n:
                return (False, 0)
            nxt = py_pat[i + 1]
            # Reject backreferences \1..\9 and named \g
            if not in_class and (nxt.isdigit() or nxt == "g"):
                return (False, 0)
            prev_was_quant = False
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            prev_was_quant = False
            i += 1
            if i < n and py_pat[i] == "^":
                i += 1
            if i < n and py_pat[i] == "]":
                i += 1
            continue
        if ch == "(":
            if i + 1 < n and py_pat[i + 1] == "?":
                return (False, 0)
            if len(stack) >= 4:
                return (False, 0)
            stack.append([False, 1, False])
            prev_was_quant = False
            i += 1
            continue
        if ch == ")":
            if not stack:
                return (False, 0)
            grp_quant, grp_branches, grp_inner_alt = stack.pop()
            grp_alt = grp_branches > 1
            if grp_alt and not _add_choice(grp_branches):
                return (False, 0)
            if stack:
                stack[-1][0] = stack[-1][0] or grp_quant
                stack[-1][2] = stack[-1][2] or grp_alt or grp_inner_alt
            prev_was_quant = False
            if i + 1 < n and py_pat[i + 1] in "*+?{":
                if grp_quant or grp_alt or grp_inner_alt:
                    return (False, 0)
            i += 1
            continue
        if ch == "|":
            if stack:
                stack[-1][1] += 1
                if stack[-1][1] > _SED_MAX_BRANCH_PRODUCT:
                    return (False, 0)
            else:
                top_branches += 1
                if top_branches > _SED_MAX_BRANCH_PRODUCT:
                    return (False, 0)
            prev_was_quant = False
            i += 1
            continue
        if ch in "*+?":
            if prev_was_quant:
                return (False, 0)
            prev_was_quant = True
            if ch in "*+":
                unbounded_count += 1
                if unbounded_count >= 2:
                    return (False, 0)
                if not _add_choice(8):
                    return (False, 0)
            else:
                if not _add_choice(2):
                    return (False, 0)
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        if ch == "{":
            if prev_was_quant:
                return (False, 0)
            end = py_pat.find("}", i + 1)
            if end == -1:
                return (False, 0)
            body = py_pat[i + 1 : end]
            parts = body.split(",")
            if len(parts) > 2 or not parts[0].isdigit() or len(parts[0]) > 18:
                return (False, 0)
            lo = int(parts[0])
            if lo > _SED_MAX_BRACE_REPEAT:
                return (False, 0)
            if len(parts) == 2:
                if parts[1] == "":
                    unbounded_count += 1
                    if unbounded_count >= 2:
                        return (False, 0)
                    if not _add_choice(8):
                        return (False, 0)
                    brace_repeat_budget += lo
                elif parts[1].isdigit() and len(parts[1]) <= 18:
                    hi = int(parts[1])
                    if hi < lo or hi > _SED_MAX_BRACE_REPEAT:
                        return (False, 0)
                    if hi > lo and not _add_choice(hi - lo + 1):
                        return (False, 0)
                    brace_repeat_budget += hi
                else:
                    return (False, 0)
            else:
                brace_repeat_budget += lo
            if brace_repeat_budget > 64:
                return (False, 0)
            if stack:
                stack[-1][0] = True
            prev_was_quant = True
            i = end + 1
            continue
        prev_was_quant = False
        i += 1
    if in_class or stack:
        return (False, 0)
    if top_branches > 1 and not _add_choice(top_branches):
        return (False, 0)
    return (True, unbounded_count)


def _emulate_sed(data: str, argv: list[str]) -> str | None:
    if len(data) > MAX_STRING_LEN:
        return None
    exprs: list[str] = []
    extended = False
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-E", "-r", "--regexp-extended"):
            extended = True
            i += 1
        elif a == "-e" and i + 1 < len(argv):
            exprs.append(argv[i + 1])
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            if not exprs:
                exprs.append(a)
            i += 1
    if not exprs:
        return None

    # Split combined semicolon expressions safely
    ops: list[str] = []
    for e in exprs:
        cur: list[str] = []
        delim: str | None = None
        delim_count = 0
        j = 0
        while j < len(e):
            ch = e[j]
            if ch == "\\" and j + 1 < len(e):
                cur.append(e[j : j + 2])
                j += 2
                continue
            if delim is None:
                if ch in ("s", "y") and j + 1 < len(e) and not "".join(cur).strip():
                    delim = e[j + 1]
                    delim_count = 1
                    cur.append(ch)
                    cur.append(delim)
                    j += 2
                    continue
                if ch == ";":
                    part = "".join(cur).strip()
                    if part:
                        ops.append(part)
                    cur.clear()
                    j += 1
                    continue
            else:
                if ch == delim:
                    delim_count += 1
                    if delim_count == 3:
                        delim = None
            cur.append(ch)
            j += 1
        part = "".join(cur).strip()
        if part:
            ops.append(part)

    if len(ops) > _SED_MAX_OPS:
        return None

    lines = data.split("\n")
    trailing_nl = data.endswith("\n")
    if trailing_nl:
        lines = lines[:-1]
    if any(len(ln) > _SED_MAX_LINE_LEN for ln in lines):
        return None

    for op in ops:
        if len(op) < 4 or op[0] not in ("s", "y"):
            continue
        cmd = op[0]
        dlm = op[1]
        # Parse 2 delimiter-separated parts + flags
        segs: list[str] = []
        buf: list[str] = []
        j = 2
        while j < len(op) and len(segs) < 2:
            if op[j] == "\\" and j + 1 < len(op):
                buf.append(op[j : j + 2])
                j += 2
                continue
            if op[j] == dlm:
                segs.append("".join(buf))
                buf.clear()
                j += 1
                continue
            buf.append(op[j])
            j += 1
        if len(segs) < 2:
            continue
        flags = op[j:]
        if cmd == "y":
            src_s, dst_s = segs[0], segs[1]
            if len(src_s) == len(dst_s):
                tbl = str.maketrans(src_s, dst_s)
                lines = [ln.translate(tbl) for ln in lines]
        elif cmd == "s":
            pat, rep = segs[0], segs[1]
            if len(pat) > _SED_MAX_PAT_LEN or len(rep) > _SED_MAX_LINE_LEN:
                return None
            re_flags = re.IGNORECASE if ("i" in flags or "I" in flags) else 0
            count = 0 if "g" in flags else 1
            # Convert BRE \( \) to ERE ( ) if not -E/-r
            py_pat = pat
            if not extended:
                py_pat = py_pat.replace("(", r"\(").replace(")", r"\)")
                py_pat = py_pat.replace(r"\\(", "(").replace(r"\\)", ")")
            safe_re, unbounded_q = _is_safe_sed_regex(py_pat)
            if not safe_re:
                return None
            if unbounded_q > 0 and not py_pat.startswith("^"):
                if any(len(ln) > 1024 for ln in lines):
                    return None
            try:
                cre = re.compile(py_pat, re_flags)
            except re.error:
                return None

            new_lines: list[str] = []
            total_bytes = 0
            try:
                for ln in lines:
                    base_len = len(ln)
                    delta = [0]

                    def _make_rep(
                        m: re.Match[str],
                        r_tpl: str = rep,
                        _base: int = base_len,
                        _delta: list[int] = delta,
                        _total: int = total_bytes,
                    ) -> str:
                        out_r: list[str] = []
                        rep_len = 0
                        m_len = m.end() - m.start()
                        k = 0
                        while k < len(r_tpl):
                            if r_tpl[k] == "\\" and k + 1 < len(r_tpl):
                                nxt = r_tpl[k + 1]
                                if nxt.isdigit():
                                    gi = int(nxt)
                                    if gi <= (m.lastindex or 0):
                                        piece = m.group(gi) or ""
                                        rep_len += len(piece)
                                        if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                            raise _SedBudgetExceeded
                                        out_r.append(piece)
                                    k += 2
                                    continue
                                if nxt == "n":
                                    piece = "\n"
                                elif nxt == "t":
                                    piece = "\t"
                                else:
                                    piece = nxt
                                rep_len += 1
                                if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                    raise _SedBudgetExceeded
                                out_r.append(piece)
                                k += 2
                                continue
                            if r_tpl[k] == "&":
                                piece = m.group(0)
                                rep_len += len(piece)
                                if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                    raise _SedBudgetExceeded
                                out_r.append(piece)
                                k += 1
                                continue
                            rep_len += 1
                            if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                raise _SedBudgetExceeded
                            out_r.append(r_tpl[k])
                            k += 1
                        _delta[0] += rep_len - m_len
                        if _base + _delta[0] > _SED_MAX_LINE_LEN or _total + _base + _delta[0] > MAX_STRING_LEN:
                            raise _SedBudgetExceeded
                        return "".join(out_r)

                    out_ln = cre.sub(_make_rep, ln, count=count)
                    if len(out_ln) > _SED_MAX_LINE_LEN:
                        return None
                    total_bytes += len(out_ln) + 1
                    if total_bytes > MAX_STRING_LEN:
                        return None
                    new_lines.append(out_ln)
            except (_SedBudgetExceeded, re.error):
                return None
            lines = new_lines

        total_after_op = sum(len(ln) + 1 for ln in lines)
        if total_after_op > MAX_STRING_LEN or any(len(ln) > _SED_MAX_LINE_LEN for ln in lines):
            return None

    out_text = "\n".join(lines) + ("\n" if trailing_nl else "")
    return out_text if len(out_text) <= MAX_STRING_LEN else None


def _emulate_awk(data: str, argv: list[str]) -> str | None:
    """Emulate common static awk/gawk obfuscation & assembly idioms."""
    if len(data) > MAX_STRING_LEN:
        return None
    fs: str | None = None
    prog: str | None = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-F" and i + 1 < len(argv):
            fs = argv[i + 1]
            i += 2
        elif a.startswith("-F") and len(a) > 2:
            fs = a[2:]
            i += 1
        elif a.startswith("-"):
            i += 1
        else:
            prog = a
            break
    if not prog or len(prog) > MAX_STRING_LEN:
        return None

    # Pattern 1: BEGIN { printf "%c%c...", 99, 117, 114, 108 } or print sprintf("%c", ...)
    out_chars: list[str] = []
    # Match printf("%c...", nums...) or printf "%c...", nums...
    m_pf = re.search(r'printf\s*(?:\(\s*)?"((?:%c)+)"\s*,\s*([0-9,\s]+)\)?', prog)
    if m_pf:
        nums = [int(x.strip()) for x in m_pf.group(2).split(",") if x.strip().isdigit() and len(x.strip()) <= 18]
        if nums:
            if len(nums) > MAX_STRING_LEN:
                return None
            return "".join(chr(c & 0xFF) for c in nums)
    # Match repeated sprintf("%c", N) or printf("%c", N)
    chr_calls = re.findall(r'(?:s?printf)\s*\(\s*"%c"\s*,\s*(\d+)\s*\)', prog)
    if chr_calls:
        if len(chr_calls) > MAX_STRING_LEN or any(len(c) > 18 for c in chr_calls):
            return None
        return "".join(chr(int(c) & 0xFF) for c in chr_calls)
    # Match print "literal" inside BEGIN
    m_pr = re.search(r'BEGIN\s*\{\s*print\s+"([^"]*)"\s*(?:;\s*)?\}', prog)
    if m_pr:
        out_pr = _decode_printf_escapes(m_pr.group(1)) + "\n"
        return out_pr if len(out_pr) <= MAX_STRING_LEN else None
    # Match simple field printing: {print $2 $1} or {print $2, $1}
    m_fld = re.fullmatch(r"\s*\{\s*print\s+([^};]+)(?:;\s*)?\}\s*", prog)
    if m_fld and data:
        expr = m_fld.group(1).strip()
        parts = re.split(r"\s*,\s*", expr)
        part_tokens = [re.findall(r'\$\d+|"[^"]*"', p) for p in parts]
        res_lines: list[str] = []
        total_len = 0
        for ln in data.splitlines():
            flds = ln.split(fs) if fs else ln.split()
            rendered_parts: list[str] = []
            line_len = 0
            for sub_tokens in part_tokens:
                buf: list[str] = []
                for st in sub_tokens:
                    if st.startswith("$"):
                        idx = _safe_int_dec(st[1:], default=-1, max_digits=18)
                        if idx is None or idx < 0:
                            piece = ""
                        else:
                            piece = ln if idx == 0 else (flds[idx - 1] if 1 <= idx <= len(flds) else "")
                    elif st.startswith('"') and st.endswith('"'):
                        piece = _decode_printf_escapes(st[1:-1])
                    else:
                        continue
                    line_len += len(piece)
                    if total_len + line_len > MAX_STRING_LEN:
                        return None
                    buf.append(piece)
                rendered_parts.append("".join(buf))
            out_ln = " ".join(rendered_parts)
            total_len += len(out_ln) + 1
            if total_len > MAX_STRING_LEN:
                return None
            res_lines.append(out_ln)
        return "\n".join(res_lines) + ("\n" if data.endswith("\n") else "")
    _ = out_chars
    return None


def _emulate_xxd_reverse(data: str, argv: list[str]) -> bytes | None:
    """Emulate BOTH `xxd -r -p` (plain hex) AND `xxd -r` (standard hex dump, RS-04)."""
    flags = "".join(a[1:] for a in argv[1:] if a.startswith("-") and not a.startswith("--"))
    long_flags = set(a for a in argv[1:] if a.startswith("--"))
    is_rev = ("r" in flags) or ("--revert" in long_flags)
    if not is_rev:
        return None
    is_plain = ("p" in flags) or ("--plain" in long_flags)
    if is_plain:
        hex_only = re.sub(r"[^0-9A-Fa-f]", "", data)
        if not hex_only:
            return b""
        if len(hex_only) % 2 == 1:
            hex_only = hex_only[:-1]
        try:
            return bytes.fromhex(hex_only)
        except ValueError:
            return None

    # Standard xxd dump format: "00000000: 6375 726c 2068 7474  curl htt"
    out = bytearray()
    line_re = re.compile(r"^\s*[0-9A-Fa-f]+:\s+([0-9A-Fa-f ]+?)(?:\s{2,}.*|$)")
    matched_any = False
    for line in data.splitlines():
        if not line.strip():
            continue
        m = line_re.match(line)
        if m:
            matched_any = True
            h = m.group(1).replace(" ", "")
            if len(h) % 2 == 1:
                h = h[:-1]
            try:
                out.extend(bytes.fromhex(h))
            except ValueError:
                return None
    if matched_any:
        return bytes(out)
    # Fallback: if pure hex without addresses
    hex_only = re.sub(r"\s+", "", data)
    if hex_only and len(hex_only) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in hex_only):
        return bytes.fromhex(hex_only)
    return None


def _emulate_uudecode(data: str) -> bytes | None:
    lines = data.splitlines()
    in_body = False
    out = bytearray()
    for ln in lines:
        if not in_body:
            if ln.startswith("begin ") or ln.startswith("begin-base64 "):
                in_body = True
            continue
        if ln.strip() in ("end", "`", ""):
            if ln.strip() == "end":
                break
            continue
        try:
            out.extend(binascii.a2b_uu(ln))
        except binascii.Error:
            # Handle trailing space stripping
            try:
                nbytes = (((ord(ln[0]) - 32) & 0x3F) * 4 + 5) // 3
                out.extend(binascii.a2b_uu(ln.ljust(nbytes)))
            except Exception:
                return None
    return bytes(out) if in_body else None


def _emulate_cut(data: str, argv: list[str]) -> str | None:
    delim = "\t"
    fields_spec: str | None = None
    chars_spec: str | None = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-d" and i + 1 < len(argv):
            delim = argv[i + 1]
            i += 2
        elif a.startswith("-d") and len(a) > 2:
            delim = a[2:]
            i += 1
        elif a == "-f" and i + 1 < len(argv):
            fields_spec = argv[i + 1]
            i += 2
        elif a.startswith("-f") and len(a) > 2:
            fields_spec = a[2:]
            i += 1
        elif a in ("-c", "-b") and i + 1 < len(argv):
            chars_spec = argv[i + 1]
            i += 2
        elif (a.startswith("-c") or a.startswith("-b")) and len(a) > 2:
            chars_spec = a[2:]
            i += 1
        else:
            i += 1

    def _parse_ranges(spec: str, max_n: int) -> list[int]:
        idxs: list[int] = []
        for part in spec.split(","):
            if "-" in part:
                lo_s, hi_s = part.split("-", 1)
                lo_v = _safe_int_dec(lo_s, default=1, max_digits=18) if lo_s.isdigit() else 1
                hi_v = _safe_int_dec(hi_s, default=max_n, max_digits=18) if hi_s.isdigit() else max_n
                lo = lo_v if lo_v is not None else 1
                hi = hi_v if hi_v is not None else max_n
                idxs.extend(range(max(1, lo), min(max_n, hi) + 1))
            elif part.isdigit():
                v = _safe_int_dec(part, default=None, max_digits=18)
                if v is not None and 1 <= v <= max_n:
                    idxs.append(v)
        return sorted(set(idxs))

    lines = data.split("\n")
    trailing_nl = data.endswith("\n")
    if trailing_nl:
        lines = lines[:-1]
    out_lines: list[str] = []
    if chars_spec:
        for ln in lines:
            idxs = _parse_ranges(chars_spec, len(ln))
            out_lines.append("".join(ln[k - 1] for k in idxs))
    elif fields_spec:
        for ln in lines:
            parts = ln.split(delim)
            idxs = _parse_ranges(fields_spec, len(parts))
            out_lines.append(delim.join(parts[k - 1] for k in idxs))
    else:
        return None
    return "\n".join(out_lines) + ("\n" if trailing_nl else "")


def _emulate_dd(raw_bytes: bytes, argv: list[str]) -> bytes | None:
    conv: set[str] = set()
    for a in argv[1:]:
        if a.startswith("conv="):
            conv.update(a[5:].split(","))
    if "swab" in conv:
        b = bytearray(raw_bytes)
        for i in range(0, len(b) - 1, 2):
            b[i], b[i + 1] = b[i + 1], b[i]
        return bytes(b)
    return None


def _emulate_od(raw_bytes: bytes, argv: list[str]) -> str | None:
    """Basic static od formatting for common obfuscation patterns."""
    # Usually od is used as an encoder; if someone pipes into od -An -tx1 we can emulate
    flags = " ".join(argv[1:])
    if "-tx1" in flags and "-An" in flags:
        return " ".join(f"{b:02x}" for b in raw_bytes)
    return None


def _safe_b64decode(raw_text: str, ignore_garbage: bool = False) -> bytes | None:
    if ignore_garbage:
        cleaned = re.sub(r"[^A-Za-z0-9+/=_-]", "", raw_text)
    else:
        cleaned = re.sub(r"\s+", "", raw_text)
    if not cleaned:
        return b""
    pad = (-len(cleaned)) % 4
    padded = cleaned + ("=" * pad)
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        try:
            return base64.b64decode(padded.replace("-", "+").replace("_", "/"))
        except Exception:
            try:
                stripped = re.sub(r"[^A-Za-z0-9+/=]", "", cleaned)
                spad = (-len(stripped)) % 4
                return base64.b64decode(stripped + ("=" * spad))
            except Exception:
                return None


def _safe_b32decode(raw_text: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", raw_text).upper()
    if not cleaned:
        return b""
    pad = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except Exception:
        return None


# ============================================================================
# Safe Static AST Decoder for Embedded Python / Perl / Node / Ruby / PHP
# (ZERO Python eval/exec — Pure AST Pattern Interpreter!)
# ============================================================================


@dataclass
class _InterpResult:
    stdout_text: str | None = None
    stdout_bytes: bytes | None = None
    exec_shell_payloads: list[str] = field(default_factory=list)
    exec_script_payloads: list[tuple[str, str]] = field(default_factory=list)  # (lang, code)
    opaque_exec_reasons: list[str] = field(default_factory=list)
    bomb_error: _DecompressionBombError | None = None
    obf_tags: set[str] = field(default_factory=set)


class _SafePythonStaticEval:
    """Strictly pure-AST evaluator for common Python3 -c obfuscated decode chains."""

    def __init__(
        self,
        stdin_text: str = "",
        stdin_bytes: bytes = b"",
        script_argv: list[AbsVal] | None = None,
    ) -> None:
        self.env: dict[str, Any] = {}
        self.stdin_text = stdin_text
        self.stdin_bytes = stdin_bytes
        self.script_argv: list[AbsVal] = list(script_argv) if script_argv else []
        self.stdout_chunks: list[str] = []
        self.stdout_bytes_chunks: list[bytes] = []
        self.result = _InterpResult()
        self.steps = 0

    def run(self, code: str) -> _InterpResult:
        if not code or len(code) > MAX_STRING_LEN or "\x00" in code:
            return self.result
        try:
            tree = py_ast.parse(code)
        except (SyntaxError, ValueError, TypeError, RecursionError):
            return self.result
        try:
            for stmt in tree.body:
                self._exec_stmt(stmt)
        except _DecompressionBombError as bomb:
            self.result.bomb_error = bomb
        except Exception:
            pass
        if self.stdout_bytes_chunks:
            raw = b"".join(self.stdout_bytes_chunks)
            self.result.stdout_bytes = raw
            self.result.stdout_text = raw.decode("utf-8", errors="replace")
        elif self.stdout_chunks:
            txt = "".join(self.stdout_chunks)
            self.result.stdout_text = txt
            self.result.stdout_bytes = txt.encode("utf-8", errors="replace")
        return self.result

    def _tick(self) -> bool:
        self.steps += 1
        return self.steps <= 2048

    def _exec_stmt(self, stmt: py_ast.stmt) -> None:
        if not self._tick():
            return
        if isinstance(stmt, (py_ast.Import, py_ast.ImportFrom)):
            return
        if isinstance(stmt, py_ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, py_ast.Name):
                val = self._eval_expr(stmt.value)
                if val is not _UNKNOWN:
                    self.env[tgt.id] = val
            return
        if isinstance(stmt, py_ast.AugAssign) and isinstance(stmt.target, py_ast.Name):
            cur = self.env.get(stmt.target.id, _UNKNOWN)
            rhs = self._eval_expr(stmt.value)
            if cur is not _UNKNOWN and rhs is not _UNKNOWN:
                nv = self._apply_binop(stmt.op, cur, rhs)
                if nv is not _UNKNOWN:
                    self.env[stmt.target.id] = nv
            return
        if isinstance(stmt, py_ast.For):
            if isinstance(stmt.target, py_ast.Name):
                it = self._eval_expr(stmt.iter)
                if isinstance(it, (list, tuple, bytes, bytearray, str, range)):
                    for item in list(it)[:2048]:
                        if not self._tick():
                            break
                        self.env[stmt.target.id] = item
                        for sub in stmt.body:
                            self._exec_stmt(sub)
            return
        if isinstance(stmt, py_ast.Expr):
            self._eval_expr(stmt.value)

    def _call_name(self, func: py_ast.expr) -> str:
        if isinstance(func, py_ast.Name):
            return func.id
        if isinstance(func, py_ast.Attribute):
            base = self._call_name(func.value)
            return f"{base}.{func.attr}" if base else func.attr
        if isinstance(func, py_ast.Call):
            inner_name = self._call_name(func.func)
            if inner_name in ("__import__", "importlib.import_module") and func.args:
                mod = self._eval_expr(func.args[0])
                if isinstance(mod, str) and mod:
                    return mod
        return ""

    def _eval_expr(self, node: py_ast.expr) -> Any:
        if not self._tick():
            return _UNKNOWN
        if isinstance(node, py_ast.Constant):
            return node.value
        if isinstance(node, py_ast.Name):
            return self.env.get(node.id, _UNKNOWN)
        if isinstance(node, py_ast.Attribute):
            cname = self._call_name(node)
            if cname == "sys.argv":
                # Build concrete list if all script_argv elements are known & untainted
                out_argv: list[Any] = ["-c"]
                for av in self.script_argv:
                    if av.has_hard_taint() or not av.known:
                        out_argv.append(_UNKNOWN)
                    else:
                        out_argv.append(av.text)
                return out_argv
            return _UNKNOWN
        if isinstance(node, py_ast.List):
            vals = [self._eval_expr(e) for e in node.elts]
            return vals if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, py_ast.Tuple):
            vals = [self._eval_expr(e) for e in node.elts]
            return tuple(vals) if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, py_ast.UnaryOp):
            v = self._eval_expr(node.operand)
            if v is _UNKNOWN:
                return _UNKNOWN
            if isinstance(node.op, py_ast.USub) and isinstance(v, int):
                return -v
            if isinstance(node.op, py_ast.Invert) and isinstance(v, int):
                return ~v
            if isinstance(node.op, py_ast.UAdd) and isinstance(v, int):
                return +v
            return _UNKNOWN
        if isinstance(node, py_ast.BinOp):
            l = self._eval_expr(node.left)
            r = self._eval_expr(node.right)
            if l is _UNKNOWN or r is _UNKNOWN:
                return _UNKNOWN
            return self._apply_binop(node.op, l, r)
        if isinstance(node, py_ast.Subscript):
            val = self._eval_expr(node.value)
            if val is _UNKNOWN or not isinstance(val, (str, bytes, bytearray, list, tuple)):
                return _UNKNOWN
            sl = node.slice
            if isinstance(sl, py_ast.Slice):
                lo = self._eval_expr(sl.lower) if sl.lower else None
                hi = self._eval_expr(sl.upper) if sl.upper else None
                st = self._eval_expr(sl.step) if sl.step else None
                if _UNKNOWN in (lo, hi, st):
                    return _UNKNOWN
                if st == -1:
                    self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                return val[lo:hi:st]
            idx = self._eval_expr(sl)
            if isinstance(idx, int) and -len(val) <= idx < len(val):
                return val[idx]
            return _UNKNOWN
        if isinstance(node, (py_ast.ListComp, py_ast.GeneratorExp)):
            if len(node.generators) == 1 and not node.generators[0].ifs:
                gen = node.generators[0]
                if isinstance(gen.target, py_ast.Name):
                    it = self._eval_expr(gen.iter)
                    if isinstance(it, (list, tuple, bytes, bytearray, str, range)):
                        out_l: list[Any] = []
                        old_v = self.env.get(gen.target.id, _UNKNOWN)
                        for item in list(it)[:2048]:
                            if not self._tick():
                                break
                            self.env[gen.target.id] = item
                            ev = self._eval_expr(node.elt)
                            if ev is _UNKNOWN:
                                if old_v is _UNKNOWN:
                                    self.env.pop(gen.target.id, None)
                                else:
                                    self.env[gen.target.id] = old_v
                                return _UNKNOWN
                            out_l.append(ev)
                        if old_v is _UNKNOWN:
                            self.env.pop(gen.target.id, None)
                        else:
                            self.env[gen.target.id] = old_v
                        return out_l
            return _UNKNOWN
        if isinstance(node, py_ast.Call):
            return self._eval_call(node)
        return _UNKNOWN

    def _apply_binop(self, op: py_ast.operator, l: Any, r: Any) -> Any:
        try:
            if isinstance(op, py_ast.Add):
                if isinstance(l, (str, bytes, list, tuple)) and len(l) + len(r) > MAX_STRING_LEN:
                    return _UNKNOWN
                return l + r
            if isinstance(op, py_ast.Sub) and isinstance(l, int) and isinstance(r, int):
                return l - r
            if isinstance(op, py_ast.Mult):
                if isinstance(l, (str, bytes, list, tuple)) and isinstance(r, int):
                    if r > 0 and (len(l) * r > MAX_STRING_LEN or (isinstance(l, (list, tuple)) and sum(len(x) for x in l if isinstance(x, (str, bytes, bytearray))) * r > MAX_STRING_LEN)):
                        return _UNKNOWN
                elif isinstance(r, (str, bytes, list, tuple)) and isinstance(l, int):
                    if l > 0 and (len(r) * l > MAX_STRING_LEN or (isinstance(r, (list, tuple)) and sum(len(x) for x in r if isinstance(x, (str, bytes, bytearray))) * l > MAX_STRING_LEN)):
                        return _UNKNOWN
                elif isinstance(l, int) and isinstance(r, int) and (l.bit_length() + r.bit_length() > 4096):
                    return _UNKNOWN
                return l * r
            if isinstance(op, py_ast.FloorDiv) and isinstance(l, int) and isinstance(r, int) and r != 0:
                return l // r
            if isinstance(op, py_ast.Mod) and isinstance(l, int) and isinstance(r, int) and r != 0:
                return l % r
            if isinstance(op, py_ast.BitXor) and isinstance(l, int) and isinstance(r, int):
                self.result.obf_tags.add("OBF_XOR_DECODE")
                return l ^ r
            if isinstance(op, py_ast.BitAnd) and isinstance(l, int) and isinstance(r, int):
                return l & r
            if isinstance(op, py_ast.BitOr) and isinstance(l, int) and isinstance(r, int):
                return l | r
            if isinstance(op, py_ast.LShift) and isinstance(l, int) and isinstance(r, int) and 0 <= r <= 32:
                return l << r
            if isinstance(op, py_ast.RShift) and isinstance(l, int) and isinstance(r, int) and 0 <= r <= 32:
                return l >> r
        except Exception:
            return _UNKNOWN
        return _UNKNOWN

    def _eval_join(self, recv: Any, seq: Any) -> Any:
        if isinstance(recv, str) and all(isinstance(x, str) for x in seq):
            if sum(len(x) for x in seq) + len(recv) * max(0, len(seq) - 1) > MAX_STRING_LEN:
                return _UNKNOWN
            return _cap_str(recv.join(seq))
        if isinstance(recv, bytes) and all(isinstance(x, (bytes, bytearray)) for x in seq):
            if sum(len(x) for x in seq) + len(recv) * max(0, len(seq) - 1) > MAX_STRING_LEN:
                return _UNKNOWN
            return recv.join(seq)[:MAX_STRING_LEN]
        return _UNKNOWN

    def _eval_call(self, node: py_ast.Call) -> Any:
        cname = self._call_name(node.func)
        # Handle method calls on evaluated receiver
        if isinstance(node.func, py_ast.Attribute):
            recv = self._eval_expr(node.func.value)
            meth = node.func.attr
            if recv is not _UNKNOWN:
                args = [self._eval_expr(a) for a in node.args]
                if all(a is not _UNKNOWN for a in args):
                    if meth == "join" and len(args) == 1 and isinstance(args[0], (list, tuple)):
                        return self._eval_join(recv, args[0])
                    if meth == "decode" and isinstance(recv, (bytes, bytearray)):
                        enc = args[0] if args and isinstance(args[0], str) else "utf-8"
                        try:
                            if enc.lower().replace("-", "_") in ("rot_13", "rot13"):
                                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                                return codecs.decode(recv.decode("latin-1"), "rot_13")
                            return recv.decode(enc, errors="replace")
                        except (LookupError, PermissionError, ValueError, TypeError):
                            return _UNKNOWN
                    if meth == "encode" and isinstance(recv, str):
                        enc = args[0] if args and isinstance(args[0], str) else "utf-8"
                        try:
                            return recv.encode(enc, errors="replace")
                        except (LookupError, PermissionError, ValueError, TypeError):
                            return _UNKNOWN
                    if meth == "strip" and isinstance(recv, (str, bytes)):
                        return recv.strip(*args) if args else recv.strip()
                    if meth == "replace" and isinstance(recv, str) and len(args) == 2:
                        old_s, new_s = str(args[0]), str(args[1])
                        if old_s == "":
                            est = len(recv) + (len(recv) + 1) * len(new_s)
                        elif len(new_s) > len(old_s):
                            est = len(recv) + recv.count(old_s) * (len(new_s) - len(old_s))
                        else:
                            est = len(recv)
                        if est > MAX_STRING_LEN:
                            return _UNKNOWN
                        return recv.replace(old_s, new_s)

        args = [self._eval_expr(a) for a in node.args]

        # Stdin reads
        if cname in ("sys.stdin.read",):
            return self.stdin_text
        if cname in ("sys.stdin.buffer.read",):
            return self.stdin_bytes

        # Dynamic execution sinks inside python3 -c
        if cname in ("os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"):
            if args and isinstance(args[0], str) and args[0].strip():
                self.result.exec_shell_payloads.append(args[0])
            elif args and isinstance(args[0], (list, tuple)) and all(isinstance(x, str) for x in args[0]):
                self.result.exec_shell_payloads.append(" ".join(args[0]))
            else:
                self.result.opaque_exec_reasons.append(f"python_opaque_shell_sink:{cname}")
            return _UNKNOWN

        if cname in ("exec", "eval"):
            if args and isinstance(args[0], (str, bytes)):
                code_s = args[0].decode("utf-8", errors="replace") if isinstance(args[0], bytes) else args[0]
                self.result.exec_script_payloads.append(("python", code_s))
            else:
                self.result.opaque_exec_reasons.append(f"python_opaque_eval:{cname}")
            return _UNKNOWN

        # Stdout emitters
        if cname == "print":
            if all(a is not _UNKNOWN for a in args):
                end_kw = "\n"
                for kw in node.keywords:
                    if kw.arg == "end":
                        ev = self._eval_expr(kw.value)
                        if isinstance(ev, str):
                            end_kw = ev
                txt = " ".join(
                    a.decode("utf-8", errors="replace") if isinstance(a, (bytes, bytearray)) else str(a)
                    for a in args
                ) + end_kw
                self.stdout_chunks.append(txt)
            return None
        if cname == "sys.stdout.write" and args and args[0] is not _UNKNOWN:
            self.stdout_chunks.append(str(args[0]))
            return None
        if cname == "sys.stdout.buffer.write" and args and isinstance(args[0], (bytes, bytearray)):
            self.stdout_bytes_chunks.append(bytes(args[0]))
            return None

        if any(a is _UNKNOWN for a in args):
            return _UNKNOWN

        # Pure data decoders
        if cname == "chr" and len(args) == 1 and isinstance(args[0], int) and 0 <= args[0] <= 0x10FFFF:
            return chr(args[0])
        if cname == "ord" and len(args) == 1 and isinstance(args[0], str) and len(args[0]) == 1:
            return ord(args[0])
        if cname == "range" and all(isinstance(a, int) for a in args) and 1 <= len(args) <= 3:
            r = range(*args)
            return r if len(r) <= 4096 else _UNKNOWN
        if cname in ("bytes", "bytearray") and len(args) == 1:
            if isinstance(args[0], (list, tuple)) and all(isinstance(x, int) and 0 <= x <= 255 for x in args[0]):
                return bytes(args[0])
            if isinstance(args[0], (bytes, bytearray)):
                return bytes(args[0])
        if cname in ("bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify", "unhexlify") and len(args) == 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            h = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return bytes.fromhex(re.sub(r"\s+", "", h))
            except ValueError:
                return _UNKNOWN
        if cname in (
            "base64.b64decode", "b64decode",
            "base64.urlsafe_b64decode", "urlsafe_b64decode",
            "binascii.a2b_base64", "a2b_base64",
        ) and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b64decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b85decode", "b85decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b85decode(re.sub(r"\s+", "", s))
            except Exception:
                return _UNKNOWN
        if cname in ("base64.a85decode", "a85decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.a85decode(s)
            except Exception:
                return _UNKNOWN
        if cname == "compile" and len(args) >= 1 and isinstance(args[0], (str, bytes)):
            return args[0]
        if cname in ("base64.b32decode", "b32decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b32decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b16decode", "b16decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b16decode(re.sub(r"\s+", "", s).upper())
            except Exception:
                return _UNKNOWN
        if cname in ("zlib.decompress", "decompress") and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            wbits = args[1] if len(args) >= 2 and isinstance(args[1], int) else None
            kind = "gzip" if (wbits and wbits >= 31) else ("deflate_raw" if (wbits and wbits < 0) else "zlib_auto")
            return _safe_decompress_stream(bytes(args[0]), kind)
        if cname == "gzip.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "gzip")
        if cname == "bz2.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "bzip2")
        if cname == "lzma.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "lzma")
        if cname in ("codecs.decode", "codecs.encode") and len(args) >= 2:
            enc = str(args[1]).lower().replace("-", "_")
            if enc in ("rot_13", "rot13") and isinstance(args[0], str):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                return codecs.decode(args[0], "rot_13")
            if enc == "hex" and isinstance(args[0], (str, bytes)):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                h = args[0].decode("latin-1") if isinstance(args[0], bytes) else args[0]
                return bytes.fromhex(re.sub(r"\s+", "", h))
            if enc == "base64" and isinstance(args[0], (str, bytes)):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                s = args[0].decode("latin-1") if isinstance(args[0], bytes) else args[0]
                dec = _safe_b64decode(s)
                return dec if dec is not None else _UNKNOWN
        if cname == "reversed" and len(args) == 1 and isinstance(args[0], (str, bytes, list, tuple)):
            return list(reversed(args[0]))
        return _UNKNOWN


_UNKNOWN = object()


def _emulate_other_interpreter(lang: str, code: str) -> _InterpResult:
    """Static pattern decoders for perl -e, node -e, ruby -e, php -r."""
    res = _InterpResult()
    decoded_str: str | None = None

    if lang == "perl":
        m_b64 = re.search(r'decode_base64\s*(?:\(\s*)?[\'"]([A-Za-z0-9+/=\s_-]+)[\'"](?:\s*\))?', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PERL_STATIC_DECODE")
        m_hex = re.search(r'pack\s*(?:\(\s*)?[\'"]H\*[\'"]\s*,\s*[\'"]([0-9A-Fa-f\s]+)[\'"](?:\s*\))?', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PERL_STATIC_DECODE")
            except ValueError:
                pass
        m_rev = re.search(r'reverse\s*(?:\(\s*)?[\'"]([^\'"]+)[\'"](?:\s*\))?', code)
        if m_rev and decoded_str is None:
            decoded_str = m_rev.group(1)[::-1]
            res.obf_tags.add("OBF_PERL_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:system|exec)\s*(?:\(|\s)', code) or "`" in code:
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str
        elif re.search(r'\b(?:eval|system|exec)\s*(?:\(|\s)', code) and "$" in code:
            res.opaque_exec_reasons.append("perl_opaque_exec")

    elif lang == "javascript":
        m_b64 = re.search(
            r'Buffer\.from\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*,\s*[\'"]base64[\'"]\s*\)',
            code,
        )
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
        m_hex = re.search(
            r'Buffer\.from\s*\(\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*,\s*[\'"]hex[\'"]\s*\)',
            code,
        )
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
            except ValueError:
                pass
        m_cc = re.search(r'String\.fromCharCode\s*\(\s*([0-9,\s]+)\s*\)', code)
        if m_cc and decoded_str is None:
            nums = [int(x.strip()) for x in m_cc.group(1).split(",") if x.strip().isdigit() and len(x.strip()) <= 18]
            if nums:
                decoded_str = "".join(chr(c & 0xFFFF) for c in nums)
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:execSync|exec|spawnSync)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            elif re.search(r'\beval\s*\(', code):
                res.exec_script_payloads.append(("javascript", decoded_str))
            else:
                res.stdout_text = decoded_str
        elif re.search(r'\b(?:eval|execSync)\s*\(', code):
            res.opaque_exec_reasons.append("node_opaque_exec")

    elif lang == "ruby":
        m_b64 = re.search(r'Base64\.(?:strict_)?decode64\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*\)', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_RUBY_STATIC_DECODE")
        m_hex = re.search(r'\[\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*\]\.pack\s*\(\s*[\'"]H\*[\'"]\s*\)', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_RUBY_STATIC_DECODE")
            except ValueError:
                pass
        if decoded_str is not None:
            if re.search(r'\b(?:system|exec)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str

    elif lang == "php":
        m_b64 = re.search(r'base64_decode\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*\)', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PHP_STATIC_DECODE")
        m_hex = re.search(r'hex2bin\s*\(\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*\)', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PHP_STATIC_DECODE")
            except ValueError:
                pass
        m_r13 = re.search(r'str_rot13\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)', code)
        if m_r13 and decoded_str is None:
            decoded_str = codecs.decode(m_r13.group(1), "rot_13")
            res.obf_tags.add("OBF_PHP_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:system|shell_exec|passthru|exec)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str

    return res


