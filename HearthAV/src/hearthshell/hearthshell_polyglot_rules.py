# SPDX-License-Identifier: GPL-2.0-only
"""Static catalogs, O(n) regexes, and pure awk/polyglot folding helpers for HearthShell.

Pure Layer-1 data/helper leaf module (stdlib `re` only; zero GTK, systemd,
filesystem, or network imports). Consumed by `hearthshell_polyglot_rt.py` and
`hearthshell_deobf_cmds.py`, and pre-imported in `hearthshell_sandbox_worker.py`
before Phase-2 Landlock+seccomp confinement.
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from typing import Any

# ============================================================================
# Hard O(n) Safety Budgets & Static Catalogs
# ============================================================================

MAX_POLYGLOT_CODE_BYTES = 65_536
MAX_DECODED_BYTES = 32_768
MAX_PHP_INFLATE_BYTES = 65_536
MAX_UNFOLD_DEPTH = 3
MAX_DECODE_HITS = 16
MAX_CHAR_CODES = 4096

POLYGLOT_INTERP_BINS: frozenset[str] = frozenset(
    {"node", "nodejs", "bun", "deno", "perl", "ruby", "php", "lua", "luajit"}
)
AWK_BINS: frozenset[str] = frozenset({"awk", "gawk", "mawk", "nawk"})
CONTAINER_K8S_BINS: frozenset[str] = frozenset(
    {"kubectl", "docker", "podman", "nerdctl", "ctr", "crictl"}
)
_BACKTICK_EXEC_INTERPS: frozenset[str] = frozenset({"ruby", "perl", "php"})

_OFFICIAL_PYPI_HOSTS: frozenset[str] = frozenset(
    {"pypi.org", "files.pythonhosted.org", "test.pypi.org"}
)
_OFFICIAL_NPM_HOSTS: frozenset[str] = frozenset(
    {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"}
)
_OFFICIAL_CARGO_HOSTS: frozenset[str] = frozenset(
    {"crates.io", "index.crates.io", "static.crates.io"}
)
_SENSITIVE_HOST_PATHS: frozenset[str] = frozenset(
    {
        "/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev",
        "/var/run", "/run", "/var/log", "/usr", "/lib",
    }
)

# ============================================================================
# Compiled O(n) Regexes for Awk, Polyglot Decoders, Sinks, and IOCs
# ============================================================================

_AWK_INET_RE = re.compile(
    r"/inet(?:4|6)?/(tcp|udp|raw)/[0-9]+/([^/\s'\"`]+)/([0-9]{1,5})",
    re.IGNORECASE,
)
_AWK_STR_ADJ_RE = re.compile(r'"((?:[^"\\]|\\.){0,512})"\s+"((?:[^"\\]|\\.){0,512})"')
_AWK_VAR_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*([^;{}\n]{1,512})")
_AWK_SYSTEM_HEAD_RE = re.compile(r"\bsystem\s*\(")
_AWK_PIPE_GETLINE_RE = re.compile(r"(?<!\|)\|\s*getline\b")
_AWK_PRINT_PIPE_RE = re.compile(
    r'\b(?:print|printf)\b(?P<lhs>(?:"(?:[^"\\]|\\.){0,512}"|[^;\n{}|"]){1,512})(?<!\|)\|(?!\s*getline\b|[|&])\s*(?P<rhs>[^;\n{}]{1,512})'
)

_POLY_STR_CONCAT_RE = re.compile(
    r"""(?:'([^'\\\n]{0,512})'\s*(?:\+|\.\.?)\s*'([^'\\\n]{0,512})'|"([^"\\\n]{0,512})"\s*(?:\+|\.\.?)\s*"([^"\\\n]{0,512})")"""
)
_POLY_VAR_STR_RE = re.compile(
    r"""(?:const|let|var|my|local)?\s*\$?([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*(?:'([^'\\\n]{1,2048})'|"([^"\\\n]{1,2048})")"""
)

# Polyglot decoding call patterns (O(n), non-backtracking)
_B64_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "buffer_base64",
        re.compile(
            r"""Buffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=_\-\\\s]{8,16384})\1\s*,\s*['"]base64(?:url)?['"]\s*\)""",
            re.IGNORECASE,
        ),
    ),
    (
        "atob",
        re.compile(r"""\batob\s*\(\s*(['"])([A-Za-z0-9+/=_\-\\\s]{8,16384})\1\s*\)"""),
    ),
    (
        "perl_decode_base64",
        re.compile(
            r"""(?:MIME::Base64::)?decode_base64\s*(?:\(\s*)?(['"])([A-Za-z0-9+/=_\-\\n\s]{8,16384})\1""",
        ),
    ),
    (
        "ruby_decode64",
        re.compile(
            r"""Base64\.(?:strict_|urlsafe_)?decode64\s*(?:\(\s*)?(['"])([A-Za-z0-9+/=_\-\\n\s]{8,16384})\1""",
        ),
    ),
    (
        "php_base64_decode",
        re.compile(
            r"""\bbase64_decode\s*\(\s*(['"])([A-Za-z0-9+/=_\-\\\s]{8,16384})\1\s*\)""",
            re.IGNORECASE,
        ),
    ),
    (
        "ruby_unpack_m",
        re.compile(
            r"""\[\s*(['"])([A-Za-z0-9+/=_\-\\n\s]{8,16384})\1\s*\]\.pack\s*\(\s*['"]m0?['"]\s*\)"""
        ),
    ),
)

_HEX_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "buffer_hex",
        re.compile(
            r"""Buffer\.from\s*\(\s*(['"])([0-9a-fA-F\s]{8,32768})\1\s*,\s*['"]hex['"]\s*\)""",
            re.IGNORECASE,
        ),
    ),
    (
        "perl_pack_hex",
        re.compile(
            r"""\bpack\s*\(\s*['"][Hh]\*['"]\s*,\s*(['"])([0-9a-fA-F\s]{8,32768})\1\s*\)""",
        ),
    ),
    (
        "ruby_pack_hex",
        re.compile(
            r"""\[\s*(['"])([0-9a-fA-F\s]{8,32768})\1\s*\]\.pack\s*\(\s*['"][Hh]\*['"]\s*\)""",
        ),
    ),
    (
        "php_hex2bin",
        re.compile(r"""\bhex2bin\s*\(\s*(['"])([0-9a-fA-F\s]{8,32768})\1\s*\)""", re.IGNORECASE),
    ),
)

_CHAR_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("lua_string_char", re.compile(r"""\bstring\.char\s*\(\s*([0-9,\s]{5,16384})\s*\)""")),
    ("js_from_char_code", re.compile(r"""\bString\.fromCharCode\s*\(\s*([0-9,\s]{5,16384})\s*\)""")),
    ("perl_pack_c", re.compile(r"""\bpack\s*\(\s*['"]C\*['"]\s*,\s*([0-9,\s]{5,16384})\s*\)""")),
    ("ruby_pack_c", re.compile(r"""\[\s*([0-9,\s]{5,16384})\s*\]\.pack\s*\(\s*['"]C\*['"]\s*\)""")),
)

# PHP compression / rot13 / reverse decode wrappers (strictly bounded, O(n))
_PHP_COMPRESSED_CALL_RE = re.compile(
    r"""\b(?P<comp>gzinflate|gzuncompress|gzdecode)\s*\(\s*"""
    r"""(?P<dec>base64_decode|hex2bin)\s*\(\s*"""
    r"""(?:(?P<pre>str_rot13|strrev)\s*\(\s*)?"""
    r"""(?P<q>['"])(?P<data>[A-Za-z0-9+/=_\-\\\s]{8,32768})(?P=q)\s*\)"""
    r"""(?:\s*\))?\s*\)""",
    re.IGNORECASE,
)
_PHP_ROT13_CALL_RE = re.compile(
    r"""\bstr_rot13\s*\(\s*(?P<q>['"])(?P<data>[^'"\n]{6,8192})(?P=q)\s*\)""",
    re.IGNORECASE,
)
_PHP_STRREV_B64_RE = re.compile(
    r"""\bbase64_decode\s*\(\s*strrev\s*\(\s*(?P<q>['"])(?P<data>[A-Za-z0-9+/=_\-\\\s]{8,16384})(?P=q)\s*\)\s*\)""",
    re.IGNORECASE,
)

# Polyglot execution sinks (JS/Node/Bun/Deno, Perl, Ruby reflective, PHP, Lua)
_POLY_EXEC_SINK_RE = re.compile(
    r"""(?:\beval\s*(?:\(|['"]|decode_base64|pack|base64_decode|hex2bin|Base64|gzinflate|gzuncompress|gzdecode|str_rot13)|"""
    r"""\bnew\s+Function\s*\(|\bvm\.runIn|\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|"""
    r"""\bBun\.spawn\s*\(|\bDeno\.(?:Command|run)\s*\(|\b(?:os\.execute|io\.popen)\s*\(|"""
    r"""\b(?:shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|assert|create_function)\s*\(|"""
    r"""\bcall_user_func(?:_array)?\s*\(\s*['"](?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|assert|eval)['"]|"""
    r"""\b(?:Kernel|Object|Process)\.(?:system|exec|spawn|eval|open)\s*(?:\(|['"])|"""
    r"""(?:^|[\s;.(])(?:(?:Kernel|Object|Process|IO|Open3|self)\.)?(?:public_send|__send__|send)\s*\(\s*"""
    r"""(?:['"]|:['"]?)(?:(?:system|exec|spawn|popen|eval|instance_eval|class_eval|module_eval|syscall)\b|`)|"""
    r"""\bmethod\s*\(\s*(?:['"]|:['"]?)(?:system|exec|spawn|popen|eval)\b|"""
    r"""\b(?:instance_eval|class_eval|module_eval)\s*(?:\(|['"{])|"""
    r"""\b(?:system|exec)\s+['"]|\bIO\.popen\s*\(|\bOpen3\.|qx[\{\(\[<]|%x[\{\(\[<])""",
    re.IGNORECASE,
)

_POLY_BACKTICK_EXEC_RE = re.compile(r"`([^`\n]{3,1024})`")

_POLY_BENIGN_PRINT_RE = re.compile(
    r"""\b(?:console\.(?:log|info|warn)|print|printf|puts|p|echo|var_dump)\b""",
    re.IGNORECASE,
)

_POLY_NET_RE = re.compile(
    r"""\b(?:fetch\s*\(|https?\.get|https?\.request|net\.(?:connect|Socket|createConnection)|"""
    r"""Deno\.connect|Bun\.connect|LWP::Simple|LWP::UserAgent|IO::Socket|Socket\b|TCPSocket\b|"""
    r"""Net::HTTP|open-uri|file_get_contents|curl_exec|fsockopen|stream_socket_client|socket_connect)\b""",
    re.IGNORECASE,
)

_POLY_SECRET_ENV_ACCESS_RE = re.compile(
    r"""(?:process\.env\.([A-Z_][A-Z0-9_]{1,63})\b|"""
    r"""process\.env\[\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\]|"""
    r"""Deno\.env\.get\s*\(\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\)|"""
    r"""Bun\.env\.([A-Z_][A-Z0-9_]{1,63})\b|"""
    r"""Bun\.env\[\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\]|"""
    r"""\$ENV\{\s*['"]?([A-Z_][A-Z0-9_]{1,63})['"]?\s*\}|"""
    r"""\bENV\[\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\]|"""
    r"""\bgetenv\s*\(\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\)|"""
    r"""\$_ENV\[\s*['"]([A-Z_][A-Z0-9_]{1,63})['"]\s*\])"""
)

_POLY_WHOLE_ENV_SERIALIZE_RE = re.compile(
    r"""(?:JSON\.stringify\s*\(\s*(?:process\.env|Bun\.env|Deno\.env\.toObject\s*\(\s*\)|Object\.fromEntries\s*\(\s*Deno\.env(?:\.entries\(\))?\s*\))\s*[,)]|"""
    r"""Object\.(?:entries|keys|values)\s*\(\s*(?:process|Bun)\.env\s*\)|"""
    r"""encode_json\s*\(\s*\\%ENV\s*\)|"""
    r"""json_encode\s*\(\s*\$_(?:ENV|SERVER)\s*\)|"""
    r"""JSON\.(?:dump|generate)\s*\(\s*ENV(?:\.to_h)?\s*[,)]|"""
    r"""ENV\.to_json\b)"""
)

_SHELL_CMD_WRAPPER_RE = re.compile(
    r"""\b(?:os\.execute|io\.popen|IO\.popen|execSync|exec|system|shell_exec|passthru|popen|proc_open|Kernel\.system|Kernel\.exec|Process\.spawn|Open3\.(?:capture2e?|capture3|popen2e?|popen3))\s*\(\s*(['"])([^'"]{3,1024})\1""",
)
_RUBY_PHP_REFLECT_CMD_RE = re.compile(
    r"""(?:(?:(?:Kernel|Object|Process|IO|Open3|self)\.)?(?:public_send|__send__|send)|call_user_func(?:_array)?)\s*\(\s*"""
    r"""(?:['"]|:['"]?)(?:system|exec|spawn|popen|shell_exec|passthru|proc_open|pcntl_exec|eval|`)['"]?\s*,\s*"""
    r"""(?:\[\s*)?(['"])([^'"]{3,1024})\1""",
    re.IGNORECASE,
)
_RUBY_PERL_PERCENT_EXEC_RE = re.compile(
    r"""(?:%x|qx)(?:\{([^}\n]{3,1024})\}|\(([^)\n]{3,1024})\)|\[([^\]\n]{3,1024})\])"""
)
_PHP_PCNTL_SH_C_RE = re.compile(
    r"""\bpcntl_exec\s*\(\s*['"][^'"]*(?:sh|bash|dash|zsh)['"]\s*,\s*(?:array\s*\(|\[)\s*['"]-l?c['"]\s*,\s*(['"])([^'"]{3,1024})\1""",
    re.IGNORECASE,
)

_HOST_PORT_TUPLE_RE = re.compile(r"""['"]([A-Za-z0-9.-]+)['"]\s*,\s*([0-9]{1,5})\b""")
_PORT_HOST_TUPLE_RE = re.compile(r"""\b([0-9]{1,5})\s*,\s*['"]([A-Za-z0-9.-]+)['"]""")
_EMBEDDED_DOMAIN_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.(?:[A-Za-z0-9-]{1,63}\.)*(?:example|test|invalid|internal|onion|com|net|org|io|dev|sh|xyz|top|ru|cn|uk|de|co|ai|app|cloud))(?![A-Za-z0-9_.-])""",
    re.IGNORECASE,
)


# ============================================================================
# Pure O(n) Awk & Polyglot String-Folding Helpers (stdlib-only)
# ============================================================================


def _extract_balanced_parens(text: str, open_end_idx: int, *, max_scan: int = 1024) -> str | None:
    """Extract balanced expression inside `(...)` starting right after `(`."""
    depth = 1
    in_dq = False
    end = min(len(text), open_end_idx + max_scan)
    i = open_end_idx
    while i < end and depth > 0:
        ch = text[i]
        if ch == '"' and (i == open_end_idx or text[i - 1] != "\\"):
            in_dq = not in_dq
        elif not in_dq:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_end_idx:i]
        i += 1
    return None


def _eval_awk_concat_expr(expr: str, env_vars: dict[str, str]) -> str | None:
    """Evaluate a pure awk string concatenation expression like '"/inet/tcp/0/" h "/443"'."""
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        inner = _extract_balanced_parens(s, 1, max_scan=len(s))
        if inner is None or len(inner) != len(s) - 2:
            break
        s = inner.strip()
    if not s or len(s) > 1024:
        return None
    parts: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            inner = _extract_balanced_parens(s, i + 1, max_scan=n - i)
            if inner is None:
                return None
            sub = _eval_awk_concat_expr(inner, env_vars)
            if sub is None:
                return None
            parts.append(sub)
            i += len(inner) + 2
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    esc = s[j + 1]
                    buf.append({"n": "\n", "r": "\r", "t": "\t"}.get(esc, esc))
                    j += 2
                    continue
                buf.append(s[j])
                j += 1
            if j >= n:
                return None
            parts.append("".join(buf))
            i = j + 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (s[j].isalnum() or s[j] == "_"):
                j += 1
            ident = s[i:j]
            if ident not in env_vars:
                return None
            parts.append(env_vars[ident])
            i = j
            continue
        return None
    return "".join(parts) if parts else None


def fold_awk_strings(prog: str, awk_vars: dict[str, str]) -> tuple[str, dict[str, str]]:
    """Fold adjacent string literals and simple variable concatenations in an awk program (O(n))."""
    clipped = prog[:MAX_POLYGLOT_CODE_BYTES]
    env = dict(awk_vars)

    folded = clipped
    for _ in range(4):
        nxt = _AWK_STR_ADJ_RE.sub(lambda m: f'"{m.group(1)}{m.group(2)}"', folded)
        if nxt == folded:
            break
        folded = nxt

    for _ in range(2):
        changed = False
        for m in _AWK_VAR_ASSIGN_RE.finditer(folded):
            name, rhs = m.group(1), m.group(2).strip()
            val = _eval_awk_concat_expr(rhs, env)
            if val is not None and env.get(name) != val and len(env) < 64:
                env[name] = val
                changed = True
        if not changed:
            break

    return folded, env


def extract_awk_program_and_vars(args: list[str]) -> tuple[str, dict[str, str], list[str]]:
    """Extract `(program, -v vars, input_files)` from awk/gawk argv."""
    awk_vars: dict[str, str] = {}
    prog = ""
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            files.extend(args[i + 1 :])
            break
        if a == "-v" and i + 1 < len(args):
            kv = args[i + 1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                awk_vars[k.strip()] = v.strip().strip("'\"")
            i += 2
            continue
        if a.startswith("-v") and len(a) > 2 and "=" in a[2:]:
            k, v = a[2:].split("=", 1)
            awk_vars[k.strip()] = v.strip().strip("'\"")
            i += 1
            continue
        if a in ("-e", "--source") and i + 1 < len(args):
            prog = (prog + "\n" + args[i + 1]) if prog else args[i + 1]
            i += 2
            continue
        if a in ("-F", "-f", "--file") and i + 1 < len(args):
            if a in ("-f", "--file"):
                files.append(args[i + 1])
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        if not prog:
            prog = a
        else:
            files.append(a)
        i += 1
    return prog, awk_vars, files


def _extract_awk_lhs_before_pipe(folded: str, pipe_idx: int, *, max_back: int = 512) -> str:
    """Scan backwards from `|` before `getline` to isolate the awk command expression."""
    start = max(0, pipe_idx - max_back)
    i = pipe_idx - 1
    in_dq = False
    paren_depth = 0
    while i >= start:
        ch = folded[i]
        if ch == '"' and (i == start or folded[i - 1] != "\\"):
            in_dq = not in_dq
        elif not in_dq:
            if ch == ")":
                paren_depth += 1
            elif ch == "(":
                if paren_depth == 0:
                    return folded[i + 1 : pipe_idx].strip()
                paren_depth -= 1
            elif paren_depth == 0 and ch in (";", "{", "}", "\n", "=", ","):
                return folded[i + 1 : pipe_idx].strip()
        i -= 1
    return folded[start:pipe_idx].strip()


def extract_awk_exec_commands(
    folded: str, env_vars: dict[str, str]
) -> tuple[list[tuple[str, str]], bool]:
    """Extract resolved `(kind, shell_cmd)` pairs from awk `system()`, `| getline`, and `print | cmd`.

    Returns `(resolved_cmds, has_unresolved_exec)`. Strictly O(n) bounded.
    """
    resolved: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    has_unresolved = False

    def _add(kind: str, cmd: str) -> None:
        c = cmd.strip()
        if c and (kind, c) not in seen and len(resolved) < 16:
            seen.add((kind, c))
            resolved.append((kind, c))

    # 1. system(<expr>)
    if "system" in folded:
        for m in _AWK_SYSTEM_HEAD_RE.finditer(folded):
            expr = _extract_balanced_parens(folded, m.end())
            if expr is None:
                has_unresolved = True
                continue
            val = _eval_awk_concat_expr(expr, env_vars)
            if val is not None and val.strip():
                _add("system", val)
            else:
                has_unresolved = True

    # 2. <expr> | getline [var]
    if "getline" in folded and "|" in folded:
        for m in _AWK_PIPE_GETLINE_RE.finditer(folded):
            # Skip /inet/ coprocess syntax `|&` (already handled if matched; pattern uses `(?<!\|)\|`)
            if m.start() + 1 < len(folded) and folded[m.start() + 1] == "&":
                continue
            lhs = _extract_awk_lhs_before_pipe(folded, m.start())
            if not lhs:
                has_unresolved = True
                continue
            val = _eval_awk_concat_expr(lhs, env_vars)
            if val is not None and val.strip():
                _add("pipe_getline", val)
            else:
                has_unresolved = True

    # 3. print/printf <data> | <cmd_expr>
    if "|" in folded and ("print" in folded):
        for m in _AWK_PRINT_PIPE_RE.finditer(folded):
            rhs_raw = m.group("rhs").strip()
            cmd_val = _eval_awk_concat_expr(rhs_raw, env_vars)
            if cmd_val is None or not cmd_val.strip():
                # Only flag if RHS clearly begins with a quote or known variable (avoid bitwise-OR false hits)
                if rhs_raw.startswith('"') or (rhs_raw.split(None, 1)[0] in env_vars):
                    has_unresolved = True
                continue
            base_rhs = cmd_val.strip().split(None, 1)[0].rsplit("/", 1)[-1]
            if base_rhs in ("sh", "bash", "dash", "zsh", "ksh", "ash"):
                lhs_val = _eval_awk_concat_expr(m.group("lhs").strip(), env_vars)
                if lhs_val and lhs_val.strip():
                    _add("print_pipe", lhs_val)
                    continue
            _add("print_pipe", cmd_val)

    return resolved, has_unresolved


def fold_polyglot_string_concat(code: str) -> str:
    """Fold simple literal concatenations ('a'+'b', 'a'.'b', 'a'..'b') in O(n) bounded passes."""
    s = code[:MAX_POLYGLOT_CODE_BYTES]
    for _ in range(4):
        def _repl(m: re.Match[str]) -> str:
            if m.group(1) is not None:
                return f"'{m.group(1)}{m.group(2)}'"
            return f'"{m.group(3)}{m.group(4)}"'

        nxt = _POLY_STR_CONCAT_RE.sub(_repl, s)
        if nxt == s or len(nxt) > MAX_POLYGLOT_CODE_BYTES:
            break
        s = nxt
    return s


def extract_inline_code(
    binary: str,
    args: list[str],
    redirs: list[dict[str, Any]] | None = None,
) -> str:
    """Extract inline code from node/bun/deno/perl/ruby/php/lua command arguments or heredoc."""
    b = binary.rsplit("/", 1)[-1].lower()
    snippets: list[str] = []

    if b == "deno":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            idx += 1
        if idx < len(args) and args[idx] == "eval":
            j = idx + 1
            while j < len(args):
                tok = args[j]
                if tok in ("--ext", "--import-map", "--config", "-c") and j + 1 < len(args):
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                snippets.append(tok)
                break
            if snippets:
                return "\n".join(snippets)

    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a in ("-e", "--eval", "-E", "-r", "-p", "--print") and i + 1 < len(args):
            snippets.append(args[i + 1])
            i += 2
            continue
        if a.startswith(("--eval=", "--print=")):
            snippets.append(a.split("=", 1)[1])
            i += 1
            continue
        if b in ("perl", "ruby", "php", "lua", "luajit") and len(a) > 2 and a[:2] in ("-e", "-E", "-r"):
            snippets.append(a[2:])
            i += 1
            continue
        i += 1

    if snippets:
        return "\n".join(snippets)

    has_pos = any(not a.startswith("-") for a in args)
    if not has_pos and redirs:
        for r in redirs:
            if str(r.get("op", "")) in ("<<", "<<<") and str(r.get("target", "")).strip():
                return str(r.get("target", ""))
    return ""


def _decode_strict_utf8_text(raw_b: bytes) -> str | None:
    """Decode validated printable UTF-8 text ONLY; return None on binary/compressed blobs."""
    if not raw_b or b"\x00" in raw_b:
        return None
    try:
        txt = raw_b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not txt.strip():
        return None
    printable = sum(
        1 for ch in txt if ch in "\r\n\t" or (0x20 <= ord(ch) <= 0x7E) or (ord(ch) >= 0xA0 and ch.isprintable())
    )
    if printable / max(1, len(txt)) < 0.85:
        return None
    return txt


def _safe_decode_base64_bytes(raw: str) -> bytes | None:
    cleaned = raw.replace("\\n", "").replace("\\r", "")
    cleaned = re.sub(r"\s+", "", cleaned)
    if not cleaned or len(cleaned) > MAX_DECODED_BYTES * 2:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        if "-" in cleaned or "_" in cleaned:
            raw_b = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        else:
            raw_b = base64.b64decode(cleaned.encode("ascii"), validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw_b or len(raw_b) > MAX_DECODED_BYTES:
        return None
    return raw_b


def _safe_decode_hex_bytes(raw: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", raw)
    if not cleaned or len(cleaned) % 2 != 0 or len(cleaned) > MAX_DECODED_BYTES * 2:
        return None
    try:
        raw_b = bytes.fromhex(cleaned)
    except ValueError:
        return None
    if not raw_b or len(raw_b) > MAX_DECODED_BYTES:
        return None
    return raw_b


def _safe_zlib_inflate(
    raw: bytes, wbits: int, *, max_out: int = MAX_PHP_INFLATE_BYTES
) -> tuple[bytes | None, bool]:
    """Strictly bounded incremental zlib/deflate/gzip decompression (zero zip-bomb risk)."""
    if not raw:
        return None, False
    try:
        dobj = zlib.decompressobj(wbits)
        out = dobj.decompress(raw, max_out + 1)
        if len(out) > max_out or bool(dobj.unconsumed_tail):
            return None, True
        rem = max_out - len(out)
        tail = dobj.flush(rem + 1)
        if len(out) + len(tail) > max_out:
            return None, True
        full = out + tail
        if len(full) > 16_384 and len(full) > max(1, len(raw)) * 100:
            return None, True
        return full, False
    except zlib.error:
        return None, False


def _safe_decode_char_codes(raw: str) -> str | None:
    toks = [t.strip() for t in raw.split(",") if t.strip()]
    if not toks or len(toks) > MAX_CHAR_CODES:
        return None
    buf = bytearray()
    for t in toks:
        if not t.isdigit() or len(t) > 18:
            return None
        v = int(t)
        if not (0 <= v <= 255):
            return None
        buf.append(v)
    return _decode_strict_utf8_text(bytes(buf))


def _decode_bytes_with_php_inflate_fallback(
    raw_b: bytes | None, cur_code_low: str, enc_name: str, enc_kind: str
) -> tuple[str, str, str | None, bool]:
    """Convert decoded bytes to strict UTF-8 text or bounded PHP inflate; never leak binary."""
    if not raw_b:
        return enc_name, enc_kind, None, False
    txt = _decode_strict_utf8_text(raw_b)
    if txt is not None:
        return enc_name, enc_kind, txt, False
    for cname, wbits in (("gzinflate", -15), ("gzuncompress", 15), ("gzdecode", 31)):
        if cname in cur_code_low:
            inflated, is_bomb = _safe_zlib_inflate(raw_b, wbits)
            if is_bomb:
                return f"php_{cname}_{enc_kind}", "decompression_bomb", None, True
            if inflated:
                itxt = _decode_strict_utf8_text(inflated)
                if itxt is not None:
                    return f"php_{cname}_{enc_kind}", f"{cname}+{enc_kind}", itxt, False
    return enc_name, enc_kind, None, False
