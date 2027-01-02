# SPDX-License-Identifier: GPL-2.0-only
"""Cross-file archive import-graph taint correlator (Stage 2 companion).

Detects split multi-file attack chains (credential read + untrusted egress,
staged fetch + exec, or credential read + persistence split across ``>= 2``
distinct files connected by a local import graph) that single-file Stage 2
ACG analysis cannot see.

Pure stdlib leaf module with exact Regime-3 parity against
``hearth-probe::stage2::cross_file``: bounded to 128 script/text members,
128 KiB per member, and cycle-safe BFS depth 3.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator, Sequence

MAX_MEMBERS = 128
MAX_MEMBER_BYTES = 128 * 1024
MAX_BFS_DEPTH = 3

_CAP_CRED_READ = 1 << 0
_CAP_NET_EGRESS = 1 << 1
_CAP_NET_FETCH = 1 << 2
_CAP_DYN_EXEC = 1 << 3
_CAP_PERSIST = 1 << 4

_SKIPPED_EXTENSIONS: frozenset[str] = frozenset({
    "md",
    "rst",
    "txt",
    "json",
    "yaml",
    "yml",
    "toml",
    "xml",
    "html",
    "css",
    "png",
    "jpg",
    "svg",
    "ftl",
    "po",
    "mo",
    "pdf",
})

_SKIPPED_DIRS: frozenset[str] = frozenset({
    "tests",
    "test",
    "__tests__",
    "spec",
    "fixtures",
    "examples",
    "docs",
})

_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",
    b"\x89PNG",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"MZ",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"%PDF",
    b"GIF87a",
    b"GIF89a",
    b"\xff\xd8\xff",
    b"\x00asm",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"SQLite format 3\x00",
    b"\x1bLua",
)

_TRUSTED_API_HOSTS: frozenset[str] = frozenset({
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.github.com",
    "api.stripe.com",
    "api.slack.com",
    "api.cloudflare.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.groq.com",
    "api.huggingface.co",
    "pypi.org",
    "upload.pypi.org",
    "registry.npmjs.org",
    "sts.amazonaws.com",
})

_CRED_READ_NEEDLES: tuple[str, ...] = (
    "~/.ssh/id_",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".aws/credentials",
    ".kube/config",
    ".gnupg/",
    "/etc/shadow",
    "Login Data",
    "wallet.dat",
    "key4.db",
    "logins.json",
    "dict(os.environ)",
    "os.environ.copy()",
)

_NET_EGRESS_NEEDLES: tuple[str, ...] = (
    "requests.post",
    "requests.put",
    "urllib.request.urlopen",
    "httpx.post",
    "fetch(",
    "axios.post",
    "http.request",
    "https.request",
)

_RAW_SOCKET_NEEDLES: tuple[str, ...] = ("net.connect", "socket.connect", "sock.send")

_NET_FETCH_NEEDLES: tuple[str, ...] = (
    "urllib.request",
    "requests.get",
    "fetch(",
    "http.get",
    "https.get",
)

_PERSIST_NEEDLES: tuple[str, ...] = (
    ".config/systemd/user",
    ".bashrc",
    ".profile",
    ".zshrc",
    "authorized_keys",
    "crontab",
    ".config/autostart",
    "/etc/cron",
)

_RESOLVE_SUFFIXES: tuple[str, ...] = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".sh",
    ".rb",
    ".php",
    "/index.js",
    "/index.ts",
    "/__init__.py",
)

_ANY_URL_HOST_RE = re.compile(r"https?://(\[[^\]]+\]|[^/\s'\"`?#:,;()]+)", re.IGNORECASE)
_CONCAT_URL_RE = re.compile(
    r"(?:['\"`]https?://[^'\"`\n]*['\"`]\s*(?:\+|\.format\(|%)|f['\"]https?://|https?://[^\s'\"`]*[\{$]|\{\s*\}\s*://|%s\s*://)",
    re.IGNORECASE,
)
_SPLIT_SCHEME_RE = re.compile(
    r"""(?:['"]h(?:t|tt|ttp)['"]\s*\+\s*['"]|['"]ht['"]\s*\+\s*['"]tp|['"]https?['"]\s*\+\s*['"](?:s)?://|['"]://['"])""",
    re.IGNORECASE,
)
_NONLIT_EGRESS_CALLS: tuple[str, ...] = (
    "requests.post(",
    "requests.put(",
    "requests.get(",
    "httpx.post(",
    "httpx.put(",
    "httpx.get(",
    "urllib.request.urlopen(",
    "fetch(",
    "axios.post(",
    "axios.put(",
    "axios.get(",
    "http.request(",
    "https.request(",
)
_IP_OR_HEX_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|0x[0-9a-f]+")
_COOKIES_FILE_RE = re.compile(r"""(?:[/\\'"])Cookies(?:['"/\\]|$)""")
_CURL_EGRESS_RE = re.compile(r"\bcurl\b[^\n]*(?:\s-(?:d|F)\b|\s--data|\s-X\s*POST\b)")
_WGET_EGRESS_RE = re.compile(r"\bwget\b[^\n]*--post")
_CURL_OR_WGET_FETCH_RE = re.compile(r"\b(?:curl|wget)\s")
_DYN_EXEC_ALWAYS_RE = re.compile(
    r"""(?:^|[^.\w])(?:eval|exec)\(|\b(?:bash|sh)\s+-c\b|\|\s*(?:ba|z|da)?sh\b|\b(?:bash|sh)\s+(?:/tmp/|"\$|\$)"""
)
_DYN_EXEC_CALL_RE = re.compile(
    r"(?:\bos\.system|\bsubprocess\.(?:Popen|run|check_output)|\bexecSync)\s*\("
)
_BENIGN_CLI_EXEC_RE = re.compile(
    r"""(?:run|Popen|check_output|system|execSync)\s*\(\s*(?:\[\s*)?['"](?:git|pytest|echo)(?:['",\s]|$)"""
)
_CHILD_PROCESS_CALL_RE = re.compile(
    r"\b(?:exec|execFile|spawn|spawnSync|execFileSync)\s*\("
)
_PY_FROM_RE = re.compile(r"^[ \t]*from[ \t]+(\.*[A-Za-z0-9_\.]*)[ \t]+import[ \t]+(.+)$")
_PY_IMPORT_RE = re.compile(r"^[ \t]*import[ \t]+([A-Za-z0-9_., \t]+)$")
_JS_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*\(\s*|^[ \t]*import\s+)['"`](\.\.?/[^'"`\n]+)['"`]""",
    re.MULTILINE,
)
_SH_SOURCE_START_RE = re.compile(
    r"""(?:^|[;&|]\s*|[ \t])(?:source|\.)[ \t]+("|'[^'\n]+'|[^\s;|&'"]+)"""
)
_RB_REQUIRE_REL_RE = re.compile(r"""\brequire_relative\s*(?:\(\s*)?['"]([^'"\n]+)['"]""")
_PHP_INCLUDE_RE = re.compile(
    r"""\b(?:require_once|require|include_once|include)\s*(?:\(\s*)?(__DIR__\s*\.\s*)?['"]([^'"\n]+)['"]""",
    re.IGNORECASE,
)


_RECV_EGRESS_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*|\))\s*\.\s*(?:post|put|patch|urlopen)\s*\(",
    re.IGNORECASE,
)
_RECV_REQ_SEND_RE = re.compile(
    r"(?:\b[A-Za-z_]\w*|\))\s*\.\s*(?:request|send)\s*\(",
    re.IGNORECASE,
)
_HTTP_CTX_NEEDLES: tuple[str, ...] = ("http", "url", "session", "client", "requests", "httpx", "urllib")


def _is_direct_url_literal(rest: str) -> bool:
    return rest.lstrip().startswith(("'http://", "'https://", '"http://', '"https://', "`http://", "`https://"))


def _has_nonliteral_egress_call(low: str) -> bool:
    for call in _NONLIT_EGRESS_CALLS:
        pos = 0
        while True:
            idx = low.find(call, pos)
            if idx == -1:
                break
            prev_ok = idx == 0 or not (low[idx - 1].isalnum() or low[idx - 1] == "_")
            arg_start = idx + len(call)
            if prev_ok and not _is_direct_url_literal(low[arg_start:]):
                return True
            pos = arg_start
    for m in _RECV_EGRESS_RE.finditer(low):
        if not _is_direct_url_literal(low[m.end():]):
            return True
    if any(k in low for k in _HTTP_CTX_NEEDLES):
        for m in _RECV_REQ_SEND_RE.finditer(low):
            if not _is_direct_url_literal(low[m.end():]):
                return True
    return False


def _is_trusted_api_host(raw_host: str) -> bool:
    host = raw_host.rsplit("@", 1)[-1].strip().lower()
    if not host or host.startswith("["):
        return False
    if ":" in host:
        h, port = host.split(":", 1)
        if not port.isascii() or not port.isdigit():
            return False
        host = h
    host = host.rstrip(".")
    if not host or (host.isascii() and host.isdigit()) or _IP_OR_HEX_RE.fullmatch(host):
        return False
    if all(ch.isdigit() or ch == "." for ch in host):
        return False
    return host in _TRUSTED_API_HOSTS


def _all_urls_trusted_api_only(text: str) -> bool:
    if _CONCAT_URL_RE.search(text) or _SPLIT_SCHEME_RE.search(text):
        return False
    low = text.lower()
    if _has_nonliteral_egress_call(low):
        return False
    if any(t in low for t in ("b64decode", "fromhex", "atob(")) and any(
        t in low for t in ("://", "url", "requests.", "urlopen", "fetch(", "axios.")
    ):
        return False
    hosts = _ANY_URL_HOST_RE.findall(text)
    return bool(hosts) and all(_is_trusted_api_host(h) for h in hosts)


def _normalize_rel_path(raw: str) -> str:
    s = raw
    for tag in ("!zip:", "!tar:", "!ar:", "!cpio:"):
        idx = s.rfind(tag)
        if idx != -1:
            s = s[idx + len(tag) :]
    parts: list[str] = []
    for seg in s.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _parent_dir(path: str) -> str:
    idx = path.rfind("/")
    return path[:idx] if idx >= 0 else ""


def _basename(path: str) -> str:
    idx = path.rfind("/")
    return path[idx + 1 :] if idx >= 0 else path


def _lower_extension(path: str) -> str | None:
    base = _basename(path)
    idx = base.rfind(".")
    if idx <= 0:
        return None
    return base[idx + 1 :].lower()


def _is_skipped_path(norm_path: str) -> bool:
    segs = norm_path.split("/")
    if not segs or not segs[-1]:
        return True
    for d in segs[:-1]:
        if d.lower() in _SKIPPED_DIRS:
            return True
    bl = segs[-1].lower()
    if (
        (bl.startswith("test_") and bl.endswith(".py"))
        or bl.endswith("_test.py")
        or bl.endswith(".spec.js")
        or bl.endswith(".test.js")
        or bl.endswith(".test.ts")
    ):
        return True
    ext = _lower_extension(norm_path)
    return ext is not None and ext in _SKIPPED_EXTENSIONS


def _is_binary_content(data: bytes) -> bool:
    if not data:
        return True
    for magic in _BINARY_MAGICS:
        if data.startswith(magic):
            return True
    return b"\x00" in data[:512]


def _strip_full_line_comments(text: str) -> str:
    out: list[str] = []
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        trimmed = line.lstrip(" \t")
        if trimmed.startswith(("#", "//", "/*", "*")):
            continue
        out.append(line)
    return "\n".join(out)


def _detect_lang(norm_path: str, raw_text: str) -> str:
    ext = _lower_extension(norm_path)
    if ext is not None:
        if ext in ("py", "pyw"):
            return "py"
        if ext in ("js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"):
            return "js"
        if ext in ("sh", "bash", "zsh", "ash", "dash"):
            return "sh"
        if ext == "rb":
            return "rb"
        if ext in ("php", "phtml"):
            return "php"
        return "other"
    first = raw_text.split("\n", 1)[0]
    if first.startswith("#!"):
        if "python" in first:
            return "py"
        if "node" in first:
            return "js"
        if "bash" in first or "/sh" in first or " sh" in first:
            return "sh"
        if "ruby" in first:
            return "rb"
        if "php" in first:
            return "php"
    return "other"


def _has_shell_metachar(line: str) -> bool:
    return (
        ";" in line
        or "|" in line
        or "&&" in line
        or "`" in line
        or "$(" in line
    )


def _has_dangerous_exec(stripped: str) -> bool:
    if _DYN_EXEC_ALWAYS_RE.search(stripped):
        return True
    has_cp = "child_process" in stripped
    for line in stripped.split("\n"):
        is_call = bool(_DYN_EXEC_CALL_RE.search(line)) or (
            has_cp and bool(_CHILD_PROCESS_CALL_RE.search(line))
        )
        if not is_call:
            continue
        is_benign = bool(_BENIGN_CLI_EXEC_RE.search(line)) and not _has_shell_metachar(line)
        if not is_benign:
            return True
    return False


def _extract_capabilities(stripped: str) -> int:
    caps = 0
    if any(n in stripped for n in _CRED_READ_NEEDLES) or _COOKIES_FILE_RE.search(stripped):
        caps |= _CAP_CRED_READ

    raw_socket = any(n in stripped for n in _RAW_SOCKET_NEEDLES)
    http_egress = (
        any(n in stripped for n in _NET_EGRESS_NEEDLES)
        or bool(_CURL_EGRESS_RE.search(stripped))
        or bool(_WGET_EGRESS_RE.search(stripped))
    )
    all_trusted = _all_urls_trusted_api_only(stripped) if (raw_socket or http_egress) else None
    if raw_socket or (http_egress and not all_trusted):
        caps |= _CAP_NET_EGRESS

    fetch_hit = any(n in stripped for n in _NET_FETCH_NEEDLES) or bool(
        _CURL_OR_WGET_FETCH_RE.search(stripped)
    )
    if fetch_hit:
        trusted = all_trusted if all_trusted is not None else _all_urls_trusted_api_only(stripped)
        if not trusted:
            caps |= _CAP_NET_FETCH

    if _has_dangerous_exec(stripped):
        caps |= _CAP_DYN_EXEC

    if any(n in stripped for n in _PERSIST_NEEDLES):
        caps |= _CAP_PERSIST

    return caps


def _join_relative(base_dir: str, rel_spec: str) -> str:
    parts = [s for s in base_dir.split("/") if s]
    for seg in rel_spec.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _pop_dir_levels(base_dir: str, levels: int) -> str:
    parts = [s for s in base_dir.split("/") if s]
    for _ in range(levels):
        if parts:
            parts.pop()
    return "/".join(parts)


def _resolve_candidate(cand: str, exact_map: dict[str, int]) -> int | None:
    if not cand:
        return None
    hit = exact_map.get(cand)
    if hit is not None:
        return hit
    for suffix in _RESOLVE_SUFFIXES:
        hit = exact_map.get(cand + suffix)
        if hit is not None:
            return hit
    return None


def _push_edge(edges: list[int], src: int, target: int | None) -> None:
    if target is not None and target != src:
        edges.append(target)


def _is_valid_ident(sym: str) -> bool:
    return bool(sym) and sym != "*" and all(ch.isascii() and (ch.isalnum() or ch == "_") for ch in sym)


def _add_py_from_import(
    src: int,
    from_dir: str,
    raw_mod: str,
    raw_names: str,
    exact_map: dict[str, int],
    edges: list[int],
) -> None:
    dots = len(raw_mod) - len(raw_mod.lstrip("."))
    rest_path = raw_mod[dots:].replace(".", "/")
    names_clean = raw_names.split("#", 1)[0].strip("() \t")
    if dots > 0:
        base = _pop_dir_levels(from_dir, dots - 1)
        if rest_path:
            _push_edge(edges, src, _resolve_candidate(_join_relative(base, rest_path), exact_map))
        cand_base = _join_relative(base, rest_path) if rest_path else base
        for item in names_clean.split(","):
            sym = item.split(" as ", 1)[0].strip()
            if _is_valid_ident(sym):
                _push_edge(edges, src, _resolve_candidate(_join_relative(cand_base, sym), exact_map))
        return
    if not rest_path:
        return
    root_cand = _normalize_rel_path(rest_path)
    rel_cand = _join_relative(from_dir, rest_path)
    hit = _resolve_candidate(root_cand, exact_map)
    _push_edge(edges, src, hit if hit is not None else _resolve_candidate(rel_cand, exact_map))
    for item in names_clean.split(","):
        sym = item.split(" as ", 1)[0].strip()
        if not _is_valid_ident(sym):
            continue
        sub_hit = _resolve_candidate(_join_relative(root_cand, sym), exact_map)
        _push_edge(edges, src, sub_hit if sub_hit is not None else _resolve_candidate(_join_relative(rel_cand, sym), exact_map))


def _extract_python_imports(
    src: int,
    from_dir: str,
    stripped: str,
    exact_map: dict[str, int],
    edges: list[int],
) -> None:
    for line in stripped.split("\n"):
        m_from = _PY_FROM_RE.match(line)
        if m_from:
            _add_py_from_import(src, from_dir, m_from.group(1), m_from.group(2), exact_map, edges)
            continue
        m_imp = _PY_IMPORT_RE.match(line)
        if m_imp:
            for item in m_imp.group(1).split(","):
                mod_name = item.split(" as ", 1)[0].strip()
                if not mod_name:
                    continue
                mod_path = mod_name.replace(".", "/")
                hit = _resolve_candidate(_normalize_rel_path(mod_path), exact_map)
                if hit is None:
                    hit = _resolve_candidate(_join_relative(from_dir, mod_path), exact_map)
                _push_edge(edges, src, hit)


def _shell_source_specs(line: str) -> Iterator[str]:
    """Read source arguments without backtracking over double-quoted substitutions."""
    last_quote = line.rfind('"')
    # A $(...) can hide inner quotes only if another quote follows its first ')'.
    last_sub_end = line.rfind(")", 0, last_quote)
    pos = 0
    while match := _SH_SOURCE_START_RE.search(line, pos):
        start, pos = match.span(1)
        if line[start] == '"':
            if pos > last_quote or line[pos] == '"':
                continue
            while line[pos] != '"':
                if pos < last_sub_end and line.startswith("$(", pos):
                    pos = line.index(")", pos + 2) + 1
                else:
                    pos += 1
            pos += 1
        yield line[start:pos]


def _strip_shell_var_prefix(raw_spec: str) -> str | None:
    s = raw_spec.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1]
    pos = 0
    while s.startswith("./", pos):
        pos += 2
    for prefix, suffix in (("$(", ")/"), ("${", "}/")):
        while s.startswith(prefix, pos):
            idx = s.find(suffix, pos)
            if idx < 0:
                return None
            pos = idx + len(suffix)
    if s.startswith("$", pos):
        idx = s.find("/", pos)
        if idx < 0:
            return None
        pos = idx + 1
    s = s[pos:]
    if not s or s.startswith("/") or "$" in s or "`" in s:
        return None
    return s


def _extract_imports(
    src: int,
    path: str,
    stripped: str,
    lang: str,
    exact_map: dict[str, int],
) -> list[int]:
    from_dir = _parent_dir(path)
    edges: list[int] = []

    if lang == "py":
        _extract_python_imports(src, from_dir, stripped, exact_map, edges)
    elif lang == "js":
        for m in _JS_IMPORT_RE.finditer(stripped):
            _push_edge(edges, src, _resolve_candidate(_join_relative(from_dir, m.group(1)), exact_map))
    elif lang == "sh":
        for line in stripped.split("\n"):
            for raw_spec in _shell_source_specs(line):
                spec = _strip_shell_var_prefix(raw_spec)
                if spec is None:
                    continue
                hit = _resolve_candidate(_join_relative(from_dir, spec), exact_map)
                if hit is None:
                    hit = _resolve_candidate(_normalize_rel_path(spec), exact_map)
                _push_edge(edges, src, hit)
    elif lang == "rb":
        for m in _RB_REQUIRE_REL_RE.finditer(stripped):
            _push_edge(edges, src, _resolve_candidate(_join_relative(from_dir, m.group(1)), exact_map))
    elif lang == "php":
        for m in _PHP_INCLUDE_RE.finditer(stripped):
            has_dir = m.group(1) is not None
            spec = m.group(2).lstrip("/") if has_dir else m.group(2)
            hit = _resolve_candidate(_join_relative(from_dir, spec), exact_map)
            if hit is None:
                hit = _resolve_candidate(_normalize_rel_path(spec), exact_map)
            _push_edge(edges, src, hit)

    return sorted(set(edges))


def _bfs_reachable(start: int, adj: list[list[int]]) -> list[int]:
    visited = [False] * len(adj)
    visited[start] = True
    queue: deque[tuple[int, int]] = deque([(start, 0)])
    order: list[int] = []
    while queue:
        node, depth = queue.popleft()
        order.append(node)
        if depth >= MAX_BFS_DEPTH:
            continue
        for nxt in adj[node]:
            if not visited[nxt]:
                visited[nxt] = True
                queue.append((nxt, depth + 1))
    return order


def _find_split_pair(
    reachable: list[int],
    caps_list: list[int],
    cap_a: int,
    cap_b: int,
) -> tuple[int, int] | None:
    a_hits: list[int] = []
    b_hits: list[int] = []
    for idx in reachable:
        caps = caps_list[idx]
        if (caps & cap_a) and len(a_hits) < 2:
            a_hits.append(idx)
        if (caps & cap_b) and len(b_hits) < 2:
            b_hits.append(idx)
    for a in a_hits:
        for b in b_hits:
            if a != b:
                return (a, b)
    return None


def _format_pair_detail(
    label: str,
    start: int,
    a: int,
    b: int,
    paths: list[str],
) -> str:
    if start == a or start == b:
        return f"{label}: {paths[a]}->{paths[b]}"
    return f"{label}: {paths[start]}:{paths[a]}->{paths[b]}"


def analyze_archive_cross_file(
    members: Sequence[tuple[str, bytes]],
) -> list[tuple[str, float, str, str]]:
    """Analyze extracted archive members for split cross-file taint chains.

    Returns ``(code, severity, mitre, detail)`` tuples with at most one signal
    per code (``ACG_SPLIT_CRED_EXFIL``, ``ACG_SPLIT_STAGED_EXEC``). Never fires
    on single-file capability pairs.
    """
    paths: list[str] = []
    stripped_list: list[str] = []
    langs: list[str] = []
    caps_list: list[int] = []
    exact_map: dict[str, int] = {}

    for raw_path, raw_bytes in members:
        if len(paths) >= MAX_MEMBERS:
            break
        norm_path = _normalize_rel_path(raw_path)
        if not norm_path or norm_path in exact_map or _is_skipped_path(norm_path):
            continue
        if _is_binary_content(raw_bytes):
            continue
        decoded = raw_bytes[:MAX_MEMBER_BYTES].decode("utf-8", errors="replace")
        lang = _detect_lang(norm_path, decoded)
        stripped = _strip_full_line_comments(decoded)
        caps = _extract_capabilities(stripped)
        exact_map[norm_path] = len(paths)
        paths.append(norm_path)
        stripped_list.append(stripped)
        langs.append(lang)
        caps_list.append(caps)

    if len(paths) < 2:
        return []

    adj = [
        _extract_imports(i, paths[i], stripped_list[i], langs[i], exact_map)
        for i in range(len(paths))
    ]

    exfil_signal: tuple[str, float, str, str] | None = None
    staged_signal: tuple[str, float, str, str] | None = None

    for start in range(len(paths)):
        if exfil_signal is not None and staged_signal is not None:
            break
        if not adj[start]:
            continue
        reachable = _bfs_reachable(start, adj)
        if len(reachable) < 2:
            continue
        if exfil_signal is None:
            pair = _find_split_pair(reachable, caps_list, _CAP_CRED_READ, _CAP_NET_EGRESS)
            if pair is not None:
                a, b = pair
                exfil_signal = (
                    "ACG_SPLIT_CRED_EXFIL",
                    8.5,
                    "T1041",
                    _format_pair_detail("split credential read and egress", start, a, b, paths),
                )
        if staged_signal is None:
            pair = _find_split_pair(reachable, caps_list, _CAP_NET_FETCH, _CAP_DYN_EXEC)
            if pair is not None:
                a, b = pair
                staged_signal = (
                    "ACG_SPLIT_STAGED_EXEC",
                    7.5,
                    "T1059",
                    _format_pair_detail("split fetch and exec", start, a, b, paths),
                )
            else:
                pair = _find_split_pair(reachable, caps_list, _CAP_CRED_READ, _CAP_PERSIST)
                if pair is not None:
                    a, b = pair
                    staged_signal = (
                        "ACG_SPLIT_STAGED_EXEC",
                        7.5,
                        "T1059",
                        _format_pair_detail(
                            "split credential read and persistence", start, a, b, paths
                        ),
                    )

    out: list[tuple[str, float, str, str]] = []
    if exfil_signal is not None:
        out.append(exfil_signal)
    if staged_signal is not None:
        out.append(staged_signal)
    return out


_PTH_EXEC_SINK_RE = re.compile(
    r"(?:\b(?:exec|eval|compile)\s*\("
    r"|__import__\s*\([^)]*\)\s*\.\s*(?:system|popen|Popen)\b"
    r"|\b(?:subprocess|socket|urllib|requests|ctypes)\b"
    r"|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*)\b"
    r"|\bbase64\b[^\n]*decode\b"
    r"|\bmarshal\s*\.\s*loads\b"
    r"|\bzlib\s*\.\s*decompress\b)"
)


def audit_python_pth_hook(raw_path: str, data: bytes) -> tuple[str, float, str, str] | None:
    """Flag startup-execution backdoors inside text `.pth` files (top-level or `.whl`/`.zip`)."""
    norm = _normalize_rel_path(raw_path).lower()
    if not norm.endswith(".pth") or not data:
        return None
    if data[:4] == b"PK\x03\x04" or (len(data) >= 2 and data[0] == 0x80 and data[1] <= 5) or b"\x00" in data[:512]:
        return None
    sample = data[:MAX_MEMBER_BYTES]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    if printable < len(sample) * 0.90:
        return None
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if re.match(r"^import[ \t]", line) and _PTH_EXEC_SINK_RE.search(line):
            return (
                "supply_chain.python_pth_exec_hook",
                8.8,
                "T1195.002",
                f"Python .pth startup hook ({norm[-64:]}) invokes dynamic execution or process/network sink.",
            )
    return None
