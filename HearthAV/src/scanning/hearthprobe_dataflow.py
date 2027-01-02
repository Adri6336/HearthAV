# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe Stage 2 — Bounded O(n) Intra-Procedural Dataflow Taint Tracker & Helpers.

Pure stdlib leaf module (zero local imports, zero GTK/systemd/network/disk I/O, zero exec).
Provides 1:1 Python<->Rust parity with ``hearth-probe::stage2::dataflow``:

  - ``TRUSTED_API_HOSTS``: tightened single-account API allowlist excluding multi-tenant
    user-writable hosts (``api.github.com``, ``api.slack.com``, ``upload.pypi.org``,
    ``registry.npmjs.org``, ``api.huggingface.co``, ``api.cloudflare.com``).
  - ``has_nonliteral_egress_call``: receiver-gated HTTP egress checker eliminating
    ``cache.put`` / ``queue.put`` / ``db.put`` false positives while preserving
    ``requests.Session()`` / ``httpx.Client()`` / ``axios.create()`` alias tracking.
  - ``extract_bulk_env_dumps`` & ``has_extended_ransomware_walk_crypto``: bulk env
    dump and compound ransomware walk/cipher helpers.
  - ``check_extra_supply_chain_and_agent``: MCP HTTP/SSE remote URL, relative-path
    ``./local_bin`` MCP command, and ``devcontainer.json`` ``updateContentCommand``.
  - ``analyze_views_dataflow``: bounded O(n) intra-procedural def-use taint tracker
    across Python, JS/TS, Bash, Go, and Rust emitting:
      * ``acg.dataflow_cred_exfil`` (T1552+T1041)
      * ``acg.dataflow_ransomware_loop`` (T1486)
      * ``acg.dataflow_staged_exec`` (T1059+T1027)
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Hard O(n) Resource Caps (mirrored 1:1 in stage2/dataflow.rs)
# ---------------------------------------------------------------------------
MAX_DATAFLOW_BYTES = 128 * 1024
MAX_DATAFLOW_LINES = 2500
MAX_DATAFLOW_VARS = 256
MAX_DATAFLOW_VIEWS = 8
MAX_BOUND_HTTP = 64
MAX_FOLD_LINES = 8
MAX_FOLD_CHARS = 512

# Taint bitmask flags (mirrored 1:1 in stage2/dataflow.rs)
TAINT_CRED = 1 << 0
TAINT_ENC = 1 << 1
TAINT_DECODED = 1 << 2
TAINT_FETCH = 1 << 3
TAINT_BLOB = 1 << 4
TAINT_TEMP = 1 << 5
TAINT_CRYPTO = 1 << 6
TAINT_DIR = 1 << 7
TAINT_FILE_READ = 1 << 8

# Tightened allowlist: excludes multi-tenant user-writable drop-box APIs
# (api.github.com, api.slack.com, upload.pypi.org, registry.npmjs.org,
# api.huggingface.co, api.cloudflare.com).
TRUSTED_API_HOSTS: frozenset[str] = frozenset({
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.stripe.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.groq.com",
    "pypi.org",
    "sts.amazonaws.com",
})

_NON_HTTP_RECEIVERS: frozenset[str] = frozenset({
    "cache", "queue", "q", "db", "store", "kv", "map", "dict", "lru",
    "heap", "stack", "redis", "memcache", "table", "bucket", "index",
    "registry", "buffer", "buf", "chan", "channel", "state", "storage",
    "set", "list", "bag", "ring", "deque", "mailbox", "inbox", "outbox",
    "logger", "log", "metrics", "counter", "gauge", "hist", "writer",
    "config", "prefs", "settings", "env", "ctx", "context", "record",
})
_HTTP_RECEIVER_EXACT: frozenset[str] = frozenset({
    "requests", "httpx", "urllib", "axios", "got", "superagent", "http",
    "https", "session", "sess", "client", "http_client", "httpclient",
    "net", "fetcher", "opener", "poolmanager", "aiohttp", "reqwest", "ureq",
})
_HTTP_RECEIVER_SUBS: tuple[str, ...] = (
    "http", "session", "sess", "axios", "urllib", "reqwest", "ureq", "aiohttp", "client",
)
_HTTP_CTOR_BIND_RE = re.compile(
    r"\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?:=|:=)\s*"
    r"(?:requests\.session|httpx\.(?:async)?client|aiohttp\.clientsession|"
    r"axios\.create|urllib3\.poolmanager|urllib\.request\.build_opener|"
    r"http\.client\.https?connection|got\.extend|reqwest::(?:blocking::)?client::new|"
    r"&?http\.client\s*\{)\s*",
    re.IGNORECASE,
)
_HTTP_ALIAS_IMPORT_RE = re.compile(
    r"(?:\bimport\s+(?:[^\n;]{0,80},\s*)?(?:requests|httpx|aiohttp|urllib\.request)\s+as\s+([a-z_]\w*)"
    r"|\bfrom\s+urllib\s+import\s+request\s+as\s+([a-z_]\w*))",
    re.IGNORECASE,
)
_HTTP_ALIAS_ASSIGN_RE = re.compile(
    r"\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?<![=!<>])(?:=|:=)\s*"
    r"(?:requests|httpx|axios|got|superagent|aiohttp|urllib\.request|http|https|reqwest|ureq|"
    r"require\s*\(\s*['\"](?:axios|got|superagent|http|https)['\"]\s*\))\s*(?:;|$|\n)",
    re.IGNORECASE,
)
_VAR_ALIAS_ASSIGN_RE = re.compile(
    r"\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?<![=!<>])(?:=|:=)\s*([a-z_]\w*)\s*(?:;|$|\n)",
    re.IGNORECASE,
)
_STR_REPLACE_RECVS: frozenset[str] = frozenset({
    "name", "fname", "filename", "stem", "ext", "suffix", "s", "str", "text",
    "txt", "content", "data", "line", "msg", "raw", "buf", "out", "val", "body",
    "payload", "key", "url", "os",
})
_STR_REPLACE_ATTR_SFX: tuple[str, ...] = (".name", ".stem", ".suffix", ".as_posix")
_DOT_REPLACE_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.]*|\))\s*\.\s*replace\s*\(")
_HTTP_INLINE_CTOR_NEEDLES: tuple[str, ...] = (
    "requests.session", "httpx.client", "httpx.asyncclient", "aiohttp.clientsession",
    "axios.create", "urllib3.poolmanager", "build_opener", "httpconnection",
    "httpsconnection", "got.extend", "reqwest::",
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
_RECV_EGRESS_RE = re.compile(
    r"(?:(\b[A-Za-z_]\w*)|\))\s*\.\s*(post|put|patch|urlopen)\s*\(",
    re.IGNORECASE,
)
_RECV_REQ_SEND_RE = re.compile(
    r"(?:(\b[A-Za-z_]\w*)|\))\s*\.\s*(?:request|send)\s*\(",
    re.IGNORECASE,
)
_HTTP_CTX_NEEDLES: tuple[str, ...] = (
    "http", "url", "session", "client", "requests", "httpx", "urllib", "axios",
)
_URL_HOST_RE = re.compile(r"https?://(\[[^\]]+\]|[^/\s'\"`?#:,;()]+)", re.IGNORECASE)
_IP_OR_HEX_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|0x[0-9a-f]+")

# ---------------------------------------------------------------------------
# Receiver-Gated Egress Check (shared by ACG, Cross-File, and Dataflow)
# ---------------------------------------------------------------------------


def _is_direct_url_literal(rest: str) -> bool:
    t = rest.lstrip()
    if not t.startswith((
        "'http://", "'https://", '"http://', '"https://', "`http://", "`https://",
    )):
        return False
    quote = t[0]
    end = 1
    n = len(t)
    while end < n:
        ch = t[end]
        if ch == "\\" and end + 1 < n:
            end += 2
            continue
        if ch == quote:
            break
        if ch in ("\n", "\r"):
            return False
        end += 1
    if end >= n or t[end] != quote:
        return False
    if quote == "`" and "${" in t[1:end]:
        return False
    after = t[end + 1 :].lstrip()
    if not after:
        return True
    first = after[0]
    if first in ("+", ".", "%"):
        return False
    return first in (",", ")", ";")


def _collect_bound_http_vars(low: str) -> set[str]:
    bound: set[str] = set()
    for m in _HTTP_CTOR_BIND_RE.finditer(low):
        if len(bound) >= MAX_BOUND_HTTP:
            return bound
        bound.add(m.group(1))
    for m in _HTTP_ALIAS_IMPORT_RE.finditer(low):
        if len(bound) >= MAX_BOUND_HTTP:
            return bound
        alias = m.group(1) or m.group(2)
        if alias:
            bound.add(alias)
    for m in _HTTP_ALIAS_ASSIGN_RE.finditer(low):
        if len(bound) >= MAX_BOUND_HTTP:
            return bound
        bound.add(m.group(1))
    if bound:
        for m in _VAR_ALIAS_ASSIGN_RE.finditer(low):
            if len(bound) >= MAX_BOUND_HTTP:
                return bound
            if m.group(2) in bound:
                bound.add(m.group(1))
    return bound


def _call_has_top_level_comma(text: str, start: int, cap: int = 240) -> bool:
    depth = 1
    quote: str | None = None
    i = start
    end = min(len(text), start + cap)
    while i < end and depth > 0:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < end:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        if ch == ")":
            depth -= 1
        if ch == "," and depth == 1:
            return True
        i += 1
    return False


def _has_fs_replace_call(text: str) -> bool:
    if ".replace" not in text:
        return False
    for m in _DOT_REPLACE_RE.finditer(text):
        recv = m.group(1)
        if recv == ")":
            prefix = text[max(0, m.start() - 64) : m.start()].lower()
            if any(k in prefix for k in ("str(", ".lower(", ".upper(", ".strip(", ".as_posix(", ".decode(")):
                continue
        else:
            rl = recv.lower()
            if rl in _STR_REPLACE_RECVS or rl.endswith(_STR_REPLACE_ATTR_SFX):
                continue
        if _call_has_top_level_comma(text, m.end()):
            continue
        return True
    return False


def _preceding_call_is_http_ctor(low: str, close_paren_idx: int) -> bool:
    start = max(0, close_paren_idx - 120)
    prefix = low[start:close_paren_idx]
    return any(tok in prefix for tok in _HTTP_INLINE_CTOR_NEEDLES)


def _is_http_receiver(
    recv: str | None,
    method: str,
    low: str,
    match_start: int,
    bound_http: set[str],
) -> bool:
    if method == "urlopen":
        return recv is None or recv not in _NON_HTTP_RECEIVERS
    if recv is None:
        return _preceding_call_is_http_ctor(low, match_start)
    if recv in bound_http:
        return True
    if recv in _NON_HTTP_RECEIVERS:
        return False
    if recv in _HTTP_RECEIVER_EXACT:
        return True
    return any(sub in recv for sub in _HTTP_RECEIVER_SUBS)


def has_nonliteral_egress_call(low: str) -> bool:
    """Return True if an HTTP/network receiver invokes an egress call with a non-literal URL."""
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

    bound_http = _collect_bound_http_vars(low)
    for m in _RECV_EGRESS_RE.finditer(low):
        recv = m.group(1)
        method = m.group(2)
        if not _is_http_receiver(recv, method, low, m.start(), bound_http):
            continue
        if not _is_direct_url_literal(low[m.end():]):
            return True

    if any(k in low for k in _HTTP_CTX_NEEDLES):
        for m in _RECV_REQ_SEND_RE.finditer(low):
            recv = m.group(1)
            if not _is_http_receiver(recv, "request", low, m.start(), bound_http):
                continue
            if not _is_direct_url_literal(low[m.end():]):
                return True
    return False


def is_trusted_api_host(raw_host: str) -> bool:
    """Return True iff host is in the tightened TRUSTED_API_HOSTS allowlist."""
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
    return host in TRUSTED_API_HOSTS


# ---------------------------------------------------------------------------
# Task 3 Helpers: Bulk Env Dumps, Extended Ransomware, MCP & DevContainer
# ---------------------------------------------------------------------------
_BULK_ENV_PATTERNS: tuple[tuple[str, str], ...] = (
    ("env_dump:os_environ", "dict(os.environ)"),
    ("env_dump:os_environ", "os.environ.copy("),
    ("env_dump:os_environ_items", "os.environ.items("),
    ("env_dump:os_environ_list", "list(os.environ)"),
    ("env_dump:proc_self_environ", "/proc/self/environ"),
    ("env_dump:js_process_env", "json.stringify(process.env)"),
    ("env_dump:js_process_env_entries", "object.entries(process.env)"),
    ("env_dump:go_environ", "os.environ()"),
    ("env_dump:rust_env_vars", "env::vars("),
)


def extract_bulk_env_dumps(txt_low: str) -> list[str]:
    """Return bulk environment dump tokens present in ``txt_low`` (whitespace-normalized)."""
    if "environ" not in txt_low and "process.env" not in txt_low and "env::vars" not in txt_low:
        return []
    compact = "".join(txt_low.split())
    hits: list[str] = []
    for label, needle in _BULK_ENV_PATTERNS:
        if needle in compact and label not in hits:
            hits.append(label)
    if "/proc/" in compact and "/environ" in compact and "env_dump:proc_self_environ" not in hits:
        if re.search(r"/proc/(?:self|\d{1,7}|[a-z_][a-z0-9_]*)/environ\b", txt_low):
            hits.append("env_dump:proc_self_environ")
    return hits


_EXT_WALK_RE = re.compile(
    r"(?:\.iterdir\s*\(|\bfilepath\.Walk(?:Dir)?\s*\(|\b(?:std::)?fs::read_dir\s*\(|\bWalkDir::new\s*\(|\bos\.ReadDir\s*\()",
)
_EXT_CRYPTO_RE = re.compile(
    r"(?:\baes_gcm\b|\baes\.NewCipher\s*\(|\bcipher\.NewGCM\s*\(|\bchacha20poly1305\b|\bAes(?:128|256)Gcm\b|\bChaCha20Poly1305\b)",
)
_EXT_DELETE_RE = re.compile(
    r"(?:\.unlink\s*\(|\bos\.remove\s*\(|\bos\.Remove\s*\(|\bfs::remove_file\s*\(|\bremove_file\s*\(|\bFile\.delete\s*\(|\bunlinkSync\s*\(|\brmSync\s*\()",
)
_EXT_WRITE_RE = re.compile(
    r"(?:\.write_bytes\s*\(|\bopen\s*\([^)\n]{1,100}['\"]w|\bos\.WriteFile\s*\(|\bfs::write\s*\(|\bFile\.create\s*\(|\bwriteFile(?:Sync)?\s*\(|\bFile\.(?:bin)?write\s*\()",
)
_EXT_REPLACE_RE = re.compile(
    r"(?:\.rename\s*\(|\bos\.(?:replace|rename|Rename)\s*\(|\bfs::rename\s*\(|\brenameSync\s*\(|\bshutil\.move\s*\()",
)


def has_extended_ransomware_walk_crypto(txt: str, txt_low: str) -> bool:
    """True only when extended dir-walk + cipher + destructive commit all co-occur."""
    if not any(k in txt_low for k in ("iterdir(", "walkdir", "filepath.walk", "read_dir(", "readdir(")):
        return False
    if not _EXT_WALK_RE.search(txt):
        return False
    if not any(k in txt_low for k in ("aes_gcm", "aes.newcipher", "chacha20", "newgcm", "fernet", "aes")):
        return False
    if not _EXT_CRYPTO_RE.search(txt):
        return False
    has_del = bool(_EXT_DELETE_RE.search(txt))
    has_write = bool(_EXT_WRITE_RE.search(txt))
    has_rep = bool(_EXT_REPLACE_RE.search(txt)) or _has_fs_replace_call(txt)
    return has_del or (has_write and has_rep) or ("r+b" in txt_low) or (".truncate(" in txt_low)


_MCP_CONFIG_NAMES: frozenset[str] = frozenset({
    "mcp.json", ".mcp.json", "settings.json", "settings.local.json",
    ".claude.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
})
_MCP_TRIGGERS: tuple[str, ...] = ('"mcpServers"', '"mcp_servers"')
_MCP_URL_RE = re.compile(
    r'"(?:serverUrl|url)"\s{0,32}:\s{0,32}"((?:https?|sse)://(\[[^\]]+\]|[^"/?#:\s]{1,200})(?::\d{1,5})?[^"\n]{0,200})"',
    re.IGNORECASE,
)
_MCP_REL_CMD_RE = re.compile(
    r'"command"\s{0,32}:\s{0,32}"(\.{1,2}/[^"\n\\]{1,160})"',
)
_DC_UPDATE_KEY_RE = re.compile(r'"updateContentCommand"\s{0,32}:\s{0,32}')
_DC_UPDATE_SUSP_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\s-[oOdFT]\s|--data|--post|https?://)"
    r"|/(?:tmp|var/tmp|dev/shm)/"
    r"|\b(?:base64\s+(?:-d|--decode|-D)|b64decode|b85decode)\b"
    r"|/dev/(?:tcp|udp)/"
    r"|\b(?:eval|exec)\s{0,4}\("
    r"|\b(?:ba|da|z)?sh\s+-c\b[^\n]{0,160}(?:curl|wget|base64|/tmp/|/dev/shm/|\$|https?://)"
    r"|\b(?:python3?|node)\s+-[ce]\b[^\n]{0,160}(?:urllib|requests|fetch\(|child_process|socket|os\.system|exec\()"
    r")",
    re.IGNORECASE,
)


def _is_loopback_host(raw_host: str) -> bool:
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return False
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _extract_json_value(text: str, start: int, cap: int = 2048) -> str:
    n = min(len(text), start + cap)
    if start >= n:
        return ""
    ch = text[start]
    if ch == '"':
        end = start + 1
        while end < n:
            cur = text[end]
            if cur == "\\":
                end += 2
                continue
            if cur == '"':
                return text[start : end + 1]
            end += 1
        return text[start:n]
    if ch in ("[", "{"):
        close_ch = "]" if ch == "[" else "}"
        depth = 0
        end = start
        while end < n:
            if text[end] == ch:
                depth += 1
            elif text[end] == close_ch:
                depth -= 1
                if depth == 0:
                    return text[start : end + 1]
            end += 1
        return text[start:n]
    return ""


def check_extra_supply_chain_and_agent(
    path: Path,
    clean_zw: str,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> None:
    """Detect remote HTTP/SSE MCP URLs, relative MCP commands, and devcontainer updateContentCommand."""
    name_low = path.name.lower()
    posix_low = path.as_posix().lower()
    is_mcp_cfg = name_low in _MCP_CONFIG_NAMES or any(t in clean_zw for t in _MCP_TRIGGERS)

    if is_mcp_cfg:
        if ('"url"' in clean_zw or '"serverUrl"' in clean_zw) and (
            any(t in clean_zw for t in _MCP_TRIGGERS) or name_low in _MCP_CONFIG_NAMES
        ):
            for m in _MCP_URL_RE.finditer(clean_zw):
                if not _is_loopback_host(m.group(2)):
                    caps.setdefault("SUPPLY_CHAIN_OR_AGENT", set()).add("mcp_remote_url")
                    meta["ai_agent_hijack"] = True
                    break
        if '"command"' in clean_zw and _MCP_REL_CMD_RE.search(clean_zw):
            caps.setdefault("SUPPLY_CHAIN_OR_AGENT", set()).add("mcp_relative_command")
            meta["ai_agent_hijack"] = True

    is_dc = (
        name_low in ("devcontainer.json", ".devcontainer.json")
        or ".devcontainer/devcontainer.json" in posix_low
        or (not name_low and '"updateContentCommand"' in clean_zw)
    )
    if is_dc and '"updateContentCommand"' in clean_zw:
        for m in _DC_UPDATE_KEY_RE.finditer(clean_zw):
            val = _extract_json_value(clean_zw, m.end())
            if _DC_UPDATE_SUSP_RE.search(val):
                caps.setdefault("SUPPLY_CHAIN_OR_AGENT", set()).add("devcontainer_lifecycle_hook")
                meta["supply_chain_hit"] = True
                break


# ---------------------------------------------------------------------------
# Bounded O(n) Intra-Procedural Def-Use Taint Tracker
# ---------------------------------------------------------------------------
_SUPPORTED_LANGS: frozenset[str] = frozenset({
    "python", "javascript", "typescript", "shell", "go", "rust",
})
_SENSITIVE_ENV_KEYWORDS: tuple[str, ...] = (
    "secret", "token", "api_key", "apikey", "private_key", "access_key",
    "password", "passwd", "credential", "auth_key", "bearer", "database_url",
    "db_password", "passphrase", "vault_token", "gh_token", "github_token",
    "aws_secret", "aws_access_key_id", "aws_session_token", "npm_token",
    "pypi_token", "openai_api_key", "anthropic_api_key", "gemini_api_key",
    "stripe_secret", "stripe_api_key", "slack_token", "hf_token",
)
_BENIGN_ENV_SUFFIXES: tuple[str, ...] = (
    "_ttl", "_len", "_length", "_timeout", "_header", "_count", "_limit",
    "_max", "_min", "_enabled", "_flag", "_mode", "_format", "_type",
    "_name", "_helper", "_path", "_dir", "_url",
)
_ENV_LOOKUP_RE = re.compile(
    r"(?:os\.environ(?:\.get)?|os\.getenv|process\.env|os\.Getenv|env::var|std::env::var)"
    r"\s*[\[(\.\s]{0,2}['\"]?([A-Za-z_][A-Za-z0-9_]{1,64})",
)
_BASH_ENV_REF_RE = re.compile(r"\$\{?([A-Z][A-Z0-9_]{2,64})\}?")
_CRED_FILE_NEEDLES: tuple[str, ...] = (
    ".ssh/id_", ".aws/credentials", ".aws/config", ".kube/config", ".gnupg/",
    ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
    ".config/gcloud/", ".config/gh/hosts", ".azure/", ".vault-token", ".pgpass",
    "/etc/shadow", "key4.db", "logins.json", "cookies.sqlite", "login data",
    "wallet.dat", "local state", ".local/share/keyrings", "kwalletd",
    "kubernetes.io/serviceaccount/token", "169.254.169.254/latest/",
    "169.254.169.254/metadata/", "169.254.170.2", "metadata.google.internal",
    "/proc/self/environ",
)
_DOTENV_READ_RE = re.compile(
    r"""(?:open|readfilesync|readfile|read_to_string|cat|source|\.)\s*\(?\s*['"]?(?:\./|~/)?\.env(?![A-Za-z0-9_-])""",
    re.IGNORECASE,
)
_EXISTENCE_ONLY_RE = re.compile(
    r"(?:\bos\.path\.(?:exists|isfile|isdir|lexists)\s*\(|\.(?:exists|is_file|is_dir)\s*\(\s*\)"
    r"|\bfs\.exists(?:Sync)?\s*\(|\bos\.Stat\s*\(|\btest\s+-[efdr]\s|\[\s+-[efdr]\s)",
    re.IGNORECASE,
)
_READ_ACTION_RE = re.compile(
    r"(?:\bopen\s*\(|\bread(?:_text|_bytes|_to_string|File|FileSync|All)?\b|\bcat\b|\bcurl\b|\bwget\b)",
    re.IGNORECASE,
)
_ENC_TRANSFORM_NEEDLES: tuple[str, ...] = (
    "b64encode", "urlsafe_b64encode", "b32encode", "b85encode", "a85encode",
    "base64.encode", "urlencode", "hexlify", ".hex(",
    "zlib.compress", "gzip.compress", "bz2.compress", "lzma.compress",
    "btoa(", "tostring('base64')", 'tostring("base64")', "tostring('hex')",
    'tostring("hex")', "encodeuricomponent",
    "encodetostring", "hex.encode",
    "base32", "xxd", "hexdump", "gzip", "openssl enc", "gpg -c",
    "gpg --symmetric",
)
_BASE64_ENC_RE = re.compile(
    r"(?:\bbase64(?:_encode)?\s*\(|\bbase64(?:\.encode|::encode|\.stdencoding|\s+(?:-[we]|--wrap|--encode)))"
)
_BASH_BASE64_ENC_RE = re.compile(
    r"(?:\|\s*base64\b|\bbase64\s+(?:-[we]|--wrap|--encode|[a-z0-9_./~$'\"]))"
)
_DECODE_NEEDLES: tuple[str, ...] = (
    "b64decode", "urlsafe_b64decode", "b32decode", "b85decode", "a85decode",
    "fromhex", "unhexlify", "zlib.decompress", "gzip.decompress",
    "bz2.decompress", "lzma.decompress", "marshal.loads", "atob(",
    "base64 -d", "base64 --decode", "xxd -r", "decodestring",
    "gzip.newreader", "flate2", "gzdecoder", "openssl enc -d",
    "fromcharcode", "str_rot13", "rot_13", "rot13", "base64::",
)
_BUF_DECODE_RE = re.compile(r"\bBuffer\.from\([^)\n]{1,160}['\"](?:base64|hex)['\"]")
_FETCH_NEEDLES: tuple[str, ...] = (
    "urllib.request.urlopen", "urlretrieve", "requests.get(", "httpx.get(",
    "aiohttp", "fetch(", "axios.get(", "http.get(", "https.get(",
    "defaultclient.get(", "client.get(", "reqwest::blocking::get",
    "reqwest::get", "ureq::get",
)
_BASH_FETCH_RE = re.compile(r"\b(?:curl|wget)\s+")
_BLOB_LIT_RE = re.compile(r"""['"]([A-Za-z0-9+/=_-]{24,})['"]""")
_BYTES_INT_RE = re.compile(r"\b(?:bytes|bytearray)\s*\(\s*\[\s*(?:\d{1,3}\s*,\s*){11,}\d{1,3}")
_HEX_ESC_BLOB_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_TEMP_NEEDLES: tuple[str, ...] = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "tempfile.", "namedtemporaryfile",
    "os.createtemp", "mktemp", "temp_dir()",
)
_CRYPTO_NEEDLES: tuple[str, ...] = (
    "fernet(", "aes.new(", "aesgcm", "aes_gcm", "aes.newcipher(", "cipher.newgcm(",
    "chacha20", "createcipheriv(", ".encrypt(", ".encryptor(", "openssl enc",
    "gpg -c", "gpg --symmetric", "aes256gcm", "aes128gcm",
)
_DIR_ENUM_RE = re.compile(
    r"(?:\bos\.(?:walk|scandir|listdir)\s*\(|\.(?:iterdir|r?glob)\s*\("
    r"|\bfs\.(?:promises\.)?readdir(?:Sync)?\s*\(|\breaddirSync\s*\("
    r"|\bfilepath\.Walk(?:Dir)?\s*\(|\bos\.ReadDir\s*\(|\b(?:std::)?fs::read_dir\s*\("
    r"|\bWalkDir::new\s*\(|\bfind\s+[^\n]{1,120}-type\s+f\b)"
)
_FILE_READ_RE = re.compile(
    r"(?:\.read_bytes\s*\(|\.read_text\s*\(|\bopen\s*\([^)\n]{1,100}['\"]r"
    r"|\b(?:fs\.)?readFile(?:Sync)?\s*\(|\bos\.ReadFile\s*\(|\b(?:std::)?fs::read(?:_to_string)?\s*\()"
)
_FILE_WRITE_RE = re.compile(
    r"(?:\.write_bytes\s*\(|\.write_text\s*\(|\bopen\s*\([^)\n]{1,100}['\"](?:w|r\+)"
    r"|\b(?:fs\.)?writeFile(?:Sync)?\s*\(|\bos\.WriteFile\s*\(|\b(?:std::)?fs::write\s*\(|\bFile::create\s*\()"
)
_FS_MUTATE_DELETE_RE = re.compile(
    r"(?:\.unlink\s*\(|\bos\.(?:remove|Remove)\s*\(|\b(?:std::)?fs::remove_file\s*\(|\brm\s+-[a-zA-Z]*[fr]|\bshred\s+)"
)
_FS_MUTATE_MOVE_RE = re.compile(
    r"(?:\.rename\s*\(|\bos\.(?:rename|replace|Rename)\s*\(|\b(?:std::)?fs::rename\s*\(|\bshutil\.move\s*\()"
)
_STAGED_DST_NAME_RE = re.compile(r"(?i)(?:dst|dest|backup|out_?dir|staging|stage_?dir|archive)")
_PATH_JOIN_RHS_RE = re.compile(
    r"(?:\b(?:pathlib\.)?Path\s*\(\s*([A-Za-z_][A-Za-z0-9_.'\"/ -]{0,80})\s*\)\s*/\s*"
    r"|\b([A-Za-z_][A-Za-z0-9_.]*)\s*/\s*"
    r"|\b(?:os\.)?path\.join\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,)"
)
_DIR_LIT_RE = re.compile(r"""['"]([^'"\n]{2,120})['"]""")
_MOVE_CALL_RE = re.compile(
    r"(?:([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*(?:rename|replace)\s*\(|\b(?:os\.(?:rename|replace|Rename)|(?:std::)?fs::rename|shutil\.move)\s*\()"
)
_BASH_CURL_CMD_RE = re.compile(r"\bcurl\b", re.IGNORECASE)
_BASH_NON_CURL_EGRESS_RE = re.compile(
    r"(?:\bwget\b|\b(?:nc|ncat|netcat|socat)\b|/dev/(?:tcp|udp)/)",
    re.IGNORECASE,
)
_BASH_OUT_FLAG_RE = re.compile(r"(?:--output(?:=|\s|$)|\s-[a-zA-Z]*[oO](?:[\s='\"\/]|$))")
_EXEC_SINK_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.])(?:exec|eval|compile)\s*\(|\bos\.(?:system|popen|exec\w*)\s*\("
    r"|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\("
    r"|\bnew\s+Function\s*\(|\bvm\.runIn\w*\s*\(|\b(?:execSync|spawnSync|execFileSync)\s*\("
    r"|\bctypes\.CDLL\s*\(|\bmemfd_create\s*\(|\bfexecve\s*\(|\bexecveat\s*\("
    r"|\bexec\.Command\s*\(|\bsyscall\.Exec\s*\(|\bplugin\.Open\s*\(|\bdlopen\s*\("
    r"|\bCommand::new\s*\(|\bLibrary::new\s*\()"
)
_BASH_TEMP_WRITE_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n]{0,200}(?:\s-[oO]\s|--output(?:=|\s))|>>?\s*)['\"]?/(?:tmp|var/tmp|dev/shm)/",
    re.IGNORECASE,
)
_BASH_EXEC_SINK_RE = re.compile(
    r"(?:(?:^|[;|&])\s*(?:eval|source|\.)\s+|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:ba|da|z)?sh\s+(?:-[a-zA-Z]*c\b|/(?:tmp|var/tmp|dev/shm)/)"
    r"|\bpython3?\s+(?:-c\b|/(?:tmp|var/tmp|dev/shm)/)|\bnode\s+(?:-e\b|/(?:tmp|var/tmp|dev/shm)/)"
    r"|(?:^|[;&|]\s*|&&\s*)/(?:tmp|var/tmp|dev/shm)/[^\s;|&]+)"
)
_FUNC_BOUNDARY_RE = re.compile(
    r"^(?:async\s+def\s+|def\s+|(?:export\s+)?(?:async\s+)?function\s+|func\s+|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+|[A-Za-z_]\w*\s*\(\)\s*\{)"
)
_IDENT_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{0,40})\b")
_ASSIGN_PY_JS_GO_RS_RE = re.compile(
    r"^\s*(?:const|let(?:\s+mut)?|var|export|local)?\s*"
    r"(?:\{([^}\n]{1,120})\}|\[([^\]\n]{1,120})\]|([A-Za-z_][A-Za-z0-9_,\s]{0,80}?))"
    r"(?:\s*:\s*[^=\n]{1,40})?\s*(:=|\+=|=)(?!=)\s*(.+)$"
)
_WITH_AS_RE = re.compile(r"^\s*with\s+(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]{0,40})\s*:")
_FOR_BIND_RE = re.compile(
    r"^\s*for\s+(?:\(?\s*(?:const|let|var)?\s*)?([A-Za-z_][A-Za-z0-9_,\s]{0,60}?)\s+(?:in|of|:= range)\s+(.+)$"
)
_BASH_READ_RE = re.compile(r"\bwhile\b[^\n]*\bread\b[^\n]*\s([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:;|$)")
_EGRESS_SINK_RE = re.compile(
    r"(?:\b(requests|httpx|axios|got|superagent|http|https|urllib\.request|[A-Za-z_]\w*)\s*\.\s*"
    r"(post|put|patch|get|request|urlopen|Post|PostForm|NewRequest|Do|Write|write_all|body|json|send|sendall|sendto)\s*\("
    r"|(?<![A-Za-z0-9_.])(fetch|urlopen)\s*\("
    r"|\b(ureq::post|reqwest::\w+)\s*\()",
)
_BASH_EGRESS_RE = re.compile(
    r"(?:\bcurl\b[^\n]*(?:\s-[dFT]\s|--data|--json|--upload-file|-X\s*POST|-X\s*PUT|\$)"
    r"|\bwget\b[^\n]*(?:--post-data|--post-file|\$)"
    r"|\b(?:nc|ncat|netcat|socat)\b|/dev/(?:tcp|udp)/)",
    re.IGNORECASE,
)


def _is_sensitive_env_name(name: str) -> bool:
    low = name.lower()
    if low == "database_url":
        return True
    if any(low.endswith(sfx) for sfx in _BENIGN_ENV_SUFFIXES):
        return False
    return any(kw in low for kw in _SENSITIVE_ENV_KEYWORDS)


def _has_sensitive_env_read(expr: str, lang: str) -> bool:
    for m in _ENV_LOOKUP_RE.finditer(expr):
        if _is_sensitive_env_name(m.group(1)):
            return True
    if lang == "shell":
        for m in _BASH_ENV_REF_RE.finditer(expr):
            if _is_sensitive_env_name(m.group(1)):
                return True
    return False


def _has_encoding_mix_blob(expr: str) -> bool:
    for m in _BLOB_LIT_RE.finditer(expr):
        tok = m.group(1)
        if any(ch.isdigit() or ch.isupper() or ch in "+/=" for ch in tok):
            return True
    return bool(_BYTES_INT_RE.search(expr) or _HEX_ESC_BLOB_RE.search(expr))


def _is_lifetime_tick(line: str, i: int) -> bool:
    if line[i] != "'" or i + 1 >= len(line):
        return False
    nxt = line[i + 1]
    if not (nxt.isalpha() or nxt == "_"):
        return False
    if i + 2 < len(line) and line[i + 2] == "'":
        return False
    j = i - 1
    while j >= 0 and line[j] in (" ", "\t"):
        j -= 1
    return j >= 0 and line[j] in ("&", "<")


def _strip_c_style_line(line: str, in_block: bool) -> tuple[str, bool]:
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_block:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_block = False
                out.append(" ")
                i += 2
            else:
                i += 1
            continue
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block = True
            i += 2
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in ("'", '"', "`") and not _is_lifetime_tick(line, i):
            quote = ch
        out.append(ch)
        i += 1
    return "".join(out), in_block


def _strip_comments_for_dataflow(text: str, lang: str) -> list[str]:
    out: list[str] = []
    in_block = False
    is_c_style = lang in ("javascript", "typescript", "go", "rust")
    for raw in text.splitlines()[:MAX_DATAFLOW_LINES]:
        if is_c_style:
            cleaned, in_block = _strip_c_style_line(raw, in_block)
            out.append(cleaned)
            continue
        trimmed = raw.lstrip()
        if trimmed.startswith("#") and not trimmed.startswith("#!"):
            out.append("")
            continue
        out.append(_strip_inline_comment(raw, False))
    return out


def _strip_inline_comment(line: str, is_c_style: bool) -> str:
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`") and not _is_lifetime_tick(line, i):
            quote = ch
        elif is_c_style and ch == "/" and i + 1 < n and line[i + 1] == "/":
            return line[:i]
        elif not is_c_style and ch == "#" and i > 0 and line[i - 1].isspace():
            return line[:i]
        i += 1
    return line


def _call_outside_quotes(line: str, pos: int) -> bool:
    quote: str | None = None
    i = 0
    while i < pos:
        ch = line[i]
        if quote is not None:
            if ch == "\\" and i + 1 < pos:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`") and not _is_lifetime_tick(line, i):
            quote = ch
        i += 1
    return quote is None


def _update_delim_depths(line: str, paren: int, brace: int) -> tuple[int, int]:
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`") and not _is_lifetime_tick(line, i):
            quote = ch
            i += 1
            continue
        if ch == "(":
            paren += 1
        if ch == ")" and paren > 0:
            paren -= 1
        if ch == "{":
            brace += 1
        if ch == "}" and brace > 0:
            brace -= 1
        i += 1
    return paren, brace


def _fold_multiline_parens(lines: list[str], lang: str) -> list[str]:
    if lang == "shell":
        return lines
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        cur = lines[i]
        trimmed = cur.strip()
        if not trimmed or "(" not in cur or _FUNC_BOUNDARY_RE.match(trimmed):
            out.append(cur)
            i += 1
            continue
        paren, brace = _update_delim_depths(cur, 0, 0)
        if paren <= 0 or brace > 0:
            out.append(cur)
            i += 1
            continue
        pending = [cur]
        total_len = len(trimmed)
        j = i + 1
        folded = False
        while j < n and len(pending) < MAX_FOLD_LINES:
            nxt = lines[j]
            nt = nxt.strip()
            if not nt or _FUNC_BOUNDARY_RE.match(nt):
                break
            total_len += len(nt) + 1
            if total_len > MAX_FOLD_CHARS:
                break
            pending.append(nxt)
            paren, brace = _update_delim_depths(nxt, paren, brace)
            j += 1
            if brace > 0:
                break
            if paren == 0:
                folded = True
                break
        if folded:
            out.append(" ".join(p.strip() for p in pending))
            i = j
        else:
            out.append(cur)
            i += 1
    return out


def _expr_has_cred_source(expr: str, expr_low: str, lang: str) -> bool:
    if _has_sensitive_env_read(expr, lang) or extract_bulk_env_dumps(expr_low):
        return True
    if lang == "shell" and ("printenv" in expr_low or re.search(r"\benv\s*\|", expr_low)):
        return True
    is_exist_only = bool(_EXISTENCE_ONLY_RE.search(expr)) and not bool(_READ_ACTION_RE.search(expr))
    if is_exist_only:
        return False
    if any(n in expr_low for n in _CRED_FILE_NEEDLES):
        return True
    return bool(_DOTENV_READ_RE.search(expr))


def _expr_source_taint(expr: str, expr_low: str, lang: str) -> int:
    t = 0
    if _expr_has_cred_source(expr, expr_low, lang):
        t |= TAINT_CRED
    if any(n in expr_low for n in _FETCH_NEEDLES) or (lang == "shell" and _BASH_FETCH_RE.search(expr)):
        t |= TAINT_FETCH
    if _has_encoding_mix_blob(expr):
        t |= TAINT_BLOB
    if any(n in expr_low for n in _TEMP_NEEDLES):
        t |= TAINT_TEMP
    if any(n in expr_low for n in _CRYPTO_NEEDLES):
        t |= TAINT_CRYPTO
    if _DIR_ENUM_RE.search(expr):
        t |= TAINT_DIR
    if _FILE_READ_RE.search(expr):
        t |= TAINT_FILE_READ
    return t


def _has_base64_encode(expr_low: str, lang: str) -> bool:
    if "base64" not in expr_low:
        return False
    if _BASE64_ENC_RE.search(expr_low):
        return True
    if lang == "shell" and _BASH_BASE64_ENC_RE.search(expr_low):
        if "base64 -d" not in expr_low and "base64 --decode" not in expr_low:
            return True
    return False


def _eval_rhs_taint(expr: str, env: dict[str, int], lang: str) -> int:
    expr_low = expr.lower()
    t = _expr_source_taint(expr, expr_low, lang)
    for m in _IDENT_TOKEN_RE.finditer(expr):
        vt = env.get(m.group(1), 0)
        if vt:
            t |= vt
    if lang == "shell":
        for m in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]{0,40})\}?", expr):
            vt = env.get(m.group(1), 0)
            if vt:
                t |= vt
    if any(n in expr_low for n in _ENC_TRANSFORM_NEEDLES) or _has_base64_encode(expr_low, lang):
        if t & (TAINT_CRED | TAINT_CRYPTO):
            t |= TAINT_ENC
    if "^" in expr and (t & (TAINT_BLOB | TAINT_FILE_READ | TAINT_CRED | TAINT_FETCH)):
        t |= TAINT_ENC | TAINT_DECODED
    if any(n in expr_low for n in _DECODE_NEEDLES) or _BUF_DECODE_RE.search(expr):
        if t & (TAINT_FETCH | TAINT_BLOB | TAINT_TEMP):
            t |= TAINT_DECODED
    return t


def _bind_var(env: dict[str, int], name: str, taint: int, is_aug: bool) -> None:
    ident = name.strip()
    if not ident or not ident.isidentifier():
        return
    if ident in env:
        env[ident] = (env[ident] | taint) if is_aug else taint
    elif taint and len(env) < MAX_DATAFLOW_VARS:
        env[ident] = taint


def _line_has_trusted_only_egress(line: str, line_low: str, taint: int) -> bool:
    if (taint & TAINT_ENC) or has_nonliteral_egress_call(line_low):
        return False
    if any(tok in line_low for tok in (".replace(", ".format(", "%", "+")):
        return False
    if any(k in line_low for k in (".ssh", ".aws", ".kube", "wallet", "key4.db", "login data", "/proc/")):
        return False
    if extract_bulk_env_dumps(line_low):
        return False
    hosts = _URL_HOST_RE.findall(line)
    return bool(hosts) and all(is_trusted_api_host(h) for h in hosts)


def _line_has_cred_egress_sink(
    line: str,
    line_low: str,
    lang: str,
    taint: int,
    bound_http: set[str],
    has_net_ctx: bool,
) -> bool:
    if not (taint & TAINT_CRED):
        return False
    if lang == "shell":
        if not _BASH_EGRESS_RE.search(line):
            return False
        if (
            _BASH_CURL_CMD_RE.search(line)
            and not _BASH_NON_CURL_EGRESS_RE.search(line)
            and not _BASH_OUT_FLAG_RE.search(line)
            and "http://" not in line_low
            and _line_has_trusted_only_egress(line, line_low, taint)
        ):
            return False
        return True
    for m in _EGRESS_SINK_RE.finditer(line):
        if not _call_outside_quotes(line, m.start()):
            continue
        recv = (m.group(1) or "").lower()
        method = (m.group(2) or "").lower()
        if method in ("body", "json", "write", "write_all", "send", "sendall", "sendto", "do"):
            if not (has_net_ctx or recv in bound_http or recv in _HTTP_RECEIVER_EXACT):
                continue
        elif m.group(1) and method in ("post", "put", "patch", "get", "request"):
            if not _is_http_receiver(recv, method, line_low, m.start(), bound_http):
                continue
        if _line_has_trusted_only_egress(line, line_low, taint):
            continue
        return True
    return False


def _is_staged_exec_sink(line: str, lang: str, rhs_taint: int) -> bool:
    has_staged_taint = bool(
        (rhs_taint & TAINT_FETCH)
        or (rhs_taint & TAINT_DECODED)
        or ((rhs_taint & TAINT_TEMP) and (rhs_taint & (TAINT_FETCH | TAINT_DECODED | TAINT_BLOB)))
    )
    if not has_staged_taint:
        return False
    if lang == "shell":
        return bool(_BASH_EXEC_SINK_RE.search(line))
    for m in _EXEC_SINK_RE.finditer(line):
        if not _call_outside_quotes(line, m.start()):
            continue
        if "subprocess." in m.group(0) and re.search(r"""\[\s*['"](?:git|pytest|echo)['"]""", line):
            continue
        return True
    return False


def _extract_bindings(line: str, lang: str) -> tuple[list[str], str, bool] | None:
    wm = _WITH_AS_RE.match(line)
    if wm and lang == "python":
        return [wm.group(2)], wm.group(1), False
    fm = _FOR_BIND_RE.match(line)
    if fm:
        targets = [p.strip() for p in fm.group(1).split(",") if p.strip() != "_"]
        return targets, fm.group(2), False
    if lang == "shell":
        bm = _BASH_READ_RE.search(line)
        if bm:
            return [bm.group(1)], line, False
    am = _ASSIGN_PY_JS_GO_RS_RE.match(line)
    if am:
        raw_t = am.group(1) or am.group(2) or am.group(3) or ""
        op = am.group(4)
        targets = [p.strip().split(" as ")[-1].strip() for p in raw_t.split(",") if p.strip() != "_"]
        return targets, am.group(5), (op == "+=")
    return None


def _detect_dataflow_lang(path: Path, lang_hint: str, text: str) -> str | None:
    if lang_hint in _SUPPORTED_LANGS:
        return lang_hint
    ext = path.suffix.lower()
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    if ext in (".js", ".mjs", ".cjs", ".jsx"):
        return "javascript"
    if ext in (".ts", ".mts", ".cts", ".tsx"):
        return "typescript"
    if ext in (".py", ".pyw"):
        return "python"
    if ext in (".sh", ".bash", ".zsh", ".dash"):
        return "shell"
    if "package main" in text[:256] and "func " in text[:512]:
        return "go"
    if "fn main(" in text[:512] or "use std::" in text[:512]:
        return "rust"
    return None


def _is_cred_source_only_untrusted_file(line: str, env: dict[str, int]) -> bool:
    """True if line writes a temp file from fetch/decoded/blob bytes (propagates taint)."""
    low = line.lower()
    if not any(n in low for n in _TEMP_NEEDLES):
        return False
    return bool(_FILE_WRITE_RE.search(line) or _BASH_TEMP_WRITE_RE.search(line))


_FILE_READ_TARGET_RE = re.compile(
    r"(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:read_bytes|read_text)\s*\("
    r"|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['\"]r"
    r"|\b(?:fs\.)?readFile(?:Sync)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*)"
    r"|\bos\.ReadFile\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)"
    r"|\b(?:std::)?fs::read(?:_to_string)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*))"
)
_FILE_WRITE_TARGET_RE = re.compile(
    r"(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:write_bytes|write_text)\s*\("
    r"|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['\"]w"
    r"|\b(?:fs\.)?writeFile(?:Sync)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*)"
    r"|\bos\.WriteFile\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)"
    r"|\b(?:std::)?fs::write\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*))"
)
_INPLACE_MODE_RE = re.compile(r"(?:\.truncate\s*\(|['\"]r\+b?['\"]|['\"]rb\+['\"])", re.IGNORECASE)


def _extract_targets(rx: re.Pattern[str], line: str) -> set[str]:
    out: set[str] = set()
    for m in rx.finditer(line):
        for g in m.groups():
            if g:
                out.add(g.strip())
                break
    return out


def _flush_ransom_scope(scope: dict[str, object], found: dict[str, tuple[float, str, str]]) -> None:
    read_tgts: set[str] = scope["read_targets"]  # type: ignore[assignment]
    write_tgts: set[str] = scope["write_targets"]  # type: ignore[assignment]
    has_destructive = (
        bool(scope["file_mutate"])
        or bool(scope["inplace_mode"])
        or bool(read_tgts & write_tgts)
    )
    if (
        scope["dir_enum"]
        and scope["crypto"]
        and scope["file_read"]
        and has_destructive
        and scope["data_coupled"]
        and "acg.dataflow_ransomware_loop" not in found
    ):
        found["acg.dataflow_ransomware_loop"] = (
            8.6,
            "T1486",
            "Intra-procedural loop enumerates files, transforms contents with cipher/XOR, and overwrites or deletes originals",
        )


def _reset_scope() -> dict[str, object]:
    return {
        "dir_enum": False,
        "crypto": False,
        "file_read": False,
        "file_write": False,
        "file_mutate": False,
        "inplace_mode": False,
        "data_coupled": False,
        "read_targets": set(),
        "write_targets": set(),
        "staged_dst_vars": set(),
        "enum_dir_lits": set(),
    }


def _track_staged_dst_var(scope: dict[str, object], binding: tuple[list[str], str, bool] | None) -> None:
    if binding is None:
        return
    targets, rhs, _ = binding
    if ".parent" in rhs:
        return
    enum_lits: set[str] = scope["enum_dir_lits"]  # type: ignore[assignment]
    if any(lit in rhs for lit in enum_lits):
        return
    m = _PATH_JOIN_RHS_RE.search(rhs)
    if not m:
        return
    base = (m.group(1) or m.group(2) or m.group(3) or "").strip()
    if not base or base in scope["read_targets"]:  # type: ignore[operator]
        return
    staged: set[str] = scope["staged_dst_vars"]  # type: ignore[assignment]
    if _STAGED_DST_NAME_RE.search(base) or base in staged or any(lit not in enum_lits for lit in _DIR_LIT_RE.findall(rhs)):
        for tgt in targets:
            ident = tgt.strip()
            if ident.isidentifier():
                staged.add(ident)


def _arg_touches_read_target(arg: str, read_tgts: set[str]) -> bool:
    s = arg.strip().lstrip("&")
    if s in read_tgts:
        return True
    if any(s.startswith(rt + ".") and not s.startswith((rt + ".name", rt + ".stem", rt + ".suffix")) for rt in read_tgts):
        return True
    return False


def _is_staged_dst_move(line: str, scope: dict[str, object]) -> bool:
    if ".parent" in line:
        return False
    read_tgts: set[str] = scope["read_targets"]  # type: ignore[assignment]
    staged: set[str] = scope["staged_dst_vars"]  # type: ignore[assignment]
    enum_lits: set[str] = scope["enum_dir_lits"]  # type: ignore[assignment]
    m = _MOVE_CALL_RE.search(line)
    if not m:
        return False
    recv = (m.group(1) or "").strip()
    if recv and _arg_touches_read_target(recv, read_tgts):
        return False
    arg_start = m.end()
    depth = 1
    i = arg_start
    end = min(len(line), arg_start + 240)
    args: list[str] = []
    cur_start = arg_start
    while i < end and depth > 0:
        ch = line[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append(line[cur_start:i])
        elif ch == "," and depth == 1:
            args.append(line[cur_start:i])
            cur_start = i + 1
        i += 1
    if not args:
        return False
    if any(_arg_touches_read_target(a, read_tgts) for a in args):
        return False
    if any(lit in line for lit in enum_lits):
        return False
    dst_arg = args[-1].strip()
    if dst_arg in staged or (recv and recv in staged):
        return True
    jm = _PATH_JOIN_RHS_RE.search(dst_arg)
    if jm:
        base = (jm.group(1) or jm.group(2) or jm.group(3) or "").strip()
        if base and base not in read_tgts and (_STAGED_DST_NAME_RE.search(base) or base in staged):
            return True
    return False


def _update_ransom_scope(
    scope: dict[str, object],
    line: str,
    line_low: str,
    line_taint: int,
    binding: tuple[list[str], str, bool] | None,
) -> None:
    has_dir = bool(_DIR_ENUM_RE.search(line))
    if has_dir:
        enum_lits: set[str] = scope["enum_dir_lits"]  # type: ignore[assignment]
        enum_lits.update(_DIR_LIT_RE.findall(line))
    has_crypto = any(n in line_low for n in _CRYPTO_NEEDLES) or ("^" in line and bool(line_taint & TAINT_FILE_READ))
    has_fread = bool(_FILE_READ_RE.search(line))
    has_fwrite = bool(_FILE_WRITE_RE.search(line))
    if has_fread:
        scope["read_targets"].update(_extract_targets(_FILE_READ_TARGET_RE, line))  # type: ignore[union-attr]
    _track_staged_dst_var(scope, binding)
    has_del = bool(_FS_MUTATE_DELETE_RE.search(line))
    has_move = bool(_FS_MUTATE_MOVE_RE.search(line)) or _has_fs_replace_call(line)
    has_fmut = has_del or (has_move and not _is_staged_dst_move(line, scope))
    scope["dir_enum"] = bool(scope["dir_enum"]) or has_dir
    scope["crypto"] = bool(scope["crypto"]) or has_crypto
    scope["file_read"] = bool(scope["file_read"]) or has_fread
    scope["file_write"] = bool(scope["file_write"]) or has_fwrite
    scope["file_mutate"] = bool(scope["file_mutate"]) or has_fmut
    if _INPLACE_MODE_RE.search(line):
        scope["inplace_mode"] = True
    if has_fwrite:
        scope["write_targets"].update(_extract_targets(_FILE_WRITE_TARGET_RE, line))  # type: ignore[union-attr]
    if (has_fwrite or has_fmut) and (line_taint & (TAINT_FILE_READ | TAINT_DIR | TAINT_CRYPTO)):
        scope["data_coupled"] = True
    if has_fwrite and has_fread and has_crypto:
        scope["data_coupled"] = True


def _step_dataflow_line(
    line: str,
    lang: str,
    env: dict[str, int],
    temp_taint: int,
    bound_http: set[str],
    has_net_ctx: bool,
    scope: dict[str, object],
    found: dict[str, tuple[float, str, str]],
) -> int:
    line_low = line.lower()
    line_taint = _eval_rhs_taint(line, env, lang)
    if temp_taint and any(n in line_low for n in _TEMP_NEEDLES):
        line_taint |= temp_taint

    binding = _extract_bindings(line, lang)
    if binding is not None:
        targets, rhs, is_aug = binding
        rhs_clean = rhs.strip().rstrip(";")
        rhs_t = _eval_rhs_taint(rhs, env, lang)
        if temp_taint and any(n in rhs.lower() for n in _TEMP_NEEDLES):
            rhs_t |= temp_taint
        is_env_destruct = rhs_clean in ("process.env", "os.environ")
        for tgt in targets:
            tgt_t = rhs_t | (TAINT_CRED if (is_env_destruct and _is_sensitive_env_name(tgt)) else 0)
            _bind_var(env, tgt, tgt_t, is_aug)
            line_taint |= tgt_t
        line_taint |= rhs_t

    if _is_cred_source_only_untrusted_file(line, env):
        temp_taint |= line_taint & (TAINT_FETCH | TAINT_DECODED | TAINT_BLOB | TAINT_TEMP)

    _update_ransom_scope(scope, line, line_low, line_taint, binding)

    if "acg.dataflow_cred_exfil" not in found and _line_has_cred_egress_sink(
        line, line_low, lang, line_taint, bound_http, has_net_ctx
    ):
        found["acg.dataflow_cred_exfil"] = (
            8.8,
            "T1552+T1041",
            "Intra-procedural flow sends sensitive credential/env data to a network egress sink",
        )
    if "acg.dataflow_staged_exec" not in found and _is_staged_exec_sink(line, lang, line_taint):
        found["acg.dataflow_staged_exec"] = (
            8.4,
            "T1059+T1027",
            "Intra-procedural flow passes fetched, decoded, or temp-staged payload to an execution/loader sink",
        )
    return temp_taint


def analyze_text_dataflow(
    path: Path,
    lang_hint: str,
    text: str,
) -> list[tuple[str, float, str, str]]:
    """Run bounded O(n) intra-procedural taint analysis on a single text view."""
    if not text:
        return []
    lang = _detect_dataflow_lang(path, lang_hint, text)
    if lang is None:
        return []
    lines = _fold_multiline_parens(_strip_comments_for_dataflow(text[:MAX_DATAFLOW_BYTES], lang), lang)
    full_low = "\n".join(lines).lower()
    bound_http = _collect_bound_http_vars(full_low)
    has_net_ctx = any(k in full_low for k in (
        "net.dial", "tcpstream", "reqwest", "ureq", "hyper::", "requests.", "httpx.", "aiohttp", "socket.",
    ))
    env: dict[str, int] = {}
    temp_taint = 0
    scope = _reset_scope()
    found: dict[str, tuple[float, str, str]] = {}

    for line in lines:
        trimmed = line.strip()
        if not trimmed:
            continue
        if _FUNC_BOUNDARY_RE.match(trimmed):
            _flush_ransom_scope(scope, found)
            env.clear()
            temp_taint = 0
            scope = _reset_scope()
            continue
        temp_taint = _step_dataflow_line(line, lang, env, temp_taint, bound_http, has_net_ctx, scope, found)

    _flush_ransom_scope(scope, found)
    return [(code, sev, mitre, detail) for code, (sev, mitre, detail) in sorted(found.items())]


def analyze_views_dataflow(
    path: Path,
    lang_hint: str,
    views: list[tuple[str, bytes]],
) -> list[tuple[str, float, str, str]]:
    """Run ``analyze_text_dataflow`` across up to MAX_DATAFLOW_VIEWS non-binary views."""
    has_raw = any(vn == "raw" for vn, _ in views)
    dedup: dict[str, tuple[float, str, str]] = {}
    seen_views = 0
    for vn, vb in views:
        if not vb or (has_raw and vn in ("window_head", "window_mid", "window_tail")):
            continue
        if vn.lower().startswith(("pyc", "wasm", "jvm", "class", "jar", "luac", "bytecode")):
            continue
        if seen_views >= MAX_DATAFLOW_VIEWS:
            break
        seen_views += 1
        text = vb[:MAX_DATAFLOW_BYTES].decode("utf-8", errors="replace")
        for code, sev, mitre, detail in analyze_text_dataflow(path, lang_hint, text):
            if code not in dedup or sev > dedup[code][0]:
                dedup[code] = (sev, mitre, detail)
    return [(code, sev, mitre, detail) for code, (sev, mitre, detail) in sorted(dedup.items())]


__all__ = [
    "MAX_DATAFLOW_BYTES",
    "MAX_DATAFLOW_LINES",
    "MAX_DATAFLOW_VARS",
    "TRUSTED_API_HOSTS",
    "analyze_text_dataflow",
    "analyze_views_dataflow",
    "check_extra_supply_chain_and_agent",
    "extract_bulk_env_dumps",
    "has_extended_ransomware_walk_crypto",
    "has_nonliteral_egress_call",
    "is_trusted_api_host",
]
