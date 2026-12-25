# SPDX-License-Identifier: GPL-2.0-only
"""Static PowerShell-on-Linux catalogs, resource bounds, and O(n) regexes for HearthShell.

Pure Layer-1 data leaf module (stdlib `re` only; zero GTK, systemd, filesystem,
or network imports). Consumed by `hearthshell_powershell.py` and pre-imported in
`hearthshell_sandbox_worker.py` before Phase-2 Landlock+seccomp confinement.
"""

from __future__ import annotations

import re

# ============================================================================
# Hard Resource Bounds & Static PowerShell Catalogs
# ============================================================================

MAX_PS_INPUT_LEN = 65_536
MAX_PS_DEOBF_LAYERS = 6
MAX_PS_OPS_PER_LAYER = 128
MAX_PS_FOLD_STR_LEN = 16_384

_PWSH_BINARIES: frozenset[str] = frozenset({"pwsh", "powershell", "powershell.exe"})

# Known PowerShell cmdlets for Get-Command / gcm wildcard resolution & classification
_KNOWN_PS_CMDLETS: tuple[str, ...] = (
    "Invoke-Expression",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "Invoke-Command",
    "Invoke-Item",
    "Start-Process",
    "Get-Content",
    "Set-Content",
    "Add-Content",
    "Out-File",
    "New-Item",
    "Remove-Item",
    "Get-ChildItem",
    "Get-Item",
    "Get-Process",
    "Stop-Process",
    "Get-Date",
    "Get-FileHash",
    "Get-PSDrive",
    "Get-Command",
    "Get-Alias",
    "Set-Alias",
    "New-Alias",
    "New-Object",
    "Import-Csv",
    "Export-Csv",
    "ConvertFrom-Json",
    "ConvertTo-Json",
    "ConvertFrom-StringData",
    "Select-Object",
    "Where-Object",
    "Sort-Object",
    "ForEach-Object",
    "Measure-Object",
    "Format-Table",
    "Format-List",
    "Select-String",
    "Write-Output",
    "Write-Host",
    "Test-Path",
    "Test-Json",
    "Register-ScheduledJob",
    "Set-ExecutionPolicy",
)

_BENIGN_PS_CMDLETS: dict[str, str] = {
    "get-date": "displays the current date and time",
    "get-process": "lists running processes",
    "get-childitem": "lists files, directories, or PowerShell provider items",
    "get-item": "inspects a local file or item",
    "get-content": "reads file contents",
    "get-filehash": "computes cryptographic hashes of local files",
    "get-psdrive": "lists PowerShell drives and filesystems",
    "select-object": "selects object properties",
    "where-object": "filters pipeline objects",
    "sort-object": "sorts pipeline objects",
    "foreach-object": "transforms each object in the pipeline",
    "measure-object": "counts lines, words, or numeric statistics",
    "format-table": "formats output as a table",
    "format-list": "formats output as a list",
    "select-string": "searches text for matching patterns",
    "convertfrom-json": "parses JSON text into objects",
    "convertto-json": "serializes objects to JSON",
    "import-csv": "reads a CSV file into objects",
    "export-csv": "writes objects to a CSV file",
    "write-output": "writes output to the pipeline",
    "write-host": "prints text to the console",
    "test-path": "checks whether a path exists",
    "test-json": "validates JSON syntax or schema",
    "get-help": "displays PowerShell help",
    "get-location": "prints the current working directory",
}

_PS_DOWNLOAD_ALIASES: frozenset[str] = frozenset(
    {"irm", "iwr", "invoke-restmethod", "invoke-webrequest", "wget", "curl"}
)

_PS_EXEC_ALIASES: frozenset[str] = frozenset(
    {"iex", "invoke-expression", "icm", "invoke-command"}
)

_PS_WRITE_CMDLETS: frozenset[str] = frozenset(
    {"set-content", "sc", "add-content", "ac", "out-file", "tee-object"}
)

_PS_REMOVE_CMDLETS: frozenset[str] = frozenset(
    {"remove-item", "ri", "del", "erase", "rd", "rmdir"}
)

# Standalone PowerShell structural indicators (strictly distinguishing PS from Bash)
_STANDALONE_PS_RE = re.compile(
    r"(?:"
    r"\b(?:Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|Invoke-Command|Invoke-Item|"
    r"Start-Process|Get-Content|Set-Content|Add-Content|Out-File|New-Item|Remove-Item|"
    r"Get-ChildItem|Get-Process|Get-Date|Get-FileHash|Get-PSDrive|Get-Command|"
    r"Set-Alias|New-Object|Import-Csv|Export-Csv|ConvertFrom-Json|ConvertTo-Json|"
    r"Select-Object|Where-Object|Sort-Object|ForEach-Object|Measure-Object|"
    r"Format-Table|Format-List|Select-String|Write-Output|Test-Path|Test-Json|"
    r"Register-ScheduledJob|Set-ExecutionPolicy)\b"
    r"|\b(?:irm|iwr)\b\s+(?:-\w+\s+)*['\"]?https?://"
    r"|\b(?:irm|iwr)\b[^|\n]*\|\s*(?:iex|Invoke-Expression|bash|sh|sudo|pwsh)\b"
    r"|\[\s*(?:System\.)?(?:Net\.ServicePointManager|Net\.WebClient|Net\.Http\.HttpClient|"
    r"Net\.Sockets\.TcpClient|Convert|Text\.Encoding|IO\.File|IO\.Directory|IO\.FileInfo|"
    r"IO\.MemoryStream|IO\.Compression|IO\.StreamReader|scriptblock)\s*\]::"
    r"|\bI`?n`?v`?o`?k`?e-`?[A-Za-z`]+"
    r"|\$PSVersionTable\b"
    r"|&\s*\(\s*['\"][^'\"\n]{1,32}['\"]\s*\+\s*['\"][^'\"\n]{1,32}['\"]"
    r"|&\s*\(\s*['\"][^'\"\n]{1,64}['\"]\s*-[ci]?f\s+"
    r"|\$[A-Za-z_][A-Za-z0-9_]{0,31}\s*=\s*@\{[^}\n]{1,512}\}"
    r")",
    re.IGNORECASE,
)

# Backtick-obfuscated identifier pattern & single-pass quote-aware backtick scanner (strictly O(n))
_PS_BACKTICK_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,31}(?:`[A-Za-z0-9_-]{1,32}){1,32}")
_PS_QUOTE_SPLIT_RE = re.compile(r"('[^']*'|\"[^\"]*\")")
_PS_UNQUOTED_BT_RE = re.compile(r"`([A-Za-z0-9_-])")
_PS_DQ_BT_OBF_RE = re.compile(r"`([A-Za-z])")
_PS_DQ_VALID_ESCAPES = frozenset("nrtabfv0")

# Single- or double-quoted string literal (bounded, non-backtracking)
_PS_QSTR_RE = r"(?:'[^'\n]{0,4096}'|\"[^\"\n]{0,4096}\")"
_PS_QSTR_COMPILED_RE = re.compile(_PS_QSTR_RE)

# Single-pass O(n) string concatenation chain: 'a' + 'b' + 'c' ...
_PS_CONCAT_CHAIN_RE = re.compile(
    rf"{_PS_QSTR_RE}(?:\s*\+\s*{_PS_QSTR_RE})+"
)

# .NET [System.IO.File] / [IO.File] method call head
_PS_DOTNET_FILE_HEAD_RE = re.compile(
    r"\[\s*(?:System\.)?IO\.File\s*\]::(?P<meth>"
    r"WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|"
    r"Create|OpenWrite|Copy|Move|Delete|"
    r"ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|OpenText"
    r")\s*\(",
    re.IGNORECASE,
)

# Embedded POSIX shell / Python / admin binaries invokable directly inside `pwsh -c`
_PS_EMBEDDED_SHELL_BINS: frozenset[str] = frozenset(
    {"bash", "sh", "dash", "zsh", "ksh", "mksh", "ash", "busybox"}
)
_PS_EMBEDDED_PY_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|pypy3?)$", re.IGNORECASE)
_PS_EMBEDDED_POSIX_BINS: frozenset[str] = frozenset(
    {
        "curl", "wget", "sudo", "doas", "pkexec", "chmod", "chown", "rm", "dd",
        "shred", "nc", "ncat", "netcat", "socat", "ssh", "scp", "crontab",
        "iptables", "ip6tables", "nft", "ebtables", "useradd", "usermod",
        "chpasswd", "perl", "ruby", "php", "node", "setpriv", "capsh", "dmsetup",
    }
)
_PS_CURL_WGET_PSFLAG_RE = re.compile(
    r"(?:^|\s)-(?:Uri|OutFile|UseBasicParsing|Method|Headers|Body|InFile|SkipCertificateCheck)\b",
    re.IGNORECASE,
)

# Format operator: '{1}{0}' -f 'ex','i'
_PS_FMT_OP_RE = re.compile(
    rf"(?P<fmt>{_PS_QSTR_RE})\s*-[ci]?f\s+(?P<args>{_PS_QSTR_RE}(?:\s*,\s*{_PS_QSTR_RE}){{0,15}})",
    re.IGNORECASE,
)

# [char]105 + [char]101 + ...
_PS_CHAR_ADD_RE = re.compile(
    r"\[char\]\s*(?:0x[0-9a-fA-F]{1,4}|\d{1,5})(?:\s*\+\s*\[char\]\s*(?:0x[0-9a-fA-F]{1,4}|\d{1,5}))+",
    re.IGNORECASE,
)

# ([char[]](105,101,120) -join '') or -join [char[]](...)
_PS_CHAR_ARR_RE = re.compile(
    r"(?:\(\s*\[(?:char|int)\[\]\]\s*\(\s*(?P<nums1>[0-9a-fA-Fx,\s]{1,2048})\s*\)"
    r"(?:\s*\|\s*(?:%|ForEach-Object)\s*\{\s*\[char\]\s*\$_\s*\})?"
    r"\s*-join\s*(?:''|\"\")\s*\)"
    r"|-join\s*\(?\s*\[(?:char|int)\[\]\]\s*\(\s*(?P<nums2>[0-9a-fA-Fx,\s]{1,2048})\s*\)"
    r"(?:\s*\|\s*(?:%|ForEach-Object)\s*\{\s*\[char\]\s*\$_\s*\})?\s*\)?)",
    re.IGNORECASE,
)

# Reversed string slice: ('...'[-1..-32] -join '')
_PS_REV_SLICE_RE = re.compile(
    rf"\(?\s*(?P<s>{_PS_QSTR_RE})\s*\[\s*-1\s*\.\.\s*-(?P<n>\d{{1,5}})\s*\]\s*-join\s*(?:''|\"\")\s*\)?",
    re.IGNORECASE,
)

# -replace / -creplace / -ireplace: ('foo' -replace 'a','b')
_PS_REPLACE_RE = re.compile(
    rf"\(?\s*(?P<src>{_PS_QSTR_RE})\s*-(?P<op>[ci]?replace)\s+(?P<pat>{_PS_QSTR_RE})\s*,\s*(?P<rep>{_PS_QSTR_RE})\s*\)?",
    re.IGNORECASE,
)

# [Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('...'))
_PS_B64_ENC_RE = re.compile(
    r"\[\s*(?:System\.)?Text\.Encoding\s*\]::(?P<enc>UTF8|ASCII|Unicode|UTF32|Default)\s*\.\s*GetString\s*\(\s*"
    r"\[\s*(?:System\.)?Convert\s*\]::FromBase64String\s*\(\s*(?P<b64>'[^']{4,16384}'|\"[^\"]{4,16384}\")\s*\)\s*\)",
    re.IGNORECASE,
)

# Bare [Convert]::FromBase64String('...')
_PS_B64_BARE_RE = re.compile(
    r"\[\s*(?:System\.)?Convert\s*\]::FromBase64String\s*\(\s*(?P<b64>'[^']{4,16384}'|\"[^\"]{4,16384}\")\s*\)",
    re.IGNORECASE,
)

# Get-Command / gcm wildcard: (Get-Command i*e-e*n)
_PS_GCM_RE = re.compile(
    r"\(\s*(?:Get-Command|gcm)\s+(?:-Name\s+)?['\"]?(?P<pat>[A-Za-z0-9*?_-]{2,64})['\"]?\s*\)",
    re.IGNORECASE,
)

# Simple variable assignment: $h = 'value' or $u = "value"
_PS_VAR_ASSIGN_RE = re.compile(
    rf"(?<!\w)\$(?P<name>[A-Za-z_][A-Za-z0-9_]{{0,31}})\s*=\s*(?P<val>{_PS_QSTR_RE})\s*(?:;|$|\n)",
    re.MULTILINE,
)

# Alias definition: sal a iex / Set-Alias -Name a -Value Invoke-Expression
_PS_ALIAS_RE = re.compile(
    r"\b(?:sal|Set-Alias|New-Alias)\s+(?:-Name\s+)?['\"]?(?P<alias>[A-Za-z_][A-Za-z0-9_-]{0,31})['\"]?\s+"
    r"(?:-Value\s+)?['\"]?(?P<target>[A-Za-z_][A-Za-z0-9_-]{1,48})['\"]?",
    re.IGNORECASE,
)

# Call operator with quoted string: &('iex') or & 'iex' or . ('iex')
_PS_CALL_OP_RE = re.compile(
    rf"(?P<op>[&.])\s*\(?\s*(?P<cmd>{_PS_QSTR_RE})\s*\)?",
)

# Scriptblock Create: [scriptblock]::Create(...)
_PS_SCRIPTBLOCK_RE = re.compile(
    r"\[\s*(?:System\.Management\.Automation\.)?scriptblock\s*\]::Create\s*\(",
    re.IGNORECASE,
)

# GzipStream / DeflateStream indicator
_PS_GZIP_STREAM_RE = re.compile(
    r"\b(?:IO\.Compression\.)?(?P<kind>GzipStream|DeflateStream)\b",
    re.IGNORECASE,
)

# Standalone pwsh/powershell invocation finder inside mixed prose or bash scripts
# Strictly uses horizontal whitespace `[ \t]` (never `\s`) to guarantee O(n) on newline floods.
_PWSH_LINE_RE = re.compile(
    r"(?:^|[;&|\n])[ \t]*(?:(?:sudo|nohup|env|setsid|timeout[ \t]+\S+)[ \t]+)*"
    r"(?:/[^\s/]+/)*(?P<bin>pwsh|powershell(?:\.exe)?)\b(?P<rest>[^\n]*)",
    re.IGNORECASE,
)

# Precompiled heredoc invocation pattern (`pwsh - <<'EOF' ... EOF`)
_PWSH_HEREDOC_RE = re.compile(
    r"(?P<bin>\b(?:pwsh|powershell(?:\.exe)?))\b(?P<flags>[^\n]*?)<<-?[ \t]*['\"]?(?P<delim>[A-Za-z_][A-Za-z0-9_]*)['\"]?[ \t]*\n"
    r"(?P<body>.*?)\n(?P=delim)(?:\s|$)",
    re.IGNORECASE | re.DOTALL,
)

# Splatting & environment path normalization regexes
_PS_SPLAT_HEAD_RE = re.compile(
    r"(?<!\w)\$(?P<name>[A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*@(?P<open>[\{\(])"
)
_PS_SPLAT_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_'\"@])@(?P<name>[A-Za-z_][A-Za-z0-9_]{0,31})(?![A-Za-z0-9_\(\{])"
)
_PS_ENV_HOME_PREFIX_RE = re.compile(r"^\$\{?env:HOME\}?|^\$HOME\b", re.IGNORECASE)
_PS_ENV_TEMP_PREFIX_RE = re.compile(r"^\$\{?env:(?:TEMP|TMP)\}?", re.IGNORECASE)

# Staged download-to-disk & subsequent local execution matchers (strictly O(n))
_PS_DOWNLOAD_CMD_RE = re.compile(
    r"\b(?P<cmd>Invoke-WebRequest|Invoke-RestMethod|iwr|irm|wget|curl)\b",
    re.IGNORECASE,
)
_PS_DOWNLOAD_FILE_HEAD_RE = re.compile(
    r"\b(?P<meth>DownloadFile(?:TaskAsync|Async)?)\s*\(",
    re.IGNORECASE,
)
_PS_OUTFILE_ARG_RE = re.compile(
    r"(?:^|[\s(])['\"]?-(?:OutFile|OutFil|OutFi|OutF|o|O|-output)['\"]?(?:\s*[:=]\s*|\s+)"
    r"(?P<path>'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s;|&)'\"<>]{1,512})",
    re.IGNORECASE,
)
_PS_PIPE_WRITE_PATH_RE = re.compile(
    r"\|\s*(?:Out-File|Set-Content|Add-Content|sc|ac)\b[^\n;]{0,120}?"
    r"(?:-(?:FilePath|Path|LiteralPath)\s+|(?:\s+))(?P<path>'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|(?:/|~|\./|\$)[^\s;|&)'\"<>]{1,512})",
    re.IGNORECASE,
)
_PS_REDIR_WRITE_PATH_RE = re.compile(
    r"(?:^|\s)>>?\s*(?P<path>'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s;|&)'\"<>]{1,512})"
)
_PS_CALL_EXEC_STMT_RE = re.compile(
    r"^(?P<op>[&.])\s*\(?\s*(?P<path>'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s;|&)'\"]{1,512})\)?"
)
_PS_LAUNCH_CMD_RE = re.compile(
    r"\b(?P<cmd>Start-Process|saps|Invoke-Item|ii)\b(?P<rest>[^\n;]{0,600})",
    re.IGNORECASE,
)
_PS_LAUNCH_PATH_FLAG_RE = re.compile(
    r"['\"]?-(?:FilePath|Path|LiteralPath)['\"]?(?:\s*[:=]\s*|\s+)"
    r"(?P<path>'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s;|&)'\"<>]{1,512})",
    re.IGNORECASE,
)
_PS_INTERP_EXEC_STMT_RE = re.compile(
    r"^(?:(?:sudo|nohup|env|setsid)\s+)*(?P<bin>(?:/(?:usr/)?bin/)?"
    r"(?:bash|sh|dash|zsh|ksh|pwsh|powershell(?:\.exe)?|python(?:\d+(?:\.\d+)?)?|perl|ruby|php|node))\b(?P<rest>[^\n;]{0,600})",
    re.IGNORECASE,
)
_PS_READ_EXEC_STMT_RE = re.compile(
    r"(?:\b(?:Get-Content|gc|cat|type)\b|\[\s*(?:System\.)?IO\.File\s*\]::ReadAll(?:Text|Lines)\s*\()",
    re.IGNORECASE,
)
_PS_STAGED_TMP_PATH_RE = re.compile(
    r"^(?:/tmp/|/dev/shm/|/var/tmp/|\./)",
)
_PS_LAUNCH_VAL_FLAGS: frozenset[str] = frozenset(
    {
        "-windowstyle", "-w", "-workingdirectory", "-verb", "-credential",
        "-redirectstandardoutput", "-redirectstandarderror", "-redirectstandardinput",
        "-argumentlist", "-args",
    }
)


# ============================================================================
# Pure Bounded PowerShell Lexical & Staged Download-Exec Helpers (stdlib-only)
# ============================================================================


def _unquote_ps(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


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


def _norm_ps_stage_path(raw: str) -> str:
    """Normalize a PowerShell file path token for staged download-and-exec correlation."""
    p = _unquote_ps(raw.strip().rstrip(",;)")).strip()
    p = p.lstrip("(").rstrip(")")
    p = _unquote_ps(p)
    if not p or p.startswith("-") or len(p) > 512:
        return ""
    p = _PS_ENV_HOME_PREFIX_RE.sub("~", p)
    p = _PS_ENV_TEMP_PREFIX_RE.sub("/tmp", p)
    p = p.replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    return p.rstrip("/") if len(p) > 1 else p


def _collect_ps_staged_downloads(stmts: list[str], combined: str) -> dict[str, tuple[int, str]]:
    """Collect `{normalized_path: (stmt_idx, source_kind)}` written by PowerShell downloads."""
    staged: dict[str, tuple[int, str]] = {}
    has_any_fetch = bool(
        _PS_DOWNLOAD_CMD_RE.search(combined)
        or _PS_DOWNLOAD_FILE_HEAD_RE.search(combined)
        or re.search(r"\b(?:DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync)\b", combined, re.IGNORECASE)
    )
    if not has_any_fetch:
        return staged

    for idx, stmt in enumerate(stmts):
        for m_df in _PS_DOWNLOAD_FILE_HEAD_RE.finditer(stmt):
            df_args = _extract_balanced_call_args(stmt, m_df.end())
            if len(df_args) >= 2:
                dst = _norm_ps_stage_path(df_args[1])
                if dst and dst not in staged:
                    staged[dst] = (idx, "DownloadFile")

        m_dl = _PS_DOWNLOAD_CMD_RE.search(stmt)
        if m_dl:
            dl_name = m_dl.group("cmd")
            for m_out in _PS_OUTFILE_ARG_RE.finditer(stmt):
                dst = _norm_ps_stage_path(m_out.group("path"))
                if dst and dst not in staged:
                    staged[dst] = (idx, dl_name)
            for m_pw in _PS_PIPE_WRITE_PATH_RE.finditer(stmt):
                dst = _norm_ps_stage_path(m_pw.group("path"))
                if dst and dst not in staged:
                    staged[dst] = (idx, dl_name)
            for m_rd in _PS_REDIR_WRITE_PATH_RE.finditer(stmt):
                dst = _norm_ps_stage_path(m_rd.group("path"))
                if dst and dst not in ("/dev/null", "$null") and dst not in staged:
                    staged[dst] = (idx, dl_name)

        if "io.file" in stmt.lower():
            for m_io in _PS_DOTNET_FILE_HEAD_RE.finditer(stmt):
                if m_io.group("meth").lower().startswith(("writeall", "create")):
                    io_args = _extract_balanced_call_args(stmt, m_io.end())
                    if io_args:
                        dst = _norm_ps_stage_path(io_args[0])
                        if dst and dst not in staged:
                            staged[dst] = (idx, f"IO.File.{m_io.group('meth')}")
    return staged


def _match_ps_exec_target(
    stmt: str, idx: int, staged: dict[str, tuple[int, str]], min_dl_idx: int
) -> tuple[str, str, str] | None:
    """Return `(dl_source, target_path, exec_mech)` if `stmt` executes a staged download path."""
    cleaned = stmt.strip()
    if not cleaned:
        return None

    def _resolve(cand_raw: str) -> tuple[str, str] | None:
        p = _norm_ps_stage_path(cand_raw)
        if not p:
            return None
        if p in staged and idx >= staged[p][0]:
            return staged[p][1], p
        if idx > min_dl_idx and _PS_STAGED_TMP_PATH_RE.match(p):
            first_src = next(iter(staged.values()))[1]
            return first_src, p
        return None

    m_call = _PS_CALL_EXEC_STMT_RE.match(cleaned)
    if m_call:
        hit = _resolve(m_call.group("path"))
        if hit is not None:
            return hit[0], hit[1], m_call.group("op")

    m_launch = _PS_LAUNCH_CMD_RE.search(cleaned)
    if m_launch:
        l_cmd = m_launch.group("cmd")
        l_rest = m_launch.group("rest")
        m_fp = _PS_LAUNCH_PATH_FLAG_RE.search(l_rest)
        if m_fp:
            hit = _resolve(m_fp.group("path"))
            if hit is not None:
                return hit[0], hit[1], l_cmd
        toks = re.findall(r"'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s,;]+", l_rest)
        skip_next = False
        for tok in toks:
            if skip_next:
                skip_next = False
                hit = _resolve(tok)
                if hit is not None:
                    return hit[0], hit[1], l_cmd
                continue
            unq = _unquote_ps(tok)
            if unq.startswith("-"):
                if unq.lower() in _PS_LAUNCH_VAL_FLAGS:
                    skip_next = True
                continue
            hit = _resolve(tok)
            if hit is not None:
                return hit[0], hit[1], l_cmd

    if _PS_READ_EXEC_STMT_RE.search(cleaned) and re.search(
        r"\b(?:iex|Invoke-Expression|icm|Invoke-Command|pwsh|bash|sh)\b",
        cleaned,
        re.IGNORECASE,
    ):
        for path_k, (dl_idx, dl_src) in staged.items():
            if idx >= dl_idx and path_k in cleaned:
                return dl_src, path_k, "Invoke-Expression"

    m_interp = _PS_INTERP_EXEC_STMT_RE.match(cleaned)
    if m_interp:
        ibin = m_interp.group("bin").rsplit("/", 1)[-1]
        for tok in re.findall(r"'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s,;]+", m_interp.group("rest")):
            hit = _resolve(tok)
            if hit is not None:
                return hit[0], hit[1], ibin

    head_str = re.sub(r"^(?:(?:sudo|nohup|env|setsid)\s+)+", "", cleaned)
    head_tok = head_str.split(None, 1)[0] if head_str else ""
    if head_tok:
        p = _norm_ps_stage_path(head_tok)
        if p in staged and idx > staged[p][0]:
            return staged[p][1], p, "direct exec"
        if idx > min_dl_idx and _PS_STAGED_TMP_PATH_RE.match(p):
            first_src = next(iter(staged.values()))[1]
            return first_src, p, "direct exec"
    return None


def _detect_ps_staged_download_exec(
    deobf_text: str, raw_script: str, combined: str
) -> tuple[str, str, str] | None:
    """Detect multi-statement PowerShell download-to-disk followed by local execution."""
    candidates = [deobf_text]
    if raw_script and raw_script != deobf_text:
        candidates.append(raw_script)
    for text in candidates:
        stmts = _split_ps_top_statements(text)
        if not stmts:
            continue
        staged = _collect_ps_staged_downloads(stmts, combined)
        if not staged:
            continue
        min_dl_idx = min(v[0] for v in staged.values())
        for idx, stmt in enumerate(stmts):
            hit = _match_ps_exec_target(stmt, idx, staged, min_dl_idx)
            if hit is not None:
                return hit
    return None
