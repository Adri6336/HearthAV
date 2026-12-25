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
    r"\b(?:Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|Invoke-Command|"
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
