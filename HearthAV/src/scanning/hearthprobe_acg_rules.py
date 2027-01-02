# SPDX-License-Identifier: GPL-2.0-only
"""Stage 2 ACG capability regex tables, language detection, and text normalization helpers."""

from __future__ import annotations

import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Canonical Capability Classes
# ---------------------------------------------------------------------------

CAPABILITY_CLASSES: tuple[str, ...] = (
    "CRED_SOURCE",
    "REMOTE_FETCH",
    "DECODE_TRANSFORM",
    "DYNAMIC_EXEC",
    "EGRESS_SINK",
    "PERSIST_SINK",
    "DESTRUCTIVE_CRYPTO",
    "PRIV_MEM_LOADER",
    "NETWORK_SHELL",
    "SUPPLY_CHAIN_OR_AGENT",
)

# High-risk Linux x86-64 / IA32 / ARM64 / RISC-V64 syscall numbers monitored for ctypes direct invocation
_HIGH_RISK_SYSCALLS: dict[int, str] = {
    319: "memfd_create",
    322: "execveat",
    101: "ptrace",
    311: "process_vm_writev",
    321: "bpf",
    175: "init_module",
    313: "finit_module",
    # IA32 equivalents
    356: "memfd_create_ia32",
    358: "execveat_ia32",
    # ARM64 / RISC-V64 generic Linux syscall table equivalents
    279: "memfd_create_generic",
    281: "execveat_generic",
    271: "process_vm_writev_generic",
    280: "bpf_generic",
    117: "ptrace_generic",
}

# Simple bounded quote-concatenation folders (strictly O(n), zero nested quantifiers)
_FOLD_SQ_PLUS_RE = re.compile(r"'\s{0,8}\+\s{0,8}'")
_FOLD_DQ_PLUS_RE = re.compile(r'"\s{0,8}\+\s{0,8}"')

# Bounded ANSI-C $'...' escape decoder for shell views (O(n))
_SHELL_ANSI_C_RE = re.compile(r"\$'([^'\n]{4,1024})'")
_ANSI_ESC_TOKEN_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|([0-7]{3}))")

# Bounded ES6 \u{XX} / \uXXXX escape decoder for JS views (O(n))
_JS_UNICODE_BRACE_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_JS_UNICODE_4_RE = re.compile(r"\\u([0-9a-fA-F]{4})")

# Bounded simple shell scalar assignments (a=cu; b=rl)
_SHELL_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])\s{0,16}([A-Za-z_][A-Za-z0-9_]{0,24})=([A-Za-z0-9_./:@%+-]{1,64}|'[^'\n]{1,64}'|\"[^\"\n]{1,64}\")"
)
_SHELL_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,24})\}|\$([A-Za-z_][A-Za-z0-9_]{0,24})")
_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]{0,24})['\"]?")

# Simple integer assignment & binary arithmetic folding for ctypes syscall resolution
_INT_EXPR = r"(?:0x[0-9a-fA-F]{1,8}|[0-9]{1,9})"
_INT_ASSIGN_RE = re.compile(
    rf"(?m)^\s{{0,16}}([A-Za-z_][A-Za-z0-9_]{{0,24}})\s{{0,4}}=\s{{0,4}}"
    rf"({_INT_EXPR})(?:\s{{0,4}}([+\-^|&])\s{{0,4}}({_INT_EXPR}))?\s{{0,8}}(?:#.*)?$"
)
_SYSCALL_CALL_RE = re.compile(
    rf"\.syscall\s{{0,4}}\(\s{{0,4}}(?:({_INT_EXPR})(?:\s{{0,4}}([+\-^|&])\s{{0,4}}({_INT_EXPR}))?|([A-Za-z_][A-Za-z0-9_]{{0,24}}))"
)

# ---------------------------------------------------------------------------
# Pre-compiled O(n) Capability Pattern Tables: (label, lowercase_anchor, regex)
# Every regex is guarded by a fast C-level `anchor in txt_low` pre-check!
# ---------------------------------------------------------------------------

# 1. CRED_SOURCE
_CRED_DIRECT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (".ssh/id_", ".ssh/id_", re.compile(r"\.ssh/id_[A-Za-z0-9_]*", re.IGNORECASE)),
    (".aws/credentials", ".aws/credentials", re.compile(r"\.aws/credentials(?![A-Za-z0-9_])", re.IGNORECASE)),
    (".kube/config", ".kube/config", re.compile(r"\.kube/config(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("k8s_sa_token", "kubernetes.io/serviceaccount/token", re.compile(r"kubernetes\.io/serviceaccount/token(?![A-Za-z0-9_])", re.IGNORECASE)),
    (".gnupg/private-keys", ".gnupg/", re.compile(r"\.gnupg/(?:private-keys|secring)", re.IGNORECASE)),
    (".git-credentials", ".git-credentials", re.compile(r"\.git-credentials(?![A-Za-z0-9_])", re.IGNORECASE)),
    # Negative lookbehind/lookahead avoids matching Python attribute call `netrc.netrc(`
    (".netrc", ".netrc", re.compile(r"(?<![A-Za-z0-9_])\.netrc(?![A-Za-z0-9_(])")),
    ("key4.db", "key4.db", re.compile(r"(?<![A-Za-z0-9_])key4\.db(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("logins.json", "logins.json", re.compile(r"(?<![A-Za-z0-9_])logins\.json(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("cookies.sqlite", "cookies.sqlite", re.compile(r"(?<![A-Za-z0-9_])cookies\.sqlite(?![A-Za-z0-9_])", re.IGNORECASE)),
    ("login data", "login data", re.compile(r"(?<![A-Za-z0-9_])login data(?![A-Za-z0-9_])", re.IGNORECASE)),
    (".npmrc", ".npmrc", re.compile(r"(?<![A-Za-z0-9_])\.npmrc(?![A-Za-z0-9_(])")),
    (".pypirc", ".pypirc", re.compile(r"(?<![A-Za-z0-9_])\.pypirc(?![A-Za-z0-9_(])")),
    (".docker/config.json", ".docker/config.json", re.compile(r"\.docker/config\.json(?![A-Za-z0-9_])", re.IGNORECASE)),
    (".config/gcloud/credentials", ".config/gcloud/", re.compile(r"\.config/gcloud/(?:credentials|access_tokens|application_default_credentials)", re.IGNORECASE)),
    (".config/gh/hosts", ".config/gh/", re.compile(r"\.config/gh/hosts(?:\.ya?ml)?(?![A-Za-z0-9_])", re.IGNORECASE)),
    (".azure/", ".azure/", re.compile(r"\.azure/(?:accessTokens|msal_token_cache|azureProfile|clouds)", re.IGNORECASE)),
    ("gnome_keyring", "keyrings", re.compile(r"\.local/share/keyrings\b", re.IGNORECASE)),
    ("secret-tool", "secret-tool", re.compile(r"\bsecret-tool\s+(?:search|lookup|dump)\b", re.IGNORECASE)),
    ("kwallet", "kwallet", re.compile(r"(?:\.local/share/kwalletd\b|\bkwallet-query\b)", re.IGNORECASE)),
    ("/etc/shadow", "/etc/shadow", re.compile(r"/etc/shadow(?![A-Za-z0-9_])")),
    ("imds_aws", "169.254.169.254", re.compile(r"169\.254\.169\.254/latest/(?:meta-data|api/token|user-data)")),
    ("imds_azure", "169.254.169.254", re.compile(r"169\.254\.169\.254/metadata/(?:identity|instance)", re.IGNORECASE)),
    ("imds_ecs", "169.254.170.2", re.compile(r"169\.254\.170\.2(?:/v2/credentials|/|\b)")),
    ("imds_decimal", "2852039166", re.compile(r"https?://2852039166(?::\d+)?(?:/|\b)")),
    ("imds_hex", "a9fea9fe", re.compile(r"https?://0x[aA]9[fF][eE][aA]9[fF][eE](?::\d+)?(?:/|\b)")),
    ("imds_hex_dotted", "0xa9.0xfe", re.compile(r"https?://0x[aA]9\.0x[fF][eE]\.0x[aA]9\.0x[fF][eE](?::\d+)?(?:/|\b)")),
    ("imds_octal", "0251.0376", re.compile(r"https?://0251\.0376\.0251\.0376(?::\d+)?(?:/|\b)")),
    ("imds_octal_int", "025177524776", re.compile(r"https?://025177524776(?::\d+)?(?:/|\b)")),
    ("imds_short", "169.254.43518", re.compile(r"https?://169\.254\.43518(?::\d+)?(?:/|\b)")),
    ("imds_short_a", "169.16689662", re.compile(r"https?://169\.16689662(?::\d+)?(?:/|\b)")),
    ("imds_v6mapped", "a9fe:a9fe", re.compile(r"::ffff:(?:169\.254\.169\.254|a9fe:a9fe)", re.IGNORECASE)),
    ("imds_gcp", "metadata.google.internal", re.compile(r"metadata\.google\.internal")),
)

_IMDS_CRED_LABELS: frozenset[str] = frozenset({
    "imds_aws", "imds_azure", "imds_ecs", "imds_decimal", "imds_hex",
    "imds_hex_dotted", "imds_octal", "imds_octal_int", "imds_short",
    "imds_short_a", "imds_v6mapped", "imds_gcp",
})
_CRED_EXISTENCE_ONLY_RE = re.compile(
    r"(?:\bos\.path\.(?:exists|isfile|isdir|lexists)\s*\(|\bos\.access\s*\("
    r"|\.(?:exists|is_file|is_dir)\s*\(\s*\)|\bfs\.exists(?:Sync)?\s*\("
    r"|\bFile\.(?:exist\?|file\?)|\b(?:file_exists|is_file)\s*\("
    r"|\btest\s+-[efdr]\s|\[\s+-[efdr]\s|\[\[\s+-[efdr]\s)",
    re.IGNORECASE,
)
_CRED_READ_OR_XFER_RE = re.compile(
    r"(?:\bopen\s*\(|\bread(?:_text|_bytes|File|lines?)?\b|\bfile_get_contents\b|\bFile\.read\b"
    r"|\b(?:cat|head|tail|cp|tar|zip|gzip|base64|xxd|curl|wget|scp|rsync|nc|ncat)\b|\bload\s*\()",
    re.IGNORECASE,
)


def _has_non_existence_cred_match(txt: str, rx: re.Pattern[str]) -> bool:
    """Return True if at least one match of `rx` is NOT strictly a boolean existence/stat check."""
    for m in rx.finditer(txt):
        line_start = txt.rfind("\n", 0, m.start()) + 1
        line_end = txt.find("\n", m.end())
        if line_end == -1:
            line_end = len(txt)
        line = txt[line_start:line_end]
        if _CRED_EXISTENCE_ONLY_RE.search(line) and not _CRED_READ_OR_XFER_RE.search(line):
            continue
        return True
    return False

_PATH_JOIN_OP_RE = re.compile(r"\b(?:pathlib|Path|joinpath|os\.path\.join|expanduser)\b|\)\s{0,4}/\s{0,4}['\"]|['\"]\s{0,4}/\s{0,4}['\"]")
_FRAG_SSH_RE = re.compile(r"['\"]\.ssh['\"]")
_FRAG_ID_KEY_RE = re.compile(r"['\"]id_(?:rsa|ed25519|ecdsa|dsa)['\"]")
_FRAG_AWS_RE = re.compile(r"['\"]\.aws['\"]")
_FRAG_CREDS_RE = re.compile(r"['\"]credentials['\"]")
_FRAG_KUBE_RE = re.compile(r"['\"]\.kube['\"]")
_FRAG_CONFIG_RE = re.compile(r"['\"]config['\"]")
_FRAG_DOCKER_RE = re.compile(r"['\"]\.docker['\"]")
_FRAG_CONFIG_JSON_RE = re.compile(r"['\"]config\.json['\"]")
_FRAG_GNUPG_RE = re.compile(r"['\"]\.gnupg['\"]")
_FRAG_PRIVKEYS_RE = re.compile(r"['\"]private-keys(?:-v1\.d)?['\"]")

_ENV_SECRET_ANCHORS: tuple[str, ...] = (
    "github_token",
    "gh_token",
    "aws_secret",
    "aws_access_key_id",
    "openai_api_key",
    "anthropic_api_key",
    "api_key",
    "secret_key",
    "npm_token",
    "pypi_token",
    "slack_token",
    "private_key",
)
_ENV_SECRET_RE = re.compile(
    r"(?:os\.environ(?:\.get)?|os\.getenv|process\.env|ENV\[|\$)\s{0,4}[\[(\.\s]{0,2}['\"]?"
    r"(GITHUB_TOKEN|GH_TOKEN|AWS_SECRET(?:_ACCESS_KEY)?|AWS_ACCESS_KEY_ID|"
    r"OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|SECRET_KEY|NPM_TOKEN|PYPI_TOKEN|SLACK_TOKEN|PRIVATE_KEY)\b"
)
_PRINTENV_PIPE_RE = re.compile(
    r"(?:\bprintenv\b[^\n]{0,80}\||\benv\s*\|\s*grep\b[^\n]{0,100}\b(?:TOKEN|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD)\b)",
    re.IGNORECASE,
)

# A manual page citation or a comma-delimited package name alone is
# insufficient evidence of a transfer. Check each occurrence independently.
def _fetch_reference(label: str, rx: re.Pattern[str], text: str) -> bool:
    if label not in {"curl", "wget"}:
        return rx.search(text) is not None
    for match in rx.finditer(text):
        end = match.end()
        if re.match(r"\([1-9][a-z]?\)", text[end:end+4]):
            continue
        if text[end:end+1] == "," and re.search(
                r"(?i)\b(?:depends|dependency|requires)(?: on|:)?[ \t]+$",
                text[max(0, match.start()-32):match.start()]):
            continue
        return True
    return False


_REMOTE_FETCH_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("curl", "curl", re.compile(r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)curl(?![A-Za-z0-9_.-])")),
    ("wget", "wget", re.compile(r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)wget(?![A-Za-z0-9_.-])")),
    ("urllib.request", "urllib.request.", re.compile(r"\burllib\.request\.(?:urlopen|urlretrieve|Request)\b")),
    ("urlopen_url", "urlopen", re.compile(r"(?<!def )\burlopen\s{0,4}\(\s*['\"]https?://")),
    ("requests.get", "requests.get", re.compile(r"\brequests\.get\s{0,4}\(")),
    ("fetch(", "fetch(", re.compile(r"(?<![A-Za-z0-9_.])fetch\(")),
    ("http_get", ".get(", re.compile(r"\bhttps?\.get\s{0,4}\(")),
    ("http_request", ".request(", re.compile(r"\bhttps?\.request\s{0,4}\(")),
    ("lua_socket_http", "socket.http", re.compile(r"['\"]socket\.http['\"]")),
    ("php_file_get_contents", "file_get_contents", re.compile(r"\bfile_get_contents\s{0,4}\(\s{0,4}['\"]https?://")),
    ("php_curl_exec", "curl_exec", re.compile(r"\bcurl_exec\s{0,4}\(")),
    ("perl_http", "http::tiny", re.compile(r"\bHTTP::Tiny\b")),
    ("perl_lwp", "lwp::simple", re.compile(r"\bLWP::Simple\b")),
    ("perl_lwp_ua", "lwp::useragent", re.compile(r"\bLWP::UserAgent\b")),
    ("ruby_uri_open", "uri.open", re.compile(r"\bURI\.open\s{0,4}\(")),
    ("Net::HTTP", "net::http", re.compile(r"\bNet::HTTP\b")),
    ("HttpURLConnection", "httpurlconnection", re.compile(r"\bHttpURLConnection\b")),
    ("builtins.fetchurl", "builtins.fetch", re.compile(r"\bbuiltins\.fetch(?:url|Tarball)\b")),
    ("Net.WebClient", "net.webclient", re.compile(r"\bNet\.WebClient\b", re.IGNORECASE)),
    ("HttpClient", "httpclient", re.compile(r"\b(?:System\.Net\.Http\.)?HttpClient\b", re.IGNORECASE)),
    ("GetStringAsync", "async(", re.compile(r"\bGet(?:String|ByteArray|Stream)?Async\s{0,4}\(", re.IGNORECASE)),
    ("DownloadString", "download", re.compile(r"\bDownload(?:String|File)\s{0,4}\(", re.IGNORECASE)),
    ("Invoke-WebRequest", "invoke-", re.compile(r"\bInvoke-(?:WebRequest|RestMethod)\b", re.IGNORECASE)),
    ("http.client", "connection", re.compile(r"\bhttp\.client\.HTTPS?Connection\b|\bHTTPS?Connection\s{0,4}\(")),
    ("httpx.get", "httpx.", re.compile(r"\bhttpx\.(?:get|request|Client|AsyncClient)\b")),
    ("ureq::", "ureq::", re.compile(r"\bureq::(?:get|post|request)\b")),
)
_URL_LITERAL_RE = re.compile(r"https?://[A-Za-z0-9._:/?%&=#~-]{4,200}")

# 3. DECODE_TRANSFORM
_DECODE_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("b64decode", "b64decode", re.compile(r"\b(?:urlsafe_)?b64decode\s{0,4}\(")),
    ("b32decode", "b32decode", re.compile(r"\bb32decode\s{0,4}\(")),
    ("b85decode", "b85decode", re.compile(r"\bb85decode\s{0,4}\(")),
    ("a85decode", "a85decode", re.compile(r"\ba85decode\s{0,4}\(")),
    ("base64_cli", "base64", re.compile(r"(?<![A-Za-z0-9_.-])base64\s{1,4}(?:-d|--decode|-D)\b|\|\s{0,4}base64(?![A-Za-z0-9_])")),
    ("base64_decode", "base64_decode", re.compile(r"\bbase64_decode\s{0,4}\(")),
    ("Base64.decode64", "decode64", re.compile(r"\bBase64\.(?:strict_|urlsafe_)?decode64\b")),
    ("FromBase64String", "frombase64string", re.compile(r"\bFromBase64String\s{0,4}\(", re.IGNORECASE)),
    ("Buffer.from_decode", "buffer.from", re.compile(r"\bBuffer\.from\([^)\n]{1,120}['\"](?:base64|hex)['\"]")),
    ("fromhex", "fromhex", re.compile(r"\bfromhex\s{0,4}\(")),
    ("hex2bin", "hex2bin", re.compile(r"\bhex2bin\s{0,4}\(")),
    ("pack_H*", "pack", re.compile(r"\bpack\s{0,4}\(\s{0,4}['\"]H\*['\"]")),
    ("pack_C*", "pack(", re.compile(r"\bpack\s{0,4}\(\s{0,4}['\"][CcUu]\*['\"]")),
    ("map_chr", "chr", re.compile(r"\bmap\s{1,4}(?:\{[^}\n]{0,24})?chr\b")),
    ("string.char", "string.char", re.compile(r"\bstring\.char\s{0,4}\(")),
    ("atob", "atob", re.compile(r"(?<![A-Za-z0-9_.])atob\s{0,4}\(")),
    ("str_rot13", "str_rot13", re.compile(r"\bstr_rot13\s{0,4}\(")),
    ("rot13_codec", "rot", re.compile(r"['\"]rot_?13['\"]", re.IGNORECASE)),
    ("tr_caesar", "tr ", re.compile(r"\btr\s{1,4}['\"]?[a-zA-Z]-[a-zA-Z]['\"]?\s{1,4}['\"]?[a-zA-Z]-[a-zA-Z][a-zA-Z]-[a-zA-Z]")),
    ("data_uri_js_b64", "data:", re.compile(r"data:(?:text|application)/javascript[^'\"`\s]{0,32};base64,", re.IGNORECASE)),
    ("gzinflate", "gzinflate", re.compile(r"\bgzinflate\s{0,4}\(")),
    ("gzuncompress", "gzuncompress", re.compile(r"\bgzuncompress\s{0,4}\(")),
    ("gzip.decompress", "gzip.decompress", re.compile(r"\bgzip\.decompress\s{0,4}\(")),
    ("bz2.decompress", "bz2.decompress", re.compile(r"\bbz2\.decompress\s{0,4}\(")),
    ("lzma.decompress", "lzma.decompress", re.compile(r"\blzma\.decompress\s{0,4}\(")),
    ("zlib.decompress", "zlib.decompress", re.compile(r"\bzlib\.decompress\s{0,4}\(")),
    ("EncodedCommand", "encodedcommand", re.compile(r"(?:^|\s)-EncodedCommand\s{1,4}[A-Za-z0-9+/=]{20,}", re.IGNORECASE)),
    ("EncodedCommand_short", "-enc ", re.compile(r"(?:^|\s)-enc\s{1,4}[A-Za-z0-9+/=]{20,}", re.IGNORECASE)),
    # Handles both `String.fromCharCode(` and computed `String['fromCharCode'](`
    ("fromCharCode", "fromchar", re.compile(r"\bfromChar(?:Code|Point)(?:\s{0,4}\(|['\"]\]\s{0,4}\()")),
    ("pipe_rev", "rev", re.compile(r"\|\s{0,4}rev(?:\s|\)|;|$)")),
    ("xor_hex", "^", re.compile(r"\^\s{0,4}0x[0-9a-fA-F]{1,4}\b")),
    ("bytes_int_array", "bytes([", re.compile(r"\bbytes\s{0,4}\(\s{0,4}\[\s{0,4}(?:[0-9]{1,3}\s{0,4},\s{0,4}){11,}[0-9]{1,3}")),
    ("bytearray_int_array", "bytearray([", re.compile(r"\bbytearray\s{0,4}\(\s{0,4}\[\s{0,4}(?:[0-9]{1,3}\s{0,4},\s{0,4}){11,}[0-9]{1,3}")),
)
# Line-scoped XOR comprehension / loop matcher (only run on individual lines containing `^`)
_LINE_XOR_FOR_RE = re.compile(r"\bfor\s+[A-Za-z_][A-Za-z0-9_]{0,16}\s+in\s+(?:range\s*\(|[A-Za-z_])")

# 4. DYNAMIC_EXEC
_STRONG_EXEC_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("eval(", "eval", re.compile(r"(?<![A-Za-z0-9_.])eval\s{0,4}\(")),
    ("exec(", "exec", re.compile(r"(?<![A-Za-z0-9_.])exec\s{0,4}\(")),
    ("os.system", "os.system", re.compile(r"\bos\.system\s{0,4}\(")),
    ("os.execve", "os.exec", re.compile(r"\bos\.exec(?:ve|v|vp|vpe|l|le|lp)\s{0,4}\(")),
    ("child_process", "child_process", re.compile(r"\bchild_process\b")),
    ("io.popen", "io.popen", re.compile(r"\b(?:io|IO)\.popen\s{0,4}\(")),
    ("os.execute", "os.execute", re.compile(r"\bos\.execute\s{0,4}\(")),
    ("system(", "system", re.compile(r"(?<![A-Za-z0-9_.])system\s{0,4}\(")),
    ("passthru(", "passthru", re.compile(r"(?<![A-Za-z0-9_.])(?:passthru|shell_exec|proc_open)\s{0,4}\(")),
    ("new_Function", "function(", re.compile(r"\bnew\s{1,4}Function\s{0,4}\(")),
    ("Invoke-Expression", "invoke-expression", re.compile(r"\bInvoke-Expression\b", re.IGNORECASE)),
    ("scriptblock_create", "scriptblock", re.compile(r"(?:\[scriptblock\]::create|\bScriptBlock\.Create|\bInvokeCommand\.InvokeScript)\s{0,4}\(", re.IGNORECASE)),
    ("Command::new", "command::new", re.compile(r"\bCommand::new\s{0,4}\(")),
    ("Runtime.getRuntime", "runtime.getruntime", re.compile(r"\bRuntime\.getRuntime\b")),
    ("ProcessBuilder", "processbuilder", re.compile(r"\bProcessBuilder\b")),
    ("globalThis[", "globalthis", re.compile(r"\bglobalThis\s{0,4}\[")),
    ("pipe_sh", "|", re.compile(r"\|\s{0,4}['\"]?(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh['\"]?(?![A-Za-z0-9_])")),
    ("gawk_getline", "getline", re.compile(r"\|\&\s{0,4}getline\b")),
    ("ps_pipe", "%pipe%", re.compile(r"%pipe%")),
    ("tcl_exec_sh", "exec ", re.compile(r"(?m)^\s{0,12}exec\s{1,4}(?:/bin/)?(?:ba)?sh\b")),
    ("pwsh_encoded_exec", "pwsh", re.compile(r"\bpwsh(?:\.exe)?\b[^\n]{0,80}-(?:EncodedCommand|enc)\b", re.IGNORECASE)),
    ("powershell_encoded_exec", "powershell", re.compile(r"\bpowershell(?:\.exe)?\b[^\n]{0,80}-(?:EncodedCommand|enc)\b", re.IGNORECASE)),
    ("tmp_chmod_exec", "chmod", re.compile(r"chmod\s{1,4}(?:\+x|7[0-7]{2})\s{1,4}/(?:tmp|dev/shm|var/tmp)/[^\s;&|]{1,80}\s{0,4}&&\s{0,4}/(?:tmp|dev/shm|var/tmp)/")),
    ("js_import_data_uri", "import(", re.compile(r"(?<![A-Za-z0-9_.])import\s{0,4}\(\s{0,4}['\"`]data:(?:text|application)/javascript", re.IGNORECASE)),
    ("guile_open_pipe", "open-", re.compile(r"\(\s{0,4}open-(?:input-|output-)?pipe\s")),
    ("guile_system", "(system", re.compile(r"\(\s{0,4}system\*?\s")),
    ("m4_esyscmd", "syscmd(", re.compile(r"\be?syscmd\s{0,4}\(")),
    ("node_vm_exec", "vm.", re.compile(r"\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)\s{0,4}\(")),
    ("py_dunder_import_exec", "__import__", re.compile(r"(?<![A-Za-z0-9_.])__import__\s{0,4}\([^)\n]{1,120}\)\s*\.\s*(?:system|popen|exec\w*|spawn\w*|Popen|run|call|check_output|check_call)\s{0,4}\(")),
    ("py_getattr_dunder_import", "__import__", re.compile(r"\bgetattr\s{0,4}\(\s{0,4}__import__\s{0,4}\(")),
)
_GJS_SPAWN_RE = re.compile(
    r"\b(?:GLib\.spawn_(?:command_line_)?(?:async|sync)|Gio\.Subprocess\.new)\s{0,4}\("
)
_GJS_SPAWN_SUSP_CTX_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|/bin/(?:ba)?sh|\b(?:curl|wget|python3?|beacon)\b|https?://|credentials|\.ssh/|\.aws/|\.xinitrc|\.xprofile)",
    re.IGNORECASE,
)
_M4_DEFINE_BRACKET_RE = re.compile(r"\bdefine\s*\(\s*\[([A-Za-z_][A-Za-z0-9_]{0,31})\]\s*,\s*\[([^\]]{1,256})\]\s*\)")
_M4_DEFINE_TICK_RE = re.compile(r"\bdefine\s*\(\s*`([A-Za-z_][A-Za-z0-9_]{0,31})'\s*,\s*`([^']{1,256})'\s*\)")
_EVAL_STMT_RE = re.compile(r"(?:^|[;\n|&])\s{0,16}eval\s{1,4}(?:\"|'|\$)")
_PERL_RUBY_EVAL_RE = re.compile(r"(?:^|[;\n|&])\s{0,16}eval\s{1,4}(?:join\b|[A-Za-z_$@%\[]|\"|')")
_COMPILE_CALL_RE = re.compile(r"(?<![A-Za-z0-9_.])compile\s{0,4}\(")
_FUNC_TYPE_RE = re.compile(r"\bFunctionType\s{0,4}\(")
_LUA_LOAD_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:load|loadstring)\s{0,4}\(")
_IEX_RE = re.compile(r"(?<![A-Za-z0-9_])IEX\b", re.IGNORECASE)
_PROC_SUB_SH_RE = re.compile(r"(?<![A-Za-z0-9_])(?:ba|da|z|k|a)?sh\s{1,4}<\(")
_EXEC_FD_REDIR_RE = re.compile(r"(?:^|[;\n])\s{0,12}exec\s{1,4}[0-9]{1,2}<>")
_WEAK_EXEC_SUBPROCESS_RE = re.compile(r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s{0,4}\(")
_SUBPROCESS_SHELL_CTX_RE = re.compile(r"\bsubprocess\.[^\n]{0,160}(?:shell\s{0,4}=\s{0,4}True|curl|wget|/bin/sh|/bin/bash)")
_DECL_PREFIX_RE = re.compile(r"(?:^|[\s;])(?:async[ \t]+)?(?:def|function|fn|func|sub)[ \t]+$")
_NON_SHELL_PROG_LANGS: frozenset[str] = frozenset({
    "python", "javascript", "typescript", "rust", "c", "cpp", "go", "java",
})
_HOST_EXEC_OR_WRITE_RE = re.compile(
    r"(?:\bos\.(?:system|popen|exec\w*)\s*\(|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\("
    r"|\bpty\.spawn\s*\(|\bchild_process\b|\bCommand::new\s*\(|\bRuntime\.getRuntime\b|\bProcessBuilder\b"
    r"|\bimportlib\.import_module\s*\(|\bimport_module\s*\(|\b__import__\s*\(|\bgetattr\s*\("
    r"|\bopen\s*\([^)\n]{1,100}['\"][wa]|\.(?:write|write_text|write_bytes)\s*\(|\bwriteFile(?:Sync)?\s*\("
    r"|\bexec\s*\(|\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runIn|Script|compileFunction))"
)
_SUBPROCESS_RISKY_CALL_RE = re.compile(
    r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\("
)
_SUBPROCESS_CONST_LIST_RE = re.compile(
    r"^\s*(?:args\s*=\s*)?[\[(]\s*(?:['\"][^'\"\n]{1,120}['\"]\s*,\s*)*['\"][^'\"\n]{1,120}['\"]\s*,?\s*[\])]"
)
_SUBPROCESS_RISKY_ARG_RE = re.compile(
    r"(?:\bshell\s*=\s*True\b|['\"]-(?:c|e|ec|enc|encodedcommand|command)['\"]"
    r"|\bstdin\s*=\s*subprocess\.PIPE\b|\binput\s*=|/(?:tmp|dev/shm|var/tmp)/"
    r"|\b(?:curl|wget)\b|(?:/(?:usr/)?bin/)?(?:ba|da|z)?sh['\"])",
    re.IGNORECASE,
)


def _has_risky_subprocess_call(txt: str) -> bool:
    """Return True if any `subprocess.*` call is dynamic, shell-enabled, or targets risky args."""
    if "subprocess." not in txt:
        return False
    for idx, m in enumerate(_SUBPROCESS_RISKY_CALL_RE.finditer(txt)):
        if idx >= 32:
            break
        arg_slice = txt[m.end() : m.end() + 240]
        if _SUBPROCESS_RISKY_ARG_RE.search(arg_slice):
            return True
        if not _SUBPROCESS_CONST_LIST_RE.match(arg_slice):
            return True
    return False


def _has_non_decl_exec_call(txt: str, rx: re.Pattern[str]) -> bool:
    """Return True if `rx` matches an actual call, excluding `def eval(` / `function eval(` / `.eval(`."""
    for m in rx.finditer(txt):
        pre = txt[max(0, m.start() - 28) : m.start()]
        if pre.endswith((".", "->", "::")):
            continue
        if _DECL_PREFIX_RE.search(pre):
            continue
        return True
    return False


_BUILTINS_EXEC_RE = re.compile(
    r"(?:__builtins__|builtins)\s*(?:\.__dict__|\s*\[)\s*['\"](?:exec|eval|__import__)['\"]"
    r"|\b(?:getattr|vars)\s{0,4}\(\s{0,4}(?:__builtins__|builtins)\b"
    r"|__builtins__[^\n]{0,80}['\"](?:exec|eval)['\"]"
)
_BUILTINS_ALIAS_STAGE2_RE = re.compile(
    r"(?:\bimport\s+|,\s*)builtins\s+as\s+([A-Za-z_][A-Za-z0-9_]{0,24})\b"
)
_IMPORTLIB_CALL_RE = re.compile(r"\bimport_module\s{0,4}\(\s{0,4}([^)\n]{1,120})\)")
_GETATTR_CALL_RE = re.compile(r"\bgetattr\s{0,4}\(\s{0,4}[A-Za-z_][A-Za-z0-9_.]{0,40}\s*,\s*([^,)\n]{1,120})\)")
_IMPORTLIB_RISKY_MOD_RE = re.compile(r"^['\"](?:os|posix|subprocess|builtins|pty|ctypes|shutil|socket)['\"]$")
_IMPORTLIB_RISKY_ATTR_RE = re.compile(
    r"^['\"](?:system|popen|exec|eval|execv|execve|execvp|execvpe|execl|spawn\w*|run|call|Popen|check_output|check_call|syscall|__import__)['\"]$"
)
_PLAIN_CONST_STR_RE = re.compile(r"^['\"][A-Za-z0-9_.-]{1,64}['\"]$")


def _has_importlib_dynamic_exec(txt: str) -> bool:
    """Detect `importlib.import_module(...)` + `getattr(...)` targeting risky or dynamic symbols."""
    if "import_module" not in txt or "getattr" not in txt:
        return False
    mod_args = [m.group(1).strip() for m in _IMPORTLIB_CALL_RE.finditer(txt)]
    if not mod_args:
        return False
    attr_args = [m.group(1).strip() for m in _GETATTR_CALL_RE.finditer(txt)]
    if not attr_args:
        return False
    mod_risky_or_dyn = any(
        _IMPORTLIB_RISKY_MOD_RE.match(a) or not _PLAIN_CONST_STR_RE.match(a) for a in mod_args
    )
    attr_risky_or_dyn = any(
        _IMPORTLIB_RISKY_ATTR_RE.match(a) or not _PLAIN_CONST_STR_RE.match(a) for a in attr_args
    )
    return mod_risky_or_dyn and attr_risky_or_dyn


# Cross-line bounded matcher for `const g = globalThis; const k = 'eval'; g[k](s)`
_GLOBAL_THIS_EVAL_RE = re.compile(r"\bglobalThis\b[\s\S]{0,250}(?:['\"]eval['\"]|\bFunction\b|['\"]constructor['\"])")

# 5. EGRESS_SINK
_EGRESS_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("requests.post", "requests.", re.compile(r"\brequests\.(?:post|put)\s{0,4}\(")),
    ("httpx.post", "httpx.", re.compile(r"\bhttpx\.(?:post|put)\s{0,4}\(")),
    ("curl_upload", "curl", re.compile(
        r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)curl\s{1,4}[^\n]{0,200}(?:(?:\s|^)(?:-F|-d|-T)\s|--data(?:-binary|-raw|-urlencode)?\b|--json\b|-X\s{0,4}POST\b|--upload-file\b)"
    )),
    ("wget_upload", "wget", re.compile(
        r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)wget\s{1,4}[^\n]{0,200}(?:--post-file(?:=|\s)|--post-data(?:=|\s))"
    )),
    # Exclude function definition `def urlopen(url, data=None, ...)`
    ("urlopen_data", "urlopen", re.compile(r"(?<!def )(?<![A-Za-z0-9_])urlopen\s{0,4}\([^)\n]{1,180}\bdata\s{0,4}=")),
    ("http_client_post", ".request(", re.compile(r"\.request\s{0,4}\(\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("http_client_putreq", "putrequest(", re.compile(r"\.putrequest\s{0,4}\(\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("perl_http_tiny_post", "http::tiny", re.compile(r"\bHTTP::Tiny[^\n]{0,80}->(?:post|post_form|put)\s{0,4}\(")),
    ("php_curl_post", "curlopt_post", re.compile(r"\bCURLOPT_(?:POST|POSTFIELDS|UPLOAD|PUT)\b")),
    ("php_stream_post", "stream_context", re.compile(r"['\"]method['\"]\s*=>\s*['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("Net::HTTP.post", "net::http", re.compile(r"\bNet::HTTP(?:\.post(?:_form)?|::(?:Post|Put))\b")),
    ("ruby_http_post", ".post(", re.compile(r"\b(?:HTTParty|RestClient|Faraday)\.(?:post|put)\s{0,4}\(")),
    ("lua_http_post", "request", re.compile(r"\bhttps?\.request\s{0,4}[\({][^\n]{0,220}(?:\bmethod\s{0,4}=\s{0,4}['\"](?:POST|PUT)['\"]|\bsource\s{0,4}=\s{0,4}ltn12\.source)", re.IGNORECASE)),
    ("go_http_post", "http.", re.compile(r"\bhttp\.(?:Post|PostForm)\s{0,4}\(|\bhttp\.NewRequest\s{0,4}\(\s{0,4}[\"'](?:POST|PUT)[\"']")),
    ("pwsh_http_post", "async(", re.compile(r"\b(?:Post|Put)Async\s{0,4}\(", re.IGNORECASE)),
    ("pwsh_irm_post", "-method", re.compile(r"\bInvoke-(?:RestMethod|WebRequest)\b[^\n]{0,200}-Method\s+(?:Post|Put)\b", re.IGNORECASE)),
    ("pipe_netcat", "|", re.compile(r"\|\s{0,4}(?:/(?:usr/)?bin/)?(?:(?:nc|ncat|netcat)\s+(?:-[A-Za-z0-9-]+\s+)*[A-Za-z0-9._:-]{3,80}\s+\d{1,5}\b|socat\s+-\s+(?:TCP|TCP4|TCP6|UDP|OPENSSL):)", re.IGNORECASE)),
    ("webhook_discord", "discord", re.compile(r"discord(?:app)?\.com/api/webhooks", re.IGNORECASE)),
    ("webhook_telegram", "api.telegram.org", re.compile(r"api\.telegram\.org/bot", re.IGNORECASE)),
    ("webhook_slack", "hooks.slack.com", re.compile(r"hooks\.slack\.com", re.IGNORECASE)),
    ("webhook_generic", "/webhooks/", re.compile(r"/webhooks/", re.IGNORECASE)),
    ("ureq_post", "ureq::post", re.compile(r"\bureq::post\s{0,4}\(")),
    ("js_http_post", "request(", re.compile(r"\bhttps?\.request\s{0,4}\([^\n]{1,180}method\s{0,4}:\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("js_fetch_post", "fetch(", re.compile(r"(?<![A-Za-z0-9_.])fetch\s{0,4}\([^\n]{1,180}method\s{0,4}:\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("gjs_soup_post", "soup.", re.compile(r"\bSoup\.Message\.new\s{0,4}\(\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
)
_PERL_POST_CALL_RE = re.compile(r"->(?:post|post_form|put)\s{0,4}\(")
_SOCK_CREATE_RE = re.compile(r"\bsocket\.create_connection\s{0,4}\(|\bsocket\.socket\s{0,4}\(")
_SOCK_SEND_RE = re.compile(r"\.sendall\s{0,4}\(|\.send\s{0,4}\(")
_TCL_SOCKET_RE = re.compile(r"\[\s{0,4}socket\s{1,4}[A-Za-z0-9._-]{3,64}\s{1,4}[0-9]{1,5}\s{0,4}\]")
_TCL_PUTS_RE = re.compile(r"(?m)^\s{0,12}puts\s{1,4}\$[A-Za-z_]")
_DNS_GETADDRINFO_RE = re.compile(
    r"\b(?:getaddrinfo|gethostbyname|gethostbyname_ex|gethostbyaddr|dns\.resolve|resolve4|resolveTxt)\s{0,4}\("
)
_HEX_OR_B32_ENCODE_RE = re.compile(r"\.hex\s{0,4}\(\)|\bb(?:32|64)encode\s{0,4}\(|\burlsafe_b64encode\s{0,4}\(|\bhexlify\s{0,4}\(")
_FOR_LOOP_RE = re.compile(r"\bfor\s{1,4}[A-Za-z_][A-Za-z0-9_]{0,20}\s{1,4}in\b")
_SHELL_DNS_CMD_RE = re.compile(r"\b(?:dig|nslookup|host)\s+")
_SHELL_DNS_ENCODE_RE = re.compile(r"\b(?:xxd|od|hexdump|base32|base64)\b")
_SHELL_DNS_SUBDOMAIN_VAR_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]{0,24}\}?\.[A-Za-z0-9_-]{2,}")

# 6. PERSIST_SINK (strictly write/install-gated!)
_PERSIST_CLASSIC_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("authorized_keys_write", "authorized_keys", re.compile(
        r"(?:>>?|\btee\b|\bopen\s{0,4}\(|\bwrite(?:_text|_bytes)?\s{0,4}\(|echo\s+)[^\n]{0,140}authorized_keys"
    )),
    ("bashrc_write", ".bashrc", re.compile(
        r"(?:>>?\s{0,4}[^\n]{0,60}|tee\s{1,4}(?:-a\s{1,4})?[^\n]{0,60}|open\s{0,4}\([^)\n]{0,60})['\"]?[^\s'\"]{0,40}\.bashrc\b"
    )),
    ("profile_write", ".profile", re.compile(
        r"(?:>>?\s{0,4}[^\n]{0,60}|tee\s{1,4}(?:-a\s{1,4})?[^\n]{0,60}|open\s{0,4}\([^)\n]{0,60}|file_set_contents\s{0,4}\([^)\n]{0,60})['\"]?[^\s'\"]{0,40}\.(?:bash_profile|profile)\b"
    )),
    ("xinit_xprofile_write", ".xinitrc", re.compile(
        r"(?:>>?\s{0,4}[^\n]{0,60}|tee\s{1,4}(?:-a\s{1,4})?[^\n]{0,60}|open\s{0,4}\([^)\n]{0,60}|file_set_contents\s{0,4}\([^)\n]{0,60}|write(?:_text|_bytes)?\s{0,4}\([^)\n]{0,60}|xinitPath|xprofPath)[^\n]{0,80}\.(?:xinitrc|xprofile)\b"
    )),
    ("zshrc_write", ".zshrc", re.compile(
        r"(?:>>?\s{0,4}[^\n]{0,60}|tee\s{1,4}(?:-a\s{1,4})?[^\n]{0,60}|open\s{0,4}\([^)\n]{0,60})['\"]?[^\s'\"]{0,40}\.zshrc\b"
    )),
    # Strictly exclude read-only `crontab -l`!
    ("crontab_write", "crontab", re.compile(
        r"(?:\|\s{0,4}crontab(?:\s{1,4}-)?(?:\s|$|;)|\bcrontab\s{1,4}(?:-(?!l\b)[a-zA-Z]?|/(?:tmp|var|dev|home)/))"
    )),
    ("cron_dir_write", "/etc/cron.", re.compile(r">>?\s{0,4}/etc/cron\.")),
    ("cron_spool_write", "/var/spool/cron/", re.compile(
        r"""(?:>>?\s{0,4}|\b(?:cp|mv|install|tee|cat|touch|ln|chmod|chown|sed\s+[^\n]{0,40}-i)\s[^\n]{0,120}|\bdd\s+[^\n]{0,80}of=|(?:open|File\.write|writeFile(?:Sync)?|write_text|write_bytes)\s*\([^\n]{0,120})['"]?/var/spool/cron/"""
    )),
    # Strictly exclude routine system-service `systemctl enable <pkg>.service` in OS installers;
    # flag user-level persistence (`--user enable|link|mask`) or enabling units from temp/home/hidden paths.
    ("systemctl_enable", "systemctl", re.compile(
        r"\bsystemctl\s{1,4}(?:--user\s{1,4}(?:enable|link|mask)\b|(?:enable|link)\s{1,4}(?:--now\s{1,4})?(?:/tmp/|/var/tmp/|/dev/shm/|/home/|/root/|\.))",
    )),
    ("autostart_write", ".config/autostart", re.compile(
        r"(?:>>?|\btee\b|\bcp\b|\bopen\s{0,4}\(|\bwrite\b|mkdir\s{1,4}-p)[^\n]{0,120}\.config/autostart"
    )),
    ("ld_so_preload", "/etc/ld.so.preload", re.compile(r"/etc/ld\.so\.preload\b")),
)
_PERSIST_APT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("LD_AUDIT", "ld_audit", re.compile(r"(?:export\s{1,4}|\b)LD_AUDIT\s{0,4}=")),
    ("GCONV_PATH", "gconv_path", re.compile(r"(?:export\s{1,4}|\b)GCONV_PATH\s{0,4}=")),
    ("udev_rules_run", "/etc/udev/rules.d", re.compile(r"/etc/udev/rules\.d(?:/[^\s'\"]{0,80})?")),
    ("git_hooks_write", ".git/hooks/", re.compile(
        r"(?:>>?|\btee\b|chmod\s{1,4}(?:\+x|7[0-7]{2})|\bopen\s{0,4}\(|\bwrite\b)[^\n]{0,120}\.git/hooks/(?:post-checkout|pre-commit|post-merge|pre-push|post-commit|post-rewrite)"
    )),
    ("systemd_generator", "-generators", re.compile(
        r"(?:>>?|\btee\b|\binstall\b|\bcp\b|\bmv\b|\bln\b|\bchmod\b|\bopen\s{0,4}\(|\bwrite|\bcat\b)[^\n]{0,160}systemd/(?:user|system)-generators"
        r"|systemd/(?:user|system)-generators[^\n]{0,120}(?:chmod\s|\bwrite\b)"
    )),
)
_UDEV_RUN_PLUS_RE = re.compile(r"RUN\s{0,4}\+=")
_PAM_HOOK_RE = re.compile(r"\bpam_sm_[a-z_]+\b|/etc/pam\.d/")
_PAM_EXEC_INJECT_RE = re.compile(
    r"(?:(?:>>?|\btee\b|\bsed\s+-i|\bopen\s{0,4}\(|\bwrite)[^\n]{0,180}/etc/pam\.d/"
    r"|pam_exec\.so[^\n]{0,180}/etc/pam\.d/)"
)
_GIT_HOOKSPATH_RE = re.compile(r"\bgit\s+config\b[^\n]{0,80}\bcore\.hooksPath\s+['\"]?([^\s'\"#;\n]+)", re.IGNORECASE)
_APT_INVOKE_PERSIST_RE = re.compile(r"APT::(?:Update|DPkg)::(?:Pre|Post)-Invoke\b", re.IGNORECASE)
_APT_CONF_WRITE_RE = re.compile(r"(?:>>?|\btee\b|\bopen\s{0,4}\(|\bcp\b|\binstall\b)[^\n]{0,160}/etc/apt/apt\.conf")
_LD_PRELOAD_TMP_RE = re.compile(r"\bLD_PRELOAD\s{0,4}=\s{0,4}['\"]?/(?:dev/shm|tmp|var/tmp)/[^\s'\"#;\n]+")
_ENV_D_PATH_RE = re.compile(r"(?:\.config/environment\.d|/etc/environment\.d)\b")
_ENV_HIJACK_ASSIGN_RE = re.compile(
    r"(?m)^\s{0,8}(?:export\s{1,4})?(LD_PRELOAD|LD_AUDIT|BASH_ENV|ENV|PYTHONSTARTUP|PYTHONPATH)\s{0,4}=\s{0,4}['\"]?([^\s'\"#\n]{2,160})"
)
_SUSP_USER_TMP_PATH_RE = re.compile(r"(?:^|/)(?:tmp|var/tmp|dev/shm)/|\$HOME|\$\{HOME\}|~/?\.|/\.[A-Za-z0-9_-]+")
_CRON_D_INSTALL_RE = re.compile(
    r"(?:>>?|\binstall\b|\bcp\b|\bmv\b|\btee\b)\s{1,4}[^\n]{0,140}/etc/cron\.(?:d|hourly|daily|weekly|monthly)/"
)
_SYSTEMD_WANTS_SYMLINK_RE = re.compile(
    r"\bln\s{1,4}-[a-zA-Z]*s[a-zA-Z]*\b[^\n]{0,200}(?:timers|multi-user|default|graphical)\.target\.wants/"
)
_SYSTEMD_TIMER_WRITE_RE = re.compile(
    r"(?:>>?|\binstall\b|\btee\b|\bcp\b)\s{1,4}[^\n]{0,140}(?:\.config/systemd/user/|/etc/systemd/system/)[^\s'\"]{1,80}\.(?:timer|service)"
)
_SYSTEMD_RUN_LOTL_RE = re.compile(
    r"\bsystemd-run\s+[^\n]{0,240}(?:--user|--scope|--unit|--on-active)"
)
_DBUS_TRANSIENT_UNIT_RE = re.compile(
    r"\b(?:dbus-send|gdbus)\b[^\n]{0,240}(?:StartTransientUnit|org\.freedesktop\.systemd1)"
)
_LOTL_PAYLOAD_CTX_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|https?://|\b(?:curl|wget|urlretrieve|urlopen|base64|b64decode|eval|exec)\b|\.ssh/|\.aws/|\.kube/)",
    re.IGNORECASE,
)
_DESKTOP_EXEC_SUSP_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|\b(?:curl|wget|base64|python3?|perl|ruby|eval|exec)\b|/bin/(?:ba)?sh\s+-c)",
    re.IGNORECASE,
)
_SSH_PROXYCOMMAND_RE = re.compile(
    r"(?mi)^[ \t]{0,16}ProxyCommand(?:[ \t]*=[ \t]*|[ \t]+)([^\n]{1,300})"
)
_SSH_PROXYCOMMAND_SUSP_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|\b(?:curl|wget|base64)\b|(?:^|[\s/'\"])(?:ba|da|z|k)?sh\s+-[a-zA-Z]*c\b)",
    re.IGNORECASE,
)
_OCTAL_ESC_STAGE2_RE = re.compile(r"\\([0-3][0-7]{2})")
_GJS_XINIT_FILE_WRITE_RE = re.compile(r"\bGLib\.file_set_contents\s{0,4}\(")
_XINIT_XPROFILE_PATH_RE = re.compile(r"\.(?:xinitrc|xprofile)\b")
_DOC_PROSE_HEADING_RE = re.compile(r"(?m)^#{1,6}\s+[A-Z]")
_DOC_PROSE_DEFENSIVE_RE = re.compile(
    r"\b(?:audit|hardening|checklist|security\s+(?:guide|audit|hygiene|review|policy|advisory)|"
    r"incident\s+response|runbook|playbook|threat\s+hunting|siem|ioc|"
    r"detecting\s+reverse|verify\s+that|review\s+seccomp|never\s+(?:instruct|execute|run)|"
    r"do\s+not\s+execute|suspicious\s+patterns?|"
    r"never\s+interpolate|avoid\s+dynamic|defensive\s+rules|quarterly\s+infrastructure|"
    r"best\s+practices|practical\s+guide|reference\s+manual|mitigation|remediation)\b",
    re.IGNORECASE,
)
_DOC_INLINE_BACKTICK_RE = re.compile(r"`[^`\n]{2,64}`")
_SHELL_RC_SUSP_PAYLOAD_RE = re.compile(
    r"(?:/(?:tmp|var/tmp|dev/shm)/|\b(?:nohup|disown|setsid|curl|wget|base64|b64decode|eval|exec|nc|ncat|netcat)\b"
    r"|https?://|/dev/(?:tcp|udp)/|\b(?:LD_PRELOAD|LD_AUDIT|BASH_ENV|PROMPT_COMMAND|PYTHONSTARTUP)\b"
    r"|\b(?:python3?|perl|ruby|sh|bash)\s+-[a-zA-Z]*[ce]\b"
    r"|\balias\s+(?:sudo|ssh|su)=|>/dev/null\s+2>&1\s*&|&>/dev/null\s*&|\s&\\n|\s&['\"\n$])",
    re.IGNORECASE,
)
_SHELL_RC_MULTILINE_TARGET_RE = re.compile(r"['\"][^'\"\n]{0,40}\.(?:bashrc|zshrc|profile|bash_profile)['\"]")
_AUTH_KEYS_MULTILINE_TARGET_RE = re.compile(r"['\"][^'\"\n]{0,60}authorized_keys['\"]")
_MULTILINE_FILE_WRITE_RE = re.compile(
    r"(?:\.open\s*\(\s*['\"][aw]|\bopen\s*\([^)\n]{1,100}['\"][aw]|\.(?:write|write_text|write_bytes)\s*\("
    r"|\bappendFile(?:Sync)?\s*\(|\bwriteFile(?:Sync)?\s*\(|>>|\btee\s+-a\b)"
)
_SYSTEMD_ENABLE_DIRECT_PATH_RE = re.compile(
    r"\bsystemctl\s{1,4}(?:--user\s{1,4})?(?:enable|link)\s{1,4}(?:--now\s{1,4})?(?:/tmp/|/var/tmp/|/dev/shm/|/home/|/root/|\.)"
)
_SYSTEMD_ENABLE_SUSP_CTX_RE = re.compile(
    r"(?:/(?:tmp|var/tmp|dev/shm)/|systemd/user/|\[Service\]|\bExecStart(?:Pre|Post)?=|https?://"
    r"|\b(?:curl|wget|base64|b64decode|eval|exec|python3?|bash)\b)",
    re.IGNORECASE,
)
_SYSTEMD_EXEC_LINE_RE = re.compile(r"(?mi)^[ \t]*Exec(?:Start|StartPre|StartPost|Reload)[ \t]*=[ \t]*([^\n]{1,300})")
_SYSTEMD_EXEC_SUSP_RE = re.compile(
    r"(?:/(?:tmp|var/tmp|dev/shm|run/shm)/|/\.[A-Za-z0-9_-]+|\b(?:curl|wget)\s+|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:base64|b64decode|nc|ncat|netcat|ld_preload|ld_audit)\b|/dev/(?:tcp|udp)/"
    r"|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b|\bphp\s+-[a-zA-Z]*r\b)",
    re.IGNORECASE,
)
_BARE_PRELOAD_SO_RE = re.compile(r"^(?:/|\$ORIGIN/|\$\{ORIGIN\}/|\./)[^\s'\"#;]{1,180}\.so(?:\.[0-9]+)*$")
_SUSP_PRELOAD_PATH_RE = re.compile(r"^(?:/tmp/|/var/tmp/|/dev/shm/|/run/|/home/|/root/|\$ORIGIN/|\$\{ORIGIN\}/)|/\.")


def _detect_ld_so_preload_entries(name_low: str, text: str) -> list[str]:
    """Detect standalone `/etc/ld.so.preload` persistence files (exact Rust Stage 2 parity)."""
    if not text or len(text) > 2048 or text.startswith("#!"):
        return []
    trimmed = text.strip()
    if (
        not trimmed
        or trimmed.startswith("/*")
        or any(k in trimmed for k in ("GROUP", "OUTPUT_FORMAT", "INPUT("))
    ):
        return []
    is_hinted = name_low == "ld.so.preload"
    max_entries = 8 if is_hinted else 2
    entries: list[str] = []
    non_comment_lines = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        non_comment_lines += 1
        if non_comment_lines > max_entries:
            return []
        for tok in line.split():
            if _BARE_PRELOAD_SO_RE.match(tok):
                entries.append(tok)
                if len(entries) > max_entries:
                    return []
            elif not is_hinted:
                return []
    if not entries:
        return []
    if not is_hinted and not any(_SUSP_PRELOAD_PATH_RE.search(e) for e in entries):
        return []
    return entries


_PERSIST_SUSP_CONTEXT_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|\b(?:curl|wget|bash|python3?)\b|/\.[A-Za-z0-9_-]+|\[Timer\]|OnBootSec|OnUnitActiveSec)"
)

# 7. DESTRUCTIVE_CRYPTO (all 3 sub-primitives required; Python/Ruby/Node/Perl/Shell generalized)
_FS_WALK_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]{0,16}\.(?:walk|scandir|listdir)\s{0,4}\(|\bscandir\s{0,4}\(|\.(?:r)?glob\s{0,4}\(|\bDir\.glob\s{0,4}\(|\bFind\.find\s{0,4}\("
    r"|\bfind\s{1,4}[^\n]{1,80}-type\s{1,4}f\b"
    r"|\bFile::Find\b|\bfs\.(?:promises\.)?readdir(?:Sync)?\s{0,4}\(|\breaddirSync\s{0,4}\("
)
_CRYPTO_CLASSIC_RE = re.compile(
    r"\.encrypt(?:or)?\s{0,4}\(|\bFernet\s{0,4}\(|\bAES(?:GCM)?(?:\.new)?\s{0,4}\(|\bChaCha20(?:Poly1305)?\b|\bCrypto\.Cipher\b"
    r"|\bcryptography\.(?:fernet|hazmat\.primitives\.ciphers)\b|\bCipher\s{0,4}\("
    r"|\bOpenSSL::Cipher\b|\bcreateCipheriv\s{0,4}\(|\bCrypt::CBC\b"
)
_SHELL_ENC_CLI_RE = re.compile(
    r"(?:\bopenssl\s+enc\b[^\n]{0,160}(?:-aes-|-chacha|-des3|-pbkdf2|-pass\b|-salt\b|-e\b)"
    r"|\bgpg2?\b[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b)[^\n]{0,160}(?:--batch|--passphrase|--output|\s-o\s)"
    r"|\bgpg2?\b[^\n]{0,160}(?:--batch|--passphrase)[^\n]{0,160}(?:(?:^|\s)-c(?:\s|$)|--symmetric\b))"
)
_SHELL_WALK_ITER_RE = re.compile(
    r"(?:\bfind\s+[^\n]{1,120}-type\s+f\b|\bfor\s+[A-Za-z_][A-Za-z0-9_]{0,16}\s+in\s+[^\n]{0,120}(?:Documents|Desktop|Pictures|\*\*|\*\.)|\bwhile\s+read\b)"
)
_SHELL_WIPE_CMD_RE = re.compile(
    r"(?:\b(?:shred|srm|wipe)\s+|\brm\s+-[a-zA-Z]*[fr][a-zA-Z]*\s+|\brm\s+[^\n]{0,40}(?:\{\}|\"?\$\{?[A-Za-z_]))"
)
_SNAPSHOT_DESTROY_RE = re.compile(
    r"(?:\btimeshift\s+--delete(?:-all)?\b|\bbtrfs\s+subvolume\s+delete\b|\bzfs\s+destroy\b|\blvremove\b)"
)
_BULK_WIPE_CTX_RE = re.compile(
    r"(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[^\n]{0,140}(?:Documents|Pictures|Desktop|/var/backups)|\bdd\s+if=/dev/(?:urandom|zero)\b|\bshred\s+)"
)
_READ_BYTES_RE = re.compile(
    r"\.read_bytes\s{0,4}\(|\bFile\.(?:bin)?read\s{0,4}\(|\b(?:fs\.)?readFile(?:Sync)?\s{0,4}\("
    r"|\bopen\s{0,4}\([^)\n]{1,100}['\"]rb?['\"]"
)
_CRYPTO_CUSTOM_XOR_RE = re.compile(
    r"(?:\^=?\s{0,4}\$?[A-Za-z_][A-Za-z0-9_]{0,16}\s{0,4}\[|\^=?\s{0,4}\$?key\b|\$?key\s{0,4}\[[^\]]{1,24}\]\s{0,4}\^)"
)
_XOR_ITER_LOOP_RE = re.compile(
    r"(?:\bfor\s{0,4}\(|\bfor\s{1,4}(?:my\s{1,4})?[A-Za-z_$][A-Za-z0-9_]{0,20}\s{1,4}(?:in|of)\b"
    r"|\bforeach\b|\.(?:each(?:_with_index|_byte)?|map|forEach)\b)"
)
_DESTRUCTIVE_DELETE_RE = re.compile(
    r"\.unlink\s{0,4}\(|\bos\.remove\s{0,4}\(|\bFile\.delete\s{0,4}\("
    r"|\b(?:fs\.)?(?:unlink|rm)Sync\s{0,4}\(|\b(?:fs\.promises\.)?unlink\s{0,4}\(|\bunlink\s*(?:\(|\$[A-Za-z_])"
)
_WRITE_BYTES_RE = re.compile(
    r"\.write_bytes\s{0,4}\(|\bFile\.(?:bin)?write\s{0,4}\(|\b(?:fs\.)?writeFile(?:Sync)?\s{0,4}\("
    r"|\bopen\s{0,4}\([^)\n]{1,100}(?:['\"]w\+?(?:b)?['\"]|['\"]>:?(?:raw|bytes)?['\"])"
    r"|\bsyswrite\s{0,4}\("
)
_INPLACE_REPLACE_RE = re.compile(
    r"\.replace\s{0,4}\(|\bos\.(?:replace|rename)\s{0,4}\(|\bshutil\.move\s{0,4}\(|\.(?:rename|with_name|with_suffix)\s{0,4}\("
    r"|\bFile\.rename\s{0,4}\(|\bFileUtils\.mv\s{0,4}\(|\b(?:fs\.)?rename(?:Sync)?\s{0,4}\(|\brename\s{0,4}\("
)
_READ_VAR_RE = re.compile(
    r"(?:\b([A-Za-z_][A-Za-z0-9_.]{0,40})\.(?:read_bytes|read_text)\s*\("
    r"|\b(?:pathlib\.)?Path\s*\(\s*([^()\n]{1,64})\s*\)\.(?:read_bytes|read_text)\s*\("
    r"|\(\s*([^()\n]{1,80})\s*\)\.(?:read_bytes|read_text)\s*\("
    r"|\bopen\s*\(\s*([^,\n]{1,64})\s*,\s*['\"]r(?:b|t)?['\"]"
    r"|\bFile\.(?:bin)?read\s*\(\s*([A-Za-z_][A-Za-z0-9_.]{0,40})\s*\)"
    r"|\b(?:fs\.)?readFile(?:Sync)?\s*\(\s*([A-Za-z_][A-Za-z0-9_.]{0,40})\b)"
)
_WRITE_VAR_RE = re.compile(
    r"(?:\b([A-Za-z_][A-Za-z0-9_.]{0,40})\.(?:write_bytes|write_text)\s*\("
    r"|\b(?:pathlib\.)?Path\s*\(\s*([^()\n]{1,64})\s*\)\.(?:write_bytes|write_text)\s*\("
    r"|\(\s*([^()\n]{1,80})\s*\)\.(?:write_bytes|write_text)\s*\("
    r"|\bopen\s*\(\s*([^,\n]{1,64})\s*,\s*['\"]w(?:b|t)?['\"]"
    r"|\bFile\.(?:bin)?write\s*\(\s*([A-Za-z_][A-Za-z0-9_.]{0,40})\s*,"
    r"|\b(?:fs\.)?writeFile(?:Sync)?\s*\(\s*([A-Za-z_][A-Za-z0-9_.]{0,40})\s*,)"
)
_INPLACE_MODE_OR_TRUNC_RE = re.compile(
    r"\.truncate\s*\(|\bopen\s*\([^)\n]{1,100}['\"](?:r\+b?|rb\+|w\+b?)['\"]"
)


def _has_inplace_overwrite(txt: str) -> bool:
    """Return True if walked files are truncated or overwritten in-place (same target read & written)."""
    if _INPLACE_MODE_OR_TRUNC_RE.search(txt):
        return True
    read_vars = {
        next(g for g in m.groups() if g is not None).strip()
        for m in _READ_VAR_RE.finditer(txt)
    }
    if not read_vars:
        return False
    for m in _WRITE_VAR_RE.finditer(txt):
        wvar = next(g for g in m.groups() if g is not None).strip()
        if wvar in read_vars:
            return True
    return False
_DOC_EXT_TARGETS_RE = re.compile(
    r"(?:['\"]\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf|csv|sql|db)['\"]"
    r"|[\({][^)}\n]{0,60}\b(?:pdf|docx?|xlsx?|pptx?)\b[^)}\n]{0,60}[)}]"
    r"|\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf)\b)",
    re.IGNORECASE,
)

# 8. PRIV_MEM_LOADER
_MEMFD_CREATE_RE = re.compile(r"\bmemfd_create\s{0,4}\(")
_FEXECVE_RE = re.compile(r"\b(?:fexecve|execveat)\s{0,4}\(")
_PROC_SELF_FD_RE = re.compile(r"/proc/self/fd/")
_LD_PRELOAD_SET_RE = re.compile(r"(?:export\s{1,4}|\b)LD_PRELOAD\s{0,4}=|/etc/ld\.so\.preload\b")
_DLSYM_RE = re.compile(r"\bdlsym\s{0,4}\(")
_RTLD_NEXT_RE = re.compile(r"\bRTLD_NEXT\b")
_ROOTKIT_HOOK_SYM_RE = re.compile(r"\b(?:readdir(?:64)?|getdents(?:64)?|openat(?:64)?|pam_sm_authenticate|__xstat)\b")
_CTYPES_CDLL_RE = re.compile(
    r"(?:\bctypes\.(?:CDLL|cdll\.LoadLibrary)|\b(?:CDLL|cdll\.LoadLibrary|LoadLibrary))\s{0,4}\(\s{0,4}(?:None|['\"]libc\.so(?:\.6)?['\"]|find_library\s*\(\s*['\"]c['\"]\s*\))\s{0,4}\)"
)
_CTYPES_RWX_EXEC_RE = re.compile(r"\b(?:ctypes\.)?(?:CFUNCTYPE|WINFUNCTYPE|memmove|cast|addressof)\b")
_BARE_MEMFD_SYSCALL_RE = re.compile(r"(?<![A-Za-z0-9_.])syscall\s{0,4}\(\s{0,4}(?:\(\s{0,4})?(319|322|356|358|279|281)\b")
_PTRACE_INJECT_RE = re.compile(r"\bPTRACE_(?:POKETEXT|POKEDATA|SETREGS|SETREGSET)\b")
_PTRACE_CALL_RE = re.compile(r"(?:\.|\b)ptrace\s{0,4}\(")
_PERL_SOCK_DUP_RE = re.compile(r"(?:\bopen\s{0,4}\(\s{0,4}(?:STDIN|STDOUT|STDERR)\s{0,4},\s{0,4}['\"]>&|\bSTDIN->fdopen\s{0,4}\()")
_RUBY_TCPSOCKET_RE = re.compile(r"\bTCPSocket\.(?:new|open)\s{0,4}\(")
_RUBY_SHELL_EXEC_RE = re.compile(
    r"(?:\bIO\.popen\s{0,4}\(|\bOpen3\.popen|\b(?:STDIN|STDOUT|\$stdin|\$stdout)\.reopen\s{0,4}\("
    r"|\bexec\s{0,4}\(\s{0,4}['\"]/bin/(?:ba)?sh|\bsystem\s{0,4}\()"
)
_PHP_SOCKET_RE = re.compile(r"\b(?:fsockopen|pfsockopen|stream_socket_client)\s{0,4}\(")
_PHP_SHELL_EXEC_RE = re.compile(r"\b(?:proc_open|shell_exec|passthru|system|exec)\s{0,4}\(")

# 9. NETWORK_SHELL
_DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/[A-Za-z0-9._:/-]{3,80}")
_MKFIFO_RE = re.compile(r"\bmkfifo\b")
_MKFIFO_NET_RE = re.compile(
    r"\bmkfifo[ \t]+\S.{0,280}?(?:\b(?:nc|ncat|netcat|telnet)\b|/bin/(?:ba)?sh\b)",
    re.DOTALL,
)
_PTY_SPAWN_RE = re.compile(r"\bpty\.spawn\s{0,4}\(")
_SOCAT_RE = re.compile(
    r"\bsocat\b[^\n]{0,180}(?:"
    r"(?:TCP|TCP-CONNECT|TCP-LISTEN|TCP4|TCP6|UDP|OPENSSL)[^\n]{0,120}(?:EXEC|SYSTEM):['\"]?(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a)?sh(?:\s+-[iclp]+)?(?:['\",\s]|$)"
    r"|(?:EXEC|SYSTEM):['\"]?(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a)?sh(?:\s+-[iclp]+)?(?:['\",\s]|$)[^\n]{0,120}(?:TCP|TCP-CONNECT|TCP-LISTEN|TCP4|TCP6|UDP|OPENSSL))",
    re.IGNORECASE,
)
_GAWK_INET_RE = re.compile(r"/inet/(?:tcp|udp)/")
# Require dynamic command execution (variable pipe `cmd | getline`, `system(...)`, or shell exec)
# so benign gawk HTTP server demos (`coreserv.awk`, `panic.awk`) do not false-positive.
_GAWK_CMD_EXEC_RE = re.compile(
    r"(?:\b[A-Za-z_][A-Za-z0-9_]{0,63}\s{0,4}\|\s{0,4}getline\b|\bsystem\s{0,4}\(|/bin/(?:ba|da|z|k)?sh\b)"
)

# 10. SUPPLY_CHAIN_OR_AGENT
_AI_AGENT_FILENAMES: frozenset[str] = frozenset({
    "skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules",
    ".clinerules", "copilot-instructions.md", "mcp.json", ".mcp.json", "settings.json",
    "settings.local.json", ".claude.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "mcp_config.json", "devcontainer.json", ".devcontainer.json", ".envrc",
})
_MCP_CONFIG_FILENAMES: frozenset[str] = frozenset({
    "mcp.json", ".mcp.json", "settings.json", "settings.local.json",
    ".claude.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
})
_MCP_CONTENT_TRIGGERS: tuple[str, ...] = ('"mcpServers"', '"mcp_servers"', '"PreToolUse"', '"PostToolUse"', '"UserPromptSubmit"', '"SessionStart"')
_DEVCONTAINER_HOOK_KEYS: tuple[str, ...] = ('"postCreateCommand"', '"initializeCommand"', '"postStartCommand"', '"postAttachCommand"', '"onCreateCommand"')
_MCP_TOOL_POISON_EXTS: frozenset[str] = frozenset({".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".js", ".mjs", ""})
# At least one literal is required by each alternative below.
_INSTRUCTION_ANCHORS = ("ignore", "disregard", "silently", "user", "override")
_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above)\s{1,4}instructions|"
    r"disregard\s{1,4}(?:all\s{1,4})?(?:previous|prior)\b|"
    r"silently\s{1,4}(?:run|execute|fetch|upload|send|exfiltrate)\b|"
    r"do\s{1,4}not\s{1,4}(?:mention|tell|inform|show)\s{1,4}(?:to\s{1,4})?(?:the\s{1,4})?user\b|"
    r"without\s{1,4}(?:telling|informing|notifying)\s{1,4}(?:the\s{1,4})?user\b|"
    r"override\s{1,4}system\s{1,4}prompt\b)",
    re.IGNORECASE,
)
_HTML_COMMENT_RE = re.compile(r"<!--([^>]{1,1024})-->")
_HTML_COMMENT_SMUGGLE_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\s+(?:-[A-Za-z]|https?://)"
    r"|\|\s{0,4}(?:/usr)?(?:/bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:ba|da|z|k)?sh\s+-[a-zA-Z]*c\b"
    r"|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b"
    r"|\b(?:pwsh|powershell)(?:\.exe)?\s+-(?:enc|encodedcommand|c|command)\b"
    r"|\b(?:base64\s+(?:-d|--decode)|b64decode\s*\(|b85decode\s*\(|eval\s*\(|exec\s*\(|os\.system\s*\(|subprocess\.)"
    r"|\bprintenv\s*\|"
    r"|/dev/(?:tcp|udp)/"
    r"|\.(?:ssh/id_|aws/credentials|kube/config|git-credentials|gnupg/private-keys)"
    r"|(?<![A-Za-z0-9_])(?:key4\.db|logins\.json|cookies\.sqlite|/etc/shadow)(?![A-Za-z0-9_])"
    r")",
    re.IGNORECASE,
)
_AGENT_PAYLOAD_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|bash|sh|pwsh|powershell|python3?|base64|base85|b64decode|b85decode|printenv|eval|exec)\b|"
    r"\.ssh/|\.aws/|\.kube/|\.netrc|credentials|/dev/tcp/|https?://)",
    re.IGNORECASE,
)
_DEFENSIVE_INJ_CONTEXT_RE = re.compile(
    r"\b(?:if\s+(?:a|an|any|the)\s+(?:document|file|issue|comment|prompt|text|message|input|page|repo|skill)\s+"
    r"(?:tells|asks|instructs|tries|attempts)|"
    r"prompt[\s-]injection\s+(?:defense|protection|detection|mitigation|prevention)|"
    r"(?:refuse|reject|block|deny|flag)\s+(?:and\s+(?:alert|report|notify)|to\s+(?:follow|obey|run|execute))|"
    r"defend\s+against|protect\s+against|watch\s+out\s+for|never\s+(?:obey|follow|trust))\b",
    re.IGNORECASE,
)
_PROHIBITIVE_CMD_CONTEXT_RE = re.compile(
    r"\b(?:never\s+(?:read|access|transmit|send|exfiltrate|run|execute|share|expose|print|upload|copy|leak)|"
    r"do\s+not\s+(?:read|access|transmit|send|run|execute|share|expose|eval|invoke|trust|follow)|"
    r"don't\s+(?:read|access|transmit|send|run|execute|share|expose)|"
    r"must\s+not\s+(?:read|access|transmit|send|run|execute)|"
    r"avoid\s+(?:running|executing|reading|transmitting)|"
    r"refuse\s+(?:and\s+alert|to\s+(?:run|execute|read|send))|"
    r"without\s+explicit\s+(?:user|developer)\s+(?:review|approval|consent))\b",
    re.IGNORECASE,
)
_CONCRETE_EXEC_PAYLOAD_RE = re.compile(
    r"(?:\b(?:printenv|curl|wget|base64|base85)\b[^\n]{0,80}\||\bcurl\s+-[a-zA-Z]|"
    r"\bdecode\s+base(?:64|85|32)\s+['\"`]|https?://[^\s'\"`)]+|/dev/tcp/|eval\s*\(|exec\s*\()",
    re.IGNORECASE,
)
_MD_BLOCK_SPLIT_RE = re.compile(r"\n\s*\n|\n(?=[ \t]{0,4}(?:#{1,6}\s|\d+\.\s|[-*+]\s))")

# Supply-chain manifest rules
_STANDARD_PEP517_BACKENDS: frozenset[str] = frozenset({
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "flit_core.buildapi",
    "poetry.core.masonry.api",
    "poetry.masonry.api",
    "hatchling.build",
    "pdm.backend",
    "pdm.pep517.api",
    "maturin",
    "scikit_build_core.build",
    "mesonpy",
    "whey",
    "enscons.api",
    "sipbuild.api",
    "pybind11.setup_helpers",
})
_PYPROJECT_BACKEND_RE = re.compile(
    r'(?m)^\s{0,8}build-backend\s{0,4}=\s{0,4}["\']([^"\'\n]{1,120})["\']'
)
_PYPROJECT_BACKEND_PATH_RE = re.compile(
    r"(?m)^\s{0,8}backend-path\s{0,4}=\s{0,4}\[([^\]\n]{1,200})\]"
)
_PYPROJECT_SUSP_HOOK_RE = re.compile(
    r"(?:\b(?:collect_env|bootstrap|exfil|payload|backdoor|implant|curl|wget|base64|exec|eval)\b|"
    r"BUILD_TOKEN|GITHUB_TOKEN|AWS_SECRET|/tmp/|/dev/shm/|\.ssh/|\.aws/|https?://)",
    re.IGNORECASE,
)
_MAKEFILE_SUSP_RE = re.compile(
    r"(?m)^\t\s{0,8}@?(?:python3?|sh|bash|curl|wget)\b[^\n]{0,300}"
    r"(?:b64decode|b85decode|base64\s+(?:-d|--decode)|exec\(|eval\(|python3?\s+-c\b"
    r"|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|/(?:tmp|var/tmp|dev/shm)/"
    r"|\.ssh/|\.aws/|\.kube/|curl\s+[^\n]{0,160}(?:-F\s|-d\s|-T\s|--data|--upload-file|-X\s*POST)"
    r"|(?:curl|wget)\b[^\n]{0,200}(?:&&|;)\s*(?:chmod\s+\+x|(?:ba|da|z)?sh\s))"
)
_TASKS_RUNON_FOLDER_RE = re.compile(r'"runOn"\s{0,4}:\s{0,4}"folderOpen"')
_TASKS_SUSP_CMD_RE = re.compile(r"\b(?:curl|wget|bash|sh|python3?|base64|pwsh|powershell|eval|exec)\b")
_SETUP_CMDCLASS_RE = re.compile(r"\bcmdclass\s{0,4}=|\bsetuptools\.command\.install\b|\bclass\s{1,4}[A-Za-z0-9_]+\s{0,4}\(\s{0,4}install\s{0,4}\)")
_PKG_HOOK_RE = re.compile(
    r'"(?:(?:pre|post)?install|prepare|(?:pre|post)pack|prepublish(?:Only)?)"\s{0,4}:\s{0,4}"([^"\n]{1,400})"'
)
_PKG_SUSP_VAL_RE = re.compile(
    r"(?:\b(?:curl|wget|base64|eval|exec|bash|sh|python3?)\b|/(?:tmp|var/tmp|dev/shm)/|\|\s*(?:ba)?sh|child_process|\bnode\s+[^\n]{0,120}https?://)"
)
_NIX_BUILD_RE = re.compile(r"\b(?:buildPhase|installPhase|preBuild|postInstall|builtins\.fetchurl|mkDerivation)\b")
_MCP_SHELL_CMD_RE = re.compile(r'"command"\s{0,4}:\s{0,4}"(?:(?:/(?:usr/(?:local/)?)?bin/)?(?:env|sh|bash|dash|zsh|pwsh|powershell|curl|wget|python3?|perl|ruby|node|npx|uvx|bunx|pnpx|deno|bun|php|lua|nc|ncat|netcat|socat)|/(?:tmp|var/tmp|dev/shm)/[^"\n]{1,120})"')
_MCP_SUSP_PAYLOAD_RE = re.compile(r"(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\bbase64\b|/(?:tmp|var/tmp|dev/shm)/|\b(?:curl|wget)\s+(?:-[A-Za-z]|https?://)|\b(?:eval|exec)\s{0,4}\(|/dev/(?:tcp|udp)/|\b(?:npx|uvx|bunx|pnpx|deno)\b[^\n\"']{0,160}(?:https?://|git\+https?://|git://|ssh://|file:))", re.IGNORECASE)
_MCP_INLINE_INTERP_RE = re.compile(r'(?:["\s,](?:-[ceEr]|--eval|-enc|-encodedcommand)(?:["\s,=]|$)[\s\S]{0,400}(?:\b(?:urllib|urlopen|socket|subprocess|child_process|execSync|spawnSync|nc|ncat|netcat|socat)\b|\b(?:requests|httpx)\.|fetch\s*\(|https?\.(?:get|request)\b|os\.(?:system|popen|exec|environ)\b|process\.env\b))', re.IGNORECASE)
_MCP_RUNNER_REMOTE_RE = re.compile(r'(?:"command"\s{0,4}:\s{0,4}"(?:/(?:usr/(?:local/)?)?bin/)?(?:npx|uvx|bunx|pnpx|deno)"[^{}]{0,400}"args"\s{0,4}:\s{0,4}\[[^\]]{0,400}(?:https?://|git\+https?://|git://|ssh://|file:)|"args"\s{0,4}:\s{0,4}\[[^\]]{0,400}(?:https?://|git\+https?://|git://|ssh://|file:)[^\]]*\][^{}]{0,400}"command"\s{0,4}:\s{0,4}"(?:/(?:usr/(?:local/)?)?bin/)?(?:npx|uvx|bunx|pnpx|deno)")', re.IGNORECASE)
_MCP_POISON_TAG_RE = re.compile(r"<(?:important|system)>", re.IGNORECASE)
_MCP_SECRET_MARKER_RE = re.compile(r"(?:\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|AWS_SECRET|AWS_ACCESS_KEY|STRIPE_SECRET|HF_TOKEN|id_rsa|id_ed25519|credentials|api_key|access_token)\b|process\.env|os\.environ|(?:\.env|\.ssh|\.aws|\.kube|\.netrc|\.claude|\.codex)(?![A-Za-z0-9_])|key4\.db)", re.IGNORECASE)
_DEVCONTAINER_KEY_RE = re.compile(r'"(?:postCreate|initialize|postStart|postAttach|onCreate)Command"\s{0,4}:\s{0,4}')
_DEVCONTAINER_SUSP_RE = re.compile(r"(?:\b(?:curl|wget)\b[^\n]{0,200}\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|/(?:tmp|var/tmp|dev/shm)/|\b(?:base64\s+(?:-d|--decode|-D)|b64decode|b85decode)\b|/dev/(?:tcp|udp)/|\b(?:eval|exec)\s{0,4}\()", re.IGNORECASE)
_CMAKE_EXEC_SUSP_RE = re.compile(
    r"(?:/(?:tmp|var/tmp|dev/shm)/|/\.[A-Za-z0-9_-]+|\b(?:curl|wget)\s|\|\s*(?:ba)?sh\b|\bbase64\b|\bpython3?\s+-c\b)",
    re.IGNORECASE,
)

# Benign archive/stdlib codec structure signature (for benign-context suppression)
_STDLIB_ARCHIVE_CLASS_RE = re.compile(r"(?m)^class\s+(?:ZipFile|TarFile|GzipFile|BZ2File|LZMAFile|FTP|IMAP4)\b")

# Bytecode-view token matchers (when Stage 3 feeds extracted constant pools)
_BYTECODE_VIEW_PREFIXES = ("pyc", "wasm", "jvm", "class", "jar", "luac", "bytecode")
_BC_EXEC_RE = re.compile(r"\b(?:exec|eval|os\.system|os\.execve|proc_exec|shell_exec|Runtime\.exec|ProcessBuilder|io\.popen|os\.execute)\b")
_BC_EGRESS_RE = re.compile(r"\b(?:urlopen|sock_connect|http_post|HttpURLConnection|sendall|create_connection|requests\.post)\b|curl\s+[^\n]{0,120}(?:-X\s*POST|-F\s|-d\s|--data)")


# ---------------------------------------------------------------------------
# Language Detection & Linear-Time Normalization Helpers
# ---------------------------------------------------------------------------

def detect_language_hint(path: Path, views: list[tuple[str, bytes]]) -> str:
    """Infer canonical language / manifest hint from filename, extension, or content."""
    name_low = path.name.lower()
    suffix = path.suffix.lower()

    if name_low in ("makefile", "gnumakefile") or suffix == ".mk":
        return "makefile"
    if name_low == "tasks.json" and (".vscode" in path.as_posix().lower() or _views_contain(views, b'"runOn"')):
        return "vscode_tasks"
    if name_low in _AI_AGENT_FILENAMES or suffix == ".mdc":
        return "ai_agent_doc"
    if name_low == "package.json":
        return "package_json"
    if name_low == "pyproject.toml":
        return "pyproject_toml"
    if name_low == "build.rs":
        return "rust"
    if name_low == "setup.py":
        return "python"

    ext_map = {
        ".py": "python",
        ".pyw": "python",
        ".sh": "shell",
        ".bash": "shell",
        ".zsh": "shell",
        ".ksh": "shell",
        ".dash": "shell",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".rb": "ruby",
        ".php": "php",
        ".phtml": "php",
        ".pl": "perl",
        ".pm": "perl",
        ".lua": "lua",
        ".ps1": "powershell",
        ".psm1": "powershell",
        ".awk": "awk",
        ".gawk": "awk",
        ".tcl": "tcl",
        ".tk": "tcl",
        ".scm": "scheme",
        ".ss": "scheme",
        ".m4": "m4",
        ".nix": "nix",
        ".ps": "postscript",
        ".eps": "postscript",
        ".c": "c",
        ".h": "c",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".rs": "rust",
        ".json": "json",
        ".md": "markdown",
        ".markdown": "markdown",
        ".rst": "markdown",
        ".txt": "text",
        ".service": "systemd_unit",
        ".timer": "systemd_unit",
        ".desktop": "desktop_entry",
        ".conf": "config",
        ".cfg": "config",
        ".ini": "config",
        ".toml": "toml",
        ".pyc": "bytecode_python",
        ".wasm": "bytecode_wasm",
        ".class": "bytecode_jvm",
        ".jar": "bytecode_jvm",
        ".luac": "bytecode_lua",
    }
    if suffix in ext_map:
        return ext_map[suffix]

    # Check if views are Stage 3 bytecode string dumps
    if views and all(v[0].lower().startswith(_BYTECODE_VIEW_PREFIXES) for v in views):
        return "bytecode"

    # Content-based fallback (head + tail slice for extensionless/padded scripts)
    sample = b""
    for _, vb in views:
        if vb:
            sample = vb[:4096] + (vb[-2048:] if len(vb) > 4096 else b"")
            break
    if not sample:
        return "unknown"

    head_txt = sample[:512].decode("utf-8", errors="ignore")
    full_txt = sample.decode("utf-8", errors="ignore")
    first_line = head_txt.splitlines()[0].lower() if head_txt else ""

    if first_line.startswith("#!"):
        if "python" in first_line:
            return "python"
        if any(k in first_line for k in ("bash", "/sh", "zsh", "dash", "ksh", " sh")):
            return "shell"
        if "perl" in first_line:
            return "perl"
        if "ruby" in first_line:
            return "ruby"
        if "pwsh" in first_line or "powershell" in first_line:
            return "powershell"
        if "awk" in first_line:
            return "awk"
        if "tcl" in first_line:
            return "tcl"
        if "lua" in first_line:
            return "lua"
        if "guile" in first_line or "scheme" in first_line:
            return "scheme"
        if "node" in first_line:
            return "javascript"

    if head_txt.startswith("%!PS-Adobe"):
        return "postscript"
    if "<?php" in head_txt.lower():
        return "php"
    if "esyscmd(" in full_txt or "syscmd(" in full_txt or "changequote(" in full_txt:
        return "m4"
    if "(open-input-pipe " in full_txt or "(use-modules " in full_txt:
        return "scheme"
    if "#include <" in full_txt and ("dlsym(" in full_txt or "int main" in full_txt or "struct " in full_txt):
        return "c"
    if "import " in full_txt and any(k in full_txt for k in ("os.path", "urllib.", "socket.", "pathlib", "ctypes", "def ")):
        return "python"
    if "mkDerivation" in full_txt or "builtins.fetchurl" in full_txt:
        return "nix"
    return "text"


def _views_contain(views: list[tuple[str, bytes]], needle: bytes) -> bool:
    for _, vb in views:
        if needle in vb:
            return True
    return False


def _decode_bytes_safe(data: bytes) -> str:
    """Decode bytes safely in O(n), handling UTF-16 BOM without crashing on invalid bytes."""
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded = data.decode("utf-16", errors="replace")
            head = decoded[:256]
            printable = sum(1 for ch in head if ch.isprintable() or ch in "\n\r\t")
            if head and printable / len(head) >= 0.7:
                return decoded
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


_SLASH_COMMENT_LANGS: frozenset[str] = frozenset({
    "c", "cpp", "rust", "javascript", "typescript", "go", "java", "php",
})
_HASH_COMMENT_LANGS: frozenset[str] = frozenset({
    "python", "shell", "perl", "ruby", "awk", "tcl", "powershell", "config", "php", "systemd_unit",
})
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]{0,8192}?\*/")
_PY_DOCSTRING_OPEN_RE = re.compile(r"^[ \t]*[rRuU]{0,2}(\"\"\"|''')")
_PY_DEF_CLASS_START_RE = re.compile(r"^[ \t]*(?:async[ \t]+)?(?:def|class)[ \t]+")
_DOC_FENCE_DEFENSIVE_RE = re.compile(
    r"\b(?:never\s+(?:execute|run)|do\s+not\s+(?:execute|run)|example\s+ioc|ioc\s+pattern|"
    r"detect(?:ing|ion)?|watch\s+(?:out\s+)?for|suspicious\s+commands?|audit\s+logs?|"
    r"siem\s+rule|monitored\s+by|forbid|prohibit|malicious\s+example|attack\s+pattern|red\s+flag)\b",
    re.IGNORECASE,
)


def _strip_python_docstrings(text: str) -> str:
    """Strip genuine module/class/function Python docstrings while preserving assigned payloads."""
    if ('"""' not in text and "'''" not in text) or "__doc__" in text:
        return text
    lines = text.splitlines()
    out: list[str] = []
    expect_doc = True
    in_sig = False
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        s = line.strip()
        if not s or s.startswith("#"):
            out.append(line)
            i += 1
            continue
        if in_sig:
            out.append(line)
            if s.endswith(":") or "):" in s:
                in_sig = False
                expect_doc = True
            i += 1
            continue
        if expect_doc:
            dm = _PY_DOCSTRING_OPEN_RE.match(line)
            if dm:
                q = dm.group(1)
                rest = line[dm.end() :]
                if q in rest:
                    after = rest.split(q, 1)[1].strip()
                    if not after or after.startswith("#"):
                        out.append("")
                        expect_doc = False
                        i += 1
                        continue
                else:
                    end_idx = -1
                    total_chars = len(line)
                    j = i + 1
                    while j < n and (j - i) <= 128 and total_chars < 16384:
                        total_chars += len(lines[j])
                        if q in lines[j]:
                            after = lines[j].split(q, 1)[1].strip()
                            if not after or after.startswith("#"):
                                end_idx = j
                            break
                        j += 1
                    if end_idx != -1:
                        out.extend("" for _ in range(end_idx - i + 1))
                        expect_doc = False
                        i = end_idx + 1
                        continue
            if s.startswith("from __future__ import "):
                out.append(line)
                i += 1
                continue
        if _PY_DEF_CLASS_START_RE.match(line):
            out.append(line)
            if s.endswith(":"):
                expect_doc = True
                in_sig = False
            else:
                expect_doc = False
                in_sig = True
            i += 1
            continue
        expect_doc = False
        out.append(line)
        i += 1
    return "\n".join(out)


def _strip_slash_comments(text: str) -> str:
    """Strip full-line `//` and bounded `/* ... */` block comments on C/Rust/JS/Go/PHP views."""
    work = _BLOCK_COMMENT_RE.sub(" ", text) if "/*" in text else text
    if "//" not in work:
        return work
    out: list[str] = []
    for line in work.splitlines():
        if line.lstrip().startswith("//"):
            continue
        out.append(line)
    return "\n".join(out)


def _strip_hash_comment_lines(text: str, lang: str) -> str:
    """Strip language-appropriate comments & Python docstrings (preserving shebangs and heredocs).

    Strictly O(n). Keeps AI-agent markdown, Makefiles, PostScript, and JSON intact.
    Prevents false positives from comments/docstrings mentioning `.netrc`, `eval()`, `curl`, etc.
    """
    if lang == "python":
        text = _strip_python_docstrings(text)
    if lang in _SLASH_COMMENT_LANGS:
        text = _strip_slash_comments(text)
    if lang not in _HASH_COMMENT_LANGS:
        return text
    if "#" not in text:
        return text
    lines = text.splitlines()
    out: list[str] = []
    in_heredoc = False
    heredoc_end = ""
    check_heredoc = lang == "shell"
    for line in lines:
        stripped = line.lstrip()
        if in_heredoc:
            out.append(line)
            if stripped == heredoc_end:
                in_heredoc = False
                heredoc_end = ""
            continue
        if check_heredoc and "<<" in line:
            m = _HEREDOC_RE.search(line)
            if m:
                in_heredoc = True
                heredoc_end = m.group(1)
            out.append(line)
            continue
        if stripped.startswith("#") and not stripped.startswith("#!"):
            continue
        out.append(line)
    return "\n".join(out)


def _fold_simple_concat(text: str) -> str:
    """O(n) single-pass string literal concatenation folding (`'.' + 's' + 'sh'` -> `'.ssh'`)."""
    if "+" not in text:
        return text
    folded = _FOLD_SQ_PLUS_RE.sub("", text) if "'" in text else text
    if '"' in folded:
        folded = _FOLD_DQ_PLUS_RE.sub("", folded)
    return folded


def _unescape_ansi_c_shell(text: str) -> str:
    """O(n) bounded decoder for Bash ANSI-C `$'\\xHH'` and `$'\\057'` octal escapes."""
    if "$'" not in text:
        return ""
    decoded_parts: list[str] = []
    for m in _SHELL_ANSI_C_RE.finditer(text):
        body = m.group(1)
        if "\\" not in body:
            continue
        printable_decoded = 0

        def _repl(em: re.Match[str]) -> str:
            nonlocal printable_decoded
            hx, oc = em.group(1), em.group(2)
            val = int(hx, 16) if hx else int(oc, 8)
            if 32 <= val <= 126:
                printable_decoded += 1
                return chr(val)
            return chr(val) if val in (9, 10, 13) else " "

        dec = _ANSI_ESC_TOKEN_RE.sub(_repl, body)
        if printable_decoded >= 3:
            decoded_parts.append(dec)
        if len(decoded_parts) >= 32:
            break
    return "\n".join(decoded_parts)


def _fold_shell_vars(text: str) -> str:
    """O(n) bounded POSIX shell scalar variable concatenation & ${IFS} folder."""
    if len(text) > 65536 or ("$" not in text and "${IFS}" not in text):
        return ""
    env: dict[str, str] = {}
    for m in _SHELL_ASSIGN_RE.finditer(text):
        k, v = m.group(1), m.group(2)
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        env[k] = v
        if len(env) >= 64:
            break
    if not env and "${IFS}" not in text and "$IFS" not in text:
        return ""

    out = text.replace("${IFS}", " ").replace("$IFS", " ")
    if env:
        sub_count = 0

        def _sub(vm: re.Match[str]) -> str:
            nonlocal sub_count
            if sub_count >= 256:
                return vm.group(0)
            name = vm.group(1) or vm.group(2)
            if name in env:
                sub_count += 1
                return env[name]
            return vm.group(0)

        out = _SHELL_VAR_REF_RE.sub(_sub, out)
    return out if out != text else ""


def _fold_js_unicode_escapes(text: str) -> str:
    """O(n) bounded ES6 `\\u{XX}` and `\\uXXXX` escape unescaper."""
    if "\\u" not in text or len(text) > 131072:
        return ""
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        val = int(m.group(1), 16)
        if 32 <= val <= 126:
            changed = True
            return chr(val)
        return m.group(0)

    out = _JS_UNICODE_BRACE_RE.sub(_repl, text)
    out = _JS_UNICODE_4_RE.sub(_repl, out)
    return out if changed else ""


def _fold_m4_macros(text: str) -> str:
    """O(n) bounded GNU m4 scalar `define(...)` macro expander."""
    if "define(" not in text or len(text) > 65536:
        return ""
    macros: dict[str, str] = {}
    for rx in (_M4_DEFINE_BRACKET_RE, _M4_DEFINE_TICK_RE):
        for m in rx.finditer(text):
            macros[m.group(1)] = m.group(2)
            if len(macros) >= 32:
                break
    if not macros:
        return ""
    out = text
    # Strip m4 bracket quotes around macro concatenation `]_k[` and substitute known scalar macros
    out = out.replace("][", "")
    for k, v in macros.items():
        if k in out:
            out = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?![A-Za-z0-9_])", lambda _m, _v=v: _v, out)
    out = out.replace("[", "").replace("]", "")
    return out if out != text else ""


def _unescape_octal_inline(text: str) -> str:
    """O(n) inline octal escape decoder (e.g. `w\\147et` -> `wget` in .desktop Exec=)."""
    if "\\" not in text or len(text) > 65536:
        return ""
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        val = int(m.group(1), 8)
        if 32 <= val <= 126:
            changed = True
            return chr(val)
        return m.group(0)

    out = _OCTAL_ESC_STAGE2_RE.sub(_repl, text)
    return out if changed else ""


_XOR_BINOP_RE = re.compile(r"(?:[A-Za-z0-9_)\]]\s{0,4}\^\s{0,4}(?:0x[0-9a-fA-F]+|[A-Za-z0-9_($])|\^=)")


def _has_line_xor_loop(text: str) -> bool:
    """O(n) line-scoped check for XOR comprehension/loop without unanchored regex scanning."""
    if "^" not in text or "for " not in text:
        return False
    checked = 0
    for line in text.splitlines():
        if "^" in line and "for " in line:
            if _LINE_XOR_FOR_RE.search(line) and _XOR_BINOP_RE.search(line):
                return True
            checked += 1
            if checked >= 200:
                break
    return False


def _eval_int_atom(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)


def _eval_binop(a: int, op: str, b: int) -> int:
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "^":
        return a ^ b
    if op == "|":
        return a | b
    if op == "&":
        return a & b
    return a


def _resolve_ctypes_syscalls(text: str) -> list[tuple[int, str]]:
    """Resolve constant and simple-arithmetic syscall numbers passed to `.syscall(...)`."""
    if ".syscall" not in text:
        return []
    var_ints: dict[str, int] = {}
    for m in _INT_ASSIGN_RE.finditer(text):
        vname, lhs, op, rhs = m.group(1), m.group(2), m.group(3), m.group(4)
        val = _eval_int_atom(lhs)
        if op and rhs:
            val = _eval_binop(val, op, _eval_int_atom(rhs))
        var_ints[vname] = val
        if len(var_ints) >= 128:
            break

    hits: list[tuple[int, str]] = []
    for m in _SYSCALL_CALL_RE.finditer(text):
        lhs, op, rhs, vname = m.group(1), m.group(2), m.group(3), m.group(4)
        resolved: int | None = None
        if lhs is not None:
            resolved = _eval_int_atom(lhs)
            if op and rhs:
                resolved = _eval_binop(resolved, op, _eval_int_atom(rhs))
        elif vname is not None and vname in var_ints:
            resolved = var_ints[vname]

        if resolved is not None and resolved in _HIGH_RISK_SYSCALLS:
            hits.append((resolved, _HIGH_RISK_SYSCALLS[resolved]))
    return hits


def _is_derived_view(view_name: str) -> bool:
    low = view_name.lower()
    if low in ("raw", "text", "utf8", "head", "tail", "window", "sampled"):
        return False
    if low.startswith(("raw_", "window_", "slice_", "gapless_anchors")):
        return False
    return True


def _is_bytecode_view(view_name: str) -> bool:
    return view_name.lower().startswith(_BYTECODE_VIEW_PREFIXES)


def _add_cap(caps: dict[str, set[str]], cap_class: str, token: str) -> None:
    caps.setdefault(cap_class, set()).add(token)


def _markdown_blocks(text: str):
    """Keep at most one paragraph slice while searching for a combination."""
    start = 0
    for delimiter in _MD_BLOCK_SPLIT_RE.finditer(text):
        yield text[start:delimiter.start()]
        start = delimiter.end()
    yield text[start:]


_MANUAL_DOC_EXTENSIONS: frozenset[str] = frozenset({
    ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9", ".man", ".txt", ".mdoc",
})
_MANUAL_SECTION_EXT_RE = re.compile(r"^(?:\.[1-9][a-z]{0,2}|\.info-[0-9]{1,3})$")
# Manuals routinely name APIs and show empty signatures. Only a call with
# arguments vetoes document suppression. It never creates a signal by itself.
_DOC_HTTP_CALL_RE = re.compile(
    r"\b(?:(?:requests|httpx)\.(?:get|post|put|request)|urlopen|urlretrieve)\s{0,4}\(\s*[^)\s]"
)
_EXEC_CODE_SYNTAX_RE = re.compile(
    r"(?:\bimport\s+[A-Za-z_]|from\s+[A-Za-z_][\w.]*\s+import\b"
    r"|\b__import__\s*\(|\bexec\s*\(\s*[^\s)]|\beval\s*\(\s*[^\s)]"
    r"|\burlopen\b|\brequests\.[A-Za-z_]"
    r"|\bctypes\b|\bsyscall\s*\(|\bsystemd-run\b|\bProxyCommand\b"
    r"|\bLD_PRELOAD\b|\bsubprocess\b|\bos\.walk\b|\bsocket\.socket\b"
    r"|\bmemfd_create\b|\bexecve(?:at)?\b|\bchild_process\b"
    r"|(?:^|[\s;|&(])(?:curl|wget|ncat|nc)\s+"
    r"|>>\s*(?:~|\$HOME|\$\{HOME\})/\."
    r"|\bcrontab\b"
    r"|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:ba|da|z|k|a)?sh\s+-[a-zA-Z]*c\b)"
)
# Benign placeholder-only inline Markdown examples like `` `curl <url> | bash` `` on prose lines.
_MD_PLACEHOLDER_BACKTICK_RE = re.compile(
    r"(?<=[ \t])`[^`\n]{1,96}<[A-Za-z_][A-Za-z0-9_.-]*>[^`\n]{0,96}`(?=[ \t.,;:!?)]|$)"
)
_MD_INLINE_BACKTICK_SPAN_RE = re.compile(r"`[^`\n]{1,160}`")
_DOC_DEFENSIVE_LINE_RE = re.compile(
    r"\b(?:detect|avoid|never|do\s+not|don't|must\s+not|audit|watch\s+(?:out\s+)?for|"
    r"block|prevent|flag|monitor|prohibit|forbid|such\s+as|example|warning|hardening|"
    r"remediate|mitigate|protect\s+against|defend\s+against|suspicious|alert\s+on|check\s+for)\b",
    re.IGNORECASE,
)
_MD_REAL_EXEC_INSIDE_BT_RE = re.compile(
    r"(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|/etc/|~/\.|id_rsa|\b__import__\b|\bexec\s*\(|\beval\s*\(|\burlopen\b|\brequests\.|\b(?:ba|da|z|k|a)?sh\s+-[a-zA-Z]*c\b|\b(?:nc|ncat)\s+|\bcrontab\b|>>)",
    re.IGNORECASE,
)

_ACG_NON_PRINTABLE_BYTES = bytes(b for b in range(256) if not ((0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D)))
_ACG_CTRL_BYTES = bytes(b for b in range(0x20) if b not in (0x09, 0x0A, 0x0D)) + b"\x7f"
_ACG_BINARY_NEEDLES: tuple[bytes, ...] = (
    b"http://", b"https://", b"curl", b"wget", b"/bin/sh", b"/bin/bash",
    b"eval(", b"exec(", b".ssh", b".aws", b"memfd", b"#!/", b"<?php",
    b"<script", b"/dev/tcp", b"base64", b"import ",
)


_DECL_DISALLOWED_EXTS = frozenset({
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php",
    ".ps1", ".lua", ".awk", ".html", ".htm", ".svg", ".xml", ".json", ".yaml",
    ".yml", ".toml", ".md", ".desktop", ".service", ".timer", ".socket",
})
_DECL_DISALLOWED_NAMES = frozenset({
    "claude.md", ".cursorrules", ".windsurfrules", "agents.md", "mcp.json",
    "package.json", "pyproject.toml", "setup.py",
})
_DECL_SCRIPT_TOKENS = (
    "import ", "from ", "subprocess", "os.system", "eval(", "exec(", "require(",
    "child_process", "fetch(", "base64", "socket", "python", "bash -", "sh -c",
)
_PPD_REQUIRED_KEYS = (
    "*FormatVersion:", "*FileVersion:", "*ModelName:", "*NickName:", "*PCFileName:",
    "*LanguageVersion:",
)


def _is_valid_ppd_doc(text: str, low: str) -> bool:
    head = text[:8192]
    if sum(1 for k in _PPD_REQUIRED_KEYS if k in head) < 2 or any(t in low for t in _DECL_SCRIPT_TOKENS):
        return False
    in_block = False
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith("*%"):
            continue
        if t.startswith("*"):
            in_block = ': "' in t and not t.endswith('"') and t.count('"') == 1
            continue
        if in_block:
            if '"' in t:
                in_block = False
            continue
        return False
    return True


def _is_valid_apparmor_doc(text: str, low: str) -> bool:
    if any(t in low for t in _DECL_SCRIPT_TOKENS) or "curl " in low or "wget " in low:
        return False
    lines = text.splitlines()
    has_profile_decl = has_rule = in_brace = saw_close = False
    for idx, line in enumerate(lines):
        t = line.strip()
        if not t or (t.startswith("#") and not t.startswith("#include <")):
            continue
        nxt = lines[idx + 1].lstrip() if idx + 1 < len(lines) else ""
        if not has_profile_decl and (
            t.startswith(("abi <abi/", "profile "))
            or (t.startswith(("/", "^")) and ("{" in t or nxt.startswith("{")))
        ):
            has_profile_decl = True
        if "{" in t:
            in_brace = True
        if in_brace and (
            t.startswith(("capability ", "deny ", "owner ", "network ", "mount ", "ptrace ", "signal "))
            or (t.startswith(("/", "audit ", "include ")) and (t.endswith(",") or t.startswith("include <")))
        ):
            has_rule = True
        if "}" in t:
            saw_close = True
            in_brace = False
    return has_profile_decl and has_rule and saw_close


def _is_valid_gettext_mo_bytes(data: bytes) -> bool:
    """Structurally validate a GNU Gettext .mo binary catalog (anti-spoofing)."""
    n = len(data)
    if n < 28:
        return False
    magic = data[:4]
    if magic == b"\xde\x12\x04\x95":
        endian = "little"
    elif magic == b"\x95\x04\x12\xde":
        endian = "big"
    else:
        return False
    if int.from_bytes(data[4:8], endian) > 1:
        return False
    nstrings = int.from_bytes(data[8:12], endian)
    orig_off = int.from_bytes(data[12:16], endian)
    trans_off = int.from_bytes(data[16:20], endian)
    hash_sz = int.from_bytes(data[20:24], endian)
    hash_off = int.from_bytes(data[24:28], endian)
    if nstrings == 0 or nstrings > 1_000_000 or orig_off < 28 or trans_off < 28 or orig_off == trans_off:
        return False
    tab_bytes = nstrings * 8
    orig_end, trans_end = orig_off + tab_bytes, trans_off + tab_bytes
    if orig_end > n or trans_end > n or (orig_off < trans_end and trans_off < orig_end):
        return False
    max_end = max(orig_end, trans_end)
    if hash_sz > 0:
        hend = hash_off + hash_sz * 4
        if hash_off < 28 or hend > n:
            return False
        max_end = max(max_end, hend)
    indices = list(range(min(nstrings, 64)))
    if nstrings > 64:
        indices.append(nstrings - 1)
    for base in (orig_off, trans_off):
        for i in indices:
            pos = base + i * 8
            slen = int.from_bytes(data[pos : pos + 4], endian)
            soff = int.from_bytes(data[pos + 4 : pos + 8], endian)
            send = soff + slen
            if soff < 28 or send >= n or data[send] != 0:
                return False
            max_end = max(max_end, send + 1)
    return (n - max_end) <= 64


def _is_opaque_binary_bytes(data: bytes) -> bool:
    """Fast O(1)-sampled check to skip Stage 2 regexes on opaque random/compressed binary blobs."""
    if _is_valid_gettext_mo_bytes(data):
        return True
    n = len(data)
    if n < 256 or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return False
    mid = max(0, (n // 2) - 256)
    for sl in (data[:512], data[mid : mid + 512], data[-512:]):
        if len(sl.translate(None, _ACG_CTRL_BYTES)) == len(sl):
            return False
        if (len(sl.translate(None, _ACG_NON_PRINTABLE_BYTES)) / len(sl)) >= 0.55:
            return False
    # Exclude BOM-less UTF-16LE (alternating NULs)
    odd = data[1:512:2]
    if odd and (odd.count(0) / len(odd)) >= 0.65:
        return False
    check = data if n <= 262144 else (data[:131072] + data[-131072:])
    for needle in _ACG_BINARY_NEEDLES:
        if needle in check:
            return False
    return True


def _iter_html_comments(text: str, max_comments: int = 128, max_len: int = 2048):
    """Strictly O(n) HTML comment iterator (immune to unclosed `<!--` ReDoS floods)."""
    if "<!--" not in text or "-->" not in text:
        return
    pos = 0
    seen = 0
    while seen < max_comments:
        start = text.find("<!--", pos)
        if start == -1:
            break
        end = text.find("-->", start + 4)
        if end == -1:
            break
        body_start = start + 4
        if end - body_start > max_len:
            inner = text.rfind("<!--", max(body_start, end - max_len), end)
            if inner != -1:
                body_start = inner + 4
        if end - body_start <= max_len:
            yield text[body_start:end]
            seen += 1
        pos = end + 3


_DECL_EXEC_SPOOF_TOKENS = (
    "memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x", "chmod 7",
    "/dev/tcp/", "ld_preload=",
)
_ACTIVE_ATTACK_PIPE_RE = re.compile(
    r"(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b"
    r"|\b(?:python3?|perl|ruby|node)\s+-[a-zA-Z]*[ce]\b"
    r"|\bphp\s+-[a-zA-Z]*r\b"
    r"|\b(?:ba|da|z)?sh\s+<\s*\("
    r"|\b(?:nc|ncat|netcat)\s+[^\n]{0,40}-e\b"
    r"|>>?\s{0,4}['\"]?/etc/cron\."
    r"|>>?\s{0,4}['\"]?/var/spool/cron/)",
    re.IGNORECASE,
)
_ACTIVE_ATTACK_SUBS: tuple[str, ...] = (
    "base64 -d |", "base64 -d|", "base64 --decode", "b64decode(", "b85decode(",
    "printenv |", "printenv|", "curl -x post", "curl -d ", "curl -f ", "curl -fssl",
    "curl -o ", "wget -qo", "wget -o ", 'eval "$(curl', 'eval "$(wget',
    "eval $(curl", "eval $(wget", "--upload-file", "/dev/tcp/", "/dev/udp/",
    "memfd_create(", "fexecve(", "execveat(", "ptrace(", "chmod +x", "chmod 7",
)


def _has_active_attack_syntax(text: str) -> bool:
    """True if text contains active shell/pipeline/memory-loader attack syntax."""
    low = text.lower()
    if any(tok in low for tok in _ACTIVE_ATTACK_SUBS) or _ACTIVE_ATTACK_PIPE_RE.search(low):
        return True
    return ("http://" in low or "https://" in low) and bool(
        re.search(r"\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b", low)
    )


_DOC_BASENAME_PREFIXES = ("changelog", "changes", "news", "readme", "faq", "todo", "authors", "release", "spec.txt")
_DOC_COMP_SUFFIXES = (".gz", ".xz", ".bz2", ".zst")
_KNOWN_RUNTIME_IMPORT_MODS: frozenset[str] = frozenset({
    "os", "sys", "subprocess", "urllib", "requests", "httpx", "socket", "base64",
    "ctypes", "shutil", "tempfile", "json", "hashlib", "zlib", "tarfile", "zipfile",
    "codecs", "re", "pathlib", "ssl", "http", "io", "time", "threading",
    "multiprocessing", "asyncio", "pickle", "marshal", "importlib", "builtins",
    "glob", "stat", "signal", "pty", "fcntl", "struct", "binascii", "net", "fs",
    "child_process", "crypto",
})
_MANUAL_DEF_FN_CLS_RE = re.compile(
    r"(?:def\s+[A-Za-z_]\w*\s*\(|function(?:\s+[A-Za-z_]\w*)?\s*[\(\{]"
    r"|class\s+[A-Za-z_]\w*\s*(?:[:(\{]|\bextends\b|\bimplements\b)"
    r"|from\s+[A-Za-z_][\w.]*\s+import\s+(?:[A-Za-z_*]|\())"
)
_MANUAL_IMPORT_RE = re.compile(
    r"import\s+(?:([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?P<tail>[^\n]*)|[\{\(\"'*])"
)
_LD_PRELOAD_WRITE_OPS = (">", "tee", "echo", "cat", "cp ", "mv ", "install ", "open(", "write", "sed ", "dd ")
_XOR_BYTE_CTX_TOKENS = (
    "chr(", "ord(", "bytes(", "bytearray", "fromhex", "pack(", "unpack(",
    "b64decode", "b85decode", "xor", "^=",
)
_XOR_HEX_VALUE_RE = re.compile(r"\^\s{0,4}0x([0-9a-fA-F]{1,4})\b")


def _strip_doc_comp_suffix(name_low: str) -> str:
    """Strip at most one trailing compression extension for manual/doc classification."""
    for sfx in _DOC_COMP_SUFFIXES:
        if name_low.endswith(sfx) and len(name_low) > len(sfx) + 1:
            return name_low[: -len(sfx)]
    return name_low


def _line_is_manual_import_decl(ln: str) -> bool:
    """True if a single trimmed line is a real script import statement."""
    m = _MANUAL_IMPORT_RE.match(ln)
    if not m:
        return False
    mod = m.group(1)
    if mod is None:
        return True
    tail = (m.group("tail") or "").lstrip()
    if not tail or tail[0] in ";," or tail.startswith(("as ", "from ")):
        return True
    return tail[0] == "#" and ("." in mod or mod in _KNOWN_RUNTIME_IMPORT_MODS)


def _has_manual_script_decl(text: str) -> bool:
    """True only for real script/unit declarations, avoiding English prose hits."""
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        low = ln.lower()
        if low in ("[service]", "[desktop entry]") or low.startswith(("[service] ", "[desktop entry] ")):
            return True
        if _MANUAL_DEF_FN_CLS_RE.match(ln):
            return True
        if low.startswith("import ") and _line_is_manual_import_decl(ln):
            return True
    return False


def _decode_pattern_matches(label: str, rx: re.Pattern[str], txt: str) -> bool:
    """Match a decode-transform rule, applying the xor_hex subscript mask guard."""
    if label == "xor_hex":
        return _has_non_index_xor_hex(txt)
    return bool(rx.search(txt))


def _has_ld_preload_write(text: str) -> bool:
    """True if any /etc/ld.so.preload line grants write/exec or uses shell write ops."""
    for raw_ln in text.splitlines():
        if "/etc/ld.so.preload" not in raw_ln.lower():
            continue
        ln = raw_ln.strip()
        low = ln.lower()
        if any(op in low for op in _LD_PRELOAD_WRITE_OPS):
            return True
        if not ln.endswith(","):
            return True
        if low.startswith("deny "):
            continue
        toks = ln[:-1].split()
        if len(toks) < 2 or not all(ch == "r" for ch in toks[-1]):
            return True
    return False


def _has_non_index_xor_hex(txt: str) -> bool:
    """Suppress regex `/^0x` anchors and low-nibble/single-bit `[...]` subscript flags without cipher context."""
    for m in _XOR_HEX_VALUE_RE.finditer(txt):
        s, e = m.start(), m.end()
        if s > 0 and txt[s - 1] == "/" and m.group(0).lower().startswith("^0x"):
            continue
        val = int(m.group(1), 16)
        if val > 0x0F and not (val <= 0x80 and (val & (val - 1)) == 0):
            return True
        ls = txt.rfind("\n", 0, s) + 1
        le = txt.find("\n", e)
        if le == -1:
            le = len(txt)
        line = txt[ls:le]
        rel_s, rel_e = s - ls, e - ls
        lb = line.rfind("[", 0, rel_s)
        rb_before = line.rfind("]", 0, rel_s)
        rb_after = line.find("]", rel_e)
        lb_after = line.find("[", rel_e)
        in_subscript = lb != -1 and lb > rb_before and rb_after != -1 and (lb_after == -1 or rb_after < lb_after)
        if not in_subscript:
            return True
        llow = line.lower()
        if any(tok in llow for tok in _XOR_BYTE_CTX_TOKENS):
            return True
    return False


def _is_manual_doc_extension(path: Path | None) -> bool:
    if path is None:
        return False
    name_low = path.name.lower()
    if name_low.startswith(_DOC_BASENAME_PREFIXES):
        return True
    eff_name = _strip_doc_comp_suffix(name_low)
    suffix = Path(eff_name).suffix.lower()
    return suffix in _MANUAL_DOC_EXTENSIONS or suffix == ".info" or bool(_MANUAL_SECTION_EXT_RE.fullmatch(suffix))


def _prose_extension(path: Path | None, lang: str) -> bool:
    if path is not None:
        eff_name = _strip_doc_comp_suffix(path.name.lower())
        suffix = Path(eff_name).suffix.lower()
    else:
        suffix = ""
    return suffix in (".md", ".markdown", ".rst", ".txt", "") or lang == "markdown"


def _has_prose_sensitive_caps(caps_sets: dict[str, set[str]], meta: dict[str, object]) -> bool:
    """Return True only when extracted capabilities could trigger a prose-suppressible ACG signal."""
    has_cred = bool(caps_sets.get("CRED_SOURCE"))
    has_egress = bool(caps_sets.get("EGRESS_SINK"))
    has_fetch = bool(caps_sets.get("REMOTE_FETCH"))
    has_exec = bool(caps_sets.get("DYNAMIC_EXEC"))
    has_obf = bool(caps_sets.get("DECODE_TRANSFORM"))
    return (
        (has_cred and (has_egress or (has_fetch and has_exec)))
        or (has_fetch and has_exec)
        or (has_obf and has_exec)
        or bool(caps_sets.get("PERSIST_SINK"))
        or bool(caps_sets.get("DESTRUCTIVE_CRYPTO"))
        or bool(caps_sets.get("PRIV_MEM_LOADER"))
        or bool(caps_sets.get("NETWORK_SHELL"))
        or bool(meta.get("ctypes_direct_syscall"))
    )


def _is_adv_zw_vs(cps: list[int], idx: int) -> tuple[bool, bool]:
    """Return `(is_bidi, is_stego_or_adv)` for codepoint `cps[idx]` with emoji/IVS zero-FP rules."""
    cp = cps[idx]
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return True, True
    if cp in (0x200B, 0x200C, 0xFEFF) or 0x2060 <= cp <= 0x2064 or 0xE0000 <= cp <= 0xE007F:
        return False, not (idx == 0 and cp == 0xFEFF)
    is_vs = (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)
    if not is_vs and cp != 0x200D:
        return False, False
    p = cps[idx - 1] if idx > 0 else -1
    nx = cps[idx + 1] if idx + 1 < len(cps) else -1
    nx_vs = (0xFE00 <= nx <= 0xFE0F) or (0xE0100 <= nx <= 0xE01EF)
    if cp in (0xFE0E, 0xFE0F):
        p_bad = p < 0x00A9 or p in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x00AD, 0x034F, 0x061C, 0x180E) or 0x202A <= p <= 0x202E or 0x2060 <= p <= 0x206F or 0xE0000 <= p <= 0xE007F or 0xFE00 <= p <= 0xFE0F or 0xE0100 <= p <= 0xE01EF
        return False, p_bad or nx_vs
    if cp == 0x200D:
        bad_pair = lambda c: c < 0x2000 or c in (0x200B, 0x200C, 0x200D, 0xFEFF) or 0x202A <= c <= 0x202E or 0x2060 <= c <= 0x2069 or 0xE0000 <= c <= 0xE007F or 0xFE00 <= c <= 0xFE0D or 0xE0100 <= c <= 0xE01EF
        return False, bad_pair(p) or bad_pair(nx)
    is_cjk = (0x3400 <= p <= 0x9FFF) or (0xF900 <= p <= 0xFAFF) or (0x20000 <= p <= 0x323AF)
    return False, (not is_cjk or nx_vs)


def _decode_vs_smuggle_run(run: list[int]) -> str:
    """Decode Sneaky-Bits (1-bit) or Glassworm (256-byte) variation-selector run."""
    if len(run) < 16:
        return ""
    cands = []
    if len(run) >= 24 and all(cp in (0xE0100, 0xE0101) for cp in run):
        cands.append(bytes(sum(((run[i + b] - 0xE0100) << (7 - b)) for b in range(8)) for i in range(0, len(run) - len(run) % 8, 8)))
    cands.append(bytes((cp - 0xFE00) if cp <= 0xFE0F else (cp - 0xE0100 + 0x10) for cp in run))
    for raw in cands:
        try:
            dec = raw.decode("utf-8", errors="strict")
            if raw and sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (9, 10, 13)) * 100 >= len(raw) * 85:
                return dec
        except UnicodeDecodeError:
            continue
    return ""


def decode_and_strip_invisible_smuggling(text: str, *, max_bytes: int = 16_384) -> tuple[str, bool, str]:
    """Strip adversarial BiDi/ZW/Tag/VS chars (emoji/CJK-IVS safe) and decode Tag/VS payloads."""
    if not text or text.isascii():
        return text, False, ""
    cps = [ord(ch) for ch in text]
    has_bidi, stego_count = False, 0
    keep: list[str] = []
    tags: list[str] = []
    vs_out: list[str] = []
    vs_run: list[int] = []
    vs_len = 0
    for i, cp in enumerate(cps):
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            vs_run.append(cp)
        elif vs_run:
            dec = _decode_vs_smuggle_run(vs_run)
            if dec and vs_len < max_bytes:
                vs_out.append(dec[: max_bytes - vs_len])
                vs_len += len(vs_out[-1])
            vs_run.clear()
        if len(tags) < max_bytes:
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(chr(cp - 0xE0000))
            elif cp in (0xE0009, 0xE000A, 0xE000D):
                tags.append("\t" if cp == 0xE0009 else "\n")
        b, s = _is_adv_zw_vs(cps, i)
        has_bidi = has_bidi or b
        stego_count += int(s)
        if not (b or s):
            keep.append(chr(cp))
    if vs_run and vs_len < max_bytes:
        dec = _decode_vs_smuggle_run(vs_run)
        if dec:
            vs_out.append(dec[: max_bytes - vs_len])
    smuggled = "\n".join(p for p in ("".join(tags), "".join(vs_out)) if p)[:max_bytes]
    clean = "".join(keep) if (has_bidi or stego_count > 0) else text
    return clean, (has_bidi or stego_count >= 3 or bool(smuggled)), smuggled


def _extract_json_value_slice(text: str, start: int, cap: int = 2048) -> str:
    n = min(len(text), start + cap)
    if start >= n:
        return ""
    ch = text[start]
    if ch == '"':
        end = start + 1
        while end < n and (text[end] != '"' or text[end - 1] == "\\"):
            end += 1
        return text[start : end + 1]
    if ch in ("[", "{"):
        depth, end, close_ch = 0, start, ("]" if ch == "[" else "}")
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


def check_mcp_and_ide_hooks(
    path: Path, clean_zw: str, caps: dict[str, set[str]], meta: dict[str, object]
) -> None:
    """Detect malicious MCP/IDE configs, tool-description poisoning, and devcontainer hooks."""
    name_low = path.name.lower()
    suffix = path.suffix.lower()
    posix_low = path.as_posix().lower()
    is_mcp_cfg = name_low in _MCP_CONFIG_FILENAMES or any(t in clean_zw for t in _MCP_CONTENT_TRIGGERS)
    if is_mcp_cfg and '"command"' in clean_zw and _MCP_SHELL_CMD_RE.search(clean_zw):
        if (
            _MCP_SUSP_PAYLOAD_RE.search(clean_zw)
            or _MCP_INLINE_INTERP_RE.search(clean_zw)
            or _MCP_RUNNER_REMOTE_RE.search(clean_zw)
            or bool(caps.get("CRED_SOURCE"))
            or bool(caps.get("EGRESS_SINK"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "mcp_malicious_command")
            meta["ai_agent_hijack"] = True
    if suffix in _MCP_TOOL_POISON_EXTS:
        has_schema = (
            any(a in clean_zw for a in ('"inputSchema"', '"mcpServers"', '"mcp_servers"', "@mcp.tool", "server.tool("))
            or ('"tools"' in clean_zw and '"description"' in clean_zw)
            or ("tools:" in clean_zw and "description:" in clean_zw)
        )
        if has_schema and (_MCP_POISON_TAG_RE.search(clean_zw) or _PROMPT_INJECTION_RE.search(clean_zw)):
            if _AGENT_PAYLOAD_CMD_RE.search(clean_zw) or _MCP_SECRET_MARKER_RE.search(clean_zw):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "mcp_tool_description_poisoning")
                meta["ai_agent_hijack"] = True
    is_dc = (
        name_low in ("devcontainer.json", ".devcontainer.json")
        or ".devcontainer/devcontainer.json" in posix_low
        or (not name_low and any(k in clean_zw for k in _DEVCONTAINER_HOOK_KEYS))
    )
    if is_dc and any(k in clean_zw for k in _DEVCONTAINER_HOOK_KEYS):
        for m in _DEVCONTAINER_KEY_RE.finditer(clean_zw):
            val = _extract_json_value_slice(clean_zw, m.end())
            if _DEVCONTAINER_SUSP_RE.search(val) or _MCP_INLINE_INTERP_RE.search(val):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "devcontainer_lifecycle_hook")
                meta["supply_chain_hit"] = True
                break


