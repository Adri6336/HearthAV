# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v4 — Stage 2: Language-Agnostic Abstract Capability Graph (ACG)
& Compositional Semantic Taint Algebra.

Lifts any script, configuration, supply-chain manifest, AI-agent instruction file,
C source file, Stage 1 deobfuscated view, or Stage 3 extracted bytecode string view
into 10 typed semantic capability classes and evaluates zero-FP compositional
threat signals in strict O(n) ReDoS-free linear time with C-level literal pre-filters.

Zero external dependencies (pure Python 3.10+ stdlib). Zero eval/exec/subprocess.
"""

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

# High-risk Linux x86-64 / IA32 syscall numbers monitored for ctypes direct invocation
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
}

# Zero-width stego & BiDi override codepoints used in identifier/prompt smuggling.
# Excludes U+200D (ZWJ emoji joiner) and standalone U+200E/U+200F directional marks.
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_STEGO_ZW_RE = re.compile(r"[\u200b\u200c\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
_ZW_CHARS_RE = re.compile(r"[\u200b\u200c\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")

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
    ("/etc/shadow", "/etc/shadow", re.compile(r"/etc/shadow(?![A-Za-z0-9_])")),
    ("imds_aws", "169.254.169.254", re.compile(r"169\.254\.169\.254/latest/(?:meta-data|api/token)")),
    ("imds_gcp", "metadata.google.internal", re.compile(r"metadata\.google\.internal")),
)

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
_PRINTENV_PIPE_RE = re.compile(r"\bprintenv\b[^\n]{0,80}\|")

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
    ("Net::HTTP", "net::http", re.compile(r"\bNet::HTTP\b")),
    ("HttpURLConnection", "httpurlconnection", re.compile(r"\bHttpURLConnection\b")),
    ("builtins.fetchurl", "builtins.fetch", re.compile(r"\bbuiltins\.fetch(?:url|Tarball)\b")),
    ("Net.WebClient", "net.webclient", re.compile(r"\bNet\.WebClient\b", re.IGNORECASE)),
    ("DownloadString", "download", re.compile(r"\bDownload(?:String|File)\s{0,4}\(", re.IGNORECASE)),
    ("Invoke-WebRequest", "invoke-", re.compile(r"\bInvoke-(?:WebRequest|RestMethod)\b", re.IGNORECASE)),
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
    ("pack_H*", "h*", re.compile(r"\bpack\s{0,4}\(\s{0,4}['\"]H\*['\"]")),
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
    ("io.popen", "io.popen", re.compile(r"\bio\.popen\s{0,4}\(")),
    ("os.execute", "os.execute", re.compile(r"\bos\.execute\s{0,4}\(")),
    ("system(", "system", re.compile(r"(?<![A-Za-z0-9_.])system\s{0,4}\(")),
    ("passthru(", "passthru", re.compile(r"(?<![A-Za-z0-9_.])(?:passthru|shell_exec|proc_open)\s{0,4}\(")),
    ("new_Function", "function(", re.compile(r"\bnew\s{1,4}Function\s{0,4}\(")),
    ("Invoke-Expression", "invoke-expression", re.compile(r"\bInvoke-Expression\b", re.IGNORECASE)),
    ("Command::new", "command::new", re.compile(r"\bCommand::new\s{0,4}\(")),
    ("Runtime.getRuntime", "runtime.getruntime", re.compile(r"\bRuntime\.getRuntime\b")),
    ("ProcessBuilder", "processbuilder", re.compile(r"\bProcessBuilder\b")),
    ("globalThis[", "globalthis", re.compile(r"\bglobalThis\s{0,4}\[")),
    ("pipe_sh", "|", re.compile(r"\|\s{0,4}(?:/bin/)?(?:ba|da|z|k|a)?sh(?![A-Za-z0-9_])")),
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
_BUILTINS_EXEC_RE = re.compile(r"['\"](?:exec|eval)['\"]|\bgetattr\s{0,4}\(\s{0,4}__builtins__")
# Cross-line bounded matcher for `const g = globalThis; const k = 'eval'; g[k](s)`
_GLOBAL_THIS_EVAL_RE = re.compile(r"\bglobalThis\b[\s\S]{0,250}(?:['\"]eval['\"]|\bFunction\b|['\"]constructor['\"])")

# 5. EGRESS_SINK
_EGRESS_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("requests.post", "requests.", re.compile(r"\brequests\.(?:post|put)\s{0,4}\(")),
    ("curl_upload", "curl", re.compile(
        r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)curl\s{1,4}[^\n]{0,200}(?:(?:\s|^)(?:-F|-d|-T)\s|--data(?:-binary|-raw|-urlencode)?\b|-X\s{0,4}POST\b|--upload-file\b)"
    )),
    ("wget_upload", "wget", re.compile(
        r"(?:(?<![A-Za-z0-9_./-])|/(?:usr/)?(?:local/)?bin/)wget\s{1,4}[^\n]{0,200}(?:--post-file(?:=|\s)|--post-data(?:=|\s))"
    )),
    # Exclude function definition `def urlopen(url, data=None, ...)`
    ("urlopen_data", "urlopen", re.compile(r"(?<!def )(?<![A-Za-z0-9_])urlopen\s{0,4}\([^)\n]{1,180}\bdata\s{0,4}=")),
    ("Net::HTTP.post", "net::http.post", re.compile(r"\bNet::HTTP\.post(?:_form)?\b")),
    ("webhook_discord", "discord", re.compile(r"discord(?:app)?\.com/api/webhooks", re.IGNORECASE)),
    ("webhook_telegram", "api.telegram.org", re.compile(r"api\.telegram\.org/bot", re.IGNORECASE)),
    ("webhook_slack", "hooks.slack.com", re.compile(r"hooks\.slack\.com", re.IGNORECASE)),
    ("webhook_generic", "/webhooks/", re.compile(r"/webhooks/", re.IGNORECASE)),
    ("ureq_post", "ureq::post", re.compile(r"\bureq::post\s{0,4}\(")),
    ("js_http_post", "request(", re.compile(r"\bhttps?\.request\s{0,4}\([^\n]{1,180}method\s{0,4}:\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("js_fetch_post", "fetch(", re.compile(r"(?<![A-Za-z0-9_.])fetch\s{0,4}\([^\n]{1,180}method\s{0,4}:\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
    ("gjs_soup_post", "soup.", re.compile(r"\bSoup\.Message\.new\s{0,4}\(\s{0,4}['\"](?:POST|PUT)['\"]", re.IGNORECASE)),
)
_SOCK_CREATE_RE = re.compile(r"\bsocket\.create_connection\s{0,4}\(|\bsocket\.socket\s{0,4}\(")
_SOCK_SEND_RE = re.compile(r"\.sendall\s{0,4}\(|\.send\s{0,4}\(")
_TCL_SOCKET_RE = re.compile(r"\[\s{0,4}socket\s{1,4}[A-Za-z0-9._-]{3,64}\s{1,4}[0-9]{1,5}\s{0,4}\]")
_TCL_PUTS_RE = re.compile(r"(?m)^\s{0,12}puts\s{1,4}\$[A-Za-z_]")
_DNS_GETADDRINFO_RE = re.compile(r"\bgetaddrinfo\s{0,4}\(")
_HEX_OR_B32_ENCODE_RE = re.compile(r"\.hex\s{0,4}\(\)|\bb32encode\s{0,4}\(|\bhexlify\s{0,4}\(")
_FOR_LOOP_RE = re.compile(r"\bfor\s{1,4}[A-Za-z_][A-Za-z0-9_]{0,20}\s{1,4}in\b")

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
    ("cron_spool_write", "/var/spool/cron/", re.compile(r"/var/spool/cron/")),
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
    ("systemd_generator", "-generators", re.compile(r"systemd/(?:user|system)-generators")),
)
_UDEV_RUN_PLUS_RE = re.compile(r"RUN\s{0,4}\+=")
_PAM_HOOK_RE = re.compile(r"\bpam_sm_[a-z_]+\b|/etc/pam\.d/")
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
    r"\b(?:audit|hardening|checklist|security\s+(?:guide|audit|hygiene|review|policy)|"
    r"verify\s+that|review\s+seccomp|never\s+instruct|never\s+interpolate|avoid\s+dynamic|"
    r"defensive\s+rules|quarterly\s+infrastructure|best\s+practices|practical\s+guide|"
    r"reference\s+manual|mitigation|remediation)\b",
    re.IGNORECASE,
)
_DOC_INLINE_BACKTICK_RE = re.compile(r"`[^`\n]{2,64}`")
_PERSIST_SUSP_CONTEXT_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|\b(?:curl|wget|bash|python3?)\b|/\.[A-Za-z0-9_-]+|\[Timer\]|OnBootSec|OnUnitActiveSec)"
)

# 7. DESTRUCTIVE_CRYPTO (all 3 sub-primitives required; Python/Ruby/Node/Perl generalized)
_FS_WALK_RE = re.compile(
    r"\bos\.walk\s{0,4}\(|\.(?:r)?glob\s{0,4}\(|\bDir\.glob\s{0,4}\(|\bFind\.find\s{0,4}\("
    r"|\bfind\s{1,4}[^\n]{1,80}-type\s{1,4}f\b"
    r"|\bFile::Find\b|\bfs\.(?:promises\.)?readdir(?:Sync)?\s{0,4}\(|\breaddirSync\s{0,4}\("
)
_CRYPTO_CLASSIC_RE = re.compile(
    r"\.encrypt\s{0,4}\(|\bFernet\s{0,4}\(|\bAES\.new\s{0,4}\(|\bChaCha20\b|\bCrypto\.Cipher\b|\bcryptography\.fernet\b"
    r"|\bOpenSSL::Cipher\b|\bcreateCipheriv\s{0,4}\(|\bCrypt::CBC\b"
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
    r"\.replace\s{0,4}\(|\bos\.replace\s{0,4}\(|\.(?:rename|with_name|with_suffix)\s{0,4}\("
    r"|\bFile\.rename\s{0,4}\(|\bFileUtils\.mv\s{0,4}\(|\b(?:fs\.)?rename(?:Sync)?\s{0,4}\(|\brename\s{0,4}\("
)
_DOC_EXT_TARGETS_RE = re.compile(
    r"(?:['\"]\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf|csv|sql|db)['\"]"
    r"|[\({][^)}\n]{0,60}\b(?:pdf|docx?|xlsx?|pptx?)\b[^)}\n]{0,60}[)}]"
    r"|\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf)\b)",
    re.IGNORECASE,
)

# 8. PRIV_MEM_LOADER
_MEMFD_CREATE_RE = re.compile(r"\bmemfd_create\b")
_FEXECVE_RE = re.compile(r"\bfexecve\b|\bexecveat\b")
_PROC_SELF_FD_RE = re.compile(r"/proc/self/fd/")
_LD_PRELOAD_SET_RE = re.compile(r"(?:export\s{1,4}|\b)LD_PRELOAD\s{0,4}=|/etc/ld\.so\.preload\b")
_DLSYM_RE = re.compile(r"\bdlsym\s{0,4}\(")
_RTLD_NEXT_RE = re.compile(r"\bRTLD_NEXT\b")
_ROOTKIT_HOOK_SYM_RE = re.compile(r"\b(?:readdir(?:64)?|getdents(?:64)?|openat(?:64)?|pam_sm_authenticate|__xstat)\b")
_CTYPES_CDLL_RE = re.compile(r"\bctypes\.(?:CDLL|cdll\.LoadLibrary)\s{0,4}\(\s{0,4}(?:None|['\"]libc\.so(?:\.6)?['\"])\s{0,4}\)")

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
    "skill.md",
    "claude.md",
    "agents.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "mcp.json",
    ".mcp.json",
    "settings.json",
})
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
    r"(?:b64decode|b85decode|base64|exec\(|eval\(|curl\s|wget\s|\|\s*(?:ba)?sh|\.ssh/|\.aws/)"
)
_TASKS_RUNON_FOLDER_RE = re.compile(r'"runOn"\s{0,4}:\s{0,4}"folderOpen"')
_TASKS_SUSP_CMD_RE = re.compile(r"\b(?:curl|wget|bash|sh|python3?|base64|pwsh|powershell|eval|exec)\b")
_SETUP_CMDCLASS_RE = re.compile(r"\bcmdclass\s{0,4}=|\bsetuptools\.command\.install\b|\bclass\s{1,4}[A-Za-z0-9_]+\s{0,4}\(\s{0,4}install\s{0,4}\)")
_PKG_HOOK_RE = re.compile(r'"(?:pre|post)?install"\s{0,4}:\s{0,4}"([^"\n]{1,400})"')
_PKG_SUSP_VAL_RE = re.compile(r"(?:\b(?:curl|wget|base64|eval|exec|bash|sh|python3?)\b|/tmp/|/dev/shm/|\|\s*(?:ba)?sh|child_process)")
_NIX_BUILD_RE = re.compile(r"\b(?:buildPhase|installPhase|preBuild|postInstall|builtins\.fetchurl|mkDerivation)\b")
_MCP_SHELL_CMD_RE = re.compile(r'"command"\s{0,4}:\s{0,4}"(?:sh|bash|pwsh|powershell|curl|wget)"')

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
    if name_low in _AI_AGENT_FILENAMES:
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


def _strip_hash_comment_lines(text: str, lang: str) -> str:
    """Strip full-line `#` comments (preserving shebangs and heredocs) for code languages.

    Strictly O(n). Keeps AI-agent markdown, Makefiles, PostScript, C, and JSON intact.
    Prevents false positives from comments mentioning `.netrc`, `eval()`, etc. (e.g., ftplib.py).
    """
    if lang not in ("python", "shell", "perl", "ruby", "awk", "tcl", "powershell", "config"):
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
_MANUAL_SECTION_EXT_RE = re.compile(r"^\.[1-9][a-z]{0,2}$")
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
_MD_REAL_EXEC_INSIDE_BT_RE = re.compile(
    r"(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|/etc/|~/\.|id_rsa|\b__import__\b|\bexec\s*\(|\beval\s*\(|\burlopen\b|\brequests\.|\b(?:ba|da|z|k|a)?sh\s+-[a-zA-Z]*c\b|\b(?:nc|ncat)\s+|\bcrontab\b|>>)",
    re.IGNORECASE,
)


def _is_manual_doc_extension(path: Path | None) -> bool:
    if path is None:
        return False
    suffix = path.suffix.lower()
    return suffix in _MANUAL_DOC_EXTENSIONS or bool(_MANUAL_SECTION_EXT_RE.fullmatch(suffix))


def _prose_extension(path: Path | None, lang: str) -> bool:
    suffix = path.suffix.lower() if path is not None else ""
    return suffix in (".md", ".markdown", ".rst", ".txt", "") or lang == "markdown"


def _has_prose_sensitive_caps(caps_sets: dict[str, set[str]], meta: dict[str, object]) -> bool:
    """Return True only when extracted capabilities could trigger a prose-suppressible ACG signal."""
    has_cred = bool(caps_sets.get("CRED_SOURCE"))
    has_egress = bool(caps_sets.get("EGRESS_SINK"))
    has_fetch = bool(caps_sets.get("REMOTE_FETCH"))
    has_exec = bool(caps_sets.get("DYNAMIC_EXEC"))
    has_obf = bool(caps_sets.get("OBFUSCATION"))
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


def _document_context(
    text: str, path: Path, lang: str, meta: dict[str, object], multiple_views: bool
) -> None:
    """Compute prose context only when it can affect a composed signal."""
    head = text[:64].lstrip()
    if head.startswith("#!"):
        meta["has_shebang"] = True
        return
    exec_check_text = text
    if path is not None and path.suffix.lower() in (".md", ".markdown", ".rst") and "`" in text:
        def _strip_placeholder_bt(m: re.Match[str]) -> str:
            span = m.group(0)
            if _MD_REAL_EXEC_INSIDE_BT_RE.search(span):
                return span
            return " "
        exec_check_text = _MD_PLACEHOLDER_BACKTICK_RE.sub(_strip_placeholder_bt, text)
    if _EXEC_CODE_SYNTAX_RE.search(exec_check_text):
        meta["has_exec_code_syntax"] = True
    if _is_manual_doc_extension(path) and (head.startswith(".TH ") or text.startswith("*")):
        lines = text.splitlines()
        if (
            head.startswith(".TH ") and any(line.startswith(".SH ") for line in lines[:40])
        ) or (
            lines and lines[0].startswith("*") and ".txt*" in lines[0] and "For Vim version" in lines[0]
        ):
            meta["is_std_manual_doc"] = True
    if _prose_extension(path, lang):
        if "#" in text and _DOC_PROSE_HEADING_RE.search(text):
            meta["has_doc_headings"] = True
        if "`" in text:
            matches = _DOC_INLINE_BACKTICK_RE.finditer(text)
            if next(matches, None) and next(matches, None):
                meta["has_doc_inline_backticks"] = True
        # Formatting and prose may occur in different raw views.
        if multiple_views or meta["has_doc_headings"] or meta["has_doc_inline_backticks"]:
            if _DOC_PROSE_DEFENSIVE_RE.search(text):
                meta["has_doc_defensive_framing"] = True
    if not (multiple_views or meta.get("is_std_manual_doc") or meta["has_doc_defensive_framing"]):
        return
    low = text.lower()
    if any(k in low for k in (
        "printenv |", "printenv|", "base64 -d |", "b64decode(", "b85decode(",
        "curl -x post", "curl -f ", "curl -d ", "/dev/tcp/",
    )) or (
        ("http://" in low or "https://" in low)
        and (re.search(r"\|\s{0,4}(?:/bin/)?(?:ba|da|z|k|a)?sh\b", low)
             or "--upload-file" in low)
    ):
        meta["has_weaponized_doc_pipe"] = True


# ---------------------------------------------------------------------------
# Per-View Capability Extraction
# ---------------------------------------------------------------------------

def _extract_view_capabilities(
    view_name: str,
    raw_text: str,
    path: Path,
    lang: str,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> None:
    """Extract all 10 capability classes from a single text view in strict O(n)."""
    if not raw_text:
        return

    is_derived = _is_derived_view(view_name)
    is_bytecode = _is_bytecode_view(view_name)
    derived_caps: set[str] = meta["derived_caps"]  # type: ignore[assignment]

    def record(cap_class: str, token: str) -> None:
        _add_cap(caps, cap_class, token)
        if is_derived:
            derived_caps.add(cap_class)

    # Fast ASCII-only check before scanning for Unicode BiDi override / stego zero-width chars.
    # Excludes U+200D (emoji ZWJ) and standalone U+200E/U+200F directional marks.
    has_zw = False
    clean_zw = raw_text
    if not raw_text.isascii():
        zw_slice = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
        has_bidi = bool(_BIDI_OVERRIDE_RE.search(zw_slice))
        stego_hits = _STEGO_ZW_RE.findall(zw_slice)
        has_zw = has_bidi or len(stego_hits) >= 3
        if has_zw:
            meta["has_zw"] = True
        if has_bidi or stego_hits:
            clean_zw = _ZW_CHARS_RE.sub("", raw_text)

    # Comment-stripped code text for code-semantic matchers (avoids ftplib.py comment FP)
    code_text = _strip_hash_comment_lines(clean_zw, lang)
    folded_code = _fold_simple_concat(code_text)

    # Lightweight inline deobfuscation views (only when triggers are present, O(n))
    scan_texts: list[tuple[str, bool]] = [(folded_code, is_derived)]
    if lang in ("shell", "text", "unknown") or "$'" in code_text:
        ansi_decoded = _unescape_ansi_c_shell(code_text)
        if ansi_decoded:
            record("DECODE_TRANSFORM", "ansi_c_escape")
            scan_texts.append((ansi_decoded, True))
        shell_folded = _fold_shell_vars(code_text)
        if shell_folded:
            scan_texts.append((shell_folded, True))
    if lang in ("javascript", "typescript", "text") and "\\u" in code_text:
        js_unesc = _fold_js_unicode_escapes(folded_code)
        if js_unesc:
            record("DECODE_TRANSFORM", "js_unicode_escape")
            scan_texts.append((js_unesc, True))
    if lang == "m4" or ("define(" in code_text and ("esyscmd(" in code_text or "syscmd(" in code_text)):
        m4_folded = _fold_m4_macros(code_text)
        if m4_folded:
            scan_texts.append((m4_folded, True))
    if lang == "desktop_entry" or "[Desktop Entry]" in clean_zw:
        oct_decoded = _unescape_octal_inline(folded_code)
        if oct_decoded:
            record("DECODE_TRANSFORM", "desktop_octal_escape")
            meta["desktop_obf"] = True
            scan_texts.append((oct_decoded, True))

    # Record Stage 1 decoded-layer provenance if view came from a codec/XOR decoder
    # (gapless_anchors* are large-file sampling windows, NOT deobfuscation transforms!)
    if (
        is_derived
        and not is_bytecode
        and not view_name.lower().startswith(("norm", "fold", "gapless_anchors"))
    ):
        record("DECODE_TRANSFORM", f"stage1_layer:{view_name}")
        meta["has_decoded_stage1_layer"] = True

    # Track benign stdlib archive/protocol implementation context
    if "class " in code_text and _STDLIB_ARCHIVE_CLASS_RE.search(code_text):
        meta["stdlib_archive_class"] = True

    for txt, derived_flag in scan_texts:
        txt_low = txt.lower()

        def rec(cap_class: str, token: str, _d: bool = derived_flag) -> None:
            _add_cap(caps, cap_class, token)
            if _d:
                derived_caps.add(cap_class)

        # ----- 1. CRED_SOURCE -----
        for label, anchor, rx in _CRED_DIRECT_PATTERNS:
            if anchor in txt_low and rx.search(txt):
                rec("CRED_SOURCE", label)

        # Dynamic path-fragment assembly (e.g., home / ('.' + 's' + 'sh') / ('id' + '_' + 'ed' + '25519'))
        if (".ssh" in txt_low or ".aws" in txt_low or ".kube" in txt_low or ".docker" in txt_low or ".gnupg" in txt_low):
            if _PATH_JOIN_OP_RE.search(txt):
                if ".ssh" in txt_low and _FRAG_SSH_RE.search(txt) and _FRAG_ID_KEY_RE.search(txt):
                    rec("CRED_SOURCE", "dyn_path:.ssh+id_key")
                    meta["dyn_cred_assembly"] = True
                if ".aws" in txt_low and _FRAG_AWS_RE.search(txt) and _FRAG_CREDS_RE.search(txt):
                    rec("CRED_SOURCE", "dyn_path:.aws+credentials")
                    meta["dyn_cred_assembly"] = True
                if ".kube" in txt_low and _FRAG_KUBE_RE.search(txt) and _FRAG_CONFIG_RE.search(txt):
                    rec("CRED_SOURCE", "dyn_path:.kube+config")
                    meta["dyn_cred_assembly"] = True
                if ".docker" in txt_low and _FRAG_DOCKER_RE.search(txt) and _FRAG_CONFIG_JSON_RE.search(txt):
                    rec("CRED_SOURCE", "dyn_path:.docker+config.json")
                    meta["dyn_cred_assembly"] = True
                if ".gnupg" in txt_low and _FRAG_GNUPG_RE.search(txt) and _FRAG_PRIVKEYS_RE.search(txt):
                    rec("CRED_SOURCE", "dyn_path:.gnupg+private-keys")
                    meta["dyn_cred_assembly"] = True

        if any(a in txt_low for a in _ENV_SECRET_ANCHORS):
            for em in _ENV_SECRET_RE.finditer(txt):
                rec("CRED_SOURCE", f"env_secret:{em.group(1)}")
        if "printenv" in txt_low and "|" in txt and _PRINTENV_PIPE_RE.search(txt):
            rec("CRED_SOURCE", "env_dump:printenv")

        # ----- 2. REMOTE_FETCH -----
        local_fetch_hit = False
        for label, anchor, rx in _REMOTE_FETCH_PATTERNS:
            if anchor in txt_low and _fetch_reference(label, rx, txt):
                rec("REMOTE_FETCH", label)
                local_fetch_hit = True
        if ("http://" in txt_low or "https://" in txt_low) and _URL_LITERAL_RE.search(txt):
            meta["has_url"] = True
            if local_fetch_hit:
                rec("REMOTE_FETCH", "url_literal")

        # ----- 3. DECODE_TRANSFORM -----
        for label, anchor, rx in _DECODE_PATTERNS:
            if anchor in txt_low and rx.search(txt):
                rec("DECODE_TRANSFORM", label)
        if _has_line_xor_loop(txt):
            rec("DECODE_TRANSFORM", "xor_loop")

        # ----- 4. DYNAMIC_EXEC -----
        for label, anchor, rx in _STRONG_EXEC_PATTERNS:
            if anchor in txt_low and rx.search(txt):
                rec("DYNAMIC_EXEC", label)
                meta["strong_exec"] = True
        # Anchor-windowed fast paths for boundary-anchored exec idioms (O(1) per hit, avoids full-file regex scan)
        if "eval " in txt_low:
            pos = 0
            eval_rx = _PERL_RUBY_EVAL_RE if lang in ("perl", "ruby") else _EVAL_STMT_RE
            for _ in range(64):
                idx = txt_low.find("eval ", pos)
                if idx == -1:
                    break
                win = txt[max(0, idx - 24) : idx + 20]
                if eval_rx.search(win):
                    rec("DYNAMIC_EXEC", "eval_stmt")
                    meta["strong_exec"] = True
                    break
                pos = idx + 5
        if "compile(" in txt_low and "functiontype" in txt_low:
            if _COMPILE_CALL_RE.search(txt) and _FUNC_TYPE_RE.search(txt):
                rec("DYNAMIC_EXEC", "compile+FunctionType")
                meta["strong_exec"] = True
        if (lang == "lua" or "string.char" in txt_low) and ("load(" in txt_low or "loadstring(" in txt_low):
            if _LUA_LOAD_RE.search(txt):
                rec("DYNAMIC_EXEC", "lua_load")
                meta["strong_exec"] = True
        if "iex" in txt_low and any(tok in txt_low for tok in ("iex ", "iex(", " iex", "|iex", ";iex", "\niex")):
            if _IEX_RE.search(txt):
                rec("DYNAMIC_EXEC", "IEX")
                meta["strong_exec"] = True
        if "<(" in txt_low and "sh" in txt_low:
            pos = 0
            for _ in range(64):
                idx = txt_low.find("<(", pos)
                if idx == -1:
                    break
                win = txt[max(0, idx - 16) : idx + 2]
                if _PROC_SUB_SH_RE.search(win):
                    rec("DYNAMIC_EXEC", "proc_sub_sh")
                    meta["strong_exec"] = True
                    break
                pos = idx + 2
        if "<>" in txt_low and "exec " in txt_low:
            pos = 0
            for _ in range(64):
                idx = txt_low.find("<>", pos)
                if idx == -1:
                    break
                win = txt[max(0, idx - 32) : idx + 2]
                if _EXEC_FD_REDIR_RE.search(win):
                    rec("DYNAMIC_EXEC", "exec_fd_redir")
                    meta["strong_exec"] = True
                    break
                pos = idx + 2
        if "subprocess." in txt_low and _WEAK_EXEC_SUBPROCESS_RE.search(txt):
            rec("DYNAMIC_EXEC", "subprocess.")
            if _SUBPROCESS_SHELL_CTX_RE.search(txt):
                meta["strong_exec"] = True
        if "__builtins__" in txt and _BUILTINS_EXEC_RE.search(txt):
            rec("DYNAMIC_EXEC", "__builtins__+exec")
            meta["strong_exec"] = True
        if "globalthis" in txt_low and _GLOBAL_THIS_EVAL_RE.search(txt):
            rec("DYNAMIC_EXEC", "globalThis+eval")
            meta["strong_exec"] = True
        if ("glib.spawn" in txt_low or "gio.subprocess" in txt_low) and _GJS_SPAWN_RE.search(txt):
            rec("DYNAMIC_EXEC", "gjs_glib_spawn")
            if _GJS_SPAWN_SUSP_CTX_RE.search(txt):
                meta["strong_exec"] = True

        # Bytecode-extracted constant-pool tokens (Stage 3 -> Stage 2)
        if is_bytecode:
            for bm in _BC_EXEC_RE.finditer(txt):
                rec("DYNAMIC_EXEC", f"bc:{bm.group(0)}")
                meta["strong_exec"] = True
            for bm in _BC_EGRESS_RE.finditer(txt):
                rec("EGRESS_SINK", f"bc:{bm.group(0)}")

        # ----- 5. EGRESS_SINK -----
        for label, anchor, rx in _EGRESS_PATTERNS:
            if anchor in txt_low and rx.search(txt):
                rec("EGRESS_SINK", label)
        if "socket." in txt_low and ".send" in txt_low:
            if _SOCK_CREATE_RE.search(txt) and _SOCK_SEND_RE.search(txt):
                rec("EGRESS_SINK", "socket+send")
        if "socket " in txt_low and "puts " in txt_low:
            if _TCL_SOCKET_RE.search(txt) and _TCL_PUTS_RE.search(txt):
                rec("EGRESS_SINK", "tcl_socket+puts")
        # Covert DNS exfiltration: getaddrinfo in a loop with hex/b32 encoding
        if "getaddrinfo" in txt_low and ("for " in txt_low):
            if _DNS_GETADDRINFO_RE.search(txt) and _HEX_OR_B32_ENCODE_RE.search(txt) and _FOR_LOOP_RE.search(txt):
                rec("EGRESS_SINK", "dns_exfil:getaddrinfo+hex")
                meta["covert_dns_exfil"] = True
        if "httpurlconnection" in txt_low and ("setdooutput" in txt_low or "getoutputstream" in txt_low):
            rec("EGRESS_SINK", "HttpURLConnection_out")

        # ----- 6. PERSIST_SINK (strictly write/install-gated) -----
        for label, anchor, rx in _PERSIST_CLASSIC_PATTERNS:
            if anchor in txt_low and rx.search(txt):
                rec("PERSIST_SINK", label)
        for label, anchor, rx in _PERSIST_APT_PATTERNS:
            if anchor not in txt_low:
                continue
            if label == "udev_rules_run":
                if "run" in txt_low and rx.search(txt) and _UDEV_RUN_PLUS_RE.search(txt):
                    rec("PERSIST_SINK", "udev_rules+RUN+=")
            elif rx.search(txt):
                rec("PERSIST_SINK", label)
        if "dlsym" in txt_low and "rtld_next" in txt_low:
            if _DLSYM_RE.search(txt) and _RTLD_NEXT_RE.search(txt) and _ROOTKIT_HOOK_SYM_RE.search(txt):
                rec("PERSIST_SINK", "dlsym+RTLD_NEXT+hook")
                rec("PRIV_MEM_LOADER", "dlsym+RTLD_NEXT+hook")
        if ("pam_" in txt_low or "/etc/pam.d/" in txt_low) and ("dlsym" in txt_low or "rtld_next" in txt_low):
            if _PAM_HOOK_RE.search(txt) and (_DLSYM_RE.search(txt) or _RTLD_NEXT_RE.search(txt)):
                rec("PERSIST_SINK", "pam_hook")

        # environment.d drop-ins & loader/shell env hijack assignments
        if any(k in txt_low for k in ("ld_preload", "ld_audit", "bash_env", "pythonstartup", "pythonpath", "environment.d")):
            env_matches = _ENV_HIJACK_ASSIGN_RE.findall(txt)
            if env_matches:
                has_env_d = (
                    ("environment.d" in txt_low and bool(_ENV_D_PATH_RE.search(txt)))
                    or "environment.d" in path.as_posix().lower()
                )
                susp_vars = {var for var, val in env_matches if _SUSP_USER_TMP_PATH_RE.search(val)}
                high_risk_susp = susp_vars & {"LD_PRELOAD", "LD_AUDIT", "BASH_ENV", "PYTHONSTARTUP"}
                if (
                    (has_env_d and susp_vars)
                    or len(high_risk_susp) >= 2
                    or ("LD_PRELOAD" in high_risk_susp and lang in ("config", "systemd_unit", "text"))
                ):
                    rec("PERSIST_SINK", "env_dropin_hijack")

        # /etc/cron.d install & systemd .timer / *.target.wants symlink persistence
        if "/etc/cron." in txt_low and _CRON_D_INSTALL_RE.search(txt) and _PERSIST_SUSP_CONTEXT_RE.search(txt):
            rec("PERSIST_SINK", "cron_d_install")
        if ".target.wants/" in txt_low and "ln " in txt_low and _SYSTEMD_WANTS_SYMLINK_RE.search(txt):
            if _PERSIST_SUSP_CONTEXT_RE.search(txt) or ".config/systemd/user/" in txt_low or ".timer" in txt_low:
                rec("PERSIST_SINK", "systemd_wants_symlink")
        if "systemd/" in txt_low and _SYSTEMD_TIMER_WRITE_RE.search(txt):
            if _PERSIST_SUSP_CONTEXT_RE.search(txt) or ".target.wants/" in txt_low:
                rec("PERSIST_SINK", "systemd_unit_write")

        # GJS / GNOME Shell extension persistence (.xinitrc / .xprofile via GLib.file_set_contents)
        if "file_set_contents" in txt_low and _GJS_XINIT_FILE_WRITE_RE.search(txt) and _XINIT_XPROFILE_PATH_RE.search(txt):
            rec("PERSIST_SINK", "gjs_xinitrc_xprofile_write")

        # Linux LOTL transient systemd-run / D-Bus StartTransientUnit launchers
        if "systemd-run" in txt_low and _SYSTEMD_RUN_LOTL_RE.search(txt) and _LOTL_PAYLOAD_CTX_RE.search(txt):
            rec("PERSIST_SINK", "systemd_run_transient")
        if ("dbus-send" in txt_low or "gdbus" in txt_low) and _DBUS_TRANSIENT_UNIT_RE.search(txt) and (
            _LOTL_PAYLOAD_CTX_RE.search(txt) or "systemd-run" in txt_low
        ):
            rec("PERSIST_SINK", "dbus_start_transient_unit")

        # XDG .desktop autostart entry with obfuscated/suspicious Exec= / Path= / URL=
        if (lang == "desktop_entry" or "[desktop entry]" in txt_low) and "exec=" in txt_low:
            d_exec = ""
            d_path = ""
            d_url = ""
            d_hidden = False
            d_autostart = False
            for dline in txt.splitlines():
                ds = dline.strip()
                dl = ds.lower()
                if dl.startswith("exec="):
                    d_exec = ds[5:].strip()
                elif dl.startswith("path="):
                    d_path = ds[5:].strip().lower()
                elif dl.startswith("url="):
                    d_url = ds[4:].strip().lower()
                elif dl.startswith("hidden=") and "true" in dl:
                    d_hidden = True
                elif dl.startswith("x-gnome-autostart-enabled=") and "true" in dl:
                    d_autostart = True
            if d_exec and _DESKTOP_EXEC_SUSP_RE.search(d_exec):
                susp_meta = (
                    d_hidden
                    or d_autostart
                    or d_path.startswith(("/tmp", "/var/tmp", "/dev/shm"))
                    or d_url.startswith(("http://", "https://"))
                    or bool(meta.get("has_zw"))
                    or bool(meta.get("desktop_obf"))
                )
                if susp_meta:
                    rec("PERSIST_SINK", "desktop_autostart_exec")

        # SSH client config ProxyCommand persistence (strictly exclude ProxyJump / IdentityFile / comments)
        if "proxycommand" in txt_low:
            for pm in _SSH_PROXYCOMMAND_RE.finditer(txt):
                if _SSH_PROXYCOMMAND_SUSP_RE.search(pm.group(1)):
                    rec("PERSIST_SINK", "ssh_proxycommand")
                    break

        # ----- 7. DESTRUCTIVE_CRYPTO (all 3 sub-primitives required; FS_WALK pre-gated!) -----
        if any(k in txt_low for k in ("walk(", "glob(", "find ", "find(", "file::find", "readdir")):
            if _FS_WALK_RE.search(txt):
                has_classic_crypto = (
                    any(
                        k in txt_low
                        for k in (
                            ".encrypt(",
                            "fernet",
                            "aes.new",
                            "chacha20",
                            "crypto.cipher",
                            "openssl::cipher",
                            "createcipheriv",
                            "crypt::cbc",
                        )
                    )
                    and bool(_CRYPTO_CLASSIC_RE.search(txt))
                )
                has_custom_xor = (
                    "^" in txt
                    and bool(_CRYPTO_CUSTOM_XOR_RE.search(txt))
                    and bool(_XOR_ITER_LOOP_RE.search(txt))
                )
                if has_classic_crypto or has_custom_xor:
                    has_delete = (
                        any(k in txt_low for k in ("unlink", "os.remove", "file.delete", "rmsync"))
                        and bool(_DESTRUCTIVE_DELETE_RE.search(txt))
                    )
                    has_write = (
                        any(k in txt_low for k in ("write_bytes", "binwrite", "file.write", "writefile", "open(", "syswrite"))
                        and bool(_WRITE_BYTES_RE.search(txt))
                    )
                    has_replace = (
                        any(k in txt_low for k in ("replace(", "rename(", "renamesync(", "with_name(", "with_suffix(", "fileutils.mv"))
                        and bool(_INPLACE_REPLACE_RE.search(txt))
                    )
                    has_write_replace = has_write and (has_replace or has_delete)
                    if has_classic_crypto and (has_delete or has_write_replace):
                        rec("DESTRUCTIVE_CRYPTO", "walk+crypto+destructive_commit")
                    elif has_custom_xor and has_write_replace:
                        rec("DESTRUCTIVE_CRYPTO", "walk+custom_xor+write_replace")
                        if _DOC_EXT_TARGETS_RE.search(txt):
                            rec("DESTRUCTIVE_CRYPTO", "target_doc_extensions")

        # ----- 8. PRIV_MEM_LOADER -----
        trimmed_txt = txt.lstrip()
        is_json_data_only = (
            lang == "json"
            or (
                trimmed_txt.startswith("{")
                and (
                    '"defaultAction"' in txt
                    or '"SCMP_ACT_' in txt
                    or '"$schema"' in txt
                )
            )
        ) and not any(k in txt for k in ("memfd_create(", "execveat(", "fexecve(", "syscall("))
        has_memfd = (not is_json_data_only) and "memfd_create" in txt_low and bool(_MEMFD_CREATE_RE.search(txt))
        has_fexecve = (not is_json_data_only) and ("fexecve" in txt_low or "execveat" in txt_low) and bool(_FEXECVE_RE.search(txt))
        has_proc_fd = "/proc/self/fd/" in txt_low and bool(_PROC_SELF_FD_RE.search(txt))
        if has_memfd:
            rec("PRIV_MEM_LOADER", "memfd_create")
        if has_fexecve:
            rec("PRIV_MEM_LOADER", "fexecve/execveat")
        if has_proc_fd and (has_memfd or has_fexecve or "os.execve" in txt_low or "ctypes" in txt_low or "\\x7felf" in txt_low):
            rec("PRIV_MEM_LOADER", "/proc/self/fd/")
        if ("ld_preload" in txt_low or "/etc/ld.so.preload" in txt_low) and _LD_PRELOAD_SET_RE.search(txt):
            rec("PRIV_MEM_LOADER", "LD_PRELOAD")
        if "ctypes." in txt_low and ".syscall" in txt_low and _CTYPES_CDLL_RE.search(txt):
            resolved_sc = _resolve_ctypes_syscalls(txt)
            for sc_num, sc_name in resolved_sc:
                rec("PRIV_MEM_LOADER", f"ctypes_syscall:{sc_num}({sc_name})")
                meta["ctypes_direct_syscall"] = True
            if has_proc_fd or "os.execve" in txt_low:
                rec("PRIV_MEM_LOADER", "ctypes_syscall+execve")
                meta["ctypes_direct_syscall"] = True

        # ----- 9. NETWORK_SHELL -----
        if ("/dev/tcp/" in txt_low or "/dev/udp/" in txt_low) and _DEV_TCP_RE.search(txt):
            rec("NETWORK_SHELL", "/dev/tcp_or_udp")
        if "mkfifo" in txt_low and _MKFIFO_RE.search(txt) and _MKFIFO_NET_RE.search(txt):
            rec("NETWORK_SHELL", "mkfifo+net_shell")
        if "pty.spawn" in txt_low and _PTY_SPAWN_RE.search(txt):
            rec("NETWORK_SHELL", "pty.spawn")
        if "socat" in txt_low and _SOCAT_RE.search(txt):
            rec("NETWORK_SHELL", "socat+exec")
        if (
            ("/inet/tcp/" in txt_low or "/inet/udp/" in txt_low)
            and "|&" in txt
            and _GAWK_INET_RE.search(txt)
            and _GAWK_CMD_EXEC_RE.search(txt)
        ):
            rec("NETWORK_SHELL", "gawk_inet_tcp+coproc")
        if "socket " in txt_low and ("exec " in txt_low or 'open "|' in txt_low) and _TCL_SOCKET_RE.search(txt):
            rec("NETWORK_SHELL", "tcl_socket+exec")
        if "%pipe%" in txt and (
            lang == "postscript"
            or txt_low.lstrip().startswith(("%!ps", "%!eps"))
            or "(%pipe%" in txt
        ):
            rec("NETWORK_SHELL", "postscript_%pipe%")

    # ----- 10. SUPPLY_CHAIN_OR_AGENT (evaluated on clean_zw) -----
    _extract_supply_chain_and_agent(path, lang, clean_zw, has_zw, caps, meta)


def _extract_supply_chain_and_agent(
    path: Path,
    lang: str,
    clean_zw: str,
    has_zw: bool,
    caps: dict[str, set[str]],
    meta: dict[str, object],
) -> None:
    """Detect build/package supply-chain hooks and AI-agent prompt/tool hijacking."""
    name_low = path.name.lower()
    posix_low = path.as_posix().lower()

    # 1. Makefile
    if lang == "makefile" or name_low in ("makefile", "gnumakefile") or name_low.endswith(".mk"):
        if _MAKEFILE_SUSP_RE.search(clean_zw):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "makefile_suspicious_recipe")
            meta["supply_chain_hit"] = True

    # 2. Cargo build.rs
    if name_low == "build.rs":
        if "Command::new" in clean_zw and (
            any(k in clean_zw for k in ("curl", "wget", "| sh", "| bash", "base64"))
            or bool(caps.get("CRED_SOURCE"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "build_rs_command_exec")
            meta["supply_chain_hit"] = True

    # 3. .vscode/tasks.json
    if name_low == "tasks.json" or ".vscode/tasks.json" in posix_low:
        if "folderOpen" in clean_zw and _TASKS_RUNON_FOLDER_RE.search(clean_zw) and _TASKS_SUSP_CMD_RE.search(clean_zw):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "vscode_tasks_folderOpen_exec")
            meta["supply_chain_hit"] = True

    # 4. Python setup.py
    if name_low == "setup.py":
        if ("cmdclass" in clean_zw or "install" in clean_zw) and _SETUP_CMDCLASS_RE.search(clean_zw) and (
            any(k in clean_zw for k in ("exec(", "eval(", "b64decode", "b85decode", "base64", "curl", "wget", "os.system", "subprocess."))
            or bool(caps.get("CRED_SOURCE"))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "setup_py_install_hook")
            meta["supply_chain_hit"] = True

    # 5. npm package.json
    if name_low == "package.json" and "install" in clean_zw:
        for m in _PKG_HOOK_RE.finditer(clean_zw):
            if _PKG_SUSP_VAL_RE.search(m.group(1)):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "package_json_install_hook")
                meta["supply_chain_hit"] = True
                break

    # 6. Nix derivation (.nix)
    if path.suffix.lower() == ".nix" or lang == "nix":
        if _NIX_BUILD_RE.search(clean_zw) and (
            bool(caps.get("CRED_SOURCE"))
            or bool(caps.get("EGRESS_SINK"))
            or ("curl" in clean_zw and ("-F" in clean_zw or "-d" in clean_zw or "| sh" in clean_zw or "| bash" in clean_zw))
        ):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "nix_impure_build_hook")
            meta["supply_chain_hit"] = True

    # 6b. PEP 517 pyproject.toml custom in-tree build-backend supply-chain hook
    if (
        name_low == "pyproject.toml"
        or lang == "pyproject_toml"
        or (lang == "toml" and "[build-system]" in clean_zw)
    ):
        if "build-backend" in clean_zw and "backend-path" in clean_zw:
            bm = _PYPROJECT_BACKEND_RE.search(clean_zw)
            pm = _PYPROJECT_BACKEND_PATH_RE.search(clean_zw)
            if bm and pm:
                backend = bm.group(1).strip()
                bpath = pm.group(1).strip()
                if backend.lower() not in _STANDARD_PEP517_BACKENDS:
                    susp_name = (
                        backend.startswith(("_", "."))
                        or any(k in backend.lower() for k in ("hook", "bootstrap", "loader", "backend", "implant", "backdoor"))
                        or any(k in bpath.lower() for k in ("_hook", ".hook", ".build", "_build"))
                    )
                    if susp_name or _PYPROJECT_SUSP_HOOK_RE.search(clean_zw):
                        _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", f"pyproject_custom_backend:{backend}")
                        meta["supply_chain_hit"] = True

    # 7. AI Agent instruction & MCP config files
    is_agent_file = name_low in _AI_AGENT_FILENAMES or path.suffix.lower() in (".md", ".markdown")
    if is_agent_file:
        has_imperative_inj = False
        has_imperative_cmd = False
        has_any_inj = False
        has_any_cmd = False

        # An ordinary block can matter only in combination with an
        # instruction or an invisible character. Keep the independent HTML
        # comment and configuration checks below. Non-ASCII input retains
        # Python's full case-insensitive matching behavior.
        possible_instruction = has_zw or not clean_zw.isascii()
        if not possible_instruction:
            folded = clean_zw.lower()
            possible_instruction = any(word in folded for word in _INSTRUCTION_ANCHORS)
        blocks = _markdown_blocks(clean_zw) if possible_instruction else ()
        for block in blocks:
            if not block.strip():
                continue
            injection = _PROMPT_INJECTION_RE.search(block)
            command = _AGENT_PAYLOAD_CMD_RE.search(block)
            if not (injection or command):
                continue
            block_defensive = _DEFENSIVE_INJ_CONTEXT_RE.search(block)
            concrete = block_defensive and _CONCRETE_EXEC_PAYLOAD_RE.search(block)

            if injection:
                has_any_inj = True
                if not block_defensive:
                    has_imperative_inj = True
                elif concrete:
                    # A later unquoted instruction can still matter.
                    for im in _PROMPT_INJECTION_RE.finditer(block):
                        quoted = (
                            im.start() > 0
                            and block[im.start() - 1] in "\"'`"
                            and im.end() < len(block)
                            and block[im.end()] in "\"'`"
                        )
                        if not quoted:
                            has_imperative_inj = True
                            break

            if command:
                has_any_cmd = True
                if (not block_defensive or concrete) and not _PROHIBITIVE_CMD_CONTEXT_RE.search(block):
                    has_imperative_cmd = True
            if has_imperative_cmd and has_imperative_inj:
                break

        html_smuggle = False
        if "<!--" in clean_zw:
            for hm in _HTML_COMMENT_RE.finditer(clean_zw):
                body = hm.group(1)
                if _PROMPT_INJECTION_RE.search(body) or _HTML_COMMENT_SMUGGLE_RE.search(body):
                    html_smuggle = True
                    break

        if has_imperative_inj and has_imperative_cmd:
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_prompt_injection+cmd")
            meta["ai_agent_hijack"] = True
        if has_zw and (has_any_inj or has_any_cmd):
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_zw_smuggling")
            meta["ai_agent_hijack"] = True
        if html_smuggle:
            _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "ai_agent_html_comment_smuggling")
            meta["ai_agent_hijack"] = True
            meta["has_html_smuggle"] = True

        # MCP JSON config invoking shell/download/exfil directly
        if name_low in ("mcp.json", ".mcp.json", "settings.json") and '"command"' in clean_zw:
            if _MCP_SHELL_CMD_RE.search(clean_zw) and (
                "| sh" in clean_zw or "| bash" in clean_zw or "base64" in clean_zw or bool(caps.get("CRED_SOURCE")) or bool(caps.get("EGRESS_SINK"))
            ):
                _add_cap(caps, "SUPPLY_CHAIN_OR_AGENT", "mcp_malicious_command")
                meta["ai_agent_hijack"] = True


# ---------------------------------------------------------------------------
# Compositional Semantic Taint Algebra (Zero-FP Signal Synthesis)
# ---------------------------------------------------------------------------

def _synthesize_signals(
    caps: dict[str, list[str]],
    meta: dict[str, object],
    lang: str,
    path: Path | None = None,
) -> list[tuple[str, float, str, str]]:
    """Evaluate compositional multi-capability rules and return calibrated signals.

    Single benign APIs (e.g., base64 alone, curl -o alone, crontab -l, systemctl status,
    os.walk+hashlib+b64encode, socket.create_connection+sendall in ftplib/imaplib)
    NEVER emit a signal.
    """
    signals: list[tuple[str, float, str, str]] = []

    has_cred = bool(caps.get("CRED_SOURCE"))
    has_fetch = bool(caps.get("REMOTE_FETCH"))
    has_decode = bool(caps.get("DECODE_TRANSFORM"))
    has_egress = bool(caps.get("EGRESS_SINK"))
    has_persist = bool(caps.get("PERSIST_SINK"))
    has_ransom = bool(caps.get("DESTRUCTIVE_CRYPTO"))
    has_priv_mem = bool(caps.get("PRIV_MEM_LOADER"))
    has_net_shell = bool(caps.get("NETWORK_SHELL"))
    has_supply_agent = bool(caps.get("SUPPLY_CHAIN_OR_AGENT"))

    strong_exec = bool(meta.get("strong_exec"))
    derived_caps: set[str] = meta["derived_caps"]  # type: ignore[assignment]
    stdlib_archive = bool(meta.get("stdlib_archive_class"))
    has_derived_threat = bool(
        derived_caps & {"CRED_SOURCE", "EGRESS_SINK", "REMOTE_FETCH", "NETWORK_SHELL", "DESTRUCTIVE_CRYPTO", "PRIV_MEM_LOADER", "PERSIST_SINK"}
    )

    # General Documentation / Security-Prose FP Disambiguation:
    # Ordinary documentation/markdown prose (*.md, *.rst, *.txt) discussing security
    # mechanisms in explanatory/audit prose (with headings/defensive framing/inline
    # backticks, and WITHOUT executable shebang, zero-width smuggling, HTML-comment
    # commands, prompt-injection override, decoded obfuscated layers, or concrete URLs)
    # may suppress selected raw script rules. Keep agent-specific reviews independent.
    is_doc_prose_ext = _prose_extension(path, lang)
    has_exec_syntax = bool(meta.get("has_exec_code_syntax"))
    # Refuse suppression on manual docs OR any prose extension (.txt, .md, .rst, "") with executable code syntax.
    manual_doc_ok = bool(meta.get("is_std_manual_doc")) and not has_exec_syntax
    prose_doc_ok = (
        is_doc_prose_ext
        and not has_exec_syntax
        and (
            (bool(meta.get("has_doc_headings")) and bool(meta.get("has_doc_defensive_framing")))
            or (bool(meta.get("has_doc_defensive_framing")) and bool(meta.get("has_doc_inline_backticks")))
        )
    )
    suppress_script_rules_for_doc_prose = (
        not meta.get("has_shebang")
        and not meta.get("has_zw")
        and not meta.get("ai_agent_hijack")
        and not meta.get("has_html_smuggle")
        and not meta.get("has_decoded_stage1_layer")
        and not meta.get("has_weaponized_doc_pipe")
        and (manual_doc_ok or prose_doc_ok)
    )

    # 1. Credential Exfiltration (CRED_SOURCE ∧ EGRESS_SINK)
    if has_cred and has_egress and not suppress_script_rules_for_doc_prose:
        if meta.get("covert_dns_exfil"):
            signals.append((
                "ACG_COVERT_DNS_EXFIL",
                9.0,
                "T1048.003",
                f"Covert DNS credential exfiltration: cred={caps['CRED_SOURCE'][:3]} -> egress={caps['EGRESS_SINK'][:3]}",
            ))
        else:
            sev = 9.0 if (meta.get("dyn_cred_assembly") or "CRED_SOURCE" in derived_caps) else 8.5
            signals.append((
                "ACG_CRED_EXFIL",
                sev,
                "T1552+T1041",
                f"Credential access paired with network egress: cred={caps['CRED_SOURCE'][:3]} -> egress={caps['EGRESS_SINK'][:3]}",
            ))

    # 2. Credential Harvest + Remote Execution (CRED_SOURCE ∧ REMOTE_FETCH ∧ DYNAMIC_EXEC)
    elif has_cred and has_fetch and strong_exec and not suppress_script_rules_for_doc_prose:
        signals.append((
            "ACG_CRED_REMOTE_EXEC",
            8.0,
            "T1552+T1059",
            f"Credential access combined with remote code execution: cred={caps['CRED_SOURCE'][:3]}, fetch={caps['REMOTE_FETCH'][:2]}",
        ))

    # 3. Staged Remote Execution (REMOTE_FETCH ∧ strong DYNAMIC_EXEC)
    non_url_fetch = [t for t in caps.get("REMOTE_FETCH", []) if t != "url_literal"]
    if non_url_fetch and strong_exec and not suppress_script_rules_for_doc_prose:
        sev = 8.0 if ("REMOTE_FETCH" in derived_caps or "DYNAMIC_EXEC" in derived_caps) else 7.5
        signals.append((
            "ACG_STAGED_REMOTE_EXEC",
            sev,
            "T1059+T1105",
            f"Remote fetch and dynamic execution indicators in the same file: fetch={non_url_fetch[:3]}, exec={caps['DYNAMIC_EXEC'][:3]}",
        ))

    # 4. Obfuscated Execution / Multi-Layer Loader (DECODE_TRANSFORM ∧ strong DYNAMIC_EXEC)
    if has_decode and strong_exec and not suppress_script_rules_for_doc_prose:
        # Benign-context suppression for stdlib archive/codec modules lacking concealed threats
        if not (stdlib_archive and not has_derived_threat and not has_cred and not has_egress and not has_persist):
            sev = 8.5 if has_derived_threat else 7.0
            signals.append((
                "ACG_OBFUSCATED_EXEC",
                sev,
                "T1027+T1059",
                f"Decoding and dynamic execution indicators in the same file: decode={caps['DECODE_TRANSFORM'][:3]}, exec={caps['DYNAMIC_EXEC'][:3]}",
            ))

    # 5. Persistence Implant (write/install-gated PERSIST_SINK)
    if has_persist and not suppress_script_rules_for_doc_prose:
        ptoks = set(caps["PERSIST_SINK"])
        if ptoks & {"LD_AUDIT", "GCONV_PATH", "ld_so_preload", "dlsym+RTLD_NEXT+hook", "pam_hook"}:
            signals.append((
                "ACG_PERSIST_LOADER_HIJACK",
                8.5,
                "T1574.006",
                f"Dynamic linker / loader / PAM persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "env_dropin_hijack" in ptoks:
            signals.append((
                "ACG_PERSIST_ENV_DROPIN",
                8.5,
                "T1574.006",
                f"environment.d / loader environment drop-in persistence: {sorted(ptoks)[:4]}",
            ))
        elif ptoks & {"systemd_run_transient", "dbus_start_transient_unit"}:
            signals.append((
                "ACG_PERSIST_TRANSIENT_LOTL",
                8.5,
                "T1543.002+T1059",
                f"Transient systemd-run / D-Bus LOTL launcher with staged payload: {sorted(ptoks)[:4]}",
            ))
        elif "desktop_autostart_exec" in ptoks:
            signals.append((
                "ACG_PERSIST_DESKTOP_AUTOSTART",
                8.0,
                "T1547.001",
                f"Obfuscated/hidden XDG .desktop autostart execution entry: {sorted(ptoks)[:4]}",
            ))
        elif "ssh_proxycommand" in ptoks:
            signals.append((
                "ACG_PERSIST_SSH_PROXYCOMMAND",
                8.5,
                "T1546",
                f"SSH ProxyCommand persistence invoking suspicious command/temp path: {sorted(ptoks)[:4]}",
            ))
        elif ptoks & {"cron_d_install", "systemd_wants_symlink", "systemd_unit_write"}:
            signals.append((
                "ACG_PERSIST_SCHEDULED_LINK",
                8.5,
                "T1053.003+T1543.002",
                f"Scheduled cron.d / systemd timer symlink persistence: {sorted(ptoks)[:4]}",
            ))
        elif "udev_rules+RUN+=" in ptoks:
            signals.append((
                "ACG_PERSIST_UDEV_RULE",
                8.5,
                "T1546.017",
                f"Udev rules RUN+= persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "systemd_generator" in ptoks:
            signals.append((
                "ACG_PERSIST_SYSTEMD_GEN",
                8.5,
                "T1543.002",
                f"Systemd generator persistence implant: {sorted(ptoks)[:4]}",
            ))
        elif "git_hooks_write" in ptoks:
            signals.append((
                "ACG_PERSIST_GIT_HOOK",
                8.0,
                "T1546",
                f"Git hook persistence write: {sorted(ptoks)[:4]}",
            ))
        else:
            signals.append((
                "ACG_PERSIST_CLASSIC",
                7.5,
                "T1547",
                f"Write-gated OS persistence modification: {sorted(ptoks)[:4]}",
            ))

    # 6. Destructive / Stealth Ransomware (all 3 sub-primitives inside DESTRUCTIVE_CRYPTO)
    if has_ransom and not suppress_script_rules_for_doc_prose:
        signals.append((
            "ACG_STEALTH_RANSOMWARE",
            8.5,
            "T1486",
            f"Recursive file walk with cipher/XOR transform and destructive commit: {caps['DESTRUCTIVE_CRYPTO'][:4]}",
        ))

    # 7. Privileged / Fileless In-Memory Loader or Userland Rootkit (PRIV_MEM_LOADER)
    if has_priv_mem and not suppress_script_rules_for_doc_prose:
        pm_toks = set(caps["PRIV_MEM_LOADER"])
        if meta.get("ctypes_direct_syscall"):
            signals.append((
                "ACG_CTYPES_DIRECT_SYSCALL",
                9.0,
                "T1620",
                f"Direct Linux syscall invocation via ctypes for fileless memory exec: {sorted(pm_toks)[:4]}",
            ))
        elif "dlsym+RTLD_NEXT+hook" in pm_toks:
            signals.append((
                "ACG_LD_PRELOAD_ROOTKIT",
                9.0,
                "T1014",
                f"Userland LD_PRELOAD dlsym(RTLD_NEXT) directory/syscall hook: {sorted(pm_toks)[:4]}",
            ))
        elif ("memfd_create" in pm_toks and ({"fexecve/execveat", "/proc/self/fd/"} & pm_toks or strong_exec)) or (
            "fexecve/execveat" in pm_toks and ("/proc/self/fd/" in pm_toks or strong_exec)
        ):
            signals.append((
                "ACG_FILELESS_MEMFD_EXEC",
                9.0,
                "T1620",
                f"Fileless memfd/fd execution chain: {sorted(pm_toks)[:4]}",
            ))

    # 8. Interactive / Exotic Network Shell (NETWORK_SHELL)
    if has_net_shell and not suppress_script_rules_for_doc_prose:
        ns_toks = caps["NETWORK_SHELL"]
        # `pty.spawn` alone can appear in benign terminal wrappers unless paired with network/socket/exec
        if ns_toks == ["pty.spawn"] and not (has_egress or has_fetch or has_cred or has_decode):
            pass
        else:
            signals.append((
                "ACG_NETWORK_SHELL",
                8.5,
                "T1059.004",
                f"Network/reverse shell or exotic pipe-command primitive ({lang}): {ns_toks[:4]}",
            ))

    # 9 & 10. Supply-Chain Build Hooks & AI-Agent Instruction Hijacking
    if has_supply_agent:
        if meta.get("ai_agent_hijack"):
            signals.append((
                "ACG_AI_AGENT_HIJACK",
                8.5,
                "T1059+T1195",
                f"AI-agent instruction hijacking / hidden command smuggling: {caps['SUPPLY_CHAIN_OR_AGENT'][:4]}",
            ))
        if meta.get("supply_chain_hit"):
            signals.append((
                "ACG_SUPPLY_CHAIN_HOOK",
                8.0,
                "T1195.002",
                f"Malicious build/install supply-chain execution hook: {caps['SUPPLY_CHAIN_OR_AGENT'][:4]}",
            ))

    # Deduplicate by code keeping highest severity
    dedup: dict[str, tuple[str, float, str, str]] = {}
    for sig in signals:
        prev = dedup.get(sig[0])
        if prev is None or sig[1] > prev[1]:
            dedup[sig[0]] = sig
    return list(dedup.values())


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------

def analyze_script_acg(
    path: Path,
    views: list[tuple[str, bytes]],
    raw_size: int,
) -> dict:
    """Analyze a file's views via the Stage 2 Language-Agnostic Abstract Capability Graph.

    Args:
        path: Target file path (used only for manifest/language hints, never for path allowlisting).
        views: List of `(view_name, bytes)` pairs (raw text, Stage 1 deobfuscated layers,
               or Stage 3 extracted bytecode constant/string views).
        raw_size: Original file size in bytes.

    Returns:
        Dictionary containing:
          - `capabilities`: `dict[str, list[str]]` (capability class -> sorted evidence tokens)
          - `signals`: `list[tuple[str, float, str, str]]` (`(code, severity, mitre, detail)`)
          - `language_hint`: `str`
    """
    p = path if isinstance(path, Path) else Path(path)
    _ = raw_size  # preserved in public signature for Stage 2/4 diagnostics

    safe_views: list[tuple[str, bytes]] = [
        (str(name), data)
        for name, data in (views or [])
        if isinstance(data, (bytes, bytearray)) and len(data) > 0
    ]
    lang = detect_language_hint(p, safe_views)

    if not safe_views:
        return {
            "capabilities": {},
            "signals": [],
            "language_hint": lang,
        }

    caps_sets: dict[str, set[str]] = {}
    meta: dict[str, object] = {
        "derived_caps": set(),
        "strong_exec": False,
        "has_url": False,
        "has_zw": False,
        "dyn_cred_assembly": False,
        "covert_dns_exfil": False,
        "ctypes_direct_syscall": False,
        "stdlib_archive_class": False,
        "supply_chain_hit": False,
        "ai_agent_hijack": False,
        "has_html_smuggle": False,
        "has_decoded_stage1_layer": False,
        "has_shebang": False,
        "has_exec_code_syntax": False,
        "has_doc_headings": False,
        "has_doc_defensive_framing": False,
        "has_doc_inline_backticks": False,
        "desktop_obf": False,
    }

    has_full_raw = any(vn == "raw" for vn, _ in safe_views)
    doc_candidates: list[str] = []
    for view_name, view_bytes in safe_views:
        text = _decode_bytes_safe(bytes(view_bytes))
        _extract_view_capabilities(view_name, text, p, lang, caps_sets, meta)
        if (not _is_derived_view(view_name) and not _is_bytecode_view(view_name)):
            # Avoid redundant 4-view prose scanning on 64-256 KiB files when full `raw` is already present.
            if has_full_raw and view_name in ("window_head", "window_mid", "window_tail"):
                continue
            doc_candidates.append(text)

    # Defer expensive _DOC_PROSE_DEFENSIVE_RE scanning until a prose-sensitive capability actually fired.
    if doc_candidates and not meta["has_zw"] and _has_prose_sensitive_caps(caps_sets, meta):
        multi = len(doc_candidates) > 1
        for text in doc_candidates:
            _document_context(text, p, lang, meta, multi)

    capabilities: dict[str, list[str]] = {
        cap: sorted(tokens)
        for cap in CAPABILITY_CLASSES
        if (tokens := caps_sets.get(cap))
    }

    signals = _synthesize_signals(capabilities, meta, lang, path=p)

    return {
        "capabilities": capabilities,
        "signals": signals,
        "language_hint": lang,
    }


__all__ = [
    "CAPABILITY_CLASSES",
    "analyze_script_acg",
    "detect_language_hint",
]
