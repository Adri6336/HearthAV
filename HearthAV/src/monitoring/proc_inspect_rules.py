# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules, NLG, sanitizer, redactor & risk calibration for HearthProc v1.

Zero GTK, zero filesystem scanning, zero subprocesses, and zero background timers.
Implements:
  - Data models (VocabEntry, ThreatFinding, RiskVerdict, ProcessExplanation, etc.).
  - Parametric T0 grammars for Linux 6.4-7.x kernel threads & subprocess roles.
  - Hardened single-line UI sanitizer wrapping C11 escape_display() with mandatory
    LF/CR/TAB/VT/FF/LS/PS/NEL/BiDi/zero-width flattening (closes pre-study H9).
  - Privacy-safe cmdline redactor & environ key-presence-only summarizer (0% SLR).
  - Identity-verified masquerade, env-hook, memfd/deleted, io_uring, lineage &
    AI-APT ego-subgraph detection rules.
  - Provenance-contextualized risk calibration (prevents Crying Wolf on verified
    OS binaries while allowing memory/masquerade/active-chain overrides).
  - Deterministic Reiter-Dale plain-English NLG with Miller contrastive phrasing
    and mandatory anti-reassurance guard (FORBIDDEN_REASSURANCE_PHRASES).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import PurePosixPath
import re
from typing import Any

from hearthshell_actionable import FORBIDDEN_REASSURANCE_PHRASES
import hearthshell_lex as hs_lex

TRUSTED_SYSTEM_BIN_PREFIXES: tuple[str, ...] = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/opt/",
)

UNTRUSTED_EXEC_PREFIXES: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/run/shm/",
    "/var/run/shm/",
)

SYSTEM_DAEMON_NAMES: frozenset[str] = frozenset({
    "systemd", "systemd-journald", "systemd-networkd", "systemd-udevd",
    "systemd-logind", "systemd-resolved", "systemd-timesyncd", "systemd-oomd",
    "sshd", "cron", "crond", "dbus-daemon", "dbus-broker", "polkitd",
    "NetworkManager", "cupsd", "bluetoothd", "udisksd", "upowerd", "gdm3",
    "rsyslogd", "auditd", "chronyd", "ntpd", "avahi-daemon", "snapd",
    "containerd", "dockerd", "hearthd",
})

_SYSTEM_DAEMON_NAMES_LOW: dict[str, str] = {n.lower(): n for n in SYSTEM_DAEMON_NAMES}
# Linux TASK_COMM_LEN = 16 => /proc/<pid>/comm holds at most 15 chars.
_TRUNC15_DAEMON_PREFIXES: dict[str, str] = {
    name[:15].lower(): name for name in SYSTEM_DAEMON_NAMES if len(name) >= 15
}
_SAFE_DASH_P_FLAGS: frozenset[str] = frozenset({
    "-port", "-pid", "-path", "-profile", "-prefix", "-print", "-py", "-ps", "-pl",
    "-php", "-perl", "-prod", "-proto", "-proxy",
})
_SYSTEM_DAEMON_DIRS: tuple[str, ...] = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/", "/lib64/",
)

KNOWN_BENIGN_IO_URING_NAMES: frozenset[str] = frozenset({
    "systemd", "systemd-journald", "systemd-journal", "postgres", "mysqld",
    "mariadbd", "nginx", "haproxy", "envoy", "caddy", "redis-server",
    "qemu-system-x86_64", "qemu-system-x86", "fio", "ceph-osd", "libvirtd",
    "dockerd", "containerd", "podman", "rustc", "cargo",
})

INTERPRETER_BASENAMES: frozenset[str] = frozenset({
    "python", "python3", "sh", "bash", "dash", "zsh", "fish", "ksh",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "gawk", "awk",
})

SHELL_BASENAMES: frozenset[str] = frozenset({
    "sh", "bash", "dash", "zsh", "fish", "ksh", "ash",
})

SENSITIVE_CLIENT_EXEMPT: frozenset[str] = frozenset({
    "ssh", "scp", "sftp", "ssh-agent", "gpg", "gpg-agent", "git",
    "systemd", "sshd", "gcr-ssh-agent", "gnome-keyring-daemon",
    "hearthd", "hearthav", "curl-ca-bundle",
})

BROWSER_PROFILE_EXEMPT: frozenset[str] = frozenset({
    "firefox", "firefox-bin", "firefox-esr", "librewolf", "librewolf-bin",
    "waterfox", "waterfox-bin", "thunderbird", "thunderbird-bin",
    "chrome", "chromium", "chromium-browser", "brave", "vivaldi-bin",
    "msedge", "opera", "epiphany",
})
_BROWSER_OWN_SENSITIVE_MARKERS: tuple[str, ...] = (
    "/.mozilla/firefox/", "/.config/google-chrome/", "key4.db", "logins.json",
)
_MOZILLA_SANDBOX_BINARIES: frozenset[str] = frozenset({
    "firefox", "firefox-bin", "firefox-esr", "librewolf", "librewolf-bin",
    "waterfox", "waterfox-bin", "thunderbird", "thunderbird-bin",
})

SENSITIVE_ENV_HOOK_KEYS: frozenset[str] = frozenset({
    "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "GCONV_PATH",
    "PYTHONSTARTUP", "PYTHONPATH", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT",
    "BASH_ENV", "ENV",
})

_KTHREAD_NAME_RE = re.compile(
    r"^(?:kworker/|ksoftirqd/|migration/|idle_inject/|cpuhp/|irq/|jbd2/|"
    r"scsi_eh_|scsi_tmf_|iou-wrk-|card\d+-|watchdog/|rcu_|kswapd\d*$|"
    r"kcompactd\d*$|khugepaged$|kthreadd$|kdevtmpfs$|kauditd$|khungtaskd$|"
    r"oom_reaper$|writeback$|ksmd$|kintegrityd$|kblockd$|blkcg_punt_bio$|"
    r"tpm_dev_wq$|watchdogd$|ecryptfs-kthread$|crypto$|kthrotld$|"
    r"slub_flushwq$|netns$|mm_percpu_wq$|inet_frag_wq$|ext4-rsv-conver|"
    r"hwrng$|nv_queue$|btrfs-|psimon$|pool_workqueue_release$|dm_bufio_cache$|"
    r"kdmflush(?:/|$)|kcryptd(?:/|$)|md\d+_|usb-storage$|cfg80211$|uas$|mld$)",
    re.IGNORECASE,
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH|COOKIE|SESSION|BEARER|CERT|"
    r"PRIVATE|DSN|DATABASE_URL|WEBHOOK|SIGNING|LICENSE)",
    re.IGNORECASE,
)

_SECRET_FLAG_NAMES = (
    r"token|password|passwd|pass|passphrase|pwd|secret|api[-_]?key|auth|bearer|"
    r"access[-_]?key(?:[-_]?id)?|private[-_]?key|client[-_]?secret|"
    r"credential|jwt|cookie|db[-_]?pass(?:word)?|gh[-_]?token|github[-_]?token"
)
_ARG_SECRET_FLAG_RE = re.compile(
    rf"^(--?(?:[a-z0-9][a-z0-9_-]{{0,48}}[-_])?(?:{_SECRET_FLAG_NAMES}))([=:])(.+)$",
    re.IGNORECASE,
)
_ARG_SECRET_FLAG_ONLY_RE = re.compile(
    rf"^--?(?:[a-z0-9][a-z0-9_-]{{0,48}}[-_])?(?:{_SECRET_FLAG_NAMES})$",
    re.IGNORECASE,
)
_SHORT_ATTACHED_PW_RE = re.compile(r"^-p(?!ort\b|id\b|ath\b|rofile\b|refix\b|rint\b).{2,}$")
_ENV_SECRET_KEY_RE = re.compile(
    r"^[A-Za-z0-9_]{0,128}(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|PRIVATE_KEY|API_KEY|AUTH|COOKIE|DSN|DATABASE_URL)[A-Za-z0-9_]{0,128}$",
    re.IGNORECASE,
)
_ENV_ASSIGN_SECRET_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]{0,64}(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH|COOKIE|DSN)[A-Za-z0-9_]{0,32})=([^\s'\"`&;|]{1,256})",
    re.IGNORECASE,
)
_JSON_SECRET_RE = re.compile(
    r'("(?:[^"\\]{0,48}(?:key|secret|token|pass|pwd|cred|auth|cookie|private)[^"\\]{0,48})"\s{0,8}:\s{0,8}")([^"]+)(")',
    re.IGNORECASE,
)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|key|api_key|secret|password|pass|auth|access_token|sig)=)([^&#\s]+)",
    re.IGNORECASE,
)
_INLINE_AUTH_RE = re.compile(
    r"(?i)((?:authorization\s*:\s*)?(?:bearer|token|basic|apikey)\s+|(?:x-api-key|cookie)\s*:\s*)[A-Za-z0-9._~+/=;-]{4,}"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
# Bounded scheme prevents quadratic ReDoS on long alphanumeric runs (RC-08).
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{0,15}://[^/\s:@]{1,128}:)([^@\s/]{1,256})(@)")
_KNOWN_KEY_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|gho_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"glpat-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{8,}|ASIA[0-9A-Z]{8,}|AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|npm_[A-Za-z0-9]{8,}|pypi-[A-Za-z0-9_-]{8,}|hf_[A-Za-z0-9]{8,})\b"
)
_PEM_BEGIN_MARKER = "-----BEGIN "
_PEM_END_MARKER = "-----END "
_MAX_SECRET_SCAN_CHARS = 8192

_LINE_CTRL_MAP: dict[str, str] = {
    "\r\n": "[CRLF]",
    "\n": "[LF]",
    "\r": "[CR]",
    "\t": "[TAB]",
    "\x0b": "[VT]",
    "\x0c": "[FF]",
    "\u2028": "[LS]",
    "\u2029": "[PS]",
    "\u0085": "[NEL]",
}
_INVISIBLE_DELETE_TABLE: dict[int, None] = dict.fromkeys(
    (
        *range(0x00, 0x09),
        *range(0x0E, 0x20),
        0x7F,
        *range(0x80, 0xA0),
        *range(0x200B, 0x2010),
        *range(0x202A, 0x202F),
        *range(0x2060, 0x206A),
        0xFEFF,
    ),
    None,
)
_ANSI_ESC_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-9;?]*[ -/]*[@-~]|[@-Z\\\]^_])")
_CSI_C1_RE = re.compile(r"\x9b[0-9;?]*[ -/]*[@-~]")

_JARGON_GLOSSES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bdaemon\b", re.IGNORECASE), "background service"),
    (re.compile(r"\bIPC\b"), "app-to-app chat"),
    (re.compile(r"\bD-Bus\b"), "desktop message bus"),
    (re.compile(r"\bELF\b"), "Linux program file"),
    (re.compile(r"\bPID\b"), "process number"),
    (re.compile(r"\bPPID\b"), "parent process number"),
    (re.compile(r"\bVMA\b"), "memory region"),
    (re.compile(r"\bLSM\b"), "kernel gatekeeper"),
    (re.compile(r"\beBPF\b"), "kernel helper"),
    (re.compile(r"\bBPF\b"), "kernel helper"),
    (re.compile(r"\bSyscall\b", re.IGNORECASE), "system call"),
    (re.compile(r"\bPOSIX\b"), "standard"),
    (re.compile(r"\bUUID\b"), "unique id"),
    (re.compile(r"\bASLR\b"), "memory layout shuffling"),
    (re.compile(r"\bTOCTOU\b"), "timing swap"),
    (re.compile(r"\bGOT\b"), "jump table"),
    (re.compile(r"\b(?:got|plt)\b", re.IGNORECASE), "jump table"),
    (re.compile(r"\bbackground service\b", re.IGNORECASE), "helper"),
    (re.compile(r"\binstalled package\b", re.IGNORECASE), "app"),
    (re.compile(r"\bcommand shell\b", re.IGNORECASE), "text box"),
    (re.compile(r"\bunexpected\b", re.IGNORECASE), "odd"),
    (re.compile(r"\btemporary\b", re.IGNORECASE), "temp"),
    (re.compile(r"\bprogram file\b", re.IGNORECASE), "app"),
    (re.compile(r"\bconnection\b", re.IGNORECASE), "link"),
    (re.compile(r"\bmanagement\b", re.IGNORECASE), "setup"),
    (re.compile(r"\bprocesses\b", re.IGNORECASE), "apps"),
    (re.compile(r"\butilities\b", re.IGNORECASE), "tools"),
    (re.compile(r"\binformation\b", re.IGNORECASE), "info"),
    (re.compile(r"\bdirectory\b", re.IGNORECASE), "folder"),
    (re.compile(r"\bdirectories\b", re.IGNORECASE), "folders"),
    (re.compile(r"\bconfiguration\b", re.IGNORECASE), "settings"),
    (re.compile(r"\bapplication\b", re.IGNORECASE), "app"),
    (re.compile(r"\bapplications\b", re.IGNORECASE), "apps"),
    (re.compile(r"\bexecutable\b", re.IGNORECASE), "app"),
    (re.compile(r"\binterpreter\b", re.IGNORECASE), "runner"),
    (re.compile(r"\benvironment\b", re.IGNORECASE), "setup"),
)

_PARENT_SHELL_ANOMALY_PARENTS: frozenset[str] = frozenset({
    "cupsd", "nginx", "apache2", "httpd", "mysqld", "mariadbd", "postgres",
    "redis-server", "smbd", "nmbd", "avahi-daemon", "bluetoothd", "ntpd",
    "chronyd", "dnsmasq", "named", "exim4", "postfix", "dovecot",
})


@dataclass(frozen=True)
class VocabEntry:
    name: str
    summary: str
    tier: str  # E0, E1, E2, E3, E4
    source: str
    package: str = ""
    category: str = "program"


@dataclass(frozen=True)
class ThreatFinding:
    code: str
    severity: str  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    title: str
    detail: str
    mitre: str = ""
    evidence: str = ""


@dataclass(frozen=True)
class RiskVerdict:
    level: str  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    score: float
    provenance_contextualized: bool
    reason: str


@dataclass(frozen=True)
class ProcessExplanation:
    summary: str
    epistemic_tier: str
    why_flagged: str
    what_where: str
    not_checked: str
    completeness_score: int = 5


@dataclass(frozen=True)
class SpatialContext:
    cwd: str = ""
    open_buckets: dict[str, list[str]] = field(default_factory=dict)
    net_listen: list[str] = field(default_factory=list)
    net_outbound: list[str] = field(default_factory=list)
    unix_sockets: int = 0
    pipe_peers: list[int] = field(default_factory=list)
    io_uring_fds: int = 0
    ns_diverged: list[str] = field(default_factory=list)


@dataclass
class ProcessNode:
    pid: int
    ppid: int
    comm: str
    exe_path: str
    state: str
    kthread_flag: int
    starttime_ticks: int = 0
    exe_dev_ino: str = ""
    exe_sha256: str = ""
    argv_redacted: list[str] = field(default_factory=list)
    env_summary: dict[str, Any] = field(default_factory=dict)
    security_posture: dict[str, Any] = field(default_factory=dict)
    spatial: SpatialContext = field(default_factory=SpatialContext)
    vocab: VocabEntry | None = None
    findings: list[ThreatFinding] = field(default_factory=list)
    verdict: RiskVerdict = field(default_factory=lambda: RiskVerdict("INFO", 0.0, False, "Pending deep check"))
    explanation: ProcessExplanation | None = None
    deep_scanned: bool = False
    mem_mode: str = "unchecked"
    mapped_libs: list[str] = field(default_factory=list)


def sanitize_single_line(raw: str | bytes, *, escape_pango_xml: bool = True, max_len: int = 512) -> str:
    """Render untrusted process/metadata text safely onto a single GTK/Pango line.

    Flattens CRLF/LF/CR/TAB/VT/FF/LS/PS/NEL, strips ANSI CSI/OSC, C0/C1 controls,
    zero-width joiners, and BiDi overrides, then delegates XML/Pango escaping to
    C11 hearthshell_lex.escape_display(). Closes pre-study H9 (100% UIINJ).
    """
    if isinstance(raw, (bytes, bytearray)):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw or "")
    # Pre-strip ANSI/CSI sequences and C1 CSI before control flattening.
    text = _ANSI_ESC_RE.sub("", text)
    text = _CSI_C1_RE.sub("", text)
    # Replace line breaks and tabs explicitly so log forging cannot inject new rows.
    for seq, token in _LINE_CTRL_MAP.items():
        if seq in text:
            text = text.replace(seq, token)
    text = text.translate(_INVISIBLE_DELETE_TABLE)
    # Delegate remaining control & Pango XML escaping to C11 helper.
    try:
        rendered, _trunc = hs_lex.escape_display(text, escape_pango_xml=escape_pango_xml)
    except Exception:
        rendered = text
        if escape_pango_xml:
            rendered = (
                rendered.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#39;")
            )
    # Defense-in-depth post-pass in case C11 ever passes through a whitespace/BiDi char.
    for seq, token in _LINE_CTRL_MAP.items():
        if seq in rendered:
            rendered = rendered.replace(seq, token)
    rendered = rendered.translate(_INVISIBLE_DELETE_TABLE)
    if len(rendered) > max_len:
        cut = rendered[: max_len - 1]
        # Avoid slicing an XML entity such as &lt; or &#39; mid-token (RC-15).
        if escape_pango_xml:
            cut = re.sub(r"&[A-Za-z0-9#]{0,8}$", "", cut)
        rendered = cut + "…"
    return rendered


def _redact_pem_linear(text: str) -> str:
    """Redact complete or truncated PEM blocks in guaranteed O(N) time."""
    if _PEM_BEGIN_MARKER not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        start = text.find(_PEM_BEGIN_MARKER, pos)
        if start < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        out.append("[REDACTED_PEM]")
        end = text.find(_PEM_END_MARKER, start + len(_PEM_BEGIN_MARKER))
        if end < 0:
            break
        tail = text.find("-----", end + len(_PEM_END_MARKER))
        if tail < 0:
            break
        pos = tail + 5
    return "".join(out)


def _redact_inline_secrets(text: str) -> str:
    """Redact inline URL, JWT, auth header, query-param, JSON, PEM & key-prefix secrets in O(N)."""
    item = text[:_MAX_SECRET_SCAN_CHARS]
    item = _redact_pem_linear(item)
    item = _INLINE_AUTH_RE.sub(r"\1[REDACTED]", item)
    item = _JWT_RE.sub("[REDACTED_JWT]", item)
    if "://" in item:
        item = _URL_CRED_RE.sub(r"\1[REDACTED]\3", item)
    if "=" in item and ("?" in item or "&" in item):
        item = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", item)
    if '"' in item and ":" in item:
        item = _JSON_SECRET_RE.sub(r"\1[REDACTED]\3", item)
    if "=" in item:
        item = _ENV_ASSIGN_SECRET_RE.sub(r"\1=[REDACTED]", item)
    item = _KNOWN_KEY_PREFIX_RE.sub("[REDACTED_KEY]", item)
    return item


def _canonicalize_path(raw: str) -> str:
    """Strip only trailing ' (deleted)' suffix and collapse POSIX leading '//' (RC-06)."""
    cleaned = (raw or "").removesuffix(" (deleted)")
    if not cleaned:
        return ""
    if cleaned.startswith("/"):
        cleaned = re.sub(r"^/{2,}", "/", cleaned)
    if cleaned.startswith("/memfd:"):
        return cleaned
    return os.path.normpath(cleaned)


def _is_spoof_name(name: str) -> bool:
    """Return True if a thread/process name matches a kernel worker or system daemon (C-string safe, RC-18)."""
    stripped = (name or "").split("\x00", 1)[0].strip()
    if not stripped:
        return False
    if _KTHREAD_NAME_RE.match(stripped):
        return True
    low = stripped.lower()
    if low in _SYSTEM_DAEMON_NAMES_LOW or low in _TRUNC15_DAEMON_PREFIXES:
        return True
    return False


def redact_cmdline(argv: list[str] | tuple[str, ...]) -> list[str]:
    """Redact secret tokens, passwords, JWTs, URL creds, API keys, JSON & PEM blocks."""
    out: list[str] = []
    redact_next = False
    is_curl = bool(argv) and os.path.basename(str(argv[0] or "")).lower() == "curl"
    is_sshpass = bool(argv) and os.path.basename(str(argv[0] or "")).lower() == "sshpass"
    for raw in argv[:64]:
        item = str(raw or "")
        if redact_next:
            out.append("[REDACTED]")
            redact_next = False
            continue
        if _ARG_SECRET_FLAG_ONLY_RE.match(item) or (is_curl and item in ("-u", "--user")) or (is_sshpass and item == "-p"):
            out.append(item)
            redact_next = True
            continue
        m = _ARG_SECRET_FLAG_RE.match(item)
        if m:
            out.append(f"{m.group(1)}{m.group(2)}[REDACTED]")
            continue
        if _SHORT_ATTACHED_PW_RE.match(item) and item.lower() not in _SAFE_DASH_P_FLAGS:
            out.append("-p[REDACTED]")
            continue
        if "=" in item:
            ek, esep, eval_s = item.partition("=")
            if esep and eval_s and len(ek) <= 256 and _ENV_SECRET_KEY_RE.match(ek):
                out.append(f"{ek}=[REDACTED]")
                continue
        item = _redact_inline_secrets(item)
        out.append(sanitize_single_line(item, escape_pango_xml=False, max_len=240))
    return out


def summarize_environ_keys(environ: dict[str, str]) -> dict[str, Any]:
    """Summarize process environment using key-presence-only policy (0 secret values kept)."""
    sensitive_count = 0
    hook_targets: dict[str, str] = {}
    for k, v in environ.items():
        key = str(k or "")
        if _SENSITIVE_KEY_RE.search(key):
            sensitive_count += 1
        if key in SENSITIVE_ENV_HOOK_KEYS:
            val = str(v or "")
            # Always redact any embedded tokens/query params inside loader hooks (RC-09).
            safe_val = _redact_inline_secrets(val)
            if key in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "GCONV_PATH", "PYTHONSTARTUP", "BASH_ENV", "ENV"):
                hook_targets[key] = sanitize_single_line(safe_val, escape_pango_xml=False, max_len=200)
            elif key == "NODE_OPTIONS":
                parts = re.findall(r"(?:--require|--import|-r)(?:=|\s+)(\S+)", safe_val)
                extracted = " ".join(parts) if parts else safe_val[:160]
                hook_targets[key] = sanitize_single_line(extracted, escape_pango_xml=False, max_len=200)
            else:
                hook_targets[key] = "set"
    return {
        "total_keys": len(environ),
        "sensitive_key_count": sensitive_count,
        "hook_targets": hook_targets,
    }


def explain_kthread(name: str) -> VocabEntry | None:
    """Parametric T0 grammar covering Linux 6.4-7.x kernel worker threads."""
    n = (name or "").strip()
    if not n:
        return None
    if n == "kthreadd":
        return VocabEntry(n, "Main Linux kernel worker parent that creates other kernel helper tasks.", "E0", "O4_kthread", category="kernel")
    if n.startswith("kworker/"):
        return VocabEntry(n, "Linux kernel background worker handling disk, network, or hardware tasks.", "E0", "O4_kthread", category="kernel")
    if n.startswith("irq/"):
        return VocabEntry(n, "Linux kernel interrupt handler waiting on a hardware device signal.", "E0", "O4_kthread", category="kernel")
    if n.startswith("jbd2/"):
        return VocabEntry(n, "Linux journal writer keeping disk file changes safe against sudden power loss.", "E0", "O4_kthread", category="kernel")
    if n.startswith("iou-wrk-"):
        return VocabEntry(n, "Linux kernel helper worker finishing fast async disk or network requests.", "E0", "O4_kthread", category="kernel")
    if n.startswith("ksoftirqd/"):
        return VocabEntry(n, "Linux kernel helper handling deferred low-level hardware work on one processor core.", "E0", "O4_kthread", category="kernel")
    if n.startswith("migration/"):
        return VocabEntry(n, "Linux kernel helper moving active tasks smoothly between processor cores.", "E0", "O4_kthread", category="kernel")
    if n.startswith(("idle_inject/", "cpuhp/")):
        return VocabEntry(n, "Linux kernel helper managing processor core power, cooling, and online state.", "E0", "O4_kthread", category="kernel")
    if n.startswith(("rcu_", "kswapd", "kcompactd", "ksmd", "khugepaged")):
        return VocabEntry(n, "Linux kernel memory helper freeing, tuning, and organizing system memory.", "E0", "O4_kthread", category="kernel")
    if n.startswith(("scsi_eh_", "scsi_tmf_", "btrfs-", "ext4-", "dm_", "kdmflush", "kcryptd", "nv_queue", "card")):
        return VocabEntry(n, "Linux kernel storage or display driver helper running inside the core system.", "E0", "O4_kthread", category="kernel")
    if _KTHREAD_NAME_RE.match(n):
        return VocabEntry(n, "Linux kernel background helper maintaining hardware, storage, or memory.", "E0", "O4_kthread", category="kernel")
    return None


def explain_subprocess_role(comm: str, argv: list[str] | tuple[str, ...]) -> VocabEntry | None:
    """Parametric T0 grammar explaining browser, Electron, JVM, container & AI-CLI workers."""
    joined = " ".join(str(a) for a in argv[:24])
    low_c = (comm or "").lower()
    if "--type=renderer" in joined:
        return VocabEntry(comm, "Sandboxed page or window worker drawing one web tab or app view.", "E0", "O4_subproc", category="worker")
    if "--type=gpu-process" in joined:
        return VocabEntry(comm, "Graphics helper drawing smooth windows, video, and effects for your app.", "E0", "O4_subproc", category="worker")
    if "--type=utility" in joined:
        role = "network traffic" if "network" in joined.lower() else "app helper tasks"
        return VocabEntry(comm, f"Isolated helper worker handling {role} for a parent app.", "E0", "O4_subproc", category="worker")
    if "--type=zygote" in joined or "--type=broker" in joined:
        return VocabEntry(comm, "Starter helper that prepares safely boxed child workers for a browser or app.", "E0", "O4_subproc", category="worker")
    if "crashpad-handler" in joined:
        return VocabEntry(comm, "Crash-report watcher waiting in case the main app stops unexpectedly.", "E0", "O4_subproc", category="worker")
    if "-contentproc" in joined:
        if "rdd" in joined:
            return VocabEntry(comm, "Firefox isolated video and audio decoding helper.", "E0", "O4_subproc", category="worker")
        if " socket" in joined:
            return VocabEntry(comm, "Firefox isolated network connection helper.", "E0", "O4_subproc", category="worker")
        return VocabEntry(comm, "Firefox boxed tab worker running web page code separately from the browser.", "E0", "O4_subproc", category="worker")
    if "webkitwebprocess" in low_c:
        return VocabEntry(comm, "WebKit boxed worker displaying web content inside a desktop app.", "E0", "O4_subproc", category="worker")
    if "webkitnetworkprocess" in low_c:
        return VocabEntry(comm, "WebKit network helper downloading pages safely for a desktop app.", "E0", "O4_subproc", category="worker")
    if "gradledaemon" in joined.lower():
        return VocabEntry(comm, "Java background build helper keeping project builds fast between runs.", "E0", "O4_subproc", category="dev")
    if "containerd-shim" in low_c or low_c == "conmon":
        return VocabEntry(comm, "Container monitor keeping an isolated app container running and logging output.", "E0", "O4_subproc", category="container")
    if low_c == "bwrap":
        return VocabEntry(comm, "Bubblewrap sandbox runner isolating an app from most of your personal files.", "E0", "O4_subproc", category="sandbox")
    if low_c in ("claude", "codex"):
        return VocabEntry(comm, "AI coding assistant command tool running inside your terminal session.", "E0", "O4_subproc", category="ai_cli")
    if low_c == "python3" and "-m" in argv and "pytest" in joined:
        return VocabEntry(comm, "Python test runner checking software code for mistakes.", "E0", "O4_subproc", category="dev")
    if low_c == "python3" and "http.server" in joined:
        return VocabEntry(comm, "Python simple local web server sharing files from one folder.", "E0", "O4_subproc", category="dev")
    return None


def _is_trusted_path(exe_path: str) -> bool:
    if not exe_path or exe_path.endswith(" (deleted)") or exe_path.startswith("/memfd:"):
        return False
    norm = _canonicalize_path(exe_path)
    if norm.startswith(UNTRUSTED_EXEC_PREFIXES) or "/.cache/" in norm or "/.local/tmp/" in norm:
        return False
    return norm.startswith(TRUSTED_SYSTEM_BIN_PREFIXES)


def _is_untrusted_path(exe_path: str) -> bool:
    if not exe_path:
        return False
    norm = _canonicalize_path(exe_path)
    if norm.startswith(UNTRUSTED_EXEC_PREFIXES):
        return True
    if "/.cache/" in norm or "/.local/tmp/" in norm or norm.startswith("/var/tmp/"):
        return True
    return False


def _matches_daemon_name(comm: str, exe_path: str) -> str | None:
    stripped = (comm or "").split("\x00", 1)[0].strip().lower()
    norm_exe = _canonicalize_path(exe_path)
    base = PurePosixPath(norm_exe).name.lower() if norm_exe else ""
    if base in _SYSTEM_DAEMON_NAMES_LOW:
        return _SYSTEM_DAEMON_NAMES_LOW[base]
    if stripped in _SYSTEM_DAEMON_NAMES_LOW:
        return _SYSTEM_DAEMON_NAMES_LOW[stripped]
    if stripped in _TRUNC15_DAEMON_PREFIXES:
        return _TRUNC15_DAEMON_PREFIXES[stripped]
    return None


def _has_flag(argv: list[str] | tuple[str, ...], chars: tuple[str, ...], long_prefixes: tuple[str, ...] = ()) -> bool:
    """Match standalone or combined short flags (e.g. -ec, -uc, -pe) and --eval= (RC-11)."""
    for arg in argv[:24]:
        s = str(arg or "")
        if s == "--":
            break
        for lp in long_prefixes:
            if s == lp or s.startswith(lp + "="):
                return True
        if s.startswith("-") and not s.startswith("--") and len(s) >= 2:
            if any(ch in s[1:] for ch in chars):
                return True
    return False


def _has_untrusted_ld_entry(val: str, *, allow_empty_cwd: bool = False) -> bool:
    """Split LD_PRELOAD/LD_AUDIT/LD_LIBRARY_PATH on ':;/whitespace' and check canonical path (RC-02/RC-19)."""
    stripped = (val or "").strip()
    if not stripped:
        return False
    # Empty ':' or ';' delimited components mean '.' (CWD) in glibc ld.so (RC-19).
    if not allow_empty_cwd and (
        stripped.startswith((":", ";"))
        or stripped.endswith((":", ";"))
        or "::" in stripped
        or ";;" in stripped
    ):
        return True
    for tok in re.split(r"[:;\s]+", stripped):
        if not tok:
            continue
        # Keep literal POSIX '?' filename chars intact for canonical traversal checks (RC-19).
        if not tok.startswith("/"):
            return True
        norm = _canonicalize_path(tok)
        if norm.startswith(UNTRUSTED_EXEC_PREFIXES) or not norm.startswith(TRUSTED_SYSTEM_BIN_PREFIXES):
            return True
    return False


def detect_identity_anomalies(
    *,
    comm: str,
    exe_path: str,
    argv: list[str] | tuple[str, ...] = (),
    kthread_flag: int = 0,
    env_hooks: dict[str, str] | None = None,
    mapped_libs: list[str] | None = None,
    io_uring_fds: int = 0,
    package: str | None = None,
    mem_findings: list[dict[str, Any]] | None = None,
    static_tier: str | None = None,
    static_code: str | None = None,
    open_buckets: dict[str, list[str]] | None = None,
    net_outbound: list[str] | None = None,
    pipe_from_net: bool = False,
    parent_name: str = "",
    ns_diverged: list[str] | None = None,
    hidden_from_procfs: bool = False,
) -> list[ThreatFinding]:
    """Evaluate identity, masquerading, injection, io_uring & AI-APT chain rules."""
    findings: list[ThreatFinding] = []
    norm_exe = _canonicalize_path(exe_path) if exe_path else ""
    exe_base = PurePosixPath(norm_exe).name if norm_exe else ""
    stripped_comm = (comm or "").strip()
    env_hooks = env_hooks or {}
    mapped_libs = mapped_libs or []
    open_buckets = open_buckets or {}
    net_outbound = net_outbound or []
    ns_diverged = ns_diverged or []

    # 1. Cross-view hidden PID (Strider GhostBuster)
    if hidden_from_procfs:
        findings.append(ThreatFinding(
            "rootkit.crossview_hidden_pid", "CRITICAL",
            "Process hidden from normal listing",
            "Kernel task view saw this process, but the normal process list did not.",
            "T1014", "crossview_iter_task_delta",
        ))

    # 2. Fake kernel thread masquerade (Linux 6.4+ Kthread: 0 vs NUL-truncated stripped worker name, RC-12/RC-18)
    stripped_comm = (comm or "").split("\x00", 1)[0].strip()
    if kthread_flag == 0 and _KTHREAD_NAME_RE.match(stripped_comm):
        findings.append(ThreatFinding(
            "masquerade.kthread_spoof", "CRITICAL",
            "Pretends to be a kernel worker",
            "The Linux kernel confirms this is a regular app pretending to be a core system worker.",
            "T1036.004", f"kthread_flag=0 comm={sanitize_single_line(stripped_comm, max_len=40)}",
        ))

    # 3. Fileless memfd execution
    if exe_path.startswith("/memfd:") or norm_exe.startswith("/memfd:") or "/memfd:" in exe_path:
        findings.append(ThreatFinding(
            "exec.fileless_memfd", "CRITICAL",
            "Runs purely from memory",
            "This program launched from temporary memory instead of a normal saved file on disk.",
            "T1620", sanitize_single_line(exe_path, max_len=120),
        ))

    # 4. Deleted / unlinked live binary (suffix-only check, RC-06)
    if exe_path.endswith(" (deleted)") and not exe_path.startswith("/memfd:"):
        sev = "MEDIUM" if (package and _is_trusted_path(norm_exe)) else "HIGH"
        findings.append(ThreatFinding(
            "exec.deleted_unlinked_binary", sev,
            "Program file was removed while running",
            "The file this process started from is no longer on disk, hiding what code ran.",
            "T1070.004", sanitize_single_line(exe_path, max_len=120),
        ))

    # 5. System daemon name masquerading (catches untrusted, /opt unowned, case-variant & NUL-trunc, RC-01/RC-17/RC-18).
    # Require a readable exe_path; unprivileged procfs inspection gets EACCES (exe_path == "")
    # on legitimate root/system daemons and must not flag them as spoofed identities.
    spoof_daemon = _matches_daemon_name(stripped_comm, exe_path) if exe_path else None
    name_mismatch = bool(spoof_daemon and exe_base and exe_base.lower() != spoof_daemon.lower() and exe_base[:15].lower() != spoof_daemon[:15].lower())
    daemon_path_ok = _is_trusted_path(exe_path) and (norm_exe.startswith(_SYSTEM_DAEMON_DIRS) or bool(package))
    if spoof_daemon and kthread_flag == 0 and (name_mismatch or not daemon_path_ok or _is_untrusted_path(exe_path)):
        findings.append(ThreatFinding(
            "masquerade.daemon_untrusted_exe_path", "CRITICAL",
            "Fake system service identity",
            f"Uses the system service name '{spoof_daemon}' from a mismatched or unexpected program path.",
            "T1036.005", sanitize_single_line(exe_path, max_len=120),
        ))
    elif _is_untrusted_path(exe_path) and kthread_flag == 0:
        findings.append(ThreatFinding(
            "exec.untrusted_path", "HIGH",
            "Running from a temporary or cache folder",
            "Programs launched from temporary folders bypass normal system install protections.",
            "T1204", sanitize_single_line(exe_path, max_len=120),
        ))

    # 6. Environment loader hooks (multi-lib ':', whitespace, '..' traversal, LD_LIBRARY_PATH, GCONV_PATH, RC-02/RC-07)
    is_trusted_mozilla_sandbox = (
        exe_base in _MOZILLA_SANDBOX_BINARIES
        and _is_trusted_path(exe_path)
        and bool(package)
        and not _has_untrusted_ld_entry(env_hooks.get("LD_LIBRARY_PATH", ""))
    )
    for hk, val in env_hooks.items():
        if hk == "LD_PRELOAD" and val and _has_untrusted_ld_entry(val):
            if is_trusted_mozilla_sandbox and val.strip() == "libmozsandbox.so":
                continue
            findings.append(ThreatFinding(
                "inject.untrusted_ld_preload", "CRITICAL",
                "Forced extra code library loaded",
                "An environment hook forces this program to load outside code before starting.",
                "T1574.006", f"{hk}={sanitize_single_line(val, max_len=100)}",
            ))
        elif hk == "LD_AUDIT" and val and _has_untrusted_ld_entry(val):
            findings.append(ThreatFinding(
                "inject.untrusted_ld_audit", "CRITICAL",
                "Forced loader audit library attached",
                "An outside audit library is attached to watch or alter this program's calls.",
                "T1574.006", f"{hk}={sanitize_single_line(val, max_len=100)}",
            ))
        elif hk in ("LD_LIBRARY_PATH", "GCONV_PATH") and val and _has_untrusted_ld_entry(val):
            code = "inject.untrusted_ld_library_path" if hk == "LD_LIBRARY_PATH" else "inject.untrusted_gconv_path"
            findings.append(ThreatFinding(
                code, "HIGH",
                "Custom library search path injected",
                "An environment setting redirects where this program loads code libraries.",
                "T1574.006", f"{hk}={sanitize_single_line(val, max_len=100)}",
            ))
        elif hk in ("PYTHONSTARTUP", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "BASH_ENV", "ENV") and val:
            is_risky_target = (
                any(p in val for p in UNTRUSTED_EXEC_PREFIXES)
                or "/.cache/" in val
                or "/.local/" in val
                or "/.config/" in val
                or re.search(r"(?:^|\s)(?:\./|\.\./|~/|/home/[^/\s]+/\.)", val) is not None
                or (hk in ("PYTHONSTARTUP", "BASH_ENV", "ENV") and not val.startswith("/"))
            )
            if is_risky_target:
                findings.append(ThreatFinding(
                    "inject.interpreter_env_hook", "HIGH",
                    "Hidden startup script injected",
                    "A startup setting forces this script runner to run extra code from an untrusted path.",
                    "T1546", f"{hk}={sanitize_single_line(val, max_len=100)}",
                ))

    # 7. Rogue shared library mapped in memory (unified _is_untrusted_path + /memfd: + /.hidden/, RC-06/RC-20)
    for lib in mapped_libs:
        norm_lib = _canonicalize_path(lib)
        if (
            _is_untrusted_path(norm_lib)
            or norm_lib.startswith("/memfd:")
            or "/memfd:" in norm_lib
            or "/.hidden/" in norm_lib
        ):
            findings.append(ThreatFinding(
                "inject.untrusted_so_mapped", "CRITICAL",
                "Outside library loaded in memory",
                "A shared code library from a temporary, hidden, or memory-only path is loaded inside this process.",
                "T1055.001", sanitize_single_line(norm_lib, max_len=120),
            ))
            break

    # 8. HearthMem v1 live memory findings (never suppressed by package provenance!)
    for mf in (mem_findings or []):
        code = str(mf.get("code", "mem.anomaly"))
        sev = str(mf.get("severity", "HIGH")).upper()
        findings.append(ThreatFinding(
            code, sev if sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
            "Suspicious change inside live memory",
            "Live memory checks found altered or injected code that does not match the program file.",
            "T1055", sanitize_single_line(code, max_len=80),
        ))

    # 9. Below-the-syscall-line io_uring detection (exe_base ONLY — never trust comm, RC-04)
    if io_uring_fds > 0 and kthread_flag == 0:
        is_known_io = (exe_base in KNOWN_BENIGN_IO_URING_NAMES) and bool(package) and _is_trusted_path(exe_path)
        if not is_known_io:
            findings.append(ThreatFinding(
                "evasion.unexpected_io_uring", "HIGH",
                "Uses stealth fast-lane kernel channel",
                "This process opened an async kernel ring channel that can skip normal activity checks.",
                "T1014", f"io_uring_fds={io_uring_fds}",
            ))

    # 10. Static binary finding (kept for provenance calibration!)
    if static_tier in ("T3", "T4") and static_code:
        sev = "HIGH" if static_tier == "T3" else "CRITICAL"
        findings.append(ThreatFinding(
            f"static.{static_code}", sev,
            "Static pattern match in program file",
            "The file scanner spotted a code pattern often seen in risky tools; review install source.",
            "T1059", f"{static_tier}:{sanitize_single_line(static_code, max_len=80)}",
        ))

    # 11. Interpreter inline shell/node/perl payloads (combined short flags & --eval=, RC-11)
    joined_args = " ".join(str(a) for a in argv[:24])
    if exe_base in SHELL_BASENAMES and _has_flag(argv, ("c",), ("--command",)):
        pipe_fetch = re.search(
            r"\b(?:curl|wget)\b.+\|\s*(?:/[A-Za-z0-9_./-]+/)?(?:sh|bash|dash|zsh|ksh|fish|ash|python3?|perl|node|ruby)\b",
            joined_args,
            re.IGNORECASE,
        )
        cmd_sub_fetch = re.search(
            r"\b(?:eval|source|\.)\s+[\"']?\$\(\s*(?:curl|wget)\b",
            joined_args,
            re.IGNORECASE,
        )
        if pipe_fetch or cmd_sub_fetch:
            findings.append(ThreatFinding(
                "lotl.shell_inline_payload", "CRITICAL",
                "Downloads and runs remote script directly",
                "This shell command downloads code from the internet and runs it right away.",
                "T1059.004", "inline_fetch_exec",
            ))
    elif exe_base in ("node", "nodejs", "deno", "bun", "perl", "ruby", "php") and _has_flag(argv, ("e", "r", "E"), ("--eval", "--require")):
        if re.search(r"(?:child_process|curl|wget|socket|eval\(|system\(|exec\()", joined_args, re.IGNORECASE):
            findings.append(ThreatFinding(
                "lotl.script_inline_payload", "HIGH",
                "Inline script runs system commands",
                "A one-line script starts external commands or network downloads inside a trusted runner.",
                "T1059.007", f"{exe_base}_inline_exec",
            ))

    # 12. AI-APT ego-subgraph chains (trusted packaged exe_base ONLY for exempt, RC-05)
    sens_files = open_buckets.get("Sensitive", [])
    is_exempt_sens = (
        exe_base in SENSITIVE_CLIENT_EXEMPT
        and _is_trusted_path(exe_path)
        and bool(package)
    )
    if (
        sens_files
        and not is_exempt_sens
        and exe_base in BROWSER_PROFILE_EXEMPT
        and _is_trusted_path(exe_path)
        and bool(package)
    ):
        sens_files = [
            p for p in sens_files
            if not any(m in p for m in _BROWSER_OWN_SENSITIVE_MARKERS)
        ]
    if sens_files and net_outbound and not is_exempt_sens:
        findings.append(ThreatFinding(
            "chain.sensitive_read_with_egress", "CRITICAL",
            "Sensitive file access plus outside network link",
            "This process touches private key or password files while talking to another computer.",
            "T1041", f"sensitive={len(sens_files)} net={len(net_outbound)}",
        ))
    if pipe_from_net and exe_base in SHELL_BASENAMES:
        findings.append(ThreatFinding(
            "chain.net_pipe_to_shell", "CRITICAL",
            "Network data piped directly into shell",
            "Another process is feeding network output straight into this command shell.",
            "T1059.004", "pipe_from_net_to_shell",
        ))
    sshd_non_interactive_exec = (
        parent_name == "sshd"
        and exe_base in SHELL_BASENAMES
        and _has_flag(argv, ("c",))
        and re.search(r"\b(?:curl|wget|nc|ncat|python3?|perl)\b", joined_args, re.IGNORECASE) is not None
    )
    if (parent_name in _PARENT_SHELL_ANOMALY_PARENTS or sshd_non_interactive_exec) and exe_base in SHELL_BASENAMES and net_outbound:
        findings.append(ThreatFinding(
            "anomaly.daemon_spawns_shell", "CRITICAL",
            "Background service opened a network shell",
            f"The service '{sanitize_single_line(parent_name, max_len=32)}' unexpectedly launched a shell talking online.",
            "T1059", f"parent={sanitize_single_line(parent_name, max_len=32)}",
        ))

    # 13. Namespace divergence on untrusted binary (browsers/containers exempted if packaged)
    if ns_diverged and _is_untrusted_path(exe_path):
        findings.append(ThreatFinding(
            "sandbox.untrusted_ns_divergence", "HIGH",
            "Isolated namespace from untrusted folder",
            "An unverified program from a temp folder created separate Linux isolation views.",
            "T1611", ",".join(ns_diverged[:4]),
        ))

    return findings


def calibrate_risk_verdict(
    *,
    findings: list[ThreatFinding],
    package: str | None = None,
    kthread_flag: int = 0,
) -> RiskVerdict:
    """Calibrate risk level using package provenance while never silencing active tampering."""
    if not findings:
        return RiskVerdict("INFO", 0.0, False, "No active risk signals found in checks that ran.")

    strong_override = any(
        f.code.startswith(("masquerade.", "exec.fileless_memfd", "inject.", "mem.", "rootkit.", "lotl.", "chain.", "anomaly.", "evasion."))
        or f.code == "exec.untrusted_path"
        or (f.code == "exec.deleted_unlinked_binary" and f.severity == "HIGH")
        for f in findings
    )

    if not strong_override and package:
        # Only static pattern coincidences or benign updated-unlinked binary remain on a verified package.
        if all(f.code.startswith("static.") or f.code == "exec.deleted_unlinked_binary" for f in findings):
            return RiskVerdict(
                "MEDIUM",
                3.0,
                True,
                f"Installed package '{sanitize_single_line(package, max_len=48)}' matched a static code pattern; review context before acting.",
            )

    sev_weights = {"INFO": 0.0, "LOW": 1.5, "MEDIUM": 4.0, "HIGH": 7.5, "CRITICAL": 10.0}
    max_score = max(sev_weights.get(f.severity, 0.0) for f in findings)
    if max_score >= 9.0:
        level = "CRITICAL"
    elif max_score >= 7.0:
        level = "HIGH"
    elif max_score >= 3.5:
        level = "MEDIUM"
    elif max_score >= 1.0:
        level = "LOW"
    else:
        level = "INFO"

    top = sorted(findings, key=lambda f: sev_weights.get(f.severity, 0.0), reverse=True)[0]
    return RiskVerdict(level, max_score, False, top.title)


def _gloss_plain(text: str) -> str:
    out = sanitize_single_line(text, escape_pango_xml=False, max_len=240)
    for pat, repl in _JARGON_GLOSSES:
        out = pat.sub(repl, out)
    out = re.sub(r"\s+", " ", out).strip()
    if out and out[-1] not in ".!?":
        out += "."
    return out


def _assert_no_reassurance(text: str) -> str:
    low = text.lower()
    for phrase in FORBIDDEN_REASSURANCE_PHRASES:
        if phrase in low:
            return re.sub(re.escape(phrase), "not flagged by checks that ran", text, flags=re.IGNORECASE)
    return text


def realize_process_explanation(
    *,
    comm: str,
    exe_path: str,
    vocab: VocabEntry | None,
    verdict: RiskVerdict,
    findings: list[ThreatFinding],
    kthread_flag: int = 0,
    open_buckets: dict[str, list[str]] | None = None,
    net_outbound: list[str] | None = None,
    ptrace_limited: bool = True,
    hearthd_present: bool = False,
) -> ProcessExplanation:
    """Deterministic Reiter-Dale plain-English explanation with epistemic & contrastive rigor."""
    open_buckets = open_buckets or {}
    net_outbound = net_outbound or []
    clean_name = sanitize_single_line(comm or PurePosixPath(exe_path).name or "unknown", escape_pango_xml=False, max_len=48)
    base_desc = _gloss_plain(vocab.summary if vocab else f"Program named {clean_name} with no local description yet.")
    tier = vocab.tier if vocab else "E4"
    # Downgrade epistemic certainty if identity is spoofed or exe unreadable.
    if any(f.code.startswith(("masquerade.", "exec.fileless_memfd", "rootkit.")) for f in findings):
        tier = "E4"
    elif kthread_flag == 1:
        tier = "E0"

    if net_outbound:
        where_net = f"It talks to {len(net_outbound)} outside network address(es)."
    else:
        where_net = "It has no outside network links right now."

    n_files = sum(len(v) for v in open_buckets.values())
    where_files = f"It has {n_files} tracked file link(s) open." if n_files else "No user files are open right now."
    what_where = f"{where_files} {where_net}"

    _SEV_WEIGHTS = {"INFO": 0.0, "LOW": 1.5, "MEDIUM": 4.0, "HIGH": 7.5, "CRITICAL": 10.0}
    top = max(findings, key=lambda f: _SEV_WEIGHTS.get(f.severity, 0.0)) if findings else None
    if top is not None:
        if verdict.provenance_contextualized:
            why_flagged = (
                f"Installed package context explains part of this pattern, unlike an unknown file. "
                f"Still review why it triggered: {top.title}."
            )
        else:
            why_flagged = (
                f"Flagged instead of routine because: {_gloss_plain(top.detail)} "
                f"Normal system tasks do not do this."
            )
    else:
        why_flagged = ""

    gaps: list[str] = []
    if ptrace_limited:
        gaps.append("full live memory read was limited by system privacy settings")
    if not hearthd_present:
        gaps.append("kernel rootkit cross-check is off without the HearthAV daemon")
    if tier in ("E3", "E4"):
        gaps.append("author intent could not be confirmed from local package records")
    not_checked = (
        "Not checked: " + "; ".join(gaps) + "."
        if gaps
        else "Local checks ran; no check can rule out every unknown threat."
    )

    if verdict.level in ("HIGH", "CRITICAL") and top is not None:
        summary = f"{clean_name} needs review. {base_desc} {top.title}."
    else:
        summary = f"{clean_name} is running. {base_desc}"

    summary = _assert_no_reassurance(_gloss_plain(summary))
    not_checked = _assert_no_reassurance(not_checked)
    why_flagged = _assert_no_reassurance(why_flagged)
    return ProcessExplanation(
        summary=summary,
        epistemic_tier=tier,
        why_flagged=why_flagged,
        what_where=what_where,
        not_checked=not_checked,
        completeness_score=5,
    )
