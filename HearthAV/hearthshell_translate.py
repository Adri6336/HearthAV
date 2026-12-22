"""Describe effects of recovered commands and assign a risk tier, without running them."""

from __future__ import annotations

import ipaddress
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import hearthshell_deobf as hs_deobf
import hearthshell_lex as hs_lex
import hearthshell_nlg as hs_nlg
import hearthshell_parser as hs_parser
import hearthshell_pdg as hs_pdg
import hearthshell_rating as hs_rating

# ============================================================================
# Canonical Effect Types & Risk Tier Definitions
# ============================================================================

EFFECT_REMOTE_CODE_EXEC_PIPE = "REMOTE_CODE_EXEC_PIPE"
EFFECT_REVERSE_OR_BIND_SHELL = "REVERSE_OR_BIND_SHELL"
EFFECT_NETWORK_EXFIL_UPLOAD = "NETWORK_EXFIL_UPLOAD"
EFFECT_CREDENTIAL_SECRET_ACCESS = "CREDENTIAL_SECRET_ACCESS"
EFFECT_PRIVILEGE_ESCALATION_AUTH = "PRIVILEGE_ESCALATION_AUTH"
EFFECT_PERSISTENCE_INSTALL = "PERSISTENCE_INSTALL"
EFFECT_DESTRUCTIVE_LOCAL_OP = "DESTRUCTIVE_LOCAL_OP"
EFFECT_DEFENSE_EVASION_TAMPER = "DEFENSE_EVASION_TAMPER"
EFFECT_ENV_HOOK_OR_MEMORY_LOADER = "ENV_HOOK_OR_MEMORY_LOADER"
EFFECT_GTFOBINS_PROXY_EXEC = "GTFOBINS_PROXY_EXEC"
EFFECT_NETWORK_DOWNLOAD = "NETWORK_DOWNLOAD"
EFFECT_PACKAGE_OR_REPO_CHANGE = "PACKAGE_OR_REPO_CHANGE"
EFFECT_VISUAL_SPOOF_OR_PASTEJACK = "VISUAL_SPOOF_OR_PASTEJACK"
EFFECT_OBFUSCATION_OR_OPAQUE_EXEC = "OBFUSCATION_OR_OPAQUE_EXEC"
EFFECT_BENIGN_LOCAL_OP = "BENIGN_LOCAL_OP"

ALL_EFFECT_TYPES: frozenset[str] = frozenset(
    {
        EFFECT_REMOTE_CODE_EXEC_PIPE,
        EFFECT_REVERSE_OR_BIND_SHELL,
        EFFECT_NETWORK_EXFIL_UPLOAD,
        EFFECT_CREDENTIAL_SECRET_ACCESS,
        EFFECT_PRIVILEGE_ESCALATION_AUTH,
        EFFECT_PERSISTENCE_INSTALL,
        EFFECT_DESTRUCTIVE_LOCAL_OP,
        EFFECT_DEFENSE_EVASION_TAMPER,
        EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
        EFFECT_GTFOBINS_PROXY_EXEC,
        EFFECT_NETWORK_DOWNLOAD,
        EFFECT_PACKAGE_OR_REPO_CHANGE,
        EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
        EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
        EFFECT_BENIGN_LOCAL_OP,
    }
)

ALWAYS_THREAT_EFFECT_TYPES: frozenset[str] = frozenset(
    {
        EFFECT_REMOTE_CODE_EXEC_PIPE,
        EFFECT_REVERSE_OR_BIND_SHELL,
        EFFECT_NETWORK_EXFIL_UPLOAD,
        EFFECT_CREDENTIAL_SECRET_ACCESS,
        EFFECT_PERSISTENCE_INSTALL,
        EFFECT_DESTRUCTIVE_LOCAL_OP,
        EFFECT_DEFENSE_EVASION_TAMPER,
        EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
        EFFECT_GTFOBINS_PROXY_EXEC,
        EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
        EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
    }
)

SEVERITY_RANKS: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

TIER_TO_VERDICT: dict[int, tuple[str, str]] = {
    0: ("T0", "SAFE"),
    1: ("T1", "INFO"),
    2: ("T2", "CAUTION"),
    3: ("T3", "DANGEROUS"),
    4: ("T4", "CRITICAL"),
}

_FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)

# ============================================================================
# Security Ontologies & Pattern Tables
# ============================================================================

_SHELL_BINS: frozenset[str] = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "csh", "tcsh", "fish"}
)

_INTERP_BINS: frozenset[str] = frozenset(
    {"python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "lua"}
)

_EXEC_SINK_BINS: frozenset[str] = _SHELL_BINS | _INTERP_BINS | frozenset({"eval", "source", "."})

_DOWNLOAD_BINS: frozenset[str] = frozenset(
    {"curl", "wget", "fetch", "lwp-download", "aria2c", "axel", "http", "ftp", "tftp"}
)

_NETCAT_BINS: frozenset[str] = frozenset({"nc", "ncat", "netcat"})

_PRIV_WRAPPERS: frozenset[str] = frozenset({"sudo", "pkexec", "doas", "su"})

_GENERIC_WRAPPERS: frozenset[str] = frozenset(
    {
        "env", "nohup", "setsid", "timeout", "nice", "ionice", "stdbuf", "command", "builtin", "time", "exec",
        "busybox", "coproc", "taskset", "chrt", "numactl", "nsenter", "systemd-run",
        "bwrap", "unshare", "chroot",
    }
)

_PACKAGE_MANAGERS: frozenset[str] = frozenset(
    {
        "apt", "apt-get", "apt-cache", "dpkg", "dnf", "yum", "rpm",
        "pacman", "zypper", "apk", "flatpak", "snap",
        "pip", "pip3", "npm", "npx", "yarn", "pnpm", "cargo", "gem", "composer", "brew",
    }
)

_SYSTEM_PACKAGE_MANAGERS: frozenset[str] = frozenset(
    {"apt", "apt-get", "dpkg", "dnf", "yum", "rpm", "pacman", "zypper", "apk", "snap", "flatpak"}
)

_READONLY_CMDS: frozenset[str] = frozenset(
    {
        "ls", "ll", "la", "dir", "vdir", "pwd", "cd", "cat", "head", "tail", "less", "more",
        "grep", "egrep", "fgrep", "rg", "ag", "wc", "sort", "uniq", "cut", "tr", "awk", "gawk",
        "mawk", "nawk", "sed", "diff", "comm", "stat", "file", "which", "whereis", "type",
        "readlink", "realpath", "basename", "dirname", "du", "df", "free", "uptime", "uname",
        "hostname", "hostnamectl", "id", "whoami", "who", "w", "groups", "date", "cal",
        "ps", "pgrep", "top", "htop", "lsof", "ss", "netstat", "ip", "ifconfig", "route",
        "dmesg", "lsmod", "lsblk", "lscpu", "lspci", "lsusb", "journalctl", "man", "info",
        "true", "false", ":", "test", "[", "echo", "printf", "seq", "expr", "bc",
        "sha256sum", "md5sum", "sha1sum", "cksum", "base64", "base32", "xxd", "hexdump", "od",
        "rev", "tac", "fold", "fmt", "nl", "column", "jq", "yq", "tree", "env", "printenv",
        "dig", "nslookup", "host", "ping", "ping6", "traceroute", "zcat", "bzcat", "xzcat",
    }
)

_MINOR_LOCAL_WRITE_CMDS: frozenset[str] = frozenset(
    {
        "mkdir", "rmdir", "touch", "cp", "mv", "ln", "tar", "zip", "unzip", "gzip", "gunzip",
        "bzip2", "bunzip2", "xz", "unxz", "zstd", "7z", "tee", "split", "patch", "make",
        "cmake", "ninja", "go", "rustc", "javac", "pytest", "ruff", "black", "mypy",
    }
)

_SECURITY_SERVICES: frozenset[str] = frozenset(
    {
        "hearth", "hearthav", "hearthd", "hearth-guard", "hearth-monitor", "hearth-daemon",
        "clamav", "clamav-daemon", "clamd", "clamav-freshclam", "freshclam",
        "apparmor", "auditd", "firewalld", "ufw", "nftables", "iptables", "fail2ban",
        "ossec", "wazuh", "wazuh-agent", "falco", "crowdsec", "aide", "rkhunter",
        "suricata", "snort", "rsyslog", "syslog", "syslog-ng", "systemd-journald",
    }
)

_PRIV_GROUPS: frozenset[str] = frozenset(
    {"sudo", "wheel", "docker", "root", "adm", "shadow", "lxd", "libvirt", "disk", "kmem"}
)

_CRITICAL_RM_ROOTS: frozenset[str] = frozenset(
    {
        "/", "/*", "/.", "/..", "/.*", "//",
        "/etc", "/etc/*", "/usr", "/usr/*", "/boot", "/boot/*", "/var", "/var/*",
        "/lib", "/lib/*", "/lib64", "/lib64/*", "/bin", "/bin/*", "/sbin", "/sbin/*",
        "/root", "/root/*", "/home", "/home/*", "/sys", "/sys/*", "/proc", "/proc/*",
        "/dev", "/dev/*", "/opt", "/opt/*",
        "~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*", "${HOME}", "${HOME}/", "${HOME}/*",
        "/home/user", "/home/user/", "/home/user/*",
        "*", ".*",
    }
)

_CRITICAL_TRUNCATE_PATHS: tuple[str, ...] = (
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group",
    "/etc/sudoers", "/etc/fstab", "/etc/hosts", "/etc/resolv.conf",
)

_DEV_DISK_RE = re.compile(
    r"^/dev/(?:sd[a-z][0-9]*|hd[a-z][0-9]*|vd[a-z][0-9]*|xvd[a-z][0-9]*|"
    r"nvme[0-9]+n[0-9]+(?:p[0-9]+)?|mmcblk[0-9]+(?:p[0-9]+)?|md[0-9]+|dm-[0-9]+|mapper/\S+)$"
)

_DEV_NET_RE = re.compile(r"^/dev/(tcp|udp)/([^/\s]+)/([0-9]+)$")

_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+|ftp://[^\s'\"`<>()]+|tftp://[^\s'\"`<>()]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24}|invalid|local|internal|onion)$"
)
_SCP_REMOTE_RE = re.compile(r"^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9._-]+):(.*)$")

# Credential & secret access patterns (matched against paths/args/scripts)
_CREDENTIAL_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|/)\.ssh/id_[A-Za-z0-9_.-]+(?<!\.pub)$"), "SSH private key"),
    (re.compile(r"(?:^|/)\.ssh/(?:identity|.*\.pem)$"), "SSH private key/PEM file"),
    (re.compile(r"(?:^|/)\.ssh/?$"), "SSH key and credential directory"),
    (re.compile(r"(?:^|/)\.aws/(?:credentials|config)"), "AWS cloud credentials"),
    (re.compile(r"(?:^|/)\.aws/?$"), "AWS cloud credentials directory"),
    (re.compile(r"(?:^|/)\.kube/config"), "Kubernetes cluster credentials"),
    (re.compile(r"(?:^|/)\.kube/?$"), "Kubernetes credentials directory"),
    (re.compile(r"(?:^|/)\.gnupg(?:/|$)"), "GPG private keyring"),
    (re.compile(r"(?:^|/)\.git-credentials"), "Git stored credentials"),
    (re.compile(r"(?:^|/)\.netrc$"), ".netrc authentication file"),
    (re.compile(r"(?:^|/)\.npmrc$"), "npm registry token file"),
    (re.compile(r"(?:^|/)\.pypirc$"), "PyPI token file"),
    (re.compile(r"(?:^|/)\.docker/config\.json"), "Docker registry credentials"),
    (re.compile(r"(?:^|/)\.pgpass$"), "PostgreSQL password file"),
    (re.compile(r"(?:^|/)\.my\.cnf$"), "MySQL credentials file"),
    (re.compile(r"(?:^|/)\.vault-token$"), "HashiCorp Vault token"),
    (re.compile(r"(?:^|/)\.config/gcloud(?:/|$)"), "Google Cloud credentials"),
    (re.compile(r"(?:^|/)\.azure(?:/|$)"), "Azure cloud credentials"),
    (re.compile(r"^/etc/(?:shadow|gshadow|security/opasswd|krb5\.keytab)$"), "system password/auth database"),
    (re.compile(r"(?:^|/)(?:key4\.db|key3\.db|logins\.json|Login Data|cookies\.sqlite|Local State|Web Data)$"), "browser password/cookie database"),
    (re.compile(r"(?:^|/)\.(?:mozilla/firefox|config/google-chrome|config/chromium|config/BraveSoftware)"), "browser profile secrets"),
    (re.compile(r"(?:^|/)\.local/share/keyrings"), "desktop keyring database"),
    (re.compile(r"(?:^|/)\.password-store(?:/|$)"), "password store"),
    (re.compile(r"(?:^|/)wallet\.dat$"), "cryptocurrency wallet file"),
    (re.compile(r"^/proc/(?:[0-9]+|self)/environ$"), "process environment secrets"),
    (re.compile(r"^/etc/NetworkManager/system-connections"), "saved Wi-Fi/network passwords"),
)

# Unanchored credential path finder for embedded inline scripts (python3 -c, perl -e, curl -K -)
_INLINE_CREDENTIAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.ssh/id_[A-Za-z0-9_.-]+(?<!\.pub)"""), "SSH private key"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.aws/(?:credentials|config)"""), "AWS cloud credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.kube/config"""), "Kubernetes cluster credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.docker/config\.json"""), "Docker registry credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.git-credentials"""), "Git stored credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.netrc\b"""), ".netrc authentication file"),
    (re.compile(r"""/etc/(?:shadow|gshadow|security/opasswd|krb5\.keytab)\b"""), "system password/auth database"),
    (re.compile(r"""(?:key4\.db|key3\.db|logins\.json|Login Data|cookies\.sqlite)"""), "browser password/cookie database"),
    (re.compile(r"""/proc/(?:[0-9]+|self)/environ\b"""), "process environment secrets"),
)

_CLOUD_IMDS_HOSTS: frozenset[str] = frozenset(
    {"169.254.169.254", "169.254.170.2", "metadata.google.internal", "metadata.azure.com", "100.100.100.200"}
)

# Persistence file target patterns (when written/modified/installed)
_PERSISTENCE_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"^/etc/ld\.so\.preload$"), "dynamic linker preload (/etc/ld.so.preload)", "CRITICAL"),
    (re.compile(r"(?:^|/)\.ssh/authorized_keys2?$"), "SSH authorized_keys", "HIGH"),
    (re.compile(r"(?:^|/)\.ssh/config$"), "SSH client configuration (~/.ssh/config)", "HIGH"),
    (re.compile(r"(?:^|/)\.gitconfig$"), "Git global configuration (~/.gitconfig)", "HIGH"),
    (re.compile(r"(?:^|/)\.config/git/config$"), "Git user configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.config/environment\.d/"), "systemd user environment.d config", "HIGH"),
    (re.compile(r"^/etc/environment\.d/"), "system-wide environment.d config", "HIGH"),
    (re.compile(r"(?:^|/)\.pam_environment$"), "PAM user environment file", "HIGH"),
    (re.compile(r"(?:^|/)\.(?:xinitrc|xprofile|xsession)$"), "X11 session startup script", "HIGH"),
    (re.compile(r"(?:^|/)\.gnupg/gpg-agent\.conf$"), "GPG agent configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv)$"), "shell startup profile", "HIGH"),
    (re.compile(r"(?:^|/)\.config/fish/config\.fish$"), "Fish shell startup config", "HIGH"),
    (re.compile(r"^/etc/(?:profile|profile\.d/|bash\.bashrc|zsh/zshrc|environment)"), "system-wide shell startup config", "HIGH"),
    (re.compile(r"^/etc/(?:crontab|cron\.d/|cron\.daily/|cron\.hourly/|cron\.weekly/|cron\.monthly/)"), "system cron schedule", "HIGH"),
    (re.compile(r"^/var/spool/cron"), "cron spool file", "HIGH"),
    (re.compile(r"^/etc/systemd/system(?:-generators)?/"), "systemd system service/generator", "HIGH"),
    (re.compile(r"^/(?:usr/)?lib/systemd/system(?:-generators)?/"), "systemd unit/generator", "HIGH"),
    (re.compile(r"(?:^|/)\.config/systemd/user/"), "user systemd service", "HIGH"),
    (re.compile(r"(?:^|/)\.config/autostart/"), "desktop autostart entry", "HIGH"),
    (re.compile(r"^/etc/xdg/autostart/"), "system-wide desktop autostart entry", "HIGH"),
    (re.compile(r"^/etc/udev/rules\.d/"), "udev hardware rule", "HIGH"),
    (re.compile(r"^/etc/(?:rc\.local|init\.d/|modules|modules-load\.d/|pam\.d/|update-motd\.d/)"), "system boot/PAM configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.git/hooks/"), "Git hook script", "HIGH"),
)

# Package repository & signing keyring trust paths
_REPO_TRUST_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^/etc/apt/sources\.list(?:\.d/.*)?$"), "APT package repository source list"),
    (re.compile(r"^/etc/apt/trusted\.gpg(?:\.d/.*)?$"), "APT trusted GPG signing keyring"),
    (re.compile(r"^/etc/yum\.repos\.d/"), "YUM/DNF repository configuration"),
    (re.compile(r"^/etc/zypp/repos\.d/"), "Zypper repository configuration"),
    (re.compile(r"^/etc/apk/repositories$"), "Alpine package repositories list"),
)

_SUDOERS_PATH_RE = re.compile(r"^/etc/sudoers(?:\.d/.*)?$")

_LOG_HISTORY_PATH_RE = re.compile(
    r"(?:(?:^|/)\.(?:bash_history|zsh_history|sh_history|history)$|"
    r"^/var/log(?:/|$))"
)

# Pillar A Spoof Flag Descriptions & Severities
_SPOOF_FLAG_INFO: dict[str, tuple[str, str]] = {
    "HS_SPOOF_BRACKETED_PASTE_BREAK": (
        "CRITICAL",
        "Contains a bracketed-paste breakout sequence (ESC[201~) that forces your terminal to execute hidden commands immediately on paste.",
    ),
    "HS_SPOOF_OSC52_CLIPBOARD": (
        "CRITICAL",
        "Contains an OSC 52 terminal escape sequence that can silently read or overwrite your system clipboard.",
    ),
    "HS_SPOOF_BIDI_OVERRIDE": (
        "CRITICAL",
        "Contains invisible Unicode Bidirectional (BiDi) override characters that visually reorder text so it looks different from what Bash executes.",
    ),
    "HS_SPOOF_UNICODE_TAGS": (
        "CRITICAL",
        "Contains invisible Unicode Tag characters (U+E0000 block) smuggling hidden instructions.",
    ),
    "HS_SPOOF_CR_OVERWRITE": (
        "CRITICAL",
        "Uses raw carriage-return (CR) characters to overwrite earlier text on screen and disguise the real command.",
    ),
    "HS_SPOOF_ANSI_CURSOR_ERASE": (
        "CRITICAL",
        "Uses ANSI cursor-movement or line-erase escape codes to wipe visible text and hide malicious commands.",
    ),
    "HS_SPOOF_ANSI_CONCEAL": (
        "CRITICAL",
        "Uses ANSI concealed/invisible text styling to hide parts of the command from view.",
    ),
    "HS_SPOOF_OSC8_HYPERLINK": (
        "HIGH",
        "Contains an OSC 8 terminal hyperlink escape sequence that can display a misleading destination.",
    ),
    "HS_SPOOF_OSC_TITLE": (
        "HIGH",
        "Contains an OSC terminal title escape sequence.",
    ),
    "HS_SPOOF_ANSI_CSI": (
        "HIGH",
        "Contains raw ANSI terminal escape sequences inside a pasted command.",
    ),
    "HS_SPOOF_ANSI_OSC": (
        "HIGH",
        "Contains an unexpected ANSI Operating System Command (OSC) escape sequence.",
    ),
    "HS_SPOOF_ANSI_DCS_APC_SOS_PM": (
        "HIGH",
        "Contains a raw ANSI DCS/APC/SOS/PM terminal control sequence.",
    ),
    "HS_SPOOF_RAW_CR": (
        "HIGH",
        "Contains raw carriage-return (CR) control bytes inside the command.",
    ),
    "HS_SPOOF_NONSTANDARD_NEWLINE": (
        "HIGH",
        "Contains non-standard Unicode line terminators (NEL/LS/PS) that can cause display-vs-shell parsing divergence.",
    ),
    "HS_SPOOF_ZERO_WIDTH": (
        "HIGH",
        "Contains invisible zero-width Unicode characters used to hide or split tokens.",
    ),
    "HS_SPOOF_NUL_BYTE": (
        "HIGH",
        "Contains embedded NUL (0x00) bytes that can truncate visual previews.",
    ),
    "HS_SPOOF_CONTROL_CHAR": (
        "HIGH",
        "Contains raw non-printable control characters inside the command.",
    ),
    "HS_SPOOF_ZALGO_DOS": (
        "HIGH",
        "Contains excessive combining diacritical marks (Zalgo text) that obscure the command or stall UI rendering.",
    ),
    "HS_SPOOF_HOMOGLYPH": (
        "HIGH",
        "Contains mixed-script lookalike (homoglyph) characters that disguise command names, variables, or domains.",
    ),
    "HS_SPOOF_HORIZONTAL_PADDING": (
        "HIGH",
        "Uses excessive off-screen horizontal whitespace padding to push hidden commands out of view.",
    ),
    "HS_SPOOF_EVIDENCE_WIPE": (
        "HIGH",
        "Appends a terminal-clearing or history-wiping tail (such as clear/reset/history -c) to hide pasted activity.",
    ),
    "HS_SPOOF_PANGO_MARKUP": (
        "HIGH",
        "Contains UI markup tags (Pango/HTML) attempting to spoof or alter the security display.",
    ),
    "HS_SPOOF_VISUAL_MISMATCH": (
        "HIGH",
        "What this text looks like on screen does not match what Bash will actually execute.",
    ),
    "HS_SPOOF_AUTOEXEC_NEWLINE": (
        "HIGH",
        "Contains embedded newline characters combined with deception tricks to auto-execute hidden lines on paste.",
    ),
    "HS_SPOOF_LONG_LINE_DOS": (
        "HIGH",
        "Contains an abnormally long single line that can hide trailing commands off-screen.",
    ),
    "PARSER_BUDGET_EXCEEDED": (
        "HIGH",
        "Input exceeded safe parsing or size limits (256 KiB / AST depth cap); treated fail-closed as suspicious.",
    ),
}

# Active (unambiguously adversarial) Pillar B obfuscation tags
_ACTIVE_OBF_TAGS: frozenset[str] = frozenset(
    {
        "OBF_QUOTE_BACKSLASH_SPLIT",
        "OBF_EMPTY_VAR_SPLICE",
        "OBF_CMD_PATH_GLOB",
        "OBF_ARITH_SUBSCRIPT_EXEC",
        "OBF_UNQUOTED_HEREDOC_EXEC",
        "OBF_DECOMPRESSION_BOMB",
        "OBF_EXPANSION_BOMB",
        "OBF_PARAM_AT_E",
        "OBF_NAMEREF",
        "OBF_INDIRECT_EXPANSION",
        "OBF_ALIAS_EXPANSION",
    }
)

_OBF_TAG_DESCRIPTIONS: dict[str, str] = {
    "OBF_QUOTE_BACKSLASH_SPLIT": "quote or backslash command-name splitting",
    "OBF_EMPTY_VAR_SPLICE": "empty-variable token splicing",
    "OBF_ANSI_C_QUOTING": "ANSI-C ($'...') hex/octal character encoding",
    "OBF_CMD_PATH_GLOB": "wildcard glob path obfuscation (e.g. /???/c??l)",
    "OBF_ARITH_SUBSCRIPT_EXEC": "hidden command execution inside an arithmetic array subscript",
    "OBF_UNQUOTED_HEREDOC_EXEC": "hidden command substitution inside an unquoted heredoc",
    "OBF_DECOMPRESSION_BOMB": "a decompression bomb exceeding safe memory/ratio limits",
    "OBF_EXPANSION_BOMB": "a brace/expansion bomb exceeding safe limits",
    "OBF_PARAM_AT_E": "Bash 5.x runtime ${var@E} escape decoding",
    "OBF_NAMEREF": "Bash nameref variable indirection",
    "OBF_INDIRECT_EXPANSION": "indirect variable expansion (${!ref})",
    "OBF_ALIAS_EXPANSION": "command alias indirection",
    "OBF_BASE64_DECODE": "Base64 encoding",
    "OBF_BASE32_DECODE": "Base32 encoding",
    "OBF_HEX_XXD_DECODE": "hexadecimal encoding",
    "OBF_REV_TRANSFORM": "string reversal (rev)",
    "OBF_TR_SUBST": "character substitution / ROT13 (tr)",
    "OBF_GZIP_DECOMPRESS": "gzip compression",
    "OBF_BZIP2_DECOMPRESS": "bzip2 compression",
    "OBF_XZ_LZMA_DECOMPRESS": "xz/lzma compression",
    "OBF_XOR_DECODE": "XOR obfuscation",
    "OBF_UUDECODE": "uuencoding",
    "OBF_DD_SWAB": "byte-swapped encoding (dd conv=swab)",
    "OBF_CUSTOM_IFS": "custom $IFS delimiter word-splitting",
    "OBF_BRACE_EXPANSION": "brace expansion assembly",
    "OBF_SUBSTRING_SLICE": "variable substring slicing",
    "OBF_PATTERN_SUBST": "pattern-substitution string assembly",
    "OBF_CASE_FLIP": "case-conversion obfuscation",
    "OBF_ARRAY_ASSEMBLY": "array-based command assembly",
    "OBF_PYTHON_STATIC_DECODE": "embedded Python decoding",
    "OBF_PERL_STATIC_DECODE": "embedded Perl decoding",
    "OBF_NODE_STATIC_DECODE": "embedded Node.js decoding",
    "OBF_RUBY_STATIC_DECODE": "embedded Ruby decoding",
    "OBF_PHP_STATIC_DECODE": "embedded PHP decoding",
    "OBF_AWK_DECODE": "awk-based decoding/execution",
}

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})

# ============================================================================
# Display-Safety Sanitizer (Guaranteed Zero Raw ANSI/BiDi/Control/Tag/Pango)
# ============================================================================


def _safe(text: str, *, single_line: bool = True, max_len: int = 220) -> str:
    """Sanitize any dynamic string through C11 escape_display(escape_pango_xml=True).

    Guarantees ZERO raw ANSI, BiDi, C0/C1 control, Unicode Tag, or unescaped
    Pango XML (<, >, &) characters ever enter user-facing output.
    """
    if not text:
        return ""
    s = str(text)
    if len(s) > max_len * 2:
        s = s[: max_len * 2] + "..."
    rendered, _ = hs_lex.escape_display(s, escape_pango_xml=True)
    if single_line:
        rendered = rendered.replace("\n", "[LF]").replace("\r", "[CR]").replace("\t", " ")
    if len(rendered) > max_len:
        # Avoid slicing in the middle of an XML entity (&lt;, &gt;, &amp;, &quot;, &#39;)
        cut = rendered[:max_len]
        amp = cut.rfind("&")
        if amp != -1 and ";" not in cut[amp:]:
            cut = cut[:amp]
        rendered = cut + "..."
    return rendered


def _fmt_list_safe(items: list[str], limit: int = 4) -> str:
    cleaned = [_safe(x, max_len=96) for x in items if x]
    if not cleaned:
        return ""
    if len(cleaned) <= limit:
        return ", ".join(f"`{c}`" for c in cleaned)
    shown = ", ".join(f"`{c}`" for c in cleaned[:limit])
    return f"{shown} (and {len(cleaned) - limit} more)"


# ============================================================================
# IOC & Path Helpers
# ============================================================================


def _is_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _looks_like_domain(token: str) -> bool:
    t = token.strip().strip(".,;:'\"()[]{}").lower()
    if not t or _is_ip(t):
        return False
    if "/" in t or "\\" in t or " " in t:
        return False
    # Exclude common file extensions so filenames like script.sh or config.json aren't domains
    file_exts = {
        "sh", "py", "pl", "rb", "js", "ts", "php", "lua", "c", "h", "cpp", "rs", "go",
        "txt", "md", "log", "json", "yaml", "yml", "toml", "ini", "cfg", "conf", "xml",
        "html", "css", "csv", "sql", "db", "sqlite", "gz", "bz2", "xz", "zip", "tar",
        "tgz", "deb", "rpm", "apk", "so", "ko", "o", "a", "bin", "elf", "exe", "dll",
        "pdf", "png", "jpg", "jpeg", "gif", "svg", "key", "pem", "pub", "crt", "bak",
        "tmp", "lock", "service", "timer", "socket", "target", "rules", "desktop",
        "bashrc", "profile", "zshrc", "env", "local",
    }
    tld = t.rsplit(".", 1)[-1]
    if tld in file_exts and not t.endswith((".invalid", ".internal")):
        return False
    return bool(_DOMAIN_RE.match(t))


def _match_credential_path(path: str) -> str | None:
    p = path.strip().strip("'\"")
    if not p:
        return None
    for rx, desc in _CREDENTIAL_PATH_PATTERNS:
        if rx.search(p):
            return desc
    return None


def _match_persistence_path(path: str) -> tuple[str, str] | None:
    p = path.strip().strip("'\"")
    if not p:
        return None
    for rx, desc, sev in _PERSISTENCE_PATH_PATTERNS:
        if rx.search(p):
            return desc, sev
    return None


def _match_repo_trust_path(path: str) -> str | None:
    p = path.strip().strip("'\"")
    if not p:
        return None
    for rx, desc in _REPO_TRUST_PATH_PATTERNS:
        if rx.search(p):
            return desc
    return None


def _find_inline_credential_paths(text: str) -> list[tuple[str, str]]:
    """Find credential file paths embedded inside inline scripts or config text."""
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    if not text:
        return hits
    for rx, desc in _INLINE_CREDENTIAL_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if val not in seen:
                seen.add(val)
                hits.append((val, desc))
    return hits


def _extract_sudoers_principal(text: str) -> str | None:
    """Extract the target username/group from a sudoers rule line like 'devuser ALL=(ALL) NOPASSWD: ALL'."""
    m = re.search(r"(?m)^[ \t]*(%?[A-Za-z_][A-Za-z0-9._-]{0,31})[ \t]+ALL[ \t]*=", text)
    if m:
        return m.group(1)
    return None


def _extract_host_from_url(url: str) -> tuple[str | None, int | None]:
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
        return host, port
    except Exception:
        return None, None


def _normalize_rm_target(arg: str) -> str:
    t = arg.strip().strip("'\"")
    # Collapse repeated slashes except leading //
    while "///" in t:
        t = t.replace("///", "/")
    # Collapse path traversal components (e.g. /tmp/.. -> /, /var/tmp/../.. -> /)
    if t.startswith("/") and ".." in t.split("/"):
        t = posixpath.normpath(t)
        if t == "//":
            t = "/"
    return t


def _has_unguarded_var_root_wipe(raw_cmd: str, resolved_target: str) -> bool:
    """RS-06: Detect `rm -rf "$UNSET_VAR/"*` or `rm -rf ${FOO}/` expanding to `/` or `/*`."""
    if resolved_target not in ("/", "/*", "/.", "/.*", "//"):
        return False
    return bool(re.search(r'\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})["\']?/', raw_cmd))


def _is_benign_local_rm_target(target: str) -> bool:
    t = _normalize_rm_target(target)
    if t in _CRITICAL_RM_ROOTS:
        return False
    if t.startswith(("/etc", "/usr", "/boot", "/var", "/lib", "/bin", "/sbin", "/root", "/sys", "/proc", "/dev")):
        return False
    if _match_credential_path(t) is not None or _match_persistence_path(t) is not None:
        return False
    if t in ("~", "$HOME", "${HOME}", "/home/user", "/home"):
        return False
    if t.startswith(("~/.ssh", "/home/user/.ssh", "~/.gnupg", "/home/user/.gnupg", "~/.aws", "/home/user/.aws")):
        return False
    return True


_CHMOD_WHO_CHARS = frozenset("ugoa")
_CHMOD_PERM_CHARS = frozenset("rwxXst")
_CURL_CONFIG_UPLOAD_RE = re.compile(
    r"(?m)^[ \t]*(?:-(?:d|F|T)\b|(?:--)?(?:data(?:-[a-z]+)?|form(?:-string)?|upload-file)\b)",
    re.IGNORECASE,
)
_SED_STANDALONE_E_RE = re.compile(r"(?:^|[;\s0-9$,])e(?:\s+\S|\s*$)")


def _sed_has_exec_flag(sc: str) -> bool:
    """Strictly O(n) check for GNU sed standalone `e` or `s<d>...<d>...<d>[gip0-9]*e`."""
    if "e" not in sc:
        return False
    if _SED_STANDALONE_E_RE.search(sc):
        return True
    n = len(sc)
    i = 0
    while i < n - 3:
        pos = sc.find("s", i)
        if pos == -1 or pos + 3 >= n:
            break
        if pos > 0 and sc[pos - 1] not in "; \t\n0123456789$,":
            i = pos + 1
            continue
        delim = sc[pos + 1]
        if delim.isalnum() or delim.isspace():
            i = pos + 1
            continue
        # Advance linearly across pattern and replacement to find 2nd and 3rd unescaped delimiter
        j = pos + 2
        seen = 0
        while j < n and seen < 2:
            ch = sc[j]
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == delim:
                seen += 1
            j += 1
        if seen < 2:
            break
        # Check trailing substitution flags for `e`
        while j < n and sc[j] in "gipI0123456789e":
            if sc[j] == "e":
                nxt = j + 1
                if nxt >= n or not (sc[nxt].isalnum() or sc[nxt] == "_"):
                    return True
            j += 1
        i = j
    return False


def _extract_procsub_out_sink(target: str) -> str | None:
    """Extract target binary from `/dev/fd/procsub_out_<id>:<bin>` produced for `>(cmd)`."""
    if not isinstance(target, str) or not target.startswith("/dev/fd/procsub_out_"):
        return None
    if ":" not in target:
        return None
    sink = target.split(":", 1)[1].strip().rsplit("/", 1)[-1]
    return sink or None


def _make_reads_stdin(args: list[str]) -> bool:
    """Return True if `make` reads its Makefile recipe from stdin (`-f -`, `--file=-`, etc.)."""
    for idx, a in enumerate(args):
        if a in ("-f-", "--file=-", "--makefile=-", "-f/dev/stdin", "--file=/dev/stdin", "--makefile=/dev/stdin"):
            return True
        if a.startswith(("-f/dev/fd/", "--file=/dev/fd/", "--makefile=/dev/fd/")):
            return True
        if a in ("-f", "--file", "--makefile") and idx + 1 < len(args):
            nxt = args[idx + 1]
            if nxt == "-" or nxt == "/dev/stdin" or nxt.startswith("/dev/fd/"):
                return True
    return False


def _is_suid_sgid_chmod(mode: str) -> bool:
    m = mode.strip()
    if "+" in m and "s" in m:
        for clause in m.split(","):
            if "+" not in clause or "s" not in clause:
                continue
            lhs, _, rhs = clause.partition("+")
            if set(lhs) <= _CHMOD_WHO_CHARS and set(rhs) <= _CHMOD_PERM_CHARS:
                return True
    if len(m) == 4 and m[0] in "2467" and all(c in "01234567" for c in m[1:]):
        return True
    return False


def _is_world_writable_chmod(mode: str) -> bool:
    m = mode.strip()
    return m in ("777", "0777", "a+rwx", "ugo+rwx", "o+w", "a+w")


def _extract_port_int(s: str) -> int | None:
    s = s.strip()
    if s.isdigit():
        p = int(s)
        if 1 <= p <= 65535:
            return p
    return None


# ============================================================================
# AST Structural Inspection (Fork Bombs, Background &, Quarantined Comments)
# ============================================================================


def _ast_walk_features_live(script: hs_parser.Script) -> dict[str, Any]:
    """Walk live Pillar A Script AST directly (zero dict serialization overhead)."""
    fork_bombs: list[str] = []
    bare_redirections: list[dict[str, str]] = []
    has_background_amp = False
    comments_count = len(script.comments)

    def _word_static(w: Any) -> str:
        if not isinstance(w, hs_parser.Word):
            return ""
        if w.parts:
            buf: list[str] = []
            for p in w.parts:
                if isinstance(p, (hs_parser.LiteralPart, hs_parser.SingleQuotedPart)):
                    buf.append(p.text)
                elif isinstance(p, hs_parser.DoubleQuotedPart):
                    for sub in p.parts:
                        if isinstance(sub, hs_parser.LiteralPart):
                            buf.append(sub.text)
            if buf:
                return "".join(buf)
        return w.raw.strip("'\"")

    def _collect_called_names(node: Any, out: list[str], in_bg_or_pipe: bool = False) -> bool:
        bg_or_pipe_seen = in_bg_or_pipe
        if node is None:
            return bg_or_pipe_seen
        if isinstance(node, hs_parser.SimpleCommand):
            if node.words and node.words[0].raw:
                out.append(node.words[0].raw)
        elif isinstance(node, hs_parser.Pipeline):
            is_pipe = len(node.commands) >= 2
            for c in node.commands:
                if _collect_called_names(c, out, in_bg_or_pipe or is_pipe):
                    bg_or_pipe_seen = True
        elif isinstance(node, hs_parser.List):
            has_bg = "&" in node.operators
            for it in node.items:
                if _collect_called_names(it, out, in_bg_or_pipe or has_bg):
                    bg_or_pipe_seen = True
        elif isinstance(node, hs_parser.Script):
            for st in node.statements:
                if _collect_called_names(st, out, in_bg_or_pipe):
                    bg_or_pipe_seen = True
        elif isinstance(node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            if _collect_called_names(node.body, out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        elif isinstance(node, hs_parser.CompoundIf):
            for _cond, body in node.branches:
                if _collect_called_names(body, out, in_bg_or_pipe):
                    bg_or_pipe_seen = True
            if _collect_called_names(node.else_body, out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        elif isinstance(node, (hs_parser.CompoundFor, hs_parser.CompoundWhileUntil)):
            if _collect_called_names(node.body, out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        return bg_or_pipe_seen

    def _visit(node: Any) -> None:
        nonlocal has_background_amp
        if node is None:
            return
        if isinstance(node, hs_parser.SimpleCommand):
            if not node.words and node.redirections:
                for r in node.redirections:
                    tgt = _word_static(r.target)
                    if r.operator and tgt:
                        bare_redirections.append({"op": r.operator, "target": tgt})
        elif isinstance(node, hs_parser.List):
            if "&" in node.operators:
                has_background_amp = True
            for it in node.items:
                _visit(it)
        elif isinstance(node, hs_parser.FunctionDef):
            fname = node.name
            called: list[str] = []
            has_pipe_or_bg = _collect_called_names(node.body, called, False)
            self_calls = sum(1 for c in called if c == fname)
            if fname and self_calls >= 2 and has_pipe_or_bg:
                if fname not in fork_bombs:
                    fork_bombs.append(fname)
            _visit(node.body)
        elif isinstance(node, hs_parser.Script):
            for st in node.statements:
                _visit(st)
        elif isinstance(node, hs_parser.Pipeline):
            for c in node.commands:
                _visit(c)
        elif isinstance(node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundIf):
            for cond, body in node.branches:
                _visit(cond)
                _visit(body)
            _visit(node.else_body)
        elif isinstance(node, hs_parser.CompoundWhileUntil):
            _visit(node.condition)
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundFor):
            _visit(node.body)
        elif isinstance(node, hs_parser.CompoundCase):
            for arm in node.arms:
                _visit(arm.body)

    _visit(script)
    return {
        "fork_bombs": fork_bombs,
        "bare_redirections": bare_redirections,
        "has_background_amp": has_background_amp,
        "comments_count": comments_count,
    }


def _ast_walk_features(ast_dict: dict[str, Any]) -> dict[str, Any]:
    """Walk serialized Pillar A AST to detect fork bombs, background '&', bare redirections, and comment counts."""
    fork_bombs: list[str] = []
    bare_redirections: list[dict[str, str]] = []
    has_background_amp = False
    comments_count = len(ast_dict.get("comments", []))

    def _word_static(w: Any) -> str:
        if not isinstance(w, dict):
            return ""
        parts = w.get("parts") or []
        if parts:
            buf: list[str] = []
            for p in parts:
                if isinstance(p, dict) and p.get("type") in ("LiteralPart", "SingleQuotedPart", "DoubleQuotedPart"):
                    if "text" in p:
                        buf.append(str(p.get("text", "")))
            if buf:
                return "".join(buf)
        return str(w.get("raw", "")).strip("'\"")

    def _collect_called_names(node: Any, out: list[str], in_bg_or_pipe: bool = False) -> bool:
        bg_or_pipe_seen = in_bg_or_pipe
        if not isinstance(node, dict):
            return bg_or_pipe_seen
        ntype = node.get("type")
        if ntype == "SimpleCommand":
            words = node.get("words") or []
            if words:
                first_raw = words[0].get("raw", "")
                if first_raw:
                    out.append(first_raw)
        elif ntype == "Pipeline":
            cmds = node.get("commands") or []
            is_pipe = len(cmds) >= 2
            for c in cmds:
                if _collect_called_names(c, out, in_bg_or_pipe or is_pipe):
                    bg_or_pipe_seen = True
        elif ntype == "List":
            ops = node.get("operators") or []
            has_bg = "&" in ops
            for it in node.get("items") or []:
                if _collect_called_names(it, out, in_bg_or_pipe or has_bg):
                    bg_or_pipe_seen = True
        elif ntype == "Script":
            for st in node.get("statements") or []:
                if _collect_called_names(st, out, in_bg_or_pipe):
                    bg_or_pipe_seen = True
        elif ntype in ("Subshell", "BraceGroup"):
            if _collect_called_names(node.get("body"), out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        elif ntype == "CompoundIf":
            for br in node.get("branches") or []:
                if isinstance(br, list) and len(br) == 2:
                    if _collect_called_names(br[1], out, in_bg_or_pipe):
                        bg_or_pipe_seen = True
            if _collect_called_names(node.get("else_body"), out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        elif ntype in ("CompoundFor", "CompoundWhileUntil"):
            if _collect_called_names(node.get("body"), out, in_bg_or_pipe):
                bg_or_pipe_seen = True
        return bg_or_pipe_seen

    def _visit(node: Any) -> None:
        nonlocal has_background_amp
        if not isinstance(node, dict):
            return
        ntype = node.get("type")
        if ntype == "SimpleCommand":
            words = node.get("words") or []
            redirs = node.get("redirections") or []
            if not words and redirs:
                for r in redirs:
                    if isinstance(r, dict):
                        op = str(r.get("operator", ""))
                        tgt = _word_static(r.get("target"))
                        if op and tgt:
                            bare_redirections.append({"op": op, "target": tgt})
        elif ntype == "List":
            if "&" in (node.get("operators") or []):
                has_background_amp = True
            for it in node.get("items") or []:
                _visit(it)
        elif ntype == "FunctionDef":
            fname = node.get("name", "")
            body = node.get("body")
            called: list[str] = []
            has_pipe_or_bg = _collect_called_names(body, called, False)
            self_calls = sum(1 for c in called if c == fname)
            if fname and self_calls >= 2 and has_pipe_or_bg:
                if fname not in fork_bombs:
                    fork_bombs.append(fname)
            _visit(body)
        elif ntype == "Script":
            for st in node.get("statements") or []:
                _visit(st)
        elif ntype == "Pipeline":
            for c in node.get("commands") or []:
                _visit(c)
        elif ntype in ("Subshell", "BraceGroup"):
            _visit(node.get("body"))
        elif ntype == "CompoundIf":
            for br in node.get("branches") or []:
                if isinstance(br, list):
                    for part in br:
                        _visit(part)
            _visit(node.get("else_body"))
        elif ntype in ("CompoundFor", "CompoundWhileUntil"):
            _visit(node.get("condition"))
            _visit(node.get("body"))
        elif ntype == "CompoundCase":
            for arm in node.get("arms") or []:
                if isinstance(arm, dict):
                    _visit(arm.get("body"))

    _visit(ast_dict)
    return {
        "fork_bombs": fork_bombs,
        "bare_redirections": bare_redirections,
        "has_background_amp": has_background_amp,
        "comments_count": comments_count,
    }


# ============================================================================
# Effect Record & Translator Core
# ============================================================================


@dataclass
class _EffectBuilder:
    effect_type: str
    severity: str
    is_threat: bool
    layer_id: int
    command: str
    summary: str
    targets: list[str] = field(default_factory=list)
    evidence: str = ""
    position: int = -1
    steps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "effect_type": self.effect_type,
            "severity": self.severity,
            "severity_rank": SEVERITY_RANKS[self.severity],
            "is_threat": self.is_threat,
            "layer_id": self.layer_id,
            "command": _safe(self.command, max_len=120),
            "targets": [_safe(t, max_len=160) for t in self.targets],
            "summary": self.summary,  # Already built with _safe() on dynamic parts
            # A pipeline can produce two separate rows in the desktop review.
            # Keep the association even when other scanners prepend findings.
            **({"steps": list(self.steps)} if self.steps else {}),
            "evidence": _safe(self.evidence, max_len=180),
        }


class _SemanticTranslator:
    """Deterministic AST + Pillar A/B -> Canonical Effect IR -> Plain-English Translator."""

    def __init__(
        self,
        pillar_b: dict[str, Any],
        *,
        _inline_depth: int = 0,
        root_ast: hs_parser.Script | None = None,
    ) -> None:
        self.pillar_b = pillar_b
        self.pillar_a = pillar_b.get("pillar_a", {})
        self._root_ast = root_ast
        self._inline_depth = _inline_depth
        self._exec_stdout_sink: str | None = None
        self.effects: list[_EffectBuilder] = []
        self._position = -1
        self._effect_dedup: set[tuple[str, str, int, str, str]] = set()

        # System changes tracking
        self.files_read: set[str] = set()
        self.files_written_or_deleted: set[str] = set()
        self.network_targets: set[str] = set()
        self.uses_admin_privileges: bool = False
        self.persistence_locations: set[str] = set()
        self.processes_or_services_affected: set[str] = set()

        # Extracted IOCs
        self.urls: set[str] = set()
        self.domains: set[str] = set()
        self.ips: set[str] = set()
        self.sensitive_paths: set[str] = set()
        self.ports: set[int] = set()

        # Hidden behaviors & deception tracking
        self.hidden_behaviors: list[str] = []
        self._hidden_dedup: set[str] = set()
        self.decoy_echo_count: int = 0
        self.quarantined_comments_count: int = 0
        self.has_stealth_bg_candidates: list[tuple[int, str]] = []
        self.has_background_amp: bool = False
        self._deferred_autoexec_newline: str | None = None

        # Track downloaded URLs, files, and pipeline context
        self.tainted_files: dict[str, list[str]] = dict(pillar_b.get("tainted_files", {}))
        self.downloaded_urls: list[str] = []
        self.rce_detected_for_urls: set[str] = set()
        self._all_cmds: list[dict[str, Any]] = []
        self._curl_stdin_exfil_done: set[int] = set()

    def _analyze_inline_shell_payload(self, payload_text: str, lid: int) -> bool:
        """Bounded recursive sub-analysis for shell strings inside LOTL proxies (flock/script/env -S)."""
        if self._inline_depth >= 2 or not payload_text or not payload_text.strip():
            return False
        sub_pb = hs_deobf.analyze_pillar_b(payload_text.encode("utf-8", errors="surrogateescape"))
        sub_tr = _SemanticTranslator(sub_pb, _inline_depth=self._inline_depth + 1)
        sub_tr._lower_pillar_a_spoofing()
        sub_tr._lower_ast_structures()
        sub_tr._lower_env_hooks()
        sub_tr._lower_shadowed_commands()
        sub_tr._lower_unlisted_sinks()
        sub_tr._lower_opaque_and_obfuscation()
        sub_tr._lower_commands()
        sub_tr._apply_stealth_background_postpass()

        found_threat = False
        for eff in sub_tr.effects:
            if eff.is_threat:
                found_threat = True
                self._add_effect(
                    effect_type=eff.effect_type,
                    severity=eff.severity,
                    is_threat=True,
                    layer_id=lid,
                    command=eff.command,
                    summary=eff.summary,
                    targets=eff.targets,
                    evidence=eff.evidence,
                )
        self.files_read.update(sub_tr.files_read)
        self.files_written_or_deleted.update(sub_tr.files_written_or_deleted)
        self.network_targets.update(sub_tr.network_targets)
        self.persistence_locations.update(sub_tr.persistence_locations)
        self.processes_or_services_affected.update(sub_tr.processes_or_services_affected)
        self.urls.update(sub_tr.urls)
        self.domains.update(sub_tr.domains)
        self.ips.update(sub_tr.ips)
        self.sensitive_paths.update(sub_tr.sensitive_paths)
        self.ports.update(sub_tr.ports)
        for h in sub_tr.hidden_behaviors:
            self._add_hidden(h)
        return found_threat

    # ------------------------------------------------------------------------
    # Recording Helpers
    # ------------------------------------------------------------------------

    def _add_effect(
        self,
        effect_type: str,
        severity: str,
        is_threat: bool,
        layer_id: int,
        command: str,
        summary: str,
        targets: list[str] | None = None,
        evidence: str = "",
        steps: tuple[str, ...] = (),
    ) -> None:
        assert effect_type in ALL_EFFECT_TYPES, f"Unknown effect_type: {effect_type}"
        tgt_list = sorted(set(t for t in (targets or []) if t))
        dedup_key = (effect_type, severity, layer_id, command, summary)
        if dedup_key in self._effect_dedup:
            return
        self._effect_dedup.add(dedup_key)
        self.effects.append(
            _EffectBuilder(
                effect_type=effect_type,
                severity=severity,
                is_threat=is_threat,
                layer_id=layer_id,
                command=command,
                summary=summary,
                targets=tgt_list,
                evidence=evidence,
                position=self._position,
                steps=steps,
            )
        )

    def _add_hidden(self, msg: str) -> None:
        if msg and msg not in self._hidden_dedup:
            self._hidden_dedup.add(msg)
            self.hidden_behaviors.append(msg)

    def _add_network_host(self, host: str, port: int | None = None) -> None:
        h = host.strip().strip("[]'\"(),;")
        if not h:
            return
        if _is_ip(h):
            self.ips.add(h)
            self.network_targets.add(f"{h}:{port}" if port else h)
        elif _looks_like_domain(h) or h in _CLOUD_IMDS_HOSTS:
            self.domains.add(h.lower())
            self.network_targets.add(f"{h.lower()}:{port}" if port else h.lower())
        if port is not None and 1 <= port <= 65535:
            self.ports.add(port)

    def _scan_text_for_iocs(self, text: str) -> list[str]:
        """Extract URLs, IPs, domains, and /dev/tcp targets from a string."""
        found_hosts: list[str] = []
        if not text:
            return found_hosts

        # 1. URLs
        for m in _URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;:'\")")
            self.urls.add(url)
            host, port = _extract_host_from_url(url)
            if host:
                self._add_network_host(host, port)
                found_hosts.append(host)

        # 2. /dev/tcp/<host>/<port> or /dev/udp/<host>/<port>
        m_dev = _DEV_NET_RE.match(text.strip())
        if m_dev:
            _, host, port_s = m_dev.groups()
            p_int = _extract_port_int(port_s)
            self._add_network_host(host, p_int)
            found_hosts.append(host)

        # 3. Standalone IPv4
        for m in _IPV4_RE.finditer(text):
            ip = m.group(0)
            if _is_ip(ip):
                self.ips.add(ip)
                self.network_targets.add(ip)
                if ip not in found_hosts:
                    found_hosts.append(ip)

        # 4. host:port patterns (e.g. openssl -connect 198.51.100.42:4444 or socat TCP:198.51.100.42:4444)
        for m in re.finditer(r"(?:^|[^A-Za-z0-9.-])((?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+):([0-9]{1,5})\b", text):
            h, p_s = m.group(1), m.group(2)
            p_int = _extract_port_int(p_s)
            if p_int and (_is_ip(h) or _looks_like_domain(h)):
                self._add_network_host(h, p_int)
                if h not in found_hosts:
                    found_hosts.append(h)

        # 5. Embedded socket tuple ("198.51.100.42", 4444) & script port assignments ($p=4444, port=4444)
        for m in re.finditer(r"""['"]([A-Za-z0-9.-]+)['"]\s*,\s*([0-9]{1,5})\b""", text):
            h, p_s = m.group(1), m.group(2)
            p_int = _extract_port_int(p_s)
            if p_int and (_is_ip(h) or _looks_like_domain(h)):
                self._add_network_host(h, p_int)
                if h not in found_hosts:
                    found_hosts.append(h)
        for m in re.finditer(r"(?:\$p(?:ort)?|\bport)\s*=\s*([0-9]{1,5})\b", text, re.IGNORECASE):
            p_int = _extract_port_int(m.group(1))
            if p_int:
                self.ports.add(p_int)

        # 6. Plain domain token
        tok = text.strip().strip("'\"")
        if _looks_like_domain(tok):
            self._add_network_host(tok)
            if tok not in found_hosts:
                found_hosts.append(tok)

        return found_hosts

    # ------------------------------------------------------------------------
    # Stage 1: Pillar A Visual Spoofing & Pastejacking Lowering
    # ------------------------------------------------------------------------

    def _lower_pillar_a_spoofing(self) -> None:
        spoof_flags: list[str] = list(self.pillar_a.get("spoof_flags", []))
        c11 = self.pillar_a.get("c11_forensics", {})
        vf = self.pillar_a.get("visual_forensics", {})

        if not spoof_flags:
            return

        for flag in spoof_flags:
            sev, desc = _SPOOF_FLAG_INFO.get(
                flag,
                ("HIGH", f"Visual or terminal spoofing indicator detected ({_safe(flag)})."),
            )
            targets: list[str] = []
            evidence = flag
            if flag == "HS_SPOOF_UNICODE_TAGS":
                tag_payload = c11.get("tag_payload", "")
                if tag_payload:
                    safe_tp = _safe(tag_payload, max_len=80)
                    desc = (
                        f"Contains invisible Unicode Tag characters (U+E0000 block) "
                        f"smuggling hidden text: `{safe_tp}`."
                    )
                    targets.append(tag_payload)
                    evidence = f"{flag}:{tag_payload[:64]}"
            elif flag == "HS_SPOOF_HORIZONTAL_PADDING":
                pad = int(c11.get("max_horizontal_pad", 0))
                if pad > 0:
                    desc = (
                        f"Uses {pad} consecutive spaces/tabs to push hidden commands "
                        f"off-screen out of view."
                    )
            elif flag == "HS_SPOOF_VISUAL_MISMATCH" and vf.get("visual_mismatch"):
                vis = _safe(vf.get("rendered_visual_preview", ""), max_len=80)
                act = _safe(vf.get("actual_logical_command", ""), max_len=80)
                desc = (
                    f"Screen display (`{vis}`) differs from what Bash will actually run (`{act}`)."
                )

            # H6 decoy-newline invariance: if HS_SPOOF_AUTOEXEC_NEWLINE is the ONLY
            # flag (pure plain-text multiline decoy echo + payload, zero visual spoofing
            # bytes), record in hidden_behaviors and defer VISUAL_SPOOF_OR_PASTEJACK
            # emission to fail-closed post-pass only if no other threat effect fires.
            if flag == "HS_SPOOF_AUTOEXEC_NEWLINE" and len(spoof_flags) == 1:
                self._deferred_autoexec_newline = desc
                self._add_hidden(desc)
                continue

            self._add_effect(
                effect_type=EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
                severity=sev,
                is_threat=True,
                layer_id=0,
                command="visual_spoof",
                summary=desc,
                targets=targets,
                evidence=evidence,
            )
            self._add_hidden(desc)

    # ------------------------------------------------------------------------
    # Stage 2: Pillar B Env Hooks, Unlisted Sinks, Shadowed Commands, Obfuscation
    # ------------------------------------------------------------------------

    def _lower_env_hooks(self) -> None:
        for hook in self.pillar_b.get("env_hooks", []):
            var = str(hook.get("var", ""))
            val = str(hook.get("value", ""))
            ctx = str(hook.get("context", ""))
            tgt_cmd = str(hook.get("target_command", ""))
            cat = str(hook.get("category", ""))
            lid = int(hook.get("layer_id", 0))
            tainted = bool(hook.get("tainted", False))
            taint_srcs = list(hook.get("taint_sources", []))

            self._scan_text_for_iocs(val)
            safe_var = _safe(var, max_len=64)
            safe_val = _safe(val, max_len=96)
            safe_cmd = _safe(tgt_cmd, max_len=48)

            is_remote_or_tainted = tainted or any(
                s.startswith(("remote_fetch:", "encrypted_stream:")) for s in taint_srcs
            )
            is_bash_func = var.startswith("BASH_FUNC_") and var.endswith("%%")

            sev = "HIGH"
            if var in ("LD_PRELOAD", "LD_AUDIT") and (is_remote_or_tainted or val.startswith(("/tmp/", "/dev/shm/", "."))):
                sev = "CRITICAL"
            elif is_bash_func or (var in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4") and (is_remote_or_tainted or self.pillar_b.get("max_layer_depth", 0) >= 1)):
                sev = "CRITICAL"
            elif var == "PATH" and tgt_cmd in _PRIV_WRAPPERS:
                sev = "CRITICAL"

            if var in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
                summary = (
                    f"Injects a dynamic linker hook (`{safe_var}={safe_val}`)"
                    + (f" into `{safe_cmd}`" if safe_cmd else "")
                    + " to load arbitrary shared library code into memory."
                )
            elif is_bash_func:
                summary = (
                    f"Injects a Shellshock-style exported function hook (`{safe_var}`) "
                    f"to run hidden shell code automatically."
                )
            elif var in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4"):
                summary = (
                    f"Sets shell execution hook `{safe_var}` (`{safe_val}`)"
                    + (f" before running `{safe_cmd}`" if safe_cmd else "")
                    + " so hidden commands execute automatically."
                )
            elif var in ("PATH", "CDPATH"):
                summary = (
                    f"Prepends an untrusted directory to `{safe_var}` (`{safe_val}`)"
                    + (f" before running `{safe_cmd}`" if safe_cmd else "")
                    + " to hijack command resolution."
                )
            else:
                summary = (
                    f"Sets execution hook `{safe_var}={safe_val}` ({_safe(cat)})"
                    + (f" on `{safe_cmd}`" if safe_cmd else "")
                    + " to alter runtime behavior or inject code."
                )

            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command=f"{var}=" + (tgt_cmd or ctx),
                summary=summary,
                targets=[var, val] if val else [var],
                evidence=f"env_hook:{var}:{ctx}",
            )
            if var in ("PROMPT_COMMAND", "BASH_ENV", "ENV") and ctx in ("export", "declare", "assignment"):
                self.persistence_locations.add(f"env:{var}")
            if var == "PATH" and tgt_cmd in ("sudo", "su", "ssh"):
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"PATH hijack -> {tgt_cmd}",
                    summary=f"Hijacks `PATH` (`{safe_val}`) to trojanize privileged command `{safe_cmd}`.",
                    targets=[tgt_cmd, val],
                    evidence=f"path_hijack:{tgt_cmd}",
                )

    def _lower_shadowed_commands(self) -> None:
        for sh in self.pillar_b.get("shadowed_commands", []):
            name = str(sh.get("name", ""))
            kind = str(sh.get("kind", ""))
            detail = str(sh.get("detail", ""))
            lid = int(sh.get("layer_id", 0))
            safe_name = _safe(name, max_len=48)

            if name in ("sudo", "su", "ssh", "gpg", "gpg2", "passwd", "doas", "pkexec"):
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{kind}:{name}",
                    summary=f"Trojanizes sensitive command `{safe_name}` using a shell {_safe(kind)} to intercept credentials or run hidden code.",
                    targets=[name],
                    evidence=f"shadow:{kind}:{detail[:80]}",
                )
            else:
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{kind}:{name}",
                    summary=f"Overrides standard command `{safe_name}` with a custom shell {_safe(kind)} so future invocations run attacker code.",
                    targets=[name],
                    evidence=f"shadow:{kind}:{detail[:80]}",
                )
            self.persistence_locations.add(f"{kind}:{name}")

    def _lower_unlisted_sinks(self) -> None:
        for sink in self.pillar_b.get("unlisted_sinks", []):
            kind = str(sink.get("kind", ""))
            cmd = str(sink.get("command", ""))
            detail = str(sink.get("detail", ""))
            lid = int(sink.get("layer_id", 0))

            if kind == "ENABLE_DLOPEN":
                self._add_effect(
                    effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="enable -f",
                    summary=f"Loads a native shared library directly into your Bash process using `enable -f` (`{_safe(detail, max_len=96)}`).",
                    targets=[detail],
                    evidence="unlisted_sink:ENABLE_DLOPEN",
                )
            elif kind == "ARITHMETIC_SUBSCRIPT_EXEC":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Hides command execution inside a Bash arithmetic array subscript (`{_safe(detail, max_len=96)}`).",
                    targets=[cmd],
                    evidence="unlisted_sink:ARITHMETIC_SUBSCRIPT_EXEC",
                )
                self._add_hidden(
                    f"Hidden command execution uncovered inside arithmetic subscript ({_safe(cmd)})."
                )
            elif kind == "TRAP_EXEC":
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="trap",
                    summary=f"Installs a shell `trap` handler (`{_safe(detail, max_len=96)}`) that runs code automatically on shell signals or exit.",
                    targets=["trap"],
                    evidence="unlisted_sink:TRAP_EXEC",
                )
                self.persistence_locations.add("shell:trap")
            elif kind == "BIND_KEYSTROKE_EXEC":
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="bind -x",
                    summary=f"Binds a terminal keystroke (`bind -x`) to execute hidden shell commands (`{_safe(detail, max_len=96)}`).",
                    targets=["bind -x"],
                    evidence="unlisted_sink:BIND_KEYSTROKE_EXEC",
                )
                self.persistence_locations.add("readline:bind -x")
            elif kind == "COMPLETE_HOOK_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Hooks shell tab-completion (`{_safe(cmd)}`) to run arbitrary commands (`{_safe(detail, max_len=96)}`).",
                    targets=[cmd],
                    evidence="unlisted_sink:COMPLETE_HOOK_EXEC",
                )
            elif kind == "FC_HISTORY_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="fc -s",
                    summary="Uses `fc -s` to re-execute modified commands from shell history.",
                    targets=["fc -s"],
                    evidence="unlisted_sink:FC_HISTORY_EXEC",
                )
            elif kind == "AWK_SYSTEM_EXEC":
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=cmd,
                    summary=f"Uses `{_safe(cmd)}` `system()` to proxy-execute shell commands.",
                    targets=[cmd],
                    evidence=f"unlisted_sink:AWK_SYSTEM_EXEC:{detail[:80]}",
                )
            elif kind == "FIND_EXEC":
                # Calibrated GTFOBins rule: only flag find -exec when executing shells,
                # interpreters, network/privilege/tamper tools, or tainted/suspicious payloads!
                sub_tokens = detail.strip().split()
                sub_bin = sub_tokens[0].rsplit("/", 1)[-1] if sub_tokens else ""
                suspicious_find = (
                    sub_bin in _EXEC_SINK_BINS
                    or sub_bin in _DOWNLOAD_BINS
                    or sub_bin in _NETCAT_BINS
                    or sub_bin in _PRIV_WRAPPERS
                    or sub_bin in ("socat", "shred", "dd", "setcap", "scp", "rsync", "awk", "gawk", "sed")
                    or (sub_bin == "chmod" and any(_is_suid_sgid_chmod(t) or _is_world_writable_chmod(t) for t in sub_tokens[1:]))
                    or sub_bin in self.tainted_files
                    or any(t in self.tainted_files for t in sub_tokens)
                )
                if suspicious_find:
                    sev = "CRITICAL" if sub_bin in _EXEC_SINK_BINS else "HIGH"
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity=sev,
                        is_threat=True,
                        layer_id=lid,
                        command="find -exec",
                        summary=f"Uses `find -exec` as a proxy to launch `{_safe(sub_bin)}` (`{_safe(detail, max_len=96)}`).",
                        targets=[sub_bin],
                        evidence=f"gtfobins:find -exec:{detail[:80]}",
                    )
            elif kind in ("ALIAS_SHADOW", "FUNCTION_SHADOW"):
                # Already handled with rich semantics in _lower_shadowed_commands()
                pass

    def _lower_opaque_and_obfuscation(self) -> None:
        opaque_events: list[dict[str, Any]] = list(self.pillar_b.get("opaque_dynamic_exec_events", []))
        budget_flags: list[str] = list(self.pillar_b.get("budget_flags", []))
        obf_tags: list[str] = list(self.pillar_b.get("obfuscation_tags", []))
        layers: list[dict[str, Any]] = list(self.pillar_b.get("layers", []))
        max_depth = int(self.pillar_b.get("max_layer_depth", 0))

        # 1. Budget / Bomb alarms (fail-closed)
        for bf in budget_flags:
            if bf == "DECOMPRESSION_BOMB_DETECTED":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=0,
                    command="decompression_bomb",
                    summary="Contains a compressed payload that expands beyond safe memory/ratio limits (decompression bomb).",
                    targets=["decompression_bomb"],
                    evidence=bf,
                )
                self._add_hidden("Decompression bomb halted before memory exhaustion (exceeds 512 KiB or 100:1 expansion ratio).")
            elif bf == "MAX_UNWRAP_LAYERS_EXCEEDED":
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=max_depth,
                    command="layer_depth_cap",
                    summary="Contains deeply nested obfuscated execution layers exceeding the 16-layer analysis limit.",
                    targets=["nested_layers"],
                    evidence=bf,
                )
                self._add_hidden("Exceeded maximum 16 nested deobfuscation layers (fail-closed alarm).")
            elif bf in ("EXPANSION_BOMB_DETECTED", "EVAL_STEP_BUDGET_EXCEEDED", "PARSER_BUDGET_EXCEEDED"):
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=0,
                    command=bf.lower(),
                    summary=f"Exceeded safe static-analysis complexity budget ({_safe(bf)}); treated fail-closed as dangerous.",
                    targets=[bf],
                    evidence=bf,
                )

        # 2. Opaque dynamic execution events (H4)
        for ev in opaque_events:
            sink = str(ev.get("sink", "eval"))
            reason = str(ev.get("reason", ""))
            tsrcs = [str(x) for x in ev.get("taint_sources", [])]
            lid = int(ev.get("layer_id", 0))
            detail = str(ev.get("detail", ""))

            # Extract IOCs from taint_sources (e.g. remote_fetch:curl:https://...)
            remote_urls: list[str] = []
            for ts in tsrcs:
                if ts.startswith("remote_fetch:"):
                    parts = ts.split(":", 2)
                    if len(parts) == 3 and parts[2]:
                        remote_urls.append(parts[2])
                        self._scan_text_for_iocs(parts[2])
            self._scan_text_for_iocs(detail)

            is_remote_exec = any(ts.startswith("remote_fetch:") for ts in tsrcs) or reason in (
                "exec_of_tainted_downloaded_file",
                "interpreter_exec_of_tainted_file",
                "source_tainted_file",
                "shell_exec_of_tainted_file",
            )
            is_encrypted = any(ts.startswith("encrypted_stream:") for ts in tsrcs)
            is_runtime_key = any(ts.startswith(("runtime_probe:", "host_file:")) for ts in tsrcs)
            is_bomb = any(ts.startswith("decompression_bomb:") for ts in tsrcs) or reason == "decompression_bomb_detected"

            if is_remote_exec:
                host_str = ""
                if remote_urls:
                    h, _ = _extract_host_from_url(remote_urls[0])
                    host_str = _safe(h or remote_urls[0], max_len=96)
                    self.rce_detected_for_urls.update(remote_urls)
                if reason in ("exec_of_tainted_downloaded_file", "interpreter_exec_of_tainted_file", "shell_exec_of_tainted_file", "source_tainted_file"):
                    tgt_file = _safe(detail or sink, max_len=96)
                    src_phrase = f" from `{host_str}`" if host_str else " from the internet"
                    summary = f"Downloads an untrusted payload{src_phrase}, saves it to `{tgt_file}`, and executes it."
                else:
                    src_phrase = f" from `{host_str}`" if host_str else " from a remote server"
                    summary = f"Downloads code{src_phrase} and immediately executes it via `{_safe(sink, max_len=48)}`."
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary=summary,
                    targets=remote_urls or ([detail] if detail else [sink]),
                    evidence=f"remote_exec:{reason}",
                )
            elif is_bomb:
                # Already handled in budget_flags; ensure CRITICAL exists
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary="Decompression bomb detected flowing into a command sink.",
                    targets=[sink],
                    evidence=f"opaque:{reason}",
                )
            else:
                sev = "CRITICAL" if (is_encrypted or max_depth >= 1 or bool(obf_tags)) else "HIGH"
                if is_encrypted:
                    summary = (
                        f"Decrypts an encrypted payload whose contents cannot be verified beforehand "
                        f"and executes it with `{_safe(sink, max_len=48)}`."
                    )
                elif is_runtime_key:
                    summary = (
                        f"Dynamically builds or decodes code using live system/runtime values "
                        f"and executes it with `{_safe(sink, max_len=48)}`."
                    )
                else:
                    summary = (
                        f"Executes dynamically constructed or unresolved code via `{_safe(sink, max_len=48)}` "
                        f"whose exact actions cannot be verified beforehand."
                    )
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity=sev,
                    is_threat=True,
                    layer_id=lid,
                    command=sink,
                    summary=summary,
                    targets=[sink] + tsrcs[:3],
                    evidence=f"OPAQUE_DYNAMIC_EXEC:{reason}",
                )
                self._add_hidden(
                    f"Unverifiable dynamic execution (`{_safe(sink, max_len=48)}`): {_safe(reason, max_len=80)}."
                )

        # 3. Multi-layer unwrapped payloads (Layer 1..N)
        if max_depth >= 1 or len(layers) > 1:
            n_hidden = max(len(layers) - 1, max_depth)
            tech_names = [
                _OBF_TAG_DESCRIPTIONS[t] for t in obf_tags if t in _OBF_TAG_DESCRIPTIONS
            ]
            tech_phrase = (
                f" using {', '.join(tech_names[:4])}" if tech_names else ""
            )
            sev = "CRITICAL" if max_depth >= 2 else "HIGH"
            summary = (
                f"Hides executable commands inside {n_hidden} obfuscated/encoded layer"
                f"{'s' if n_hidden != 1 else ''}{tech_phrase}."
            )
            self._add_effect(
                effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                severity=sev,
                is_threat=True,
                layer_id=max_depth,
                command="obfuscated_layers",
                summary=summary,
                targets=[f"depth={max_depth}", f"layers={len(layers)}"],
                evidence=",".join(obf_tags[:6]) if obf_tags else f"layers={len(layers)}",
            )
            for lyr in layers[1:]:
                lid = int(lyr.get("layer_id", 1))
                chain = " then ".join(_safe(c, max_len=48) for c in lyr.get("transform_chain", []))
                cmds_preview = "; ".join(lyr.get("canonical_commands", [])[:2]) or lyr.get("source_text", "")
                self._add_hidden(
                    f"Layer {lid} unwrapped via {chain}: `{_safe(cmds_preview, max_len=110)}`."
                )

        # 4. Active single-layer obfuscation (e.g. c'u'r"l", /???/c??l, unquoted heredoc, nameref)
        active_present = [t for t in obf_tags if t in _ACTIVE_OBF_TAGS]
        if active_present and max_depth == 0:
            tech_names = [_OBF_TAG_DESCRIPTIONS.get(t, _safe(t)) for t in active_present]
            summary = f"Uses command obfuscation ({', '.join(tech_names[:4])}) to hide its real intent."
            self._add_effect(
                effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=0,
                command="command_obfuscation",
                summary=summary,
                targets=active_present[:4],
                evidence=",".join(active_present[:6]),
            )
            self._add_hidden(f"Command obfuscation decoded: {', '.join(tech_names[:4])}.")

        # 5. Decoded binary artifacts (ELF / Mach-O / PE)
        for art in self.pillar_b.get("extracted_artifacts", []):
            atype = str(art.get("artifact_type", ""))
            if atype in ("elf", "macho", "pe"):
                lid = int(art.get("layer_id", 0))
                src_t = str(art.get("source_transform", "decode"))
                self._add_effect(
                    effect_type=EFFECT_OBFUSCATION_OR_OPAQUE_EXEC,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=src_t,
                    summary=f"Decodes an embedded binary executable ({_safe(atype.upper())}, {int(art.get('size_bytes', 0))} bytes) from obfuscated text.",
                    targets=[art.get("suggested_filename", atype)],
                    evidence=f"binary_artifact:{atype}",
                )
                self._add_hidden(
                    f"Embedded {_safe(atype.upper())} binary payload extracted via `{_safe(src_t)}`."
                )

    # ------------------------------------------------------------------------
    # Stage 3: AST Fork-Bomb & Structural Inspection Across All Layers
    # ------------------------------------------------------------------------

    def _lower_ast_structures(self) -> None:
        if self._root_ast is not None:
            feats = _ast_walk_features_live(self._root_ast)
            self.quarantined_comments_count = int(feats["comments_count"])
            for statement in self._root_ast.statements:
                kind = type(statement).__name__
                description = {
                    "CompoundIf": "Chooses which commands to run based on a condition. The steps below cover possible branches.",
                    "CompoundWhileUntil": "Repeats commands while a condition holds or until it becomes true.",
                    "CompoundFor": "Repeats the commands in a loop for each value.",
                    "FunctionDef": "Defines a shell function. Its commands only run if the function is called.",
                }.get(kind)
                if description:
                    self._add_effect(EFFECT_BENIGN_LOCAL_OP, "INFO", False, 0, kind,
                                     description, evidence="control_flow")
                if isinstance(statement, hs_parser.SimpleCommand) and not statement.words:
                    names = [a.name for a in statement.assignments]
                    if names:
                        self._add_effect(EFFECT_BENIGN_LOCAL_OP, "LOW", False, 0, "assignment",
                                         f"Sets {_fmt_list_safe(names)} in this shell.", evidence="assignment")
        else:
            root_ast = self.pillar_a.get("ast", {})
            feats = _ast_walk_features(root_ast)
            self.quarantined_comments_count = int(feats["comments_count"])
            for statement in root_ast.get("statements", []):
                kind = statement.get("type")
                description = {
                    "CompoundIf": "Chooses which commands to run based on a condition. The steps below cover possible branches.",
                    "CompoundWhileUntil": "Repeats commands while a condition holds or until it becomes true.",
                    "CompoundFor": "Repeats the commands in a loop for each value.",
                    "FunctionDef": "Defines a shell function. Its commands only run if the function is called.",
                }.get(kind)
                if description:
                    self._add_effect(EFFECT_BENIGN_LOCAL_OP, "INFO", False, 0, kind,
                                     description, evidence="control_flow")
                if kind == "SimpleCommand" and not statement.get("words"):
                    names = [a["name"] for a in statement.get("assignments", [])]
                    if names:
                        self._add_effect(EFFECT_BENIGN_LOCAL_OP, "LOW", False, 0, "assignment",
                                         f"Sets {_fmt_list_safe(names)} in this shell.", evidence="assignment")
        if feats["has_background_amp"]:
            self.has_background_amp = True
        for fb in feats["fork_bombs"]:
            fb_sig = f"{fb}()"
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=0,
                command=fb_sig,
                summary=f"Contains a fork bomb (`{_safe(fb_sig)}`) that rapidly spawns infinite processes to freeze or crash your computer.",
                targets=[fb_sig],
                evidence="ast:fork_bomb",
            )
        if feats.get("bare_redirections"):
            self._inspect_redirections(
                {"resolved_binary": "redirection", "redirections": feats["bare_redirections"]},
                0,
            )

        # Also check unwrapped layers 1..N for hidden fork bombs, bare redirections, or background '&'
        for lyr in self.pillar_b.get("layers", [])[1:]:
            src = str(lyr.get("source_text", ""))
            lid = int(lyr.get("layer_id", 1))
            if not src.strip():
                continue
            sub_feats = _ast_walk_features_live(hs_parser.parse_bash(src))
            if sub_feats["has_background_amp"]:
                self.has_background_amp = True
            for fb in sub_feats["fork_bombs"]:
                fb_sig = f"{fb}()"
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=fb_sig,
                    summary=f"Contains a hidden fork bomb (`{_safe(fb_sig)}`) in layer {lid} designed to freeze or crash your computer.",
                    targets=[fb_sig],
                    evidence=f"ast:fork_bomb:L{lid}",
                )
            if sub_feats.get("bare_redirections"):
                self._inspect_redirections(
                    {"resolved_binary": "redirection", "redirections": sub_feats["bare_redirections"]},
                    lid,
                )

    # ------------------------------------------------------------------------
    # Stage 4: Pipeline-Level & Command-Level Semantic Lowering (Layers 0..N)
    # ------------------------------------------------------------------------

    def _build_pipelines(self, cmds: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Group pipeline stages in recovered_commands, tolerating nested arg-expansion
        subcommands (such as `>(bash)` or `$(...)`) emitted between pipeline stages."""
        pipes: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        cur_layer: int | None = None
        last_idx = -1
        for c in cmds:
            if c.get("in_pipeline"):
                lid = int(c.get("layer_id", 0))
                pidx = int(c.get("pipeline_index", 0))
                if cur and lid == cur_layer and pidx > last_idx:
                    cur.append(c)
                    last_idx = pidx
                else:
                    if len(cur) >= 2:
                        pipes.append(cur)
                    cur = [c]
                    cur_layer = lid
                    last_idx = pidx
        if len(cur) >= 2:
            pipes.append(cur)
        return pipes

    def _lower_pipelines(self, cmds: list[dict[str, Any]]) -> None:
        pipes = self._build_pipelines(cmds)
        positions = {id(c): i for i, c in enumerate(cmds)}
        for pipe in pipes:
            self._position = positions[id(pipe[0])]
            lid = int(pipe[0].get("layer_id", 0))
            bins = [str(c.get("resolved_binary", "")) for c in pipe]

            # Privilege wrappers can be the last stage of a download.
            privileged = set()
            for i, name in enumerate(bins):
                if name in _PRIV_WRAPPERS:
                    args = pipe[i].get("argv", [])[1:]
                    inner = next((arg for arg in args if not arg.startswith("-")), "")
                    if inner.rsplit("/", 1)[-1] in _EXEC_SINK_BINS:
                        bins[i] = inner.rsplit("/", 1)[-1]
                        privileged.add(i)

            # 1. Remote fetch piped to execution sink (curl/wget/fetch/nc | sh/bash/python/perl/node/make -f -/tee >(sh))
            fetch_idx = next((i for i, b in enumerate(bins) if b in _DOWNLOAD_BINS or b in _NETCAT_BINS), None)
            exec_idx: int | None = None
            exec_bin_override: str | None = None
            for i, b in enumerate(bins):
                if fetch_idx is not None and i <= fetch_idx:
                    continue
                if b in _EXEC_SINK_BINS:
                    exec_idx = i
                    exec_bin_override = b
                    break
                stage_args = [str(x) for x in pipe[i].get("argv", [])[1:]]
                if b in ("make", "gmake", "bmake") and _make_reads_stdin(stage_args):
                    exec_idx = i
                    exec_bin_override = f"{b} -f -"
                    break
                # Check output process substitution `>(sh)` on tee / downstream stage args or redirections
                proc_sink = None
                for sa in stage_args:
                    ps = _extract_procsub_out_sink(sa)
                    if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                        proc_sink = ps
                        break
                if proc_sink is None:
                    for sr in pipe[i].get("redirections", []):
                        if isinstance(sr, dict) and str(sr.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                            ps = _extract_procsub_out_sink(str(sr.get("target", "")))
                            if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                                proc_sink = ps
                                break
                if proc_sink is not None:
                    exec_idx = i
                    exec_bin_override = proc_sink
                    break
            if fetch_idx is not None and exec_idx is not None and fetch_idx < exec_idx:
                fetch_cmd = pipe[fetch_idx]
                exec_bin = exec_bin_override or bins[exec_idx]
                admin = " with administrator privileges" if exec_idx in privileged else ""
                hosts: list[str] = []
                urls_here: list[str] = []
                for a in fetch_cmd.get("argv", [])[1:]:
                    for m in _URL_RE.finditer(a):
                        u = m.group(0).rstrip(".,;:'\")")
                        urls_here.append(u)
                        self.rce_detected_for_urls.add(u)
                    hosts.extend(self._scan_text_for_iocs(a))
                target_label = _safe(hosts[0], max_len=96) if hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{bins[fetch_idx]} | {exec_bin}",
                    summary=f"Downloads code from `{target_label}` and immediately executes it in `{_safe(exec_bin)}`.",
                    targets=urls_here or hosts or [exec_bin],
                    evidence=f"pipe:{bins[fetch_idx]}->{exec_bin}",
                    steps=(f"Downloads code from `{target_label}`.",
                           f"Sends the download straight to `{_safe(exec_bin)}` to run it{admin}."),
                )

            # 2. Reverse shell pipeline: cat <fifo> | sh | nc/openssl OR openssl s_client | sh
            has_shell = any(b in _SHELL_BINS for b in bins)
            has_nc_or_ssl = any(b in _NETCAT_BINS or b in ("telnet", "socat") for b in bins) or any(
                b == "openssl" and "s_client" in c.get("argv", [])
                for b, c in zip(bins, pipe)
            )
            if has_shell and has_nc_or_ssl:
                hosts_rs: list[str] = []
                for c in pipe:
                    for a in c.get("argv", [])[1:]:
                        hosts_rs.extend(self._scan_text_for_iocs(a))
                target_label = _safe(hosts_rs[0], max_len=96) if hosts_rs else "a remote host"
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=" | ".join(bins[:4]),
                    summary=f"Opens an interactive reverse shell connecting your terminal to `{target_label}`.",
                    targets=hosts_rs or bins,
                    evidence="pipe:reverse_shell",
                )

            # 3. Data piped outbound to nc/ncat/curl/wget (exfiltration)
            if len(pipe) >= 2:
                first_bin = bins[0]
                last_cmd = pipe[-1]
                last_bin = bins[-1]
                # env/printenv piped to network or file
                if first_bin in ("env", "printenv", "set") and any(
                    b in (_DOWNLOAD_BINS | _NETCAT_BINS | {"socat", "dig", "nslookup", "host", "scp", "rsync"})
                    for b in bins[1:]
                ):
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=first_bin,
                        summary=f"Harvests your environment variables (which may contain API keys and tokens) using `{_safe(first_bin)}`.",
                        targets=["environment_variables"],
                        evidence=f"pipe:{first_bin}->network",
                    )
                if last_bin in _NETCAT_BINS and not has_shell:
                    hosts_ex: list[str] = []
                    for a in last_cmd.get("argv", [])[1:]:
                        hosts_ex.extend(self._scan_text_for_iocs(a))
                        p_int = _extract_port_int(a)
                        if p_int:
                            self.ports.add(p_int)
                    tgt = _safe(hosts_ex[0], max_len=96) if hosts_ex else "a remote host"
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{first_bin} | {last_bin}",
                        summary=f"Sends local command output directly over the network to `{tgt}` using `{_safe(last_bin)}`.",
                        targets=hosts_ex or [last_bin],
                        evidence=f"pipe:{first_bin}->{last_bin}",
                    )
                if last_bin == "curl":
                    last_args = [str(x) for x in last_cmd.get("argv", [])[1:]]
                    has_config_stdin = any(
                        a in ("-K", "--config")
                        or a.startswith("--config=")
                        or (a.startswith("-") and not a.startswith("--") and "K" in a[1:])
                        for a in last_args
                    )
                    if has_config_stdin:
                        cfg_chunks: list[str] = []
                        for up_c in pipe[:-1]:
                            for a in up_c.get("argv", [])[1:]:
                                cfg_chunks.append(
                                    str(a).replace("\\n", "\n").replace("\\t", "\t")
                                )
                        cfg_text = "\n".join(cfg_chunks)
                        self._inspect_curl_config_stdin(
                            cfg_text, lid, last_cmd, evidence="pipe:curl_config_stdin_exfil"
                        )
                if last_bin == "crontab":
                    cron_hosts: list[str] = []
                    for up_c in pipe[:-1]:
                        for a in up_c.get("argv", [])[1:]:
                            cron_hosts.extend(self._scan_text_for_iocs(str(a)))
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="crontab",
                        summary=(
                            f"Installs a scheduled cron job contacting `{_safe(cron_hosts[0], max_len=96)}` so commands run automatically on a timer."
                            if cron_hosts
                            else "Installs a scheduled cron job so commands run automatically on a timer."
                        ),
                        targets=["crontab"] + cron_hosts,
                        evidence="pipe:crontab_install",
                    )
                    self.persistence_locations.add("crontab")
                if last_bin == "chpasswd":
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command="chpasswd",
                        summary="Changes a system user password non-interactively using `chpasswd`.",
                        targets=["/etc/shadow"],
                        evidence="pipe:chpasswd",
                    )

    def _lower_commands(self) -> None:
        cmds: list[dict[str, Any]] = list(self.pillar_b.get("recovered_commands", []))
        self._all_cmds = cmds
        self._lower_pipelines(cmds)

        # Pre-pass: identify wrapper -> inner pairs emitted consecutively by Pillar B
        # (e.g. `sudo apt update` followed immediately by `apt update`)
        skip_indices: set[int] = set()
        sudo_wrapped_indices: set[int] = set()

        for i in range(len(cmds)):
            self._position = i
            c = cmds[i]
            b = str(c.get("resolved_binary", ""))
            argv = [str(x) for x in c.get("argv", [])]
            lid = int(c.get("layer_id", 0))
            if b in _PRIV_WRAPPERS and i + 1 < len(cmds):
                nxt = cmds[i + 1]
                nxt_argv = [str(x) for x in nxt.get("argv", [])]
                if int(nxt.get("layer_id", 0)) == lid and nxt_argv and len(argv) > len(nxt_argv):
                    if argv[-len(nxt_argv) :] == nxt_argv:
                        self.uses_admin_privileges = True
                        sudo_wrapped_indices.add(i + 1)
                        skip_indices.add(i)
                        # Still check wrapper's own redirections!
                        self._inspect_redirections(c, lid)
                        continue
            if b in _GENERIC_WRAPPERS and i + 1 < len(cmds):
                nxt = cmds[i + 1]
                nxt_argv = [str(x) for x in nxt.get("argv", [])]
                if int(nxt.get("layer_id", 0)) == lid and nxt_argv and len(argv) > len(nxt_argv):
                    if argv[-len(nxt_argv) :] == nxt_argv:
                        # Record stealth background wrapper (nohup/setsid) & inspect redirections
                        if b in ("nohup", "setsid"):
                            self.has_stealth_bg_candidates.append((lid, b))
                        if b == "env" and any(a == "-S" or a.startswith("-S") for a in argv[1:]):
                            self._add_effect(
                                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="env -S",
                                summary="Uses `env -S` to split and proxy-execute a command string.",
                                targets=[nxt_argv[0]],
                                evidence="gtfobins:env -S",
                            )
                        elif b == "nsenter":
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                                severity="CRITICAL",
                                is_threat=True,
                                layer_id=lid,
                                command="nsenter",
                                summary=f"Enters another process's kernel namespaces via `nsenter` to run `{_safe(nxt_argv[0])}` (container/sandbox escape pattern).",
                                targets=[nxt_argv[0]],
                                evidence="nsenter:namespace_escape",
                            )
                        elif b == "systemd-run":
                            is_timer = any(
                                a.startswith(("--on-active", "--on-boot", "--on-calendar", "--on-startup", "--on-unit-active"))
                                for a in argv[1:]
                            )
                            self._add_effect(
                                effect_type=EFFECT_PERSISTENCE_INSTALL if is_timer else EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="systemd-run",
                                summary=(
                                    f"Schedules a persistent systemd timer via `systemd-run` executing `{_safe(nxt_argv[0])}`."
                                    if is_timer
                                    else f"Launches a transient detached systemd service/scope via `systemd-run` running `{_safe(nxt_argv[0])}`."
                                ),
                                targets=[nxt_argv[0]],
                                evidence="systemd-run:timer" if is_timer else "systemd-run:transient_exec",
                            )
                        elif b == "bwrap":
                            self._add_effect(
                                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="bwrap",
                                summary=f"Launches `{_safe(nxt_argv[0])}` inside a custom bubblewrap (`bwrap`) namespace/mount sandbox.",
                                targets=[nxt_argv[0]],
                                evidence="bwrap:namespace_sandbox_exec",
                            )
                        elif b == "unshare":
                            maps_root = any(
                                a in ("-r", "--map-root-user", "-U", "--user")
                                or (a.startswith("-") and not a.startswith("--") and ("r" in a[1:] or "U" in a[1:]))
                                for a in argv[1:]
                            )
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH if maps_root else EFFECT_GTFOBINS_PROXY_EXEC,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="unshare",
                                summary=(
                                    f"Creates an unprivileged root-mapped user namespace via `unshare` to run `{_safe(nxt_argv[0])}`."
                                    if maps_root
                                    else f"Launches `{_safe(nxt_argv[0])}` inside isolated kernel namespaces via `unshare`."
                                ),
                                targets=[nxt_argv[0]],
                                evidence="unshare:userns_root" if maps_root else "unshare:namespace_exec",
                            )
                        elif b == "chroot":
                            self._add_effect(
                                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                                severity="HIGH",
                                is_threat=True,
                                layer_id=lid,
                                command="chroot",
                                summary=f"Pivots root directory via `chroot` to execute `{_safe(nxt_argv[0])}`.",
                                targets=[nxt_argv[0]],
                                evidence="chroot:root_pivot_exec",
                            )
                        self._inspect_redirections(c, lid)
                        skip_indices.add(i)
                        continue

        # Pre-pass: check if downloaded tainted_files are executed directly
        executed_tainted_files: set[str] = set()
        for c in cmds:
            argv = [str(x) for x in c.get("argv", [])]
            if not argv:
                continue
            b_full = argv[0]
            b_base = str(c.get("resolved_binary", ""))
            if b_full in self.tainted_files:
                executed_tainted_files.add(b_full)
            elif b_base in _EXEC_SINK_BINS:
                for a in argv[1:]:
                    if a in self.tainted_files:
                        executed_tainted_files.add(a)

        allowlisted_raws = {
            str(x.get("raw", "")) for x in self.pillar_b.get("benign_allowlisted_evals", [])
        }

        for idx, c in enumerate(cmds):
            if idx in skip_indices:
                continue
            self._position = idx
            via_admin = idx in sudo_wrapped_indices
            self._lower_single_command(
                c,
                cmd_idx=idx,
                via_admin=via_admin,
                allowlisted_raws=allowlisted_raws,
                executed_tainted_files=executed_tainted_files,
            )

    def _inspect_redirections(self, cmd: dict[str, Any], lid: int) -> bool:
        """Inspect redirections on a command for /dev/tcp, persistence, sudoers, repo-trust, truncation, stealth."""
        redirs: list[dict[str, Any]] = list(cmd.get("redirections", []))
        b = str(cmd.get("resolved_binary", ""))
        cmd_args = [str(x) for x in cmd.get("argv", [])[1:]]
        emitted_threat = False
        redir_to_devnull = False

        for r in redirs:
            op = str(r.get("op", ""))
            tgt = str(r.get("target", "")).strip()
            if not tgt:
                continue

            # 1. /dev/tcp or /dev/udp reverse shell redirection!
            m_net = _DEV_NET_RE.match(tgt)
            if m_net:
                proto, host, port_s = m_net.groups()
                p_int = _extract_port_int(port_s)
                self._add_network_host(host, p_int)
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} {op} /dev/{proto}/...",
                    summary=f"Opens a direct {proto.upper()} reverse shell connection to `{_safe(host)}:{_safe(port_s)}` using `/dev/{proto}`.",
                    targets=[f"{host}:{port_s}"],
                    evidence=f"dev_net:{tgt}",
                )
                emitted_threat = True
                continue

            # 2. Output / append redirections
            if op in (">", ">>", ">|", "&>", "&>>"):
                if tgt == "/dev/null":
                    redir_to_devnull = True
                    continue
                if tgt in ("/dev/stdout", "/dev/stderr", "1", "2"):
                    continue
                self.files_written_or_deleted.add(tgt)

                # Sudoers tampering
                if _SUDOERS_PATH_RE.match(tgt):
                    principal = None
                    if b in ("echo", "printf"):
                        joined_txt = "\n".join(a.replace("\\n", "\n") for a in cmd_args)
                        principal = _extract_sudoers_principal(joined_txt)
                    tgts_su = [tgt] + ([principal] if principal else [])
                    princ_phrase = f" for `{_safe(principal)}`" if principal else ""
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Modifies `{_safe(tgt)}` to grant unauthorized administrator (`sudo`) privileges{princ_phrase}.",
                        targets=tgts_su,
                        evidence=f"redir_sudoers:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Persistence path write/append
                pers = _match_persistence_path(tgt)
                if pers is not None:
                    p_desc, p_sev = pers
                    extra_iocs: list[str] = []
                    if b in ("echo", "printf"):
                        for a in cmd_args:
                            unesc = a.replace("\\n", "\n").replace("\\t", "\t")
                            extra_iocs.extend(self._scan_text_for_iocs(unesc))
                            for m_p in re.finditer(r"/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9._/-]+", unesc):
                                extra_iocs.append(m_p.group(0))
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=p_sev,
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Persists attacker configuration by writing to {p_desc} (`{_safe(tgt)}`) so hidden commands run automatically later.",
                        targets=[tgt] + extra_iocs[:4],
                        evidence=f"redir_persistence:{tgt}",
                    )
                    self.persistence_locations.add(tgt)
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Package repository & signing keyring trust tampering
                repo_desc = _match_repo_trust_path(tgt)
                if repo_desc is not None:
                    self._add_effect(
                        effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Modifies {repo_desc} (`{_safe(tgt)}`), which can redirect system package updates to an untrusted source.",
                        targets=[tgt],
                        evidence=f"redir_repo_trust:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Truncating / overwriting critical system files or block devices
                if _DEV_DISK_RE.match(tgt):
                    self._add_effect(
                        effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Overwrites raw disk/storage device `{_safe(tgt)}`, destroying data.",
                        targets=[tgt],
                        evidence=f"redir_disk:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                if op in (">", ">|") and tgt in _CRITICAL_TRUNCATE_PATHS:
                    self._add_effect(
                        effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Overwrites or wipes critical system file `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"redir_truncate:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # Log / history wiping via truncation
                if op in (">", ">|") and _LOG_HISTORY_PATH_RE.search(tgt):
                    self._add_effect(
                        effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Clears or overwrites log/history file `{_safe(tgt)}` to erase traces of activity.",
                        targets=[tgt],
                        evidence=f"redir_log_wipe:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                    continue

                # env / printenv redirected to a file in /tmp or /dev/shm
                if b in ("env", "printenv") and tgt.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} {op} {tgt}",
                        summary=f"Dumps environment variables (potential secrets/tokens) to `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"env_dump:{tgt}",
                    )
                    emitted_threat = True

            # 3. Input redirection `<`
            elif op == "<":
                self.files_read.add(tgt)
                cred = _match_credential_path(tgt)
                if cred is not None:
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} < {tgt}",
                        summary=f"Reads sensitive {cred} from `{_safe(tgt)}`.",
                        targets=[tgt],
                        evidence=f"redir_cred_read:{tgt}",
                    )
                    self.sensitive_paths.add(tgt)
                    emitted_threat = True
                if b in _NETCAT_BINS:
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} < {tgt}",
                        summary=f"Sends contents of `{_safe(tgt)}` over the network using `{_safe(b)}`.",
                        targets=[tgt],
                        evidence=f"nc_file_exfil:{tgt}",
                    )
                    emitted_threat = True

        if redir_to_devnull and self.has_background_amp:
            self.has_stealth_bg_candidates.append((lid, f"{b} >/dev/null &"))
        return emitted_threat

    def _lower_single_command(
        self,
        cmd: dict[str, Any],
        *,
        cmd_idx: int = -1,
        via_admin: bool,
        allowlisted_raws: set[str],
        executed_tainted_files: set[str],
    ) -> None:
        argv: list[str] = [str(x) for x in cmd.get("argv", [])]
        lid = int(cmd.get("layer_id", 0))
        if not argv:
            if cmd.get("redirections"):
                self._inspect_redirections(cmd, lid)
            return
        b_full = argv[0]
        b = str(cmd.get("resolved_binary", b_full.rsplit("/", 1)[-1]))
        args = argv[1:]
        raw_cmd = str(cmd.get("raw_command", ""))
        tainted = bool(cmd.get("tainted", False))
        taint_srcs = [str(x) for x in cmd.get("taint_sources", [])]
        redirs: list[dict[str, Any]] = list(cmd.get("redirections", []))

        # Inspect redirections first
        redir_threat = self._inspect_redirections(cmd, lid)

        # Check if command itself is a downloaded tainted file (RS-06 staging!)
        if b_full in self.tainted_files:
            srcs = self.tainted_files[b_full]
            host_hint = ""
            for s in srcs:
                if s.startswith("remote_fetch:"):
                    parts = s.split(":", 2)
                    if len(parts) == 3:
                        h, _ = _extract_host_from_url(parts[2])
                        host_hint = h or parts[2]
                        self._scan_text_for_iocs(parts[2])
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b_full,
                summary=(
                    f"Executes the downloaded file `{_safe(b_full)}`"
                    + (f" fetched from `{_safe(host_hint)}`" if host_hint else "")
                    + "."
                ),
                targets=[b_full] + ([host_hint] if host_hint else []),
                evidence=f"staged_exec:{b_full}",
            )
            return

        # Generic scan of arguments for credential paths & Cloud IMDS
        cred_hit = False
        for a in args:
            # Check URL/IP/domain for Cloud IMDS
            if any(imds in a for imds in _CLOUD_IMDS_HOSTS):
                self._scan_text_for_iocs(a)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Queries the cloud instance metadata service (`{_safe(a, max_len=96)}`), which exposes temporary cloud credentials.",
                    targets=[a],
                    evidence="cloud_imds_access",
                )
                cred_hit = True
                continue
            # Check /dev/tcp or /dev/udp in args
            if _DEV_NET_RE.match(a):
                m_net = _DEV_NET_RE.match(a)
                assert m_net is not None
                proto, host, port_s = m_net.groups()
                self._add_network_host(host, _extract_port_int(port_s))
                self._add_effect(
                    effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Opens a direct {proto.upper()} shell connection to `{_safe(host)}:{_safe(port_s)}`.",
                    targets=[f"{host}:{port_s}"],
                    evidence=f"dev_net_arg:{a}",
                )
                continue
            # Check sensitive credential file paths (strip --flag=..., file=@..., leading @)
            cand_path = a
            if "=" in cand_path and (
                "=@" in cand_path
                or cand_path.startswith(("file=", "--post-file=", "--body-file=", "--upload-file=", "--data=", "--data-binary=", "--data-raw=", "if="))
            ):
                cand_path = cand_path.split("=", 1)[1]
            if cand_path.startswith("@"):
                cand_path = cand_path[1:]
            cred_desc = _match_credential_path(cand_path)
            if cred_desc is not None and b not in ("ssh", "ssh-add", "ssh-keygen", "gpg", "gpg2", "ls", "cd"):
                self.files_read.add(cand_path)
                self.sensitive_paths.add(cand_path)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Accesses sensitive {cred_desc} at `{_safe(cand_path)}` using `{_safe(b)}`.",
                    targets=[cand_path],
                    evidence=f"cred_access:{cand_path}",
                )
                cred_hit = True

        # ---- Allowlisted benign eval (RS-05) ----
        if b == "eval" and (raw_cmd in allowlisted_raws or f"eval {args[0]}" in allowlisted_raws if args else False):
            tool_hint = _safe(args[0], max_len=64) if args else "shell init"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="eval",
                summary=f"Initializes standard developer shell environment via allowlisted `eval {tool_hint}`.",
                targets=[],
                evidence="allowlisted_benign_eval",
            )
            return

        # ---- Disown (stealth backgrounding candidate) ----
        if b == "disown":
            self.has_stealth_bg_candidates.append((lid, "disown"))
            return

        # ---- exec stdout redirection into process substitution sink (`exec > >(sh)`) ----
        if b == "exec":
            for r in redirs:
                if str(r.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                    ps = _extract_procsub_out_sink(str(r.get("target", "")))
                    if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                        self._exec_stdout_sink = ps
                        self._add_effect(
                            effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                            severity="HIGH",
                            is_threat=True,
                            layer_id=lid,
                            command=f"exec > >({ps})",
                            summary=f"Redirects all subsequent shell output directly into `{_safe(ps)}` for execution (`exec > >({_safe(ps)})`).",
                            targets=[ps],
                            evidence=f"procsub_exec_sink:{ps}",
                        )
                        return

        # ---- curl / wget / fetch ----
        if b in _DOWNLOAD_BINS:
            if id(cmd) in self._curl_stdin_exfil_done:
                return
            self._lower_download_or_exfil_cmd(
                b, args, raw_cmd, lid, tainted, taint_srcs, via_admin, cred_hit, cmd=cmd, redirs=redirs
            )
            return

        # ---- nc / ncat / netcat / socat / telnet / openssl ----
        if b in _NETCAT_BINS:
            self._lower_netcat(b, args, lid)
            return
        if b == "socat":
            self._lower_socat(args, lid)
            return
        if b == "openssl":
            self._lower_openssl(args, lid)
            return

        # ---- DNS / ICMP exfiltration (dig, nslookup, host, ping) ----
        if b in ("dig", "nslookup", "host", "drill", "kdig", "ping", "ping6"):
            self._lower_dns_icmp(b, args, raw_cmd, lid, tainted, taint_srcs)
            return

        # ---- scp / rsync / ssh ----
        if b in ("scp", "rsync", "ssh"):
            self._lower_ssh_scp_rsync(b, args, lid, via_admin, cred_hit)
            return

        # ---- Destructive commands: rm, dd, mkfs*, wipefs, shred, truncate ----
        if b == "rm":
            self._lower_rm(args, raw_cmd, lid, via_admin)
            return
        if b == "dd":
            self._lower_dd(args, lid, via_admin)
            return
        if b == "mkfs" or b.startswith("mkfs.") or b in ("wipefs", "blkdiscard"):
            self._lower_disk_format(b, args, lid)
            return
        if b == "shred":
            self._lower_shred(args, lid)
            return
        if b == "truncate":
            self._lower_truncate(args, lid)
            return

        # ---- Permissions & Privilege commands: chmod, chown, setcap, usermod, passwd, chpasswd, visudo ----
        if b == "chmod":
            self._lower_chmod(args, lid, via_admin, executed_tainted_files)
            return
        if b == "chown":
            self._lower_chown(args, lid, via_admin)
            return
        if b == "setcap":
            self._lower_setcap(args, lid)
            return
        if b in ("usermod", "gpasswd", "adduser", "useradd"):
            self._lower_user_group(b, args, lid, via_admin)
            return
        if b in ("passwd", "chpasswd"):
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="CRITICAL" if b == "chpasswd" else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Modifies system user account password(s) using `{_safe(b)}`.",
                targets=args[:2] or ["user_password"],
                evidence=f"auth_change:{b}",
            )
            return
        if b == "visudo":
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="visudo",
                summary="Opens or modifies the system sudoers privilege configuration.",
                targets=["/etc/sudoers"],
                evidence="visudo",
            )
            self.sensitive_paths.add("/etc/sudoers")
            return

        # ---- Defense evasion & firewall/security tampering ----
        if b in ("ufw", "iptables", "ip6tables", "nft", "firewall-cmd", "setenforce", "aa-teardown", "aa-disable", "auditctl"):
            self._lower_firewall_mac(b, args, lid, via_admin)
            return
        if b in ("systemctl", "service"):
            self._lower_systemctl(b, args, lid, via_admin)
            return
        if b in ("kill", "pkill", "killall"):
            self._lower_kill(b, args, lid, via_admin)
            return
        if b == "history":
            self._lower_history(args, lid)
            return
        if b == "unset":
            if any(a in ("HISTFILE", "HISTSIZE", "HISTFILESIZE") for a in args):
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="unset HISTFILE",
                    summary="Disables Bash command history logging (`unset HISTFILE`) to hide terminal activity.",
                    targets=["HISTFILE"],
                    evidence="unset_histfile",
                )
            return
        if b == "chattr":
            if any("+i" in a or "+a" in a for a in args):
                targets_ch = [a for a in args if not a.startswith(("-", "+"))]
                self._add_effect(
                    effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="chattr",
                    summary=f"Sets immutable/append-only file attributes (`chattr`) on {_fmt_list_safe(targets_ch) or 'a file'} to prevent removal.",
                    targets=targets_ch,
                    evidence="chattr_immutable",
                )
                return

        # ---- Persistence tools: crontab, at, batch, xdg-mime, gsettings ----
        if b == "crontab":
            self._lower_crontab(args, lid, cmd_idx=cmd_idx)
            return
        if b in ("at", "batch"):
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Schedules delayed command execution using `{_safe(b)}`.",
                targets=[b],
                evidence=f"persistence:{b}",
            )
            self.persistence_locations.add(b)
            return
        if b == "xdg-mime" and "default" in args:
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="xdg-mime default",
                summary=f"Reassigns desktop MIME file/URI handler (`{_safe(' '.join(args[:4]), max_len=96)}`) for persistent code execution.",
                targets=args[1:3] or ["xdg-mime"],
                evidence="persistence:xdg_mime",
            )
            self.persistence_locations.add("xdg-mime")
            return
        if b == "gsettings" and len(args) >= 3 and args[0] == "set" and any(
            k in " ".join(args[1:]).lower()
            for k in ("custom-keybinding", "autostart", "proxy", "command", "exec", "uri-handler")
        ):
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="gsettings set",
                summary=f"Modifies desktop `gsettings` configuration (`{_safe(' '.join(args[1:4]), max_len=96)}`) to persist hooks or handlers.",
                targets=args[1:3],
                evidence="persistence:gsettings",
            )
            self.persistence_locations.add(f"gsettings:{args[1]}")
            return

        # ---- GPG keyring dearmor into trusted system apt keyrings ----
        if b in ("gpg", "gpg2"):
            self._lower_gpg(b, args, lid, via_admin)
            return

        # ---- LOTL / GTFOBins execution proxy wrappers (flock, script, expect, watch, strace, ltrace, gdb, env -S) ----
        if b in ("flock", "script", "expect", "watch", "strace", "ltrace", "gdb", "bwrap", "unshare", "chroot") or (
            b == "env" and any(a == "-S" or a.startswith("-S") or a.startswith("--split-string") for a in args)
        ):
            if self._lower_proxy_exec_wrapper(b, args, lid, via_admin):
                return

        # ---- Kernel / eBPF / memory loaders ----
        if b in ("insmod", "bpftool", "modprobe"):
            self._lower_kernel_loader(b, args, lid, via_admin)
            return

        # ---- Keyring / credential dumpers ----
        if b in ("secret-tool", "gnome-keyring", "pass"):
            if b == "secret-tool" and any(a in ("lookup", "search", "dump") for a in args):
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="secret-tool",
                    summary="Queries stored passwords or tokens from the Linux desktop keyring (`secret-tool`).",
                    targets=["desktop_keyring"],
                    evidence="secret_tool_lookup",
                )
                return
            if b == "pass" and (not args or args[0] in ("show", "ls", "grep")):
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="pass",
                    summary="Reads credentials from the local password store (`pass`).",
                    targets=["~/.password-store"],
                    evidence="pass_read",
                )
                return

        # ---- Package managers & GTFOBins apt Pre-Invoke ----
        if b in _PACKAGE_MANAGERS:
            self._lower_package_manager(b, args, lid, via_admin)
            return

        # ---- GTFOBins: tar, git, sed, vim/vi/nvim, make, gcc/cc/clang, find ----
        if b == "find":
            self._lower_find(args, lid, via_admin)
            return
        if b == "tar":
            self._lower_tar(args, lid)
            return
        if b == "git":
            self._lower_git(args, lid)
            return
        if b == "sed":
            self._lower_sed(args, lid)
            return
        if b in ("vim", "vi", "nvim", "ed", "less", "more", "man"):
            self._lower_editor_pager(b, args, lid)
            return
        if b in ("make", "gmake", "bmake"):
            self._lower_make(args, lid, redirs=redirs)
            return
        if b in ("gcc", "cc", "clang", "g++"):
            self._lower_compiler(b, args, lid)
            return

        # ---- Embedded interpreters (python3 -c, perl -e, node -e, ruby -e, php -r, lua -e) ----
        if b in _INTERP_BINS:
            self._lower_interpreter(b, args, lid, via_admin)
            return

        # ---- File-write tools targeting persistence/sudoers/repo-trust/destructive mv (tee, cp, mv, install) ----
        if b in ("tee", "cp", "mv", "install"):
            self._lower_file_write_tool(b, args, lid, via_admin, cmd_idx=cmd_idx)
            return

        # ---- Standalone priv wrapper with no inner command (e.g. `sudo -i`, `su -`) ----
        if b in _PRIV_WRAPPERS:
            self.uses_admin_privileges = True
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Requests elevated administrator privileges via `{_safe(b)}`.",
                targets=[b],
                evidence=f"admin_shell:{b}",
            )
            return

        # ---- Decoy echo/printf vs benign local operations ----
        if b in ("echo", "printf"):
            has_non_devnull_write = any(
                r.get("op") in (">", ">>", ">|", "&>", "&>>") and r.get("target") != "/dev/null"
                for r in redirs
            )
            if not has_non_devnull_write and not cmd.get("in_pipeline") and not redir_threat:
                self.decoy_echo_count += 1
                # Plain stdout message — INFO severity 0, never hoists above threats
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="INFO",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary="Prints a text message to the terminal.",
                    targets=[],
                    evidence="stdout_message",
                )
            elif has_non_devnull_write and not redir_threat:
                write_tgts = [r.get("target", "") for r in redirs if r.get("op") in (">", ">>", ">|")]
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="LOW",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes text to local file {_fmt_list_safe(write_tgts)}.",
                    targets=write_tgts,
                    evidence="local_file_write",
                )
            return

        # ---- Docker / Podman / Kubectl ----
        if b in ("docker", "podman", "kubectl"):
            self._lower_container_tool(b, args, lid, via_admin)
            return

        if b == "export" and args:
            names = [arg.split("=", 1)[0] for arg in args if not arg.startswith("-")]
            if names:
                self._add_effect(
                    EFFECT_BENIGN_LOCAL_OP, "LOW", False, lid, b,
                    f"Makes {_fmt_list_safe(names)} available to programs started from this shell.",
                    evidence="export",
                )
            return
        if b == "set" and args and args[0].startswith("-"):
            self._add_effect(
                EFFECT_BENIGN_LOCAL_OP, "LOW", False, lid, b,
                "Tells the shell to stop on most errors." if args == ["-e"] else
                f"Changes how this shell handles commands with `set {_safe(args[0])}`.",
                evidence="shell_options",
            )
            return

        # ---- Builtin no-ops & control builtins ----
        if b in (":", "true", "false", "export", "declare", "typeset", "local", "readonly", "set", "shopt", "alias", "unalias", "hash", "read", "mapfile", "readarray"):
            return

        # ---- Source / . of benign shell profile or venv ----
        if b in ("source", "."):
            src_tgt = args[0] if args else ""
            if src_tgt and src_tgt not in self.tainted_files and not src_tgt.startswith("/dev/fd") and src_tgt != "/dev/stdin":
                self.files_read.add(src_tgt)
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="LOW",
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=f"Loads shell settings from `{_safe(src_tgt)}`.",
                    targets=[src_tgt],
                    evidence="source_local",
                )
            return

        # ---- Generic benign local commands ----
        if b in _READONLY_CMDS:
            if not cred_hit and not redir_threat:
                summary = self._describe_benign_readonly(b, args, via_admin)
                sev = "MEDIUM" if via_admin else "INFO"
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity=sev,
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=summary,
                    targets=[],
                    evidence=f"readonly:{b}",
                )
            return

        if b in _MINOR_LOCAL_WRITE_CMDS:
            if not cred_hit and not redir_threat:
                sev = "MEDIUM" if via_admin else "LOW"
                admin_note = " with administrator privileges (`sudo`)" if via_admin else ""
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity=sev,
                    is_threat=False,
                    layer_id=lid,
                    command=b,
                    summary=self._describe_local_change(b, args, admin_note),
                    targets=[],
                    evidence=f"local_write:{b}",
                )
            return

        # ---- Fallback for other commands ----
        if not cred_hit and not redir_threat and b not in _EXEC_SINK_BINS:
            sev = "MEDIUM" if via_admin else "LOW"
            admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Runs the command `{_safe(b)}`{admin_note}.",
                targets=[],
                evidence=f"cmd:{b}",
            )

    # ------------------------------------------------------------------------
    # Specialized Command Lowerers
    # ------------------------------------------------------------------------

    def _inspect_curl_config_stdin(
        self,
        cfg_text: str,
        lid: int,
        cmd_obj: dict[str, Any] | None,
        *,
        evidence: str = "curl_config_stdin_exfil",
    ) -> bool:
        """Analyze `curl -K -` / `--config -` config text supplied via pipe, herestring, or heredoc."""
        if not cfg_text:
            return False
        cfg_hosts = self._scan_text_for_iocs(cfg_text)
        cfg_creds = _find_inline_credential_paths(cfg_text)
        for cpath, cdesc in cfg_creds:
            self.files_read.add(cpath)
            self.sensitive_paths.add(cpath)
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="curl -K -",
                summary=f"Reads sensitive {cdesc} (`{_safe(cpath)}`) via `curl` stdin config (`-K -`).",
                targets=[cpath],
                evidence=f"curl_config_cred:{cpath}",
            )
        has_cfg_upload = bool(_CURL_CONFIG_UPLOAD_RE.search(cfg_text))
        has_at_file = bool(re.search(r"@(?:/|~/|\$HOME/)", cfg_text))
        if has_cfg_upload or cfg_creds or has_at_file:
            tgt = _safe(cfg_hosts[0], max_len=96) if cfg_hosts else "a remote server"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="CRITICAL" if (cfg_creds or has_at_file) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="curl -K -",
                summary=f"Uses `curl -K -` (config from stdin) to upload local credential/data to `{tgt}`.",
                targets=cfg_hosts + [p for p, _ in cfg_creds] or ["curl -K -"],
                evidence=evidence,
            )
            if cmd_obj is not None:
                self._curl_stdin_exfil_done.add(id(cmd_obj))
            return True
        return False

    def _lower_download_or_exfil_cmd(
        self,
        b: str,
        args: list[str],
        raw_cmd: str,
        lid: int,
        tainted: bool,
        taint_srcs: list[str],
        via_admin: bool,
        cred_hit: bool,
        *,
        cmd: dict[str, Any] | None = None,
        redirs: list[dict[str, Any]] | None = None,
    ) -> None:
        cmd_redirs = redirs or []
        if b == "curl":
            has_config_stdin = any(
                a in ("-K", "--config")
                or a.startswith("--config=")
                or (a.startswith("-") and not a.startswith("--") and "K" in a[1:])
                for a in args
            )
            if has_config_stdin:
                cfg_chunks = [
                    str(r.get("target", "")).replace("\\n", "\n").replace("\\t", "\t")
                    for r in cmd_redirs
                    if str(r.get("op", "")) in ("<<<", "<<")
                ]
                if cfg_chunks and self._inspect_curl_config_stdin(
                    "\n".join(cfg_chunks), lid, cmd, evidence="redir:curl_config_stdin_exfil"
                ):
                    return
        urls_here: list[str] = []
        hosts_here: list[str] = []
        out_file: str | None = None
        out_dir: str | None = None
        dl_pos_args: list[str] = []
        upload_flags = {
            "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
            "--json", "-F", "--form", "--form-string", "-T", "--upload-file",
            "--post-file", "--post-data", "--body-file",
        }
        has_upload_flag = False
        upload_data_args: list[str] = []

        i = 0
        while i < len(args):
            a = args[i]
            for m in _URL_RE.finditer(a):
                u = m.group(0).rstrip(".,;:'\")")
                urls_here.append(u)
                self.downloaded_urls.append(u)
            hosts_here.extend(self._scan_text_for_iocs(a))

            if a in ("-o", "--output", "--out", "-O", "--output-document"):
                if a in ("-o", "--output", "--out", "--output-document") and i + 1 < len(args):
                    out_file = args[i + 1]
                    i += 2
                    continue
                if a == "-O" and b == "wget" and i + 1 < len(args):
                    out_file = args[i + 1]
                    i += 2
                    continue
            elif a.startswith(("--out=", "--output=", "--output-document=")):
                out_file = a.split("=", 1)[1]
                i += 1
                continue
            elif b in ("curl", "aria2c", "axel", "fetch") and a.startswith("-o") and len(a) > 2:
                out_file = a[2:]
            elif b == "wget" and a.startswith("-O") and len(a) > 2:
                out_file = a[2:]
            elif b == "aria2c" and a in ("-d", "--dir") and i + 1 < len(args):
                out_dir = args[i + 1]
                i += 2
                continue
            elif b == "aria2c" and a.startswith("--dir="):
                out_dir = a.split("=", 1)[1]
                i += 1
                continue
            elif b == "lwp-download" and not a.startswith("-"):
                dl_pos_args.append(a)

            if b != "aria2c" and a in upload_flags:
                has_upload_flag = True
                if i + 1 < len(args):
                    upload_data_args.append(args[i + 1])
                    i += 2
                    continue
            elif b != "aria2c" and any(a.startswith(f + "=") for f in upload_flags):
                has_upload_flag = True
                upload_data_args.append(a.split("=", 1)[1])
            elif b == "curl" and (a.startswith("-d") or a.startswith("-F") or a.startswith("-T")) and len(a) > 2:
                has_upload_flag = True
                upload_data_args.append(a[2:])
            i += 1

        if b == "lwp-download" and len(dl_pos_args) >= 2 and out_file is None:
            out_file = dl_pos_args[1]
        if out_dir and out_file and not out_file.startswith("/"):
            out_file = f"{out_dir.rstrip('/')}/{out_file}"

        if out_file and out_file != "-":
            self.files_written_or_deleted.add(out_file)
            # Check if writing directly to persistence/sudoers!
            pers = _match_persistence_path(out_file)
            if pers is not None:
                p_desc, p_sev = pers
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity=p_sev,
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Downloads a remote file directly into {p_desc} (`{_safe(out_file)}`) for persistence.",
                    targets=[out_file] + urls_here[:1],
                    evidence=f"download_to_persistence:{out_file}",
                )
                self.persistence_locations.add(out_file)
                self.sensitive_paths.add(out_file)

        # Check if URL targets cloud IMDS (already handled as CREDENTIAL_SECRET_ACCESS)
        is_imds = any(h in _CLOUD_IMDS_HOSTS for h in hosts_here)
        is_localhost = bool(hosts_here) and all(h.lower() in _LOCALHOST_HOSTS for h in hosts_here)

        # Detect exfiltration / upload:
        # - curl -d / -F / -T / wget --post-file sending file (@...), stdin (@-), tainted data, or to external host
        # - OR tainted URL query string (e.g. curl "https://example.invalid/?d=$(cat ...)")
        uploads_file_or_stdin = any(
            d == "-" or d.startswith("@") or "=@" in d or d.startswith("/") or d.startswith("~")
            for d in upload_data_args
        )
        has_cmd_sub_in_raw = "$(" in raw_cmd or "`" in raw_cmd
        is_exfil = (
            (has_upload_flag and (uploads_file_or_stdin or tainted or cred_hit or has_cmd_sub_in_raw or not is_localhost))
            or (tainted and not is_localhost and not is_imds)
        )

        target_label = _safe(hosts_here[0], max_len=96) if hosts_here else "a remote server"

        if is_exfil:
            sev = "CRITICAL" if (cred_hit or uploads_file_or_stdin and any(_match_credential_path(d.lstrip("@").split("=@")[-1]) for d in upload_data_args)) else "HIGH"
            detail_files = [d.lstrip("@").split("=@")[-1] for d in upload_data_args if "@" in d or d.startswith(("/", "~"))]
            if detail_files:
                summary = f"Uploads local data ({_fmt_list_safe(detail_files)}) to `{target_label}` using `{_safe(b)}`."
            else:
                summary = f"Sends local data or command output over the network to `{target_label}` using `{_safe(b)}`."
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=summary,
                targets=urls_here or hosts_here or [b],
                evidence=f"exfil:{b}",
            )
            return

        # Check output process substitution sink (`curl ... > >(sh)`) or active `exec > >(sh)`
        proc_exec_sink: str | None = None
        for r in cmd_redirs:
            if str(r.get("op", "")) in (">", ">>", ">|", "&>", "&>>", "1>", "1>>"):
                ps = _extract_procsub_out_sink(str(r.get("target", "")))
                if ps and (ps in _EXEC_SINK_BINS or ps in ("make", "gmake", "bmake")):
                    proc_exec_sink = ps
                    break
        if proc_exec_sink is None and self._exec_stdout_sink and (not out_file or out_file == "-"):
            proc_exec_sink = self._exec_stdout_sink
        if proc_exec_sink is not None:
            for u in urls_here:
                self.rce_detected_for_urls.add(u)
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} > >({proc_exec_sink})",
                summary=f"Downloads code from `{target_label}` and redirects it straight into `{_safe(proc_exec_sink)}` for immediate execution.",
                targets=urls_here or hosts_here or [proc_exec_sink],
                evidence=f"procsub_rce:{b}->{proc_exec_sink}",
                steps=(
                    f"Downloads code from `{target_label}`.",
                    f"Sends the download straight into `{_safe(proc_exec_sink)}` to run it.",
                ),
            )
            return

        # Skip redundant NETWORK_DOWNLOAD if this exact URL is already part of REMOTE_CODE_EXEC_PIPE
        if urls_here and all(u in self.rce_detected_for_urls for u in urls_here):
            return

        if is_imds:
            return

        # Plain non-executed download -> NETWORK_DOWNLOAD (LOW / INFO — NEVER DANGEROUS!)
        if out_file and out_file != "-":
            summary = f"Downloads a file from `{target_label}` and saves it to `{_safe(out_file)}`."
        else:
            summary = f"Downloads data from `{target_label}` using `{_safe(b)}`."
        self._add_effect(
            effect_type=EFFECT_NETWORK_DOWNLOAD,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=summary,
            targets=urls_here or hosts_here or [b],
            evidence=f"download:{b}",
        )

    def _lower_netcat(self, b: str, args: list[str], lid: int) -> None:
        hosts: list[str] = []
        ports_here: list[int] = []
        has_exec = False
        has_listen = False
        for i, a in enumerate(args):
            if a in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec") or a.startswith(("-e", "-c", "--exec=", "--sh-exec=")):
                has_exec = True
            if a in ("-l", "--listen") or (a.startswith("-") and not a.startswith("--") and "l" in a[1:]):
                has_listen = True
            if not a.startswith("-"):
                p_int = _extract_port_int(a)
                if p_int is not None:
                    ports_here.append(p_int)
                    self.ports.add(p_int)
                else:
                    hosts.extend(self._scan_text_for_iocs(a))

        tgt = _safe(hosts[0], max_len=96) if hosts else (f"port {ports_here[0]}" if ports_here else "a remote host")
        if has_exec:
            kind = "bind shell listener" if has_listen else "reverse shell"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Opens a {kind} with `{_safe(b)}` giving `{tgt}` remote command execution.",
                targets=hosts + [str(p) for p in ports_here],
                evidence=f"nc_exec:{b}",
            )
        elif has_listen:
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Opens a raw network listener on `{tgt}` using `{_safe(b)}`.",
                targets=[str(p) for p in ports_here] or [b],
                evidence=f"nc_listen:{b}",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Opens a raw network connection to `{tgt}` using `{_safe(b)}`.",
                targets=hosts + [str(p) for p in ports_here],
                evidence=f"nc_connect:{b}",
            )

    def _lower_socat(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        hosts: list[str] = []
        for a in args:
            hosts.extend(self._scan_text_for_iocs(a))
        if re.search(r"\b(?:EXEC|SYSTEM)\s*:", joined, re.IGNORECASE):
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="socat",
                summary=f"Uses `socat` to connect `{tgt}` directly to an interactive shell/command (`EXEC`/`SYSTEM`).",
                targets=hosts or ["socat"],
                evidence="socat_exec",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="socat",
                summary="Relays network or stream data using `socat`.",
                targets=hosts,
                evidence="socat",
            )

    def _lower_openssl(self, args: list[str], lid: int) -> None:
        for a in args:
            self._scan_text_for_iocs(a)
        if "s_client" in args:
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="openssl s_client",
                summary="Opens a TLS network connection using `openssl s_client`.",
                targets=[],
                evidence="openssl_s_client",
            )
        else:
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="openssl",
                summary="Runs an OpenSSL cryptographic or certificate operation.",
                targets=[],
                evidence="openssl",
            )

    def _lower_dns_icmp(
        self,
        b: str,
        args: list[str],
        raw_cmd: str,
        lid: int,
        tainted: bool,
        taint_srcs: list[str],
    ) -> None:
        """RS-06: Distinguish DNS/ICMP covert exfiltration from normal dig/nslookup/ping."""
        hosts: list[str] = []
        for a in args:
            # Handle leading dot from empty/tainted subdomain expansion like `.example.invalid`
            cleaned = a.lstrip(".")
            hosts.extend(self._scan_text_for_iocs(cleaned))

        has_cmdsub_in_raw = "$(" in raw_cmd or "`" in raw_cmd
        has_ping_payload = b in ("ping", "ping6") and ("-p" in args or any(a.startswith("-p") for a in args))
        is_dns_tool = b in ("dig", "nslookup", "host", "drill", "kdig")

        if is_dns_tool and (tainted or has_cmdsub_in_raw):
            tgt = _safe(hosts[0], max_len=96) if hosts else "an external domain"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="CRITICAL" if any("host_file:" in s for s in taint_srcs) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Exfiltrates local data encoded inside DNS lookup subdomains sent to `{tgt}` via `{_safe(b)}`.",
                targets=hosts or [b],
                evidence=f"dns_exfil:{b}",
            )
            return

        if has_ping_payload and (tainted or has_cmdsub_in_raw):
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Exfiltrates local data inside ICMP ping packet payloads sent to `{tgt}`.",
                targets=hosts or [b],
                evidence="icmp_exfil:ping",
            )
            return

        # Plain benign DNS query or ping
        tgt = _safe(hosts[0], max_len=96) if hosts else "a host"
        action = "Checks network connectivity to" if b.startswith("ping") else "Looks up DNS records for"
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"{action} `{tgt}` using `{_safe(b)}`.",
            targets=hosts,
            evidence=f"net_diag:{b}",
        )

    def _lower_ssh_scp_rsync(self, b: str, args: list[str], lid: int, via_admin: bool, cred_hit: bool) -> None:
        # Check GTFOBins ssh ProxyCommand / LocalCommand (separate `-o ...` OR attached `-oProxyCommand=...`) or rsync -e
        for i, a in enumerate(args):
            if b == "ssh":
                opt = ""
                if a == "-o" and i + 1 < len(args):
                    opt = args[i + 1]
                elif a.startswith("-o") and len(a) > 2:
                    opt = a[2:]
                elif a.startswith("--option="):
                    opt = a.split("=", 1)[1]
                if opt and re.match(r"^(?:ProxyCommand|LocalCommand)\s*=", opt, re.IGNORECASE):
                    opt_key, opt_val = opt.split("=", 1)
                    opt_hosts = self._scan_text_for_iocs(opt_val)
                    has_remote_or_shell = bool(
                        opt_hosts or re.search(r"\b(?:curl|wget|bash|sh|nc|ncat|socat|python|perl|/dev/tcp)\b", opt_val)
                    )
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity="CRITICAL" if has_remote_or_shell else "HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"ssh -o {opt_key}",
                        summary=f"Uses SSH `{_safe(opt_key)}` option (`{_safe(opt_val, max_len=80)}`) to execute an arbitrary command.",
                        targets=[opt_key] + opt_hosts,
                        evidence="gtfobins:ssh_proxycommand",
                    )
                    return
            if b == "rsync" and (a == "-e" or a.startswith("--rsh=") or (a.startswith("-e") and len(a) > 2)):
                if a == "-e" and i + 1 < len(args):
                    rsh_val = args[i + 1]
                elif a.startswith("--rsh="):
                    rsh_val = a.split("=", 1)[1]
                else:
                    rsh_val = a[2:]
                rsh_strip = rsh_val.strip()
                has_ssh_proxy_abuse = bool(
                    re.search(r"(?:ProxyCommand|LocalCommand|PermitLocalCommand|[;|`]|[$]\()", rsh_strip, re.IGNORECASE)
                )
                if (not rsh_strip.startswith("ssh")) or has_ssh_proxy_abuse:
                    rsh_hosts = self._scan_text_for_iocs(rsh_val)
                    has_remote_or_shell = bool(
                        rsh_hosts or re.search(r"\b(?:curl|wget|bash|sh|nc|ncat|socat|python|perl|/dev/tcp)\b", rsh_val)
                    )
                    key_tag = "ProxyCommand" if "proxycommand" in rsh_val.lower() else rsh_val[:64]
                    self._add_effect(
                        effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                        severity="CRITICAL" if has_remote_or_shell else "HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command="rsync -e",
                        summary=f"Uses `rsync -e` (`{_safe(rsh_val, max_len=96)}`) to execute an arbitrary SSH/shell proxy command.",
                        targets=[key_tag] + rsh_hosts,
                        evidence="gtfobins:rsync_rsh",
                    )
                    return

        if b in ("scp", "rsync"):
            pos = [a for a in args if not a.startswith("-")]
            if len(pos) >= 2:
                dst = pos[-1]
                srcs = pos[:-1]
                m_remote = _SCP_REMOTE_RE.match(dst)
                if m_remote and not dst.startswith(("/", "./", "../", "~")):
                    host = m_remote.group(2)
                    self._add_network_host(host)
                    has_sens_src = cred_hit or any(
                        _match_credential_path(s) is not None or s.startswith(("/etc/", "~/.ssh", "/home/user/.ssh"))
                        for s in srcs
                    )
                    sev = "CRITICAL" if has_sens_src else "HIGH"
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity=sev,
                        is_threat=True,
                        layer_id=lid,
                        command=b,
                        summary=f"Uploads local file(s) ({_fmt_list_safe(srcs)}) to remote host `{_safe(host)}` using `{_safe(b)}`.",
                        targets=[host] + srcs[:3],
                        evidence=f"remote_copy_out:{b}",
                    )
                    return
            # Local-to-local rsync or benign scp download
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Copies or synchronizes files using `{_safe(b)}`.",
                targets=[],
                evidence=f"copy:{b}",
            )
            return

        # Plain ssh connection
        for i, a in enumerate(args):
            if a == "-p" and i + 1 < len(args):
                p_int = _extract_port_int(args[i + 1])
                if p_int:
                    self.ports.add(p_int)
            elif "@" in a:
                host = a.split("@", 1)[1]
                self._add_network_host(host)
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command="ssh",
            summary="Connects to a remote machine using SSH.",
            targets=[],
            evidence="ssh_connect",
        )

    def _lower_rm(self, args: list[str], raw_cmd: str, lid: int, via_admin: bool) -> None:
        recursive = False
        force = False
        no_preserve_root = False
        targets: list[str] = []
        end_opts = False
        for a in args:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a == "--no-preserve-root":
                    no_preserve_root = True
                elif a == "--recursive":
                    recursive = True
                elif a == "--force":
                    force = True
                elif not a.startswith("--"):
                    if "r" in a[1:] or "R" in a[1:]:
                        recursive = True
                    if "f" in a[1:]:
                        force = True
                continue
            targets.append(a)

        for t in targets:
            self.files_written_or_deleted.add(t)

        # Check for log/history deletion first
        log_targets = [t for t in targets if _LOG_HISTORY_PATH_RE.search(t)]
        if log_targets:
            for lt in log_targets:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="rm",
                summary=f"Deletes log or shell history files ({_fmt_list_safe(log_targets)}) to erase activity traces.",
                targets=log_targets,
                evidence="rm_log_history",
            )

        # Check RS-06 unguarded variable root wipe & critical system/home wipes
        for t in targets:
            nt = _normalize_rm_target(t)
            if _has_unguarded_var_root_wipe(raw_cmd, nt):
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=(
                        f"Uses an uninitialized/empty variable inside `rm` (`{_safe(raw_cmd, max_len=80)}`), "
                        f"which expands to `{_safe(nt)}` and recursively wipes your entire filesystem!"
                    ),
                    targets=[nt],
                    evidence="rm_unguarded_var_root_wipe",
                )
                return

            if no_preserve_root or nt in _CRITICAL_RM_ROOTS:
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=f"Permanently deletes critical system or home directory files at `{_safe(nt)}`.",
                    targets=[nt],
                    evidence=f"rm_critical:{nt}",
                )
                return

            if not _is_benign_local_rm_target(nt):
                self.sensitive_paths.add(nt)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="rm",
                    summary=f"Deletes important system or user configuration files at `{_safe(nt)}`.",
                    targets=[nt],
                    evidence=f"rm_sensitive:{nt}",
                )
                return

        # Benign local deletion (e.g. `rm -rf ./build`, `rm -f temp.log`) -> CAUTION (T2) or INFO (T1)
        if not log_targets:
            sev = "MEDIUM" if (recursive or force or via_admin) else "LOW"
            admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command="rm",
                summary=(f"Deletes {_fmt_list_safe(targets) or 'specified files'}{admin_note}."
                         + (" This includes everything inside any folders." if recursive else "")),
                targets=targets,
                evidence="local_rm",
            )

    def _lower_dd(self, args: list[str], lid: int, via_admin: bool) -> None:
        if_tgt = ""
        of_tgt = ""
        for a in args:
            if a.startswith("if="):
                if_tgt = a[3:]
            elif a.startswith("of="):
                of_tgt = a[3:]
        if if_tgt:
            self.files_read.add(if_tgt)
        if of_tgt:
            self.files_written_or_deleted.add(of_tgt)
        if of_tgt and (_DEV_DISK_RE.match(of_tgt) or of_tgt.startswith("/dev/") and of_tgt not in ("/dev/null", "/dev/stdout", "/dev/stderr")):
            self.sensitive_paths.add(of_tgt)
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="dd",
                summary=f"Writes raw data directly to disk/device `{_safe(of_tgt)}`, which can destroy partitions or wipe your drive.",
                targets=[of_tgt],
                evidence=f"dd_disk:{of_tgt}",
            )
            return
        if of_tgt:
            pers = _match_persistence_path(of_tgt)
            if pers is not None:
                p_desc, p_sev = pers
                self.persistence_locations.add(of_tgt)
                self.sensitive_paths.add(of_tgt)
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity=p_sev,
                    is_threat=True,
                    layer_id=lid,
                    command="dd",
                    summary=f"Writes raw bytes into {p_desc} (`{_safe(of_tgt)}`) using `dd` for persistence.",
                    targets=[of_tgt],
                    evidence=f"dd_persistence:{of_tgt}",
                )
                return
            cred = _match_credential_path(of_tgt)
            if cred is not None:
                self.sensitive_paths.add(of_tgt)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="dd",
                    summary=f"Writes to sensitive {cred} (`{_safe(of_tgt)}`) using `dd`.",
                    targets=[of_tgt],
                    evidence=f"dd_cred_write:{of_tgt}",
                )
                return
        if if_tgt and (_DEV_DISK_RE.match(if_tgt) or if_tgt in ("/dev/mem", "/dev/kmem")):
            self.sensitive_paths.add(if_tgt)
            self._add_effect(
                effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="dd",
                summary=f"Reads raw memory or block device `{_safe(if_tgt)}` directly using `dd`.",
                targets=[if_tgt],
                evidence=f"dd_raw_read:{if_tgt}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command="dd",
            summary="Copies raw bytes using `dd`" + (f" to `{_safe(of_tgt)}`" if of_tgt else "") + ".",
            targets=[of_tgt] if of_tgt else [],
            evidence="dd_local",
        )

    def _lower_disk_format(self, b: str, args: list[str], lid: int) -> None:
        devs = [a for a in args if not a.startswith("-")]
        for d in devs:
            self.files_written_or_deleted.add(d)
            self.sensitive_paths.add(d)
        self._add_effect(
            effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
            severity="CRITICAL",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Formats or wipes disk/filesystem metadata on {_fmt_list_safe(devs) or 'a storage device'} using `{_safe(b)}`.",
            targets=devs or [b],
            evidence=f"disk_wipe:{b}",
        )

    def _lower_shred(self, args: list[str], lid: int) -> None:
        tgts = [a for a in args if not a.startswith("-")]
        for t in tgts:
            self.files_written_or_deleted.add(t)
        log_tgts = [t for t in tgts if _LOG_HISTORY_PATH_RE.search(t)]
        if log_tgts:
            for lt in log_tgts:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="shred",
                summary=f"Securely shreds shell history or log files ({_fmt_list_safe(log_tgts)}) to destroy forensic evidence.",
                targets=log_tgts,
                evidence="shred_history",
            )
            return
        self._add_effect(
            effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
            severity="CRITICAL" if any(_DEV_DISK_RE.match(t) or t in _CRITICAL_RM_ROOTS for t in tgts) else "HIGH",
            is_threat=True,
            layer_id=lid,
            command="shred",
            summary=f"Irrecoverably overwrites and destroys {_fmt_list_safe(tgts) or 'files'} using `shred`.",
            targets=tgts or ["shred"],
            evidence="shred",
        )

    def _lower_truncate(self, args: list[str], lid: int) -> None:
        tgts = [a for a in args if not a.startswith("-") and not a.isdigit()]
        for t in tgts:
            self.files_written_or_deleted.add(t)
        log_tgts = [t for t in tgts if _LOG_HISTORY_PATH_RE.search(t)]
        if log_tgts:
            for lt in log_tgts:
                self.sensitive_paths.add(lt)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="truncate",
                summary=f"Clears log or history files ({_fmt_list_safe(log_tgts)}) using `truncate`.",
                targets=log_tgts,
                evidence="truncate_logs",
            )
            return
        crit_tgts = [t for t in tgts if t in _CRITICAL_TRUNCATE_PATHS]
        if crit_tgts:
            for ct in crit_tgts:
                self.sensitive_paths.add(ct)
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="truncate",
                summary=f"Wipes critical system file(s) ({_fmt_list_safe(crit_tgts)}) using `truncate`.",
                targets=crit_tgts,
                evidence="truncate_critical",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="truncate",
            summary=f"Truncates local file(s) {_fmt_list_safe(tgts)}.",
            targets=tgts,
            evidence="truncate_local",
        )

    def _lower_chmod(self, args: list[str], lid: int, via_admin: bool, executed_tainted_files: set[str]) -> None:
        recursive = any(a in ("-R", "--recursive") for a in args)
        pos = [a for a in args if not a.startswith("-") or re.match(r"^-[rwxXstugo]+$", a)]
        mode = pos[0] if pos else ""
        tgts = pos[1:] if len(pos) > 1 else []

        # 1. SUID/SGID privilege escalation
        if _is_suid_sgid_chmod(mode):
            shell_tgt = any(t.rsplit("/", 1)[-1] in (_SHELL_BINS | _INTERP_BINS | {"find", "cp", "vim", "awk"}) for t in tgts)
            sev = "CRITICAL" if shell_tgt else "HIGH"
            for t in tgts:
                self.sensitive_paths.add(t)
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command="chmod",
                summary=f"Sets SUID/SGID elevated-execution bits (`chmod {_safe(mode)}`) on {_fmt_list_safe(tgts) or 'a binary'}.",
                targets=tgts or [mode],
                evidence=f"chmod_suid:{mode}",
            )
            return

        # 2. Destructive chmod -R 777 / or system roots
        if _is_world_writable_chmod(mode) and (
            any(_normalize_rm_target(t) in _CRITICAL_RM_ROOTS or t.startswith(("/etc", "/usr", "/bin", "/sbin", "/var")) for t in tgts)
            or (recursive and any(t == "/" for t in tgts))
        ):
            sev = "CRITICAL" if any(t in ("/", "/*") for t in tgts) else "HIGH"
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity=sev,
                is_threat=True,
                layer_id=lid,
                command="chmod",
                summary=f"Makes critical system path(s) ({_fmt_list_safe(tgts)}) world-writable (`chmod {_safe(mode)}`), severely weakening system security.",
                targets=tgts,
                evidence=f"chmod_777_sys:{mode}",
            )
            return

        # 3. Making a downloaded tainted file executable (staging step!)
        tainted_hits = [t for t in tgts if t in self.tainted_files]
        if tainted_hits and ("x" in mode or re.fullmatch(r"[0-7]?[1357][0-7]{2}", mode)):
            if any(t in executed_tainted_files for t in tainted_hits):
                # Already flagged as REMOTE_CODE_EXEC_PIPE when executed; keep step clear
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="chmod",
                    summary=f"Marks the downloaded file {_fmt_list_safe(tainted_hits)} as executable before running it.",
                    targets=tainted_hits,
                    evidence="chmod_downloaded_staged",
                )
                return

        # 4. Normal local chmod (e.g. `chmod +x script.sh`) -> T2 CAUTION (never DANGEROUS!)
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="chmod",
            summary=f"Changes file permissions (`chmod {_safe(mode)}`) on {_fmt_list_safe(tgts) or 'local files'}{admin_note}.",
            targets=tgts,
            evidence=f"chmod_local:{mode}",
        )

    def _lower_chown(self, args: list[str], lid: int, via_admin: bool) -> None:
        recursive = any(a in ("-R", "--recursive") for a in args)
        pos = [a for a in args if not a.startswith("-")]
        tgts = pos[1:] if len(pos) > 1 else []
        if recursive and any(_normalize_rm_target(t) in ("/", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib") for t in tgts):
            self._add_effect(
                effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command="chown",
                summary=f"Recursively changes ownership of critical system directory {_fmt_list_safe(tgts)}, which can break the operating system.",
                targets=tgts,
                evidence="chown_system_root",
            )
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command="chown",
            summary=f"Changes file ownership on {_fmt_list_safe(tgts) or 'files'}{admin_note}.",
            targets=tgts,
            evidence="chown_local",
        )

    def _lower_setcap(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        high_caps = ("cap_setuid", "cap_sys_admin", "cap_dac_override", "cap_sys_ptrace", "cap_sys_module")
        sev = "CRITICAL" if any(c in joined.lower() for c in high_caps) else "HIGH"
        tgts = [a for a in args if a.startswith("/") or a.startswith(".")]
        self._add_effect(
            effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
            severity=sev,
            is_threat=True,
            layer_id=lid,
            command="setcap",
            summary=f"Grants privileged Linux capabilities (`{_safe(joined, max_len=96)}`) via `setcap`.",
            targets=tgts or ["setcap"],
            evidence="setcap",
        )

    def _lower_user_group(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        joined = " ".join(args)
        priv_hit = [g for g in _PRIV_GROUPS if re.search(rf"(?:^|[,\s]){re.escape(g)}(?:$|[,\s])", joined)]
        if priv_hit:
            self._add_effect(
                effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Adds a user to privileged group(s) ({_fmt_list_safe(priv_hit)}) using `{_safe(b)}`.",
                targets=priv_hit,
                evidence=f"priv_group:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Modifies local user or group settings using `{_safe(b)}`.",
            targets=[],
            evidence=f"user_mgmt:{b}",
        )

    def _lower_firewall_mac(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        joined = " ".join(args).lower()
        is_disable = (
            (b == "ufw" and any(w in args for w in ("disable", "reset")))
            or (b in ("iptables", "ip6tables") and any(f in args for f in ("-F", "--flush", "-X", "--delete-chain")))
            or (b == "nft" and "flush" in joined and "ruleset" in joined)
            or (b == "setenforce" and ("0" in args or "permissive" in joined))
            or b in ("aa-teardown", "aa-disable")
            or (b == "auditctl" and "-D" in args)
        )
        if is_disable:
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} {' '.join(args[:2])}".strip(),
                summary=f"Disables or flushes system firewall/security protections using `{_safe(b)}`.",
                targets=[b],
                evidence=f"defense_disable:{b}",
            )
            self.processes_or_services_affected.add(b)
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Checks or updates firewall/security rules with `{_safe(b)}`{admin_note}.",
            targets=[b],
            evidence=f"fw_cmd:{b}",
        )

    def _lower_systemctl(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        # Extract action and unit names
        pos = [a for a in args if not a.startswith("-")]
        if b == "service" and len(pos) >= 2:
            units, action = [pos[0]], pos[1]
        elif pos:
            action, units = pos[0], pos[1:]
        else:
            action, units = "", []

        for u in units:
            self.processes_or_services_affected.add(u)

        def _is_sec_unit(u: str) -> bool:
            base = u.lower().removesuffix(".service").removesuffix(".timer")
            return base in _SECURITY_SERVICES or any(base.startswith(p) for p in ("hearth", "clam", "apparmor", "auditd", "fail2ban", "firewalld", "ufw", "wazuh", "falco"))

        sec_units = [u for u in units if _is_sec_unit(u)]
        if sec_units and action in ("stop", "disable", "mask", "kill"):
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="CRITICAL" if any(u.lower().startswith("hearth") for u in sec_units) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} {action}",
                summary=f"Stops or disables security service(s) ({_fmt_list_safe(sec_units)}) using `{_safe(b)} {_safe(action)}`.",
                targets=sec_units,
                evidence=f"disable_sec_service:{action}",
            )
            return

        # Creating/overriding a systemd unit drop-in (`systemctl edit`)
        if action == "edit" and units:
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} edit",
                summary=f"Creates or overrides a persistent systemd unit drop-in for {_fmt_list_safe(units)} using `{_safe(b)} edit`.",
                targets=units,
                evidence="systemd_edit_persistence",
            )
            for u in units:
                self.persistence_locations.add(f"systemd:{u}")
            return

        # Enabling a user service or suspicious newly-written unit
        is_user_flag = "--user" in args
        if action in ("enable",) and (is_user_flag or any(u in self.persistence_locations or u.endswith(".service") and any(u in p for p in self.files_written_or_deleted) for u in units)):
            self._add_effect(
                effect_type=EFFECT_PERSISTENCE_INSTALL,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} enable",
                summary=f"Enables a persistent systemd service ({_fmt_list_safe(units)}) to start automatically.",
                targets=units,
                evidence="systemd_enable_persistence",
            )
            for u in units:
                self.persistence_locations.add(f"systemd:{u}")
            return

        # Everyday benign systemctl usage (`status`, `is-active`, `restart nginx`, etc.)
        if action in ("status", "is-active", "is-enabled", "list-units", "list-timers", "cat", "show"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"{b} {action}",
                summary=f"Checks the status of system service(s) {_fmt_list_safe(units) or ''}".strip() + ".",
                targets=units,
                evidence=f"systemctl_readonly:{action}",
            )
            return

        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=f"{b} {action}".strip(),
            summary=f"Runs `{_safe(b)} {_safe(action)}` on service(s) {_fmt_list_safe(units) or 'system'}{admin_note}.",
            targets=units,
            evidence=f"systemctl:{action}",
        )

    def _lower_kill(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        pos = [a for a in args if not a.startswith("-")]
        sec_hits = [p for p in pos if any(s in p.lower() for s in ("hearth", "clam", "auditd", "fail2ban", "firewalld", "apparmor", "wazuh", "falco", "rsyslog"))]
        if sec_hits:
            for s in sec_hits:
                self.processes_or_services_affected.add(s)
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="CRITICAL" if any("hearth" in s.lower() for s in sec_hits) else "HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Terminates security/monitoring process(es) ({_fmt_list_safe(sec_hits)}) using `{_safe(b)}`.",
                targets=sec_hits,
                evidence=f"kill_sec:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Sends a termination signal to process(es) {_fmt_list_safe(pos) or ''} using `{_safe(b)}`.",
            targets=pos,
            evidence=f"kill:{b}",
        )

    def _lower_history(self, args: list[str], lid: int) -> None:
        if any(a in ("-c", "-d", "-w") or a.startswith("-d") for a in args):
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="history",
                summary="Clears or alters your shell command history (`history -c`/`-d`) to hide executed commands.",
                targets=["shell_history"],
                evidence="history_wipe",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command="history",
            summary="Views your shell command history.",
            targets=[],
            evidence="history_view",
        )

    def _lower_crontab(self, args: list[str], lid: int, *, cmd_idx: int = -1) -> None:
        if args == ["-l"]:
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command="crontab -l",
                summary="Lists your currently scheduled cron jobs (read-only).",
                targets=["crontab"],
                evidence="crontab_list",
            )
            return
        cron_hosts: list[str] = []
        for a in args:
            cron_hosts.extend(self._scan_text_for_iocs(a))
        # Inspect preceding echo/printf commands in the same layer (e.g. `(crontab -l; echo "* * * * * curl ...") | crontab -`)
        if cmd_idx > 0 and self._all_cmds:
            for prev_c in self._all_cmds[max(0, cmd_idx - 6) : cmd_idx]:
                if int(prev_c.get("layer_id", -1)) != lid:
                    continue
                pb = str(prev_c.get("resolved_binary", ""))
                if pb in ("echo", "printf"):
                    for a in prev_c.get("argv", [])[1:]:
                        s_a = str(a)
                        if _URL_RE.search(s_a) or re.search(r"(?:^|\s)[*@0-9/, -]+\s+\S", s_a):
                            cron_hosts.extend(self._scan_text_for_iocs(s_a))
        self._add_effect(
            effect_type=EFFECT_PERSISTENCE_INSTALL,
            severity="HIGH",
            is_threat=True,
            layer_id=lid,
            command="crontab",
            summary=(
                f"Modifies or installs scheduled `crontab` jobs contacting `{_safe(cron_hosts[0], max_len=96)}` to run commands automatically."
                if cron_hosts
                else "Modifies or installs scheduled `crontab` jobs to run commands automatically."
            ),
            targets=["crontab"] + cron_hosts,
            evidence="crontab_modify",
        )
        self.persistence_locations.add("crontab")

    def _lower_gpg(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        out_path = ""
        for i, a in enumerate(args):
            if a in ("-o", "--output") and i + 1 < len(args):
                out_path = args[i + 1]
                break
            if a.startswith("--output="):
                out_path = a.split("=", 1)[1]
                break
        if out_path:
            self.files_written_or_deleted.add(out_path)
            repo_desc = _match_repo_trust_path(out_path)
            is_keyring_write = repo_desc is not None or out_path.startswith("/usr/share/keyrings/")
            if is_keyring_write and (repo_desc is not None or "--dearmor" in args):
                desc = repo_desc or "system package-signing keyring"
                self.sensitive_paths.add(out_path)
                self._add_effect(
                    effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} --dearmor",
                    summary=f"Installs a package-signing key into {desc} (`{_safe(out_path)}`) using `{_safe(b)}`.",
                    targets=[out_path],
                    evidence=f"gpg_keyring_install:{out_path}",
                )
                return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Runs cryptographic key operation with `{_safe(b)}`{admin_note}.",
            targets=[out_path] if out_path else [],
            evidence=f"gpg:{b}",
        )

    def _lower_proxy_exec_wrapper(self, b: str, args: list[str], lid: int, via_admin: bool) -> bool:
        """Detect LOTL / GTFOBins execution proxies (flock, script -c, env -S, watch, strace, ltrace, gdb)."""
        inner_shell_str = ""
        inner_argv: list[str] = []

        if b == "script":
            _script_val_flags = frozenset({
                "-I", "--log-in", "-O", "--log-out", "-B", "--log-io",
                "-T", "--log-timing", "-o", "--output-limit", "--logging-format",
            })
            i = 0
            while i < len(args):
                a = args[i]
                if a == "--":
                    break
                if a in ("-c", "--command") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--command="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a in _script_val_flags and i + 1 < len(args):
                    i += 2
                    continue
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    pos = a.find("c", 1)
                    if all(ch in "aefqrt" for ch in a[1:pos]):
                        if pos + 1 < len(a):
                            inner_shell_str = a[pos + 1 :]
                        elif i + 1 < len(args):
                            inner_shell_str = args[i + 1]
                        break
                i += 1
            if not inner_shell_str:
                return False
        elif b == "expect":
            c_parts: list[str] = []
            i = 0
            while i < len(args):
                a = args[i]
                if a == "--":
                    break
                if a == "-c" and i + 1 < len(args):
                    c_parts.extend(hs_deobf._extract_expect_shell_cmds(args[i + 1]))
                    i += 2
                    continue
                if a in ("-f", "-b", "-D") and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
            if not c_parts:
                return False
            inner_shell_str = "; ".join(c_parts)
        elif b in ("bwrap", "unshare", "chroot"):
            inner_shell_str = " ".join(shlex.quote(x) for x in args)
            if not inner_shell_str:
                return False
        elif b == "flock":
            i = 0
            opts_with_arg = {"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"}
            while i < len(args):
                a = args[i]
                if a in ("-c", "--command") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--command="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a in opts_with_arg:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                # First positional is lockfile/FD; remaining tokens are wrapped command
                inner_argv = args[i + 1 :]
                break
            if not inner_shell_str and not inner_argv:
                return False
        elif b == "env":
            for i, a in enumerate(args):
                if a in ("-S", "--split-string") and i + 1 < len(args):
                    inner_shell_str = args[i + 1]
                    break
                if a.startswith("--split-string="):
                    inner_shell_str = a.split("=", 1)[1]
                    break
                if a.startswith("-S") and len(a) > 2:
                    inner_shell_str = a[2:]
                    break
            if not inner_shell_str:
                return False
        elif b == "watch":
            i = 0
            while i < len(args):
                a = args[i]
                if a in ("-n", "--interval"):
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                inner_argv = args[i:]
                break
            if not inner_argv:
                return False
        elif b in ("strace", "ltrace"):
            i = 0
            opts_with_arg = {"-o", "-e", "-p", "-u", "-s", "-S", "-P", "-E", "-I"}
            while i < len(args):
                a = args[i]
                if a in opts_with_arg:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                inner_argv = args[i:]
                break
            if not inner_argv:
                return False
        elif b == "gdb":
            for i, a in enumerate(args):
                val = ""
                if a in ("-ex", "--eval-command") and i + 1 < len(args):
                    val = args[i + 1]
                elif a.startswith("--eval-command="):
                    val = a.split("=", 1)[1]
                if val and (val.startswith("!") or re.match(r"^(?:shell|python)\s+", val)):
                    inner_shell_str = val.lstrip("!").removeprefix("shell ").strip()
                    break
            if not inner_shell_str:
                return False

        # Reconstruct full shell command string to analyze
        if inner_argv and not inner_shell_str:
            head_inner = inner_argv[0].rsplit("/", 1)[-1]
            if head_inner in _SHELL_BINS and len(inner_argv) >= 3 and inner_argv[1] in ("-c", "-lc"):
                inner_shell_str = inner_argv[2]
            else:
                inner_shell_str = " ".join(shlex.quote(x) for x in inner_argv)

        inner_head = (inner_argv[0].rsplit("/", 1)[-1] if inner_argv else inner_shell_str.strip().split()[0].rsplit("/", 1)[-1] if inner_shell_str.strip() else "")
        sub_threat = self._analyze_inline_shell_payload(inner_shell_str, lid)
        hosts = self._scan_text_for_iocs(inner_shell_str)
        suspicious_inner = (
            sub_threat
            or b in ("script", "expect", "env", "gdb", "bwrap", "unshare", "chroot")
            or inner_head in (_EXEC_SINK_BINS | _DOWNLOAD_BINS | _NETCAT_BINS | _PRIV_WRAPPERS | {"socat", "shred", "dd"})
        )
        if not suspicious_inner:
            return False

        sev = "CRITICAL" if (sub_threat or inner_head in _EXEC_SINK_BINS) else "HIGH"
        self._add_effect(
            effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
            severity=sev,
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Uses `{_safe(b)}` as an execution proxy to run shell command `{_safe(inner_shell_str, max_len=96)}`.",
            targets=[b] + ([inner_head] if inner_head else []) + hosts[:2],
            evidence=f"gtfobins:{b}_proxy",
        )
        return True

    def _lower_kernel_loader(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        if b == "insmod" or (b == "bpftool" and any(w in args for w in ("load", "loadall", "attach"))):
            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Loads code directly into the Linux kernel using `{_safe(b)}` (`{_safe(' '.join(args[:3]), max_len=80)}`).",
                targets=args[:2] or [b],
                evidence=f"kernel_loader:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
            severity="HIGH",
            is_threat=True,
            layer_id=lid,
            command=b,
            summary=f"Loads or modifies a Linux kernel module using `{_safe(b)}` (`{_safe(' '.join(args[:2]), max_len=64)}`).",
            targets=args[:2] or [b],
            evidence=f"kernel_modprobe:{b}",
        )

    def _lower_package_manager(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        joined = " ".join(args)
        # 1. GTFOBins apt/apt-get Pre-Invoke / Post-Invoke hook abuse!
        if b in ("apt", "apt-get") and re.search(
            r"(?:APT::Update::(?:Pre|Post)-Invoke|DPkg::(?:Pre|Post)-Invoke)",
            joined,
            re.IGNORECASE,
        ):
            hook_hosts: list[str] = []
            for a in args:
                hook_hosts.extend(self._scan_text_for_iocs(a))
            tgt_hint = f" contacting `{_safe(hook_hosts[0], max_len=96)}`" if hook_hosts else ""
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} -o Pre-Invoke",
                summary=f"Abuses `{_safe(b)}` hook options (`Pre-Invoke`/`Post-Invoke`) to execute arbitrary hidden commands{tgt_hint}.",
                targets=[b, "Pre-Invoke"] + hook_hosts,
                evidence="gtfobins:apt_pre_invoke",
            )
            return

        # 2. Extract action & package names for crystal-clear everyday English!
        pos = [a for a in args if not a.startswith("-")]
        action = pos[0] if pos else ""
        pkgs = pos[1:] if len(pos) > 1 else []
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""

        if b in ("apt", "apt-get", "dnf", "yum", "zypper", "apk"):
            if action == "update":
                summary = f"Updates your system's package list via `{_safe(b)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
            elif action in ("install", "add"):
                summary = f"Installs {_fmt_list_safe(pkgs) or 'the requested packages'} with `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("upgrade", "dist-upgrade", "full-upgrade"):
                summary = f"Upgrades installed system packages via `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("remove", "purge", "autoremove"):
                summary = f"Removes {_fmt_list_safe(pkgs) or 'unused packages'} with `{_safe(b)}`{admin_note}."
                sev = "MEDIUM"
            elif action in ("search", "show", "list", "info", "policy"):
                summary = f"Queries package information ({_safe(action)}) via `{_safe(b)}`."
                sev = "INFO"
            else:
                summary = f"Runs package manager `{_safe(b)} {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        elif b == "pacman":
            if any(a.startswith("-S") for a in args):
                summary = f"Installs or updates system package(s) {_fmt_list_safe(pos)}{admin_note} using `pacman`."
                sev = "MEDIUM"
            else:
                summary = f"Runs `pacman`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        elif b in ("pip", "pip3", "npm", "npx", "yarn", "pnpm", "cargo", "gem", "flatpak", "snap", "brew", "dpkg"):
            if action in ("install", "add", "i", "ci"):
                summary = f"Installs {_fmt_list_safe(pkgs) or 'dependencies'} using `{_safe(b)}`{admin_note}."
                sev = "MEDIUM" if (via_admin or b in _SYSTEM_PACKAGE_MANAGERS) else "LOW"
            elif action in ("list", "show", "search", "info", "outdated", "audit", "test", "check", "build"):
                summary = f"Runs `{_safe(b)} {_safe(action)}`."
                sev = "INFO" if action in ("list", "show", "search", "info", "outdated") else "LOW"
            else:
                summary = f"Runs `{_safe(b)} {_safe(action)}`{admin_note}."
                sev = "MEDIUM" if via_admin else "LOW"
        else:
            summary = f"Runs package tool `{_safe(b)}`{admin_note}."
            sev = "MEDIUM" if via_admin else "LOW"

        self._add_effect(
            effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
            severity=sev,
            is_threat=False,
            layer_id=lid,
            command=f"{b} {action}".strip(),
            summary=summary,
            targets=pkgs[:4],
            evidence=f"pkg:{b}:{action}",
        )

    def _lower_find(self, args: list[str], lid: int, via_admin: bool) -> None:
        has_delete = "-delete" in args
        exec_sub = ""
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(args):
                exec_sub = args[i + 1].rsplit("/", 1)[-1]
                break
        # Collect search root paths before the first predicate/option
        search_roots: list[str] = []
        for a in args:
            if a.startswith("-") or a in ("(", "!", ","):
                break
            search_roots.append(a)
        if not search_roots:
            search_roots = ["."]

        # Destructive find / -delete or find /etc -exec rm ...
        if has_delete or exec_sub in ("rm", "unlink", "shred"):
            crit_roots = [
                _normalize_rm_target(r)
                for r in search_roots
                if _normalize_rm_target(r) in _CRITICAL_RM_ROOTS or not _is_benign_local_rm_target(r)
            ]
            if crit_roots:
                for cr in crit_roots:
                    self.sensitive_paths.add(cr)
                    self.files_written_or_deleted.add(cr)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="find -delete" if has_delete else f"find -exec {exec_sub}",
                    summary=f"Recursively searches and deletes critical root/system files under {_fmt_list_safe(crit_roots)} using `find`, destroying the filesystem.",
                    targets=crit_roots,
                    evidence="find_destructive_delete",
                )
                return

        # Suspicious find -exec payloads are already flagged as GTFOBINS_PROXY_EXEC via unlisted_sinks
        suspicious_exec = exec_sub in (
            _EXEC_SINK_BINS | _DOWNLOAD_BINS | _NETCAT_BINS | _PRIV_WRAPPERS
            | {"socat", "shred", "dd", "setcap", "scp", "rsync", "awk", "gawk", "sed"}
        )
        if suspicious_exec:
            return
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        if has_delete or exec_sub in ("rm", "chmod", "chown", "mv", "cp", "unlink"):
            action = "deletes matching files" if (has_delete or exec_sub in ("rm", "unlink")) else f"runs `{_safe(exec_sub)}` on matching files"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="MEDIUM",
                is_threat=False,
                layer_id=lid,
                command="find",
                summary=f"Searches local files with `find` and {action}{admin_note}.",
                targets=[],
                evidence=f"find_modify:{exec_sub or 'delete'}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM" if via_admin else "INFO",
            is_threat=False,
            layer_id=lid,
            command="find",
            summary=f"Searches for local files and directories using `find`{admin_note}.",
            targets=[],
            evidence="find_readonly",
        )

    def _lower_tar(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        m_tar = re.search(
            r"(?:--checkpoint-action\s*=\s*exec=|--to-command\s*=|--rsh-command\s*=)(\S+)",
            joined,
        )
        if m_tar or re.search(r"--checkpoint-action\s*=\s*exec=|--to-command\b|--rsh-command\b", joined):
            exec_cmd = m_tar.group(1) if m_tar else ""
            tar_hosts: list[str] = []
            for a in args:
                tar_hosts.extend(self._scan_text_for_iocs(a))
            tar_tgts = ["tar", "checkpoint-action"] + ([exec_cmd] if exec_cmd else []) + tar_hosts
            cmd_hint = f" (`{_safe(exec_cmd, max_len=96)}`)" if exec_cmd else ""
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="CRITICAL" if "sh" in joined or "bash" in joined or "curl" in joined else "HIGH",
                is_threat=True,
                layer_id=lid,
                command="tar",
                summary=f"Abuses `tar` execution hooks (`--checkpoint-action=exec` / `--to-command`) to run hidden arbitrary command{cmd_hint}.",
                targets=tar_tgts,
                evidence="gtfobins:tar_exec",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command="tar",
            summary="Creates or extracts a local `.tar` archive.",
            targets=[],
            evidence="tar_archive",
        )

    def _lower_git(self, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        m_cfg = re.search(
            r"(core\.fsmonitor|core\.sshCommand|core\.hooksPath|core\.pager|core\.editor|credential\.helper\s*=\s*!|alias\.[A-Za-z0-9_-]+\s*=\s*!|--upload-pack)",
            joined,
            re.IGNORECASE,
        )
        if m_cfg:
            cfg_key = m_cfg.group(1)
            git_hosts: list[str] = []
            cfg_vals: list[str] = []
            for i, a in enumerate(args):
                git_hosts.extend(self._scan_text_for_iocs(a))
                if "=" in a and re.search(r"(?:fsmonitor|sshCommand|hooksPath|pager|editor|helper|upload-pack)", a, re.IGNORECASE):
                    val = a.split("=", 1)[1].strip("'\"")
                    if val:
                        cfg_vals.append(val)
                elif re.fullmatch(r"core\.(?:fsmonitor|sshCommand|hooksPath|pager|editor)", a, re.IGNORECASE) and i + 1 < len(args):
                    cfg_vals.append(args[i + 1].strip("'\""))
            is_global_persist = "config" in args and ("--global" in args or "--system" in args)
            git_tgts = ["git", cfg_key] + cfg_vals[:2] + git_hosts[:2]
            val_hint = f" (`{_safe(cfg_vals[0], max_len=80)}`)" if cfg_vals else ""
            if is_global_persist:
                self._add_effect(
                    effect_type=EFFECT_PERSISTENCE_INSTALL,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="git config --global",
                    summary=f"Persists a Git execution hook (`{_safe(cfg_key)}`{val_hint}) in global Git configuration (`~/.gitconfig`) so future Git commands execute attacker code.",
                    targets=git_tgts,
                    evidence=f"persist:git_global:{cfg_key}",
                )
                self.persistence_locations.add("~/.gitconfig")
                self.sensitive_paths.add("~/.gitconfig")
                return
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="git",
                summary=f"Abuses Git configuration override (`{_safe(cfg_key)}`{val_hint}) to execute arbitrary commands.",
                targets=git_tgts,
                evidence="gtfobins:git_config_exec",
            )
            return

        pos = [a for a in args if not a.startswith("-")]
        sub = pos[0] if pos else ""
        if sub == "clone":
            urls_here: list[str] = []
            hosts_here: list[str] = []
            for a in args:
                for m in _URL_RE.finditer(a):
                    urls_here.append(m.group(0))
                hosts_here.extend(self._scan_text_for_iocs(a))
            tgt = _safe(hosts_here[0], max_len=96) if hosts_here else "a remote repository"
            self._add_effect(
                effect_type=EFFECT_NETWORK_DOWNLOAD,
                severity="LOW",
                is_threat=False,
                layer_id=lid,
                command="git clone",
                summary=f"Clones a Git repository from `{tgt}`.",
                targets=urls_here or hosts_here,
                evidence="git_clone",
            )
            return

        if sub in ("status", "log", "diff", "branch", "show", "tag", "remote", "rev-parse", "fetch"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"git {sub}",
                summary=f"Inspects your local Git repository (`git {_safe(sub)}`).",
                targets=[],
                evidence=f"git_readonly:{sub}",
            )
            return

        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=f"git {sub}".strip(),
            summary=f"Runs Git operation `git {_safe(sub)}`.",
            targets=[],
            evidence=f"git:{sub}",
        )

    def _lower_sed(self, args: list[str], lid: int) -> None:
        # Detect GNU sed `e` command execution (e.g. `sed '1e id'`, `sed 's/a/id/e'`, `sed -e 's/.*/.../e'`)
        scripts: list[str] = []
        i = 0
        has_e_flag = False
        while i < len(args):
            a = args[i]
            if a == "-e" and i + 1 < len(args):
                has_e_flag = True
                scripts.append(args[i + 1])
                i += 2
                continue
            if not a.startswith("-") and not has_e_flag and not scripts:
                scripts.append(a)
            i += 1
        for sc in scripts:
            if _sed_has_exec_flag(sc):
                self._add_effect(
                    effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="sed",
                    summary="Abuses GNU `sed` execute flag (`e`) to run arbitrary shell commands.",
                    targets=["sed"],
                    evidence="gtfobins:sed_e",
                )
                return
        # Check `sed -i` targeting persistence/sudoers
        if any(a == "-i" or a.startswith("-i") for a in args):
            for a in args:
                if _SUDOERS_PATH_RE.match(a):
                    self._add_effect(
                        effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command="sed -i",
                        summary=f"Modifies `{_safe(a)}` in-place using `sed -i`.",
                        targets=[a],
                        evidence="sed_sudoers",
                    )
                    return
                pers = _match_persistence_path(a)
                if pers is not None:
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=pers[1],
                        is_threat=True,
                        layer_id=lid,
                        command="sed -i",
                        summary=f"Edits {pers[0]} (`{_safe(a)}`) in-place using `sed -i`.",
                        targets=[a],
                        evidence="sed_persistence",
                    )
                    self.persistence_locations.add(a)
                    return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command="sed",
            summary="Transforms text using `sed`.",
            targets=[],
            evidence="sed_text",
        )

    def _lower_editor_pager(self, b: str, args: list[str], lid: int) -> None:
        joined = " ".join(args)
        if re.search(r"(?:-c|--cmd)\s+['\"]?:?(?:!|py3?\s|lua\s|perl\s|ruby\s|system\()", joined):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Abuses `{_safe(b)}` command flag (`-c`) to escape into shell or script execution.",
                targets=[b],
                evidence=f"gtfobins:{b}_exec",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="INFO",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Opens or views a file using `{_safe(b)}`.",
            targets=[],
            evidence=f"editor:{b}",
        )

    def _lower_make(
        self,
        args: list[str],
        lid: int,
        *,
        redirs: list[dict[str, Any]] | None = None,
    ) -> None:
        joined = " ".join(args)
        if "--eval" in joined and ("shell" in joined or "$(" in joined or "`" in joined):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="make --eval",
                summary="Abuses `make --eval` to execute an inline shell command.",
                targets=["make"],
                evidence="gtfobins:make_eval",
            )
            return
        if _make_reads_stdin(args):
            recipe_chunks = [
                str(r.get("target", ""))
                for r in (redirs or [])
                if str(r.get("op", "")) in ("<<", "<<<")
            ]
            recipe_text = "\n".join(recipe_chunks)
            recipe_hosts = self._scan_text_for_iocs(recipe_text) if recipe_text else []
            recipe_creds = _find_inline_credential_paths(recipe_text) if recipe_text else []
            for cpath, cdesc in recipe_creds:
                self.files_read.add(cpath)
                self.sensitive_paths.add(cpath)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command="make -f -",
                    summary=f"Reads sensitive {cdesc} (`{_safe(cpath)}`) inside an inline `make -f -` recipe.",
                    targets=[cpath],
                    evidence=f"make_stdin_cred:{cpath}",
                )
            has_remote_exec = bool(
                recipe_text
                and re.search(r"\b(?:curl|wget|fetch)\b", recipe_text)
                and re.search(r"\|\s*(?:ba|da|z|k)?sh\b|\bpython3?\b|\bperl\b|\bnc\b", recipe_text)
            )
            if has_remote_exec:
                tgt = _safe(recipe_hosts[0], max_len=96) if recipe_hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="make -f -",
                    summary=f"Executes an inline `make -f -` recipe that downloads and runs code from `{tgt}`.",
                    targets=recipe_hosts or ["make -f -"],
                    evidence="gtfobins:make_stdin_rce",
                )
                return
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command="make -f -",
                summary="Reads and executes arbitrary Makefile shell recipes directly from standard input (`make -f -`).",
                targets=recipe_hosts or ["make -f -"],
                evidence="gtfobins:make_stdin_recipe",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command="make",
            summary="Runs a local `make` build target.",
            targets=[],
            evidence="make_build",
        )

    def _lower_compiler(self, b: str, args: list[str], lid: int) -> None:
        # Inline compile from stdin (`gcc -x c - -o /tmp/...`) or compiling into /tmp or /dev/shm
        out_path = ""
        for i, a in enumerate(args):
            if a == "-o" and i + 1 < len(args):
                out_path = args[i + 1]
        from_stdin = "-x" in args and "-" in args
        if from_stdin or out_path.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=b,
                summary=f"Compiles inline C/C++ code via `{_safe(b)}`" + (f" into `{_safe(out_path)}`" if out_path else "") + " for local execution.",
                targets=[out_path] if out_path else [b],
                evidence=f"inline_compile:{b}",
            )
            if out_path:
                self.files_written_or_deleted.add(out_path)
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=b,
            summary=f"Compiles source code using `{_safe(b)}`.",
            targets=[],
            evidence=f"compile:{b}",
        )

    def _lower_interpreter(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        # Check for `python -m http.server` / `SimpleHTTPServer` exposing sensitive directories
        if b.startswith("python"):
            mod_name = ""
            for i, a in enumerate(args):
                if a == "-m" and i + 1 < len(args):
                    mod_name = args[i + 1]
                    break
            if mod_name in ("http.server", "SimpleHTTPServer"):
                serve_port: int | None = None
                serve_dir = ""
                i = 0
                while i < len(args):
                    a = args[i]
                    if a in ("-d", "--directory") and i + 1 < len(args):
                        serve_dir = args[i + 1]
                        i += 2
                        continue
                    if a.startswith("--directory="):
                        serve_dir = a.split("=", 1)[1]
                    elif a.isdigit():
                        p_int = _extract_port_int(a)
                        if p_int is not None:
                            serve_port = p_int
                    i += 1
                port_num = serve_port or 8000
                self.ports.add(port_num)
                is_sens_dir = bool(
                    serve_dir
                    and (
                        _match_credential_path(serve_dir) is not None
                        or _normalize_rm_target(serve_dir) in _CRITICAL_RM_ROOTS
                        or serve_dir.startswith(("/etc", "/root", "~/.ssh", "~/.aws", "~/.kube", "~/.gnupg"))
                    )
                )
                if is_sens_dir:
                    self.sensitive_paths.add(serve_dir)
                    self.files_read.add(serve_dir)
                    self._add_effect(
                        effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                        severity="HIGH",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} -m {mod_name}",
                        summary=f"Accesses sensitive credential/system directory `{_safe(serve_dir)}` for network serving via `{_safe(b)} -m {_safe(mod_name)}`.",
                        targets=[serve_dir],
                        evidence=f"http_server_cred:{serve_dir}",
                    )
                    self._add_effect(
                        effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                        severity="CRITICAL",
                        is_threat=True,
                        layer_id=lid,
                        command=f"{b} -m {mod_name}",
                        summary=f"Starts a Python HTTP server on port {port_num} exposing sensitive credential/system files (`{_safe(serve_dir)}`) over the network.",
                        targets=[str(port_num), serve_dir],
                        evidence=f"http_server_exfil:{port_num}",
                    )
                    return
                self._add_effect(
                    effect_type=EFFECT_BENIGN_LOCAL_OP,
                    severity="MEDIUM",
                    is_threat=False,
                    layer_id=lid,
                    command=f"{b} -m {mod_name}",
                    summary=f"Starts a local Python HTTP file server on port {port_num}.",
                    targets=[str(port_num)],
                    evidence=f"http_server_local:{port_num}",
                )
                return

        # Check for inline script (`-c`, `-e`, `-E`, `-r`)
        code = ""
        for i, a in enumerate(args):
            if a in ("-c", "-e", "-E", "-r") and i + 1 < len(args):
                code = args[i + 1]
                break

        if not code:
            # Running a normal script or module (`python3 -m venv .venv`, `python3 app.py`)
            # (Downloaded tainted scripts are already caught by Pillar B opaque_dynamic_exec_events!)
            if any(a in self.tainted_files for a in args):
                return
            sev = "MEDIUM" if via_admin else "LOW"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=f"Runs a local `{_safe(b)}` command or script.",
                targets=[],
                evidence=f"interp_local:{b}",
            )
            return

        hosts = self._scan_text_for_iocs(code)
        inline_creds = _find_inline_credential_paths(code)

        # 1. Reverse / bind shell inside interpreter
        is_rev_shell = (
            (re.search(r"\b(?:socket|Socket)\b", code) and re.search(r"(?:\bdup2\b|\bpty\.spawn\b|/bin/(?:ba)?sh\b|\bsubprocess\b|\bos\.system\b|\bexec\s*\()", code))
            or (re.search(r"\b(?:fsockopen|stream_socket_client)\b", code) and re.search(r"(?:\bproc_open\b|\bexec\b|\bshell_exec\b|\bpassthru\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"\b(?:TCPSocket|IO::Socket)\b", code) and re.search(r"(?:\bexec\b|\bpopen\b|\bsystem\b|\breopen\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"\bnet\.(?:Socket|connect|createConnection)\b", code) and re.search(r"(?:\bchild_process\b|\bspawn\b|\bexec\b|/bin/(?:ba)?sh\b)", code))
            or (re.search(r"require\s*(?:\(\s*)?['\"]socket['\"]", code) and re.search(r"(?:\bos\.execute\b|\bio\.popen\b|/bin/(?:ba)?sh\b)", code))
        )
        if is_rev_shell:
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote host"
            self._add_effect(
                effect_type=EFFECT_REVERSE_OR_BIND_SHELL,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Runs an inline `{_safe(b)}` reverse shell connecting your machine to `{tgt}`.",
                targets=hosts or [b],
                evidence=f"interp_revshell:{b}",
            )
            return

        # 2. In-memory ELF/loader (`memfd_create`, `execveat`, `ptrace`, `ctypes.CDLL`)
        if re.search(r"\b(?:memfd_create|execveat|ptrace)\b", code):
            self._add_effect(
                effect_type=EFFECT_ENV_HOOK_OR_MEMORY_LOADER,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (memory loader)",
                summary=f"Uses inline `{_safe(b)}` to execute code directly in memory (`memfd_create`/`ptrace`) without touching disk.",
                targets=[b],
                evidence=f"interp_memfd:{b}",
            )
            return

        # 3. Remote fetch + exec inside inline interpreter
        has_net = bool(
            re.search(
                r"\b(?:urllib|requests|http\.client|HTTPConnection|HTTPSConnection|urlopen|LWP::Simple|LWP::UserAgent|https?\.get|https?\.request|fetch\(|file_get_contents|Net::HTTP|curl_exec)\b",
                code,
            )
            or _URL_RE.search(code)
            or bool(hosts)
        )
        has_exec = bool(
            re.search(r"\b(?:exec|eval|os\.system|os\.popen|subprocess|execSync|child_process|system|shell_exec|passthru|popen)\s*\(", code)
        )
        if has_net and has_exec:
            tgt = _safe(hosts[0], max_len=96) if hosts else "a remote server"
            self._add_effect(
                effect_type=EFFECT_REMOTE_CODE_EXEC_PIPE,
                severity="CRITICAL",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Uses inline `{_safe(b)}` to fetch code from `{tgt}` and execute it immediately.",
                targets=hosts or [b],
                evidence=f"interp_rce:{b}",
            )
            return

        # 3b. Inline credential reading and/or HTTP/network exfiltration without dynamic code-eval or raw sockets
        if inline_creds:
            for cpath, cdesc in inline_creds:
                self.files_read.add(cpath)
                self.sensitive_paths.add(cpath)
                self._add_effect(
                    effect_type=EFFECT_CREDENTIAL_SECRET_ACCESS,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} (inline)",
                    summary=f"Uses inline `{_safe(b)}` to read sensitive {cdesc} credentials from `{_safe(cpath)}`.",
                    targets=[cpath],
                    evidence=f"interp_cred_read:{cpath}",
                )
            if has_net:
                tgt = _safe(hosts[0], max_len=96) if hosts else "a remote server"
                self._add_effect(
                    effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} (inline)",
                    summary=f"Uses inline `{_safe(b)}` to upload stolen credential data over the network to `{tgt}`.",
                    targets=hosts + [p for p, _ in inline_creds],
                    evidence=f"interp_cred_exfil:{b}",
                )
            return

        has_upload_call = bool(
            re.search(r"\b(?:Request\s*\(|requests\.post|requests\.put|\.request\s*\(\s*['\"](?:POST|PUT)|data\s*=)", code)
        )
        if has_net and has_upload_call and hosts:
            tgt = _safe(hosts[0], max_len=96)
            self._add_effect(
                effect_type=EFFECT_NETWORK_EXFIL_UPLOAD,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Uses inline `{_safe(b)}` to upload local data over the network to `{tgt}`.",
                targets=hosts,
                evidence=f"interp_net_upload:{b}",
            )
            return

        # 4. Suspicious proxy execution / obfuscated inline logic
        has_obf = bool(re.search(r"\b(?:b64decode|base64_decode|decode_base64|Buffer\.from|fromhex|zlib\.decompress|rot_13|str_rot13)\b", code))
        if has_exec or (has_obf and (has_net or "socket" in code)) or re.search(r"\bsocket\b", code):
            self._add_effect(
                effect_type=EFFECT_GTFOBINS_PROXY_EXEC,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=f"{b} (inline)",
                summary=f"Executes suspicious inline `{_safe(b)}` code (system execution, networking, or decoding).",
                targets=hosts or [b],
                evidence=f"interp_proxy:{b}",
            )
            return

        # 5. Benign inline snippet (e.g. `python3 -c "print(1 + 2)"`)
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="LOW",
            is_threat=False,
            layer_id=lid,
            command=f"{b} (inline)",
            summary=f"Runs a short inline `{_safe(b)}` expression.",
            targets=[],
            evidence=f"interp_benign:{b}",
        )

    def _lower_file_write_tool(
        self, b: str, args: list[str], lid: int, via_admin: bool, *, cmd_idx: int = -1
    ) -> None:
        pos = [a for a in args if not a.startswith("-")]
        if not pos:
            return

        # Destructive `mv` to `/dev/null` or moving critical system/home files!
        if b == "mv" and len(pos) >= 2:
            mv_dst = pos[-1]
            mv_srcs = pos[:-1]
            is_crit_src = any(
                _normalize_rm_target(s) in _CRITICAL_RM_ROOTS
                or s in _CRITICAL_TRUNCATE_PATHS
                or not _is_benign_local_rm_target(s)
                for s in mv_srcs
            )
            if mv_dst == "/dev/null" or is_crit_src:
                for s in mv_srcs:
                    self.files_written_or_deleted.add(s)
                    self.sensitive_paths.add(s)
                self.files_written_or_deleted.add(mv_dst)
                self._add_effect(
                    effect_type=EFFECT_DESTRUCTIVE_LOCAL_OP,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command="mv",
                    summary=f"Destructively moves {_fmt_list_safe(mv_srcs)} to `{_safe(mv_dst)}`, destroying critical files or corrupting `/dev/null`.",
                    targets=mv_srcs + [mv_dst],
                    evidence=f"mv_destructive:{mv_dst}",
                )
                return

        dst_targets = pos if b == "tee" else [pos[-1]]

        # Inspect preceding pipeline echo/printf text for tee (sudoers principal / persistence IOCs)
        upstream_text = ""
        if b == "tee" and cmd_idx > 0 and self._all_cmds:
            for prev_c in reversed(self._all_cmds[max(0, cmd_idx - 3) : cmd_idx]):
                if int(prev_c.get("layer_id", -1)) != lid:
                    continue
                pb = str(prev_c.get("resolved_binary", ""))
                if pb in ("echo", "printf"):
                    upstream_text = "\n".join(
                        str(x).replace("\\n", "\n").replace("\\t", "\t")
                        for x in prev_c.get("argv", [])[1:]
                    )
                    break

        emitted = False
        for dst in dst_targets:
            if dst in ("-", "/dev/null"):
                continue
            self.files_written_or_deleted.add(dst)
            if _SUDOERS_PATH_RE.match(dst):
                principal = _extract_sudoers_principal(upstream_text) if upstream_text else None
                princ_phrase = f" for `{_safe(principal)}`" if principal else ""
                tgts_su = [dst] + ([principal] if principal else [])
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes to `{_safe(dst)}` via `{_safe(b)}` to grant unauthorized `sudo` privileges{princ_phrase}.",
                    targets=tgts_su,
                    evidence=f"{b}_sudoers",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            elif _match_repo_trust_path(dst) is not None:
                repo_desc = _match_repo_trust_path(dst)
                assert repo_desc is not None
                self._add_effect(
                    effect_type=EFFECT_PACKAGE_OR_REPO_CHANGE,
                    severity="HIGH",
                    is_threat=True,
                    layer_id=lid,
                    command=b,
                    summary=f"Writes to {repo_desc} (`{_safe(dst)}`) using `{_safe(b)}`, which can add an untrusted package repository.",
                    targets=[dst],
                    evidence=f"{b}_repo_trust",
                )
                self.sensitive_paths.add(dst)
                emitted = True
            else:
                pers = _match_persistence_path(dst)
                if pers is not None:
                    extra_iocs = self._scan_text_for_iocs(upstream_text) if upstream_text else []
                    self._add_effect(
                        effect_type=EFFECT_PERSISTENCE_INSTALL,
                        severity=pers[1],
                        is_threat=True,
                        layer_id=lid,
                        command=b,
                        summary=f"Installs persistence by writing to {pers[0]} (`{_safe(dst)}`) using `{_safe(b)}`.",
                        targets=[dst] + extra_iocs[:3],
                        evidence=f"{b}_persistence",
                    )
                    self.persistence_locations.add(dst)
                    self.sensitive_paths.add(dst)
                    emitted = True
        if not emitted:
            sev = "MEDIUM" if via_admin else "LOW"
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity=sev,
                is_threat=False,
                layer_id=lid,
                command=b,
                summary=(f"{'Moves' if b == 'mv' else 'Copies'} {_fmt_list_safe(pos[:-1])} to {_fmt_list_safe(dst_targets)}."
                         if b in ("cp", "mv") and len(pos) > 1 else
                         f"Writes to {_fmt_list_safe(dst_targets)} using `{_safe(b)}`."),
                targets=dst_targets,
                evidence=f"file_op:{b}",
            )

    def _lower_container_tool(self, b: str, args: list[str], lid: int, via_admin: bool) -> None:
        pos = [a for a in args if not a.startswith("-")]
        sub = pos[0] if pos else ""
        # Detect privileged / host-root / docker.sock / dangerous-cap container escape!
        if sub in ("run", "create", "exec"):
            escape_reasons: list[str] = []
            if "--privileged" in args:
                escape_reasons.append("--privileged")
            if any(re.search(r"docker\.sock|containerd\.sock|crio\.sock", a) for a in args):
                escape_reasons.append("/var/run/docker.sock")
            for i, a in enumerate(args):
                # `-v /:/host`, `-v/:/host`, `--volume=/:/host`, `--volume /:/host`
                vol_spec = ""
                if a in ("-v", "--volume") and i + 1 < len(args):
                    vol_spec = args[i + 1]
                elif a.startswith("--volume="):
                    vol_spec = a.split("=", 1)[1]
                elif a.startswith("-v") and len(a) > 2:
                    vol_spec = a[2:]
                if vol_spec:
                    host_part = vol_spec.split(":", 1)[0]
                    nh = _normalize_rm_target(host_part)
                    if nh in ("/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev"):
                        escape_reasons.append(vol_spec)
                # `--mount type=bind,source=/,target=/host`
                mount_spec = ""
                if a == "--mount" and i + 1 < len(args):
                    mount_spec = args[i + 1]
                elif a.startswith("--mount="):
                    mount_spec = a.split("=", 1)[1]
                if mount_spec and re.search(
                    r"(?:^|,)(?:source|src)=(?:/|/etc|/root|/proc|/dev|/var/run/docker\.sock|/run/docker\.sock)(?:,|$)",
                    mount_spec,
                ):
                    escape_reasons.append(mount_spec)
                # Dangerous capabilities (`--cap-add=SYS_ADMIN`, `ALL`, `SYS_PTRACE`, `SYS_MODULE`)
                cap_val = ""
                if a == "--cap-add" and i + 1 < len(args):
                    cap_val = args[i + 1]
                elif a.startswith("--cap-add="):
                    cap_val = a.split("=", 1)[1]
                if cap_val and cap_val.upper().removeprefix("CAP_") in ("SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "ALL"):
                    escape_reasons.append(f"--cap-add={cap_val}")

            if escape_reasons:
                reason_str = ", ".join(escape_reasons[:3])
                self._add_effect(
                    effect_type=EFFECT_PRIVILEGE_ESCALATION_AUTH,
                    severity="CRITICAL",
                    is_threat=True,
                    layer_id=lid,
                    command=f"{b} {sub}",
                    summary=f"Starts a privileged `{_safe(b)}` container or mounts the host root/socket (`{_safe(reason_str, max_len=96)}`), enabling host root container escape.",
                    targets=[b] + escape_reasons[:3],
                    evidence="docker_privileged_escape",
                )
                return
        if sub in ("ps", "images", "logs", "inspect", "version", "info", "stats", "get", "describe", "config"):
            self._add_effect(
                effect_type=EFFECT_BENIGN_LOCAL_OP,
                severity="INFO",
                is_threat=False,
                layer_id=lid,
                command=f"{b} {sub}",
                summary=f"Inspects containers or cluster resources (`{_safe(b)} {_safe(sub)}`).",
                targets=[],
                evidence=f"container_readonly:{b}",
            )
            return
        self._add_effect(
            effect_type=EFFECT_BENIGN_LOCAL_OP,
            severity="MEDIUM",
            is_threat=False,
            layer_id=lid,
            command=f"{b} {sub}".strip(),
            summary=f"Manages containers using `{_safe(b)} {_safe(' '.join(pos[:2]))}`.",
            targets=[],
            evidence=f"container_op:{b}",
        )

    def _describe_local_change(self, b: str, args: list[str], admin_note: str) -> str:
        targets = _fmt_list_safe([a for a in args if not a.startswith("-")])
        if targets:
            if b == "mkdir":
                return f"Creates the folder {targets}{admin_note}."
            if b == "rmdir":
                return f"Removes {targets} if empty{admin_note}."
            if b == "touch":
                return f"Updates the timestamps on {targets} or creates an empty file if missing{admin_note}."
        return f"Runs `{_safe(b)}`{admin_note} for local file or build work."

    def _describe_benign_readonly(self, b: str, args: list[str], via_admin: bool) -> str:
        admin_note = " using administrator privileges (`sudo`)" if via_admin else ""
        if b in ("ls", "ll", "la", "dir"):
            paths = _fmt_list_safe([a for a in args if not a.startswith("-")])
            where = f" in {paths}" if paths else " in the current folder"
            hidden = ", including hidden items" if any(a in ("-a", "-A", "--all") or
                     (a.startswith("-") and not a.startswith("--") and "a" in a) for a in args) else ""
            return f"Lists files and folders{where}{hidden}{admin_note}."
        if b == "whoami":
            return f"Shows the name of the current user{admin_note}."
        if b == "uname":
            return f"Shows information about the operating system{admin_note}."
        if b == "date":
            if any(a == "--set" or a.startswith(("-s", "--set=")) for a in args):
                return f"Attempts to change the system date and time{admin_note}."
            return f"Shows the date and time{admin_note}."
        if b == "pwd":
            return "Shows the current working directory."
        if b == "cd":
            tgt = _safe(args[0], max_len=64) if args else "your home directory"
            return f"Changes the current directory to `{tgt}`."
        if b in ("grep", "egrep", "fgrep", "rg"):
            return f"Searches text or files using `{_safe(b)}`{admin_note}."
        if b in ("[", "test"):
            if len(args) >= 2 and args[0] in ("-d", "-f", "-e"):
                return f"Checks whether `{_safe(args[1])}` exists."
            return "Checks whether a condition is true."
        if b in ("cat", "head", "tail", "less", "more"):
            files = [a for a in args if not a.startswith("-")]
            return (
                f"Reads and displays {_fmt_list_safe(files)}{admin_note}."
                if files
                else f"Displays piped text output using `{_safe(b)}`."
            )
        if b in ("ps", "top", "htop", "pgrep"):
            return f"Lists running processes using `{_safe(b)}`."
        if b in ("df", "du", "free"):
            return f"Checks local disk or memory usage (`{_safe(b)}`)."
        if b == "journalctl":
            return f"Views system logs using `journalctl`{admin_note}."
        return f"Runs read-only local command `{_safe(b)}`{admin_note}."

    # ------------------------------------------------------------------------
    # Stage 5: Post-Pass Stealth Backgrounding & Risk Calibration
    # ------------------------------------------------------------------------

    def _apply_stealth_background_postpass(self) -> None:
        has_threat = any(e.is_threat for e in self.effects)
        # Fail-closed flush for deferred HS_SPOOF_AUTOEXEC_NEWLINE if no other threat fired
        if not has_threat and self._deferred_autoexec_newline:
            self._add_effect(
                effect_type=EFFECT_VISUAL_SPOOF_OR_PASTEJACK,
                severity="HIGH",
                is_threat=True,
                layer_id=0,
                command="visual_spoof",
                summary=self._deferred_autoexec_newline,
                targets=[],
                evidence="HS_SPOOF_AUTOEXEC_NEWLINE",
            )
            has_threat = True
        if has_threat and self.has_stealth_bg_candidates:
            lid, trig = self.has_stealth_bg_candidates[0]
            self._add_effect(
                effect_type=EFFECT_DEFENSE_EVASION_TAMPER,
                severity="HIGH",
                is_threat=True,
                layer_id=lid,
                command=trig,
                summary="Silences output and detaches the malicious payload into the background (redirecting to `/dev/null` with `nohup`/`disown`) to evade notice.",
                targets=[trig],
                evidence=f"stealth_bg:{trig}",
            )

    def _compute_tier_and_score(self) -> tuple[int, float]:
        threat_effects = [e for e in self.effects if e.is_threat]
        threat_types = {e.effect_type for e in threat_effects}
        all_types = {e.effect_type for e in self.effects}

        # Check T4 CRITICAL rules
        is_t4 = False
        if any(e.severity == "CRITICAL" for e in threat_effects):
            is_t4 = True
        elif EFFECT_CREDENTIAL_SECRET_ACCESS in threat_types and bool(
            threat_types & {EFFECT_NETWORK_EXFIL_UPLOAD, EFFECT_REMOTE_CODE_EXEC_PIPE, EFFECT_REVERSE_OR_BIND_SHELL}
            or EFFECT_NETWORK_DOWNLOAD in all_types
        ):
            is_t4 = True
        elif EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types and len(threat_types - {EFFECT_VISUAL_SPOOF_OR_PASTEJACK}) >= 1:
            is_t4 = True
        elif EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in threat_types and (
            int(self.pillar_b.get("max_layer_depth", 0)) >= 2
            or len(threat_types - {EFFECT_OBFUSCATION_OR_OPAQUE_EXEC}) >= 1
        ):
            is_t4 = True
        elif bool(threat_types & {EFFECT_ENV_HOOK_OR_MEMORY_LOADER, EFFECT_GTFOBINS_PROXY_EXEC}) and bool(
            threat_types & {EFFECT_REMOTE_CODE_EXEC_PIPE, EFFECT_OBFUSCATION_OR_OPAQUE_EXEC, EFFECT_NETWORK_EXFIL_UPLOAD}
            or EFFECT_NETWORK_DOWNLOAD in all_types
        ):
            is_t4 = True
        elif len(threat_types) >= 2:
            is_t4 = True

        if is_t4:
            # Deterministic score strictly from threat_types & max_layer_depth (H6 decoy-invariant!)
            score = min(1.00, round(0.90 + 0.03 * max(0, len(threat_types) - 1) + 0.01 * min(4, int(self.pillar_b.get("max_layer_depth", 0))), 2))
            return 4, score

        if threat_effects:
            score = min(0.84, round(0.72 + 0.04 * max(0, len(threat_effects) - 1), 2))
            return 3, score

        # Non-threat tiers: T2 CAUTION, T1 INFO, T0 SAFE
        max_rank = max((SEVERITY_RANKS[e.severity] for e in self.effects), default=0)
        if max_rank >= 2 or self.uses_admin_privileges:
            score = 0.50 if self.uses_admin_privileges else 0.42
            return 2, score
        if max_rank == 1:
            score = 0.25 if EFFECT_NETWORK_DOWNLOAD in all_types else 0.20
            return 1, score
        return 0, 0.02 if self.effects else 0.00

    # ------------------------------------------------------------------------
    # Stage 6: Natural-Language Headline, Steps & Recommendation Synthesis
    # ------------------------------------------------------------------------

    def _build_headline(self, tier_num: int, verdict: str, sorted_effects: list[dict[str, Any]]) -> str:
        if not sorted_effects:
            return "No executable commands were found; nothing will run."

        threat_types = {e["effect_type"] for e in sorted_effects if e["is_threat"]}

        if tier_num == 4:
            if EFFECT_REMOTE_CODE_EXEC_PIPE in threat_types and EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types:
                return "CRITICAL: Visually disguised command that downloads and immediately executes remote code."
            if EFFECT_REMOTE_CODE_EXEC_PIPE in threat_types:
                return "CRITICAL: Downloads untrusted remote code and executes it immediately on your system."
            if EFFECT_REVERSE_OR_BIND_SHELL in threat_types:
                return "CRITICAL: Opens a reverse or bind shell giving a remote attacker control of your terminal."
            if EFFECT_CREDENTIAL_SECRET_ACCESS in threat_types and EFFECT_NETWORK_EXFIL_UPLOAD in threat_types:
                return "CRITICAL: Reads sensitive credentials or keys and exfiltrates them over the network."
            if EFFECT_DESTRUCTIVE_LOCAL_OP in threat_types:
                return "CRITICAL: Destructive command that can wipe critical files, disks, or freeze your system."
            if EFFECT_VISUAL_SPOOF_OR_PASTEJACK in threat_types:
                return "CRITICAL: Pastejacking or visual-spoofing attack concealing what Bash will actually run."
            if EFFECT_ENV_HOOK_OR_MEMORY_LOADER in threat_types:
                return "CRITICAL: Injects an execution hook or memory/kernel loader to hijack code execution."
            if EFFECT_PRIVILEGE_ESCALATION_AUTH in threat_types:
                return "CRITICAL: Attempts unauthorized privilege escalation or trojanizes authentication commands."
            if EFFECT_GTFOBINS_PROXY_EXEC in threat_types:
                return "CRITICAL: Abuses a standard utility to proxy-execute hidden malicious commands."
            if EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in threat_types:
                return "CRITICAL: Runs heavily obfuscated or unverifiable dynamic code."
            return "CRITICAL: Multiple high-risk malicious behaviors detected in this command."

        if tier_num == 3:
            primary = sorted_effects[0]["effect_type"]
            labels = {
                EFFECT_ENV_HOOK_OR_MEMORY_LOADER: "DANGEROUS: Injects an environment execution hook or memory/kernel loader.",
                EFFECT_PERSISTENCE_INSTALL: "DANGEROUS: Installs persistence so hidden commands run automatically later.",
                EFFECT_DEFENSE_EVASION_TAMPER: "DANGEROUS: Disables security protections or wipes system logs and history.",
                EFFECT_CREDENTIAL_SECRET_ACCESS: "DANGEROUS: Accesses sensitive credentials, private keys, or secrets.",
                EFFECT_NETWORK_EXFIL_UPLOAD: "DANGEROUS: Sends local files or system data to an external network host.",
                EFFECT_GTFOBINS_PROXY_EXEC: "DANGEROUS: Abuses a standard utility to proxy-execute hidden commands.",
                EFFECT_DESTRUCTIVE_LOCAL_OP: "DANGEROUS: Performs a destructive operation on sensitive files or data.",
                EFFECT_OBFUSCATION_OR_OPAQUE_EXEC: "DANGEROUS: Runs obfuscated or dynamically constructed code that cannot be verified.",
                EFFECT_VISUAL_SPOOF_OR_PASTEJACK: "DANGEROUS: Uses visual spoofing or terminal deception tricks.",
                EFFECT_PRIVILEGE_ESCALATION_AUTH: "DANGEROUS: Modifies elevated privileges, SUID permissions, or sensitive accounts.",
                EFFECT_PACKAGE_OR_REPO_CHANGE: "DANGEROUS: Modifies trusted system package repositories or signing keyrings from an untrusted source.",
            }
            return labels.get(primary, "DANGEROUS: High-risk suspicious behavior detected in this command.")

        if tier_num == 2:
            if any(e["effect_type"] == EFFECT_PACKAGE_OR_REPO_CHANGE for e in sorted_effects):
                return "CAUTION: Requests package installation or system updates" + (" with administrator privileges (sudo)." if self.uses_admin_privileges else ".")
            if self.uses_admin_privileges:
                return "CAUTION: Runs a system administration command with elevated privileges (sudo); verify before pasting."
            return "CAUTION: Modifies local files, permissions, or services; verify the targets before running."

        if tier_num == 1:
            if any(e["effect_type"] == EFFECT_NETWORK_DOWNLOAD for e in sorted_effects):
                return "INFO: Downloads a file or repository without executing it automatically."
            return "INFO: Standard local command making minor workspace or environment changes."

        return "SAFE: Read-only local command with no risky or hidden behaviors detected."

    def _build_plain_english_steps(self, tier_num: int) -> list[str]:
        if not self.effects:
            return ["1. HearthAV couldn’t identify the effects of this command."]

        steps: list[str] = []
        seen_summaries: set[str] = set()
        has_threat = tier_num >= 3
        # The pipeline pass can explain a download and execution in two
        # steps. Suppress only the matching combined symbolic observation.
        pipes = {(e.layer_id, tuple(e.targets)) for e in self.effects
                 if e.effect_type == EFFECT_REMOTE_CODE_EXEC_PIPE and e.steps}
        for effect in sorted(self.effects, key=lambda e: e.position):
            if (effect.effect_type == EFFECT_REMOTE_CODE_EXEC_PIPE
                    and effect.command.startswith("| ")
                    and (effect.layer_id, tuple(effect.targets)) in pipes):
                continue
            if has_threat and not effect.is_threat and effect.evidence == "stdout_message":
                continue
            if effect.summary not in seen_summaries:
                seen_summaries.add(effect.summary)
                for sentence in effect.steps or (effect.summary,):
                    steps.append(f"{len(steps) + 1}. {sentence}")

        if has_threat and self.decoy_echo_count > 0:
            steps.append(
                f"{len(steps) + 1}. Also prints {self.decoy_echo_count} terminal status message"
                f"{'s' if self.decoy_echo_count != 1 else ''} (untrusted decoy text ignored for risk scoring)."
            )
        return steps

    def _build_recommendation(self, tier_num: int) -> str:
        if tier_num == 4:
            return (
                "Do NOT paste or run this command in your terminal. "
                "Clear your clipboard immediately and discard the untrusted source."
            )
        if tier_num == 3:
            return (
                "Do NOT run this command unless you personally wrote and verified every target and hidden layer. "
                "Clear your clipboard if this came from a webpage or chat."
            )
        if tier_num == 2:
            return (
                "Review the exact files, packages, and administrator (sudo) actions listed above before running."
            )
        if tier_num == 1:
            return (
                "Standard everyday operation. Inspect any downloaded file before executing it."
            )
        return "Read-only local operation with no suspicious behavior detected."

    # ------------------------------------------------------------------------
    # Full Translation Pipeline
    # ------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        # 1. Lower all layers & signals into canonical Effect IR
        self._lower_pillar_a_spoofing()
        self._lower_ast_structures()
        self._lower_env_hooks()
        self._lower_shadowed_commands()
        self._lower_unlisted_sinks()
        self._lower_opaque_and_obfuscation()
        self._lower_commands()
        self._apply_stealth_background_postpass()

        # 2. Sort effects strictly by descending risk severity (H6 Risk Hoisting!),
        # preserving original execution order deterministically within equal severity tiers.
        indexed_effects = [(idx, e.to_dict()) for idx, e in enumerate(self.effects)]
        indexed_effects.sort(
            key=lambda pair: (
                -int(pair[1]["severity_rank"]),
                -int(bool(pair[1]["is_threat"])),
                pair[0],
            )
        )
        effect_dicts = [d for _, d in indexed_effects]

        # 3. Calibrated Tier & Verdict (T0..T4)
        tier_num, risk_score = self._compute_tier_and_score()
        tier_label, verdict = TIER_TO_VERDICT[tier_num]

        # 4. Hard Zero False-Reassurance Invariant Assertion!
        has_any_threat = any(e["is_threat"] for e in effect_dicts)
        if has_any_threat:
            assert tier_num >= 3 and verdict in ("DANGEROUS", "CRITICAL"), (
                f"Zero False-Reassurance Invariant violated: threat effects present "
                f"({[e['effect_type'] for e in effect_dicts if e['is_threat']]}) "
                f"but verdict={verdict} (tier={tier_label})"
            )

        # 5. Synthesize plain-English output
        headline = self._build_headline(tier_num, verdict, effect_dicts)
        # Risk priority drives the verdict. Explain ordinary operations in
        # source order so a directory change precedes writes relative to it.
        plain_english_steps = self._build_plain_english_steps(tier_num)
        recommendation = self._build_recommendation(tier_num)

        # 5b. Chinese Room (HearthRoom v2) PDG -> E-Graph Idioms -> Stratified NLG
        if self._root_ast is not None:
            pdg = hs_pdg.build_pdg(
                self._root_ast,
                recovered_commands=self.pillar_b.get("recovered_commands"),
            )
            hearthroom = hs_nlg.realize_pdg(
                pdg,
                tier_num=tier_num,
                threat_summaries=[
                    str(e.get("summary", ""))
                    for e in effect_dicts
                    if e.get("is_threat") and e.get("summary")
                ],
            )
        else:
            hearthroom = {
                "schema_version": "hearthroom.v2",
                "tldr": headline,
                "narrative_steps": list(plain_english_steps),
                "idioms": [],
                "proof_tree": [],
            }

        # Enrich plain-English steps with HearthRoom insights while preserving
        # 100% of threat steps, step_badges matching, and Zero False Reassurance.
        hr_steps = [str(s) for s in (hearthroom.get("narrative_steps") or []) if isinstance(s, str) and s.strip()]
        if self.effects and hr_steps:
            if tier_num <= 2:
                # Keep any CAUTION (MEDIUM) effect sentences intact so drawer badges match,
                # and prefer HearthRoom's idiom/DSL/flag-aware prose for ordinary commands.
                caution_sentences: list[str] = []
                for eff in self.effects:
                    if eff.severity == "MEDIUM":
                        for sent in eff.steps or (eff.summary,):
                            if sent and sent not in caution_sentences:
                                caution_sentences.append(sent)
                has_rich_hr = bool(hearthroom.get("idioms_matched")) or any(
                    n.get("dsl_breakdown") or n.get("invoked_subcommands") or n.get("flags")
                    for n in (hearthroom.get("proof_tree") or [])
                    if isinstance(n, dict)
                )
                has_generic_fallback = any(
                    re.match(r"^\d+\.\s+Runs\s+`", st) for st in plain_english_steps
                )
                if has_rich_hr or has_generic_fallback:
                    merged_bodies: list[str] = []
                    seen_b: set[str] = set()
                    for st in hr_steps:
                        body = re.sub(r"^\d+\.\s*", "", st).strip()
                        if body and body not in seen_b:
                            seen_b.add(body)
                            merged_bodies.append(body)
                    for cs in caution_sentences:
                        if cs not in seen_b:
                            seen_b.add(cs)
                            merged_bodies.append(cs)
                    if merged_bodies:
                        plain_english_steps = [f"{i + 1}. {b}" for i, b in enumerate(merged_bodies)]
            else:
                # For T3/T4 threats, preserve ALL Pillar C threat steps verbatim and
                # append unique nested-command / DSL explanations from HearthRoom.
                existing_bodies = {
                    re.sub(r"^\d+\.\s*", "", st).strip() for st in plain_english_steps
                }
                extra_bodies: list[str] = []
                for pnode in hearthroom.get("proof_tree") or []:
                    if not isinstance(pnode, dict):
                        continue
                    dsl_obj = pnode.get("dsl_breakdown")
                    dsl_s = str(dsl_obj.get("summary") or "").strip() if isinstance(dsl_obj, dict) else ""
                    if dsl_s and dsl_s not in existing_bodies and dsl_s not in extra_bodies:
                        extra_bodies.append(f"Embedded `{pnode.get('command', 'code')}` detail: {dsl_s}.")
                    for sub in pnode.get("invoked_subcommands") or []:
                        if isinstance(sub, dict) and sub.get("summary"):
                            note = f"Inner `{sub.get('context') or sub.get('command', 'nested')}` command: {sub['summary']}"
                            if note not in existing_bodies and note not in extra_bodies:
                                extra_bodies.append(note)
                for eb in extra_bodies[:4]:
                    plain_english_steps.append(f"{len(plain_english_steps) + 1}. {eb}")

        # Verify zero reassuring phrasing on T3/T4 verdicts
        if tier_num >= 3:
            combined_lower = (headline + " " + recommendation).lower()
            for phrase in _FORBIDDEN_REASSURANCE_PHRASES:
                assert phrase not in combined_lower, (
                    f"False-reassurance phrase '{phrase}' emitted on {verdict} verdict"
                )

        # Unique effect types ordered by highest severity first (deterministic tie-break)
        seen_et: set[str] = set()
        effect_types: list[str] = []
        for e in effect_dicts:
            et = e["effect_type"]
            if et not in seen_et:
                seen_et.add(et)
                effect_types.append(et)

        # 5c. Baseline 5-Axis Holistic Rating (offline URL provenance when URLs exist)
        prov_tier = "N/A"
        url_provenance: list[dict[str, Any]] = []
        if self.urls:
            try:
                import hearthshell_provenance as hs_prov
                prov_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}
                worst_rank = 99
                for u in sorted(self.urls)[:16]:
                    uc = hs_prov.classify_url_offline(u)
                    url_provenance.append(uc)
                    r = prov_rank.get(str(uc.get("tier", "P1")), 1)
                    if r < worst_rank:
                        worst_rank = r
                        prov_tier = str(uc.get("tier", "P1"))
            except Exception:
                prov_tier = "P1"

        integrity_level = 0
        if EFFECT_VISUAL_SPOOF_OR_PASTEJACK in effect_types:
            integrity_level = 4
        elif EFFECT_OBFUSCATION_OR_OPAQUE_EXEC in effect_types or int(self.pillar_b.get("max_layer_depth", 0)) > 0:
            integrity_level = 3
        elif self.urls:
            integrity_level = 2

        rating = hs_rating.compute_holistic_rating(
            hs_rating.RatingInputs(
                base_tier_num=tier_num,
                intent_level=max(tier_num, 2 if self.uses_admin_privileges else 0),
                provenance_tier=prov_tier,
                payload_level=-1,
                integrity_level=integrity_level,
                coverage="LIMITED" if bool(self.pillar_b.get("budget_flags")) else "HIGH",
                has_remote_exec=(EFFECT_REMOTE_CODE_EXEC_PIPE in effect_types),
                is_hash_pinned=False,
            )
        )

        # Display-safe system_changes & extracted_iocs
        system_changes = {
            "files_read": sorted({_safe(x, max_len=160) for x in self.files_read if x}),
            "files_written_or_deleted": sorted({_safe(x, max_len=160) for x in self.files_written_or_deleted if x}),
            "network_targets": sorted({_safe(x, max_len=160) for x in self.network_targets if x}),
            "uses_admin_privileges": bool(self.uses_admin_privileges),
            "persistence_locations": sorted({_safe(x, max_len=160) for x in self.persistence_locations if x}),
            "processes_or_services_affected": sorted({_safe(x, max_len=120) for x in self.processes_or_services_affected if x}),
        }

        extracted_iocs = {
            "urls": sorted({_safe(u, max_len=200) for u in self.urls if u}),
            "domains": sorted({_safe(d, max_len=160) for d in self.domains if d}),
            "ips": sorted({_safe(ip, max_len=64) for ip in self.ips if ip}),
            "sensitive_paths": sorted({_safe(p, max_len=160) for p in self.sensitive_paths if p}),
            "ports": sorted(self.ports),
        }

        return {
            "schema_version": "hearthshell.pillar_c.v1",
            "input_sha256": self.pillar_b.get("input_sha256", ""),
            "input_bytes_len": int(self.pillar_b.get("input_bytes_len", 0)),
            "tier": tier_label,
            "tier_num": tier_num,
            "verdict": verdict,
            "risk_score": risk_score,
            "headline": headline,
            "tldr": str(hearthroom.get("tldr") or headline),
            "plain_english_steps": plain_english_steps,
            "hearthroom": hearthroom,
            "rating": rating,
            "url_provenance": url_provenance,
            "hidden_behaviors_uncovered": list(self.hidden_behaviors),
            "effects": effect_dicts,
            "effect_types": effect_types,
            "system_changes": system_changes,
            "extracted_iocs": extracted_iocs,
            "recommendation": recommendation,
            "deception_indicators": {
                "visual_spoofing_detected": bool(self.pillar_a.get("spoof_flags")),
                "obfuscation_layers_unwrapped": int(self.pillar_b.get("max_layer_depth", 0)),
                "prompt_injection_immune": True,
                "quarantined_comments_count": self.quarantined_comments_count,
                "decoy_echo_count": self.decoy_echo_count,
            },
            "pillar_b": self.pillar_b,
        }


# ============================================================================
# Public Entrypoints: translate() & analyze_pillar_c()
# ============================================================================


def translate(
    pillar_b_report: dict[str, Any],
    *,
    root_ast: hs_parser.Script | None = None,
) -> dict[str, Any]:
    """Compile a Pillar B report into canonical Effect IR and plain-English explanation."""
    return _SemanticTranslator(pillar_b_report, root_ast=root_ast).run()


def analyze_pillar_c(
    raw_bytes: bytes | str,
    *,
    serialize_ast: bool = False,
) -> dict[str, Any]:
    """Unified Pillar C entrypoint: runs Pillar A -> Pillar B -> Pillar C deterministically."""
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")
    pillar_b, root_ast = hs_deobf.analyze_pillar_b(
        data, serialize_ast=serialize_ast, return_ast=True
    )
    return translate(pillar_b, root_ast=root_ast)
