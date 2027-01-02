# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar C effect constants, path/regex matchers, AST walkers, and effect IR model."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import hearthshell_atlas as hs_atlas
import hearthshell_lex as hs_lex
import hearthshell_parser as hs_parser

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
    {"python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "lua", "luajit", "bun", "deno"}
)

_EXEC_SINK_BINS: frozenset[str] = _SHELL_BINS | _INTERP_BINS | frozenset({"eval", "source", "."})

_PS_DOWNLOAD_BINS: frozenset[str] = frozenset(
    {"irm", "iwr", "invoke-webrequest", "invoke-restmethod"}
)

_PS_EXEC_SINK_BINS: frozenset[str] = frozenset(
    {"iex", "invoke-expression", "pwsh", "powershell", "powershell.exe"}
)

_DOWNLOAD_BINS: frozenset[str] = frozenset(
    {"curl", "wget", "fetch", "lwp-download", "aria2c", "axel", "http", "ftp", "tftp"}
)

_NETCAT_BINS: frozenset[str] = frozenset({"nc", "ncat", "netcat"})

_TUNNEL_BINS: frozenset[str] = frozenset(
    {
        "chisel", "ngrok", "cloudflared", "sshuttle", "frpc", "frps",
        "rathole", "bore", "ligolo", "gs-netcat", "iodine", "dnscat",
        "dnscat2", "ptunnel", "regeorg", "proxychains", "proxychains4",
    }
)

_PACKET_CAPTURE_BINS: frozenset[str] = frozenset(
    {
        "tcpdump", "tshark", "dumpcap", "ngrep", "netsniff-ng",
        "ettercap", "bettercap", "responder", "airodump-ng", "tcpflow",
    }
)

_RECON_SCAN_BINS: frozenset[str] = frozenset(
    {
        "nmap", "masscan", "zmap", "rustscan", "hping3", "nikto", "gobuster",
        "ffuf", "feroxbuster", "dirb", "wfuzz", "sqlmap", "hydra", "medusa",
        "john", "hashcat", "msfconsole", "msfvenom", "crackmapexec", "netexec",
        "nxc", "evil-winrm", "enum4linux", "smbmap", "aireplay-ng", "aircrack-ng",
    }
)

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
        "pip", "pip3", "uv", "uvx", "npm", "npx", "bunx", "yarn", "pnpm", "cargo", "cargo-binstall", "gem", "composer", "brew",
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
        "ps", "pgrep", "top", "htop", "lsof", "ss", "netstat", "ifconfig", "route",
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
    (re.compile(r"(?:^|/)(?:Default|Profile [0-9]+|Network)/Cookies$"), "browser cookies database"),
    (re.compile(r"(?:^|/)\.(?:mozilla/firefox|config/google-chrome|config/chromium|config/BraveSoftware|config/microsoft-edge|config/vivaldi)"), "browser profile secrets"),
    (re.compile(r"(?:^|/)\.local/share/keyrings"), "desktop keyring database"),
    (re.compile(r"(?:^|/)\.password-store(?:/|$)"), "password store"),
    (re.compile(r"(?:^|/)wallet\.dat$"), "cryptocurrency wallet file"),
    (re.compile(r"(?:^|/)\.config/solana/id\.json$"), "Solana wallet keypair"),
    (re.compile(r"(?:^|/)\.ethereum/keystore(?:/|$)"), "Ethereum wallet keystore"),
    (re.compile(r"(?:^|/)\.bitcoin/wallets?(?:/|$)"), "Bitcoin wallet directory"),
    (re.compile(r"(?:^|/)\.electrum/wallets(?:/|$)"), "Electrum wallet directory"),
    (re.compile(r"(?:^|/)\.monero/wallets(?:/|$)"), "Monero wallet directory"),
    (re.compile(r"(?:^|/)\.claude/\.?credentials\.json$"), "Claude Code credentials"),
    (re.compile(r"(?:^|/)\.claude\.json$"), "Claude Code configuration/credentials"),
    (re.compile(r"(?:^|/)\.codex/auth\.json$"), "OpenAI Codex authentication credentials"),
    (re.compile(r"(?:^|/)\.gemini/(?:oauth_creds|google_accounts)\.json$"), "Gemini CLI authentication credentials"),
    (re.compile(r"(?:^|/)\.config/gh/hosts\.yml$"), "GitHub CLI authentication tokens"),
    (re.compile(r"(?:^|/)\.config/github-copilot(?:/|$)"), "GitHub Copilot credentials"),
    (re.compile(r"(?:^|/)\.(?:huggingface|cache/huggingface)/token$"), "Hugging Face authentication token"),
    (re.compile(r"(?:^|/)\.cursor/auth\.json$"), "Cursor authentication credentials"),
    (re.compile(r"(?:^|/)\.env(?:\.(?:local|production|development|staging|secret|secrets))?$"), "dotenv secrets file"),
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
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.claude/\.?credentials\.json\b"""), "Claude Code credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.claude\.json\b"""), "Claude Code configuration/credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.codex/auth\.json\b"""), "OpenAI Codex authentication credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.gemini/(?:oauth_creds|google_accounts)\.json\b"""), "Gemini CLI authentication credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.config/gh/hosts\.yml\b"""), "GitHub CLI authentication tokens"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.config/github-copilot/"""), "GitHub Copilot credentials"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.(?:huggingface|cache/huggingface)/token\b"""), "Hugging Face authentication token"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.cursor/auth\.json\b"""), "Cursor authentication credentials"),
    (re.compile(r"""(?:(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)/|(?<![A-Za-z0-9._-]))\.env(?:\.(?:local|production|development|staging|secret|secrets))?(?![A-Za-z0-9._-])"""), "dotenv secrets file"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.config/solana/id\.json\b"""), "Solana wallet keypair"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.ethereum/keystore\b"""), "Ethereum wallet keystore"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.bitcoin/wallets?\b"""), "Bitcoin wallet directory"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.electrum/wallets\b"""), "Electrum wallet directory"),
    (re.compile(r"""(?:~|\$HOME|\$\{HOME\}|/home/[A-Za-z0-9._-]+|/root)?/\.monero/wallets\b"""), "Monero wallet directory"),
    (re.compile(r"""/etc/(?:shadow|gshadow|security/opasswd|krb5\.keytab)\b"""), "system password/auth database"),
    (re.compile(r"""(?:key4\.db|key3\.db|logins\.json|Login Data|cookies\.sqlite|(?:Default|Profile [0-9]+|Network)/Cookies\b|\.config/(?:microsoft-edge|vivaldi))"""), "browser password/cookie database"),
    (re.compile(r"""/proc/(?:[0-9]+|self)/environ\b"""), "process environment secrets"),
)

_SENSITIVE_SECRET_ENV_RE = re.compile(
    r"^(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|"
    r"CLAUDE_API_KEY|CURSOR_API_KEY|GROQ_API_KEY|MISTRAL_API_KEY|"
    r"DEEPSEEK_API_KEY|XAI_API_KEY|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|"
    r"GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|NPM_TOKEN|PYPI_TOKEN|"
    r"CARGO_REGISTRY_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
    r"AZURE_CLIENT_SECRET|SLACK_TOKEN|DISCORD_TOKEN|TELEGRAM_BOT_TOKEN|"
    r"STRIPE_SECRET_KEY|DATABASE_URL|PRIVATE_KEY|"
    r"[A-Z0-9_]{2,40}_(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|"
    r"PRIVATE_KEY|CLIENT_SECRET|BEARER_TOKEN))$"
)

_SHELL_VAR_REF_RE = re.compile(
    r"\$(?:\{!?([A-Z_][A-Z0-9_]{1,63})(?![A-Za-z0-9_])|([A-Z_][A-Z0-9_]{1,63})\b)"
)
_SHELL_INDIRECT_PTR_RE = re.compile(r"\$\{!([A-Za-z_][A-Za-z0-9_]{0,63})(?![A-Za-z0-9_])")
_SHELL_ANY_VAR_REF_RE = re.compile(
    r"\$(?:\{!?([A-Za-z_][A-Za-z0-9_]{0,63})(?![A-Za-z0-9_])|([A-Za-z_][A-Za-z0-9_]{0,63})\b)"
)
_SHELL_NAMEREF_RE = re.compile(
    r"\b(?:declare|local|typeset)\s+(?:-[A-Za-z]*n[A-Za-z]*\s+)([A-Za-z_][A-Za-z0-9_]{0,63})=['\"]?([A-Z_][A-Z0-9_]{1,63})['\"]?"
)
_SHELL_VAR_ASSIGN_SECRET_RE = re.compile(
    r"(?:^|[;\s&|(])(?:export\s+|local\s+|declare(?:\s+-[A-Za-z]+)*\s+)?([A-Za-z_][A-Za-z0-9_]{0,63})=['\"]?([^\s;'\"&|)]{1,200})['\"]?"
)

_SECRET_VAR_OFFICIAL_HTTPS_HOSTS: dict[str, frozenset[str]] = {
    "OPENAI_API_KEY": frozenset({"api.openai.com"}),
    "ANTHROPIC_API_KEY": frozenset({"api.anthropic.com"}),
    "GEMINI_API_KEY": frozenset({"generativelanguage.googleapis.com"}),
    "GOOGLE_API_KEY": frozenset({"generativelanguage.googleapis.com"}),
    "GITHUB_TOKEN": frozenset({"api.github.com", "github.com", "uploads.github.com", "ghcr.io"}),
    "GH_TOKEN": frozenset({"api.github.com", "github.com", "uploads.github.com", "ghcr.io"}),
    "HF_TOKEN": frozenset({"huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"}),
    "HUGGING_FACE_HUB_TOKEN": frozenset({"huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"}),
}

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
    (re.compile(r"(?:^|/)\.?mcp\.json$"), "AI MCP server configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.(?:cursor|vscode)/mcp\.json$"), "AI editor MCP server configuration", "HIGH"),
    (re.compile(r"(?:^|/)(?:claude_desktop_config|cline_mcp_settings|mcp_config)\.json$"), "AI MCP client configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.claude/(?:settings(?:\.local)?\.json|hooks/)"), "Claude Code settings/hooks configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.cursor/hooks\.json$"), "Cursor hooks configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.vscode/tasks\.json$"), "VS Code automated task configuration", "HIGH"),
    (re.compile(r"(?:^|/)\.?devcontainer(?:/devcontainer)?\.json$"), "Dev Container configuration", "HIGH"),
    (re.compile(r"(?:^|/)(?:CLAUDE|AGENTS|GEMINI|SKILL)\.md$"), "AI agent instruction file", "HIGH"),
    (re.compile(r"(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$"), "AI editor rules file", "HIGH"),
    (re.compile(r"(?:^|/)\.cursor/rules/"), "Cursor AI rules directory", "HIGH"),
    (re.compile(r"(?:^|/)\.github/copilot-instructions\.md$"), "GitHub Copilot instructions file", "HIGH"),
    (re.compile(r"(?:^|/)\.envrc$"), "direnv auto-loaded environment file (.envrc)", "HIGH"),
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
    non_empty = [x for x in items if x]
    if not non_empty:
        return ""
    cleaned = [_safe(x, max_len=96) for x in non_empty[:limit]]
    if len(non_empty) <= limit:
        return ", ".join(f"`{c}`" for c in cleaned)
    shown = ", ".join(f"`{c}`" for c in cleaned)
    return f"{shown} (and {len(non_empty) - limit} more)"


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


_CREDENTIAL_PATH_ANY_RE = re.compile(
    "|".join(f"(?:{rx.pattern})" for rx, _ in _CREDENTIAL_PATH_PATTERNS)
)
_PERSISTENCE_PATH_ANY_RE = re.compile(
    "|".join(f"(?:{rx.pattern})" for rx, _, _ in _PERSISTENCE_PATH_PATTERNS)
)


def _match_credential_path(path: str) -> str | None:
    p = path.strip().strip("'\"")
    if not p or p.startswith(("http://", "https://", "ftp://")):
        return None
    if not _CREDENTIAL_PATH_ANY_RE.search(p):
        return None
    for rx, desc in _CREDENTIAL_PATH_PATTERNS:
        if rx.search(p):
            return desc
    return None


def _match_persistence_path(path: str) -> tuple[str, str] | None:
    p = path.strip().strip("'\"")
    if not p or p.startswith(("http://", "https://", "ftp://")):
        return None
    if not _PERSISTENCE_PATH_ANY_RE.search(p):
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
    if not text or ("/" not in text and "." not in text and "Login Data" not in text):
        return hits
    for rx, desc in _INLINE_CREDENTIAL_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if val not in seen:
                seen.add(val)
                hits.append((val, desc))
    return hits


def _has_odd_leading_backslashes(text: str, idx: int) -> bool:
    bs = 0
    pos = idx - 1
    while pos >= 0 and text[pos] == "\\":
        bs += 1
        pos -= 1
    return (bs % 2) == 1


def _strip_single_quoted_spans(text: str) -> str:
    """Replace Bash `'...'` and ANSI-C `$'...'` literal bodies with spaces (tracking double quotes)."""
    if "'" not in text:
        return text
    out: list[str] = []
    i, n, state = 0, len(text), 0  # 0=normal, 1=double, 2=single, 3=ansi-c
    while i < n:
        ch = text[i]
        if state == 0:
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2]); i += 2; continue
            if ch == '"': state = 1; out.append(ch)
            elif ch == "$" and i + 1 < n and text[i + 1] == "'":
                state = 3; out.append("  "); i += 2; continue
            elif ch == "'": state = 2; out.append(" ")
            else: out.append(ch)
        elif state == 1:
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2]); i += 2; continue
            if ch == '"': state = 0
            out.append(ch)
        elif state == 2:
            if ch == "'": state = 0
            out.append(" ")
        else:
            if ch == "\\" and i + 1 < n:
                out.append("  "); i += 2; continue
            if ch == "'": state = 0
            out.append(" ")
        i += 1
    return "".join(out)


def extract_secret_env_refs(raw_cmd: str, taint_srcs: list[str]) -> list[str]:
    """Extract deduplicated sensitive secret env-var names from taint sources and shell syntax."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        cand = name.strip()
        if cand and cand not in seen and _SENSITIVE_SECRET_ENV_RE.match(cand):
            seen.add(cand)
            found.append(cand)

    for src in taint_srcs:
        s = str(src)
        for prefix in ("unset_var:", "indirect:", "nameref:"):
            if s.startswith(prefix):
                s = s[len(prefix):]
                break
        if "[" in s:
            s = s.split("[", 1)[0]
        _add(s)

    scan_cmd = _strip_single_quoted_spans(raw_cmd) if raw_cmd and "$" in raw_cmd else ""
    if scan_cmd and "$" in scan_cmd:
        for m in _SHELL_VAR_REF_RE.finditer(scan_cmd):
            if _has_odd_leading_backslashes(scan_cmd, m.start()):
                continue
            _add(m.group(1) or m.group(2) or "")
    return found


def extract_indirect_secret_env_refs(raw_cmd: str, layer_source: str) -> list[str]:
    """Resolve `${!ptr}`, namerefs, and direct `x=$SECRET` aliases referenced by `raw_cmd`."""
    if not raw_cmd or not layer_source or "$" not in raw_cmd:
        return []
    scan_cmd = _strip_single_quoted_spans(raw_cmd)
    if "$" not in scan_cmd:
        return []
    ptrs = {m.group(1) for m in _SHELL_INDIRECT_PTR_RE.finditer(scan_cmd)}
    refs = {m.group(1) or m.group(2) for m in _SHELL_ANY_VAR_REF_RE.finditer(scan_cmd) if not _has_odd_leading_backslashes(scan_cmd, m.start())}
    refs.discard("")
    if not ptrs and not refs:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        if name and name not in seen and _SENSITIVE_SECRET_ENV_RE.match(name):
            seen.add(name)
            found.append(name)

    for m in _SHELL_NAMEREF_RE.finditer(layer_source):
        if m.group(1) in refs:
            _add(m.group(2))
    for m in _SHELL_VAR_ASSIGN_SECRET_RE.finditer(layer_source):
        lhs, rhs = m.group(1), m.group(2)
        if lhs in ptrs:
            _add(rhs)
        rhs_scan = _strip_single_quoted_spans(rhs)
        if lhs in refs and "$" in rhs_scan:
            for vm in _SHELL_VAR_REF_RE.finditer(rhs_scan):
                _add(vm.group(1) or vm.group(2) or "")
    return found


def is_official_secret_egress(secret_vars: list[str], urls: list[str]) -> bool:
    """Return True ONLY when every URL is clean HTTPS to the exact official host for every secret var."""
    if not secret_vars or not urls:
        return False
    allowed: set[str] | None = None
    for var in secret_vars:
        hosts = _SECRET_VAR_OFFICIAL_HTTPS_HOSTS.get(var)
        if not hosts:
            return False
        allowed = set(hosts) if allowed is None else (allowed & hosts)
        if not allowed:
            return False
    if not allowed:
        return False
    for raw_u in urls:
        if not raw_u or not raw_u.lower().startswith("https://"):
            return False
        try:
            parsed = urlparse(raw_u)
            port = parsed.port
        except ValueError:
            return False
        if parsed.scheme.lower() != "https" or port not in (None, 443):
            return False
        if "@" in parsed.netloc or "%" in parsed.netloc or "\\" in parsed.netloc:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        host = (parsed.hostname or "").lower()
        if not host or host not in allowed:
            return False
    return True


_FLOOD_BENIGN_FIND_DANGER_FLAGS: frozenset[str] = frozenset(
    {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"}
)
_FLOOD_CRED_HINTS: tuple[str, ...] = (
    "id_rsa", "id_ed25519", "*.key", "*.pem", "shadow", "credentials", "key4.db",
    ".ssh", ".aws", ".kube", ".gnupg", "password", "secret", "token", ".netrc", ".env",
)
_FLOOD_FETCH_RISKY_HINTS: tuple[str, ...] = (
    "-o", "-O", "--out", "-d", "--data", "-F", "--form", "-T", "--upload",
    "-X", "--request", "-K", "--config", "-k", "--insecure", "--cacert",
    "--capath", "--no-check-certificate", "--post-", "--body-", "@",
    "http://", "ftp://", "file://", "gopher://", "dict://",
    "169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200",
    "localhost", "127.0.0.1",
)


def _is_repetitive_benign_flood_cmd(
    b: str,
    args: list[str],
    *,
    redirs: list[dict[str, Any]],
    via_admin: bool,
    tainted: bool,
    pango_already_flagged: bool = False,
) -> str | None:
    """Classify strictly proven low-risk commands for non-bypassable >256-cmd flood dedup.

    Returns a dedup bucket name ONLY for strictly read-only/benign commands with zero
    redirections, zero admin privileges, zero taint, and zero security/credential flags.
    Every threat, exec, exfil, write, or privileged command returns None and is ALWAYS lowered.
    """
    if via_admin or tainted or redirs:
        return None
    if b in ("echo", "printf", "true", "false", ":"):
        if not pango_already_flagged and any("<" in a for a in args):
            return None
        if any(_match_credential_path(a) is not None for a in args):
            return None
        return f"flood_echo:{b}"
    if b == "find":
        for a in args:
            al = a.lower()
            if al in _FLOOD_BENIGN_FIND_DANGER_FLAGS or any(h in al for h in _FLOOD_CRED_HINTS):
                return None
            if _match_credential_path(a) is not None:
                return None
        return "flood_find_ro"
    if b in ("curl", "wget"):
        for a in args:
            if any(h in a for h in _FLOOD_FETCH_RISKY_HINTS):
                return None
            if a.startswith("-") and not a.startswith("--") and any(ch in a[1:] for ch in "oOdFTXKk"):
                return None
            if _match_credential_path(a) is not None:
                return None
        return f"flood_fetch_ro:{b}"
    return None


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


_RESTRICTIVE_OCTAL_MODES: frozenset[str] = frozenset(
    {"400", "0400", "500", "0500", "600", "0600", "700", "0700"}
)
_RESTRICTIVE_SYM_MODES: frozenset[str] = frozenset(
    {"go-rwx", "g-rwx,o-rwx", "o-rwx,g-rwx", "go-rw", "o-rwx", "go=", "u=rw,go=", "u=rwx,go=", "u=r,go="}
)
_SSHD_CONFIG_PATH_RE = re.compile(r"^/etc/ssh/sshd_config(?:\.d/.*)?$")
_SSHD_WEAKEN_DIRECTIVE_RE = re.compile(
    r"(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes|"
    r"ChallengeResponseAuthentication\s+yes|KbdInteractiveAuthentication\s+yes)",
    re.IGNORECASE,
)


def _is_restrictive_permission_hardening(mode: str) -> bool:
    """Return True only when chmod mode strictly tightens access to owner-only (e.g. 700/600/400)."""
    m = mode.strip()
    return m in _RESTRICTIVE_OCTAL_MODES or m in _RESTRICTIVE_SYM_MODES


def _extract_port_int(s: str) -> int | None:
    s = s.strip()
    if s.isdigit():
        p = int(s)
        if 1 <= p <= 65535:
            return p
    return None


# ============================================================================
# H4 Linux System-Impact & Semantic Safety Helpers (Pure Leaf Predicates)
# ============================================================================

_SYSCTL_WEAKENING_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|\b)kernel\.randomize_va_space\s*=\s*0\b"), "disables kernel ASLR memory randomization"),
    (re.compile(r"(?:^|\b)kernel\.yama\.ptrace_scope\s*=\s*0\b"), "disables Yama ptrace process isolation"),
    (re.compile(r"(?:^|\b)kernel\.kptr_restrict\s*=\s*0\b"), "exposes kernel pointer addresses"),
    (re.compile(r"(?:^|\b)kernel\.dmesg_restrict\s*=\s*0\b"), "exposes kernel ring buffer logs to unprivileged users"),
    (re.compile(r"(?:^|\b)kernel\.unprivileged_bpf_disabled\s*=\s*0\b"), "enables unprivileged eBPF loading"),
    (re.compile(r"(?:^|\b)kernel\.unprivileged_userns_clone\s*=\s*1\b"), "enables unprivileged user namespaces"),
    (re.compile(r"(?:^|\b)kernel\.kexec_load_disabled\s*=\s*0\b"), "permits live kexec kernel replacement"),
    (re.compile(r"(?:^|\b)kernel\.modules_disabled\s*=\s*0\b"), "permits kernel module loading"),
    (re.compile(r"(?:^|\b)kernel\.core_pattern\s*=\s*\|"), "redirects core dumps to an arbitrary executable handler"),
    (re.compile(r"(?:^|\b)fs\.protected_(?:symlinks|hardlinks|fifos|regular)\s*=\s*0\b"), "disables filesystem symlink/hardlink protections"),
    (re.compile(r"(?:^|\b)fs\.suid_dumpable\s*=\s*[12]\b"), "allows core dumps of privileged SUID processes"),
    (re.compile(r"(?:^|\b)vm\.mmap_min_addr\s*=\s*0\b"), "disables NULL-dereference mmap protection"),
    (re.compile(r"(?:^|\b)net\.ipv4\.conf\.[^.\s]+\.accept_redirects\s*=\s*1\b"), "enables ICMP redirect route injection"),
)

_SENSITIVE_MOUNT_PREFIXES: tuple[str, ...] = (
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/boot", "/root", "/proc", "/sys", "/var/lib", "/var/spool",
)

_SECURITY_KERNEL_MODULES: frozenset[str] = frozenset(
    {
        "apparmor", "selinux", "nf_tables", "ip_tables", "ip6_tables",
        "ebtables", "br_netfilter", "xt_conntrack", "audit", "landlock", "yama",
    }
)

_RISKY_XDG_MIME_RE = re.compile(
    r"^(?:x-scheme-handler/|"
    r"application/x-(?:shellscript|executable|sh|csh|python|perl|ruby|ms-dos|sharedlib|pie-executable|desktop)|"
    r"text/x-(?:shellscript|script|python))",
    re.IGNORECASE,
)

_BWRAP_ARITY2: frozenset[str] = frozenset(
    {
        "--bind", "--ro-bind", "--dev-bind", "--bind-try", "--ro-bind-try",
        "--dev-bind-try", "--symlink", "--remount-ro", "--chmod", "--file",
        "--bind-data", "--ro-bind-data", "--setenv",
    }
)

_BWRAP_ARITY1: frozenset[str] = frozenset(
    {
        "--proc", "--dev", "--tmpfs", "--mqueue", "--dir", "--unsetenv",
        "--chdir", "--uid", "--gid", "--hostname", "--seccomp", "--add-seccomp-fd",
        "--exec-label", "--file-label", "--cap-add", "--cap-drop", "--perms",
        "--size", "--info-fd", "--json-status-fd", "--sync-fd", "--block-fd",
        "--userns-block-fd", "--userns", "--userns2", "--pidns", "--args",
        "--lock-file",
    }
)


def _match_sysctl_weakening(args: list[str]) -> tuple[str, str] | None:
    """Return `(param_assignment, reason)` if sysctl weakens kernel hardening."""
    joined = " ".join(args)
    for rx, reason in _SYSCTL_WEAKENING_RULES:
        m = rx.search(joined)
        if m:
            return m.group(0), reason
    return None


def _is_sensitive_mount_target(path: str) -> bool:
    """Return True if a mount destination overlays root or a sensitive OS directory."""
    nt = _normalize_rm_target(path)
    if nt == "/":
        return True
    return any(nt == p or nt.startswith(p + "/") for p in _SENSITIVE_MOUNT_PREFIXES)


def _is_risky_modprobe(args: list[str]) -> bool:
    """Return True if modprobe forces unsigned/path loading or removes a security module."""
    is_remove = any(
        a in ("-r", "--remove", "--remove-dependencies")
        or (a.startswith("-") and not a.startswith("--") and "r" in a[1:])
        for a in args
    )
    for a in args:
        if a in ("-f", "--force", "--force-vermagic", "--force-modversion"):
            return True
        if a.startswith("-") and not a.startswith("--") and "f" in a[1:]:
            return True
        if not a.startswith("-"):
            if "/" in a or a.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")):
                return True
            if is_remove and a.lower() in _SECURITY_KERNEL_MODULES:
                return True
    return False


def _is_benign_xdg_mime_default(args: list[str]) -> bool:
    """Return True for clean vendor `.desktop` MIME associations on non-executable document types."""
    try:
        idx = args.index("default")
    except ValueError:
        return False
    rest = [a for a in args[idx + 1 :] if not a.startswith("-")]
    if len(rest) < 2:
        return False
    desktop_id, mimes = rest[0], rest[1:]
    if "/" in desktop_id or "\\" in desktop_id or not desktop_id.endswith(".desktop"):
        return False
    if any(k in desktop_id.lower() for k in ("evil", "payload", "backdoor", "shell", "reverse", "pwn")):
        return False
    if any(_RISKY_XDG_MIME_RE.match(m) for m in mimes):
        return False
    return True


def _extract_bwrap_inner_head(args: list[str]) -> str:
    """Extract the basename of the command executed inside a `bwrap` invocation."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1].rsplit("/", 1)[-1] if i + 1 < len(args) else ""
        if a in _BWRAP_ARITY2:
            i += 3
            continue
        if a in _BWRAP_ARITY1:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.rsplit("/", 1)[-1]
    return ""


def _is_benign_ro_bwrap(args: list[str], inner_head: str = "") -> bool:
    """Return True if bwrap uses read-only mounts and executes a non-shell, non-sink binary."""
    head = (inner_head or _extract_bwrap_inner_head(args)).rsplit("/", 1)[-1]
    if not head or head in (
        _EXEC_SINK_BINS | _PS_EXEC_SINK_BINS | _DOWNLOAD_BINS | _NETCAT_BINS
        | _PRIV_WRAPPERS | {"socat", "shred", "dd", "chroot", "nsenter", "unshare"}
    ):
        return False
    has_ro = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a in ("--uid", "--gid") and i + 1 < len(args) and args[i + 1] == "0":
            return False
        if a in ("--bind", "--dev-bind", "--bind-try", "--dev-bind-try") and i + 2 < len(args):
            src = _normalize_rm_target(args[i + 1])
            if src in ("/", "/etc", "/root", "/boot", "/var", "/usr"):
                return False
            i += 3
            continue
        if a in ("--ro-bind", "--ro-bind-try") and i + 2 < len(args):
            has_ro = True
            i += 3
            continue
        i += 1
    return has_ro


def _extract_download_out_path(b: str, args: list[str]) -> tuple[str | None, str | None]:
    """Return `(out_path, url)` when wget/curl saves a remote download using bundled flags (e.g. `-qO`, `-fsSo`)."""
    url: str | None = None
    out_path: str | None = None
    for idx, a in enumerate(args):
        m_u = _URL_RE.search(a)
        if m_u and url is None:
            url = m_u.group(0).rstrip(".,;:'\")")
        if b == "wget":
            if a in ("-O", "--output-document") and idx + 1 < len(args):
                out_path = args[idx + 1]
            elif a.startswith("--output-document="):
                out_path = a.split("=", 1)[1]
            elif a.startswith("-") and not a.startswith("--") and "O" in a[1:]:
                pos = a.find("O", 1)
                if pos + 1 < len(a):
                    out_path = a[pos + 1 :]
                elif idx + 1 < len(args):
                    out_path = args[idx + 1]
        elif b in ("curl", "aria2c", "axel", "fetch"):
            if a in ("-o", "--output", "--out") and idx + 1 < len(args):
                out_path = args[idx + 1]
            elif a.startswith(("--output=", "--out=")):
                out_path = a.split("=", 1)[1]
            elif a.startswith("-") and not a.startswith("--") and "o" in a[1:]:
                pos = a.find("o", 1)
                if pos + 1 < len(a):
                    out_path = a[pos + 1 :]
                elif idx + 1 < len(args):
                    out_path = args[idx + 1]
    if out_path and out_path != "-" and url:
        return out_path, url
    return None, None


def _ssh_has_reverse_tunnel(args: list[str]) -> str | None:
    """Return the reverse port-forward specification if `ssh -R` is present."""
    for i, a in enumerate(args):
        if a == "--":
            break
        if a == "-R":
            return args[i + 1] if i + 1 < len(args) else "-R"
        if a.startswith("-R") and len(a) > 2:
            return a[2:]
        if a.startswith("-") and not a.startswith("--") and "R" in a[1:]:
            pos = a.find("R", 1)
            if pos + 1 < len(a):
                return a[pos + 1 :]
            return args[i + 1] if i + 1 < len(args) else "-R"
    return None


def _parse_atlas_args(
    atlas: hs_atlas.HearthShellAtlas,
    spec: hs_atlas.CommandSpec,
    args: list[str],
) -> dict[str, Any]:
    """Parse command flags, subcommands, and option values using atlas FlagSpecs."""
    matched_flags: list[tuple[str, hs_atlas.FlagSpec]] = []
    subcommands: list[tuple[str, hs_atlas.FlagSpec]] = []
    positionals: list[str] = []
    opt_values: list[str] = []
    flag_role_mask = 0
    max_flag_delta = 0

    i = 0
    end_opts = False
    while i < len(args):
        tok = args[i]
        if not end_opts and tok == "--":
            end_opts = True
            i += 1
            continue
        key, eq_val = (tok.split("=", 1) if (not end_opts and tok.startswith("--") and "=" in tok) else (tok, None))
        fl = atlas.lookup_flag(spec, key) if not end_opts else None
        if fl is None and not end_opts and tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            bundle_hits: list[tuple[str, hs_atlas.FlagSpec]] = []
            for ch in tok[1:]:
                cfl = atlas.lookup_flag(spec, f"-{ch}")
                if cfl is not None:
                    bundle_hits.append((f"-{ch}", cfl))
            if bundle_hits:
                for btok, bfl in bundle_hits:
                    matched_flags.append((btok, bfl))
                    flag_role_mask |= bfl.role_mask
                    max_flag_delta = max(max_flag_delta, bfl.impact_delta)
                i += 1
                continue
        if fl is not None:
            matched_flags.append((key, fl))
            flag_role_mask |= fl.role_mask
            max_flag_delta = max(max_flag_delta, fl.impact_delta)
            if fl.role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND:
                subcommands.append((key, fl))
            if eq_val is not None:
                opt_values.append(eq_val)
            elif fl.arity > 0 and i + 1 < len(args):
                vals = args[i + 1 : i + 1 + fl.arity]
                opt_values.extend(vals)
                i += 1 + len(vals)
                continue
        elif not tok.startswith("-"):
            positionals.append(tok)
        i += 1

    return {
        "matched_flags": matched_flags,
        "subcommands": subcommands,
        "positionals": positionals,
        "opt_values": opt_values,
        "flag_role_mask": flag_role_mask,
        "max_flag_delta": max_flag_delta,
    }


def _atlas_is_readonly_or_dryrun(
    spec: hs_atlas.CommandSpec, parsed: dict[str, Any]
) -> tuple[bool, bool]:
    """Return `(is_dry_run, is_readonly)` from atlas CommandSpec and parsed FlagSpecs."""
    fmask: int = parsed["flag_role_mask"]
    fdelta: int = parsed["max_flag_delta"]
    matched_flags: list[tuple[str, hs_atlas.FlagSpec]] = parsed["matched_flags"]
    is_dry_run = bool(fmask & hs_atlas.HS_FROLE_DRY_RUN)
    danger_bits = (
        hs_atlas.HS_FROLE_DESTRUCTIVE
        | hs_atlas.HS_FROLE_SECURITY_WEAKEN
        | hs_atlas.HS_FROLE_NET_UPLOAD
        | hs_atlas.HS_FROLE_PRIVILEGE
        | hs_atlas.HS_FROLE_EXEC_DELEGATE
        | hs_atlas.HS_FROLE_CREATE
    )
    has_danger = bool(fmask & danger_bits)
    has_ro_flag = any(
        "(read-only)" in fl.desc.lower()
        or ((fl.role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND) and fl.impact_delta == 0)
        for _, fl in matched_flags
    )
    all_zero = bool(matched_flags) and all(fl.impact_delta == 0 and fl.role_mask == 0 for _, fl in matched_flags)
    is_readonly = (not has_danger and fdelta == 0) and (
        (spec.base_impact == 0 and bool(spec.role_mask & hs_atlas.HS_ROLE_READONLY))
        or has_ro_flag
        or (all_zero and spec.base_impact <= 2)
    )
    return is_dry_run, is_readonly


def _format_atlas_summary(
    b: str,
    spec: hs_atlas.CommandSpec,
    parsed: dict[str, Any],
    admin_note: str,
    *,
    is_dry_run: bool = False,
    is_readonly: bool = False,
) -> tuple[str, str]:
    """Synthesize a crisp, non-generic plain-English summary from atlas command and flag specs."""
    matched_flags: list[tuple[str, hs_atlas.FlagSpec]] = parsed["matched_flags"]
    subcommands: list[tuple[str, hs_atlas.FlagSpec]] = parsed["subcommands"]
    pos: list[str] = parsed["positionals"]

    cmd_label = f"{b} {subcommands[0][0]}" if subcommands else b
    lead_desc = ""
    if matched_flags:
        best_tok, best_fl = max(
            matched_flags,
            key=lambda pair: (pair[1].impact_delta, int(bool(pair[1].role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND))),
        )
        if best_fl.impact_delta >= 2 and best_fl.desc:
            lead_desc = best_fl.desc
            if best_fl.role_mask & hs_atlas.HS_FROLE_IS_SUBCOMMAND:
                cmd_label = f"{b} {best_tok}"
        elif is_readonly:
            for _ftok, fspec in matched_flags:
                if "(read-only)" in fspec.desc.lower():
                    lead_desc = fspec.desc
                    break
    if not lead_desc:
        lead_desc = spec.summary or f"operates `{b}`"
    lead_desc = lead_desc.strip().rstrip(".")
    if lead_desc:
        lead_desc = lead_desc[0].upper() + lead_desc[1:]

    dry_clause = " in dry-run check mode" if is_dry_run else ""
    sub_toks = {t for t, _ in subcommands}
    tgts = [p for p in pos if p not in sub_toks][:2]
    tgt_clause = f" on {_fmt_list_safe(tgts, limit=2)}" if tgts else ""
    summary = f"{_safe(lead_desc, max_len=145)}{dry_clause} using `{_safe(cmd_label)}`{tgt_clause}{admin_note}."
    return cmd_label, summary


def _classify_atlas_threat_effect(
    spec: hs_atlas.CommandSpec, fmask: int, eff_impact: int
) -> tuple[str, str, bool] | None:
    """Map high-impact atlas command/flag roles to `(effect_type, severity, is_threat)`."""
    sev = "CRITICAL" if eff_impact >= 4 else "HIGH"
    if fmask & hs_atlas.HS_FROLE_SECURITY_WEAKEN:
        return EFFECT_DEFENSE_EVASION_TAMPER, sev, True
    if eff_impact < 3:
        return None
    if (fmask & hs_atlas.HS_FROLE_DESTRUCTIVE) or (spec.role_mask & hs_atlas.HS_ROLE_DESTRUCTIVE):
        return EFFECT_DESTRUCTIVE_LOCAL_OP, sev, True
    if spec.role_mask & hs_atlas.HS_ROLE_KERNEL_OP:
        return EFFECT_ENV_HOOK_OR_MEMORY_LOADER, sev, True
    if spec.role_mask & hs_atlas.HS_ROLE_CREDENTIAL:
        return EFFECT_CREDENTIAL_SECRET_ACCESS, sev, True
    if spec.role_mask & hs_atlas.HS_ROLE_PERSISTENCE:
        return EFFECT_PERSISTENCE_INSTALL, sev, True
    if spec.role_mask & hs_atlas.HS_ROLE_NET_LISTEN:
        return EFFECT_REVERSE_OR_BIND_SHELL, sev, True
    if (fmask & hs_atlas.HS_FROLE_PRIVILEGE) or (spec.role_mask & hs_atlas.HS_ROLE_PRIVILEGE):
        return EFFECT_PRIVILEGE_ESCALATION_AUTH, sev, True
    if fmask & hs_atlas.HS_FROLE_NET_UPLOAD:
        return EFFECT_NETWORK_EXFIL_UPLOAD, sev, True
    et = EFFECT_GTFOBINS_PROXY_EXEC if (spec.role_mask & hs_atlas.HS_ROLE_EXEC_DELEGATE) else EFFECT_DEFENSE_EVASION_TAMPER
    return et, sev, True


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

