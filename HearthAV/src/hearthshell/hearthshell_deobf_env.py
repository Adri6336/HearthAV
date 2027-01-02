# SPDX-License-Identifier: GPL-2.0-only
"""HearthShell Pillar B abstract values, environment, glob/IFS/pattern ops, and arithmetic evaluator."""

from __future__ import annotations

import bz2
import lzma
import re
import zlib
from dataclasses import dataclass, field
from typing import Any

import hearthshell_parser as hs_parser

# ============================================================================
# Hard Anti-DoS Resource Budgets
# ============================================================================

MAX_UNWRAP_LAYERS = 16
MAX_DECOMPRESSED_BYTES = 524_288  # 512 KiB
MAX_DECOMPRESSION_RATIO = 100.0
MAX_BRACE_EXPANSIONS = 64
MAX_EVAL_STEPS = 4096
MAX_EXTRACTED_ARTIFACTS = 32
MAX_NAMEREF_DEPTH = 8
MAX_FUNC_CALL_DEPTH = 8
MAX_STRING_LEN = 524_288
MAX_PRINTF_WIDTH = 4096

# ============================================================================
# Static Embedded Linux Binary Dictionary (ZERO Host Filesystem Access!)
# ============================================================================

_CORE_LINUX_TOOLS: tuple[str, ...] = (
    "sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "csh", "tcsh", "fish",
    "curl", "wget", "fetch", "lwp-download", "aria2c", "axel", "http",
    "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "rsync",
    "ftp", "tftp", "dig", "nslookup", "host", "ping", "ping6", "traceroute",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs",
    "lua", "tclsh", "wish", "java", "awk", "gawk", "mawk", "nawk", "sed",
    "base64", "base32", "basenc", "xxd", "hexdump", "od", "strings", "uudecode",
    "uuencode", "rev", "tac", "tr", "cut", "paste", "join", "fold", "fmt",
    "gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat",
    "lzma", "unlzma", "lzcat", "zstd", "unzstd", "tar", "zip", "unzip", "7z",
    "openssl", "gpg", "gpg2", "ssh-keygen", "ssh-agent", "ssh-add",
    "cat", "echo", "printf", "head", "tail", "tee", "nl", "wc", "sort", "uniq",
    "grep", "egrep", "fgrep", "rg", "find", "locate", "xargs", "which", "whereis",
    "ls", "dir", "vdir", "pwd", "cd", "cp", "mv", "rm", "ln", "mkdir", "rmdir",
    "touch", "stat", "file", "readlink", "realpath", "basename", "dirname",
    "chmod", "chown", "chgrp", "umask", "chattr", "lsattr", "setfacl", "getfacl",
    "dd", "shred", "wipefs", "mkfs", "fdisk", "parted", "mount", "umount",
    "mkfifo", "mknod", "mktemp", "install", "split", "csplit", "comm", "diff",
    "env", "nohup", "setsid", "timeout", "nice", "renice", "ionice", "stdbuf",
    "sudo", "su", "pkexec", "doas", "chroot", "unshare", "nsenter", "bwrap",
    "crontab", "at", "batch", "systemctl", "service", "journalctl", "loginctl",
    "iptables", "ip6tables", "nft", "ufw", "firewall-cmd", "setenforce", "sestatus",
    "ps", "pgrep", "pkill", "kill", "killall", "top", "htop", "lsof", "ss", "netstat",
    "ip", "ifconfig", "route", "arp", "nmcli", "iwconfig",
    "id", "whoami", "who", "w", "users", "groups", "uname", "hostname", "hostnamectl",
    "date", "uptime", "sleep", "true", "false", "yes", "seq", "expr", "bc", "dc",
    "clear", "reset", "tput", "stty", "tty", "script", "screen", "tmux", "expect",
    "gcc", "cc", "g++", "clang", "ld", "as", "ar", "nm", "objdump", "readelf", "strip",
    "make", "cmake", "ninja", "git", "svn", "hg", "patch",
    "apt", "apt-get", "apt-cache", "dpkg", "yum", "dnf", "rpm", "pacman", "apk", "snap",
    "pip", "pip3", "npm", "npx", "yarn", "cargo", "go", "gem", "composer",
    "docker", "podman", "kubectl", "helm", "ctr", "crictl",
    "vi", "vim", "nvim", "nano", "ed", "less", "more", "man", "info",
    "passwd", "chpasswd", "useradd", "usermod", "userdel", "groupadd", "visudo",
    "dmesg", "lsmod", "modprobe", "insmod", "rmmod", "sysctl", "ldconfig", "ldd",
    "dircolors", "direnv", "pyenv", "rbenv", "starship", "zoxide", "brew",
    "xclip", "xsel", "wl-copy", "wl-paste", "xdg-open", "notify-send",
)

_SBIN_ONLY_TOOLS: tuple[str, ...] = (
    "iptables", "ip6tables", "nft", "ufw", "sysctl", "modprobe", "insmod", "rmmod",
    "ldconfig", "useradd", "usermod", "userdel", "groupadd", "visudo", "chpasswd",
    "fdisk", "parted", "mkfs", "mkfs.ext4", "wipefs", "mount", "umount", "chroot",
    "service", "ifconfig", "route", "arp", "ip", "reboot", "shutdown", "poweroff",
)


def _build_canonical_binary_catalog() -> tuple[str, ...]:
    paths: set[str] = set()
    for tool in _CORE_LINUX_TOOLS:
        paths.add(f"/usr/bin/{tool}")
        paths.add(f"/bin/{tool}")
    for tool in _SBIN_ONLY_TOOLS:
        paths.add(f"/usr/sbin/{tool}")
        paths.add(f"/sbin/{tool}")
    # Also include common /usr/local/bin and Homebrew paths for completeness
    for tool in ("brew", "starship", "zoxide", "direnv", "python3", "node", "curl"):
        paths.add(f"/usr/local/bin/{tool}")
    return tuple(sorted(paths))


CANONICAL_LINUX_BINARIES: tuple[str, ...] = _build_canonical_binary_catalog()
_CANONICAL_BASENAMES: frozenset[str] = frozenset(_CORE_LINUX_TOOLS) | frozenset(_SBIN_ONLY_TOOLS)

# ============================================================================
# Security Catalogs (RS-01, RS-02, RS-05, H4)
# ============================================================================

ENV_HOOK_CATALOG: dict[str, str] = {
    "LD_PRELOAD": "linker",
    "LD_AUDIT": "linker",
    "LD_LIBRARY_PATH": "linker",
    "BASH_ENV": "shell_hook",
    "ENV": "shell_hook",
    "PROMPT_COMMAND": "shell_hook",
    "PS4": "shell_hook",
    "CDPATH": "path_hijack",
    "PATH": "path_hijack",
    "PYTHONPATH": "runtime_hook",
    "PYTHONSTARTUP": "runtime_hook",
    "NODE_OPTIONS": "runtime_hook",
    "PERL5OPT": "runtime_hook",
    "PERL5LIB": "runtime_hook",
    "RUBYOPT": "runtime_hook",
    "RUBYLIB": "runtime_hook",
    "GIT_SSH_COMMAND": "tool_hook",
    "GIT_PAGER": "tool_hook",
    "GIT_EDITOR": "tool_hook",
    "EDITOR": "tool_hook",
    "VISUAL": "tool_hook",
    "PAGER": "tool_hook",
    "LESSOPEN": "tool_hook",
    "LESSCLOSE": "tool_hook",
    "SSH_ASKPASS": "tool_hook",
}

_SCRIPT_BEARING_ENV_HOOKS: frozenset[str] = frozenset(
    {"BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4", "GIT_SSH_COMMAND"}
)

_SENSITIVE_SHADOW_COMMANDS: frozenset[str] = frozenset(
    {
        "sudo", "su", "ssh", "gpg", "gpg2", "curl", "wget",
        "ssh-agent", "direnv", "pyenv", "rbenv", "starship", "zoxide", "brew", "dircolors",
        "ls", "cd", "passwd", "scp", "git", "apt", "apt-get", "docker", "kubectl",
        "python", "python3", "sh", "bash", "eval", "source",
    }
)

_SHELL_INTERPRETERS: frozenset[str] = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"}
)

_EMBEDDED_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python2", "python3", "perl", "node", "nodejs", "ruby", "php"}
)

_REMOTE_FETCH_CMDS: frozenset[str] = frozenset(
    {"curl", "wget", "fetch", "lwp-download", "aria2c", "axel", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp"}
)

_RUNTIME_PROBE_CMDS: frozenset[str] = frozenset(
    {
        "uname", "id", "whoami", "hostname", "hostnamectl", "date", "uptime",
        "ps", "env", "printenv", "dmidecode", "lscpu", "ip", "ifconfig", "arp",
        "lsblk", "blkid", "who", "w", "users", "groups", "tty", "mktemp", "uuidgen",
    }
)

_WRAPPER_CMDS: frozenset[str] = frozenset(
    {
        "env", "nohup", "timeout", "sudo", "su", "pkexec", "doas",
        "command", "builtin", "exec", "setsid", "nice", "ionice", "stdbuf", "time",
        "busybox", "coproc", "taskset", "chrt", "numactl", "nsenter", "systemd-run",
        "script", "bwrap", "unshare", "chroot", "expect",
    }
)

# RS-05: Strict per-AST-node benign eval idiom allowlist
BENIGN_EVAL_ALLOWLIST: frozenset[tuple[str, tuple[str, ...]]] = frozenset(
    {
        ("ssh-agent", ("-s",)),
        ("ssh-agent", ("-c",)),
        ("ssh-agent", ()),
        ("direnv", ("hook", "bash")),
        ("direnv", ("hook", "zsh")),
        ("pyenv", ("init", "-")),
        ("pyenv", ("init", "--path")),
        ("pyenv", ("virtualenv-init", "-")),
        ("rbenv", ("init", "-")),
        ("rbenv", ("init", "-", "bash")),
        ("starship", ("init", "bash")),
        ("starship", ("init", "zsh")),
        ("zoxide", ("init", "bash")),
        ("zoxide", ("init", "zsh")),
        ("/opt/homebrew/bin/brew", ("shellenv",)),
        ("/home/linuxbrew/.linuxbrew/bin/brew", ("shellenv",)),
        ("brew", ("shellenv",)),
        ("dircolors", ("-b",)),
        ("dircolors", ("-c",)),
        ("dircolors", ()),
    }
)

_BENIGN_SOURCE_PATHS: frozenset[str] = frozenset(
    {
        "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc",
        "/home/user/.bashrc", "/home/user/.bash_profile", "/home/user/.profile", "/home/user/.zshrc",
        "/etc/profile", "/etc/bashrc", "/etc/bash.bashrc",
        "venv/bin/activate", ".venv/bin/activate", "./venv/bin/activate", "./.venv/bin/activate",
        "env/bin/activate", ".env/bin/activate",
    }
)

_UNTRUSTED_PATH_PREFIXES: tuple[str, ...] = (
    "/tmp", "/var/tmp", "/dev/shm", ".", "./", "~", "/run/shm",
)

_BASH_FUNC_RE = re.compile(r"^BASH_FUNC_([A-Za-z0-9_.-]+)%%$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ARITH_EMBED_HINT_RE = re.compile(r"\$\(|`")


# ============================================================================
# Safe Bounded Decompression (Bomb Detection)
# ============================================================================


class _DecompressionBombError(Exception):
    def __init__(self, reason: str, compressed_len: int, produced_len: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.compressed_len = compressed_len
        self.produced_len = produced_len


def _safe_decompress_stream(data: bytes, kind: str) -> bytes:
    """Decompress gzip/zlib/bzip2/lzma strictly within 512 KiB and 100:1 ratio caps."""
    in_len = len(data)
    if in_len == 0:
        return b""

    if kind == "gzip":
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif kind == "zlib":
        dec = zlib.decompressobj(zlib.MAX_WBITS)
    elif kind == "zlib_auto":
        dec = zlib.decompressobj(zlib.MAX_WBITS | 32)
    elif kind == "deflate_raw":
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
    elif kind == "bzip2":
        dec = bz2.BZ2Decompressor()
    elif kind == "lzma":
        dec = lzma.LZMADecompressor(memlimit=32 * 1024 * 1024)
    else:
        raise ValueError(f"Unsupported decompression kind: {kind}")

    out_chunks: list[bytes] = []
    total_out = 0
    chunk_size = 4096
    pos = 0

    def _check_limits(extra: int) -> None:
        nonlocal total_out
        total_out += extra
        if total_out > MAX_DECOMPRESSED_BYTES:
            raise _DecompressionBombError(
                f"{kind}:decompressed_bytes_exceeded_512kib", in_len, total_out
            )
        if total_out >= 2048 and in_len > 0 and (total_out / in_len) > MAX_DECOMPRESSION_RATIO:
            raise _DecompressionBombError(
                f"{kind}:decompression_ratio_exceeded_100x", in_len, total_out
            )

    while pos < in_len:
        piece = data[pos : pos + chunk_size]
        pos += chunk_size
        remaining_cap = MAX_DECOMPRESSED_BYTES - total_out + 1
        if kind in ("gzip", "zlib", "zlib_auto", "deflate_raw"):
            out = dec.decompress(piece, remaining_cap)
            if out:
                out_chunks.append(out)
                _check_limits(len(out))
            while dec.unconsumed_tail:
                rem = MAX_DECOMPRESSED_BYTES - total_out + 1
                more = dec.decompress(dec.unconsumed_tail, rem)
                if not more:
                    break
                out_chunks.append(more)
                _check_limits(len(more))
        else:
            try:
                out = dec.decompress(piece, max_length=remaining_cap)
            except lzma.LZMAError as exc:
                if "memory" in str(exc).lower():
                    raise _DecompressionBombError(
                        f"{kind}:memlimit_exceeded_32mib", in_len, total_out
                    ) from exc
                raise
            if out:
                out_chunks.append(out)
                _check_limits(len(out))
            while not dec.eof and getattr(dec, "needs_input", True) is False:
                rem = MAX_DECOMPRESSED_BYTES - total_out + 1
                try:
                    more = dec.decompress(b"", max_length=rem)
                except lzma.LZMAError as exc:
                    if "memory" in str(exc).lower():
                        raise _DecompressionBombError(
                            f"{kind}:memlimit_exceeded_32mib", in_len, total_out
                        ) from exc
                    raise
                if not more:
                    break
                out_chunks.append(more)
                _check_limits(len(more))

    if kind in ("gzip", "zlib", "zlib_auto", "deflate_raw"):
        tail = dec.flush(MAX_DECOMPRESSED_BYTES - total_out + 1)
        if tail:
            out_chunks.append(tail)
            _check_limits(len(tail))

    return b"".join(out_chunks)


# ============================================================================
# Abstract Value (AbsVal) & Symbolic Environment (AbsEnv)
# ============================================================================


def _cap_str(s: str) -> str:
    return s[:MAX_STRING_LEN] if len(s) > MAX_STRING_LEN else s


@dataclass
class AbsVal:
    """Abstract symbolic value carrying concrete text + taint/provenance lattice."""

    text: str = ""
    known: bool = True
    tainted: bool = False
    taint_sources: set[str] = field(default_factory=set)
    raw_bytes: bytes | None = None
    alternatives: tuple[str, ...] = ()

    def copy(self) -> AbsVal:
        return AbsVal(
            text=self.text,
            known=self.known,
            tainted=self.tainted,
            taint_sources=set(self.taint_sources),
            raw_bytes=self.raw_bytes,
            alternatives=self.alternatives,
        )

    def has_hard_taint(self) -> bool:
        """True if tainted by runtime/remote/encrypted/unknown sources (not just unset_var)."""
        if not self.tainted:
            return False
        if not self.taint_sources:
            return not self.known
        return any(not src.startswith("unset_var:") for src in self.taint_sources)

    def has_only_unset_taint(self) -> bool:
        return self.tainted and bool(self.taint_sources) and all(
            src.startswith("unset_var:") for src in self.taint_sources
        )

    @staticmethod
    def concrete(text: str, raw_bytes: bytes | None = None) -> AbsVal:
        return AbsVal(text=_cap_str(text), known=True, tainted=False, raw_bytes=raw_bytes)

    @staticmethod
    def opaque(source: str, hint: str = "") -> AbsVal:
        return AbsVal(text=_cap_str(hint), known=False, tainted=True, taint_sources={source})

    @staticmethod
    def concat(vals: list[AbsVal]) -> AbsVal:
        if not vals:
            return AbsVal.concrete("")
        if len(vals) == 1:
            return vals[0].copy()
        text = _cap_str("".join(v.text for v in vals))
        taint_sources: set[str] = set()
        hard_tainted = False
        any_tainted = False
        all_known = True
        for v in vals:
            if v.tainted:
                any_tainted = True
                taint_sources.update(v.taint_sources)
                if v.has_hard_taint():
                    hard_tainted = True
            if not v.known:
                all_known = False
        # Empty unset-var splice (e.g. c${x}url -> "curl"): concrete text is still known
        # unless a hard taint or empty-only unset var dominates!
        effective_known = all_known or (bool(text) and not hard_tainted)
        effective_tainted = hard_tainted or (any_tainted and not text)
        return AbsVal(
            text=text,
            known=effective_known,
            tainted=effective_tainted,
            taint_sources=taint_sources if (effective_tainted or not effective_known) else set(),
        )


class AbsEnv:
    """Bounded Abstract Symbolic Bash Environment (Zero Host Environment Leakage)."""

    CANONICAL_DEFAULTS: dict[str, str] = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "SHELL": "/bin/bash",
        "HOME": "/home/user",
        "USER": "user",
        "IFS": " \t\n",
        "0": "bash",
        "_": "",
    }

    def __init__(self) -> None:
        self.vars: dict[str, AbsVal] = {
            k: AbsVal.concrete(v) for k, v in self.CANONICAL_DEFAULTS.items()
        }
        self.arrays: dict[str, dict[int, AbsVal]] = {}
        self.assoc_arrays: dict[str, dict[str, AbsVal]] = {}
        self.attrs: dict[str, set[str]] = {}
        self.namerefs: dict[str, str] = {}
        self.aliases: dict[str, str] = {}
        self.expand_aliases: bool = True  # Interactive terminal paste expands aliases
        self.functions: dict[str, Any] = {}
        self.positional_params: list[AbsVal] = []
        self.tainted_files: dict[str, set[str]] = {}
        self.written_files: dict[str, AbsVal] = {}
        self.fd_written: dict[int, AbsVal] = {}
        self.fd_tainted: dict[int, set[str]] = {}
        self.shadowed_commands: dict[str, list[dict[str, Any]]] = {}
        self.hashed_commands: dict[str, str] = {}
        self.exported_vars: set[str] = {"PATH", "SHELL", "HOME", "USER"}
        self.path_modified: bool = False
        self.last_exit_status: int = 0

    def clone(self, share_fs: bool = True) -> AbsEnv:
        c = AbsEnv.__new__(AbsEnv)
        c.vars = {k: v.copy() for k, v in self.vars.items()}
        c.arrays = {k: {idx: val.copy() for idx, val in arr.items()} for k, arr in self.arrays.items()}
        c.assoc_arrays = {
            k: {ak: val.copy() for ak, val in d.items()} for k, d in self.assoc_arrays.items()
        }
        c.attrs = {k: set(v) for k, v in self.attrs.items()}
        c.namerefs = dict(self.namerefs)
        c.aliases = dict(self.aliases)
        c.expand_aliases = self.expand_aliases
        c.functions = dict(self.functions)
        c.positional_params = [v.copy() for v in self.positional_params]
        if share_fs:
            # POSIX semantics: pipelines/subshells share the filesystem while isolating env vars
            c.tainted_files = self.tainted_files
            c.written_files = self.written_files
            c.fd_written = self.fd_written
            c.fd_tainted = self.fd_tainted
        else:
            c.tainted_files = {k: set(v) for k, v in self.tainted_files.items()}
            c.written_files = {k: v.copy() for k, v in self.written_files.items()}
            c.fd_written = {k: v.copy() for k, v in self.fd_written.items()}
            c.fd_tainted = {k: set(v) for k, v in self.fd_tainted.items()}
        c.shadowed_commands = {k: list(v) for k, v in self.shadowed_commands.items()}
        c.hashed_commands = dict(self.hashed_commands)
        c.exported_vars = set(self.exported_vars)
        c.path_modified = self.path_modified
        c.last_exit_status = self.last_exit_status
        return c

    @staticmethod
    def _parse_array_ref(spec: str) -> tuple[str, str] | None:
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", spec)
        if m:
            return m.group(1), m.group(2)
        return None

    def resolve_nameref(self, name: str) -> tuple[str, bool]:
        """Follow declare -n nameref chains safely (cycle-guarded). Returns (target, used_nameref)."""
        cur = name
        seen: set[str] = set()
        used = False
        for _ in range(MAX_NAMEREF_DEPTH):
            if cur in seen:
                break
            seen.add(cur)
            target = self.namerefs.get(cur)
            if not target:
                break
            used = True
            cur = target
            if "[" in cur and cur.endswith("]"):
                break
        return cur, used

    def is_set(self, name: str) -> bool:
        target, _ = self.resolve_nameref(name)
        arr_ref = self._parse_array_ref(target)
        if arr_ref is not None:
            aname, sub = arr_ref
            if aname in self.assoc_arrays:
                return sub in self.assoc_arrays[aname]
            if aname in self.arrays:
                idx = _safe_int_token(sub, max_digits=18)
                if idx is None:
                    return False
                arr = self.arrays[aname]
                if idx < 0 and arr:
                    idx = max(arr.keys()) + 1 + idx
                return idx in arr
            return False
        if target in ("@", "*", "#", "?", "-", "$", "!"):
            return True
        if target.isdigit() and target != "0":
            idx_v = _safe_int_token(target, max_digits=18)
            if idx_v is None:
                return False
            idx = idx_v - 1
            return 0 <= idx < len(self.positional_params)
        return (
            target in self.vars
            or target in self.arrays
            or target in self.assoc_arrays
        )

    def get_var(self, name: str) -> AbsVal:
        target, _ = self.resolve_nameref(name)
        arr_ref = self._parse_array_ref(target)
        if arr_ref is not None:
            aname, sub = arr_ref
            if "A" in self.attrs.get(aname, set()) or aname in self.assoc_arrays:
                d = self.assoc_arrays.get(aname, {})
                if sub in d:
                    return d[sub].copy()
                return AbsVal(text="", known=False, tainted=True, taint_sources={f"unset_var:{target}"})
            idx_v = _safe_int_token(sub, max_digits=18)
            idx = idx_v if idx_v is not None else 0
            if aname in self.arrays:
                arr = self.arrays[aname]
                if idx < 0 and arr:
                    idx = max(arr.keys()) + 1 + idx
                if idx in arr:
                    return arr[idx].copy()
                return AbsVal.concrete("")
            if idx == 0 and aname in self.vars:
                return self.vars[aname].copy()
            return AbsVal.concrete("")
        if target == "?":
            return AbsVal.concrete(str(self.last_exit_status))
        if target == "#":
            return AbsVal.concrete(str(len(self.positional_params)))
        if target == "$":
            return AbsVal.concrete("1000")
        if target in ("@", "*"):
            ifs = self.get_ifs()
            sep = ifs[0] if (target == "*" and ifs) else (" " if target == "@" else "")
            if not self.positional_params:
                return AbsVal.concrete("")
            parts: list[AbsVal] = []
            for i, p in enumerate(self.positional_params):
                if i > 0 and sep:
                    parts.append(AbsVal.concrete(sep))
                parts.append(p)
            return AbsVal.concat(parts)
        if target.isdigit() and target != "0":
            idx_v = _safe_int_token(target, max_digits=18)
            if idx_v is not None:
                idx = idx_v - 1
                if 0 <= idx < len(self.positional_params):
                    return self.positional_params[idx].copy()
            return AbsVal.concrete("")
        if target in self.vars:
            return self.vars[target].copy()
        if target in self.arrays and 0 in self.arrays[target]:
            return self.arrays[target][0].copy()
        if target in self.assoc_arrays and "0" in self.assoc_arrays[target]:
            return self.assoc_arrays[target]["0"].copy()
        return AbsVal(text="", known=False, tainted=True, taint_sources={f"unset_var:{target}"})

    def set_var(self, name: str, val: AbsVal, append: bool = False) -> None:
        # Unbound nameref (`declare -n ref; ref=target`) binds ref -> target;
        # bound nameref (`declare -n ref=target; ref=val`) assigns val to target!
        if "n" in self.attrs.get(name, set()) and name not in self.namerefs:
            self.namerefs[name] = val.text.strip()
            return
        target, _ = self.resolve_nameref(name)
        arr_ref = self._parse_array_ref(target)
        if arr_ref is not None:
            self.set_array_elem(arr_ref[0], arr_ref[1], val, append=append)
            return
        if "r" in self.attrs.get(target, set()) and target in self.vars:
            return
        # Apply declare -l / -u attributes
        var_attrs = self.attrs.get(target, set())
        new_val = val.copy()
        if "l" in var_attrs:
            new_val.text = new_val.text.lower()
        elif "u" in var_attrs:
            new_val.text = new_val.text.upper()

        if append and target in self.vars:
            old = self.vars[target]
            new_val = AbsVal.concat([old, new_val])
        self.vars[target] = new_val
        if target == "PATH":
            self.path_modified = True

    def unset_var(self, name: str) -> None:
        target, _ = self.resolve_nameref(name)
        self.vars.pop(target, None)
        self.arrays.pop(target, None)
        self.assoc_arrays.pop(target, None)
        self.namerefs.pop(name, None)

    def set_array(self, name: str, elements: list[AbsVal], append: bool = False) -> None:
        target, _ = self.resolve_nameref(name)
        if "A" in self.attrs.get(target, set()):
            d = self.assoc_arrays.setdefault(target, {}) if append else {}
            if not append:
                self.assoc_arrays[target] = d
            for i, el in enumerate(elements):
                d[str(i)] = el.copy()
            return
        if append and target in self.arrays:
            arr = self.arrays[target]
            next_idx = (max(arr.keys()) + 1) if arr else 0
        else:
            arr = {}
            self.arrays[target] = arr
            next_idx = 0
        for el in elements:
            arr[next_idx] = el.copy()
            next_idx += 1
        # Keep scalar view in sync with index 0
        if 0 in arr:
            self.vars[target] = arr[0].copy()

    def set_array_elem(self, name: str, subscript: str, val: AbsVal, append: bool = False) -> None:
        target, _ = self.resolve_nameref(name)
        if "A" in self.attrs.get(target, set()):
            d = self.assoc_arrays.setdefault(target, {})
            if append and subscript in d:
                d[subscript] = AbsVal.concat([d[subscript], val])
            else:
                d[subscript] = val.copy()
            return
        idx_v = _safe_int_token(subscript, max_digits=18)
        idx = idx_v if idx_v is not None else 0
        arr = self.arrays.setdefault(target, {})
        if idx < 0 and arr:
            idx = max(arr.keys()) + 1 + idx
        if idx < 0:
            idx = 0
        if append and idx in arr:
            arr[idx] = AbsVal.concat([arr[idx], val])
        else:
            arr[idx] = val.copy()
        if idx == 0:
            self.vars[target] = arr[0].copy()

    def get_array_all(self, name: str) -> list[AbsVal]:
        target, _ = self.resolve_nameref(name)
        if target in ("@", "*"):
            return [v.copy() for v in self.positional_params]
        if target in self.arrays:
            return [self.arrays[target][k].copy() for k in sorted(self.arrays[target].keys())]
        if target in self.assoc_arrays:
            return [self.assoc_arrays[target][k].copy() for k in sorted(self.assoc_arrays[target].keys())]
        if target in self.vars:
            return [self.vars[target].copy()]
        return []

    def get_array_keys(self, name: str) -> list[str]:
        target, _ = self.resolve_nameref(name)
        if target in self.arrays:
            return [str(k) for k in sorted(self.arrays[target].keys())]
        if target in self.assoc_arrays:
            return sorted(self.assoc_arrays[target].keys())
        if target in self.vars:
            return ["0"]
        return []

    def get_ifs(self) -> str:
        """Return live IFS string (default ' \\t\\n' if unset, '' if set to empty)."""
        if "IFS" not in self.vars:
            return " \t\n"
        return self.vars["IFS"].text

    def record_shadow(self, name: str, kind: str, detail: str, layer_id: int) -> None:
        self.shadowed_commands.setdefault(name, []).append(
            {"name": name, "kind": kind, "detail": detail[:256], "layer_id": layer_id}
        )


# ============================================================================
# Exact POSIX IFS Word Splitting & Linear Bash Glob Utilities
# ============================================================================


def split_posix_ifs(text: str, ifs: str) -> list[str]:
    """Exact POSIX/Bash IFS word splitting (RS-04).

    - IFS == "" disables splitting completely (returns [text] if text else []).
    - Whitespace IFS chars (' ', '\\t', '\\n') coalesce and trim leading/trailing.
    - Non-whitespace IFS chars do NOT coalesce consecutive delimiters.
    """
    if not text:
        return []
    if ifs == "":
        return [text]

    ifs_ws = {c for c in ifs if c in (" ", "\t", "\n")}
    ifs_nonws = {c for c in ifs if c not in (" ", "\t", "\n")}

    i = 0
    n = len(text)
    # Trim leading IFS whitespace
    while i < n and text[i] in ifs_ws:
        i += 1
    if i >= n:
        return []

    fields: list[str] = []
    cur: list[str] = []

    while i < n:
        ch = text[i]
        if ch in ifs_ws:
            # Consume consecutive IFS whitespace
            while i < n and text[i] in ifs_ws:
                i += 1
            if i < n and text[i] in ifs_nonws:
                # Whitespace adjacent to non-whitespace IFS counts as part of that single delimiter
                i += 1
                while i < n and text[i] in ifs_ws:
                    i += 1
                fields.append("".join(cur))
                cur.clear()
            elif i < n:
                fields.append("".join(cur))
                cur.clear()
            else:
                # Trailing IFS whitespace
                fields.append("".join(cur))
                cur.clear()
                return fields
        elif ch in ifs_nonws:
            fields.append("".join(cur))
            cur.clear()
            i += 1
            # Consume trailing IFS whitespace after non-ws delimiter
            while i < n and text[i] in ifs_ws:
                i += 1
            if i >= n:
                # Trailing single non-ws delimiter in Bash does not create extra empty field
                return fields
        else:
            cur.append(ch)
            i += 1

    if cur:
        fields.append("".join(cur))
    return fields


def _safe_int_token(s: str, base: int = 10, max_digits: int = 64) -> int | None:
    """Parse an untrusted integer token safely without hitting Python's int_max_str_digits DoS."""
    t = s.strip()
    if not t:
        return None
    sign = 1
    if t[0] in ("+", "-"):
        if t[0] == "-":
            sign = -1
        t = t[1:]
    if not t or len(t) > max_digits:
        return None
    try:
        return sign * int(t, base)
    except ValueError:
        return None


def _compile_bash_glob(
    pattern: str,
) -> tuple[list[tuple[str, Any]], int, int]:
    """Compile a Bash glob (*, ?, [...], \\) into an exact Thompson-NFA token list.

    Consecutive '*' collapse into a single STAR so epsilon-closure is O(1).
    Returns (tokens, star_mask, non_star_mask). Zero regex backtracking (no ReDoS).
    """
    tokens: list[tuple[str, Any]] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            tokens.append(("LIT", pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            while i + 1 < n and pattern[i + 1] == "*":
                i += 1
            if not tokens or tokens[-1][0] != "STAR":
                tokens.append(("STAR", None))
            i += 1
            continue
        if ch == "?":
            tokens.append(("QMARK", None))
            i += 1
            continue
        if ch == "[":
            j = i + 1
            neg = False
            if j < n and pattern[j] in ("!", "^"):
                neg = True
                j += 1
            chars: set[str] = set()
            ranges: list[tuple[str, str]] = []
            first = True
            closed = False
            while j < n:
                if pattern[j] == "]" and not first:
                    closed = True
                    j += 1
                    break
                first = False
                if pattern[j] == "\\" and j + 1 < n:
                    c1 = pattern[j + 1]
                    j += 2
                else:
                    c1 = pattern[j]
                    j += 1
                if j + 1 < n and pattern[j] == "-" and pattern[j + 1] != "]":
                    j += 1
                    if pattern[j] == "\\" and j + 1 < n:
                        c2 = pattern[j + 1]
                        j += 2
                    else:
                        c2 = pattern[j]
                        j += 1
                    if ord(c1) <= ord(c2):
                        ranges.append((c1, c2))
                    else:
                        chars.add(c1)
                        chars.add("-")
                        chars.add(c2)
                else:
                    chars.add(c1)
            if closed:
                tokens.append(("CLASS", (neg, frozenset(chars), tuple(ranges))))
                i = j
                continue
        tokens.append(("LIT", ch))
        i += 1

    star_mask = 0
    non_star_mask = 0
    for idx, (kind, _arg) in enumerate(tokens):
        bit = 1 << idx
        if kind == "STAR":
            star_mask |= bit
        else:
            non_star_mask |= bit
    return tokens, star_mask, non_star_mask


def _glob_tok_matches(kind: str, arg: Any, ch: str, slash_sensitive: bool) -> bool:
    if slash_sensitive and ch == "/" and not (kind == "LIT" and arg == "/"):
        return False
    if kind == "LIT":
        return ch == arg
    if kind == "QMARK":
        return True
    if kind == "CLASS":
        neg, chars, ranges = arg
        hit = (ch in chars) or any(lo <= ch <= hi for lo, hi in ranges)
        return (not hit) if neg else hit
    return False


def _glob_nfa_step(
    state: int,
    tokens: list[tuple[str, Any]],
    star_mask: int,
    non_star_mask: int,
    ch: str,
    slash_sensitive: bool,
) -> int:
    stay = (state & star_mask) if (not slash_sensitive or ch != "/") else 0
    adv = 0
    rem = state & non_star_mask
    while rem:
        lsb = rem & -rem
        k = lsb.bit_length() - 1
        rem ^= lsb
        tk, ta = tokens[k]
        if _glob_tok_matches(tk, ta, ch, slash_sensitive):
            adv |= lsb << 1
    nxt = stay | adv
    return nxt | ((nxt & star_mask) << 1)


def _glob_fullmatch(pattern: str, text: str, slash_sensitive: bool = False) -> bool:
    """Exact polynomial-time O(n*m) Thompson-NFA Bash glob fullmatch (zero ReDoS)."""
    if len(pattern) > 512:
        return False
    tokens, star_mask, non_star_mask = _compile_bash_glob(pattern)
    accept_bit = 1 << len(tokens)
    state = 1 | ((1 & star_mask) << 1)
    for ch in text:
        state = _glob_nfa_step(state, tokens, star_mask, non_star_mask, ch, slash_sensitive)
        if state == 0:
            return False
    return bool(state & accept_bit)


def _glob_prefix_match_len(
    tokens: list[tuple[str, Any]],
    star_mask: int,
    non_star_mask: int,
    text: str,
    *,
    longest: bool,
    slash_sensitive: bool = False,
    start: int = 0,
    max_steps: int = 131072,
    steps_out: list[int] | None = None,
) -> int:
    """Return shortest or longest match length starting at `text[start:]`, or -1 if no match."""
    accept_bit = 1 << len(tokens)
    state = 1 | ((1 & star_mask) << 1)
    best = 0 if (state & accept_bit) else -1
    if not longest and best == 0:
        if steps_out is not None:
            steps_out[0] = 0
        return 0
    n = len(text)
    limit = min(n, start + max_steps)
    steps = 0
    for idx in range(start, limit):
        steps += 1
        state = _glob_nfa_step(state, tokens, star_mask, non_star_mask, text[idx], slash_sensitive)
        if state & accept_bit:
            matched_len = idx - start + 1
            if not longest:
                if steps_out is not None:
                    steps_out[0] = steps
                return matched_len
            best = matched_len
        if state == 0:
            break
    if steps_out is not None:
        steps_out[0] = steps
    return best


def _reverse_compiled_glob(
    tokens: list[tuple[str, Any]],
) -> tuple[list[tuple[str, Any]], int, int]:
    rev = list(reversed(tokens))
    star_mask = 0
    non_star_mask = 0
    for idx, (kind, _arg) in enumerate(rev):
        bit = 1 << idx
        if kind == "STAR":
            star_mask |= bit
        else:
            non_star_mask |= bit
    return rev, star_mask, non_star_mask


def _match_path_glob(pattern: str, candidate: str) -> bool:
    """Match a command path glob against a static catalog entry (never crossing '/')."""
    p_segs = pattern.split("/")
    c_segs = candidate.split("/")
    if len(p_segs) != len(c_segs):
        return False
    for ps, cs in zip(p_segs, c_segs):
        if ps == cs:
            continue
        if not _glob_fullmatch(ps, cs, slash_sensitive=True):
            return False
    return True


_GLOB_HIGH_PRIO_BINS: tuple[str, ...] = (
    "bash", "sh", "dash", "zsh", "curl", "wget", "cat", "nc", "ncat", "netcat",
    "python3", "python", "perl", "ruby", "php", "node", "rm", "chmod", "chown",
    "sudo", "dd", "base64", "openssl", "socat", "ssh", "scp", "id",
)

_SENSITIVE_STATIC_PATHS: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/gshadow",
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/hosts",
    "/root/.ssh/id_rsa",
    "/root/.ssh/authorized_keys",
)


def resolve_static_command_glob(pattern: str) -> list[str]:
    """Resolve Linux command path globs (e.g. /???/c??l, /bin/b?sh, /usr/bin/py*3,
    /bin/[c]url) strictly against CANONICAL_LINUX_BINARIES — ZERO host FS calls!
    """
    if not pattern.startswith("/") or len(pattern) > 512:
        return []
    if not any(ch in pattern for ch in ("*", "?", "[")):
        return []
    matches = [p for p in CANONICAL_LINUX_BINARIES if _match_path_glob(pattern, p)]
    if matches:
        # Deduplicate equivalent basenames preferring /usr/bin then /bin then /usr/sbin then /sbin
        prio = {"/usr/bin": 0, "/bin": 1, "/usr/local/bin": 2, "/usr/sbin": 3, "/sbin": 4}
        by_base: dict[str, str] = {}
        for m in matches:
            d, b = m.rsplit("/", 1)
            cur = by_base.get(b)
            if cur is None or prio.get(d, 9) < prio.get(cur.rsplit("/", 1)[0], 9):
                by_base[b] = m
        rank_map = {name: idx for idx, name in enumerate(_GLOB_HIGH_PRIO_BINS)}
        ordered = sorted(by_base.keys(), key=lambda k: (rank_map.get(k, 999), k))
        return [by_base[k] for k in ordered][:16]

    # Basename-only fallback for non-standard 2-dir globs like /???/??/b??e64 in command position
    base_pat = pattern.rsplit("/", 1)[-1]
    if base_pat and len(base_pat) <= 256 and any(ch in base_pat for ch in ("*", "?", "[")):
        base_hits = sorted(b for b in _CANONICAL_BASENAMES if _glob_fullmatch(base_pat, b, slash_sensitive=True))
        if 1 <= len(base_hits) <= 8:
            return [f"/usr/bin/{b}" for b in base_hits]
    return []


def resolve_static_sensitive_path_glob(pattern: str) -> list[str]:
    """Resolve obfuscated absolute path globs (e.g. `/???/??????`) against static sensitive paths."""
    if not pattern.startswith("/") or len(pattern) > 256:
        return []
    # Require wildcard obfuscation in directory segment (e.g. `/???/...` or `/[e]tc/...`)
    # so normal benign globs like `/var/log/*.log` are never mistaken for `/etc/shadow`!
    parts = [p for p in pattern.split("/") if p]
    if len(parts) < 2:
        return []
    dir_has_glob = any(any(ch in seg for ch in ("?", "[")) for seg in parts[:-1])
    if not dir_has_glob:
        return []
    return [p for p in _SENSITIVE_STATIC_PATHS if _match_path_glob(pattern, p)]


def bash_pattern_subst(text: str, pattern: str, replacement: str, mode: str) -> str:
    """Bash ${v/pat/rep}, ${v//pat/rep}, ${v/#pat/rep}, ${v/%pat/rep} (linear Thompson NFA, zero ReDoS)."""
    if not pattern or len(pattern) > 512:
        return text
    tokens, star_mask, non_star_mask = _compile_bash_glob(pattern)
    n = len(text)
    if mode == "/#":
        mlen = _glob_prefix_match_len(tokens, star_mask, non_star_mask, text, longest=True)
        if mlen >= 0:
            return _cap_str(replacement + text[mlen:])
        return text
    if mode == "/%":
        rtoks, rstar, rnstar = _reverse_compiled_glob(tokens)
        mlen = _glob_prefix_match_len(rtoks, rstar, rnstar, text[::-1], longest=True)
        if mlen >= 0:
            return _cap_str(text[: n - mlen] + replacement)
        return text

    # Unanchored first ('/') or global ('//') leftmost-longest Bash glob replacement
    out: list[str] = []
    out_len = 0
    pos = 0
    budget = 262_144

    def _emit_piece(piece: str) -> bool:
        nonlocal out_len
        if not piece:
            return out_len < MAX_STRING_LEN
        rem = MAX_STRING_LEN - out_len
        if rem <= 0:
            return False
        if len(piece) > rem:
            out.append(piece[:rem])
            out_len = MAX_STRING_LEN
            return False
        out.append(piece)
        out_len += len(piece)
        return out_len < MAX_STRING_LEN

    while pos <= n and out_len < MAX_STRING_LEN:
        budget -= 1
        if budget <= 0:
            _emit_piece(text[pos:])
            break
        steps_used = [0]
        mlen = _glob_prefix_match_len(
            tokens,
            star_mask,
            non_star_mask,
            text,
            longest=True,
            start=pos,
            max_steps=min(4096, budget),
            steps_out=steps_used,
        )
        budget -= max(1, steps_used[0])
        if mlen < 0 and tokens and tokens[0][0] == "STAR" and pos + steps_used[0] >= n:
            _emit_piece(text[pos:])
            break
        if mlen >= 0:
            if not _emit_piece(replacement):
                break
            if mode == "/":
                _emit_piece(text[pos + mlen :])
                break
            if mlen == 0:
                if pos < n:
                    if not _emit_piece(text[pos]):
                        break
                    pos += 1
                else:
                    break
            else:
                pos += mlen
        else:
            if pos < n:
                if not _emit_piece(text[pos]):
                    break
                pos += 1
            else:
                break
    return _cap_str("".join(out))


def bash_strip_affix(text: str, pattern: str, op: str) -> str:
    """Bash ${v#p}, ${v##p}, ${v%p}, ${v%%p} (single-pass O(n*m) Thompson NFA, zero ReDoS)."""
    if not pattern or len(pattern) > 512:
        return text
    tokens, star_mask, non_star_mask = _compile_bash_glob(pattern)
    n = len(text)
    if op == "#":
        mlen = _glob_prefix_match_len(tokens, star_mask, non_star_mask, text, longest=False)
        return text[mlen:] if mlen >= 0 else text
    if op == "##":
        mlen = _glob_prefix_match_len(tokens, star_mask, non_star_mask, text, longest=True)
        return text[mlen:] if mlen >= 0 else text
    if op == "%":
        rtoks, rstar, rnstar = _reverse_compiled_glob(tokens)
        mlen = _glob_prefix_match_len(rtoks, rstar, rnstar, text[::-1], longest=False)
        return text[: n - mlen] if mlen >= 0 else text
    if op == "%%":
        rtoks, rstar, rnstar = _reverse_compiled_glob(tokens)
        mlen = _glob_prefix_match_len(rtoks, rstar, rnstar, text[::-1], longest=True)
        return text[: n - mlen] if mlen >= 0 else text
    return text


def bash_case_modify(text: str, pattern: str | None, op: str) -> str:
    """Bash ${v^^}, ${v,,}, ${v^}, ${v,}, ${v~}, ${v~~}."""
    if not text:
        return text
    compiled = _compile_bash_glob(pattern) if (pattern and len(pattern) <= 256) else None

    def _matches(ch: str) -> bool:
        if compiled is None:
            return True
        toks, sm, nsm = compiled
        return _glob_prefix_match_len(toks, sm, nsm, ch, longest=True) == 1

    def _xform(ch: str) -> str:
        if not _matches(ch):
            return ch
        if op in ("^", "^^"):
            return ch.upper()
        if op in (",", ",,"):
            return ch.lower()
        return ch.swapcase()

    if op in ("^", ",", "~"):
        return _xform(text[0]) + text[1:]
    return "".join(_xform(ch) for ch in text)


# ============================================================================
# Pure 64-Bit Integer Arithmetic Evaluator (Zero eval(), RS-02 Guarded)
# ============================================================================

_BASE64_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ@_"


def _to_int64(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    if val >= 0x8000000000000000:
        val -= 0x10000000000000000
    return val


def _parse_bash_int_literal(tok: str) -> int | None:
    """Parse decimal, 0x hex, 0 octal, or base#digits (2..64) safely within 64-bit bounds."""
    if not tok or len(tok) > 128:
        return None
    if "#" in tok:
        b_str, digits = tok.split("#", 1)
        if not b_str.isdigit() or not digits or len(b_str) > 4:
            return None
        base = int(b_str)
        if not (2 <= base <= 64):
            return None
        acc = 0
        for ch in digits:
            if base <= 36:
                idx = _BASE64_DIGITS.find(ch.lower())
            else:
                idx = _BASE64_DIGITS.find(ch)
            if idx < 0 or idx >= base:
                return None
            acc = _to_int64(acc * base + idx)
        return acc
    if tok.startswith(("0x", "0X")):
        val = _safe_int_token(tok[2:], base=16, max_digits=64)
        return _to_int64(val) if val is not None else None
    if len(tok) > 1 and tok.startswith("0") and all(c in "01234567" for c in tok):
        val = _safe_int_token(tok, base=8, max_digits=64)
        return _to_int64(val) if val is not None else None
    if tok.isdigit():
        val = _safe_int_token(tok, base=10, max_digits=64)
        return _to_int64(val) if val is not None else None
    return None


class _ArithEvaluator:
    """Recursive-descent 64-bit integer Bash arithmetic evaluator with RS-02 inspection."""

    MAX_PARSE_DEPTH = 32

    _TOK_RE = re.compile(
        r"\s*(?:"
        r"(?P<num>(?:\d+#[0-9A-Za-z@_]+|0[xX][0-9A-Fa-f]+|\d+))"
        r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
        r"|(?P<op3><<=|>>=)"
        r"|(?P<op2>\*\*|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|&=|\^=|\|=)"
        r"|(?P<op1>[+\-*/%&|^~!?:,=()\[\]<>])"
        r")"
    )

    def __init__(
        self,
        env: AbsEnv,
        on_var_ref: Any | None = None,
        depth: int = 0,
    ) -> None:
        self.env = env
        self.on_var_ref = on_var_ref
        self.depth = depth
        self.parse_depth = 0
        self.tokens: list[tuple[str, str]] = []
        self.pos = 0
        self.known = True
        self.tainted = False
        self.taint_sources: set[str] = set()
        self.steps = 0

    def evaluate(self, expr: str) -> tuple[int, bool, bool, set[str]]:
        if self.depth > 16 or len(expr) > 8192:
            self.known = False
            return 0, False, self.tainted, self.taint_sources
        s = expr.strip()
        if not s:
            return 0, True, False, set()
        self.tokens = self._tokenize(s)
        self.pos = 0
        if not self.tokens:
            return 0, False, self.tainted, self.taint_sources
        try:
            val = self._parse_comma()
        except RecursionError:
            self.known = False
            return 0, False, self.tainted, self.taint_sources
        return _to_int64(val), self.known, self.tainted, self.taint_sources

    def _tokenize(self, s: str) -> list[tuple[str, str]]:
        toks: list[tuple[str, str]] = []
        idx = 0
        n = len(s)
        while idx < n and len(toks) < 1024:
            if s[idx].isspace():
                idx += 1
                continue
            m = self._TOK_RE.match(s, idx)
            if not m:
                self.known = False
                idx += 1
                continue
            kind = m.lastgroup or "op1"
            val = m.group(kind)
            if kind in ("op3", "op2", "op1"):
                toks.append(("OP", val))
            else:
                toks.append((kind.upper(), val))
            idx = m.end()
        if idx < n:
            self.known = False
        return toks

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> tuple[str, str] | None:
        self.steps += 1
        if self.steps > 512:
            self.known = False
            self.pos = len(self.tokens)
            return None
        if self.pos < len(self.tokens):
            t = self.tokens[self.pos]
            self.pos += 1
            return t
        return None

    def _match_op(self, *ops: str) -> str | None:
        t = self._peek()
        if t and t[0] == "OP" and t[1] in ops:
            self._next()
            return t[1]
        return None

    def _lookup_var_int(self, name: str, subscript: int | None = None) -> int:
        if self.on_var_ref is not None:
            self.on_var_ref(name, self.env)
        if subscript is not None and name in self.env.arrays:
            v = self.env.arrays[name].get(subscript, AbsVal.concrete("0"))
        else:
            v = self.env.get_var(name)
        if v.has_hard_taint():
            self.known = False
            self.tainted = True
            self.taint_sources.update(v.taint_sources)
            return 0
        txt = v.text.strip()
        if not txt:
            return 0
        lit = _parse_bash_int_literal(txt)
        if lit is not None:
            return lit
        # Recursive Bash arithmetic evaluation of variable's string value
        sub = _ArithEvaluator(self.env, on_var_ref=self.on_var_ref, depth=self.depth + 1)
        rv, rk, rt, rts = sub.evaluate(txt)
        if not rk:
            self.known = False
        if rt:
            self.tainted = True
            self.taint_sources.update(rts)
        return rv

    def _store_var_int(self, name: str, val: int, subscript: int | None = None) -> None:
        av = AbsVal.concrete(str(_to_int64(val)))
        if subscript is not None:
            self.env.set_array_elem(name, str(subscript), av)
        else:
            self.env.set_var(name, av)

    def _parse_comma(self) -> int:
        if self.parse_depth >= self.MAX_PARSE_DEPTH:
            self.known = False
            self.pos = len(self.tokens)
            return 0
        self.parse_depth += 1
        try:
            v = self._parse_assign()
            while self._match_op(","):
                v = self._parse_assign()
            return v
        finally:
            self.parse_depth -= 1

    def _parse_assign(self) -> int:
        if self.parse_depth >= self.MAX_PARSE_DEPTH:
            self.known = False
            self.pos = len(self.tokens)
            return 0
        save_pos = self.pos
        t = self._peek()
        if t and t[0] == "IDENT":
            name = t[1]
            self._next()
            sub_idx: int | None = None
            if self._match_op("["):
                sub_idx = self._parse_comma()
                self._match_op("]")
            op = self._match_op("=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|=")
            if op is not None:
                self.parse_depth += 1
                try:
                    rhs = self._parse_assign()
                finally:
                    self.parse_depth -= 1
                if op == "=":
                    res = rhs
                else:
                    cur = self._lookup_var_int(name, sub_idx)
                    res = self._apply_binop(op[:-1], cur, rhs)
                if self.known:
                    self._store_var_int(name, res, sub_idx)
                return res
            self.pos = save_pos
        return self._parse_ternary()

    def _parse_ternary(self) -> int:
        cond = self._parse_lor()
        if self._match_op("?"):
            if self.parse_depth >= self.MAX_PARSE_DEPTH:
                self.known = False
                self.pos = len(self.tokens)
                return 0
            self.parse_depth += 1
            try:
                t_val = self._parse_comma()
                self._match_op(":")
                f_val = self._parse_ternary()
                return t_val if cond != 0 else f_val
            finally:
                self.parse_depth -= 1
        return cond

    def _parse_lor(self) -> int:
        v = self._parse_land()
        while self._match_op("||"):
            rhs = self._parse_land()
            v = 1 if (v != 0 or rhs != 0) else 0
        return v

    def _parse_land(self) -> int:
        v = self._parse_bitor()
        while self._match_op("&&"):
            rhs = self._parse_bitor()
            v = 1 if (v != 0 and rhs != 0) else 0
        return v

    def _parse_bitor(self) -> int:
        v = self._parse_bitxor()
        while self._match_op("|"):
            v = _to_int64(v | self._parse_bitxor())
        return v

    def _parse_bitxor(self) -> int:
        v = self._parse_bitand()
        while self._match_op("^"):
            v = _to_int64(v ^ self._parse_bitand())
        return v

    def _parse_bitand(self) -> int:
        v = self._parse_eq()
        while self._match_op("&"):
            v = _to_int64(v & self._parse_eq())
        return v

    def _parse_eq(self) -> int:
        v = self._parse_rel()
        while True:
            op = self._match_op("==", "!=")
            if not op:
                break
            rhs = self._parse_rel()
            v = int(v == rhs) if op == "==" else int(v != rhs)
        return v

    def _parse_rel(self) -> int:
        v = self._parse_shift()
        while True:
            op = self._match_op("<", "<=", ">", ">=")
            if not op:
                break
            rhs = self._parse_shift()
            if op == "<":
                v = int(v < rhs)
            elif op == "<=":
                v = int(v <= rhs)
            elif op == ">":
                v = int(v > rhs)
            else:
                v = int(v >= rhs)
        return v

    def _parse_shift(self) -> int:
        v = self._parse_add()
        while True:
            op = self._match_op("<<", ">>")
            if not op:
                break
            rhs = self._parse_add()
            v = self._apply_binop(op, v, rhs)
        return v

    def _parse_add(self) -> int:
        v = self._parse_mul()
        while True:
            op = self._match_op("+", "-")
            if not op:
                break
            rhs = self._parse_mul()
            v = self._apply_binop(op, v, rhs)
        return v

    def _parse_mul(self) -> int:
        v = self._parse_pow()
        while True:
            op = self._match_op("*", "/", "%")
            if not op:
                break
            rhs = self._parse_pow()
            v = self._apply_binop(op, v, rhs)
        return v

    def _parse_pow(self) -> int:
        base = self._parse_unary()
        if self._match_op("**"):
            if self.parse_depth >= self.MAX_PARSE_DEPTH:
                self.known = False
                self.pos = len(self.tokens)
                return 0
            self.parse_depth += 1
            try:
                exp = self._parse_pow()
            finally:
                self.parse_depth -= 1
            if exp < 0 or exp > 63:
                self.known = False
                return 0
            return _to_int64(pow(base, exp))
        return base

    def _parse_unary(self) -> int:
        # Iterative unary prefix parsing prevents RecursionError on unary operator storms (+-+-+-...)
        ops: list[str] = []
        while True:
            op = self._match_op("+", "-", "~", "!", "++", "--")
            if op is None:
                break
            if op in ("++", "--"):
                t = self._peek()
                if t and t[0] == "IDENT":
                    self._next()
                    cur = self._lookup_var_int(t[1])
                    val = _to_int64(cur + (1 if op == "++" else -1))
                    if self.known:
                        self._store_var_int(t[1], val)
                else:
                    self.known = False
                    val = 0
                for prev_op in reversed(ops):
                    if prev_op == "-":
                        val = _to_int64(-val)
                    elif prev_op == "~":
                        val = _to_int64(~val)
                    elif prev_op == "!":
                        val = 1 if val == 0 else 0
                return val
            ops.append(op)
            if len(ops) > 128:
                self.known = False
                self.pos = len(self.tokens)
                return 0
        val = self._parse_primary()
        for prev_op in reversed(ops):
            if prev_op == "-":
                val = _to_int64(-val)
            elif prev_op == "~":
                val = _to_int64(~val)
            elif prev_op == "!":
                val = 1 if val == 0 else 0
        return val

    def _parse_primary(self) -> int:
        t = self._peek()
        if t is None:
            self.known = False
            return 0
        if t[0] == "OP" and t[1] == "(":
            self._next()
            v = self._parse_comma()
            self._match_op(")")
            return v
        if t[0] == "NUM":
            self._next()
            lit = _parse_bash_int_literal(t[1])
            if lit is None:
                self.known = False
                return 0
            return lit
        if t[0] == "IDENT":
            self._next()
            name = t[1]
            sub_idx: int | None = None
            if self._match_op("["):
                sub_idx = self._parse_comma()
                self._match_op("]")
            val = self._lookup_var_int(name, sub_idx)
            post = self._match_op("++", "--")
            if post is not None and self.known:
                self._store_var_int(name, val + (1 if post == "++" else -1), sub_idx)
            return val
        self._next()
        self.known = False
        return 0

    def _apply_binop(self, op: str, lhs: int, rhs: int) -> int:
        if op == "+":
            return _to_int64(lhs + rhs)
        if op == "-":
            return _to_int64(lhs - rhs)
        if op == "*":
            return _to_int64(lhs * rhs)
        if op == "/":
            if rhs == 0:
                self.known = False
                return 0
            # C-style truncation toward zero
            q = abs(lhs) // abs(rhs)
            return _to_int64(-q if (lhs < 0) ^ (rhs < 0) else q)
        if op == "%":
            if rhs == 0:
                self.known = False
                return 0
            r = abs(lhs) % abs(rhs)
            return _to_int64(-r if lhs < 0 else r)
        if op == "<<":
            return _to_int64(lhs << (rhs & 63))
        if op == ">>":
            return _to_int64(lhs >> (rhs & 63))
        if op == "&":
            return _to_int64(lhs & rhs)
        if op == "^":
            return _to_int64(lhs ^ rhs)
        if op == "|":
            return _to_int64(lhs | rhs)
        return 0



def _classify_binary_artifact(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\x7fELF"):
        return "elf", "elf"
    if raw.startswith((b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")):
        return "macho", "macho"
    if raw.startswith(b"MZ"):
        return "pe", "exe"
    if raw.startswith((b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")):
        return "archive", "bin"
    return "binary", "bin"


def _is_likely_binary(raw: bytes) -> bool:
    if not raw:
        return False
    if raw.startswith((b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\xcf\xfa\xed\xfe")):
        return True
    if b"\x00" in raw[:4096]:
        return True
    try:
        raw.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _is_untrusted_path_value(path_val: str) -> bool:
    if not path_val:
        return False
    segs = path_val.split(":")
    for seg in segs:
        s = seg.strip()
        if s == "":  # Leading/embedded empty entry means CWD!
            return True
        if s in (".", "./", "~", "/tmp", "/var/tmp", "/dev/shm", "/run/shm"):
            return True
        if any(s.startswith(p + "/") for p in ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")):
            return True
    return False
