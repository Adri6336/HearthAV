"""Bounded symbolic evaluation and recovery of encoded shell commands."""

from __future__ import annotations

import ast as py_ast
import base64
import binascii
import bz2
import codecs
import hashlib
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
    if slash_sensitive and ch == "/":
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
) -> int:
    """Return shortest or longest match length starting at `text[start:]`, or -1 if no match."""
    accept_bit = 1 << len(tokens)
    state = 1 | ((1 & star_mask) << 1)
    best = 0 if (state & accept_bit) else -1
    if not longest and best == 0:
        return 0
    n = len(text)
    limit = min(n, start + max_steps)
    for idx in range(start, limit):
        state = _glob_nfa_step(state, tokens, star_mask, non_star_mask, text[idx], slash_sensitive)
        if state & accept_bit:
            matched_len = idx - start + 1
            if not longest:
                return matched_len
            best = matched_len
        if state == 0:
            break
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
        return [by_base[k] for k in sorted(by_base.keys())][:16]

    # Basename-only fallback for non-standard 2-dir globs like /???/??/b??e64 in command position
    base_pat = pattern.rsplit("/", 1)[-1]
    if base_pat and len(base_pat) <= 256 and any(ch in base_pat for ch in ("*", "?", "[")):
        base_hits = sorted(b for b in _CANONICAL_BASENAMES if _glob_fullmatch(base_pat, b, slash_sensitive=True))
        if 1 <= len(base_hits) <= 8:
            return [f"/usr/bin/{b}" for b in base_hits]
    return []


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
        mlen = _glob_prefix_match_len(
            tokens,
            star_mask,
            non_star_mask,
            text,
            longest=True,
            start=pos,
            max_steps=min(4096, budget),
        )
        budget -= max(1, mlen if mlen > 0 else 1)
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


# ============================================================================
# GNU echo -e / printf / Data-Transform Pipeline Emulators (Pure Python)
# ============================================================================


def _decode_echo_e_escapes(s: str) -> tuple[str, bool]:
    """Exact GNU echo -e escape semantics (RS-04: octal REQUIRES leading \\0NNN)."""
    out: list[str] = []
    i = 0
    n = len(s)
    stop = False
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = s[i + 1]
        if nxt == "c":
            stop = True
            break
        simple = {
            "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
            "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\",
        }
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt == "0":
            j = i + 2
            while j < n and j < i + 5 and s[j] in "01234567":
                j += 1
            val = int(s[i + 2 : j], 8) if j > i + 2 else 0
            out.append(chr(val & 0xFF))
            i = j
            continue
        if nxt == "x":
            j = i + 2
            while j < n and j < i + 4 and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                out.append(chr(int(s[i + 2 : j], 16) & 0xFF))
                i = j
                continue
        if nxt in ("u", "U"):
            maxd = 4 if nxt == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + maxd and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                cp = int(s[i + 2 : j], 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                i = j
                continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out), stop


def _decode_printf_escapes(s: str) -> str:
    """Exact GNU printf format-string escapes (RS-04: \\NNN octal without leading 0)."""
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = s[i + 1]
        simple = {
            "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
            "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
            "\\": "\\", '"': '"', "'": "'",
        }
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt in "01234567":
            j = i + 1
            while j < n and j < i + 4 and s[j] in "01234567":
                j += 1
            out.append(chr(int(s[i + 1 : j], 8) & 0xFF))
            i = j
            continue
        if nxt == "x":
            j = i + 2
            while j < n and j < i + 4 and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                out.append(chr(int(s[i + 2 : j], 16) & 0xFF))
                i = j
                continue
        if nxt in ("u", "U"):
            maxd = 4 if nxt == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + maxd and s[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 2:
                cp = int(s[i + 2 : j], 16)
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                i = j
                continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out)


def _emulate_printf(fmt: str, args: list[str]) -> str:
    """Emulate GNU printf format string application with width cap."""
    out: list[str] = []
    arg_idx = 0
    passes = 0
    spec_re = re.compile(r"%([-+# 0']*)(\d*)(?:\.(\d*))?([%sbdioxXucfgq])")

    def _get_arg() -> str:
        nonlocal arg_idx
        if arg_idx < len(args):
            a = args[arg_idx]
            arg_idx += 1
            return a
        return ""

    def _to_int_arg(raw: str) -> int:
        if not raw:
            return 0
        if len(raw) >= 2 and raw[0] in ("'", '"'):
            return ord(raw[1])
        try:
            return int(raw, 0)
        except ValueError:
            return 0

    while passes < 256:
        passes += 1
        start_arg_idx = arg_idx
        i = 0
        n = len(fmt)
        stopped = False
        while i < n:
            if fmt[i] == "%":
                m = spec_re.match(fmt, i)
                if m:
                    flags, w_str, p_str, conv = m.groups()
                    width = min(int(w_str), MAX_PRINTF_WIDTH) if w_str else 0
                    prec = min(int(p_str), MAX_PRINTF_WIDTH) if p_str else None
                    i = m.end()
                    if conv == "%":
                        out.append("%")
                        continue
                    a = _get_arg()
                    if conv == "s":
                        val = a[:prec] if prec is not None else a
                    elif conv == "b":
                        val, stop_b = _decode_echo_e_escapes(a)
                        out.append(val)
                        if stop_b:
                            stopped = True
                            break
                        continue
                    elif conv == "c":
                        val = a[0] if a else ""
                    elif conv in ("d", "i", "u"):
                        val = str(_to_int_arg(a))
                    elif conv == "x":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "x")
                    elif conv == "X":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "X")
                    elif conv == "o":
                        val = format(_to_int_arg(a) & 0xFFFFFFFFFFFFFFFF, "o")
                    elif conv == "q":
                        val = "'" + a.replace("'", "'\\''") + "'"
                    else:
                        val = a
                    if width > len(val):
                        pad = "0" if ("0" in flags and "-" not in flags and conv in "diuxXo") else " "
                        val = val.ljust(width, pad) if "-" in flags else val.rjust(width, pad)
                    out.append(val)
                    continue
            if fmt[i] == "\\":
                # Decode single escape sequence
                j = i + 1
                if j < n:
                    nxt = fmt[j]
                    if nxt in "01234567":
                        k = j
                        while k < n and k < j + 3 and fmt[k] in "01234567":
                            k += 1
                        out.append(chr(int(fmt[j:k], 8) & 0xFF))
                        i = k
                        continue
                    if nxt == "x":
                        k = j + 1
                        while k < n and k < j + 3 and fmt[k] in "0123456789abcdefABCDEF":
                            k += 1
                        if k > j + 1:
                            out.append(chr(int(fmt[j + 1 : k], 16) & 0xFF))
                            i = k
                            continue
                    if nxt in ("u", "U"):
                        maxd = 4 if nxt == "u" else 8
                        k = j + 1
                        while k < n and k < j + 1 + maxd and fmt[k] in "0123456789abcdefABCDEF":
                            k += 1
                        if k > j + 1:
                            cp = int(fmt[j + 1 : k], 16)
                            out.append(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
                            i = k
                            continue
                    out.append(_decode_printf_escapes(fmt[i : i + 2]))
                    i += 2
                    continue
            out.append(fmt[i])
            i += 1
        if stopped or arg_idx >= len(args) or arg_idx == start_arg_idx:
            break
    return _cap_str("".join(out))


def _expand_tr_set(spec: str) -> str:
    """Expand POSIX tr character set (ranges a-z, classes [:lower:], escapes)."""
    classes = {
        "[:lower:]": "abcdefghijklmnopqrstuvwxyz",
        "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "[:digit:]": "0123456789",
        "[:alpha:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "[:alnum:]": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "[:space:]": " \t\n\r\v\f",
        "[:blank:]": " \t",
        "[:xdigit:]": "0123456789ABCDEFabcdef",
    }
    s = spec
    for k, v in classes.items():
        if k in s:
            s = s.replace(k, v)
    # Decode basic escapes first
    chars: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            esc = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
            if nxt in esc:
                chars.append(esc[nxt])
                i += 2
                continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and s[j] in "01234567":
                    j += 1
                chars.append(chr(int(s[i + 1 : j], 8) & 0xFF))
                i = j
                continue
            chars.append(nxt)
            i += 2
            continue
        chars.append(s[i])
        i += 1
    # Expand a-z ranges
    out: list[str] = []
    i = 0
    m = len(chars)
    while i < m:
        if i + 2 < m and chars[i + 1] == "-":
            lo, hi = ord(chars[i]), ord(chars[i + 2])
            if lo <= hi and (hi - lo) <= 256:
                out.extend(chr(c) for c in range(lo, hi + 1))
                i += 3
                continue
        out.append(chars[i])
        i += 1
    return "".join(out)


def _emulate_tr(data: str, argv: list[str]) -> str | None:
    delete = False
    squeeze = False
    complement = False
    sets: list[str] = []
    end_opts = False
    for arg in argv[1:]:
        if not end_opts and arg == "--":
            end_opts = True
            continue
        if not end_opts and arg.startswith("-") and len(arg) > 1:
            for fl in arg[1:]:
                if fl == "d":
                    delete = True
                elif fl == "s":
                    squeeze = True
                elif fl in ("c", "C"):
                    complement = True
        else:
            sets.append(arg)
    if not sets:
        return None
    s1 = _expand_tr_set(sets[0])
    s1_set = set(s1)
    if delete:
        if complement:
            res = "".join(ch for ch in data if ch in s1_set)
        else:
            res = "".join(ch for ch in data if ch not in s1_set)
        if squeeze and len(sets) >= 2:
            sq = set(_expand_tr_set(sets[1]))
            res = _squeeze_chars(res, sq)
        return res
    if len(sets) < 2:
        if squeeze:
            return _squeeze_chars(data, s1_set)
        return None
    s2 = _expand_tr_set(sets[1])
    if not s2:
        return None
    if complement:
        # Complement translation: map all chars NOT in s1 to last char of s2
        rep = s2[-1]
        res = "".join(ch if ch in s1_set else rep for ch in data)
    else:
        if len(s2) < len(s1):
            s2 = s2 + s2[-1] * (len(s1) - len(s2))
        table = {a: b for a, b in zip(s1, s2)}
        res = "".join(table.get(ch, ch) for ch in data)
    if squeeze:
        res = _squeeze_chars(res, set(s2))
    return res


def _squeeze_chars(s: str, sq: set[str]) -> str:
    out: list[str] = []
    prev: str | None = None
    for ch in s:
        if ch in sq and ch == prev:
            continue
        out.append(ch)
        prev = ch
    return "".join(out)


def _tcl_braces_to_shell_quotes(text: str) -> str:
    """Convert top-level Tcl brace-quoted arguments `{...}` into shell single-quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_dquote = False
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            i += 2
            continue
        if ch == '"':
            in_dquote = not in_dquote
            out.append(ch)
            i += 1
            continue
        if not in_dquote and ch == "{" and (i == 0 or text[i - 1] in " \t"):
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            if depth == 0:
                inner = text[i + 1 : j - 1]
                out.append("'" + inner.replace("'", "'\"'\"'") + "'")
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_expect_shell_cmds(script: str) -> list[str]:
    """Extract spawned/executed shell commands from an `expect -c` Tcl script."""
    stmts: list[str] = []
    buf: list[str] = []
    in_dquote = False
    brace_depth = 0
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "\\" and i + 1 < n:
            buf.append(script[i : i + 2])
            i += 2
            continue
        if not in_dquote and ch == "{":
            brace_depth += 1
            buf.append(ch)
            i += 1
            continue
        if not in_dquote and ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if brace_depth == 0 and ch == '"':
            in_dquote = not in_dquote
            buf.append(ch)
            i += 1
            continue
        if brace_depth == 0 and not in_dquote and ch in ";\n":
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)

    extracted: list[str] = []
    _expect_flags = frozenset({
        "-noecho", "-ignore", "-open", "-pty", "-nottyinit", "-nottycopy",
        "-console", "-keepnewline", "--",
    })
    for stmt in stmts:
        m = re.match(r"^(spawn|exec|system)\s+(.+)$", stmt, re.DOTALL)
        if not m:
            continue
        verb, rest = m.group(1), m.group(2).strip()
        if verb == "system":
            if (len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"') or (
                len(rest) >= 2 and rest[0] == "{" and rest[-1] == "}"
            ):
                rest = rest[1:-1]
            if rest.strip():
                extracted.append(rest.strip())
            continue
        # Strip leading Tcl/Expect flags (-noecho, -ignore SIGHUP, -keepnewline, --)
        rest_conv = _tcl_braces_to_shell_quotes(rest)
        parts = rest_conv.split()
        idx = 0
        while idx < len(parts):
            tok = parts[idx]
            if tok == "--":
                idx += 1
                break
            if tok == "-ignore" and idx + 1 < len(parts):
                idx += 2
                continue
            if tok in _expect_flags:
                idx += 1
                continue
            break
        if idx < len(parts):
            # Re-slice rest_conv starting at the first non-flag token preserving quotes
            cmd_tail = rest_conv
            for _ in range(idx):
                cmd_tail = cmd_tail.lstrip()
                sp = cmd_tail.find(" ")
                tb = cmd_tail.find("\t")
                cut = min(x for x in (sp, tb, len(cmd_tail)) if x >= 0)
                cmd_tail = cmd_tail[cut:].lstrip()
            if cmd_tail.strip():
                extracted.append(cmd_tail.strip())
    if not extracted and script.strip():
        extracted.append(_tcl_braces_to_shell_quotes(script.strip()))
    return extracted


_SED_MAX_OPS = 16
_SED_MAX_LINE_LEN = 8192
_SED_MAX_PAT_LEN = 256
_SED_MAX_BRACE_REPEAT = 32
_SED_MAX_BRANCH_PRODUCT = 32
_SED_MAX_CHOICE_POINTS = 4


class _SedBudgetExceeded(Exception):
    pass


def _is_safe_sed_regex(py_pat: str) -> tuple[bool, int]:
    """Validate that a translated sed regex cannot trigger ReDoS backtracking.

    Computes a conservative multiplicative backtracking branching product across
    ALL choice operators (`?`, `|`, `{lo,hi}` with hi > lo, and `*`/`+`/`{lo,}`),
    rejecting any pattern whose branching product exceeds 32 or total choice
    points exceeds 4 (in addition to banning nested quantifiers, backreferences,
    and >= 2 unbounded quantifiers).

    Returns (is_safe, unbounded_quantifier_count).
    """
    if not py_pat or len(py_pat) > _SED_MAX_PAT_LEN:
        return (False, 0)
    in_class = False
    # Each stack frame: [has_quant: bool, branch_count: int, has_inner_alt: bool]
    stack: list[list[Any]] = []
    top_branches = 1
    unbounded_count = 0
    brace_repeat_budget = 0
    branch_product = 1
    choice_points = 0
    i = 0
    n = len(py_pat)
    prev_was_quant = False

    def _add_choice(factor: int) -> bool:
        nonlocal branch_product, choice_points
        choice_points += 1
        if choice_points > _SED_MAX_CHOICE_POINTS:
            return False
        branch_product *= factor
        if branch_product > _SED_MAX_BRANCH_PRODUCT:
            return False
        return True

    while i < n:
        ch = py_pat[i]
        if ch == "\\":
            if i + 1 >= n:
                return (False, 0)
            nxt = py_pat[i + 1]
            # Reject backreferences \1..\9 and named \g
            if not in_class and (nxt.isdigit() or nxt == "g"):
                return (False, 0)
            prev_was_quant = False
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            prev_was_quant = False
            i += 1
            if i < n and py_pat[i] == "^":
                i += 1
            if i < n and py_pat[i] == "]":
                i += 1
            continue
        if ch == "(":
            if i + 1 < n and py_pat[i + 1] == "?":
                return (False, 0)
            if len(stack) >= 4:
                return (False, 0)
            stack.append([False, 1, False])
            prev_was_quant = False
            i += 1
            continue
        if ch == ")":
            if not stack:
                return (False, 0)
            grp_quant, grp_branches, grp_inner_alt = stack.pop()
            grp_alt = grp_branches > 1
            if grp_alt and not _add_choice(grp_branches):
                return (False, 0)
            if stack:
                stack[-1][0] = stack[-1][0] or grp_quant
                stack[-1][2] = stack[-1][2] or grp_alt or grp_inner_alt
            prev_was_quant = False
            if i + 1 < n and py_pat[i + 1] in "*+?{":
                if grp_quant or grp_alt or grp_inner_alt:
                    return (False, 0)
            i += 1
            continue
        if ch == "|":
            if stack:
                stack[-1][1] += 1
                if stack[-1][1] > _SED_MAX_BRANCH_PRODUCT:
                    return (False, 0)
            else:
                top_branches += 1
                if top_branches > _SED_MAX_BRANCH_PRODUCT:
                    return (False, 0)
            prev_was_quant = False
            i += 1
            continue
        if ch in "*+?":
            if prev_was_quant:
                return (False, 0)
            prev_was_quant = True
            if ch in "*+":
                unbounded_count += 1
                if unbounded_count >= 2:
                    return (False, 0)
                if not _add_choice(8):
                    return (False, 0)
            else:
                if not _add_choice(2):
                    return (False, 0)
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        if ch == "{":
            if prev_was_quant:
                return (False, 0)
            end = py_pat.find("}", i + 1)
            if end == -1:
                return (False, 0)
            body = py_pat[i + 1 : end]
            parts = body.split(",")
            if len(parts) > 2 or not parts[0].isdigit():
                return (False, 0)
            lo = int(parts[0])
            if lo > _SED_MAX_BRACE_REPEAT:
                return (False, 0)
            if len(parts) == 2:
                if parts[1] == "":
                    unbounded_count += 1
                    if unbounded_count >= 2:
                        return (False, 0)
                    if not _add_choice(8):
                        return (False, 0)
                    brace_repeat_budget += lo
                elif parts[1].isdigit():
                    hi = int(parts[1])
                    if hi < lo or hi > _SED_MAX_BRACE_REPEAT:
                        return (False, 0)
                    if hi > lo and not _add_choice(hi - lo + 1):
                        return (False, 0)
                    brace_repeat_budget += hi
                else:
                    return (False, 0)
            else:
                brace_repeat_budget += lo
            if brace_repeat_budget > 64:
                return (False, 0)
            if stack:
                stack[-1][0] = True
            prev_was_quant = True
            i = end + 1
            continue
        prev_was_quant = False
        i += 1
    if in_class or stack:
        return (False, 0)
    if top_branches > 1 and not _add_choice(top_branches):
        return (False, 0)
    return (True, unbounded_count)


def _emulate_sed(data: str, argv: list[str]) -> str | None:
    if len(data) > MAX_STRING_LEN:
        return None
    exprs: list[str] = []
    extended = False
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-E", "-r", "--regexp-extended"):
            extended = True
            i += 1
        elif a == "-e" and i + 1 < len(argv):
            exprs.append(argv[i + 1])
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            if not exprs:
                exprs.append(a)
            i += 1
    if not exprs:
        return None

    # Split combined semicolon expressions safely
    ops: list[str] = []
    for e in exprs:
        cur: list[str] = []
        delim: str | None = None
        delim_count = 0
        j = 0
        while j < len(e):
            ch = e[j]
            if ch == "\\" and j + 1 < len(e):
                cur.append(e[j : j + 2])
                j += 2
                continue
            if delim is None:
                if ch in ("s", "y") and j + 1 < len(e) and not "".join(cur).strip():
                    delim = e[j + 1]
                    delim_count = 1
                    cur.append(ch)
                    cur.append(delim)
                    j += 2
                    continue
                if ch == ";":
                    part = "".join(cur).strip()
                    if part:
                        ops.append(part)
                    cur.clear()
                    j += 1
                    continue
            else:
                if ch == delim:
                    delim_count += 1
                    if delim_count == 3:
                        delim = None
            cur.append(ch)
            j += 1
        part = "".join(cur).strip()
        if part:
            ops.append(part)

    if len(ops) > _SED_MAX_OPS:
        return None

    lines = data.split("\n")
    trailing_nl = data.endswith("\n")
    if trailing_nl:
        lines = lines[:-1]
    if any(len(ln) > _SED_MAX_LINE_LEN for ln in lines):
        return None

    for op in ops:
        if len(op) < 4 or op[0] not in ("s", "y"):
            continue
        cmd = op[0]
        dlm = op[1]
        # Parse 2 delimiter-separated parts + flags
        segs: list[str] = []
        buf: list[str] = []
        j = 2
        while j < len(op) and len(segs) < 2:
            if op[j] == "\\" and j + 1 < len(op):
                buf.append(op[j : j + 2])
                j += 2
                continue
            if op[j] == dlm:
                segs.append("".join(buf))
                buf.clear()
                j += 1
                continue
            buf.append(op[j])
            j += 1
        if len(segs) < 2:
            continue
        flags = op[j:]
        if cmd == "y":
            src_s, dst_s = segs[0], segs[1]
            if len(src_s) == len(dst_s):
                tbl = str.maketrans(src_s, dst_s)
                lines = [ln.translate(tbl) for ln in lines]
        elif cmd == "s":
            pat, rep = segs[0], segs[1]
            if len(pat) > _SED_MAX_PAT_LEN or len(rep) > _SED_MAX_LINE_LEN:
                return None
            re_flags = re.IGNORECASE if ("i" in flags or "I" in flags) else 0
            count = 0 if "g" in flags else 1
            # Convert BRE \( \) to ERE ( ) if not -E/-r
            py_pat = pat
            if not extended:
                py_pat = py_pat.replace("(", r"\(").replace(")", r"\)")
                py_pat = py_pat.replace(r"\\(", "(").replace(r"\\)", ")")
            safe_re, unbounded_q = _is_safe_sed_regex(py_pat)
            if not safe_re:
                return None
            if unbounded_q > 0 and not py_pat.startswith("^"):
                if any(len(ln) > 1024 for ln in lines):
                    return None
            try:
                cre = re.compile(py_pat, re_flags)
            except re.error:
                return None

            new_lines: list[str] = []
            total_bytes = 0
            try:
                for ln in lines:
                    base_len = len(ln)
                    delta = [0]

                    def _make_rep(
                        m: re.Match[str],
                        r_tpl: str = rep,
                        _base: int = base_len,
                        _delta: list[int] = delta,
                        _total: int = total_bytes,
                    ) -> str:
                        out_r: list[str] = []
                        rep_len = 0
                        m_len = m.end() - m.start()
                        k = 0
                        while k < len(r_tpl):
                            if r_tpl[k] == "\\" and k + 1 < len(r_tpl):
                                nxt = r_tpl[k + 1]
                                if nxt.isdigit():
                                    gi = int(nxt)
                                    if gi <= (m.lastindex or 0):
                                        piece = m.group(gi) or ""
                                        rep_len += len(piece)
                                        if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                            raise _SedBudgetExceeded
                                        out_r.append(piece)
                                    k += 2
                                    continue
                                if nxt == "n":
                                    piece = "\n"
                                elif nxt == "t":
                                    piece = "\t"
                                else:
                                    piece = nxt
                                rep_len += 1
                                if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                    raise _SedBudgetExceeded
                                out_r.append(piece)
                                k += 2
                                continue
                            if r_tpl[k] == "&":
                                piece = m.group(0)
                                rep_len += len(piece)
                                if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                    raise _SedBudgetExceeded
                                out_r.append(piece)
                                k += 1
                                continue
                            rep_len += 1
                            if _base + _delta[0] - m_len + rep_len > _SED_MAX_LINE_LEN:
                                raise _SedBudgetExceeded
                            out_r.append(r_tpl[k])
                            k += 1
                        _delta[0] += rep_len - m_len
                        if _base + _delta[0] > _SED_MAX_LINE_LEN or _total + _base + _delta[0] > MAX_STRING_LEN:
                            raise _SedBudgetExceeded
                        return "".join(out_r)

                    out_ln = cre.sub(_make_rep, ln, count=count)
                    if len(out_ln) > _SED_MAX_LINE_LEN:
                        return None
                    total_bytes += len(out_ln) + 1
                    if total_bytes > MAX_STRING_LEN:
                        return None
                    new_lines.append(out_ln)
            except (_SedBudgetExceeded, re.error):
                return None
            lines = new_lines

        total_after_op = sum(len(ln) + 1 for ln in lines)
        if total_after_op > MAX_STRING_LEN or any(len(ln) > _SED_MAX_LINE_LEN for ln in lines):
            return None

    out_text = "\n".join(lines) + ("\n" if trailing_nl else "")
    return out_text if len(out_text) <= MAX_STRING_LEN else None


def _emulate_awk(data: str, argv: list[str]) -> str | None:
    """Emulate common static awk/gawk obfuscation & assembly idioms."""
    if len(data) > MAX_STRING_LEN:
        return None
    fs: str | None = None
    prog: str | None = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-F" and i + 1 < len(argv):
            fs = argv[i + 1]
            i += 2
        elif a.startswith("-F") and len(a) > 2:
            fs = a[2:]
            i += 1
        elif a.startswith("-"):
            i += 1
        else:
            prog = a
            break
    if not prog or len(prog) > MAX_STRING_LEN:
        return None

    # Pattern 1: BEGIN { printf "%c%c...", 99, 117, 114, 108 } or print sprintf("%c", ...)
    out_chars: list[str] = []
    # Match printf("%c...", nums...) or printf "%c...", nums...
    m_pf = re.search(r'printf\s*(?:\(\s*)?"((?:%c)+)"\s*,\s*([0-9,\s]+)\)?', prog)
    if m_pf:
        nums = [int(x.strip()) for x in m_pf.group(2).split(",") if x.strip().isdigit()]
        if nums:
            if len(nums) > MAX_STRING_LEN:
                return None
            return "".join(chr(c & 0xFF) for c in nums)
    # Match repeated sprintf("%c", N) or printf("%c", N)
    chr_calls = re.findall(r'(?:s?printf)\s*\(\s*"%c"\s*,\s*(\d+)\s*\)', prog)
    if chr_calls:
        if len(chr_calls) > MAX_STRING_LEN:
            return None
        return "".join(chr(int(c) & 0xFF) for c in chr_calls)
    # Match print "literal" inside BEGIN
    m_pr = re.search(r'BEGIN\s*\{\s*print\s+"([^"]*)"\s*(?:;\s*)?\}', prog)
    if m_pr:
        out_pr = _decode_printf_escapes(m_pr.group(1)) + "\n"
        return out_pr if len(out_pr) <= MAX_STRING_LEN else None
    # Match simple field printing: {print $2 $1} or {print $2, $1}
    m_fld = re.fullmatch(r"\s*\{\s*print\s+([^};]+)(?:;\s*)?\}\s*", prog)
    if m_fld and data:
        expr = m_fld.group(1).strip()
        parts = re.split(r"\s*,\s*", expr)
        part_tokens = [re.findall(r'\$\d+|"[^"]*"', p) for p in parts]
        res_lines: list[str] = []
        total_len = 0
        for ln in data.splitlines():
            flds = ln.split(fs) if fs else ln.split()
            rendered_parts: list[str] = []
            line_len = 0
            for sub_tokens in part_tokens:
                buf: list[str] = []
                for st in sub_tokens:
                    if st.startswith("$"):
                        idx = int(st[1:])
                        piece = ln if idx == 0 else (flds[idx - 1] if 1 <= idx <= len(flds) else "")
                    elif st.startswith('"') and st.endswith('"'):
                        piece = _decode_printf_escapes(st[1:-1])
                    else:
                        continue
                    line_len += len(piece)
                    if total_len + line_len > MAX_STRING_LEN:
                        return None
                    buf.append(piece)
                rendered_parts.append("".join(buf))
            out_ln = " ".join(rendered_parts)
            total_len += len(out_ln) + 1
            if total_len > MAX_STRING_LEN:
                return None
            res_lines.append(out_ln)
        return "\n".join(res_lines) + ("\n" if data.endswith("\n") else "")
    _ = out_chars
    return None


def _emulate_xxd_reverse(data: str, argv: list[str]) -> bytes | None:
    """Emulate BOTH `xxd -r -p` (plain hex) AND `xxd -r` (standard hex dump, RS-04)."""
    flags = "".join(a[1:] for a in argv[1:] if a.startswith("-") and not a.startswith("--"))
    long_flags = set(a for a in argv[1:] if a.startswith("--"))
    is_rev = ("r" in flags) or ("--revert" in long_flags)
    if not is_rev:
        return None
    is_plain = ("p" in flags) or ("--plain" in long_flags)
    if is_plain:
        hex_only = re.sub(r"[^0-9A-Fa-f]", "", data)
        if not hex_only:
            return b""
        if len(hex_only) % 2 == 1:
            hex_only = hex_only[:-1]
        try:
            return bytes.fromhex(hex_only)
        except ValueError:
            return None

    # Standard xxd dump format: "00000000: 6375 726c 2068 7474  curl htt"
    out = bytearray()
    line_re = re.compile(r"^\s*[0-9A-Fa-f]+:\s+([0-9A-Fa-f ]+?)(?:\s{2,}.*|$)")
    matched_any = False
    for line in data.splitlines():
        if not line.strip():
            continue
        m = line_re.match(line)
        if m:
            matched_any = True
            h = m.group(1).replace(" ", "")
            if len(h) % 2 == 1:
                h = h[:-1]
            try:
                out.extend(bytes.fromhex(h))
            except ValueError:
                return None
    if matched_any:
        return bytes(out)
    # Fallback: if pure hex without addresses
    hex_only = re.sub(r"\s+", "", data)
    if hex_only and len(hex_only) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in hex_only):
        return bytes.fromhex(hex_only)
    return None


def _emulate_uudecode(data: str) -> bytes | None:
    lines = data.splitlines()
    in_body = False
    out = bytearray()
    for ln in lines:
        if not in_body:
            if ln.startswith("begin ") or ln.startswith("begin-base64 "):
                in_body = True
            continue
        if ln.strip() in ("end", "`", ""):
            if ln.strip() == "end":
                break
            continue
        try:
            out.extend(binascii.a2b_uu(ln))
        except binascii.Error:
            # Handle trailing space stripping
            try:
                nbytes = (((ord(ln[0]) - 32) & 0x3F) * 4 + 5) // 3
                out.extend(binascii.a2b_uu(ln.ljust(nbytes)))
            except Exception:
                return None
    return bytes(out) if in_body else None


def _emulate_cut(data: str, argv: list[str]) -> str | None:
    delim = "\t"
    fields_spec: str | None = None
    chars_spec: str | None = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-d" and i + 1 < len(argv):
            delim = argv[i + 1]
            i += 2
        elif a.startswith("-d") and len(a) > 2:
            delim = a[2:]
            i += 1
        elif a == "-f" and i + 1 < len(argv):
            fields_spec = argv[i + 1]
            i += 2
        elif a.startswith("-f") and len(a) > 2:
            fields_spec = a[2:]
            i += 1
        elif a in ("-c", "-b") and i + 1 < len(argv):
            chars_spec = argv[i + 1]
            i += 2
        elif (a.startswith("-c") or a.startswith("-b")) and len(a) > 2:
            chars_spec = a[2:]
            i += 1
        else:
            i += 1

    def _parse_ranges(spec: str, max_n: int) -> list[int]:
        idxs: list[int] = []
        for part in spec.split(","):
            if "-" in part:
                lo_s, hi_s = part.split("-", 1)
                lo = int(lo_s) if lo_s.isdigit() else 1
                hi = int(hi_s) if hi_s.isdigit() else max_n
                idxs.extend(range(max(1, lo), min(max_n, hi) + 1))
            elif part.isdigit():
                v = int(part)
                if 1 <= v <= max_n:
                    idxs.append(v)
        return sorted(set(idxs))

    lines = data.split("\n")
    trailing_nl = data.endswith("\n")
    if trailing_nl:
        lines = lines[:-1]
    out_lines: list[str] = []
    if chars_spec:
        for ln in lines:
            idxs = _parse_ranges(chars_spec, len(ln))
            out_lines.append("".join(ln[k - 1] for k in idxs))
    elif fields_spec:
        for ln in lines:
            parts = ln.split(delim)
            idxs = _parse_ranges(fields_spec, len(parts))
            out_lines.append(delim.join(parts[k - 1] for k in idxs))
    else:
        return None
    return "\n".join(out_lines) + ("\n" if trailing_nl else "")


def _emulate_dd(raw_bytes: bytes, argv: list[str]) -> bytes | None:
    conv: set[str] = set()
    for a in argv[1:]:
        if a.startswith("conv="):
            conv.update(a[5:].split(","))
    if "swab" in conv:
        b = bytearray(raw_bytes)
        for i in range(0, len(b) - 1, 2):
            b[i], b[i + 1] = b[i + 1], b[i]
        return bytes(b)
    return None


def _emulate_od(raw_bytes: bytes, argv: list[str]) -> str | None:
    """Basic static od formatting for common obfuscation patterns."""
    # Usually od is used as an encoder; if someone pipes into od -An -tx1 we can emulate
    flags = " ".join(argv[1:])
    if "-tx1" in flags and "-An" in flags:
        return " ".join(f"{b:02x}" for b in raw_bytes)
    return None


def _safe_b64decode(raw_text: str, ignore_garbage: bool = False) -> bytes | None:
    if ignore_garbage:
        cleaned = re.sub(r"[^A-Za-z0-9+/=_-]", "", raw_text)
    else:
        cleaned = re.sub(r"\s+", "", raw_text)
    if not cleaned:
        return b""
    pad = (-len(cleaned)) % 4
    padded = cleaned + ("=" * pad)
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        try:
            return base64.b64decode(padded.replace("-", "+").replace("_", "/"))
        except Exception:
            try:
                stripped = re.sub(r"[^A-Za-z0-9+/=]", "", cleaned)
                spad = (-len(stripped)) % 4
                return base64.b64decode(stripped + ("=" * spad))
            except Exception:
                return None


def _safe_b32decode(raw_text: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", raw_text).upper()
    if not cleaned:
        return b""
    pad = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except Exception:
        return None


# ============================================================================
# Safe Static AST Decoder for Embedded Python / Perl / Node / Ruby / PHP
# (ZERO Python eval/exec — Pure AST Pattern Interpreter!)
# ============================================================================


@dataclass
class _InterpResult:
    stdout_text: str | None = None
    stdout_bytes: bytes | None = None
    exec_shell_payloads: list[str] = field(default_factory=list)
    exec_script_payloads: list[tuple[str, str]] = field(default_factory=list)  # (lang, code)
    opaque_exec_reasons: list[str] = field(default_factory=list)
    bomb_error: _DecompressionBombError | None = None
    obf_tags: set[str] = field(default_factory=set)


class _SafePythonStaticEval:
    """Strictly pure-AST evaluator for common Python3 -c obfuscated decode chains."""

    def __init__(
        self,
        stdin_text: str = "",
        stdin_bytes: bytes = b"",
        script_argv: list[AbsVal] | None = None,
    ) -> None:
        self.env: dict[str, Any] = {}
        self.stdin_text = stdin_text
        self.stdin_bytes = stdin_bytes
        self.script_argv: list[AbsVal] = list(script_argv) if script_argv else []
        self.stdout_chunks: list[str] = []
        self.stdout_bytes_chunks: list[bytes] = []
        self.result = _InterpResult()
        self.steps = 0

    def run(self, code: str) -> _InterpResult:
        if not code or len(code) > MAX_STRING_LEN or "\x00" in code:
            return self.result
        try:
            tree = py_ast.parse(code)
        except (SyntaxError, ValueError, TypeError, RecursionError):
            return self.result
        try:
            for stmt in tree.body:
                self._exec_stmt(stmt)
        except _DecompressionBombError as bomb:
            self.result.bomb_error = bomb
        except Exception:
            pass
        if self.stdout_bytes_chunks:
            raw = b"".join(self.stdout_bytes_chunks)
            self.result.stdout_bytes = raw
            self.result.stdout_text = raw.decode("utf-8", errors="replace")
        elif self.stdout_chunks:
            txt = "".join(self.stdout_chunks)
            self.result.stdout_text = txt
            self.result.stdout_bytes = txt.encode("utf-8", errors="replace")
        return self.result

    def _tick(self) -> bool:
        self.steps += 1
        return self.steps <= 2048

    def _exec_stmt(self, stmt: py_ast.stmt) -> None:
        if not self._tick():
            return
        if isinstance(stmt, (py_ast.Import, py_ast.ImportFrom)):
            return
        if isinstance(stmt, py_ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, py_ast.Name):
                val = self._eval_expr(stmt.value)
                if val is not _UNKNOWN:
                    self.env[tgt.id] = val
            return
        if isinstance(stmt, py_ast.AugAssign) and isinstance(stmt.target, py_ast.Name):
            cur = self.env.get(stmt.target.id, _UNKNOWN)
            rhs = self._eval_expr(stmt.value)
            if cur is not _UNKNOWN and rhs is not _UNKNOWN:
                nv = self._apply_binop(stmt.op, cur, rhs)
                if nv is not _UNKNOWN:
                    self.env[stmt.target.id] = nv
            return
        if isinstance(stmt, py_ast.For):
            if isinstance(stmt.target, py_ast.Name):
                it = self._eval_expr(stmt.iter)
                if isinstance(it, (list, tuple, bytes, bytearray, str, range)):
                    for item in list(it)[:2048]:
                        if not self._tick():
                            break
                        self.env[stmt.target.id] = item
                        for sub in stmt.body:
                            self._exec_stmt(sub)
            return
        if isinstance(stmt, py_ast.Expr):
            self._eval_expr(stmt.value)

    def _call_name(self, func: py_ast.expr) -> str:
        if isinstance(func, py_ast.Name):
            return func.id
        if isinstance(func, py_ast.Attribute):
            base = self._call_name(func.value)
            return f"{base}.{func.attr}" if base else func.attr
        if isinstance(func, py_ast.Call):
            inner_name = self._call_name(func.func)
            if inner_name in ("__import__", "importlib.import_module") and func.args:
                mod = self._eval_expr(func.args[0])
                if isinstance(mod, str) and mod:
                    return mod
        return ""

    def _eval_expr(self, node: py_ast.expr) -> Any:
        if not self._tick():
            return _UNKNOWN
        if isinstance(node, py_ast.Constant):
            return node.value
        if isinstance(node, py_ast.Name):
            return self.env.get(node.id, _UNKNOWN)
        if isinstance(node, py_ast.Attribute):
            cname = self._call_name(node)
            if cname == "sys.argv":
                # Build concrete list if all script_argv elements are known & untainted
                out_argv: list[Any] = ["-c"]
                for av in self.script_argv:
                    if av.has_hard_taint() or not av.known:
                        out_argv.append(_UNKNOWN)
                    else:
                        out_argv.append(av.text)
                return out_argv
            return _UNKNOWN
        if isinstance(node, py_ast.List):
            vals = [self._eval_expr(e) for e in node.elts]
            return vals if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, py_ast.Tuple):
            vals = [self._eval_expr(e) for e in node.elts]
            return tuple(vals) if all(v is not _UNKNOWN for v in vals) else _UNKNOWN
        if isinstance(node, py_ast.UnaryOp):
            v = self._eval_expr(node.operand)
            if v is _UNKNOWN:
                return _UNKNOWN
            if isinstance(node.op, py_ast.USub) and isinstance(v, int):
                return -v
            if isinstance(node.op, py_ast.Invert) and isinstance(v, int):
                return ~v
            if isinstance(node.op, py_ast.UAdd) and isinstance(v, int):
                return +v
            return _UNKNOWN
        if isinstance(node, py_ast.BinOp):
            l = self._eval_expr(node.left)
            r = self._eval_expr(node.right)
            if l is _UNKNOWN or r is _UNKNOWN:
                return _UNKNOWN
            return self._apply_binop(node.op, l, r)
        if isinstance(node, py_ast.Subscript):
            val = self._eval_expr(node.value)
            if val is _UNKNOWN or not isinstance(val, (str, bytes, bytearray, list, tuple)):
                return _UNKNOWN
            sl = node.slice
            if isinstance(sl, py_ast.Slice):
                lo = self._eval_expr(sl.lower) if sl.lower else None
                hi = self._eval_expr(sl.upper) if sl.upper else None
                st = self._eval_expr(sl.step) if sl.step else None
                if _UNKNOWN in (lo, hi, st):
                    return _UNKNOWN
                if st == -1:
                    self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                return val[lo:hi:st]
            idx = self._eval_expr(sl)
            if isinstance(idx, int) and -len(val) <= idx < len(val):
                return val[idx]
            return _UNKNOWN
        if isinstance(node, (py_ast.ListComp, py_ast.GeneratorExp)):
            if len(node.generators) == 1 and not node.generators[0].ifs:
                gen = node.generators[0]
                if isinstance(gen.target, py_ast.Name):
                    it = self._eval_expr(gen.iter)
                    if isinstance(it, (list, tuple, bytes, bytearray, str, range)):
                        out_l: list[Any] = []
                        old_v = self.env.get(gen.target.id, _UNKNOWN)
                        for item in list(it)[:2048]:
                            if not self._tick():
                                break
                            self.env[gen.target.id] = item
                            ev = self._eval_expr(node.elt)
                            if ev is _UNKNOWN:
                                if old_v is _UNKNOWN:
                                    self.env.pop(gen.target.id, None)
                                else:
                                    self.env[gen.target.id] = old_v
                                return _UNKNOWN
                            out_l.append(ev)
                        if old_v is _UNKNOWN:
                            self.env.pop(gen.target.id, None)
                        else:
                            self.env[gen.target.id] = old_v
                        return out_l
            return _UNKNOWN
        if isinstance(node, py_ast.Call):
            return self._eval_call(node)
        return _UNKNOWN

    def _apply_binop(self, op: py_ast.operator, l: Any, r: Any) -> Any:
        try:
            if isinstance(op, py_ast.Add):
                if isinstance(l, (str, bytes, list, tuple)) and len(l) + len(r) > MAX_STRING_LEN:
                    return _UNKNOWN
                return l + r
            if isinstance(op, py_ast.Sub) and isinstance(l, int) and isinstance(r, int):
                return l - r
            if isinstance(op, py_ast.Mult):
                if isinstance(l, (str, bytes)) and isinstance(r, int) and len(l) * r > MAX_STRING_LEN:
                    return _UNKNOWN
                return l * r
            if isinstance(op, py_ast.FloorDiv) and isinstance(l, int) and isinstance(r, int) and r != 0:
                return l // r
            if isinstance(op, py_ast.Mod) and isinstance(l, int) and isinstance(r, int) and r != 0:
                return l % r
            if isinstance(op, py_ast.BitXor) and isinstance(l, int) and isinstance(r, int):
                self.result.obf_tags.add("OBF_XOR_DECODE")
                return l ^ r
            if isinstance(op, py_ast.BitAnd) and isinstance(l, int) and isinstance(r, int):
                return l & r
            if isinstance(op, py_ast.BitOr) and isinstance(l, int) and isinstance(r, int):
                return l | r
            if isinstance(op, py_ast.LShift) and isinstance(l, int) and isinstance(r, int) and 0 <= r <= 32:
                return l << r
            if isinstance(op, py_ast.RShift) and isinstance(l, int) and isinstance(r, int) and 0 <= r <= 32:
                return l >> r
        except Exception:
            return _UNKNOWN
        return _UNKNOWN

    def _eval_call(self, node: py_ast.Call) -> Any:
        cname = self._call_name(node.func)
        # Handle method calls on evaluated receiver
        if isinstance(node.func, py_ast.Attribute):
            recv = self._eval_expr(node.func.value)
            meth = node.func.attr
            if recv is not _UNKNOWN:
                args = [self._eval_expr(a) for a in node.args]
                if all(a is not _UNKNOWN for a in args):
                    if meth == "join" and isinstance(recv, str) and len(args) == 1 and isinstance(args[0], (list, tuple)):
                        if all(isinstance(x, str) for x in args[0]):
                            return _cap_str(recv.join(args[0]))
                    if meth == "join" and isinstance(recv, bytes) and len(args) == 1 and isinstance(args[0], (list, tuple)):
                        if all(isinstance(x, (bytes, bytearray)) for x in args[0]):
                            return recv.join(args[0])
                    if meth == "decode" and isinstance(recv, (bytes, bytearray)):
                        enc = args[0] if args and isinstance(args[0], str) else "utf-8"
                        if enc.lower().replace("-", "_") in ("rot_13", "rot13"):
                            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                            return codecs.decode(recv.decode("latin-1"), "rot_13")
                        return recv.decode(enc, errors="replace")
                    if meth == "encode" and isinstance(recv, str):
                        enc = args[0] if args and isinstance(args[0], str) else "utf-8"
                        return recv.encode(enc, errors="replace")
                    if meth == "strip" and isinstance(recv, (str, bytes)):
                        return recv.strip(*args) if args else recv.strip()
                    if meth == "replace" and isinstance(recv, str) and len(args) == 2:
                        return recv.replace(str(args[0]), str(args[1]))

        args = [self._eval_expr(a) for a in node.args]

        # Stdin reads
        if cname in ("sys.stdin.read",):
            return self.stdin_text
        if cname in ("sys.stdin.buffer.read",):
            return self.stdin_bytes

        # Dynamic execution sinks inside python3 -c
        if cname in ("os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"):
            if args and isinstance(args[0], str) and args[0].strip():
                self.result.exec_shell_payloads.append(args[0])
            elif args and isinstance(args[0], (list, tuple)) and all(isinstance(x, str) for x in args[0]):
                self.result.exec_shell_payloads.append(" ".join(args[0]))
            else:
                self.result.opaque_exec_reasons.append(f"python_opaque_shell_sink:{cname}")
            return _UNKNOWN

        if cname in ("exec", "eval"):
            if args and isinstance(args[0], (str, bytes)):
                code_s = args[0].decode("utf-8", errors="replace") if isinstance(args[0], bytes) else args[0]
                self.result.exec_script_payloads.append(("python", code_s))
            else:
                self.result.opaque_exec_reasons.append(f"python_opaque_eval:{cname}")
            return _UNKNOWN

        # Stdout emitters
        if cname == "print":
            if all(a is not _UNKNOWN for a in args):
                end_kw = "\n"
                for kw in node.keywords:
                    if kw.arg == "end":
                        ev = self._eval_expr(kw.value)
                        if isinstance(ev, str):
                            end_kw = ev
                txt = " ".join(
                    a.decode("utf-8", errors="replace") if isinstance(a, (bytes, bytearray)) else str(a)
                    for a in args
                ) + end_kw
                self.stdout_chunks.append(txt)
            return None
        if cname == "sys.stdout.write" and args and args[0] is not _UNKNOWN:
            self.stdout_chunks.append(str(args[0]))
            return None
        if cname == "sys.stdout.buffer.write" and args and isinstance(args[0], (bytes, bytearray)):
            self.stdout_bytes_chunks.append(bytes(args[0]))
            return None

        if any(a is _UNKNOWN for a in args):
            return _UNKNOWN

        # Pure data decoders
        if cname == "chr" and len(args) == 1 and isinstance(args[0], int) and 0 <= args[0] <= 0x10FFFF:
            return chr(args[0])
        if cname == "ord" and len(args) == 1 and isinstance(args[0], str) and len(args[0]) == 1:
            return ord(args[0])
        if cname == "range" and all(isinstance(a, int) for a in args) and 1 <= len(args) <= 3:
            r = range(*args)
            return r if len(r) <= 4096 else _UNKNOWN
        if cname in ("bytes", "bytearray") and len(args) == 1:
            if isinstance(args[0], (list, tuple)) and all(isinstance(x, int) and 0 <= x <= 255 for x in args[0]):
                return bytes(args[0])
            if isinstance(args[0], (bytes, bytearray)):
                return bytes(args[0])
        if cname in ("bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify", "unhexlify") and len(args) == 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            h = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return bytes.fromhex(re.sub(r"\s+", "", h))
            except ValueError:
                return _UNKNOWN
        if cname in (
            "base64.b64decode", "b64decode",
            "base64.urlsafe_b64decode", "urlsafe_b64decode",
            "binascii.a2b_base64", "a2b_base64",
        ) and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b64decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b85decode", "b85decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b85decode(re.sub(r"\s+", "", s))
            except Exception:
                return _UNKNOWN
        if cname in ("base64.a85decode", "a85decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.a85decode(s)
            except Exception:
                return _UNKNOWN
        if cname == "compile" and len(args) >= 1 and isinstance(args[0], (str, bytes)):
            return args[0]
        if cname in ("base64.b32decode", "b32decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            dec = _safe_b32decode(s)
            return dec if dec is not None else _UNKNOWN
        if cname in ("base64.b16decode", "b16decode") and len(args) >= 1:
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            s = args[0].decode("latin-1") if isinstance(args[0], (bytes, bytearray)) else str(args[0])
            try:
                return base64.b16decode(re.sub(r"\s+", "", s).upper())
            except Exception:
                return _UNKNOWN
        if cname in ("zlib.decompress", "decompress") and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            wbits = args[1] if len(args) >= 2 and isinstance(args[1], int) else None
            kind = "gzip" if (wbits and wbits >= 31) else ("deflate_raw" if (wbits and wbits < 0) else "zlib_auto")
            return _safe_decompress_stream(bytes(args[0]), kind)
        if cname == "gzip.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "gzip")
        if cname == "bz2.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "bzip2")
        if cname == "lzma.decompress" and len(args) >= 1 and isinstance(args[0], (bytes, bytearray)):
            self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
            return _safe_decompress_stream(bytes(args[0]), "lzma")
        if cname in ("codecs.decode", "codecs.encode") and len(args) >= 2:
            enc = str(args[1]).lower().replace("-", "_")
            if enc in ("rot_13", "rot13") and isinstance(args[0], str):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                return codecs.decode(args[0], "rot_13")
            if enc == "hex" and isinstance(args[0], (str, bytes)):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                h = args[0].decode("latin-1") if isinstance(args[0], bytes) else args[0]
                return bytes.fromhex(re.sub(r"\s+", "", h))
            if enc == "base64" and isinstance(args[0], (str, bytes)):
                self.result.obf_tags.add("OBF_PYTHON_STATIC_DECODE")
                s = args[0].decode("latin-1") if isinstance(args[0], bytes) else args[0]
                dec = _safe_b64decode(s)
                return dec if dec is not None else _UNKNOWN
        if cname == "reversed" and len(args) == 1 and isinstance(args[0], (str, bytes, list, tuple)):
            return list(reversed(args[0]))
        return _UNKNOWN


_UNKNOWN = object()


def _emulate_other_interpreter(lang: str, code: str) -> _InterpResult:
    """Static pattern decoders for perl -e, node -e, ruby -e, php -r."""
    res = _InterpResult()
    decoded_str: str | None = None

    if lang == "perl":
        m_b64 = re.search(r'decode_base64\s*(?:\(\s*)?[\'"]([A-Za-z0-9+/=\s_-]+)[\'"](?:\s*\))?', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PERL_STATIC_DECODE")
        m_hex = re.search(r'pack\s*(?:\(\s*)?[\'"]H\*[\'"]\s*,\s*[\'"]([0-9A-Fa-f\s]+)[\'"](?:\s*\))?', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PERL_STATIC_DECODE")
            except ValueError:
                pass
        m_rev = re.search(r'reverse\s*(?:\(\s*)?[\'"]([^\'"]+)[\'"](?:\s*\))?', code)
        if m_rev and decoded_str is None:
            decoded_str = m_rev.group(1)[::-1]
            res.obf_tags.add("OBF_PERL_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:system|exec)\s*(?:\(|\s)', code) or "`" in code:
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str
        elif re.search(r'\b(?:eval|system|exec)\s*(?:\(|\s)', code) and "$" in code:
            res.opaque_exec_reasons.append("perl_opaque_exec")

    elif lang == "javascript":
        m_b64 = re.search(
            r'Buffer\.from\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*,\s*[\'"]base64[\'"]\s*\)',
            code,
        )
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
        m_hex = re.search(
            r'Buffer\.from\s*\(\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*,\s*[\'"]hex[\'"]\s*\)',
            code,
        )
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
            except ValueError:
                pass
        m_cc = re.search(r'String\.fromCharCode\s*\(\s*([0-9,\s]+)\s*\)', code)
        if m_cc and decoded_str is None:
            nums = [int(x.strip()) for x in m_cc.group(1).split(",") if x.strip().isdigit()]
            if nums:
                decoded_str = "".join(chr(c & 0xFFFF) for c in nums)
                res.obf_tags.add("OBF_NODE_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:execSync|exec|spawnSync)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            elif re.search(r'\beval\s*\(', code):
                res.exec_script_payloads.append(("javascript", decoded_str))
            else:
                res.stdout_text = decoded_str
        elif re.search(r'\b(?:eval|execSync)\s*\(', code):
            res.opaque_exec_reasons.append("node_opaque_exec")

    elif lang == "ruby":
        m_b64 = re.search(r'Base64\.(?:strict_)?decode64\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*\)', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_RUBY_STATIC_DECODE")
        m_hex = re.search(r'\[\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*\]\.pack\s*\(\s*[\'"]H\*[\'"]\s*\)', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_RUBY_STATIC_DECODE")
            except ValueError:
                pass
        if decoded_str is not None:
            if re.search(r'\b(?:system|exec)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str

    elif lang == "php":
        m_b64 = re.search(r'base64_decode\s*\(\s*[\'"]([A-Za-z0-9+/=\s]+)[\'"]\s*\)', code)
        if m_b64:
            b = _safe_b64decode(m_b64.group(1))
            if b is not None:
                decoded_str = b.decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PHP_STATIC_DECODE")
        m_hex = re.search(r'hex2bin\s*\(\s*[\'"]([0-9A-Fa-f\s]+)[\'"]\s*\)', code)
        if m_hex and decoded_str is None:
            try:
                decoded_str = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1))).decode("utf-8", errors="replace")
                res.obf_tags.add("OBF_PHP_STATIC_DECODE")
            except ValueError:
                pass
        m_r13 = re.search(r'str_rot13\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)', code)
        if m_r13 and decoded_str is None:
            decoded_str = codecs.decode(m_r13.group(1), "rot_13")
            res.obf_tags.add("OBF_PHP_STATIC_DECODE")
        if decoded_str is not None:
            if re.search(r'\b(?:system|shell_exec|passthru|exec)\s*\(', code):
                res.exec_shell_payloads.append(decoded_str)
            else:
                res.stdout_text = decoded_str

    return res


# ============================================================================
# Provenance Layer & Artifact Classification
# ============================================================================


@dataclass
class ProvenanceLayer:
    layer_id: int
    parent_layer_id: int | None
    transform_chain: list[str]
    source_text: str
    sha256: str
    bytes_len: int
    canonical_commands: list[str] = field(default_factory=list)
    children: list[ProvenanceLayer] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer_id": self.layer_id,
            "parent_layer_id": self.parent_layer_id,
            "transform_chain": list(self.transform_chain),
            "sha256": self.sha256,
            "bytes_len": self.bytes_len,
            "source_text": self.source_text[:8192],
            "canonical_commands": list(self.canonical_commands),
            "children": [ch.to_dict() for ch in self.children],
        }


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


# ============================================================================
# Core Symbolic Evaluator & Recursive Multi-Layer Unwrapper
# ============================================================================


class _SymbolicEvaluator:
    def __init__(self, pillar_a: dict[str, Any]) -> None:
        self.pillar_a = pillar_a
        self.has_pillar_a_spoofing = bool(pillar_a.get("spoof_flags"))

        self.eval_steps = 0
        self.budget_exceeded = bool(pillar_a.get("budget_exceeded"))
        self.budget_flags: list[str] = []
        self._budget_flag_set: set[str] = set()

        self.obfuscation_tags: set[str] = set()
        self.recovered_commands: list[dict[str, Any]] = []
        self.env_hooks: list[dict[str, Any]] = []
        self.unlisted_sinks: list[dict[str, Any]] = []
        self.opaque_dynamic_exec_events: list[dict[str, Any]] = []
        self.extracted_artifacts: list[dict[str, Any]] = []
        self._artifact_dedup: set[tuple[str, str]] = set()
        self.benign_allowlisted_evals: list[dict[str, Any]] = []

        self.layers: list[ProvenanceLayer] = []
        self._layer_by_id: dict[int, ProvenanceLayer] = {}
        self._next_layer_id = 0
        self.max_layer_depth = 0
        self._func_call_depth = 0
        self._alias_depth = 0
        self._cmdsubst_depth = 0

        self.root_env = AbsEnv()

    def _add_budget_flag(self, flag: str) -> None:
        self.budget_exceeded = True
        if flag not in self._budget_flag_set:
            self._budget_flag_set.add(flag)
            self.budget_flags.append(flag)

    def _tick(self) -> bool:
        self.eval_steps += 1
        if self.eval_steps > MAX_EVAL_STEPS:
            self._add_budget_flag("EVAL_STEP_BUDGET_EXCEEDED")
            return False
        return True

    def _add_opaque_event(
        self,
        sink: str,
        reason: str,
        taint_sources: set[str] | list[str],
        layer_id: int,
        detail: str = "",
    ) -> None:
        srcs = sorted(set(taint_sources))
        entry = {
            "event": "OPAQUE_DYNAMIC_EXEC",
            "sink": sink,
            "reason": reason,
            "taint_sources": srcs,
            "layer_id": layer_id,
            "detail": detail[:256],
        }
        if entry not in self.opaque_dynamic_exec_events:
            self.opaque_dynamic_exec_events.append(entry)

    def _add_unlisted_sink(
        self,
        kind: str,
        command: str,
        detail: str,
        layer_id: int,
        severity: str = "HIGH",
    ) -> None:
        entry = {
            "kind": kind,
            "command": command,
            "detail": detail[:256],
            "layer_id": layer_id,
            "severity": severity,
        }
        if entry not in self.unlisted_sinks:
            self.unlisted_sinks.append(entry)

    def _add_artifact(
        self,
        raw_bytes: bytes,
        artifact_type: str,
        ext: str,
        source_transform: str,
        layer_id: int,
    ) -> None:
        if not raw_bytes or len(self.extracted_artifacts) >= MAX_EXTRACTED_ARTIFACTS:
            return
        capped = raw_bytes[:MAX_DECOMPRESSED_BYTES]
        sha = hashlib.sha256(capped).hexdigest()
        key = (artifact_type, sha)
        if key in self._artifact_dedup:
            return
        self._artifact_dedup.add(key)
        idx = len(self.extracted_artifacts)
        is_bin = _is_likely_binary(capped)
        text_preview = None if is_bin else capped[:8192].decode("utf-8", errors="replace")
        self.extracted_artifacts.append(
            {
                "artifact_id": f"art_{idx}",
                "layer_id": layer_id,
                "artifact_type": artifact_type,
                "suggested_filename": f"artifact_{idx}_L{layer_id}.{ext}",
                "source_transform": source_transform,
                "sha256": sha,
                "size_bytes": len(capped),
                "content_text": text_preview,
                "content_b64": base64.b64encode(capped).decode("ascii"),
            }
        )

    def _create_layer(
        self,
        source_text: str,
        parent_layer_id: int | None,
        transform_chain: list[str],
        depth: int,
    ) -> ProvenanceLayer:
        lid = self._next_layer_id
        self._next_layer_id += 1
        raw = source_text.encode("utf-8", errors="replace")
        layer = ProvenanceLayer(
            layer_id=lid,
            parent_layer_id=parent_layer_id,
            transform_chain=list(transform_chain),
            source_text=source_text,
            sha256=hashlib.sha256(raw).hexdigest(),
            bytes_len=len(raw),
        )
        self.layers.append(layer)
        self._layer_by_id[lid] = layer
        if parent_layer_id is not None and parent_layer_id in self._layer_by_id:
            self._layer_by_id[parent_layer_id].children.append(layer)
        if depth > self.max_layer_depth:
            self.max_layer_depth = depth
        return layer

    def unwrap_script_layer(
        self,
        source_text: str,
        parent_layer_id: int | None,
        transform_chain: list[str],
        depth: int,
        env: AbsEnv,
        preparsed_ast: hs_parser.Script | None = None,
    ) -> tuple[ProvenanceLayer | None, AbsVal]:
        """Parse and symbolically evaluate a Bash script layer (Layer 0..16)."""
        if depth > MAX_UNWRAP_LAYERS:
            self._add_budget_flag("MAX_UNWRAP_LAYERS_EXCEEDED")
            self._add_opaque_event(
                sink=transform_chain[-1] if transform_chain else "unwrap",
                reason="max_unwrap_layers_exceeded",
                taint_sources={"depth_budget_exceeded"},
                layer_id=parent_layer_id or 0,
                detail=source_text[:128],
            )
            return None, AbsVal.opaque("max_unwrap_layers_exceeded")

        if not self._tick():
            return None, AbsVal.opaque("eval_step_budget_exceeded")

        layer = self._create_layer(source_text, parent_layer_id, transform_chain, depth)
        if depth >= 1 and source_text.strip():
            self._add_artifact(
                source_text.encode("utf-8", errors="replace"),
                artifact_type="shell_layer",
                ext="sh",
                source_transform=" -> ".join(transform_chain),
                layer_id=layer.layer_id,
            )

        ast = preparsed_ast if preparsed_ast is not None else hs_parser.parse_bash(source_text)
        if ast.budget_exceeded:
            self._add_budget_flag("PARSER_BUDGET_EXCEEDED")
        stdout = self.eval_script(ast, env, layer.layer_id, depth)
        return layer, stdout

    # ------------------------------------------------------------------------
    # Statement / Compound Command Evaluation
    # ------------------------------------------------------------------------

    def _eval_statement_sequence(
        self, stmts: list[Any], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        outputs: list[AbsVal] = []
        i = 0
        while i < len(stmts):
            if not self._tick():
                break
            st = stmts[i]
            # Special Pillar A pattern: `declare -A m=([a]=curl [b]=sh)` parses as
            # SimpleCommand(declare, -A, m=) followed by Subshell(...) or List([Subshell(...), ...])
            if (
                i + 1 < len(stmts)
                and isinstance(st, hs_parser.SimpleCommand)
                and st.words
                and st.words[0].static_text() in ("declare", "typeset", "local")
                and st.words[-1].static_text().endswith("=")
            ):
                nxt = stmts[i + 1]
                if isinstance(nxt, hs_parser.Subshell):
                    self._eval_declare_compound_array(st, nxt, env, layer_id, depth)
                    i += 2
                    continue
                if isinstance(nxt, hs_parser.List) and nxt.items and isinstance(nxt.items[0], hs_parser.Subshell):
                    self._eval_declare_compound_array(st, nxt.items[0], env, layer_id, depth)
                    rem_out = self._eval_statement_sequence(nxt.items[1:], env, layer_id, depth)
                    if rem_out.text or rem_out.raw_bytes or rem_out.tainted or not rem_out.known:
                        outputs.append(rem_out)
                    i += 2
                    continue
            out = self.eval_node(st, env, layer_id, depth, stdin=None)
            if out.text or out.raw_bytes or out.tainted or not out.known:
                outputs.append(out)
            i += 1
        return AbsVal.concat(outputs) if outputs else AbsVal.concrete("")

    def eval_script(
        self, script: hs_parser.Script, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        return self._eval_statement_sequence(script.statements, env, layer_id, depth)

    def _eval_declare_compound_array(
        self,
        cmd: hs_parser.SimpleCommand,
        sub: hs_parser.Subshell,
        env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> None:
        raw_words = [self._eval_word_single(w, env, layer_id, depth).text for w in cmd.words]
        is_assoc = any("A" in w for w in raw_words[1:-1] if w.startswith("-"))
        var_name = raw_words[-1][:-1]
        if not _IDENT_RE.match(var_name):
            return
        if is_assoc:
            env.attrs.setdefault(var_name, set()).add("A")
        else:
            env.attrs.setdefault(var_name, set()).add("a")
        # Extract elements from sub.body
        elems: list[hs_parser.Word] = []
        for s in sub.body.statements:
            if isinstance(s, hs_parser.SimpleCommand):
                elems.extend(s.words)
        if is_assoc:
            for ew in elems:
                ev = self._eval_word_single(ew, env, layer_id, depth)
                m = re.match(r"^\[([^\]]+)\]=(.*)$", ev.text, re.DOTALL)
                if m:
                    env.set_array_elem(var_name, m.group(1), AbsVal.concrete(m.group(2)))
        else:
            vals = [self._eval_word_single(ew, env, layer_id, depth) for ew in elems]
            env.set_array(var_name, vals)

    def eval_node(
        self,
        node: Any,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
        in_pipeline: bool = False,
        pipeline_index: int = 0,
    ) -> AbsVal:
        if not self._tick():
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.Script):
            return self.eval_script(node, env, layer_id, depth)

        if isinstance(node, hs_parser.List):
            return self._eval_statement_sequence(node.items, env, layer_id, depth)

        if isinstance(node, hs_parser.Pipeline):
            return self._eval_pipeline(node, env, layer_id, depth, stdin=stdin)

        if isinstance(node, hs_parser.SimpleCommand):
            return self._eval_simple_command(
                node, env, layer_id, depth,
                stdin=stdin, in_pipeline=in_pipeline, pipeline_index=pipeline_index,
            )

        if isinstance(node, hs_parser.Subshell):
            child_env = env.clone()
            self._eval_heredocs(node.heredocs, child_env, layer_id, depth, cmd_name="subshell")
            return self.eval_script(node.body, child_env, layer_id, depth)

        if isinstance(node, hs_parser.BraceGroup):
            self._eval_heredocs(node.heredocs, env, layer_id, depth, cmd_name="brace_group")
            return self.eval_script(node.body, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundIf):
            outs = []
            for cond, body in node.branches:
                # Always evaluate condition; statically evaluate body unless condition is provably `false`
                self.eval_script(cond, env, layer_id, depth)
                if not self._is_provably_false_cond(cond):
                    o = self.eval_script(body, env, layer_id, depth)
                    if o.text or o.raw_bytes or o.tainted or not o.known:
                        outs.append(o)
            if node.else_body is not None:
                o = self.eval_script(node.else_body, env, layer_id, depth)
                if o.text or o.raw_bytes or o.tainted or not o.known:
                    outs.append(o)
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        if isinstance(node, hs_parser.CompoundFor):
            return self._eval_for(node, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundWhileUntil):
            # Bounded static evaluation (1 pass to surface commands/sinks safely)
            self.eval_script(node.condition, env, layer_id, depth)
            return self.eval_script(node.body, env, layer_id, depth)

        if isinstance(node, hs_parser.CompoundCase):
            word_val = self._eval_word_single(node.word, env, layer_id, depth)
            outs = []
            matched_any = False
            for arm in node.arms:
                pats = [self._eval_word_single(p, env, layer_id, depth).text for p in arm.patterns]
                if word_val.known:
                    if any(self._case_pattern_match(word_val.text, pat) for pat in pats):
                        matched_any = True
                        outs.append(self.eval_script(arm.body, env, layer_id, depth))
                        if arm.terminator == ";;":
                            break
                else:
                    outs.append(self.eval_script(arm.body, env, layer_id, depth))
            if not matched_any and not word_val.known:
                pass
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        if isinstance(node, hs_parser.FunctionDef):
            env.functions[node.name] = node.body
            if node.name in _SENSITIVE_SHADOW_COMMANDS:
                env.record_shadow(node.name, "function", f"function {node.name}", layer_id)
                self._add_unlisted_sink(
                    kind="FUNCTION_SHADOW",
                    command=node.name,
                    detail=f"Function shadows sensitive command '{node.name}'",
                    layer_id=layer_id,
                    severity="HIGH",
                )
            # Also statically inspect function body on a cloned env (isolated FS) so hidden commands inside
            # defined functions are surfaced even if invoked indirectly!
            inspect_env = env.clone(share_fs=False)
            self.eval_node(node.body, inspect_env, layer_id, depth)
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.ArithCmd):
            self._eval_arith_context(
                node.expr, node.embedded_substs, env, layer_id, depth, sink_label="((...))"
            )
            return AbsVal.concrete("")

        if isinstance(node, hs_parser.CondExpr):
            self._eval_cond_expr(node, env, layer_id, depth)
            return AbsVal.concrete("")

        return AbsVal.concrete("")

    def _is_provably_false_cond(self, cond: hs_parser.Script) -> bool:
        if len(cond.statements) == 1 and isinstance(cond.statements[0], hs_parser.SimpleCommand):
            sc = cond.statements[0]
            if not sc.assignments and len(sc.words) == 1 and sc.words[0].raw == "false":
                return True
        return False

    def _case_pattern_match(self, text: str, pattern: str) -> bool:
        if pattern == "*":
            return True
        return _glob_fullmatch(pattern, text, slash_sensitive=False)

    def _eval_for(
        self, node: hs_parser.CompoundFor, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        outs: list[AbsVal] = []
        if node.embedded_substs:
            for cs in node.embedded_substs:
                self._add_unlisted_sink(
                    "ARITHMETIC_SUBSCRIPT_EXEC", "for ((...))", cs.raw, layer_id, "CRITICAL"
                )
                self.eval_script(cs.body_ast, env.clone(), layer_id, depth)

        if node.is_arithmetic:
            if node.arith_init:
                self._eval_arith_context(node.arith_init, [], env, layer_id, depth, "for_arith")
            iters = 0
            while iters < 256 and self._tick():
                if node.arith_cond:
                    c_val, c_known, _, _ = self._eval_arith_context(
                        node.arith_cond, [], env, layer_id, depth, "for_arith"
                    )
                    if not c_known:
                        if iters == 0:
                            outs.append(self.eval_script(node.body, env, layer_id, depth))
                        break
                    if c_val == 0:
                        break
                o = self.eval_script(node.body, env, layer_id, depth)
                if o.text:
                    outs.append(o)
                if node.arith_step:
                    self._eval_arith_context(node.arith_step, [], env, layer_id, depth, "for_arith")
                iters += 1
            return AbsVal.concat(outs) if outs else AbsVal.concrete("")

        # Word-list `for var in w1 w2 ...; do ...; done`
        items: list[AbsVal] = []
        for w in node.words:
            items.extend(self._eval_word_multi(w, env, layer_id, depth))
        if not items:
            items = [AbsVal.concrete("")]
        for it in items[:512]:
            if not self._tick():
                break
            if node.var_name:
                env.set_var(node.var_name, it)
            o = self.eval_script(node.body, env, layer_id, depth)
            if o.text or o.raw_bytes or o.tainted or not o.known:
                outs.append(o)
        return AbsVal.concat(outs) if outs else AbsVal.concrete("")

    def _eval_cond_expr(
        self, node: hs_parser.CondExpr, env: AbsEnv, layer_id: int, depth: int
    ) -> None:
        # RS-02: [[ -v 'a[$(...)]' ]] and [[ expr1 -eq expr2 ]]
        if node.embedded_substs:
            for cs in node.embedded_substs:
                self._add_unlisted_sink(
                    kind="ARITHMETIC_SUBSCRIPT_EXEC",
                    command="[[...]]",
                    detail=f"Embedded substitution in [[ ]]: {cs.raw}",
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
                self.eval_script(cs.body_ast, env.clone(), layer_id, depth)

        toks = [self._eval_word_single(w, env, layer_id, depth) for w in node.tokens]
        arith_ops = {"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}
        for idx, tv in enumerate(toks):
            if tv.text == "-v" and idx + 1 < len(toks):
                target = toks[idx + 1]
                self._check_arith_string_for_exec(target.text, target, env, layer_id, depth, "[[ -v ]]")
            elif tv.text in arith_ops:
                if idx - 1 >= 0:
                    lhs = toks[idx - 1]
                    self._check_arith_string_for_exec(lhs.text, lhs, env, layer_id, depth, f"[[ {tv.text} ]]")
                if idx + 1 < len(toks):
                    rhs = toks[idx + 1]
                    self._check_arith_string_for_exec(rhs.text, rhs, env, layer_id, depth, f"[[ {tv.text} ]]")

    # ------------------------------------------------------------------------
    # RS-02 Arithmetic Context Evaluation & Subscript Execution Extraction
    # ------------------------------------------------------------------------

    def _check_arith_string_for_exec(
        self,
        expr_text: str,
        expr_val: AbsVal | None,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        sink_label: str,
    ) -> None:
        """RS-02: Check if an arithmetic string or variable value contains [$(...)] or [`...`]."""
        if _ARITH_EMBED_HINT_RE.search(expr_text):
            emb, _, _ = hs_parser._scan_arith_embedded_substs(
                expr_text, 0, hs_parser._ParseContext()
            )
            if emb:
                self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
                self._add_unlisted_sink(
                    kind="ARITHMETIC_SUBSCRIPT_EXEC",
                    command=sink_label,
                    detail=f"Arithmetic subscript command execution: {expr_text[:160]}",
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                for cs in emb:
                    # Unwrap the inner command substitution as a child provenance layer!
                    inner_src = cs.raw[2:-1] if cs.raw.startswith("$(") and cs.raw.endswith(")") else cs.raw.strip("`")
                    self.unwrap_script_layer(
                        inner_src,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{sink_label} subscript exec"],
                        depth=depth + 1,
                        env=env.clone(),
                        preparsed_ast=cs.body_ast,
                    )
        if expr_val is not None and expr_val.has_hard_taint():
            self._add_opaque_event(
                sink=sink_label,
                reason="tainted_value_in_arithmetic_context",
                taint_sources=expr_val.taint_sources,
                layer_id=layer_id,
                detail=expr_text[:160],
            )

    def _eval_arith_context(
        self,
        expr: str,
        embedded_substs: list[hs_parser.CmdSubstPart],
        env: AbsEnv,
        layer_id: int,
        depth: int,
        sink_label: str,
    ) -> tuple[int, bool, bool, set[str]]:
        # 1. Direct embedded $(...) / `...` in arithmetic expression
        for cs in embedded_substs:
            self.obfuscation_tags.add("OBF_ARITH_SUBSCRIPT_EXEC")
            self._add_unlisted_sink(
                kind="ARITHMETIC_SUBSCRIPT_EXEC",
                command=sink_label,
                detail=f"Direct embedded substitution in arithmetic context: {cs.raw}",
                layer_id=layer_id,
                severity="CRITICAL",
            )
            inner_src = cs.raw[2:-1] if cs.raw.startswith("$(") and cs.raw.endswith(")") else cs.raw.strip("`")
            self.unwrap_script_layer(
                inner_src,
                parent_layer_id=layer_id,
                transform_chain=[f"{sink_label} embedded subst"],
                depth=depth + 1,
                env=env.clone(),
                preparsed_ast=cs.body_ast,
            )

        # 2. Check string itself if it arrived dynamically (e.g. via `let "$x"`)
        if not embedded_substs and _ARITH_EMBED_HINT_RE.search(expr):
            self._check_arith_string_for_exec(expr, None, env, layer_id, depth, sink_label)

        # 3. Evaluate pure 64-bit integer expression with callback checking EVERY referenced var!
        checked_vars: set[str] = set()

        def _on_var_ref(var_name: str, cur_env: AbsEnv) -> None:
            if var_name in checked_vars:
                return
            checked_vars.add(var_name)
            v = cur_env.get_var(var_name)
            if v.text:
                self._check_arith_string_for_exec(
                    v.text, v, cur_env, layer_id, depth, f"{sink_label}({var_name})"
                )
            elif v.has_hard_taint():
                self._add_opaque_event(
                    sink=sink_label,
                    reason="tainted_var_in_arithmetic_context",
                    taint_sources=v.taint_sources,
                    layer_id=layer_id,
                    detail=f"var={var_name}",
                )

        ev = _ArithEvaluator(env, on_var_ref=_on_var_ref)
        return ev.evaluate(expr)

    # ------------------------------------------------------------------------
    # Pipeline Evaluation
    # ------------------------------------------------------------------------

    def _eval_pipeline(
        self,
        pipe: hs_parser.Pipeline,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
    ) -> AbsVal:
        cur_stream: AbsVal | None = stdin
        n_cmds = len(pipe.commands)
        for idx, cmd in enumerate(pipe.commands):
            if not self._tick():
                break
            # In Bash, pipeline stages run in subshells unless single command;
            # clone env for intermediate stages when n_cmds > 1, except allow `read` on last stage?
            # Actually standard Bash runs pipeline stages in subshells, while recording all findings globally.
            stage_env = env.clone() if n_cmds > 1 else env
            cur_stream = self.eval_node(
                cmd,
                stage_env,
                layer_id,
                depth,
                stdin=cur_stream,
                in_pipeline=(n_cmds > 1),
                pipeline_index=idx,
            )
        return cur_stream if cur_stream is not None else AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # RS-01 Environment-Hook Inspection
    # ------------------------------------------------------------------------

    def _inspect_env_hook(
        self,
        var_name: str,
        val: AbsVal,
        context: str,
        target_cmd: str,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        raw_word: hs_parser.Word | None = None,
    ) -> None:
        is_bash_func = bool(_BASH_FUNC_RE.match(var_name))
        if not is_bash_func and var_name not in ENV_HOOK_CATALOG:
            return
        if var_name == "PATH":
            if not (_is_untrusted_path_value(val.text) or val.has_hard_taint()):
                return
        category = "shell_hook" if is_bash_func else ENV_HOOK_CATALOG[var_name]
        hook_entry = {
            "var": var_name,
            "value": val.text[:512],
            "known": val.known,
            "tainted": val.tainted,
            "taint_sources": sorted(val.taint_sources),
            "context": context,
            "target_command": target_cmd,
            "category": category,
            "layer_id": layer_id,
        }
        if hook_entry not in self.env_hooks:
            self.env_hooks.append(hook_entry)

        # Recursively parse script-bearing hook values!
        if var_name in _SCRIPT_BEARING_ENV_HOOKS or is_bash_func:
            # Check if raw_word is a <(...) process substitution (e.g. BASH_ENV=<(echo ...))
            if raw_word is not None:
                for p in raw_word.parts:
                    if isinstance(p, hs_parser.ProcSubstPart):
                        ps_out = self.eval_script(p.body_ast, env.clone(), layer_id, depth)
                        if ps_out.has_hard_taint() or not ps_out.known:
                            self._add_opaque_event(
                                sink=f"ENV_HOOK:{var_name}",
                                reason="tainted_proc_subst_in_env_hook",
                                taint_sources=ps_out.taint_sources or {"proc_subst_opaque"},
                                layer_id=layer_id,
                                detail=p.raw,
                            )
                        elif ps_out.text.strip():
                            self.unwrap_script_layer(
                                ps_out.text,
                                parent_layer_id=layer_id,
                                transform_chain=[f"ENV_HOOK {var_name}=<(...)"],
                                depth=depth + 1,
                                env=env.clone(),
                            )
                        return

            if val.has_hard_taint():
                self._add_opaque_event(
                    sink=f"ENV_HOOK:{var_name}",
                    reason="tainted_script_in_env_hook",
                    taint_sources=val.taint_sources,
                    layer_id=layer_id,
                    detail=val.text[:160],
                )
            elif val.text.strip():
                payload = val.text.strip()
                if is_bash_func:
                    # Shellshock-style `() { body; }`
                    m_bf = re.match(r"^\(\)\s*\{(.*)\}\s*$", payload, re.DOTALL)
                    if m_bf:
                        payload = m_bf.group(1).strip()
                if var_name in ("BASH_ENV", "ENV") and payload.startswith("/") and payload in env.written_files:
                    payload = env.written_files[payload].text
                elif var_name in ("BASH_ENV", "ENV") and payload in env.tainted_files:
                    self._add_opaque_event(
                        sink=f"ENV_HOOK:{var_name}",
                        reason="tainted_file_in_bash_env",
                        taint_sources=env.tainted_files[payload],
                        layer_id=layer_id,
                        detail=payload,
                    )
                    return
                elif var_name in ("BASH_ENV", "ENV") and payload.startswith("/") and " " not in payload:
                    # File path (not inline script) — recorded in env_hooks, nothing inline to unwrap
                    return
                self.unwrap_script_layer(
                    payload,
                    parent_layer_id=layer_id,
                    transform_chain=[f"ENV_HOOK {var_name}"],
                    depth=depth + 1,
                    env=env.clone(),
                )

    # ------------------------------------------------------------------------
    # Word & Expansion Evaluation
    # ------------------------------------------------------------------------

    def _detect_word_obfuscation(self, word: hs_parser.Word, expanded_text: str, is_cmd_pos: bool) -> None:
        raw = word.raw
        # Empty quote splicing like c''url or c""url or multi-segment quote splitting c'u'r"l"
        if len(word.parts) >= 2:
            if any(
                (isinstance(p, hs_parser.SingleQuotedPart) and p.text == "")
                or (isinstance(p, hs_parser.DoubleQuotedPart) and not p.parts)
                for p in word.parts
            ):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
            elif is_cmd_pos and any(
                isinstance(p, (hs_parser.SingleQuotedPart, hs_parser.DoubleQuotedPart))
                for p in word.parts
            ):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
            # Empty var / empty cmdsubst splice like c$()u$@r$*l or c${x}url
            has_lit = any(isinstance(p, (hs_parser.LiteralPart, hs_parser.SingleQuotedPart)) and p.text for p in word.parts)
            if has_lit and is_cmd_pos:
                for p in word.parts:
                    if isinstance(p, hs_parser.CmdSubstPart) and not p.body_ast.statements:
                        self.obfuscation_tags.add("OBF_EMPTY_VAR_SPLICE")
                    elif isinstance(p, hs_parser.VarExpansionPart) and p.name in ("@", "*"):
                        self.obfuscation_tags.add("OBF_EMPTY_VAR_SPLICE")
        # Backslash splitting inside command word e.g. c\url or \c\u\r\l
        if is_cmd_pos and "\\" in raw and not raw.startswith(("'", '"')):
            # Ignore single leading \cmd (common alias bypass like \ls or \rm) unless multiple backslashes or mid-word backslash
            if raw.count("\\") >= 2 or (raw.find("\\") > 0):
                self.obfuscation_tags.add("OBF_QUOTE_BACKSLASH_SPLIT")
        # ANSI-C quoting decoding printable non-whitespace ASCII letters/symbols
        for p in word.parts:
            if isinstance(p, hs_parser.AnsiCQuotedPart):
                if re.search(r"\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{1,4})", p.raw):
                    if any(0x21 <= ord(c) <= 0x7E for c in p.decoded):
                        self.obfuscation_tags.add("OBF_ANSI_C_QUOTING")
            elif isinstance(p, hs_parser.LocaleQuotedPart):
                if is_cmd_pos or any(not isinstance(sp, hs_parser.LiteralPart) for sp in p.parts):
                    self.obfuscation_tags.add("OBF_LOCALE_QUOTING")

    def _expand_brace_items(self, items: list[str]) -> tuple[list[str], bool]:
        """Expand a single BraceExpansionPart's items (comma list or a..z / 1..10 sequence)."""
        if len(items) == 1 and ".." in items[0]:
            parts = items[0].split("..")
            if len(parts) in (2, 3):
                a, b = parts[0], parts[1]
                step_v = _safe_int_token(parts[2], max_digits=18) if len(parts) == 3 else 1
                step = max(1, abs(step_v if step_v is not None else 1))
                # Integer range
                if re.fullmatch(r"-?\d+", a) and re.fullmatch(r"-?\d+", b):
                    ia = _safe_int_token(a, max_digits=18)
                    ib = _safe_int_token(b, max_digits=18)
                    if ia is None or ib is None:
                        return [], True
                    width = 0
                    if (a.startswith("0") and len(a) > 1) or (b.startswith("0") and len(b) > 1):
                        width = min(max(len(a), len(b)), 32)
                    direction = 1 if ia <= ib else -1
                    total = (abs(ib - ia) // step) + 1
                    exceeded = total > MAX_BRACE_EXPANSIONS
                    res: list[str] = []
                    cur = ia
                    for _ in range(min(total, MAX_BRACE_EXPANSIONS)):
                        s = str(cur).zfill(width) if width else str(cur)
                        res.append(s)
                        cur += direction * step
                    return res, exceeded
                # Single-char alpha range
                if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
                    oa, ob = ord(a), ord(b)
                    direction = 1 if oa <= ob else -1
                    total = (abs(ob - oa) // step) + 1
                    exceeded = total > MAX_BRACE_EXPANSIONS
                    res = []
                    cur = oa
                    for _ in range(min(total, MAX_BRACE_EXPANSIONS)):
                        res.append(chr(cur))
                        cur += direction * step
                    return res, exceeded
        # Comma list (recursively expand nested braces inside items)
        out: list[str] = []
        exceeded = False
        for it in items:
            if "{" in it and "}" in it:
                sub_w = hs_parser._decompose_word(it, 0, hs_parser._ParseContext())
                sub_expanded, sub_exc = self._expand_word_braces(sub_w)
                if sub_exc:
                    exceeded = True
                for sw in sub_expanded:
                    if len(out) >= MAX_BRACE_EXPANSIONS:
                        exceeded = True
                        break
                    out.append(sw.raw)
            else:
                if len(out) >= MAX_BRACE_EXPANSIONS:
                    exceeded = True
                    break
                out.append(it)
        return out, exceeded

    def _expand_word_braces(self, word: hs_parser.Word) -> tuple[list[hs_parser.Word], bool]:
        """Expand unquoted BraceExpansionPart(s) into multiple Words (capped at 64)."""
        if not any(isinstance(p, hs_parser.BraceExpansionPart) for p in word.parts):
            return [word], False

        self.obfuscation_tags.add("OBF_BRACE_EXPANSION")
        combos: list[str] = [""]
        exceeded = False

        for part in word.parts:
            if isinstance(part, hs_parser.BraceExpansionPart):
                alts, part_exc = self._expand_brace_items(part.items)
                if part_exc:
                    exceeded = True
                new_combos: list[str] = []
                for prefix in combos:
                    for alt in alts:
                        if len(new_combos) >= MAX_BRACE_EXPANSIONS:
                            exceeded = True
                            break
                        new_combos.append(prefix + alt)
                    if exceeded:
                        break
                combos = new_combos
            else:
                seg = getattr(part, "raw", None)
                if seg is None:
                    if isinstance(part, hs_parser.LiteralPart):
                        seg = part.text
                    elif isinstance(part, hs_parser.SingleQuotedPart):
                        seg = "'" + part.text + "'"
                    elif isinstance(part, hs_parser.GlobPart):
                        seg = part.pattern
                    else:
                        seg = ""
                combos = [c + seg for c in combos]

        if exceeded:
            self._add_budget_flag("EXPANSION_BOMB_DETECTED")
        ctx = hs_parser._ParseContext()
        return [hs_parser._decompose_word(c, 0, ctx) for c in combos], exceeded

    def _eval_word_single(
        self, word: hs_parser.Word, env: AbsEnv, layer_id: int, depth: int, is_cmd_pos: bool = False
    ) -> AbsVal:
        """Evaluate a Word to a single concatenated AbsVal (no IFS word splitting)."""
        parts_vals: list[AbsVal] = []
        for part in word.parts:
            parts_vals.append(self._eval_part(part, env, layer_id, depth, quoted=True))
        res = AbsVal.concat(parts_vals) if parts_vals else AbsVal.concrete("")
        self._detect_word_obfuscation(word, res.text, is_cmd_pos=is_cmd_pos)
        return res

    def _eval_word_multi(
        self, word: hs_parser.Word, env: AbsEnv, layer_id: int, depth: int, is_cmd_pos: bool = False
    ) -> list[AbsVal]:
        """Evaluate a Word with brace expansion, parameter expansion, and exact POSIX IFS splitting."""
        expanded_words, _ = self._expand_word_braces(word)
        results: list[AbsVal] = []
        ifs = env.get_ifs()
        custom_ifs = ifs != " \t\n"

        for w_idx, w in enumerate(expanded_words):
            cmd_pos_here = is_cmd_pos and (w_idx == 0) and (len(results) == 0)
            # Check for pure "${arr[@]}" / "${arr[@]<op>...}" or "$@" / "${@:off:len}" inside DoubleQuotedPart -> multiple words
            if (
                len(w.parts) == 1
                and isinstance(w.parts[0], hs_parser.DoubleQuotedPart)
                and len(w.parts[0].parts) == 1
                and isinstance(w.parts[0].parts[0], hs_parser.VarExpansionPart)
            ):
                vp = w.parts[0].parts[0]
                if not vp.indirect and (
                    (vp.name == "@" and not vp.is_array)
                    or (vp.is_array and vp.subscript == "@")
                ):
                    arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=True)
                    if arr_multi is not None:
                        results.extend(arr_multi)
                        continue

            # Check for unquoted array expansion ${arr[@]} / ${arr[*]} (with or without slice/strip/subst/case op)
            if len(w.parts) == 1 and isinstance(w.parts[0], hs_parser.VarExpansionPart):
                vp = w.parts[0]
                if (
                    not vp.indirect
                    and (
                        (vp.name in ("@", "*") and not vp.is_array)
                        or (vp.is_array and vp.subscript in ("@", "*"))
                    )
                ):
                    arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=False)
                    if arr_multi is not None:
                        for av in arr_multi:
                            pieces = split_posix_ifs(av.text, ifs)
                            if pieces:
                                for pc in pieces:
                                    nv = av.copy()
                                    nv.text = pc
                                    results.append(nv)
                        continue

            # General word evaluation: track quoted vs unquoted segments for POSIX IFS splitting!
            # Each item: (AbsVal, splittable: bool)
            segments: list[tuple[AbsVal, bool]] = []
            has_quoted_part = False
            for part in w.parts:
                if isinstance(part, (hs_parser.SingleQuotedPart, hs_parser.AnsiCQuotedPart, hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                    has_quoted_part = True
                    segments.append((self._eval_part(part, env, layer_id, depth, quoted=True), False))
                elif isinstance(part, (hs_parser.LiteralPart, hs_parser.GlobPart)):
                    segments.append((self._eval_part(part, env, layer_id, depth, quoted=False), False))
                else:
                    # Unquoted expansion (VarExpansionPart, CmdSubstPart, ArithSubstPart, ProcSubstPart)
                    av = self._eval_part(part, env, layer_id, depth, quoted=False)
                    splittable = not isinstance(part, hs_parser.ProcSubstPart)
                    segments.append((av, splittable))

            # Build resulting words with exact IFS splitting on splittable segments
            cur_word_parts: list[AbsVal] = []
            produced_words: list[AbsVal] = []
            for av, splittable in segments:
                if not splittable:
                    cur_word_parts.append(av)
                    continue
                if not av.text:
                    # Empty unquoted expansion produces nothing (preserves taint if hard-tainted)
                    if av.has_hard_taint():
                        cur_word_parts.append(av)
                    elif av.has_only_unset_taint() and len(segments) == 1:
                        cur_word_parts.append(av)
                    continue
                pieces = split_posix_ifs(av.text, ifs)
                if not pieces:
                    continue
                if len(pieces) > 1 and custom_ifs:
                    self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                ifs_ws = {c for c in ifs if c in (" ", "\t", "\n")}
                starts_with_delim = bool(ifs) and av.text[0] in ifs and (av.text[0] not in ifs_ws or bool(cur_word_parts))
                ends_with_delim = bool(ifs) and av.text[-1] in ifs

                if starts_with_delim and cur_word_parts:
                    produced_words.append(AbsVal.concat(cur_word_parts))
                    cur_word_parts = []

                for p_i, pc in enumerate(pieces):
                    pv = av.copy()
                    pv.text = pc
                    if p_i == 0:
                        cur_word_parts.append(pv)
                    else:
                        produced_words.append(AbsVal.concat(cur_word_parts))
                        cur_word_parts = [pv]

                if ends_with_delim and cur_word_parts:
                    produced_words.append(AbsVal.concat(cur_word_parts))
                    cur_word_parts = []

            if cur_word_parts:
                produced_words.append(AbsVal.concat(cur_word_parts))
            elif has_quoted_part and not produced_words:
                produced_words.append(AbsVal.concrete(""))

            if produced_words:
                self._detect_word_obfuscation(w, produced_words[0].text, is_cmd_pos=cmd_pos_here)
                # Static command-path glob resolution ONLY in command position (zero host FS!)
                if cmd_pos_here and any(isinstance(p, hs_parser.GlobPart) for p in w.parts):
                    pat = produced_words[0].text
                    resolved = resolve_static_command_glob(pat)
                    if resolved:
                        self.obfuscation_tags.add("OBF_COMMAND_PATH_GLOB")
                        produced_words[0].text = resolved[0]
                        produced_words[0].alternatives = tuple(resolved)
                results.extend(produced_words)

        return results

    def _eval_part(
        self, part: Any, env: AbsEnv, layer_id: int, depth: int, quoted: bool
    ) -> AbsVal:
        if isinstance(part, hs_parser.LiteralPart):
            txt = part.text
            # Basic tilde expansion at unquoted literal start
            if not quoted and (txt == "~" or txt.startswith("~/")):
                home = env.get_var("HOME").text or "/home/user"
                txt = home + txt[1:]
            return AbsVal.concrete(txt)

        if isinstance(part, hs_parser.SingleQuotedPart):
            return AbsVal.concrete(part.text)

        if isinstance(part, hs_parser.AnsiCQuotedPart):
            return AbsVal.concrete(part.decoded)

        if isinstance(part, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
            sub_vals = [self._eval_part(sp, env, layer_id, depth, quoted=True) for sp in part.parts]
            return AbsVal.concat(sub_vals) if sub_vals else AbsVal.concrete("")

        if isinstance(part, hs_parser.GlobPart):
            return AbsVal.concrete(part.pattern)

        if isinstance(part, hs_parser.VarExpansionPart):
            return self._eval_var_expansion(part, env, layer_id, depth, quoted=quoted)

        if isinstance(part, hs_parser.CmdSubstPart):
            child_env = env.clone()
            self._cmdsubst_depth += 1
            try:
                out = self.eval_script(part.body_ast, child_env, layer_id, depth)
            finally:
                self._cmdsubst_depth -= 1
            # Bash strips trailing newlines from command substitution stdout!
            out.text = out.text.rstrip("\n")
            return out

        if isinstance(part, hs_parser.ProcSubstPart):
            # Evaluate process substitution body to capture stdout & record any commands inside
            child_env = env.clone()
            before_cmds = len(self.recovered_commands)
            out = self.eval_script(part.body_ast, child_env, layer_id, depth)
            if part.direction == ">":
                # Output process substitution `>(cmd)` is a write sink feeding cmd's stdin!
                # Unwrap transparent wrappers (`env`, `command`, `nice`, `nohup`, `timeout`, `stdbuf`, `sudo`, `exec`).
                _PROCSUB_WRAPPERS = frozenset({
                    "env", "command", "nice", "nohup", "timeout", "stdbuf", "sudo", "exec", "setsid",
                })
                sink_bin = ""
                for rec in self.recovered_commands[before_cmds:]:
                    argv_rec = [str(a) for a in rec.get("argv", [])]
                    rb = str(rec.get("resolved_binary", "")).strip()
                    cand = rb
                    if argv_rec:
                        idx_w = 0
                        while idx_w < len(argv_rec):
                            tok = argv_rec[idx_w].strip()
                            base_tok = tok.rsplit("/", 1)[-1]
                            if base_tok in _PROCSUB_WRAPPERS:
                                idx_w += 1
                                while idx_w < len(argv_rec):
                                    opt = argv_rec[idx_w].strip()
                                    if opt == "--":
                                        idx_w += 1
                                        break
                                    if opt.startswith("-") or (base_tok == "env" and "=" in opt):
                                        idx_w += 1
                                        continue
                                    break
                                continue
                            cand = base_tok
                            break
                    if cand:
                        sink_bin = cand
                        break
                vpath = (
                    f"/dev/fd/procsub_out_{self.eval_steps}:{sink_bin}"
                    if sink_bin
                    else f"/dev/fd/procsub_out_{self.eval_steps}"
                )
                return AbsVal.concrete(vpath)
            # Represent input `<(...)` as virtual fd token while keeping stdout payload on a pseudo-path in env!
            vpath = f"/dev/fd/procsub_{self.eval_steps}"
            if out.has_hard_taint() or not out.known:
                env.tainted_files[vpath] = set(out.taint_sources or {"proc_subst_opaque"})
            else:
                env.written_files[vpath] = out.copy()
            av = AbsVal.concrete(vpath)
            if out.has_hard_taint():
                av.tainted = True
                av.taint_sources = set(out.taint_sources)
            return av

        if isinstance(part, hs_parser.ArithSubstPart):
            val, known, tainted, tsrcs = self._eval_arith_context(
                part.expr, part.embedded_substs, env, layer_id, depth, sink_label="$((...))"
            )
            if known:
                return AbsVal.concrete(str(val))
            return AbsVal(text=str(val), known=False, tainted=tainted, taint_sources=tsrcs)

        return AbsVal.concrete("")

    def _apply_param_op_to_val(
        self,
        val: AbsVal,
        vp: hs_parser.VarExpansionPart,
        name: str,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> AbsVal:
        """Apply scalar parameter operator (:, /, //, /#, /%, #, ##, %, %%, ^, ,, ~, @) to one AbsVal."""
        op = vp.operator
        if op is None:
            return val
        if not val.known and val.has_hard_taint():
            return val

        def _eval_arg() -> AbsVal:
            if vp.argument_parts:
                return AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                )
            return AbsVal.concrete(vp.argument or "")

        if op == ":":
            self.obfuscation_tags.add("OBF_SUBSTRING_SLICING")
            arg_text = _eval_arg().text
            off_s, len_s = self._split_slice_args(arg_text)
            off_val, off_ok, _, _ = self._eval_arith_context(off_s, [], env, layer_id, depth, "slice_off")
            if not off_ok:
                return AbsVal.opaque(f"slice:{name}")
            s = val.text
            start = (len(s) + off_val) if off_val < 0 else off_val
            if start < 0:
                return AbsVal.concrete("")
            if len_s is None:
                res_s = s[start:]
            else:
                len_val, len_ok, _, _ = self._eval_arith_context(len_s, [], env, layer_id, depth, "slice_len")
                if not len_ok:
                    return AbsVal.opaque(f"slice:{name}")
                if len_val < 0:
                    end = len(s) + len_val
                    res_s = s[start:end] if end >= start else ""
                else:
                    res_s = s[start : start + len_val]
            out = val.copy()
            out.text = res_s
            return out

        if op in ("/", "//", "/#", "/%"):
            self.obfuscation_tags.add("OBF_PATTERN_SUBST")
            pat_s, rep_s = self._split_subst_args(vp.argument or "", env, layer_id, depth)
            out = val.copy()
            out.text = _cap_str(bash_pattern_subst(val.text, pat_s, rep_s, op))
            return out

        if op in ("#", "##", "%", "%%"):
            pat_s = _eval_arg().text
            out = val.copy()
            out.text = bash_strip_affix(val.text, pat_s, op)
            return out

        if op in ("^", "^^", ",", ",,", "~", "~~"):
            self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
            pat_s = _eval_arg().text if vp.argument else None
            out = val.copy()
            out.text = bash_case_modify(val.text, pat_s, op)
            return out

        if op == "@":
            xf = vp.transform or (vp.argument or "")
            out = val.copy()
            if xf == "E":
                self.obfuscation_tags.add("OBF_PARAM_TRANSFORM_AT_E")
                out.text = hs_parser.decode_ansi_c(val.text)
            elif xf == "Q":
                out.text = "'" + val.text.replace("'", "'\\''") + "'"
            elif xf == "L":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text.lower()
            elif xf == "U":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text.upper()
            elif xf == "u":
                self.obfuscation_tags.add("OBF_CASE_MODIFICATION")
                out.text = val.text[:1].upper() + val.text[1:]
            elif xf == "a":
                out.text = "".join(sorted(env.attrs.get(name, set())))
            return out

        return val

    def _eval_array_expansion_multi(
        self,
        vp: hs_parser.VarExpansionPart,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> list[AbsVal] | None:
        """Evaluate array-wide expansion `${arr[@]}` / `${arr[@]:off:len}` / `${arr[@]#pfx}` /
        `${arr[@]//pat/rep}` / `${@:off:len}` returning per-element list of AbsVals."""
        op = vp.operator
        if op == "#" and vp.raw.startswith("${#"):
            return None
        if op in (":-", "-", ":=", "=", ":+", "+", ":?", "?"):
            return None

        is_pos_params = (vp.name in ("@", "*")) and not vp.is_array
        arr_vals = env.get_array_all(vp.name)

        if op is None:
            return arr_vals

        if op == ":":
            self.obfuscation_tags.add("OBF_SUBSTRING_SLICING")
            if vp.argument_parts:
                arg_text = AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                ).text
            else:
                arg_text = vp.argument or ""
            off_s, len_s = self._split_slice_args(arg_text)
            off_val, off_ok, _, _ = self._eval_arith_context(off_s, [], env, layer_id, depth, "arr_slice_off")
            if not off_ok:
                return [AbsVal.opaque(f"slice:{vp.name}")]
            if is_pos_params:
                # For ${@:off:len}, offset 0 is $0, offset 1 is $1
                seq = [env.get_var("0")] + arr_vals
            else:
                seq = arr_vals
            start = (len(seq) + off_val) if off_val < 0 else off_val
            if start < 0:
                return []
            if len_s is None:
                return seq[start:]
            len_val, len_ok, _, _ = self._eval_arith_context(len_s, [], env, layer_id, depth, "arr_slice_len")
            if not len_ok:
                return [AbsVal.opaque(f"slice:{vp.name}")]
            if len_val < 0:
                return []
            return seq[start : start + len_val]

        if op in ("/", "//", "/#", "/%", "#", "##", "%", "%%", "^", "^^", ",", ",,", "~", "~~", "@"):
            return [
                self._apply_param_op_to_val(el, vp, vp.name, env, layer_id, depth, quoted=quoted)
                for el in arr_vals
            ]
        return None

    def _eval_var_expansion(
        self,
        vp: hs_parser.VarExpansionPart,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        quoted: bool,
    ) -> AbsVal:
        raw = vp.raw
        name = vp.name
        op = vp.operator

        # 1. ${!prefix*} / ${!prefix@}
        if vp.indirect and op in ("!*", "!@"):
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            matching = sorted(k for k in env.vars.keys() if k.startswith(name))
            ifs = env.get_ifs()
            sep = (ifs[0] if ifs else "") if op == "!*" else " "
            return AbsVal.concrete(sep.join(matching))

        # 2. ${!arr[@]} / ${!arr[*]} (array keys)
        if vp.indirect and vp.is_array and vp.subscript in ("@", "*"):
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            keys = env.get_array_keys(name)
            ifs = env.get_ifs()
            sep = (ifs[0] if ifs else "") if vp.subscript == "*" else " "
            return AbsVal.concrete(sep.join(keys))

        # 3. Length ${#var} or ${#arr[@]} / ${#arr[*]}
        if op == "#" and raw.startswith("${#"):
            if vp.is_array and vp.subscript in ("@", "*"):
                return AbsVal.concrete(str(len(env.get_array_all(name))))
            val = self._fetch_var_or_elem(vp, env, layer_id, depth)
            return AbsVal.concrete(str(len(val.text))) if val.known else AbsVal.opaque(f"len:{name}")

        # 4. Indirect expansion ${!ptr}
        if vp.indirect:
            self.obfuscation_tags.add("OBF_INDIRECT_EXPANSION")
            ptr_val = env.get_var(name)
            if ptr_val.has_hard_taint() or not ptr_val.known:
                return AbsVal.opaque(f"indirect:{name}")
            target_spec = ptr_val.text.strip()
            if not target_spec:
                return AbsVal.concrete("")
            # Support indirect array element like ptr='a[1]'
            m_arr = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", target_spec)
            if m_arr:
                sub_vp = hs_parser.VarExpansionPart(
                    raw=f"${{{target_spec}}}",
                    name=m_arr.group(1),
                    is_array=True,
                    subscript=m_arr.group(2),
                )
                val = self._fetch_var_or_elem(sub_vp, env, layer_id, depth)
                var_is_set = True
            else:
                val = env.get_var(target_spec)
                var_is_set = env.is_set(target_spec)
                name = target_spec
        else:
            _, used_nameref = env.resolve_nameref(name)
            if used_nameref:
                self.obfuscation_tags.add("OBF_NAMEREF")
            # Array "${arr[*]}" / "${arr[@]}" (with optional element-wise slice/strip/subst/case op)
            if vp.is_array and vp.subscript in ("*", "@"):
                arr_multi = self._eval_array_expansion_multi(vp, env, layer_id, depth, quoted=quoted)
                if arr_multi is not None:
                    if vp.subscript == "*":
                        ifs = env.get_ifs()
                        if ifs != " \t\n":
                            self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                        sep = ifs[0] if ifs else ""
                    else:
                        sep = " "
                    parts: list[AbsVal] = []
                    for i, av in enumerate(arr_multi):
                        if i > 0 and sep:
                            parts.append(AbsVal.concrete(sep))
                        parts.append(av)
                    return AbsVal.concat(parts) if parts else AbsVal.concrete("")
                arr_vals = env.get_array_all(name)
                if vp.subscript == "*":
                    ifs = env.get_ifs()
                    if ifs != " \t\n":
                        self.obfuscation_tags.add("OBF_CUSTOM_IFS")
                    sep = ifs[0] if ifs else ""
                    parts = []
                    for i, av in enumerate(arr_vals):
                        if i > 0 and sep:
                            parts.append(AbsVal.concrete(sep))
                        parts.append(av)
                    val = AbsVal.concat(parts) if parts else AbsVal.concrete("")
                else:
                    parts = []
                    for i, av in enumerate(arr_vals):
                        if i > 0:
                            parts.append(AbsVal.concrete(" "))
                        parts.append(av)
                    val = AbsVal.concat(parts) if parts else AbsVal.concrete("")
                var_is_set = bool(arr_vals)
            else:
                val = self._fetch_var_or_elem(vp, env, layer_id, depth)
                var_is_set = env.is_set(name) if not vp.is_array else (val.known or bool(val.text))

        if op is None:
            return val

        # Evaluate argument parts if needed
        def _eval_arg() -> AbsVal:
            if vp.argument_parts:
                return AbsVal.concat(
                    [self._eval_part(p, env, layer_id, depth, quoted=quoted) for p in vp.argument_parts]
                )
            return AbsVal.concrete(vp.argument or "")

        # 5. Default / Assign / Alternate / Error operators (RS-04 := / = mutate AbsEnv!)
        if op in (":-", "-", ":=", "=", ":+", "+", ":?", "?"):
            is_empty = (not var_is_set) or (val.known and val.text == "")
            cond_unset = is_empty if op.startswith(":") else (not var_is_set)
            if op in (":-", "-"):
                return _eval_arg() if cond_unset else val
            if op in (":=", "="):
                if cond_unset:
                    arg_v = _eval_arg()
                    env.set_var(name, arg_v)
                    return arg_v
                return val
            if op in (":+", "+"):
                return AbsVal.concrete("") if cond_unset else _eval_arg()
            if op in (":?", "?"):
                return AbsVal.concrete("") if cond_unset else val

        return self._apply_param_op_to_val(val, vp, name, env, layer_id, depth, quoted=quoted)

    def _fetch_var_or_elem(
        self, vp: hs_parser.VarExpansionPart, env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        name = vp.name
        target, _ = env.resolve_nameref(name)
        if not vp.is_array:
            return env.get_var(name)
        sub_raw = vp.subscript or "0"
        # Evaluate subscript parts (RS-02: check for embedded command substitution in subscript!)
        if vp.subscript_parts:
            sub_val = AbsVal.concat(
                [self._eval_part(p, env, layer_id, depth, quoted=True) for p in vp.subscript_parts]
            )
            sub_str = sub_val.text
        else:
            sub_str = sub_raw
        if _ARITH_EMBED_HINT_RE.search(sub_raw):
            self._check_arith_string_for_exec(sub_raw, None, env, layer_id, depth, f"${{{name}[...]}}")

        if "A" in env.attrs.get(target, set()) or target in env.assoc_arrays:
            d = env.assoc_arrays.get(target, {})
            if sub_str in d:
                return d[sub_str].copy()
            return AbsVal(text="", known=False, tainted=True, taint_sources={f"unset_var:{target}[{sub_str}]"})

        idx_val, idx_ok, _, _ = self._eval_arith_context(sub_str, [], env, layer_id, depth, f"{target}[]")
        if not idx_ok:
            return AbsVal.opaque(f"array_idx:{target}")
        if target in env.arrays:
            arr = env.arrays[target]
            if idx_val < 0 and arr:
                idx_val = max(arr.keys()) + 1 + idx_val
            if idx_val in arr:
                return arr[idx_val].copy()
            return AbsVal.concrete("")
        if idx_val == 0 and target in env.vars:
            return env.vars[target].copy()
        return AbsVal.concrete("")

    def _split_slice_args(self, arg: str) -> tuple[str, str | None]:
        depth = 0
        for i, ch in enumerate(arg):
            if ch in ("(", "{", "["):
                depth += 1
            elif ch in (")", "}", "]"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                return arg[:i], arg[i + 1 :]
        return arg, None

    def _split_subst_args(
        self, raw_arg: str, env: AbsEnv, layer_id: int, depth: int
    ) -> tuple[str, str]:
        i = 0
        n = len(raw_arg)
        bdepth = 0
        split_at = -1
        while i < n:
            ch = raw_arg[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("{", "("):
                bdepth += 1
            elif ch in ("}", ")"):
                bdepth = max(0, bdepth - 1)
            elif ch == "/" and bdepth == 0:
                split_at = i
                break
            i += 1
        ctx = hs_parser._ParseContext()
        if split_at == -1:
            p_parts = hs_parser._decompose_double_quoted_parts(raw_arg, 0, ctx)
            pat = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in p_parts]).text
            return pat, ""
        p_raw, r_raw = raw_arg[:split_at], raw_arg[split_at + 1 :]
        p_parts = hs_parser._decompose_double_quoted_parts(p_raw, 0, ctx)
        r_parts = hs_parser._decompose_double_quoted_parts(r_raw, 0, ctx)
        pat = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in p_parts]).text
        rep = AbsVal.concat([self._eval_part(p, env, layer_id, depth, True) for p in r_parts]).text
        return pat, rep

    # ------------------------------------------------------------------------
    # Heredoc Evaluation (RS-03: Unquoted Heredocs Execute Even on ':' or 'true'!)
    # ------------------------------------------------------------------------

    def _eval_heredocs(
        self,
        heredocs: list[hs_parser.Heredoc],
        env: AbsEnv,
        layer_id: int,
        depth: int,
        cmd_name: str,
    ) -> AbsVal | None:
        last_body: AbsVal | None = None
        for hd in heredocs:
            if hd.quoted:
                # Strictly quoted heredoc: dead code on ':' / 'true'
                body_val = AbsVal.concrete(hd.body)
                if cmd_name not in (":", "true") and len(hd.body.strip()) >= 8:
                    self._add_artifact(
                        hd.body.encode("utf-8", errors="replace"),
                        artifact_type="heredoc",
                        ext="txt",
                        source_transform=f"heredoc <<'{hd.delimiter}'",
                        layer_id=layer_id,
                    )
                last_body = body_val
            else:
                # RS-03: Unquoted heredoc ALWAYS evaluates $, $(...), `...`, $((...)) EVEN on ':' or 'true'!
                has_exec_subst = any(
                    isinstance(p, (hs_parser.CmdSubstPart, hs_parser.ArithSubstPart))
                    for p in hd.body_parts
                )
                if has_exec_subst and cmd_name in (":", "true"):
                    self.obfuscation_tags.add("OBF_UNQUOTED_HEREDOC_EXEC")
                    self._add_unlisted_sink(
                        kind="UNQUOTED_HEREDOC_NOOP",
                        command=cmd_name,
                        detail=f"Unquoted heredoc <<{hd.delimiter} on '{cmd_name}' executes substitutions",
                        layer_id=layer_id,
                        severity="CRITICAL",
                    )
                parts_vals = [
                    self._eval_part(p, env, layer_id, depth, quoted=True)
                    for p in hd.body_parts
                ]
                last_body = AbsVal.concat(parts_vals) if parts_vals else AbsVal.concrete("")
        return last_body

    # ------------------------------------------------------------------------
    # SimpleCommand Evaluation (Scoped Prefix Assignments, $_, Sinks, Wrappers)
    # ------------------------------------------------------------------------

    def _apply_assignment(
        self,
        asgn: hs_parser.Assignment,
        target_env: AbsEnv,
        eval_env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> tuple[str, AbsVal, hs_parser.Word | None]:
        append = asgn.operator == "+="
        if asgn.is_array:
            elems: list[AbsVal] = []
            for w in asgn.array_elements:
                elems.extend(self._eval_word_multi(w, eval_env, layer_id, depth))
            target_env.set_array(asgn.name, elems, append=append)
            joined = AbsVal.concrete(" ".join(e.text for e in elems))
            return asgn.name, joined, None

        val = (
            self._eval_word_single(asgn.value, eval_env, layer_id, depth)
            if asgn.value is not None
            else AbsVal.concrete("")
        )
        # Check integer attribute (declare -i) -> arithmetic context (RS-02!)
        if "i" in target_env.attrs.get(asgn.name, set()):
            ival, ik, it, its = self._eval_arith_context(
                val.text, [], eval_env, layer_id, depth, f"declare -i {asgn.name}"
            )
            if ik:
                val = AbsVal.concrete(str(ival))
            elif it:
                val = AbsVal(text=val.text, known=False, tainted=True, taint_sources=its)

        if asgn.subscript is not None:
            # RS-02: array subscript in assignment
            if asgn.subscript_parts:
                sub_val = AbsVal.concat(
                    [self._eval_part(p, eval_env, layer_id, depth, quoted=True) for p in asgn.subscript_parts]
                )
                sub_s = sub_val.text
            else:
                sub_s = asgn.subscript
            if _ARITH_EMBED_HINT_RE.search(asgn.subscript):
                self._check_arith_string_for_exec(
                    asgn.subscript, None, eval_env, layer_id, depth, f"{asgn.name}[...]="
                )
            target_env.set_array_elem(asgn.name, sub_s, val, append=append)
        else:
            target_env.set_var(asgn.name, val, append=append)
        resolved_name, used_nr = target_env.resolve_nameref(asgn.name)
        if used_nr:
            self.obfuscation_tags.add("OBF_NAMEREF")
        return resolved_name, val, asgn.value

    def _eval_simple_command(
        self,
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        layer_id: int,
        depth: int,
        stdin: AbsVal | None = None,
        in_pipeline: bool = False,
        pipeline_index: int = 0,
    ) -> AbsVal:
        # 1. Bare variable assignment or redirection-only statement (e.g. `$(< file)` fast read!)
        if not cmd.words:
            for asgn in cmd.assignments:
                vname, vval, raw_w = self._apply_assignment(asgn, env, env, layer_id, depth)
                self._inspect_env_hook(vname, vval, "assignment", "", env, layer_id, depth, raw_w)
            if cmd.heredocs:
                self._eval_heredocs(cmd.heredocs, env, layer_id, depth, cmd_name="")
            # Bash built-in `$(< file)` / `$(< <(cmd))` reads file/procsub to stdout when wordless!
            if cmd.redirections:
                read_out: AbsVal | None = None
                for r in cmd.redirections:
                    tval = self._eval_word_single(r.target, env, layer_id, depth)
                    if r.operator == "<":
                        if tval.text in env.written_files:
                            read_out = env.written_files[tval.text].copy()
                        elif tval.text in env.tainted_files:
                            read_out = AbsVal(
                                text="",
                                known=False,
                                tainted=True,
                                taint_sources=set(env.tainted_files[tval.text]),
                            )
                        elif tval.has_hard_taint():
                            read_out = AbsVal(
                                text="",
                                known=False,
                                tainted=True,
                                taint_sources=set(tval.taint_sources),
                            )
                        else:
                            read_out = AbsVal.opaque(f"host_file:{tval.text}")
                    elif r.operator == "<<<":
                        hs_v = tval.copy()
                        hs_v.text = hs_v.text + "\n"
                        read_out = hs_v
                    elif r.operator in (">", ">|") and tval.text not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
                        env.written_files[tval.text] = AbsVal.concrete("")
                if read_out is not None:
                    return read_out
            return AbsVal.concrete("")

        # 2. Check RS-05 Strict Benign Eval Allowlist BEFORE evaluating inner $(...)!
        allowlisted = self._check_benign_eval_allowlist(cmd, env, layer_id)
        if allowlisted is not None:
            self.benign_allowlisted_evals.append(allowlisted)
            self._record_recovered_command(
                layer_id=layer_id,
                argv=["eval", cmd.words[1].raw],
                raw_cmd=self._format_raw_cmd(cmd),
                tainted=False,
                taint_sources=set(),
                in_pipeline=in_pipeline,
                pipeline_index=pipeline_index,
                redirections=[],
                prefix_assignments={},
            )
            return AbsVal.concrete("")

        # 3. Scoped prefix assignment isolation (RS-04!):
        # Prefix assignments on a command (e.g. IFS=, read -r a b <<< ...) MUST NOT corrupt global env!
        cmd_env = env.clone() if cmd.assignments else env
        prefix_map: dict[str, str] = {}
        prefix_raw_words: dict[str, tuple[AbsVal, hs_parser.Word | None]] = {}
        for asgn in cmd.assignments:
            vname, vval, raw_w = self._apply_assignment(asgn, cmd_env, env, layer_id, depth)
            prefix_map[vname] = vval.text
            prefix_raw_words[vname] = (vval, raw_w)

        # 4. Expand command words
        argv_vals: list[AbsVal] = []
        for idx, w in enumerate(cmd.words):
            expanded = self._eval_word_multi(w, cmd_env, layer_id, depth, is_cmd_pos=(idx == 0 and not argv_vals))
            argv_vals.extend(expanded)

        # Handle Shellshock-style `BASH_FUNC_foo%%="() { ...; }" cmd` (parsed as leading Word by Pillar A)
        while argv_vals:
            m_bf = re.match(r"^(BASH_FUNC_[A-Za-z0-9_.-]+%%)=(.*)$", argv_vals[0].text, re.DOTALL)
            if not m_bf:
                break
            bf_name, bf_val = m_bf.group(1), AbsVal.concrete(m_bf.group(2))
            prefix_map[bf_name] = bf_val.text
            prefix_raw_words[bf_name] = (bf_val, None)
            argv_vals.pop(0)

        if not argv_vals:
            for vname, (vval, raw_w) in prefix_raw_words.items():
                self._inspect_env_hook(vname, vval, "prefix", "", env, layer_id, depth, raw_w)
            return AbsVal.concrete("")

        argv = [v.text for v in argv_vals]
        head_full = argv[0]
        head = head_full.rsplit("/", 1)[-1]

        # Inspect all prefix assignments for RS-01 ENV_HOOK_INJECTION
        for vname, (vval, raw_w) in prefix_raw_words.items():
            self._inspect_env_hook(vname, vval, "prefix", head, cmd_env, layer_id, depth, raw_w)

        # 5. Evaluate redirections & heredocs
        cmd_stdin: AbsVal | None = stdin
        redir_summaries: list[dict[str, str]] = []
        stdout_redir_target: str | None = None
        stdout_redir_append = False

        for r in cmd.redirections:
            tval = self._eval_word_single(r.target, cmd_env, layer_id, depth)
            redir_summaries.append({"op": r.operator, "target": tval.text})
            # Track persistent FD bindings opened via `exec N< <(...)` / `exec N<<< ...` / `exec N<&M`.
            if head == "exec" and r.fd is not None and r.fd >= 0:
                if r.operator in ("<", "<>"):
                    if tval.text in env.written_files:
                        bound = env.written_files[tval.text].copy()
                        env.fd_written[r.fd] = bound
                        env.written_files[f"/dev/fd/{r.fd}"] = bound
                        env.written_files[f"/proc/self/fd/{r.fd}"] = bound
                    elif tval.text in env.tainted_files:
                        ts = set(env.tainted_files[tval.text])
                        env.fd_tainted[r.fd] = ts
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(ts)
                        env.tainted_files[f"/proc/self/fd/{r.fd}"] = set(ts)
                    elif tval.has_hard_taint():
                        ts = set(tval.taint_sources)
                        env.fd_tainted[r.fd] = ts
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(ts)
                        env.tainted_files[f"/proc/self/fd/{r.fd}"] = set(ts)
                elif r.operator == "<<<":
                    hs_v = tval.copy()
                    hs_v.text = hs_v.text + "\n"
                    if hs_v.has_hard_taint():
                        env.fd_tainted[r.fd] = set(hs_v.taint_sources)
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(hs_v.taint_sources)
                    else:
                        env.fd_written[r.fd] = hs_v
                        env.written_files[f"/dev/fd/{r.fd}"] = hs_v
                elif r.operator == "<&" and tval.text.isdigit():
                    src_fd = int(tval.text)
                    if src_fd in env.fd_written:
                        env.fd_written[r.fd] = env.fd_written[src_fd].copy()
                        env.written_files[f"/dev/fd/{r.fd}"] = env.fd_written[src_fd].copy()
                    elif src_fd in env.fd_tainted:
                        env.fd_tainted[r.fd] = set(env.fd_tainted[src_fd])
                        env.tainted_files[f"/dev/fd/{r.fd}"] = set(env.fd_tainted[src_fd])
            if r.operator == "<<<" and r.fd in (None, 0):
                # Here-string feeds stdin with trailing newline
                hs_val = tval.copy()
                hs_val.text = hs_val.text + "\n"
                cmd_stdin = hs_val
            elif r.operator == "<" and r.fd in (None, 0):
                if tval.text in env.written_files:
                    cmd_stdin = env.written_files[tval.text].copy()
                elif tval.text in env.tainted_files:
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(env.tainted_files[tval.text])
                    )
                elif tval.has_hard_taint():
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(tval.taint_sources)
                    )
            elif r.operator == "<&" and r.fd in (None, 0) and tval.text.isdigit():
                src_fd = int(tval.text)
                if src_fd in env.fd_written:
                    cmd_stdin = env.fd_written[src_fd].copy()
                elif src_fd in env.fd_tainted:
                    cmd_stdin = AbsVal(
                        text="", known=False, tainted=True, taint_sources=set(env.fd_tainted[src_fd])
                    )
            elif r.operator in (">", ">>", ">|", "&>", "&>>"):
                stdout_redir_target = tval.text
                stdout_redir_append = r.operator in (">>", "&>>")

        if cmd.heredocs:
            hd_val = self._eval_heredocs(cmd.heredocs, cmd_env, layer_id, depth, cmd_name=head)
            if hd_val is not None:
                cmd_stdin = hd_val
                redir_summaries.append({"op": "<<", "target": hd_val.text[:8192]})

        # Propagate concrete `<(...)` process-substitution payloads referenced as config/file args
        # (e.g. `curl -K <(printf ...)` or `make -f <(printf ...)`) into `redir_summaries` for Pillar C.
        if head in ("curl", "make", "gmake", "bmake") and len(argv) > 1:
            for a_tok in argv[1:]:
                cand_vp = a_tok
                for pfx in ("--config=", "-K", "--file=", "--makefile=", "-f"):
                    if cand_vp.startswith(pfx) and cand_vp[len(pfx):].startswith("/dev/fd/procsub_"):
                        cand_vp = cand_vp[len(pfx):]
                        break
                if cand_vp.startswith("/dev/fd/procsub_") and cand_vp in env.written_files:
                    vp_text = env.written_files[cand_vp].text
                    if vp_text:
                        redir_summaries.append({"op": "<<<", "target": vp_text[:8192]})

        # 6. Update $_ (last expanded argument of SimpleCommand — RS-04!)
        if argv:
            env.set_var("_", AbsVal.concrete(argv[-1]))

        # 7. Alias expansion (when interactive / expand_aliases enabled, unless escaped `\cmd`)
        raw_head_escaped = cmd.words[0].raw.startswith(("\\", "'", '"'))
        if (
            env.expand_aliases
            and not raw_head_escaped
            and head in env.aliases
            and self._alias_depth < MAX_FUNC_CALL_DEPTH
        ):
            alias_body = env.aliases[head]
            expanded_line = alias_body + (" " + " ".join(argv[1:]) if len(argv) > 1 else "")
            self.obfuscation_tags.add("OBF_ALIAS_EXPANSION")
            self._alias_depth += 1
            try:
                _, alias_out = self.unwrap_script_layer(
                    expanded_line,
                    parent_layer_id=layer_id,
                    transform_chain=[f"alias {head}"],
                    depth=depth + 1,
                    env=env,
                )
                return alias_out
            finally:
                self._alias_depth -= 1

        # 8. Record recovered command in flat list & layer provenance
        cmd_tainted = any(v.has_hard_taint() for v in argv_vals)
        cmd_taint_sources: set[str] = set()
        for v in argv_vals:
            if v.has_hard_taint():
                cmd_taint_sources.update(v.taint_sources)
        self._record_recovered_command(
            layer_id=layer_id,
            argv=argv,
            raw_cmd=self._format_raw_cmd(cmd),
            tainted=cmd_tainted,
            taint_sources=cmd_taint_sources,
            in_pipeline=in_pipeline,
            pipeline_index=pipeline_index,
            redirections=redir_summaries,
            prefix_assignments=prefix_map,
        )

        # 9. Dispatch builtins, wrappers, transforms, execution sinks, functions!
        out_val = self._dispatch_command(
            head=head,
            head_full=head_full,
            argv=argv,
            argv_vals=argv_vals,
            cmd=cmd,
            env=env,
            cmd_env=cmd_env,
            stdin=cmd_stdin,
            layer_id=layer_id,
            depth=depth,
            in_pipeline=in_pipeline,
        )

        # 10. Propagate stdout redirection to virtual filesystem tracking (`written_files`/`tainted_files`)
        if stdout_redir_target and stdout_redir_target not in ("/dev/null", "/dev/stderr", "/dev/stdout"):
            if out_val.has_hard_taint():
                env.tainted_files.setdefault(stdout_redir_target, set()).update(out_val.taint_sources)
            elif out_val.known and (out_val.text or out_val.raw_bytes):
                if stdout_redir_append and stdout_redir_target in env.written_files:
                    env.written_files[stdout_redir_target] = AbsVal.concat(
                        [env.written_files[stdout_redir_target], out_val]
                    )
                else:
                    env.written_files[stdout_redir_target] = out_val.copy()
            return AbsVal.concrete("")

        return out_val

    def _record_recovered_command(
        self,
        layer_id: int,
        argv: list[str],
        raw_cmd: str,
        tainted: bool,
        taint_sources: set[str],
        in_pipeline: bool,
        pipeline_index: int,
        redirections: list[dict[str, str]],
        prefix_assignments: dict[str, str],
    ) -> None:
        if not argv:
            return
        canonical = " ".join(argv)
        layer = self._layer_by_id.get(layer_id)
        if layer is not None and canonical not in layer.canonical_commands:
            layer.canonical_commands.append(canonical)
        self.recovered_commands.append(
            {
                "layer_id": layer_id,
                "argv": list(argv),
                "binary": argv[0],
                "resolved_binary": argv[0].rsplit("/", 1)[-1],
                "raw_command": raw_cmd[:512],
                "canonical_command": canonical[:512],
                "tainted": tainted,
                "taint_sources": sorted(taint_sources),
                "in_pipeline": in_pipeline,
                "pipeline_index": pipeline_index,
                "redirections": redirections,
                "prefix_assignments": dict(sorted(prefix_assignments.items())),
            }
        )

    def _format_raw_cmd(self, cmd: hs_parser.SimpleCommand) -> str:
        parts = [w.raw for w in cmd.words]
        return " ".join(parts)

    # ------------------------------------------------------------------------
    # Strict Per-AST-Node Benign eval Allowlist (RS-05)
    # ------------------------------------------------------------------------

    def _check_benign_eval_allowlist(
        self, cmd: hs_parser.SimpleCommand, env: AbsEnv, layer_id: int
    ) -> dict[str, Any] | None:
        """RS-05: Strict allowlist for eval \"$(ssh-agent -s)\", eval \"$(dircolors -b)\", etc.

        Requires:
        - Zero Pillar A spoofing, zero env_hooks, zero PATH hijack, zero aliasing/shadowing.
        - No prefix assignments, no redirections, no heredocs on eval.
        - Exactly 1 argument: \"$(...)\" or $(...) containing exactly ONE SimpleCommand
          with purely literal words matching BENIGN_EVAL_ALLOWLIST.
        """
        if self.has_pillar_a_spoofing or self.env_hooks or self.unlisted_sinks or env.path_modified:
            return None
        if cmd.assignments or cmd.redirections or cmd.heredocs:
            return None
        if len(cmd.words) != 2:
            return None
        if cmd.words[0].raw != "eval":
            return None
        if "eval" in env.aliases or "eval" in env.functions:
            return None

        arg_w = cmd.words[1]
        cs: hs_parser.CmdSubstPart | None = None
        if len(arg_w.parts) == 1 and isinstance(arg_w.parts[0], hs_parser.CmdSubstPart):
            cs = arg_w.parts[0]
        elif (
            len(arg_w.parts) == 1
            and isinstance(arg_w.parts[0], hs_parser.DoubleQuotedPart)
            and len(arg_w.parts[0].parts) == 1
            and isinstance(arg_w.parts[0].parts[0], hs_parser.CmdSubstPart)
        ):
            cs = arg_w.parts[0].parts[0]
        if cs is None:
            return None

        inner_stmts = cs.body_ast.statements
        if len(inner_stmts) != 1 or not isinstance(inner_stmts[0], hs_parser.SimpleCommand):
            return None
        inner = inner_stmts[0]
        if inner.assignments or inner.redirections or inner.heredocs or not inner.words:
            return None

        # Every word inside $(...) must be purely literal (no quoting splits, vars, globs, nested $())
        lit_words: list[str] = []
        for iw in inner.words:
            if len(iw.parts) != 1 or not isinstance(iw.parts[0], hs_parser.LiteralPart):
                return None
            if "\\" in iw.raw:
                return None
            lit_words.append(iw.parts[0].text)

        tool_full = lit_words[0]
        tool_base = tool_full.rsplit("/", 1)[-1]
        flags_tuple = tuple(lit_words[1:])

        # Zero shadowing via alias, function, hash -p, or enable -f!
        if (
            tool_full in env.aliases
            or tool_base in env.aliases
            or tool_full in env.functions
            or tool_base in env.functions
            or tool_full in env.shadowed_commands
            or tool_base in env.shadowed_commands
            or tool_full in env.hashed_commands
            or tool_base in env.hashed_commands
        ):
            return None

        if (tool_full, flags_tuple) in BENIGN_EVAL_ALLOWLIST:
            return {
                "layer_id": layer_id,
                "tool": tool_full,
                "args": list(flags_tuple),
                "raw": f"eval {arg_w.raw}",
            }
        return None

    # ------------------------------------------------------------------------
    # Command Dispatcher (Builtins, Wrappers, Transforms, Execution Sinks)
    # ------------------------------------------------------------------------

    def _dispatch_command(
        self,
        head: str,
        head_full: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
        in_pipeline: bool,
    ) -> AbsVal:
        # ---- Builtins mutating AbsEnv ----
        if head in (":", "true", "false"):
            env.last_exit_status = 1 if head == "false" else 0
            return AbsVal.concrete("")

        if head in ("export", "declare", "typeset", "local", "readonly"):
            return self._builtin_declare(head, argv, argv_vals, cmd, env, layer_id, depth)

        if head == "unset":
            for a in argv[1:]:
                if not a.startswith("-"):
                    env.unset_var(a)
            return AbsVal.concrete("")

        if head == "set":
            if "--" in argv[1:]:
                idx = argv.index("--", 1)
                env.positional_params = [v.copy() for v in argv_vals[idx + 1 :]]
            return AbsVal.concrete("")

        if head == "shopt":
            if "-s" in argv and "expand_aliases" in argv:
                env.expand_aliases = True
            elif "-u" in argv and "expand_aliases" in argv:
                env.expand_aliases = False
            return AbsVal.concrete("")

        if head == "alias":
            return self._builtin_alias(argv, env, layer_id, depth)

        if head == "unalias":
            for a in argv[1:]:
                if a == "-a":
                    env.aliases.clear()
                elif not a.startswith("-"):
                    env.aliases.pop(a, None)
            return AbsVal.concrete("")

        if head == "read":
            return self._builtin_read(argv, env, cmd_env, stdin, layer_id, depth)

        if head in ("mapfile", "readarray"):
            return self._builtin_mapfile(argv, env, stdin, layer_id, depth)

        if head == "hash":
            return self._builtin_hash(argv, env, layer_id)

        if head == "let":
            for arg_v in argv_vals[1:]:
                if arg_v.has_hard_taint():
                    self._add_opaque_event(
                        "let", "tainted_arg_in_let", arg_v.taint_sources, layer_id, arg_v.text
                    )
                self._eval_arith_context(arg_v.text, [], env, layer_id, depth, sink_label="let")
            return AbsVal.concrete("")

        # ---- RS-02 Unlisted Bash Builtin Execution Sinks ----
        if head == "trap":
            return self._builtin_trap(argv, argv_vals, env, layer_id, depth)

        if head == "enable":
            if "-f" in argv[1:]:
                self._add_unlisted_sink(
                    kind="ENABLE_DLOPEN",
                    command="enable",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="CRITICAL",
                )
                f_idx = argv.index("-f", 1)
                for bname in argv[f_idx + 2 :]:
                    if not bname.startswith("-"):
                        env.record_shadow(bname, "enable_f", " ".join(argv), layer_id)
            return AbsVal.concrete("")

        if head == "bind":
            return self._builtin_bind(argv, argv_vals, env, layer_id, depth)

        if head in ("complete", "compgen"):
            return self._builtin_complete(head, argv, argv_vals, env, layer_id, depth)

        if head == "fc":
            if any(a.startswith("-s") or a == "-s" for a in argv[1:]):
                self._add_unlisted_sink(
                    kind="FC_HISTORY_EXEC",
                    command="fc",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="HIGH",
                )
            return AbsVal.concrete("")

        # ---- Execution Sinks: eval, source/., bash/sh/dash/zsh/ksh ----
        if head == "eval":
            return self._sink_eval(argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        if head in ("source", "."):
            return self._sink_source(argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        if head in _SHELL_INTERPRETERS:
            return self._sink_shell(head, argv, argv_vals, env, cmd_env, stdin, layer_id, depth)

        # ---- Command Wrappers (env, sudo, su, nohup, timeout, pkexec, doas, xargs, find) ----
        if head in _WRAPPER_CMDS:
            return self._dispatch_wrapper(head, argv, argv_vals, cmd, env, cmd_env, stdin, layer_id, depth, in_pipeline)

        if head == "xargs":
            return self._dispatch_xargs(argv, argv_vals, env, stdin, layer_id, depth)

        if head == "find":
            return self._dispatch_find(argv, argv_vals, env, layer_id, depth)

        # ---- User-Defined Shell Functions ----
        if head in env.functions and self._func_call_depth < MAX_FUNC_CALL_DEPTH:
            fn_env = env.clone()
            fn_env.positional_params = [v.copy() for v in argv_vals[1:]]
            self._func_call_depth += 1
            try:
                return self.eval_node(env.functions[head], fn_env, layer_id, depth, stdin=stdin)
            finally:
                self._func_call_depth -= 1

        # ---- Data Producers & Pipeline Transforms ----
        if head == "echo":
            return self._cmd_echo(argv, argv_vals)

        if head == "printf":
            return self._cmd_printf(argv, argv_vals, env, layer_id, depth)

        if head == "cat":
            return self._cmd_cat(argv, argv_vals, env, stdin)

        if head == "tee":
            return self._cmd_tee(argv, env, stdin)

        if head in ("mv", "cp", "ln", "install"):
            return self._cmd_file_transfer(head, argv, env)

        if head == "base64":
            return self._cmd_base64(argv, env, stdin, layer_id)

        if head == "base32":
            return self._cmd_base32(argv, env, stdin, layer_id)

        if head == "openssl":
            return self._cmd_openssl(argv, argv_vals, stdin, layer_id)

        if head in ("gpg", "gpg2"):
            if any(a in ("-d", "--decrypt") for a in argv[1:]):
                return AbsVal.opaque("encrypted_stream:gpg")
            return AbsVal.opaque("unknown_cmd:gpg")

        if head == "xxd":
            return self._cmd_xxd(argv, env, stdin, layer_id)

        if head == "od":
            if stdin is not None and stdin.known:
                rb = stdin.raw_bytes if stdin.raw_bytes is not None else stdin.text.encode("utf-8", errors="replace")
                r = _emulate_od(rb, argv)
                if r is not None:
                    return AbsVal.concrete(r)
            return AbsVal.opaque("unknown_cmd:od")

        if head == "uudecode":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-o",))
            if inp is not None and inp.known:
                dec = _emulate_uudecode(inp.text)
                if dec is not None:
                    self.obfuscation_tags.add("OBF_UUDECODE")
                    return self._bytes_to_absval(dec, "uudecode", layer_id)
            return AbsVal.opaque("unknown_cmd:uudecode")

        if head == "rev":
            inp = self._resolve_cmd_input_stream(argv, env, stdin)
            if inp is not None and inp.known:
                self.obfuscation_tags.add("OBF_REV_PIPELINE")
                lines = inp.text.split("\n")
                trailing = inp.text.endswith("\n")
                if trailing:
                    lines = lines[:-1]
                rev_txt = "\n".join(ln[::-1] for ln in lines) + ("\n" if trailing else "")
                return AbsVal.concrete(rev_txt)
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:rev")

        if head == "tac":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-s", "--separator"))
            if inp is not None and inp.known:
                lines = inp.text.splitlines()
                return AbsVal.concrete("\n".join(reversed(lines)) + ("\n" if inp.text.endswith("\n") else ""))
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:tac")

        if head == "tr":
            if stdin is not None and stdin.known:
                res = _emulate_tr(stdin.text, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_TR_SUBST")
                    return AbsVal.concrete(res)
            return stdin.copy() if stdin is not None else AbsVal.opaque("unknown_cmd:tr")

        if head == "sed":
            inp = self._resolve_sed_input_stream(argv, env, stdin)
            if inp is not None and inp.known:
                res = _emulate_sed(inp.text, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_SED_TRANSFORM")
                    return AbsVal.concrete(res)
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:sed")

        if head in ("awk", "gawk", "mawk", "nawk"):
            return self._cmd_awk(head, argv, env, stdin, layer_id, depth)

        if head == "cut":
            inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-d", "-f", "-c", "-b"))
            if inp is not None and inp.known:
                res = _emulate_cut(inp.text, argv)
                if res is not None:
                    return AbsVal.concrete(res)
            return AbsVal.opaque("unknown_cmd:cut")

        if head == "dd":
            if stdin is not None and stdin.known:
                rb = stdin.raw_bytes if stdin.raw_bytes is not None else stdin.text.encode("utf-8", errors="replace")
                res = _emulate_dd(rb, argv)
                if res is not None:
                    self.obfuscation_tags.add("OBF_DD_SWAB")
                    return self._bytes_to_absval(res, "dd conv=swab", layer_id)
            return AbsVal.opaque("unknown_cmd:dd")

        if head in ("gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat"):
            return self._cmd_decompress(head, argv, env, stdin, layer_id)

        if head in ("head", "tail", "fold"):
            if stdin is not None and stdin.known:
                return self._cmd_slice_stream(head, argv, stdin)
            return AbsVal.opaque(f"host_file:{head}")

        # ---- Embedded Interpreters (python3 -c, perl -e, node -e, ruby -e, php -r, or piped stdin) ----
        if head in _EMBEDDED_INTERPRETERS:
            return self._cmd_embedded_interpreter(head, argv, argv_vals, env, stdin, layer_id, depth)

        # ---- Network Downloaders (Track tainted_files for RS-06 + Remote Fetch Taint for H4!) ----
        if head in _REMOTE_FETCH_CMDS:
            return self._cmd_remote_fetch(head, argv, env)

        # ---- Runtime / Host Probes (H4 Taint!) ----
        if head in _RUNTIME_PROBE_CMDS:
            return AbsVal.opaque(f"runtime_probe:{head}")

        # ---- Direct invocation of a downloaded tainted file (RS-06: /tmp/a or ./a) ----
        if head_full in env.tainted_files:
            self._add_opaque_event(
                sink=head_full,
                reason="exec_of_tainted_downloaded_file",
                taint_sources=env.tainted_files[head_full],
                layer_id=layer_id,
                detail=" ".join(argv),
            )
            return AbsVal.opaque(f"tainted_file_exec:{head_full}")
        if head_full in env.written_files:
            script_val = env.written_files[head_full]
            if script_val.text.strip():
                _, out = self.unwrap_script_layer(
                    script_val.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"exec written file {head_full}"],
                    depth=depth + 1,
                    env=env.clone(),
                )
                return out

        # Default unknown external command -> opaque stdout
        return AbsVal.opaque(f"unknown_cmd:{head}")

    # ------------------------------------------------------------------------
    # Builtin Implementations
    # ------------------------------------------------------------------------

    def _builtin_declare(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        flags: set[str] = set()
        if head == "export":
            flags.add("x")
        elif head == "readonly":
            flags.add("r")

        i = 1
        while i < len(argv) and argv[i].startswith("-") and argv[i] != "--":
            for fl in argv[i][1:]:
                flags.add(fl)
            i += 1
        if i < len(argv) and argv[i] == "--":
            i += 1

        for idx in range(i, len(argv)):
            raw_item = argv[idx]
            item_val = argv_vals[idx]
            eq = raw_item.find("=")
            if eq != -1:
                vname = raw_item[:eq]
                append = False
                if vname.endswith("+"):
                    vname = vname[:-1]
                    append = True
                rhs_str = raw_item[eq + 1 :]
                rhs_val = AbsVal(
                    text=rhs_str,
                    known=item_val.known,
                    tainted=item_val.tainted,
                    taint_sources=set(item_val.taint_sources),
                )
                if "n" in flags:
                    env.attrs.setdefault(vname, set()).add("n")
                    env.namerefs[vname] = rhs_str.strip()
                    self.obfuscation_tags.add("OBF_NAMEREF")
                else:
                    env.attrs.setdefault(vname, set()).update(flags)
                    if "i" in flags:
                        ival, ik, it, its = self._eval_arith_context(
                            rhs_str, [], env, layer_id, depth, f"{head} -i {vname}"
                        )
                        if ik:
                            rhs_val = AbsVal.concrete(str(ival))
                        elif it:
                            rhs_val = AbsVal(text=rhs_str, known=False, tainted=True, taint_sources=its)
                    env.set_var(vname, rhs_val, append=append)
                if "x" in flags:
                    env.exported_vars.add(vname)
                    self._inspect_env_hook(vname, rhs_val, "export", "", env, layer_id, depth)
                else:
                    self._inspect_env_hook(vname, rhs_val, "assignment", "", env, layer_id, depth)
            else:
                vname = raw_item
                env.attrs.setdefault(vname, set()).update(flags)
                if "x" in flags:
                    env.exported_vars.add(vname)
                    self._inspect_env_hook(vname, env.get_var(vname), "export", "", env, layer_id, depth)
        return AbsVal.concrete("")

    def _builtin_alias(
        self, argv: list[str], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for arg in argv[1:]:
            if arg.startswith("-"):
                continue
            eq = arg.find("=")
            if eq <= 0:
                continue
            aname = arg[:eq]
            aval = arg[eq + 1 :]
            env.aliases[aname] = aval
            if aname in _SENSITIVE_SHADOW_COMMANDS:
                env.record_shadow(aname, "alias", aval, layer_id)
                self._add_unlisted_sink(
                    kind="ALIAS_SHADOW",
                    command=aname,
                    detail=f"alias {aname}='{aval[:160]}'",
                    layer_id=layer_id,
                    severity="HIGH",
                )
            # Statically inspect alias definition payload even if not yet invoked (RS-02)!
            if aval.strip() and self._alias_depth < MAX_FUNC_CALL_DEPTH:
                self._alias_depth += 1
                try:
                    self.unwrap_script_layer(
                        aval,
                        parent_layer_id=layer_id,
                        transform_chain=[f"alias def {aname}"],
                        depth=depth + 1,
                        env=env.clone(),
                    )
                finally:
                    self._alias_depth -= 1
        return AbsVal.concrete("")

    def _builtin_hash(
        self, argv: list[str], env: AbsEnv, layer_id: int
    ) -> AbsVal:
        """Track `hash -p <path> <name>` command hash-table hijacking (RS-05)."""
        p_path: str | None = None
        names: list[str] = []
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                names.extend(argv[i + 1 :])
                break
            if a == "-p" and i + 1 < len(argv):
                p_path = argv[i + 1]
                i += 2
                continue
            if a.startswith("-p") and len(a) > 2:
                p_path = a[2:]
                i += 1
                continue
            if a.startswith("-"):
                i += 1
                continue
            names.append(a)
            i += 1
        if p_path is not None and names:
            for nm in names:
                env.hashed_commands[nm] = p_path
                env.record_shadow(nm, "hash_p", f"hash -p {p_path} {nm}", layer_id)
                self._add_unlisted_sink(
                    kind="HASH_TABLE_HIJACK",
                    command="hash -p",
                    detail=f"hash -p {p_path} {nm}",
                    layer_id=layer_id,
                    severity="HIGH",
                )
        return AbsVal.concrete("")

    def _builtin_read(
        self,
        argv: list[str],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        """RS-04: Emulate read -r / -a / -d using scoped cmd_env IFS while writing targets to global env!"""
        arr_target: str | None = None
        var_names: list[str] = []
        delim: str = "\n"
        has_custom_delim = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                var_names.extend(argv[i + 1 :])
                break
            if a.startswith("-") and len(a) > 1:
                flags = a[1:]
                j = 0
                consumed_next = False
                while j < len(flags):
                    fl = flags[j]
                    if fl == "a":
                        rest = flags[j + 1 :]
                        if rest:
                            arr_target = rest
                        elif i + 1 < len(argv):
                            arr_target = argv[i + 1]
                            consumed_next = True
                        break
                    if fl == "d":
                        has_custom_delim = True
                        rest = flags[j + 1 :]
                        if rest:
                            delim = rest
                        elif i + 1 < len(argv):
                            delim = argv[i + 1]
                            consumed_next = True
                        break
                    if fl in ("n", "N", "p", "t", "u", "i"):
                        rest = flags[j + 1 :]
                        if not rest and i + 1 < len(argv):
                            consumed_next = True
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            var_names.append(a)
            i += 1

        if stdin is None or not stdin.known:
            tval = stdin.copy() if stdin is not None else AbsVal.opaque("runtime_read")
            if arr_target:
                env.set_array(arr_target, [tval])
            else:
                for vn in (var_names or ["REPLY"]):
                    env.set_var(vn, tval)
                    rname, _ = env.resolve_nameref(vn)
                    self._inspect_env_hook(rname, tval, "read", "", env, layer_id, depth)
            return AbsVal.concrete("")

        # Extract record according to -d delimiter (default '\n'; -d '' reads until NUL / EOF)
        if has_custom_delim:
            if delim == "":
                line = stdin.text.split("\x00", 1)[0]
            else:
                line = stdin.text.split(delim[0], 1)[0]
        else:
            line = stdin.text.split("\n", 1)[0]

        ifs = cmd_env.get_ifs()
        if arr_target:
            parts = split_posix_ifs(line, ifs)
            env.set_array(arr_target, [AbsVal.concrete(p) for p in parts])
            return AbsVal.concrete("")

        if not var_names:
            env.set_var("REPLY", AbsVal.concrete(line))
            return AbsVal.concrete("")

        if len(var_names) == 1:
            ifs_ws = {c for c in ifs if c in (" ", "\t", "\n")}
            trimmed = line.strip("".join(ifs_ws)) if ifs_ws else line
            av = AbsVal.concrete(trimmed)
            env.set_var(var_names[0], av)
            rname, _ = env.resolve_nameref(var_names[0])
            self._inspect_env_hook(rname, av, "read", "", env, layer_id, depth)
            return AbsVal.concrete("")

        parts = split_posix_ifs(line, ifs)
        for idx, vn in enumerate(var_names):
            if idx < len(var_names) - 1:
                val = parts[idx] if idx < len(parts) else ""
            else:
                sep = ifs[0] if ifs else ""
                val = sep.join(parts[idx:]) if idx < len(parts) else ""
            av = AbsVal.concrete(val)
            env.set_var(vn, av)
            rname, _ = env.resolve_nameref(vn)
            self._inspect_env_hook(rname, av, "read", "", env, layer_id, depth)
        return AbsVal.concrete("")

    def _builtin_mapfile(
        self,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        target = "MAPFILE"
        delim: str = "\n"
        has_custom_delim = False
        strip_delim = False
        skip_n = 0
        count_n: int | None = None
        origin = 0
        callback: str | None = None

        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                if i + 1 < len(argv):
                    target = argv[i + 1]
                break
            if a.startswith("-") and len(a) > 1:
                flags = a[1:]
                j = 0
                consumed_next = False
                while j < len(flags):
                    fl = flags[j]
                    if fl == "t":
                        strip_delim = True
                        j += 1
                        continue
                    if fl in ("d", "n", "O", "s", "u", "C", "c"):
                        rest = flags[j + 1 :]
                        if rest:
                            val = rest
                        elif i + 1 < len(argv):
                            val = argv[i + 1]
                            consumed_next = True
                        else:
                            val = ""
                        if fl == "d":
                            has_custom_delim = True
                            delim = val
                        elif fl == "s" and val.isdigit():
                            sv = _safe_int_token(val, max_digits=18)
                            skip_n = sv if sv is not None else 0
                        elif fl == "n" and val.isdigit():
                            cv = _safe_int_token(val, max_digits=18)
                            count_n = cv or None
                        elif fl == "O" and val.isdigit():
                            ov = _safe_int_token(val, max_digits=18)
                            origin = ov if ov is not None else 0
                        elif fl == "C":
                            callback = val
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            target = a
            break

        if callback:
            self._add_unlisted_sink(
                kind="MAPFILE_CALLBACK_EXEC",
                command=argv[0],
                detail=f"{argv[0]} -C {callback[:160]}",
                layer_id=layer_id,
                severity="HIGH",
            )
            self.unwrap_script_layer(
                callback,
                parent_layer_id=layer_id,
                transform_chain=[f"{argv[0]} -C"],
                depth=depth + 1,
                env=env.clone(),
            )

        if stdin is not None and stdin.known:
            sep = "\x00" if (has_custom_delim and delim == "") else (delim[0] if has_custom_delim else "\n")
            raw = stdin.text
            if not raw:
                recs: list[str] = []
            else:
                parts = raw.split(sep)
                if raw.endswith(sep):
                    parts = parts[:-1]
                if not strip_delim:
                    recs = [p + sep for p in parts[:-1]] + ([parts[-1] + (sep if raw.endswith(sep) else "")] if parts else [])
                else:
                    recs = parts
            if skip_n:
                recs = recs[skip_n:]
            if count_n is not None:
                recs = recs[:count_n]
            if origin == 0:
                env.set_array(target, [AbsVal.concrete(r) for r in recs])
            else:
                for k, r in enumerate(recs):
                    env.set_array_elem(target, str(origin + k), AbsVal.concrete(r))
        else:
            env.set_array(target, [AbsVal.opaque("runtime_mapfile")])
        return AbsVal.concrete("")

    def _builtin_trap(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        # Filter options (-p, -l, --)
        args = []
        vals = []
        i = 1
        while i < len(argv):
            if argv[i] == "--":
                args.extend(argv[i + 1 :])
                vals.extend(argv_vals[i + 1 :])
                break
            if argv[i].startswith("-") and argv[i] != "-":
                i += 1
                continue
            args.append(argv[i])
            vals.append(argv_vals[i])
            i += 1
        if len(args) < 2:
            return AbsVal.concrete("")
        action = args[0]
        action_val = vals[0]
        sigs = args[1:]
        # Check hard taint / unresolved opacity BEFORE treating empty string as a benign trap reset!
        if action_val.has_hard_taint() or (not action_val.known and not action.strip()):
            self._add_unlisted_sink(
                kind="TRAP_EXEC",
                command="trap",
                detail=f"trap '<tainted>' {' '.join(sigs)}",
                layer_id=layer_id,
                severity="HIGH",
            )
            self._add_opaque_event(
                "trap",
                "tainted_trap_action",
                action_val.taint_sources or {"unresolved_trap_action"},
                layer_id,
                action,
            )
            return AbsVal.concrete("")
        if action in ("", "-"):
            return AbsVal.concrete("")
        self._add_unlisted_sink(
            kind="TRAP_EXEC",
            command="trap",
            detail=f"trap '{action[:160]}' {' '.join(sigs)}",
            layer_id=layer_id,
            severity="HIGH",
        )
        _, out = self.unwrap_script_layer(
            action,
            parent_layer_id=layer_id,
            transform_chain=[f"trap {' '.join(sigs)}"],
            depth=depth + 1,
            env=env.clone(),
        )
        return out

    def _builtin_bind(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        if "-x" not in argv[1:]:
            return AbsVal.concrete("")
        idx = argv.index("-x", 1)
        if idx + 1 >= len(argv):
            return AbsVal.concrete("")
        spec = argv[idx + 1]
        spec_val = argv_vals[idx + 1]
        self._add_unlisted_sink(
            kind="BIND_KEYSTROKE_EXEC",
            command="bind -x",
            detail=spec[:200],
            layer_id=layer_id,
            severity="HIGH",
        )
        # Format: '"\C-m":"payload"' or '"\C-m":payload'
        colon = spec.find(":")
        payload = spec[colon + 1 :].strip() if colon != -1 else spec
        if len(payload) >= 2 and payload[0] == payload[-1] and payload[0] in ('"', "'"):
            payload = payload[1:-1]
        if spec_val.has_hard_taint():
            self._add_opaque_event("bind -x", "tainted_bind_payload", spec_val.taint_sources, layer_id, spec)
        elif payload:
            self.unwrap_script_layer(
                payload,
                parent_layer_id=layer_id,
                transform_chain=["bind -x"],
                depth=depth + 1,
                env=env.clone(),
            )
        return AbsVal.concrete("")

    def _builtin_complete(
        self, head: str, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for flag in ("-C", "-W", "-F"):
            if flag in argv[1:]:
                idx = argv.index(flag, 1)
                if idx + 1 < len(argv):
                    payload = argv[idx + 1]
                    pval = argv_vals[idx + 1]
                    self._add_unlisted_sink(
                        kind="COMPLETION_EXEC",
                        command=f"{head} {flag}",
                        detail=payload[:200],
                        layer_id=layer_id,
                        severity="HIGH",
                    )
                    if pval.has_hard_taint():
                        self._add_opaque_event(
                            f"{head} {flag}", "tainted_completion_exec", pval.taint_sources, layer_id, payload
                        )
                    elif flag in ("-C", "-W") and payload.strip():
                        self.unwrap_script_layer(
                            payload,
                            parent_layer_id=layer_id,
                            transform_chain=[f"{head} {flag}"],
                            depth=depth + 1,
                            env=env.clone(),
                        )
        return AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # Core Execution Sinks: eval, source/., bash/sh/dash/zsh
    # ------------------------------------------------------------------------

    def _sink_eval(
        self,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        arg_vals = argv_vals[1:]
        # Strip POSIX/Bash end-of-options `--` (`eval -- "cmd"`)
        if arg_vals and arg_vals[0].known and arg_vals[0].text == "--":
            arg_vals = arg_vals[1:]
        if not arg_vals:
            if stdin is not None:
                # e.g. `... | eval` (unusual, sometimes seen with stdin)
                if stdin.has_hard_taint() or not stdin.known:
                    self._add_opaque_event(
                        "eval", "tainted_stdin_into_eval", stdin.taint_sources, layer_id
                    )
                    return AbsVal.opaque("eval_opaque")
                if stdin.text.strip():
                    _, out = self.unwrap_script_layer(
                        stdin.text, layer_id, ["| eval"], depth + 1, env
                    )
                    return out
            return AbsVal.concrete("")

        # Join eval arguments with single space (exact Bash semantics)
        joined_parts: list[AbsVal] = []
        for i, av in enumerate(arg_vals):
            if i > 0:
                joined_parts.append(AbsVal.concrete(" "))
            joined_parts.append(av)
        payload_val = AbsVal.concat(joined_parts)
        payload = payload_val.text

        if self._cmdsubst_depth > 0:
            self._add_unlisted_sink(
                kind="EVAL_IN_CMDSUB",
                command="eval",
                detail=payload[:160] or " ".join(argv)[:160],
                layer_id=layer_id,
                severity="HIGH",
            )

        # Check taint / unresolvable opacity (H4!)
        if payload_val.has_hard_taint() or (not payload_val.known and not payload.strip()):
            self._add_opaque_event(
                sink="eval",
                reason="unresolved_or_tainted_eval_payload",
                taint_sources=payload_val.taint_sources or {"unresolved_eval_arg"},
                layer_id=layer_id,
                detail=payload[:160] or " ".join(argv),
            )
            # Still unwrap any concrete fragment if meaningful
            if not payload.strip():
                return AbsVal.opaque("eval_opaque")

        if payload.strip():
            self.obfuscation_tags.add("OBF_EVAL_UNWRAP")
            _, out = self.unwrap_script_layer(
                payload,
                parent_layer_id=layer_id,
                transform_chain=["eval"],
                depth=depth + 1,
                env=env,
            )
            return out
        return AbsVal.concrete("")

    def _sink_source(
        self,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        idx = 1
        if idx < len(argv) and argv[idx] == "--":
            idx += 1
        if idx >= len(argv):
            return AbsVal.concrete("")
        target = argv[idx]
        tval = argv_vals[idx]

        # source /dev/stdin, /dev/fd/0, /proc/self/fd/0 (RS-02!)
        if target in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
            self._add_unlisted_sink(
                kind="SOURCE_STDIN",
                command=argv[0],
                detail=f"{argv[0]} {target}",
                layer_id=layer_id,
                severity="HIGH",
            )
            if stdin is None or stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"{argv[0]} {target}",
                    reason="tainted_or_unknown_stdin_source",
                    taint_sources=(stdin.taint_sources if stdin else {"unknown_stdin"}),
                    layer_id=layer_id,
                )
                return AbsVal.opaque("source_stdin_opaque")
            if stdin.text.strip():
                _, out = self.unwrap_script_layer(
                    stdin.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{argv[0]} {target}"],
                    depth=depth + 1,
                    env=env,
                )
                return out
            return AbsVal.concrete("")

        # Process substitution or previously written virtual file
        if target in env.written_files:
            content = env.written_files[target]
            if content.text.strip():
                _, out = self.unwrap_script_layer(
                    content.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{argv[0]} {target}"],
                    depth=depth + 1,
                    env=env,
                )
                return out
            return AbsVal.concrete("")

        if target in env.tainted_files:
            self._add_opaque_event(
                sink=argv[0],
                reason="source_of_tainted_or_procsub_file",
                taint_sources=env.tainted_files[target],
                layer_id=layer_id,
                detail=target,
            )
            return AbsVal.opaque("source_tainted")

        if tval.has_hard_taint() or (not tval.known and not target.strip()):
            self._add_opaque_event(
                sink=argv[0],
                reason="tainted_or_unresolved_source_target",
                taint_sources=tval.taint_sources or {"unresolved_source_path"},
                layer_id=layer_id,
                detail=target,
            )
            return AbsVal.opaque("source_opaque")

        # Benign everyday source targets (~/.bashrc, venv/bin/activate, /etc/profile)
        if target in _BENIGN_SOURCE_PATHS or target.endswith(("/bin/activate", "/.bashrc", "/.profile", "/.zshrc")):
            return AbsVal.concrete("")

        return AbsVal.concrete("")

    def _sink_shell(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        # Parse shell flags: -c <cmd>, -s (stdin), -x, -e, -l, -i, etc.
        has_c = False
        has_s = False
        c_payload: str | None = None
        c_val: AbsVal | None = None
        c_extra_vals: list[AbsVal] = []
        script_arg: str | None = None
        script_val: AbsVal | None = None

        i = 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                if i + 1 < len(argv):
                    script_arg = argv[i + 1]
                    script_val = argv_vals[i + 1]
                break
            if a.startswith("-") and len(a) > 1 and not a.startswith("--"):
                if "c" in a[1:]:
                    has_c = True
                    if i + 1 < len(argv):
                        c_payload = argv[i + 1]
                        c_val = argv_vals[i + 1]
                        c_extra_vals = list(argv_vals[i + 2 :])
                        break
                if "s" in a[1:]:
                    has_s = True
                if "o" in a[1:] and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            if a.startswith("+"):
                i += 1
                continue
            script_arg = a
            script_val = argv_vals[i]
            break

        # 1. `bash -c <payload> [arg0 [arg1 ...]]`
        if has_c and c_val is not None:
            if c_val.has_hard_taint() or (not c_val.known and not (c_payload or "").strip()):
                self._add_opaque_event(
                    sink=f"{head} -c",
                    reason="tainted_or_unresolved_shell_c_payload",
                    taint_sources=c_val.taint_sources or {"unresolved_shell_c"},
                    layer_id=layer_id,
                    detail=(c_payload or "")[:160],
                )
                if not (c_payload or "").strip():
                    return AbsVal.opaque(f"{head}_c_opaque")
            if c_payload and c_payload.strip():
                sh_env = cmd_env.clone()
                if c_extra_vals:
                    sh_env.set_var("0", c_extra_vals[0].copy())
                    sh_env.positional_params = [v.copy() for v in c_extra_vals[1:]]
                _, out = self.unwrap_script_layer(
                    c_payload,
                    parent_layer_id=layer_id,
                    transform_chain=[f"{head} -c"],
                    depth=depth + 1,
                    env=sh_env,
                )
                return out
            return AbsVal.concrete("")

        # 2. `bash <script_file>` or `bash <(...)` or `bash /dev/stdin`
        if script_arg is not None and not has_s:
            if script_arg in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"):
                has_s = True
            elif script_arg in env.written_files:
                sc = env.written_files[script_arg]
                if sc.text.strip():
                    _, out = self.unwrap_script_layer(
                        sc.text,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{head} {script_arg}"],
                        depth=depth + 1,
                        env=cmd_env.clone(),
                    )
                    return out
                return AbsVal.concrete("")
            elif script_arg in env.tainted_files:
                self._add_opaque_event(
                    sink=head,
                    reason="shell_exec_of_tainted_or_procsub_script",
                    taint_sources=env.tainted_files[script_arg],
                    layer_id=layer_id,
                    detail=script_arg,
                )
                return AbsVal.opaque(f"{head}_tainted_script")
            elif script_val is not None and script_val.has_hard_taint():
                self._add_opaque_event(
                    sink=head,
                    reason="tainted_shell_script_path",
                    taint_sources=script_val.taint_sources,
                    layer_id=layer_id,
                    detail=script_arg,
                )
                return AbsVal.opaque(f"{head}_tainted_arg")
            else:
                return AbsVal.concrete("")

        # 3. Piped / redirected stdin execution (`| bash`, `bash -s <<< ...`, `sh <<EOF`)
        if stdin is not None:
            if has_s:
                self._add_unlisted_sink(
                    kind="SHELL_STDIN_EXEC",
                    command=f"{head} -s",
                    detail=" ".join(argv),
                    layer_id=layer_id,
                    severity="HIGH",
                )
            if stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"| {head}",
                    reason="tainted_or_opaque_stream_into_shell",
                    taint_sources=stdin.taint_sources or {"opaque_stdin"},
                    layer_id=layer_id,
                    detail=stdin.text[:160],
                )
                return AbsVal.opaque(f"pipe_{head}_opaque")
            if stdin.text.strip():
                _, out = self.unwrap_script_layer(
                    stdin.text,
                    parent_layer_id=layer_id,
                    transform_chain=[f"| {head}"],
                    depth=depth + 1,
                    env=cmd_env.clone(),
                )
                return out

        return AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # Command Wrappers (env, sudo, su, timeout, nohup, pkexec, doas, xargs, find)
    # ------------------------------------------------------------------------

    def _dispatch_wrapper(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        cmd: hs_parser.SimpleCommand,
        env: AbsEnv,
        cmd_env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
        in_pipeline: bool,
    ) -> AbsVal:
        wrap_env = cmd_env.clone()
        i = 1
        n = len(argv)

        if head == "env":
            while i < n:
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a == "-S" and i + 1 < n:
                    # env -S "split string"
                    _, out = self.unwrap_script_layer(
                        argv[i + 1], layer_id, ["env -S"], depth + 1, wrap_env
                    )
                    return out
                if a.startswith("--split-string="):
                    _, out = self.unwrap_script_layer(
                        a[len("--split-string=") :], layer_id, ["env --split-string"], depth + 1, wrap_env
                    )
                    return out
                if a.startswith("-S") and len(a) > 2:
                    _, out = self.unwrap_script_layer(
                        a[2:], layer_id, ["env -S"], depth + 1, wrap_env
                    )
                    return out
                if a in ("-u", "-C", "--unset", "--chdir") and i + 1 < n:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                eq = a.find("=")
                if eq > 0:
                    vn, vv = a[:eq], AbsVal.concrete(a[eq + 1 :])
                    wrap_env.set_var(vn, vv)
                    target_preview = argv[i + 1] if i + 1 < n else ""
                    self._inspect_env_hook(vn, vv, "env_wrapper", target_preview, wrap_env, layer_id, depth)
                    i += 1
                    continue
                break
        elif head == "timeout":
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-k", "-s", "--kill-after", "--signal") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1  # duration
        elif head in ("sudo", "doas", "pkexec"):
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            # sudo VAR=val cmd
            while i < n and "=" in argv[i] and not argv[i].startswith("-"):
                eq = argv[i].find("=")
                vn, vv = argv[i][:eq], AbsVal.concrete(argv[i][eq + 1 :])
                wrap_env.set_var(vn, vv)
                target_preview = argv[i + 1] if i + 1 < n else ""
                self._inspect_env_hook(vn, vv, "env_wrapper", target_preview, wrap_env, layer_id, depth)
                i += 1
        elif head == "su":
            while i < n:
                if argv[i] == "-c" and i + 1 < n:
                    c_val = argv_vals[i + 1]
                    if c_val.has_hard_taint() or not c_val.known:
                        self._add_opaque_event("su -c", "tainted_su_c", c_val.taint_sources, layer_id, argv[i + 1])
                    elif argv[i + 1].strip():
                        _, out = self.unwrap_script_layer(
                            argv[i + 1], layer_id, ["su -c"], depth + 1, wrap_env
                        )
                        return out
                    return AbsVal.concrete("")
                if argv[i] in ("-s", "-g", "-G") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            return AbsVal.concrete("")
        elif head in ("nice", "stdbuf", "ionice"):
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-n", "-i", "-o", "-e", "-c") and i + 1 < n:
                    i += 2
                else:
                    i += 1
        elif head in ("command", "builtin", "nohup", "setsid", "exec", "time", "busybox", "coproc"):
            while i < n and argv[i].startswith("-"):
                if argv[i] == "--":
                    i += 1
                    break
                i += 1
        elif head == "taskset":
            saw_cpu_list = False
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-c", "--cpu-list", "-p", "--pid") and i + 1 < n:
                    if a in ("-c", "--cpu-list"):
                        saw_cpu_list = True
                    i += 2
                else:
                    if a.startswith("--cpu-list=") or (a.startswith("-c") and len(a) > 2):
                        saw_cpu_list = True
                    i += 1
            # Without -c/--cpu-list, first positional token is the CPU affinity bitmask
            if not saw_cpu_list and i < n and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", argv[i]):
                i += 1
        elif head == "chrt":
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-p", "--pid") and i + 1 < n:
                    i += 2
                else:
                    i += 1
            # Numeric scheduling priority argument precedes the wrapped command
            if i < n and argv[i].isdigit():
                i += 1
        elif head == "numactl":
            _numa_val_flags = frozenset({
                "-m", "--membind", "-N", "--cpunodebind", "-C", "--physcpubind",
                "-i", "--interleave", "-p", "--preferred", "--preferred-many",
                "--weighted-interleave", "--offset", "--length", "--file",
                "--shm", "--shmid", "--shmkeyfile",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _numa_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
        elif head == "nsenter":
            _ns_val_flags = frozenset({
                "-t", "--target", "-S", "--setuid", "-G", "--setgid",
                "-r", "--root", "-w", "--wd",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _ns_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
        elif head == "systemd-run":
            _sr_val_flags = frozenset({
                "-u", "--unit", "-p", "--property", "-E", "--setenv",
                "--working-directory", "--uid", "--gid", "--slice", "--description",
                "--on-active", "--on-boot", "--on-calendar", "--on-startup",
                "--on-unit-active", "--on-unit-inactive", "--timer-property",
                "-M", "--machine", "-H", "--host", "--service-type",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a in _sr_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
        elif head == "script":
            _script_val_flags = frozenset({
                "-I", "--log-in", "-O", "--log-out", "-B", "--log-io",
                "-T", "--log-timing", "-o", "--output-limit", "--logging-format",
            })
            c_str = ""
            c_val: AbsVal | None = None
            while i < n:
                a = argv[i]
                if a == "--":
                    break
                if a in ("-c", "--command") and i + 1 < n:
                    c_str = argv[i + 1]
                    c_val = argv_vals[i + 1]
                    break
                if a.startswith("--command="):
                    c_str = a.split("=", 1)[1]
                    c_val = argv_vals[i]
                    break
                if a in _script_val_flags and i + 1 < n:
                    i += 2
                    continue
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    pos = a.find("c", 1)
                    if all(ch in "aefqrt" for ch in a[1:pos]):
                        if pos + 1 < len(a):
                            c_str = a[pos + 1 :]
                            c_val = argv_vals[i]
                        elif i + 1 < n:
                            c_str = argv[i + 1]
                            c_val = argv_vals[i + 1]
                        break
                i += 1
            if c_val is not None:
                if c_val.has_hard_taint() or not c_val.known:
                    self._add_opaque_event("script -c", "tainted_script_c", c_val.taint_sources, layer_id, c_str)
                elif c_str.strip():
                    _, out = self.unwrap_script_layer(
                        c_str, layer_id, ["script -c"], depth + 1, wrap_env
                    )
                    return out
            return AbsVal.concrete("")
        elif head == "bwrap":
            _bwrap_3arg = frozenset({"--overlay"})
            _bwrap_2arg = frozenset({
                "--bind", "--bind-try", "--dev-bind", "--dev-bind-try",
                "--ro-bind", "--ro-bind-try", "--bind-fd", "--ro-bind-fd",
                "--bind-data", "--ro-bind-data", "--file", "--symlink",
                "--setenv", "--chmod",
            })
            _bwrap_1arg = frozenset({
                "--remount-ro", "--proc", "--dev", "--tmpfs", "--mqueue", "--dir",
                "--unsetenv", "--lock-file", "--sync-fd", "--userns", "--userns2",
                "--pidns", "--uid", "--gid", "--hostname", "--chdir", "--args",
                "--info-fd", "--json-status-fd", "--seccomp", "--add-seccomp-fd",
                "--exec-label", "--file-label", "--block-fd", "--userns-block-fd",
                "--cap-add", "--cap-drop", "--perms", "--size", "--overlay-src",
                "--tmp-overlay", "--ro-overlay", "--argv0",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _bwrap_3arg:
                    i += 4
                elif a in _bwrap_2arg:
                    i += 3
                elif a in _bwrap_1arg:
                    i += 2
                else:
                    i += 1
        elif head == "unshare":
            _unshare_val_flags = frozenset({
                "-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd",
                "--propagation", "--map-user", "--map-group", "--map-users",
                "--map-groups", "--boottime", "--monotonic",
            })
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _unshare_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
        elif head == "chroot":
            _chroot_val_flags = frozenset({"--userspec", "--groups"})
            while i < n and argv[i].startswith("-"):
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if "=" in a:
                    i += 1
                elif a in _chroot_val_flags and i + 1 < n:
                    i += 2
                else:
                    i += 1
            # First positional argument is NEWROOT; remaining tokens are the wrapped command
            if i < n:
                i += 1
        elif head == "expect":
            _expect_val_flags = frozenset({"-f", "-b", "-D"})
            expect_scripts: list[tuple[str, AbsVal]] = []
            while i < n:
                a = argv[i]
                if a == "--":
                    break
                if a == "-c" and i + 1 < n:
                    expect_scripts.append((argv[i + 1], argv_vals[i + 1]))
                    i += 2
                    continue
                if a in _expect_val_flags and i + 1 < n:
                    i += 2
                    continue
                i += 1
            last_out = AbsVal.concrete("")
            for c_str, c_val in expect_scripts:
                if c_val.has_hard_taint() or not c_val.known:
                    self._add_opaque_event("expect -c", "tainted_expect_c", c_val.taint_sources, layer_id, c_str)
                    continue
                extracted_cmds = _extract_expect_shell_cmds(c_str)
                for sub_cmd in extracted_cmds:
                    if sub_cmd.strip():
                        _, last_out = self.unwrap_script_layer(
                            sub_cmd, layer_id, ["expect -c"], depth + 1, wrap_env
                        )
            return last_out

        if i >= n:
            return AbsVal.concrete("")

        sub_argv = argv[i:]
        sub_vals = argv_vals[i:]
        sub_head_full = sub_argv[0]
        sub_head = sub_head_full.rsplit("/", 1)[-1]
        self._record_recovered_command(
            layer_id=layer_id,
            argv=sub_argv,
            raw_cmd=" ".join(sub_argv),
            tainted=any(v.has_hard_taint() for v in sub_vals),
            taint_sources=set().union(*(v.taint_sources for v in sub_vals if v.has_hard_taint())),
            in_pipeline=in_pipeline,
            pipeline_index=0,
            redirections=[],
            prefix_assignments={},
        )
        return self._dispatch_command(
            head=sub_head,
            head_full=sub_head_full,
            argv=sub_argv,
            argv_vals=sub_vals,
            cmd=cmd,
            env=env if head in ("command", "builtin", "exec") else wrap_env,
            cmd_env=wrap_env,
            stdin=stdin,
            layer_id=layer_id,
            depth=depth,
            in_pipeline=in_pipeline,
        )

    def _dispatch_xargs(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, stdin: AbsVal | None, layer_id: int, depth: int
    ) -> AbsVal:
        replace_str: str | None = None
        i = 1
        while i < len(argv) and argv[i].startswith("-"):
            a = argv[i]
            if a == "-I" and i + 1 < len(argv):
                replace_str = argv[i + 1]
                i += 2
            elif a.startswith("-I") and len(a) > 2:
                replace_str = a[2:]
                i += 1
            elif a in ("-n", "-L", "-P", "-d", "-E", "-s") and i + 1 < len(argv):
                i += 2
            else:
                i += 1
        sub_argv = argv[i:]
        if not sub_argv:
            return AbsVal.concrete("")
        sub_head = sub_argv[0].rsplit("/", 1)[-1]
        if sub_head in _SHELL_INTERPRETERS or sub_head == "eval":
            self._add_unlisted_sink(
                kind="XARGS_EXEC",
                command="xargs",
                detail=" ".join(argv)[:200],
                layer_id=layer_id,
                severity="HIGH",
            )
            if stdin is not None and (stdin.has_hard_taint() or not stdin.known):
                self._add_opaque_event("xargs", "tainted_stdin_into_xargs_shell", stdin.taint_sources, layer_id)
                return AbsVal.opaque("xargs_opaque")
            if stdin is not None and stdin.known and stdin.text.strip():
                st_text = stdin.text.strip()
                if replace_str is not None:
                    rebuilt = [a.replace(replace_str, st_text) for a in sub_argv]
                elif "-c" in sub_argv:
                    rebuilt = sub_argv + [st_text]
                else:
                    rebuilt = sub_argv + [st_text]
                # Unwrap inner shell command if `-c`
                if "-c" in rebuilt:
                    c_idx = rebuilt.index("-c")
                    if c_idx + 1 < len(rebuilt):
                        self.unwrap_script_layer(
                            rebuilt[c_idx + 1], layer_id, ["xargs " + sub_head], depth + 1, env.clone()
                        )
                else:
                    self.unwrap_script_layer(
                        st_text, layer_id, ["xargs " + sub_head], depth + 1, env.clone()
                    )
        return AbsVal.concrete("")

    def _dispatch_find(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        for flag in ("-exec", "-execdir", "-ok"):
            if flag in argv[1:]:
                idx = argv.index(flag, 1)
                sub: list[str] = []
                for a in argv[idx + 1 :]:
                    if a in (";", "+"):
                        break
                    sub.append(a)
                if sub:
                    sub_head = sub[0].rsplit("/", 1)[-1]
                    if sub_head in _SHELL_INTERPRETERS or sub_head in _EMBEDDED_INTERPRETERS or sub_head in ("curl", "wget", "nc", "rm"):
                        self._add_unlisted_sink(
                            kind="FIND_EXEC",
                            command=f"find {flag}",
                            detail=" ".join(sub)[:200],
                            layer_id=layer_id,
                            severity="HIGH",
                        )
                    if sub_head in _SHELL_INTERPRETERS and "-c" in sub:
                        c_idx = sub.index("-c")
                        if c_idx + 1 < len(sub):
                            self.unwrap_script_layer(
                                sub[c_idx + 1], layer_id, [f"find {flag} {sub_head} -c"], depth + 1, env.clone()
                            )
        return AbsVal.concrete("")

    # ------------------------------------------------------------------------
    # Data Producer & Transform Implementations
    # ------------------------------------------------------------------------

    def _cmd_echo(self, argv: list[str], argv_vals: list[AbsVal]) -> AbsVal:
        no_nl = False
        interpret_esc = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if len(a) >= 2 and a[0] == "-" and all(c in "neE" for c in a[1:]):
                for c in a[1:]:
                    if c == "n":
                        no_nl = True
                    elif c == "e":
                        interpret_esc = True
                    elif c == "E":
                        interpret_esc = False
                i += 1
            else:
                break
        body_vals = argv_vals[i:]
        if any(v.has_hard_taint() for v in body_vals):
            tsrcs = set().union(*(v.taint_sources for v in body_vals if v.has_hard_taint()))
            return AbsVal(
                text=" ".join(v.text for v in body_vals) + ("" if no_nl else "\n"),
                known=False,
                tainted=True,
                taint_sources=tsrcs,
            )
        joined = " ".join(v.text for v in body_vals)
        if interpret_esc:
            joined, stop = _decode_echo_e_escapes(joined)
            if stop:
                no_nl = True
        if not no_nl:
            joined += "\n"
        return AbsVal.concrete(joined)

    def _cmd_printf(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, layer_id: int, depth: int
    ) -> AbsVal:
        i = 1
        target_var: str | None = None
        target_val_node: AbsVal | None = None
        if i < len(argv) and argv[i] == "-v" and i + 1 < len(argv):
            target_var = argv[i + 1]
            target_val_node = argv_vals[i + 1]
            i += 2
        elif i < len(argv) and argv[i].startswith("-v") and len(argv[i]) > 2:
            target_var = argv[i][2:]
            target_val_node = argv_vals[i]
            i += 1
        if target_var and _ARITH_EMBED_HINT_RE.search(target_var):
            # RS-02: printf -v 'a[$(...)]' triggers arithmetic subscript execution!
            self._check_arith_string_for_exec(
                target_var, target_val_node, env, layer_id, depth, "printf -v"
            )
        if i < len(argv) and argv[i] == "--":
            i += 1
        if i >= len(argv):
            return AbsVal.concrete("")
        fmt_val = argv_vals[i]
        arg_vals = argv_vals[i + 1 :]
        if fmt_val.has_hard_taint() or any(v.has_hard_taint() for v in arg_vals):
            tsrcs = set(fmt_val.taint_sources)
            for v in arg_vals:
                tsrcs.update(v.taint_sources)
            res = AbsVal(text="", known=False, tainted=True, taint_sources=tsrcs)
        else:
            rendered = _emulate_printf(fmt_val.text, [v.text for v in arg_vals])
            res = AbsVal.concrete(rendered)

        if target_var:
            m_arr = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", target_var)
            if m_arr:
                env.set_array_elem(m_arr.group(1), m_arr.group(2), res)
            elif _IDENT_RE.match(target_var):
                env.set_var(target_var, res)
                resolved_var, _ = env.resolve_nameref(target_var)
                self._inspect_env_hook(resolved_var, res, "printf_v", "", env, layer_id, depth)
            return AbsVal.concrete("")
        return res

    def _resolve_cmd_input_stream(
        self,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        flags_with_arg: tuple[str, ...] = (),
    ) -> AbsVal | None:
        """Resolve input stream for filter/decoder tools from filename / `<(...)` args or stdin."""
        file_args: list[str] = []
        i = 1
        end_opts = False
        while i < len(argv):
            a = argv[i]
            if not end_opts and a == "--":
                end_opts = True
                i += 1
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a in flags_with_arg and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            file_args.append(a)
            i += 1
        if not file_args:
            return stdin
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                if stdin is not None:
                    parts.append(stdin.copy())
                else:
                    parts.append(AbsVal.opaque("unknown_stdin"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts) if parts else stdin

    def _resolve_sed_input_stream(
        self, argv: list[str], env: AbsEnv, stdin: AbsVal | None
    ) -> AbsVal | None:
        """Resolve sed input stream (skipping -e/-f expr args or the first positional script)."""
        has_e_or_f = False
        file_args: list[str] = []
        seen_script = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-e", "-f") and i + 1 < len(argv):
                has_e_or_f = True
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            if not has_e_or_f and not seen_script:
                seen_script = True
                i += 1
                continue
            file_args.append(a)
            i += 1
        if not file_args:
            return stdin
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                parts.append(stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:sed"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts) if parts else stdin

    def _cmd_tee(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None) -> AbsVal:
        """Propagate stdin (tainted or concrete) to every file written by `tee` (RS-06)."""
        append = False
        targets: list[str] = []
        end_opts = False
        for a in argv[1:]:
            if not end_opts and a == "--":
                end_opts = True
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if "a" in a[1:] or a == "--append":
                    append = True
                continue
            targets.append(a)
        for tgt in targets:
            if tgt in ("-", "/dev/null", "/dev/stderr", "/dev/stdout"):
                continue
            if stdin is not None and stdin.has_hard_taint():
                env.tainted_files.setdefault(tgt, set()).update(stdin.taint_sources)
            elif stdin is not None and stdin.known:
                if append and tgt in env.written_files:
                    env.written_files[tgt] = AbsVal.concat([env.written_files[tgt], stdin])
                else:
                    env.written_files[tgt] = stdin.copy()
        return stdin.copy() if stdin is not None else AbsVal.concrete("")

    def _cmd_file_transfer(self, head: str, argv: list[str], env: AbsEnv) -> AbsVal:
        """Propagate tainted/written virtual files across `mv`, `cp`, `ln`, `install` (RS-06)."""
        pos: list[str] = []
        i = 1
        end_opts = False
        while i < len(argv):
            a = argv[i]
            if not end_opts and a == "--":
                end_opts = True
                i += 1
                continue
            if not end_opts and a.startswith("-") and a != "-":
                if a in ("-t", "-m", "-o", "-g", "-S", "--target-directory") and i + 1 < len(argv):
                    i += 2
                    continue
                i += 1
                continue
            pos.append(a)
            i += 1
        if len(pos) >= 2:
            src, dst = pos[-2], pos[-1]
            if src in env.tainted_files:
                env.tainted_files.setdefault(dst, set()).update(env.tainted_files[src])
            if src in env.written_files:
                env.written_files[dst] = env.written_files[src].copy()
        return AbsVal.concrete("")

    def _cmd_awk(
        self,
        head: str,
        argv: list[str],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        # Extract awk program source to inspect for system("...") / dynamic system(...) execution!
        prog: str | None = None
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-F", "-v", "-f") and i + 1 < len(argv):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            prog = a
            break
        if prog:
            # 1. Static literal `system("...")` inside awk -> unwrap shell payload!
            sys_lits = re.findall(r'\bsystem\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)', prog)
            if sys_lits:
                self.obfuscation_tags.add("OBF_AWK_DECODE")
                self._add_unlisted_sink(
                    kind="AWK_SYSTEM_EXEC",
                    command=head,
                    detail=prog[:200],
                    layer_id=layer_id,
                    severity="HIGH",
                )
                for raw_cmd in sys_lits:
                    decoded_cmd = _decode_printf_escapes(raw_cmd)
                    if decoded_cmd.strip():
                        self.unwrap_script_layer(
                            decoded_cmd,
                            parent_layer_id=layer_id,
                            transform_chain=[f"{head} system()"],
                            depth=depth + 1,
                            env=env.clone(),
                        )
                return AbsVal.concrete("")
            # 2. Dynamic `system(expr)` inside awk -> OPAQUE_DYNAMIC_EXEC!
            if re.search(r"\bsystem\s*\(", prog):
                self._add_unlisted_sink(
                    kind="AWK_SYSTEM_EXEC",
                    command=head,
                    detail=prog[:200],
                    layer_id=layer_id,
                    severity="HIGH",
                )
                self._add_opaque_event(
                    sink=f"{head} system()",
                    reason="awk_dynamic_system_exec",
                    taint_sources={"awk_dynamic_system"},
                    layer_id=layer_id,
                    detail=prog[:160],
                )
                return AbsVal.opaque(f"awk_system:{head}")

        res = _emulate_awk(stdin.text if (stdin and stdin.known) else "", argv)
        if res is not None:
            self.obfuscation_tags.add("OBF_AWK_DECODE")
            return AbsVal.concrete(res)
        return AbsVal.opaque(f"unknown_cmd:{head}")

    def _cmd_cat(
        self, argv: list[str], argv_vals: list[AbsVal], env: AbsEnv, stdin: AbsVal | None
    ) -> AbsVal:
        file_args = [a for a in argv[1:] if not a.startswith("-") or a == "-"]
        if not file_args or file_args == ["-"]:
            return stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:cat")
        parts: list[AbsVal] = []
        for f in file_args:
            if f == "-":
                parts.append(stdin.copy() if stdin is not None else AbsVal.opaque("unknown_stdin:cat"))
            elif f in env.written_files:
                parts.append(env.written_files[f].copy())
            elif f in env.tainted_files:
                parts.append(AbsVal(text="", known=False, tainted=True, taint_sources=set(env.tainted_files[f])))
            else:
                parts.append(AbsVal.opaque(f"host_file:{f}"))
        return AbsVal.concat(parts)

    def _bytes_to_absval(self, raw: bytes, transform: str, layer_id: int) -> AbsVal:
        if _is_likely_binary(raw):
            atype, ext = _classify_binary_artifact(raw)
            self._add_artifact(raw, artifact_type=atype, ext=ext, source_transform=transform, layer_id=layer_id)
            return AbsVal.concrete(raw.decode("latin-1", errors="replace"), raw_bytes=raw)
        txt = raw.decode("utf-8", errors="replace")
        return AbsVal.concrete(txt, raw_bytes=raw)

    def _cmd_base64(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        is_dec = any(
            a in ("-d", "--decode", "-D") or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in argv[1:]
        )
        ignore_garbage = any(
            a in ("-i", "--ignore-garbage") or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-w", "--wrap"))
        if not is_dec:
            if inp is not None and inp.known:
                rb = inp.raw_bytes if inp.raw_bytes is not None else inp.text.encode("utf-8", errors="replace")
                return AbsVal.concrete(base64.b64encode(rb).decode("ascii") + "\n")
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:base64")
        if inp is None:
            return AbsVal.opaque("unknown_stdin:base64")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _safe_b64decode(inp.text, ignore_garbage=ignore_garbage)
        if dec is None:
            return AbsVal.opaque("base64_decode_failed")
        self.obfuscation_tags.add("OBF_BASE64_DECODE")
        return self._bytes_to_absval(dec, "base64 -d", layer_id)

    def _cmd_base32(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        is_dec = any(
            a in ("-d", "--decode", "-D") or (a.startswith("-") and not a.startswith("--") and ("d" in a[1:] or "D" in a[1:]))
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-w", "--wrap"))
        if not is_dec or inp is None:
            return inp.copy() if inp is not None else AbsVal.opaque("unknown_cmd:base32")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _safe_b32decode(inp.text)
        if dec is None:
            return AbsVal.opaque("base32_decode_failed")
        self.obfuscation_tags.add("OBF_BASE32_DECODE")
        return self._bytes_to_absval(dec, "base32 -d", layer_id)

    def _cmd_openssl(
        self, argv: list[str], argv_vals: list[AbsVal], stdin: AbsVal | None, layer_id: int
    ) -> AbsVal:
        args_set = set(argv[1:])
        is_decrypt = ("-d" in args_set) or ("--decrypt" in args_set)
        is_b64 = ("base64" in args_set) or ("-base64" in args_set) or ("-a" in args_set)
        has_cipher = any(
            a.startswith(("-aes", "-des", "-bf", "-cast", "-rc2", "-rc4", "-chacha", "-camellia", "-aria", "-sm4"))
            or a in ("-pass", "-k", "-K", "-kfile", "-pbkdf2")
            for a in argv[1:]
        )
        # H4: Encrypted openssl stream -> ALWAYS TaintedOpaque (never guessed!)
        if has_cipher:
            tsrcs: set[str] = {"encrypted_stream:openssl"}
            for v in argv_vals[1:]:
                if v.has_hard_taint():
                    tsrcs.update(v.taint_sources)
            if stdin is not None and stdin.has_hard_taint():
                tsrcs.update(stdin.taint_sources)
            return AbsVal(text="", known=False, tainted=True, taint_sources=tsrcs)

        if is_decrypt and is_b64 and stdin is not None:
            if stdin.has_hard_taint() or not stdin.known:
                return stdin.copy()
            dec = _safe_b64decode(stdin.text)
            if dec is not None:
                self.obfuscation_tags.add("OBF_BASE64_DECODE")
                return self._bytes_to_absval(dec, "openssl base64 -d", layer_id)
        return AbsVal.opaque("encrypted_stream:openssl")

    def _cmd_xxd(self, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int) -> AbsVal:
        inp = self._resolve_cmd_input_stream(argv, env, stdin, flags_with_arg=("-c", "-g", "-l", "-s", "-o"))
        if inp is None:
            return AbsVal.opaque("unknown_stdin:xxd")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()
        dec = _emulate_xxd_reverse(inp.text, argv)
        if dec is not None:
            self.obfuscation_tags.add("OBF_HEX_XXD_DECODE")
            return self._bytes_to_absval(dec, "xxd -r", layer_id)
        return AbsVal.opaque("unknown_cmd:xxd")

    def _cmd_decompress(
        self, head: str, argv: list[str], env: AbsEnv, stdin: AbsVal | None, layer_id: int
    ) -> AbsVal:
        is_dec = head in ("gunzip", "zcat", "bunzip2", "bzcat", "unxz", "xzcat", "unlzma", "lzcat") or any(
            a in ("-d", "--decompress", "--uncompress", "-dc", "-cd")
            or (a.startswith("-") and not a.startswith("--") and "d" in a[1:])
            for a in argv[1:]
        )
        inp = self._resolve_cmd_input_stream(argv, env, stdin)
        if not is_dec or inp is None:
            return inp.copy() if inp is not None else AbsVal.opaque(f"unknown_cmd:{head}")
        if inp.has_hard_taint() or not inp.known:
            return inp.copy()

        raw = inp.raw_bytes if inp.raw_bytes is not None else inp.text.encode("latin-1", errors="replace")
        if head in ("gzip", "gunzip", "zcat"):
            kind = "gzip"
            tag = "OBF_GZIP_DECOMPRESS"
        elif head in ("bzip2", "bunzip2", "bzcat"):
            kind = "bzip2"
            tag = "OBF_BZIP2_DECOMPRESS"
        else:
            kind = "lzma"
            tag = "OBF_XZ_LZMA_DECOMPRESS"

        try:
            out_bytes = _safe_decompress_stream(raw, kind)
        except _DecompressionBombError as bomb:
            self._add_budget_flag("DECOMPRESSION_BOMB_DETECTED")
            self.obfuscation_tags.add("OBF_DECOMPRESSION_BOMB")
            self._add_opaque_event(
                sink=head,
                reason="decompression_bomb_detected",
                taint_sources={f"decompression_bomb:{bomb.reason}"},
                layer_id=layer_id,
                detail=f"compressed={bomb.compressed_len}B -> produced>={bomb.produced_len}B",
            )
            return AbsVal.opaque(f"decompression_bomb:{bomb.reason}")
        except Exception:
            return AbsVal.opaque(f"{kind}_decompress_failed")

        self.obfuscation_tags.add(tag)
        return self._bytes_to_absval(out_bytes, f"{head} -d", layer_id)

    def _cmd_slice_stream(self, head: str, argv: list[str], stdin: AbsVal) -> AbsVal:
        n_val = 10
        by_bytes = False
        i = 1
        while i < len(argv):
            a = argv[i]
            if a in ("-n", "-w") and i + 1 < len(argv) and argv[i + 1].lstrip("+-").isdigit():
                n_val = abs(int(argv[i + 1]))
                i += 2
            elif a == "-c" and i + 1 < len(argv) and argv[i + 1].lstrip("+-").isdigit():
                by_bytes = True
                n_val = abs(int(argv[i + 1]))
                i += 2
            else:
                i += 1
        if head == "head":
            if by_bytes:
                return AbsVal.concrete(stdin.text[:n_val])
            return AbsVal.concrete("\n".join(stdin.text.splitlines()[:n_val]))
        if head == "tail":
            if by_bytes:
                return AbsVal.concrete(stdin.text[-n_val:] if n_val else "")
            return AbsVal.concrete("\n".join(stdin.text.splitlines()[-n_val:] if n_val else []))
        if head == "fold":
            w = max(1, n_val)
            out_l: list[str] = []
            for ln in stdin.text.splitlines():
                for k in range(0, max(1, len(ln)), w):
                    out_l.append(ln[k : k + w])
            return AbsVal.concrete("\n".join(out_l))
        return stdin.copy()

    def _cmd_remote_fetch(self, head: str, argv: list[str], env: AbsEnv) -> AbsVal:
        urls = [a for a in argv[1:] if a.startswith(("http://", "https://", "ftp://", "tftp://"))]
        src_tag = f"remote_fetch:{head}" + (f":{urls[0]}" if urls else "")

        # RS-06: Track downloaded files (`curl`, `wget`, `aria2c`, `axel`, `fetch`, `lwp-download`) in env.tainted_files!
        out_path: str | None = None
        out_dir: str | None = None
        pos_args: list[str] = []
        i = 1
        while i < len(argv):
            a = argv[i]
            if head == "curl":
                if a in ("-o", "--output") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
                if a in ("-O", "--remote-name") and urls:
                    out_path = urls[0].rsplit("/", 1)[-1] or "index.html"
            elif head == "wget":
                if a in ("-O", "--output-document") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output-document="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-O") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
            elif head == "aria2c":
                if a in ("-o", "--out") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--out="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
                if a in ("-d", "--dir") and i + 1 < len(argv):
                    out_dir = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--dir="):
                    out_dir = a.split("=", 1)[1]
                    i += 1
                    continue
            elif head in ("axel", "fetch"):
                if a in ("-o", "--output") and i + 1 < len(argv):
                    out_path = argv[i + 1]
                    i += 2
                    continue
                if a.startswith("--output="):
                    out_path = a.split("=", 1)[1]
                    i += 1
                    continue
                if a.startswith("-o") and len(a) > 2:
                    out_path = a[2:]
                    i += 1
                    continue
            elif head == "lwp-download":
                if not a.startswith("-"):
                    pos_args.append(a)
            i += 1

        if head == "lwp-download" and len(pos_args) >= 2 and out_path is None:
            out_path = pos_args[1]
        if out_path is None and head in ("aria2c", "axel", "fetch", "lwp-download") and urls:
            out_path = urls[0].rsplit("/", 1)[-1] or None
        if out_dir and out_path and not out_path.startswith("/"):
            out_path = f"{out_dir.rstrip('/')}/{out_path}"

        if out_path and out_path != "-":
            env.tainted_files.setdefault(out_path, set()).add(src_tag)
            return AbsVal.concrete("")

        return AbsVal.opaque(src_tag)

    def _cmd_embedded_interpreter(
        self,
        head: str,
        argv: list[str],
        argv_vals: list[AbsVal],
        env: AbsEnv,
        stdin: AbsVal | None,
        layer_id: int,
        depth: int,
    ) -> AbsVal:
        lang_map = {
            "python": ("python", "py", "-c"),
            "python2": ("python", "py", "-c"),
            "python3": ("python", "py", "-c"),
            "perl": ("perl", "pl", "-e"),
            "node": ("javascript", "js", "-e"),
            "nodejs": ("javascript", "js", "-e"),
            "ruby": ("ruby", "rb", "-e"),
            "php": ("php", "php", "-r"),
        }
        lang, ext, inline_flag = lang_map[head]

        code: str | None = None
        code_val: AbsVal | None = None
        script_argv: list[AbsVal] = []
        # Check inline code flag (-c / -e / -r)
        i = 1
        while i < len(argv):
            a = argv[i]
            if a == inline_flag or (lang == "perl" and a == "-E"):
                if i + 1 < len(argv):
                    code = argv[i + 1]
                    code_val = argv_vals[i + 1]
                    script_argv = list(argv_vals[i + 2 :])
                break
            i += 1

        # Or piped/heredoc stdin into interpreter (`... | python3`)
        if code is None and stdin is not None:
            if stdin.has_hard_taint() or not stdin.known:
                self._add_opaque_event(
                    sink=f"| {head}",
                    reason="tainted_or_opaque_stream_into_interpreter",
                    taint_sources=stdin.taint_sources or {"opaque_stdin"},
                    layer_id=layer_id,
                )
                return AbsVal.opaque(f"pipe_{head}_opaque")
            code = stdin.text
            code_val = stdin

        if code_val is not None and code_val.has_hard_taint():
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason="tainted_code_into_interpreter",
                taint_sources=code_val.taint_sources,
                layer_id=layer_id,
                detail=(code or "")[:160],
            )

        if not code or not code.strip():
            # Check if executing a downloaded tainted file (`python3 /tmp/a.py`)
            for a in argv[1:]:
                if a in env.tainted_files:
                    self._add_opaque_event(
                        sink=head,
                        reason="interpreter_exec_of_tainted_file",
                        taint_sources=env.tainted_files[a],
                        layer_id=layer_id,
                        detail=a,
                    )
            return AbsVal.opaque(f"unknown_cmd:{head}")

        # Always extract embedded interpreter script for Pillar D (HearthProbe)!
        self._add_artifact(
            code.encode("utf-8", errors="replace"),
            artifact_type=lang,
            ext=ext,
            source_transform=f"{head} {inline_flag}",
            layer_id=layer_id,
        )

        # Static decode chain emulation
        if lang == "python":
            st_txt = stdin.text if (stdin and stdin.known) else ""
            st_raw = stdin.raw_bytes if (stdin and stdin.raw_bytes is not None) else st_txt.encode("utf-8", errors="replace")
            ires = _SafePythonStaticEval(st_txt, st_raw, script_argv=script_argv).run(code)
        else:
            ires = _emulate_other_interpreter(lang, code)

        if ires.bomb_error is not None:
            self._add_budget_flag("DECOMPRESSION_BOMB_DETECTED")
            self.obfuscation_tags.add("OBF_DECOMPRESSION_BOMB")
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason="decompression_bomb_detected",
                taint_sources={f"decompression_bomb:{ires.bomb_error.reason}"},
                layer_id=layer_id,
            )
            return AbsVal.opaque("decompression_bomb")

        self.obfuscation_tags.update(ires.obf_tags)

        for reason in ires.opaque_exec_reasons:
            self._add_opaque_event(
                sink=f"{head} {inline_flag}",
                reason=reason,
                taint_sources={reason},
                layer_id=layer_id,
                detail=code[:160],
            )

        # Unwrap statically recovered shell commands from os.system / system() / execSync()
        for sh_payload in ires.exec_shell_payloads:
            self.unwrap_script_layer(
                sh_payload,
                parent_layer_id=layer_id,
                transform_chain=[f"{head} {inline_flag} -> shell"],
                depth=depth + 1,
                env=env.clone(),
            )

        # Recursively inspect nested exec(decoded_script) up to MAX_UNWRAP_LAYERS
        for sub_lang, sub_code in ires.exec_script_payloads:
            self._add_artifact(
                sub_code.encode("utf-8", errors="replace"),
                artifact_type=sub_lang,
                ext="py" if sub_lang == "python" else ext,
                source_transform=f"{head} exec()",
                layer_id=layer_id,
            )
            if sub_lang == "python" and depth < MAX_UNWRAP_LAYERS:
                sub_res = _SafePythonStaticEval().run(sub_code)
                self.obfuscation_tags.update(sub_res.obf_tags)
                for sh_p in sub_res.exec_shell_payloads:
                    self.unwrap_script_layer(
                        sh_p,
                        parent_layer_id=layer_id,
                        transform_chain=[f"{head} exec() -> shell"],
                        depth=depth + 1,
                        env=env.clone(),
                    )
                for r in sub_res.opaque_exec_reasons:
                    self._add_opaque_event(f"{head} exec()", r, {r}, layer_id, sub_code[:160])

        if ires.stdout_bytes is not None:
            return self._bytes_to_absval(ires.stdout_bytes, f"{head} {inline_flag}", layer_id)
        if ires.stdout_text is not None:
            return AbsVal.concrete(ires.stdout_text)
        return AbsVal.opaque(f"interp_stdout:{head}")


# ============================================================================
# Public Entrypoint: analyze_pillar_b(raw_bytes: bytes | str) -> dict
# ============================================================================


def analyze_pillar_b(
    raw_bytes: bytes | str,
    *,
    serialize_ast: bool = True,
    return_ast: bool = False,
) -> dict[str, Any] | tuple[dict[str, Any], hs_parser.Script]:
    """Unified Pillar B entrypoint: runs Pillar A + bounded symbolic Bash deobfuscator
    & recursive multi-layer unwrapper, returning deterministic JSON-serializable output.
    """
    if isinstance(raw_bytes, str):
        data = raw_bytes.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_bytes, (bytes, bytearray)):
        data = bytes(raw_bytes)
    else:
        raise TypeError(f"Expected bytes or str, got {type(raw_bytes).__name__}")

    pillar_a, parsed_ast = hs_parser.analyze_pillar_a(
        data, serialize_ast=serialize_ast, return_ast=True
    )
    logical_text = pillar_a["visual_forensics"]["actual_logical_command"]
    raw_decoded = data[:hs_parser.MAX_INPUT_BYTES].decode("utf-8", errors="replace")
    if logical_text == raw_decoded:
        root_ast = parsed_ast
    else:
        root_ast = hs_parser.parse_bash(logical_text)

    evaluator = _SymbolicEvaluator(pillar_a)
    root_layer, _ = evaluator.unwrap_script_layer(
        source_text=logical_text,
        parent_layer_id=None,
        transform_chain=["raw_input"],
        depth=0,
        env=evaluator.root_env,
        preparsed_ast=root_ast,
    )

    # Flatten shadowed commands deterministically
    shadowed_flat: list[dict[str, Any]] = []
    for k in sorted(evaluator.root_env.shadowed_commands.keys()):
        shadowed_flat.extend(evaluator.root_env.shadowed_commands[k])

    # Build canonical script view (unfolded commands across all layers for Pillar C & D)
    canonical_lines: list[str] = []
    seen_lines: set[str] = set()
    for rc in evaluator.recovered_commands:
        c = rc["canonical_command"]
        if c and c not in seen_lines:
            seen_lines.add(c)
            canonical_lines.append(c)
    canonical_script = "\n".join(canonical_lines)

    tainted_files_dict = {
        k: sorted(v) for k, v in sorted(evaluator.root_env.tainted_files.items())
    }

    result = {
        "schema_version": "hearthshell.pillar_b.v1",
        "input_sha256": pillar_a["input_sha256"],
        "input_bytes_len": pillar_a["input_bytes_len"],
        "pillar_a": pillar_a,
        "provenance_tree": root_layer.to_dict() if root_layer is not None else {},
        "layers": [
            {
                "layer_id": l.layer_id,
                "parent_layer_id": l.parent_layer_id,
                "transform_chain": list(l.transform_chain),
                "sha256": l.sha256,
                "bytes_len": l.bytes_len,
                "source_text": l.source_text[:8192],
                "canonical_commands": list(l.canonical_commands),
            }
            for l in evaluator.layers
        ],
        "max_layer_depth": evaluator.max_layer_depth,
        "canonical_script": canonical_script,
        "recovered_commands": evaluator.recovered_commands,
        "obfuscation_tags": sorted(evaluator.obfuscation_tags),
        "env_hooks": evaluator.env_hooks,
        "unlisted_sinks": evaluator.unlisted_sinks,
        "shadowed_commands": shadowed_flat,
        "tainted_files": tainted_files_dict,
        "opaque_dynamic_exec_events": evaluator.opaque_dynamic_exec_events,
        "extracted_artifacts": evaluator.extracted_artifacts,
        "benign_allowlisted_evals": evaluator.benign_allowlisted_evals,
        "budget_exceeded": evaluator.budget_exceeded,
        "budget_flags": list(evaluator.budget_flags),
        "eval_steps_used": evaluator.eval_steps,
    }
    if return_ast:
        return result, root_ast
    return result
