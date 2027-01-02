# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 rules, bounded procfs/ELF parsers, and privacy-safe memory analyzers for HearthMem.

Zero filesystem I/O, zero process calls, zero GTK imports, and zero raw memory retention.
Every finding emits only fixed symbolic rule IDs, MITRE ATT&CK tags, and redacted numeric
or structural metadata (never raw heap/stack bytes, credentials, or command lines).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
import pwd
import re
import stat
import struct
from typing import Any

from hearthprobe_binary_cpu import (
    _detect_rc4_ksa_sbox,
    _recover_xor_rodata,
    slice_arm64_syscalls,
    slice_ia32_syscalls,
    slice_x64_syscalls,
)
from hearthprobe_binary_defs import (
    _ARM64_SYSCALL_NAMES,
    _IA32_SYSCALL_NAMES,
    _X64_SYSCALL_NAMES,
)

PAGE_SIZE: int = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
MAP_LIMIT: int = 2 * 1024 * 1024
MAX_VMA_COUNT: int = 2048
MAX_BATCH_PAGES: int = 64
MAX_PROC_READ_BYTES: int = 1024 * 1024

SYS_LIB_PREFIXES: tuple[str, ...] = (
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/usr/bin/",
    "/bin/",
    "/sbin/",
    "/usr/sbin/",
)
# Never blindly allowlist /tmp build prefixes; require verified owner & toolchain ancestry.
BENIGN_TMP_BUILD_PREFIXES: tuple[str, ...] = ()
CANDIDATE_TMP_BUILD_PREFIXES: tuple[str, ...] = (
    "/tmp/go-build",
    "/tmp/pip-build-env-",
    "/tmp/pytest-of-",
)
CANDIDATE_TMP_MAP_PREFIXES: tuple[str, ...] = (
    "/tmp/jna-",
    "/tmp/pip-build-env-",
    "/tmp/go-build",
)
_TMP_TOOLCHAIN_ANCESTORS: tuple[tuple[str, frozenset[str]], ...] = (
    ("/tmp/go-build", frozenset({"go"})),
    ("/tmp/pip-build-env-", frozenset({"pip", "pip3", "uv", "hatch", "python3_ver"})),
    ("/tmp/pytest-of-", frozenset({"pytest", "python3_ver"})),
    ("/tmp/jna-", frozenset({"java", "javaw"})),
)

PRIVACY_EXCLUDED_EXES: frozenset[str] = frozenset({
    "ssh-agent",
    "gpg-agent",
    "gcr-ssh-agent",
    "gnome-keyring-daemon",
    "kwalletd5",
    "kwalletd6",
    "keepassxc",
    "keepassxc-proxy",
    "1password",
    "bitwarden",
    "seahorse",
    "pass",
    "age",
})
PRIVACY_EXCLUDED_EXE_PREFIXES: tuple[str, ...] = (
    "/usr/bin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/bin/",
    "/usr/local/bin/",
    "/snap/",
    "/app/bin/",
    "/nix/store/",
)
SYSTEM_LIB_DIR_PREFIXES: tuple[str, ...] = (
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/nix/store/",
)
UPGRADE_SAFE_PREFIXES: tuple[str, ...] = (
    "/usr/",
    "/lib/",
    "/lib64/",
    "/opt/",
)
_LIBFFI_NAME_RE = re.compile(r"^libffi\.so(\.\d+)*$")


def _is_canonical_abs_path(path: str) -> bool:
    """Return True if path is an absolute, normalized, non-deleted path without traversal or NULs."""
    return bool(
        path
        and path.startswith("/")
        and not path.endswith("/")
        and not path.endswith(" (deleted)")
        and ".." not in path
        and "//" not in path
        and "/./" not in path
        and "\x00" not in path
        and os.path.normpath(path) == path
    )


def is_root_immutable_reg(stat_info: Any) -> bool:
    """Return True iff stat_info represents a root-owned, non-group/world-writable regular file."""
    if stat_info is None:
        return False
    return (
        stat.S_ISREG(stat_info.st_mode)
        and stat_info.st_uid == 0
        and (stat_info.st_mode & 0o022) == 0
    )


def is_privacy_excluded_exe_candidate(exe_path: str) -> bool:
    """Return True iff exe_path is a canonical system-prefix path matching PRIVACY_EXCLUDED_EXES."""
    return (
        _is_canonical_abs_path(exe_path)
        and exe_path.startswith(PRIVACY_EXCLUDED_EXE_PREFIXES)
        and os.path.basename(exe_path) in PRIVACY_EXCLUDED_EXES
    )


def is_system_lib_candidate(path: str) -> bool:
    """Return True iff path is a canonical non-deleted path under SYSTEM_LIB_DIR_PREFIXES."""
    return _is_canonical_abs_path(path) and path.startswith(SYSTEM_LIB_DIR_PREFIXES)


def is_libffi_system_path(path: str) -> bool:
    """Return True iff path is a canonical libffi.so* file under SYSTEM_LIB_DIR_PREFIXES."""
    return is_system_lib_candidate(path) and bool(_LIBFFI_NAME_RE.fullmatch(os.path.basename(path)))


def is_upgrade_safe_candidate(path: str) -> bool:
    """Return True iff path is a canonical non-deleted path under UPGRADE_SAFE_PREFIXES."""
    return _is_canonical_abs_path(path) and path.startswith(UPGRADE_SAFE_PREFIXES)


_PYTHON_VER_RE = re.compile(r"python3\.\d+")
_TRUSTED_TOOLCHAIN_EXE_PREFIXES: tuple[str, ...] = (
    "/usr/bin/",
    "/usr/local/bin/",
    "/bin/",
    "/usr/libexec/",
    "/nix/store/",
)


def _user_home_dir(expected_uid: int | None) -> str:
    """Resolve canonical home dir for expected_uid via pwd (never trust env or /tmp)."""
    if expected_uid is None or expected_uid <= 0:
        return ""
    try:
        home = pwd.getpwuid(expected_uid).pw_dir
    except (KeyError, OSError, OverflowError):
        return ""
    if not home or not home.startswith("/") or ".." in home or os.path.normpath(home) != home:
        return ""
    return home.rstrip("/")


def _is_trusted_toolchain_exe(
    exe_path: str,
    allowed_names: frozenset[str],
    *,
    expected_uid: int | None = None,
    user_home: str = "",
) -> bool:
    """Verify parent executable resolves canonically under a trusted toolchain directory."""
    if (
        not exe_path
        or not exe_path.startswith("/")
        or ".." in exe_path
        or "//" in exe_path
        or "/./" in exe_path
        or "\x00" in exe_path
        or exe_path.endswith(" (deleted)")
        or os.path.normpath(exe_path) != exe_path
    ):
        return False
    home = user_home if user_home else _user_home_dir(expected_uid)
    user_prefixes = (
        (f"{home}/.rustup/toolchains/", f"{home}/.cargo/bin/") if home else ()
    )
    trusted = exe_path.startswith(_TRUSTED_TOOLCHAIN_EXE_PREFIXES) or (
        bool(user_prefixes) and exe_path.startswith(user_prefixes)
    )
    if not trusted:
        return False
    base = os.path.basename(exe_path).lower()
    if base in allowed_names and base != "python3_ver":
        return True
    return "python3_ver" in allowed_names and bool(_PYTHON_VER_RE.fullmatch(base))


def is_tmp_build_candidate(path: str, *, mapping: bool = False) -> bool:
    """Return True if path begins with a candidate toolchain temp build prefix."""
    prefixes = CANDIDATE_TMP_MAP_PREFIXES if mapping else CANDIDATE_TMP_BUILD_PREFIXES
    return path.startswith(prefixes)


def is_verified_tmp_build_path(
    path: str,
    *,
    owner_uid: int | None = None,
    expected_uid: int | None = None,
    parent_comms: tuple[str, ...] | list[str] = (),
    parent_exes: tuple[str, ...] | list[str] = (),
    mapping: bool = False,
) -> bool:
    """Allow /tmp build prefixes only when canonical, owner matches, and parent /proc exe is trusted."""
    if (
        not path
        or ".." in path
        or "//" in path
        or "/./" in path
        or "\x00" in path
        or path.endswith("/")
        or path.endswith(" (deleted)")
        or os.path.normpath(path) != path
        or not is_tmp_build_candidate(path, mapping=mapping)
    ):
        return False
    if owner_uid is None or expected_uid is None or owner_uid not in (expected_uid, 0):
        return False
    # Never trust attacker-writable /proc/<ppid>/comm; require resolved parent /proc/<ppid>/exe paths.
    if not parent_exes:
        return False
    user_home = _user_home_dir(expected_uid)
    for prefix, allowed in _TMP_TOOLCHAIN_ANCESTORS:
        if path.startswith(prefix):
            return _is_trusted_toolchain_exe(
                str(parent_exes[0]), allowed, expected_uid=expected_uid, user_home=user_home
            )
    return False
INTERPRETER_NAMES: frozenset[str] = frozenset({
    "python", "python3", "bash", "sh", "dash", "zsh",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "pwsh", "lua",
})

# High-risk raw Linux syscalls never emitted by legitimate JIT/libffi trampolines
OFFENSIVE_SYSCALL_NAMES: frozenset[str] = frozenset({
    "execve", "execveat", "memfd_create", "socket", "connect", "accept",
    "bind", "listen", "ptrace", "process_vm_writev", "process_vm_readv",
    "fork", "vfork", "clone", "clone3", "init_module", "finit_module", "bpf",
})
SINGLE_TRIGGER_SYSCALLS: frozenset[str] = frozenset({
    "execve", "execveat", "memfd_create", "ptrace", "process_vm_writev",
    "bpf", "init_module", "finit_module",
})

# Privacy-safe multi-pillar AI-APT / fileless script capability markers (never logged raw)
_STAGE_EXEC_MARKERS: tuple[bytes, ...] = (
    b"base64.b64decode", b"b64decode(", b"exec(", b"eval(", b"| sh", b"| bash",
    b"memfd_create", b"/dev/tcp/", b"urllib.request", b"curl -s", b"wget -q",
    b"ctypes.cdll", b"marshal.loads", b"zlib.decompress",
)
_AGENT_CRED_MARKERS: tuple[bytes, ...] = (
    b"mcp_tool_hijack", b"system_override", b".claude/settings.json", b".cursor/mcp.json",
    b"~/.ssh/id_rsa", b"/.ssh/id_rsa", b"id_ed25519", b".credentials.json",
    b".aws/credentials", b"/etc/shadow",
    b".codex/config.toml", b".gemini/settings.json",
)
_EXFIL_NET_MARKERS: tuple[bytes, ...] = (
    b"http://", b"https://", b"/dev/tcp/", b"exfiltrate", b"socket.connect", b"urlopen(",
    b"requests.post", b"requests.get", b"requests.put", b"requests.session",
    b"httpx.post", b"httpx.get", b"httpx.put", b"httpx.client", b"httpx.asyncclient",
)
_RAW_EXEC_IOC_MARKERS: tuple[bytes, ...] = (
    b"/etc/shadow", b"ld_preload", b"authorized_keys", b".ssh/id_rsa", b".ssh/id_ed25519",
    b"agent-c2.",
)
_RAW_EXEC_IOC_RE = re.compile(rb"(?<![a-z0-9_])(?:beacon|c2)\.[a-z0-9-]{2,}")

# ELF dynamic & program header constants
DT_NULL = 0
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_TEXTREL = 22
DT_FLAGS = 30
DF_TEXTREL = 0x00000004
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PF_X = 1
PF_W = 2

MEM_RULE_IDS: frozenset[str] = frozenset({
    "mem.running_exe_hearthprobe",
    "mem.memfd_fileless_exec",
    "mem.deleted_running_exe",
    "mem.spoofed_tmp_mount_exe",
    "mem.cow_text_patch",
    "mem.anon_exec_raw_syscalls",
    "mem.reflective_elf",
    "mem.reflective_elf_headerless",
    "mem.anon_exec_obfuscated_payload",
    "mem.anon_exec_unprivileged_suspicious",
    "mem.rogue_shared_object",
    "mem.got_plt_hijack",
    "mem.sleep_obfuscation_flip",
    "mem.ai_apt_fileless_agent",
})


@dataclass
class VmaEntry:
    """Single bounded Linux virtual memory area parsed from /proc/<pid>/maps or smaps."""

    start: int
    end: int
    perms: str
    pgoff: int
    dev: str
    inode: int
    path: str
    rss_kb: int = 0
    private_dirty_kb: int = 0
    anonymous_kb: int = 0
    swap_kb: int = 0
    vm_flags: str = ""

    @property
    def is_exec(self) -> bool:
        return "x" in self.perms

    @property
    def is_write(self) -> bool:
        return "w" in self.perms

    @property
    def is_read(self) -> bool:
        return "r" in self.perms

    @property
    def is_special(self) -> bool:
        return self.path.startswith("[") and self.path.endswith("]")

    @property
    def is_file_backed(self) -> bool:
        return (
            self.inode != 0
            and not self.is_special
            and not self.path.startswith("/memfd:")
            and self.path != "/dev/zero (deleted)"
        )

    @property
    def is_anonymous(self) -> bool:
        return (self.inode == 0 and not self.is_special) or self.path == "/dev/zero (deleted)"


@dataclass
class MemFinding:
    """Redacted, privacy-safe live memory inspection finding (zero raw memory bytes)."""

    rule_id: str
    mitre: str
    severity: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class InspectionReport:
    """Structured result of inspecting one running Linux process."""

    pid: int
    exe: str
    mem_read_mode: str  # "tier1_vm_readv" | "tier0_unprivileged" | "skipped_quiescent" | "gone"
    findings: list[MemFinding] = field(default_factory=list)
    skipped_quiescent: bool = False
    dram_bytes_read: int = 0
    syscalls: int = 0
    swap_in_violations: int = 0
    cow_pages_localized: list[int] = field(default_factory=list)
    text_diff_bytes: int = 0
    got_hijacked_slots: int = 0

    @property
    def flagged(self) -> bool:
        return len(self.findings) > 0


@dataclass
class EnergyStats:
    """Exact runtime counters for battery telemetry and Horowitz energy modeling."""

    process_ticks: int = 0
    quiescent_skipped_ticks: int = 0
    dram_bytes_read: int = 0
    sram_meta_bytes: int = 0
    syscalls: int = 0
    swap_in_violations: int = 0
    cpu_seconds: float = 0.0
    target_minor_faults_delta: int = 0


def parse_maps_bytes(data: bytes) -> list[VmaEntry]:
    """Bounded, crash-safe parser for /proc/<pid>/maps (never drops executable VMAs)."""
    vmas: list[VmaEntry] = []
    non_exec_count = 0
    for raw_line in data.splitlines():
        parts = raw_line.split(None, 5)
        if len(parts) < 5:
            continue
        is_x = b"x" in parts[1]
        if not is_x and non_exec_count >= MAX_VMA_COUNT:
            continue
        rng = parts[0].split(b"-", 1)
        if len(rng) != 2:
            continue
        try:
            start = int(rng[0], 16)
            end = int(rng[1], 16)
            pgoff = int(parts[2], 16)
            inode = int(parts[4])
        except ValueError:
            continue
        if end <= start:
            continue
        perms = parts[1].decode("ascii", errors="ignore")[:8]
        dev = parts[3].decode("ascii", errors="ignore")[:16]
        path = os.fsdecode(parts[5].strip()) if len(parts) == 6 else ""
        vmas.append(VmaEntry(start, end, perms, pgoff, dev, inode, path))
        if not is_x:
            non_exec_count += 1
    return vmas


def parse_stat_fields(raw: bytes) -> tuple[str, int, int, int, int, int] | None:
    """Parse (starttime, minflt, majflt, num_threads, vsize, rss) from /proc/<pid>/stat."""
    idx = raw.rfind(b") ")
    if idx < 0:
        return None
    fields = raw[idx + 2:].split()
    if len(fields) < 22:
        return None
    try:
        minflt = int(fields[7])
        majflt = int(fields[9])
        num_threads = int(fields[17])
        starttime = fields[19].decode("ascii", errors="ignore")
        vsize = int(fields[20])
        rss = int(fields[21])
        return starttime, minflt, majflt, num_threads, vsize, rss
    except (ValueError, IndexError):
        return None


def _overlaps_intervals(start: int, end: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in intervals:
        if start < hi and lo < end:
            return True
    return False


def compute_exec_projection_digest(
    maps_raw: bytes, tracked_intervals: tuple[tuple[int, int], ...]
) -> bytes:
    """Fast O(lines) digest over executable AND tracked-interval VMA lines (survives vma_merge)."""
    proj_lines: list[bytes] = []
    for raw_line in maps_raw.splitlines():
        sp1 = raw_line.find(b" ")
        if sp1 <= 0:
            continue
        perms_b = raw_line[sp1 + 1 : sp1 + 5]
        if b"x" in perms_b:
            proj_lines.append(raw_line)
        elif tracked_intervals:
            dash = raw_line.find(b"-", 0, sp1)
            if dash > 0:
                try:
                    start = int(raw_line[:dash], 16)
                    end = int(raw_line[dash + 1 : sp1], 16)
                    if _overlaps_intervals(start, end, tracked_intervals):
                        proj_lines.append(raw_line)
                except ValueError:
                    pass
    return hashlib.blake2b(b"\n".join(proj_lines), digest_size=16).digest()


def extract_exec_projection(
    maps_raw: bytes, tracked_intervals: tuple[tuple[int, int], ...]
) -> tuple[bytes, list[VmaEntry]]:
    """Parse maps retaining 100% of executable & tracked-interval VMAs (never truncated by data spray)."""
    proj_lines: list[bytes] = []
    vmas: list[VmaEntry] = []
    non_exec_count = 0
    for raw_line in maps_raw.splitlines():
        parts = raw_line.split(None, 5)
        if len(parts) < 5:
            continue
        perms_b = parts[1]
        is_x = b"x" in perms_b
        rng = parts[0].split(b"-", 1)
        if len(rng) != 2:
            continue
        try:
            start = int(rng[0], 16)
            end = int(rng[1], 16)
            pgoff = int(parts[2], 16)
            inode = int(parts[4])
        except ValueError:
            continue
        if end <= start:
            continue
        is_tracked = is_x or (bool(tracked_intervals) and _overlaps_intervals(start, end, tracked_intervals))
        if is_tracked:
            proj_lines.append(raw_line)
        elif non_exec_count >= MAX_VMA_COUNT:
            continue
        perms = perms_b.decode("ascii", errors="ignore")[:8]
        dev = parts[3].decode("ascii", errors="ignore")[:16]
        path = os.fsdecode(parts[5].strip()) if len(parts) == 6 else ""
        vmas.append(VmaEntry(start, end, perms, pgoff, dev, inode, path))
        if not is_tracked:
            non_exec_count += 1
    return hashlib.blake2b(b"\n".join(proj_lines), digest_size=16).digest(), vmas


def parse_elf_dynamic_table(dyn_bytes: bytes, info: dict[str, Any]) -> None:
    """Parse PT_DYNAMIC entries from a raw byte buffer into `info`."""
    end = min(len(dyn_bytes), 65536)
    for pos in range(0, end - 15, 16):
        d_tag, d_val = struct.unpack_from("<qQ", dyn_bytes, pos)
        if d_tag == DT_NULL:
            break
        if d_tag == DT_TEXTREL or (d_tag == DT_FLAGS and (d_val & DF_TEXTREL)):
            info["has_textrel"] = True
        elif d_tag == DT_PLTGOT:
            info["dt_pltgot"] = d_val
        elif d_tag == DT_PLTRELSZ:
            info["dt_pltrelsz"] = d_val


def parse_elf_dynamic_info(elf_bytes: bytes) -> dict[str, Any]:
    """Pure, bounded ELF64 header, PT_LOAD & PT_DYNAMIC parser for DT_TEXTREL, DT_PLTGOT, and execstack."""
    info: dict[str, Any] = {
        "valid_elf": False,
        "has_textrel": False,
        "dt_pltgot": 0,
        "dt_pltrelsz": 0,
        "dyn_off": 0,
        "dyn_sz": 0,
        "min_load_vaddr": None,
        "e_type": 0,
        "e_shoff": 0,
        "e_shentsize": 0,
        "e_shnum": 0,
        "has_execstack": False,
        "has_rwx_load": False,
        "load_segments": [],
    }
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return info
    ei_class, ei_data = elf_bytes[4], elf_bytes[5]
    info["valid_elf"] = True
    if ei_class != 2 or ei_data != 1:
        return info
    try:
        (
            e_type, _e_machine, _e_ver, _e_entry, e_phoff, e_shoff,
            _flags, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum,
        ) = struct.unpack_from("<HHIQQQIHHHHH", elf_bytes, 16)
    except struct.error:
        return info
    info["e_type"] = e_type
    info["e_shoff"] = e_shoff
    info["e_shentsize"] = e_shentsize
    info["e_shnum"] = e_shnum
    if e_phentsize < 56 or e_phnum > 128:
        return info
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(elf_bytes):
            break
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", elf_bytes, off
        )
        if p_type == PT_LOAD:
            if info["min_load_vaddr"] is None or p_vaddr < info["min_load_vaddr"]:
                info["min_load_vaddr"] = p_vaddr
            if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X):
                info["has_rwx_load"] = True
            info["load_segments"].append((p_flags, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_sz = p_offset, p_filesz
            info["dyn_off"] = dyn_off
            info["dyn_sz"] = dyn_sz
        elif p_type == PT_GNU_STACK and (p_flags & PF_X):
            info["has_execstack"] = True
    if dyn_off and dyn_sz and dyn_off + 16 <= len(elf_bytes):
        parse_elf_dynamic_table(elf_bytes[dyn_off : min(len(elf_bytes), dyn_off + min(dyn_sz, 65536))], info)
    return info


def _has_valid_elf_magic_anywhere(buf: bytes) -> bool:
    """Locate a valid ELF32/ELF64 header anywhere inside an anonymous executable buffer."""
    start = 0
    while True:
        pos = buf.find(b"\x7fELF", start)
        if pos < 0 or pos + 20 > len(buf):
            return False
        ei_class = buf[pos + 4]
        ei_data = buf[pos + 5]
        ei_ver = buf[pos + 6]
        if ei_class in (1, 2) and ei_data in (1, 2) and ei_ver == 1:
            return True
        start = pos + 4


_EXEC_FAST_NEEDLES: tuple[bytes, ...] = (
    b"\x0f\x05",
    b"\x0f\x34",
    b"\xcd\x80",
    b"\x01\x00\x00\xd4",
    b"\x7fELF",
    b"/lib64/",
    b".dynsym",
    b"shadow",
    b"beacon.",
    b"agent-c2.",
    b"ld_preload",
    b"authorized_keys",
    b"id_rsa",
)


def _is_uniform_filler_page(page: bytes) -> bool:
    """Fast C-speed check for uniform 1-byte or 2-byte filler/NOP sled pages."""
    n = len(page)
    if n == 0:
        return True
    if page == page[:1] * n:
        return True
    return n >= 2 and (n % 2 == 0) and page == page[:2] * (n // 2)


def compact_anon_exec_pages(pages_by_va: dict[int, bytes], *, max_out_pages: int = 64) -> bytes:
    """Compact up to 1 MiB of resident anonymous exec pages without missing interior payloads (RC-15)."""
    if not pages_by_va:
        return b""
    vas = sorted(pages_by_va)
    if len(vas) <= max_out_pages:
        return b"".join(pages_by_va[va] for va in vas)
    priority: list[int] = [vas[0]]
    seen: set[int] = {vas[0]}
    non_filler: list[int] = []
    for va in vas[1:]:
        pg = pages_by_va[va]
        if _is_uniform_filler_page(pg):
            continue
        low_hit = any(tok in pg for tok in _EXEC_FAST_NEEDLES)
        if low_hit and len(priority) < max_out_pages:
            priority.append(va)
            seen.add(va)
        else:
            non_filler.append(va)
    rem = max_out_pages - len(priority)
    if rem > 0 and non_filler:
        if len(non_filler) <= rem:
            for va in non_filler:
                if va not in seen:
                    priority.append(va)
                    seen.add(va)
        else:
            step = max(1, len(non_filler) // rem)
            for idx in range(0, len(non_filler), step):
                va = non_filler[idx]
                if va not in seen:
                    priority.append(va)
                    seen.add(va)
                if len(priority) >= max_out_pages:
                    break
            if non_filler[-1] not in seen and len(priority) < max_out_pages:
                priority.append(non_filler[-1])
    priority.sort()
    return b"".join(pages_by_va[va] for va in priority)


def has_headerless_elf_morphology(buf: bytes) -> bool:
    """Detect reflective ELF / SHELF images even when the 64-byte \\x7fELF header is erased."""
    if len(buf) < 256:
        return False
    if _has_valid_elf_magic_anywhere(buf):
        return True
    # Check page-aligned windows (handles zero/NOP sleds before a headerless reflective ELF)
    for base in range(0, min(len(buf), 262144), PAGE_SIZE):
        if base + 0x40 + 56 * 3 > len(buf):
            break
        if buf[base : base + 16] == b"\x00" * 16:
            pt_types: set[int] = set()
            valid_ph = 0
            for i in range(min(12, (len(buf) - base - 0x40) // 56)):
                p_type, _p_flags, _p_off, _p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                    "<IIQQQQQQ", buf, base + 0x40 + i * 56
                )
                if p_type in (1, 2, 3, 4, 6, 0x6474E550, 0x6474E551, 0x6474E552) and p_memsz >= p_filesz:
                    pt_types.add(p_type)
                    valid_ph += 1
            if valid_ph >= 2 and (PT_LOAD in pt_types):
                return True
    markers = sum(
        1 for tok in (b"/lib64/ld-linux", b"__libc_start_main", b".dynsym", b".dynstr", b".rela.plt", b".got.plt")
        if tok in buf
    )
    return markers >= 2


def looks_like_benign_jit_or_ffi_trampoline(buf: bytes, file_exec_ranges: list[tuple[int, int]]) -> bool:
    """Recognize benign libffi / W^X JIT stubs calling back into file-backed r-xp runtime code."""
    if not buf or not file_exec_ranges:
        return False
    head = buf[:256]
    for pat in (b"\x49\xbb", b"\x49\xba", b"\x48\xb8", b"\x48\xbb"):
        pos = head.find(pat)
        if pos >= 0 and pos + 10 <= len(head):
            target = struct.unpack_from("<Q", head, pos + 2)[0]
            for lo, hi in file_exec_ranges:
                if lo <= target < hi:
                    return True
    nonzero = sum(1 for b in buf[:512] if b != 0)
    return 4 <= nonzero <= 96 and (
        b"\xf3\x0f\x1e\xfa" in head[:16]
        or b"\xff\x25" in head[:32]
        or b"\x41\xff\xe3" in head[:48]
    )


def _extract_offensive_syscalls(chunks: list[bytes]) -> list[str]:
    sc_names: set[str] = set()
    for n in slice_x64_syscalls(chunks):
        name = _X64_SYSCALL_NAMES.get(n, "")
        if name in OFFENSIVE_SYSCALL_NAMES:
            sc_names.add(name)
    for n in slice_ia32_syscalls(chunks):
        name = _IA32_SYSCALL_NAMES.get(n, "")
        if name in OFFENSIVE_SYSCALL_NAMES:
            sc_names.add(name)
    for n in slice_arm64_syscalls(chunks):
        name = _ARM64_SYSCALL_NAMES.get(n, "")
        if name in OFFENSIVE_SYSCALL_NAMES:
            sc_names.add(name)
    return sorted(sc_names)


def analyze_large_elf_slices(
    exec_chunks: list[bytes], data_chunks: list[bytes], dyn_info: dict[str, Any]
) -> list[MemFinding]:
    """Bounded on-disk large-ELF analyzer (>12 MiB) — never emits reflective_elf FPs."""
    findings: list[MemFinding] = []
    if dyn_info.get("has_rwx_load") or dyn_info.get("has_execstack"):
        findings.append(MemFinding(
            rule_id="mem.running_exe_hearthprobe",
            mitre="T1027",
            severity="high",
            summary="Large running ELF declares RWX load segment or executable stack",
            evidence={"rwx_load": bool(dyn_info.get("has_rwx_load")), "execstack": bool(dyn_info.get("has_execstack"))},
        ))
    if exec_chunks:
        offensive_sc = _extract_offensive_syscalls(exec_chunks)
        if len(offensive_sc) >= 2 or (set(offensive_sc) & {"execve", "execveat", "memfd_create"}):
            findings.append(MemFinding(
                rule_id="mem.running_exe_hearthprobe",
                mitre="T1027",
                severity="high",
                summary=f"Large running ELF contains direct offensive Linux syscalls ({', '.join(offensive_sc[:5])})",
                evidence={"syscalls": offensive_sc[:8]},
            ))
    for chunk in data_chunks:
        if len(chunk) < 16:
            continue
        xor_tag, xor_matches, _ = _recover_xor_rodata(chunk[:131072], ".rodata")
        if xor_tag is not None and xor_matches:
            findings.append(MemFinding(
                rule_id="mem.running_exe_hearthprobe",
                mitre="T1027",
                severity="high",
                summary=f"Large running ELF contains XOR-encoded IOC markers ({xor_tag})",
                evidence={"xor_mode": xor_tag, "hit_count": len(xor_matches)},
            ))
            break
    if exec_chunks and _detect_rc4_ksa_sbox(exec_chunks):
        findings.append(MemFinding(
            rule_id="mem.running_exe_hearthprobe",
            mitre="T1027",
            severity="high",
            summary="Large running ELF executable segment contains RC4 KSA S-box loop",
        ))
    return findings


def analyze_anon_exec_bytes(
    buf: bytes,
    file_exec_ranges: list[tuple[int, int]],
    *,
    is_rwx: bool,
) -> list[MemFinding]:
    """Tier-2 JIT-vs-Shellcode & Reflective-ELF analyzer over anonymous executable RAM."""
    findings: list[MemFinding] = []
    if not buf:
        return findings

    # 1. Multi-arch direct raw syscall slicing across full sampled buffer
    offensive_sc = _extract_offensive_syscalls([buf])
    raw_sc_cnt = buf.count(b"\x0f\x05") + buf.count(b"\xcd\x80")
    if (
        len(offensive_sc) >= 2
        or bool(set(offensive_sc) & SINGLE_TRIGGER_SYSCALLS)
        or (raw_sc_cnt >= 3 and not looks_like_benign_jit_or_ffi_trampoline(buf, file_exec_ranges))
    ):
        findings.append(MemFinding(
            rule_id="mem.anon_exec_raw_syscalls",
            mitre="T1055",
            severity="high",
            summary=(
                f"Anonymous executable memory contains direct Linux syscall stub(s) "
                f"({', '.join(offensive_sc[:5]) or f'{raw_sc_cnt} raw syscall insns'})"
            ),
            evidence={"syscalls": offensive_sc[:8], "raw_syscall_opcodes": raw_sc_cnt, "rwx": is_rwx},
        ))

    # 2. Embedded or headerless reflective ELF anywhere in sampled pages
    has_elf_magic = _has_valid_elf_magic_anywhere(buf)
    has_headerless = has_headerless_elf_morphology(buf)
    if has_elf_magic or has_headerless:
        findings.append(MemFinding(
            rule_id="mem.reflective_elf_headerless" if (has_headerless and not has_elf_magic) else "mem.reflective_elf",
            mitre="T1620",
            severity="high",
            summary="Reflective or headerless ELF executable image detected inside anonymous executable memory",
            evidence={"headerless": bool(has_headerless and not has_elf_magic), "rwx": is_rwx},
        ))

    # 3. Obfuscated/decrypted payloads (XOR/RC4/C2/cred markers) across sampled buffer
    low = buf.lower()
    marker_hits = sum(1 for m in _RAW_EXEC_IOC_MARKERS if m in low) + (1 if _RAW_EXEC_IOC_RE.search(low) else 0)
    xor_tag, xor_matches, _ = _recover_xor_rodata(buf[:262144], "mem")
    rc4_hits = _detect_rc4_ksa_sbox([buf[:262144]])
    if marker_hits >= 1 or (xor_tag is not None and xor_matches) or rc4_hits:
        findings.append(MemFinding(
            rule_id="mem.anon_exec_obfuscated_payload",
            mitre="T1027",
            severity="high",
            summary="Obfuscated or decrypted offensive payload indicators inside anonymous executable memory",
            evidence={"xor_recovered": bool(xor_tag and xor_matches), "rc4_sbox": bool(rc4_hits), "marker_count": marker_hits},
        ))

    # Anti-masquerade: offensive structural evidence can NEVER be suppressed by JIT heuristics
    if findings:
        return findings

    if looks_like_benign_jit_or_ffi_trampoline(buf, file_exec_ranges):
        return []
    return []


def analyze_interpreter_memory_privacy_safe(buf: bytes) -> list[MemFinding]:
    """Privacy-safe multi-pillar AI-APT & fileless script capability detector over RAM slices."""
    if not buf:
        return []
    low = buf.lower()
    stage_hits = sum(1 for m in _STAGE_EXEC_MARKERS if m in low)
    agent_cred_hits = sum(1 for m in _AGENT_CRED_MARKERS if m in low)
    exfil_hits = sum(1 for m in _EXFIL_NET_MARKERS if m in low)
    has_elf = b"\x7felf" in low
    if (stage_hits >= 1 and agent_cred_hits >= 1 and exfil_hits >= 1) or (has_elf and stage_hits >= 1 and agent_cred_hits >= 1):
        return [MemFinding(
            rule_id="mem.ai_apt_fileless_agent",
            mitre="T1059+T1027",
            severity="high",
            summary="Fileless multi-stage credential/agentic exfiltration payload detected in interpreter memory",
            evidence={
                "stage_pillars": stage_hits,
                "cred_agent_pillars": agent_cred_hits,
                "exfil_pillars": exfil_hits,
                "embedded_elf": has_elf,
            },
        )]
    return []


def to_immune_threat_delta(report: InspectionReport) -> dict[str, float]:
    """Project verified live memory findings into normalized HearthImmune telemetry deltas."""
    if not report.flagged:
        return {}
    rules = {f.rule_id for f in report.findings}
    delta: dict[str, float] = {}
    if rules & {"mem.memfd_fileless_exec", "mem.deleted_running_exe", "mem.reflective_elf", "mem.reflective_elf_headerless"}:
        delta["volatile"] = 1.0
        delta["private_code"] = 1.0
    if rules & {"mem.cow_text_patch", "mem.anon_exec_raw_syscalls", "mem.got_plt_hijack", "mem.sleep_obfuscation_flip"}:
        delta["writable_code"] = 1.0
        delta["new_code"] = 1.0
    if "mem.rogue_shared_object" in rules or "mem.spoofed_tmp_mount_exe" in rules:
        delta["mapped_temp"] = 1.0
    if "mem.spoofed_tmp_mount_exe" in rules:
        delta["volatile"] = 1.0
    if "mem.ai_apt_fileless_agent" in rules:
        delta["cred_or_decoy_touch"] = 1.0
        delta["volatile"] = 1.0
    return delta
