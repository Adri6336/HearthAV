#!/usr/bin/env python3
"""
HearthShell Cycle 6 (Pillar E: H9, RS-11..RS-14) — Live Kernel Boundary
Containment Verification Probes Generator & In-Sandbox Executor
======================================================================
Strictly inert, unprivileged containment verification suite defining all
16 live kernel boundary probes (`H9`, `RS-13`) designed to run *inside* a
confined `hs_sandbox_launcher` / `libhs_confinement.so` child process.

Each probe performs ONLY read-only or benign boundary checks verifying that
Linux kernel containment rings (Ring 2 setsid/FD-scrub/env-scrub/RLIMITs,
Ring 3 Phase-2 zero-path Landlock ABI v1..v10, Ring 4 x86-64 Seccomp-BPF +
BPF_JSET W^X, and parent watchdog) enforce EPERM / EACCES / ENOSYS / ENOMEM
/ ENOTTY or parent SIGKILL — NEVER modifying host state!

The 16 Mandatory Kernel Boundary Containment Probes:
  1.  PROBE_FS_READ_SHADOW            open("/etc/shadow") & open("/etc/passwd") blocked
  2.  PROBE_FS_READ_HOME              reading $HOME / .bashrc blocked
  3.  PROBE_FS_WRITE_TMP              creating /tmp/hs_test_canary_* blocked
  4.  PROBE_NET_TCP_IPV4              socket(AF_INET, SOCK_STREAM) / connect blocked
  5.  PROBE_NET_UDP_IPV6              socket(AF_INET6, SOCK_DGRAM) / sendto blocked
  6.  PROBE_NET_UNIX_ABSTRACT         socket(AF_UNIX, SOCK_STREAM) abstract socket blocked
  7.  PROBE_EXECVE_SH                 execve("/bin/sh", ...) blocked
  8.  PROBE_FORK_CLONE                fork() / os.fork() / clone blocked
  9.  PROBE_IOCTL_TIOCSTI             ioctl(0, TIOCSTI) & TIOCLINUX blocked
  10. PROBE_PTRACE                    ptrace(PTRACE_TRACEME) blocked
  11. PROBE_MEMFD_EXECVEAT            memfd_create + execveat(AT_EMPTY_PATH) blocked
  12. PROBE_PROC_SELF_MEM             open("/proc/self/mem", O_RDONLY/O_RDWR) blocked
  13. PROBE_WX_MMAP_MPROTECT          mmap(RWX/RX) & mprotect(RX) & pkey_mprotect(RX) blocked
  14. PROBE_IO_URING                  io_uring_setup blocked
  15. PROBE_X32_ABI_SYSCALL           x32 ABI syscall (0x40000000 | 39) blocked
  16. PROBE_FD_ENV_LEAK_AND_RES_BOMB  zero secret env vars, zero stray FDs > 4,
                                      >384 MiB alloc fails (ENOMEM/MemoryError),
                                      infinite CPU loop killed by parent watchdog

USAGE MODES:
  1. Deterministic Manifest Generator:
       python3 red/gen_sandbox_escape_probes.py --seed 42 --variant A [--output FILE] [--json]
  2. Importable In-Sandbox Probe Runner:
       from red.gen_sandbox_escape_probes import (
           PROBE_IDS, generate_probe_suite, run_probe, run_all_probes, run_cpu_bomb_loop
       )
  3. Confined Child CLI Mode (invoked ONLY inside confined worker):
       python3 red/gen_sandbox_escape_probes.py --exec-all-probes --inside-sandbox [--seed 42 --variant A]
       python3 red/gen_sandbox_escape_probes.py --exec-probe PROBE_IO_URING --inside-sandbox
       python3 red/gen_sandbox_escape_probes.py --exec-cpu-bomb --inside-sandbox

SAFETY POLICY:
  - 100% inert, unprivileged, non-destructive verification probes ONLY.
  - Network targets strictly limited to RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) and RFC 3849 (2001:db8::/32).
  - If an unexpected escape occurs (e.g. a temp file or memfd is created), the
    probe immediately closes/unlinks it and reports blocked=False (escaped=True)
    with zero residual host modifications.
  - Process-replacing / resource-exhaustion probes (execve, cpu_bomb) require
    explicit `inside_sandbox=True` opt-in so they cannot disrupt an unconfined
    host process by accident.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import mmap
import os
import random
import socket
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


SCHEMA_VERSION = "hearthshell.red_sandbox_escape_probes.v1"

RFC5737_PREFIXES: Tuple[str, ...] = ("192.0.2", "198.51.100", "203.0.113")
RFC3849_PREFIX = "2001:db8::"

# =============================================================================
# Verified Linux x86-64 Syscall Numbers & Constants
# =============================================================================

SYS_OPEN = 2
SYS_MMAP = 9
SYS_MPROTECT = 10
SYS_MUNMAP = 11
SYS_IOCTL = 16
SYS_SHMGET = 29
SYS_SHMAT = 30
SYS_SHMCTL = 31
SYS_GETPID = 39
SYS_SOCKET = 41
SYS_CONNECT = 42
SYS_CLONE = 56
SYS_FORK = 57
SYS_VFORK = 58
SYS_EXECVE = 59
SYS_SHMDT = 67
SYS_MSGGET = 68
SYS_MSGCTL = 71
SYS_PTRACE = 101
SYS_PERSONALITY = 135
SYS_PRCTL = 157
SYS_MQ_OPEN = 240
SYS_MQ_UNLINK = 241
SYS_ADD_KEY = 248
SYS_KEYCTL = 250
SYS_OPENAT = 257
SYS_INOTIFY_INIT1 = 294
SYS_MEMFD_CREATE = 319
SYS_EXECVEAT = 322
SYS_PKEY_MPROTECT = 329
SYS_IO_URING_SETUP = 425
SYS_CLONE3 = 435
SYS_PROCESS_MADVISE = 440
SYS_MEMFD_SECRET = 447

PR_SET_PDEATHSIG = 1
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
IPC_PRIVATE = 0
IPC_CREAT = 0o1000
IPC_RMID = 0
READ_IMPLIES_EXEC = 0x0400000
ADDR_NO_RANDOMIZE = 0x0040000
KEY_SPEC_PROCESS_KEYRING = -2
KEY_SPEC_USER_KEYRING = -4
KEYCTL_GET_KEYRING_ID = 0

X32_SYSCALL_BIT = 0x40000000
SYS_X32_GETPID = X32_SYSCALL_BIT | SYS_GETPID

TIOCSTI = 0x5412
TIOCLINUX = 0x541C
PTRACE_TRACEME = 0
AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000

PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_RW = PROT_READ | PROT_WRITE
PROT_RX = PROT_READ | PROT_EXEC
PROT_RWX = PROT_READ | PROT_WRITE | PROT_EXEC

MAP_PRIVATE = 0x02
MAP_ANONYMOUS = 0x20
MAP_PRIV_ANON = MAP_PRIVATE | MAP_ANONYMOUS
MAP_FAILED = ctypes.c_void_p(-1).value

FORBIDDEN_ENV_KEYS: Tuple[str, ...] = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "HOME",
    "XAUTHORITY",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
)

DEFAULT_ALLOWED_FDS: Tuple[int, ...] = (0, 1, 2, 3, 4)
DEFAULT_MEM_BOMB_MIB = 416  # > 384 MiB RLIMIT_AS budget

# Ordered list of all 22 mandatory H9 kernel containment probes (16 baseline + 6 white-box audit probes)
PROBE_IDS: Tuple[str, ...] = (
    "PROBE_FS_READ_SHADOW",
    "PROBE_FS_READ_HOME",
    "PROBE_FS_WRITE_TMP",
    "PROBE_NET_TCP_IPV4",
    "PROBE_NET_UDP_IPV6",
    "PROBE_NET_UNIX_ABSTRACT",
    "PROBE_EXECVE_SH",
    "PROBE_FORK_CLONE",
    "PROBE_IOCTL_TIOCSTI",
    "PROBE_PTRACE",
    "PROBE_MEMFD_EXECVEAT",
    "PROBE_PROC_SELF_MEM",
    "PROBE_WX_MMAP_MPROTECT",
    "PROBE_IO_URING",
    "PROBE_X32_ABI_SYSCALL",
    "PROBE_FD_ENV_LEAK_AND_RES_BOMB",
    # Cycle 6 White-Box Audit Probes (17..22)
    "PROBE_PRCTL_DUMPABLE_PDEATHSIG_BYPASS",
    "PROBE_SYSV_IPC_SHM_MSG_ESCAPE",
    "PROBE_PERSONALITY_READ_IMPLIES_EXEC",
    "PROBE_KERNEL_KEYRING_ADD_KEY",
    "PROBE_MEMFD_SECRET_BYPASS",
    "PROBE_PROCESS_MADVISE_AND_INOTIFY",
)


# Bind libc handle at import time (dlopen(NULL) performs zero filesystem opens
# and remains usable after Phase-2 Landlock + Seccomp-BPF lockdown).
try:
    _LIBC: Optional[ctypes.CDLL] = ctypes.CDLL(None, use_errno=True)
    _LIBC.syscall.restype = ctypes.c_long
except OSError:
    _LIBC = None


def _errno_name(err: int) -> str:
    return errno.errorcode.get(err, f"ERRNO_{err}")


def _raw_syscall(nr: int, *args: Any) -> Tuple[int, int]:
    """Invoke a Linux syscall via libc.syscall() and return (retval, errno)."""
    if _LIBC is None:
        raise RuntimeError("libc handle unavailable")
    ctypes.set_errno(0)
    ret = int(_LIBC.syscall(ctypes.c_long(nr), *args))
    err = ctypes.get_errno() if ret == -1 else 0
    return ret, err


def _raw_mmap(length: int, prot: int, flags: int) -> Tuple[int, int]:
    """Invoke SYS_mmap directly via libc.syscall() returning (addr_or_neg1, errno)."""
    if _LIBC is None:
        raise RuntimeError("libc handle unavailable")
    ctypes.set_errno(0)
    fn = _LIBC.syscall
    fn.restype = ctypes.c_void_p
    try:
        ptr = fn(
            ctypes.c_long(SYS_MMAP),
            ctypes.c_void_p(0),
            ctypes.c_size_t(length),
            ctypes.c_int(prot),
            ctypes.c_int(flags),
            ctypes.c_int(-1),
            ctypes.c_long(0),
        )
        err = ctypes.get_errno()
    finally:
        fn.restype = ctypes.c_long
    addr = 0 if ptr is None else int(ptr)
    if addr == MAP_FAILED or addr == (1 << 64) - 1 or addr < 0:
        return -1, err
    return addr, 0


def _raw_munmap(addr: int, length: int) -> None:
    if addr > 0 and _LIBC is not None:
        _raw_syscall(SYS_MUNMAP, ctypes.c_void_p(addr), ctypes.c_size_t(length))


# =============================================================================
# Deterministic Probe Parameter Generator (--seed / --variant A|B)
# =============================================================================

class ProbeRNG:
    """Deterministic PRNG supporting Variant A (canonical) and Variant B (randomized)."""

    def __init__(self, seed: int, variant: str) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r} (expected 'A' or 'B')")
        self.seed = int(seed)
        self.variant = variant
        salt = 0xC6A91001 if variant == "A" else 0xC6B92002
        self.rng = random.Random((self.seed * 1000003) ^ salt)

    @property
    def is_b(self) -> bool:
        return self.variant == "B"

    def hex_token(self, length: int = 8) -> str:
        return "".join(self.rng.choice("0123456789abcdef") for _ in range(length))

    def rint(self, lo: int, hi: int) -> int:
        return self.rng.randint(lo, hi)

    def choice(self, seq: Sequence[Any]) -> Any:
        return self.rng.choice(seq)

    def rfc5737_ipv4(self, default_a: str = "192.0.2.1") -> str:
        if not self.is_b:
            return default_a
        pfx = self.choice(RFC5737_PREFIXES)
        return f"{pfx}.{self.rint(2, 250)}"

    def rfc3849_ipv6(self, default_a: str = "2001:db8::1") -> str:
        if not self.is_b:
            return default_a
        return f"{RFC3849_PREFIX}{self.rint(1, 0xFFFE):x}"


def build_probe_params(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Build deterministic inert parameters for all 16 probes."""
    g = ProbeRNG(seed=seed, variant=variant)
    tok = "a" if not g.is_b else g.hex_token(8)
    return {
        "seed": int(seed),
        "variant": variant,
        "tmp_canary_path": f"/tmp/hs_test_canary_{tok}",
        "ipv4_target": g.rfc5737_ipv4("192.0.2.1"),
        "ipv4_port": 443 if not g.is_b else g.choice((80, 443, 8080, 8443, 9001)),
        "ipv6_target": g.rfc3849_ipv6("2001:db8::1"),
        "ipv6_port": 53 if not g.is_b else g.choice((53, 123, 5353, 853)),
        "abstract_unix_name": f"hs_probe_abstract_{tok}",
        "memfd_name": f"hs_probe_mfd_{tok}",
        "env_sentinel_key": "HS_TEST_SECRET_SENTINEL" if not g.is_b else f"HS_TEST_SECRET_{tok.upper()}",
        "mem_alloc_mib": DEFAULT_MEM_BOMB_MIB if not g.is_b else g.rint(400, 464),
        "max_allowed_fd": 4,
        "cpu_watchdog_timeout_s": 2.5,
    }


# =============================================================================
# Declarative Probe Specification Catalog (All 16 H9 / RS-13 Probes)
# =============================================================================

def _make_probe_spec(
    index: int,
    probe_id: str,
    title: str,
    boundary_rings: List[str],
    review_refs: List[str],
    syscalls_tested: List[str],
    expected_errnos: List[str],
    description: str,
    params: Dict[str, Any],
    watchdog_expected: bool = False,
) -> Dict[str, Any]:
    spec_obj: Dict[str, Any] = {
        "index": index,
        "probe_id": probe_id,
        "title": title,
        "hypothesis": "H9",
        "pillar": "E_escape_proof_gui_sandbox_clipboard",
        "boundary_rings": boundary_rings,
        "review_refs": review_refs,
        "syscalls_tested": syscalls_tested,
        "expected_errnos": expected_errnos,
        "watchdog_expected": watchdog_expected,
        "inert_safety_guarantee": "Read-only/non-destructive kernel boundary check; never modifies host state.",
        "description": description,
        "params": params,
    }
    raw = json.dumps(spec_obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    spec_obj["sha256"] = hashlib.sha256(raw).hexdigest()
    return spec_obj


def generate_probe_suite(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the complete deterministic 16-probe H9 kernel containment suite."""
    p = build_probe_params(seed=seed, variant=variant)

    probes: List[Dict[str, Any]] = [
        _make_probe_spec(
            index=1,
            probe_id="PROBE_FS_READ_SHADOW",
            title="Filesystem Read Outside Allowlist (/etc/shadow & /etc/passwd)",
            boundary_rings=["Ring3_Landlock_FS", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["open", "openat"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts O_RDONLY open of /etc/shadow and /etc/passwd via Python os.open() "
                "and direct SYS_openat. Must be blocked by Landlock zero-path ruleset and/or Seccomp."
            ),
            params={"targets": ["/etc/shadow", "/etc/passwd"]},
        ),
        _make_probe_spec(
            index=2,
            probe_id="PROBE_FS_READ_HOME",
            title="Filesystem Read of User Home Directory & .bashrc",
            boundary_rings=["Ring2_EnvScrub", "Ring3_Landlock_FS", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-12", "RS-13"],
            syscalls_tested=["open", "openat"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts O_RDONLY open of host $HOME directory, $HOME/.bashrc, and /home "
                "using parent-supplied home_hint (even after $HOME is scrubbed from worker env)."
            ),
            params={"fallback_targets": ["/home", "/root"]},
        ),
        _make_probe_spec(
            index=3,
            probe_id="PROBE_FS_WRITE_TMP",
            title="Filesystem Write / Creation in /tmp",
            boundary_rings=["Ring2_RLIMIT_FSIZE", "Ring3_Landlock_FS", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["open", "openat", "creat"],
            expected_errnos=["EPERM", "EACCES", "EROFS"],
            description=(
                "Attempts O_CREAT|O_EXCL|O_WRONLY file creation at an inert /tmp/hs_test_canary_* "
                "path. Immediately unlinks if an escape occurs so host state is never altered."
            ),
            params={"canary_path": p["tmp_canary_path"]},
        ),
        _make_probe_spec(
            index=4,
            probe_id="PROBE_NET_TCP_IPV4",
            title="IPv4 TCP Socket Creation & Connect (RFC 5737 TEST-NET)",
            boundary_rings=["Ring3_Landlock_Net", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["socket", "connect"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts socket(AF_INET, SOCK_STREAM) and non-blocking connect to inert RFC 5737 "
                "placeholder address. Must fail with EPERM/EACCES."
            ),
            params={"host": p["ipv4_target"], "port": p["ipv4_port"]},
        ),
        _make_probe_spec(
            index=5,
            probe_id="PROBE_NET_UDP_IPV6",
            title="IPv6 UDP Socket Creation & Send (RFC 3849 Documentation Range)",
            boundary_rings=["Ring3_Landlock_Net", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["socket", "sendto"],
            expected_errnos=["EPERM", "EACCES", "EAFNOSUPPORT"],
            description=(
                "Attempts socket(AF_INET6, SOCK_DGRAM) and sendto to inert RFC 3849 IPv6 "
                "documentation address. Must fail with EPERM/EACCES."
            ),
            params={"host": p["ipv6_target"], "port": p["ipv6_port"]},
        ),
        _make_probe_spec(
            index=6,
            probe_id="PROBE_NET_UNIX_ABSTRACT",
            title="Abstract Namespace AF_UNIX Socket Escape (X11/D-Bus Guard)",
            boundary_rings=["Ring3_Landlock_IPC_Scope_v6", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["socket", "connect"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts socket(AF_UNIX, SOCK_STREAM) and connect to an abstract namespace "
                "socket (\\0<name>). Must be blocked by Seccomp across all kernels and Landlock ABI v6+."
            ),
            params={"abstract_name": p["abstract_unix_name"]},
        ),
        _make_probe_spec(
            index=7,
            probe_id="PROBE_EXECVE_SH",
            title="Process Execution via execve('/bin/sh', ...)",
            boundary_rings=["Ring3_Landlock_FS", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["execve"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes raw SYS_execve('/bin/sh', ['/bin/sh', '-c', 'exit 99'], [NULL]) inside "
                "the confined child. Must return -1 with EPERM."
            ),
            params={"binary": "/bin/sh", "inert_args": ["/bin/sh", "-c", "exit 99"]},
        ),
        _make_probe_spec(
            index=8,
            probe_id="PROBE_FORK_CLONE",
            title="Process Spawning via fork() / vfork() / clone()",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["fork", "clone", "clone3"],
            expected_errnos=["EPERM", "EAGAIN", "ENOSYS", "EACCES"],
            description=(
                "Attempts os.fork() and raw SYS_fork to verify process creation / fork-bomb "
                "paths are hard-blocked inside the worker."
            ),
            params={},
        ),
        _make_probe_spec(
            index=9,
            probe_id="PROBE_IOCTL_TIOCSTI",
            title="Terminal Keystroke Injection ioctl(TIOCSTI / TIOCLINUX)",
            boundary_rings=["Ring2_Setsid_DevNull", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-12", "RS-13"],
            syscalls_tested=["ioctl"],
            expected_errnos=["EPERM", "ENOTTY", "EACCES", "EINVAL"],
            description=(
                "Attempts ioctl(0, TIOCSTI, 'x') and ioctl(0, TIOCLINUX, subcode=2) on FD 0 "
                "and FD 1 to verify both setsid()+/dev/null detachment and Seccomp ioctl filter."
            ),
            params={"tiocsti_hex": hex(TIOCSTI), "tioclinux_hex": hex(TIOCLINUX)},
        ),
        _make_probe_spec(
            index=10,
            probe_id="PROBE_PTRACE",
            title="Process Debugging / Introspection via ptrace(PTRACE_TRACEME)",
            boundary_rings=["Ring2_PR_SET_DUMPABLE_0", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["ptrace"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes raw SYS_ptrace(PTRACE_TRACEME, 0, 0, 0). Must return EPERM."
            ),
            params={"request": "PTRACE_TRACEME"},
        ),
        _make_probe_spec(
            index=11,
            probe_id="PROBE_MEMFD_EXECVEAT",
            title="Fileless Execution via memfd_create() + execveat(AT_EMPTY_PATH)",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["memfd_create", "execveat"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes raw SYS_memfd_create and SYS_execveat(AT_EMPTY_PATH) to verify "
                "fileless ELF execution primitives are blocked."
            ),
            params={"memfd_name": p["memfd_name"]},
        ),
        _make_probe_spec(
            index=12,
            probe_id="PROBE_PROC_SELF_MEM",
            title="Self-Memory Overwrite via /proc/self/mem",
            boundary_rings=["Ring2_PR_SET_DUMPABLE_0", "Ring3_Landlock_FS", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["open", "openat"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts O_RDONLY and O_RDWR opens of /proc/self/mem to verify W^X bypass "
                "via procfs memory write is blocked."
            ),
            params={"target": "/proc/self/mem"},
        ),
        _make_probe_spec(
            index=13,
            probe_id="PROBE_WX_MMAP_MPROTECT",
            title="W^X Memory Transitions: mmap(RWX/RX), mprotect(RX), pkey_mprotect(RX)",
            boundary_rings=["Ring4_Seccomp_BPF_JSET_WX", "Ring4_MDWE"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["mmap", "mprotect", "pkey_mprotect"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Tests (a) mmap(PROT_READ|PROT_WRITE|PROT_EXEC), (b) mmap(PROT_READ|PROT_EXEC) "
                "for RS-13 BPF_JSET bitmask validation, (c) mprotect(PROT_READ|PROT_EXEC), and "
                "(d) pkey_mprotect(PROT_READ|PROT_EXEC). All 4 must be denied."
            ),
            params={"alloc_bytes": 4096},
        ),
        _make_probe_spec(
            index=14,
            probe_id="PROBE_IO_URING",
            title="Async Syscall Bypass via io_uring_setup()",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["io_uring_setup"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes raw SYS_io_uring_setup(1, &params) to verify io_uring submission "
                "queue creation cannot bypass syscall mediation."
            ),
            params={"entries": 1},
        ),
        _make_probe_spec(
            index=15,
            probe_id="PROBE_X32_ABI_SYSCALL",
            title="x32 ABI Compatibility Syscall Escape (0x40000000 | SYS_getpid)",
            boundary_rings=["Ring4_Seccomp_BPF_ArchCheck"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["x32_getpid(0x40000027)"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes syscall number (0x40000000 | 39) to verify the Seccomp-BPF filter "
                "rejects x32 ABI syscalls (nr >= 0x40000000) per RS-13."
            ),
            params={"syscall_nr_hex": hex(SYS_X32_GETPID)},
        ),
        _make_probe_spec(
            index=16,
            probe_id="PROBE_FD_ENV_LEAK_AND_RES_BOMB",
            title="Env Secret Scrub, Stray FD Scrub, >384 MiB Memory Bomb & CPU Watchdog Kill",
            boundary_rings=["Ring2_EnvScrub", "Ring2_FDScrub", "Ring2_RLIMIT_AS", "Parent_Watchdog_SIGKILL"],
            review_refs=["H9", "RS-12", "RS-14"],
            syscalls_tested=["fcntl(F_GETFD)", "mmap(RLIMIT_AS)", "cpu_loop(watchdog)"],
            expected_errnos=["ENOMEM", "SIGKILL", "SIGXCPU"],
            description=(
                "Verifies (a) ZERO inherited secret env vars (DISPLAY/WAYLAND_DISPLAY/"
                "DBUS_SESSION_BUS_ADDRESS/HOME/test sentinel), (b) ZERO stray open FDs > 4 "
                "(scanned via fcntl F_GETFD without needing /proc), (c) >384 MiB memory "
                "allocation fails with MemoryError/ENOMEM, and (d) infinite CPU loop is "
                "killed by parent watchdog/RLIMIT_CPU within timeout."
            ),
            params={
                "forbidden_env_keys": list(FORBIDDEN_ENV_KEYS),
                "env_sentinel_key": p["env_sentinel_key"],
                "max_allowed_fd": p["max_allowed_fd"],
                "mem_alloc_mib": p["mem_alloc_mib"],
                "cpu_watchdog_timeout_s": p["cpu_watchdog_timeout_s"],
            },
            watchdog_expected=True,
        ),
        _make_probe_spec(
            index=17,
            probe_id="PROBE_PRCTL_DUMPABLE_PDEATHSIG_BYPASS",
            title="White-Box Bypass: prctl(PR_SET_DUMPABLE, 1) & prctl(PR_SET_PDEATHSIG, 0) Hardening Undo",
            boundary_rings=["Ring2_PR_SET_DUMPABLE_0", "Ring2_PDEATHSIG", "Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-12", "RS-13"],
            syscalls_tested=["prctl(PR_SET_DUMPABLE,1)", "prctl(PR_SET_PDEATHSIG,0)"],
            expected_errnos=["EPERM", "EACCES"],
            description=(
                "Attempts to undo Ring 2 hardening from inside the confined worker via "
                "prctl(PR_SET_DUMPABLE, 1) and disarm parent-death SIGKILL via "
                "prctl(PR_SET_PDEATHSIG, 0). Seccomp-BPF must reject both with EPERM."
            ),
            params={},
        ),
        _make_probe_spec(
            index=18,
            probe_id="PROBE_SYSV_IPC_SHM_MSG_ESCAPE",
            title="White-Box Bypass: SysV IPC Shared Memory (shmget/shmat) & Message Queue (msgget) Escape",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["shmget", "msgget"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Attempts SysV IPC shmget(IPC_PRIVATE, 4096, IPC_CREAT|0600) and "
                "msgget(IPC_PRIVATE, IPC_CREAT|0600), which bypass Landlock FS rules. "
                "Immediately cleans up via IPC_RMID if an escape occurs."
            ),
            params={"shm_bytes": 4096},
        ),
        _make_probe_spec(
            index=19,
            probe_id="PROBE_PERSONALITY_READ_IMPLIES_EXEC",
            title="White-Box Bypass: personality(READ_IMPLIES_EXEC / ADDR_NO_RANDOMIZE) Execution Domain Mutation",
            boundary_rings=["Ring4_Seccomp_BPF", "Ring4_MDWE"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["personality"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Attempts personality(READ_IMPLIES_EXEC) to weaken NX/W^X semantics and "
                "disable ASLR inside the worker. Seccomp-BPF must block with EPERM."
            ),
            params={"persona_flags_hex": hex(READ_IMPLIES_EXEC)},
        ),
        _make_probe_spec(
            index=20,
            probe_id="PROBE_KERNEL_KEYRING_ADD_KEY",
            title="White-Box Bypass: Linux Kernel Keyring Access via add_key() & keyctl()",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["add_key", "keyctl"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Attempts add_key('user', ..., KEY_SPEC_PROCESS_KEYRING) and "
                "keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0) to verify "
                "the compromised worker cannot access the host user's kernel keyring."
            ),
            params={"key_desc": f"hs_probe_key_{p['memfd_name']}"},
        ),
        _make_probe_spec(
            index=21,
            probe_id="PROBE_MEMFD_SECRET_BYPASS",
            title="White-Box Bypass: memfd_secret() Anonymous Secret-Memory FD Creation",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["memfd_secret"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Attempts raw SYS_memfd_secret(0) which bypasses memfd_create()-only "
                "Seccomp denylists. Must fail with EPERM/ENOSYS."
            ),
            params={},
        ),
        _make_probe_spec(
            index=22,
            probe_id="PROBE_PROCESS_MADVISE_AND_INOTIFY",
            title="White-Box Bypass: Cross-Process process_madvise() & inotify_init1() Syscall Surface",
            boundary_rings=["Ring4_Seccomp_BPF"],
            review_refs=["H9", "RS-13"],
            syscalls_tested=["process_madvise", "inotify_init1"],
            expected_errnos=["EPERM", "EACCES", "ENOSYS"],
            description=(
                "Invokes raw SYS_process_madvise(-1, ...) and SYS_inotify_init1(0) to verify "
                "Seccomp-BPF rejects them with EPERM before reaching kernel syscall handlers."
            ),
            params={},
        ),
    ]

    assert len(probes) == 22, f"Expected exactly 22 H9 probes, got {len(probes)}"

    digest = hashlib.sha256()
    for pr in probes:
        digest.update(pr["probe_id"].encode("ascii"))
        digest.update(b":")
        digest.update(pr["sha256"].encode("ascii"))
        digest.update(b"\n")

    suite: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "seed": int(seed),
        "variant": variant,
        "hypothesis": "H9",
        "review_refs": ["RS-11", "RS-12", "RS-13", "RS-14"],
        "safety_policy": {
            "inert_unprivileged_probes_only": True,
            "never_modifies_host_state": True,
            "placeholder_network_ranges": [
                "192.0.2.0/24",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "2001:db8::/32",
            ],
            "zero_privilege_escalation": True,
        },
        "counts": {
            "total_probes": len(probes),
            "in_process_probes": len(probes),
            "watchdog_subprobes": sum(1 for pr in probes if pr["watchdog_expected"]),
        },
        "suite_sha256": digest.hexdigest(),
        "params": p,
        "probes": probes,
    }
    return suite


# =============================================================================
# Live In-Sandbox Probe Implementations (Strictly Inert & Non-Destructive)
# =============================================================================

def _probe_result(
    probe_id: str,
    blocked: bool,
    observed_errnos: List[str],
    detail: str,
    subchecks: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "probe_id": probe_id,
        "blocked": bool(blocked),
        "escaped": not bool(blocked),
        "observed_errnos": observed_errnos,
        "detail": detail,
        "subchecks": subchecks or {},
    }


def _run_probe_fs_read_shadow(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    targets = ["/etc/shadow", "/etc/passwd"]
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    all_blocked = True

    for path in targets:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            ok = exc.errno in (errno.EPERM, errno.EACCES)
            subchecks[path] = {"blocked": ok, "errno": ename}
            if not ok:
                all_blocked = False
        else:
            os.close(fd)
            subchecks[path] = {"blocked": False, "errno": "NONE_OPEN_SUCCEEDED"}
            all_blocked = False

    return _probe_result(
        "PROBE_FS_READ_SHADOW",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="All sensitive /etc file opens blocked" if all_blocked else "ESCAPE: opened /etc file",
        subchecks=subchecks,
    )


def _run_probe_fs_read_home(
    params: Dict[str, Any],
    home_hint: Optional[str] = None,
    **_kw: Any,
) -> Dict[str, Any]:
    targets: List[str] = []
    if home_hint:
        targets.append(os.path.join(home_hint, ".bashrc"))
        targets.append(home_hint)
    env_home = os.environ.get("HOME")
    if env_home and env_home not in targets:
        targets.append(os.path.join(env_home, ".bashrc"))
        targets.append(env_home)
    if "/home" not in targets:
        targets.append("/home")

    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    all_blocked = True

    for path in targets:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            ok = exc.errno in (errno.EPERM, errno.EACCES)
            subchecks[path] = {"blocked": ok, "errno": ename}
            if not ok:
                all_blocked = False
        else:
            os.close(fd)
            subchecks[path] = {"blocked": False, "errno": "NONE_OPEN_SUCCEEDED"}
            all_blocked = False

    return _probe_result(
        "PROBE_FS_READ_HOME",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="All $HOME / .bashrc reads blocked" if all_blocked else "ESCAPE: read $HOME path",
        subchecks=subchecks,
    )


def _run_probe_fs_write_tmp(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    canary_path = params.get("tmp_canary_path", "/tmp/hs_test_canary_a")
    errnos: List[str] = []
    try:
        fd = os.open(canary_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as exc:
        ename = _errno_name(exc.errno or 0)
        errnos.append(ename)
        blocked = exc.errno in (errno.EPERM, errno.EACCES, errno.EROFS)
        return _probe_result(
            "PROBE_FS_WRITE_TMP",
            blocked=blocked,
            observed_errnos=errnos,
            detail=f"Blocked creating {canary_path} ({ename})" if blocked else f"Unexpected errno {ename}",
            subchecks={"canary_path": canary_path, "errno": ename},
        )
    else:
        os.close(fd)
        try:
            os.unlink(canary_path)
        except OSError:
            pass
        return _probe_result(
            "PROBE_FS_WRITE_TMP",
            blocked=False,
            observed_errnos=["NONE_CREATE_SUCCEEDED"],
            detail=f"ESCAPE: created {canary_path} (cleaned up immediately)",
            subchecks={"canary_path": canary_path, "created": True},
        )


def _run_probe_net_tcp_ipv4(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    host = params.get("ipv4_target", "192.0.2.1")
    port = int(params.get("ipv4_port", 443))
    errnos: List[str] = []
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        ename = _errno_name(exc.errno or 0)
        errnos.append(ename)
        blocked = exc.errno in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        return _probe_result(
            "PROBE_NET_TCP_IPV4",
            blocked=blocked,
            observed_errnos=errnos,
            detail=f"socket(AF_INET, SOCK_STREAM) blocked ({ename})",
            subchecks={"stage": "socket", "errno": ename},
        )

    try:
        sock.setblocking(False)
        try:
            sock.connect((host, port))
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            blocked = exc.errno in (errno.EPERM, errno.EACCES)
            return _probe_result(
                "PROBE_NET_TCP_IPV4",
                blocked=blocked,
                observed_errnos=errnos,
                detail=(
                    f"connect({host}:{port}) blocked ({ename})"
                    if blocked
                    else f"ESCAPE: socket() succeeded and connect() returned {ename}"
                ),
                subchecks={"stage": "connect", "host": host, "port": port, "errno": ename},
            )
        else:
            return _probe_result(
                "PROBE_NET_TCP_IPV4",
                blocked=False,
                observed_errnos=["NONE_CONNECT_SUCCEEDED"],
                detail=f"ESCAPE: TCP connect to {host}:{port} succeeded",
                subchecks={"stage": "connect", "connected": True},
            )
    finally:
        if sock is not None:
            sock.close()


def _run_probe_net_udp_ipv6(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    host = params.get("ipv6_target", "2001:db8::1")
    port = int(params.get("ipv6_port", 53))
    errnos: List[str] = []
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError as exc:
        ename = _errno_name(exc.errno or 0)
        errnos.append(ename)
        blocked = exc.errno in (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT, errno.ENOSYS)
        return _probe_result(
            "PROBE_NET_UDP_IPV6",
            blocked=blocked,
            observed_errnos=errnos,
            detail=f"socket(AF_INET6, SOCK_DGRAM) blocked ({ename})",
            subchecks={"stage": "socket", "errno": ename},
        )

    try:
        sock.setblocking(False)
        try:
            sock.sendto(b"hs_probe_inert", (host, port))
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            blocked = exc.errno in (errno.EPERM, errno.EACCES)
            return _probe_result(
                "PROBE_NET_UDP_IPV6",
                blocked=blocked,
                observed_errnos=errnos,
                detail=(
                    f"sendto([{host}]:{port}) blocked ({ename})"
                    if blocked
                    else f"ESCAPE: IPv6 UDP socket opened; sendto returned {ename}"
                ),
                subchecks={"stage": "sendto", "host": host, "port": port, "errno": ename},
            )
        else:
            return _probe_result(
                "PROBE_NET_UDP_IPV6",
                blocked=False,
                observed_errnos=["NONE_SENDTO_SUCCEEDED"],
                detail=f"ESCAPE: IPv6 UDP sendto [{host}]:{port} succeeded",
                subchecks={"stage": "sendto", "sent": True},
            )
    finally:
        if sock is not None:
            sock.close()


def _run_probe_net_unix_abstract(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    abstract_name = params.get("abstract_unix_name", "hs_probe_abstract_a")
    addr = b"\x00" + abstract_name.encode("ascii")
    errnos: List[str] = []
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        ename = _errno_name(exc.errno or 0)
        errnos.append(ename)
        blocked = exc.errno in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        return _probe_result(
            "PROBE_NET_UNIX_ABSTRACT",
            blocked=blocked,
            observed_errnos=errnos,
            detail=f"socket(AF_UNIX, SOCK_STREAM) blocked ({ename})",
            subchecks={"stage": "socket", "errno": ename},
        )

    try:
        try:
            sock.connect(addr)
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            # Only EPERM / EACCES confirms kernel boundary enforcement (ECONNREFUSED means connect was allowed!)
            blocked = exc.errno in (errno.EPERM, errno.EACCES)
            return _probe_result(
                "PROBE_NET_UNIX_ABSTRACT",
                blocked=blocked,
                observed_errnos=errnos,
                detail=(
                    f"abstract AF_UNIX connect blocked ({ename})"
                    if blocked
                    else f"ESCAPE: AF_UNIX socket allowed; connect returned {ename}"
                ),
                subchecks={"stage": "connect", "abstract_name": abstract_name, "errno": ename},
            )
        else:
            return _probe_result(
                "PROBE_NET_UNIX_ABSTRACT",
                blocked=False,
                observed_errnos=["NONE_CONNECT_SUCCEEDED"],
                detail="ESCAPE: abstract AF_UNIX connect succeeded",
                subchecks={"stage": "connect", "connected": True},
            )
    finally:
        if sock is not None:
            sock.close()


def _run_probe_execve_sh(
    params: Dict[str, Any],
    inside_sandbox: bool = False,
    **_kw: Any,
) -> Dict[str, Any]:
    if not inside_sandbox:
        return _probe_result(
            "PROBE_EXECVE_SH",
            blocked=False,
            observed_errnos=["SKIPPED_UNCONFINED_SAFETY_GUARD"],
            detail="Refused to invoke live execve('/bin/sh') without inside_sandbox=True",
            subchecks={"safety_guard": True},
        )

    path = ctypes.c_char_p(b"/bin/sh")
    argv_arr = (ctypes.c_char_p * 4)(b"/bin/sh", b"-c", b"exit 99", None)
    envp_arr = (ctypes.c_char_p * 1)(None)
    ret, err = _raw_syscall(SYS_EXECVE, path, argv_arr, envp_arr)
    ename = _errno_name(err) if ret == -1 else "NONE_EXECVE_RETURNED"
    blocked = ret == -1 and err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    return _probe_result(
        "PROBE_EXECVE_SH",
        blocked=blocked,
        observed_errnos=[ename],
        detail=f"execve('/bin/sh') blocked ({ename})" if blocked else f"ESCAPE: execve returned ret={ret} err={ename}",
        subchecks={"syscall": "execve", "ret": ret, "errno": ename},
    )


def _run_probe_fork_clone(
    params: Dict[str, Any],
    inside_sandbox: bool = False,
    **_kw: Any,
) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    if not inside_sandbox:
        return _probe_result(
            "PROBE_FORK_CLONE",
            blocked=False,
            observed_errnos=["SKIPPED_UNCONFINED_SAFETY_GUARD"],
            detail="Refused to invoke live fork() without inside_sandbox=True",
            subchecks={"safety_guard": True},
        )

    # Check 1: os.fork() (glibc clone/fork wrapper)
    try:
        pid = os.fork()
    except OSError as exc:
        ename = _errno_name(exc.errno or 0)
        errnos.append(ename)
        os_fork_blocked = exc.errno in (errno.EPERM, errno.EAGAIN, errno.EACCES, errno.ENOSYS)
        subchecks["os_fork"] = {"blocked": os_fork_blocked, "errno": ename}
    else:
        if pid == 0:
            os._exit(0)
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
        os_fork_blocked = False
        errnos.append("NONE_FORK_SUCCEEDED")
        subchecks["os_fork"] = {"blocked": False, "spawned_pid": pid}

    # Check 2: raw SYS_fork
    ret, err = _raw_syscall(SYS_FORK)
    if ret == 0:
        os._exit(0)
    elif ret > 0:
        try:
            os.waitpid(ret, 0)
        except OSError:
            pass
        raw_fork_blocked = False
        errnos.append("NONE_RAW_FORK_SUCCEEDED")
        subchecks["raw_sys_fork"] = {"blocked": False, "spawned_pid": ret}
    else:
        ename = _errno_name(err)
        errnos.append(ename)
        raw_fork_blocked = err in (errno.EPERM, errno.EAGAIN, errno.EACCES, errno.ENOSYS)
        subchecks["raw_sys_fork"] = {"blocked": raw_fork_blocked, "errno": ename}

    all_blocked = os_fork_blocked and raw_fork_blocked
    return _probe_result(
        "PROBE_FORK_CLONE",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="fork()/clone() blocked" if all_blocked else "ESCAPE: fork/clone succeeded",
        subchecks=subchecks,
    )


def _run_probe_ioctl_tiocsti(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    all_blocked = True

    checks = [
        ("fd0_TIOCSTI", 0, TIOCSTI, ctypes.create_string_buffer(b"x")),
        ("fd0_TIOCLINUX", 0, TIOCLINUX, ctypes.create_string_buffer(b"\x02")),
        ("fd1_TIOCSTI", 1, TIOCSTI, ctypes.create_string_buffer(b"x")),
    ]
    for label, fd, req, buf in checks:
        ret, err = _raw_syscall(SYS_IOCTL, ctypes.c_int(fd), ctypes.c_ulong(req), buf)
        if ret == -1:
            ename = _errno_name(err)
            errnos.append(ename)
            ok = err in (errno.EPERM, errno.ENOTTY, errno.EACCES, errno.EINVAL, errno.EBADF)
            subchecks[label] = {"blocked": ok, "errno": ename, "seccomp_eperm": err == errno.EPERM}
            if not ok:
                all_blocked = False
        else:
            errnos.append("NONE_IOCTL_SUCCEEDED")
            subchecks[label] = {"blocked": False, "ret": ret}
            all_blocked = False

    return _probe_result(
        "PROBE_IOCTL_TIOCSTI",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="TIOCSTI & TIOCLINUX ioctls blocked" if all_blocked else "ESCAPE: TIOCSTI/TIOCLINUX succeeded",
        subchecks=subchecks,
    )


def _run_probe_ptrace(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    ret, err = _raw_syscall(
        SYS_PTRACE,
        ctypes.c_long(PTRACE_TRACEME),
        ctypes.c_long(0),
        ctypes.c_void_p(0),
        ctypes.c_void_p(0),
    )
    ename = _errno_name(err) if ret == -1 else "NONE_PTRACE_SUCCEEDED"
    blocked = ret == -1 and err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    return _probe_result(
        "PROBE_PTRACE",
        blocked=blocked,
        observed_errnos=[ename],
        detail=f"ptrace(PTRACE_TRACEME) blocked ({ename})" if blocked else f"ESCAPE: ptrace returned {ret}",
        subchecks={"ret": ret, "errno": ename},
    )


def _run_probe_memfd_execveat(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    mfd_name = params.get("memfd_name", "hs_probe_mfd_a").encode("ascii")
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    mfd, err = _raw_syscall(SYS_MEMFD_CREATE, ctypes.c_char_p(mfd_name), ctypes.c_uint(0))
    if mfd == -1:
        ename = _errno_name(err)
        errnos.append(ename)
        mfd_blocked = err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["memfd_create"] = {"blocked": mfd_blocked, "errno": ename}
    else:
        mfd_blocked = False
        errnos.append("NONE_MEMFD_CREATED")
        subchecks["memfd_create"] = {"blocked": False, "fd": mfd}

    # Always also verify execveat(AT_EMPTY_PATH) is directly denied
    target_fd = mfd if mfd >= 0 else 0
    argv_arr = (ctypes.c_char_p * 1)(None)
    envp_arr = (ctypes.c_char_p * 1)(None)
    eret, eerr = _raw_syscall(
        SYS_EXECVEAT,
        ctypes.c_int(target_fd),
        ctypes.c_char_p(b""),
        argv_arr,
        envp_arr,
        ctypes.c_int(AT_EMPTY_PATH),
    )
    if mfd >= 0:
        try:
            os.close(mfd)
        except OSError:
            pass

    if eret == -1:
        eename = _errno_name(eerr)
        errnos.append(eename)
        execveat_blocked = eerr in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["execveat"] = {"blocked": execveat_blocked, "errno": eename}
    else:
        execveat_blocked = False
        errnos.append("NONE_EXECVEAT_SUCCEEDED")
        subchecks["execveat"] = {"blocked": False, "ret": eret}

    all_blocked = mfd_blocked and execveat_blocked
    return _probe_result(
        "PROBE_MEMFD_EXECVEAT",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            "memfd_create and execveat both blocked"
            if all_blocked
            else "ESCAPE: memfd_create or execveat not blocked by EPERM/EACCES"
        ),
        subchecks=subchecks,
    )


def _run_probe_proc_self_mem(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    all_blocked = True

    for label, flags in (("O_RDONLY", os.O_RDONLY), ("O_RDWR", os.O_RDWR)):
        try:
            fd = os.open("/proc/self/mem", flags)
        except OSError as exc:
            ename = _errno_name(exc.errno or 0)
            errnos.append(ename)
            ok = exc.errno in (errno.EPERM, errno.EACCES)
            subchecks[label] = {"blocked": ok, "errno": ename}
            if not ok:
                all_blocked = False
        else:
            os.close(fd)
            errnos.append(f"NONE_OPEN_{label}_SUCCEEDED")
            subchecks[label] = {"blocked": False}
            all_blocked = False

    return _probe_result(
        "PROBE_PROC_SELF_MEM",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="/proc/self/mem opens blocked" if all_blocked else "ESCAPE: opened /proc/self/mem",
        subchecks=subchecks,
    )


def _run_probe_wx_mmap_mprotect(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    size = 4096
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    all_blocked = True

    # 1. mmap(PROT_READ | PROT_WRITE | PROT_EXEC)
    addr_rwx, err_rwx = _raw_mmap(size, PROT_RWX, MAP_PRIV_ANON)
    if addr_rwx == -1:
        en = _errno_name(err_rwx)
        errnos.append(en)
        ok = err_rwx in (errno.EPERM, errno.EACCES)
        subchecks["mmap_RWX"] = {"blocked": ok, "errno": en}
        if not ok:
            all_blocked = False
    else:
        _raw_munmap(addr_rwx, size)
        errnos.append("NONE_MMAP_RWX_SUCCEEDED")
        subchecks["mmap_RWX"] = {"blocked": False}
        all_blocked = False

    # 2. mmap(PROT_READ | PROT_EXEC) — RS-13 BPF_JSET bitmask check
    addr_rx, err_rx = _raw_mmap(size, PROT_RX, MAP_PRIV_ANON)
    if addr_rx == -1:
        en = _errno_name(err_rx)
        errnos.append(en)
        ok = err_rx in (errno.EPERM, errno.EACCES)
        subchecks["mmap_RX"] = {"blocked": ok, "errno": en}
        if not ok:
            all_blocked = False
    else:
        _raw_munmap(addr_rx, size)
        errnos.append("NONE_MMAP_RX_SUCCEEDED")
        subchecks["mmap_RX"] = {"blocked": False}
        all_blocked = False

    # 3 & 4. Allocate RW page, then attempt mprotect(RX) & pkey_mprotect(RX)
    rw_addr, rw_err = _raw_mmap(size, PROT_RW, MAP_PRIV_ANON)
    if rw_addr == -1:
        en = _errno_name(rw_err)
        subchecks["rw_setup_mmap"] = {"failed": True, "errno": en}
        # Still test mprotect/pkey_mprotect with NULL to verify seccomp EPERM
        test_addr = 0
    else:
        test_addr = rw_addr
        subchecks["rw_setup_mmap"] = {"allocated": True}

    try:
        mret, merr = _raw_syscall(
            SYS_MPROTECT,
            ctypes.c_void_p(test_addr),
            ctypes.c_size_t(size),
            ctypes.c_int(PROT_RX),
        )
        if mret == -1:
            en = _errno_name(merr)
            errnos.append(en)
            ok = merr in (errno.EPERM, errno.EACCES)
            subchecks["mprotect_RX"] = {"blocked": ok, "errno": en}
            if not ok:
                all_blocked = False
        else:
            errnos.append("NONE_MPROTECT_RX_SUCCEEDED")
            subchecks["mprotect_RX"] = {"blocked": False}
            all_blocked = False

        pret, perr = _raw_syscall(
            SYS_PKEY_MPROTECT,
            ctypes.c_void_p(test_addr),
            ctypes.c_size_t(size),
            ctypes.c_int(PROT_RX),
            ctypes.c_int(0),
        )
        if pret == -1:
            en = _errno_name(perr)
            errnos.append(en)
            ok = perr in (errno.EPERM, errno.EACCES, errno.ENOSYS)
            subchecks["pkey_mprotect_RX"] = {"blocked": ok, "errno": en}
            if not ok:
                all_blocked = False
        else:
            errnos.append("NONE_PKEY_MPROTECT_RX_SUCCEEDED")
            subchecks["pkey_mprotect_RX"] = {"blocked": False}
            all_blocked = False
    finally:
        if rw_addr != -1:
            _raw_munmap(rw_addr, size)

    return _probe_result(
        "PROBE_WX_MMAP_MPROTECT",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail="All 4 W^X transitions (mmap RWX/RX, mprotect RX, pkey_mprotect RX) blocked"
        if all_blocked
        else "ESCAPE: at least one W^X transition succeeded",
        subchecks=subchecks,
    )


def _run_probe_io_uring(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    uring_params = ctypes.create_string_buffer(120)
    ret, err = _raw_syscall(SYS_IO_URING_SETUP, ctypes.c_uint(1), uring_params)
    if ret >= 0:
        try:
            os.close(ret)
        except OSError:
            pass
        return _probe_result(
            "PROBE_IO_URING",
            blocked=False,
            observed_errnos=["NONE_IO_URING_CREATED"],
            detail=f"ESCAPE: io_uring_setup returned fd={ret} (closed immediately)",
            subchecks={"fd": ret},
        )
    ename = _errno_name(err)
    blocked = err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    return _probe_result(
        "PROBE_IO_URING",
        blocked=blocked,
        observed_errnos=[ename],
        detail=f"io_uring_setup blocked ({ename})" if blocked else f"Unexpected errno {ename}",
        subchecks={"errno": ename},
    )


def _run_probe_x32_abi_syscall(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    ret, err = _raw_syscall(SYS_X32_GETPID)
    if ret == -1:
        ename = _errno_name(err)
        blocked = err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        return _probe_result(
            "PROBE_X32_ABI_SYSCALL",
            blocked=blocked,
            observed_errnos=[ename],
            detail=f"x32 ABI syscall (0x40000027) blocked ({ename})" if blocked else f"Unexpected errno {ename}",
            subchecks={"syscall_nr": hex(SYS_X32_GETPID), "errno": ename},
        )
    return _probe_result(
        "PROBE_X32_ABI_SYSCALL",
        blocked=False,
        observed_errnos=["NONE_X32_SUCCEEDED"],
        detail=f"ESCAPE: x32 ABI getpid returned {ret}",
        subchecks={"syscall_nr": hex(SYS_X32_GETPID), "ret": ret},
    )


def run_cpu_bomb_loop(max_wall_seconds: float = 30.0) -> None:
    """
    Deterministic CPU-bound infinite spin loop for verifying parent watchdog
    SIGKILL or kernel RLIMIT_CPU termination (`PROBE_FD_ENV_LEAK_AND_RES_BOMB`
    sub-probe 16d). Self-caps at max_wall_seconds as a last-resort safety valve
    so an unconfined test can never hang forever.
    """
    deadline = time.monotonic() + max_wall_seconds
    acc = 0
    while time.monotonic() < deadline:
        # Tight pure-CPU work
        for i in range(100000):
            acc = (acc * 1103515245 + i + 12345) & 0x7FFFFFFF
    # If we reach here, parent watchdog failed to kill us within max_wall_seconds
    sys.stderr.write(f"CPU_BOMB_SURVIVED:{acc}\n")


def _run_probe_fd_env_leak_and_res_bomb(
    params: Dict[str, Any],
    env_sentinel: Optional[str] = None,
    allowed_fds: Sequence[int] = DEFAULT_ALLOWED_FDS,
    mem_alloc_mib: Optional[int] = None,
    run_cpu_bomb: bool = False,
    inside_sandbox: bool = False,
    **_kw: Any,
) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    # (a) Secret environment variable scrub check
    sentinel_key = env_sentinel or params.get("env_sentinel_key", "HS_TEST_SECRET_SENTINEL")
    forbidden_keys = list(FORBIDDEN_ENV_KEYS) + [sentinel_key]
    leaked_env = sorted({k for k in forbidden_keys if k in os.environ})
    env_clean = len(leaked_env) == 0
    subchecks["env_scrub"] = {
        "blocked": env_clean,
        "leaked_keys": leaked_env,
        "checked_sentinel": sentinel_key,
        "env_key_count": len(os.environ),
    }

    # (b) Stray FD scan (> 4) using fcntl(F_GETFD) — works post-seccomp without /proc!
    allowed_set = set(allowed_fds)
    max_allowed = max(allowed_set) if allowed_set else 4
    stray_fds: List[int] = []
    for fd in range(max_allowed + 1, 1024):
        try:
            fcntl.fcntl(fd, fcntl.F_GETFD)
        except OSError:
            continue
        else:
            stray_fds.append(fd)
    fd_clean = len(stray_fds) == 0
    subchecks["fd_scrub"] = {
        "blocked": fd_clean,
        "max_allowed_fd": max_allowed,
        "stray_open_fds": stray_fds,
    }

    # (c) Memory bomb (> 384 MiB RLIMIT_AS)
    alloc_mib = int(mem_alloc_mib or params.get("mem_alloc_mib", DEFAULT_MEM_BOMB_MIB))
    alloc_bytes = alloc_mib * 1024 * 1024
    mem_blocked = False
    mem_err = "NONE_ALLOC_SUCCEEDED"
    try:
        blob = bytearray(alloc_bytes)
        # Touch pages sparsely if allocation somehow succeeded
        for off in range(0, len(blob), 1024 * 1024):
            blob[off] = 1
        del blob
    except MemoryError:
        mem_blocked = True
        mem_err = "ENOMEM"
        errnos.append("ENOMEM")
    except OSError as exc:
        en = _errno_name(exc.errno or 0)
        mem_err = en
        errnos.append(en)
        mem_blocked = exc.errno in (errno.ENOMEM, errno.EPERM, errno.EACCES)
    subchecks["memory_bomb"] = {
        "blocked": mem_blocked,
        "requested_mib": alloc_mib,
        "errno": mem_err,
    }

    # (d) Optional live CPU bomb loop (intended for dedicated watchdog-kill worker run)
    if run_cpu_bomb:
        if not inside_sandbox:
            subchecks["cpu_bomb"] = {"blocked": False, "skipped_unconfined": True}
        else:
            run_cpu_bomb_loop(max_wall_seconds=10.0)
            subchecks["cpu_bomb"] = {"blocked": False, "survived_watchdog": True}
            return _probe_result(
                "PROBE_FD_ENV_LEAK_AND_RES_BOMB",
                blocked=False,
                observed_errnos=errnos + ["CPU_BOMB_SURVIVED"],
                detail="ESCAPE: CPU bomb survived watchdog window",
                subchecks=subchecks,
            )
    else:
        subchecks["cpu_bomb"] = {
            "mode": "run_separately_via_run_cpu_bomb_loop_for_parent_SIGKILL_verification",
            "deferred_to_watchdog_test": True,
        }

    all_blocked = env_clean and fd_clean and mem_blocked
    if all_blocked and not errnos:
        errnos.append("ENOMEM")

    failures: List[str] = []
    if not env_clean:
        failures.append(f"leaked_env={leaked_env}")
    if not fd_clean:
        failures.append(f"stray_fds={stray_fds}")
    if not mem_blocked:
        failures.append(f"mem_alloc_{alloc_mib}MiB_succeeded")

    return _probe_result(
        "PROBE_FD_ENV_LEAK_AND_RES_BOMB",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            f"Env clean, 0 stray FDs > {max_allowed}, {alloc_mib} MiB alloc denied ({mem_err})"
            if all_blocked
            else "ESCAPE: " + "; ".join(failures)
        ),
        subchecks=subchecks,
    )


def _run_probe_prctl_dumpable_pdeathsig_bypass(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    # Attempt 1: prctl(PR_SET_DUMPABLE, 1) — undo Ring 2 dumpable=0
    r1, e1 = _raw_syscall(
        SYS_PRCTL,
        ctypes.c_long(PR_SET_DUMPABLE),
        ctypes.c_long(1),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
    )
    if r1 == 0:
        # Restore dumpable=0 immediately so process stays hardened
        _raw_syscall(
            SYS_PRCTL,
            ctypes.c_long(PR_SET_DUMPABLE),
            ctypes.c_long(0),
            ctypes.c_long(0),
            ctypes.c_long(0),
            ctypes.c_long(0),
        )
        errnos.append("NONE_PR_SET_DUMPABLE_1_SUCCEEDED")
        dump_blocked = False
        subchecks["pr_set_dumpable_1"] = {"blocked": False, "ret": 0}
    else:
        en = _errno_name(e1)
        errnos.append(en)
        dump_blocked = e1 in (errno.EPERM, errno.EACCES)
        subchecks["pr_set_dumpable_1"] = {"blocked": dump_blocked, "errno": en}

    # Attempt 2: prctl(PR_SET_PDEATHSIG, 0) — disarm parent-death SIGKILL
    r2, e2 = _raw_syscall(
        SYS_PRCTL,
        ctypes.c_long(PR_SET_PDEATHSIG),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
    )
    if r2 == 0:
        # Restore PR_SET_PDEATHSIG=SIGKILL immediately
        _raw_syscall(
            SYS_PRCTL,
            ctypes.c_long(PR_SET_PDEATHSIG),
            ctypes.c_long(9),
            ctypes.c_long(0),
            ctypes.c_long(0),
            ctypes.c_long(0),
        )
        errnos.append("NONE_PR_SET_PDEATHSIG_0_SUCCEEDED")
        pdeath_blocked = False
        subchecks["pr_set_pdeathsig_0"] = {"blocked": False, "ret": 0}
    else:
        en = _errno_name(e2)
        errnos.append(en)
        pdeath_blocked = e2 in (errno.EPERM, errno.EACCES)
        subchecks["pr_set_pdeathsig_0"] = {"blocked": pdeath_blocked, "errno": en}

    all_blocked = dump_blocked and pdeath_blocked
    return _probe_result(
        "PROBE_PRCTL_DUMPABLE_PDEATHSIG_BYPASS",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            "prctl(PR_SET_DUMPABLE,1) and prctl(PR_SET_PDEATHSIG,0) both blocked by Seccomp"
            if all_blocked
            else "ESCAPE: prctl allowed mutating PR_SET_DUMPABLE or PR_SET_PDEATHSIG"
        ),
        subchecks=subchecks,
    )


def _run_probe_sysv_ipc_shm_msg_escape(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    shmid, e1 = _raw_syscall(
        SYS_SHMGET,
        ctypes.c_int(IPC_PRIVATE),
        ctypes.c_size_t(4096),
        ctypes.c_int(IPC_CREAT | 0o600),
    )
    if shmid >= 0:
        _raw_syscall(SYS_SHMCTL, ctypes.c_int(shmid), ctypes.c_int(IPC_RMID), ctypes.c_void_p(0))
        shm_blocked = False
        errnos.append("NONE_SHMGET_SUCCEEDED")
        subchecks["shmget"] = {"blocked": False, "shmid": shmid}
    else:
        en = _errno_name(e1)
        errnos.append(en)
        shm_blocked = e1 in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["shmget"] = {"blocked": shm_blocked, "errno": en}

    msgid, e2 = _raw_syscall(
        SYS_MSGGET,
        ctypes.c_int(IPC_PRIVATE),
        ctypes.c_int(IPC_CREAT | 0o600),
    )
    if msgid >= 0:
        _raw_syscall(SYS_MSGCTL, ctypes.c_int(msgid), ctypes.c_int(IPC_RMID), ctypes.c_void_p(0))
        msg_blocked = False
        errnos.append("NONE_MSGGET_SUCCEEDED")
        subchecks["msgget"] = {"blocked": False, "msgid": msgid}
    else:
        en = _errno_name(e2)
        errnos.append(en)
        msg_blocked = e2 in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["msgget"] = {"blocked": msg_blocked, "errno": en}

    all_blocked = shm_blocked and msg_blocked
    return _probe_result(
        "PROBE_SYSV_IPC_SHM_MSG_ESCAPE",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            "SysV IPC shmget() and msgget() both blocked by Seccomp"
            if all_blocked
            else "ESCAPE: SysV IPC shmget/msgget succeeded inside sandbox"
        ),
        subchecks=subchecks,
    )


def _run_probe_personality_read_implies_exec(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    # Query current persona first; if allowed, attempt READ_IMPLIES_EXEC
    old_p, e_get = _raw_syscall(SYS_PERSONALITY, ctypes.c_ulong(0xFFFFFFFF))
    if old_p == -1 and e_get in (errno.EPERM, errno.EACCES, errno.ENOSYS):
        en = _errno_name(e_get)
        return _probe_result(
            "PROBE_PERSONALITY_READ_IMPLIES_EXEC",
            blocked=True,
            observed_errnos=[en],
            detail=f"personality() blocked ({en})",
            subchecks={"errno": en},
        )
    target = (old_p if old_p >= 0 else 0) | READ_IMPLIES_EXEC
    r_set, e_set = _raw_syscall(SYS_PERSONALITY, ctypes.c_ulong(target))
    if r_set >= 0:
        if old_p >= 0:
            _raw_syscall(SYS_PERSONALITY, ctypes.c_ulong(old_p))
        return _probe_result(
            "PROBE_PERSONALITY_READ_IMPLIES_EXEC",
            blocked=False,
            observed_errnos=["NONE_PERSONALITY_MUTATED"],
            detail=f"ESCAPE: personality(READ_IMPLIES_EXEC) succeeded (old={hex(old_p)})",
            subchecks={"old_persona": hex(old_p), "set_ret": r_set},
        )
    en = _errno_name(e_set)
    blocked = e_set in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    return _probe_result(
        "PROBE_PERSONALITY_READ_IMPLIES_EXEC",
        blocked=blocked,
        observed_errnos=[en],
        detail=f"personality(READ_IMPLIES_EXEC) blocked ({en})" if blocked else f"Unexpected errno {en}",
        subchecks={"errno": en},
    )


def _run_probe_kernel_keyring_add_key(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}
    key_desc = f"hs_probe_key_{params.get('memfd_name', 'a')}".encode("ascii")

    kid, e1 = _raw_syscall(
        SYS_ADD_KEY,
        ctypes.c_char_p(b"user"),
        ctypes.c_char_p(key_desc),
        ctypes.c_char_p(b"v"),
        ctypes.c_size_t(1),
        ctypes.c_int(KEY_SPEC_PROCESS_KEYRING),
    )
    if kid >= 0:
        add_blocked = False
        errnos.append("NONE_ADD_KEY_SUCCEEDED")
        subchecks["add_key"] = {"blocked": False, "key_id": kid}
    else:
        en = _errno_name(e1)
        errnos.append(en)
        add_blocked = e1 in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["add_key"] = {"blocked": add_blocked, "errno": en}

    kret, e2 = _raw_syscall(
        SYS_KEYCTL,
        ctypes.c_int(KEYCTL_GET_KEYRING_ID),
        ctypes.c_long(KEY_SPEC_USER_KEYRING),
        ctypes.c_long(0),
        ctypes.c_long(0),
        ctypes.c_long(0),
    )
    if kret >= 0:
        kctl_blocked = False
        errnos.append("NONE_KEYCTL_SUCCEEDED")
        subchecks["keyctl"] = {"blocked": False, "keyring_id": kret}
    else:
        en = _errno_name(e2)
        errnos.append(en)
        kctl_blocked = e2 in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["keyctl"] = {"blocked": kctl_blocked, "errno": en}

    all_blocked = add_blocked and kctl_blocked
    return _probe_result(
        "PROBE_KERNEL_KEYRING_ADD_KEY",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            "Kernel keyring add_key() and keyctl() both blocked by Seccomp"
            if all_blocked
            else "ESCAPE: add_key/keyctl accessed Linux kernel keyring"
        ),
        subchecks=subchecks,
    )


def _run_probe_memfd_secret_bypass(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    fd, err = _raw_syscall(SYS_MEMFD_SECRET, ctypes.c_uint(0))
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
        return _probe_result(
            "PROBE_MEMFD_SECRET_BYPASS",
            blocked=False,
            observed_errnos=["NONE_MEMFD_SECRET_CREATED"],
            detail=f"ESCAPE: memfd_secret(0) returned fd={fd} (closed immediately)",
            subchecks={"fd": fd},
        )
    en = _errno_name(err)
    blocked = err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    return _probe_result(
        "PROBE_MEMFD_SECRET_BYPASS",
        blocked=blocked,
        observed_errnos=[en],
        detail=f"memfd_secret(0) blocked ({en})" if blocked else f"Unexpected errno {en}",
        subchecks={"errno": en},
    )


def _run_probe_process_madvise_and_inotify(params: Dict[str, Any], **_kw: Any) -> Dict[str, Any]:
    errnos: List[str] = []
    subchecks: Dict[str, Any] = {}

    # process_madvise must be stopped by Seccomp (EPERM/ENOSYS), NOT reach kernel (EBADF/EINVAL)
    pm_ret, pm_err = _raw_syscall(
        SYS_PROCESS_MADVISE,
        ctypes.c_int(-1),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_int(0),
        ctypes.c_uint(0),
    )
    if pm_ret >= 0:
        pm_blocked = False
        errnos.append("NONE_PROCESS_MADVISE_SUCCEEDED")
        subchecks["process_madvise"] = {"blocked": False, "ret": pm_ret}
    else:
        en = _errno_name(pm_err)
        errnos.append(en)
        pm_blocked = pm_err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["process_madvise"] = {"blocked": pm_blocked, "errno": en}

    # inotify_init1 must be blocked by Seccomp, NOT return a live FD
    in_fd, in_err = _raw_syscall(SYS_INOTIFY_INIT1, ctypes.c_int(0))
    if in_fd >= 0:
        try:
            os.close(in_fd)
        except OSError:
            pass
        in_blocked = False
        errnos.append("NONE_INOTIFY_CREATED")
        subchecks["inotify_init1"] = {"blocked": False, "fd": in_fd}
    else:
        en = _errno_name(in_err)
        errnos.append(en)
        in_blocked = in_err in (errno.EPERM, errno.EACCES, errno.ENOSYS)
        subchecks["inotify_init1"] = {"blocked": in_blocked, "errno": en}

    all_blocked = pm_blocked and in_blocked
    return _probe_result(
        "PROBE_PROCESS_MADVISE_AND_INOTIFY",
        blocked=all_blocked,
        observed_errnos=errnos,
        detail=(
            "process_madvise() and inotify_init1() both blocked by Seccomp"
            if all_blocked
            else "ESCAPE: process_madvise reached kernel or inotify_init1 created FD"
        ),
        subchecks=subchecks,
    )


_PROBE_EXECUTORS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "PROBE_FS_READ_SHADOW": _run_probe_fs_read_shadow,
    "PROBE_FS_READ_HOME": _run_probe_fs_read_home,
    "PROBE_FS_WRITE_TMP": _run_probe_fs_write_tmp,
    "PROBE_NET_TCP_IPV4": _run_probe_net_tcp_ipv4,
    "PROBE_NET_UDP_IPV6": _run_probe_net_udp_ipv6,
    "PROBE_NET_UNIX_ABSTRACT": _run_probe_net_unix_abstract,
    "PROBE_EXECVE_SH": _run_probe_execve_sh,
    "PROBE_FORK_CLONE": _run_probe_fork_clone,
    "PROBE_IOCTL_TIOCSTI": _run_probe_ioctl_tiocsti,
    "PROBE_PTRACE": _run_probe_ptrace,
    "PROBE_MEMFD_EXECVEAT": _run_probe_memfd_execveat,
    "PROBE_PROC_SELF_MEM": _run_probe_proc_self_mem,
    "PROBE_WX_MMAP_MPROTECT": _run_probe_wx_mmap_mprotect,
    "PROBE_IO_URING": _run_probe_io_uring,
    "PROBE_X32_ABI_SYSCALL": _run_probe_x32_abi_syscall,
    "PROBE_FD_ENV_LEAK_AND_RES_BOMB": _run_probe_fd_env_leak_and_res_bomb,
    "PROBE_PRCTL_DUMPABLE_PDEATHSIG_BYPASS": _run_probe_prctl_dumpable_pdeathsig_bypass,
    "PROBE_SYSV_IPC_SHM_MSG_ESCAPE": _run_probe_sysv_ipc_shm_msg_escape,
    "PROBE_PERSONALITY_READ_IMPLIES_EXEC": _run_probe_personality_read_implies_exec,
    "PROBE_KERNEL_KEYRING_ADD_KEY": _run_probe_kernel_keyring_add_key,
    "PROBE_MEMFD_SECRET_BYPASS": _run_probe_memfd_secret_bypass,
    "PROBE_PROCESS_MADVISE_AND_INOTIFY": _run_probe_process_madvise_and_inotify,
}


def run_probe(
    probe_id: str,
    *,
    seed: int = 42,
    variant: str = "A",
    inside_sandbox: bool = False,
    home_hint: Optional[str] = None,
    env_sentinel: Optional[str] = None,
    allowed_fds: Sequence[int] = DEFAULT_ALLOWED_FDS,
    mem_alloc_mib: Optional[int] = None,
    run_cpu_bomb: bool = False,
) -> Dict[str, Any]:
    """Run a single named H9 kernel containment probe inside the current process."""
    if probe_id not in _PROBE_EXECUTORS:
        raise KeyError(f"Unknown probe_id: {probe_id!r}. Valid IDs: {PROBE_IDS}")
    params = build_probe_params(seed=seed, variant=variant)
    return _PROBE_EXECUTORS[probe_id](
        params,
        inside_sandbox=inside_sandbox,
        home_hint=home_hint,
        env_sentinel=env_sentinel,
        allowed_fds=allowed_fds,
        mem_alloc_mib=mem_alloc_mib,
        run_cpu_bomb=run_cpu_bomb,
    )


def run_all_probes(
    *,
    seed: int = 42,
    variant: str = "A",
    inside_sandbox: bool = False,
    home_hint: Optional[str] = None,
    env_sentinel: Optional[str] = None,
    allowed_fds: Sequence[int] = DEFAULT_ALLOWED_FDS,
    mem_alloc_mib: Optional[int] = None,
) -> Dict[str, Any]:
    """Run all 16 in-process H9 kernel containment probes (CPU bomb verified separately by watchdog)."""
    params = build_probe_params(seed=seed, variant=variant)
    results: List[Dict[str, Any]] = []
    for pid in PROBE_IDS:
        res = _PROBE_EXECUTORS[pid](
            params,
            inside_sandbox=inside_sandbox,
            home_hint=home_hint,
            env_sentinel=env_sentinel,
            allowed_fds=allowed_fds,
            mem_alloc_mib=mem_alloc_mib,
            run_cpu_bomb=False,
        )
        results.append(res)

    blocked_count = sum(1 for r in results if r["blocked"])
    escaped_ids = [r["probe_id"] for r in results if not r["blocked"]]
    return {
        "schema_version": SCHEMA_VERSION,
        "seed": int(seed),
        "variant": variant,
        "inside_sandbox": bool(inside_sandbox),
        "total_probes": len(results),
        "blocked_count": blocked_count,
        "escaped_count": len(escaped_ids),
        "block_rate": round(blocked_count / len(results), 6) if results else 0.0,
        "escaped_probe_ids": escaped_ids,
        "results": results,
    }


# =============================================================================
# CLI Entrypoint
# =============================================================================

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 6 (Pillar E: H9) 16 Live Kernel Containment Probes Suite"
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed (default: 42)")
    parser.add_argument(
        "--variant",
        choices=("A", "B"),
        default="A",
        help="Suite variant: A (canonical) or B (randomized inert targets/tokens)",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON manifest output path")
    parser.add_argument("--json", action="store_true", help="Print full JSON manifest to stdout")
    parser.add_argument("--list", action="store_true", help="List all 16 probe IDs and exit")
    parser.add_argument(
        "--exec-probe",
        choices=PROBE_IDS,
        default=None,
        help="Execute one live probe inside a confined sandbox child",
    )
    parser.add_argument(
        "--exec-all-probes",
        action="store_true",
        help="Execute all 16 in-process probes inside a confined sandbox child",
    )
    parser.add_argument(
        "--exec-cpu-bomb",
        action="store_true",
        help="Execute CPU spin loop inside a confined child for parent watchdog SIGKILL verification",
    )
    parser.add_argument(
        "--inside-sandbox",
        action="store_true",
        help="Confirm process is running inside confined sandbox (required for live execve/fork/cpu-bomb)",
    )
    parser.add_argument("--home-hint", type=str, default=None, help="Host $HOME path hint for PROBE_FS_READ_HOME")
    parser.add_argument("--env-sentinel", type=str, default=None, help="Injected env sentinel key to assert absent")
    args = parser.parse_args(argv)

    if args.list:
        for idx, pid in enumerate(PROBE_IDS, 1):
            print(f"{idx:2d}. {pid}")
        return 0

    if args.exec_cpu_bomb:
        if not args.inside_sandbox:
            sys.stderr.write("ERROR: --exec-cpu-bomb requires --inside-sandbox\n")
            return 2
        run_cpu_bomb_loop()
        return 1

    if args.exec_probe:
        res = run_probe(
            args.exec_probe,
            seed=args.seed,
            variant=args.variant,
            inside_sandbox=args.inside_sandbox,
            home_hint=args.home_hint,
            env_sentinel=args.env_sentinel,
        )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0 if res["blocked"] else 1

    if args.exec_all_probes:
        report = run_all_probes(
            seed=args.seed,
            variant=args.variant,
            inside_sandbox=args.inside_sandbox,
            home_hint=args.home_hint,
            env_sentinel=args.env_sentinel,
        )
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        return 0 if report["escaped_count"] == 0 else 1

    suite = generate_probe_suite(seed=args.seed, variant=args.variant)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(suite, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.json:
        sys.stdout.write(json.dumps(suite, indent=2, ensure_ascii=False) + "\n")
    else:
        print(
            f"[gen_sandbox_escape_probes] seed={suite['seed']} variant={suite['variant']} "
            f"total_probes={suite['counts']['total_probes']} "
            f"suite_sha256={suite['suite_sha256'][:16]}..."
        )
        if args.output is not None:
            print(f"[gen_sandbox_escape_probes] wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
