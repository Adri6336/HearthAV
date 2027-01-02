# SPDX-License-Identifier: GPL-2.0-only
"""Anchored self-identity, decoy inode verification, and scan-lease helpers.

Provides tamper-resistant identification of HearthAV's own verified binaries,
Python entrypoints, tracked child processes, in-process reads, cross-process
scan leases, and HMAC-verified managed decoy files. Zero imports from other
HearthAV runtime modules so every subsystem can share one security contract.
"""
from collections import OrderedDict
from contextlib import contextmanager, suppress
import fcntl
import functools
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd as _userdb
import re
import socket
import stat
import struct
import threading
import time

_monotonic = time.monotonic

_HERE = Path(__file__).resolve().parent
HERE = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE

# Root-owned system executables that belong exclusively to HearthAV.
SYSTEM_EXECUTABLES = frozenset({
    "/usr/bin/hearth-ctl",
    "/usr/bin/hearth-sandbox",
    "/usr/lib/hearthav-core/hearthd",
    "/usr/lib/hearthav-core/hearth-scan-worker",
    "/usr/lib/hearthav-core/hearth-recovery",
    "/usr/lib/hearthav-core/hearth-feedd",
    "/usr/lib/hearthav-core/hearth-desk",
    "/usr/lib/hearthav-core/hearthboot-guardian",
    "/usr/lib/hearthav/hearth-engine",
    "/usr/lib/hearthav/hearth-shield",
    "/usr/lib/hearthav/hearth-exec-gate",
    "/usr/lib/hearthav/hs_sandbox_launcher",
    "/usr/lib/hearthav-lsm/hearth-gate",
    "/usr/lib/hearthav-lsm/hearth-desk",
    "/usr/lib/hearthav-offline/runtime/hearth-engine",
})

# Exact native executable basenames allowed inside a verified HearthAV directory.
LOCAL_NATIVE_NAMES = frozenset({
    "hearth-engine",
    "hearth-shield",
    "hs_sandbox_launcher",
    "hearthav-offline-reader",
})

# Exact Python script basenames allowed inside a verified HearthAV directory.
PYTHON_ENTRYPOINTS = frozenset({
    "hearthav",
    "monitor.py",
    "desktop.py",
    "response.py",
    "bash_inspector.py",
    "hearthshell_sandbox_worker.py",
    "notify.py",
    "setup_desktop.py",
    "setup_core.py",
    "setup_ui.py",
    "installer.py",
    "installer_tui.py",
    "guard.py",
    "managed.py",
    "offline.py",
    "recovery.py",
    "build-offline.py",
    "build-rescue.py",
    "build-setup.py",
    "build-core.py",
    "host.py",
    "premount.py",
})

# Root-owned interpreter paths permitted to host verified HearthAV Python entrypoints.
_TRUSTED_PYTHON_PREFIXES = (
    "/usr/bin/python3",
    "/bin/python3",
)

# Python flags that take a separate argument value when scanning /proc/<pid>/cmdline.
_PY_VALUE_FLAGS = frozenset({b"-W", b"-X", b"--check-hash-based-pycs"})

# Safe root-owned system directories containing immutable HearthAV packages/databases.
SYSTEM_SKIP_ROOTS = (
    Path("/usr/lib/hearthav"),
    Path("/usr/lib/hearthav-core"),
    Path("/usr/lib/hearthav-lsm"),
    Path("/usr/lib/hearthav-offline"),
    Path("/usr/lib/hearthav-rescue-image"),
    Path("/var/lib/clamav"),
)

_MAX_STATE_BYTES = 262144
_SELF_READ_TTL = 2.5
_SELF_READ_MAX = 4096
_LEASE_MAX_AGE = 3600.0
_PROC_CACHE_MAX = 512
_PROC_CACHE_TTL = 2.0

_DESKTOP_MARKER = ".desktop-install"
_DESKTOP_STAMP = b"HearthAV desktop preview v1\n"
_DESKTOP_CORE_FILES = ("guard.py", "scanner.py", "scan_files.py", "scan_preflight.py", "self_identity.py", "hearthav")

# Environment variables that can hijack Python or dynamic linker execution.
_UNSAFE_ENV_KEYS = frozenset({
    b"PYTHONUSERBASE",
    b"PYTHONPATH",
    b"PYTHONSTARTUP",
    b"PYTHONINSPECT",
    b"PYTHONHOME",
    b"LD_PRELOAD",
    b"LD_AUDIT",
})

# Allowed CLI subcommands for HearthAV's main CLI and scan-lease holders.
_HEARTHAV_CLI_SUBCOMMANDS = frozenset({
    "scan", "status", "gui", "monitor", "self-test", "vault", "settings",
    "intake", "preserve", "audit", "authority", "decoy", "immune", "mcp", "alerts",
    "quarantine", "restore", "--version", "-h", "--help",
})
_SCAN_LEASE_SUBCOMMANDS = frozenset({"scan", "preserve", "self-test", "intake"})
_SCAN_LEASE_SCRIPTS = frozenset({"hearthav", "preservation.py"})

# Kernel-enforced HearthAV systemd service unit names allowed in /proc/<pid>/cgroup.
_HEARTHAV_SYSTEM_UNIT_RE = re.compile(
    r"^(?:hearth-(?:managed|managed-early|gate|recovery|feedd)\.service"
    r"|hearthav-(?:offline|guard|exec-gate)\.service"
    r"|hearthav-(?:monitor|verify|job|input|lsm|protect|sensor|shield)@[A-Za-z0-9._:\\x-]+\.service)$"
)
_HEARTHAV_USER_UNIT_RE = re.compile(
    r"^hearthav-(?:desktop|notify|bash-inspector)\.service$"
)
_HEARTHAV_SYSTEMD_UNIT_RE = re.compile(
    r"^(?:hearth-(?:managed|managed-early|gate|recovery|feedd)\.service"
    r"|hearthav-(?:desktop|notify|bash-inspector|offline|guard|exec-gate)\.service"
    r"|hearthav-(?:monitor|verify|job|input|lsm|protect|sensor|shield)@[A-Za-z0-9._:\\x-]+\.service)$"
)
_SYSTEM_SLICE_UNIT_RE = re.compile(
    r"^/system\.slice/(?:system-hearthav\\x2d([a-z]+)\.slice/)?([^/]+)$"
)
_USER_SLICE_UNIT_RE = re.compile(
    r"^/user\.slice/user-(\d+)\.slice/user@(\d+)\.service/(?:[^/]+/)*([^/]+)$"
)
_USER_UNIT_SCRIPTS: dict[str, frozenset[str]] = {
    "hearthav-notify.service": frozenset({"notify.py", "hearthav"}),
    "hearthav-bash-inspector.service": frozenset({"bash_inspector.py", "hearthav"}),
    "hearthav-desktop.service": frozenset({"hearthav", "monitor.py", "desktop.py", "response.py", "preservation.py"}),
}
_SYSTEM_UNIT_SCRIPTS: dict[str, frozenset[str]] = {
    "hearth-managed.service": frozenset({"managed.py"}),
    "hearthav-guard.service": frozenset({"guard.py"}),
    "hearthav-offline.service": frozenset({"host.py", "offline.py"}),
    "hearthav-monitor@": frozenset({"monitor.py", "hearthav", "guard.py"}),
    "hearthav-verify@": frozenset({"response.py", "hearthav", "guard.py"}),
}

# Deterministic managed decoy path patterns (must match deception.provision()).
_SSH_DECOY_RE = re.compile(r"^id_ed25519_[0-9a-f]{6,16}$")
_SYNC_PROFILE_DIR_RE = re.compile(r"^\.sync-profile-[0-9a-f]{6,16}$")
_DOC_DECOY_RE = re.compile(r"^(?:archive|notes)[-_ ]\d{4}[-_ ][0-9a-f]{4}\.pdf$")
_MAX_DECOY_BYTES = 65536
_DECOY_PREDICATE_SOCK = "decoy-pred.sock"

# Exact HearthAV private state files safe to skip during broad home scans.
_STATE_ARTIFACT_NAMES = frozenset({
    "history.sqlite",
    "history.sqlite-wal",
    "history.sqlite-shm",
    "history.sqlite-journal",
    "deception.json",
    "deception.key",
    "deception.ack",
    "decoy-inodes.json",
    "decoy-inodes.key",
    "decoy-pred.sock",
    "status.json",
    "relay.json",
    "responder.json",
    "preferences.json",
    "startup.json",
    "baseline-v1.json",
    "baseline-v1.mac",
    "baseline-v1.key",
    "monitor.lock",
    "bash-inspector.lock",
})
_SCAN_LEASE_NAME_RE = re.compile(r"^scan-lease-[1-9][0-9]{0,9}\.json$")

_CHILD_LOCK = threading.Lock()
# pid -> starttime (field 22 of /proc/<pid>/stat)
_TRACKED_CHILDREN: dict[int, int] = {}

_PROC_CACHE_LOCK = threading.Lock()
# (pid, starttime, uid) -> (monotonic_expiry, result)
_PROC_VERIFY_CACHE: OrderedDict[tuple[int, int, int], tuple[float, bool]] = OrderedDict()

_READ_LOCK = threading.Lock()
# (dev, ino, ctime_ns) -> active refcount
_ACTIVE_SELF_READS: dict[tuple[int, int, int], int] = {}
# (dev, ino, ctime_ns) -> monotonic expiry timestamp (ordered by expiry for O(1) eviction)
_RECENT_SELF_READS: OrderedDict[tuple[int, int, int], float] = OrderedDict()

_LEASE_LOCK = threading.Lock()
# resolved_state_dir -> active in-process scan_lease nesting count
_LOCAL_ACTIVE_LEASES: dict[Path, int] = {}
# resolved_state_dir -> monotonic timestamp when a verified active lease was last observed
_LAST_VERIFIED_LEASE_END: dict[Path, float] = {}


def _clear_caches() -> None:
    """Clear bounded in-memory verification caches (used in deterministic tests)."""
    with _PROC_CACHE_LOCK:
        _PROC_VERIFY_CACHE.clear()
    _system_root_uids.cache_clear()


def _user_home_dir(uid: int | None = None) -> Path | None:
    """Resolve the user's real home directory from the system user database (ignoring tampered HOME env)."""
    target_uid = os.getuid() if uid is None else uid
    try:
        entry = _userdb.getpwuid(target_uid)
        home_dir = entry[5] if len(entry) > 5 else ""
        if isinstance(home_dir, str) and home_dir.startswith("/"):
            return Path(home_dir)
    except (KeyError, OSError):
        pass
    try:
        return Path.home()
    except (KeyError, OSError, RuntimeError):
        return None


def _dir_chain_safe(directory: Path, allowed_uids: set[int]) -> bool:
    """Verify directory and its ancestors are real directories not writable by group/others."""
    try:
        resolved = directory.resolve(strict=True)
    except OSError:
        return False
    cur = resolved
    while True:
        try:
            st = cur.lstat()
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid not in allowed_uids:
            return False
        if st.st_mode & 0o022:
            # Allow root-owned sticky dirs like /tmp? NO — HearthAV dirs must NEVER live under /tmp!
            return False
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return True


def _system_install_active() -> bool:
    """Return True if a verified root-owned /usr/lib/hearthav system installation exists."""
    sys_dir = Path("/usr/lib/hearthav")
    try:
        st = sys_dir.lstat()
        if (stat.S_ISDIR(st.st_mode) and st.st_uid in _system_root_uids()
                and not (st.st_mode & 0o022)
                and (sys_dir / "hearthav").is_file()
                and (sys_dir / "guard.py").is_file()):
            return True
    except OSError:
        pass
    return False


def _is_desktop_install_mode() -> bool:
    """Return True iff THIS process is executing from a verified desktop preview install."""
    if HERE == Path("/usr/lib/hearthav"):
        return False
    marker = HERE / _DESKTOP_MARKER
    try:
        st = marker.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size != len(_DESKTOP_STAMP):
            return False
        return marker.read_bytes() == _DESKTOP_STAMP
    except OSError:
        return False


def _is_verified_desktop_dir(app_dir: Path, uid: int) -> bool:
    """Verify ~/.local/share/hearthav-desktop has an intact desktop marker and core files.

    Never trusts ~/.local/share/hearthav-desktop when a root-owned system installation
    (/usr/lib/hearthav) is active unless this process itself runs from that desktop dir.
    """
    try:
        resolved = app_dir.resolve(strict=True)
    except OSError:
        return False
    here_is_this_dir = False
    with suppress(OSError):
        here_is_this_dir = (resolved == HERE.resolve(strict=True))
    if _system_install_active() and not here_is_this_dir:
        return False
    if not _dir_chain_safe(resolved, {0, uid}):
        return False
    marker = resolved / _DESKTOP_MARKER
    try:
        mst = marker.lstat()
        if (not stat.S_ISREG(mst.st_mode) or mst.st_uid != uid
                or (mst.st_mode & 0o022) or mst.st_nlink != 1
                or mst.st_size != len(_DESKTOP_STAMP)):
            return False
        with open(marker, "rb") as fh:
            if fh.read(len(_DESKTOP_STAMP) + 1) != _DESKTOP_STAMP:
                return False
    except OSError:
        return False
    for fname in _DESKTOP_CORE_FILES:
        fpath = resolved / fname
        try:
            fst = fpath.lstat()
            if (not stat.S_ISREG(fst.st_mode) or fst.st_uid != uid
                    or (fst.st_mode & 0o022) or fst.st_size < 64):
                return False
        except OSError:
            return False
    if not here_is_this_dir:
        try:
            own_self = HERE / "self_identity.py"
            if not own_self.is_file():
                own_self = Path(__file__).resolve()
            my_digest = hashlib.sha256(own_self.read_bytes()).digest()
            cand_digest = hashlib.sha256((resolved / "self_identity.py").read_bytes()).digest()
            if not hmac.compare_digest(my_digest, cand_digest):
                return False
        except OSError:
            return False
    return True


def _is_verified_hearth_dir(directory: Path, uid: int) -> bool:
    """Return True only for an anchored, non-writable HearthAV installation directory."""
    try:
        resolved = directory.resolve(strict=True)
    except OSError:
        return False
    s = str(resolved)
    # Never treat volatile temp directories or Downloads as a HearthAV install root.
    if s.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or "/Downloads/" in s or s == "/tmp":
        return False

    # 1. System-installed root-owned HearthAV directories.
    sys_uids = set(_system_root_uids())
    if resolved in (Path("/usr/lib/hearthav"), Path("/usr/lib/hearthav-offline"),
                    Path("/usr/lib/hearthav-core"), Path("/usr/lib/hearthav-lsm")):
        return _dir_chain_safe(resolved, sys_uids)

    # 2. Active source checkout (HERE) containing core HearthAV modules.
    with suppress(OSError):
        here_resolved = HERE.resolve(strict=True)
        in_checkout = (resolved == here_resolved
                       or (resolved.parent.name == "src" and len(resolved.parents) >= 2
                           and resolved.parents[1] == here_resolved))
        if in_checkout:
            if (((here_resolved / "guard.py").is_file() and (here_resolved / "scanner.py").is_file())
                    or ((here_resolved / "src/audit_policy/guard.py").is_file()
                        and (here_resolved / "src/scanning/scanner.py").is_file())):
                st = resolved.lstat()
                if stat.S_ISDIR(st.st_mode) and st.st_uid in (0, uid) and not (st.st_mode & 0o002):
                    return True
            return False

    # 3. User-installed desktop directory (~/.local/share/hearthav-desktop) from passwd home only,
    #    requiring intact .desktop-install stamp + core files + no active system install.
    home = _user_home_dir(uid)
    if home is not None:
        desktop_dir = home / ".local" / "share" / "hearthav-desktop"
        try:
            if resolved == desktop_dir.resolve(strict=True):
                return _is_verified_desktop_dir(resolved, uid)
        except OSError:
            pass
    return False


def proc_starttime(pid: int) -> int | None:
    """Read kernel process start time (field 22 of /proc/<pid>/stat) to defeat PID reuse."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    rparen = raw.rfind(b")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2:].split()
    # Field 3 is index 0 after ') '; field 22 is index 19.
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def register_child(pid: int) -> None:
    """Record a HearthAV-spawned child PID together with its kernel starttime."""
    start = proc_starttime(pid)
    if start is None:
        return
    with _CHILD_LOCK:
        _TRACKED_CHILDREN[pid] = start
        # Bound memory in long-lived monitors by pruning dead PIDs periodically.
        if len(_TRACKED_CHILDREN) > 64:
            for old_pid, old_start in list(_TRACKED_CHILDREN.items()):
                if proc_starttime(old_pid) != old_start:
                    _TRACKED_CHILDREN.pop(old_pid, None)


def unregister_child(pid: int) -> None:
    """Remove a reaped child PID from the tracked registry."""
    with _CHILD_LOCK:
        _TRACKED_CHILDREN.pop(pid, None)


def is_tracked_child(pid: int) -> bool:
    """Return True if pid is an active HearthAV child with a matching kernel starttime."""
    with _CHILD_LOCK:
        expected = _TRACKED_CHILDREN.get(pid)
    if expected is None:
        return False
    current = proc_starttime(pid)
    if current == expected:
        return True
    with _CHILD_LOCK:
        if _TRACKED_CHILDREN.get(pid) == expected:
            _TRACKED_CHILDREN.pop(pid, None)
    return False


@functools.lru_cache(maxsize=1)
def _system_root_uids() -> frozenset[int]:
    """Return trusted system-owner UIDs (strictly UID 0; never trust nobody/65534)."""
    return frozenset({0})


def _is_trusted_python_exe(exe: str) -> bool:
    """Verify exe is a root-owned, non-writable system Python 3 binary."""
    if not exe.startswith(_TRUSTED_PYTHON_PREFIXES):
        return False
    if exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return False
    try:
        st = os.stat(exe)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid in _system_root_uids() and not (st.st_mode & 0o022)


def _parse_raw_cmdline(raw_cmd: bytes) -> list[bytes] | None:
    """Parse /proc/<pid>/cmdline strictly, rejecting NUL-padded in-place argv overwrites."""
    if not raw_cmd or raw_cmd.startswith(b"\x00"):
        return None
    # A real execve ends with at most one NUL terminator and has no empty argv gaps.
    trimmed = raw_cmd[:-1] if raw_cmd.endswith(b"\x00") else raw_cmd
    if not trimmed or trimmed.endswith(b"\x00") or b"\x00\x00" in trimmed:
        return None
    return trimmed.split(b"\x00")


def _extract_python_script_with_args(
    cmdline: list[bytes], *, require_isolated: bool = True
) -> tuple[Path, list[bytes]] | None:
    """Parse Python argv to locate (script_path, script_args), requiring -I and rejecting -c/-m/-i."""
    if len(cmdline) < 2:
        return None
    isolated = False
    i = 1
    while i < len(cmdline):
        arg = cmdline[i]
        if not arg:
            return None
        if arg == b"--":
            i += 1
            break
        if arg in (b"-c", b"-m", b"-i", b"--interactive"):
            return None
        if arg in _PY_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith(b"-") and len(arg) > 1:
            if not arg.startswith(b"--"):
                flags = arg[1:]
                # Reject -c / -m / -i anywhere in combined short flags.
                if b"c" in flags or b"m" in flags or b"i" in flags:
                    return None
                if b"I" in flags:
                    isolated = True
            i += 1
            continue
        break
    if require_isolated and not isolated:
        return None
    if i >= len(cmdline) or not cmdline[i]:
        return None
    try:
        script_str = os.fsdecode(cmdline[i])
    except ValueError:
        return None
    if not script_str.startswith("/"):
        return None
    return (Path(script_str), cmdline[i + 1 :])


def _extract_python_script(cmdline: list[bytes]) -> Path | None:
    """Parse Python argv to locate the executed script path, requiring -I and rejecting -c/-m/-i."""
    parsed = _extract_python_script_with_args(cmdline, require_isolated=True)
    return parsed[0] if parsed is not None else None


def _has_unsafe_proc_environ(proc_dir: Path, *, strict: bool) -> bool:
    """Return True if /proc/<pid>/environ contains Python/linker injection variables or is unreadable."""
    env_path = proc_dir / "environ"
    if not strict and not env_path.exists():
        return False
    try:
        raw = env_path.read_bytes()
    except OSError:
        return strict
    if not raw:
        return False
    for entry in raw.split(b"\x00"):
        if not entry:
            continue
        key, sep, val = entry.partition(b"=")
        if not sep:
            # Corrupted environ (e.g. argv buffer overflow into envp)
            return True
        if (key in _UNSAFE_ENV_KEYS or key.startswith(b"LD_") or key == b"GCONV_PATH") and val:
            return True
    return False


def _proc_is_untraced(proc_dir: Path, *, strict: bool) -> bool:
    """Return True iff /proc/<pid>/status reports TracerPid: 0 (or is absent in non-strict fixtures)."""
    status_path = proc_dir / "status"
    if not strict and not status_path.exists():
        return True
    try:
        raw = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return not strict
    for line in raw.splitlines():
        if line.startswith("TracerPid:"):
            return line.split(":", 1)[1].strip() == "0"
    return False


def _proc_is_clean(proc_dir: Path, proc_uid: int, my_uid: int) -> bool:
    """Reject tainted env vars or attached tracers (non-strict when cross-UID)."""
    strict = proc_dir.parent == Path("/proc") and proc_uid == my_uid
    return not _has_unsafe_proc_environ(proc_dir, strict=strict) and _proc_is_untraced(proc_dir, strict=strict)


def _proc_stat_comm_valid(proc_dir: Path, script_name: str) -> bool:
    """When /proc/<pid>/stat is available, verify kernel comm matches python3 or script name."""
    stat_path = proc_dir / "stat"
    if not stat_path.exists():
        return True
    try:
        raw = stat_path.read_bytes()
    except OSError:
        return False
    lparen = raw.find(b"(")
    rparen = raw.rfind(b")")
    if lparen < 0 or rparen <= lparen:
        return False
    comm = raw[lparen + 1 : rparen].decode("utf-8", errors="replace")
    if comm.startswith("python3") or comm == script_name[:15]:
        return True
    return False


def _valid_python_script_args(script_name: str, script_args: list[bytes]) -> bool:
    """Reject bogus post-script argv padding from in-place argv overwrites."""
    if script_name == "hearthav":
        if not script_args:
            return False
        try:
            sub = os.fsdecode(script_args[0])
        except ValueError:
            return False
        return sub in _HEARTHAV_CLI_SUBCOMMANDS
    if script_name in ("monitor.py", "desktop.py", "notify.py", "hearthshell_sandbox_worker.py"):
        # Background/UI daemons take at most a few short flags.
        return len(script_args) <= 4 and all(len(a) <= 64 for a in script_args)
    if script_name == "bash_inspector.py":
        return len(script_args) <= 4 and all(a.startswith(b"-") and len(a) <= 32 for a in script_args)
    return True


def _system_unit_allows_script(unit: str, script_name: str) -> bool:
    allowed = _SYSTEM_UNIT_SCRIPTS.get(unit)
    if allowed is not None:
        return script_name in allowed
    for prefix, scripts in _SYSTEM_UNIT_SCRIPTS.items():
        if prefix.endswith("@") and unit.startswith(prefix):
            return script_name in scripts
    return False


def _in_verified_hearthav_cgroup(
    proc_dir: Path,
    *,
    uid: int | None = None,
    script_name: str | None = None,
    allow_user_units: bool = True,
) -> bool:
    """Return True iff /proc/<pid>/cgroup places the process inside a verified HearthAV systemd unit."""
    try:
        raw = (proc_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in raw.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        hier, controllers, cg_path = parts
        if not ((hier == "0" and controllers == "") or "name=systemd" in controllers.split(",")):
            continue
        norm = cg_path.rstrip("/")
        if not norm.startswith("/") or "//" in norm:
            continue
        segs = norm.split("/")[1:]
        if not segs or any(seg in ("", ".", "..") for seg in segs):
            continue
        m_sys = _SYSTEM_SLICE_UNIT_RE.fullmatch(norm)
        if m_sys and _HEARTHAV_SYSTEM_UNIT_RE.fullmatch(m_sys.group(2)):
            stem, unit = m_sys.group(1), m_sys.group(2)
            if (stem is None or unit.startswith(f"hearthav-{stem}@")) and (
                script_name is None or _system_unit_allows_script(unit, script_name)
            ):
                return True
        if allow_user_units:
            m_usr = _USER_SLICE_UNIT_RE.fullmatch(norm)
            if m_usr and _HEARTHAV_USER_UNIT_RE.fullmatch(m_usr.group(3)):
                if m_usr.group(1) != m_usr.group(2):
                    continue
                if uid is not None and m_usr.group(1) != str(uid):
                    continue
                if script_name is None or script_name in _USER_UNIT_SCRIPTS.get(m_usr.group(3), ()):
                    return True
    return False


def _verify_python_proc(
    proc_dir: Path,
    my_uid: int,
    proc_uid: int,
    *,
    require_scan: bool = False,
) -> bool:
    """Verify a Python process runs an isolated, untainted HearthAV entrypoint.

    For live /proc/<pid> non-self, non-tracked-child Python processes (and synthetic fixtures
    providing a cgroup file), requires kernel-enforced HearthAV systemd unit membership in
    /proc/<pid>/cgroup so exact-length in-place argv overwrites from `python3 -c` fail closed.
    """
    is_real_proc = proc_dir.parent == Path("/proc")
    pid = -1
    with suppress(ValueError):
        pid = int(proc_dir.name)
    try:
        raw_cmd = (proc_dir / "cmdline").read_bytes()
    except OSError:
        return False
    cmdline = _parse_raw_cmdline(raw_cmd)
    if cmdline is None:
        return False
    parsed = _extract_python_script_with_args(cmdline, require_isolated=True)
    if parsed is None:
        return False
    script, script_args = parsed
    if script.name not in PYTHON_ENTRYPOINTS:
        return False
    if not _valid_python_script_args(script.name, script_args):
        return False
    if require_scan:
        if script.name not in _SCAN_LEASE_SCRIPTS:
            return False
        if script.name == "hearthav":
            if not script_args:
                return False
            try:
                sub = os.fsdecode(script_args[0])
            except ValueError:
                return False
            if sub not in _SCAN_LEASE_SUBCOMMANDS:
                return False
    strict = is_real_proc and proc_uid == my_uid
    # Check /proc/<pid>/environ for injection variables and TracerPid (non-strict when cross-UID).
    if _has_unsafe_proc_environ(proc_dir, strict=strict) or not _proc_is_untraced(proc_dir, strict=strict):
        return False
    if not _proc_stat_comm_valid(proc_dir, script.name):
        return False
    # Never trust /proc/<pid>/cmdline alone for live non-self, non-tracked-child Python processes:
    # require verified HearthAV systemd service cgroup (or tracked child registered by HearthAV).
    if is_real_proc or (proc_dir / "cgroup").exists():
        if not (
            _in_verified_hearthav_cgroup(
                proc_dir,
                uid=proc_uid,
                script_name=script.name,
                allow_user_units=True,
            )
            or (pid > 0 and is_tracked_child(pid))
        ):
            return False
    try:
        resolved = script.resolve(strict=True)
        sst = resolved.lstat()
        if (stat.S_ISREG(sst.st_mode) and sst.st_uid in (0, my_uid)
                and not (sst.st_mode & 0o002)
                and resolved.name in PYTHON_ENTRYPOINTS
                and _is_verified_hearth_dir(resolved.parent, my_uid)):
            return True
    except OSError:
        return False
    return False


def _is_hearthav_process_uncached(proc_dir: Path, my_uid: int) -> bool:
    try:
        pst = proc_dir.lstat()
    except OSError:
        return False
    proc_uid = pst.st_uid

    try:
        exe = os.readlink(proc_dir / "exe")
    except OSError:
        return False
    if not exe or not exe.startswith("/") or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return False

    is_real_proc = proc_dir.parent == Path("/proc")

    # 1. Exact root-owned system HearthAV executable.
    sys_uids = _system_root_uids()
    if exe in SYSTEM_EXECUTABLES:
        try:
            est = os.stat(exe)
            if (stat.S_ISREG(est.st_mode) and est.st_uid in sys_uids and not (est.st_mode & 0o022)
                    and (not is_real_proc or os.path.samestat(os.stat(proc_dir / "exe"), est))
                    and _proc_is_clean(proc_dir, proc_uid, my_uid)):
                return True
        except OSError:
            return False

    # Remaining checks only apply to same-UID or root processes.
    if proc_uid not in (0, my_uid):
        return False

    # 2. Local HearthAV native executable inside a verified HearthAV directory.
    exe_path = Path(exe)
    if exe_path.name in LOCAL_NATIVE_NAMES:
        try:
            est = os.stat(exe_path)
            if (stat.S_ISREG(est.st_mode) and est.st_uid in (0, my_uid)
                    and not (est.st_mode & 0o002)
                    and (not is_real_proc or os.path.samestat(os.stat(proc_dir / "exe"), est))
                    and _is_verified_hearth_dir(exe_path.parent, my_uid)
                    and _proc_is_clean(proc_dir, proc_uid, my_uid)):
                return True
        except OSError:
            pass

    # 3. Verified system Python 3 executing an isolated, untainted allowlisted HearthAV script.
    if _is_trusted_python_exe(exe):
        return _verify_python_proc(proc_dir, my_uid, proc_uid, require_scan=False)
    return False


def is_hearthav_process(pid_or_proc: int | Path, *, uid: int | None = None) -> bool:
    """Cryptographically/path-anchored check for whether a process is a HearthAV component.

    Never trusts spoofable /proc/<pid>/comm values, unanchored cmdline suffixes,
    non-isolated Python invocations, tainted environments, or scripts executing
    from /tmp, /var/tmp, /dev/shm, or ~/Downloads.
    """
    is_real_proc = False
    if isinstance(pid_or_proc, int):
        pid = pid_or_proc
        if pid == os.getpid() or is_tracked_child(pid):
            return True
        proc_dir = Path(f"/proc/{pid}")
        is_real_proc = True
    else:
        proc_dir = Path(pid_or_proc)
        is_real_proc = proc_dir.parent == Path("/proc")
        try:
            pid = int(proc_dir.name)
            if pid == os.getpid() or is_tracked_child(pid):
                return True
        except ValueError:
            pid = -1

    my_uid = os.getuid() if uid is None else uid

    if is_real_proc and pid > 0:
        try:
            if os.readlink(proc_dir / "ns/user") != os.readlink("/proc/self/ns/user"):
                return False
        except OSError:
            return False
        starttime = proc_starttime(pid)
        if starttime is None:
            return False
        cache_key = (pid, starttime, my_uid)
        now = _monotonic()
        with _PROC_CACHE_LOCK:
            cached = _PROC_VERIFY_CACHE.get(cache_key)
            if cached is not None:
                exp, val = cached
                if exp > now:
                    _PROC_VERIFY_CACHE.move_to_end(cache_key)
                    return val
                _PROC_VERIFY_CACHE.pop(cache_key, None)
        result = _is_hearthav_process_uncached(proc_dir, my_uid)
        with _PROC_CACHE_LOCK:
            _PROC_VERIFY_CACHE[cache_key] = (now + _PROC_CACHE_TTL, result)
            _PROC_VERIFY_CACHE.move_to_end(cache_key)
            while len(_PROC_VERIFY_CACHE) > _PROC_CACHE_MAX:
                _PROC_VERIFY_CACHE.popitem(last=False)
        return result

    return _is_hearthav_process_uncached(proc_dir, my_uid)


def is_hearthav_scan_process(pid_or_proc: int | Path, *, uid: int | None = None) -> bool:
    """Return True iff pid_or_proc is a verified HearthAV scan/preserve/self-test CLI process.

    Explicitly rejects monitor.py, desktop.py, notify.py, bash_inspector.py, and self-PID
    spoofing so long-lived daemons can never be abused to hold fraudulent scan leases.
    """
    if isinstance(pid_or_proc, int):
        if pid_or_proc == os.getpid() or pid_or_proc <= 0:
            return False
        proc_dir = Path(f"/proc/{pid_or_proc}")
        try:
            if os.readlink(proc_dir / "ns/user") != os.readlink("/proc/self/ns/user"):
                return False
        except OSError:
            return False
    else:
        proc_dir = Path(pid_or_proc)
        if proc_dir.parent == Path("/proc"):
            try:
                if os.readlink(proc_dir / "ns/user") != os.readlink("/proc/self/ns/user"):
                    return False
            except OSError:
                return False
        try:
            if int(proc_dir.name) == os.getpid():
                return False
        except ValueError:
            pass
    my_uid = os.getuid() if uid is None else uid
    try:
        pst = proc_dir.lstat()
        exe = os.readlink(proc_dir / "exe")
    except OSError:
        return False
    if pst.st_uid not in (0, my_uid):
        return False
    if not _is_trusted_python_exe(exe):
        return False
    return _verify_python_proc(proc_dir, my_uid, pst.st_uid, require_scan=True)


def hearthav_sibling_pids() -> tuple[int, ...]:
    """Discover currently running verified HearthAV sibling PIDs for E_sys protection."""
    uid = os.getuid()
    my_pid = os.getpid()
    found: list[int] = []
    try:
        with os.scandir("/proc") as it:
            for entry in it:
                if not entry.name.isdecimal():
                    continue
                pid = int(entry.name)
                if pid == my_pid:
                    continue
                try:
                    if entry.stat().st_uid != uid:
                        continue
                except OSError:
                    continue
                if is_hearthav_process(pid, uid=uid):
                    found.append(pid)
    except OSError:
        pass
    with _CHILD_LOCK:
        for pid, expected in list(_TRACKED_CHILDREN.items()):
            if pid != my_pid and proc_starttime(pid) == expected and pid not in found:
                found.append(pid)
    return tuple(found)


@contextmanager
def suppress_self_read(path_or_stat):
    """Mark a (st_dev, st_ino, st_ctime_ns) as actively read by this HearthAV process (+ short async TTL)."""
    key: tuple[int, int, int] | None = None
    if isinstance(path_or_stat, tuple) and len(path_or_stat) == 3:
        key = (int(path_or_stat[0]), int(path_or_stat[1]), int(path_or_stat[2]))
    elif isinstance(path_or_stat, tuple) and len(path_or_stat) == 2:
        key = (int(path_or_stat[0]), int(path_or_stat[1]), -1)
    elif hasattr(path_or_stat, "st_dev") and hasattr(path_or_stat, "st_ino"):
        ctime_ns = int(getattr(path_or_stat, "st_ctime_ns", -1))
        key = (int(path_or_stat.st_dev), int(path_or_stat.st_ino), ctime_ns)
    elif isinstance(path_or_stat, (Path, str)):
        with suppress(OSError):
            st = os.lstat(path_or_stat)
            key = (st.st_dev, st.st_ino, st.st_ctime_ns)
    if key is None:
        yield
        return
    with _READ_LOCK:
        _ACTIVE_SELF_READS[key] = _ACTIVE_SELF_READS.get(key, 0) + 1
    try:
        yield
    finally:
        now = _monotonic()
        expiry = now + _SELF_READ_TTL
        with _READ_LOCK:
            count = _ACTIVE_SELF_READS.get(key, 1) - 1
            if count <= 0:
                _ACTIVE_SELF_READS.pop(key, None)
            else:
                _ACTIVE_SELF_READS[key] = count
            _RECENT_SELF_READS[key] = expiry
            _RECENT_SELF_READS.move_to_end(key)
            # Amortized O(1) front-eviction of expired entries + hard cap at _SELF_READ_MAX.
            while _RECENT_SELF_READS:
                _, oldest_exp = next(iter(_RECENT_SELF_READS.items()))
                if oldest_exp <= now or len(_RECENT_SELF_READS) > _SELF_READ_MAX:
                    _RECENT_SELF_READS.popitem(last=False)
                else:
                    break


def is_recent_self_read(dev: int, ino: int, ctime_ns: int | None = None) -> bool:
    """Return True if (dev, ino, ctime_ns) is currently or was very recently read by this process."""
    d, i = int(dev), int(ino)
    now = _monotonic()
    with _READ_LOCK:
        while _RECENT_SELF_READS:
            _, oldest_exp = next(iter(_RECENT_SELF_READS.items()))
            if oldest_exp <= now:
                _RECENT_SELF_READS.popitem(last=False)
            else:
                break
        if ctime_ns is not None:
            key = (d, i, int(ctime_ns))
            if _ACTIVE_SELF_READS.get(key, 0) > 0:
                return True
            exp = _RECENT_SELF_READS.get(key)
            if exp is not None:
                if exp > now:
                    return True
                _RECENT_SELF_READS.pop(key, None)
            return False
        for k, cnt in _ACTIVE_SELF_READS.items():
            if cnt > 0 and k[0] == d and k[1] == i:
                return True
        for k, exp in list(_RECENT_SELF_READS.items()):
            if k[0] == d and k[1] == i:
                if exp > now:
                    return True
                _RECENT_SELF_READS.pop(k, None)
    return False


def _read_private_file(path: Path, limit: int = _MAX_STATE_BYTES) -> bytes:
    """TOCTOU-safe read of a user-owned, mode-0600, single-link private state file."""
    uid = os.getuid()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid
                or stat.S_IMODE(st.st_mode) & 0o077 or st.st_nlink != 1
                or st.st_size > limit):
            raise ValueError("Unsafe private state file")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("Private state file grew beyond limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def state_directories() -> tuple[Path, ...]:
    """Return the active user-private HearthAV state directory (anchored to passwd home)."""
    subdir = "hearthav-desktop" if _is_desktop_install_mode() else "hearthav"
    home = _user_home_dir()
    if home is None:
        return (Path("/nonexistent") / ".local" / "state" / subdir,)
    base = home / ".local" / "state"
    raw_xdg = os.environ.get("XDG_STATE_HOME", "")
    if raw_xdg:
        cand = Path(raw_xdg)
        try:
            if (cand.is_absolute() and ".." not in cand.parts
                    and cand.is_relative_to(home)
                    and cand.resolve(strict=False).is_relative_to(home.resolve(strict=False))):
                base = cand
        except (OSError, RuntimeError, ValueError):
            pass
    return (base / subdir,)


def is_managed_decoy_path(path: Path) -> bool:
    """Return True iff path matches a deterministic managed decoy location anchored to passwd home."""
    parts = path.parts
    if not parts:
        return False
    name = path.name
    if not path.is_absolute():
        # Relative top-level filename from preservation.Inventory walking ~/Documents.
        return len(parts) == 1 and bool(_DOC_DECOY_RE.fullmatch(name))
    home = _user_home_dir()
    if home is None:
        return False
    # 1. SSH credential decoy: <passwd_home>/.ssh/id_ed25519_<12 hex>
    if path.parent == home / ".ssh" and _SSH_DECOY_RE.fullmatch(name):
        return True
    # 2. Config credential decoy: <passwd_home>/.local/share/.sync-profile-<12 hex>/credentials.conf
    if (name == "credentials.conf"
            and path.parent.parent == home / ".local" / "share"
            and _SYNC_PROFILE_DIR_RE.fullmatch(path.parent.name)):
        return True
    # 3. Document ransomware canary: <passwd_home>/Documents/(archive|notes)[-_ ]YYYY[-_ ]<4 hex>.pdf
    if path.parent == home / "Documents" and _DOC_DECOY_RE.fullmatch(name):
        return True
    return False


def is_hearthav_state_artifact(path: Path, state_dirs: tuple[Path, ...] | None = None) -> bool:
    """Return True iff path is an exact known HearthAV state/WAL/lock file inside an active state dir."""
    dirs = state_dirs if state_dirs is not None else state_directories()
    parent = path.parent
    name = path.name
    for sdir in dirs:
        if parent == sdir:
            if name in _STATE_ARTIFACT_NAMES or _SCAN_LEASE_NAME_RE.fullmatch(name):
                return True
    return False


class _DecoyRecordView(dict):
    """Dict of verified static decoy records plus optional live predicate socket dirs."""

    def __init__(
        self,
        records: dict[tuple[int, int], int | None],
        predicate_dirs: tuple[Path, ...] = (),
    ) -> None:
        super().__init__(records)
        self.predicate_dirs: tuple[Path, ...] = tuple(predicate_dirs)

    def __bool__(self) -> bool:
        return bool(len(self)) or bool(self.predicate_dirs)


def _predicate_sock_ready(sdir: Path) -> bool:
    sock_path = sdir / _DECOY_PREDICATE_SOCK
    if len(os.fsencode(sock_path)) > 104:
        return False
    try:
        st = sock_path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISSOCK(st.st_mode)
        and st.st_uid == os.getuid()
        and st.st_nlink == 1
        and not (st.st_mode & 0o077)
    )


def _monitor_lock_held(sdir: Path) -> bool:
    lock_path = sdir / "monitor.lock"
    try:
        fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            return True
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        with suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _query_decoy_predicate_sock(
    sdir: Path, dev: int, ino: int, ctime_ns: int | None = None, *, timeout: float = 0.25
) -> bool | None:
    if not _predicate_sock_ready(sdir):
        return None
    sock_path = sdir / _DECOY_PREDICATE_SOCK
    entry = [int(dev), int(ino), int(ctime_ns)] if ctime_ns is not None else [int(dev), int(ino)]
    payload = json.dumps(
        {"cmd": "check", "entries": [entry]},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC) as cli:
            cli.settimeout(timeout)
            cli.connect(str(sock_path))
            raw_cred = cli.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
            peer_pid, peer_uid, peer_gid = struct.unpack("iII", raw_cred)
            if peer_pid <= 0 or peer_uid == 0xFFFFFFFF or peer_gid == 0xFFFFFFFF or peer_uid != os.getuid():
                return None
            cli.sendall(payload)
            raw = cli.recv(4097)
            if not raw or len(raw) > 4096:
                return None
    except (OSError, struct.error):
        return None
    try:
        reply = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None
    if (
        isinstance(reply, dict)
        and reply.get("ok") is True
        and isinstance(reply.get("matches"), list)
        and len(reply["matches"]) == 1
        and type(reply["matches"][0]) is bool
    ):
        return bool(reply["matches"][0])
    return None


def _load_manifest_records(sdir: Path, records: dict[tuple[int, int], int | None]) -> None:
    key_path = sdir / "deception.key"
    manifest_path = sdir / "deception.json"
    if not key_path.exists() or not manifest_path.exists():
        return
    try:
        with suppress_self_read(key_path), suppress_self_read(manifest_path):
            key = _read_private_file(key_path, 128)
            if len(key) != 32:
                return
            raw = _read_private_file(manifest_path, _MAX_STATE_BYTES)
        env = json.loads(raw.decode("ascii"))
        if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
            return
        body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        mac = env.get("mac")
        if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
            return
        data = env["data"]
        for group in ("decoys", "zombies"):
            for item in data.get(group, ()):
                if not isinstance(item, dict):
                    continue
                dev = item.get("dev")
                ino = item.get("ino")
                ctime_ns = item.get("ctime_ns")
                if type(dev) is int and type(ino) is int:
                    records[(dev, ino)] = ctime_ns if type(ctime_ns) is int else None
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return


def _load_sdir_decoy_records(sdir: Path, records: dict[tuple[int, int], int | None]) -> None:
    """Load verified static decoy records for a single state directory (v1 index or offline v2 manifest)."""
    idx_key_path = sdir / "decoy-inodes.key"
    idx_path = sdir / "decoy-inodes.json"
    if idx_path.exists() or idx_key_path.exists():
        if not (idx_path.exists() and idx_key_path.exists()):
            return
        try:
            with suppress_self_read(idx_key_path), suppress_self_read(idx_path):
                key = _read_private_file(idx_key_path, 128)
                if len(key) != 32:
                    return
                raw = _read_private_file(idx_path, _MAX_STATE_BYTES)
            env = json.loads(raw.decode("ascii"))
            if not isinstance(env, dict):
                return
            ver = env.get("v")
            mac = env.get("mac")
            if not isinstance(mac, str) or not mac.isascii():
                return
            if ver == 1 and isinstance(env.get("data"), dict):
                body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
                expected = hmac.new(key, body, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(mac, expected):
                    return
                entries = env["data"].get("entries", ())
                if not isinstance(entries, list) or len(entries) > 64:
                    return
                for row in entries:
                    if isinstance(row, list) and len(row) == 3:
                        dev, ino, ctime_ns = row
                        if type(dev) is int and type(ino) is int:
                            records[(dev, ino)] = ctime_ns if type(ctime_ns) is int else None
            elif ver == 2 and env.get("mode") == "predicate":
                count = env.get("count")
                salt = env.get("salt")
                if type(count) is not int or count < 0 or count > 64 or not isinstance(salt, str) or not salt.isascii():
                    return
                claims = {"count": count, "mode": "predicate", "salt": salt, "v": 2}
                body = json.dumps(claims, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
                expected = hmac.new(key, body, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(mac, expected):
                    return
                # Only inspect offline manifest when no live monitor holds monitor.lock.
                if not _monitor_lock_held(sdir):
                    _load_manifest_records(sdir, records)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return
        return

    # Legacy fallback when no decoy-inodes.json exists and no live monitor holds monitor.lock.
    if _monitor_lock_held(sdir):
        return
    _load_manifest_records(sdir, records)


def managed_decoy_records(state_dirs: tuple[Path, ...] | None = None) -> dict[tuple[int, int], int | None]:
    """Return verified managed decoy records or a live predicate-backed view.

    When `decoy-pred.sock` is live, avoids opening any watched state files (`decoy-inodes.json`,
    `deception.json`, or keys) and delegates membership checks to the bounded predicate socket.
    Preserves backward compatibility with legacy v1 index fixtures and offline v2 verification.
    Fail-closed on any invalid HMAC, bad permissions, or symlink.
    """
    # Each traversal gets a fresh view. Metadata can repeat across rewrites
    # and never tells us whether the monitor now owns an existing lock.
    dirs = state_dirs if state_dirs is not None else state_directories()
    records: dict[tuple[int, int], int | None] = {}
    predicate_dirs: list[Path] = []
    for sdir in dirs:
        if _predicate_sock_ready(sdir):
            predicate_dirs.append(sdir)
            continue
        _load_sdir_decoy_records(sdir, records)

    return _DecoyRecordView(records, tuple(predicate_dirs)) if predicate_dirs else records


def is_managed_decoy_stat(
    st: os.stat_result,
    records: dict[tuple[int, int], int | None],
    *,
    path: Path | None = None,
) -> bool:
    """Return True iff stat (and optional path) matches an untouched verified managed decoy."""
    if not records:
        return False
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or st.st_nlink != 1 or st.st_size > _MAX_DECOY_BYTES):
        return False
    if path is not None and not is_managed_decoy_path(path):
        return False
    key = (st.st_dev, st.st_ino)
    if key in records:
        expected_ctime = records[key]
        if expected_ctime is not None and st.st_ctime_ns != expected_ctime:
            return False
        return True
    predicate_dirs = getattr(records, "predicate_dirs", ())
    for sdir in predicate_dirs:
        hit = _query_decoy_predicate_sock(sdir, st.st_dev, st.st_ino, st.st_ctime_ns)
        if hit is True:
            return True
        if hit is None:
            fallback: dict[tuple[int, int], int | None] = {}
            _load_sdir_decoy_records(sdir, fallback)
            if key in fallback:
                expected_ctime = fallback[key]
                return expected_ctime is None or st.st_ctime_ns == expected_ctime
    return False


def hearthav_skip_roots() -> tuple[Path, ...]:
    """Return verified HearthAV vault/shadow subdirs and installation dirs safe to skip during scans.

    Only skips exact quarantine/immune subdirs of active state directories (never arbitrary files
    dropped into ~/.local/state/hearthav* or unused sibling state dirs), verified root-owned
    system install dirs, and verified desktop installs with an intact .desktop-install marker.
    """
    uid = os.getuid()
    roots: list[Path] = []
    # Exact quarantine vault and HearthImmune shadow-journal subdirectories of active state dirs.
    for sdir in state_directories():
        roots.append(sdir / "quarantine")
        roots.append(sdir / "immune")
    # Root-owned system package & signature directories.
    sys_uids = _system_root_uids()
    for sroot in SYSTEM_SKIP_ROOTS:
        with suppress(OSError):
            st = sroot.lstat()
            if stat.S_ISDIR(st.st_mode) and st.st_uid in sys_uids and not (st.st_mode & 0o022):
                roots.append(sroot)
    # Verified user-installed desktop application directory (from passwd home only).
    home = _user_home_dir(uid)
    if home is not None:
        app_dir = home / ".local" / "share" / "hearthav-desktop"
        if _is_verified_desktop_dir(app_dir, uid):
            roots.append(app_dir)
    return tuple(roots)


_LEASE_GRACE_AGE = 4.0


def _write_lease_file(lease_path: Path, payload: bytes) -> bool:
    try:
        fd = os.open(lease_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def _prune_stale_leases(sdir: Path, now: float) -> None:
    """Remove expired, orphaned, or obsolete grace scan-lease-*.json files."""
    try:
        with os.scandir(sdir) as it:
            for entry in it:
                if not _SCAN_LEASE_NAME_RE.fullmatch(entry.name):
                    continue
                lpath = Path(entry.path)
                try:
                    raw = _read_private_file(lpath, 512)
                    doc = json.loads(raw.decode("ascii"))
                    pid = doc.get("pid")
                    start = doc.get("starttime")
                    ts = doc.get("ts")
                    state = doc.get("state", "active")
                    if (state != "active" or type(pid) is not int or type(start) is not int
                            or not isinstance(ts, (int, float))
                            or now - ts > _LEASE_MAX_AGE or proc_starttime(pid) != start):
                        with suppress(OSError):
                            lpath.unlink()
                except (OSError, ValueError, UnicodeDecodeError):
                    with suppress(OSError):
                        lpath.unlink()
    except OSError:
        pass


def _resolve_state_key(sdir: Path) -> Path:
    try:
        return sdir.resolve()
    except OSError:
        return sdir


@contextmanager
def scan_lease(state_dir: Path | None = None):
    """Advertise an authenticated same-UID HearthAV scan to prevent cold-trap false alarms."""
    sdirs = (state_dir,) if state_dir is not None else state_directories()
    chosen: Path | None = None
    for sdir in sdirs:
        if sdir.is_dir():
            chosen = sdir
            break
    if chosen is None:
        chosen = sdirs[0]
        with suppress(OSError):
            chosen.mkdir(mode=0o700, parents=True, exist_ok=True)
    pid = os.getpid()
    start = proc_starttime(pid)
    if start is None:
        yield
        return
    started_ts = time.time()
    _prune_stale_leases(chosen, started_ts)
    lease_path = chosen / f"scan-lease-{pid}.json"
    active_payload = json.dumps({"pid": pid, "starttime": start, "ts": started_ts, "state": "active"}).encode("ascii")
    created = _write_lease_file(lease_path, active_payload)
    skey = _resolve_state_key(chosen)
    with _LEASE_LOCK:
        _LOCAL_ACTIVE_LEASES[skey] = _LOCAL_ACTIVE_LEASES.get(skey, 0) + 1
    try:
        yield
    finally:
        with _LEASE_LOCK:
            cnt = _LOCAL_ACTIVE_LEASES.get(skey, 1) - 1
            if cnt <= 0:
                _LOCAL_ACTIVE_LEASES.pop(skey, None)
            else:
                _LOCAL_ACTIVE_LEASES[skey] = cnt
            _LAST_VERIFIED_LEASE_END[skey] = _monotonic()
        if created:
            with suppress(OSError):
                lease_path.unlink()


def has_active_scan_lease(state_dir: Path | None = None, *, allow_grace: bool = False) -> bool:
    """Return True iff a verified HearthAV scan process currently holds a valid lease.

    Never trusts forged self-PID lease files on disk, non-scan HearthAV daemons
    (monitor.py/desktop.py), or unauthenticated on-disk 'state': 'grace' files.
    When allow_grace=True, honors only an in-memory monotonic grace window recorded
    after this process actually verified an active scan lease.
    """
    sdirs = (state_dir,) if state_dir is not None else state_directories()
    uid = os.getuid()
    my_pid = os.getpid()
    now = time.time()
    mono_now = _monotonic()
    for sdir in sdirs:
        skey = _resolve_state_key(sdir)
        # In-process legitimate scan_lease() context (never spoofable via disk files).
        with _LEASE_LOCK:
            if _LOCAL_ACTIVE_LEASES.get(skey, 0) > 0:
                _LAST_VERIFIED_LEASE_END[skey] = mono_now
                return True
        if not sdir.is_dir():
            continue
        try:
            with os.scandir(sdir) as it:
                for entry in it:
                    if not _SCAN_LEASE_NAME_RE.fullmatch(entry.name):
                        continue
                    lpath = Path(entry.path)
                    try:
                        raw = _read_private_file(lpath, 512)
                        doc = json.loads(raw.decode("ascii"))
                        pid = doc.get("pid")
                        start = doc.get("starttime")
                        ts = doc.get("ts")
                        state = doc.get("state", "active")
                        if (type(pid) is not int or type(start) is not int
                                or not isinstance(ts, (int, float))):
                            continue
                        # Never trust unauthenticated disk-based "grace" lease files!
                        if state != "active":
                            with suppress(OSError):
                                lpath.unlink()
                            continue
                        # Never trust a disk lease file claiming our own PID!
                        if pid == my_pid:
                            continue
                        if now - ts > _LEASE_MAX_AGE or ts > now + 5.0 or proc_starttime(pid) != start:
                            with suppress(OSError):
                                lpath.unlink()
                            continue
                        if is_hearthav_scan_process(pid, uid=uid):
                            with _LEASE_LOCK:
                                _LAST_VERIFIED_LEASE_END[skey] = mono_now
                            return True
                    except (OSError, ValueError, UnicodeDecodeError):
                        continue
        except OSError:
            continue
        if allow_grace:
            with _LEASE_LOCK:
                last_end = _LAST_VERIFIED_LEASE_END.get(skey)
                if last_end is not None:
                    if mono_now - last_end <= _LEASE_GRACE_AGE:
                        return True
                    _LAST_VERIFIED_LEASE_END.pop(skey, None)
    return False
