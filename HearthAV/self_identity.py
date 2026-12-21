# SPDX-License-Identifier: GPL-2.0-only
"""Anchored self-identity, decoy inode verification, and scan-lease helpers.

Provides tamper-resistant identification of HearthAV's own verified binaries,
Python entrypoints, tracked child processes, in-process reads, cross-process
scan leases, and HMAC-verified managed decoy files. Zero imports from other
HearthAV runtime modules so every subsystem can share one security contract.
"""
from contextlib import contextmanager, suppress
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import stat
import threading
import time

_monotonic = time.monotonic

HERE = Path(__file__).resolve().parent

# Root-owned system executables that belong exclusively to HearthAV.
SYSTEM_EXECUTABLES = frozenset({
    "/usr/bin/hearth-ctl",
    "/usr/bin/hearth-sandbox",
    "/usr/lib/hearthav-core/hearthd",
    "/usr/lib/hearthav-core/hearth-scan-worker",
    "/usr/lib/hearthav-core/hearth-recovery",
    "/usr/lib/hearthav-core/hearth-feedd",
    "/usr/lib/hearthav-core/hearth-desk",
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
_LEASE_MAX_AGE = 3600.0

_CHILD_LOCK = threading.Lock()
# pid -> starttime (field 22 of /proc/<pid>/stat)
_TRACKED_CHILDREN: dict[int, int] = {}

_READ_LOCK = threading.Lock()
# (dev, ino, ctime_ns) -> active refcount
_ACTIVE_SELF_READS: dict[tuple[int, int, int], int] = {}
# (dev, ino, ctime_ns) -> monotonic expiry timestamp
_RECENT_SELF_READS: dict[tuple[int, int, int], float] = {}


def _passwd_home(uid: int | None = None) -> Path | None:
    """Resolve the user's real home directory from passwd (ignoring tampered HOME env)."""
    target_uid = os.getuid() if uid is None else uid
    try:
        pw_dir = getattr(pwd.getpwuid(target_uid), "pw_dir", "")
        if isinstance(pw_dir, str) and pw_dir.startswith("/"):
            return Path(pw_dir)
    except KeyError:
        pass
    try:
        return Path.home()
    except RuntimeError:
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

    # 2. User-installed desktop directory (~/.local/share/hearthav-desktop) or active source checkout (HERE).
    allowed_roots: list[Path] = []
    home = _passwd_home(uid)
    if home is not None:
        allowed_roots.append(home / ".local" / "share" / "hearthav-desktop")
        # Also honor HOME when tests run with a temporary HOME override.
        env_home = os.environ.get("HOME")
        if env_home and env_home.startswith("/"):
            env_app = Path(env_home) / ".local" / "share" / "hearthav-desktop"
            if env_app != allowed_roots[-1]:
                allowed_roots.append(env_app)
    with suppress(OSError):
        here_resolved = HERE.resolve(strict=True)
        # Only trust HERE if it actually contains HearthAV's core module markers.
        if (here_resolved / "guard.py").is_file() and (here_resolved / "scanner.py").is_file():
            allowed_roots.append(here_resolved)

    for candidate in allowed_roots:
        try:
            cand_res = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved == cand_res:
            # Verify the directory itself is owned by root or uid and not world/group-writable.
            try:
                st = resolved.lstat()
                if (stat.S_ISDIR(st.st_mode) and st.st_uid in (0, uid)
                        and not (st.st_mode & 0o002)):
                    # For ~/.local/share/hearthav-desktop require safe parent chain (no symlink/world-write).
                    if home is not None and resolved == (home / ".local" / "share" / "hearthav-desktop"):
                        return _dir_chain_safe(resolved, {0, uid})
                    # For repo/source checkout (HERE), ensure not world-writable and owned by root or uid.
                    return not (st.st_mode & 0o002)
            except OSError:
                return False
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


def _system_root_uids() -> frozenset[int]:
    """Return trusted system-owner UIDs (0 on host; also 65534 inside mapped user namespaces)."""
    try:
        uid = os.stat("/usr/bin").st_uid
        if uid == 65534:
            return frozenset({0, 65534})
    except OSError:
        pass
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


def _extract_python_script(cmdline: list[bytes]) -> Path | None:
    """Parse Python argv to locate the executed script path, rejecting -c/-m."""
    if len(cmdline) < 2:
        return None
    i = 1
    while i < len(cmdline):
        arg = cmdline[i]
        if not arg:
            i += 1
            continue
        if arg == b"--":
            i += 1
            break
        if arg in (b"-c", b"-m"):
            return None
        if arg in _PY_VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith(b"-") and len(arg) > 1:
            # Combined short flags such as -IB or -IBS (reject if c or m embedded).
            if not arg.startswith(b"--") and (b"c" in arg[1:] or b"m" in arg[1:]):
                return None
            i += 1
            continue
        break
    if i >= len(cmdline) or not cmdline[i]:
        return None
    try:
        script_str = os.fsdecode(cmdline[i])
    except ValueError:
        return None
    if not script_str.startswith("/"):
        return None
    return Path(script_str)


def is_hearthav_process(pid_or_proc: int | Path, *, uid: int | None = None) -> bool:
    """Cryptographically/path-anchored check for whether a process is a HearthAV component.

    Never trusts spoofable /proc/<pid>/comm values, unanchored cmdline suffixes,
    or scripts executing from /tmp, /var/tmp, /dev/shm, or ~/Downloads.
    """
    if isinstance(pid_or_proc, int):
        pid = pid_or_proc
        if pid == os.getpid() or is_tracked_child(pid):
            return True
        proc_dir = Path(f"/proc/{pid}")
    else:
        proc_dir = Path(pid_or_proc)
        try:
            pid = int(proc_dir.name)
            if pid == os.getpid() or is_tracked_child(pid):
                return True
        except ValueError:
            pid = -1

    my_uid = os.getuid() if uid is None else uid
    try:
        pst = proc_dir.lstat()
    except OSError:
        return False
    proc_uid = pst.st_uid
    if proc_uid not in (0, my_uid):
        # Allow system HearthAV service accounts (hearthd, hearth-gate, hearthav-verify, etc.)
        # only when their /proc/<pid>/exe is an exact root-owned SYSTEM_EXECUTABLES binary.
        pass

    try:
        exe = os.readlink(proc_dir / "exe")
    except OSError:
        return False
    if not exe or not exe.startswith("/") or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return False

    # 1. Exact root-owned system HearthAV executable.
    sys_uids = _system_root_uids()
    if exe in SYSTEM_EXECUTABLES:
        try:
            est = os.stat(exe)
            if stat.S_ISREG(est.st_mode) and est.st_uid in sys_uids and not (est.st_mode & 0o022):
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
                    and _is_verified_hearth_dir(exe_path.parent, my_uid)):
                return True
        except OSError:
            pass

    # 3. Verified system Python 3 executing an allowlisted HearthAV script in a verified HearthAV dir.
    if _is_trusted_python_exe(exe):
        try:
            raw_cmd = (proc_dir / "cmdline").read_bytes()
        except OSError:
            return False
        cmdline = [part for part in raw_cmd.split(b"\x00") if part]
        script = _extract_python_script(cmdline)
        if script is not None and script.name in PYTHON_ENTRYPOINTS:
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
        expiry = _monotonic() + _SELF_READ_TTL
        with _READ_LOCK:
            count = _ACTIVE_SELF_READS.get(key, 1) - 1
            if count <= 0:
                _ACTIVE_SELF_READS.pop(key, None)
            else:
                _ACTIVE_SELF_READS[key] = count
            _RECENT_SELF_READS[key] = expiry
            if len(_RECENT_SELF_READS) > 2048:
                now = _monotonic()
                for k, exp in list(_RECENT_SELF_READS.items()):
                    if exp <= now:
                        _RECENT_SELF_READS.pop(k, None)


def is_recent_self_read(dev: int, ino: int, ctime_ns: int | None = None) -> bool:
    """Return True if (dev, ino, ctime_ns) is currently or was very recently read by this process."""
    d, i = int(dev), int(ino)
    now = _monotonic()
    with _READ_LOCK:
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
    """Return all candidate user-private HearthAV state directories."""
    base = Path(os.environ.get("XDG_STATE_HOME", "") or (Path.home() / ".local" / "state"))
    return (base / "hearthav", base / "hearthav-desktop")


def managed_decoy_records(state_dirs: tuple[Path, ...] | None = None) -> dict[tuple[int, int], int | None]:
    """Return {(dev, ino): ctime_ns_or_None} for all HMAC-verified managed decoys & zombies.

    Prefers the unwatched, pathless decoy-inodes.json index so cross-process scans never
    open the inotify-watched deception.json / deception.key tripwires.
    Fail-closed: any missing key, bad permissions, symlink, or invalid HMAC
    yields an empty dict for that state dir so tampered files are ALWAYS scanned.
    """
    records: dict[tuple[int, int], int | None] = {}
    dirs = state_dirs if state_dirs is not None else state_directories()
    for sdir in dirs:
        idx_key_path = sdir / "decoy-inodes.key"
        idx_path = sdir / "decoy-inodes.json"
        if idx_path.exists() or idx_key_path.exists():
            if not (idx_path.exists() and idx_key_path.exists()):
                continue
            try:
                with suppress_self_read(idx_key_path), suppress_self_read(idx_path):
                    key = _read_private_file(idx_key_path, 128)
                    if len(key) != 32:
                        continue
                    raw = _read_private_file(idx_path, _MAX_STATE_BYTES)
                env = json.loads(raw.decode("ascii"))
                if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
                    continue
                body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
                expected = hmac.new(key, body, hashlib.sha256).hexdigest()
                mac = env.get("mac")
                if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
                    continue
                entries = env["data"].get("entries", ())
                if not isinstance(entries, list) or len(entries) > 64:
                    continue
                for row in entries:
                    if isinstance(row, list) and len(row) == 3:
                        dev, ino, ctime_ns = row
                        if type(dev) is int and type(ino) is int:
                            records[(dev, ino)] = ctime_ns if type(ctime_ns) is int else None
            except (OSError, ValueError, UnicodeDecodeError, RecursionError):
                continue
            continue

        # Fallback for legacy state dirs or test fixtures created before decoy-inodes.json,
        # strictly only when no active monitor holds monitor.lock on deception.json.
        if (sdir / "monitor.lock").exists():
            continue
        key_path = sdir / "deception.key"
        manifest_path = sdir / "deception.json"
        if not key_path.exists() or not manifest_path.exists():
            continue
        try:
            with suppress_self_read(key_path), suppress_self_read(manifest_path):
                key = _read_private_file(key_path, 128)
                if len(key) != 32:
                    continue
                raw = _read_private_file(manifest_path, _MAX_STATE_BYTES)
            env = json.loads(raw.decode("ascii"))
            if not isinstance(env, dict) or env.get("v") != 1 or not isinstance(env.get("data"), dict):
                continue
            body = json.dumps(env["data"], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
            expected = hmac.new(key, body, hashlib.sha256).hexdigest()
            mac = env.get("mac")
            if not isinstance(mac, str) or not mac.isascii() or not hmac.compare_digest(mac, expected):
                continue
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
            continue
    return records


def is_managed_decoy_stat(st: os.stat_result, records: dict[tuple[int, int], int | None]) -> bool:
    """Return True iff stat matches an untouched HMAC-verified managed decoy/zombie."""
    if not records:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        return False
    key = (st.st_dev, st.st_ino)
    if key not in records:
        return False
    expected_ctime = records[key]
    if expected_ctime is not None and st.st_ctime_ns != expected_ctime:
        return False
    return True


def hearthav_skip_roots() -> tuple[Path, ...]:
    """Return verified HearthAV state and installation directories safe to skip during scans."""
    uid = os.getuid()
    roots: list[Path] = []
    # Both system-mode and desktop-mode user state dirs (quarantine vault, logs, shadow journal).
    for sdir in state_directories():
        roots.append(sdir)
    # Root-owned system package & signature directories.
    for sroot in SYSTEM_SKIP_ROOTS:
        with suppress(OSError):
            st = sroot.lstat()
            if stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o022):
                roots.append(sroot)
    # Anchored user-installed desktop application directory.
    home = _passwd_home(uid)
    candidates = []
    if home is not None:
        candidates.append(home / ".local" / "share" / "hearthav-desktop")
    env_home = os.environ.get("HOME")
    if env_home and env_home.startswith("/"):
        env_app = Path(env_home) / ".local" / "share" / "hearthav-desktop"
        if env_app not in candidates:
            candidates.append(env_app)
    for app_dir in candidates:
        with suppress(OSError):
            st = app_dir.lstat()
            if (stat.S_ISDIR(st.st_mode) and st.st_uid == uid and not (st.st_mode & 0o022)
                    and (app_dir / "guard.py").is_file() and (app_dir / "hearthav").is_file()):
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
    lease_path = chosen / f"scan-lease-{pid}.json"
    started_ts = time.time()
    active_payload = json.dumps({"pid": pid, "starttime": start, "ts": started_ts, "state": "active"}).encode("ascii")
    created = _write_lease_file(lease_path, active_payload)
    try:
        yield
    finally:
        if created:
            # Leave a short post-scan grace marker so queued kernel inotify events
            # drained right after a fast scan exits do not trip cold-file traps.
            grace_payload = json.dumps({
                "pid": pid,
                "starttime": start,
                "ts": started_ts,
                "ended_at": time.time(),
                "state": "grace",
            }).encode("ascii")
            if not _write_lease_file(lease_path, grace_payload):
                with suppress(OSError):
                    lease_path.unlink()


def has_active_scan_lease(state_dir: Path | None = None, *, allow_grace: bool = False) -> bool:
    """Return True iff a verified HearthAV scan process currently holds a valid lease."""
    sdirs = (state_dir,) if state_dir is not None else state_directories()
    uid = os.getuid()
    now = time.time()
    for sdir in sdirs:
        if not sdir.is_dir():
            continue
        try:
            with os.scandir(sdir) as it:
                for entry in it:
                    if not (entry.name.startswith("scan-lease-") and entry.name.endswith(".json")):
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
                        if state == "grace":
                            ended_at = doc.get("ended_at")
                            if not isinstance(ended_at, (int, float)) or now - ended_at > _LEASE_GRACE_AGE or ended_at > now + 2.0:
                                with suppress(OSError):
                                    lpath.unlink()
                                continue
                            if allow_grace:
                                return True
                            continue
                        if now - ts > _LEASE_MAX_AGE or proc_starttime(pid) != start:
                            with suppress(OSError):
                                lpath.unlink()
                            continue
                        if is_hearthav_process(pid, uid=uid):
                            return True
                    except (OSError, ValueError, UnicodeDecodeError):
                        continue
        except OSError:
            continue
    return False
