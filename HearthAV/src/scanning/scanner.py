# SPDX-License-Identifier: GPL-2.0-only
"""File access, native scanner lifecycle, and local review rules."""
import contextlib
from dataclasses import dataclass
import errno
import gzip
import hashlib
import threading
import zlib
import inspection
import mountpolicy
import functools
import os
from pathlib import Path
import pwd
import re
import self_identity
import socket
import stat
import subprocess
import tempfile
import time

# Preserve existing scanner imports while sharing file checks with other callers.
from scan_files import (documents_target, identity_error as _identity_error, pinned, regular,
                        stamp, user_dirs as _user_dirs)
from state_fs import DESKTOP_INSTALL, HERE, HOME, STATE, ensure_state_dir
LIMIT = 256 * 1024 * 1024
SAMPLE = 512 * 1024
STALE = 72 * 3600
PRIORITY = {"match": 0, "review": 1, "change": 2, "error": 3, "limit": 4}
STARTUP = tuple(HOME / p for p in (
    ".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".bashrc.d",
    ".zshrc", ".zprofile", ".config/fish/config.fish", ".ssh/authorized_keys", ".ssh/config",
    ".config/autostart", ".config/systemd/user", ".local/share/systemd/user",
    ".config/environment.d", ".xprofile", ".xinitrc", ".pam_environment", ".xsession",
    ".xsessionrc", ".local/share/dbus-1/services", ".config/systemd/user-generators",
    ".local/share/systemd/user-generators", ".config/autostart-scripts",
    ".local/share/gnome-shell/extensions", ".config/gnome-session/sessions",
    ".config/git/config", ".claude/hooks", ".claude/CLAUDE.md",
    ".claude/settings.json", ".claude/settings.local.json", ".claude.json",
    ".cursor/rules", ".cursor/mcp.json", ".config/Cursor/User/settings.json",
    ".config/Claude/claude_desktop_config.json", ".config/Code/User/mcp.json",
    ".codex/config.toml", ".gemini/settings.json",
)) + tuple(Path(p) for p in ("/etc/ld.so.preload", "/etc/cron.d", "/etc/crontab",
                            "/etc/xdg/autostart", "/etc/systemd/system"))


def downloads_target(home, config_open=None):
    """Parse a bounded location for diagnostics. Does not authorize a response."""
    path = _user_dirs(home, strict="DOWNLOAD", config_open=config_open).get("DOWNLOAD", home / "Downloads")
    if path.is_relative_to(mountpolicy.BASE):
        return path
    parts = path.relative_to(home).parts
    if not parts or any(p.startswith(".") for p in parts) or len(os.fsencode(path)) >= 4096:
        raise ValueError("Unsupported Downloads folder")
    return path


def response_root(*, home=None, config_open=None):
    """Only an eligible home folder or the verified, fixed admin profile can opt in."""
    home = HOME if home is None else home
    try:
        path = downloads_target(home, config_open)
        if path.is_relative_to(mountpolicy.BASE):
            if path != mountpolicy.downloads():
                return None
            mountpolicy.verify()
        return path
    except (OSError, ValueError):
        pass
    return None


def xdg_dirs(*names, home=None):
    home = HOME if home is None else home
    try:
        paths = _user_dirs(home)
    except (OSError, ValueError):
        paths = {}
    out = []
    for name in names:
        key = "DOWNLOAD" if name == "Downloads" else name.upper()
        path = paths.get(key, home / name)
        if path not in (home, Path("/"), Path("//")) and path not in out:
            out.append(path)
    return out


def desktop_dirs():
    return xdg_dirs("Downloads", "Desktop") + [HOME / ".local/bin"]


def covers_home(paths):
    """Use the same lexical roots as walk for the home scan notice."""
    return any(HOME.is_relative_to(os.path.abspath(Path(p).expanduser())) for p in paths)


def safe(value):
    """Quote nonprintable characters, including terminal controls and bidi overrides."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


TIMESHIFT_SNAPSHOT_NAMES = frozenset({
    "snapshots", "snapshots-boot", "snapshots-daily", "snapshots-hourly",
    "snapshots-monthly", "snapshots-ondemand", "snapshots-weekly",
})

VIRTUAL_FS_TYPES = frozenset({
    "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
    "tracefs", "debugfs", "securityfs", "pstore", "bpf", "efivarfs",
    "autofs", "fuse.gvfsd-fuse", "fuse.portal", "fusectl",
    "configfs", "mqueue", "hugetlbfs", "binfmt_misc", "nsfs",
})
_MOUNT_OCTAL_RE = re.compile(r"\\([0-7]{3})")
_MOUNTINFO_CACHE_LOCK = threading.Lock()
_MOUNTINFO_CACHE_TTL = 2.0
_MOUNTINFO_CACHE: tuple[float, frozenset[Path], frozenset[Path]] | None = None
_WALK_MAX_OPEN_DEPTH = 64


def _unescape_mount_path(raw: str) -> str:
    return _MOUNT_OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _mountinfo_snapshot() -> tuple[frozenset[Path], frozenset[Path]]:
    """Return cached (virtual_fs_mounts, all_mounts) parsed from /proc/self/mountinfo (2s TTL)."""
    global _MOUNTINFO_CACHE
    now = time.monotonic()
    with _MOUNTINFO_CACHE_LOCK:
        cached = _MOUNTINFO_CACHE
        if cached is not None and cached[0] > now:
            return cached[1], cached[2]
    virtual_mounts: set[Path] = set()
    all_mounts: set[Path] = set()
    snap_root = Path("/snap")
    try:
        raw = Path("/proc/self/mountinfo").read_text("utf-8", "surrogateescape")
    except OSError:
        return frozenset(), frozenset()
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lfields = left.split(" ")
        rfields = right.split(" ")
        if len(lfields) < 5 or not rfields:
            continue
        fstype = rfields[0]
        mp_str = _unescape_mount_path(lfields[4])
        if not mp_str.startswith("/"):
            continue
        mp = Path(mp_str)
        all_mounts.add(mp)
        if fstype in VIRTUAL_FS_TYPES:
            virtual_mounts.add(mp)
        elif fstype == "squashfs" and (mp == snap_root or mp.is_relative_to(snap_root)):
            virtual_mounts.add(mp)
    v_frozen = frozenset(virtual_mounts)
    a_frozen = frozenset(all_mounts)
    with _MOUNTINFO_CACHE_LOCK:
        _MOUNTINFO_CACHE = (now + _MOUNTINFO_CACHE_TTL, v_frozen, a_frozen)
    return v_frozen, a_frozen


def _virtual_fs_mountpoints() -> frozenset[Path]:
    """Read /proc/self/mountinfo and return mountpoints of virtual/pseudo/snap filesystems."""
    return _mountinfo_snapshot()[0]


def _has_active_mount_at_or_under(path: Path, mountpoints: frozenset[Path] | None = None) -> bool:
    """Return True iff path itself or a child beneath it is an active mountpoint in mountinfo."""
    mounts = _mountinfo_snapshot()[1] if mountpoints is None else mountpoints
    for mp in mounts:
        if mp == path or mp.is_relative_to(path):
            return True
    return False


def is_timeshift_snapshot_dir(path, st, *, require_mount=False, mountpoints=None):
    """Identify canonical root-owned Timeshift snapshot trees to avoid duplicate OS backup scans.

    Supports /, /mnt, /media, and multi-distro udisks2 /run/media/<user>/<drive> layouts.
    When require_mount=True (used by walk()), verifies /run/timeshift actually hosts an
    active mountpoint before skipping so an unmounted spoof dir is never blindly excluded.
    """
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
        return False
    parts = path.parts
    if len(parts) >= 3 and parts[0] == "/":
        if parts[1] == "run" and parts[2] == "timeshift" and len(parts) == 3:
            if require_mount:
                return _has_active_mount_at_or_under(path, mountpoints)
            return True
        if parts[1] in ("timeshift", "timeshift-btrfs") and parts[2] in TIMESHIFT_SNAPSHOT_NAMES and len(parts) == 3:
            return True
        if (parts[1] in ("mnt", "media") and len(parts) >= 5
                and parts[-2] in ("timeshift", "timeshift-btrfs") and parts[-1] in TIMESHIFT_SNAPSHOT_NAMES):
            return True
        if (parts[1] == "run" and parts[2] == "media" and len(parts) >= 6
                and parts[-2] in ("timeshift", "timeshift-btrfs") and parts[-1] in TIMESHIFT_SNAPSHOT_NAMES):
            return True
    return False


def walk(root, error, watch=None, *, optional=False, links=False, dirs_only=False, on_limit=None):
    """Yield (path, lstat). Step from open parent dir_fd (O(N)), never follow symlinks."""
    root = Path(os.path.abspath(root))
    external_vault = mountpolicy.quarantine()
    state_quarantine = STATE / "quarantine"
    if root.is_relative_to(state_quarantine) or root.is_relative_to(external_vault):
        return
    decoy_records = self_identity.managed_decoy_records()
    active_skip_roots = frozenset(
        sr for sr in self_identity.hearthav_skip_roots()
        if root != sr and not root.is_relative_to(sr)
    )
    virtual_mounts = _virtual_fs_mountpoints()
    all_mounts = _mountinfo_snapshot()[1]
    active_virtual_mounts = frozenset(
        mp for mp in virtual_mounts
        if root != mp and not root.is_relative_to(mp)
    )
    skip_dirs = active_skip_roots | active_virtual_mounts
    active_state_dirs = self_identity.state_directories()
    if STATE not in active_state_dirs:
        active_state_dirs = (*active_state_dirs, STATE)

    def _note_timeshift_skip(skipped_path: Path):
        if on_limit is not None:
            on_limit(skipped_path, inspection.TIMESHIFT_SKIPPED)
        elif not dirs_only:
            error(skipped_path, inspection.TIMESHIFT_SKIPPED)

    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    reopen_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NONBLOCK
    stack: list[tuple[Path, int, object, int]] = []
    deferred: list[Path] = []

    def _open_pinned_dir(target: Path, depth: int):
        node = pinned(target)
        try:
            st = os.fstat(node)
            if target != root and is_timeshift_snapshot_dir(
                target, st, require_mount=True, mountpoints=all_mounts
            ):
                _note_timeshift_skip(target)
                return None
            if stat.S_ISDIR(st.st_mode):
                dfd = os.open(f"/proc/self/fd/{node}", reopen_flags)
                try:
                    return (target, dfd, st, depth)
                except BaseException:
                    os.close(dfd)
                    raise
            return (target, -1, st, depth)
        finally:
            os.close(node)

    try:
        try:
            opened = _open_pinned_dir(root, 0)
        except FileNotFoundError:
            if not optional:
                error(root, "path does not exist")
            return
        except OSError as exc:
            error(root, exc.strerror)
            return
        if opened is None:
            return
        rpath, rfd, rst, rdepth = opened
        if rfd < 0:
            if stat.S_ISREG(rst.st_mode):
                yield rpath, rst
            elif links and stat.S_ISLNK(rst.st_mode):
                yield rpath, rst
            else:
                error(rpath, "skipped symbolic link or special file")
            return

        if watch:
            watch(rpath, f"/proc/self/fd/{rfd}")
            if dirs_only:
                yield rpath, rst
        try:
            rit = os.scandir(rfd)
        except OSError as exc:
            os.close(rfd)
            error(rpath, exc.strerror)
            return
        stack.append((rpath, rfd, rit, rdepth))

        while stack or deferred:
            if not stack:
                next_path = deferred.pop()
                if next_path.is_relative_to(state_quarantine) or next_path.is_relative_to(external_vault):
                    continue
                if next_path != root and next_path in skip_dirs:
                    continue
                try:
                    opened = _open_pinned_dir(next_path, 0)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    error(next_path, exc.strerror)
                    continue
                if opened is None:
                    continue
                dpath, dfd, dst, ddepth = opened
                if dfd < 0:
                    continue
                if watch:
                    watch(dpath, f"/proc/self/fd/{dfd}")
                    if dirs_only:
                        yield dpath, dst
                try:
                    dit = os.scandir(dfd)
                except OSError as exc:
                    os.close(dfd)
                    error(dpath, exc.strerror)
                    continue
                stack.append((dpath, dfd, dit, ddepth))
                continue

            cur_path, cur_fd, it, depth = stack[-1]
            try:
                item = next(it, None)
            except OSError as exc:
                it.close()
                os.close(cur_fd)
                stack.pop()
                error(cur_path, exc.strerror)
                continue
            if item is None:
                it.close()
                os.close(cur_fd)
                stack.pop()
                continue

            child = cur_path / item.name
            if child.is_relative_to(state_quarantine) or child.is_relative_to(external_vault):
                continue
            if child != root and child in skip_dirs:
                continue
            try:
                if dirs_only and not item.is_dir(follow_symlinks=False):
                    continue
                info = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if child != root and is_timeshift_snapshot_dir(
                        child, info, require_mount=True, mountpoints=all_mounts
                    ):
                        _note_timeshift_skip(child)
                        continue
                    if depth >= _WALK_MAX_OPEN_DEPTH:
                        deferred.append(child)
                        continue
                    try:
                        child_fd = os.open(item.name, open_flags, dir_fd=cur_fd)
                    except OSError as exc:
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            deferred.append(child)
                            continue
                        if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):
                            continue
                        error(child, exc.strerror)
                        continue
                    try:
                        child_st = os.fstat(child_fd)
                        if watch:
                            watch(child, f"/proc/self/fd/{child_fd}")
                            if dirs_only:
                                yield child, child_st
                        child_it = os.scandir(child_fd)
                    except OSError as exc:
                        os.close(child_fd)
                        error(child, exc.strerror)
                        continue
                    except BaseException:
                        os.close(child_fd)
                        raise
                    stack.append((child, child_fd, child_it, depth + 1))
                elif stat.S_ISREG(info.st_mode):
                    if (self_identity.is_hearthav_state_artifact(child, active_state_dirs)
                            or self_identity.is_managed_decoy_stat(info, decoy_records, path=child)):
                        continue
                    yield child, info
                elif links and stat.S_ISLNK(info.st_mode):
                    yield child, info
            except FileNotFoundError:
                continue
            except OSError as exc:
                error(child, exc.strerror)
    finally:
        while stack:
            _, fd_open, it_open, _ = stack.pop()
            try:
                it_open.close()
            finally:
                os.close(fd_open)


def digest(fd, size):
    h = hashlib.sha256()
    pos = 0
    while pos < size:
        chunk = os.pread(fd, min(1048576, size-pos), pos)
        if not chunk:
            raise OSError("file changed while hashing")
        h.update(chunk)
        pos += len(chunk)
    return h.hexdigest()


def _engine_bin():
    direct = HERE / "hearth-engine"
    if direct.is_file():
        return direct
    for root in (HERE, HERE.parent.parent if HERE.parent.name == "src" else HERE):
        cand = root / "prebuilt" / "hearth-engine"
        if cand.is_file():
            return cand
    return direct


@functools.lru_cache(maxsize=1)
def database_directory():
    if HERE == Path("/usr/lib/hearthav"):
        return Path("/var/lib/clamav")
    path = Path(subprocess.check_output([str(_engine_bin()), "--database-directory"],
                cwd="/",env={"PATH":"/usr/bin:/bin","LANG":"C"},timeout=5,text=True).strip())
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise RuntimeError("Invalid ClamAV database path")
    return path


def current_definitions(timestamp):
    """Allow one hour of clock skew and strictly less than 72 hours of age."""
    return (type(timestamp) in (int, float) and 0 < timestamp < 2**63
            and -3600 <= time.time() - timestamp < STALE)


def database_stamp():
    parts = []
    for base in ("main", "daily", "bytecode"):
        for ext in ("cvd", "cld"):
            p = database_directory() / f"{base}.{ext}"
            try:
                parts.append((p.name, stamp(p.stat())))
            except FileNotFoundError:
                continue
    return tuple(parts)


def missing_definitions(stamps):
    """Keep all identities for reload checks. Require a usable file per list."""
    present = {name for name, (_, _, size, _, _, mode) in stamps if size > 0 and stat.S_ISREG(mode)}
    return [base for base in ("main", "daily", "bytecode")
            if not any(f"{base}.{ext}" in present for ext in ("cvd", "cld"))]


def _load_probe():
    """Keep read-only status and maintenance clients independent of parser startup."""
    import hearthprobe
    return hearthprobe


class _ScanChannel:
    """One socket, one reader, at most one outstanding descriptor."""

    small_only = False

    def __init__(self, sock, db, info):
        self.sock = sock
        self.db = db
        self.info = info

    def receive(self):
        packet = self.sock.recv(1024)
        if not packet:
            raise RuntimeError("ClamAV worker stopped. Check available memory, the database and the service log.")
        return packet.decode("utf-8", "replace")

    def scan(self, fd):
        if self.sock.fileno() < 0:
            raise RuntimeError("ClamAV connection closed")
        try:
            socket.send_fds(self.sock, [b"S"], [fd])
            result = self.receive()
        except (OSError, RuntimeError) as exc:
            # Replies have no request ID. A late verdict must never be
            # accepted as confirmation of a subsequent file in the batch.
            self.sock.close()
            raise RuntimeError(f"ClamAV communication failure ({exc})") from exc
        if result == "OK":
            return None
        if result == "LAYER STORES":
            return "review", inspection.LAYER_STORES
        if result == "LAYER CHANGES":
            return "review", inspection.LAYER_CHANGES
        if result == "LAYER PARTIAL":
            return "limit", inspection.LAYER_PARTIAL
        kind, _, message = result.partition(" ")
        if kind == "ERR":
            return "error", "ClamAV could not finish scanning. " + message
        if kind not in ("HIT", "REVIEW") or not message:
            self.sock.close()
            raise RuntimeError("invalid ClamAV scan response")
        if message.startswith(("Heuristics.Encrypted", "Heuristics.Limits", "Heuristics.Max")):
            return "limit", "ClamAV could not fully inspect this file. " + message
        level = "review" if kind == "REVIEW" or message.startswith(("Heuristics.", "PUA.")) else "match"
        return level, "ClamAV · " + message


class Engine(_ScanChannel):
    _daily = False
    _pattern = False

    def __init__(self, *, startup_check=None, startup_timeout=120, live=False):
        self.proc = self.sock = self.tmp = self.priority = None
        self.info = {}
        if live and self._daily:
            raise ValueError("A confirmation worker cannot serve live scans")
        try:
            self.db = database_stamp()
            missing = missing_definitions(self.db)
            if missing:
                detail = "Missing or unusable ClamAV threat lists (" + ", ".join(missing) + "). "
                if HERE == Path("/opt/hearthav") and (HERE / "image.id").is_file():
                    raise RuntimeError(detail + "Connect to the internet and reopen HearthAV.")
                raise RuntimeError(detail + "Check FreshClam and retry the scan.")
            self.tmp = tempfile.TemporaryDirectory(prefix="hearthav-", dir="/tmp")
            self.sock, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
            with child, contextlib.ExitStack() as stack:
                command = [str(_engine_bin()), self.tmp.name]
                shared = ()
                if self._daily:
                    command.append("--daily-pattern" if self._pattern else "--daily-hash")
                elif live:
                    # An exhausted descriptor budget is no reason to drop
                    # the primary scan. No request has been submitted yet.
                    try:
                        parent, extra = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    except OSError:
                        pass
                    else:
                        stack.enter_context(extra)
                        self.priority = _ScanChannel(parent, self.db, self.info)
                        self.priority.small_only = True
                        shared = (extra.fileno(),)
                        command.extend(("--monitor", str(extra.fileno())))
                self.proc = subprocess.Popen(
                    command, stdin=child, stderr=subprocess.DEVNULL if self._daily else None,
                    stdout=subprocess.DEVNULL, cwd=self.tmp.name, pass_fds=shared,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": self.tmp.name})
                if isinstance(getattr(self.proc, "pid", None), int):
                    self_identity.register_child(self.proc.pid)
            # The native child can load signatures while we initialize the
            # Python parsers. Require both within the original startup budget.
            budget = 15 if self._daily else startup_timeout
            deadline = time.monotonic() + budget
            expired = f"ClamAV startup timed out after {budget:g} s. Check system load and available memory."
            try:
                _load_probe()
            except (ImportError, SyntaxError) as exc:
                raise RuntimeError("Could not load the inspection modules.") from exc
            if startup_check is not None:
                # Observe monitor shutdown or a warm responder losing consent,
                # its parent or memory headroom. Preserve the overall deadline.
                import select
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(expired)
                    if select.select([self.sock], [], [], min(remaining, 1))[0]:
                        break
                    startup_check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(expired)
            self.sock.settimeout(remaining)
            try:
                reply = self.receive().split()
            except TimeoutError as exc:
                raise TimeoutError(expired) from exc
            if self._daily:
                protocol = "READY-NDB" if self._pattern else "READY-HSB"
                if len(reply) != 7 or reply[0] != protocol or not reply[1].startswith("1.5."):
                    raise RuntimeError("unsupported daily worker")
                self.feature = int(reply[6])
            elif len(reply) != 6 or (reply[0] != "READY" and
                                     (reply[0] != "READY-LIVE" or self.priority is None)):
                raise RuntimeError("invalid ClamAV startup response")
            if self.priority is not None:
                if reply[0] == "READY-LIVE":
                    self.priority.sock.settimeout(80)
                else:
                    self.priority.sock.close()
                    self.priority = None
            self.info.update(engine=reply[1], signatures=int(reply[2]), database=int(reply[3]),
                             db_time=int(reply[4]), landlock=int(reply[5]))
            if live:
                self.info["live_channel"] = self.priority is not None
            self.sock.settimeout(15 if self._daily else 80)
        except BaseException:
            # A child loading definitions cannot yet observe a closed socket.
            # Cancel only our unready child, then use the usual bounded reap.
            if self.proc is not None and self.proc.poll() is None:
                with contextlib.suppress(OSError):
                    self.proc.terminate()
            self.close()
            raise

    def cancel(self):
        """Unblock in-flight calls. Only the owning scan thread closes and reaps."""
        for channel in (self, self.priority):
            if channel is not None:
                with contextlib.suppress(OSError):
                    channel.sock.shutdown(socket.SHUT_RDWR)

    def close(self):
        if self.priority is not None:
            self.priority.sock.close()
        if self.sock:
            self.sock.close()
        if self.proc:
            pid = getattr(self.proc, "pid", None)
            try:
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            finally:
                if isinstance(pid, int):
                    self_identity.unregister_child(pid)
        if self.tmp:
            self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


DAILY = Path("/var/lib/clamav/daily.cld")


def _daily_owners():
    owners = [0]
    for name in ("clamav", "clamupdate", "vscan"):
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            continue
        if 0 < uid < 1000 and uid not in owners:
            owners.append(uid)
    return tuple(owners)


def _daily_path():
    # Never guess which of two simultaneous versions libclamav would use.
    choices = [p for p in (DAILY, DAILY.with_suffix(".cvd")) if os.path.lexists(p)]
    if len(choices) != 1:
        raise ValueError("Missing or ambiguous daily database")
    return choices[0]


def _daily_identity():
    """Only the fixed system database and its trusted updater can supply signatures."""
    owners = _daily_owners()
    if database_directory() != DAILY.parent:
        raise ValueError("Unsupported daily database layout")
    parents = []
    for folder in reversed(DAILY.parents):
        st = folder.lstat()
        allowed = owners if folder == DAILY.parent else owners[:1]
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in allowed or st.st_mode & 0o022:
            raise ValueError("Untrusted database directory")
        parents.append((st.st_dev, st.st_ino, st.st_uid, st.st_mode))
    path = _daily_path()
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in owners
            or st.st_mode & 0o7022 or not 0 < st.st_size <= 512 * 1024**2):
        raise ValueError("Untrusted daily database")
    return tuple(parents), stamp(st), path.name


def _daily_records(fd, length, table=b"daily.hsb"):
    """Bound compressed input and expanded bytes. Keep only the selected members."""
    if not 512 < length <= 512 * 1024**2 or table not in (b"daily.hsb", b"daily.ndb"):
        raise ValueError("Unsupported daily database")
    with open(f"/proc/self/fd/{fd}", "rb") as stream:
        stream.seek(512)
        if os.pread(fd, 2, 512) != b"\x1f\x8b":
            return _daily_members(stream, table, length - 512)
        try:
            with gzip.GzipFile(fileobj=stream) as archive:
                return _daily_members(archive, table, None)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("Invalid compressed daily archive") from exc


def _daily_members(stream, table, length):
    limits = {b"daily.info": 65536, table: (2 if table == b"daily.ndb" else 16) * 1024**2}
    members, selected = {}, {}
    pos = 0
    while True:
        block = stream.read(512)
        if not block:
            break
        if len(block) != 512 or len(members) >= 512 or block[156:] != bytes(356):
            raise ValueError("Unsupported daily archive")
        name = block[:100].rstrip(b"\0")
        size = int(block[124:136].rstrip(b"\0"), 8)
        checksum = int(block[148:156].rstrip(b"\0"), 8)
        if (not re.fullmatch(rb"[a-zA-Z0-9._-]{1,99}", name) or name in members
                or checksum != sum(block[:148]) + 8 * 32 or size < 0):
            raise ValueError("Ambiguous database member")
        members[name] = size
        pos += 512 + (size + 511) // 512 * 512
        if pos > 512 * 1024**2 or length is not None and pos > length:
            raise ValueError("Daily archive exceeds bounds")
        if name in limits:
            if not 0 < size <= limits[name]:
                raise ValueError("Missing or oversized database member")
            data = stream.read(size)
            if len(data) != size or not data.endswith(b"\n"):
                raise ValueError("Incomplete database member")
            selected[name] = data
        # Forward only. GzipFile.seek discards skipped data in bounded chunks.
        offset = pos if length is None else pos + 512
        if stream.seek(offset) != offset:
            raise ValueError("Truncated daily database")
    if ((length is not None and pos != length) or selected.keys() != limits.keys()
            or {n for n in members if n.endswith(b".info")} != {b"daily.info"}):
        raise ValueError("Unsupported database manifest")
    info = selected[b"daily.info"].splitlines()
    if len(info) < 3 or not info[-1].startswith(b"DSIG:"):
        raise ValueError("Missing database signature")
    header = info[0].split(b":")
    if len(header) != 9 or header[0] != b"ClamAV-VDB":
        raise ValueError("Malformed daily header")
    files = {}
    for line in info[1:-1]:
        name, size, digest_hex = line.split(b":")
        if name in files or name not in members or members[name] != int(size):
            raise ValueError("Incomplete daily database")
        files[name] = digest_hex
    if any(name != table and name.lower().endswith(table[5:]) for name in members):
        raise ValueError("Ambiguous daily signature family")
    data = selected[table]
    if files.get(table) != hashlib.sha256(data).hexdigest().encode():
        raise ValueError("Daily member hash mismatch")
    return int(header[2]), int(header[8]), int(header[4]), b"\n" + data


def _daily_snapshot(table=b"daily.hsb"):
    identity = _daily_identity()
    with regular(_daily_path()) as fd:
        if stamp(os.fstat(fd)) != identity[1]:
            raise ValueError("Daily database replaced")
        version, created, min_feature, data = _daily_records(fd, identity[1][2], table)
        if identity != _daily_identity() or not -3600 <= time.time() - created < STALE:
            raise ValueError("Daily database stale or changed")
    return identity, version, created, min_feature, data


def _exact_record(data, sha, reason, *, size=None, feature=None):
    # .hsb is a mixed format. Ignore MD5, SHA-1, wildcard sizes, duplicate
    # records and rules with unsupported version ranges.
    if type(sha) is not str or not re.fullmatch("[0-9a-f]{64}", sha):
        return False
    prefix = b"\n" + sha.encode() + b":"
    offset = data.find(prefix)
    if offset == -1 or data.rfind(prefix) != offset:
        return False
    start = offset + len(prefix)
    end = data.find(b"\n", start, start + 256)
    if end == -1:
        return False
    match = re.fullmatch(rb"([1-9][0-9]{0,8}):([A-Za-z0-9_.-]{1,180})(?::([0-9]{1,4}))?", data[start:end])
    return bool(match and not match[2].startswith((b"Heuristics.", b"PUA."))
                and (size is None or size == int(match[1]))
                and (feature is None or feature >= int(match[3] or 0))
                and reason == "ClamAV · " + match[2].decode("ascii"))


def daily_candidate(sha, reason):
    """Cheap preflight hint only. It never authenticates a signature."""
    try:
        return _exact_record(_daily_snapshot()[-1], sha, reason)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return False


class DailyEngine(Engine):
    """Independent confirmation only. Never use a miss as a clean verdict."""
    _daily = True
    _table = b"daily.hsb"

    def __init__(self, *, startup_check=None):
        self.identity, version, created, minimum, self.records = _daily_snapshot(self._table)
        super().__init__(startup_check=startup_check)
        try:
            if (version != self.info["database"] or created != self.info["db_time"]
                    or not 0 < minimum <= self.feature):
                raise ValueError("Daily worker version mismatch")
            self.current()
        except BaseException:
            self.close()
            raise

    def current(self):
        if (self.proc.poll() is not None or self.sock.fileno() < 0 or self.identity != _daily_identity()
                or database_stamp() != self.db or not current_definitions(self.info.get("db_time"))):
            raise ValueError("Daily worker or database changed")

    def supports(self, sha, reason):
        return _exact_record(self.records, sha, reason, feature=self.feature)

    def scan(self, fd):
        self.current()
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= LIMIT:
            return None
        result = super().scan(fd)
        if not result or result[0] != "match":
            return None
        actual = digest(fd, before.st_size)
        self.current()
        if (stamp(os.fstat(fd)) == stamp(before)
                and _exact_record(self.records, actual, result[1], size=before.st_size, feature=self.feature)):
            return result
        return None


def _pattern_record(data, sha, reason):
    """Return an unambiguous literal for a single generic or PE-targeted rule."""
    if (type(sha) is not str or not re.fullmatch("[0-9a-f]{64}", sha)
            or type(reason) is not str or not re.fullmatch(
                r"ClamAV · (?!Heuristics\.|PUA\.)[A-Za-z0-9_.-]{1,180}", reason)):
        return None
    prefix = b"\n" + reason.removeprefix("ClamAV · ").encode("ascii") + b":"
    offset = data.find(prefix)
    if offset == -1 or data.rfind(prefix) != offset:
        return None
    start = offset + len(prefix)
    end = data.find(b"\n", start, start + 8200)
    if end == -1:
        return None
    # No modifiers, relative offsets, ranges, wildcards in the body, subsigs
    # or version conditions. Let libclamav alone apply target type semantics.
    literal = re.fullmatch(rb"[01]:\*:([0-9a-fA-F]{64,8192})", data[start:end])
    if not literal or len(literal[1]) % 2:
        return None
    return bytes.fromhex(literal[1].decode("ascii"))


def daily_pattern_candidate(sha, reason):
    """A preflight hint only. No pattern or decision leaves this process."""
    try:
        return _pattern_record(_daily_snapshot(b"daily.ndb")[-1], sha, reason) is not None
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return False


class DailyPatternEngine(DailyEngine):
    """Confirm a specific whole-file digest and a signed top-level literal."""
    _pattern = True
    _table = b"daily.ndb"
    _expected = None
    MAX_BYTES = 16 * 1024**2

    def supports(self, sha, reason):
        self._expected = None
        literal = _pattern_record(self.records, sha, reason)
        if literal is None:
            return False
        self._expected = sha, reason, literal
        return True

    def scan(self, fd):
        expected, self._expected = self._expected, None
        if expected is None:
            return None
        sha, reason, literal = expected
        self.current()
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not len(literal) <= before.st_size <= self.MAX_BYTES:
            return None
        # The sandbox receives only a read-only file descriptor. Neither the
        # previous verdict nor its rule name is supplied to the native worker.
        result = Engine.scan(self, fd)
        if result != ("match", reason):
            return None
        data = os.pread(fd, before.st_size, 0)
        self.current()
        if (len(data) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and hashlib.sha256(data).hexdigest() == sha and literal in data):
            return result
        return None


DOC = {".jpg", ".jpeg", ".png", ".pdf", ".doc", ".docx", ".txt", ".gif",
       ".xls", ".xlsx", ".mp3", ".mp4", ".odt", ".webp", ".csv"}
SCRIPT = {".sh", ".py", ".pyw", ".bash", ".zsh", ".pl", ".rb", ".js", ".vbs", ".ps1",
          ".desktop", ".service", ".pth", ".fish", ".command", ".mjs", ".cjs", ".php", ".timer", ".lua", ".ts", ".jsx",
          ".tsx", ".psm1", ".hta", ".ksh", ".zshrc", ".pyz", ".tcl", ".cmd"}
DOWNLOAD = re.compile(rb"\b(?:curl|wget)\b")
PIPE = re.compile(rb"\|\s{0,24}(?:sudo\s{1,8})?(?:/[\w/.-]{1,128}/)?(?:ba|da|z)?sh\b")
DECODE = re.compile(
    rb"b64decode|b32decode|b85decode|a85decode|frombase64string|fromhex\(|fromcharcode\(|base64\s{1,10}(?:-d|--decode)|\batob\("
    rb"|(?:zlib|lzma|bz2|gzip)\.decompress\(|marshal\.loads\(|codecs\.decode\(|rot_?13|raw_unicode_escape"
    rb"|(?:map|join)\([^\n]{0,32}\bchr\b"
    rb"|\bchr\([ \t]{0,4}[0-9]{1,3}[ \t]{0,4}\)[ \t]{0,8}[+,][ \t]{0,8}chr\("
)
EXEC = re.compile(rb"\b(?:eval|exec|invoke-expression|iex|new function)\b|child_process|subprocess\.")
_DYNAMIC_EXEC = re.compile(
    rb"(?<![\w.])(?:eval|exec)[ \t]{0,12}(?:\(|['\"`$])"
    rb"|(?<![\w.])(?:invoke-expression|iex|new function)\b|child_process"
    rb"|\[scriptblock\]::create[ \t]{0,4}\("
)
_DYNAMIC_EXEC_CMD = re.compile(
    rb"(?<![\w.])(?:eval|exec|invoke-expression|iex|new function)\b|child_process"
    rb"|\[scriptblock\]::create[ \t]{0,4}\("
)
_DECL_EXEC_PREFIX = re.compile(rb"(?:^|[\s;])(?:async[ \t]+)?(?:def|function|fn|func|sub)[ \t]+$")
_BUILTINS_DYN_EXEC = re.compile(
    rb"(?:\b(?:getattr|vars)[ \t]{0,4}\([ \t]{0,4}(?:__builtins__|builtins)\b"
    rb"|(?:__builtins__|builtins)(?:\.__dict__|[ \t]*\[)[ \t]*['\"](?:exec|eval|__import__)['\"]"
    rb"|\bimport_module[ \t]{0,4}\([^\n]{1,120}\)[\s\S]{0,200}\bgetattr[ \t]{0,4}\()"
)
_SUBPROCESS_CALL = re.compile(
    rb"subprocess\.(?:run|popen|call|check_output|check_call|getoutput|getstatusoutput)[ \t]*\("
)
_SUBPROCESS_RISKY_CTX = re.compile(
    rb"\bshell[ \t]*=[ \t]*true\b"
    rb"|['\"]-(?:c|e|ec|enc|encodedcommand|command)['\"]"
    rb"|\bstdin[ \t]*=[ \t]*subprocess\.pipe\b"
    rb"|\binput[ \t]*="
    rb"|/(?:tmp|dev/shm|var/tmp)/"
)
_SUBPROCESS_SH_BIN = re.compile(rb"['\"](?:/(?:usr/)?bin/)?(?:ba|da|z)?sh['\"]")
_SUBPROCESS_VAR_ARG = re.compile(rb"^([a-z_][a-z0-9_]{0,31})(?:[ \t]*,|[ \t]*$)")
_CONST_ARGV_LIST_B = re.compile(
    rb"[\[(][ \t]*(?:['\"][^'\"\n]{1,120}['\"][ \t]*,[ \t]*)*['\"][^'\"\n]{1,120}['\"][ \t]*,?[ \t]*[\])]"
)
_NON_SHELL_CODE_EXTS = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".rs", ".c", ".h", ".cc", ".cpp", ".go", ".java",
})
_HOST_EXEC_SINK_B = re.compile(
    rb"(?:\bos\.(?:system|popen|exec\w*)[ \t]*\(|\bpty\.spawn|\bchild_process\b"
    rb"|\bcommand::new[ \t]*\(|\bimport_module[ \t]*\(|\b__import__[ \t]*\(|\bgetattr[ \t]*\("
    rb"|\bopen[ \t]*\([^)\n]{1,100}['\"][wa]|\.(?:write|write_text|write_bytes)[ \t]*\(|\bwritefile(?:sync)?[ \t]*\()"
)
_PROSE_DOC_EXTS = frozenset({".md", ".markdown", ".rst", ".txt"})
_HASH_COMMENT_EXTS = frozenset({
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".pl", ".rb",
    ".ps1", ".psm1", ".r", ".yaml", ".yml", ".toml",
})
_SLASH_COMMENT_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".php", ".rs", ".c", ".h", ".cc", ".cpp", ".go", ".java"})
_HASH_COMMENT_NAMES = frozenset({"makefile", "dockerfile"})
_PY_COMMENT_RE = re.compile(rb"(?m)^[ \t]*(?:#(?!!)|>>>[ \t])[^\n]*")
_HASH_COMMENT_RE = re.compile(rb"(?m)^[ \t]*#(?!!)[^\n]*")
_SLASH_COMMENT_RE = re.compile(rb"(?m)^[ \t]*//[^\n]*")
_BLOCK_COMMENT_B = re.compile(rb"/\*[\s\S]{0,8192}?\*/")
OUTBOUND = re.compile(
    rb"requests\.(?:post|put)\b|httpx\.(?:post|put)\b|webhook|send_document|\.sendall\(|\.upload_file\(|\.sendfile\("
    rb"|curlopt_(?:post|postfields|upload|put)\b|net::http(?:\.post|::(?:post|put))\b|(?:post|put)async[ \t]*\("
    rb"|\|[ \t]{0,4}(?:/(?:usr/)?bin/)?(?:nc|ncat|netcat)[ \t]+(?:-[a-z0-9]+[ \t]+)*[a-z0-9._:-]{3,80}[ \t]+\d{1,5}\b"
)
TRANSFER = re.compile(rb"\bcurl\b[^\n]{0,300}[ \t](?:--data|--upload-file|--json|--form|-[dft][ \t@])")
HTTP_UPLOAD = re.compile(
    rb"(?:urlopen|(?:urllib\.request\.)?request)\([^\n]{0,256}\bdata\s*=|\.request\([ \t]*['\"](?:post|put)['\"]"
    rb"|\bhttps?\.request[ \t]*[\({][^\n]{0,220}\bmethod[ \t]*=[ \t]*['\"](?:post|put)['\"]"
    rb"|(?:http::tiny|lwp::)[^\n]{0,80}->(?:post|post_form|put)[ \t]*\("
)
SECRETS = re.compile(rb"\.npmrc|\.pypirc|\.docker/config\.json|\.kube/config|\.config/gh/hosts|\.git-credentials|\.azure/|\.config/gcloud|\.netrc|login data|\.ssh/id_|key4\.db|\.aws/credentials|wallet\.dat|logins\.json|cookies\.sqlite|secret-tool|\.local/share/keyrings|\.local/share/kwalletd|kwallet-query|(?:google-chrome|chromium|bravesoftware/brave-browser|microsoft-edge|vivaldi)/[^/\n]{1,64}/(?:cookies|local state)|\.kdbx\b|bitwarden|1password|\.password-store|private-keys-v1\.d")
_SECRETS_LITERALS = (
    b".npmrc", b".pypirc", b".docker/config.json", b".kube/config",
    b".config/gh/hosts", b".git-credentials", b".azure/", b".config/gcloud",
    b".netrc", b"login data", b".ssh/id_", b"key4.db",
    b".aws/credentials", b"wallet.dat", b"logins.json", b"cookies.sqlite",
    b"secret-tool", b".local/share/keyrings", b".local/share/kwalletd", b"kwallet-query",
    b"local state", b".kdbx", b"bitwarden", b"1password", b".password-store",
    b"private-keys-v1.d",
)
REMOTE = re.compile(rb"\b(?:curl|wget)\b|https?://|urlopen\(|requests\.get\(|get(?:string|bytearray|stream)?async[ \t]*\(|httpclient\b")
PERSIST = re.compile(rb"\.config/autostart|systemctl\s{1,24}--user|authorized_keys|\.bashrc|crontab\b")
_PERSIST_HINTS = (b".config/autostart", b"systemctl", b"authorized_keys", b".bashrc", b"crontab")
TEMP = re.compile(rb"/(?:dev/shm|var/tmp|tmp)/")
LOADER = re.compile(rb"(?:\bld_preload\b|\bmemfd_create\b|\bfexecve\b|/proc/self/fd/)")


DEVELOPMENT = (
    "package.json", "mcp.json", ".mcp.json", "settings.json", "settings.local.json",
    ".claude.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
    "pyproject.toml", "config.toml", "devcontainer.json", ".devcontainer.json", ".envrc",
)
AGENT_FILES = {
    "mcp.json", ".mcp.json", "settings.local.json", ".claude.json",
    "claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json",
    "claude.md", "agents.md", "gemini.md", "skill.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md",
}
AGENT_DIRS = {".codex", ".gemini", ".claude", ".cursor"}
_AGENT_COMMENT_PAYLOAD = re.compile(
    rb"\b(?:curl|wget|base64|eval|exec|bash|python3?)\b|\.ssh/|\.aws/|key4\.db|webhook"
)
_MAX_AGENT_COMMENTS = 256
_MAX_AGENT_COMMENT_LEN = 4096
STARTUP_NAMES = {".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zprofile",
                 ".zshenv", "config.fish", ".xprofile", ".xinitrc", ".pam_environment", ".xsession",
                 ".xsessionrc", "crontab", "authorized_keys", "ld.so.preload"}
TEXT_BUDGET = 8 * SAMPLE
ARCHIVE_BUDGET = 8 * SAMPLE
BINARY_BUDGET = 16 * SAMPLE
_ARCHIVE_MAGICS = (
    b"PK\x03\x04",
    b"\x1f\x8b\x08",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"!<arch>\n",
    b"070701",
    b"070702",
)
_ARCHIVE_EXTS = frozenset({
    ".zip", ".whl", ".jar", ".pyz", ".tar", ".gz", ".tgz",
    ".bz2", ".xz", ".zst", ".zstd", ".deb", ".ar", ".cpio",
})


def _is_archive_sample(path, head):
    """Recognize supported archive containers by header magic or archive extension."""
    if head.startswith(_ARCHIVE_MAGICS):
        return True
    if len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar "):
        return True
    return path.suffix.lower() in _ARCHIVE_EXTS


def _has_agent_comment(content):
    """Find closed HTML comments in strict O(n) without backtracking on unclosed tokens."""
    first = content.find(b"<!--")
    if first == -1:
        return False
    prev_end = first
    pos = first + 4
    checked = 0
    steps = 0
    max_steps = _MAX_AGENT_COMMENTS * 4
    while checked < _MAX_AGENT_COMMENTS and steps < max_steps:
        steps += 1
        end = content.find(b"-->", pos)
        if end == -1:
            return False
        lo = max(prev_end, end - _MAX_AGENT_COMMENT_LEN)
        start = content.find(b"<!--", lo, end)
        if start == -1:
            next_open = content.find(b"<!--", end + 3)
            if next_open == -1:
                return False
            prev_end = next_open
            pos = next_open + 4
            continue
        checked += 1
        if _AGENT_COMMENT_PAYLOAD.search(content, start + 4, end):
            return True
        prev_end = end + 3
        pos = end + 3
    return False


def _is_agent_config(path):
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name in AGENT_FILES or suffix == ".mdc":
        return True
    parts = {p.lower() for p in path.parts[:-1]}
    if parts & AGENT_DIRS and suffix in (".json", ".toml", ".md", ".mdc", ".yaml", ".yml"):
        return True
    return False


def _scriptlike(path, data, mode):
    if (path.suffix.lower() in SCRIPT or mode & 0o111 or path in STARTUP
            or path.name in STARTUP_NAMES or path.parent.name in ("cron.d", "profile.d")
            or path.name in DEVELOPMENT or _is_agent_config(path) or data.startswith(b"#!")):
        return True
    start = data[:4096].removeprefix(b"\xef\xbb\xbf").lstrip()
    if path.suffix.lower() == ".json" and any(k in start for k in (
        b'"mcpServers"', b'"mcp_servers"', b'"PreToolUse"', b'"PostToolUse"',
        b'"UserPromptSubmit"', b'"SessionStart"', b'"postCreateCommand"', b'"initializeCommand"',
    )):
        return True
    return start.startswith((b"#!", b"[Desktop Entry]", b"<?php", b"import ", b"from ",
                             b"const ", b"require(", b"var ", b"function ", b"<script"))


def _download_pipe(content):
    if b"|" not in content or b"sh" not in content or not (b"curl" in content or b"wget" in content):
        return False
    for end in PIPE.finditer(content):
        pos = end.start()
        lower = max(0, pos-2052)
        start = max(lower, content.rfind(b"\n", lower, pos)+1, content.rfind(b"|", lower, pos)+1)
        if DOWNLOAD.search(content, start, pos):
            return True
    return False


def _call_arg_slice(content, open_paren_end, limit=384):
    """Return bounded bytes inside a balanced function-call argument list."""
    end = min(len(content), open_paren_end + limit)
    depth = 1
    i = open_paren_end
    while i < end:
        byte = content[i]
        if byte == 40:  # '('
            depth += 1
        elif byte == 41:  # ')'
            depth -= 1
            if depth == 0:
                return content[open_paren_end:i]
        i += 1
    return content[open_paren_end:end]


def _has_dynamic_exec_call(content, *, is_command=False):
    """Detect dynamic exec/eval/reflection sinks while excluding `.eval()`, `.exec()`, and `def eval()`."""
    if any(k in content for k in (b"eval", b"exec", b"iex", b"invoke-expression",
                                  b"new function", b"child_process", b"scriptblock")):
        pattern = _DYNAMIC_EXEC_CMD if is_command else _DYNAMIC_EXEC
        for m in pattern.finditer(content):
            pre = content[max(0, m.start() - 28):m.start()]
            if pre.endswith((b".", b"->", b"::")) or _DECL_EXEC_PREFIX.search(pre):
                continue
            return True
    if (b"builtins" in content or b"import_module" in content) and _BUILTINS_DYN_EXEC.search(content):
        return True
    return False


def _is_const_argv_var(content, var_name, call_pos):
    """Return True if `var_name` is assigned a safe constant string-list argv before `call_pos`."""
    pat = re.compile(rb"(?m)^[ \t]*" + re.escape(var_name) + rb"[ \t]*=[ \t]*([\[(][^\n]{2,256}[\])])")
    found = None
    for m in pat.finditer(content, 0, call_pos):
        found = m.group(1)
    if found is None:
        return False
    return bool(
        _CONST_ARGV_LIST_B.fullmatch(found)
        and not _SUBPROCESS_RISKY_CTX.search(found)
        and not _SUBPROCESS_SH_BIN.search(found)
        and not DECODE.search(found)
    )


def _has_dynamic_subprocess(content):
    """Distinguish dynamic/shell subprocess execution from benign fixed argv lists."""
    checked = 0
    for match in _SUBPROCESS_CALL.finditer(content):
        checked += 1
        if checked > 32:
            break
        call = match.group(0)
        if b"getoutput" in call or b"getstatusoutput" in call:
            return True
        args = _call_arg_slice(content, match.end())
        if _SUBPROCESS_RISKY_CTX.search(args) or DECODE.search(args):
            return True
        stripped = args.lstrip()
        if stripped.startswith(b"args="):
            stripped = stripped[5:].lstrip()
        if not stripped:
            continue
        if stripped[:1] not in (b"[", b"("):
            vm = _SUBPROCESS_VAR_ARG.match(stripped)
            if vm and _is_const_argv_var(content, vm.group(1), match.start()):
                continue
            return True
        inner = stripped[1:].lstrip()
        if inner and inner[:1] not in (b"'", b'"'):
            return True
        if _SUBPROCESS_SH_BIN.search(args):
            return True
    return False


def _strip_comments_bounded(data, rx, *markers):
    """Apply a full-line comment regex only through the last line containing a marker."""
    last = max((data.rfind(m) for m in markers), default=-1)
    if last == -1:
        return data
    nl = data.find(b"\n", last)
    if nl == -1 or nl >= len(data) - 64:
        return rx.sub(b"", data, count=65536)
    return rx.sub(b"", data[:nl], count=65536) + data[nl:]


def _strip_script_comments(path, data, script):
    """Strip bounded full-line comments and Python docstrings while preserving line-1 shebangs."""
    suffix = path.suffix.lower()
    if suffix in (".py", ".pyw") or (script and b"python" in data[:256].lower().partition(b"\n")[0]):
        data = inspection.strip_python_docstrings_bytes(data)
        return _strip_comments_bounded(data, _PY_COMMENT_RE, b"#", b">>>")
    if suffix in _SLASH_COMMENT_EXTS:
        if b"/*" in data:
            data = _BLOCK_COMMENT_B.sub(b" ", data, count=4096)
        data = _strip_comments_bounded(data, _SLASH_COMMENT_RE, b"//")
        if suffix == ".php":
            data = _strip_comments_bounded(data, _HASH_COMMENT_RE, b"#")
        return data
    if suffix in _HASH_COMMENT_EXTS or path.name.lower() in _HASH_COMMENT_NAMES or script:
        return _strip_comments_bounded(data, _HASH_COMMENT_RE, b"#")
    return data


def _script_rules(path, content, launcher, *, is_command=False):
    suffix = path.suffix.lower()
    name_low = path.name.lower()
    developer = path.name in DEVELOPMENT
    agent_cfg = _is_agent_config(path)
    agent_comment_hit = agent_cfg and _has_agent_comment(content)
    if agent_cfg and (name_low in ("claude.md", "agents.md", "skill.md", "copilot-instructions.md") or suffix in (".md", ".markdown", ".mdc")):
        content = inspection.strip_defensive_md_backticks(content)
    # Literal gates avoid paying for every regular expression on every byte.
    decode = (any(k in content for k in (b"64", b"b32decode", b"b85decode", b"a85decode",
                                         b"fromhex", b"fromcharcode", b"atob", b"decompress",
                                         b"marshal.loads", b"codecs.decode",
                                         b"rot_13", b"rot13", b"raw_unicode_escape", b"chr"))
              and DECODE.search(content))
    execute = _has_dynamic_exec_call(content, is_command=is_command) or (b"subprocess." in content and _has_dynamic_subprocess(content))
    pipe = _download_pipe(content)
    if pipe and not is_command and suffix in _NON_SHELL_CODE_EXTS and not (execute or _HOST_EXEC_SINK_B.search(content)):
        pipe = False
    outbound = (any(k in content for k in (b"requests.", b"httpx.", b"webhook", b"send", b"upload",
                                           b"curlopt_", b"net::http", b"async(", b"nc ", b"ncat", b"netcat"))
                and OUTBOUND.search(content))
    if not outbound and b"curl" in content:
        outbound = TRANSFER.search(content)
    if not outbound and (b"urlopen(" in content or b"request(" in content or b"request{" in content or b"->post" in content or b"->put" in content):
        outbound = HTTP_UPLOAD.search(content)
    secrets = inspection.has_non_existence_secret(content, _SECRETS_LITERALS)
    remote = (any(k in content for k in (b"curl", b"wget", b"http", b"urlopen", b"requests.get", b"async("))
              and REMOTE.search(content))
    loader = (any(k in content for k in (b"ld_preload", b"memfd_create", b"fexecve", b"/proc/self/fd/"))
              and LOADER.search(content))
    findings = []
    # Combinations only. Ordinary packaging hooks and local tool configs are common.
    hook = (suffix == ".pth" and re.search(rb"(?m)^import[ \t]",content)) or path.name in (
        "sitecustomize.py", "usercustomize.py")
    if hook and (remote or secrets or decode or execute or TEMP.search(content)):
        findings.append("Python startup hook with high-risk behavior")
    if path.name == "package.json" and re.search(
        rb'"(?:preinstall|install|postinstall|prepare|prepack|postpack|prepublish|prepublishonly)"\s*:\s*"[^"\n]{0,600}(?:curl\b|wget\b|base64\b|https?://|/(?:tmp|var/tmp|dev/shm)/)',
        content,
    ):
        findings.append("Package installation hook with download or decoding indicators")
    if (developer or agent_cfg or suffix == ".json") and (
        inspection.is_susp_mcp_command(content, temp_match=TEMP.search(content), decode=decode, pipe=pipe, outbound=outbound, remote=remote)
        or (name_low in ("devcontainer.json", ".devcontainer.json") and inspection.is_susp_devcontainer_hook(content))
    ):
        findings.append("Agent configuration launches a temporary or encoded command")
    if agent_cfg and (
            agent_comment_hit
            or ((name_low in ("claude.md", "agents.md", "gemini.md", "skill.md", "copilot-instructions.md") or suffix == ".mdc") and (
                pipe or (secrets and (outbound or remote)) or (decode and (remote or execute or pipe))
            ))
    ):
        findings.append(inspection.AGENT_HIJACK)
    if inspection.imds_harvest(content):
        findings.append(inspection.IMDS_HARVEST)
    if inspection.reverse_shell(content):
        findings.append(inspection.REVERSE_SHELL)
    if (b"os.environ" in content or b"process.env" in content) and outbound and (
            b"token" in content or b"api_key" in content) and (hook or decode or secrets):
        findings.append("Combines token discovery and outbound transfer indicators")
    if pipe:
        findings.append("Contains a download-to-shell pattern, possibly in an example")
    if decode and execute:
        findings.append("Combines decoding with dynamic code execution")
    if secrets and outbound:
        findings.append("References private credential stores and outbound data transfer")
    if (b"os.walk(" in content or b"os.scandir(" in content or b".rglob(" in content) and (
            b".encrypt(" in content or b"encryptor(" in content or b"chacha20" in content):
        if b".unlink(" in content or b"os.remove(" in content:
            findings.append("Combines recursive file search, encryption and deletion")
        elif inspection.has_inplace_crypto_rewrite(content):
            findings.append(inspection.RECURSIVE_WRITE)
    if remote and any(k in content for k in _PERSIST_HINTS) and PERSIST.search(content) and (
            re.search(rb"\bchmod[ \t]|\bsystemctl\b[^\n]{0,80}\benable\b|(?<!>)>>(?!>)[ \t]*[^ \t\d]", content)):
        findings.append("References remote access and changes to startup or login settings")
    if loader and (TEMP.search(content) or remote):
        findings.append("Unusual code loading with temporary paths or remote content")
    if execute and (b"urlopen(" in content or b"requests.get(" in content or b"fetch(" in content or b"getstringasync(" in content) and (
            _has_dynamic_exec_call(content, is_command=is_command)):
        findings.append(inspection.REMOTE_CODE)
    if secrets and (b"zipfile" in content or b"tarfile" in content or b"archiver(" in content) and (
            inspection.multiple_stores(content) or b"shutil.copy" in content or b"copyfile(" in content):
        findings.append(inspection.SECRET_BUNDLE)
    if launcher or suffix in (".desktop", ".service"):
        for line in re.finditer(rb"(?m)^[ \t]*(?:exec|execstart|execstartpre)=[^\n\r]*", content):
            line = line.group()
            if TEMP.search(line) or DECODE.search(line) or re.search(rb"\b(?:curl|wget)\b", line):
                findings.append("Launcher invokes a temporary path, downloader or decoder")
                break
    return findings


def rules(path, data, mode, *, command=False):
    """Explain combinations of indicators. Neither import nor evaluate the bytes."""
    suffix = path.suffix.lower()
    findings = []
    binary = data.startswith((b"\x7fELF", b"MZ"))
    script = data.startswith(b"#!")
    if not command:
        if suffix in DOC and (binary or script):
            findings.append("Executable content disguised as a document or picture")
        if (suffix in SCRIPT | {".exe", ".appimage", ".bin"} and
                path.with_suffix("").suffix.lower() in DOC):
            findings.append("Document name with a second, executable extension")
        if any(c in path.name for c in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"):
            findings.append("Filename contains a text-direction override")
    if binary:
        findings.extend(inspection.binary(data))
        return findings
    if not command and suffix in _PROSE_DOC_EXTS and not script and not _is_agent_config(path):
        start = data[:4096].removeprefix(b"\xef\xbb\xbf").lstrip()
        if not start.startswith((b"<?php", b"<script", b"[Desktop Entry]")):
            return findings
    if not (command or _scriptlike(path, data, mode)):
        return findings
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", "ignore").encode()
    if not command:
        data = _strip_script_comments(path, data, script)
    launcher = data[:4096].lstrip().startswith(b"[Desktop Entry]")
    findings.extend(_script_rules(path, data.lower(), launcher, is_command=command))
    projected = inspection.normalized(data)
    if suffix in (".sh", ".bash", ".zsh", ".ksh", ".dash") or (
        script and any(k in data[:128].lower().partition(b"\n")[0] for k in (b"sh", b"bash", b"zsh", b"dash", b"ksh"))
    ):
        projected = inspection.fold_shell_word_escapes(projected)
    if projected != data:
        extra = [r for r in _script_rules(path, projected.lower(), launcher, is_command=command) if r not in findings]
        if extra:
            findings.extend([inspection.OBSCURED, *extra])
    for embedded in inspection.literals(projected):
        extra = _script_rules(path, embedded.lower(), launcher, is_command=True)
        if extra:
            findings.extend([inspection.EMBEDDED, *extra])
    return list(dict.fromkeys(findings))


def _read_at(fd, length, offset):
    chunk = os.pread(fd, length, offset)
    if len(chunk) != length:
        raise OSError("Short read during heuristic inspection")
    return chunk


def _samples(path, fd, st):
    size = st.st_size
    head = _read_at(fd, min(SAMPLE, size), 0)
    if size <= SAMPLE:
        return head, head, None
    if head.startswith((b"\x7fELF", b"MZ")):
        budget, gap = BINARY_BUDGET, inspection.BINARY_GAP
    elif head.startswith((b"\x00asm\x01\x00\x00\x00", b"\xca\xfe\xba\xbe", b"\x1bLua", b"\x1bLJ")) or (
        len(head) >= 4 and head[2:4] == b"\r\n" and 3000 <= int.from_bytes(head[:2], "little") <= 3800
    ):
        budget, gap = TEXT_BUDGET, inspection.BINARY_GAP
    elif _is_archive_sample(path, head):
        archive_cap = SAMPLE if SAMPLE < 512 * 1024 else ARCHIVE_BUDGET
        gap = "Over 256 MiB. Only the initial heuristic sample was read." if size > LIMIT else None
        if size <= archive_cap:
            return head, head + _read_at(fd, size - SAMPLE, SAMPLE), None
        if size > SAMPLE + 65536 and head.startswith(b"PK\x03\x04"):
            tail = _read_at(fd, 65536, size - 65536)
            return head, head + tail, gap
        return head, head, gap
    elif _scriptlike(path, head, st.st_mode):
        budget, gap = TEXT_BUDGET, inspection.SCRIPT_GAP
    elif head.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-")):
        gap = "Over 256 MiB. Only the initial heuristic sample was read." if size > LIMIT else None
        if size <= 2 * SAMPLE + 1:
            return head, head + _read_at(fd, size - SAMPLE, SAMPLE), gap
        tail = _read_at(fd, SAMPLE, size - SAMPLE)
        return head, head + b"\n" + tail, gap
    else:
        gap = "Over 256 MiB. Only the initial heuristic sample was read." if size > LIMIT else None
        return head, head, gap
    if size > LIMIT:
        gap = inspection.OVERSIZE
    if size <= budget:
        return head, head + _read_at(fd, size - SAMPLE, SAMPLE), None
    # Preserve both ends. Even alignment also preserves UTF-16 byte order.
    width = budget // 8
    chunks = [head + _read_at(fd, width - SAMPLE, SAMPLE) if width > SAMPLE else head]
    for i in range(1, 8):
        offset = ((size - width) * i // 7) & ~1
        chunks.append(_read_at(fd, width + (size % 2 if i == 7 else 0), offset))
    # A line boundary prevents a gap from synthesizing a newly contiguous token.
    separator = b"\n\x00" if head.startswith(b"\xff\xfe") else (
        b"\x00\n" if head.startswith(b"\xfe\xff") else b"\n")
    return head, separator.join(chunks), gap


def _rule_hits(path, content, mode):
    """A parser exception must not bypass other checks or disclose the input."""
    try:
        return [("review", reason) for reason in rules(path, content, mode)]
    except Exception:
        return [("error", inspection.RULES_FAILED)]


_PROBE_CORRUPT_TOKENS = (
    "truncated",
    "corrupt",
    "invalid_header",
    "decode_error",
    "decode_failed",
    "zip_directory_incomplete",
    "malformed",
    "tar_end_unverified",
    "tar_header_checksum",
    "zip_lfh_oob",
    "zip_lfh_bad_magic",
    "zip_header_mismatch",
    "zip_invalid_lzma",
    "zip_size_mismatch",
    "zip_crc_mismatch",
    "ar_bad_header_magic",
    "ar_bad_size",
    "cpio_bad_hex_header",
    "cpio_namesize_invalid",
    "cpio_end_unverified",
)
_SPECIFIC_ARCHIVE_LIMITS = frozenset({
    inspection.ARCHIVE_LOCKED,
    inspection.PROBE_BOMB,
    inspection.PROBE_CODEC,
    inspection.PROBE_DEPTH,
})
_METADATA_ONLY_REVIEWS = frozenset({
    "Document name with a second, executable extension",
    "Filename contains a text-direction override",
    "Executable content disguised as a document or picture",
    inspection.ARCHIVE_STORES,
})
_REDUNDANT_PROBE_BY_RULE = {
    inspection.ARCHIVE_STORES: frozenset({inspection.ARCHIVE_NAMES}),
    "References private credential stores and outbound data transfer": frozenset({inspection.PROBE_CRED_EXFIL}),
}


def _map_probe_limits(limits):
    """Map HearthProbe machine limit codes to specific human-readable coverage constants."""
    sampled = any(str(lim).lower() in ("archive:sampled", "file:sampled") for lim in limits)
    size_capped = any(
        "member_size_capped" in str(lim).lower() or "read_capped" in str(lim).lower()
        for lim in limits
    )
    mapped = []
    for raw in limits:
        code = str(raw).lower()
        if "encrypted" in code or "password" in code:
            reason = inspection.ARCHIVE_LOCKED
        elif "ratio_exceeded" in code or "bomb_ratio_exceeded" in code:
            reason = inspection.PROBE_BOMB
        elif (
            "unsupported_method" in code
            or "unsupported_codec" in code
            or "decoder_unavailable" in code
        ):
            reason = inspection.PROBE_CODEC
        elif (
            "max_depth" in code
            or "max_members" in code
            or "max_extracted" in code
            or "max_cd_entries" in code
            or "max_total_extracted" in code
            or "entries_capped" in code
            or code.startswith("budget:")
        ):
            reason = inspection.PROBE_DEPTH
        elif (
            "member_size_capped" in code
            or "read_capped" in code
            or "oversize" in code
            or code in ("archive:sampled", "file:sampled")
            or code.startswith(("engine:max_stage1_budget", "engine:recovered_bytes_capped"))
        ):
            reason = inspection.PROBE_OVERSIZE
        elif not code.startswith("stage1:") and any(tok in code for tok in _PROBE_CORRUPT_TOKENS):
            if sampled:
                reason = inspection.PROBE_OVERSIZE
            elif size_capped and code in (
                "archive:tar_member_truncated",
                "archive:tar_end_unverified",
                "archive:zip_size_mismatch",
            ):
                reason = inspection.PROBE_OVERSIZE
            else:
                reason = inspection.PROBE_CORRUPT
        else:
            reason = inspection.PROBE_PARTIAL
        if reason not in mapped:
            mapped.append(reason)
    return mapped


def _probe(path, fd, st, head, content, gap, *, probe_cache=None):
    """Translate optional parser output without exposing untrusted member names."""
    try:
        # Only the live monitor supplies early reviews. Never reuse a full
        # review for a sample or substitute it for the signature pass.
        cached = None
        if probe_cache is not None and gap is None and st.st_size == len(content):
            cached = probe_cache.get(path, stamp(st), data=content)
        if cached is None:
            limits = []
            reasons = _load_probe().inspect_fd(path, fd, st, head, content, gap=gap, limits=limits)
        else:
            reasons, limits = cached
        hits = [("review", reason) for reason in reasons]
    except Exception:
        # A parser failure belongs to this file. Keep the independent signature pass.
        return [("error", inspection.PROBE_FAILED)]
    for reason in _map_probe_limits(limits):
        hits.append(("limit", reason))
    return hits


def _elf_probe_slice(fd, st, head, content):
    """Return contiguous head/PHT slice for ELF structural checks (never concat EOF tail)."""
    target_len = min(st.st_size, 2 * 1024 * 1024)
    if fd < 0 or target_len <= len(head):
        return content[:BINARY_BUDGET // 8]
    try:
        return head + _read_at(fd, target_len - len(head), len(head))
    except (OSError, MemoryError):
        return content[:BINARY_BUDGET // 8]


def _elf_tail_polyglot_hits(path, fd, st, head, gap):
    """Inspect bounded 64 KiB EOF tail separately for sampled ELFs."""
    target_len = 2 * 1024 * 1024
    if not (gap and head.startswith(b"\x7fELF")) or fd < 0 or st.st_size <= target_len:
        return []
    tail_len = min(65536, st.st_size - target_len)
    try:
        tail = _read_at(fd, tail_len, st.st_size - tail_len)
    except (OSError, MemoryError):
        return []
    if not tail:
        return []
    try:
        return [("review", reason) for reason in _load_probe().inspect_bytes(path, tail, raw_size=len(tail))]
    except Exception:
        return []


def _static(path, fd, st, *, offline=False, probe_cache=None):
    try:
        head, content, gap = _samples(path, fd, st)
    except MemoryError:
        return [("error", inspection.STATIC_READ_FAILED)], None
    findings = _rule_hits(path, content, st.st_mode)
    seen = {reason for _, reason in findings}
    archive_incomplete = False
    wider_inventory = False
    if st.st_size <= LIMIT and (head.startswith(b"PK\x03\x04") or path.suffix.lower() in (".zip", ".pyz")):
        is_zip_candidate = (
            head.startswith(b"PK\x03\x04")
            or path.suffix.lower() == ".zip"
            or (path.suffix.lower() == ".pyz" and head.startswith(b"#!") and b"PK\x03\x04" in head[:512])
        )
        if is_zip_candidate:
            try:
                directory = inspection.archive_inventory(fd, st.st_size, head, extended=offline, with_span=True)
                if directory is None:
                    raise OSError(inspection.ARCHIVE_PARTIAL)
                stores, locked, wider_inventory = directory
                if locked:
                    findings.append(("limit", inspection.ARCHIVE_LOCKED))
                if stores:
                    if inspection.ARCHIVE_STORES not in seen:
                        findings.append(("review", inspection.ARCHIVE_STORES))
                        seen.add(inspection.ARCHIVE_STORES)
            except Exception as exc:
                # A short read or an unsupported layout is a known coverage limit.
                # An unexpected parser failure must not be cached as an ordinary limit.
                archive_incomplete = True
                level = "limit" if isinstance(exc, OSError) else "error"
                findings.append((level, inspection.ARCHIVE_PARTIAL))
    probe_hits = []
    # The ZIP inventory deliberately recognizes fewer layouts than the
    # container reader. Retain its gap when a separate parser can still
    # examine the complete buffer.
    complete_buffer = not gap and st.st_size == len(content)
    # For sampled ELFs (> 8 MiB), pass a clean contiguous head slice (up to 2 MiB)
    # to HearthProbe rather than newline-stitched discontinuous windows that corrupt
    # ELF program/section header offsets.
    probe_content = _elf_probe_slice(fd, st, head, content) if (gap and head.startswith(b"\x7fELF")) else content
    # Always fuse deep HearthProbe findings with static rules whenever we have
    # a complete buffer or archive directory metadata succeeded, preventing a
    # single shallow rule hit from masking deeper threats or specific limits.
    if complete_buffer or not archive_incomplete:
        probe_hits = _probe(path, fd, st, head, probe_content, gap, probe_cache=probe_cache)
        probe_hits.extend(_elf_tail_polyglot_hits(path, fd, st, head, gap))
    # Keep the exact original samples and their findings. In the offline
    # environment apply binary rules to all bytes up to the signature ceiling.
    # HearthProbe retains its separate bounded parser budget. Only retire a
    # sampling gap after both the contiguous read and extra pass succeed.
    if offline and gap and ((gap == inspection.BINARY_GAP and st.st_size <= LIMIT)
                            or (gap == inspection.SCRIPT_GAP and st.st_size <= 8 * 1024**2)):
        try:
            full = _read_at(fd, st.st_size, 0)
            extra = _rule_hits(path, full, st.st_mode)
            full_probe = _probe(path, fd, st, head, full, None)
        except (OSError, MemoryError):
            pass  # Keep sample evidence and gap. The signature pass must still run.
        else:
            for hit in extra:
                if hit not in findings:
                    findings.append(hit)
            if not any(level == "error" for level, _ in (*extra, *full_probe)):
                # A complete retry supersedes sample-only limits, never evidence.
                probe_hits = [hit for hit in probe_hits if hit[0] == "review"]
                gap = None
            probe_hits.extend(full_probe)
    if (complete_buffer and ("limit", inspection.ARCHIVE_PARTIAL) in findings
            and any(level == "limit" and reason in _SPECIFIC_ARCHIVE_LIMITS for level, reason in probe_hits)):
        findings = [hit for hit in findings if hit != ("limit", inspection.ARCHIVE_PARTIAL)]
    redundant_probe = set()
    has_body_review = False
    for level, reason in findings:
        if level == "review":
            redundant_probe.update(_REDUNDANT_PROBE_BY_RULE.get(reason, ()))
            if reason not in _METADATA_ONLY_REVIEWS:
                has_body_review = True
    for hit in probe_hits:
        if hit[0] == "review":
            if hit[1] in redundant_probe:
                continue
            if hit[1] == inspection.PROBE_CAPABILITY and has_body_review:
                continue
        if hit not in findings:
            findings.append(hit)
    if gap:
        findings.append(("limit", gap))
    return findings, head


def append_offline_signature(findings, item):
    """Keep one explicit gap for the same locked payload, even if ClamAV is silent."""
    if item:
        locked = ("limit", inspection.ARCHIVE_LOCKED)
        if (locked in findings and item[0] == "limit"
                and item[1].endswith(" Heuristics.Encrypted.Zip")):
            findings.remove(locked)
        findings.append(item)


def inspect_static(path, fd, st, *, offline=False):
    """Static signals on an already pinned regular file. Caller verifies identity and stability."""
    return _static(path, fd, st, offline=offline)[0]


def _extra_sample(path, fd, initial, head):
    """Read a midpoint in a sampled script or the tail of another outlier."""
    if initial.st_size <= SAMPLE or head.startswith((b"\x7fELF", b"MZ")):
        return None
    offset = initial.st_size - SAMPLE
    if _scriptlike(path, head, initial.st_mode):
        if initial.st_size <= TEXT_BUDGET:
            return None  # Already covered by the first pass.
        offset //= 2
    return _read_at(fd, SAMPLE, offset)


_SAMPLING_LIMITS = frozenset({
    inspection.OVERSIZE,
    inspection.SCRIPT_GAP,
    inspection.BINARY_GAP,
    inspection.PROBE_PARTIAL,
    inspection.PROBE_OVERSIZE,
    inspection.LAYER_PARTIAL,
    "Over 256 MiB. Only the initial heuristic sample was read.",
})


def _is_sampling_limit(reason: str) -> bool:
    return (reason in _SAMPLING_LIMITS
            or "Heuristics.Limits" in reason
            or "Heuristics.Max" in reason)


@dataclass(frozen=True)
class FileInspection:
    """Read-only view of one file's ordered findings, digest and six-part stamp.

    Never stores raw sample bytes or an authorization flag. Consumers derive
    their own coverage, manual accounting and request decisions from these facts.
    """

    findings: tuple[tuple[str, str], ...]
    sha: str = ""
    stamp: tuple | None = None

    @classmethod
    def from_raw(cls, findings, sha="", file_stamp=None):
        """Build an immutable view from ordered `(level, reason)` pairs."""
        if isinstance(findings, cls) and sha == "" and file_stamp is None:
            return findings
        pairs = findings.findings if isinstance(findings, cls) else tuple(
            (level, reason) for level, reason in findings
        )
        return cls(pairs, sha, file_stamp)

    @property
    def incomplete(self) -> bool:
        return any(level in ("error", "limit") or " / incomplete: " in reason for level, reason in self.findings)

    @property
    def has_hard_error(self) -> bool:
        return any(level == "error" or " / incomplete: " in reason for level, reason in self.findings)

    @property
    def has_locked_archive(self) -> bool:
        return any(
            level == "limit" and (
                reason == inspection.ARCHIVE_LOCKED
                or "Heuristics.Encrypted" in reason
                or "encrypted" in reason.lower()
            )
            for level, reason in self.findings
        )

    @property
    def sampling_only(self) -> bool:
        if self.has_hard_error or self.has_locked_archive:
            return False
        limits = [reason for level, reason in self.findings if level == "limit"]
        return bool(limits) and all(_is_sampling_limit(reason) for reason in limits)

    @property
    def has_error(self) -> bool:
        return any(level == "error" for level, _ in self.findings)

    def has_match(self, reason: str) -> bool:
        return ("match", reason) in self.findings

    def as_tuple(self):
        return list(self.findings), self.sha, self.stamp


def incomplete(findings):
    """An unknown verdict can coexist with evidence worth showing."""
    view = findings if isinstance(findings, FileInspection) else FileInspection.from_raw(findings)
    return view.incomplete


def has_hard_error(findings) -> bool:
    """Return True if findings include any hard scan, parser, or read error."""
    view = findings if isinstance(findings, FileInspection) else FileInspection.from_raw(findings)
    return view.has_hard_error


def has_locked_archive(findings) -> bool:
    """Return True if findings include an encrypted/password-protected archive limit."""
    view = findings if isinstance(findings, FileInspection) else FileInspection.from_raw(findings)
    return view.has_locked_archive


def is_sampling_only(findings) -> bool:
    """Return True when findings are incomplete solely due to bounded-budget sampling."""
    view = findings if isinstance(findings, FileInspection) else FileInspection.from_raw(findings)
    return view.sampling_only


class ScanInterrupted(RuntimeError):
    """Earlier evidence without authority to act. The worker must still be replaced."""

    def __init__(self, error, findings):
        super().__init__(str(error))
        self.findings = tuple(findings)


class RequeueLarge(Exception):
    """The live size hint changed. Hand this file back to the main scanner."""


def _inspect_file(path, engine, observer=None, *, deep=True, triage=None, probe_cache=None) -> FileInspection:
    """Inspect a pinned regular file and return an immutable `FileInspection` view."""
    with regular(path) as fd:
        initial = os.fstat(fd)
        if initial.st_size > SAMPLE and getattr(engine, "small_only", False) is True:
            raise RequeueLarge
        try:
            findings, data = _static(path, fd, initial, probe_cache=probe_cache)
        except OSError:
            findings, data = [("error", inspection.STATIC_READ_FAILED)], None
        if 0 < initial.st_size <= LIMIT:
            try:
                if triage is not None:
                    triage(fd, initial.st_size, findings)
                else:
                    outcome = engine.scan(fd)
                    if outcome:
                        findings.append(outcome)
            except RuntimeError as exc:
                if findings:
                    raise ScanInterrupted(exc, findings) from exc
                raise
        if any(k == "review" and " / incomplete: " in reason for k, reason in findings):
            findings.append(("error", inspection.ENGINE_PARTIAL))
        first = stamp(initial)
        identity_verified = False
        if observer is not None and data is not None and 0 < initial.st_size <= LIMIT:
            if problem := _identity_error(path, fd, first):
                return FileInspection(tuple(findings) + (("error", problem),), "", None)
            identity_verified = True
            try:
                extra = observer(path, data, initial, not findings)
            except Exception:
                # Preserve earlier evidence even when local profiling fails.
                findings.append(("error", inspection.OBSERVER_FAILED))
                extra = None
            if extra:
                findings.append(("review", extra))
                if deep:
                    identity_verified = False
                    try:
                        extra_data = _extra_sample(path, fd, initial, data)
                    except (OSError, MemoryError):
                        return FileInspection(tuple(findings) + (("error", inspection.EXTRA_UNAVAILABLE),), "", None)
                    if extra_data:
                        for hit in _rule_hits(path, extra_data, initial.st_mode):
                            if hit not in findings:
                                findings.append(hit)
        sha = ""
        failed = False
        if initial.st_size <= LIMIT and any(f[0] in ("review", "match") for f in findings):
            identity_verified = False
            try:
                sha = digest(fd, initial.st_size)
            except (OSError, MemoryError):
                # Retain any alerts already observed, without binding an action
                # to unverified bytes. Ordinary I/O failures are reported below.
                failed = True
        if not identity_verified:
            if problem := _identity_error(path, fd, first):
                return FileInspection(tuple(findings) + (("error", problem),), "", None)
        if failed:
            findings.append(("error", "File digest unavailable. Rescan required."))
            return FileInspection(tuple(findings), "", None)
        return FileInspection(tuple(findings), sha, first)


def inspect_file(path, engine, observer=None, *, deep=True, triage=None, probe_cache=None):
    """Return all findings, a hash for actionable files, and a stable metadata stamp."""
    return _inspect_file(
        path, engine, observer, deep=deep, triage=triage, probe_cache=probe_cache
    ).as_tuple()


LOW_SCAN_MEMORY = ("Not enough memory for another scanner. This check didn’t start. "
                   "Wait for background checks to finish loading or free some memory, then try again.")


def check_manual_memory():
    """Avoid displacing an active monitor with a second signature database."""
    # Offline and rescue images do not ship the desktop preflight or guard.
    import scan_preflight
    status = scan_preflight.monitor_status(STATE)
    phase = status.get("phase")
    if status["active"] and phase in ("Loading signatures", "Monitoring"):
        available = scan_preflight.memory_headroom(manual=True)
        # At first publication most of the monitor's database may still
        # be absent from both MemAvailable and cgroup accounting.
        needed = (2 if phase == "Loading signatures" else 1) * 1024**3
        if available is not None and available < needed:
            raise RuntimeError(LOW_SCAN_MEMORY)


def test_engine(*, require_current=False, progress=None):
    """Use the industry-standard, non-executable EICAR test string, built in memory."""
    import io
    import zipfile
    check_manual_memory()
    emit = progress if callable(progress) else (
        (lambda msg: print(msg, flush=True)) if progress is None else (lambda _msg: None)
    )
    data = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("test.txt", data)
    emit("Progress: 15% · Loading ClamAV threat definitions…")
    with Engine() as engine:
        if require_current and not current_definitions(engine.info["db_time"]):
            raise RuntimeError("The loaded threat list is out of date. Check FreshClam and your clock.")
        print(f"ClamAV {engine.info['engine']} · {engine.info['signatures']:,} signatures · "
              f"daily {engine.info['database']} · Landlock ABI {engine.info['landlock']}", flush=True)
        emit("Progress: 60% · Running signature test…")
        for name, content, hit in (("clean text", b"ordinary text\n", False),
                                   ("EICAR", data, True), ("ZIP with EICAR", archive.getvalue(), True)):
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "test"
                path.write_bytes(content)
                results, _, _ = inspect_file(path, engine)
                if (not hit and results) or (hit and not any(
                        k == "match" and "eicar" in m.lower() for k, m in results)):
                    raise RuntimeError(f"{name} check failed {results}")
                print("PASS", name)
        emit("Progress: 85% · Verifying nested archive rules…")
        if tuple(map(int, engine.info["engine"].split(".")[:2])) >= (1, 5):
            # Inert text fragments only. No valid program or real account data.
            for members, expected in (
                ([b"key4.db", b"requests.post("], None),
                ([b"KEY4.db requests.post("], ("review", inspection.LAYER_STORES)),
                ([b"os.walk( .encrypt( .unlink("], ("review", inspection.LAYER_CHANGES)),
                ([b"key4.db\0requests.post("], ("review", inspection.LAYER_STORES)),
                ([b"key4.db requests.post(", data], "signature"),
                ([b"fixture text"] * 257, ("limit", inspection.LAYER_PARTIAL)),
                ([b"fixture text" * 5000] * 72, ("limit", inspection.LAYER_PARTIAL)),
            ):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / "test.zip"
                    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                        for i, member in enumerate(members):
                            z.writestr(f"{i}.txt", member)
                    for _ in range(2):  # A cached clean verdict must not mask a review.
                        with regular(path) as fd:
                            actual = engine.scan(fd)
                        if expected == "signature":
                            if actual and actual[0] == "match" and "eicar" in actual[1].lower():
                                continue
                        elif actual == expected:
                            continue
                        raise RuntimeError(f"Embedded check expected {expected}, got {actual}")
            print("PASS embedded reviews, limits and signature precedence")
        if not current_definitions(engine.info["db_time"]):
            raise RuntimeError(inspection.DEFINITIONS_INVALID)
        emit("Progress: 100% · Self-test complete")
