# SPDX-License-Identifier: GPL-2.0-only
"""Defensive observations only. No process intervention or collection of raw arguments."""
from collections import Counter, OrderedDict, namedtuple
import ctypes
import hashlib
import adaptive
import inspection
import ipaddress
from itertools import islice
import sys
import os
from pathlib import Path
import stat
import struct
import time

from scanner import HOME, STARTUP, DOC, SECRETS, digest, regular, rules, stamp, walk
from events import save, load
from decisions import fingerprint
import mem_inspector
from mem_inspector_rules import to_immune_threat_delta
import self_identity


DOCUMENTS = DOC | {".odt", ".ods", ".pptx", ".rtf", ".zip", ".svg", ".psd", ".raw",
                   ".heic", ".md", ".xlsx", ".odg", ".odp", ".epub", ".tex", ".sql", ".db", ".sqlite", ".sqlite3",
                   ".py", ".js", ".ts", ".rs", ".go", ".c", ".cpp", ".java"}
ROUTINE = {".tmp", ".temp", ".bak", ".backup", ".old", ".part", ".partial", ".swp",
           ".crdownload", ".gpg", ".age", ".sig", ".asc", ".gz", ".xz", ".zst", ".bz2"}
CRYPTO_ROUTINE = {".gpg", ".age"}


class Changes:
    """Watch early file name and destructive bursts separately from the 10 s counter."""
    def __init__(self, emit):
        self.emit = emit
        self.threshold = 30
        self.recent = OrderedDict()
        self.last = -100
        self.fast = OrderedDict()
        self.added_suffixes = Counter()
        self.crypto_suffixes = Counter()
        self.removed_suffixes = Counter()
        self.last_fast = {}
        self.slow_window = 120
        self.slow_threshold = 45
        self.slow = OrderedDict()
        self.last_slow = -200
        self._last_entropy_at = -100.0
        self._last_entropy = 0.0
        self._last_entropy_ts = -100.0

    def warn(self, reason, path, now):
        if now - self.last_fast.get(reason, -100) > 60:
            self.emit("review", path.parent, reason)
            self.last_fast[reason] = now

    def expire_fast(self):
        _, (_, suffix, counts) = self.fast.popitem(last=False)
        counts[suffix] -= 1
        if not counts[suffix]:
            del counts[suffix]

    def remember(self, path, now, suffix, counts):
        # Added suffixes exclude document types. A given path can only
        # belong to one of these counters during its lifetime.
        if path not in self.fast:
            counts[suffix] += 1
        self.fast[path] = (now, suffix, counts)
        self.fast.move_to_end(path)
        if len(self.fast) > 128:
            self.expire_fast()

    @staticmethod
    def remember_document(history, path, now, window, capacity):
        # Retain the latest timestamp for each distinct path. Repeated saves
        # must not evict other documents from the same time window.
        while history and not 0 <= now - next(iter(history.values())) <= window:
            history.popitem(last=False)
        history[path] = now
        history.move_to_end(path)
        if len(history) > capacity:
            history.popitem(last=False)

    def record(self, path, now, mask=0):
        suffix = path.suffix.lower()
        if mask & (MOVED_TO | CLOSE_WRITE | MOVED_FROM | DELETE):
            while self.fast and now - next(iter(self.fast.values()))[0] > 2:
                self.expire_fast()
            if (mask & (MOVED_TO | CLOSE_WRITE) and suffix
                    and suffix not in DOCUMENTS and suffix not in ROUTINE
                    and path.with_suffix("").suffix.lower() in DOCUMENTS):
                self.remember(path, now, suffix, self.added_suffixes)
                if self.added_suffixes[suffix] >= 4:
                    self.warn(inspection.EXTENSION_RUSH, path, now)
            elif (mask & (MOVED_TO | CLOSE_WRITE) and suffix in CRYPTO_ROUTINE
                    and path.with_suffix("").suffix.lower() in DOCUMENTS):
                self.remember(path, now, suffix, self.crypto_suffixes)
                if self.crypto_suffixes[suffix] >= 8:
                    self.warn(inspection.EXTENSION_RUSH, path, now)
            elif mask & (MOVED_FROM | DELETE) and suffix in DOCUMENTS:
                self.remember(path, now, suffix, self.removed_suffixes)
                if len(self.removed_suffixes) >= 2 and sum(self.removed_suffixes.values()) >= 8:
                    self.warn(inspection.DESTRUCTIVE_RUSH, path, now)
        if suffix not in DOCUMENTS:
            return
        self.remember_document(self.recent, path, now, 10, 300)
        if now-self.last > 60 and len(self.recent) >= self.threshold:
            self.emit("review", path.parent,
                      f"At least {self.threshold} documents changed, moved or disappeared in 10 seconds. "
                      "Check for unexpected bulk changes.")
            self.last = now
        if not mask or mask & (MOVED_TO | CLOSE_WRITE | MOVED_FROM | DELETE):
            self.remember_document(self.slow, path, now, self.slow_window, 512)
            if now - self.last_slow > self.slow_window and len(self.slow) >= self.slow_threshold:
                self.emit("review", path.parent, inspection.SLOW_RANSOMWARE)
                self.last_slow = now
        if (mask & (MOVED_TO | CLOSE_WRITE)
                and (len(self.recent) >= 3 or len(self.fast) >= 2)
                and now - self._last_entropy_at >= 1.5):
            self._sample_write_entropy(path, now)

    def _sample_write_entropy(self, path, now):
        """Bounded 4 KiB Shannon entropy sample during an active document mutation burst."""
        self._last_entropy_at = now
        try:
            with self_identity.suppress_self_read(path), regular(path) as fd:
                sample = os.pread(fd, 4096, 0)
            if len(sample) >= 64:
                self._last_entropy = adaptive.entropy(sample)
                self._last_entropy_ts = now
        except (OSError, ValueError):
            pass

    def immune_activity(self, now):
        """Return normalized (rename_unlink_rate, write_entropy_shift) in [0, 1] for active bursts."""
        while self.fast and now - next(iter(self.fast.values()))[0] > 2:
            self.expire_fast()
        added = sum(self.added_suffixes.values())
        removed = sum(self.removed_suffixes.values())
        crypto = sum(self.crypto_suffixes.values())
        fast_score = min(1.0, (added + removed + 0.5 * crypto) / 6.0)
        recent_cnt = sum(1 for ts in self.recent.values() if 0 <= now - ts <= 10.0)
        burst_score = min(1.0, max(0, recent_cnt - 2) / 12.0)
        slow_cnt = sum(1 for ts in self.slow.values() if 0 <= now - ts <= self.slow_window)
        slow_score = min(0.65, max(0, slow_cnt - 5) / 40.0)
        rename_rate = max(fast_score, burst_score, slow_score)
        if rename_rate <= 0.0:
            return 0.0, 0.0
        if 0.0 <= now - self._last_entropy_ts <= 15.0 and self._last_entropy > 0.72:
            ent_shift = min(1.0, (self._last_entropy - 0.65) / 0.30)
        elif added >= 3 or crypto >= 4:
            ent_shift = 0.75
        else:
            ent_shift = 0.0
        return round(rename_rate, 5), round(ent_shift, 5)

    def recent_mutated_paths(self, now, window=15.0, limit=64):
        """Return bounded distinct document paths mutated or renamed within `window` seconds."""
        paths = []
        seen = set()

        def add(p):
            if len(paths) >= limit or not isinstance(p, Path):
                return
            key = str(p)
            if key not in seen:
                seen.add(key)
                paths.append(p)

        for p, (ts, _suf, _cnts) in reversed(self.fast.items()):
            if 0.0 <= now - ts <= window:
                add(p)
                stem = p.with_suffix("")
                if stem != p and stem.suffix.lower() in DOCUMENTS:
                    add(stem)
        for p, ts in reversed(self.recent.items()):
            if 0.0 <= now - ts <= window:
                add(p)
        return tuple(paths)


def developer_paths():
    from scanner import pinned
    for name in (".cursor/mcp.json", ".config/Code/User/mcp.json", ".claude/settings.json",
                 ".mcp.json", ".codex/config.toml", ".gemini/settings.json"):
        yield HOME / name
    for version in range(10, 17):
        directory = HOME / f".local/lib/python3.{version}/site-packages"
        try:
            fd = pinned(directory)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    continue
                with os.scandir(f"/proc/self/fd/{fd}") as it:
                    for n, entry in enumerate(it):
                        if n >= 4096:
                            break
                        if entry.name.endswith(".pth") or entry.name in ("sitecustomize.py", "usercustomize.py"):
                            yield directory / entry.name
            finally:
                os.close(fd)
        except OSError:
            continue


def _startup_snapshot():
    """Read existing ASCII or UTF-8 path spellings in the current filesystem codec."""
    previous = load("startup.json")
    if previous is None or sys.getfilesystemencoding() not in ("ascii", "utf-8"):
        return previous

    def native(name):
        # Either a UTF-8 character or its surrogate-escaped bytes can be
        # present in JSON after a locale switch. Keep the byte name exact.
        return name if name.isascii() else os.fsdecode(name.encode("utf-8", "surrogateescape"))

    entries = {}
    for name, entry in previous.items():
        key = native(name)
        if key in entries:
            raise ValueError("Ambiguous names in startup history")
        if isinstance(entry, list) and len(entry) == 2 and entry[0] == "link":
            entry = ["link", native(entry[1])]
        entries[key] = entry
    return entries


class Startup:
    def __init__(self, emit, submit, roots=STARTUP):
        self.emit, self.submit, self.roots = emit, submit, roots
        self.developer = False
        self.previous = _startup_snapshot()
        self.checked = {}
        self.last_change_at = -1e9

    def check(self):
        snapshot = {}
        checked = {}
        problems = []

        def problem(path, reason):
            # Unprivileged monitors cannot read root-only 0600/0700 system files
            # under /etc (e.g. /etc/cron.d or systemd units). Do not flood users
            # with "Startup check incomplete" errors for expected root ACLs.
            if os.geteuid() != 0 and str(path).startswith("/etc/"):
                text = str(reason).lower()
                if "permission denied" in text or "operation not permitted" in text:
                    return
            problems.append(path)
            self.emit("error", path, "Startup check incomplete. " + str(reason))

        roots = [*self.roots, *developer_paths()] if self.developer else self.roots
        for root in roots:
            for path, st in walk(root, problem, optional=True, links=True):
                key = str(path)
                if len(snapshot) >= 10000:
                    problem(root, "10,000 entry limit")
                    break
                tag = stamp(st)
                try:
                    if self.checked.get(key) == tag:
                        snapshot[key] = self.previous[key]
                    elif stat.S_ISLNK(st.st_mode):
                        snapshot[key] = ["link", os.readlink(path)]
                    elif st.st_size > 4 * 1024**2:
                        snapshot[key] = ["large", *tag]
                        self.submit(path, True)
                    else:
                        with self_identity.suppress_self_read(st), regular(path) as fd:
                            snapshot[key] = ["file", digest(fd, st.st_size), st.st_mode]
                        self.submit(path, True)
                    checked[key] = tag
                except (OSError, ValueError) as exc:
                    if (isinstance(exc, PermissionError) and os.geteuid() != 0
                            and str(path).startswith("/etc/")):
                        continue
                    problem(path, str(exc))
        if self.previous is not None:
            for key in snapshot.keys() | self.previous.keys():
                if key not in snapshot and any(p == Path(key) or p in Path(key).parents for p in problems):
                    snapshot[key] = self.previous[key]
                    continue
                if snapshot.get(key) != self.previous.get(key):
                    self.last_change_at = time.monotonic()
                    action = "Removed" if key not in snapshot else "Added" if key not in self.previous else "Changed"
                    context = fingerprint(self.previous.get(key), snapshot.get(key))
                    self.emit("change", key, action + " a startup or login entry. Verify this was expected.",
                              context=context)
        if snapshot != self.previous:
            save("startup.json", snapshot)
        self.previous, self.checked = snapshot, checked


TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
# Well-known toolchain temp prefixes that are routine on Linux desktops.
# Note: /tmp/.mount_* (AppImage) is verified via st_dev + /proc/self/mountinfo read-only FUSE check!
_BENIGN_TEMP_PREFIXES = ("/tmp/go-build", "/tmp/pip-build-env-", "/tmp/pytest-of-")
_BENIGN_TEMP_MAP_PREFIXES = ("/tmp/jna-", "/tmp/pip-build-env-", "/tmp/go-build")
_RO_FUSE_MOUNT_CACHE = [0.0, ()]
_TMP_STAT_DEV_CACHE = [None]
_SPOOFED_TMP_MOUNT_ROOTS = set()


def _verified_ro_fuse_tmp_mount(path, *, allow_missing_synthetic=False):
    """Verify /tmp/.mount_* lives on a separate read-only FUSE mount (RC-16/RC-19 anti-spoofing)."""
    if not path.startswith("/tmp/.mount_") or path.endswith(" (deleted)"):
        return False
    parts = path.split("/")
    mount_root = "/tmp/" + parts[2] if len(parts) >= 3 and parts[2].startswith(".mount_") else ""
    if mount_root and mount_root in _SPOOFED_TMP_MOUNT_ROOTS:
        return False
    st = None
    for probe in (path, mount_root):
        if not probe:
            continue
        try:
            st = os.stat(probe)
            break
        except OSError:
            continue
    if st is None:
        return bool(allow_missing_synthetic)
    st_dev = getattr(st, "st_dev", None)
    if st_dev is None:
        return bool(allow_missing_synthetic)
    if _TMP_STAT_DEV_CACHE[0] is None:
        try:
            _TMP_STAT_DEV_CACHE[0] = getattr(os.stat("/tmp"), "st_dev", -1)
        except OSError:
            _TMP_STAT_DEV_CACHE[0] = -1
    if _TMP_STAT_DEV_CACHE[0] != -1 and st_dev == _TMP_STAT_DEV_CACHE[0]:
        if mount_root:
            if len(_SPOOFED_TMP_MOUNT_ROOTS) >= 128:
                _SPOOFED_TMP_MOUNT_ROOTS.clear()
            _SPOOFED_TMP_MOUNT_ROOTS.add(mount_root)
        return False
    now = time.monotonic()
    if now - _RO_FUSE_MOUNT_CACHE[0] >= 5.0:
        mps = []
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    sep = line.find(" - ")
                    if sep < 0:
                        continue
                    left = line[:sep].split()
                    right = line[sep + 3 :].split()
                    if len(left) >= 6 and right:
                        mp = left[4].replace("\\040", " ")
                        opts = set(left[5].split(","))
                        if mp.startswith("/tmp/.mount_") and right[0].startswith("fuse") and ("ro" in opts):
                            mps.append(mp)
        except OSError:
            pass
        _RO_FUSE_MOUNT_CACHE[0], _RO_FUSE_MOUNT_CACHE[1] = now, tuple(mps)
    return any(path == mp or path.startswith(mp + "/") for mp in _RO_FUSE_MOUNT_CACHE[1])


def _suspicious_temp(path, *, allow_missing_synthetic=False):
    if not path.startswith(TEMP_DIRS):
        return False
    if path.startswith(_BENIGN_TEMP_PREFIXES):
        return False
    if path.startswith("/tmp/.mount_"):
        return not _verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=allow_missing_synthetic)
    return True
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "perl", "ruby",
          "nodejs", "php", "pwsh", "lua", "deno", "bun", "tclsh"}
TRANSFERS = {"curl", "wget"}
UPLOAD = (b"--data", b"--form", b"--upload-file", b"--post-file", b"--body-file", b"--json",
          b"-F", b"-T", b"-d")


def process_rules(exe, args, downloads, *, cwd=None, stdin_target=None, strict_mount=False):
    reasons = []
    path = exe.removesuffix(" (deleted)")
    if _suspicious_temp(exe, allow_missing_synthetic=not strict_mount):
        reasons.append("Program running from a temporary directory")
    if path.startswith("/memfd:"):
        reasons.append("Program running from an anonymous memory file")
    if exe != path and path.startswith(str(HOME) + "/"):
        reasons.append("Program still running after its executable was removed from your home folder")
    if any(Path(path).is_relative_to(root) for root in downloads):
        reasons.append("Program running directly from Downloads")
    program = os.path.basename(path)
    if program in TRANSFERS:
        if any(SECRETS.search(a.lower()) for a in args[1:]):
            reasons.append(inspection.CREDENTIAL_CLIENT)
        elif (any(a.startswith(UPLOAD) for a in args[1:])
              and stdin_target and stdin_target.startswith(("pipe:[", "/memfd:"))):
            reasons.append(inspection.PIPED_TRANSFER)
    if program in SHELLS or program.startswith("python3."):
        for i, arg in enumerate(args[1:17], 1):
            if arg in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") and i + 1 < len(args):
                reasons.extend(rules(Path("command"), args[i+1][:32768], 0, command=True))
                break
            if arg in (b"-m", b"--module"):
                if i + 1 < len(args):
                    mod = args[i + 1].lower()
                    if mod in (b"http.server", b"simplehttpserver", b"pty"):
                        reasons.append(inspection.SUSPICIOUS_MODULE)
                    elif mod == b"base64" and any(a in (b"-d", b"--decode") for a in args[i+2:i+8]):
                        reasons.append(inspection.SUSPICIOUS_MODULE)
                break
            if arg == b"-":
                if stdin_target and stdin_target.startswith("/memfd:"):
                    reasons.append(inspection.PIPED_INTERPRETER)
                elif any(SECRETS.search(a.lower()) for a in args[i+1:i+17]):
                    reasons.append(inspection.PIPED_INTERPRETER)
                break
            if not arg or arg.startswith(b"-"):
                continue
            script = os.fsdecode(arg)
            if not script.startswith("/"):
                if not cwd or not os.path.isabs(cwd) or cwd.endswith(" (deleted)"):
                    break
                script = os.path.join(cwd, script)
            # Lexical hint only. Never dereference a path supplied by argv.
            script = os.path.normpath(script)
            if any(Path(script).is_relative_to(root) for root in downloads):
                reasons.append(inspection.DOWNLOAD_SCRIPT)
            elif _suspicious_temp(script):
                reasons.append("Interpreter started with a script in a temporary directory")
            break
    return reasons


def process_context(proc, exe, seen_args):
    """Distinguish launches without retaining command lines or trusting all uses of an interpreter."""
    try:
        with open(proc + "/cmdline", "rb") as f:
            command = f.read(32769)
        if not command or len(command) > 32768 or not command.endswith(b"\0"):
            return ""
        if seen_args and command.split(b"\0") != seen_args:
            return ""
        # Do not grant repeating trust to script paths, deleted images or anonymous code.
        if exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
            return ""
        if seen_args and not any(x in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") for x in seen_args[1:5]):
            return ""
        st = os.stat(proc + "/exe")
        if os.readlink(proc + "/exe") != exe or not stat.S_ISREG(st.st_mode):
            return ""
        return fingerprint(stamp(st), command.hex())
    except OSError:
        return ""


MAP_LIMIT = 512 * 1024
MAP_BATCH = 18
TEMP_MAPPING = "Executable file mapping from a temporary directory"
DELETED_MAPPING = "Executable mapping from a deleted file under the home directory"


class ExecutableAreas:
    """Summarize one bounded maps sample. Keep no virtual addresses."""
    __slots__ = ("count", "wx", "anonymous", "files")

    def __init__(self, data):
        self.count = 0
        self.wx = self.anonymous = False
        self.files = []
        execute, write = ord("x"), ord("w")
        for line in data.splitlines():
            if execute not in line:
                continue
            fields = line.split(None, 5)
            if len(fields) < 5 or execute not in fields[1]:
                continue
            if len(fields) == 6 and fields[4] != b"0":
                self.files.append(fields[5])
            # Keep the existing independent prefix bound on model features.
            if execute in line[:48]:
                self.count += 1
                self.wx |= write in fields[1]
                self.anonymous |= len(fields) == 5


def mapping_rules(data, exe, *, strict_mount=False):
    """Observe file-backed executable areas only. No process memory, argv or library path is logged."""
    areas = data if isinstance(data, ExecutableAreas) else ExecutableAreas(data)
    reasons = set()
    for name in areas.files:
        path = os.fsdecode(name)
        if not path.startswith("/") or path == exe or path.startswith("/memfd:"):
            continue
        if path.startswith(TEMP_DIRS) and not path.startswith(_BENIGN_TEMP_MAP_PREFIXES):
            if not (
                path.startswith("/tmp/.mount_")
                and _verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=not strict_mount)
            ):
                reasons.add(TEMP_MAPPING)
        elif path.startswith(str(HOME)+"/") and path.endswith(" (deleted)"):
            reasons.add(DELETED_MAPPING)
    return reasons


TCP_LIMIT = 512 * 1024
FD_LIMIT = 48
FD_ENUM_LIMIT = 1024
CONTEXT_LIMIT = 256
CONTEXT_SECONDS = 30
CREDENTIAL_THEN_TCP = "Credential-related descriptor followed by a non-loopback TCP connection within 30 seconds"
MAPPING_THEN_TCP = "Unusual executable mapping followed by a non-loopback TCP connection within 30 seconds"
Previous = namedtuple("Previous", "read written code wx sample")


def io_counters(base):
    """Return complete byte counters or report this observation as unavailable."""
    with open(base + "/io", "rb") as f:
        data = f.read(2049)
    if len(data) > 2048 or not data.endswith(b"\n"):
        raise ValueError("Incomplete process I/O")
    counters = {}
    for row in data.splitlines():
        name, _, value = row.partition(b": ")
        if name in (b"rchar", b"wchar"):
            if name in counters or not value.isdigit() or len(value) > 20 or int(value) >= 2**64:
                raise ValueError("Invalid process I/O")
            counters[name] = int(value)
    if len(counters) != 2:
        raise ValueError("Missing process I/O")
    return counters[b"rchar"], counters[b"wchar"]


def remote_tcp(data, uid):
    """Yield only socket inode numbers for live, non-loopback TCP peers of this UID."""
    for row in data.splitlines():
        fields = row.split(None, 10)
        if (len(fields) < 10 or fields[3] not in (b"01", b"02") or fields[7] != uid
                or not fields[9].isdigit() or fields[9] == b"0"):
            continue
        try:
            addr, port = fields[2].split(b":")
            if len(addr) not in (8, 32) or not 0 < int(port, 16) <= 65535:
                continue
            raw = bytes.fromhex(addr.decode("ascii"))
            if sys.byteorder == "little":
                raw = b"".join(raw[i:i+4][::-1] for i in range(0, len(raw), 4))
            peer = ipaddress.ip_address(raw)
            if peer.version == 6 and peer.ipv4_mapped:
                peer = peer.ipv4_mapped
            if not (peer.is_loopback or peer.is_unspecified):
                yield fields[9].decode("ascii")
        except (ValueError, UnicodeError):
            continue


def tcp_snapshot(stats):
    # No external connections or DNS lookups. Drop the addresses after each row.
    uid = str(os.getuid()).encode("ascii")
    inodes = set()
    stats["tcp_checks"] += 1
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table, "rb") as f:
                data = f.read(TCP_LIMIT + 1)
            if len(data) > TCP_LIMIT:
                stats["tcp_partial"] += 1
                data = data[:TCP_LIMIT].rpartition(b"\n")[0]
            inodes.update(remote_tcp(data, uid))
        except OSError:
            stats["tcp_partial"] += 1
    return inodes


def fd_observations(base, stats, sample=0):
    """Read descriptor metadata only. Return ephemeral socket IDs and a credential flag."""
    sockets = {}
    credential = False
    with os.scandir(base + "/fd") as fds:
        entries = list(islice(fds, FD_ENUM_LIMIT))
    if len(entries) > FD_LIMIT:
        stats["fd_partial"] += 1
        # Keep standard I/O in every sample. Rotate the remaining link budget
        # by observation number so unrelated process churn cannot reset it.
        fixed = [fd for fd in entries if fd.name in ("0", "1")]
        rest = [fd for fd in entries if fd.name not in ("0", "1")]
        count = FD_LIMIT - len(fixed)
        first = sample * count % len(rest)
        entries = fixed + [rest[(first + i) % len(rest)] for i in range(count)]
    home_prefix = str(HOME) + "/"
    for fd in entries:
        try:
            target = os.readlink(fd.path)
        except OSError:
            stats["fd_partial"] += 1
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            sockets[fd.path] = target[8:-1]
        elif target.startswith(home_prefix) and SECRETS.search(os.fsencode(target).lower()):
            credential = True
    return sockets, credential


def still_connected(sockets, active):
    for fd, ino in sockets.items():
        if ino in active:
            try:
                if os.readlink(fd) == "socket:[" + ino + "]":
                    return True
            except OSError:
                continue
    return False


def remote_stdio(base, sockets, active):
    """A socket is much more informative when it occupies both descriptors."""
    stdin, stdout = base + "/fd/0", base + "/fd/1"
    ino = sockets.get(stdin)
    if not ino or sockets.get(stdout) != ino or ino not in active:
        return False
    try:
        return os.readlink(stdin) == os.readlink(stdout) == "socket:[" + ino + "]"
    except OSError:
        return False


_EXE_HASH_LIMIT = 64 * 1024 * 1024
_EXE_SHA_CACHE = OrderedDict()
_EXE_SHA_CACHE_MAX = 256


def _process_exe_sha256(base, exe):
    """Compute bounded SHA-256 of /proc/<pid>/exe for regular non-deleted non-memfd binaries."""
    if not exe or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return ""
    try:
        fd = os.open(base + "/exe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= _EXE_HASH_LIMIT:
            return ""
        if os.readlink(base + "/exe") != exe:
            return ""
        key = stamp(st)
        cached = _EXE_SHA_CACHE.get(key)
        if cached is not None:
            _EXE_SHA_CACHE.move_to_end(key)
            return cached
        hasher = hashlib.sha256()
        total = 0
        with self_identity.suppress_self_read(st):
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _EXE_HASH_LIMIT:
                    return ""
                hasher.update(chunk)
        if total != st.st_size or stamp(os.fstat(fd)) != key:
            return ""
        digest_hex = hasher.hexdigest()
        _EXE_SHA_CACHE[key] = digest_hex
        while len(_EXE_SHA_CACHE) > _EXE_SHA_CACHE_MAX:
            _EXE_SHA_CACHE.popitem(last=False)
        return digest_hex
    except OSError:
        return ""
    finally:
        os.close(fd)


def _process_exe_context(base, exe, rule_id):
    if not rule_id:
        return ""
    exe_sha = _process_exe_sha256(base, exe)
    if not exe_sha:
        return ""
    return {"exe_sha256": exe_sha, "rule_id": rule_id}


def risky_origin(exe, downloads, *, strict_mount=False):
    return (_suspicious_temp(exe, allow_missing_synthetic=not strict_mount) or exe.startswith("/memfd:")
            or (exe.endswith(" (deleted)") and exe.startswith(str(HOME) + "/"))
            or any(Path(exe).is_relative_to(d) for d in downloads))


def interpreter(exe):
    program = os.path.basename(exe)
    return program in SHELLS or program in TRANSFERS or program.startswith("python3.")


RAPID_INTERVAL = 0.25
RAPID_PIDS = 24
RAPID_REVIEWS = 4
RAPID_SECONDS = 0.008


def allocation_cursor():
    """A namespace-local hint. Never infer existence, ownership or execution from it."""
    if os.readlink("/proc/self") != str(os.getpid()):
        raise ValueError("Mismatched procfs PID namespace")
    with open("/proc/sys/kernel/ns_last_pid", "rb") as f:
        data = f.read(16)
    if len(data) == 16 or not data.strip().isdigit() or not 0 < int(data) < 2**31:
        raise ValueError("Invalid PID cursor")
    return int(data)


def process_identity(base, pid):
    exe = os.readlink(base + "/exe")
    # Field 22 is the start time. A process can also exec in place.
    with open(base + "/stat", "rb") as f:
        start = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
    return pid, start, exe


def _piped_stdin(base):
    try:
        target = os.readlink(base + "/fd/0")
    except OSError:
        return False
    return target.startswith(("pipe:[", "/memfd:"))


def launch_evidence(base, identity, downloads):
    pid, _, exe = identity
    args = []
    if interpreter(exe):
        with open(base + "/cmdline", "rb") as f:
            args = f.read(32768).split(b"\0")
    cwd = stdin_target = None
    if args:
        try:
            cwd = os.readlink(base + "/cwd")
        except OSError:
            pass
        try:
            stdin_target = os.readlink(base + "/fd/0")
        except OSError:
            pass
    reasons = process_rules(exe, args, downloads, cwd=cwd, stdin_target=stdin_target, strict_mount=True)
    if reasons:
        context = process_context(base, exe, args)
        if process_identity(base, pid) == identity and os.stat(base).st_uid == os.getuid():
            return reasons, context
    return [], ""


_PROCESS_RULE_IDS = {
    inspection.STDIO_TCP: "process.remote_stdio",
    inspection.CREDENTIAL_TCP: "process.remote_credentials",
    inspection.ORIGIN_TCP: "process.remote_origin",
    inspection.LAUNCH_TCP: "process.remote_launch",
    inspection.PIPED_INTERPRETER: "process.piped_interpreter",
    CREDENTIAL_THEN_TCP: "process.credential_then_tcp",
    MAPPING_THEN_TCP: "process.mapping_then_tcp",
    TEMP_MAPPING: "process.temporary_mapping",
    DELETED_MAPPING: "process.deleted_mapping",
    adaptive.LIVE: "adaptive.process",
}

_IMMUNE_DELTA_INDEX = {
    "download": 0,
    "volatile": 1,
    "deleted": 2,
    "executable_maps": 3,
    "writable_code": 4,
    "private_code": 5,
    "mapped_temp": 6,
    "read_delta": 7,
    "write_delta": 8,
    "sockets": 9,
    "threads": 10,
    "new_code": 11,
    "rename_unlink_rate": 12,
    "write_entropy_shift": 13,
    "persist_surface_touch": 14,
    "cred_or_decoy_touch": 15,
}
_PERSIST_BASENAMES = frozenset({
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".bash_logout", ".zshenv",
    "authorized_keys", "sitecustomize.py", "usercustomize.py", "crontab",
    "ld.so.preload", "rc.local",
})
_PERSIST_SUBPATHS = (
    "/.config/autostart/",
    "/.config/systemd/user/",
    "/.local/share/applications/",
    "/.cursor/mcp.json",
    "/.config/Code/User/mcp.json",
    "/.claude/settings.json",
    "/.codex/config.toml",
    "/.gemini/settings.json",
    "/etc/cron",
    "/etc/systemd/",
    "/etc/profile.d/",
    "/etc/xdg/autostart/",
    "/var/spool/cron/",
)


def _is_persistence_target(path_str):
    """Return True if path_str points at a Linux startup or persistence surface."""
    if not path_str or not path_str.startswith("/"):
        return False
    base = os.path.basename(path_str)
    if base in _PERSIST_BASENAMES or base.endswith(".pth"):
        return True
    return any(marker in path_str for marker in _PERSIST_SUBPATHS)


def _proc_persist_write_touch(base):
    """Detect whether a writing process currently holds a writable FD on a persistence surface."""
    try:
        with os.scandir(base + "/fd") as fds:
            entries = list(islice(fds, FD_LIMIT))
    except OSError:
        return 0.0
    for entry in entries:
        try:
            if not (entry.stat(follow_symlinks=False).st_mode & stat.S_IWUSR):
                continue
            target = os.readlink(entry.path)
        except OSError:
            continue
        if _is_persistence_target(target):
            return 0.85
    return 0.0


def _proc_protected_write_paths(base, protected_roots, limit=16):
    """Return bounded protected-root paths currently open for writing by `base` (/proc/<pid>)."""
    if not protected_roots:
        return ()
    prefixes = tuple(str(Path(r).resolve()).rstrip("/") + "/" for r in protected_roots)
    try:
        with os.scandir(base + "/fd") as fds:
            entries = list(islice(fds, FD_LIMIT))
    except OSError:
        return ()
    found = []
    seen = set()
    for entry in entries:
        if len(found) >= limit:
            break
        try:
            if not (entry.stat(follow_symlinks=False).st_mode & stat.S_IWUSR):
                continue
            target = os.readlink(entry.path)
        except OSError:
            continue
        if not target.startswith("/") or target.endswith(" (deleted)") or target in seen:
            continue
        if any(target.startswith(pre) for pre in prefixes):
            seen.add(target)
            found.append(Path(target))
    return tuple(found)


def _safe_lineage_id(identity):
    """Build a collision-free lineage key whose trailing PID/start suffix normalizes cleanly."""
    pid, started, exe = identity
    clean_exe = exe.removesuffix(" (deleted)")
    base = os.path.basename(clean_exe) or "proc"
    safe_base = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in base)[:48] or "proc"
    start_s = started.decode("ascii", errors="ignore") if isinstance(started, (bytes, bytearray)) else str(started)
    start_digits = "".join(ch for ch in start_s if ch.isdigit())[:12] or "0"
    return f"{safe_base}-pid-{pid}-{start_digits}"


class Processes:
    def _emit_process_review(self, base, exe, pid, reason, rule_id):
        ctx = _process_exe_context(base, exe, rule_id)
        if ctx:
            self.emit("review", exe, reason + f" (PID {pid})", rule_id=rule_id, context=ctx)
        else:
            self.emit("review", exe, reason + f" (PID {pid})", rule_id=rule_id)

    def __init__(self, emit, downloads):
        self.emit = emit
        self.downloads = downloads
        self.seen = set()
        self.mapped = {}
        self.cursor = 0
        self.batch = MAP_BATCH
        self.baseline = self.rescan = None
        self.sensitivity = "balanced"
        self.previous_io = {}
        self.pending = OrderedDict()
        self.cued_pids = OrderedDict()
        self.rapid_pid = None
        self.rapid_at = 0
        self.rapid_reported = OrderedDict()
        self.last_rescan = 0.
        self.stats = {"inspected": 0, "unavailable": 0, "partial": 0,
                      "tcp_checks": 0, "tcp_partial": 0, "fd_partial": 0, "tcp_correlated": 0,
                      "followups": 0, "credential_then_tcp": 0, "mapping_then_tcp": 0,
                      "rapid_checks": 0, "rapid_probed": 0, "rapid_alerts": 0, "rapid_partial": 0,
                      "mem_inspected": 0, "mem_skipped_quiescent": 0, "mem_findings": 0}
        self.mem_inspector = mem_inspector.LiveMemoryInspector()
        self.mem_alerts = {}
        self.immune_observer = None
        self.immune_context = None
        self.immune_pre_write_observer = None
        self.immune_protected_roots = ()
        self.last_immune_ts = {}
        self._pending_immune_obs = {}
        self.tcp = None
        self.tcp_incomplete = False
        self.network_alerts = {}
        self.flagged_launches = set()

    def rapid_launch(self, pid):
        # Pin the proc directory across all reads. Numeric candidates can be
        # individual threads, so require a same-user thread-group leader.
        fd = os.open("/proc/" + pid, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                return None
            base = f"/proc/self/fd/{fd}"
            with open(base + "/status", "rb") as f:
                lines = f.read(1024).splitlines()
            leader = [b"Tgid:", pid.encode("ascii")]
            if not any(line.split() == leader for line in lines):
                return None
            identity = process_identity(base, pid)
            if identity in self.seen or identity in self.rapid_reported:
                return None
            if self_identity.is_hearthav_process(Path(base)):
                return None
            reasons, context = launch_evidence(base, identity, self.downloads)
            self.stats["rapid_probed"] += 1
            if reasons:
                return identity, reasons, context
        finally:
            os.close(fd)
        return None

    def rapid(self, now, enabled):
        """Check new PID candidates between ordinary passes. Never enumerate /proc here."""
        if not enabled:
            self.rapid_pid = None
            self.rapid_at = 0
            self.rapid_reported.clear()
            return
        if now < self.rapid_at:
            return
        self.rapid_at = now + RAPID_INTERVAL
        self.stats["rapid_checks"] += 1
        try:
            previous, self.rapid_pid = self.rapid_pid, allocation_cursor()
        except (OSError, ValueError):
            self.rapid_at = now + 10
            self.rapid_pid = None
            self.stats["rapid_partial"] += 1
            return
        newest = self.rapid_pid
        if previous is None or newest == previous:
            return
        partial = newest < previous or newest - previous > RAPID_PIDS
        lower = max(1, newest - RAPID_PIDS, previous if newest > previous else 1)
        remaining = RAPID_REVIEWS
        deadline = time.monotonic() + RAPID_SECONDS
        for number in range(newest, lower, -1):
            if not remaining or time.monotonic() >= deadline:
                partial = True
                break
            if number == os.getpid():
                continue
            try:
                observation = self.rapid_launch(str(number))
            except (OSError, IndexError):
                # Allocation gaps, other users and already-exited candidates are routine.
                continue
            if observation is None:
                continue
            identity, reasons, context = observation
            partial |= len(reasons) > remaining
            selected = reasons[:remaining]
            for reason in selected:
                if self.emit("review", identity[2], reason + f" (PID {number})", context=context) is not False:
                    self.stats["rapid_alerts"] += 1
            remaining -= len(selected)
            self.rapid_reported[identity] = context, selected
            if len(self.rapid_reported) > 256:
                self.rapid_reported.popitem(last=False)
        self.stats["rapid_partial"] += int(partial)

    def cue_pid(self, pid, now=None):
        """Queue a single-PID targeted follow-up check for HearthMesh VoI cueing."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return False
        at = time.clock_gettime(time.CLOCK_BOOTTIME) if now is None else float(now)
        self.cued_pids[pid] = at
        self.cued_pids.move_to_end(pid)
        while len(self.cued_pids) > CONTEXT_LIMIT:
            self.cued_pids.popitem(last=False)
        return True

    def inspect_cued_now(self, pid):
        """Run immediate single-PID mapping + live memory inspection for push-woken cues."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return False
        base = f"/proc/{pid}"
        try:
            if os.stat(base).st_uid != os.getuid():
                return False
            identity = process_identity(base, str(pid))
            with open(base + "/maps", "rb") as f:
                chunk = f.read(MAP_LIMIT + 1)
            with open(base + "/stat", "rb") as f:
                now_start = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
            if identity[1] != now_start or os.readlink(base + "/exe") != identity[2]:
                return False
        except (OSError, IndexError):
            return False
        self.cued_pids.pop(pid, None)
        partial = len(chunk) > MAP_LIMIT or not chunk.endswith(b"\n")
        if partial:
            self.stats["partial"] += 1
            chunk = chunk[:MAP_LIMIT].rpartition(b"\n")[0]
        self.stats["inspected"] += 1
        areas = ExecutableAreas(chunk)
        hits = mapping_rules(areas, identity[2], strict_mount=True)
        try:
            self.dynamic(identity, areas, hits, partial)
        except (IndexError, OSError, ValueError):
            self.missing_observation(identity)
        previous = self.mapped.get(identity, set())
        for reason in sorted(hits - previous):
            self._emit_process_review(base, identity[2], identity[0], reason, _PROCESS_RULE_IDS.get(reason))
        self.mapped[identity] = hits | previous if partial else hits
        mem_delta = self._inspect_live_memory(identity, base, identity[2], identity[0])
        if self.immune_observer is not None:
            self._dispatch_immune_observation(identity, base, identity[2], identity[0], areas, hits, mem_delta)
        return True

    def recent(self, identity, now):
        # Independent lifetimes. A repeated mapping cannot renew a credential observation.
        return {rule: at for rule, at in self.pending.get(identity, {}).items()
                if 0 <= now - at <= CONTEXT_SECONDS}

    def correlate(self, identity, credential, mapping, connected, now):
        """Combine validated observations in memory. A cue alone buys another look."""
        cues = self.recent(identity, now)
        self.pending.pop(identity, None)
        if connected:
            return next((rule for rule in (CREDENTIAL_THEN_TCP, MAPPING_THEN_TCP) if rule in cues), None)
        if credential:
            cues[CREDENTIAL_THEN_TCP] = now
        if mapping:
            cues[MAPPING_THEN_TCP] = now
        if cues:
            self.pending[identity] = cues
            if len(self.pending) > CONTEXT_LIMIT:
                self.pending.popitem(last=False)
        return None

    def dynamic(self, identity, data, hits, partial=False):
        # Same-user observations. No retention of addresses, socket endpoints or arguments.
        pid, started, exe = identity
        base = "/proc/"+pid
        areas = data if isinstance(data, ExecutableAreas) else ExecutableAreas(data)
        wx = areas.wx
        volatile = _suspicious_temp(exe, allow_missing_synthetic=True) or exe.startswith("/memfd:")
        downloaded = any(Path(exe).is_relative_to(d) for d in self.downloads)
        maps_partial = partial
        read = written = None
        if self.baseline is not None or self.immune_observer is not None:
            try:
                read, written = io_counters(base)
            except (OSError, ValueError):
                # Missing counters must not hide independent descriptor
                # evidence, and zero is itself a valid counter value.
                self.stats["unavailable"] += 1
                partial = True
        prev = self.previous_io.get(identity, Previous(read, written, None, False, 0))
        fd_gaps = self.stats["fd_partial"]
        fds, credential = fd_observations(base, self.stats, prev.sample)
        partial |= self.stats["fd_partial"] != fd_gaps
        sockets = len(fds)
        suspicious = (bool(hits) or volatile or downloaded
                      or (exe.endswith(" (deleted)") and exe.startswith(str(HOME) + "/")))
        flagged = identity in self.flagged_launches
        stdio = base + "/fd/0" in fds and base + "/fd/1" in fds
        interpreted = interpreter(exe)
        piped = interpreted and _piped_stdin(base)
        connected = shared = False
        credential = credential and (suspicious or flagged or interpreted)
        if sockets and (suspicious or flagged or credential or piped or identity in self.pending or (stdio and interpreted)):
            if self.tcp is None:
                tcp_gaps = self.stats["tcp_partial"]
                self.tcp = tcp_snapshot(self.stats)
                self.tcp_incomplete = self.stats["tcp_partial"] != tcp_gaps
            partial |= self.tcp_incomplete
            shared = stdio and interpreted and remote_stdio(base, fds, self.tcp)
            connected = shared or still_connected(fds, self.tcp)
        with open(base+"/stat","rb") as f:
            status = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)
        if status[19] != started or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
            return
        connection = self.correlate(identity, credential, bool(hits), connected,
                                    time.clock_gettime(time.CLOCK_BOOTTIME))
        if connected:
            # Prefer direct evidence, then the more specific credential sequence.
            if shared:
                connection = inspection.STDIO_TCP
            elif credential:
                connection = inspection.CREDENTIAL_TCP
            elif connection != CREDENTIAL_THEN_TCP:
                if suspicious:
                    connection = inspection.ORIGIN_TCP
                elif flagged:
                    connection = inspection.LAUNCH_TCP
                elif piped:
                    connection = inspection.PIPED_INTERPRETER
        elif piped and credential and not connection:
            connection = inspection.PIPED_INTERPRETER
        if connection:
            self.stats["tcp_correlated"] += 1
            alerts = self.network_alerts.setdefault(identity, set())
            if connection not in alerts:
                self._emit_process_review(base, exe, pid, connection, _PROCESS_RULE_IDS.get(connection))
                alerts.add(connection)
                if connection == CREDENTIAL_THEN_TCP:
                    self.stats["credential_then_tcp"] += 1
                elif connection == MAPPING_THEN_TCP:
                    self.stats["mapping_then_tcp"] += 1
        # A cut list cannot establish that an earlier mapping disappeared.
        self.previous_io[identity] = Previous(read, written, prev.code if maps_partial else areas.count,
                                              wx or (maps_partial and prev.wx), prev.sample + 1)
        risky = wx and (volatile or downloaded or hits)
        if risky and not prev.wx:
            self._emit_process_review(
                base, exe, pid,
                "New writable executable mapping and unusual executable origin",
                "process.mapping_origin",
            )
        if (self.baseline is None and self.immune_observer is None) or partial:
            return
        if not status[17].isdigit() or not 0 < int(status[17]) < 2**31:
            self.stats["unavailable"] += 1
            return
        if prev.read is None:
            # Re-establish a reference after an I/O gap before measuring deltas.
            return
        if read < prev.read or written < prev.written:
            self.stats["unavailable"] += 1
            return
        vector = [float(downloaded), float(volatile), float(exe.endswith(" (deleted)")),
                  adaptive.scale(areas.count, 9), float(wx), float(areas.anonymous),
                  float(bool(hits)), adaptive.scale(read-prev.read), adaptive.scale(written-prev.written),
                  adaptive.scale(sockets,6), adaptive.scale(int(status[17]),8),
                  float(prev.code is not None and areas.count > prev.code)]
        clean = not (hits or volatile or downloaded or flagged or connection
                     or identity in self.pending or vector[2] or wx or vector[5] or vector[11] or piped)
        if self.baseline is not None and self.baseline.score("process", identity, vector, clean, self.sensitivity):
            self._emit_process_review(base, exe, pid, adaptive.LIVE, "adaptive.process")
            now = time.monotonic()
            if self.rescan and now-self.last_rescan >= 60 and Path(exe).is_relative_to(HOME):
                self.last_rescan = now
                self.rescan(Path(exe), True)
        if self.immune_observer is not None:
            now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            prev_ts = self.last_immune_ts.get(identity)
            dt_sec = 3.0 if prev_ts is None else max(0.05, min(600.0, now_boot - prev_ts))
            self.last_immune_ts[identity] = now_boot
            self._pending_immune_obs[identity] = (
                vector,
                dt_sec,
                clean and not credential,
                credential,
                written - prev.written,
            )

    def missing_observation(self, identity):
        self.stats["unavailable"] += 1
        if identity in self.previous_io:
            # Retain descriptor rotation and prior positive observations,
            # but a later byte delta must not span an unobserved pass.
            prev = self.previous_io[identity]
            self.previous_io[identity] = prev._replace(read=None, written=None)

    def inspect_mappings(self, current):
        self.tcp = None
        self.tcp_incomplete = False
        self.network_alerts = {k:v for k,v in self.network_alerts.items() if k in current}
        self.mem_alerts = {k: v for k, v in self.mem_alerts.items() if k in current}
        self.mem_inspector.prune_exited({int(k[0]) for k in current if k[0].isdigit()})
        self.flagged_launches.intersection_update(current)
        self.previous_io = {k:v for k,v in self.previous_io.items() if k in current}
        self.last_immune_ts = {k: v for k, v in self.last_immune_ts.items() if k in current}
        self._pending_immune_obs.clear()
        self.mapped = {key: value for key, value in self.mapped.items() if key in current}
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        for key in list(self.pending):
            if self.batch <= 0 or key not in current or not self.recent(key, now):
                del self.pending[key]
        for pid_num, queued_at in list(self.cued_pids.items()):
            if not (0 <= now - queued_at <= CONTEXT_SECONDS):
                del self.cued_pids[pid_num]
        pids = sorted(current, key=lambda item: int(item[0]))
        if not pids or self.batch <= 0:
            return
        first = next((i for i, entry in enumerate(pids) if int(entry[0]) > self.cursor), 0)
        # First sample HearthMesh-cued and newly observed, higher-risk origins.
        cued = [p for p in pids if p[0].isdigit() and int(p[0]) in self.cued_pids]
        urgent = cued + [p for p in pids if p not in cued and p not in self.seen and (
            p in self.flagged_launches or risky_origin(p[2], self.downloads))]
        urgent = urgent[:self.batch // 2]
        for p in urgent:
            if p[0].isdigit():
                self.cued_pids.pop(int(p[0]), None)
        # Revisit primed processes while the evidence is still fresh. Limit
        # these probes to spare priority slots and keep normal rotation intact.
        room = min(self.batch // 4, self.batch // 2 - len(urgent))
        followups = [p for p in self.pending if p not in urgent][:room]
        for p in followups:
            self.pending.move_to_end(p)
        self.stats["followups"] += len(followups)
        urgent.extend(followups)
        rotation = [p for p in pids[first:]+pids[:first] if p not in urgent][:self.batch-len(urgent)]
        if rotation:
            self.cursor = int(rotation[-1][0])
        for identity in urgent + rotation:
            pid, start, exe = identity
            base = "/proc/"+pid
            try:
                with open(base+"/maps", "rb") as f:
                    chunk = f.read(MAP_LIMIT+1)
                with open(base+"/stat", "rb") as f:
                    now = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
                if start != now or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
                    continue
            except (OSError, IndexError):
                self.missing_observation(identity)
                continue
            partial = len(chunk) > MAP_LIMIT or not chunk.endswith(b"\n")
            if partial:
                self.stats["partial"] += 1
                chunk = chunk[:MAP_LIMIT].rpartition(b"\n")[0]
            self.stats["inspected"] += 1
            areas = ExecutableAreas(chunk)
            hits = mapping_rules(areas, exe, strict_mount=True)
            try:
                self.dynamic(identity, areas, hits, partial)
            except (IndexError,OSError,ValueError):
                self.missing_observation(identity)
            previous = self.mapped.get(identity, set())
            for reason in sorted(hits - previous):
                self._emit_process_review(base, exe, pid, reason, _PROCESS_RULE_IDS.get(reason))
            self.mapped[identity] = hits | previous if partial else hits
            mem_delta = self._inspect_live_memory(identity, base, exe, pid)
            if self.immune_observer is not None:
                self._dispatch_immune_observation(identity, base, exe, pid, areas, hits, mem_delta)
        self.tcp = None

    def _dispatch_immune_observation(self, identity, base, exe, pid, areas, hits, mem_delta):
        """Assemble the 16-channel continuous-time telemetry vector and invoke immune_observer."""
        obs = self._pending_immune_obs.pop(identity, None)
        if obs is None and not mem_delta:
            return
        if obs is not None:
            vec12, dt_sec, clean, credential, write_bytes = obs
        else:
            downloaded = any(Path(exe).is_relative_to(d) for d in self.downloads)
            volatile = _suspicious_temp(exe, allow_missing_synthetic=True) or exe.startswith("/memfd:")
            vec12 = [
                float(downloaded), float(volatile), float(exe.endswith(" (deleted)")),
                adaptive.scale(areas.count, 9), float(areas.wx), float(areas.anonymous),
                float(bool(hits)), 0.0, 0.0, 0.0, 0.0, 0.0,
            ]
            now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            prev_ts = self.last_immune_ts.get(identity)
            dt_sec = 3.0 if prev_ts is None else max(0.05, min(600.0, now_boot - prev_ts))
            self.last_immune_ts[identity] = now_boot
            clean, credential, write_bytes = False, False, 0

        rename_rate = entropy_shift = 0.0
        attributed_pid = None
        recent_startup = False
        if self.immune_context is not None:
            try:
                rename_rate, entropy_shift, attributed_pid, recent_startup = self.immune_context()
            except Exception:
                rename_rate = entropy_shift = 0.0
                attributed_pid = None
                recent_startup = False

        pid_int = int(pid) if pid.isdigit() else -1
        if isinstance(attributed_pid, tuple) and len(attributed_pid) == 2:
            ap_pid, ap_start = attributed_pid
            raw_start = identity[1]
            start_s = raw_start.decode("ascii", errors="ignore") if isinstance(raw_start, (bytes, bytearray)) else str(raw_start)
            proc_start = int(start_s) if start_s.isdigit() else 0
            pid_attributed = (
                isinstance(ap_pid, int) and not isinstance(ap_pid, bool) and pid_int == ap_pid
                and isinstance(ap_start, int) and not isinstance(ap_start, bool) and ap_start > 0
                and proc_start == ap_start
            )
        else:
            pid_attributed = (
                isinstance(attributed_pid, int) and not isinstance(attributed_pid, bool)
                and pid_int == attributed_pid
            )
        ren_ch = rename_rate if (rename_rate > 0.0 and (pid_attributed or write_bytes > 0)) else 0.0
        ent_ch = entropy_shift if ren_ch > 0.0 else 0.0
        persist_ch = _proc_persist_write_touch(base) if write_bytes > 0 else 0.0
        if recent_startup and write_bytes > 0 and not clean:
            persist_ch = max(persist_ch, 0.65)
        cred_ch = 0.80 if credential else 0.0
        if pid_attributed:
            cred_ch = max(cred_ch, 0.90)

        vec16 = [*vec12, ren_ch, ent_ch, persist_ch, cred_ch]
        for key, val in (mem_delta or {}).items():
            idx = _IMMUNE_DELTA_INDEX.get(key)
            if idx is not None and val > vec16[idx]:
                vec16[idx] = float(val)
        is_clean = bool(clean and not mem_delta and ren_ch == 0.0 and persist_ch == 0.0 and cred_ch == 0.0)
        lineage = _safe_lineage_id(identity)
        if self.immune_pre_write_observer is not None and self.immune_protected_roots and pid_int > 1:
            for write_path in _proc_protected_write_paths(base, self.immune_protected_roots):
                self.immune_pre_write_observer(write_path, lineage, pid_int)
        self.immune_observer(identity, lineage, vec16, dt_sec, is_clean)

    def _inspect_live_memory(self, identity, base, exe, pid):
        """Run battery-optimized 3-tier live memory inspection on the sampled process."""
        if not pid.isdigit():
            return {}
        try:
            rep = self.mem_inspector.inspect_pid(int(pid))
        except OSError:
            return {}
        if rep.mem_read_mode == "gone":
            return {}
        self.stats["mem_inspected"] += 1
        if rep.skipped_quiescent:
            self.stats["mem_skipped_quiescent"] += 1
            return {}
        if not rep.findings:
            return {}
        seen_mem = self.mem_alerts.setdefault(identity, set())
        for finding in rep.findings:
            if finding.rule_id in seen_mem:
                continue
            seen_mem.add(finding.rule_id)
            self.stats["mem_findings"] += 1
            self._emit_process_review(base, exe, pid, finding.summary, finding.rule_id)
        return to_immune_threat_delta(rep)

    def check(self):
        current = set()
        uid, pid = os.getuid(), os.getpid()
        for item in os.scandir("/proc"):
            if not item.name.isdecimal():
                continue
            try:
                proc_pid = int(item.name)
                if proc_pid == pid or item.stat().st_uid != uid:
                    continue
                identity = process_identity(item.path, item.name)
                if identity in self.seen:
                    current.add(identity)
                    continue
                if self_identity.is_hearthav_process(proc_pid):
                    continue
                current.add(identity)
                # Preserve priority for mapping checks. Re-evaluate the full launch
                # and skip only evidence already reported in this sampling period.
                prior_context, prior = self.rapid_reported.get(identity, (None, ()))
                if prior:
                    self.flagged_launches.add(identity)
                reasons, context = launch_evidence(item.path, identity, self.downloads)
                if reasons:
                    self.flagged_launches.add(identity)
                    for reason in reasons:
                        if context != prior_context or reason not in prior:
                            self.emit("review", identity[2], reason + f" (PID {item.name})", context=context)
            except (OSError, IndexError):
                continue
        self.inspect_mappings(current)
        self.rapid_reported.clear()
        self.seen = current
        return len(current)


# Events are advisory. A separate periodic walk corrects missed events and moves.
ATTRIB, CLOSE_WRITE, MOVED_FROM, MOVED_TO = 4, 8, 64, 128
CREATE, DELETE, DELETE_SELF, MOVE_SELF = 256, 512, 1024, 2048
OVERFLOW, IGNORED, ONLYDIR, ISDIR = 16384, 32768, 0x01000000, 0x40000000
MASK = ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE | DELETE_SELF | MOVE_SELF | ONLYDIR
HEADER = struct.Struct("iIII")
libc = ctypes.CDLL(None, use_errno=True)
libc.inotify_init1.argtypes = (ctypes.c_int,)
libc.inotify_init1.restype = ctypes.c_int
libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
libc.inotify_add_watch.restype = ctypes.c_int


class Watches:
    def __init__(self):
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        self.paths = {}
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    def add(self, path, ref):
        wd = libc.inotify_add_watch(self.fd, os.fsencode(ref), MASK)
        if wd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        self.paths[wd] = path
        return wd

    def read(self):
        for _ in range(8):
            try:
                buf = os.read(self.fd, 131072)
            except BlockingIOError:
                return
            pos = 0
            while pos < len(buf):
                wd, mask, cookie, length = HEADER.unpack_from(buf, pos)
                pos += HEADER.size
                name = os.fsdecode(buf[pos:pos+length].partition(b"\0")[0])
                pos += length
                if mask & OVERFLOW:
                    yield None, mask
                elif mask & IGNORED:
                    self.paths.pop(wd, None)
                elif wd in self.paths:
                    yield self.paths[wd] / name, mask

    def close(self):
        # A failed replacement can leave this watcher on the shutdown path.
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)
