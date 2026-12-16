# SPDX-License-Identifier: GPL-2.0-only
"""Defensive observations only. No process intervention or collection of raw arguments."""
from collections import OrderedDict, deque
import ctypes
import adaptive
import inspection
import ipaddress
import sys
import os
from pathlib import Path
import stat
import struct
import time

from scanner import HOME, STARTUP, DOC, SECRETS, digest, regular, rules, stamp, walk
from events import save, load
from decisions import fingerprint


DOCUMENTS = DOC | {".odt", ".ods", ".pptx", ".rtf", ".zip", ".svg", ".psd", ".raw",
                   ".heic", ".md", ".xlsx", ".odg", ".odp", ".epub", ".tex", ".sql"}
ROUTINE = {".tmp", ".temp", ".bak", ".backup", ".old", ".part", ".partial", ".swp",
           ".crdownload", ".gpg", ".age", ".sig", ".asc", ".gz", ".xz", ".zst", ".bz2"}


class Changes:
    """Watch early file name and destructive bursts separately from the 10 s counter."""
    def __init__(self, emit):
        self.emit = emit
        self.threshold = 30
        self.recent = deque(maxlen=300)
        self.last = -100
        self.fast = OrderedDict()
        self.last_fast = {}

    def warn(self, reason, path, now):
        if now - self.last_fast.get(reason, -100) > 60:
            self.emit("review", path.parent, reason)
            self.last_fast[reason] = now

    def remember(self, path, now, extension):
        self.fast[path] = (now, extension)
        self.fast.move_to_end(path)
        if len(self.fast) > 128:
            self.fast.popitem(last=False)

    def record(self, path, now, mask=0):
        suffix = path.suffix.lower()
        if mask & (MOVED_TO | CLOSE_WRITE | MOVED_FROM | DELETE):
            while self.fast and now - next(iter(self.fast.values()))[0] > 2:
                self.fast.popitem(last=False)
            if (mask & (MOVED_TO | CLOSE_WRITE) and suffix and suffix not in DOCUMENTS | ROUTINE
                    and path.with_suffix("").suffix.lower() in DOCUMENTS):
                self.remember(path, now, suffix)
                if sum(ext == suffix for _, ext in self.fast.values()) >= 4:
                    self.warn(inspection.EXTENSION_RUSH, path, now)
            elif mask & (MOVED_FROM | DELETE) and suffix in DOCUMENTS:
                self.remember(path, now, None)
                removed = [p for p, (_, ext) in self.fast.items() if ext is None]
                if len(removed) >= 8 and len({p.suffix.lower() for p in removed}) >= 2:
                    self.warn(inspection.DESTRUCTIVE_RUSH, path, now)
        if suffix not in DOCUMENTS:
            return
        self.recent.append((now, path))
        while self.recent and now-self.recent[0][0] > 10:
            self.recent.popleft()
        if now-self.last > 60 and len({p for _, p in self.recent}) >= self.threshold:
            self.emit("review", path.parent,
                      f"At least {self.threshold} documents changed, moved or disappeared in 10 seconds. "
                      "Check for unexpected bulk changes.")
            self.last = now


def developer_paths():
    from scanner import pinned
    for name in (".cursor/mcp.json", ".config/Code/User/mcp.json", ".claude/settings.json", ".mcp.json"):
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


class Startup:
    def __init__(self, emit, submit, roots=STARTUP):
        self.emit, self.submit, self.roots = emit, submit, roots
        self.developer = False
        self.previous = load("startup.json")
        self.checked = {}

    def check(self):
        snapshot = {}
        checked = {}
        problems = []

        def problem(path, reason):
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
                        with regular(path) as fd:
                            snapshot[key] = ["file", digest(fd, st.st_size), st.st_mode]
                        self.submit(path, True)
                    checked[key] = tag
                except (OSError, ValueError) as exc:
                    problem(path, str(exc))
        if self.previous is not None:
            for key in snapshot.keys() | self.previous.keys():
                if key not in snapshot and any(p == Path(key) or p in Path(key).parents for p in problems):
                    snapshot[key] = self.previous[key]
                    continue
                if snapshot.get(key) != self.previous.get(key):
                    action = "Removed" if key not in snapshot else "Added" if key not in self.previous else "Changed"
                    context = fingerprint(self.previous.get(key), snapshot.get(key))
                    self.emit("change", key, action + " a startup or login entry. Verify this was expected.",
                              context=context)
        if snapshot != self.previous:
            save("startup.json", snapshot)
        self.previous, self.checked = snapshot, checked


TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "perl", "ruby",
          "nodejs", "php", "pwsh", "lua", "deno", "bun", "tclsh"}
TRANSFERS = {"curl", "wget"}
UPLOAD = (b"--data", b"--form", b"--upload-file", b"--post-file", b"--body-file", b"--json",
          b"-F", b"-T", b"-d")


def process_rules(exe, args, downloads):
    reasons = []
    path = exe.removesuffix(" (deleted)")
    if path.startswith(TEMP_DIRS):
        reasons.append("Program running from a temporary directory")
    if path.startswith("/memfd:"):
        reasons.append("Program running from an anonymous memory file")
    if exe != path and path.startswith(str(HOME) + "/"):
        reasons.append("Program still running after its executable was removed from your home folder")
    if any(Path(path).is_relative_to(root) for root in downloads):
        reasons.append("Program running directly from Downloads")
    program = os.path.basename(path)
    if program in TRANSFERS and any(a.startswith(UPLOAD) for a in args[1:]):
        if any(SECRETS.search(a.lower()) for a in args[1:]):
            reasons.append(inspection.CREDENTIAL_CLIENT)
    if program in SHELLS or program.startswith("python3."):
        for i, arg in enumerate(args[1:5], 1):
            if arg in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") and i + 1 < len(args):
                reasons.extend(rules(Path("command"), args[i+1][:32768], 0, command=True))
                break
            if arg.startswith(b"/"):
                script = os.fsdecode(arg)
                if script.startswith(TEMP_DIRS):
                    reasons.append("Interpreter started with a script in a temporary directory")
                elif any(Path(script).is_relative_to(root) for root in downloads):
                    reasons.append(inspection.DOWNLOAD_SCRIPT)
                break
            if arg and not arg.startswith(b"-"):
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


def mapping_rules(data, exe):
    """Observe file-backed executable areas only. No process memory, argv or library path is logged."""
    reasons = set()
    for line in data.splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6 or b"x" not in fields[1] or fields[4] == b"0":
            continue
        path = os.fsdecode(fields[5])
        if not path.startswith("/") or path == exe or path.startswith("/memfd:"):
            continue
        if path.startswith(TEMP_DIRS):
            reasons.add(TEMP_MAPPING)
        elif path.startswith(str(HOME)+"/") and path.endswith(" (deleted)"):
            reasons.add(DELETED_MAPPING)
    return reasons


TCP_LIMIT = 512 * 1024
FD_LIMIT = 48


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


def fd_observations(base, stats):
    """Read descriptor metadata only. Return ephemeral socket IDs and a credential flag."""
    sockets = {}
    credential = False
    with os.scandir(base + "/fd") as fds:
        for i, fd in enumerate(fds):
            if i >= FD_LIMIT:
                stats["fd_partial"] += 1
                break
            try:
                target = os.readlink(fd.path)
            except OSError:
                stats["fd_partial"] += 1
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                sockets[fd.path] = target[8:-1]
            elif target.startswith(str(HOME) + "/") and SECRETS.search(os.fsencode(target).lower()):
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


def risky_origin(exe, downloads):
    return (exe.startswith(TEMP_DIRS + ("/memfd:",))
            or (exe.endswith(" (deleted)") and exe.startswith(str(HOME) + "/"))
            or any(Path(exe).is_relative_to(d) for d in downloads))


def interpreter(exe):
    program = os.path.basename(exe)
    return program in SHELLS | TRANSFERS or program.startswith("python3.")


class Processes:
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
        self.last_rescan = 0.
        self.stats = {"inspected": 0, "unavailable": 0, "partial": 0,
                      "tcp_checks": 0, "tcp_partial": 0, "fd_partial": 0, "tcp_correlated": 0}
        self.tcp = None
        self.network_alerts = {}
        self.flagged_launches = set()

    def dynamic(self, identity, data, hits):
        # Same-user observations. No retention of addresses, socket endpoints or arguments.
        pid, started, exe = identity
        base = "/proc/"+pid
        code = (line.split(None,5) for line in data.splitlines() if b"x" in line[:48])
        code = [f for f in code if len(f)>=5 and b"x" in f[1]]
        wx = any(b"w" in f[1] for f in code)
        volatile = exe.startswith(TEMP_DIRS+("/memfd:",))
        downloaded = any(Path(exe).is_relative_to(d) for d in self.downloads)
        with open(base+"/io","rb") as f:
            counters = dict(x.split(b": ",1) for x in f.read(2048).splitlines() if b": " in x)
        read, written = int(counters.get(b"rchar",0)), int(counters.get(b"wchar",0))
        fds, credential = fd_observations(base, self.stats)
        sockets = len(fds)
        suspicious = bool(hits) or risky_origin(exe, self.downloads)
        flagged = identity in self.flagged_launches
        stdio = base + "/fd/0" in fds and base + "/fd/1" in fds
        connection = None
        if sockets and (suspicious or flagged or ((credential or stdio) and interpreter(exe))):
            if self.tcp is None:
                self.tcp = tcp_snapshot(self.stats)
            if stdio and interpreter(exe) and remote_stdio(base, fds, self.tcp):
                connection = inspection.STDIO_TCP
            elif still_connected(fds, self.tcp):
                if credential:
                    connection = inspection.CREDENTIAL_TCP
                elif suspicious:
                    connection = inspection.ORIGIN_TCP
                elif flagged:
                    connection = inspection.LAUNCH_TCP
        with open(base+"/stat","rb") as f:
            status = f.read(4096).rsplit(b") ",1)[-1].split()
        if status[19] != started or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
            return
        if connection:
            self.stats["tcp_correlated"] += 1
            alerts = self.network_alerts.setdefault(identity, set())
            if connection not in alerts:
                self.emit("review", exe, connection + f" (PID {pid})")
                alerts.add(connection)
        prev = self.previous_io.get(identity, (read, written, len(code), False))
        self.previous_io[identity] = read, written, len(code), wx
        risky = wx and (volatile or downloaded or hits)
        if risky and not prev[3]:
            self.emit("review", exe, f"New writable executable mapping and unusual executable origin (PID {pid})")
        if self.baseline is None:
            return
        vector = [float(downloaded), float(volatile), float(exe.endswith(" (deleted)")),
                  adaptive.scale(len(code), 9), float(wx), float(any(len(f)==5 for f in code)),
                  float(bool(hits)), adaptive.scale(read-prev[0]), adaptive.scale(written-prev[1]),
                  adaptive.scale(sockets,6), adaptive.scale(int(status[17]),8), float(len(code)>prev[2])]
        if self.baseline.score("process", identity, vector, not (hits or volatile or downloaded or flagged or connection
                               or vector[2] or wx), self.sensitivity):
            self.emit("review", exe, adaptive.LIVE + f" (PID {pid})")
            now = time.monotonic()
            if self.rescan and now-self.last_rescan >= 60 and Path(exe).is_relative_to(HOME):
                self.last_rescan = now
                self.rescan(Path(exe), True)

    def inspect_mappings(self, current):
        self.tcp = None
        self.network_alerts = {k:v for k,v in self.network_alerts.items() if k in current}
        self.flagged_launches.intersection_update(current)
        self.previous_io = {k:v for k,v in self.previous_io.items() if k in current}
        self.mapped = {key: value for key, value in self.mapped.items() if key in current}
        pids = sorted(current, key=lambda item: int(item[0]))
        if not pids or self.batch <= 0:
            return
        first = next((i for i, entry in enumerate(pids) if int(entry[0]) > self.cursor), 0)
        # First sample newly observed, higher-risk origins. Preserve a round-robin
        # lane even when many new processes arrive at once.
        urgent = [p for p in pids if p not in self.seen and (
            p in self.flagged_launches or risky_origin(p[2], self.downloads))]
        urgent = urgent[:self.batch // 2]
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
                    now = f.read(4096).rsplit(b") ", 1)[-1].split()[19]
                if start != now or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
                    continue
            except (OSError, IndexError):
                self.stats["unavailable"] += 1
                continue
            if len(chunk) > MAP_LIMIT:
                self.stats["partial"] += 1
                chunk = chunk[:MAP_LIMIT].rpartition(b"\n")[0]
            self.stats["inspected"] += 1
            hits = mapping_rules(chunk, exe)
            if len(chunk)<MAP_LIMIT:
                try:
                    self.dynamic(identity,chunk,hits)
                except (IndexError,OSError,ValueError):
                    self.stats["unavailable"] += 1
            for reason in sorted(hits - self.mapped.get(identity, set())):
                self.emit("review", exe, reason + f" (PID {pid})")
            self.mapped[identity] = hits
        self.tcp = None

    def check(self):
        current = set()
        for item in os.scandir("/proc"):
            if not item.name.isdecimal():
                continue
            try:
                if item.stat().st_uid != os.getuid() or int(item.name) == os.getpid():
                    continue
                exe = os.readlink(item.path + "/exe")
                # Field 22 is the process start time. A process may also exec in place.
                with open(item.path + "/stat", "rb") as f:
                    start = f.read(4096).rsplit(b") ", 1)[-1].split()[19]
                identity = item.name, start, exe
                current.add(identity)
                if identity in self.seen:
                    continue
                args = []
                if interpreter(exe):
                    with open(item.path + "/cmdline", "rb") as f:
                        args = f.read(32768).split(b"\0")
                reasons = process_rules(exe, args, self.downloads)
                if reasons:
                    self.flagged_launches.add(identity)
                    context = process_context(item.path, exe, args)
                    for reason in reasons:
                        self.emit("review", exe, reason + f" (PID {item.name})", context=context)
            except (OSError, IndexError):
                continue
        self.inspect_mappings(current)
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
libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)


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
        os.close(self.fd)
