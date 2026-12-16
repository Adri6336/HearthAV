# SPDX-License-Identifier: GPL-2.0-only
"""Defensive observations only. No process intervention or collection of raw arguments."""
from collections import deque
import ctypes
import os
from pathlib import Path
import stat
import struct
import time

from scanner import HOME, STARTUP, DOC, SAMPLE, digest, regular, rules, stamp, walk
from events import save, load
from decisions import fingerprint


class Changes:
    def __init__(self, emit):
        self.emit = emit
        self.recent = deque(maxlen=300)
        self.last = -100

    def record(self, path, now):
        if path.suffix.lower() not in (DOC | {".odt", ".ods", ".pptx", ".rtf", ".zip", ".svg",
                                              ".psd", ".raw", ".heic", ".md", ".xlsx"}):
            return
        self.recent.append((now, path))
        while self.recent and now-self.recent[0][0] > 10:
            self.recent.popleft()
        if now-self.last > 60 and len({p for _, p in self.recent}) >= 30:
            self.emit("review", path.parent,
                      "At least 30 documents changed, moved or disappeared in 10 seconds. "
                      "Check for unexpected bulk changes.")
            self.last = now


class Startup:
    def __init__(self, emit, submit, roots=STARTUP):
        self.emit, self.submit, self.roots = emit, submit, roots
        self.previous = load("startup.json")
        self.checked = {}

    def check(self):
        snapshot = {}
        checked = {}
        problems = []

        def problem(path, reason):
            problems.append(path)
            self.emit("error", path, "Startup check incomplete. " + str(reason))

        for root in self.roots:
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
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "perl", "ruby"}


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
    if program in SHELLS or program.startswith("python3."):
        for i, arg in enumerate(args[1:5], 1):
            if arg in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") and i + 1 < len(args):
                reasons.extend(rules(Path("command"), args[i+1][:32768], 0, command=True))
                break
            if arg.startswith(b"/") and os.fsdecode(arg).startswith(TEMP_DIRS):
                reasons.append("Interpreter started with a script in a temporary directory")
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


class Processes:
    def __init__(self, emit, downloads):
        self.emit = emit
        self.downloads = downloads
        self.seen = set()
        self.mapped = {}
        self.cursor = 0
        self.stats = {"inspected": 0, "unavailable": 0, "partial": 0}

    def inspect_mappings(self, current):
        self.mapped = {key: value for key, value in self.mapped.items() if key in current}
        pids = sorted(current, key=lambda item: int(item[0]))
        if not pids:
            return
        first = next((i for i, entry in enumerate(pids) if int(entry[0]) > self.cursor), 0)
        for identity in (pids[first:]+pids[:first])[:MAP_BATCH]:
            pid, start, exe = identity
            self.cursor = int(pid)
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
            for reason in sorted(hits - self.mapped.get(identity, set())):
                self.emit("review", exe, reason + f" (PID {pid})")
            self.mapped[identity] = hits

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
                if os.path.basename(exe) in SHELLS or os.path.basename(exe).startswith("python3."):
                    with open(item.path + "/cmdline", "rb") as f:
                        args = f.read(32768).split(b"\0")
                reasons = process_rules(exe, args, self.downloads)
                if reasons:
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
