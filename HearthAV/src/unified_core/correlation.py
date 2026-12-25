# SPDX-License-Identifier: GPL-2.0-only
"""Advisory correlation of one UID's v1 sensor events from one boot.

No I/O, wall clock, retained paths, arguments, addresses or process names. A
name or short-lived inode match can *add* suspicion, never confer trust.
Opens and syscalls may fail. Events do not prove that data was transferred.
"""
from collections import OrderedDict
from dataclasses import dataclass, field
import re


SECOND = 1_000_000_000
PROCESS_LIMIT = 8192
PROCESS_IDLE = 300 * SECOND
ORIGIN_LIMIT = 8192
ORIGIN_WINDOW = 15 * 60 * SECOND
COPY_WINDOW = 10 * SECOND
CREDENTIAL_WINDOW = 30 * SECOND
MEMORY_WINDOW = 10 * SECOND
DOCUMENT_WINDOW = 2 * SECOND
DOCUMENT_COUNT = 20
COOLDOWN = 60 * SECOND

_BASE = {"v", "kind", "ts", "uid"}
_LOSS = _BASE | {"count"}
_PROCESS = _BASE | {"pid", "start", "ppid", "pstart", "cgroup", "comm", "dev", "ino", "class"}
_NETWORK = _PROCESS | {"external"}
_CHANGES = {"write", "rename", "unlink", "truncate"}
_FILES = _CHANGES | {"open", "exec"}
_FILE_CLASSES = {"credential", "document", "persistence", "download", "other"}
_EXEC_CLASSES = _FILE_CLASSES | {"memfd", "user_exec", "interpreter"}
_CHANGE_CLASSES = _FILE_CLASSES | {"sensitive_persistence"}
_SOCKETS = {"connect", "sendmsg"}
_INTERFERENCE = {"ptrace", "process_vm_writev"}
_KERNEL = {"io_uring", "userns", "module"}
_RUNTIME = _INTERFERENCE | _KERNEL | {"exec", "memfd", "execveat", "rwx", "mprotect", "anon_exec"}
_KINDS = _FILES | _SOCKETS | _RUNTIME | {"loss", "fork", "exit"}
_COMM = re.compile(r"[A-Za-z0-9_+.-]{0,15}")
_BUILD = re.compile(r"pip(?:[23](?:\.[0-9]+)?)?|pipx|npm|npx|pnpm|yarn|cargo|poetry|uv|git|git-.+|"
                    r"make|gmake|cmake|ninja|rustc|go|cc|c\+\+|(?:gcc|g\+\+|clang|clang\+\+)(?:-\d+)?")
_SCRIPTS = re.compile(r"(?:python|perl|ruby)(?:\d(?:\.\d{1,2}t?)?)?|node|nodejs|bash|sh|dash|zsh|fish|ksh")
_SOURCES = {"curl", "wget", "wget2", "aria2c", "firefox", "firefox-esr", "chrome", "chromium",
            "brave", "thunderbird", "telegram-deskto", "discord", "slack"}

SUMMARIES = {
    "credential_egress": "A process tree with additional risk signals tried to open a credential "
                         "store and then to reach a non-loopback address within 30 seconds.",
    "credential_local_dns": "A process tree with additional risk signals tried to open a credential "
                            "store and then to reach loopback port 53 within 30 seconds. Forwarding is unknown.",
    "document_burst": "A process or related tools requested changes to twenty distinct files "
                      "in Documents within two seconds. Check for unexpected bulk changes.",
    "persistence_write": "A process attempted to change a sensitive or otherwise unusual startup "
                         "or persistence target. Check whether this change was expected.",
    "memory_execution": "A process ran a memory-backed image or combined an execution request "
                        "with another memory or origin signal.",
    "process_interference": "A tracing or process memory write request coincided with another "
                            "process access or origin signal.",
    "kernel_activity": "A user namespace, io_uring or kernel module request coincided with "
                       "another kernel or origin signal.",
}


def _uint(value, bits=64, minimum=0):
    return type(value) is int and minimum <= value < 1 << bits


def _valid(event, uid):
    """Treat replay data as untrusted. Only known scalar fields may enter state."""
    if (type(event) is not dict or type(event.get("v")) is not int or event["v"] != 1
            or type(event.get("uid")) is not int or event["uid"] != uid
            or not _uint(event.get("ts"), minimum=1)
            or type(event.get("kind")) is not str or event["kind"] not in _KINDS):
        return False
    kind = event["kind"]
    if kind == "loss":
        return event.keys() == _LOSS and _uint(event["count"], minimum=1)
    if kind in _SOCKETS:
        if event.keys() != _NETWORK or type(event["external"]) is not bool:
            return False
        classes = {"tcp", "udp", "dns", "other"}
        if not event["external"]:
            classes.add("local_dns")
    else:
        if event.keys() != _PROCESS:
            return False
        classes = _FILE_CLASSES if kind in _FILES else {"other"}
        if kind == "exec":
            classes = _EXEC_CLASSES
        elif kind in _CHANGES:
            classes = _CHANGE_CLASSES
    return (_uint(event["pid"], 31, 1) and _uint(event["ppid"], 31)
            and _uint(event["start"], minimum=1) and _uint(event["pstart"])
            and _uint(event["cgroup"]) and _uint(event["dev"], 32) and _uint(event["ino"])
            and type(event["comm"]) is str and _COMM.fullmatch(event["comm"]) is not None
            and type(event["class"]) is str and event["class"] in classes)


def _recent(now, when, window):
    return when > 0 and 0 <= now - when <= window


@dataclass(frozen=True, slots=True)
class _Exposure:
    # Helpers can share this observation and its cooldown without inheriting
    # future observations from a long-lived shell.
    ts: int
    reported: dict


@dataclass(slots=True)
class _Sequence:
    # Shared by a risky root and its descendants. Ordinary applications never
    # share evidence just because they started from the same desktop or shell.
    origin: int = 0
    credential: _Exposure | None = None
    documents: dict = field(default_factory=dict)
    reported: dict = field(default_factory=dict)

    def exposed(self, ts):
        return self.credential is not None and _recent(ts, self.credential.ts, CREDENTIAL_WINDOW)

    def burst(self, ts, file):
        # Keep only the most recent distinct files. Reopening one, including
        # via a hard link, cannot advance the counter.
        if self.documents and ts < next(reversed(self.documents.values())):
            return False
        self.documents.pop(file, None)
        self.documents[file] = ts
        if len(self.documents) > DOCUMENT_COUNT:
            del self.documents[next(iter(self.documents))]
        return (len(self.documents) == DOCUMENT_COUNT
                and _recent(ts, next(iter(self.documents.values())), DOCUMENT_WINDOW))


@dataclass(slots=True)
class _Process:
    seen: int
    sequence: _Sequence = field(default_factory=_Sequence)
    interpreter: int = 0
    download: int = 0
    copy_input: int = 0
    runtime_risk: int = 0
    memfd_exec: int = 0
    signals: dict = field(default_factory=dict)

    def runtime(self, ts, kind, category):
        """Combine distinct attempts observed in this process or inherited at fork."""
        def recent(name):
            return _recent(ts, self.signals.get(name, 0), MEMORY_WINDOW)

        download = 0 < self.download <= ts
        origin = 0 < self.sequence.origin <= ts
        memfd_exec = _recent(ts, self.memfd_exec, MEMORY_WINDOW)
        if kind == "memfd" or kind in _INTERFERENCE or kind in _KERNEL:
            self.signals[kind] = max(ts, self.signals.get(kind, 0))
        if kind in ("exec", "execveat"):
            # Require a kernel-classified memfd image; Wayland/PipeWire/GTK/Electron
            # routinely create SHM memfds before unrelated helper execs.
            if category == "memfd":
                self.memfd_exec = max(ts, self.memfd_exec)
                return "memory_execution"
        if kind in ("mprotect", "anon_exec", "rwx"):
            # JITs routinely request executable pages alongside Wayland SHM memfds.
            if download or memfd_exec or recent("process_vm_writev"):
                return "memory_execution"
        if kind in _INTERFERENCE:
            if origin or any(recent(other) for other in _INTERFERENCE if other != kind):
                return "process_interference"
        if kind in _KERNEL:
            if (download or (kind == "module" and origin)
                    or any(recent(other) for other in _KERNEL if other != kind)):
                return "kernel_activity"
        return None


class Correlator:
    """Feed decoded records in sensor order. Create a new instance on restart."""

    def __init__(self, uid):
        if not _uint(uid, 32) or not 1000 <= uid <= 59999:
            raise ValueError("Invalid sensor UID")
        self.uid = uid
        self._processes = OrderedDict()
        self._origins = OrderedDict()
        self._latest = 0

    def _expire(self, ts):
        # CPUs may reserve ring entries in a different order from their clock
        # reads. Use a watermark for eviction, original times for all joins.
        self._latest = max(self._latest, ts)
        while self._processes and next(iter(self._processes.values())).seen < self._latest - PROCESS_IDLE:
            self._processes.popitem(last=False)
        while self._origins and next(iter(self._origins.values())) < self._latest - ORIGIN_WINDOW:
            self._origins.popitem(last=False)

    def _process(self, key, event):
        proc = self._processes.get(key)
        if proc is None:
            proc = _Process(self._latest)
            # A process may predate the sensor. Only use its initial task
            # name as a fallback. A later rename cannot erase interpreter status.
            if event["kind"] != "exec" and _SCRIPTS.fullmatch(event["comm"].lower()):
                proc.interpreter = event["ts"]
            parent = self._processes.get((event["ppid"], event["pstart"]))
            if parent:
                if 0 < parent.sequence.origin <= event["ts"]:
                    proc.sequence = parent.sequence
                    proc.download = parent.download
                elif parent.sequence.exposed(event["ts"]):
                    proc.sequence.credential = parent.sequence.credential
                if event["kind"] == "fork":
                    proc.interpreter = parent.interpreter or proc.interpreter
                    proc.copy_input = parent.copy_input
                    proc.memfd_exec = parent.memfd_exec
                    proc.signals = parent.signals.copy()
                    # Do not inherit plain SHM memfd creation across fork.
                    proc.signals.pop("memfd", None)
            if len(self._processes) >= PROCESS_LIMIT:
                self._processes.popitem(last=False)
            self._processes[key] = proc
        else:
            proc.seen = self._latest
            self._processes.move_to_end(key)
        return proc

    def _provenance(self, proc, event, file):
        """Inode hints survive moves and links. Copies require a recent input.

        Inode reuse and ordinary reads as data are possible. Neither a name nor
        an open attempt establishes the origin of the file's actual contents.
        """
        ts, kind, name = event["ts"], event["kind"], event["comm"].lower()
        source = (event["class"] == "download"
                  or _recent(ts, self._origins.get(file, 0), ORIGIN_WINDOW))
        if kind == "exec":
            # Interpreter status belongs to this image. Starting a shell
            # alone never makes its subsequent commands a risky family.
            proc.interpreter = ts if event["class"] == "interpreter" or _SCRIPTS.fullmatch(name) else 0
            # user_exec is derived from the image inode, independent of comm
            # and any short-lived file origin hint. Keep the input timestamp
            # across exec so a helper can inherit it without extending it.
            if (event["class"] == "user_exec" or _BUILD.fullmatch(name)) and not proc.sequence.origin:
                proc.sequence.origin = ts
        if source and kind in ("exec", "execveat"):
            proc.download = ts
            if not proc.sequence.origin:
                proc.sequence.origin = ts
        if source and kind == "open":
            # A renamed interpreter or copier may expose no recognizable name.
            # Reading data alone only provides a short window of context.
            proc.copy_input = max(ts, proc.copy_input)
        if (kind in ("write", "rename") and file[1] and event["class"] not in ("credential", "sensitive_persistence")
                and (event["class"] == "download" or name in _SOURCES or 0 < proc.sequence.origin <= ts
                     or _recent(ts, proc.copy_input, COPY_WINDOW))):
            self._origins[file] = max(ts, self._origins.get(file, 0))
            self._origins.move_to_end(file)
            if len(self._origins) > ORIGIN_LIMIT:
                self._origins.popitem(last=False)

    def feed(self, event):
        """Return zero or more redacted advisories. Raise ValueError on invalid input."""
        if not _valid(event, self.uid):
            raise ValueError("Invalid sensor event")
        kind, ts = event["kind"], event["ts"]
        self._expire(ts)
        if kind == "loss":
            # Drops may predate this report. Keep identity-bound evidence under
            # its normal capacity and time limits, without extending its life.
            return [dict(rule="telemetry_loss", uid=self.uid, pid=0, start=0, ts=ts,
                         summary=f"The kernel sensor reported {event['count']} lost event(s). "
                                 "Retained observations may span a gap.")]

        key = event["pid"], event["start"]
        if kind == "exit":
            self._processes.pop(key, None)
            return []
        proc = self._process(key, event)
        seq = proc.sequence
        category = event["class"]
        file = event["dev"], event["ino"]
        if kind in _FILES:
            self._provenance(proc, event, file)
        rule = None
        reported = seq.reported
        if kind == "open" and category == "credential":
            if not seq.origin and _recent(ts, proc.copy_input, CREDENTIAL_WINDOW):
                seq.origin = ts
            if 0 < seq.origin <= ts or 0 < proc.interpreter <= ts:
                if seq.credential is None or seq.credential.ts < ts:
                    seq.credential = _Exposure(ts, reported)
        elif kind in _SOCKETS and seq.exposed(ts):
            reported = seq.credential.reported
            if event["external"]:
                rule = "credential_egress"
            elif category in ("dns", "local_dns"):
                rule = "credential_local_dns"
        elif kind in _CHANGES and category == "document" and file[1] and seq.burst(ts, file):
            rule = "document_burst"
        elif kind in _CHANGES and category in ("persistence", "sensitive_persistence"):
            # Sensitive mutations (including authorized_keys) stand alone.
            # Keep requiring another cue for ordinary startup and .pth writes.
            if (category == "sensitive_persistence" or 0 < proc.download <= ts
                    or (0 < proc.interpreter <= ts and _recent(ts, proc.copy_input, COPY_WINDOW))
                    or _recent(ts, proc.runtime_risk, MEMORY_WINDOW) or seq.exposed(ts)):
                rule = "persistence_write"
        elif kind in _RUNTIME:
            rule = proc.runtime(ts, kind, category)
            if rule:
                proc.runtime_risk = max(ts, proc.runtime_risk)
                if not seq.origin:
                    seq.origin = ts

        if rule is None or ts - reported.get(rule, -COOLDOWN) < COOLDOWN:
            return []
        reported[rule] = ts
        return [dict(rule=rule, uid=self.uid, pid=key[0], start=key[1], ts=ts, summary=SUMMARIES[rule])]
