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
ORIGIN_WINDOW = 120 * SECOND
COPY_WINDOW = 10 * SECOND
CREDENTIAL_WINDOW = 30 * SECOND
MEMORY_WINDOW = 10 * SECOND
DOCUMENT_WINDOW = 2 * SECOND
DOCUMENT_COUNT = 5
COOLDOWN = 60 * SECOND

_BASE = {"v", "kind", "ts", "uid"}
_LOSS = _BASE | {"count"}
_PROCESS = _BASE | {"pid", "start", "ppid", "pstart", "cgroup", "comm", "dev", "ino", "class"}
_NETWORK = _PROCESS | {"external"}
_FILES = {"open", "write", "exec"}
_SOCKETS = {"connect", "sendmsg"}
_KINDS = _FILES | _SOCKETS | {
    "loss", "fork", "exit", "memfd", "execveat", "rwx", "ptrace", "process_vm_writev",
    "io_uring", "userns", "module", "mprotect", "anon_exec",
}
_COMM = re.compile(r"[A-Za-z0-9_+.-]{0,15}")
_PACKAGE = re.compile(r"pip(?:[23](?:\.[0-9]+)?)?|pipx|npm|npx|pnpm|yarn|cargo|poetry|uv")
_SCRIPTS = re.compile(r"python(?:[23](?:\.[0-9]+)?)?|node|nodejs|perl|ruby|bash|sh|dash|zsh|fish")
_SOURCES = {"curl", "wget", "wget2", "aria2c", "firefox", "firefox-esr", "chrome", "chromium",
            "brave", "thunderbird", "telegram-deskto", "discord", "slack"}
_COPIERS = {"cp", "mv", "install", "rsync", "tar", "unzip", "7z", "7zz", "bsdtar", "unrar"}

SUMMARIES = {
    "credential_egress": "A package or download-related process tree attempted to open a credential "
                         "store, then attempted non-loopback network access within 30 seconds.",
    "document_burst": "A process or related tools requested write access to five distinct files "
                      "in Documents within two seconds. Check for unexpected bulk changes.",
    "persistence_write": "A process with download or other risk signals attempted to open a "
                         "startup or persistence file for writing.",
    "memory_execution": "A process requested descriptor execution after a memory file request, "
                        "or writable executable memory after a download signal.",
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
    else:
        if event.keys() != _PROCESS:
            return False
        classes = {"credential", "document", "persistence", "download", "other"} if kind in _FILES else {"other"}
    return (_uint(event["pid"], 31, 1) and _uint(event["ppid"], 31)
            and _uint(event["start"], minimum=1) and _uint(event["pstart"])
            and _uint(event["cgroup"]) and _uint(event["dev"], 32) and _uint(event["ino"])
            and type(event["comm"]) is str and _COMM.fullmatch(event["comm"]) is not None
            and type(event["class"]) is str and event["class"] in classes)


def _recent(now, when, window):
    return when > 0 and 0 <= now - when <= window


@dataclass(slots=True)
class _Sequence:
    # Shared by a risky root and its descendants. Ordinary applications never
    # share evidence just because they started from the same desktop or shell.
    origin: int = 0
    credential: int = 0
    documents: dict = field(default_factory=dict)
    reported: dict = field(default_factory=dict)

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
    download: int = 0
    copy_input: int = 0
    memfd: int = 0
    memory: int = 0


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
            parent = self._processes.get((event["ppid"], event["pstart"]))
            if parent:
                if 0 < parent.sequence.origin <= event["ts"]:
                    proc.sequence = parent.sequence
                    proc.download = parent.download
                if event["kind"] == "fork":
                    proc.copy_input = parent.copy_input
                    proc.memfd = parent.memfd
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
            proc.copy_input = 0
            if _PACKAGE.fullmatch(name) and not proc.sequence.origin:
                proc.sequence.origin = ts
        if source and (kind == "exec" or (kind == "open" and _SCRIPTS.fullmatch(name))):
            proc.download = ts
            if not proc.sequence.origin:
                proc.sequence.origin = ts
        if source and kind == "open" and name in _COPIERS:
            proc.copy_input = ts
        if (kind == "write" and file[1] and event["class"] != "credential"
                and (source or name in _SOURCES or proc.download
                     or _recent(ts, proc.copy_input, COPY_WINDOW))):
            self._origins[file] = ts
            self._origins.move_to_end(file)
            if len(self._origins) > ORIGIN_LIMIT:
                self._origins.popitem(last=False)

    def feed(self, event):
        """Return zero or more redacted advisories. Raise ValueError on invalid input."""
        if not _valid(event, self.uid):
            raise ValueError("Invalid sensor event")
        kind, ts = event["kind"], event["ts"]
        if kind == "loss":
            # Discard context at the report boundary. A drop can predate its report.
            self._processes.clear()
            self._origins.clear()
            return [dict(rule="telemetry_loss", uid=self.uid, pid=0, start=0, ts=ts,
                         summary=f"The kernel sensor reported {event['count']} lost event(s). "
                                 "Correlation state cleared.")]

        self._expire(ts)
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
        if kind == "open" and category == "credential" and 0 < seq.origin <= ts:
            seq.credential = max(ts, seq.credential)
        elif kind in _SOCKETS and event["external"] and _recent(ts, seq.credential, CREDENTIAL_WINDOW):
            rule = "credential_egress"
        elif kind == "write" and category == "document" and file[1] and seq.burst(ts, file):
            rule = "document_burst"
        elif kind == "write" and category == "persistence":
            # Package managers commonly write .pth files. Require another cue.
            if (0 < proc.download <= ts or _recent(ts, proc.memory, MEMORY_WINDOW)
                    or _recent(ts, seq.credential, CREDENTIAL_WINDOW)):
                rule = "persistence_write"
        elif kind == "memfd":
            proc.memfd = ts
        elif ((kind == "execveat" and _recent(ts, proc.memfd, MEMORY_WINDOW))
              or (kind == "rwx" and 0 < proc.download <= ts)):
            proc.memory = ts
            rule = "memory_execution"

        if rule is None or ts - seq.reported.get(rule, -COOLDOWN) < COOLDOWN:
            return []
        seq.reported[rule] = ts
        return [dict(rule=rule, uid=self.uid, pid=key[0], start=key[1], ts=ts, summary=SUMMARIES[rule])]
