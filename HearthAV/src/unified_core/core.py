#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Consume a private v1 sensor stream. Replay uses stdin and stdout only."""
import argparse
from collections import deque
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import struct
import sys
import time

if __name__ == "__main__":
    _here = Path(__file__).resolve().parent
    sys.path.insert(0, str(_here))
    if _here.parent.name == "src" and (_here.parents[1] / "hearthav").is_file():
        for _sub in sorted((_here.parents[1] / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))

from correlation import Correlator


MAX_LINE = 512
HISTORY = 32
REQUESTS_PER_SECOND = 8
# Shared with sensor/event.h. Validate the resulting events identically to replay.
FRAME = struct.Struct("<6Q6I16s")
KINDS = ("fork", "exec", "exit", "open", "write", "connect", "sendmsg", "memfd", "execveat",
         "rwx", "mprotect", "anon_exec", "ptrace", "process_vm_writev", "io_uring", "userns",
         "module", "rename", "unlink", "truncate", "loss", "heartbeat")
CATEGORIES = ("other", "credential", "document", "persistence", "download", "tcp", "udp",
              "dns", "local_dns", "memfd", "user_exec", "interpreter", "sensitive_persistence")


def decode_frame(fields, uid):
    ts, start, pstart, cgroup, ino, count, pid, ppid, dev, kind, category, owner, comm = fields
    if owner != uid or kind >= len(KINDS) or category >= len(CATEGORIES):
        raise ValueError("Invalid frame header")
    kind = KINDS[kind]
    if kind in ("heartbeat", "loss"):
        if any((start, pstart, cgroup, ino, pid, ppid, dev, category)) or comm.strip(b"\0"):
            raise ValueError("Invalid control frame")
        if kind == "heartbeat":
            if ts or count:
                raise ValueError("Invalid heartbeat")
            return None
        return {"v": 1, "kind": kind, "ts": ts, "uid": uid, "count": count}
    name = comm.rstrip(b"\0")
    if count or len(name) == 16 or b"\0" in name:
        raise ValueError("Invalid frame payload")
    category = CATEGORIES[category]
    event = {"v": 1, "kind": kind, "ts": ts, "uid": uid, "pid": pid, "start": start,
             "ppid": ppid, "pstart": pstart, "cgroup": cgroup, "comm": name.decode("ascii"),
             "dev": dev, "ino": ino, "class": category}
    if kind in ("connect", "sendmsg"):
        if category not in ("tcp", "udp", "dns", "local_dns"):
            raise ValueError("Invalid network class")
        event["external"] = category != "local_dns"
        if category == "local_dns":
            event["class"] = "dns"
    return event


class BinaryStream:
    def __init__(self, uid):
        self.uid = uid
        self.engine = Correlator(uid)
        self.partial = b""

    def feed(self, block):
        data = self.partial + block
        end = len(data) - len(data) % FRAME.size
        self.partial = data[end:]
        for fields in FRAME.iter_unpack(memoryview(data)[:end]):
            event = decode_frame(fields, self.uid)
            if event is not None:
                yield from self.engine.feed(event)


def unique_fields(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate sensor field")
    return result


class Stream:
    """Handle fragmented pipe writes without buffering an unbounded record."""
    def __init__(self, uid):
        self.engine = Correlator(uid)
        self.partial = b""

    def feed(self, block):
        *lines, self.partial = (self.partial + block).split(b"\n")
        if len(self.partial) >= MAX_LINE:
            raise ValueError("Oversized sensor record")
        for line in lines:
            if not line or len(line) >= MAX_LINE:
                raise ValueError("Invalid sensor record")
            event = json.loads(line.decode("ascii"), object_pairs_hook=unique_fields)
            yield from self.engine.feed(event)


def replay(source, uid):
    stream = Stream(uid)
    while block := source.read1(16384):
        for alert in stream.feed(block):
            print(json.dumps(alert), flush=True)
    if stream.partial:
        raise ValueError("Truncated sensor record")


def publish(server, uid, history, generation):
    # The service never accepts data, commands or filenames from the desktop.
    # One bounded packet per connection, only for the monitored local UID.
    try:
        client, _ = server.accept()
        with client:
            client.setblocking(False)
            _, peer, _ = struct.unpack("iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer == uid:
                client.send(json.dumps([generation, list(history)]).encode("ascii"))
    except (BlockingIOError, ConnectionError):
        pass


def notify(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        channel.sendto(message, "/run/systemd/notify")


def private_directory(folder, uid):
    # Linux POSIX ACL. Only the service owner and the monitored UID may
    # traverse this directory. Fail startup if the filesystem lacks ACLs.
    none = 0xffffffff
    entries = ((1, 7, none), (2, 1, uid), (4, 0, none), (16, 1, none), (32, 0, none))
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    os.setxattr(folder, "system.posix_acl_access", acl, follow_symlinks=False)


def serve(uid):
    stream = BinaryStream(uid)
    history = deque(maxlen=HISTORY)
    generation = time.monotonic_ns()
    number = 0
    folder = Path(f"/run/hearthav-sensor-{uid}")
    info = folder.lstat()
    if (os.getuid() in (0, uid) or info.st_uid != os.getuid() or not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077 or not stat.S_ISFIFO(os.fstat(0).st_mode)):
        raise ValueError("Invalid service context")
    path = folder/"alerts"
    with selectors.DefaultSelector() as loop, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        path.unlink(missing_ok=True)
        server.bind(str(path))
        server.setblocking(False)
        server.listen(8)
        path.chmod(0o622)  # connect requires write permission on the socket.
        private_directory(folder, uid)
        loop.register(0, selectors.EVENT_READ)
        loop.register(server, selectors.EVENT_READ)
        notify(b"READY=1\nSTATUS=Kernel event stream connected")
        last_input = time.monotonic()
        next_beat = last_input + 2
        replenish = last_input + 1
        remaining = REQUESTS_PER_SECOND
        while True:
            for key, _ in loop.select(max(0, replenish - time.monotonic())):
                if key.fd != 0:
                    publish(server, uid, history, generation)
                    remaining -= 1
                    if not remaining:
                        loop.unregister(server)
                    continue
                block = os.read(0, 16384)
                if not block:
                    raise ValueError("Sensor disconnected")
                last_input = time.monotonic()
                for alert in stream.feed(block):
                    number += 1
                    history.append((number, alert["rule"], alert["pid"], alert["ts"]))
                    print(json.dumps(alert), flush=True)
            # The native reader also sends a heartbeat on idle poll timeouts.
            # A responsive IPC loop alone cannot establish sensor health.
            now = time.monotonic()
            if now >= replenish:
                if not remaining:
                    loop.register(server, selectors.EVENT_READ)
                remaining = REQUESTS_PER_SECOND
                replenish = now + 1
            if now - last_input > 5:
                raise ValueError("Sensor stalled")
            if now >= next_beat:
                notify(b"WATCHDOG=1")
                next_beat = now + 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="store_true", help="read recorded JSON lines without a service")
    parser.add_argument("uid", type=int)
    args = parser.parse_args()
    try:
        if args.replay:
            replay(sys.stdin.buffer, args.uid)
        else:
            serve(args.uid)
    except (ValueError, OSError, RecursionError):
        # Never include the offending record, process name or exception text.
        sys.exit("HearthAV sensor stream invalid or unavailable.")


if __name__ == "__main__":
    main()
