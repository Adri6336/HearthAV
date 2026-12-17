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
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from correlation import Correlator


MAX_LINE = 512
HISTORY = 32


def unique_fields(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate sensor field")
    return result


class Stream:
    """Handle fragmented pipe writes without buffering an unbounded record."""
    def __init__(self, uid, *, live=False):
        self.engine = Correlator(uid)
        self.partial = b""
        self.live = live

    def feed(self, block):
        *lines, self.partial = (self.partial + block).split(b"\n")
        if len(self.partial) >= MAX_LINE:
            raise ValueError("Oversized sensor record")
        for line in lines:
            if not line and self.live:  # Idle heartbeat from the private pipe.
                continue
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
            _, peer, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer == uid:
                client.send(json.dumps([generation, list(history)]).encode("ascii"))
    except (BlockingIOError, ConnectionError):
        pass


def notify(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        channel.sendto(message, "/run/systemd/notify")


def serve(uid):
    stream = Stream(uid, live=True)
    history = deque(maxlen=HISTORY)
    generation = time.monotonic_ns()
    number = 0
    folder = Path(f"/run/hearthav-sensor-{uid}")
    info = folder.lstat()
    if (os.getuid() in (0, uid) or info.st_uid != os.getuid() or not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o022 or not stat.S_ISFIFO(os.fstat(0).st_mode)):
        raise ValueError("Invalid service context")
    path = folder/"alerts"
    with selectors.DefaultSelector() as loop, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        path.unlink(missing_ok=True)
        server.bind(str(path))
        server.setblocking(False)
        server.listen(8)
        path.chmod(0o666)  # SO_PEERCRED gates the reply.
        loop.register(0, selectors.EVENT_READ)
        loop.register(server, selectors.EVENT_READ)
        notify(b"READY=1\nSTATUS=Kernel event stream connected")
        last_input = time.monotonic()
        next_beat = last_input + 2
        while True:
            for key, _ in loop.select(2):
                if key.fd != 0:
                    publish(server, uid, history, generation)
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
