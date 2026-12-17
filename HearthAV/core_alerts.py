# SPDX-License-Identifier: GPL-2.0-only
"""Read advisory counters from the optional per-UID kernel sensor."""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from correlation import SUMMARIES


def snapshot(uid):
    # /run is administrator-owned. systemd creates a non-writable directory
    # for this DynamicUser instance before starting the sensor.
    folder = Path(f"/run/hearthav-sensor-{uid}")
    try:
        info = folder.lstat()
    except FileNotFoundError:
        # An enabled instance can fail before the first successful connection.
        unit = f"/etc/systemd/system/multi-user.target.wants/hearthav-sensor@{uid}.service"
        if os.path.lexists(unit):
            raise ValueError("Enabled sensor has no runtime directory")
        return None
    if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022 or
            not 61184 <= info.st_uid <= 65519 or info.st_uid == uid):
        raise ValueError("Unexpected sensor owner")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.settimeout(.05)
        sock.connect(str(folder/"alerts"))
        _, peer, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer != info.st_uid:
            raise ValueError("Unexpected sensor peer")
        packet = sock.recv(4097)
        if len(packet) > 4096:
            raise ValueError("Oversized sensor response")
        return json.loads(packet.decode("ascii"))


def validate(packet, now):
    if type(packet) is not list or len(packet) != 2:
        raise ValueError("Invalid sensor packet")
    generation, rows = packet
    if (type(generation) is not int or not 0 < generation <= now or
            type(rows) is not list or len(rows) > 32):
        raise ValueError("Invalid sensor header")
    previous = 0
    for row in rows:
        if type(row) is not list or len(row) != 4:
            raise ValueError("Invalid sensor alert")
        number, rule, pid, ts = row
        if (type(number) is not int or not 0 < number < 1 << 64 or
                (previous and number != previous + 1) or type(rule) is not str or
                (rule not in SUMMARIES and rule != "telemetry_loss") or
                type(pid) is not int or not 0 <= pid < 1 << 31 or
                (pid == 0) != (rule == "telemetry_loss") or type(ts) is not int or not 0 < ts <= now):
            raise ValueError("Invalid sensor alert fields")
        previous = number
    return generation, rows


class Alerts:
    def __init__(self):
        self.generation = self.number = 0
        self.state = "off"

    def poll(self, emit):
        try:
            packet = snapshot(os.getuid())
            if packet is None and not self.generation:
                self.state = "off"
                return
            now = time.monotonic_ns()
            generation, rows = validate(packet, now)
        except (ValueError, OSError, RecursionError):
            if self.state != "unavailable":
                emit("error", "Kernel sensor", "Kernel alert stream unavailable. Check the sensor service.")
            self.state = "unavailable"
            return
        self.state = "connected"
        if generation != self.generation:
            self.generation, self.number = generation, 0
        if rows and rows[0][0] > self.number + 1:
            emit("error", "Kernel sensor", "Some alerts expired before delivery. Check the service journal.")
        historical = False
        for number, rule, pid, ts in rows:
            if number <= self.number:
                continue
            if now - ts > 60_000_000_000:
                historical = True
            elif rule == "telemetry_loss":
                emit("error", "Kernel sensor", "Kernel events were lost. Behavior correlation restarted.")
            else:
                emit("review", "Kernel sensor", f"{SUMMARIES[rule]} (PID {pid})")
            self.number = number
        if historical:
            emit("change", "Kernel sensor", "Earlier sensor alerts are available in the service journal.")
