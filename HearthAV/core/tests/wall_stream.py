#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the packaged offline replay over a synthetic day. No network or kernel attachment."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import resource
import ssl
import struct
import subprocess
import tempfile


SECOND = 1_000_000_000
HEADER = struct.Struct("<6Q6I16s16sHHBBBBIIHHI")
EVENT = struct.Struct("<6Q6I16s4I16sHBBI")
FIELDS = {"uid", "pid", "ts", "rule", "score", "factors", "proposed", "level"}
TCP, UDP = 6, 17


def hello():
    # Produce a ClientHello entirely in memory. No transport, server or keys on disk.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    outgoing = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname="private.invalid")
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = outgoing.read()
    assert b"private.invalid" in data
    return data


def write_stream(out, hours):
    handshake = hello()
    ssh = b"SSH-2.0-private\r\n"
    initial = (b"\xc0\x00\x00\x00\x01\x08" + bytes(8) + b"\x00\x00\x44\x9e").ljust(1200, b"\0")
    question = b"\x07private\x07invalid\x00\x00\x01\x00\x01"
    address = b"\xc0\x00\x02\x09"
    counts = Counter()

    def emit(tag, header, payload=b""):
        assert len(header) == 128
        out.write(struct.pack("<BH", tag, 128+len(payload)) + header + payload)
        counts["samples" if tag else "events"] += 1

    for second in range(hours*3600):
        uid = 1000 + second % 64
        pid = uid + 10_000
        base = (second+2) * SECOND
        started = (1 + second//3600 * 3600) * SECOND
        if second % 3600 < 64:
            emit(0, EVENT.pack(base, started, 0, uid, pid, 0, pid, 1, 8, 1, 10, uid,
                               b"private", 1, 0, 0, 0, b"", 0, 0, 0, 0))
        local = bytes((10, 0, 1, uid-999))

        def send(offset, flow, port, protocol, data, incoming=0, seq=0):
            header = HEADER.pack(base+offset, started, uid, second*4+flow, 0, pid,
                                 8, 1, uid, pid, 0, 0, address, local, port, 30000+flow,
                                 protocol, incoming, 0x18 if protocol == TCP else 0, 2, seq,
                                 len(data), len(data), 1, 0)
            emit(1, header, data)

        ident = struct.pack(">H", second % 65536)
        send(1, 1, 53, UDP, ident + b"\x01\x00\x00\x01" + bytes(6) + question)
        send(2, 1, 53, UDP, ident + b"\x81\x80\x00\x01\x00\x01" + bytes(4) + question
             + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + address, 1)
        send(3, 2, 443, TCP, handshake[:23], seq=10)
        send(4, 2, 443, TCP, handshake[23:], seq=33)
        send(5, 3, 22, TCP, ssh, seq=50)
        send(6, 3, 22, TCP, ssh, 1, 100)
        send(7, 4, 443, UDP, initial)
        if second % 60 == 0:
            # One known review per minute, rotated across all accounts.
            actor = 1000 + (second//60) % 64
            emit(0, EVENT.pack(base+8, base, 0, actor, 0, 0, actor+20_000, 1, 0, 5, 5, actor,
                               b"private", 0, 0, 0, 0, b"\xa9\xfe\xa9\xfe", 80, 2, TCP, 0))
    return counts


def verify(lines, hours):
    seen, cadence = set(), set()
    rules = Counter()
    for line in lines:
        assert len(line) < 2048 and all(word not in line for word in
                                       (b"private", b"192.0.2.", b"169.254.", b"SSH-2.0"))
        row = json.loads(line)
        assert set(row) == FIELDS and row["level"] == 1 and 0 <= row["score"] <= 100
        assert 1000 <= row["uid"] < 1064
        rules[row["rule"]] += 1
        if row["rule"] == "wall.cloud_metadata":
            minute = (row["ts"]//SECOND-2)//60
            assert row["pid"] == row["uid"]+20_000 and row["uid"] == 1000+minute % 64
            assert row["ts"] == (minute*60+2)*SECOND+8 and minute not in seen
            seen.add(minute)
        else:
            assert row["pid"] == row["uid"]+10_000
            if row["rule"] == "wall.periodic_egress":
                elapsed = row["ts"]//SECOND-2
                assert 0 <= elapsed < hours*3600 and row["uid"] == 1000 + elapsed % 64
                cadence.add((elapsed//3600, row["uid"]))
    assert len(cadence) == hours*64, len(cadence)
    assert seen == set(range(hours*60)), len(seen)
    return rules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hearthd", type=Path, help="Trusted local daemon executable")
    parser.add_argument("--hours", type=int, choices=range(1, 25), default=24)
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or not __debug__:
        parser.error("Run as an ordinary user with assertions enabled")
    with tempfile.TemporaryFile() as reports:
        with subprocess.Popen([args.hearthd.resolve(strict=True), "replay", "wall", "stream"],
                              stdin=subprocess.PIPE, stdout=reports) as proc:
            with proc.stdin as stream:
                counts = write_stream(stream, args.hours)
            assert proc.wait(timeout=30) == 0
        reports.seek(0)
        rules = verify(reports, args.hours)
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    assert 0 < rss <= 128*1024, rss
    print(json.dumps(dict(hours=args.hours, accounts=64, **counts, rules=rules, peak_rss_kib=rss)))
    print("HEARTH_WALL_STREAM_PASS")


if __name__ == "__main__":
    main()
