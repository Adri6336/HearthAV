#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Install signed site lists offline. The Firefox native host only serves snapshots."""
from dataclasses import dataclass
import fcntl
import functools
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    _here = Path(__file__).resolve().parent
    sys.path.insert(0, str(_here))
    if _here.parent.name == "src" and (_here.parents[1] / "hearthav").is_file():
        for _sub in sorted((_here.parents[1] / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))

import generation
import guard

ROOT, OWNER = Path("/"), 0
AUTHORITY = Path("etc/hearthav-web/authority")
CURRENT = Path("var/lib/hearthav-web/current")
MAX_ENTRIES = 12000
MAX_BYTES = MAX_ENTRIES * 65 + 192
MAX_AGE = 86400
ERRORS = (ValueError, OSError, subprocess.SubprocessError)


@dataclass(frozen=True)
class Feed:
    generation: int
    issued: int
    expires: int
    entries: tuple

    def state(self):
        now = int(time.time())
        if self.issued > now:
            return "invalid"
        return "ready" if now < self.expires else "expired"


def verify(authority, data):
    """Check the signed bytes even for an expired previous generation."""
    pin = re.fullmatch(rb"([a-z0-9-]{1,32}) license-accepted ([a-f0-9]{64})\n", authority)
    if not pin or not 64 < len(data) <= MAX_BYTES:
        raise ValueError("Missing authority, license acceptance or invalid size")
    public = generation.PUBLIC_PREFIX + bytes.fromhex(pin[2].decode("ascii"))
    signed = data[64:]
    generation.verify_signature(public, signed, data[:64])
    header, newline, records = signed.partition(b"\n")
    fields = re.fullmatch(rb"hearth-web-v1 ([a-z0-9-]{1,32}) ([1-9][0-9]{0,14}) "
                          rb"([1-9][0-9]{0,10}) ([1-9][0-9]{0,10})", header)
    if not newline or not fields or fields[1] != pin[1]:
        raise ValueError("Wrong site list format or source")
    number, issued, expires = (int(fields[i]) for i in (2, 3, 4))
    if not 0 < expires - issued <= MAX_AGE or len(records) > 65*MAX_ENTRIES or len(records) % 65:
        raise ValueError("Invalid site list lifetime or size")
    entries = []
    for i in range(0, len(records), 65):
        line = records[i:i+65].decode("ascii")
        if not re.fullmatch(r"[a-f0-9]{64}\n", line) or (entries and line[:-1] <= entries[-1]):
            raise ValueError("Expected sorted unique SHA-256 digests")
        entries.append(line[:-1])
    return Feed(number, issued, expires, tuple(entries))


def _read(path):
    guard.trusted_parent(ROOT, path, OWNER)
    return guard.read_file(ROOT/path, 128 if path == AUTHORITY else MAX_BYTES, OWNER, 0o644)


def _stamp(path):
    guard.trusted_parent(ROOT, path, OWNER)
    meta = (ROOT/path).lstat()
    return meta.st_dev, meta.st_ino, meta.st_mtime_ns, meta.st_ctime_ns


@functools.lru_cache(maxsize=1)
def _current(authority_stamp, feed_stamp):
    # Desktop refreshes should not spawn a verifier while both inputs are stable.
    feed = verify(_read(AUTHORITY), _read(CURRENT))
    if (authority_stamp, feed_stamp) != (_stamp(AUTHORITY), _stamp(CURRENT)):
        raise ValueError("Site list changed during verification")
    return feed


def status(*, snapshot=False):
    try:
        try:
            inputs = _stamp(AUTHORITY), _stamp(CURRENT)
        except FileNotFoundError:
            return {"state": "offline"}
        # Once both inputs exist, a missing local verifier or an interrupted
        # read is a verification failure. Retry on the next refresh.
        feed = _current(*inputs)
    except ERRORS:
        return {"state": "invalid"}
    report = dict(state=feed.state(), generation=feed.generation, issued=feed.issued,
                  expires=feed.expires, count=len(feed.entries))
    if snapshot and report["state"] == "ready":
        report["entries"] = feed.entries
    return report


def summary(*, managed=False):
    report = status()
    state = report["state"]
    if state == "ready":
        if not report["count"]:
            return "Site checks unavailable · Signed site list is empty"
        return f"Signed site list · {report['count']:,} entries · Browser checks unconfirmed"
    if state == "offline":
        return "Site checks unavailable · Local list offline · Check site list setup"
    if state == "expired":
        return "Site checks unavailable · " + (
            "Ask your administrator to refresh the expired list" if managed else
            "The local list expired. Check for updates or ask someone you trust to help refresh it.")
    return "Site checks unavailable · Cannot verify list · Check clock, list and verifier"


def install(data, *, enroll=False):
    """The signed current snapshot is the durable generation floor, including after expiry."""
    if os.getuid() != OWNER or os.geteuid() != OWNER:
        raise PermissionError("Requires administrator")
    guard.trusted_parent(ROOT, CURRENT, OWNER)
    dest = ROOT/CURRENT
    directory = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        authority = _read(AUTHORITY)
        candidate = verify(authority, data)
        if enroll:
            if os.path.lexists(dest):
                raise ValueError("Already enrolled")
        else:
            previous = verify(authority, _read(CURRENT))
            if candidate.generation <= previous.generation or candidate.issued < previous.issued:
                raise ValueError("Site list rollback")
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as staged:
            try:
                staged.write(data)
                staged.flush()
                os.fchmod(staged.fileno(), 0o644)
                os.fsync(staged.fileno())
                staged.seek(0)
                if (staged.read() != data or _read(AUTHORITY) != authority
                        or candidate.state() != "ready"):
                    raise ValueError("Staged site list, authority or freshness changed")
                os.replace(staged.name, dest)
                os.fsync(directory)
            finally:
                Path(staged.name).unlink(missing_ok=True)
    finally:
        os.close(directory)


def native(source, sink):
    # Accept just one fixed request. No file names, URLs, lookup hashes or commands.
    request = b'"snapshot"'
    try:
        if source.read(4) != struct.pack("=I", len(request)) or source.read(len(request)) != request:
            return 2
        body = json.dumps(status(snapshot=True), separators=(",", ":")).encode("ascii")
        packet = struct.pack("=I", len(body)) + body
        if sink.write(packet) != len(packet):
            return 2
        sink.flush()
    except (OSError, ValueError):
        return 2
    return 0


def main(args):
    if args == ["native"]:
        if not os.getuid() or os.geteuid() != os.getuid():
            return 2
        return native(sys.stdin.buffer, sys.stdout.buffer)
    if args == ["status"]:
        report = status()
        print(json.dumps(report))
        return 0 if report["state"] == "ready" else 2
    if args in (["enroll"], ["update"]):
        try:
            install(sys.stdin.buffer.read(MAX_BYTES+1), enroll=args == ["enroll"])
        except ERRORS:
            print("Site list operation failed. Check the authority, generation, signature, "
                  "local verifier, clock and storage permissions.", file=sys.stderr)
            if args == ["update"]:
                print("If the current list is missing or corrupt, restore a known-current "
                      "checkpoint before updating.", file=sys.stderr)
            return 2
        return 0
    print("Usage: web_reputation.py {status|enroll|update|native}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
