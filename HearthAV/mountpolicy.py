# SPDX-License-Identifier: GPL-2.0-only
"""Verify an optional, administrator-provisioned volume. Never mount or remount."""
import os
from pathlib import Path
import stat
from typing import NamedTuple

from preservation import PIN, mount, opened, require, user


BASE = Path("/srv/hearthav")
REQUIRED = os.ST_NODEV | os.ST_NOSUID | os.ST_NOEXEC
LOCAL = (b"ext4", b"xfs", b"btrfs", b"tmpfs")
UNSAFE = "Cannot verify the dedicated Downloads and Quarantine mount"


def downloads():
    return BASE / str(os.getuid()) / "Downloads"


def quarantine():
    return downloads().parent / "Quarantine"


class Entry(NamedTuple):
    parent: bytes
    device: bytes
    root: bytes
    target: bytes
    filesystem: bytes


def mount_table():
    """Bound memory and work. Mountinfo paths are kernel-escaped, never evaluated."""
    with open("/proc/self/mountinfo", "rb") as stream:
        rows = stream.read(1048577)
    require(len(rows) <= 1048576 and rows.count(b"\n") <= 4096 and rows.endswith(b"\n"),
            "Incomplete mount table")
    table = {}
    for row in rows[:-1].split(b"\n"):
        fields, _, rest = row.partition(b" - ")
        parts = fields.split(b" ", 5)
        fs = rest.partition(b" ")[0]
        require(len(parts) == 6 and fs and parts[0].isdigit() and parts[0] not in table,
                "Invalid mount table")
        table[parts[0]] = Entry(*parts[1:5], fs)
    return table


def _admin_directory(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def _dedicated(table, ident, parent, path):
    entry = table.get(ident)
    # Reject visible aliases (including bind mounts) and child mounts anywhere
    # on the volume. A bind of a subdirectory also has a different root.
    require(entry and ident != parent and entry.parent == parent and entry.target == os.fsencode(path)
            and entry.root == b"/" and entry.filesystem in (b"ext4", b"xfs")
            and all(other.parent != ident and other.device != entry.device
                    for key, other in table.items() if key != ident), UNSAFE)


def verify():
    """Return the mount ID in this namespace or raise. Read-only service views are valid."""
    uid = user()
    volume = downloads().parent
    fd = ident = None
    try:
        table = mount_table()
        for name in volume.parts:
            child = os.open(name, PIN, dir_fd=fd)
            if fd is not None:
                os.close(fd)
            fd = child
            parent, ident = ident, mount(fd)
            # Check the mount before reading metadata or traversing further.
            require(ident in table and table[ident].filesystem in LOCAL, UNSAFE)
            require(_admin_directory(os.fstat(fd)), UNSAFE)
        _dedicated(table, ident, parent, volume)
        for name in ("Downloads", "Quarantine"):
            with opened(name, PIN, fd) as node:
                require(mount(node) == ident, UNSAFE)
                info = os.fstat(node)
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
                        and stat.S_IMODE(info.st_mode) == 0o700, UNSAFE)
        require(os.fstatvfs(fd).f_flag & REQUIRED == REQUIRED
                and os.readlink(f"/proc/self/fd/{fd}") == str(volume), UNSAFE)
        _dedicated(mount_table(), ident, parent, volume)
        return ident
    finally:
        if fd is not None:
            os.close(fd)
