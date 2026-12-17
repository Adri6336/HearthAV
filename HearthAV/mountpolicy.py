# SPDX-License-Identifier: GPL-2.0-only
"""Verify an optional, administrator-provisioned mount. Never mount or remount."""
from contextlib import contextmanager
import os
from pathlib import Path
import stat
from typing import NamedTuple

from preservation import PIN, mount, opened, require, user


BASE = Path("/srv/hearthav")
SOURCE = Path("/var/lib/hearthav-inbox")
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


@contextmanager
def _admin_path(path, table):
    fd = ident = None
    try:
        for name in path.parts:
            child = os.open(name, PIN, dir_fd=fd)
            if fd is not None:
                os.close(fd)
            fd = child
            parent, ident = ident, mount(fd)
            # Check the mount before reading metadata or traversing further.
            require(ident in table and table[ident].filesystem in LOCAL, UNSAFE)
            require(_admin_directory(os.fstat(fd)), UNSAFE)
        require(os.readlink(f"/proc/self/fd/{fd}") == str(path), UNSAFE)
        yield fd, ident, parent
    finally:
        if fd is not None:
            os.close(fd)


def _searchable(fd):
    return os.access(f"/proc/self/fd/{fd}", os.X_OK, effective_ids=True)


def _private_bind(table, ident, uid):
    entry = table[ident]
    # Never descend into the original tree. Pin its root-only parent, which
    # must be on an ordinary filesystem mounted at /, /var or /var/lib.
    with _admin_path(SOURCE, table) as (fd, backing, _):
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700 and not _searchable(fd), UNSAFE)
        origin = table[backing]
        require(origin.device == entry.device and origin.filesystem == entry.filesystem
                and origin.root == b"/" and origin.target in {os.fsencode(p) for p in SOURCE.parents},
                UNSAFE)
        source = os.fsencode(SOURCE / str(uid))
        expected = source[len(origin.target.rstrip(b"/")):]
        require(entry.root == expected, UNSAFE)
        for key, other in table.items():
            if key == ident:
                continue
            # No overmounts beneath the private source or additional views
            # of the source tree, even via an alias of an ancestor directory.
            require(other.target != source and not other.target.startswith(source + b"/"), UNSAFE)
            if other.device != entry.device:
                continue
            require(other.root != expected and not other.root.startswith(expected + b"/"), UNSAFE)
            ancestor = other.root.rstrip(b"/")
            if expected.startswith(ancestor + b"/"):
                require(other.target.rstrip(b"/") + expected[len(ancestor):] == source, UNSAFE)


def _layout(table, ident, parent, path, uid):
    entry = table.get(ident)
    require(entry and ident != parent and entry.parent == parent and entry.target == os.fsencode(path)
            and entry.filesystem in (b"ext4", b"xfs")
            and all(row.parent != ident for row in table.values()), UNSAFE)
    if entry.root == b"/":
        require(all(row.device != entry.device for key, row in table.items() if key != ident), UNSAFE)
    else:
        _private_bind(table, ident, uid)


def verify():
    """Return the mount ID in this namespace or raise. Read-only service views are valid."""
    uid = user()
    volume = downloads().parent
    table = mount_table()
    with _admin_path(volume, table) as (fd, ident, parent):
        _layout(table, ident, parent, volume, uid)
        for name in ("Downloads", "Quarantine"):
            with opened(name, PIN, fd) as node:
                require(mount(node) == ident, UNSAFE)
                info = os.fstat(node)
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
                        and stat.S_IMODE(info.st_mode) == 0o700, UNSAFE)
        require(os.fstatvfs(fd).f_flag & REQUIRED == REQUIRED
                and os.readlink(f"/proc/self/fd/{fd}") == str(volume), UNSAFE)
        _layout(mount_table(), ident, parent, volume, uid)
        return ident
