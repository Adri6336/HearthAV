# SPDX-License-Identifier: GPL-2.0-only
"""Explicit, hash-bound isolation of a single file on the same filesystem."""
import ctypes
import json
import os
from pathlib import Path
import re
import stat
import uuid

from scanner import HOME, STATE, HERE, LIMIT, digest, pinned, regular, stamp

VAULT = STATE / "quarantine"


def move_once(source, destination, identity):
    """Atomic rename, confined to open parent directories; never replace a destination."""
    left = pinned(source.parent)
    try:
        right = pinned(destination.parent)
        try:
            if not stat.S_ISDIR(os.fstat(left).st_mode) or not stat.S_ISDIR(os.fstat(right).st_mode):
                raise ValueError("unsafe directory")
            src = os.stat(source.name, dir_fd=left, follow_symlinks=False)
            if stamp(src) != stamp(identity):
                raise ValueError("source changed")
            libc = ctypes.CDLL(None, use_errno=True)
            rename = libc.renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            if rename(left, os.fsencode(source.name), right, os.fsencode(destination.name), 1):
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            dest = os.stat(destination.name, dir_fd=right, follow_symlinks=False)
            if not os.path.samestat(dest, identity):
                raise ValueError("file changed during move. Review both locations.")
        finally:
            os.close(right)
    finally:
        os.close(left)


def home_path(path):
    path = Path(os.path.abspath(path))
    if HOME not in path.parents or STATE in path.parents or HERE in path.parents:
        raise ValueError("choose a file in your home directory outside HearthAV")
    return path


def isolate(path, expected):
    path = home_path(path)
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("provide the exact SHA-256 from a recent scan")
    with regular(path) as fd:
        before = os.fstat(fd)
        if (before.st_uid != os.getuid() or before.st_nlink != 1 or
                before.st_size > LIMIT or before.st_mode & 0o7000):
            raise ValueError("requires one ordinary, unshared file you own, up to 256 MiB")
        if digest(fd, before.st_size) != expected or stamp(before) != stamp(os.fstat(fd)):
            raise ValueError("hash mismatch or file changed. Rescan first.")
        key = uuid.uuid4().hex
        box = VAULT / key
        box.mkdir(mode=0o700, parents=True)
        with (box / "info.json").open("x") as f:
            json.dump(dict(path=str(path), mode=before.st_mode & 0o777, sha=expected), f)
        move_once(path, box / "payload", before)
        # Keep owner read access for verification. Strip all execute bits.
        os.fchmod(fd, 0o400)
        return key


def restore(key):
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid quarantine ID")
    box = VAULT / key
    with regular(box / "info.json") as fd:
        info = json.loads(os.pread(fd, 65536, 0))
    dest = home_path(info["path"])
    with regular(box / "payload") as fd:
        before = os.fstat(fd)
        if (before.st_uid != os.getuid() or before.st_nlink != 1 or before.st_size > LIMIT or
                digest(fd, before.st_size) != info["sha"]):
            raise ValueError("quarantined item changed. Restore cancelled.")
        move_once(box / "payload", dest, before)
        os.fchmod(fd, int(info["mode"]) & 0o777)
    return dest


def items():
    for blob in sorted(VAULT.glob("*/payload")):
        with regular(blob.parent / "info.json") as fd:
            yield blob.parent.name, json.loads(os.pread(fd, 65536, 0))
