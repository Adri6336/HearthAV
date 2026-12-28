# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency state path, pinned file-open, and private directory helpers.

Provides HearthAV's canonical ``HOME`` / ``HERE`` / ``DESKTOP_INSTALL`` / ``STATE``
constants together with symlink-free ``pinned`` / ``regular`` file access, ``stamp``
identity tuples, ``safe_state_path`` ancestor checks, ``is_private_file`` stat
validation, and ``ensure_state_dir`` 0700 state preparation. Pure stdlib with zero
local HearthAV imports so every stratum-0 leaf shares one contract.
"""
import contextlib
import os
from pathlib import Path
import stat

_HERE = Path(__file__).resolve().parent
HERE = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
HOME = Path.home()
# A desktop preview must never migrate the history of a signed installation.
DESKTOP_INSTALL = HERE != Path("/usr/lib/hearthav") and (HERE / ".desktop-install").is_file()
STATE = HOME / ".local/state" / ("hearthav-desktop" if DESKTOP_INSTALL else "hearthav")

_STATE_FILES = (
    "history.sqlite",
    "history.sqlite-wal",
    "history.sqlite-shm",
    "history.sqlite-journal",
    "monitor.lock",
    "startup.json",
    "status.json",
    "deception.json",
    "deception.key",
)


def pinned(path):
    """Open a path without traversing symbolic links or activating devices."""
    target = Path(os.path.abspath(path))
    flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in target.parts[1:]:
            nxt = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def regular(path, *, read_guard=None):
    """Yield a non-blocking read-only fd for a regular non-symlink file."""
    node = pinned(path)
    try:
        st = os.fstat(node)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("symbolic link or non-regular file")
        guard_ctx = contextlib.nullcontext() if read_guard is None else read_guard(st)
        with guard_ctx:
            fd = os.open(f"/proc/self/fd/{node}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                yield fd
            finally:
                os.close(fd)
    finally:
        os.close(node)


def stamp(st):
    """Return the immutable stat identity tuple used to detect TOCTOU changes."""
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode


def is_private_file(st):
    """Return True iff *st* describes a single-link user-only regular file."""
    return (
        stat.S_ISREG(st.st_mode)
        and st.st_uid == os.getuid()
        and st.st_nlink == 1
        and not (st.st_mode & 0o077)
    )


def _check_home_descendant(path, home):
    hst = home.lstat()
    if not stat.S_ISDIR(hst.st_mode) or hst.st_uid != os.getuid():
        return False
    rel = path.relative_to(home)
    current = home
    for part in rel.parts:
        current = current / part
        lst = current.lstat()
        if stat.S_ISLNK(lst.st_mode) or lst.st_uid != os.getuid():
            return False
    return path.resolve() == home.resolve() / rel


def safe_state_path(path, home=None):
    """Allow a symlinked parent above HOME while rejecting symlinks at or inside HOME down to *path*."""
    target = Path(path)
    st = target.lstat()
    if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
        return False
    home_path = HOME if home is None else Path(home)
    if target.is_relative_to(home_path):
        return _check_home_descendant(target, home_path)
    if target.resolve() != target:
        for ancestor in target.parents:
            lst = ancestor.lstat()
            if stat.S_ISLNK(lst.st_mode) and lst.st_uid != 0:
                return False
    return True


def _verify_state_files(folder, state):
    for name in _STATE_FILES:
        try:
            st = os.stat(name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not is_private_file(st):
            raise RuntimeError("unsafe state file")
    # Check actual permissions even on a newly created history database.
    fd = os.open("history.sqlite", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        history = os.fstat(fd)
        if not is_private_file(history) or not os.path.samestat(history, (state / "history.sqlite").lstat()):
            raise RuntimeError("unsafe state file")
    finally:
        os.close(fd)


def ensure_state_dir(state=None, home=None):
    """Create and verify the private 0700 state directory and history.sqlite permissions."""
    target = STATE if state is None else Path(state)
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not safe_state_path(target, home) or not stat.S_ISDIR(target.lstat().st_mode):
        raise RuntimeError("unsafe state directory")
    folder = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        initial = os.fstat(folder)
        if initial.st_uid != os.getuid():
            raise RuntimeError("unsafe state directory")
        if stat.S_IMODE(initial.st_mode) != 0o700:
            os.fchmod(folder, 0o700)
        current = os.fstat(folder)
        if (
            stat.S_IMODE(current.st_mode) != 0o700
            or current.st_uid != os.getuid()
            or not os.path.samestat(current, target.lstat())
        ):
            raise RuntimeError("unsafe state directory")
        _verify_state_files(folder, target)
    finally:
        os.close(folder)
    return target
