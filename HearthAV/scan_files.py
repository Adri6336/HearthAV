# SPDX-License-Identifier: GPL-2.0-only
"""Pinned file reads, identity checks and bounded XDG paths shared by scanning and preservation."""
import contextlib
import os
from pathlib import Path
import re
import stat

import inspection
import self_identity


def pinned(path):
    """Open a path without traversing symbolic links or activating devices."""
    path = Path(os.path.abspath(path))
    flags = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in path.parts[1:]:
            new = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def regular(path):
    node = pinned(path)
    try:
        st = os.fstat(node)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("symbolic link or non-regular file")
        with self_identity.suppress_self_read(st):
            fd = os.open(f"/proc/self/fd/{node}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                yield fd
            finally:
                os.close(fd)
    finally:
        os.close(node)


def stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode


def identity_error(path, fd, first):
    """A failed recheck invalidates actions without discarding earlier findings."""
    try:
        node = pinned(path)
        try:
            current = stamp(os.fstat(node))
        finally:
            os.close(node)
        if first != stamp(os.fstat(fd)) or first != current:
            return "File changed during inspection. Rescan required."
    except OSError:
        return inspection.IDENTITY_UNAVAILABLE
    return None


def user_dirs(home, *, strict=None, config_open=None):
    paths = {}
    opened = False
    try:
        config = home / ".config/user-dirs.dirs"
        # The mount audit supplies a local-only opener with its own path recheck.
        with (config_open or regular)(config) as fd:
            opened = True
            st = os.fstat(fd)
            raw = os.pread(fd, 65537, 0)
            if (len(raw) != st.st_size or len(raw) > 65536 or b"\0" in raw
                    or (config_open is None and stamp(st) != stamp(config.lstat()))
                    or stamp(st) != stamp(os.fstat(fd))):
                raise ValueError("Incomplete desktop folder settings")
            if strict and (st.st_uid != os.getuid() or st.st_mode & 0o022 or st.st_nlink != 1):
                raise ValueError("Unsafe desktop folder settings")
        for line in raw.decode("utf-8").split("\n"):
            m = re.fullmatch(r'XDG_(\w+)_DIR="([^"\n]+)"[ \t]*', line)
            if not m:
                if strict and line.lstrip().startswith("XDG_"+strict+"_DIR"):
                    raise ValueError("Unsupported desktop folder setting")
                continue
            key, value = m.groups()
            # Settings must be UTF-8, but enumeration uses the filesystem
            # codec. Preserve the configured bytes before expanding HOME.
            encoded = value.encode("utf-8")
            value = os.fsdecode(encoded)
            if os.fsencode(value) != encoded:
                raise ValueError("Ambiguous desktop folder encoding")
            if value == "$HOME" or value.startswith("$HOME/"):
                value = str(home) + value[5:]
            if key == strict:
                if (key in paths or not value.startswith("/") or str(Path(value)) != value
                        or ".." in Path(value).parts or any(c in value for c in ("\\", "$", chr(96)))
                        or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                    raise ValueError("Ambiguous desktop folder setting")
            if value.startswith("/"):
                paths[key] = Path(os.path.normpath(value))
    except FileNotFoundError:
        if opened:
            raise ValueError("Desktop folder settings disappeared during read") from None
    return paths


def documents_target(home):
    source = user_dirs(home, strict="DOCUMENTS").get("DOCUMENTS", home / "Documents")
    if home not in source.parents or any(p.startswith(".") for p in source.relative_to(home).parts):
        raise ValueError("Choose a non-hidden Documents directory below your home")
    return source
