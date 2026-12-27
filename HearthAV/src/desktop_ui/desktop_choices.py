# SPDX-License-Identifier: GPL-2.0-only
"""Small local presentation choices, separate from the protection policy and its ledger."""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import stat

_LIMIT = 16
THEME_PATH = Path.home() / ".config/hearthav/theme"
DEFAULT_INSTALLED_THEME = "xp"
_VALID_THEMES = ("classic", "aero", "y2k", "desk98", "tangerine", "hifi", "xp")


def selected_theme(catalogue):
    """The desktop and the standalone inspector share one validated theme identifier."""
    return read(THEME_PATH, catalogue, missing="classic", invalid="classic")


def seed_installed_theme(theme=DEFAULT_INSTALLED_THEME, *, path=None, catalogue=None):
    """Seed the default desktop skin on fresh installs without overwriting saved choices or links."""
    target = THEME_PATH if path is None else Path(path)
    if os.path.lexists(target):
        return False
    write(target, theme, _VALID_THEMES if catalogue is None else catalogue)
    return True


@contextmanager
def _directory(folder):
    """Anchor subsequent opens and the atomic rename to the checked directory."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        if meta.st_uid != os.getuid() or meta.st_mode & 0o022:
            raise ValueError("Check permissions on the HearthAV settings folder.")
        yield fd
    finally:
        os.close(fd)


def read(path, choices, *, missing, invalid):
    """Read only a short identifier. A damaged mute choice must never enable sound."""
    try:
        with _directory(path.parent) as folder:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                         dir_fd=folder)
            with os.fdopen(fd, "rb", buffering=0) as src:
                meta = os.fstat(fd)
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                        or meta.st_nlink != 1 or meta.st_mode & 0o022 or meta.st_size > _LIMIT):
                    return invalid
                data = src.read(_LIMIT + 1)
                if len(data) != meta.st_size:
                    return invalid
                value = data.decode("ascii").strip()
                return value if value in choices else invalid
    except FileNotFoundError:
        return missing
    except (OSError, ValueError):
        return invalid


def write(path, value, choices):
    """Replace one preference privately. Paths and allowed identifiers come from the app."""
    if not isinstance(value, str) or value not in choices or len(value) > _LIMIT:
        raise ValueError("Unknown desktop choice")
    data = value.encode("ascii")
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with _directory(path.parent) as folder:
        temp = ".choice-" + secrets.token_hex(12)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
            os.replace(temp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            os.unlink(temp, dir_fd=folder)
            raise
