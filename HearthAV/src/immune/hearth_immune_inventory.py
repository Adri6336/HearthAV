# SPDX-License-Identifier: GPL-2.0-only
"""Bounded, no-follow enumeration of HearthImmune persistence surfaces."""
from __future__ import annotations

from contextlib import closing
import os
from pathlib import Path
import re
import stat
from typing import Iterator, Sequence

try:
    from .hi_bindings import (
        HI_MAX_PATH, HICore, HINoEntError, HIPermissionError, HISymlinkError, PersistenceVector,
    )
except ImportError:
    from hi_bindings import (
        HI_MAX_PATH, HICore, HINoEntError, HIPermissionError, HISymlinkError, PersistenceVector,
    )


MAX_WALK_DEPTH = 16
MAX_ENUM_FILES = 4096
# This second budget includes filtered Python files and empty directories.
MAX_ENUM_ENTRIES = 8 * MAX_ENUM_FILES
MAX_DISCOVERY_ROOTS = 128
MAX_MOUNTS = 8192
MAX_MOUNTINFO_BYTES = 4 * 1024 * 1024
MAX_MOUNT_LINE = 64 * 1024
HOST_MOUNTINFO = Path("/proc/self/mountinfo")
_OCTAL_ESCAPE = re.compile(rb"\\([0-3][0-7]{2})")

Roots = dict[PersistenceVector, list[Path]]


class InventoryIncomplete(ValueError):
    """The current scan cannot establish the presence or absence of all targets."""

    def __init__(self, code: str = "INVENTORY_READ_ERROR") -> None:
        self.code = code
        super().__init__(f"Persistence inventory incomplete ({code}).")


class _DirectoryDenied(PermissionError):
    """Opening this directory was denied before enumeration started."""


def read_link(core: HICore, path: Path, expected: os.stat_result) -> str:
    """Read the link itself by descriptor, including dangling and raw-byte targets."""
    fd = core.open_nosymlink(path, os.O_PATH)
    try:
        st = os.fstat(fd)
        if not stat.S_ISLNK(st.st_mode) or not os.path.samestat(st, expected):
            raise InventoryIncomplete("INVENTORY_CHANGED")
        return os.readlink("", dir_fd=fd)
    finally:
        os.close(fd)


def mount_records(path: Path) -> Iterator[tuple[str, str, str, str]]:
    """Yield bounded mount records. Only synthetic roots can omit mountinfo."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if path == HOST_MOUNTINFO:
            raise InventoryIncomplete("MOUNTINFO_UNAVAILABLE") from None
        return
    except OSError as exc:
        raise InventoryIncomplete("MOUNTINFO_UNAVAILABLE") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InventoryIncomplete("MOUNTINFO_UNAVAILABLE")
        with os.fdopen(fd, "rb", closefd=False) as source:
            yield from _parse_mounts(source, required=path == HOST_MOUNTINFO)
    except OSError as exc:
        raise InventoryIncomplete("MOUNTINFO_UNAVAILABLE") from exc
    finally:
        os.close(fd)


def _mount_field(raw: bytes, *, allow_empty: bool = False) -> str:
    """Decode kernel octal escapes once and preserve non-UTF-8 filesystem bytes."""
    decoded = _OCTAL_ESCAPE.sub(lambda m: bytes((int(m[1], 8),)), raw)
    if b"\0" in decoded or (not decoded and not allow_empty):
        raise InventoryIncomplete("MOUNTINFO_MALFORMED")
    return os.fsdecode(decoded)


def _parse_mounts(source, *, required: bool) -> Iterator[tuple[str, str, str, str]]:
    remaining = MAX_MOUNTINFO_BYTES
    for i in range(MAX_MOUNTS + 1):
        raw = source.readline(MAX_MOUNT_LINE + 1)
        if not raw:
            if not i and required:
                raise InventoryIncomplete("MOUNTINFO_UNAVAILABLE")
            return
        remaining -= len(raw)
        if remaining < 0 or len(raw) > MAX_MOUNT_LINE or i >= MAX_MOUNTS:
            raise InventoryIncomplete("MOUNTINFO_LIMIT")
        # Only ASCII space delimits fields. Unicode whitespace, vertical
        # tabs and raw filename bytes may all occur within a mount name.
        left, _, right = raw.removesuffix(b"\n").partition(b" - ")
        fields, fs = left.split(b" ", 6), right.split(b" ", 2)
        if len(fields) < 6 or len(fs) < 2:
            raise InventoryIncomplete("MOUNTINFO_MALFORMED")
        point = _mount_field(fields[4])
        if not point.startswith("/"):
            raise InventoryIncomplete("MOUNTINFO_MALFORMED")
        yield point.rstrip("/") or "/", _mount_field(fs[0]), _mount_field(fields[3]), _mount_field(fs[1], allow_empty=True)


class Inventory:
    """Collect a whole inventory or raise before the caller can act on a prefix."""

    def __init__(
        self,
        core: HICore,
        *,
        max_depth: int = MAX_WALK_DEPTH,
        max_files: int = MAX_ENUM_FILES,
    ) -> None:
        self.core = core
        self.max_depth = max_depth
        self.max_files = max_files
        self.remaining = MAX_ENUM_ENTRIES
        self.files: dict[str, PersistenceVector] = {}
        self.opaque: set[Path] = set()
        self.excluded_links: set[Path] = set()

    def _record(self, path: Path, vector: PersistenceVector) -> None:
        key = str(path)
        if len(self.files) >= self.max_files and key not in self.files:
            raise InventoryIncomplete("INVENTORY_FILE_LIMIT")
        if len(os.fsencode(path)) >= HI_MAX_PATH:
            raise InventoryIncomplete("INVENTORY_PATH_LIMIT")
        self.files[key] = vector

    def _exclude_link(self, path: Path) -> None:
        # A symlinked configuration tree is common on desktops. Observe the
        # link and stop at it. Its destination is outside this inventory.
        self.excluded_links.add(path)
        self._record(path, self.files.get(str(path), PersistenceVector.IMMUTABLE_CLOAK))

    def _exclude_ancestor(self, target: Path) -> None:
        for parent in target.parents:
            try:
                fd = self.core.open_nosymlink(parent, os.O_PATH)
            except HISymlinkError:
                continue
            try:
                if stat.S_ISLNK(os.fstat(fd).st_mode):
                    self._exclude_link(parent)
                    return
            finally:
                os.close(fd)
            break
        raise InventoryIncomplete("INVENTORY_CHANGED")

    def absent(self, path: Path) -> bool:
        """Only an actual missing name can establish ordinary removal."""
        try:
            fd = self.core.open_nosymlink(path, os.O_PATH)
        except HINoEntError:
            return True
        os.close(fd)
        return False

    def _target_stat(self, target: Path, *, skip_link: bool = False) -> os.stat_result | None:
        # A protected system directory can also be a parent of a later root.
        if self.opaque or self.excluded_links:
            if any(p in self.opaque or p in self.excluded_links for p in target.parents):
                return None
        try:
            fd = self.core.open_nosymlink(target, os.O_PATH)
        except HINoEntError:
            return None
        except HISymlinkError:
            self._exclude_ancestor(target)
            return None
        try:
            st = os.fstat(fd)
            if skip_link and stat.S_ISLNK(st.st_mode):
                self._exclude_link(target)
                return None
            return st
        finally:
            os.close(fd)

    def _entries(
        self, path: Path, expected: os.stat_result
    ) -> Iterator[tuple[Path, os.stat_result]]:
        try:
            fd = self.core.open_nosymlink(path, os.O_RDONLY | os.O_NONBLOCK | os.O_DIRECTORY)
        except (PermissionError, HIPermissionError) as exc:
            raise _DirectoryDenied from exc
        try:
            before = os.fstat(fd)
            if not os.path.samestat(before, expected):
                raise InventoryIncomplete("INVENTORY_CHANGED")
            try:
                stream = os.scandir(fd)
            except PermissionError as exc:
                raise _DirectoryDenied from exc
            with stream:
                for item in stream:
                    if self.remaining <= 0:
                        raise InventoryIncomplete("INVENTORY_ENTRY_LIMIT")
                    self.remaining -= 1
                    yield path / item.name, item.stat(follow_symlinks=False)
            if os.fstat(fd).st_ctime_ns != before.st_ctime_ns:
                raise InventoryIncomplete("INVENTORY_CHANGED")
        finally:
            os.close(fd)

    def _python_roots(self, home: Path) -> list[Path]:
        paths: list[Path] = []
        library = home / ".local" / "lib"
        info = self._target_stat(library, skip_link=True)
        if info is None or not stat.S_ISDIR(info.st_mode):
            return paths
        with closing(self._entries(library, info)) as entries:
            for entry, st in entries:
                if not entry.name.startswith("python"):
                    continue
                if stat.S_ISLNK(st.st_mode):
                    self._exclude_link(entry)
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    continue
                packages = entry / "site-packages"
                target = self._target_stat(packages, skip_link=True)
                if target is not None and stat.S_ISDIR(target.st_mode):
                    if len(paths) >= MAX_DISCOVERY_ROOTS:
                        raise InventoryIncomplete("INVENTORY_ROOT_LIMIT")
                    paths.append(packages)
        return paths

    def roots(self, home: Path, system: Path, repos: Sequence[Path]) -> Roots:
        """Resolve the same vector roots for discovery, mount checks and attribution."""
        if len(repos) > MAX_DISCOVERY_ROOTS:
            raise InventoryIncomplete("INVENTORY_ROOT_LIMIT")
        try:
            return _vector_roots(home, system, repos, self._python_roots(home))
        except OSError as exc:
            raise InventoryIncomplete() from exc

    def collect(self, home: Path, roots: Roots) -> dict[str, PersistenceVector]:
        """Visit fixed targets and subtrees under shared file and traversal budgets."""
        recursive_dirs = {
            home / ".local" / "share" / "applications",
            home / ".local" / "share" / "gnome-shell" / "extensions",
            home / ".ssh" / "config.d",
            home / ".local" / "share" / "flatpak" / "overrides",
            home / ".claude" / "hooks",
            home / ".cursor" / "rules",
            home / ".bashrc.d",
            home / ".config" / "pipewire",
            home / ".config" / "wireplumber",
            home / ".config" / "direnv",
        }
        try:
            for vector, targets in roots.items():
                systemd = vector in (PersistenceVector.SYSTEMD_USER, PersistenceVector.SYSTEMD_SYSTEM)
                for target in targets:
                    st = self._target_stat(target)
                    if st is None:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        self.walk(target, vector, st, recursive=systemd or target in recursive_dirs)
                    elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                        self._record(target, vector)
        except OSError as exc:
            raise InventoryIncomplete() from exc
        return self.files

    def walk(
        self,
        directory: Path,
        vector: PersistenceVector,
        expected: os.stat_result,
        *,
        recursive: bool,
        depth: int = 0,
    ) -> None:
        """Depth-first streaming traversal pins at most max_depth + 1 directories."""
        if depth > self.max_depth:
            raise InventoryIncomplete("INVENTORY_DEPTH_LIMIT")
        try:
            with closing(self._entries(directory, expected)) as entries:
                for path, st in entries:
                    if stat.S_ISDIR(st.st_mode):
                        if recursive:
                            self.walk(path, vector, st, recursive=True, depth=depth + 1)
                    elif stat.S_ISLNK(st.st_mode):
                        self._record(path, vector)
                    elif stat.S_ISREG(st.st_mode) and _in_scope(path, vector):
                        self._record(path, vector)
        except _DirectoryDenied:
            # Preserve expected non-user-owned inaccessible directories as opaque
            # metadata. Existing user-directory permission traps are still visible.
            self.opaque.add(directory)
            if expected.st_uid == os.getuid():
                vector = PersistenceVector.IMMUTABLE_CLOAK
            self._record(directory, vector)
        except OSError as exc:
            raise InventoryIncomplete() from exc


def _in_scope(path: Path, vector: PersistenceVector) -> bool:
    return (
        vector != PersistenceVector.PYTHON_PTH
        or path.name.endswith(".pth")
        or path.name in ("sitecustomize.py", "usercustomize.py")
    )


def _vector_roots(h: Path, s: Path, repos: Sequence[Path], py_sp_dirs: list[Path]) -> Roots:
    git_hook_dirs = [r / ".git" / "hooks" for r in repos]

    return {
        PersistenceVector.XDG_AUTOSTART: [
            h / ".config" / "autostart",
            h / ".config" / "autostart-scripts",
            h / ".local" / "share" / "applications",
            h / ".config" / "mimeapps.list",
            h / ".local" / "share" / "flatpak" / "overrides",
            h / ".local" / "share" / "gnome-shell" / "extensions",
            h / ".config" / "dconf",
            h / ".config" / "pipewire",
            h / ".config" / "wireplumber",
            h / ".config" / "xdg-desktop-portal",
            s / "etc" / "xdg" / "autostart",
        ],
        PersistenceVector.SYSTEMD_USER: [
            h / ".config" / "systemd" / "user",
            h / ".config" / "systemd" / "user-generators",
            h / ".local" / "share" / "systemd" / "user",
            h / ".local" / "share" / "systemd" / "user-generators",
            h / ".config" / "containers" / "systemd",
        ],
        PersistenceVector.DBUS_USER: [h / ".local" / "share" / "dbus-1" / "services"],
        PersistenceVector.SHELL_PROFILE: [
            h / ".bashrc",
            h / ".bash_profile",
            h / ".bash_login",
            h / ".bash_logout",
            h / ".bashrc.d",
            h / ".profile",
            h / ".zshrc",
            h / ".zshenv",
            h / ".zprofile",
            h / ".zlogin",
            h / ".xprofile",
            h / ".xinitrc",
            h / ".gdbinit",
            h / ".inputrc",
            h / ".envrc",
            h / ".config" / "direnv",
            h / ".config" / "fish" / "config.fish",
            h / ".config" / "fish" / "conf.d",
            h / ".config" / "fish" / "functions",
            h / ".local" / "bin",
            s / "etc" / "profile.d",
        ],
        PersistenceVector.SSH_AUTH_KEYS: [
            h / ".ssh" / "authorized_keys",
            h / ".ssh" / "rc",
        ],
        PersistenceVector.SSH_CONFIG: [
            h / ".ssh" / "config",
            h / ".ssh" / "config.d",
        ],
        PersistenceVector.PYTHON_PTH: py_sp_dirs,
        PersistenceVector.GIT_HOOKS_DEV: [
            h / ".gitconfig",
            h / ".config" / "git" / "config",
            h / ".config" / "git" / "hooks",
            h / ".cargo" / "config.toml",
            h / ".cargo" / "config",
            h / ".config" / "pip" / "pip.conf",
            h / ".pip" / "pip.conf",
            h / ".config" / "uv" / "uv.toml",
            h / ".npmrc",
            h / ".pypirc",
            h / ".yarnrc.yml",
            h / ".mcp.json",
            h / ".claude" / "settings.json",
            h / ".claude" / "hooks",
            h / ".claude" / "CLAUDE.md",
            h / ".codex" / "config.toml",
            h / ".gemini" / "settings.json",
            h / ".config" / "Code" / "User" / "tasks.json",
            h / ".config" / "Code" / "User" / "settings.json",
            h / ".config" / "Code" / "User" / "mcp.json",
            h / ".config" / "Cursor" / "User" / "settings.json",
            h / ".cursor" / "mcp.json",
            h / ".cursor" / "rules",
            *git_hook_dirs,
        ],
        PersistenceVector.BROWSER_NMH: [
            h / ".mozilla" / "native-messaging-hosts",
            h / ".librewolf" / "native-messaging-hosts",
            h / ".config" / "google-chrome" / "NativeMessagingHosts",
            h / ".config" / "chromium" / "NativeMessagingHosts",
            h / ".config" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
            h / ".config" / "vivaldi" / "NativeMessagingHosts",
            h / ".config" / "microsoft-edge" / "NativeMessagingHosts",
            h / "snap" / "firefox" / "common" / ".mozilla" / "native-messaging-hosts",
            h / "snap" / "chromium" / "common" / "chromium" / "NativeMessagingHosts",
        ],
        PersistenceVector.CRON_AT: [
            s / "var" / "spool" / "cron",
            s / "var" / "spool" / "cron" / "crontabs",
            s / "var" / "spool" / "cron" / "atjobs",
            s / "var" / "spool" / "at",
            s / "var" / "spool" / "atjobs",
            s / "etc" / "crontab",
            s / "etc" / "cron.d",
            s / "etc" / "cron.hourly",
            s / "etc" / "cron.daily",
            s / "etc" / "cron.weekly",
            s / "etc" / "cron.monthly",
        ],
        PersistenceVector.SYSTEMD_SYSTEM: [
            s / "etc" / "systemd" / "system",
            s / "etc" / "systemd" / "system-generators",
        ],
        PersistenceVector.LD_PRELOAD: [
            h / ".config" / "environment.d",
            s / "etc" / "ld.so.preload",
            s / "etc" / "ld.so.conf.d",
            s / "etc" / "environment",
        ],
        PersistenceVector.PAM_NSS: [
            s / "etc" / "pam.d",
            s / "etc" / "nsswitch.conf",
        ],
        PersistenceVector.UDEV_RULES: [s / "etc" / "udev" / "rules.d"],
        PersistenceVector.PKG_HOOKS: [
            s / "etc" / "apt" / "apt.conf.d",
            s / "etc" / "dnf" / "plugins",
            s / "etc" / "pacman.d" / "hooks",
            s / "etc" / "polkit-1" / "rules.d",
        ],
        # V16 covers all V01-V15 surfaces for immutable/perm traps & bind-mount cloaks
        PersistenceVector.IMMUTABLE_CLOAK: [],
    }
