# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency state path, pinned file-open, and private directory helpers.

Provides HearthAV's canonical ``HOME`` / ``HERE`` / ``DESKTOP_INSTALL`` / ``STATE``
constants together with symlink-free ``pinned`` / ``regular`` file access, ``stamp``
identity tuples, ``safe_state_path`` ancestor checks, ``is_private_file`` stat
validation, and ``ensure_state_dir`` 0700 state preparation. Pure stdlib with zero
local HearthAV imports so every stratum-0 leaf shares one contract.
"""
import contextlib
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import sys

_HERE = Path(__file__).resolve().parent
HERE = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
def _resolve_canonical_home() -> Path:
    """Anchor HOME to passwd pw_dir, ignoring untrusted $HOME; fail closed in empty sandboxes."""
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if isinstance(pw_dir, str) and pw_dir.startswith("/"):
            return Path(pw_dir)
    except (KeyError, OSError, RuntimeError):
        pass
    try:
        return Path.home()
    except (KeyError, OSError, RuntimeError):
        # Confined workers (e.g. hs_sandbox_launcher with empty env and no /etc/passwd)
        # import state_fs strictly for verified shared-library loading; fail closed on state I/O.
        return Path("/nonexistent")


HOME = _resolve_canonical_home()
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


def _mkdir_private_chain(target, home=None):
    """Create missing 0700 directory segments without traversing symlinks inside HOME."""
    target = Path(target)
    home_path = HOME if home is None else Path(home)
    if target.is_relative_to(home_path):
        rel = target.relative_to(home_path)
        if not os.path.lexists(home_path):
            home_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        base_fd = os.open(home_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(base_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                raise RuntimeError("unsafe state directory")
            fd = base_fd
            base_fd = -1
            for part in rel.parts:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = nxt
                nst = os.fstat(fd)
                if not stat.S_ISDIR(nst.st_mode) or nst.st_uid != os.getuid():
                    os.close(fd)
                    raise RuntimeError("unsafe state directory")
            os.close(fd)
        finally:
            if base_fd >= 0:
                os.close(base_fd)
        return
    target = Path(os.path.abspath(target))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in target.parts[1:]:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
                lst = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(lst.st_mode) and lst.st_uid != 0:
                    os.close(nxt)
                    raise RuntimeError("unsafe state directory")
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
    finally:
        os.close(fd)


def _verify_state_files(folder, state):
    for name in _STATE_FILES:
        try:
            st = os.stat(name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not is_private_file(st):
            raise RuntimeError("unsafe state file")
    # Check actual permissions even on a newly created history database.
    fd = os.open("history.sqlite", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
    try:
        history = os.fstat(fd)
        if not is_private_file(history) or not os.path.samestat(history, (state / "history.sqlite").lstat()):
            raise RuntimeError("unsafe state file")
    finally:
        os.close(fd)


_MULTIARCH_RE = re.compile(r"^[a-z0-9_]+-linux-[a-z0-9]+$")


def _build_trusted_system_lib_dirs() -> tuple[str, ...]:
    multiarch = getattr(sys.implementation, "_multiarch", "")
    valid_ma = isinstance(multiarch, str) and bool(_MULTIARCH_RE.fullmatch(multiarch))
    dirs: list[str] = []
    if valid_ma:
        dirs.append(f"/usr/lib/{multiarch}")
    dirs.extend((
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib/powerpc64le-linux-gnu",
        "/usr/lib/riscv64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ))
    if valid_ma:
        dirs.append(f"/lib/{multiarch}")
    dirs.extend((
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/lib/powerpc64le-linux-gnu",
        "/lib/riscv64-linux-gnu",
        "/lib64",
        "/lib",
    ))
    return tuple(dict.fromkeys(dirs))


_TRUSTED_SYSTEM_LIB_DIRS = _build_trusted_system_lib_dirs()


def _is_personal_upg(uid: int, gid: int) -> bool:
    """True only when gid >= 1000 is an exclusive single-user private group for uid."""
    if gid < 1000:
        return False
    try:
        pw = pwd.getpwuid(uid)
        gr = grp.getgrgid(gid)
        return (
            pw.pw_gid == gid
            and gr.gr_name == pw.pw_name
            and set(gr.gr_mem) <= {pw.pw_name}
            and not any(p.pw_gid == gid and p.pw_uid != pw.pw_uid for p in pwd.getpwall())
        )
    except KeyError:
        return False


def _verify_lib_ancestors(lib_path: Path, *, is_root: bool, allow_upg: bool) -> None:
    cur = Path("/")
    for part in lib_path.parts[1:-1]:
        cur = cur / part
        dst = os.lstat(cur)
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            raise ValueError(f"Unsafe library ancestor {cur}")
        if is_root:
            if dst.st_uid != 0 or ((dst.st_mode & 0o022) != 0 and not (dst.st_mode & stat.S_ISVTX)):
                raise PermissionError(f"Writable library ancestor {cur}")
        else:
            if (dst.st_mode & 0o002) != 0 and not (dst.st_mode & stat.S_ISVTX):
                raise PermissionError(f"World-writable library ancestor {cur}")
            if (dst.st_mode & 0o020) != 0 and not (dst.st_mode & stat.S_ISVTX):
                if not allow_upg or dst.st_uid != os.getuid() or not _is_personal_upg(os.getuid(), dst.st_gid):
                    raise PermissionError(f"Group-writable library ancestor {cur}")


_VERIFIED_LIB_CACHE: dict[tuple[int, int, int | None, bool], object] = {}


def open_verified_shared_lib(lib_path: Path, *, use_errno: bool = False, mode: int | None = None, require_root: bool = False):
    """Verify shared library ownership/mode/non-symlink invariants and dlopen via /proc/self/fd."""
    import ctypes

    target = Path(lib_path)
    if not target.is_absolute() or ".." in target.parts:
        raise ValueError(f"Shared library path must be absolute: {target}")
    is_root = require_root or os.geteuid() == 0
    trusted_uids = (0,) if is_root else (0, os.getuid())
    _verify_lib_ancestors(target, is_root=is_root, allow_upg=not is_root)
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError(f"Shared library must be single-link regular file: {target}")
        if st.st_uid not in trusted_uids or (st.st_mode & 0o022) != 0:
            raise PermissionError(f"Unsafe shared library owner/mode: {target}")
        cache_key = (st.st_dev, st.st_ino, mode, use_errno)
        cached = _VERIFIED_LIB_CACHE.get(cache_key)
        if cached is not None:
            return cached
        # glibc dlopen caches link_map entries by exact pathname string; using a unique
        # slash count per loaded (dev, ino) prevents fd-number reuse collisions without
        # leaking open descriptors or reopening the filesystem path (zero TOCTOU).
        slot = len(_VERIFIED_LIB_CACHE) + 1
        fd_path = "/proc/self/" + ("/" * (slot - 1)) + f"fd/{fd}"
        kwargs = {"use_errno": use_errno}
        if mode is not None:
            kwargs["mode"] = mode
        try:
            lib = ctypes.CDLL(fd_path, **kwargs)
        except OSError as exc:
            # Phase-1 Landlock sandboxes (e.g. hs_sandbox_launcher) intentionally omit /proc
            # from ro_exec_paths. If /proc/self/fd is blocked, verify target identity matches
            # the already-opened O_NOFOLLOW fd before falling back to the read-only path.
            msg = str(exc)
            if "Permission denied" not in msg and "No such file" not in msg:
                raise
            cur_st = os.lstat(target)
            if not stat.S_ISREG(cur_st.st_mode) or not os.path.samestat(st, cur_st):
                raise
            lib = ctypes.CDLL(str(target), **kwargs)
        _VERIFIED_LIB_CACHE[cache_key] = lib
        return lib
    finally:
        os.close(fd)


def _resolve_trusted_system_file(path: Path) -> Path | None:
    """Resolve symlinks step-by-step strictly within root-owned non-writable paths."""
    cur = path
    for _ in range(16):
        if not cur.is_absolute() or ".." in cur.parts:
            return None
        try:
            st = os.lstat(cur)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0:
                return None
            link = os.readlink(cur)
            cur = Path(link) if os.path.isabs(link) else (cur.parent / link)
            cur = Path(os.path.normpath(cur))
            continue
        if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0:
            return cur
        return None
    return None


def load_trusted_system_soname(soname: str, *, use_errno: bool = False, mode: int | None = None):
    """Load a root-owned system shared library strictly from trusted multiarch directories."""
    if not soname or "/" in soname or "\\" in soname or ".." in soname or "\x00" in soname:
        raise ValueError(f"Unsafe system soname: {soname!r}")
    for d in _TRUSTED_SYSTEM_LIB_DIRS:
        base = Path(d)
        cand = base / soname
        if not os.path.lexists(cand):
            continue
        resolved = _resolve_trusted_system_file(cand)
        if resolved is None:
            continue
        try:
            return open_verified_shared_lib(resolved, use_errno=use_errno, mode=mode, require_root=True)
        except (OSError, ValueError, PermissionError):
            continue
    raise FileNotFoundError(f"Trusted system library not found: {soname}")


def ensure_state_dir(state=None, home=None):
    """Create and verify the private 0700 state directory and history.sqlite permissions."""
    target = STATE if state is None else Path(state)
    try:
        _mkdir_private_chain(target, home)
    except OSError as exc:
        raise RuntimeError("unsafe state directory") from exc
    if not safe_state_path(target, home) or not stat.S_ISDIR(target.lstat().st_mode):
        raise RuntimeError("unsafe state directory")
    folder = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
