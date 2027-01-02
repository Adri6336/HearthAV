# SPDX-License-Identifier: GPL-2.0-only
"""Same-UID /proc, mountinfo, Flatpak/AppImage, and backup-session attribution for traps."""
from contextlib import suppress
import os
from pathlib import Path
import stat
import time

import self_identity

ATTRIBUTION_SECONDS = 0.025
TIMESHIFT_CACHE_TTL_SECONDS = 5.0

# Benign desktop indexers / thumbnailers / login keyrings / backup tools / HearthAV tools ignored on read-only hits
BENIGN_READER_NAMES = frozenset({
    "tracker-miner-f", "tracker-extract", "localsearch-3", "localsearch-ext",
    "baloo_file", "baloo_file_extr", "tumblerd", "hearth-scan-wor", "hearth-engine",
    "hearth-ctl", "hearthd", "hearthav",
    "timeshift", "timeshift-gtk", "timeshift-launc",
    "rsync", "borg", "restic", "deja-dup", "duplicity", "rclone", "syncthing",
    "gnome-keyring-d", "gcr-ssh-agent", "ssh-agent", "gpg-agent", "seahorse", "keepassxc",
    "gvfsd", "gvfsd-metadata", "gvfsd-trash", "xdg-desktop-por",
    "gnome-shell", "nautilus", "cosmic-files", "dolphin", "thunar", "nemo",
})
INTERACTIVE_GUI_NAMES = frozenset({
    "evince", "okular", "libreoffice", "soffice.bin", "nautilus", "dolphin",
    "thunar", "nemo", "eog", "loupe", "gwenview", "gimp", "code", "gedit",
    "gnome-text-edit", "kate", "mousepad", "xdg-open", "firefox", "chromium",
    "chrome", "brave", "vivaldi-bin", "cosmic-files", "cosmic-edit", "zathura",
    "xreader", "atril", "shotwell", "darktable", "geeqie", "vlc", "mpv",
    "obsidian", "zed", "zed-editor", "cursor", "sublime_text", "blender",
    "inkscape", "krita",
})

# ---------------------------------------------------------------------------
# Caller Attribution, Seat-Activity Check & Active Canary Listeners
# ---------------------------------------------------------------------------
def _gui_session_active() -> bool:
    """Return True when a same-account Wayland or X11 graphical session is active."""
    wayland = os.environ.get("WAYLAND_DISPLAY", "").strip()
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if wayland and runtime_dir:
        sock = Path(runtime_dir) / wayland
        try:
            st = sock.lstat()
            if st.st_uid == os.getuid() and stat.S_ISSOCK(st.st_mode):
                return True
        except OSError:
            pass
    display = os.environ.get("DISPLAY", "").strip()
    if display.startswith(":"):
        num = display[1:].split(".", 1)[0]
        if num.isdecimal():
            try:
                if stat.S_ISSOCK(Path(f"/tmp/.X11-unix/X{num}").lstat().st_mode):
                    return True
            except OSError:
                pass
    if os.environ.get("XDG_SESSION_TYPE", "").strip().lower() in ("wayland", "x11"):
        try:
            ufile = Path(f"/run/systemd/users/{os.getuid()}")
            if ufile.is_file() and "STATE=active" in ufile.read_text(encoding="ascii", errors="ignore"):
                return True
        except OSError:
            pass
    return False


def _seat_recently_active(window_seconds: float = 45.0, *, gui_app: bool = False) -> bool:
    """Use same-account terminal timestamps or active GUI session as a hint.
    This cannot establish human input."""
    now = time.time()
    # Check active pseudo-terminals owned by current UID
    try:
        uid = os.getuid()
        pts = Path("/dev/pts")
        if pts.is_dir():
            with os.scandir(pts) as it:
                for entry in it:
                    if not entry.name.isdecimal():
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_uid == uid and 0 <= (now - st.st_mtime) <= window_seconds:
                            return True
                    except OSError:
                        continue
    except OSError:
        pass
    if gui_app and _gui_session_active():
        return True
    return False


class _AttributionExpired(Exception):
    """The current monitor iteration has no time left for optional PID lookups."""


def _check_attribution_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise _AttributionExpired


# Trusted system binary prefixes for verifying BENIGN_READER_NAMES / INTERACTIVE_GUI_NAMES
# against kernel-resolved /proc/<pid>/exe (blocks PR_SET_NAME comm spoofing).
# Note: /app/ (Flatpak) and /tmp/.mount_* (AppImage) are verified explicitly via mountinfo/sandbox checks.
_TRUSTED_EXE_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/opt/",
    "/snap/",
    "/var/lib/flatpak/",
)
# Legitimate distro wrapper/launcher comm -> real root-owned binary basename mappings.
_KNOWN_WRAPPER_EXES: dict[str, tuple[str, ...]] = {
    "libreoffice": ("soffice.bin", "oosplash", "sh", "dash", "bash"),
    "firefox": ("firefox-bin", "firefox", "firefox-esr"),
    "chromium": ("chrome", "chromium", "chromium-browser"),
    "chromium-browse": ("chrome", "chromium", "chromium-browser"),
    "xdg-open": ("dash", "sh", "bash"),
    "timeshift-launc": ("bash", "sh", "dash"),
    "gnome-keyring-d": ("gnome-keyring-daemon",),
    "cosmic-files": ("cosmic-files",),
    "code": ("code",),
    "deja-dup": ("deja-dup", "duplicity", "python3"),
    "duplicity": ("python3",),
}
_INTERPRETER_BASES = frozenset({"python3", "sh", "dash", "bash", "perl", "ruby"})
_INTERPRETER_WRAPPER_SCRIPTS: dict[str, tuple[str, ...]] = {
    "duplicity": ("/usr/bin/duplicity", "/bin/duplicity"),
    "deja-dup": ("/usr/bin/duplicity", "/bin/duplicity", "/usr/bin/deja-dup"),
    "timeshift-launc": ("/usr/bin/timeshift-launcher", "/bin/timeshift-launcher"),
    "xdg-open": ("/usr/bin/xdg-open", "/bin/xdg-open"),
    "libreoffice": (
        "/usr/bin/libreoffice",
        "/usr/lib/libreoffice/program/soffice",
        "/usr/bin/soffice",
    ),
}
_HEARTH_READER_NAMES = frozenset({"hearth-engine", "hearth-scan-wor", "hearth-ctl", "hearthd", "hearthav"})
_HERE = Path(__file__).resolve().parent
_HEARTH_EXE_DIR = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
_TIMESHIFT_CACHE: dict[str, tuple[float, bool]] = {}


def _is_hearthav_process(proc_dir: Path) -> bool:
    """Anchored check: return True only for a verified HearthAV component (never unanchored suffixes)."""
    return self_identity.is_hearthav_process(proc_dir)


def _is_interpreter_base(exe_base: str) -> bool:
    return exe_base in _INTERPRETER_BASES or exe_base.startswith("python3.")


def _stat_proc_exe(proc_dir: Path, exe: str) -> os.stat_result | None:
    """Stat /proc/<pid>/exe directly so mount-namespace paths (Flatpak /app/...) resolve."""
    exe_link = proc_dir / "exe"
    live_link: str | None = None
    with suppress(OSError):
        live_link = os.readlink(exe_link)
    if live_link == exe:
        try:
            return os.stat(exe_link)
        except OSError:
            pass
    try:
        return os.stat(exe)
    except OSError:
        if live_link is not None:
            with suppress(OSError):
                return os.stat(exe_link)
        return None


def _mountinfo_entries_full(proc_dir: Path) -> list[tuple[str, str, set[str], str]]:
    """Parse bounded /proc/<pid>/mountinfo lines into (mount_root, mount_point, opts, fstype)."""
    entries: list[tuple[str, str, set[str], str]] = []
    try:
        with open(proc_dir / "mountinfo", "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(524288)
    except OSError:
        return entries
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lcols = left.split()
        rcols = right.split()
        if len(lcols) < 6 or not rcols:
            continue
        mroot = lcols[3].replace("\\040", " ")
        mp = lcols[4].replace("\\040", " ")
        opts = set(lcols[5].split(","))
        fstype = rcols[0]
        entries.append((mroot, mp, opts, fstype))
    return entries


def _mountinfo_entries(proc_dir: Path) -> list[tuple[str, set[str], str]]:
    """Parse bounded /proc/<pid>/mountinfo lines into (mount_point, opts, fstype)."""
    return [(mp, opts, fstype) for _mroot, mp, opts, fstype in _mountinfo_entries_full(proc_dir)]


def _is_genuine_flatpak_app_root(mount_root: str) -> tuple[bool, bool]:
    """Return (is_valid_flatpak_root, is_system_flatpak) for a mountinfo column-4 root path."""
    if not mount_root or not mount_root.startswith("/") or "\x00" in mount_root:
        return False, False
    p = Path(mount_root)
    if ".." in p.parts or p.name != "files":
        return False, False
    sys_prefix = "/var/lib/flatpak/app/"
    if mount_root.startswith(sys_prefix):
        rel = mount_root[len(sys_prefix):].strip("/")
        if len(rel.split("/")) >= 3:
            return True, True
        return False, False
    home = self_identity._user_home_dir()
    if home is not None:
        user_prefixes = [f"{home}/.local/share/flatpak/app/"]
        if home.name:
            user_prefixes.append(f"/{home.name}/.local/share/flatpak/app/")
        for upref in user_prefixes:
            if mount_root.startswith(upref):
                rel = mount_root[len(upref):].strip("/")
                if len(rel.split("/")) >= 3:
                    return True, False
    return False, False


def _in_flatpak_cgroup(proc_dir: Path) -> bool:
    """Return True iff /proc/<pid>/cgroup places the process inside a Flatpak systemd scope."""
    try:
        raw = (proc_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in raw.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        hier, controllers, cg_path = parts
        if not ((hier == "0" and controllers == "") or "name=systemd" in controllers.split(",")):
            continue
        unit = cg_path.rstrip("/").rsplit("/", 1)[-1]
        if unit.startswith("app-flatpak-") and unit.endswith((".scope", ".service")):
            return True
    return False


def _has_root_bwrap_ancestor(proc_dir: Path) -> bool:
    """Walk up to 6 parent hops checking for a root-owned bubblewrap sandbox launcher."""
    proc_root = proc_dir.parent
    cur = proc_dir
    for _ in range(6):
        try:
            raw_stat = (cur / "stat").read_text(encoding="ascii", errors="ignore")
        except OSError:
            return False
        rparen = raw_stat.rfind(")")
        if rparen < 0:
            return False
        fields = raw_stat[rparen + 2:].split()
        if len(fields) < 2 or not fields[1].isdecimal():
            return False
        ppid = int(fields[1])
        if ppid <= 1:
            return False
        pdir = proc_root / str(ppid)
        try:
            pexe = os.readlink(pdir / "exe")
            if pexe in ("/usr/bin/bwrap", "/bin/bwrap", "/usr/libexec/flatpak-bwrap"):
                pst = os.stat(pdir / "exe")
                if stat.S_ISREG(pst.st_mode) and pst.st_uid == 0 and not (pst.st_mode & 0o022):
                    return True
        except OSError:
            pass
        cur = pdir
    return False


def _has_root_flatpak_info(proc_dir: Path) -> bool:
    """Safely check /.flatpak-info under /proc/<pid>/root via dir_fd without following symlinks."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(proc_dir / "root", dir_flags)
    except OSError:
        return False
    try:
        fi_st = os.stat(".flatpak-info", dir_fd=root_fd, follow_symlinks=False)
    except OSError:
        return False
    finally:
        os.close(root_fd)
    return (
        stat.S_ISREG(fi_st.st_mode)
        and fi_st.st_uid in (0, os.getuid())
        and not (fi_st.st_mode & 0o002)
    )


def _is_verified_flatpak(proc_dir: Path, exe: str, exe_st: os.stat_result) -> bool:
    """Verify /app/... process runs inside a genuine Flatpak sandbox with anchored mount root."""
    if not exe.startswith("/app/"):
        return False
    if not stat.S_ISREG(exe_st.st_mode) or (exe_st.st_mode & 0o002):
        return False
    mounts = _mountinfo_entries_full(proc_dir)
    valid_app_mount = False
    is_sys_flatpak = False
    for mroot, mp, opts, _ft in mounts:
        if (mp == "/app" or (mp.startswith("/app/") and exe.startswith(mp.rstrip("/") + "/"))) and "ro" in opts:
            ok_root, is_sys = _is_genuine_flatpak_app_root(mroot)
            if ok_root:
                valid_app_mount = True
                is_sys_flatpak = is_sys_flatpak or is_sys
    if not valid_app_mount:
        return False
    has_flatpak_info = (
        any(mp == "/.flatpak-info" for _mroot, mp, _opts, _ft in mounts)
        or _has_root_flatpak_info(proc_dir)
    )
    if not has_flatpak_info:
        return False
    if _in_flatpak_cgroup(proc_dir):
        return _has_root_bwrap_ancestor(proc_dir) or is_sys_flatpak
    return is_sys_flatpak and exe_st.st_uid == 0 and not (exe_st.st_mode & 0o022)


def _is_verified_appimage_mount(
    proc_dir: Path, exe: str, exe_st: os.stat_result | None = None
) -> bool:
    """Verify /tmp/.mount_<app>/... is backed by a read-only FUSE mount with safe owner/mode."""
    if not exe.startswith("/tmp/.mount_"):
        return False
    parts = exe.split("/")
    if len(parts) < 4 or parts[1] != "tmp" or not parts[2].startswith(".mount_") or ".." in parts:
        return False
    mount_prefix = f"/tmp/{parts[2]}"
    if exe_st is not None:
        if (
            not stat.S_ISREG(exe_st.st_mode)
            or exe_st.st_uid not in (0, os.getuid())
            or (exe_st.st_mode & 0o002)
        ):
            return False
    for mp, opts, fstype in _mountinfo_entries(proc_dir):
        if mp == mount_prefix and "ro" in opts and fstype.startswith("fuse."):
            return True
    return False


def _read_proc_start_ticks(proc_dir: Path) -> int:
    """Read field 22 (starttime) from /proc/<pid>/stat safely via O_NOFOLLOW."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(proc_dir / "stat", flags)
    except OSError:
        return 0
    try:
        raw = os.read(fd, 4096).decode("ascii", errors="ignore")
    except OSError:
        return 0
    finally:
        os.close(fd)
    rparen = raw.rfind(")")
    if rparen < 0:
        return 0
    fields = raw[rparen + 2:].split()
    return int(fields[19]) if len(fields) >= 20 and fields[19].isdigit() else 0


def _verify_interpreter_wrapper(proc_dir: Path, comm: str, exe_base: str) -> bool:
    """Verify #! interpreter wrappers execute the exact root-owned packaged script cleanly."""
    allowed_scripts = _INTERPRETER_WRAPPER_SCRIPTS.get(comm)
    if not allowed_scripts:
        return False
    try:
        with open(proc_dir / "cmdline", "rb") as fh:
            raw_cmd = fh.read(65536)
    except OSError:
        return False
    raw_parts = self_identity._parse_raw_cmdline(raw_cmd)
    if raw_parts is None or len(raw_parts) < 2:
        return False
    argv = [p.decode("utf-8", errors="surrogateescape") for p in raw_parts]
    is_python = exe_base == "python3" or exe_base.startswith("python3.")
    is_shell = exe_base in ("sh", "dash", "bash")
    if not (is_python or is_shell):
        return False
    safe_flags = {"I", "E", "s", "S", "u", "P", "B", "O"} if is_python else {"e", "u"}

    script_arg: str | None = None
    for arg in argv[1:]:
        if not arg:
            return False
        if arg == "--":
            continue
        if arg.startswith("-"):
            if len(arg) < 2 or arg.startswith("--") or not set(arg[1:]).issubset(safe_flags):
                return False
            continue
        script_arg = arg
        break
    if script_arg is None or script_arg not in allowed_scripts:
        return False

    try:
        sst = os.stat(script_arg)
        resolved = str(Path(script_arg).resolve())
    except OSError:
        return False
    if (
        not stat.S_ISREG(sst.st_mode)
        or sst.st_uid != 0
        or (sst.st_mode & 0o022)
        or not resolved.startswith(("/usr/", "/bin/", "/lib/"))
    ):
        return False

    # Reject environment-based interpreter hijacking (fail closed if environ unreadable).
    try:
        with open(proc_dir / "environ", "rb") as fh:
            raw_env = fh.read(262144)
    except OSError:
        return False
    for item in raw_env.split(b"\0"):
        if not item:
            continue
        key_b, _sep, _val = item.partition(b"=")
        key = key_b.decode("ascii", errors="ignore")
        if key.startswith("LD_"):
            return False
        if is_python and key.startswith("PYTHON"):
            return False
        if is_shell and (
            key in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "CDPATH", "IFS", "SHELLOPTS", "BASHOPTS")
            or key.startswith("BASH_FUNC_")
        ):
            return False
        if key == "PATH":
            val = _val.decode("utf-8", errors="ignore")
            for p_ent in val.split(":"):
                if p_ent and p_ent not in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
                    return False
    return True


def _verify_proc_exe_matches_comm(proc_dir: Path, comm: str, exe: str | None = None) -> tuple[bool, str]:
    """Verify /proc/<pid>/exe matches a claimed benign reader, GUI viewer, or system monitor comm."""
    if self_identity.is_hearthav_process(proc_dir):
        if exe is None:
            with suppress(OSError):
                exe = os.readlink(proc_dir / "exe")
        return True, (Path(exe).name if exe else comm)
    if exe is None:
        try:
            exe = os.readlink(proc_dir / "exe")
        except OSError:
            return False, ""
    if not exe or not exe.startswith("/") or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return False, ""
    exe_path = Path(exe)
    exe_base = exe_path.name
    st = _stat_proc_exe(proc_dir, exe)
    if st is None:
        return False, exe_base
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o002):
        return False, exe_base
    name_matches = exe_base[:15] == comm[:15]
    if not name_matches:
        allowed_targets = _KNOWN_WRAPPER_EXES.get(comm, ())
        name_matches = any(
            exe_base == target or (target == "python3" and exe_base.startswith("python3."))
            for target in allowed_targets
        )
    if not name_matches:
        return False, exe_base
    if _is_interpreter_base(exe_base):
        return _verify_interpreter_wrapper(proc_dir, comm, exe_base), exe_base
    if exe.startswith("/app/"):
        if comm not in INTERACTIVE_GUI_NAMES:
            return False, exe_base
        return _is_verified_flatpak(proc_dir, exe, st), exe_base
    if exe.startswith("/tmp/.mount_"):
        if comm not in INTERACTIVE_GUI_NAMES:
            return False, exe_base
        return _is_verified_appimage_mount(proc_dir, exe, st), exe_base
    if exe.startswith(_TRUSTED_EXE_PREFIXES) and st.st_uid == 0 and not (st.st_mode & 0o022):
        return True, exe_base
    if comm in _HEARTH_READER_NAMES and st.st_uid in (0, os.getuid()):
        try:
            if exe_path.resolve().parent == _HEARTH_EXE_DIR:
                return True, exe_base
        except OSError:
            pass
    return False, exe_base


def _timeshift_backup_active(deadline: float | None = None, *, path_cls=Path) -> bool:
    """Detect an active root-owned Timeshift backup session via /run/timeshift/<pid> and /proc/<pid>."""
    now = time.monotonic()
    if deadline is not None and now >= deadline:
        return False
    base = path_cls("/run/timeshift")
    cache_key = str(base)
    cached = _TIMESHIFT_CACHE.get(cache_key)
    if cached is not None and 0.0 <= (now - cached[0]) < TIMESHIFT_CACHE_TTL_SECONDS:
        return cached[1]
    active = False
    try:
        st = base.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            _TIMESHIFT_CACHE[cache_key] = (now, False)
            return False
        if deadline is not None and time.monotonic() >= deadline:
            return False
        with os.scandir(base) as it:
            for entry in it:
                if deadline is not None and time.monotonic() >= deadline:
                    return False
                if not entry.name.isdecimal():
                    continue
                try:
                    est = entry.stat(follow_symlinks=False)
                    if not stat.S_ISDIR(est.st_mode) or est.st_uid != 0 or (est.st_mode & 0o022):
                        continue
                    proc_dir = path_cls("/proc") / entry.name
                    pst = proc_dir.lstat()
                    if pst.st_uid != 0:
                        continue
                    comm = (proc_dir / "comm").read_text(errors="ignore").strip()
                    if comm in ("timeshift", "timeshift-gtk", "timeshift-launc"):
                        # Verify executable when readable (root /proc/<pid>/exe may be EACCES from user UID)
                        exe_ok = True
                        with suppress(PermissionError):
                            exe_tgt = os.readlink(proc_dir / "exe")
                            exe_base = Path(exe_tgt).name
                            exe_ok = (
                                exe_tgt.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"))
                                and (
                                    exe_base in ("timeshift", "timeshift-gtk", "timeshift-launcher")
                                    or (comm == "timeshift-launc" and exe_base in ("bash", "sh", "dash"))
                                )
                            )
                        if exe_ok:
                            active = True
                            break
                except OSError:
                    continue
    except OSError:
        active = False
    _TIMESHIFT_CACHE[cache_key] = (now, active)
    return active


def _describe_opener(pid: int, proc_dir: Path) -> tuple[int, str, bool]:
    """Classify a reader hint for exemptions without granting response authority."""
    if pid == os.getpid() or self_identity.is_hearthav_process(proc_dir):
        return pid, "hearthav", False
    start_before = _read_proc_start_ticks(proc_dir)
    comm = (proc_dir / "comm").read_text(errors="ignore").strip()
    exe = ""
    try:
        exe = os.readlink(proc_dir / "exe")
    except OSError:
        pass
    exe_st = _stat_proc_exe(proc_dir, exe) if exe else None
    is_appimage = bool(
        exe
        and exe.startswith("/tmp/.mount_")
        and _is_verified_appimage_mount(proc_dir, exe, exe_st)
    )
    tainted = (
        (
            exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:"))
            and not is_appimage
        )
        or "/Downloads/" in exe
        or exe.endswith(" (deleted)")
    )
    if comm in BENIGN_READER_NAMES or comm in INTERACTIVE_GUI_NAMES:
        verified, exe_base = _verify_proc_exe_matches_comm(proc_dir, comm, exe)
        if not verified:
            # Only avoid poisoning as spoofed/tainted for non-interpreter
            # verified system/Flatpak/AppImage executables.
            trusted_sys = False
            if not _is_interpreter_base(exe_base) and exe:
                if exe.startswith("/app/") and exe_st is not None:
                    trusted_sys = (
                        comm in INTERACTIVE_GUI_NAMES
                        and _is_verified_flatpak(proc_dir, exe, exe_st)
                    )
                elif is_appimage:
                    trusted_sys = (
                        comm in INTERACTIVE_GUI_NAMES
                        and _is_verified_appimage_mount(proc_dir, exe, exe_st)
                    )
                elif exe.startswith(_TRUSTED_EXE_PREFIXES) and exe_st is not None:
                    trusted_sys = (
                        stat.S_ISREG(exe_st.st_mode)
                        and exe_st.st_uid == 0
                        and not (exe_st.st_mode & 0o022)
                    )
            if not trusted_sys:
                tainted = True
                comm = f"spoofed:{exe_base or 'unknown'}"
            else:
                # Legitimate distro wrapper/launcher: do not grant
                # benign exemption blindly, but do NOT poison as tainted.
                comm = exe_base or comm
    start_after = _read_proc_start_ticks(proc_dir)
    if start_before > 0 and start_after != start_before:
        return pid, "", True
    return pid, comm, tainted


def _holds_path(proc_dir, target, deadline):
    with os.scandir(proc_dir / "fd") as fd_it:
        for fd in fd_it:
            _check_attribution_time(deadline)
            with suppress(OSError):
                if os.readlink(fd.path) == target:
                    return True
    return False


def _attribute_open_path(target_path: Path, deadline: float | None = None) -> tuple[int | None, str, bool]:
    """Return the first live same-user reader hint for non-mutation events."""
    _check_attribution_time(deadline)
    uid, target = os.getuid(), str(target_path)
    with suppress(OSError), os.scandir("/proc") as proc_it:
        for entry in proc_it:
            _check_attribution_time(deadline)
            if not entry.name.isdecimal():
                continue
            with suppress(OSError):
                if entry.stat().st_uid != uid:
                    continue
                proc_dir = Path(entry.path)
                if _holds_path(proc_dir, target, deadline):
                    return _describe_opener(int(entry.name), proc_dir)
    return None, "", False


def _attribute_loopback_peer(local_port: int, peer_port: int,
                             deadline: float | None = None) -> tuple[int | None, str]:
    """Match a loopback TCP client ephemeral port to its same-UID PID via /proc/net/tcp."""
    _check_attribution_time(deadline)
    want_local = f"0100007F:{peer_port:04X}"
    want_remote = f"0100007F:{local_port:04X}"
    target_inode = None
    try:
        with open("/proc/net/tcp", "r", encoding="ascii", errors="ignore") as f:
            next(f, None)
            for line in f:
                _check_attribution_time(deadline)
                cols = line.split()
                if len(cols) >= 10 and cols[1] == want_local and cols[2] == want_remote:
                    target_inode = f"socket:[{cols[9]}]"
                    break
    except OSError:
        return None, ""
    if not target_inode:
        return None, ""
    uid = os.getuid()
    my_pid = os.getpid()
    try:
        with os.scandir("/proc") as proc_it:
            for entry in proc_it:
                _check_attribution_time(deadline)
                if not entry.name.isdecimal() or int(entry.name) == my_pid:
                    continue
                try:
                    if entry.stat().st_uid != uid:
                        continue
                    with os.scandir(Path(entry.path) / "fd") as fd_it:
                        for fd_ent in fd_it:
                            _check_attribution_time(deadline)
                            try:
                                if os.readlink(fd_ent.path) == target_inode:
                                    comm = (Path(entry.path) / "comm").read_text(errors="ignore").strip()
                                    return int(entry.name), comm
                            except OSError:
                                continue
                except OSError:
                    continue
    except OSError:
        pass
    return None, ""
