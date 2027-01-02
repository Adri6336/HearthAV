#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""SteamOS desktop launcher. Only the separate updater runs with networking."""
from contextlib import contextmanager, suppress
import html
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

PODMAN = "/usr/bin/podman"
APP = "/opt/hearthav"
DATABASE = Path.home() / ".local/share/hearthav-definitions"
IMAGE = "docker.io/library/debian:trixie-slim"


def _verified_xauthority(home):
    raw_auth = os.environ.get("XAUTHORITY", str(home / ".Xauthority"))
    if not raw_auth or ":" in raw_auth or "," in raw_auth or "\x00" in raw_auth:
        return None
    auth = Path(raw_auth)
    if not auth.is_absolute() or auth.is_symlink():
        return None
    with suppress(OSError):
        st = auth.lstat()
        if stat.S_ISREG(st.st_mode) and getattr(st, "st_uid", os.getuid()) == os.getuid():
            return auth
    return None


def _is_dir_nofollow(path, *, private=False):
    """Return True only when path exists, is not a symlink, and is a trusted directory."""
    try:
        st = Path(path).lstat()
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    uid = os.getuid()
    if private:
        return st.st_uid == uid and (st.st_mode & 0o022) == 0
    if (st.st_mode & 0o002) and not (st.st_mode & stat.S_ISVTX):
        return False
    return st.st_uid in (0, uid)


def _is_socket_nofollow(path):
    """Return True only when path exists, is not a symlink, and is a trusted Unix socket."""
    try:
        st = Path(path).lstat()
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode) and getattr(st, "st_uid", 0) in (0, os.getuid())


def run(image, *command, app=None, database=None, display=False):
    if not re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", image):
        raise ValueError("HearthAV needs repair. Run setup again.")
    args = [PODMAN, "run", "--rm", "--pull=never", "--userns=keep-id",
            "--cap-drop=all", "--security-opt=no-new-privileges"]
    if app:
        args += ["--network=none", "-v", f"{app}:{APP}:{'ro' if database else 'rw'}"]
    if database:
        args += ["-v", f"{database}:/var/lib/clamav:{'ro' if app else 'rw'}"]
    if display:
        home = Path.home()
        args += ["-v", f"{home}:{home}:rw", "-e", f"HOME={home}", "-e", "NO_AT_BRIDGE=1"]
        # Share just the display socket, never the whole session bus or runtime directory.
        wayland = os.environ.get("WAYLAND_DISPLAY", "")
        x11 = os.environ.get("DISPLAY", "")
        wl_dir = Path("/run/user") / str(os.getuid())
        wl_sock = wl_dir / wayland
        if (re.fullmatch(r"wayland-[0-9]+", wayland)
                and _is_dir_nofollow("/run")
                and _is_dir_nofollow("/run/user")
                and _is_dir_nofollow(wl_dir, private=True)
                and _is_socket_nofollow(wl_sock)):
            args += ["-v", f"{wl_sock}:/tmp/{wayland}:ro",
                     "-e", "XDG_RUNTIME_DIR=/tmp", "-e", "WAYLAND_DISPLAY", "-e", "GDK_BACKEND=wayland"]
        elif re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", x11):
            x11_dir = Path("/tmp/.X11-unix")
            sock = "/tmp/.X11-unix/X" + x11[1:].split(".")[0]
            if not (_is_dir_nofollow("/tmp") and _is_dir_nofollow(x11_dir) and _is_socket_nofollow(sock)):
                raise ValueError("Switch to Desktop Mode before opening HearthAV.")
            args += ["-v", f"{sock}:{sock}:ro", "-e", "DISPLAY", "-e", "GDK_BACKEND=x11"]
            auth = _verified_xauthority(home)
            if auth is not None:
                args += ["-v", f"{auth}:/tmp/hearth-auth:ro", "-e", "XAUTHORITY=/tmp/hearth-auth"]
            args += ["--hostname", os.uname().nodename]
        else:
            raise ValueError("Switch to Desktop Mode before opening HearthAV.")
    return [*args, image, *command]


def updater(image):
    return run(image, "/usr/bin/freshclam", "--config-file=/etc/hearth-freshclam.conf", database=DATABASE)


def notify(text, error=False):
    # A passive progress popup must not hold up a refresh. Errors await dismissal.
    dialogs = (["/usr/bin/kdialog", "--title", "HearthAV", "--error" if error else "--passivepopup", html.escape(str(text))],
               ["/usr/bin/zenity", "--title=HearthAV", "--no-markup", "--error" if error else "--notification", f"--text={text}"])
    for command in dialogs:
        try:
            if not Path(command[0]).is_file():
                continue
            if subprocess.run(command, check=False, timeout=None if error else 10).returncode == 0:
                return
        except (OSError, subprocess.SubprocessError):
            continue
    print(text, file=sys.stderr)


def daily_age():
    """Return the age in seconds only when all three local lists are present."""
    # A current daily list cannot stand in for a missing main or bytecode list.
    latest = {}
    for base in ("main", "bytecode", "daily"):
        stamps = []
        for ext in ("cvd", "cld"):
            try:
                info = (DATABASE/f"{base}.{ext}").lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_size > 0:
                stamps.append(info.st_mtime)
        if not stamps:
            return None
        latest[base] = max(stamps)
    return time.time() - latest["daily"]


def needs_update():
    age = daily_age()
    return age is None or not 0 <= age < 86400


def close_progress(window):
    # EOF normally closes a pulsating Zenity dialog, including on launcher exit.
    with suppress(OSError):
        window.stdin.close()
    try:
        window.wait(timeout=1)
    except (OSError, subprocess.SubprocessError):
        with suppress(OSError):
            window.kill()
        with suppress(OSError, subprocess.SubprocessError):
            window.wait(timeout=1)


@contextmanager
def update_progress():
    text = "Updating the threat list before opening HearthAV…"
    window = None
    try:
        running = False
        try:
            window = subprocess.Popen(
                ["/usr/bin/zenity", "--progress", "--title=HearthAV", "--width=420", "--pulsate",
                 "--no-cancel", "--auto-close", "--timeout=610", "--text", text],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Catch an immediate display or option error before relying on this helper.
            window.wait(timeout=0.15)
        except subprocess.TimeoutExpired:
            running = window is not None
        except (OSError, subprocess.SubprocessError):
            pass
        if not running:
            if window is not None:
                close_progress(window)
                window = None
            notify(text)
        yield
    finally:
        if window is not None:
            close_progress(window)


def refresh(image):
    warnings = []
    with update_progress():
        try:
            subprocess.run(updater(image), check=True, timeout=600)
        except subprocess.SubprocessError:
            warnings.append("HearthAV couldn’t confirm the threat list update.")
    # Match setup's file checks (guard.definitions). Only the engine knows the
    # loaded database timestamp. An unchanged file after one day can be normal.
    age = daily_age()
    if age is None:
        warnings.append("A required threat list is missing or empty. File scans need these lists to start.")
    elif not -3600 <= age < 72 * 3600:
        warnings.append("The daily threat list has an unexpected date. Check your clock.")
    if warnings:
        notify(" ".join(warnings) + " Check your connection and reopen HearthAV.", True)


def launch():
    if os.geteuid() == 0:
        raise ValueError("Run HearthAV as a regular user, not root.")
    here = Path(__file__).resolve().parent
    app = here.parents[1] if here.parent.name == "src" and (here.parents[1] / "hearthav").is_file() else here
    try:
        fd = os.open(app / "image.id", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 256:
                raise ValueError("HearthAV needs repair. Run setup again.")
            image = os.read(fd, 256).decode("ascii").strip()
        finally:
            os.close(fd)
    except (OSError, UnicodeError) as exc:
        raise ValueError("HearthAV needs repair. Run setup again.") from exc
    if DATABASE.is_symlink() or not DATABASE.is_dir():
        raise ValueError("The threat list is missing. Run HearthAV setup again.")
    # Reject a missing image ID or unsupported display before any network request.
    gui = run(image, APP + "/hearthav", "gui", app=app, database=DATABASE, display=True)
    if needs_update():
        refresh(image)
    subprocess.run(gui, check=True)


def main():
    try:
        launch()
        return 0
    except ValueError as exc:
        notify(str(exc), True)
    except (OSError, subprocess.SubprocessError) as exc:
        if getattr(exc, "filename", None) == PODMAN:
            notify("HearthAV couldn’t start Podman. Update SteamOS, restart and switch to Desktop Mode.", True)
        else:
            notify("HearthAV couldn’t open. Check Desktop Mode and run setup again.", True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
