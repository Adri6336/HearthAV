#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""SteamOS desktop launcher. Only the separate updater runs with networking."""
from contextlib import contextmanager, suppress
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
        if re.fullmatch(r"wayland-[0-9]+", wayland) and (Path("/run/user")/str(os.getuid())/wayland).is_socket():
            args += ["-v", f"/run/user/{os.getuid()}/{wayland}:/tmp/{wayland}:ro",
                     "-e", "XDG_RUNTIME_DIR=/tmp", "-e", "WAYLAND_DISPLAY", "-e", "GDK_BACKEND=wayland"]
        elif re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", x11):
            sock = "/tmp/.X11-unix/X" + x11[1:].split(".")[0]
            args += ["-v", f"{sock}:{sock}:ro", "-e", "DISPLAY", "-e", "GDK_BACKEND=x11"]
            auth = Path(os.environ.get("XAUTHORITY", home / ".Xauthority"))
            if auth.is_absolute() and auth.is_file():
                args += ["-v", f"{auth}:/tmp/hearth-auth:ro", "-e", "XAUTHORITY=/tmp/hearth-auth"]
            args += ["--hostname", os.uname().nodename]
        else:
            raise ValueError("Switch to Desktop Mode before opening HearthAV.")
    return [*args, image, *command]


def updater(image):
    return run(image, "/usr/bin/freshclam", "--config-file=/etc/hearth-freshclam.conf", database=DATABASE)


def notify(text, error=False):
    # A passive progress popup must not hold up a refresh. Errors await dismissal.
    dialogs = (["/usr/bin/kdialog", "--title", "HearthAV", "--error" if error else "--passivepopup", text],
               ["/usr/bin/zenity", "--title=HearthAV", "--error" if error else "--notification", "--text", text])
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
    here = Path(__file__).resolve().parent
    app = here.parents[1] if here.parent.name == "src" and (here.parents[1] / "hearthav").is_file() else here
    try:
        image = (app / "image.id").read_text(encoding="ascii").strip()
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
