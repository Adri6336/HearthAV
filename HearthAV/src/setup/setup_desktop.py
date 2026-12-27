#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Install, update or remove HearthAV for your desktop account."""
import argparse
from contextlib import contextmanager, nullcontext, suppress
import errno
import fcntl
import hashlib
import io
import json
from dataclasses import dataclass, field
from itertools import chain
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import textwrap
import zipfile

if sys.version_info < (3, 10):
    sys.exit("HearthAV needs Python 3.10 or newer. Please update your Linux system first.")
_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and os.path.isfile(_HERE.parents[1] / "hearthav") else _HERE
sys.path.insert(0, str(ROOT))
if os.path.isdir(ROOT / "packaging"):
    sys.path.insert(0, str(ROOT / "packaging"))
if os.path.isdir(ROOT / "src"):
    for _sub in sorted((ROOT / "src").iterdir()):
        if os.path.isdir(_sub):
            sys.path.insert(0, str(_sub))
import gate_eligibility
import guard
from guard import check_folder
import portable
import rescue_iso
import steam
import setup_apt
import setup_rollback
import setup_core as core
import voices
from freshclam_status import SYSTEMCTL, UPDATER, TIMER, ONCE, read_units
import setup_bootloader
import setup_deb
import setup_plan
from setup_bootloader import (
    _GRUB_KEY_RE, _LSM_LIST_RE, _cleanup_user_bpf_autostart,
    _edit_cmdline_bpf_lsm, _edit_grub_bpf_lsm, _parse_grub_assignment,
    _revert_cmdline_bpf_lsm, _revert_grub_bpf_lsm, wall_options,
)
from setup_deb import (
    _ALLOWED_CONTROL_FILES, _ALLOWED_DEB_SPECS, _BoundedReader,
    _MAX_CONTROL_TAR_BYTES, _MAX_DATA_TAR_DECOMPRESSED_BYTES, _SliceReader,
    _TAR_MODES, _inspect_deb_archive,
    _normalize_deb_data_path, _parse_ar_members, _parse_control_fields,
    _rescue_digest, _validate_control_tar, _validate_data_tar,
)
from setup_plan import (
    FreshClamBusy, Guide, Options, Protection, _ANSI_ESCAPE, _app_contents,
    _authorization, _clean_pycache, _core_already_activated,
    _defer_install_chime, _install_dir, _is_safe_pycache_entry,
    _ready_definition_summary, _remove_empty_dir, _safe_log_line,
    _source_result, approval_route, dialog_text, executable, family, identity,
    launcher_path, native_transaction, print_status, write_new_entry,
)


def _inspect_tar_member(stream, offset, size, suffix, validator, *, max_decompressed=None):
    return setup_deb._inspect_tar_member(
        stream, offset, size, suffix, validator,
        max_decompressed=max_decompressed,
        max_data_bytes=_MAX_DATA_TAR_DECOMPRESSED_BYTES,
    )


def update_plan(*, installing=False):
    return setup_plan.update_plan(installing=installing, read_units_fn=read_units)


def shortcut(steam_os):
    return setup_plan.shortcut(steam_os, app=APP)


def native_plan(kind, unified=False):
    return setup_plan.native_plan(
        kind, unified, missing_fn=missing, wait_update_plan_fn=_wait_update_plan,
    )

import setup_platform
PACKAGES = dict(setup_platform.DESKTOP_PACKAGES)
UNIFIED_PACKAGES = dict(setup_platform.DESKTOP_UNIFIED_PACKAGES)


def _harden_umask():
    """Never create group- or world-writable files or directories under permissive umasks."""
    current = os.umask(0o022)
    os.umask(current | 0o022)


_harden_umask()
PYTHON = sys.executable or "/usr/bin/python3"
DEBIAN_ARCHES = {"x86_64": "amd64", "aarch64": "arm64", "ppc64le": "ppc64el", "riscv64": "riscv64"}
APP = Path.home() / ".local/share/hearthav-desktop"
SHORTCUT = APP.parent / "applications/hearthav-desktop.desktop"
MARKER = ".desktop-install"
STAMP = "HearthAV desktop preview v1\n"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
CHECK = """import sys
sys.path.insert(0, sys.argv[1])
import desktop, scanner
from gi.repository import GdkPixbuf
GdkPixbuf.Pixbuf.new_from_file_at_scale(str(desktop.ICON), 32, -1, True)
scanner.test_engine(require_current=True)
"""


def installed_files():
    """Recognize only the supported preview layout and remember its entries."""
    check_folder(APP)
    check_folder(SHORTCUT.parent)
    if not os.path.lexists(APP) and not os.path.lexists(SHORTCUT):
        return {}
    allowed = portable.sources() | {"hearth-engine", "steam.py", "image.id", "system", MARKER,
                                    *guard.SHELL_NATIVE, *guard.IMMUNE_NATIVE}
    problem = "There are other files in HearthAV’s place. Ask for help checking the app folder and shortcut."
    if not APP.is_dir():
        raise ValueError(problem)
    inventory = {}
    for path in chain((APP,), APP.rglob("*"), (SHORTCUT,)):
        if path == SHORTCUT and not os.path.lexists(path):
            continue
        if path not in (APP, SHORTCUT):
            rel = path.relative_to(APP)
            if "__pycache__" in rel.parts:
                if _is_safe_pycache_entry(rel.parts, path):
                    continue
                raise ValueError(problem)
            if str(rel) not in allowed:
                raise ValueError(problem)
        info = path.lstat()
        folder = path in (APP, APP/"system")
        if (info.st_uid != os.getuid() or (folder and not stat.S_ISDIR(info.st_mode))
                or (not folder and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
            raise ValueError(problem)
        inventory[path] = identity(info)
    marker = APP / MARKER
    if (marker not in inventory or guard.read_file(marker, 1024) != STAMP.encode()
            or SHORTCUT in inventory and guard.read_file(SHORTCUT, 16384) not in
            (shortcut(True).encode(), shortcut(False).encode())):
        raise ValueError(problem)
    return inventory


def existing():
    return bool(installed_files())

def preflight():
    info = platform.freedesktop_os_release()
    kind = family(info, Path("/run/ostree-booted").exists())
    name = info.get("PRETTY_NAME", info.get("ID", "Linux"))
    if guard.managed_generation() or any(os.path.lexists(p) for p in
            ("/usr/lib/hearthav", "/usr/bin/hearthav", Path.home()/".local/lib/hearthav")):
        raise ValueError(f"Another HearthAV installation is already on {name}. "
                         "Keep using that copy or ask its administrator.")
    if problem := portable.platform_problem(portable.scanner_platform()):
        raise ValueError(problem)
    shortcut(kind == "steam")
    if kind == "steam":
        check_folder(steam.DATABASE)
        if not executable(steam.PODMAN):
            raise ValueError("SteamOS needs Podman. Update SteamOS, restart and switch to Desktop Mode.")
    else:
        manager = setup_platform.PACKAGE_MANAGER_BIN.get(kind, "/usr/bin/dnf")
        if not executable(manager) or not Path("/run/systemd/system").is_dir():
            raise ValueError(f"Setup needs a systemd desktop and a working software manager at {manager}.")
        if Path("/etc/cron.d/clamav-freshclam").exists():
            raise ValueError("This computer already has a custom update schedule. Ask its administrator for help.")
    return kind, name

_ACTIVE_GUIDE = threading.local()
_INTERRUPTED = threading.Event()
_REAL_SUBPROCESS_RUN = subprocess.run
_REAL_SUBPROCESS_CHECK_OUTPUT = subprocess.check_output


def _guide_log(guide, text):
    if guide is None:
        guide = getattr(_ACTIVE_GUIDE, "current", None)
    if guide is None:
        return
    logger = getattr(guide, "log", None)
    if callable(logger):
        logger(text)
    else:
        clean = _safe_log_line(text)
        if clean:
            print_status(clean)


def _cancelled(guide):
    if getattr(_ACTIVE_GUIDE, "recovering", False):
        return False
    cancelled = getattr(guide, "cancelled", None)
    return _INTERRUPTED.is_set() or isinstance(cancelled, threading.Event) and cancelled.is_set()


def _check_cancelled(guide):
    if _cancelled(guide):
        raise ValueError("Setup was cancelled.")


@contextmanager
def _rollback(error):
    """Let every undo run, even if the user cancelled or another undo failed."""
    previous = getattr(_ACTIVE_GUIDE, "current", None)
    recovering = getattr(_ACTIVE_GUIDE, "recovering", False)
    _ACTIVE_GUIDE.recovering = True
    _ACTIVE_GUIDE.current = None
    failures = []

    def undo(label, action, *args, **kwargs):
        try:
            action(*args, **kwargs)
        except (Exception, KeyboardInterrupt) as exc:
            failures.append(f"{label} ({exc or type(exc).__name__})")

    try:
        yield undo
    finally:
        _ACTIVE_GUIDE.current = previous
        _ACTIVE_GUIDE.recovering = recovering
    if failures:
        raise ValueError(f"{error} Automatic rollback was incomplete. Check " + ", ".join(failures)) from error


def run(args, problem, *, timeout=1200, cwd="/", guide=None, env=None):
    active = guide if guide is not None else getattr(_ACTIVE_GUIDE, "current", None)
    _check_cancelled(active)
    if active is not None:
        _guide_log(active, "$ " + " ".join(str(a) for a in args))
    try:
        stream = (active is not None and getattr(active, "stream_output", False) is True
                  and subprocess.run is _REAL_SUBPROCESS_RUN)
        if stream:
            # Stream stdout+stderr live line-by-line into the graphical installer log view
            # using non-blocking I/O + select() so timeout and cancellation fire even on silent hangs.
            kwargs = dict(cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0)
            if env is not None:
                kwargs["env"] = env
            deadline = time.monotonic() + timeout
            with subprocess.Popen(args, **kwargs) as proc:
                fd = proc.stdout.fileno()
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
                buf = bytearray()
                eof = False
                while not eof or proc.poll() is None:
                    if _cancelled(active):
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                        raise ValueError("Setup was cancelled.")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        proc.kill()
                        proc.wait()
                        raise subprocess.TimeoutExpired(args, timeout)
                    if eof:
                        time.sleep(min(0.1, remaining))
                        continue
                    try:
                        ready, _, _ = select.select([fd], [], [], min(0.25, remaining))
                    except InterruptedError:
                        continue
                    if not ready:
                        if proc.poll() is not None:
                            # Drain any buffered bytes before exiting.
                            try:
                                chunk = os.read(fd, 4096)
                            except BlockingIOError:
                                chunk = b""
                            if not chunk:
                                eof = True
                                continue
                        else:
                            continue
                    else:
                        try:
                            chunk = os.read(fd, 4096)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            eof = True
                            continue
                    for b in chunk:
                        if b in (10, 13):  # \n or \r
                            if buf:
                                line = _safe_log_line(buf.decode("utf-8", "replace"))
                                if line:
                                    _guide_log(active, line)
                                buf.clear()
                        else:
                            buf.append(b)
                            if len(buf) >= 1024:
                                line = _safe_log_line(buf.decode("utf-8", "replace"))
                                if line:
                                    _guide_log(active, line)
                                buf.clear()
                if buf:
                    line = _safe_log_line(buf.decode("utf-8", "replace"))
                    if line:
                        _guide_log(active, line)
                remaining = max(0.1, deadline - time.monotonic())
                code = proc.wait(timeout=remaining)
                if code != 0:
                    _guide_log(active, f"[exit {code}] Command failed.")
                    raise subprocess.CalledProcessError(code, args)
        else:
            kwargs = dict(cwd=cwd, timeout=timeout, check=True)
            if env is not None:
                kwargs["env"] = env
            subprocess.run(args, **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(problem) from exc


def missing(kind, unified=False):
    """Query the package database once, retaining native and architecture-independent records."""
    names = PACKAGES[kind] + (UNIFIED_PACKAGES[kind] if unified else ())
    if kind == "pacman":
        return setup_platform.query_missing_pacman(names, path_env=PATH)
    problem = "Couldn’t read the installed software list. Check the Linux package manager before trying again."
    if kind == "apt":
        query = ["/usr/bin/dpkg-query", "-W", r"-f=${Package}\t${Architecture}\t${db:Status-Status}\n"]
        arches = (DEBIAN_ARCHES[platform.machine()], "all")
        states = {"not-installed", "config-files", "half-installed", "unpacked", "half-configured",
                  "triggers-awaited", "triggers-pending", "installed"}
    else:
        query = ["/usr/bin/rpm", "-q", "--qf", r"%{NAME}\t%{ARCH}\tinstalled\n"]
        arches = (platform.machine(), "noarch")
        states = {"installed"}
    try:
        result = subprocess.run([*query, *names], env={"PATH": PATH, "LC_ALL": "C"}, cwd="/", timeout=15,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise ValueError(problem) from exc
    observed, present, absent = set(), set(), set()
    for line in result.stdout.splitlines():
        if (kind.startswith("dnf") or kind == "zypper") and line.startswith("package ") and line.endswith(" is not installed"):
            absent.add(line.removeprefix("package ").removesuffix(" is not installed"))
            continue
        fields = line.split("\t")
        if len(fields) != 3 or fields[0] not in names or fields[2] not in states:
            raise ValueError(problem)
        name, arch, state = fields
        observed.add(name)
        if state == "installed":
            if not arch:
                raise ValueError(problem)
            if arch in arches:
                present.add(name)
    # dpkg-query omits unknown names with exit 1. RPM prints one diagnostic
    # per absent package. Never interpret a failed database read as a plan.
    unknown = set(names) - observed
    if kind == "apt":
        prefix = "dpkg-query: no packages found matching "
        absent = {line.removeprefix(prefix) for line in result.stderr.splitlines() if line.startswith(prefix)}
        if result.returncode != int(bool(unknown)):
            raise ValueError(problem)
    elif result.returncode not in (int(bool(absent)), len(absent)):
        raise ValueError(problem)
    if absent != unknown:
        raise ValueError(problem)
    return [name for name in names if name not in present]

def _wait_update_plan(guide=None, *, installing=False, max_wait=180):
    """Wait for an in-progress clamav-freshclam-once.service run instead of aborting."""
    deadline = time.monotonic() + max_wait
    waited = False
    while True:
        try:
            return update_plan(installing=installing) if installing else update_plan()
        except FreshClamBusy:
            _check_cancelled(guide)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            if not waited:
                if guide is not None:
                    guide.step("Waiting for an active FreshClam update to finish…", 34)
                _guide_log(guide, "clamav-freshclam-once.service is currently active; waiting for it to finish…")
                waited = True
            time.sleep(min(3, remaining))

def prepare_native(guide, commands):
    packages = [command for command in commands if command[0] != SYSTEMCTL]

    def authorize(command, percent):
        if command[0] == SYSTEMCTL:
            guide.step("Starting automatic updates for the list of known threats…", percent)
            problem = ("Linux couldn’t configure automatic threat list updates. Check administrator approval "
                       "and the FreshClam services before trying again.")
        elif command[0] == setup_apt.APT and command[-1] == "update":
            guide.step("Refreshing distribution package lists for ClamAV and FreshClam…", percent)
            problem = ("APT could not refresh the distribution package lists. Check the repository error, "
                       "network connection and administrator approval, then retry setup.")
        else:
            guide.step("Updating the ClamAV engine and FreshClam through your Linux software manager…", percent)
            problem = ("Your Linux software manager couldn’t finish. Check disk space, your connection and "
                       "administrator approval. Check for incomplete updates before trying again.")
        run(_authorization(guide) + command, problem)
    for idx, command in enumerate(packages):
        pct = 12 + int(20 * idx / max(1, len(packages)))
        authorize(command, pct)
    # Recheck even without a package transaction. Settings can change while
    # the user is reviewing the plan. Never replay a stale service command.
    changes = _wait_update_plan(guide)
    if not packages and changes and changes != commands:
        raise ValueError("The FreshClam schedule changed. Review the updated setup plan and try again.")
    for idx, command in enumerate(changes):
        pct = 34 + int(4 * idx / max(1, len(changes)))
        authorize(command, pct)
    guide.step("Checking the threat list. A download can take about ten minutes…", 40)
    started = time.monotonic()
    deadline = started + 600
    # Count service-query time and check once more after the final sleep.
    for attempt in range(121):
        _check_cancelled(guide)
        if attempt:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(5, remaining))
            ready_dbs, detail = _ready_definition_summary()
            elapsed = int(time.monotonic() - started)
            pct = min(64, 40 + ready_dbs * 7 + min(3, elapsed // 40))
            guide.step(f"Downloading threat list ({ready_dbs} of 3 databases ready, {elapsed // 60}:{elapsed % 60:02d} elapsed)…", pct)
            _guide_log(guide, f"  ClamAV databases: {detail}")
        if _wait_update_plan(guide, max_wait=max(0, deadline - time.monotonic())):
            raise ValueError("FreshClam still needs attention. Check its startup settings before trying again.")
        if not guard.definitions():
            ready_dbs, detail = _ready_definition_summary()
            _guide_log(guide, f"Threat list verified ({ready_dbs}/3): {detail}")
            return
        if time.monotonic() >= deadline:
            break
    raise ValueError("The threat list is still missing or out of date. Check free disk space, your connection "
                     "and the FreshClam update service, then try setup again.")


def prepare_steam(guide, work, app):
    guide.step("Getting a separate Debian environment for the scanner. This can take several minutes…", 15)
    context = work / "container"
    context.mkdir()
    (context / "Containerfile").write_text(
        f"FROM {steam.IMAGE}\n"
        "RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install "
        + " ".join((*PACKAGES["apt"], "python3", "ca-certificates", "fonts-dejavu-core", "adwaita-icon-theme"))
        + " && echo 'DatabaseMirror database.clamav.net' > /etc/hearth-freshclam.conf\n")
    run([steam.PODMAN, "build", "--pull=always", "--no-cache", "--iidfile", app/"image.id", context],
        "SteamOS couldn’t prepare the scanner. Check for SteamOS updates, internet access and free space.")
    try:
        image = (app/"image.id").read_text(encoding="ascii").strip()
        update = steam.updater(image)  # Validates the image ID before touching the lists.
    except (OSError, ValueError) as exc:
        raise ValueError("Setup couldn’t read a valid scanner image ID from Podman. "
                         "Check free space and SteamOS updates, then try again.") from exc
    shutil.copyfile(portable.source_path("steam.py"), app/"steam.py")
    guide.step("Checking for updates to the threat list…", 50)
    steam.DATABASE.mkdir(mode=0o700, exist_ok=True)
    run(update, "The threat list couldn’t be downloaded. Check your internet connection and try again later.")
    if guard.definitions(steam.DATABASE):
        raise ValueError("The threat list is incomplete or out of date. Try setup again later.")
    return image


UNIT = "hearthav-desktop.service"
WATCH = """[Unit]
Description=HearthAV background file checks
[Service]
Type=exec
ExecStart=/usr/bin/python3 -IB %h/.local/share/hearthav-desktop/hearthav monitor
WorkingDirectory=%h
Restart=on-failure
RestartSec=15s
KillMode=mixed
TimeoutStopSec=15s
UMask=0077
NoNewPrivileges=yes
Nice=10
LimitCORE=0
[Install]
WantedBy=default.target
"""
# Permit a byte-exact upgrade or removal from the earlier guided unit.
WATCH_VERSIONS = (WATCH, WATCH.replace("KillMode=mixed\nTimeoutStopSec=15s\n", ""))
PAYLOAD = ROOT/"core.bin"
OFFLINE_PAYLOAD = ROOT/"offline.deb"
OFFLINE_PIN = ()  # filled by build-setup.py --offline
RESCUE_PIN = ()   # filled by build-setup.py --rescue
OFFLINE_HELPER = Path("/usr/lib/hearthav-offline/host.py")
RESCUE_IMAGE = Path("/usr/lib/hearthav-rescue-image/initrd.img")
RESCUE_KERNEL = Path("/usr/lib/hearthav-rescue-image/vmlinuz")
LOADER_INFO_EFIVAR = Path("/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")

def protection_plan(options, args):
    """Read-only suggestions. The installed copy checks the ledger before applying them."""
    _harden_umask()
    import preferences
    import scanner
    state = Path.home()/".local/state/hearthav-desktop"
    check_folder(state)
    try:
        current = preferences.validate(json.loads(guard.read_file(
            state/preferences.NAME, 16384, os.getuid(), 0o600)))
        saved = True
    except FileNotFoundError:
        current = preferences.DEFAULTS.copy()
        saved = False
    root = scanner.response_root(home=Path.home())
    can_inspect = platform.machine() == "x86_64"
    can_immune = platform.machine() in ("x86_64", "aarch64", "ppc64le", "riscv64")
    manual = getattr(args, "scanner_only", False) or getattr(args, "no_autostart", False)

    def choice(flag, previous):
        value = getattr(args, flag, None)
        if value is not None:
            return value
        if manual:
            return False
        return previous if saved else options.watch

    enhanced = choice("enhanced", all(current[key] == v for key, v in preferences.ENHANCED.items()))
    immune_heal = can_immune and choice("immune_heal", current["immune_heal"])
    return Protection(current, root, enhanced, can_inspect and choice("inspector", current["bash_inspector"]),
                      bool(root and choice("auto_quarantine", current["auto_quarantine"])),
                      bool(root and choice("pause_process", current["pause_process"])),
                      can_inspect, saved, immune_heal=immune_heal, can_immune=can_immune)


# The installer runs from an unpacked temporary directory. Use the installed
# marker to select the correct history and preferences, never a system profile.
APPLY = """import json, os, sys
os.umask(0o077)
sys.path.insert(0, sys.argv[1])
import preferences
preferences.apply_setup(**json.load(sys.stdin))
"""


def launch_bash_inspector(options):
    if not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        return
    try:
        subprocess.Popen([PYTHON, "-IB", APP/"bash_inspector.py", "--after-update"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         cwd="/", start_new_session=True)
    except OSError:
        options.warnings.append("Open HearthAV to start the Bash inspector.")


def apply_protection(guide, options, *, launch_inspector=True):
    """A failed optional integration must not roll back a successful engine update."""
    profile = options.protection
    enabled = False
    if profile is not None:
        guide.step("Saving your protection choices…", 98)
        approved = str(profile.root) if profile.pause or profile.quarantine else None
        try:
            subprocess.run([PYTHON, "-IBS", "-c", APPLY, str(APP)],
                           input=json.dumps(dict(expected=profile.expected, changes=profile.changes(),
                                                 root=approved)), text=True, cwd="/", timeout=90,
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            options.warnings.append("Couldn’t verify or save all protection settings. Check Protection and Activity.")
        else:
            enabled = profile.inspector
            if profile.quarantine or profile.pause:
                options.notes.append("Two independent scans are required before automatic action.")
            if enabled:
                options.notes.append("Bash inspector enabled.")
            if profile.immune_heal:
                options.notes.append("Active immune healing enabled.")
    try:
        import bash_gnome
        bridge = enabled and bash_gnome.gnome_wayland()
        note, attention = bash_gnome.refresh(preview=True, enable=bridge, add=bridge)
        if note:
            (options.warnings if attention else options.notes).append(note)
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        options.warnings.append("Couldn’t update the Bash inspector extension. Check GNOME Extensions and Protection.")
    if launch_inspector and enabled:
        launch_bash_inspector(options)
    return enabled


def unit_path():
    return Path.home()/".config/systemd/user"/UNIT


def desktop_path():
    return Path.home()/"Desktop/HearthAV.desktop"


def can_offer_icon():
    """Only advertise the existing fixed destination. Recheck before writing."""
    folder = desktop_path().parent
    try:
        check_folder(folder)
        return folder.is_dir()
    except (OSError, ValueError):
        return False


def option_snapshot(path, expected):
    check_folder(path.parent)
    info = path.lstat()
    if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1:
        data = guard.read_file(path, 16384)
        for item in expected:
            if data == item.encode():
                return identity(info), item
    raise ValueError(f"The file at {path} changed. Review it before continuing.")


def option_identity(path, expected):
    return option_snapshot(path, expected)[0]


def current_options(installed):
    unit = unit_path()
    icon = desktop_path()
    for path in (unit, icon):
        if not os.path.lexists(path):
            continue
        if not installed:
            raise ValueError(f"Setup found another file at {path}. Move it aside before continuing.")
        option_identity(path, WATCH_VERSIONS if path == unit else (shortcut(True), shortcut(False)))
    unified = core.owned(os.getuid())
    if not unified and any(os.path.lexists(p) for p in (core.BIN, core.CONFIG, *core.FILES)):
        raise ValueError("A separate HearthAV core is installed. Ask its administrator for help.")
    wall, gate = core.defense_modes(os.getuid()) if unified else ("off", "off")
    return Options(unified, unit.exists(), icon.exists(), wall, gate)


def supported(kind):
    machine = platform.machine()
    core_arch = getattr(core, "CORE_ARCH", "x86_64")
    return (kind != "steam" and PAYLOAD.is_file()
            and machine in ("x86_64", "aarch64") and machine == core_arch
            and core.desktop_account(os.getuid()) and Path("/sys/kernel/btf/vmlinux").exists()
            and Path("/sys/fs/cgroup/cgroup.controllers").exists())



def systemd_boot_ready():
    return setup_plan.systemd_boot_ready(LOADER_INFO_EFIVAR)


def offline_capable(kind):
    return (kind == "apt" and platform.machine() == "x86_64"
            and systemd_boot_ready())


def _verified_deb(path, expected_pkg, *, pin=(), guide=None):
    return setup_deb._verified_deb(
        path, expected_pkg, pin=pin, guide=guide,
        log_fn=_guide_log, executable_fn=executable,
        real_check_output=_REAL_SUBPROCESS_CHECK_OUTPUT,
    )


def _embedded_rescue_available():
    return setup_deb._embedded_rescue_available(rescue_pin=RESCUE_PIN)


def _extract_embedded_rescue(guide, dest):
    return setup_deb._extract_embedded_rescue(
        guide, dest, rescue_pin=RESCUE_PIN, log_fn=_guide_log, verify_fn=_verified_deb,
    )


def offline_sources(kind):
    return setup_deb.offline_sources(
        kind, offline_capable_fn=offline_capable, offline_payload=OFFLINE_PAYLOAD,
        offline_pin=OFFLINE_PIN, rescue_pin=RESCUE_PIN, offline_helper=OFFLINE_HELPER,
        rescue_image=RESCUE_IMAGE, rescue_kernel=RESCUE_KERNEL, root=ROOT,
        verify_fn=_verified_deb, embedded_fn=_embedded_rescue_available, digest_fn=_rescue_digest,
    )


def _build_local_offline_deb(guide, work):
    return setup_deb._build_local_offline_deb(
        guide, work, root=ROOT, python=PYTHON, run_fn=run, log_fn=_guide_log, verify_fn=_verified_deb,
    )


@contextmanager
def companion_transaction(guide, options):
    changes = setup_rollback.Companions()
    options._companion_changes = changes
    try:
        with rescue_iso.publication():
            yield
    except BaseException as exc:
        warnings = []
        changes.restore(_authorization(guide), warnings.append)
        if warnings:
            raise ValueError(f"{exc} " + " ".join(warnings)) from exc
        raise
    finally:
        del options._companion_changes


def install_rescue_only(offline, rescue):
    """Use the same validation, package rollback and ISO handling as full setup."""
    guide = Guide(terminal=True)
    guide.stream_output = True
    options = Options(offline=True, rescue=True)
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: _INTERRUPTED.set())
    with companion_transaction(guide, options):
        install_offline_companions(guide, None, options, {"offline_deb": Path(offline), "rescue_deb": Path(rescue)})
        _check_cancelled(guide)


def install_offline_companions(guide, work, options, info):
    """Install HearthAV Debian Live Offline Recovery (Rescue + host companion) in one apt transaction.

    Barebones-only offline recovery without Debian Live Rescue is disallowed, and
    Rescue installation failures raise explicitly rather than being silently skipped.
    """
    if not info or not (options.offline or options.rescue):
        return
    if not options.rescue:
        raise ValueError(
            "Barebones offline recovery without Debian Live Rescue is not supported. "
            "Install HearthAV Debian Live Rescue or disable offline recovery."
        )
    # Stage .deb files explicitly inside /tmp (mode 0755) regardless of $TMPDIR
    # so apt's unprivileged _apt user can always read them.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="hearthav-apt-debs-") as deb_dir_str:
        deb_dir = Path(deb_dir_str)
        deb_dir.chmod(0o755)
        debs = []
        staged_offline = None
        used_prebuilt_offline = False
        deb = info.get("offline_deb")
        if deb is None and info.get("can_build_offline"):
            guide.step("Building the Offline Boot Scanner companion package…", 88)
            deb = _build_local_offline_deb(guide, deb_dir)
        if deb is not None:
            staged_offline = deb_dir / "HearthAV-Offline-amd64.deb"
            if deb != staged_offline:
                shutil.copyfile(deb, staged_offline)
                staged_offline.chmod(0o644)
                if not _verified_deb(staged_offline, "hearthav-offline", guide=guide):
                    raise ValueError("Staged HearthAV Offline package failed verification.")
                used_prebuilt_offline = True
            debs.append(str(staged_offline))
        rescue_staged = None
        if info.get("rescue_embedded"):
            guide.step("Unpacking bundled HearthAV Rescue (Debian Live) image…", 89)
            try:
                rescue_staged = _extract_embedded_rescue(guide, deb_dir / "HearthAV-Rescue-amd64.deb")
            except (OSError, ValueError, zipfile.BadZipFile) as exc:
                _guide_log(guide, f"Rescue extraction failed: {exc}")
                raise ValueError(
                    f"Couldn’t unpack the bundled HearthAV Debian Live Rescue image ({exc}). "
                    "Re-run ./install-hearthav.sh --rebuild to regenerate it."
                ) from exc
        elif info.get("rescue_deb") is not None:
            rescue_dst = deb_dir / "HearthAV-Rescue-amd64.deb"
            shutil.copyfile(info["rescue_deb"], rescue_dst)
            rescue_dst.chmod(0o644)
            rescue_staged = _verified_deb(rescue_dst, "hearthav-rescue", guide=guide)
        if rescue_staged is None:
            raise ValueError(
                "HearthAV Debian Live Rescue image (HearthAV-Rescue-amd64.deb) is missing or failed verification. "
                "Barebones offline recovery is disabled; run ./install-hearthav.sh or ./install-hearthav.sh --install-rescue."
            )
        expected_sha = _rescue_digest(rescue_staged)
        if not expected_sha:
            raise ValueError("This Rescue package cannot create the USB ISO. "
                             "Run ./install-hearthav.sh --rebuild to update it.")
        debs.append(str(rescue_staged))
        guide.step("Installing HearthAV Debian Live Offline Recovery…", 91)
        install = [*_authorization(guide), *setup_apt.command(), "-y", "--no-remove", "--reinstall", "install"]
        changes = getattr(options, "_companion_changes", None)
        if changes is not None:
            changes.prepare(debs)
        try:
            run(install + debs,
                "Couldn’t install HearthAV Debian Live Offline Recovery.", guide=guide)
        except ValueError:
            # If a prebuilt offline.deb had a distro libclamav ABI mismatch, rebuild natively and retry once.
            _check_cancelled(guide)
            if used_prebuilt_offline and info.get("can_build_offline"):
                _guide_log(guide, "Prebuilt offline package did not match this distro's libclamav; rebuilding natively…")
                rebuilt = _build_local_offline_deb(guide, deb_dir)
                if rebuilt is None:
                    raise ValueError("Couldn’t rebuild a verified HearthAV-Offline-amd64.deb for this distro.")
                retry_debs = [str(rebuilt), str(rescue_staged)]
                if changes is not None:
                    changes.prepare(retry_debs)
                run(install + retry_debs,
                    "Couldn’t install HearthAV Debian Live Offline Recovery after native rebuild.", guide=guide)
            else:
                raise
        missing_artifacts = [str(p) for p in (RESCUE_KERNEL, RESCUE_IMAGE, OFFLINE_HELPER) if not p.is_file()]
        if missing_artifacts:
            raise ValueError("Missing installed Rescue files: " + ", ".join(missing_artifacts))
        if changes is not None:
            run([SYSTEMCTL, "cat", "hearthav-offline.service"],
                "Missing hearthav-offline.service after installing Rescue.", timeout=15, guide=guide)
    guide.step("Creating and verifying the bootable Rescue ISO…", 92)
    try:
        image = rescue_iso.export(expected_sha=expected_sha)
    except (OSError, ValueError) as exc:
        raise ValueError(f"The Rescue USB ISO could not be saved. {exc}") from exc
    _guide_log(guide, f"Verified {image} (SHA-256 {expected_sha})")
    options.notes.append(f"HearthAV Rescue installed. Verified USB image saved to {image}.")

def admin_core(guide, enable, wall="off", gate="off", start=True, *, transactional=False):
    if enable == "start":
        action = "start"
        guide.step("Starting the Unified protection core…", 95)
        _guide_log(guide, "Starting privileged unified core services (hearthd + hearth-gate)…")
    else:
        action = "install" if enable else "remove"
        if enable and not start:
            guide.step("Staging Unified protection core & package index…", 86)
        else:
            guide.step("Updating and starting the Unified core…" if enable else "Removing the Unified core…",
                       90 if enable else 60)
        _guide_log(guide, f"Running privileged unified core transaction: action={action} wall={wall} gate={gate} start={start}")
    auth = _authorization(guide)
    script = portable.source_path("setup_core.py").read_text()
    lease_env = os.environ.get("HEARTH_MAINTENANCE_LEASE", "").strip()
    minted_lease = None
    if not lease_env and action == "remove" and not guide.ui and os.path.lexists("/var/lib/hearthav-installer-seal/lease.key") and subprocess.run is _REAL_SUBPROCESS_RUN and os.environ.get("HEARTH_NONINTERACTIVE_SUDO") != "1":
        minted_lease = setup_plan.mint_maintenance_lease(auth, "uninstall", os.getuid(), python_bin=PYTHON)
    lease_path = minted_lease or lease_env
    lease_args = ["--lease", lease_path] if lease_path.startswith("/") and "\x00" not in lease_path else []
    if action == "start":
        args = auth + [PYTHON, "-IBS", "-c", script, "start", str(os.getuid())]
        source_path = Path("/dev/null")
    elif action == "install":
        extra = [] if start or transactional else ["--no-start"]
        args = auth + [PYTHON, "-IBS", "-c", script, "install", str(os.getuid()), wall, gate, *extra, *lease_args]
        source_path = PAYLOAD
    else:
        args = auth + [PYTHON, "-IBS", "-c", script, "remove", str(os.getuid()), wall, gate, *lease_args]
        source_path = Path("/dev/null")
    if transactional:
        return core.begin_transaction(args, source_path)
    try:
        with source_path.open("rb") as stream:
            if getattr(guide, "stream_output", False) is True and subprocess.run is _REAL_SUBPROCESS_RUN:
                result = subprocess.run(args, cwd="/", stdin=stream, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, errors="replace", timeout=600)
                if result.stdout:
                    _guide_log(guide, result.stdout)
            else:
                result = subprocess.run(args, cwd="/", stdin=stream, timeout=600)
    finally:
        if minted_lease:
            with suppress(OSError):
                os.unlink(minted_lease)
    if result.returncode == core.SPACE_EXIT:
        raise ValueError("The unified core couldn’t finish because the system disk ran out of space or reached "
                         "its quota. Check available space, then run setup again.")
    if result.returncode:
        if action in ("install", "start"):
            raise ValueError("Linux couldn’t start the unified core. Check administrator approval and system "
                             "updates, or select File scanner to continue without kernel monitoring.")
        raise ValueError("Linux couldn’t remove the unified core. Check administrator approval and try again.")
    _guide_log(guide, f"Unified core transaction ({action}) completed successfully.")


_REAL_ADMIN_CORE = admin_core


def _supports_two_phase_core(fn):
    """Return True when admin_core (or a test double) accepts the 5-arg two-phase signature."""
    if fn is _REAL_ADMIN_CORE:
        return True
    target = getattr(fn, "side_effect", None)
    probe = target if callable(target) else fn
    try:
        import inspect
        sig = inspect.signature(probe)
    except (TypeError, ValueError):
        return False
    params = list(sig.parameters.values())
    if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
        return True
    positional = [
        p for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional) >= 5


def _wait_core_runtime(guide, timeout=5.0):
    """Wait briefly for hearthd to create /run/hearthd/uid-<uid> before starting the monitor."""
    run([SYSTEMCTL, "is-active", "--quiet", "hearthd.service"],
        "The unified core didn’t start. Check hearthd.service.")
    base = Path("/run/hearthd")
    if not base.is_dir():
        return
    uid_dir = base / f"uid-{os.getuid()}"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if uid_dir.is_dir():
            _guide_log(guide, f"Unified core runtime endpoint ready: {uid_dir}")
            return
        time.sleep(0.1)


def manage_launcher(enable, *, folders=None):
    """Create or remove ~/.local/bin/hearthav pointing safely to APP/hearthav."""
    link = launcher_path()
    expected_target = str(APP / "hearthav")
    if enable:
        check_folder(link.parent)
        if os.path.lexists(link):
            if link.is_symlink() and os.readlink(link) == expected_target:
                return False
            return False  # Never clobber an unrelated launcher or system link.
        _install_dir(link.parent, folders)
        # symlink(2) is already atomic and refuses a concurrently created entry.
        link.symlink_to(expected_target)
        return True
    if not os.path.lexists(link):
        return False
    try:
        check_folder(link.parent)
        if link.is_symlink() and os.readlink(link) == expected_target:
            link.unlink()
            return True
    except (OSError, ValueError):
        pass
    return False

def watch_state():
    """Remember sign-in enablement and current activity independently."""
    try:
        reply = subprocess.check_output(
            [SYSTEMCTL, "--user", "--no-pager", "show", "--all", "-p",
             "Id,LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths", UNIT],
            timeout=5, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    fields = reply.splitlines()
    common = {b"Id=" + UNIT.encode(), b"LoadState=loaded",
              b"FragmentPath=" + os.fsencode(unit_path()), b"DropInPaths="}
    if len(fields) == 6 and common.issubset(fields):
        enabled = b"UnitFileState=enabled" in fields
        active = b"ActiveState=active" in fields
        if ((enabled or b"UnitFileState=disabled" in fields) and
                (active or b"ActiveState=inactive" in fields or b"ActiveState=failed" in fields)):
            return enabled, active
    return None


def running_watch():
    """Accept only a current scanner report matching the user service process."""
    from scanner import current_definitions
    status = Path.home()/".local/state/hearthav-desktop/status.json"
    try:
        data = json.loads(guard.read_file(status, 1024*1024, os.getuid(), 0o600))
    except (FileNotFoundError, ValueError, RecursionError):
        return None
    if (isinstance(data, dict) and data.get("phase") == "Monitoring" and data.get("engine")
            and all(type(data.get(key)) is int and data[key] > 0 for key in ("pid", "signatures", "database"))
            and current_definitions(data.get("db_time"))
            and guard.fresh(data, "updated", 30, time.time())):
        pid = subprocess.check_output([SYSTEMCTL, "--user", "show", "-p", "MainPID",
                                       "--value", UNIT], timeout=10)
        if int(pid) == data["pid"]:
            return data
    return None


def enable_watch(problem):
    run([SYSTEMCTL, "--user", "enable", "--now", UNIT], problem)
    _guide_log(None, f"Waiting for {UNIT} to load ClamAV signatures and reach Monitoring phase…")
    for sec in range(120):
        _check_cancelled(getattr(_ACTIVE_GUIDE, "current", None))
        data = running_watch()
        if data:
            _guide_log(None, f"Background monitor active (PID {data['pid']}, "
                             f"{data['signatures']:,} signatures, database {data['database']}).")
            return
        if sec and sec % 10 == 0:
            _guide_log(None, f"  Still waiting for {UNIT} ({sec}s elapsed)…")
        time.sleep(1)
    raise ValueError("Background checks didn’t start. Close any running copy of HearthAV and try again.")


def _resume_watch(state, problem):
    enabled, active = state
    if enabled and active:
        enable_watch(problem)
    elif enabled:
        run([SYSTEMCTL, "--user", "enable", UNIT], problem)
    elif active:
        run([SYSTEMCTL, "--user", "start", UNIT], problem)


def _stop_new_watch(created, *, activated=True):
    if option_identity(unit_path(), (WATCH,)) != created:
        raise ValueError("The new service file changed. Review it before continuing.")
    if activated:
        watch(False)
    else:
        # No enable or start was attempted. A broken service manager must not
        # prevent removing our file or restoring the previous service file.
        unit_path().unlink()
        run([SYSTEMCTL, "--user", "daemon-reload"], "Check the background service manager.")


def watch(enable, *, version=None, state=(True, True), folders=None):
    unit = unit_path()
    problem = "Couldn’t change background checks. Check Advanced and run setup again from your desktop."
    if version is not None and version not in WATCH_VERSIONS:
        raise ValueError("Unknown background service version.")
    if enable:
        _install_dir(unit.parent, folders)
        write_new_entry(unit, (WATCH if version is None else version).encode())
        created = identity(unit.lstat())
        activating = False
        try:
            _guide_log(None, f"Installed systemd user service: {unit}")
            run([SYSTEMCTL, "--user", "daemon-reload"], problem)
            activating = True
            _resume_watch(state, problem)
            if version is None:
                run([SYSTEMCTL, "--user", "is-active", "--quiet", UNIT], problem)
        except BaseException as exc:
            if version is None:
                with _rollback(exc) as undo:
                    undo("the new background service", _stop_new_watch, created, activated=activating)
            raise
        return created
    elif version is not None or os.path.lexists(unit):
        expected = WATCH_VERSIONS if version is None else (version,)
        original = option_identity(unit, expected)
        previous = watch_state() if version is not None else None
        if version is not None and previous is None:
            raise ValueError("Couldn’t verify the background service state. Check it before continuing.")
        if option_identity(unit, expected) != original:
            raise ValueError("The background service changed. Review it before continuing.")
        try:
            run([SYSTEMCTL, "--user", "disable", "--now", UNIT], problem)
            if option_identity(unit, expected) != original:
                raise ValueError("The background service changed. Review it before continuing.")
            unit.unlink()
        except BaseException as exc:
            # --now can fail after changing both states. Never recreate a file
            # that disappeared independently or start a service on partial evidence.
            if (previous is not None and watch_state() == (False, False) and os.path.lexists(unit)
                    and option_identity(unit, expected) == original):
                with _rollback(exc) as undo:
                    undo("previous background checks", _resume_watch, previous,
                         "Couldn’t restore background checks. Check Advanced and run setup again.")
                if previous == (True, True):
                    raise ValueError("The service change failed. The previous background checks restarted.") from exc
            raise
        try:
            run([SYSTEMCTL, "--user", "daemon-reload"], problem)
        except BaseException as exc:
            # Here setup itself removed the exact file. Restore its previous bytes.
            if version is not None and not os.path.lexists(unit):
                with _rollback(exc) as undo:
                    undo("previous background checks", watch, True, version=version, state=previous)
            raise
        return previous


def icon_is_steam():
    # Downloads and compilation may take minutes after the initial folder check.
    icon = desktop_path()
    check_folder(icon.parent)
    info = icon.lstat()
    if info.st_uid == os.getuid() and info.st_nlink == 1:
        data = guard.read_file(icon, 16*1024)
        for edition in (False, True):
            if data == shortcut(edition).encode():
                return edition
    raise ValueError(f"The desktop shortcut changed during setup. Check {icon} before continuing.")


def suspend_watch():
    """Remember the exact supported unit so the old installer can still manage it."""
    if not os.path.lexists(unit_path()):
        raise ValueError("The background service changed. Review it before continuing.")
    _, previous = option_snapshot(unit_path(), WATCH_VERSIONS)
    return previous, watch(False, version=previous)


def restore_watch(snapshot):
    version, state = snapshot
    watch(True, version=version, state=state)


def check_monitor_idle():
    import deception
    if deception.inventory_busy(Path.home()/".local/state/hearthav-desktop"):
        raise ValueError("Close the foreground HearthAV monitor before updating or removing the application.")


def change_icon(enable, steam_os):
    icon = desktop_path()
    if enable:
        check_folder(icon.parent)
        write_new_entry(icon, shortcut(steam_os).encode("utf-8"), executable=True)
    else:
        current = icon_is_steam()
        if steam_os is not None and current != steam_os:
            raise ValueError("The desktop shortcut changed. Check it before continuing.")
        icon.unlink()

def publish(guide, work, app, steam_os, before, after, *, offline_info=None,
            previous_watch=None, watch_suspended=False, run_post_steps=False, folders=None):
    """Commit desktop and optional unified core installation in strict rollback order.

    Sequence:
    1. Check cancellation, harden umask, snapshot existing app/shortcut state and suspend any active monitor.
    2. Swap staged user files, desktop/menu shortcuts, CLI launcher and decoys under the installer lock.
    3. Verify runtime readiness, start the requested watcher and commit the privileged core transaction.
    4. Apply user protection choices and post-commit optional steps; failures before commit roll back owned
       resources via setup_rollback without removing a replaced or nonempty Downloads directory, while
       post-commit optional failures warn without rewinding committed history or tearing down the install.
    """
    old = work/"previous"
    entry = work/"shortcut"
    published = icon_added = launcher_added = installed_watch = None
    app_published = icon_removed = False
    core_tx = None
    state = Path.home() / ".local/state/hearthav-desktop"
    created = set()

    def restore_app():
        if app_published and os.path.lexists(APP):
            if identity(APP.lstat())[:2] != app_id:
                raise ValueError(f"The app folder was replaced. Review {APP}.")
            # Keep concurrent edits outside the staging tree's automatic cleanup.
            APP.rename(app if _app_contents(APP) == staged else work/"changed")
        if old.exists():
            old.rename(APP)

    def restore_menu():
        if option_identity(SHORTCUT, (shortcut(steam_os),)) != published:
            raise ValueError("The application shortcut changed. Review it before continuing.")
        if previous is None:
            SHORTCUT.unlink()
        else:
            write_new_entry(entry, previous)
            entry.chmod(previous_mode)
            entry.replace(SHORTCUT)

    def undo_launcher():
        if identity(launcher_path().lstat()) != launcher_added or not manage_launcher(False):
            raise ValueError("The command-line launcher changed. Review it before continuing.")

    def undo_icon():
        if identity(desktop_path().lstat()) != icon_added:
            raise ValueError("The desktop shortcut changed. Review it before continuing.")
        change_icon(False, steam_os)

    try:
        _check_cancelled(guide)
        _harden_umask()
        entry.write_bytes(shortcut(steam_os).encode("utf-8"))
        installed = installed_files()
        previous = guard.read_file(SHORTCUT, 16384) if SHORTCUT in installed else None
        if previous is not None:
            previous_mode = SHORTCUT.lstat().st_mode & 0o777
        old_steam = before.desktop and icon_is_steam()
        if before.watch and not watch_suspended:
            previous_watch = suspend_watch()
        check_monitor_idle()
        if before.watch and not watch_suspended and installed_files() != installed:
            raise ValueError("The app changed during setup. Review the app folder before retrying.")
        # Phase 1: Stage & swap user files, shortcuts, CLI launcher, and decoys while monitors are stopped.
        _clean_pycache(app)
        app_id = identity(app.lstat())[:2]
        staged = _app_contents(app)
        if installed:
            APP.rename(old)
        app.rename(APP)
        app_published = True
        _guide_log(guide, f"Installed desktop application to {APP}")
        if previous is None:
            write_new_entry(SHORTCUT, shortcut(steam_os).encode())
        else:
            if identity(SHORTCUT.lstat()) != installed[SHORTCUT]:
                raise ValueError("The application shortcut changed. Review it before continuing.")
            entry.replace(SHORTCUT)
        published = identity(SHORTCUT.lstat())
        _guide_log(guide, f"Installed application menu shortcut to {SHORTCUT}")
        if not steam_os:
            try:
                if manage_launcher(True, folders=folders):
                    launcher_added = identity(launcher_path().lstat())
                    _guide_log(guide, f"Installed CLI launcher symlink: {launcher_path()}")
            except (OSError, ValueError) as exc:
                _guide_log(guide, f"Note: could not create ~/.local/bin/hearthav launcher: {exc}")
            try:
                import deception
                deception.provision(Path.home(), state, created=created)
                _guide_log(guide, "Provisioned local intrusion trap files.")
            except deception.MonitorActive:
                raise
            except (OSError, ValueError) as exc:
                _guide_log(guide, f"Warning: could not provision local intrusion traps: {exc}")
                after.warnings.append(f"Couldn’t finish provisioning local intrusion traps ({exc}).")
        if before.desktop and (not after.desktop or old_steam != steam_os):
            change_icon(False, old_steam)
            icon_removed = True
        if after.desktop and (not before.desktop or old_steam != steam_os):
            change_icon(True, steam_os)
            icon_added = identity(desktop_path().lstat())
            _guide_log(guide, f"Added desktop shortcut: {desktop_path()}")

        # Keep the privileged transaction open through companion and monitor checks.
        _check_cancelled(guide)
        two_phase_core = _supports_two_phase_core(admin_core)
        if admin_core is _REAL_ADMIN_CORE and (after.unified or before.unified):
            core_tx = admin_core(guide, after.unified, after.wall, after.gate, False, transactional=True)
        elif after.unified:
            if two_phase_core:
                admin_core(guide, True, after.wall, after.gate, False)
            else:
                admin_core(guide, True, after.wall, after.gate)
        elif before.unified:
            admin_core(guide, False)

        if run_post_steps and not steam_os and offline_info and (after.offline or after.rescue):
            _check_cancelled(guide)
            install_offline_companions(guide, work, after, offline_info)

        _check_cancelled(guide)
        if after.unified and two_phase_core:
            if core_tx is not None:
                guide.step("Starting the Unified protection core…", 94)
                core_tx.start()
            else:
                admin_core(guide, "start")
            _wait_core_runtime(guide)
        if after.watch:
            _check_cancelled(guide)
            guide.step("Starting background checks for your account…", 96)
            installed_watch = watch(True, folders=folders)
        _check_cancelled(guide)
        if core_tx is not None:
            core_tx.commit()
    except BaseException as exc:
        with _rollback(exc) as undo:
            if installed_watch is not None:
                undo("the new background service", _stop_new_watch, installed_watch)
            if core_tx is not None:
                undo("the unified core", core_tx.rollback)
            undo("the app", restore_app)
            if created:
                undo("intrusion traps", deception.cleanup, state, only=created)
            if launcher_added is not None:
                undo("the launcher", undo_launcher)
            if icon_added is not None:
                undo("the new desktop shortcut", undo_icon)
            if icon_removed:
                undo("the previous desktop shortcut", change_icon, True, old_steam)
            if published is not None:
                undo("the application menu", restore_menu)
            if previous_watch is not None:
                # A failed restore may leave an unrelated app at the old ExecStart path.
                if not old.exists():
                    undo("previous background checks", restore_watch, previous_watch)
        raise

    # The locked .desktop-install marker keeps automatic response disabled.
    # Only write audited preferences, autostart and GNOME settings after all
    # mandatory checks pass. Never rewind a user's activity history on failure.
    if run_post_steps and not steam_os:
        try:
            if apply_protection(guide, after, launch_inspector=False) is True:
                launch_bash_inspector(after)
        except (Exception, KeyboardInterrupt) as exc:
            after.warnings.append(f"Check Protection and the Bash inspector. {exc}")


@contextmanager
def _staging_area(options):
    """Never delete the only copy of an earlier install or concurrent edits."""
    work = Path(tempfile.mkdtemp(dir=APP.parent, prefix=".hearthav-"))
    try:
        yield work
    except BaseException as exc:
        if any(os.path.lexists(work/name) for name in ("previous", "changed")):
            raise ValueError(f"{exc} Files were preserved for recovery in {work}.") from exc
        with _rollback(exc) as undo:
            undo(f"the staging folder {work}", shutil.rmtree, work)
        raise
    else:
        try:
            shutil.rmtree(work)
        except OSError:
            options.warnings.append(f"Setup finished. Check the temporary folder {work}.")


def install(guide, kind, commands, before, after, offline_info=None):
    _harden_umask()
    folders = []
    previous_watch = None
    handed_to_publish = False
    try:
        _check_cancelled(guide)
        _install_dir(APP.parent, folders)
        _install_dir(SHORTCUT.parent, folders)
        # Pause monitoring before the build and scanner self-test to free memory.
        if before.watch:
            guide.step("Pausing existing background checks before updating…", 10)
            previous_watch = suspend_watch()
        native = native_transaction(guide, commands) if kind != "steam" else nullcontext()
        with _staging_area(after) as work, native:
            _check_cancelled(guide)
            app = work/"new"
            portable.stage(app)
            (app/MARKER).write_text(STAMP)
            if kind == "steam":
                image = prepare_steam(guide, work, app)
                build = steam.run(image, steam.APP+"/build.sh", app=app)
                test = steam.run(image, "/usr/bin/python3", "-IB", "-c", CHECK, steam.APP,
                                 app=app, database=steam.DATABASE)
            else:
                prepare_native(guide, commands)
                build = [app/"build.sh"]
                test = [PYTHON, "-IB", "-c", CHECK, app]
            guide.step("Rebuilding the scanner and Bash analysis tools for this computer…", 68)
            if kind != "steam" and getattr(guide, "stream_output", False) is True and subprocess.run is _REAL_SUBPROCESS_RUN:
                run(build, "Couldn’t build the scanner. Update Linux and ClamAV (1.4 or newer), then try again.",
                    env=dict(os.environ, HEARTH_VERBOSE="1"))
            else:
                run(build, "Couldn’t build the scanner. Update Linux and ClamAV (1.4 or newer), then try again.")
            guide.step("Checking that the scanner can recognize a harmless test file…", 78)
            _guide_log(guide, "Verifying SVG icon loader and running ClamAV + HearthProbe EICAR self-test…")
            run(test, "The scanner test failed. Check system updates and available memory. "
                      "Keep Linux security settings enabled.")
            _guide_log(guide, "Scanner self-test passed.")

            # Hold the marker lock through two-phase commit -> activate so any other
            # monitor instance sees alert-only mode until final choices are committed.
            companions = companion_transaction(guide, after) if kind != "steam" else nullcontext()
            with companions, (app / MARKER).open("rb") as marker:
                fcntl.flock(marker, fcntl.LOCK_EX)
                handed_to_publish = True
                publish(guide, work, app, kind == "steam", before, after,
                        offline_info=offline_info, previous_watch=previous_watch,
                        watch_suspended=bool(before.watch), run_post_steps=True, folders=folders)
    except BaseException as exc:
        with _rollback(exc) as undo:
            if not handed_to_publish and previous_watch is not None:
                undo("previous background checks", restore_watch, previous_watch)
            for path, original in reversed(folders):
                undo(str(path), _remove_empty_dir, path, original)
        raise
    with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        guide.step("Setup complete.", 100)


_CLEANUP_ESP_PY = r"""
import os, pathlib, re, stat, subprocess, sys

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/"}
if pathlib.Path("/usr/lib/hearthav-offline/host.py").is_file() and pathlib.Path("/var/lib/hearthav-offline/pending.json").is_file():
    try:
        sys.path.insert(0, "/usr/lib/hearthav-offline")
        import host
        host.cleanup(host.pending())
    except Exception:
        pass

def esp_fstype(target):
    try:
        fstype = ""
        for line in pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            before, sep, after = line.partition(" - ")
            if not sep:
                continue
            fields = before.split()
            if len(fields) >= 5:
                mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
                if mp == str(target):
                    af = after.split()
                    if af:
                        fstype = af[0]
        return fstype
    except OSError:
        return ""

candidates = []
try:
    out = subprocess.check_output(["/usr/bin/bootctl", "--print-esp-path"], env=ENV, timeout=5, stderr=subprocess.DEVNULL, text=True).strip()
    if out and out.startswith("/") and ".." not in pathlib.Path(out).parts:
        candidates.append(pathlib.Path(out))
except Exception:
    pass
for fb in (pathlib.Path("/boot/efi"), pathlib.Path("/efi"), pathlib.Path("/boot")):
    if fb not in candidates:
        candidates.append(fb)

def safe_unlink_root_file(p, *, check_conf=False):
    try:
        st = p.lstat()
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1:
        return
    if check_conf:
        try:
            body = p.read_bytes()[:4096]
        except OSError:
            return
        if b"/EFI/hearthav-" not in body and b"HearthAV" not in body:
            return
    try:
        p.unlink()
    except OSError:
        pass

for esp in candidates:
    try:
        if not os.path.ismount(esp):
            continue
        st = esp.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022):
            continue
        if esp_fstype(esp) not in ("vfat", "msdos"):
            continue
    except OSError:
        continue
    safe_unlink_root_file(esp / "loader/entries/hearthav-offline.conf", check_conf=True)
    safe_unlink_root_file(esp / "EFI/hearthav-offline.img")
    safe_unlink_root_file(esp / "EFI/hearthav-rescue.efi")
    efi_dir = esp / "EFI"
    try:
        for item in efi_dir.iterdir():
            if re.fullmatch(r"hearthav-[0-9a-f]{32}\.cms", item.name):
                safe_unlink_root_file(item)
    except OSError:
        pass

efivars = pathlib.Path("/sys/firmware/efi/efivars")
try:
    for var in efivars.glob("LoaderEntryOneShot-*"):
        try:
            val = var.read_bytes()[4:].decode("utf-16-le", errors="ignore").rstrip("\0").lower()
        except OSError:
            continue
        if val == "hearthav-offline.conf":
            subprocess.run(["/usr/bin/bootctl", "set-oneshot", ""], env=ENV, timeout=10, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            break
except OSError:
    pass
"""

def _remove_offline_companions(guide):
    """Clean staged ESP Rescue files and remove hearthav-rescue / hearthav-offline companions if installed."""
    has_files = OFFLINE_HELPER.is_file() or RESCUE_IMAGE.is_file() or RESCUE_KERNEL.is_file()
    pkgs = []
    if executable("/usr/bin/dpkg-query"):
        for pkg in ("hearthav-rescue", "hearthav-offline"):
            try:
                res = subprocess.run(
                    ["/usr/bin/dpkg-query", "-W", "-f=${Status}\n", pkg],
                    env={"PATH": PATH, "LC_ALL": "C"}, cwd="/", timeout=10,
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                )
                if res.returncode == 0 and "installed" in res.stdout:
                    pkgs.append(pkg)
            except (OSError, subprocess.SubprocessError):
                pass
    if not has_files and not pkgs:
        return
    auth = ["/usr/bin/pkexec"] if guide.ui else ["/usr/bin/sudo", "--"]
    cleanup_cmd = (
        f"{PYTHON} -IBS -c {subprocess.list2cmdline([_CLEANUP_ESP_PY])}; "
        "systemctl disable --now hearthav-offline.service 2>/dev/null || true; "
    )
    if pkgs and executable("/usr/bin/apt-get"):
        cleanup_cmd += "DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get purge -y " + " ".join(pkgs) + " || true; "
    cleanup_cmd += "systemctl daemon-reload 2>/dev/null || true"
    with suppress(OSError, ValueError, subprocess.SubprocessError):
        run(auth + ["/bin/sh", "-c", cleanup_cmd],
            "Couldn’t remove Offline Boot Scanner or Rescue companion packages.", guide=guide)


def remove(guide, before):
    files = installed_files()
    if not files:
        raise ValueError("There’s no HearthAV desktop installation to remove for this account.")
    edition = icon_is_steam() if before.desktop else None

    def recheck():
        if installed_files() != files or (before.desktop and icon_is_steam() != edition):
            raise ValueError("The app or a shortcut changed during removal. Check the files and services before retrying.")

    note = ("Close HearthAV first. This removes the app, shortcuts and background checks for your account. "
            "Your settings, history, quarantine and downloaded software stay on this computer.")
    if before.unified:
        note += " Linux will ask to remove the unified service and any HearthAV firewall rules."
    if not guide.message(note, action="Remove HearthAV"):
        return
    recheck()
    import bash_inspector
    guide.step("Removing HearthAV…", 25)
    startup = Path.home()/".config/autostart/hearthav-bash-inspector.desktop"
    had_startup = os.path.lexists(startup)
    bash_inspector.preview_startup(APP, False)
    previous_watch = None
    try:
        if before.watch:
            previous_watch = suspend_watch()
        check_monitor_idle()
        if before.unified:
            admin_core(guide, False)
        recheck()
    except BaseException as exc:
        with _rollback(exc) as undo:
            if previous_watch is not None:
                undo("previous background checks", restore_watch, previous_watch)
            if had_startup:
                undo("Bash inspector startup", bash_inspector.preview_startup, APP, True)
        raise
    if before.desktop:
        change_icon(False, edition)
    manage_launcher(False)
    _cleanup_user_bpf_autostart()
    if subprocess.run is _REAL_SUBPROCESS_RUN:
        _remove_offline_companions(guide)

    def unlink_checked(path):
        if identity(path.lstat()) != files[path]:
            raise ValueError("An installed file changed during removal. Check the app folder.")
        path.unlink()

    # Never recursively delete additions made during the operation. rmdir
    # will leave a newly populated directory in place and report the error.
    marker = APP / MARKER
    _clean_pycache(APP)
    for path in files:
        if path not in (APP, APP/"system", marker):
            unlink_checked(path)
    if APP/"system" in files:
        (APP/"system").rmdir()
    # A retry needs the original marker even when only part of the app remains.
    unlink_checked(marker)
    try:
        APP.rmdir()
    except BaseException:
        with suppress(OSError, ValueError):
            check_folder(APP)
            if identity(APP.lstat())[:2] == files[APP][:2] and not any(APP.iterdir()):
                write_new_entry(marker, STAMP.encode())
        raise
    try:
        import bash_gnome
        bash_gnome.remove(preview=True)
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    try:
        import deception
        deception.cleanup(Path.home() / ".local/state/hearthav-desktop")
    except (OSError, ValueError):
        pass
    guide.message("HearthAV was removed. Your history and quarantined files are still on this computer.")


def background_warning():
    return setup_plan.background_warning(running_watch)


def completion(options, *, activation_only=False):
    return setup_plan.completion(options, activation_only=activation_only, background_warning_fn=background_warning)


def gate_dir_eligible(home=None, *, allow_missing_downloads=False):
    """Match gate/scope.rs and guard.check_folder: real dirs owned by user, no shared write."""
    return gate_eligibility.gate_dir_eligible(
        home,
        allow_missing_downloads=allow_missing_downloads,
        personal_group_fn=guard.personal_group,
    )

def finish_post_reboot_activation(guide, args, installed, before):
    """Focused one-step core update after rebooting with BPF LSM active."""
    if not installed or not before.unified:
        raise ValueError("HearthAV unified protection isn’t installed for this account. "
                         "Run ./install-hearthav.sh to install it.")
    kind, _ = preflight()
    if not supported(kind):
        raise ValueError("This computer or installer can’t run the unified core.")
    wall = getattr(args, "wall", None) or before.wall
    gate_arg = getattr(args, "gate", None)
    gate = before.gate if gate_arg is None else gate_arg
    allowed, wall_note = wall_options()
    if wall != "off" and wall not in allowed:
        raise ValueError(wall_note or "This kernel cannot enable the requested HearthWall mode.")
    if gate != "off" and not gate_dir_eligible():
        raise ValueError("HearthGate needs an existing ~/Downloads directory. Your home and Downloads "
                         "must be owned by you, without links or shared write permissions.")
    if _core_already_activated(before, wall, gate):
        _guide_log(guide, "BPF LSM and selected HearthAV defenses are already active.")
        return 0
    wall_labels = {
        "off": "Off",
        "shadow": "Observe only",
        "autonomous": "Automatic limits",
    }
    gate_labels = {
        "off": "Off",
        "shadow": "Observe only (~/Downloads)",
        "enforce": "Check and block (~/Downloads)",
    }
    wall_label = wall_labels.get(wall, wall)
    gate_label = gate_labels.get(gate, gate)
    auto_accept = bool(getattr(args, "yes", False) and getattr(args, "terminal", False))
    if getattr(guide, "wizard", False) is True and callable(getattr(guide, "confirm_activation", None)):
        if not guide.confirm_activation(wall_label, gate_label, note=wall_note):
            return 130
    else:
        prompt = (
            "Finish enabling BPF LSM & HearthWall\n\n"
            "Your computer restarted with BPF LSM active. Enable full kernel protection now — "
            "your installed HearthAV app, threat database, and preferences stay unchanged.\n\n"
            f"Kernel mode · Full BPF LSM\n"
            f"HearthWall · {wall_label}\n"
            f"HearthGate · {gate_label}\n\n"
            + (f"{wall_note}\n\n" if wall_note else "")
            + approval_route(preview=False, graphical=bool(guide.ui))
        )
        if auto_accept:
            print_status(prompt)
        elif not guide.message(prompt, action="Enable protection"):
            return 130
    options = Options(True, before.watch, before.desktop, wall, gate)
    previous_watch = None
    if before.watch:
        guide.step("Pausing background monitor during core activation…", 20)
        previous_watch = suspend_watch()
    try:
        _check_cancelled(guide)
        guide.step("Switching HearthAV unified core to BPF LSM…", 50)
        admin_core(guide, True, options.wall, options.gate)
        guide.step("Verifying kernel LSM and HearthWall status…", 85)
        _wait_core_runtime(guide)
    except BaseException as exc:
        if previous_watch is not None:
            with _rollback(exc) as undo:
                undo("previous background checks", restore_watch, previous_watch)
        raise
    if previous_watch is not None:
        guide.step("Resuming background checks…", 95)
        restore_watch(previous_watch)
    try:
        return _report_completion(guide, options, True, False, activation_only=True)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        with suppress(OSError):
            print_status(f"BPF LSM protection was enabled. Couldn’t display the final status ({exc}).", error=True)
        return 0


def main(guide, args):
    _harden_umask()
    finish_activation = bool(getattr(args, "finish_activation", False))
    cancelled = 130 if (os.environ.get("HEARTH_SOURCE_INSTALL") == "1" or finish_activation) else None
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Open setup as your regular desktop user, without sudo.")
    installed = existing()
    before = current_options(installed)
    if finish_activation:
        return finish_post_reboot_activation(guide, args, installed, before)
    if installed and not before.watch and not args.check:
        check_monitor_idle()
    if (installed and guide.ui and not args.check and not args.remove
            and os.environ.get("HEARTH_SOURCE_INSTALL") != "1"):
        chosen = guide.maintenance()
        if not chosen:
            return cancelled
        args.remove = chosen == "remove"
    if args.remove:
        return remove(guide, before)
    kind, name = preflight()
    _guide_log(guide, f"Detected system: {name} (package manager={kind}, arch={platform.machine()})")
    if kind == "steam" and (before.watch or before.unified):
        raise ValueError("This account still has native HearthAV services. Remove those on the original "
                         "Linux installation before setting up the SteamOS scanner.")
    available = supported(kind)
    options = (Options(before.unified, before.watch, before.desktop, before.wall, before.gate)
               if installed else Options(available, kind != "steam"))
    if getattr(args, "scanner_only", False):
        options.unified = options.watch = False
    if getattr(args, "no_unified", False):
        options.unified = False
    if getattr(args, "unified", False):
        options.unified = options.watch = True
    if not options.unified:
        options.wall = options.gate = "off"
    for key in ("wall", "gate"):
        mode = getattr(args, key, None)
        if mode is not None:
            if mode != "off" and not options.unified:
                raise ValueError("HearthWall and HearthGate need the unified core. Choose --unified.")
            setattr(options, key, mode)
    if getattr(args, "autostart", False):
        options.watch = kind != "steam"
    if getattr(args, "no_autostart", False):
        options.watch = False
    if options.unified and not available:
        raise ValueError("This computer or installer can’t run the unified core. Use a complete x86-64 "
                         "or aarch64 installer on a supported system, or choose --scanner-only.")
    steam_os = kind == "steam"
    can_pin = can_offer_icon()
    desktop_flag = getattr(args, "desktop_shortcut", None)
    if desktop_flag is not None:
        options.desktop = bool(desktop_flag and can_pin)
    graphical = getattr(guide, "wizard", False) is True
    notes = portable.runtime_advice(portable.runtime_snapshot())
    if kind in ("dnf-el9", "dnf-el10"):
        notes.append("Check that ClamAV development files and FreshClam are available, "
                     "for example through EPEL. HearthAV doesn’t add software sources.")
    config = os.environ.get("XDG_CONFIG_HOME")
    if config and Path(config) != Path.home() / ".config":
        # Explain the fixed lookup without probing the other directory or assuming its contents differ.
        note = ("HearthAV reads folder locations from ~/.config/user-dirs.dirs even with a custom "
                "XDG_CONFIG_HOME. Use Scan a folder for other locations.")
        if not steam_os:
            note += " The optional sign-in service file stays under ~/.config/systemd/user."
        notes.append(note)
    if not steam_os:
        try:
            options.protection = protection_plan(options, args)
            if not options.protection.root:
                notes.append("Automatic actions need an eligible Downloads folder. Check Protection after setup.")
        except (ValueError, OSError, RecursionError):
            note = "Setup couldn’t read the saved protection choices. Check them in Protection after updating."
            options.warnings.append(note)
            notes.append(note)
    advice = "\n".join(notes) or None
    wall_support = wall_options() if available else None
    off_flag = getattr(args, "offline", None)
    resc_flag = getattr(args, "rescue", None)
    off_info = None if off_flag is False or resc_flag is False else offline_sources(kind)
    if not steam_os:
        if off_flag is True and resc_flag is False:
            raise ValueError("Barebones offline recovery without Debian Live Rescue is not supported. "
                             "Enable --rescue or pass --no-offline.")
        if off_flag is False or resc_flag is False:
            options.offline = options.rescue = False
        elif off_info:
            has_rescue = bool(off_info["rescue_deb"] or off_info.get("rescue_embedded"))
            if off_flag is True or resc_flag is True:
                if not has_rescue:
                    raise ValueError(
                        "Debian Live Rescue image (HearthAV-Rescue-amd64.deb) is required for offline recovery. "
                        "Run ./install-hearthav.sh or ./install-hearthav.sh --install-rescue."
                    )
                options.offline = options.rescue = True
            else:
                # Always install or refresh Debian Live Rescue whenever bundled/adjacent.
                options.offline = options.rescue = has_rescue
        elif off_flag is True or resc_flag is True:
            if not offline_capable(kind):
                raise ValueError("Debian Live Offline Recovery requires x86_64 APT Linux booted with UEFI systemd-boot.")
            raise ValueError(
                "Debian Live Rescue image (HearthAV-Rescue-amd64.deb) was not found. "
                "Run ./install-hearthav.sh or ./install-hearthav.sh --install-rescue."
            )
    if graphical:
        if not guide.configure(name, steam_os, available, options, can_pin, installed, before.unified,
                               advice=advice, wall_support=wall_support, offline_info=off_info):
            return cancelled
    elif guide.ui and available:
        selected = guide.edition(options)
        if selected is None:
            return cancelled
        if options.protection and selected.watch != options.watch:
            if not selected.watch:
                options.protection.enhanced = options.protection.inspector = False
                options.protection.pause = options.protection.quarantine = False
                options.protection.immune_heal = False
            elif not options.protection.saved:
                options.protection = protection_plan(selected, args)
        options.unified, options.watch = selected.unified, selected.watch
        options.wall, options.gate = selected.wall, selected.gate
    if options.unified and options.wall != "off" and wall_support:
        allowed, note = wall_support
        if options.wall not in allowed:
            raise ValueError(note)
        if note and not graphical:
            advice = "\n".join(filter(None, (advice, note)))
    if options.gate != "off":
        if not gate_dir_eligible():
            raise ValueError("HearthGate needs an existing ~/Downloads directory. Your home and Downloads "
                             "must be owned by you, without links or shared write permissions.")
    plans = []
    if steam_os:
        details = ("Setup leaves the SteamOS system image unchanged. Podman downloads an offline scanner. "
                   "It can read and change files in your home folder for scans, quarantine and restores. "
                   "System monitoring is unavailable. A separate updater can go online to check the threat list "
                   "when you open HearthAV. Run setup again to refresh the scanner engine.")
    else:
        packages, plans = native_plan(kind, options.unified)
        _guide_log(guide, "Missing base packages: " + (", ".join(packages) if packages else "none"))
        details = ("Unified core and file scanner." if options.unified else "File scanner only.")
        details += (" Setup will request background checks at sign-in." if options.watch else
                    " Setup will turn off sign-in checks." if before.watch else " Sign-in checks will stay off.")
        sources = "the distribution archives only" if kind == "apt" else "your configured Linux software sources"
        details += (f" Setup will update ClamAV and FreshClam from {sources}, "
                    "rebuild the scanner and check automatic threat updates.")
        details += " Setup refreshes existing HearthAV GNOME extensions for this account."
        if options.protection and (selection := options.protection.describe()):
            details += "\n" + selection
        if options.unified and (options.wall != "off" or before.wall != "off"):
            details += "\nHearthWall · "+{"off": "Off.", "shadow": "Observe network activity.",
                "autonomous": "Limit high-risk connections after a blocking firewall profile is confirmed."}[options.wall]
        if options.unified and (options.gate != "off" or before.gate != "off"):
            details += "\nHearthGate · "+{"off": "Off.", "shadow": "Review direct launches from ~/Downloads.",
                "enforce": "Check direct launches from ~/Downloads and block high-confidence findings."}[options.gate]
        if before.unified and not options.unified:
            details += " Setup will remove the unified core and any HearthAV firewall rules."
        if plans or before.unified or options.unified or options.offline or options.rescue:
            details += "\n" + approval_route(preview=args.check, graphical=bool(guide.ui))
        if options.offline or options.rescue:
            details += "\nHearthAV Rescue installs automatically and saves a bootable ISO in ~/HearthAV-Rescue/."
        if packages:
            details += "\nSoftware to install, plus any required extras\n" + ", ".join(packages) + "."
    text = (f"HearthAV {guard.RELEASE} for {name}\n\n"
            "Setup adds HearthAV to your applications menu for this account.\n\n" + details)
    if advice:
        text += "\n\n" + advice
    if args.check:
        text += ("\nThe optional setup shortcut uses ~/Desktop/HearthAV.desktop." if can_pin else
                 "\nThe optional shortcut needs an existing ~/Desktop folder you control.")
        print_status(text + "\n\nPreview only. No changes made. Package availability and the scanner still need testing.")
        return
    if installed:
        text += "\n\nClose HearthAV first. Setup keeps your history and quarantine."
    if options.desktop:
        check_folder(desktop_path().parent)
    if options.watch:
        check_folder(unit_path().parent)
    auto_accept = bool(getattr(args, "yes", False) and getattr(args, "terminal", False))
    if auto_accept and not graphical:
        print_status(text)
    elif not graphical and not guide.message(text, action="Update HearthAV" if installed else "Install HearthAV"):
        return cancelled
    if off_info and (options.offline or options.rescue):
        install(guide, kind, plans, before, options, offline_info=off_info)
    else:
        install(guide, kind, plans, before, options)
    _source_result(options)
    try:
        return _report_completion(guide, options, installed, steam_os)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        with suppress(OSError):
            print_status(f"HearthAV was installed. Couldn’t display the final status ({exc}).", error=True)


def _report_completion(guide, options, installed, steam_os, *, activation_only=False):
    success, attention = completion(options, activation_only=activation_only)
    fresh = not installed and not attention
    if fresh and not guide.ui and _defer_install_chime():
        fresh = False
    if guide.message(success, action="Open HearthAV" if guide.ui else None, attention=attention,
                     fresh_install=fresh) and guide.ui:
        launch = ([PYTHON, "-IB", APP/"steam.py"] if steam_os else
                  [PYTHON, "-IB", APP/"hearthav", "gui"] if PYTHON != "/usr/bin/python3" else [APP/"hearthav", "gui"])
        try:
            subprocess.Popen(launch, cwd="/", start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            detail = f" (Linux error {exc.errno})" if exc.errno else ""
            # A source installer must not undo a committed update solely because
            # the optional desktop launch failed. Keep standalone exit semantics.
            standalone = os.environ.get("HEARTH_SOURCE_INSTALL") != "1" and not activation_only
            guide.message(f"HearthAV was installed, but the app couldn’t open{detail}. "
                          "Try opening HearthAV from your applications menu.", error=standalone, attention=True)
            if standalone:
                return 1


def execute(guide, args):
    previous = getattr(_ACTIVE_GUIDE, "current", None)
    _ACTIVE_GUIDE.current = guide
    try:
        return main(guide, args) or 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt, EOFError) as exc:
        message = "Setup stopped. " + str(exc)
        if args.check:
            message += "\nPreview only. No changes made."
        elif not args.remove:
            message += "\nLinux may keep packages or updates already installed."
        guide.message(message, error=True)
        if _cancelled(guide) or isinstance(exc, KeyboardInterrupt):
            return 130
        return 1
    except Exception as exc:
        _guide_log(guide, f"Unexpected setup error ({type(exc).__name__}): {exc}")
        message = f"Setup stopped unexpectedly ({type(exc).__name__}): {exc}"
        if args.check:
            message += "\nPreview only. No changes made."
        elif not args.remove:
            message += "\nLinux may keep packages or updates already installed."
        guide.message(message, error=True)
        return 1
    finally:
        _ACTIVE_GUIDE.current = previous


if __name__ == "__main__":
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    os.umask(0o077)
    os.environ["PATH"] = PATH
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"HearthAV {guard.RELEASE}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="preview the plan without making changes")
    mode.add_argument("--remove", action="store_true", help="remove this account’s desktop installation")
    mode.add_argument("--finish-activation", action="store_true",
                      help="finish enabling BPF LSM and HearthWall after rebooting")
    edition = parser.add_mutually_exclusive_group()
    edition.add_argument("--scanner-only", action="store_true", help="choose manual file scans")
    edition.add_argument("--no-unified", action="store_true", help="keep the file scanner without the unified core")
    edition.add_argument("--unified", action="store_true", help="choose the unified core and background checks")
    parser.add_argument("--wall", choices=core.WALL_MODES, help="HearthWall network checks for the unified core")
    parser.add_argument("--gate", choices=core.GATE_MODES, help="HearthGate direct launch checks in ~/Downloads")
    autostart = parser.add_mutually_exclusive_group()
    autostart.add_argument("--autostart", action="store_true", help="enable background file checks at sign-in")
    autostart.add_argument("--no-autostart", action="store_true", help="keep file checks off at sign-in")
    parser.add_argument("--offline", action=argparse.BooleanOptionalAction,
                        help="install or update Debian Live Offline Recovery (requires HearthAV Rescue)")
    parser.add_argument("--rescue", action=argparse.BooleanOptionalAction,
                        help="install or update the Debian Live Rescue offline recovery image")
    parser.add_argument("--desktop-shortcut", action=argparse.BooleanOptionalAction,
                        help="add or remove a ~/Desktop/HearthAV.desktop shortcut when supported")
    for name, help_text in (("enhanced", "higher sensitivity and more frequent checks"),
                            ("inspector", "review copied shell commands locally"),
                            ("auto-quarantine", "quarantine twice-confirmed downloads"),
                            ("pause-process", "briefly pause matching programs after two scans"),
                            ("immune-heal", "enable HearthImmune live behavioral containment, shadow recovery and 'hearthav immune' CLI")):
        parser.add_argument("--" + name, action=argparse.BooleanOptionalAction, help=help_text)
    parser.add_argument("--terminal", action="store_true", help="use text prompts instead of windows")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="accept the installation plan without prompting (only with --terminal)")
    args = parser.parse_args()
    if not args.check and not args.remove:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            if sig == signal.SIGINT and args.terminal and not args.yes:
                # Let Ctrl+C interrupt an interactive input() prompt.
                continue
            signal.signal(sig, lambda *_: _INTERRUPTED.set())
    guide = Guide(args.terminal or args.check)
    if args.terminal and args.yes and os.environ.get("HEARTH_SOURCE_INSTALL") == "1":
        guide.stream_output = True
    if not (args.terminal or args.check) and (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        try:
            import setup_ui
            available = setup_ui.Gtk.init_check()[0]
        except (ImportError, ValueError, OSError, RuntimeError):
            pass
        else:
            if available:
                try:
                    code = setup_ui.launch(execute, args)
                except (setup_ui.GLib.Error, OSError, RuntimeError):
                    pass
                else:
                    sys.exit(code)
    sys.exit(execute(guide, args))
