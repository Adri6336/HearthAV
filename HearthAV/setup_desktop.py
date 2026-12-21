#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Install, update or remove HearthAV for your desktop account."""
import argparse
from contextlib import suppress
import errno
import fcntl
import io
import json
from dataclasses import dataclass, field
from itertools import chain
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import textwrap

if sys.version_info < (3, 10):
    sys.exit("HearthAV needs Python 3.10 or newer. Please update your Linux system first.")
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import guard
from guard import check_folder
import portable
import steam
import setup_core as core
import voices
from freshclam_status import SYSTEMCTL, UPDATER, TIMER, ONCE, read_units

PACKAGES = {
    "apt": ("gcc", "libc6-dev", "linux-libc-dev", "libclamav-dev", "libssl-dev",
            "clamav-freshclam", "python3-gi", "gir1.2-gtk-3.0", "gir1.2-gtklayershell-0.1",
            "librsvg2-common", "libnotify-bin"),
    "dnf": ("gcc", "glibc-devel", "kernel-headers", "clamav-devel",
            "clamav-freshclam", "python3-gobject", "gtk3", "gtk-layer-shell", "librsvg2", "libnotify"),
}
# EL10's EPEL packages provide ClamAV but not the optional Wayland
# positioning library. The Bash drawer also supports a plain GTK window.
PACKAGES["dnf-el9"] = PACKAGES["dnf"]
PACKAGES["dnf-el10"] = tuple(name for name in PACKAGES["dnf"] if name != "gtk-layer-shell")
UNIFIED_PACKAGES = {
    "apt": ("nftables",),
    "dnf": ("nftables", "elfutils-libelf"),
    "dnf-el9": ("nftables", "elfutils-libelf"),
    "dnf-el10": ("nftables", "elfutils-libelf"),
}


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


def family(info, atomic=False):
    # SteamOS is Arch-based. Never try a host package manager on its system image.
    name = info.get("ID", "").lower()
    if name == "steamos":
        return "steam"
    variant = info.get("VARIANT_ID", "").lower()
    if atomic or variant.endswith("-atomic") or variant in {"silverblue", "kinoite", "sericea", "onyx", "coreos"}:
        raise ValueError("This read-only Linux edition needs a separate package. No system changes were made.")
    # ID_LIKE is a fallback. Do not guess which manager to authorize on a
    # derivative that advertises two incompatible package families.
    managers = {"ubuntu": "apt", "debian": "apt", "pop": "apt", "linuxmint": "apt", "fedora": "dnf"}
    if name in managers:
        return managers[name]
    likes = info.get("ID_LIKE", "").lower().split()
    matches = {managers[key] for key in likes if key in managers}
    major = info.get("VERSION_ID", "").partition(".")[0]
    if not (matches - {"dnf"}) and (name == "rhel" or (matches == {"dnf"} and "rhel" in likes)):
        if major == "10":
            return "dnf-el10"
        if major == "9":
            return "dnf-el9"
    if len(matches) == 1:
        return matches.pop()
    raise ValueError("Automatic setup supports Ubuntu, Debian, Fedora Workstation and SteamOS. "
                     "See PORTABLE.md for other systems.")


def shortcut(steam_os):
    # A legacy filesystem codec may represent valid UTF-8 bytes with
    # surrogate escapes. The desktop entry must name those exact bytes.
    try:
        app = os.fsencode(APP).decode("utf-8")
    except UnicodeError:
        raise ValueError("Desktop shortcuts need a home folder name encoded in UTF-8.") from None
    if re.search(r'[%\x00-\x1f"\x60$\\:]', app):
        raise ValueError("This home folder name cannot be used safely in a desktop shortcut.")
    command = f'/usr/bin/python3 -IB "{app}/steam.py"' if steam_os else f'"{app}/hearthav" gui'
    return ("[Desktop Entry]\nType=Application\nName=HearthAV\nComment=Scan files and review warnings\n"
            f"Exec={command}\nIcon={app}/system/hearthav.svg\nTerminal=false\nCategories=System;Security;\n")


def identity(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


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
        if path not in (APP, SHORTCUT) and str(path.relative_to(APP)) not in allowed:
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


def executable(path):
    try:
        return Path(path).is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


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
        manager = "/usr/bin/apt-get" if kind == "apt" else "/usr/bin/dnf"
        if not executable(manager) or not Path("/run/systemd/system").is_dir():
            raise ValueError(f"Setup needs a systemd desktop and a working software manager at {manager}.")
        if Path("/etc/cron.d/clamav-freshclam").exists():
            raise ValueError("This computer already has a custom update schedule. Ask its administrator for help.")
    return kind, name


def approval_route(*, preview, graphical):
    """Check only the actual helpers. A file cannot establish administrator consent."""
    terminal = executable("/usr/bin/sudo")
    window = executable("/usr/bin/pkexec")
    if not terminal and not window:
        raise ValueError("Administrator approval is needed. Check sudo or pkexec, or ask someone you trust for help.")
    if not preview:
        if graphical and not window:
            raise ValueError("Graphical approval needs pkexec. Run setup in a terminal with --terminal.")
        if not graphical and not terminal:
            raise ValueError("Terminal approval needs sudo. Open graphical setup or ask someone you trust for help.")
    if not window:
        return "Administrator approval needs sudo. Run setup in a terminal with --terminal."
    if not terminal:
        return "Administrator approval needs pkexec. Use graphical setup."
    return "Setup will request administrator approval."


def dialog_text(text):
    """Only escape characters a fallback dialog's argument encoding cannot carry."""
    encoding = sys.getfilesystemencoding()
    return text.encode(encoding, "backslashreplace").decode(encoding)


def print_status(text, *, error=False):
    # An imported guide may be writing to a legacy stream supplied by a caller.
    stream = sys.stderr if error else sys.stdout
    if isinstance(stream, io.TextIOWrapper):
        text = text.encode(stream.encoding, "backslashreplace").decode(stream.encoding)
    print(text, file=stream, flush=True)


class Guide:
    def __init__(self, terminal):
        self.ui = None
        self.progress = None
        if not terminal and (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
            self.ui = shutil.which("zenity", path=PATH) or shutil.which("kdialog", path=PATH)

    def message(self, text, *, action=None, error=False, attention=False, fresh_install=False):
        self.finish()
        print_status(text, error=error)
        if fresh_install and not (error or attention):
            voices.play("install-ready")
        if self.ui:
            text = "\n".join(textwrap.fill(line, width=65) for line in dialog_text(text).splitlines())
            if self.ui.endswith("zenity"):
                args = ["--question" if action else "--error" if error else "--info",
                        "--no-markup", "--width=460", "--text", text]
                if action:
                    args += ["--default-cancel", "--cancel-label", "Cancel", "--ok-label", action]
            else:
                args = ["--yesno" if action else "--error" if error else "--msgbox", text]
                if action:
                    args += ["--yes-label", action, "--no-label", "Cancel"]
            return subprocess.run([self.ui, "--title", "HearthAV setup", *args]).returncode == 0
        if action:
            if not sys.stdin.isatty():
                raise ValueError("Open a terminal in this folder and run setup with --terminal.")
            return input(f"\n{action}? [y/N] ").strip().lower() in ("y", "yes")
        return True

    def edition(self, options):
        # Keep the current combination first, including scanner-only users who enabled sign-in checks in GTK.
        labels = {
            "Unified with sign-in scans": Options(True, True, options.desktop, options.wall, options.gate),
            "Unified without sign-in scans": Options(True, False, options.desktop, options.wall, options.gate),
            "File scanner with sign-in scans": Options(False, True, options.desktop),
            "File scanner without sign-in scans": Options(False, False, options.desktop),
        }
        choices = sorted(labels, key=lambda name: labels[name] != options)
        if self.ui.endswith("zenity"):
            args = ["--list", "--column=Choose protection", "--height=270", *choices]
        else:
            args = ["--menu", "Choose protection", *[x for name in choices for x in (name, name)]]
        result = subprocess.run([self.ui, "--title", "HearthAV setup", *args], capture_output=True, text=True)
        return labels.get(result.stdout.strip()) if result.returncode == 0 else None

    def maintenance(self):
        if self.ui.endswith("zenity"):
            options = ["--list", "--title=HearthAV setup", "--column=Choose what to do",
                       "--width=380", "--height=230", "Update or repair", "Remove HearthAV"]
        else:
            options = ["--title", "HearthAV setup", "--menu", "Choose what to do",
                       "update", "Update or repair", "remove", "Remove HearthAV"]
        result = subprocess.run([self.ui, *options], stdout=subprocess.PIPE, text=True)
        if result.returncode == 0:
            return {"update": "update", "Update or repair": "update", "remove": "remove",
                    "Remove HearthAV": "remove"}.get(result.stdout.strip())

    def step(self, text):
        print_status(text)
        if not self.ui:
            return
        text = dialog_text(text)
        if self.ui.endswith("zenity"):
            if not self.progress:
                self.progress = subprocess.Popen([self.ui, "--progress", "--title=HearthAV setup",
                    "--width=460", "--pulsate", "--auto-close", "--no-cancel"], stdin=subprocess.PIPE, text=True)
            try:
                self.progress.stdin.write("# " + text + "\n")
                self.progress.stdin.flush()
            except BrokenPipeError:
                self.progress = None
                raise ValueError("The progress window closed. Run setup again to continue.") from None
        else:
            subprocess.run([self.ui, "--title", "HearthAV setup", "--passivepopup", text, "8"])

    def finish(self):
        if self.progress:
            job, self.progress = self.progress, None
            job.stdin.close()
            job.wait(timeout=10)


def run(args, problem, *, timeout=1200, cwd="/"):
    try:
        subprocess.run(args, cwd=cwd, timeout=timeout, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(problem) from exc


def missing(kind, unified=False):
    """Query the package database once, retaining native and architecture-independent records."""
    names = PACKAGES[kind] + (UNIFIED_PACKAGES[kind] if unified else ())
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
        if kind.startswith("dnf") and line.startswith("package ") and line.endswith(" is not installed"):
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


def native_plan(kind, unified=False):
    """Update only ClamAV and its updater, plus missing desktop dependencies.

    The development package pulls in its matching runtime library. Naming
    these packages explicitly also upgrades an already complete installation.
    """
    packages = missing(kind, unified)
    engine = ("libclamav-dev" if kind == "apt" else "clamav-devel", "clamav-freshclam")
    present = [name for name in engine if name not in packages]
    if kind == "apt":
        commands = [["/usr/bin/apt-get", "update"],
                    ["/usr/bin/apt-get", "-y", "--no-remove", "install", *packages, *present]]
    else:
        commands = []
        if packages:
            commands.append(["/usr/bin/dnf", "-y", "--refresh", "install", *packages])
        # An empty DNF upgrade would update the entire distribution.
        if present:
            commands.append(["/usr/bin/dnf", "-y", "--refresh", "upgrade", *present])
    commands.extend(update_plan(installing="clamav-freshclam" in packages))
    return packages, commands


def update_plan(*, installing=False):
    # Debian 13 can enable BOTH the daemon and the boot/daily job on package
    # installation. They compete for the same log lock, including at reboot.
    units = read_units()
    daemon, timer, once = units[UPDATER], units[TIMER], units[ONCE]
    jobs = [unit for unit in (TIMER, ONCE) if units[unit].enabled]
    if timer.active and not timer.enabled:
        raise ValueError("A temporary FreshClam timer is active. Check its schedule before trying again.")
    if once.active and not once.enabled and (daemon.enabled or not timer.active):
        raise ValueError("A FreshClam update is in progress. Let it finish before trying again.")
    if daemon.enabled and jobs:
        return [[SYSTEMCTL, "disable", "--now", *jobs],
                [SYSTEMCTL, "start", UPDATER]]
    if jobs:
        # Keep a working distribution timer. Don't start a second downloader.
        if daemon.active or not timer.active or guard.definitions():
            raise ValueError("Check the scheduled FreshClam updater and any competing services before trying again.")
    elif not daemon.available and not installing:
        raise ValueError("The FreshClam daemon is missing or masked. Check the system updater before trying again.")
    elif not (daemon.enabled and daemon.active):
        return [[SYSTEMCTL, "enable", "--now", UPDATER]]
    return []


def prepare_native(guide, commands):
    packages = [command for command in commands if command[0] != SYSTEMCTL]

    def authorize(command):
        if command[0] == SYSTEMCTL:
            guide.step("Starting automatic updates for the list of known threats…")
            problem = ("Linux couldn’t configure automatic threat list updates. Check administrator approval "
                       "and the FreshClam services before trying again.")
        else:
            guide.step("Updating the ClamAV engine and FreshClam through your Linux software manager…")
            problem = ("Your Linux software manager couldn’t finish. Check disk space, your connection and "
                       "administrator approval. Check for incomplete updates before trying again.")
        auth = ["/usr/bin/pkexec"] if guide.ui else ["/usr/bin/sudo", "--"]
        run(auth + command, problem)
    for command in packages:
        authorize(command)
    # Recheck even without a package transaction. Settings can change while
    # the user is reviewing the plan. Never replay a stale service command.
    changes = update_plan()
    if not packages and changes and changes != commands:
        raise ValueError("The FreshClam schedule changed. Review the updated setup plan and try again.")
    for command in changes:
        authorize(command)
    guide.step("Checking the threat list. A download can take about ten minutes…")
    deadline = time.monotonic() + 600
    # Count service-query time and check once more after the final sleep.
    for attempt in range(121):
        if attempt:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(5, remaining))
        if update_plan():
            raise ValueError("FreshClam still needs attention. Check its startup settings before trying again.")
        if not guard.definitions():
            return
        if time.monotonic() >= deadline:
            break
    raise ValueError("The threat list is still missing or out of date. Check free disk space, your connection "
                     "and the FreshClam update service, then try setup again.")


def prepare_steam(guide, work, app):
    guide.step("Getting a separate Debian environment for the scanner. This can take several minutes…")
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
    shutil.copyfile(ROOT/"steam.py", app/"steam.py")
    guide.step("Checking for updates to the threat list…")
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


@dataclass
class Protection:
    expected: dict
    root: Path | None
    enhanced: bool
    inspector: bool
    quarantine: bool
    pause: bool
    can_inspect: bool
    saved: bool
    immune_heal: bool = False
    can_immune: bool = False

    @property
    def folder(self):
        if self.root and self.root.is_relative_to(Path.home()):
            return "~/" + str(self.root.relative_to(Path.home()))
        return str(self.root) if self.root else "Downloads"

    def changes(self):
        import preferences
        result = dict(bash_inspector=self.inspector, auto_quarantine=self.quarantine,
                      pause_process=self.pause, immune_heal=self.immune_heal)
        if self.enhanced:
            result.update(preferences.ENHANCED)
        elif all(self.expected[key] == value for key, value in preferences.ENHANCED.items()):
            result.update({key: preferences.DEFAULTS[key] for key in preferences.ENHANCED})
        if self.pause or self.immune_heal:
            result["watch_processes"] = True
        return result

    def describe(self):
        parts = []
        if self.enhanced:
            parts.append("Enhanced monitoring uses higher sensitivity, deeper checks and more power.")
        if self.inspector:
            parts.append("Bash inspector checks copied text locally and clears recognized commands during review. "
                         "Setup adds the GNOME extension on GNOME Wayland if needed.")
        if self.quarantine or self.pause:
            actions = []
            if self.quarantine:
                actions.append("quarantine eligible downloads")
            if self.pause:
                actions.append("pause matching apps for about five seconds")
            parts.append(f"For {self.folder}, two scans must confirm the same signature before HearthAV can "
                         + " and ".join(actions) + ". False positives are possible.")
        if self.immune_heal:
            parts.append("Active immune healing prepares the HearthImmune baseline for on-demand "
                         "verification and surgical recovery via 'hearthav immune' (live background "
                         "auto-healing is not active in the file monitor yet).")
        return " ".join(parts)


@dataclass
class Options:
    unified: bool = False
    watch: bool = False
    desktop: bool = False
    wall: str = "off"
    gate: str = "off"
    # The desktop protection profile is applied separately from the core modes.
    protection: Protection | None = field(default=None, compare=False, repr=False)
    notes: list = field(default_factory=list, compare=False, repr=False)
    warnings: list = field(default_factory=list, compare=False, repr=False)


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


def apply_protection(guide, options):
    """A failed optional integration must not roll back a successful engine update."""
    profile = options.protection
    enabled = False
    if profile is not None:
        guide.step("Saving your protection choices…")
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
    if enabled and (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        try:
            subprocess.Popen([PYTHON, "-IB", APP/"bash_inspector.py", "--after-update"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             cwd="/", start_new_session=True)
        except OSError:
            options.warnings.append("Open HearthAV to start the Bash inspector.")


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
    return (kind != "steam" and PAYLOAD.is_file() and platform.machine() == "x86_64"
            and core.desktop_account(os.getuid()) and Path("/sys/kernel/btf/vmlinux").exists()
            and Path("/sys/fs/cgroup/cgroup.controllers").exists())


def wall_options():
    """Preview only. The privileged transaction checks the live kernel again."""
    uncertain = False
    try:
        lsms = Path("/sys/kernel/security/lsm").read_text(encoding="ascii").strip()
        if lsms and "bpf" not in lsms.split(","):
            return ("off",), ("HearthWall needs BPF LSM, which is inactive on this boot. "
                              "Choose Off for HearthWall. HearthGate can run separately.")
        uncertain = not lsms
    except (OSError, UnicodeError):
        uncertain = True
    try:
        if Path("/sys/fs/selinux/enforce").read_text(encoding="ascii").strip() == "1":
            return ("off", "shadow"), ("Linux manages the firewall while SELinux is enforcing. "
                                      "For HearthWall, choose Off or Observe only.")
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError):
        uncertain = True
    return core.WALL_MODES, ("Administrator setup will check BPF LSM and firewall support."
                             if uncertain else None)


def admin_core(guide, enable, wall="off", gate="off"):
    action = "install" if enable else "remove"
    guide.step("Updating and starting the Unified core…" if enable else "Removing the Unified core…")
    auth = ["/usr/bin/pkexec"] if guide.ui else ["/usr/bin/sudo", "--"]
    script = (ROOT/"setup_core.py").read_text()
    args = auth + [PYTHON, "-IBS", "-c", script, action, str(os.getuid()), wall, gate]
    with (PAYLOAD if enable else Path("/dev/null")).open("rb") as stream:
        result = subprocess.run(args, cwd="/", stdin=stream, timeout=600)
    if result.returncode == core.SPACE_EXIT:
        raise ValueError("The unified core couldn’t finish because the system disk ran out of space or reached "
                         "its quota. Check available space, then run setup again.")
    if result.returncode:
        if enable:
            raise ValueError("Linux couldn’t start the unified core. Check administrator approval and system "
                             "updates, or select File scanner to continue without kernel monitoring.")
        raise ValueError("Linux couldn’t remove the unified core. Check administrator approval and try again.")


def write_new_entry(path, data, *, executable=False):
    """Keep an incomplete shortcut or service file from blocking the next setup."""
    with path.open("x+b", buffering=0) as out:
        fd = out.fileno()

        def unchanged(length):
            # The unbuffered descriptor pins this file and records our actual write offset.
            info = os.fstat(fd)
            return (info.st_uid == os.getuid() and info.st_nlink == 1
                    and info.st_size == length <= len(data)
                    and os.pread(fd, len(data) + 1, 0) == data[:length]
                    and identity(path.lstat()) == identity(info))

        try:
            if out.write(data) != len(data):
                raise OSError(errno.EIO, "Incomplete setup entry. Check free space and retry.")
            if executable:
                os.fchmod(fd, 0o700)
            os.fsync(fd)
            if not unchanged(len(data)):
                raise ValueError(f"The file at {path} changed during setup. Review it before continuing.")
        except BaseException:
            with suppress(OSError):
                if unchanged(out.tell()):
                    path.unlink()
            raise


def watch_state_matches(*, enabled):
    """Evidence for restoring an interrupted stop, never authority to replace a file."""
    try:
        reply = subprocess.check_output(
            [SYSTEMCTL, "--user", "--no-pager", "show", "--all", "-p",
             "Id,LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths", UNIT],
            timeout=5, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    expected = {b"Id=" + UNIT.encode(), b"LoadState=loaded", b"FragmentPath=" + os.fsencode(unit_path()),
                b"DropInPaths=", b"UnitFileState=enabled" if enabled else b"UnitFileState=disabled",
                b"ActiveState=active" if enabled else b"ActiveState=inactive"}
    fields = reply.splitlines()
    return len(fields) == len(expected) and set(fields) == expected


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
    for _ in range(120):
        if running_watch():
            return
        time.sleep(1)
    raise ValueError("Background checks didn’t start. Close any running copy of HearthAV and try again.")


def watch(enable, *, version=None):
    unit = unit_path()
    problem = "Couldn’t change background checks. Check Advanced and run setup again from your desktop."
    if version is not None and version not in WATCH_VERSIONS:
        raise ValueError("Unknown background service version.")
    if enable:
        check_folder(unit.parent)
        unit.parent.mkdir(parents=True, exist_ok=True)
        write_new_entry(unit, (WATCH if version is None else version).encode())
        run([SYSTEMCTL, "--user", "daemon-reload"], problem)
        enable_watch(problem)
    elif version is not None or os.path.lexists(unit):
        expected = WATCH_VERSIONS if version is None else (version,)
        original = option_identity(unit, expected)
        was_running = version is not None and watch_state_matches(enabled=True)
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
            if (was_running and watch_state_matches(enabled=False) and os.path.lexists(unit)
                    and option_identity(unit, expected) == original):
                enable_watch("Couldn’t restore background checks. Check Advanced and run setup again.")
                raise ValueError("The service change failed. The previous background checks restarted.") from exc
            raise
        try:
            run([SYSTEMCTL, "--user", "daemon-reload"], problem)
        except BaseException:
            # Here setup itself removed the exact file. Restore its previous bytes.
            if version is not None and not os.path.lexists(unit):
                watch(True, version=version)
            raise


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
    watch(False, version=previous)
    return previous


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


def publish(guide, work, app, steam_os, before, after):
    _harden_umask()
    old = work/"previous"
    entry = work/"shortcut"
    entry.write_bytes(shortcut(steam_os).encode("utf-8"))
    installed = installed_files()
    previous = guard.read_file(SHORTCUT, 16384) if SHORTCUT in installed else None
    published = None
    old_steam = before.desktop and icon_is_steam()
    icon_removed = icon_added = False
    state = Path.home() / ".local/state/hearthav-desktop"
    created = set()

    def rollback():
        if not app.exists() and APP.exists():
            APP.rename(app)
        if old.exists():
            old.rename(APP)
        if created:
            deception.cleanup(state, only=created)
        if icon_added:
            change_icon(False, steam_os)
        if icon_removed:
            change_icon(True, old_steam)
        if published is not None:
            if option_identity(SHORTCUT, (shortcut(steam_os),)) != published:
                raise ValueError("The application shortcut changed. Review it before continuing.")
            if previous is None:
                SHORTCUT.unlink()
            else:
                entry.write_bytes(previous)
                entry.replace(SHORTCUT)

    previous_watch = suspend_watch() if before.watch else None
    try:
        check_monitor_idle()
        if before.watch and installed_files() != installed:
            raise ValueError("The app changed during setup. Review the app folder before retrying.")
        if installed:
            APP.rename(old)
        app.rename(APP)
        entry.replace(SHORTCUT)
        published = identity(SHORTCUT.lstat())
        if not steam_os:
            try:
                import deception
                deception.provision(Path.home(), state, created=created)
            except deception.MonitorActive:
                raise
            except (OSError, ValueError):
                pass
        if before.desktop and (not after.desktop or old_steam != steam_os):
            change_icon(False, old_steam)
            icon_removed = True
        if after.desktop and (not before.desktop or old_steam != steam_os):
            change_icon(True, steam_os)
            icon_added = True
        if after.watch:
            guide.step("Starting background checks for your account…")
            watch(True)
        # Last step. The administrator transaction restores its own previous files on failure.
        if after.unified or before.unified:
            admin_core(guide, after.unified, after.wall, after.gate)
    except BaseException:
        # Restore the app before the temporary staging directory disappears,
        # even when systemd cannot stop the replacement monitor.
        try:
            if after.watch and unit_path().exists():
                watch(False)
        finally:
            try:
                rollback()
            finally:
                if previous_watch is not None and not os.path.lexists(unit_path()):
                    watch(True, version=previous_watch)
        raise


def install(guide, kind, commands, before, after):
    _harden_umask()
    APP.parent.mkdir(parents=True, exist_ok=True)
    SHORTCUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=APP.parent, prefix=".hearthav-") as tmp:
        work = Path(tmp)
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
        guide.step("Rebuilding the scanner and Bash analysis tools for this computer…")
        run(build, "Couldn’t build the scanner. Update Linux and ClamAV (1.4 or newer), then try again.")
        guide.step("Checking that the scanner can recognize a harmless test file…")
        run(test, "The scanner test failed. Check system updates and available memory. "
                  "Keep Linux security settings enabled.")

        # The new monitor must demonstrate readiness before the last
        # administrator transaction. Keep it in alert-only mode until it
        # can read the user's final choices. The lock follows the rename
        # and is released even if setup exits unexpectedly.
        with (app / MARKER).open("rb") as marker:
            fcntl.flock(marker, fcntl.LOCK_EX)
            publish(guide, work, app, kind == "steam", before, after)
            if kind != "steam":
                apply_protection(guide, after)


def remove(guide, before):
    files = installed_files()
    if not files:
        raise ValueError("There’s no HearthAV desktop preview to remove for this account.")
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
    guide.step("Removing HearthAV…")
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
    except BaseException:
        try:
            if previous_watch is not None:
                watch(True, version=previous_watch)
        finally:
            if had_startup:
                bash_inspector.preview_startup(APP, True)
        raise
    if before.desktop:
        change_icon(False, edition)

    def unlink_checked(path):
        if identity(path.lstat()) != files[path]:
            raise ValueError("An installed file changed during removal. Check the app folder.")
        path.unlink()

    # Never recursively delete additions made during the operation. rmdir
    # will leave a newly populated directory in place and report the error.
    marker = APP / MARKER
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
    """Refresh the startup observation after any final core transaction."""
    import events
    try:
        data = running_watch()
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    if not data or not events._display_fields(data):
        return "Setup couldn’t confirm current background checks."
    browser = data.get("browser", {})
    if (data["coverage_errors"] or not data["audit"]["valid"] or guard.intrusion_trap_gap(data)
            or browser.get("state") == "partial" or browser.get("gaps")
            or any(data.get(key) for key in ("config_error", "profile_error", "xdg_changed", "on_demand"))):
        return "The background scanner reported limited coverage."
    return None


def completion(options):
    """Installation has committed. Separate that result from current service observations."""
    text = "HearthAV was installed. The scanner passed its test."
    warnings = list(options.warnings)
    if options.unified:
        import core_alerts
        status = core_alerts.current_status()
        mode = status["mode"]
        if mode in ("lsm", "cgroup") and status.get("partial") is not False:
            warnings.append("Kernel monitoring has limited coverage." if mode == "lsm" else
                            "Only network monitoring is supported, and its coverage is incomplete.")
        elif mode == "lsm":
            text += " Kernel monitoring is running."
        elif mode == "cgroup":
            text += " This Linux kernel supports limited network monitoring only."
        else:
            warnings.append("The unified core couldn’t confirm monitoring.")
        if mode in ("lsm", "cgroup") and not status.get("control"):
            text += " Linux is managing your firewall separately."
        for key, product, selected in (("wall", "HearthWall", options.wall), ("gate", "HearthGate", options.gate)):
            if selected == "off":
                continue
            report = status.get(key) or {}
            if not report.get("active") or not report.get("healthy"):
                warnings.append(f"{product} could not confirm complete coverage.")
            elif key == "wall" and selected == "autonomous" and report.get("mode") == "shadow":
                warnings.append("HearthWall is observing only. Confirm a blocking profile in Network before "
                                "it can restrict connections.")
            elif report.get("mode") != selected:
                warnings.append(f"{product} is not running in the selected mode.")
            else:
                text += f" {product} · {core_alerts.defense_summary(status, key)}."
    if options.watch:
        text += " Setup enabled sign-in checks."
        if warning := background_warning():
            warnings.append(warning)
        else:
            text += " Background checks are running."
    else:
        text += " Background checks are off."
    if options.notes:
        text += " " + " ".join(options.notes)
    if warnings:
        text += "\n\nWARNING\n" + " ".join(warnings) + " Check Advanced and Activity before relying on protection."
    else:
        text += " Try Quick scan or choose Scan a folder for a specific location."
    return text, bool(warnings)


def main(guide, args):
    _harden_umask()
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Open setup as your regular desktop user, without sudo.")
    installed = existing()
    before = current_options(installed)
    if installed and not before.watch and not args.check:
        check_monitor_idle()
    if installed and guide.ui and not args.check and not args.remove:
        chosen = guide.maintenance()
        if not chosen:
            return
        args.remove = chosen == "remove"
    if args.remove:
        return remove(guide, before)
    kind, name = preflight()
    if kind == "steam" and (before.watch or before.unified):
        raise ValueError("This account still has native HearthAV services. Remove those on the original "
                         "Linux installation before setting up the SteamOS scanner.")
    available = supported(kind)
    options = (Options(before.unified, before.watch, before.desktop, before.wall, before.gate)
               if installed else Options(available, kind != "steam"))
    if getattr(args, "scanner_only", False):
        options.unified = options.watch = False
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
    if getattr(args, "no_autostart", False):
        options.watch = False
    if options.unified and not available:
        raise ValueError("This computer or installer can’t run the unified core. Use the complete x86-64 "
                         "installer on a supported system, or choose --scanner-only.")
    steam_os = kind == "steam"
    can_pin = can_offer_icon()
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
    if graphical:
        if not guide.configure(name, steam_os, available, options, can_pin, installed, before.unified,
                               advice=advice, wall_support=wall_support):
            return
    elif guide.ui and available:
        selected = guide.edition(options)
        if selected is None:
            return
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
        folder = Path.home()/"Downloads"
        try:
            safe = all(stat.S_ISDIR((m := p.lstat()).st_mode) and m.st_uid == os.getuid()
                       and not m.st_mode & 0o022 for p in (Path.home(), folder))
        except OSError:
            safe = False
        if not safe:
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
        details = ("Unified core and file scanner." if options.unified else "File scanner only.")
        details += (" Setup will request background checks at sign-in." if options.watch else
                    " Setup will turn off sign-in checks." if before.watch else " Sign-in checks will stay off.")
        details += (" Setup will update ClamAV and FreshClam from your configured Linux software sources, "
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
        if plans or before.unified or options.unified:
            details += "\n" + approval_route(preview=args.check, graphical=bool(guide.ui))
        if packages:
            details += "\nSoftware to install, plus any required extras\n" + ", ".join(packages) + "."
    text = (f"HearthAV {guard.RELEASE} preview for {name}\n\nUse this preview only on a test computer you can reset. "
            "It adds HearthAV to your applications menu for this account.\n\n" + details)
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
    if not graphical and not guide.message(text, action="Update HearthAV" if installed else "Install HearthAV"):
        return
    install(guide, kind, plans, before, options)
    success, attention = completion(options)
    if guide.message(success, action="Open HearthAV" if guide.ui else None, attention=attention,
                     fresh_install=not installed and not attention) and guide.ui:
        launch = ([PYTHON, "-IB", APP/"steam.py"] if steam_os else
                  [PYTHON, "-IB", APP/"hearthav", "gui"] if PYTHON != "/usr/bin/python3" else [APP/"hearthav", "gui"])
        try:
            subprocess.Popen(launch, cwd="/", start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            detail = f" (Linux error {exc.errno})" if exc.errno else ""
            guide.message(f"HearthAV was installed, but the app couldn’t open{detail}. "
                          "Try opening HearthAV from your applications menu.", error=True, attention=True)
            return 1


def execute(guide, args):
    try:
        return main(guide, args) or 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt, EOFError) as exc:
        message = "Setup stopped. " + str(exc)
        if args.check:
            message += "\nPreview only. No changes made."
        elif not args.remove:
            message += "\nLinux may keep packages or updates already installed."
        guide.message(message, error=True)
        return 1


if __name__ == "__main__":
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    os.umask(0o077)
    os.environ["PATH"] = PATH
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"HearthAV {guard.RELEASE}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="preview the plan without making changes")
    mode.add_argument("--remove", action="store_true", help="remove this account’s desktop preview")
    edition = parser.add_mutually_exclusive_group()
    edition.add_argument("--scanner-only", action="store_true", help="choose manual file scans")
    edition.add_argument("--unified", action="store_true", help="choose the unified core and background checks")
    parser.add_argument("--wall", choices=core.WALL_MODES, help="HearthWall network checks for the unified core")
    parser.add_argument("--gate", choices=core.GATE_MODES, help="HearthGate direct launch checks in ~/Downloads")
    parser.add_argument("--no-autostart", action="store_true", help="keep file checks off at sign-in")
    for name, help_text in (("enhanced", "higher sensitivity and more frequent checks"),
                            ("inspector", "review copied shell commands locally"),
                            ("auto-quarantine", "quarantine twice-confirmed downloads"),
                            ("pause-process", "briefly pause matching programs after two scans"),
                            ("immune-heal", "prepare HearthImmune baseline for on-demand 'hearthav immune' verification and recovery")):
        parser.add_argument("--" + name, action=argparse.BooleanOptionalAction, help=help_text)
    parser.add_argument("--terminal", action="store_true", help="use text prompts instead of windows")
    args = parser.parse_args()
    guide = Guide(args.terminal or args.check)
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
