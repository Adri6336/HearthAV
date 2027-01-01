# SPDX-License-Identifier: GPL-2.0-only
"""Installer option models, distro/package planning, progress Guide, and completion summaries."""
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
import errno
import io
from itertools import chain
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import stat
import subprocess
import sys
import textwrap

import desktop_choices
import guard
from guard import check_folder
import installer_tui_term
import setup_apt
import setup_core as core
import setup_platform
import setup_rollback
import steam
import voices
from freshclam_status import SYSTEMCTL, UPDATER, TIMER, ONCE, read_units

APP = Path.home() / ".local/share/hearthav-desktop"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_ANSI_ESCAPE = installer_tui_term._CTRL_SEQ_RE


def _safe_log_line(raw):
    return installer_tui_term.sanitize_terminal_text(raw, unicode_ok=True, max_len=400).rstrip()


def family(info, atomic=False):
    # SteamOS is Arch-based. Never try a host package manager on its system image.
    name = info.get("ID", "").lower()
    if name == "steamos":
        return "steam"
    variant = info.get("VARIANT_ID", "").lower()
    if (
        atomic
        or name in setup_platform._IMMUTABLE_IDS
        or variant.endswith("-atomic")
        or variant in setup_platform._ATOMIC_VARIANTS
    ):
        raise ValueError("This read-only Linux edition needs a separate package. No system changes were made.")
    # ID_LIKE is a fallback. Do not guess which manager to authorize on a
    # derivative that advertises two incompatible package families.
    managers = {
        "ubuntu": "apt", "debian": "apt", "pop": "apt", "linuxmint": "apt",
        "elementary": "apt", "zorin": "apt", "kali": "apt", "mx": "apt",
        "fedora": "dnf",
        "arch": "pacman", "endeavouros": "pacman", "cachyos": "pacman",
        "manjaro": "pacman", "garuda": "pacman", "artix": "pacman",
        "opensuse-tumbleweed": "zypper", "opensuse-leap": "zypper",
        "opensuse-slowroll": "zypper", "opensuse": "zypper", "sles": "zypper",
    }
    if name in managers:
        return managers[name]
    likes = info.get("ID_LIKE", "").lower().split()
    matches = {managers[key] for key in likes if key in managers}
    if "suse" in likes:
        matches.add("zypper")
    major = info.get("VERSION_ID", "").partition(".")[0]
    if not (matches - {"dnf"}) and (name == "rhel" or (matches == {"dnf"} and "rhel" in likes)):
        if major == "10":
            return "dnf-el10"
        if major == "9":
            return "dnf-el9"
    if len(matches) == 1:
        return matches.pop()
    raise ValueError("Automatic setup supports Ubuntu, Debian, Fedora, Arch, openSUSE and SteamOS. "
                     "See PORTABLE.md for other systems.")


def shortcut(steam_os, *, app=None):
    # A legacy filesystem codec may represent valid UTF-8 bytes with
    # surrogate escapes. The desktop entry must name those exact bytes.
    target_app = APP if app is None else app
    try:
        app_str = os.fsencode(target_app).decode("utf-8")
    except UnicodeError:
        raise ValueError("Desktop shortcuts need a home folder name encoded in UTF-8.") from None
    if re.search(r'[%\x00-\x1f"\x60$\\:]', app_str):
        raise ValueError("This home folder name cannot be used safely in a desktop shortcut.")
    command = f'/usr/bin/python3 -IB "{app_str}/steam.py"' if steam_os else f'"{app_str}/hearthav" gui'
    return ("[Desktop Entry]\nType=Application\nName=HearthAV\nComment=Scan files and review warnings\n"
            f"Exec={command}\nIcon={app_str}/system/hearthav.svg\nTerminal=false\nCategories=System;Security;\n")


def identity(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def _is_safe_pycache_entry(rel_parts, path):
    """Allow Python-generated __pycache__/*.pyc entries without trusting symlinks or foreign files."""
    if len(rel_parts) == 1 and rel_parts[0] == "__pycache__":
        st = path.lstat()
        return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (st.st_mode & 0o002)
    if len(rel_parts) == 2 and rel_parts[0] == "__pycache__" and rel_parts[1].endswith(".pyc"):
        st = path.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
    if len(rel_parts) == 2 and rel_parts == ("system", "__pycache__"):
        st = path.lstat()
        return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (st.st_mode & 0o002)
    if len(rel_parts) == 3 and rel_parts[:2] == ("system", "__pycache__") and rel_parts[2].endswith(".pyc"):
        st = path.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
    return False


def _clean_pycache(folder):
    """Safely remove user-owned __pycache__ directories and .pyc files inside APP."""
    uid = os.getuid()
    for cache_dir in (folder / "__pycache__", folder / "system" / "__pycache__"):
        if not os.path.lexists(cache_dir):
            continue
        try:
            cst = cache_dir.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(cst.st_mode) or cst.st_uid != uid:
            continue
        with suppress(OSError):
            for item in list(cache_dir.iterdir()):
                try:
                    ist = item.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(ist.st_mode) and ist.st_uid == uid and ist.st_nlink == 1 and item.name.endswith(".pyc"):
                    item.unlink()
            cache_dir.rmdir()


def executable(path):
    try:
        return Path(path).is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _terminal_escalator():
    for path in ("/usr/bin/sudo", "/usr/bin/run0", "/usr/bin/doas", "/usr/sbin/doas"):
        if executable(path):
            return path
    return None


def approval_route(*, preview, graphical):
    """Check only the actual helpers (sudo, run0, doas, pkexec). A file cannot establish consent."""
    terminal_bin = _terminal_escalator()
    terminal = terminal_bin is not None
    window = executable("/usr/bin/pkexec")
    if not terminal and not window:
        raise ValueError("Administrator approval is needed. Check run0, doas, sudo or pkexec, or ask someone you trust for help.")
    if not preview:
        if graphical and not window:
            raise ValueError("Graphical approval needs pkexec. Run setup in a terminal with --terminal.")
        if not graphical and not terminal:
            raise ValueError("Terminal approval needs sudo, run0, or doas. Open graphical setup or ask someone you trust for help.")
    if not window:
        tool_name = Path(terminal_bin).name if terminal_bin else "sudo"
        return f"Administrator approval needs {tool_name}. Run setup in a terminal with --terminal."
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


SUPPORT_HEADING = "Ways to give"
SUPPORT_CTA = (
    "HearthAV is free, open-source Linux security built for everyone. "
    "If it helps protect your computer, please consider giving back:"
)
SUPPORT_LINKS = (
    ("GitHub Sponsors", "https://github.com/sponsors/Adri6336"),
    ("Buy Me a Coffee", "https://buymeacoffee.com/spacecowgoesmoo"),
    ("Cash App ($TechPriest49)", "https://cash.app/$TechPriest49"),
    ("Donate directly to RAINN", "https://give.rainn.org/donate"),
)


def terminal_links_ok(stream=None):
    """Return True when the output stream is an interactive terminal supporting OSC 8 links."""
    target = sys.stdout if stream is None else stream
    isatty = getattr(target, "isatty", None)
    try:
        if not callable(isatty) or not isatty():
            return False
    except (OSError, ValueError):
        return False
    term = (os.environ.get("TERM") or "").strip().lower()
    if term in ("", "dumb", "linux") or os.environ.get("NO_COLOR"):
        return False
    return True


def _osc8_link(text, url, *, clickable=False):
    return f"\x1b]8;;{url}\x1b\\{text}\x1b]8;;\x1b\\" if clickable else text


def support_text(*, clickable=False):
    """Format the Ways to give callout in plain ASCII or OSC 8 clickable terminal links."""
    def fmt_entry(label, url):
        return f"      {_osc8_link(label, url, clickable=clickable)}: {_osc8_link(url, url, clickable=clickable)}"

    dev_links = [fmt_entry(label, url) for label, url in SUPPORT_LINKS[:3]]
    rainn_label, rainn_url = SUPPORT_LINKS[3]
    lines = [
        SUPPORT_HEADING,
        SUPPORT_CTA,
        "  - Support HearthAV development:",
        *dev_links,
        "  - Support victims of abuse and violation:",
        fmt_entry(rainn_label, rainn_url),
    ]
    return "\n".join(lines)


def support_pango_lines():
    """Return static Pango markup bullet lines with clickable links for GTK 3."""
    return (
        '• Support <b>HearthAV development</b> via '
        '<a href="https://github.com/sponsors/Adri6336">GitHub Sponsors</a>, '
        '<a href="https://buymeacoffee.com/spacecowgoesmoo">Buy Me a Coffee</a>, or '
        '<a href="https://cash.app/$TechPriest49">Cash App ($TechPriest49)</a>.',
        '• Support <b>victims of abuse and violation</b> by '
        '<a href="https://give.rainn.org/donate">donating directly to RAINN</a>.',
    )


class Guide:
    def __init__(self, terminal):
        self.ui = None
        self.progress = None
        if not terminal and (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
            self.ui = shutil.which("zenity", path=PATH) or shutil.which("kdialog", path=PATH)

    def message(self, text, *, action=None, error=False, attention=False, fresh_install=False, support=False):
        self.finish()
        print_status(text, error=error)
        show_support = bool(support and not error)
        if show_support:
            print_status("\n" + support_text(clickable=terminal_links_ok(sys.stdout)))
        if fresh_install and not (error or attention):
            voices.play("install-ready")
        if self.ui:
            text = "\n".join(textwrap.fill(line, width=65) for line in dialog_text(text).splitlines())
            if show_support:
                wrapped_support = "\n".join(
                    textwrap.fill(
                        line,
                        width=65,
                        subsequent_indent="        " if line.startswith("      ") else "    " if line.startswith("  ") else "",
                        break_long_words=False,
                        break_on_hyphens=False,
                    )
                    for line in dialog_text(support_text(clickable=False)).splitlines()
                )
                text += "\n\n" + wrapped_support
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

    def log(self, text):
        for line in str(text).splitlines():
            clean = _safe_log_line(line)
            if clean:
                print_status(clean)

    def step(self, text, percent=None):
        prefix = f"[{int(round(percent)):>3d}%] " if percent is not None else ""
        print_status(prefix + text)
        if not self.ui:
            return
        text = dialog_text(text)
        if self.ui.endswith("zenity"):
            if not self.progress:
                args = [self.ui, "--progress", "--title=HearthAV setup", "--width=460",
                        "--auto-close", "--no-cancel"]
                if percent is None:
                    args.append("--pulsate")
                self.progress = subprocess.Popen(args, stdin=subprocess.PIPE, text=True)
            try:
                if percent is not None:
                    self.progress.stdin.write(f"{max(0, min(99, int(round(percent))))}\n")
                self.progress.stdin.write("# " + text + "\n")
                self.progress.stdin.flush()
            except BrokenPipeError:
                self.progress = None
                raise ValueError("The progress window closed. Run setup again to continue.") from None
        else:
            subprocess.run([self.ui, "--title", "HearthAV setup", "--passivepopup", prefix + text, "8"])

    def finish(self):
        if self.progress:
            job, self.progress = self.progress, None
            job.stdin.close()
            job.wait(timeout=10)


class FreshClamBusy(ValueError):
    """Another FreshClam updater already holds the database lock."""


def native_plan(kind, unified=False, *, missing_fn, wait_update_plan_fn):
    """Update only ClamAV and its updater, plus missing desktop dependencies.

    The development package pulls in its matching runtime library. Naming
    these packages explicitly also upgrades an already complete installation.
    """
    packages = missing_fn(kind, unified)
    if kind == "apt":
        engine = ("libclamav-dev", "clamav-freshclam")
    elif kind == "pacman":
        engine = ("clamav",)
    elif kind == "zypper":
        engine = ("clamav-devel", "clamav")
    else:
        engine = ("clamav-devel", "clamav-freshclam")
    present = [name for name in engine if name not in packages]
    if kind == "apt":
        apt = setup_apt.command()
        commands = [[*apt, "update"], [*apt, "-y", "--no-remove", "install", *packages, *present]]
    elif kind == "pacman":
        commands = []
        to_install = [*packages, *present]
        if to_install:
            commands.append(["/usr/bin/pacman", "-Sy", "--needed", "--noconfirm", *to_install])
    elif kind == "zypper":
        commands = []
        if packages:
            commands.append(["/usr/bin/zypper", "--non-interactive", "install", *packages])
        if present:
            commands.append(["/usr/bin/zypper", "--non-interactive", "update", *present])
    else:
        commands = []
        if packages:
            commands.append(["/usr/bin/dnf", "-y", "--refresh", "install", *packages])
        # An empty DNF upgrade would update the entire distribution.
        if present:
            commands.append(["/usr/bin/dnf", "-y", "--refresh", "upgrade", *present])
    installing_freshclam = any(p in packages for p in ("clamav-freshclam", "clamav"))
    commands.extend(wait_update_plan_fn(installing=installing_freshclam))
    return packages, commands


def update_plan(*, installing=False, read_units_fn=None):
    # Debian 13 can enable BOTH the daemon and the boot/daily job on package
    # installation. They compete for the same log lock, including at reboot.
    units = (read_units_fn or read_units)()
    daemon, timer, once = units[UPDATER], units[TIMER], units[ONCE]
    daemon_name = daemon.name or UPDATER
    timer_name = timer.name or TIMER
    once_name = once.name or ONCE
    jobs = [
        (timer_name if unit == TIMER else once_name)
        for unit in (TIMER, ONCE)
        if units[unit].enabled
    ]
    if timer.active and not timer.enabled:
        raise ValueError("A temporary FreshClam timer is active. Check its schedule before trying again.")
    if once.active and not once.enabled and (daemon.enabled or not timer.active):
        raise FreshClamBusy("A FreshClam update is in progress. Let it finish before trying again.")
    if daemon.enabled and jobs:
        return [[SYSTEMCTL, "disable", "--now", *jobs],
                [SYSTEMCTL, "start", daemon_name]]
    if jobs:
        # Keep a working distribution timer. Don't start a second downloader.
        if daemon.active or not timer.active:
            raise ValueError("Check the scheduled FreshClam updater and any competing services before trying again.")
        problems = guard.definitions()
        if problems:
            # On a fresh Debian 13 timer-only host, the timer is active while initial
            # databases are still missing. Trigger the oneshot service once instead of
            # failing setup or starting a competing daemon.
            if any(issue.endswith("_database_missing") for issue in problems):
                if once.active:
                    raise FreshClamBusy("A FreshClam update is in progress. Let it finish before trying again.")
                if once.available:
                    return [[SYSTEMCTL, "start", once_name]]
            raise ValueError("Check the scheduled FreshClam updater and any competing services before trying again.")
    elif not daemon.available and not installing:
        raise ValueError("The FreshClam daemon is missing or masked. Check the system updater before trying again.")
    elif not (daemon.enabled and daemon.active):
        return [[SYSTEMCTL, "enable", "--now", daemon_name]]
    return []


def _ready_definition_summary(folder=Path("/var/lib/clamav")):
    ready = 0
    parts = []
    for base in ("main", "daily", "bytecode"):
        found = None
        for ext in (".cvd", ".cld"):
            p = folder / (base + ext)
            try:
                st = p.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                    found = (p.name, st.st_size / (1024 * 1024))
                    break
            except OSError:
                continue
        if found:
            ready += 1
            parts.append(f"{found[0]} ({found[1]:.1f} MiB)")
        else:
            parts.append(f"{base} (pending)")
    return ready, ", ".join(parts)


def _authorization(guide):
    if guide.ui:
        return ["/usr/bin/pkexec"]
    # The live source installer has already prompted and owns the terminal.
    tool = _terminal_escalator() or "/usr/bin/sudo"
    if tool == "/usr/bin/run0":
        return ["/usr/bin/run0", f"--setenv=HEARTH_RUN0_UID={os.getuid()}", "--"]
    if Path(tool).name == "doas":
        return [tool, "--"]
    if os.environ.get("HEARTH_NONINTERACTIVE_SUDO") == "1":
        return ["/usr/bin/sudo", "-n", "--"]
    return ["/usr/bin/sudo", "--"]


_MINT_LEASE_PY = (
    "import hashlib,hmac,json,os,re,secrets,stat,sys,time;"
    "act,uid=sys.argv[1],int(sys.argv[2]);"
    "o=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC;"
    "bfd=os.open('/proc/sys/kernel/random/boot_id',o);bid=os.read(bfd,64).decode('ascii').strip().lower();os.close(bfd);"
    "assert re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',bid);"
    "fd=os.open('/var/lib/hearthav-installer-seal/lease.key',o);"
    "st=os.fstat(fd);"
    "assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and (st.st_mode&0o077)==0 and 16<=st.st_size<=4096;"
    "key=os.read(fd,st.st_size+1);os.close(fd);assert len(key)==st.st_size;"
    "now=time.clock_gettime_ns(time.CLOCK_BOOTTIME);"
    "body={'uid':uid,'action':act,'boot_id':bid,'issued_boot_ns':now,'expires_boot_ns':now+120*10**9,'nonce':secrets.token_hex(16)};"
    "raw=json.dumps(body,sort_keys=True,separators=(',',':')).encode('ascii');"
    "body['mac']=hmac.new(key,raw,hashlib.sha256).hexdigest();"
    "print(json.dumps(body,sort_keys=True))"
)


def mint_maintenance_lease(auth, action, uid, *, python_bin="/usr/bin/python3"):
    """Mint a root-signed lease via stdout and write it unprivileged (0600) with zero root writes in user dirs."""
    import atexit
    import tempfile
    if action not in ("update", "uninstall", "purge"):
        raise ValueError("Unsupported maintenance lease action")
    res = subprocess.run(
        [*auth, python_bin, "-IBS", "-c", _MINT_LEASE_PY, action, str(int(uid))],
        cwd="/", capture_output=True, text=True, timeout=60,
    )
    import json as _json
    try:
        parsed_lease = _json.loads(res.stdout) if res.returncode == 0 else None
    except ValueError:
        parsed_lease = None
    if not isinstance(parsed_lease, dict):
        raise ValueError("Couldn’t authorize a root maintenance lease for HearthAV core.")
    fd, path = tempfile.mkstemp(prefix=".hearthav-lease-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((res.stdout.strip() + "\n").encode("utf-8"))
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
    except OSError:
        with suppress(OSError):
            os.unlink(path)
        raise
    atexit.register(lambda p=path: Path(p).unlink(missing_ok=True))
    return path


def maybe_mint_standalone_lease(
    guide,
    auth,
    action,
    wall,
    gate,
    *,
    start=True,
    transactional=False,
    python_bin="/usr/bin/python3",
):
    """Mint a standalone terminal maintenance lease when root seal is armed and no lease is pre-supplied (RC-56)."""
    if (
        os.environ.get("HEARTH_MAINTENANCE_LEASE", "").strip()
        or getattr(guide, "ui", False)
        or os.environ.get("HEARTH_NONINTERACTIVE_SUDO") == "1"
        or not os.path.lexists("/var/lib/hearthav-installer-seal/lease.key")
    ):
        return None
    uid = os.getuid()
    if action == "remove":
        return mint_maintenance_lease(auth, "uninstall", uid, python_bin=python_bin)
    if action == "install" and os.path.lexists(core.RECEIPT):
        if start and not transactional and core._is_monotonic_protection_upgrade(uid, [wall, gate]):
            return None
        return mint_maintenance_lease(auth, "update", uid, python_bin=python_bin)
    return None


@contextmanager
def native_transaction(guide, commands):
    # The source wrapper starts some of these services before it builds the
    # bundle. It owns the earlier snapshot and still has its sudo ticket.
    if not commands or os.environ.get("HEARTH_SOURCE_INSTALL") == "1":
        yield
        return
    before = setup_rollback.services()
    try:
        yield
    except BaseException as exc:
        warnings = []
        setup_rollback.restore_services(before, _authorization(guide), warnings.append)
        if any(command[0] != SYSTEMCTL for command in commands):
            warnings.append("Distribution package updates and threat databases may remain.")
        if warnings:
            raise ValueError(f"{exc} " + " ".join(warnings)) from exc
        raise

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
        import preferences_store
        result = dict(bash_inspector=self.inspector, auto_quarantine=self.quarantine,
                      pause_process=self.pause, immune_heal=self.immune_heal)
        was_enhanced = all(self.expected[key] == value for key, value in preferences.ENHANCED.items())
        if self.enhanced:
            result.update(preferences.ENHANCED)
        elif self.immune_heal and (not self.saved or was_enhanced):
            result.update(preferences_store.QUIET_SHIELD)
        elif was_enhanced:
            result.update({key: preferences.DEFAULTS[key] for key in preferences.ENHANCED})
        if self.pause or self.immune_heal:
            result["watch_processes"] = True
        return result

    def describe(self):
        parts = []
        if self.enhanced:
            parts.append("Enhanced monitoring uses higher sensitivity, deeper checks and more power.")
        elif self.immune_heal:
            parts.append("Quiet Shield uses calm balanced monitoring with desktop-safe kernel hardening.")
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
            parts.append("Active immune healing (HearthImmune) uses reversible process containment. "
                         "It can slow or pause an app until you release it. With additional evidence it can "
                         "stop processes and restore selected documents. Unsaved work can be lost. "
                         "Use 'hearthav immune status' to find incident IDs for thaw or undo.")
        return " ".join(parts)


QUIET_SHIELD_SUMMARY = (
    "Quiet Shield guided default: Balanced monitoring, HearthImmune graduated healing, "
    "HearthWall autonomous mode (when BPF LSM is active), HearthGate enforce mode on ~/Downloads, "
    "and desktop-safe kernel sysctl hardening (90-hearthav-quiet-shield.conf)."
)


def quiet_shield_summary():
    """Return the human-readable Quiet Shield guided preset summary."""
    return QUIET_SHIELD_SUMMARY


def quiet_shield_options(available, *, can_gate=True, wall_allowed=None, desktop=False):
    """Build guided Quiet Shield Options honoring host BPF LSM and Downloads eligibility."""
    if not available:
        return Options(False, True, desktop, "off", "off")
    if wall_allowed is None:
        wall = core.QUIET_SHIELD_WALL
    elif core.QUIET_SHIELD_WALL in wall_allowed:
        wall = core.QUIET_SHIELD_WALL
    elif "shadow" in wall_allowed:
        wall = "shadow"
    else:
        wall = "off"
    gate = core.QUIET_SHIELD_GATE if can_gate else "off"
    return Options(True, True, desktop, wall, gate)


def build_desktop_parser(description):
    """Build the command-line parser for setup_desktop.py."""
    import argparse
    parser = argparse.ArgumentParser(description=description)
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
    add_protection_args(parser)
    parser.add_argument("--terminal", action="store_true", help="use text prompts instead of windows")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="accept the installation plan without prompting (only with --terminal)")
    return parser


def describe_native_plan(kind, before, options, packages, plans, *, check=False, graphical=False):
    """Build the human-readable native installation plan summary."""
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
        details += "\nHearthWall · " + {"off": "Off.", "shadow": "Observe network activity.",
            "autonomous": "Limit high-risk connections after a blocking firewall profile is confirmed."}[options.wall]
    if options.unified and (options.gate != "off" or before.gate != "off"):
        details += "\nHearthGate · " + {"off": "Off.", "shadow": "Review direct launches from ~/Downloads.",
            "enforce": "Check direct launches from ~/Downloads and block high-confidence findings."}[options.gate]
    if before.unified and not options.unified:
        details += " Setup will remove the unified core and any HearthAV firewall rules."
    if plans or before.unified or options.unified or options.offline or options.rescue:
        details += "\n" + approval_route(preview=check, graphical=graphical)
    if options.offline or options.rescue:
        details += "\nHearthAV Rescue installs automatically and saves a bootable ISO in ~/HearthAV-Rescue/."
    if packages:
        details += "\nSoftware to install, plus any required extras\n" + ", ".join(packages) + "."
    return details


def add_protection_args(parser):
    """Register boolean protection toggles and --quiet-shield on setup_desktop's parser."""
    import argparse
    for name, help_text in (
        ("quiet-shield", "apply Quiet Shield guided defaults (Autonomous Wall, Enforce Gate, HearthImmune)"),
        ("enhanced", "higher sensitivity and more frequent checks"),
        ("inspector", "review copied shell commands locally"),
        ("auto-quarantine", "quarantine twice-confirmed downloads"),
        ("pause-process", "briefly pause matching programs after two scans"),
        ("immune-heal", "enable HearthImmune live behavioral containment, shadow recovery and 'hearthav immune' CLI"),
    ):
        parser.add_argument("--" + name, action=argparse.BooleanOptionalAction, help=help_text)
    parser.add_argument(
        "--no-sysctl",
        action="store_true",
        help="skip installing the /etc/sysctl.d/90-hearthav-quiet-shield.conf drop-in",
    )
    parser.add_argument(
        "--desktop-theme",
        choices=("xp", "classic"),
        default=None,
        help="default desktop theme on fresh install (xp or classic; upgrades keep saved theme)",
    )


def seed_default_desktop_theme(args=None):
    """Seed ~/.config/hearthav/theme to Luna XP on fresh installs without overwriting saved themes."""
    theme = getattr(args, "desktop_theme", None) or desktop_choices.DEFAULT_INSTALLED_THEME
    with suppress(OSError, ValueError):
        return desktop_choices.seed_installed_theme(theme)
    return False


def apply_quiet_shield_args(
    options,
    args,
    *,
    available=True,
    wall_options_fn=None,
    gate_eligible_fn=None,
    installed=None,
):
    """Apply --quiet-shield guided defaults on fresh installs while preserving saved opt-outs on upgrades."""
    if not getattr(args, "quiet_shield", False):
        return options
    if getattr(args, "scanner_only", False) or getattr(args, "no_unified", False):
        return options
    if installed is None:
        home = Path.home()
        existing = (
            (home / ".local/state/hearthav-desktop/preferences.json").is_file()
            or (home / ".local/share/hearthav-desktop/.desktop-install").is_file()
        )
    else:
        existing = bool(installed)
    if available and options.unified:
        if getattr(args, "wall", None) is None and not (existing and options.wall == "off"):
            allowed = wall_options_fn()[0] if wall_options_fn is not None else (core.QUIET_SHIELD_WALL,)
            if core.QUIET_SHIELD_WALL in allowed:
                options.wall = core.QUIET_SHIELD_WALL
            elif "shadow" in allowed:
                options.wall = "shadow"
        if getattr(args, "gate", None) is None and not (existing and options.gate == "off"):
            if gate_eligible_fn is None or gate_eligible_fn():
                options.gate = core.QUIET_SHIELD_GATE
        if not getattr(args, "no_sysctl", False):
            options.quiet_shield_sysctl = True
    return options


@dataclass
class Options:
    unified: bool = False
    watch: bool = False
    desktop: bool = False
    wall: str = "off"
    gate: str = "off"
    # The desktop protection profile is applied separately from the core modes.
    protection: Protection | None = field(default=None, compare=False, repr=False)
    offline: bool = field(default=False, compare=False, repr=False)
    rescue: bool = field(default=False, compare=False, repr=False)
    quiet_shield_sysctl: bool = field(default=False, compare=False, repr=False)
    notes: list = field(default_factory=list, compare=False, repr=False)
    warnings: list = field(default_factory=list, compare=False, repr=False)

def launcher_path():
    return Path.home() / ".local/bin/hearthav"


def _install_dir(folder, created):
    """Record only directories we actually create, including missing parents."""
    check_folder(folder)
    if os.path.lexists(folder):
        return
    _install_dir(folder.parent, created)
    folder.mkdir()
    if created is not None:
        created.append((folder, identity(folder.lstat())[:2]))


def _remove_empty_dir(folder, original):
    check_folder(folder)
    try:
        if identity(folder.lstat())[:2] == original:
            folder.rmdir()
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY):
            raise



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

def _app_contents(folder):
    return {path.relative_to(folder): identity(path.lstat()) for path in folder.rglob("*")}


def systemd_boot_ready(loader_efivar):
    """Verify UEFI boot with systemd-boot (LoaderInfo efivar or bootctl is-installed)."""
    if not Path("/sys/firmware/efi/efivars").is_dir() or not Path("/usr/bin/bootctl").is_file():
        return False
    if loader_efivar.exists():
        return True
    try:
        res = subprocess.run(
            ["/usr/bin/bootctl", "is-installed"],
            env={"PATH": PATH, "LC_ALL": "C"}, cwd="/", timeout=5,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def background_warning(running_watch_fn):
    """Refresh the startup observation after any final core transaction."""
    import events
    try:
        data = running_watch_fn()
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


def completion(options, *, activation_only=False, background_warning_fn=None):
    """Installation has committed. Separate that result from current service observations."""
    text = ("BPF LSM protection is active." if activation_only
            else "HearthAV was installed. The scanner passed its test.")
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
        if warning := background_warning_fn():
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

def _source_result(options):
    """Report the choices actually committed by the GUI to the source installer."""
    if os.environ.get("HEARTH_SOURCE_INSTALL") != "1":
        return
    path = Path(os.environ.get("HEARTH_RESULT", ""))
    if not path.is_absolute():
        return
    profile = options.protection
    gate_code = {"off": 0, "enforce": 1, "shadow": 2}.get(options.gate, 0) if options.unified else 0
    flags = (options.unified, options.watch, options.rescue, options.desktop,
             profile and profile.enhanced, profile and profile.inspector,
             profile and profile.quarantine, profile and profile.pause,
             profile and profile.immune_heal)
    fields = [*(int(bool(flag)) for flag in flags), gate_code]
    try:
        write_new_entry(path, (" ".join(str(value) for value in fields) + "\n").encode())
    except (OSError, ValueError) as exc:
        options.warnings.append(f"Setup couldn’t report your choices to the source installer. {exc}")


def _defer_install_chime():
    """Hand off the terminal fresh-install chime so the source wrapper plays it at 100%."""
    if os.environ.get("HEARTH_SOURCE_INSTALL") != "1":
        return False
    raw = os.environ.get("HEARTH_CHIME_FILE", "")
    path = Path(raw) if raw else None
    if path is None or not path.is_absolute():
        return False
    try:
        write_new_entry(path, b"install-ready\n")
        return True
    except (OSError, ValueError):
        return False


def core_guard_active(*, kernel_cfg=None):
    """Return True when hearthd is configured in guarded BPF LSM mode (protected_disk active)."""
    cfg = (core.CONFIG / "kernel") if kernel_cfg is None else Path(kernel_cfg)
    if kernel_cfg is None and core.CONFIG == Path("/etc/hearthd"):
        try:
            if str(Path.home()) != pwd.getpwuid(os.getuid()).pw_dir:
                return False
        except KeyError:
            return False
    try:
        fd = os.open(cfg, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            raw = os.read(fd, 32)
        finally:
            os.close(fd)
    except OSError:
        return False
    return raw.strip() == b"guarded"


def _core_already_activated(before, wall, gate):
    """Return True when hearthd is already live in BPF LSM mode with the requested defenses."""
    if not before.unified or before.wall != wall or before.gate != gate:
        return False
    try:
        fd = os.open(core.CONFIG / "kernel", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if stream.read(16) not in (b"lsm\n", b"guarded\n"):
                return False
    except OSError:
        return False
    import core_alerts
    status = core_alerts.current_status()
    if status.get("mode") not in ("lsm", "guarded") or status.get("partial") is not False:
        return False
    for key, selected in (("wall", wall), ("gate", gate)):
        if selected == "off":
            continue
        report = status.get(key) or {}
        if not report.get("active") or not report.get("healthy"):
            return False
        if key == "wall" and selected == "autonomous" and report.get("mode") not in ("autonomous", "shadow"):
            return False
        if key != "wall" and report.get("mode") != selected:
            return False
    return True
