# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged offline Rescue controls and report viewer. All scans run outside GTK."""
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import threading
import time

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango
import alloy
import offline_report as reports
import rescue_power_therm
import voices

HELPER = Path("/usr/lib/hearthav-offline/host.py")
RESCUE = Path("/usr/lib/hearthav-rescue-image/initrd.img")
RESCUE_KERNEL = Path("/usr/lib/hearthav-rescue-image/vmlinuz")
SECURE_BOOT = Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
LOADER_INFO = Path("/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
EFIVARS = Path("/sys/firmware/efi/efivars")
AUTH = Path("/usr/bin/pkexec")
RUN_TIMEOUT = 180
NORMAL_BOOT = ("Restart normally before preparing another offline scan. "
               "Your saved report will still be available after you sign in.")
GRUB_GUIDANCE = ("Automatic one-time Rescue staging requires UEFI with systemd-boot "
                 "(dracut, mkinitcpio and GRUB2 are not supported for automatic staging). "
                 "Boot the HearthAV Debian Live Rescue USB ISO (HearthAV-Rescue-amd64.iso) instead.")
SUPPORTED_ROOT_FS = frozenset(("ext4", "btrfs", "xfs"))


def power_readiness_summary(battery=None):
    """Return a concise zero-idle power/battery readiness line for the desktop Rescue card."""
    batt = battery if battery is not None else rescue_power_therm.sample_battery_state()
    if batt.on_ac:
        state = "AC power · Full Deep recommended"
    elif batt.capacity_pct is not None:
        rec = "Quick Forensic recommended" if batt.capacity_pct < 50 else "Full Deep available"
        est = f" (~{batt.est_minutes_remaining:.0f} min left)" if batt.est_minutes_remaining is not None else ""
        state = f"Battery {batt.capacity_pct}%{est} · {rec}"
    else:
        state = "Battery power · auto-checkpoint enabled"
    return f"Idle overhead: 0.0 J/hr (on-request only)   ·   {state}"


def root_fstype():
    """Return the mounted root filesystem type (e.g. 'ext4', 'btrfs', 'xfs'), or None if unavailable."""
    try:
        kind = subprocess.check_output(
            ["/usr/bin/findmnt", "-nro", "FSTYPE", "/"],
            timeout=3, cwd="/", stderr=subprocess.DEVNULL, text=True,
        ).strip()
        return kind or None
    except (ValueError, OSError, subprocess.SubprocessError):
        return None


def unsupported_root_fs_message(kind):
    fs = reports.text(str(kind), 24)
    return (f"Root filesystem is {fs}. HearthAV Debian Live Rescue currently scans ext4, btrfs, and xfs volumes "
            f"(plain, LUKS, or linear LVM) read-only; {fs} root volumes are not yet supported.")


def secure_boot_enabled():
    try:
        data = SECURE_BOOT.read_bytes()
        return len(data) >= 5 and data[4:] != b"\x00"
    except OSError:
        return False


def rescue_image_installed():
    default_rescue = Path("/usr/lib/hearthav-rescue-image/initrd.img")
    kernel = RESCUE_KERNEL if RESCUE == default_rescue else RESCUE.parent / "vmlinuz"
    return RESCUE.is_file() and kernel.is_file()


def systemd_boot_active():
    """Return True when UEFI systemd-boot is the active boot loader."""
    try:
        data = LOADER_INFO.read_bytes()
        if len(data) > 4:
            text = data[4:].decode("utf-16-le", errors="ignore").rstrip("\0")
            return text.startswith("systemd-boot ")
    except OSError:
        pass
    try:
        out = subprocess.check_output(
            ["/usr/bin/bootctl", "status"],
            cwd="/", timeout=3, stderr=subprocess.DEVNULL, text=True,
        )
        return "Product: systemd-boot" in out
    except (OSError, subprocess.SubprocessError):
        return False


def from_offline_boot():
    # LoaderEntrySelected still names the temporary entry after collection.
    # This is only a UI hint. The privileged helper checks the loader itself.
    try:
        args = Path("/proc/cmdline").read_bytes().split()
        return any(arg.startswith((b"hearthav.scan=", b"hearthav.rescue=")) for arg in args)
    except OSError:
        return False


def label(content="", role=None):
    item = alloy.keep_name(Gtk.Label(label=content, xalign=0))
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(70)
    if role:
        alloy.style(item, role)
    return item


def count(n, singular, plural=None):
    noun = singular if n == 1 else plural or singular + "s"
    return f"{n:,} {noun}"


def detail(item):
    # Recovery keys include a volume name. On this root-only scan root/root/a
    # is the Linux file /root/a. Keep the original key in the exported JSON.
    path = item["path"]
    if path.startswith("root/"):
        path = path[4:]
    return reports.text(path, 1024) + "\n" + reports.text(item["reason"], 1024)


def row(parent, vertical=False, space=8, pad=0, style=None):
    item = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
                   spacing=space)
    if style:
        alloy.style(item, style)
    if pad:
        item.set_border_width(pad)
    parent.pack_start(item, False, False, 0)
    return item


def button(parent, name, callback, primary=False):
    item = Gtk.Button(label=name)
    if primary:
        alloy.style(item, "primary")
    item.connect("clicked", callback)
    parent.add(item)
    return item


def platform_issue(home_only, *, rescue_installed=None, sb_on=None, bootloader_ok=None, root_fs=None):
    if home_only:
        return "The SteamOS sandbox cannot prepare a host startup scan."
    if bootloader_ok is None:
        bootloader_ok = EFIVARS.is_dir() and systemd_boot_active()
    if not bootloader_ok:
        return GRUB_GUIDANCE
    if not AUTH.is_file():
        return "Administrator authorization is unavailable. Check the desktop PolicyKit installation."
    if not HELPER.is_file():
        return ("Offline Rescue companion is not installed. Re-run ./install-hearthav.sh --install-rescue "
                "(or install HearthAV-Offline-amd64.deb), then click Refresh.")
    if rescue_installed is None:
        rescue_installed = rescue_image_installed()
    if not rescue_installed:
        return ("Debian Live Rescue image is missing. Re-run ./install-hearthav.sh --install-rescue "
                "(or install HearthAV-Rescue-amd64.deb), then click Refresh.")
    if sb_on is None:
        sb_on = secure_boot_enabled()
    if sb_on:
        return ("UEFI Secure Boot is enabled. Temporarily disable Secure Boot in UEFI firmware settings "
                "to stage one-time Debian Live Rescue, or boot HearthAV-Rescue-amd64.iso from a USB drive.")
    if root_fs is None:
        root_fs = root_fstype()
    if root_fs and root_fs not in SUPPORTED_ROOT_FS:
        return unsupported_root_fs_message(root_fs)
    return ""


def system_volume():
    try:
        kind = root_fstype()
        if not kind:
            return "System volume   /    Size unavailable", None
        info = os.statvfs("/")
        size = info.f_blocks * info.f_frsize / 1024**3
        return f"System volume   /    {reports.text(kind, 16)}    ·    {size:,.1f} GiB", kind
    except (ValueError, OSError, subprocess.SubprocessError):
        return "System volume   /    Size unavailable", None


def command(action, request):
    if action not in ("rescue", "restart", "cancel"):
        raise ValueError("Unknown offline action")
    # No root execution of a desktop script, selected file or user-defined boot command.
    preparing = action == "rescue"
    if (preparing and request != "-") or (not preparing and
            not re.fullmatch("[a-f0-9]{32}", request)):
        raise ValueError("Invalid offline request")
    return [str(AUTH), "--disable-internal-agent", "/usr/bin/python3", "-IBS", str(HELPER), action, request]


def _private_copy(fd, filename, size):
    st = os.fstat(fd)
    named = os.lstat(filename)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_nlink != 1 or st.st_size != size or not os.path.samestat(st, named)
            or st.st_ctime_ns != named.st_ctime_ns or st.st_mtime_ns != named.st_mtime_ns):
        raise OSError("Could not verify private report destination")
    return st


def save_copy(filename, raw):
    """Create a new private file and check its exact contents before acknowledging it."""
    fd = os.open(filename, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    written = None
    try:
        _private_copy(fd, filename, 0)
        data = memoryview(raw)
        offset = 0
        while offset < len(data):
            written_now = os.write(fd, data[offset:])
            if written_now <= 0:
                raise OSError("Report write stopped")
            offset += written_now
        written = _private_copy(fd, filename, len(data))
        os.fsync(fd)
        for start in range(0, len(data), 65536):
            block = data[start:start + 65536]
            if os.pread(fd, len(block), start) != block:
                raise OSError("Report readback failed")
        saved = _private_copy(fd, filename, len(data))
        if saved.st_ctime_ns != written.st_ctime_ns or saved.st_mtime_ns != written.st_mtime_ns:
            raise OSError("Report changed during export")
    except BaseException:
        # Only discard our own unsuccessful output, never a concurrent save.
        with suppress(OSError):
            current = os.lstat(filename)
            if (os.path.samestat(current, os.fstat(fd)) and current.st_nlink == 1
                    and (written is None or current.st_ctime_ns == written.st_ctime_ns
                         and current.st_mtime_ns == written.st_mtime_ns)):
                os.unlink(filename)
        raise
    finally:
        os.close(fd)


class Offline:
    def __init__(self, window, home_only):
        self.window = window
        self.home_only = home_only
        self.root = reports.STATE / str(os.getuid())
        self.view = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.request = ""
        self.rescue_ready = False
        self.rescue_available = False
        self.raw = None
        self.reading = False
        self._proc_lock = threading.Lock()
        self._active_proc = None
        self._active_cancel = None
        self._active_cancel_blocked = None

        panel = row(self.view, True, 0, style="panel")
        panel.add(alloy.caption("OFFLINE RECOVERY"))
        content = row(panel, True, pad=16, space=14)
        bezel = row(content, True, style="bezel")
        top = row(bezel, space=14, style="screen")
        top.add(alloy.shield(132))
        body = row(top, True, pad=12)
        body.set_valign(Gtk.Align.CENTER)
        top.set_child_packing(body, True, True, 0, Gtk.PackType.START)
        body.add(label("Check before Linux starts", "heading"))
        self.volume = alloy.style(label("", "measure"), "glow")
        body.add(self.volume)

        state = row(content, True, space=10)
        state.add(label("01  Prepare Debian Live Rescue    →    02  Restart to scan    →    03  Review saved report",
                        "eyebrow"))
        state.add(label("HearthAV Rescue boots an isolated Debian Live environment outside your installed OS to "
                        "inspect ext4, btrfs, xfs, LUKS, and linear LVM volumes read-only. Timeshift backup snapshots "
                        "are skipped automatically."))
        state.add(label("If you suspect firmware or boot tampering, boot HearthAV-Rescue-amd64.iso from "
                        "independently trusted USB recovery media.", "muted"))

        self.rescue_card = row(state, True, space=6, pad=12, style="card")
        head = Gtk.Box(spacing=8)
        head.pack_start(label("Debian Live Offline Recovery (HearthAV Rescue)", "smallhead"), True, True, 0)
        self.rescue_tag = label("", "tag")
        head.pack_end(self.rescue_tag, False, False, 0)
        self.rescue_card.add(head)
        self.rescue_desc = label(
            "Stage now, scan on your next restart. Boots into the full HearthAV Rescue graphical desktop "
            "with isolated LUKS disk unlock, drive selection, forensic-first scanning, and encrypted report return.",
            "muted",
        )
        self.rescue_card.add(self.rescue_desc)
        self.rescue_power = label(power_readiness_summary(), "muted")
        self.rescue_card.add(self.rescue_power)

        state.add(Gtk.Separator())
        self.status = label("", "smallhead")
        self.message = label("", "muted")
        state.add(self.status)
        state.add(self.message)
        self.progress = Gtk.ProgressBar()
        self.progress.set_show_text(True)
        self.progress.set_no_show_all(True)
        state.add(self.progress)
        controls = row(state)
        self.primary = button(controls, "Prepare Debian Live Rescue…", self.ask, True)
        self.cancel = button(controls, "Discard preparation…", self.discard)
        self.cancel.set_no_show_all(True)
        self.stop_run = button(controls, "Cancel", self.abort_run)
        self.stop_run.set_no_show_all(True)
        self.reload = button(controls, "Refresh", self.refresh)
        self.spinner = Gtk.Spinner()
        controls.add(self.spinner)
        self.recent = row(self.view, True, 0, style="panel")
        self.recent.add(alloy.caption("LAST OFFLINE REPORT"))
        self.body = row(self.recent, True, pad=16)
        self.body.add(label("Checking for a saved report…", "muted"))

    def _sync_primary_label(self):
        if self.request and self.rescue_ready:
            self.primary.set_label("Restart into Debian Live Rescue…")
        else:
            self.primary.set_label("Prepare Debian Live Rescue…")

    def refresh(self, *_):
        if self.window.offline_busy or self.reading:
            return
        self.reading = True
        self.cancel.set_sensitive(False)
        self.primary.set_sensitive(False)
        self.reload.set_sensitive(False)
        self.status.set_text("Checking startup and saved reports…")
        alloy.activity(self.spinner, True)

        def read():
            issue = ""
            pending = ""
            rescue = False
            raw = doc = None
            error = ""
            rescue_installed = False
            sb_on = False
            bootloader_ok = False
            root_fs = None
            try:
                rescue_installed = rescue_image_installed()
                sb_on = secure_boot_enabled()
                bootloader_ok = EFIVARS.is_dir() and systemd_boot_active()
                if not self.home_only:
                    description, root_fs = system_volume()
                    GLib.idle_add(self.volume.set_text, description)
                issue = platform_issue(
                    self.home_only,
                    rescue_installed=rescue_installed,
                    sb_on=sb_on,
                    bootloader_ok=bootloader_ok,
                    root_fs=root_fs,
                )
                try:
                    marker = json.loads(reports.read(self.root / "ready.json", 1024, os.getuid()))
                    if not isinstance(marker, dict) or not isinstance(marker.get("request"), str):
                        raise ValueError()
                    if not re.fullmatch("[a-f0-9]{32}", marker["request"]):
                        raise ValueError()
                    pending = marker["request"]
                    rescue = marker.get("rescue") is True
                except FileNotFoundError:
                    pass
                except (OSError, RecursionError, ValueError):
                    issue = "Cannot verify the pending request. " + (
                        "Ask your administrator to check offline storage." if self.window.managed else
                        "Check offline storage or ask someone you trust for help.")
                if not issue and not pending and from_offline_boot():
                    issue = NORMAL_BOOT
                try:
                    raw = reports.read(self.root / "latest.json", reports.MAX_REPORT, os.getuid())
                    doc = reports.decode(raw)
                except FileNotFoundError:
                    pass
                except (OSError, RecursionError, ValueError):
                    error = "Report unreadable or incomplete. No scan verdict is available."
            except Exception as exc:
                issue = "Could not check offline recovery status: " + reports.text(str(exc), 180)
            finally:
                GLib.idle_add(self.display, issue, pending, doc, raw, error,
                              rescue, rescue_installed, sb_on, bootloader_ok, root_fs)

        try:
            threading.Thread(target=read, daemon=True).start()
        except (OSError, RuntimeError):
            self.reading = False
            alloy.activity(self.spinner, False)
            self.reload.set_sensitive(True)
            self.status.set_text("Could not start status check")
            self.message.set_text("Background thread could not be started. Click Refresh to retry.")

    def display(self, issue, pending, doc, raw, error, rescue=True,
                rescue_installed=None, sb_on=None, bootloader_ok=None, root_fs=None):
        self.reading = False
        if self.window.closed:
            return
        if rescue_installed is None:
            rescue_installed = True if not issue else rescue_image_installed()
        if sb_on is None:
            sb_on = False if not issue else secure_boot_enabled()
        if bootloader_ok is None:
            bootloader_ok = True if not issue else (EFIVARS.is_dir() and systemd_boot_active())
        root_fs_unsupported = bool(root_fs and root_fs not in SUPPORTED_ROOT_FS)

        self.cancel.set_sensitive(True)
        self.stop_run.hide()
        self.stop_run.set_sensitive(True)
        alloy.activity(self.spinner, False)
        self.progress.hide()
        self.reload.set_sensitive(True)
        self.request = pending
        self.rescue_ready = bool(pending and rescue)
        self.rescue_available = bool(
            rescue_installed and not sb_on and bootloader_ok and not root_fs_unsupported and not issue
        )

        self.rescue_card.set_visible(not self.home_only)
        ctx = self.rescue_card.get_style_context()
        if self.rescue_available or self.rescue_ready:
            ctx.add_class("selected")
        else:
            ctx.remove_class("selected")

        power_lbl = getattr(self, "rescue_power", None)
        if power_lbl is not None:
            power_lbl.set_text(power_readiness_summary())
        if self.home_only:
            pass
        elif issue == NORMAL_BOOT:
            self.rescue_tag.set_text("◆  RESTART NEEDED")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(NORMAL_BOOT)
        elif not bootloader_ok:
            self.rescue_tag.set_text("○  UNSUPPORTED BOOTLOADER")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(GRUB_GUIDANCE)
        elif not rescue_installed:
            self.rescue_tag.set_text("○  RESCUE IMAGE MISSING")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(
                "Debian Live Rescue image is not installed. Re-run ./install-hearthav.sh --install-rescue "
                "(or install HearthAV-Rescue-amd64.deb), then click Refresh."
            )
        elif sb_on:
            self.rescue_tag.set_text("◆  SECURE BOOT ON")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(
                "Debian Live Rescue is installed, but UEFI Secure Boot is enabled. Temporarily disable "
                "Secure Boot in UEFI firmware settings to stage one-time Debian Live Rescue, or boot "
                "HearthAV-Rescue-amd64.iso from a USB drive."
            )
        elif root_fs_unsupported:
            self.rescue_tag.set_text("○  UNSUPPORTED FILESYSTEM")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(unsupported_root_fs_message(root_fs))
        elif issue:
            self.rescue_tag.set_text("○  SETUP NEEDED")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(issue)
        else:
            self.rescue_tag.set_text("✓  READY")
            alloy.tone(self.rescue_tag, "safe")
            self.rescue_desc.set_text(
                "Stage now, scan on your next restart. Boots into the full HearthAV Rescue graphical desktop "
                "(Debian Live) with isolated LUKS disk unlock, drive selection, forensic-first scanning, "
                "and encrypted report return."
            )

        self._sync_primary_label()
        legacy_pending = bool(pending and not rescue)
        can_prepare_or_restart = (
            (bool(pending) and self.rescue_ready and not issue)
            or (not pending and self.rescue_available)
        )
        self.primary.set_sensitive(can_prepare_or_restart)
        self.cancel.set_visible(bool(pending) and not issue)

        if issue == NORMAL_BOOT:
            self.status.set_text("Normal restart needed")
            self.message.set_text(NORMAL_BOOT)
        elif issue:
            self.status.set_text("Setup required")
            self.message.set_text(issue)
        elif legacy_pending:
            self.status.set_text("Legacy preparation found")
            self.message.set_text(
                "A legacy early-boot preparation is staged. Discard it and prepare Debian Live Rescue instead."
            )
        elif self.rescue_ready:
            self.status.set_text("Step 2: Ready to restart into Debian Live Rescue")
            self.message.set_text(
                "Debian Live Rescue is staged. Save your work, then click Restart into Debian Live Rescue. "
                "In Rescue, unlock your drive, scan, save the report, and restart."
            )
        else:
            self.status.set_text("Step 1: Prepare Debian Live Rescue")
            self.message.set_text(
                "Preparation stages a temporary one-time Debian Live Rescue entry on the EFI partition "
                "without restarting yet. Your normal Linux boot entry stays the default."
            )

        for child in self.body.get_children():
            child.destroy()
        self.raw = raw if doc else None
        self.view.reorder_child(self.recent, 0 if doc and not pending else 1)
        if pending:
            self.window.offline_link.set_label("Offline Rescue   ·   Prepared")
            self.window.offline_link.show()
        elif doc:
            self.window.offline_link.set_label("Offline report   ·   " + reports.verdict(doc))
            self.window.offline_link.show()
        elif error:
            self.window.offline_link.set_label("Offline Rescue   ·   Check report")
            self.window.offline_link.show()
        else:
            self.window.offline_link.hide()
        if not doc:
            self.body.add(label(error or "No offline report has been saved for this account.", "muted"))
        else:
            self.results(doc)
        self.body.show_all()

    def results(self, doc):
        if doc.get("origin") == "rescue":
            self.body.add(label("HearthAV Rescue    /    Debian Live", "badge"))
        title = label(reports.verdict(doc), "heading")
        alloy.report_tone(title, doc)
        self.body.add(title)
        self.body.add(label(reports.text(doc["finished_utc"]) + "    /    " + reports.text(doc["device"]), "muted"))
        if doc["status"] != "complete":
            self.body.add(label(reports.text(doc["message"]), "muted"))
        if doc["status"] == "complete" or doc.get("partial"):
            self.body.add(label("    ·    ".join((
                count(doc["submitted"], "file") + " checked", count(doc["matches"], "match", "matches"),
                f"{doc['reviews']:,} for review", count(doc["gaps"], "gap")))))
            self.body.add(label("    ·    ".join((
                count(doc["regular"], "regular file"), f"{doc['empty']:,} empty",
                count(doc["symlinks"], "link") + " and " +
                count(doc["special"], "special entry", "special entries") + " skipped")), "muted"))
            self.body.add(label("ClamAV {engine}    /    Database {database}    /    "
                                "{signatures:,} signatures".format(**doc["scanner"]), "muted"))
            try:
                updated = datetime.fromtimestamp(doc["scanner"]["db_time"], timezone.utc)
                started = datetime.fromisoformat(doc["started_utc"])
                ended = datetime.fromisoformat(doc["finished_utc"])
                minutes, seconds = divmod(max(0, int((ended - started).total_seconds())), 60)
                self.body.add(label(f"{minutes} min {seconds} s    ·    {doc['bytes']/1024**3:,.2f} GiB seen"
                                    f"    ·    Definitions {updated:%Y-%m-%d %H:%M} UTC", "muted"))
            except (ValueError, OSError, OverflowError, TypeError):
                pass
            if doc["matches"] or doc["reviews"] or doc["gaps"]:
                self.body.add(label("Keep flagged files closed. Review the findings and rescan any gaps. "
                                    "Treat names and reasons as untrusted text.", "muted"))
            elif doc["status"] == "complete" and doc["submitted"]:
                self.body.add(label("This scan covered one volume. Keep your system and backups up to date.", "muted"))
            known = []
            if doc.get("reference"):
                known.append(f"{doc['reference']:,} in the distribution reference image")
            if doc.get("sources"):
                known.append(f"{doc['sources']:,} in HearthAV build files")
            if known:
                self.body.add(label("Other indicators match " + " and ".join(known) +
                                    ". File paths, content and permissions also matched.", "muted"))
            for name, group in (("Matches", "matches"), ("Review", "reviews"), ("Coverage gaps", "gaps"),
                                ("Distribution indicators", "reference"), ("HearthAV build files", "sources")):
                items = doc.get("first_" + group)
                if not items:
                    continue
                expander = Gtk.Expander(label=f"{name}   ·   showing {len(items)} of {doc[group]:,}")
                area = Gtk.ScrolledWindow()
                area.set_min_content_height(165)
                details = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
                details.set_left_margin(9)
                details.set_right_margin(9)
                details.set_top_margin(8)
                details.set_bottom_margin(8)
                details.get_accessible().set_name(name)
                details.get_buffer().set_text("\n\n".join(detail(item) for item in items))
                area.add(details)
                expander.add(area)
                self.body.add(expander)
            if doc.get("crossview"):
                cv = doc["crossview"]
                cv_text = reports.text(f"Cross-view snapshot: {cv.get('status', 'unknown')}", 180)
                if cv.get("detected"):
                    cv_text += f" ({reports.text(str(cv.get('severity', 'HIGH')), 32)})"
                self.body.add(label(cv_text, "muted"))
            if doc.get("provenance"):
                prov = doc["provenance"]
                self.body.add(label(
                    reports.text(
                        f"Provenance: {prov.get('status', 'unknown')} · "
                        f"{prov.get('verified_files', 0):,} verified",
                        200,
                    ),
                    "muted",
                ))
            if doc.get("forensics"):
                fr = doc["forensics"]
                stages = fr.get("stages_run")
                if isinstance(stages, list) and stages:
                    self.body.add(label(
                        reports.text("Forensic stages run: " + ", ".join(str(s) for s in stages[:12]), 240),
                        "muted",
                    ))
            if doc.get("thermal_power"):
                tp = doc["thermal_power"]
                parts = []
                if tp.get("cpu_temp_c") is not None:
                    parts.append(f"CPU {tp['cpu_temp_c']:.0f}°C")
                if tp.get("nvme_temp_c") is not None:
                    parts.append(f"NVMe {tp['nvme_temp_c']:.0f}°C")
                if tp.get("on_ac") is True:
                    parts.append("AC")
                elif tp.get("battery_soc_pct") is not None:
                    parts.append(f"Battery {tp['battery_soc_pct']:.0f}%")
                if tp.get("governor"):
                    parts.append(str(tp["governor"]))
                if parts:
                    self.body.add(label(reports.text("Power & thermal: " + " · ".join(parts), 240), "muted"))
            if doc.get("epistemic_boundary"):
                eb = doc["epistemic_boundary"]
                notice = eb.get("firmware_boundary") or reports.FIRMWARE_BOUNDARY_NOTICE
                self.body.add(label(reports.text(notice, 600), "muted"))
                not_checked = eb.get("not_checked")
                if isinstance(not_checked, list) and not_checked:
                    self.body.add(label(
                        reports.text("Not checked: " + ", ".join(str(x) for x in not_checked[:12]), 320),
                        "muted",
                    ))
        self.body.add(label("Saved on this computer at " + str(self.root / "latest.json"), "muted"))
        digest = label("SHA-256   " + hashlib.sha256(self.raw).hexdigest(), "muted")
        digest.set_selectable(True)
        self.body.add(digest)
        button(row(self.body), "Save a private copy…", self.export)

    def export(self, *_):
        # GTK's modal loop can finish a refresh while the chooser is open.
        raw = self.raw
        if not raw:
            return
        dialog = Gtk.FileChooserDialog(title="Save offline report", transient_for=self.window,
                                       action=Gtk.FileChooserAction.SAVE)
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Save", Gtk.ResponseType.ACCEPT)
        dialog.set_current_name("HearthAV-offline.json")
        try:
            if dialog.run() != Gtk.ResponseType.ACCEPT:
                return
            filename = dialog.get_filename()
            if not filename:
                return
            save_copy(filename, raw)
            self.window.result.set_text("Saved a private copy of the offline report.")
            voices.play("report-saved")
        except FileExistsError:
            self.window.result.set_text("Choose a new filename to keep the existing report.")
        except OSError:
            self.window.result.set_text("Could not verify a private copy. Check the destination, space and permissions.")
        finally:
            dialog.destroy()

    def ask(self, *_):
        win = self.window
        if win.busy or win.job or win.offline_busy or win.network_busy:
            win.result.set_text("Please finish the current operation first.")
            return
        if self.request and self.rescue_ready:
            if win.confirm("Restart into HearthAV Rescue?",
                           "Save your work. All sessions will close. In Rescue, select your volume, unlock it "
                           "in the HearthAV unlock screen, and scan. Save the report and restart again to return.",
                           "Restart into Rescue"):
                self.run("restart")
            return
        if self.request:
            win.result.set_text("Discard the legacy preparation before preparing Debian Live Rescue.")
            return
        if not self.rescue_available:
            reason = platform_issue(self.home_only)
            win.result.set_text(
                reason or "Offline Rescue is not ready on this host. Click Refresh for details."
            )
            return
        if win.confirm("Prepare HearthAV Rescue (Debian Live)?",
                       "Stage the Debian Live image and a temporary boot entry on the EFI partition. "
                       "Rescue uses bundled definitions. The encrypted return report can contain private "
                       "filenames from other accounts. A separate confirmation restarts this computer.", "Prepare"):
            self.run("rescue")

    def discard(self, *_):
        if self.window.confirm("Discard the prepared scan?", "Remove only HearthAV’s temporary startup files.",
                               "Discard"):
            self.run("cancel")

    def _mark_waiting_privileged(self, status_text, message_text):
        if self.window.closed:
            return False
        self.stop_run.set_sensitive(False)
        self.status.set_text(status_text)
        self.message.set_text(message_text)
        return False

    def abort_run(self, *_):
        with self._proc_lock:
            ev = self._active_cancel
            blocked_ev = getattr(self, "_active_cancel_blocked", None)
            proc = self._active_proc
        if ev is not None:
            ev.set()
        if proc is not None and proc.poll() is None:
            self.stop_run.set_sensitive(False)
            try:
                proc.terminate()
            except PermissionError:
                if blocked_ev is not None:
                    blocked_ev.set()
                self.status.set_text("Waiting for privileged helper to finish…")
                self.message.set_text(
                    "Administrator action already started and cannot be terminated by this account. "
                    "Waiting for the privileged helper to finish safely…"
                )
            except OSError:
                self.message.set_text("Cancelling offline request…")
            else:
                self.message.set_text("Cancelling offline request…")

    def _update_progress(self, pct, message):
        if self.window.closed:
            return False
        self.message.set_text(message)
        if pct is not None:
            clamped = max(0, min(100, int(pct)))
            alloy.activity(self.progress, False)
            self.progress.set_fraction(clamped / 100.0)
            self.progress.set_text(f"{clamped}%")
        return False

    def run(self, action):
        try:
            cmd = command(action, self.request or "-")
        except ValueError as exc:
            self.status.set_text("Offline request rejected")
            self.message.set_text(reports.text(str(exc), 200))
            return

        cancel_event = threading.Event()
        cancel_blocked_event = threading.Event()
        with self._proc_lock:
            self._active_cancel = cancel_event
            self._active_cancel_blocked = cancel_blocked_event
            self._active_proc = None

        self.window.offline_busy = True
        for widget in (self.primary, self.cancel, self.reload):
            widget.set_sensitive(False)
        self.stop_run.set_sensitive(True)
        self.stop_run.show()
        alloy.activity(self.spinner, True)
        self.progress.show()
        self.progress.set_fraction(0.05)
        self.progress.set_text("5%  ·  Waiting for authorization")
        self.status.set_text({"rescue": "Preparing Debian Live Rescue…",
                              "restart": "Requesting a restart…",
                              "cancel": "Removing startup files…"}[action])
        self.message.set_text("Waiting for administrator authorization.")

        def work():
            ok = False
            message = "Administrator approval was cancelled or unavailable."
            proc = None
            try:
                proc = subprocess.Popen(
                    cmd, cwd="/",
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, close_fds=True,
                )
                with self._proc_lock:
                    self._active_proc = proc
                deadline = time.monotonic() + RUN_TIMEOUT
                buf = b""
                last_detail = ""
                fd = proc.stdout.fileno()
                os.set_blocking(fd, False)
                timed_out = False
                while True:
                    if cancel_event.is_set() and not cancel_blocked_event.is_set():
                        try:
                            proc.terminate()
                        except PermissionError:
                            cancel_blocked_event.set()
                            GLib.idle_add(
                                self._mark_waiting_privileged,
                                "Waiting for privileged helper to finish…",
                                "Administrator action already started and cannot be terminated by this account. "
                                "Waiting for the privileged helper to finish safely…",
                            )
                        except OSError:
                            break
                        else:
                            break
                    left = deadline - time.monotonic()
                    if left <= 0:
                        timed_out = True
                        if not cancel_blocked_event.is_set():
                            try:
                                proc.terminate()
                            except PermissionError:
                                cancel_blocked_event.set()
                                GLib.idle_add(
                                    self._mark_waiting_privileged,
                                    "Waiting for privileged helper to finish…",
                                    "Offline request exceeded the expected time, but the privileged helper "
                                    "cannot be terminated by this account. Waiting for it to finish safely…",
                                )
                            except OSError:
                                break
                            else:
                                break
                    wait_s = 0.5 if left <= 0 else min(0.5, left)
                    ready = select.select([fd], [], [], wait_s)[0]
                    if ready:
                        try:
                            chunk = os.read(fd, 4096)
                        except BlockingIOError:
                            chunk = b""
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            raw_bytes, buf = buf.split(b"\n", 1)
                            raw_line = reports.text(raw_bytes.decode("utf-8", errors="replace").strip(), 350)
                            if not raw_line:
                                continue
                            pct = None
                            if raw_line.startswith("Progress: "):
                                m = re.match(r"Progress:\s*([0-9]{1,3})%\s*·\s*(.*)", raw_line)
                                if m:
                                    pct = int(m.group(1))
                                    message = m.group(2)
                                else:
                                    message = raw_line[len("Progress: "):]
                            else:
                                message = raw_line
                                last_detail = raw_line
                            if not cancel_blocked_event.is_set():
                                GLib.idle_add(self._update_progress, pct, message)
                            elif pct is not None:
                                GLib.idle_add(
                                    self._update_progress,
                                    pct,
                                    "Waiting for privileged helper to finish… (" + message + ")",
                                )
                    elif proc.poll() is not None:
                        break
                if buf:
                    tail = reports.text(buf.decode("utf-8", errors="replace").strip(), 350)
                    if tail:
                        message = tail
                        last_detail = tail
                rc = proc.poll()
                while rc is None:
                    try:
                        rc = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        if cancel_blocked_event.is_set():
                            continue
                        try:
                            proc.kill()
                        except PermissionError:
                            cancel_blocked_event.set()
                            GLib.idle_add(
                                self._mark_waiting_privileged,
                                "Waiting for privileged helper to finish…",
                                "Privileged helper is still running and cannot be terminated by this account. "
                                "Waiting for it to finish safely…",
                            )
                            continue
                        except OSError:
                            rc = proc.poll() if proc.poll() is not None else 1
                            break
                        try:
                            rc = proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            rc = proc.poll() if proc.poll() is not None else 1
                            break
                cancel_blocked = cancel_blocked_event.is_set()
                if rc == 0:
                    ok = True
                    if cancel_event.is_set() or cancel_blocked:
                        message = (
                            "Privileged helper finished after cancel was requested. "
                            "Use Discard preparation to remove staged files."
                        )
                elif cancel_event.is_set() and not cancel_blocked:
                    ok = False
                    message = "Offline request was cancelled."
                elif cancel_blocked:
                    ok = False
                    message = last_detail or "Privileged helper finished without completing the request."
                elif timed_out:
                    ok = False
                    message = f"Offline request timed out after {RUN_TIMEOUT}s."
                    if last_detail:
                        message += " " + last_detail
                else:
                    ok = False
                    if last_detail:
                        message = last_detail
            except (OSError, ValueError) as exc:
                message = "Could not launch the offline helper: " + reports.text(str(exc), 200)
            except Exception as exc:
                message = "Offline helper failed unexpectedly: " + reports.text(str(exc), 200)
            finally:
                if proc is not None and proc.stdout is not None:
                    with suppress(OSError):
                        proc.stdout.close()
                with self._proc_lock:
                    if self._active_proc is proc:
                        self._active_proc = None
                    if self._active_cancel is cancel_event:
                        self._active_cancel = None
                    if getattr(self, "_active_cancel_blocked", None) is cancel_blocked_event:
                        self._active_cancel_blocked = None
                GLib.idle_add(self.finished, action, ok, message)

        try:
            threading.Thread(target=work, daemon=False).start()
        except (OSError, RuntimeError):
            with self._proc_lock:
                self._active_cancel = None
                self._active_cancel_blocked = None
                self._active_proc = None
            self.finished(action, False, "Could not start the background worker thread. Try again.")

    def finished(self, action, ok, message):
        self.window.offline_busy = False
        self.stop_run.hide()
        self.stop_run.set_sensitive(True)
        alloy.activity(self.spinner, False)
        alloy.activity(self.progress, False)
        self.cancel.set_sensitive(True)
        if self.window.closed:
            return
        if not ok:
            self.progress.hide()
            self.status.set_text("Offline request did not finish")
            self.message.set_text(message)
            self.reload.set_sensitive(True)
            self.primary.set_sensitive(
                (bool(self.request) and self.rescue_ready) or (not self.request and self.rescue_available)
            )
        elif action == "restart":
            self.progress.set_fraction(1.0)
            self.progress.set_text("100%")
            self.status.set_text("Restart requested")
            self.reload.set_sensitive(True)
        else:
            self.progress.set_fraction(1.0)
            self.progress.set_text("100%")
            if "cancel was requested" in (message or ""):
                self.window.result.set_text(message)
            elif action == "rescue":
                voices.play("offline-ready")
            self.refresh()
