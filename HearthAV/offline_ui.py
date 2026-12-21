# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged offline scan controls and report viewer. All scans run outside GTK."""
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import subprocess
import threading

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango
import alloy
import offline_report as reports
import voices

HELPER = Path("/usr/lib/hearthav-offline/host.py")
RESCUE = Path("/usr/lib/hearthav-rescue-image/initrd.img")
SECURE_BOOT = Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
AUTH = Path("/usr/bin/pkexec")
NORMAL_BOOT = ("Restart normally before preparing another offline scan. "
               "Your saved report will still be available after you sign in.")


def secure_boot_enabled():
    try:
        data = SECURE_BOOT.read_bytes()
        return len(data) >= 5 and data[4:] != b"\x00"
    except OSError:
        return False


def from_offline_boot():
    # LoaderEntrySelected still names the temporary entry after collection.
    # This is only a UI hint. The privileged helper checks the loader itself.
    try:
        return any(arg.startswith(b"hearthav.scan=") for arg in Path("/proc/cmdline").read_bytes().split())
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


def platform_issue(home_only):
    if home_only:
        return "The SteamOS sandbox cannot prepare a host startup scan."
    if not Path("/sys/firmware/efi/efivars").is_dir():
        return "One-time startup requires UEFI and systemd-boot."
    if not Path("/usr/sbin/mkinitramfs").is_file() or not Path("/usr/bin/bootctl").is_file():
        return ("This version currently requires initramfs-tools and systemd-boot "
                "(dracut, mkinitcpio and GRUB2 are not supported yet).")
    if not AUTH.is_file():
        return "Administrator authorization is unavailable. Check the desktop PolicyKit installation."
    if not HELPER.is_file():
        return ("Re-run HearthAV Setup with Offline Boot Scanner selected (or install "
                "HearthAV-Offline-amd64.deb), then click Refresh. "
                "The desktop scanner cannot modify startup files by itself.")
    return ""


def system_volume():
    try:
        kind = subprocess.check_output(["/usr/bin/findmnt", "-nro", "FSTYPE", "/"], timeout=3,
                                       cwd="/", stderr=subprocess.DEVNULL, text=True).strip()
        info = os.statvfs("/")
        size = info.f_blocks * info.f_frsize / 1024**3
        return f"System volume   /    {reports.text(kind, 16)}    ·    {size:,.1f} GiB", kind
    except (ValueError, OSError, subprocess.SubprocessError):
        return "System volume   /    Size unavailable", None


def command(action, request):
    if action not in ("prepare", "rescue", "restart", "cancel"):
        raise ValueError("Unknown offline action")
    # No root execution of a desktop script, selected file or user-defined boot command.
    preparing = action in ("prepare", "rescue")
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
            count = os.write(fd, data[offset:])
            if count <= 0:
                raise OSError("Report write stopped")
            offset += count
        written = _private_copy(fd, filename, len(data))
        os.fsync(fd)
        for start in range(0, len(data), 65536):
            block = data[start:start+65536]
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
        self.root = reports.STATE/str(os.getuid())
        self.view = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.request = ""
        self.rescue_ready = False
        self.rescue_available = False
        self.raw = None
        self.reading = False
        panel = row(self.view, True, 0, style="panel")
        panel.add(alloy.caption("OFFLINE SCAN"))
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
        state.add(label("01  Choose scan mode & prepare    →    02  Restart to scan    →    03  Review saved report",
                        "eyebrow"))
        state.add(label("HearthAV inspects regular files on your ext4 system volume read-only before Linux mounts it. "
                        "Timeshift backup snapshots are skipped automatically so your report stays clean."))
        state.add(label("Separate home, boot and EFI partitions are outside this scan. If you suspect "
                        "boot tampering, use independently trusted recovery media.", "muted"))

        self.mode_box = row(state, True, space=8)
        self.mode_box.add(label("Choose how to run your offline scan", "smallhead"))

        def mode_card(group, title, subtitle):
            choice = alloy.style(Gtk.RadioButton.new_from_widget(group), "card")
            choice.get_accessible().set_name(title)
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            head = Gtk.Box(spacing=8)
            head.pack_start(label(title, "smallhead"), True, True, 0)
            tag = label("", "tag")
            head.pack_end(tag, False, False, 0)
            text.add(head)
            desc = label(subtitle, "muted")
            text.add(desc)
            choice.add(text)
            self.mode_box.add(choice)

            def mark(widget):
                ctx = widget.get_style_context()
                (ctx.add_class if widget.get_active() else ctx.remove_class)("selected")
                self._sync_primary_label()
            choice.connect("toggled", mark)
            return choice, tag, desc

        self.mode_rescue, self.rescue_tag, self.rescue_desc = mode_card(
            None,
            "Debian Live Graphical Scan   ·   HearthAV Rescue (Recommended)",
            "Boots into the full HearthAV Rescue graphical desktop with HearthAV-styled disk unlock, "
            "drive selection, percentage progress bar, and sound cues. Requires Secure Boot off.",
        )
        self.mode_console, self.console_tag, self.console_desc = mode_card(
            self.mode_rescue,
            "Early-Boot Console Scan   ·   Built-in Initramfs",
            "Runs before Linux mounts your drive using your installed kernel and local ClamAV definitions, "
            "with a HearthAV-styled console unlock screen and progress bar. Works with Secure Boot enabled.",
        )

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
        self.primary = button(controls, "Prepare offline scan…", self.ask, True)
        # Kept for compatibility; mode selection is handled by the clear mode cards above.
        self.rescue = button(controls, "Prepare Rescue…", lambda *_: self.ask(rescue=True))
        self.rescue.set_no_show_all(True)
        self.rescue.hide()
        self.cancel = button(controls, "Discard preparation…", self.discard)
        self.reload = button(controls, "Refresh", self.refresh)
        self.cancel.set_no_show_all(True)
        self.spinner = Gtk.Spinner()
        controls.add(self.spinner)
        self.recent = row(self.view, True, 0, style="panel")
        self.recent.add(alloy.caption("LAST OFFLINE REPORT"))
        self.body = row(self.recent, True, pad=16)
        self.body.add(label("Checking for a saved report…", "muted"))

    def _selected_rescue(self):
        return bool(self.rescue_available and self.mode_rescue.get_active())

    def _sync_primary_label(self):
        if self.request:
            self.primary.set_label("Restart into Debian Live Rescue…" if self.rescue_ready
                                   else "Restart into Early-Boot Scan…")
        elif self._selected_rescue():
            self.primary.set_label("Prepare Debian Live Rescue…")
        else:
            self.primary.set_label("Prepare Early-Boot Scan…")

    def refresh(self, *_):
        if self.window.offline_busy or self.reading:
            return
        self.reading = True
        self.cancel.set_sensitive(False)
        self.rescue.set_sensitive(False)
        self.primary.set_sensitive(False)
        self.reload.set_sensitive(False)
        self.mode_box.set_sensitive(False)
        self.status.set_text("Checking startup and saved reports…")
        alloy.activity(self.spinner, True)

        def read():
            issue = platform_issue(self.home_only)
            rescue_installed = RESCUE.is_file()
            sb_on = secure_boot_enabled()
            if not self.home_only:
                description, kind = system_volume()
                GLib.idle_add(self.volume.set_text, description)
                if kind and kind != "ext4":
                    issue = "This system uses " + reports.text(kind) + ". The boot scanner currently supports ext4."
            pending = ""
            rescue = False
            raw = doc = None
            error = ""
            try:
                marker = json.loads(reports.read(self.root/"ready.json", 1024, os.getuid()))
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
                raw = reports.read(self.root/"latest.json", reports.MAX_REPORT, os.getuid())
                doc = reports.decode(raw)
            except FileNotFoundError:
                pass
            except (OSError, RecursionError, ValueError):
                error = "Report unreadable or incomplete. No scan verdict is available."
            GLib.idle_add(self.display, issue, pending, doc, raw, error, rescue, rescue_installed, sb_on)

        threading.Thread(target=read, daemon=True).start()

    def display(self, issue, pending, doc, raw, error, rescue=False, rescue_installed=None, sb_on=None):
        if self.window.closed:
            return
        if rescue_installed is None:
            rescue_installed = RESCUE.is_file()
        if sb_on is None:
            sb_on = secure_boot_enabled()
        self.reading = False
        self.cancel.set_sensitive(True)
        alloy.activity(self.spinner, False)
        self.progress.hide()
        self.reload.set_sensitive(True)
        self.request = pending
        self.rescue_ready = rescue
        self.rescue_available = bool(rescue_installed and not sb_on and not issue)

        # Configure the mode selector cards clearly so the user never clicks an unavailable option.
        self.mode_box.set_visible(not pending and not self.home_only)
        self.mode_box.set_sensitive(not issue and not pending)
        if rescue_installed and not sb_on:
            self.rescue_tag.set_text("✓  READY")
            alloy.tone(self.rescue_tag, "safe")
            self.rescue_desc.set_text(
                "Boots into the full HearthAV Rescue graphical desktop (Debian Live) with HearthAV-styled "
                "disk unlock, drive selection, percentage progress bar, and sound cues."
            )
            self.mode_rescue.set_sensitive(not issue)
        elif rescue_installed and sb_on:
            self.rescue_tag.set_text("◆  SECURE BOOT ON")
            alloy.tone(self.rescue_tag, "caution")
            self.rescue_desc.set_text(
                "Debian Live Rescue is installed, but UEFI Secure Boot is enabled. Disable Secure Boot in "
                "firmware settings to boot Debian Live Rescue, or use Early-Boot Console Scan below."
            )
            self.mode_rescue.set_sensitive(False)
        else:
            self.rescue_tag.set_text("○  NOT INSTALLED")
            alloy.tone(self.rescue_tag, None)
            self.rescue_desc.set_text(
                "Optional Debian Live image is not installed. Place HearthAV-Rescue-amd64.deb alongside the "
                "installer (or install it with apt) to enable graphical Rescue. Early-Boot Console Scan below "
                "works immediately."
            )
            self.mode_rescue.set_sensitive(False)

        if not issue:
            self.console_tag.set_text("✓  READY")
            alloy.tone(self.console_tag, "safe")
            self.mode_console.set_sensitive(True)
        else:
            self.console_tag.set_text("○  SETUP NEEDED")
            alloy.tone(self.console_tag, "caution")
            self.mode_console.set_sensitive(False)

        # Prefer Debian Live Rescue automatically whenever it is ready; otherwise select Early-Boot Scan.
        if self.rescue_available:
            self.mode_rescue.set_active(True)
        else:
            self.mode_console.set_active(True)
        for card in (self.mode_rescue, self.mode_console):
            ctx = card.get_style_context()
            (ctx.add_class if card.get_active() else ctx.remove_class)("selected")

        self.rescue.set_visible(False)
        self.rescue.set_sensitive(False)
        self._sync_primary_label()
        self.primary.set_sensitive(not issue)
        self.cancel.set_visible(bool(pending) and not issue)
        self.status.set_text("Normal restart needed" if issue == NORMAL_BOOT else
                             "Setup required" if issue else
                             ("Step 2: Ready to restart into Debian Live Rescue" if rescue
                              else "Step 2: Ready to restart into Early-Boot Scan") if pending
                             else "Step 1: Choose a scan mode and prepare")
        self.message.set_text(issue or ("Debian Live Rescue is staged. Save your work, then click Restart into "
                              "Debian Live Rescue. In Rescue, unlock your drive, scan, save the report, and restart."
                              if rescue else
                              "Early-Boot Scan is staged. Save your work, then click Restart into Early-Boot Scan. "
                              "After unlocking your disk, HearthAV scans read-only with live percentage progress "
                              "and boots straight into Linux."
                              if pending else
                              "Preparation builds a temporary one-time boot entry without restarting yet. "
                              "Your normal Linux boot entry stays the default."))
        for child in self.body.get_children():
            child.destroy()
        self.raw = raw if doc else None
        self.view.reorder_child(self.recent, 0 if doc and not pending else 1)
        if pending:
            self.window.offline_link.set_label("Offline scan   ·   Prepared")
            self.window.offline_link.show()
        elif doc:
            self.window.offline_link.set_label("Offline report   ·   " + reports.verdict(doc))
            self.window.offline_link.show()
        elif error:
            self.window.offline_link.set_label("Offline scan   ·   Check report")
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
        self.body.add(label("Saved on this computer at " + str(self.root/"latest.json"), "muted"))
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

    def ask(self, *_, rescue=None):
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
        elif self.request:
            if win.confirm("Restart this computer and scan?",
                           "Save your work first. Every session will close. The next boot scans the system "
                           "drive and then continues into Linux. A large drive can take hours.", "Restart and scan"):
                self.run("restart")
        else:
            use_rescue = self._selected_rescue() if rescue is None else bool(rescue)
            if use_rescue:
                if not RESCUE.is_file():
                    win.result.set_text("Install the HearthAV Rescue image package alongside HearthAV Offline first.")
                    self.message.set_text("The optional HearthAV-Rescue-amd64.deb package supplies the Debian Live system.")
                elif secure_boot_enabled():
                    win.result.set_text("Disable Secure Boot in UEFI to use Debian Live Rescue, or select Early-Boot Scan.")
                    self.message.set_text("Debian Live Rescue requires Secure Boot off. Early-Boot Scan works with Secure Boot on.")
                elif win.confirm("Prepare HearthAV Rescue (Debian Live)?",
                                 "Stage the Debian Live image and a temporary boot entry on the EFI partition. "
                                 "Rescue uses bundled definitions. The encrypted return report can contain private "
                                 "filenames from other accounts. A separate confirmation restarts this computer.", "Prepare"):
                    self.run("rescue")
            elif win.confirm("Prepare Early-Boot Console Scan?",
                             "An administrator must authorize a temporary systemd-boot entry and recovery image "
                             "on the EFI partition. This step does not restart the computer. The report may contain "
                             "private filenames from other accounts and will be saved for your account.", "Prepare"):
                self.run("prepare")

    def discard(self, *_):
        if self.window.confirm("Discard the prepared scan?", "Remove only HearthAV’s temporary startup files.",
                               "Discard"):
            self.run("cancel")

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
        self.window.offline_busy = True
        for widget in (self.primary, self.rescue, self.cancel, self.reload, self.mode_box):
            widget.set_sensitive(False)
        alloy.activity(self.spinner, True)
        self.progress.show()
        self.progress.set_fraction(0.05)
        self.progress.set_text("5%  ·  Waiting for authorization")
        self.status.set_text({"prepare": "Preparing Early-Boot Scan…", "rescue": "Preparing Debian Live Rescue…",
                              "restart": "Requesting a restart…",
                              "cancel": "Removing startup files…"}[action])
        self.message.set_text("Waiting for administrator authorization.")

        def work():
            ok = False
            message = "Administrator approval was cancelled or unavailable."
            try:
                with subprocess.Popen(command(action, self.request or "-"), cwd="/",
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True, errors="replace") as proc:
                    for line in proc.stdout:
                        raw_line = reports.text(line.strip(), 350)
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
                        GLib.idle_add(self._update_progress, pct, message)
                    ok = proc.wait() == 0
            except (OSError, ValueError):
                message = "Could not launch the offline helper."
            GLib.idle_add(self.finished, action, ok, message)
        threading.Thread(target=work, daemon=False).start()

    def finished(self, action, ok, message):
        self.window.offline_busy = False
        alloy.activity(self.spinner, False)
        alloy.activity(self.progress, False)
        self.cancel.set_sensitive(True)
        if not ok:
            self.progress.hide()
            self.status.set_text("Offline request did not finish")
            self.message.set_text(message)
            self.reload.set_sensitive(True)
            self.primary.set_sensitive(True)
            self.mode_box.set_sensitive(not self.request)
        elif action == "restart":
            self.progress.set_fraction(1.0)
            self.progress.set_text("100%")
            self.status.set_text("Restart requested")
            self.reload.set_sensitive(True)
        else:
            self.progress.set_fraction(1.0)
            self.progress.set_text("100%")
            if action in ("prepare", "rescue"):
                voices.play("offline-ready")
            self.refresh()
