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

from gi.repository import Gtk, GLib, Pango
import alloy
import offline_report as reports
import voices

HELPER = Path("/usr/lib/hearthav-offline/host.py")
RESCUE = Path("/usr/lib/hearthav-rescue-image/initrd.img")
AUTH = Path("/usr/bin/pkexec")
NORMAL_BOOT = ("Restart normally before preparing another offline scan. "
               "Your saved report will still be available after you sign in.")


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
        return ("Install HearthAV-Offline-amd64.deb from the matching preview, then refresh. "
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
        state = row(content, True)
        state.add(label("After a restart, HearthAV checks regular files on the ext4 system volume "
                        "before Linux mounts it. The scan is read-only. Unlock an encrypted disk as usual."))
        state.add(label("Separate home, boot and EFI partitions are outside this scan. If you suspect "
                        "boot tampering, use independently trusted recovery media.", "muted"))
        state.add(Gtk.Separator())
        self.status = label("", "smallhead")
        self.message = label("", "muted")
        state.add(self.status)
        state.add(self.message)
        controls = row(state)
        self.primary = button(controls, "Prepare scan…", self.ask, True)
        self.rescue = button(controls, "Prepare Rescue…", lambda *_: self.ask(rescue=True))
        self.rescue.set_no_show_all(True)
        self.cancel = button(controls, "Discard preparation…", self.discard)
        self.reload = button(controls, "Refresh", self.refresh)
        self.cancel.set_no_show_all(True)
        self.spinner = Gtk.Spinner()
        controls.add(self.spinner)
        self.recent = row(self.view, True, 0, style="panel")
        self.recent.add(alloy.caption("LAST OFFLINE REPORT"))
        self.body = row(self.recent, True, pad=16)
        self.body.add(label("Checking for a saved report…", "muted"))

    def refresh(self, *_):
        if self.window.offline_busy or self.reading:
            return
        self.reading = True
        self.cancel.set_sensitive(False)
        self.rescue.set_sensitive(False)
        self.primary.set_sensitive(False)
        self.reload.set_sensitive(False)
        self.status.set_text("Checking startup and saved reports…")
        alloy.activity(self.spinner, True)

        def read():
            issue = platform_issue(self.home_only)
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
            GLib.idle_add(self.display, issue, pending, doc, raw, error, rescue)

        threading.Thread(target=read, daemon=True).start()

    def display(self, issue, pending, doc, raw, error, rescue=False):
        if self.window.closed:
            return
        self.reading = False
        self.cancel.set_sensitive(True)
        alloy.activity(self.spinner, False)
        self.reload.set_sensitive(True)
        self.request = pending
        self.rescue_ready = rescue
        self.rescue.set_visible(not pending and not self.home_only)
        self.rescue.set_sensitive(not issue and not pending)
        self.primary.set_label("Restart into Rescue…" if rescue else "Restart and scan…" if pending else "Prepare scan…")
        self.primary.set_sensitive(not issue)
        self.cancel.set_visible(bool(pending) and not issue)
        self.status.set_text("Normal restart needed" if issue == NORMAL_BOOT else
                             "Setup required" if issue else "Ready for one restart" if pending
                             else "Check startup compatibility and prepare")
        self.message.set_text(issue or ("Debian Live is ready. Choose a drive, scan and save the report "
                              "in Rescue. Restart again to return to your desktop." if rescue else
                              "Save your work. The boot console shows progress and can stop "
                              "the scan. Linux continues automatically and saves the report."
                              if pending else "Prepare scan uses the normal startup console. Rescue opens a "
                              "separate Debian Live desktop with drive selection and sound. Restart is a separate step."))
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

    def ask(self, *_, rescue=False):
        win = self.window
        if win.busy or win.job or win.offline_busy or win.network_busy:
            win.result.set_text("Please finish the current operation first.")
            return
        if self.request and self.rescue_ready:
            if win.confirm("Restart into HearthAV Rescue?",
                           "Save your work. All sessions will close. In Rescue, select your volume, unlock it "
                           "if prompted and scan. Save the report and restart again to return.", "Restart into Rescue"):
                self.run("restart")
        elif self.request:
            if win.confirm("Restart this computer and scan?",
                           "Save your work first. Every session will close. The next boot scans the system "
                           "drive and then continues into Linux. A large drive can take hours.", "Restart and scan"):
                self.run("restart")
        elif rescue:
            if not RESCUE.is_file():
                win.result.set_text("Install the HearthAV Rescue image package alongside HearthAV Offline first.")
                self.message.set_text("The optional HearthAV-Rescue-amd64.deb package supplies the Debian Live system.")
            elif win.confirm("Prepare HearthAV Rescue?",
                             "Stage the Debian Live image and a temporary boot entry on the EFI partition. "
                             "Rescue uses bundled definitions. The encrypted return report can contain private "
                             "filenames from other accounts. A separate confirmation restarts this computer.", "Prepare"):
                self.run("rescue")
        elif win.confirm("Prepare an offline scan?",
                         "An administrator must authorize a temporary systemd-boot entry and recovery image "
                         "on the EFI partition. This step does not restart the computer. The report may contain "
                         "private filenames from other accounts and will be saved for your account.", "Prepare"):
            self.run("prepare")

    def discard(self, *_):
        if self.window.confirm("Discard the prepared scan?", "Remove only HearthAV’s temporary startup files.",
                               "Discard"):
            self.run("cancel")

    def run(self, action):
        self.window.offline_busy = True
        for widget in (self.primary, self.rescue, self.cancel, self.reload):
            widget.set_sensitive(False)
        alloy.activity(self.spinner, True)
        self.status.set_text({"prepare": "Preparing the scan…", "rescue": "Preparing Debian Live…",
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
                        message = reports.text(line.strip(), 350)
                        GLib.idle_add(self.message.set_text, message)
                    ok = proc.wait() == 0
            except (OSError, ValueError):
                message = "Could not launch the offline helper."
            GLib.idle_add(self.finished, action, ok, message)
        threading.Thread(target=work, daemon=False).start()

    def finished(self, action, ok, message):
        self.window.offline_busy = False
        alloy.activity(self.spinner, False)
        self.cancel.set_sensitive(True)
        if not ok:
            self.status.set_text("Offline request did not finish")
            self.message.set_text(message)
            self.reload.set_sensitive(True)
            self.primary.set_sensitive(True)
            self.rescue.set_sensitive(not self.request)
        elif action == "restart":
            self.status.set_text("Restart requested")
            self.reload.set_sensitive(True)
        else:
            if action in ("prepare", "rescue"):
                voices.play("offline-ready")
            self.refresh()
