# SPDX-License-Identifier: GPL-2.0-only
"""GTK desktop console. Heavy reads and scanning stay out of the GTK event loop."""
import ipaddress
import datetime
import inspect
import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango, Gdk, Gio
import audit
import core_alerts
import investigation
import events
import guard
import preferences
import vault
from scanner import HERE, DESKTOP_INSTALL, LOW_SCAN_MEMORY, covers_home, current_definitions, incomplete, response_root, safe

import alloy
import bash_inspector
import hearth_immune
import voices
import offline_ui

ICON = alloy.ICON
CSS = alloy.STYLE


def probe_rescue_status(home_only=None):
    """Return honest (chip, tone, detail) Debian Live Rescue readiness aligned with offline_ui."""
    if HOME_ONLY if home_only is None else home_only:
        return ("N/A", None, "Offline host boot scans are unavailable in the SteamOS sandbox.")
    try:
        ready_file = offline_ui.reports.STATE / str(os.getuid()) / "ready.json"
        if ready_file.is_file():
            try:
                marker = json.loads(offline_ui.reports.read(ready_file, 1024, os.getuid()))
            except (OSError, ValueError):
                marker = None
            if isinstance(marker, dict) and "request" in marker and marker.get("rescue") is not True:
                return ("Legacy prep", "caution",
                        "A legacy early-boot preparation is staged. Open Offline scan to discard it.")
            return ("Prepared", "safe", "Debian Live Rescue is prepared and ready to restart.")
        bootloader_ok = offline_ui.EFIVARS.is_dir() and offline_ui.systemd_boot_active()
        if not bootloader_ok:
            return ("USB ISO only", "caution", offline_ui.GRUB_GUIDANCE)
        helper_ok = offline_ui.HELPER.is_file()
        rescue_ok = offline_ui.rescue_image_installed()
        if not helper_ok and not rescue_ok:
            return ("Optional", None,
                    "Offline recovery is optional. Open Offline scan for Debian Live Rescue setup details.")
        if not helper_ok:
            return ("Setup needed", "caution",
                    "Offline Rescue companion (host.py) is missing. Re-run ./install-hearthav.sh --install-rescue.")
        if not rescue_ok:
            return ("Image missing", "caution",
                    "Debian Live Rescue image (vmlinuz and initrd.img) is missing. "
                    "Re-run ./install-hearthav.sh --install-rescue.")
        if offline_ui.secure_boot_enabled():
            return ("Secure Boot on", "caution",
                    "Debian Live Rescue is installed, but UEFI Secure Boot is enabled. "
                    "Disable Secure Boot temporarily or boot HearthAV-Rescue-amd64.iso from USB.")
        root_fs = offline_ui.root_fstype()
        if root_fs and root_fs not in offline_ui.SUPPORTED_ROOT_FS:
            return ("Unsupported FS", "caution", offline_ui.unsupported_root_fs_message(root_fs))
        return ("Rescue ready", "safe",
                "Debian Live Rescue is installed and ready. Open Offline scan to prepare a scan.")
    except OSError:
        return ("Check", "caution", "Open Offline scan to check Debian Live Rescue readiness.")


def _read_dashboard_log(log, *, limit, flags, load_rows, attention_only, match_since):
    """Fetch dashboard counts, rows, latest event, and urgent match in one snapshot when supported."""
    snap_fn = getattr(log, "dashboard_snapshot", None)
    if callable(snap_fn):
        try:
            params = inspect.signature(snap_fn).parameters
            has_varkw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
            candidates = {
                "include_limits": flags[1],
                "raw_paths": True,
                "safe_only": flags[0],
                "attention_only": attention_only,
                "load_recent": load_rows,
                "since": match_since or 0,
                "check_open_match": match_since is not None,
            }
            if "load_recent" not in params and "load_rows" in params:
                candidates["load_rows"] = load_rows
            kwargs = {k: v for k, v in candidates.items() if has_varkw or k in params}
            snap = snap_fn(limit, **kwargs)
            if isinstance(snap, dict):
                attention = snap.get("counts", snap.get("attention_counts", snap.get("attention")))
                history = snap.get("recent", snap.get("history", snap.get("rows"))) if load_rows else None
                latest = snap.get("latest")
                hit = snap.get("open_match", snap.get("open_match_rule", snap.get("hit", snap.get("match_rule"))))
                if attention is not None and latest is not None and (not load_rows or history is not None):
                    return attention, history, latest, (hit or False) if match_since is not None else False
            elif isinstance(snap, tuple) and len(snap) == 4:
                attention, history, latest, hit = snap
                return attention, (history if load_rows else None), latest, (
                    (hit or False) if match_since is not None else False
                )
        except TypeError:
            pass
    attention = log.attention_counts()
    history = log.recent(
        limit, flags[1], raw_paths=True, safe_only=flags[0], with_ids=True, attention_only=attention_only
    ) if load_rows else None
    latest = log.recent(1, True, with_ids=True)
    hit = log.open_match_rule(match_since) if match_since is not None else False
    return attention, history, latest, hit


def _clean_env(*, include_home=False):
    """Build a minimal, sanitized environment for child processes."""
    env = {"PATH": "/usr/bin:/bin", "LANG": os.environ.get("LANG", "C.UTF-8")}
    for key in ("LC_ALL", "LC_CTYPE", "TZ"):
        if key in os.environ:
            env[key] = os.environ[key]
    if include_home:
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME",
                    "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def label(text="", *, wrap=False, role=None):
    w = alloy.keep_name(Gtk.Label(label=text, xalign=0))
    w.set_line_wrap(wrap)
    if wrap:
        w.set_line_wrap_mode(Pango.WrapMode.WORD if role == "heading" else Pango.WrapMode.WORD_CHAR)
        w.set_max_width_chars(64)
    if role:
        style(w, role)
    return w


def themed_dialog(dialog):
    dialog.set_name("hearth")
    if dialog.get_title() and not dialog.get_titlebar():
        dialog.set_titlebar(Gtk.HeaderBar(title=dialog.get_title(), show_close_button=True))
    return style(dialog, "dialog")


def button(title, fn, primary=False):
    w = Gtk.Button.new_with_label(title)
    if primary:
        style(w, "primary")
    w.connect("clicked", fn)
    return w


def box(vertical=False, gap=10, role=None, pad=0):
    w = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=gap
    )
    if role:
        style(w, role)
    for setter in (w.set_margin_start, w.set_margin_end, w.set_margin_top, w.set_margin_bottom):
        setter(pad)
    return w


def card(vertical=False, gap=8, pad=17, role="panel"):
    outer = box(vertical, 0, role)
    inner = box(vertical, gap, pad=pad)
    outer.pack_start(inner, True, True, 0)
    return outer, inner


def put(parent, *children):
    for child in children:
        parent.pack_start(child, False, False, 0)


def scroll(widget):
    view = Gtk.ScrolledWindow(overlay_scrolling=False)
    view.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    view.add(widget)
    return view


def set_class(widget, name, active):
    context = widget.get_style_context()
    (context.add_class if active else context.remove_class)(name)


SIGNALS = {
    "active": ("●", "Protection active", "security-high-symbolic"),
    "idle": ("○", "Manual mode", "system-search-symbolic"),
    "attention": ("◆", "Needs attention", "dialog-warning-symbolic"),
    "critical": ("▲", "Action required", "dialog-error-symbolic"),
}


def status_tag(widget, value, role=None):
    symbol = {"safe": "✓", "caution": "◆", "danger": "▲"}.get(role, "○")
    widget.set_text(f"{symbol}  {value}")
    alloy.tone(widget, role)


def scan_facts(summary):
    """Only report the counts returned by the scanner for this particular run."""
    fields = summary.split(" · ")
    checked = re.fullmatch(r"Checked ([0-9][0-9,]*) files?", fields[0])
    if not checked:
        return "", []
    details = []
    for field in fields[1:]:
        new_item = re.fullmatch(
            r"(Threats|Needs review|Sampled \(size/archive budget\)|Errors|Locked archives|Not checked):\s*([1-9][0-9,]*)",
            field,
        )
        if new_item:
            kind, number = new_item.groups()
            if kind == "Threats":
                details.append(number + (" match" if number == "1" else " matches"))
            elif kind == "Needs review":
                details.append(number + " for review")
            elif kind.startswith("Sampled"):
                details.append(number + " sampled")
            elif kind == "Locked archives":
                details.append(number + (" locked archive" if number == "1" else " locked archives"))
            elif kind == "Errors":
                details.append(number + (" error" if number == "1" else " errors"))
            elif kind == "Not checked":
                details.append(number + " not checked")
            continue
        item = re.fullmatch(r"([1-9][0-9,]*) (signature hits|heuristic flags|partially checked|not checked)", field)
        if item:
            number, kind = item.groups()
            if kind == "signature hits":
                kind = "match" if number == "1" else "matches"
            elif kind == "heuristic flags":
                kind = "for review"
            details.append(number + " " + kind)
    return "No files checked" if checked[1] == "0" else fields[0], details


SYSTEM_APP = HERE == Path("/usr/lib/hearthav")
GUIDED_APP = DESKTOP_INSTALL and HERE == Path.home()/".local/share/hearthav-desktop"
# The SteamOS app can see home files, but cannot monitor the host's processes.
HOME_ONLY = HERE == Path("/opt/hearthav") and (HERE / "image.id").is_file()
BASH_INSPECTOR = (
    "bash_inspector", "Bash inspector",
    "HearthAV checks copied text for Bash commands and clears the clipboard while you review "
    "them. Clipboard history may keep a copy.",
)
PROTECTION = [
    ("energy", "Power use", "Automatic does less work when you’re running on battery."),
    ("browser_watch", "Check browser extensions", "Look for changes to add-ons and the permissions they ask for."),
    ("learn", "Learn what’s normal", "Learn on this computer. Unusual activity can trigger a closer look."),
    ("watch_processes", "Watch running apps", "Check your apps from time to time without saving their full commands."),
    ("inspect_maps", "Check code loaded by apps", "Look for unusual files in the memory of running apps."),
    ("pause_process", "Briefly pause matching apps", "Pause up to 16 matching programs for about five seconds after two scans confirm a signature in Downloads."),
    ("auto_quarantine", "Move matching downloads to quarantine", "Keep a download separate after two scans find the same threat."),
    ("immune_heal", "HearthImmune active healing & recovery",
     "Enables graduated containment, pre-write shadow backups, and persistence baseline recovery on major intrusion alerts, "
     "plus on-demand 'hearthav immune' verification and undo. Escalates severe incidents to Offline scan."),
]
ADVANCED = [
    ("sensitivity", "How often to flag unusual activity", "More warnings can mean more false alarms."),
    ("deep_review", "Double-check unusual activity", "Look at more of a file or check an unusual program again."),
    ("developer_watch", "Check developer tools", "Watch selected AI app settings and scripts that run when Python starts."),
    ("sweep_minutes", "Recheck folders", "Look for changes the live checks missed. Times apply when plugged in."),
    ("process_seconds", "Check running apps", "Time between checks when plugged in."),
    ("batch_size", "Files per group", "Smaller groups let HearthAV respond to new files sooner."),
    ("burst_count", "Warn about many changes", "Warn if this many different documents change in ten seconds."),
]
CHOICE_LABELS = {
    "energy": ("Automatic", "Full speed", "Save battery"),
    "sensitivity": ("Fewer", "Balanced", "More"),
    "sweep_minutes": tuple(f"{v} min" for v in preferences.CHOICES["sweep_minutes"]),
    "process_seconds": tuple(f"{v} sec" for v in preferences.CHOICES["process_seconds"]),
}
FINDINGS = {
    "match": ("Urgent alert", "Review the evidence immediately. Keep any flagged files closed."),
    "review": ("Needs review", "Check whether you expected this activity. If you’re unsure, keep the file closed and ask for help."),
    "change": ("Change", "Check whether a recent install or update explains this change."),
    "error": ("Check failed", "HearthAV couldn’t complete this check. Read the reason below before trying again."),
    "limit": ("Partial scan", "Part of this file could not be checked. Verify the source before using it."),
}


_RULE_GUIDANCE = {
    "file.disguised_executable": (
        "Disguised executable",
        "This file looks like a document or image by name, but contains executable program code. "
        "Keep it closed and quarantine it unless you deliberately created or renamed it.",
    ),
    "file.double_extension": (
        "Double extension",
        "This filename ends with a hidden executable extension after a document extension (a common phishing trick). "
        "Keep it closed and check where it came from before opening or trusting it.",
    ),
    "file.direction_override": (
        "Hidden filename trick",
        "This filename contains Unicode text-direction characters that can disguise its real file extension. "
        "Do not open it; quarantine or delete it unless you know why those characters are present.",
    ),
    "file.memory_execution": (
        "In-memory execution pattern",
        "This binary contains indicators used to execute code directly from memory without writing to disk. "
        "Verify the software publisher and source; quarantine it if unexpected.",
    ),
    "file.executable_segments": (
        "Writable executable binary",
        "This ELF program has both writable and executable memory segments alongside dynamic loader indicators. "
        "Verify it against a trusted package or quarantine it if unexpected.",
    ),
    "file.packed_binary": (
        "Packed or obfuscated binary",
        "This program is packed or high-entropy and contains suspicious network or credential indicators. "
        "Verify the publisher from a trusted source before running it.",
    ),
    "file.launcher": (
        "Suspicious app launcher",
        "This desktop launcher invokes a temporary path, downloader, or encoded command. "
        "Inspect the launcher in a plain text editor before clicking it, or quarantine it.",
    ),
    "file.cloud_imds": (
        "Cloud credential reference",
        "This file references cloud instance metadata endpoints used to fetch credentials. "
        "Confirm whether it is a trusted cloud tool; otherwise keep it closed and quarantine it.",
    ),
    "script.download_shell": (
        "Download-to-shell script",
        "This script downloads remote content and pipes it directly into a shell. "
        "Installers and README examples can do this, but so do droppers. Verify the source URL before trusting it.",
    ),
    "script.decode_execute": (
        "Encoded code execution",
        "This script decodes hidden text and executes it dynamically. "
        "Review where the script came from and keep it closed unless you recognize the tool.",
    ),
    "script.remote_startup": (
        "Remote access & startup script",
        "This script combines remote access indicators with changes to startup or login settings. "
        "Keep it closed unless you intentionally installed a remote administration tool.",
    ),
    "script.reverse_shell": (
        "Interactive remote shell",
        "This script contains a reverse-shell pattern that opens a remote command session. "
        "Keep it closed and quarantine it unless it is an authorized security test you created.",
    ),
    "script.loader": (
        "Unusual script loader",
        "This script loads code from temporary directories or remote locations. "
        "Check the publisher before running it.",
    ),
    "developer.python_startup": (
        "Python startup hook",
        "A Python startup file (.pth or sitecustomize) runs automatically every time Python starts and shows high-risk behavior. "
        "Inspect the file in a plain text editor and remove it if you did not install it.",
    ),
    "developer.install_hook": (
        "Package install hook",
        "A package installation hook runs download or decoding commands during install. "
        "Check the package name and publisher before installing or running it.",
    ),
    "developer.agent_command": (
        "AI agent command",
        "An AI coding-agent configuration runs a temporary or encoded shell command. "
        "Review the configuration file before opening the project in your IDE or agent.",
    ),
    "developer.agent_hijack": (
        "Suspicious AI instructions",
        "An AI instruction or config file contains hidden download, encoded, or exfiltration commands. "
        "Inspect it as plain text before letting an AI tool read this folder.",
    ),
    "adaptive.file": (
        "Unusual file for this PC",
        "This file has an unusual combination of properties compared to your local baseline. "
        "New compilers, games, or installers can trigger this. Verify its source or mark it safe if expected.",
    ),
    "adaptive.process": (
        "Unusual app behavior",
        "A running program behaved differently from your normal local baseline. "
        "Recent updates or new developer tools can cause this; verify that you expected the program to run.",
    ),
    "startup.added": (
        "Startup entry added",
        "A new program was configured to start automatically at sign-in. "
        "Confirm that you just installed or enabled this app; remove the entry if unexpected.",
    ),
    "startup.changed": (
        "Startup entry changed",
        "An existing sign-in startup entry was modified. "
        "App updates can legitimately edit launchers; verify the change matches a recent update.",
    ),
    "startup.removed": (
        "Startup entry removed",
        "A startup entry was removed. Confirm this matches an uninstall or setting change you made.",
    ),
    "browser.extension_change": (
        "Browser extension updated",
        "Files inside a browser extension were added or changed. "
        "Browsers auto-update extensions routinely; verify the extension in your browser if you did not expect an update.",
    ),
    "browser.native_messaging": (
        "Browser native bridge",
        "A browser native messaging registration was added or changed, allowing an extension to talk to a local app. "
        "Verify which app registered this bridge (such as a password manager) before trusting it.",
    ),
    "browser.permissions": (
        "Broad extension permissions",
        "This browser extension requests both broad website access and sensitive browser capabilities. "
        "Review the extension in your browser settings and remove it if you do not trust its publisher.",
    ),
    "coverage.size": (
        "Large file sampled",
        "This file exceeds 256 MiB, so HearthAV inspected bounded windows instead of reading the entire file. "
        "This is normal for large archives, videos, or disk images; verify the source if untrusted.",
    ),
    "coverage.script_sampling": (
        "Large script sampled",
        "This script exceeds 4 MiB, so static checks inspected eight spaced windows including both ends. "
        "No signature matched; verify the source if you do not recognize the file.",
    ),
    "coverage.binary_sampling": (
        "Large binary sampled",
        "This binary exceeds 8 MiB, so static checks inspected eight spaced windows including both ends. "
        "ClamAV signature checks still ran; verify the source if untrusted.",
    ),
    "coverage.archive_locked": (
        "Encrypted archive",
        "This archive is password-protected, so HearthAV could not inspect its encrypted contents. "
        "Only extract encrypted archives from senders you trust, then scan the extracted files.",
    ),
    "coverage.stale": (
        "Threat list out of date",
        "Your ClamAV signature definitions are over 72 hours old or dated in the future. "
        "Check your internet connection, system clock, and the FreshClam service before relying on scans.",
    ),
    "immune.escalated_m5": (
        "Offline recovery recommended",
        "HearthImmune escalated this incident to offline recovery (M5). Disconnect from the network, "
        "keep flagged files closed, and run an Offline scan from trusted recovery media.",
    ),
    "immune.healed": (
        "HearthImmune recovery",
        "HearthImmune contained and healed a verified threat. Check Activity or run 'hearthav immune status' "
        "to review the action (use 'hearthav immune undo' to reverse if needed).",
    ),
    "immune.rollback": (
        "HearthImmune rollback",
        "HearthImmune rolled back a previous containment or healing action. "
        "Check Activity and 'hearthav immune status' to verify your system state.",
    ),
    "immune.persist_drift": (
        "Persistence baseline drift",
        "HearthImmune detected an unexpected change compared to your persistence baseline. "
        "Run 'hearthav immune verify' to inspect what changed.",
    ),
}


def _finding_kind_for_advice(level, rule):
    if rule.startswith("immune."):
        return "immune"
    if rule.startswith("browser."):
        return "browser"
    if rule.startswith("activity."):
        return "bulk_activity"
    if rule.startswith(("shield.", "protect.", "fw.", "agent.", "app.", "deception.", "wall.", "gate.")):
        return "kernel_policy"
    if rule.startswith(("process.", "sensor.", "fusion.", "journal.")):
        return "process"
    if rule == "clamav.match":
        return "signature"
    return "coverage" if level in ("limit", "error") else "file_heuristic"


def finding(kind, rule=None):
    rule = rule or ""
    if rule == "deception.major":
        return "Major intrusion alert", audit.kernel_guidance(rule)
    if rule.startswith("deception."):
        return "Intrusion trap", audit.kernel_guidance(rule)
    if kind == "match" and rule == "clamav.match":
        return "Signature match", (
            "ClamAV matched a known threat signature. Keep the file closed and click Quarantine… "
            "to isolate it safely while you verify where it came from."
        )
    if kind == "review" and rule == "fusion.yara":
        return "Fast file review", audit.kernel_guidance(rule)
    if rule in _RULE_GUIDANCE:
        return _RULE_GUIDANCE[rule]
    k_guide = audit.kernel_guidance(rule) if rule else None
    if k_guide:
        if rule.startswith("fw."):
            title = "Firewall policy"
        elif rule.startswith("wall."):
            title = "HearthWall network"
        elif rule.startswith("gate."):
            title = "HearthGate launch"
        elif rule.startswith("journal."):
            title = "System activity"
        elif rule.startswith(("shield.", "protect.")):
            title = "Kernel policy"
        elif rule.startswith("agent."):
            title = "Isolated tool"
        elif rule.startswith("sensor."):
            title = "Kernel behavior"
        elif rule.startswith("coverage."):
            title = "Coverage notice"
        else:
            title = FINDINGS.get(kind, ("Check details", ""))[0]
        return title, k_guide
    if rule:
        inv_guide = investigation.advice({
            "rule_id": rule,
            "level": kind if kind in audit.LEVELS else "review",
            "kind": _finding_kind_for_advice(kind, rule),
            "coverage_gap": kind in ("limit", "error"),
        })
        if inv_guide:
            title = (
                "Process activity" if rule.startswith("process.") else
                "Browser check" if rule.startswith("browser.") else
                "Bulk document changes" if rule.startswith("activity.") else
                "File heuristic" if rule.startswith(("file.", "script.", "probe.", "embedded.", "archive.")) else
                FINDINGS.get(kind, ("Check details", ""))[0]
            )
            return title, inv_guide
    return FINDINGS.get(kind, ("Check details", "Review this entry before taking action."))


SEVERITY = {
    "match": ("▲", "danger", "#92251c", "#ffe6d3"),
    "review": ("◆", "caution", "#86420d", "#fff2d9"),
    "change": ("↻", None, "#3b3545", "#ede9f3"),
    "error": ("!", None, "#514858", "#f0ecea"),
    "limit": ("◐", None, "#514858", "#f0ecea"),
    "quarantined": ("✓", "safe", "#1e5e3a", "#e1f6ea"),
}


def severity_column(index, level_index):
    """Use fixed badges. Event text never becomes GTK markup."""
    def render(_column, cell, model, it, _data):
        kind = model[it][level_index].lower()
        symbol, _, ink, fill = SEVERITY.get(kind, SEVERITY["error"])
        title = GLib.markup_escape_text(model[it][index])
        cell.set_property("markup", f'<span weight="bold" foreground="{ink}" background="{fill}"> '
                          f'{symbol}  {title} </span>')

    cell = Gtk.CellRendererText(ypad=7, xpad=6)
    column = Gtk.TreeViewColumn("Type", cell)
    column.set_cell_data_func(cell, render)
    return column


def evidence_source(kind, rule):
    """Only attribute findings to a source identified in the recorded evidence."""
    rule = rule or ""
    if rule == "clamav.match" and kind == "match":
        return "ClamAV signature"
    if kind in ("limit", "error") or rule.startswith("coverage."):
        return "Scan limit" if kind == "limit" else "Incomplete check"
    if rule.startswith("clamav."):
        return "ClamAV review"
    if rule.startswith("deception."):
        return "Intrusion trap"
    if rule.startswith("immune."):
        return "HearthImmune"
    if rule.startswith(("shield.", "protect.")):
        return "Kernel policy"
    if rule.startswith(("fw.", "agent.", "app.")):
        return "Network policy"
    if rule.startswith("journal."):
        return "System log"
    if rule == "fusion.yara":
        return "File pattern"
    if rule.startswith(("adaptive.", "sensor.", "activity.", "process.", "fusion.")):
        return "Behavioral heuristic"
    if rule.startswith(("file.", "probe.", "script.", "embedded.", "archive.")):
        return "File heuristic"
    if rule.startswith("browser."):
        return "Browser check"
    if kind == "change":
        return "Startup change"
    return "Local observation"


def intent_question(kind, rule):
    if kind in ("limit", "error"):
        return "Can you check the source or retry with a readable copy?"
    if (rule or "").startswith("deception."):
        return "Did you start a home scan or backup at this time?"
    if (rule or "").startswith("immune."):
        return "Did you expect this recovery or persistence change?"
    if kind == "change" or (rule or "").startswith(("browser.", "startup.")):
        return "Did you install or update this yourself?"
    if (rule or "").startswith(("process.", "sensor.", "fw.", "protect.", "journal.", "activity.")):
        return "Did you expect this activity at this time?"
    return "Did you download or update this, and do you trust its source?"


def review_guidance(text, managed):
    """Adapt only the fixed advice on screen. Keep recorded evidence and exports intact."""
    if managed:
        return text
    return re.sub(r"\b([Aa])sk (?:an|your) administrator to ", r"\1sk someone you trust to help you ", text)


def local_time(stamp):
    """Translate the report's UTC timestamp only for the desktop view."""
    try:
        return events.format_time(datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp())
    except (AttributeError, TypeError, ValueError, OverflowError, OSError):
        return "Unknown"


def table_time(value):
    return value[5:] if value != "Unknown" else value


LOCATIONS = {
    "component": "HearthAV system component", "local_bin": "Local programs",
    "system_config": "System settings", "home": "Home folder", "temporary": "Temporary files",
    "system": "System files", "other": "Another location",
}


class Window(Gtk.Window):
    def __init__(self):
        super().__init__(title="HearthAV")
        self.set_name("hearth")
        display = self.get_display()
        monitor = (display.get_primary_monitor() or display.get_monitor(0)) if display else None
        area = monitor.get_workarea() if monitor is not None else None
        width = area.width if area is not None and area.width else 980
        height = area.height if area is not None and area.height else 740
        self.set_default_size(min(980, width), min(680, max(440, height - 60)))
        self.set_position(Gtk.WindowPosition.CENTER)
        try:
            self.set_icon_from_file(str(ICON))
        except GLib.Error:
            pass
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            self.get_screen(), sheet, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        self.log = events.Log()
        self.records = self.visible_records = self.job = self.watcher = None
        self._context_target = "Advanced"
        self.watcher_error = ""
        self.watcher_starting_service = False
        self.home_scan = False
        self.scan_attention = False
        self.record_filter = None
        self.managed = False
        self.stopping = False
        self.connect("delete-event", self.before_close)
        self.loading = self.closed = self.busy = False
        self.connect("destroy", self.shutdown)
        self.connect("key-press-event", self.shortcut)
        self.watch_ready = False
        self.offline_busy = False
        chrome = box(True, 0)
        self.overlay = Gtk.Overlay()
        self.overlay.add(chrome)
        self.add(self.overlay)
        self.inspector = None
        self.gnome_watch = None
        self.gnome_active = False
        self.gnome_setup = False
        self.data_control = False
        edition = label("LINUX   /   " + guard.RELEASE, role="edition")
        put(chrome, alloy.header("Security center", edition), alloy.rail())
        root = box(gap=12, pad=18)
        # Keep every action reachable on small displays and at high text scaling.
        viewport = Gtk.ScrolledWindow()
        viewport.add(root)
        chrome.pack_start(viewport, True, True, 0)
        navigation = box(True, gap=12)
        navigation.set_size_request(186, -1)
        put(root, scroll(navigation))
        outer, side = card(True, 0, 0, "side")
        put(navigation, outer)
        put(side, alloy.caption("NAVIGATION"))
        self.stack = Gtk.Stack()
        self.workspace = box(gap=0)
        self.workspace.pack_start(self.stack, True, True, 0)
        root.pack_start(self.workspace, True, True, 0)
        self.nav = {}
        self.unsaved_marks = {}
        for name, icon in (
            ("Overview", "go-home-symbolic"),
            ("Activity", "view-list-symbolic"),
            ("Protection", "security-high-symbolic"),
            ("Offline scan", "drive-harddisk-symbolic"),
            ("Investigate", "system-search-symbolic"),
            ("Network", "network-wired-symbolic"),
            ("Advanced", "preferences-system-symbolic"),
            ("Quick guide", "help-browser-symbolic"),
        ):
            if name == "Investigate":
                self.nav["Offline scan"].set_margin_bottom(5)
                outer, side = card(True, 0, 0, "side")
                put(navigation, outer)
                put(side, alloy.caption("TOOLS"))
            nav = Gtk.Button()
            nav.set_margin_start(5)
            nav.set_margin_end(5)
            line = box(gap=11)
            glyph = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
            glyph.set_pixel_size(21)
            put(line, glyph, label(name))
            if name == "Activity":
                self.alert_count = label(role="tag")
                self.alert_count.set_no_show_all(True)
                line.pack_end(self.alert_count, False, False, 0)
            if name in ("Protection", "Advanced"):
                mark = label("◆", role="caution")
                mark.set_tooltip_text("Unsaved changes")
                mark.set_no_show_all(True)
                self.unsaved_marks[name] = mark
                line.pack_end(mark, False, False, 0)
            nav.add(line)
            nav.get_accessible().set_name(name)
            if name == "Network":
                nav.set_no_show_all(True)
                line.show_all()
            if name == "Investigate":
                nav.set_tooltip_text("Review findings and save a private report. Ctrl+I opens the selected Activity row.")
            else:
                nav.set_tooltip_text({
                    "Overview": "Protection status, quick scans, and live background monitoring.",
                    "Activity": "View alerts, review warnings, and quarantine or restore files.",
                    "Protection": "Configure live monitoring, Bash inspector, and automatic actions.",
                    "Offline scan": "Run a pre-boot or Debian Live Rescue scan outside your OS.",
                    "Network": "Inspect and control HearthWall firewall and network policy.",
                    "Advanced": "Power mode, scan schedule, and technical coverage details.",
                    "Quick guide": "How HearthAV works and scanner self-test.",
                }.get(name, name))
            nav.connect("clicked", lambda _, n=name: self.show_page(n))
            put(side, nav)
            self.nav[name] = nav
        self.sidebar = label("Local protection", wrap=True, role="muted")
        side.pack_end(self.sidebar, False, False, 4)
        self.actions = []
        self.overview()
        self.activity_page()
        self.review_page()
        self.network_page()
        self.options = {}
        self.settings_views = {}
        self.setting_pages = {}
        self.dirty_bars = {}
        self.updating_settings = False
        self.saving_settings = False
        self.process_draft = {}
        try:
            self.saved_settings = preferences.read(self.log)
        except (ValueError, OSError, RecursionError, sqlite3.Error):
            self.saved_settings = None
        if HOME_ONLY:
            self.nav["Advanced"].set_no_show_all(True)
        protection = [] if HOME_ONLY else PROTECTION
        self.settings_page("Protection", [BASH_INSPECTOR, *protection])
        self.settings_page("Advanced", ADVANCED)
        for key, control in self.options.items():
            control.connect("changed" if key in preferences.CHOICES else "notify::active", self.settings_changed)
        self.settings_changed()
        self.guide()
        self.offline = offline_ui.Offline(self, HOME_ONLY)
        self.stack.add_named(scroll(self.offline.view), "Offline scan")
        footer = box(role="footer")
        self.spinner = Gtk.Spinner()
        self.spinner.set_no_show_all(True)
        self.result = label("Scans stay on this computer. HearthAV won’t upload your files.", wrap=True, role="muted")
        self.result.set_lines(2)
        self.result.set_ellipsize(Pango.EllipsizeMode.END)
        self.lamp = label("…", role="lamp")
        self.lamp.get_accessible().set_name("Checking protection")
        put(footer, self.lamp, self.spinner)
        footer.pack_start(self.result, True, True, 0)
        self.footer_progress = Gtk.ProgressBar()
        self.footer_progress.set_show_text(True)
        self.footer_progress.set_size_request(150, -1)
        self.footer_progress.set_valign(Gtk.Align.CENTER)
        self.footer_progress.set_no_show_all(True)
        self.cancel = button("Cancel scan", self.cancel_scan)
        self.cancel.set_no_show_all(True)
        self.review_scan = button("Review Activity", self.show_results)
        self.review_scan.set_no_show_all(True)
        put(footer, self.footer_progress, self.cancel, self.review_scan)
        put(chrome, footer)
        self.show_page("Overview")
        self.sync_inspector()
        if not HOME_ONLY:
            self.offline.refresh()
        self.refresh()
        self.timer = GLib.timeout_add_seconds(3, self.refresh)

    def shortcut(self, _, event):
        if (self.inspector and event.keyval == Gdk.KEY_k and
                event.state & Gtk.accelerator_get_default_mod_mask() == Gdk.ModifierType.CONTROL_MASK):
            self.inspector.request(manual=True)
            return True
        if self.inspector and event.keyval == Gdk.KEY_Escape and self.inspector.pending is not None:
            return self.inspector.drawer.close_window()
        if (event.state & Gtk.accelerator_get_default_mod_mask() == Gdk.ModifierType.CONTROL_MASK
                and event.keyval == Gdk.KEY_i):
            if self.stack.get_visible_child_name() == "Activity" and self.selected():
                self.open_case()
            else:
                self.show_page("Investigate")
            return True
        return False

    def show_page(self, name, ident=None):
        self.stack.set_visible_child_name(name)
        framed = name not in ("Overview", "Offline scan")
        getattr(self.workspace.get_style_context(), "add_class" if framed else "remove_class")("paper")
        self.stack.set_border_width(14 if framed else 0)
        for key, b in self.nav.items():
            getattr(b.get_style_context(), "add_class" if key == name else "remove_class")("current")
            b.get_accessible().set_description("Current page" if key == name else "")
        if name == "Network" and not self.job:
            self.result.set_text("Network changes apply to every account on this computer.")
        elif not self.job and self.result.get_text().startswith(("Network changes apply", "Save a private report")):
            self.result.set_text("Scans stay on this computer.")
        if name == "Offline scan":
            self.offline.refresh()
        if name == "Activity":
            self.table.grab_focus()
            self.refresh()
        elif name == "Investigate":
            self.load_review(ident)

    def overview(self):
        page = box(True, 9)
        self.stack.add_named(scroll(page), "Overview")
        stage = box(gap=12)
        put(page, stage)
        self.hero, frame = card(True, 0, 0, "hero")
        stage.pack_start(self.hero, True, True, 0)
        put(frame, alloy.caption("PROTECTION"))
        details = box(True, 9, pad=13)
        frame.pack_start(details, True, True, 0)

        self.title_line = label("Checking protection…", wrap=True, role="heading")
        bezel = box(gap=0, role="bezel")
        screen = box(gap=10, role="screen")
        bezel.pack_start(screen, True, True, 0)
        emblem = alloy.shield(124)
        emblem.set_margin_start(6)
        put(screen, emblem)
        readout = box(True, 9)
        readout.set_valign(Gtk.Align.CENTER)
        readout.set_margin_end(14)
        screen.pack_start(readout, True, True, 0)
        self.sub = label(wrap=True)
        self.metrics = label(wrap=True, role="measure")
        self.metrics.set_no_show_all(True)
        self.signal = style(label("CHECKING…", role="measure", wrap=True), "signal")
        put(readout, self.signal, self.sub, self.metrics)
        self.hero_hint = label(wrap=True, role="muted")
        heading = box(gap=9)
        self.state_icon = style(Gtk.Image(pixel_size=25), "state")
        put(heading, self.state_icon)
        heading.pack_start(self.title_line, True, True, 0)
        put(details, heading)
        details.pack_start(bezel, True, True, 0)
        put(details, self.hero_hint)
        self.checklist = box(True, 6, role="checklist")
        self.checklist.set_no_show_all(True)
        self.first_step = label(wrap=True, role="smallhead")
        self.crisis_review = button("Review activity", self.show_results)
        self.crisis_recovery = button("Open offline scan", lambda *_: self.show_page("Offline scan"), True)
        self.crisis_dismiss = button("Dismiss false alarm…", self.dismiss_major_alert)
        for n, item in enumerate((self.first_step, self.crisis_review, self.crisis_recovery), 1):
            row = box(gap=10)
            put(row, label(f"{n:02d}", role="number"))
            row.pack_start(item, True, True, 0)
            row.show_all()
            put(self.checklist, row)
        self.crisis_dismiss_row = box(gap=10)
        self.crisis_dismiss_row.set_no_show_all(True)
        put(self.crisis_dismiss_row, label("04", role="number"))
        self.crisis_dismiss_row.pack_start(self.crisis_dismiss, True, True, 0)
        self.crisis_dismiss.show()
        put(self.checklist, self.crisis_dismiss_row)
        put(details, self.checklist)
        self.network_shortcut = button("Open Network", lambda *_: self.show_page("Network"), True)
        self.context_shortcut = button("Open details", self._open_context_shortcut)
        self.alert_shortcut = style(button("Review alerts", self.show_attention), "safe")
        self.watch = button("Start watching", self.toggle_watch)
        shortcuts = box(gap=8)
        put(details, shortcuts)
        for control in (self.network_shortcut, self.context_shortcut, self.alert_shortcut, self.watch):
            control.set_halign(Gtk.Align.START)
            control.set_no_show_all(True)
            put(shortcuts, control)

        panel, frame = card(True, 0, 0)
        put(stage, panel)
        put(frame, alloy.caption("SCAN OPTIONS"))
        actions = box(True, 6, pad=11)
        frame.pack_start(actions, True, True, 0)
        for title, description, icon, callback in (
            ("Quick scan", "Downloads, Desktop and ~/.local/bin if present.",
             "system-search", lambda *_: self.start("scan")),
            ("Scan a file…", "Check a file before opening it.", "text-x-generic", lambda *_: self.pick(False)),
            ("Scan a folder…", "Include files in subfolders.", "folder", lambda *_: self.pick(True)),
        ):
            action = style(Gtk.Button(), "scan")
            if not self.actions:
                style(action, "primary")
            heading = box(gap=8)
            put(heading, Gtk.Image.new_from_icon_name(icon+"-symbolic", Gtk.IconSize.BUTTON),
                label(title, role="smallhead"))
            action.add(heading)
            explanation = description + (" See Quick guide for custom folders." if title == "Quick scan" else "")
            action.set_tooltip_text(explanation)
            action.get_accessible().set_name(title)
            action.get_accessible().set_description(explanation)
            action.connect("clicked", callback)
            self.actions.append(action)
            hint = label(description, role="muted", wrap=True)
            hint.set_max_width_chars(28)
            put(actions, action, hint)
        offline = button("Offline scan…", lambda *_: self.show_page("Offline scan"))
        offline.set_tooltip_text("Restart into a read-only scan before Linux mounts your system drive.")
        actions.pack_end(offline, False, False, 0)

        strip = Gtk.Box(spacing=7, homogeneous=True)
        self.posture = {}
        for name in ("Files", "Bash", "Network", "Threat list", "Integrity", "Recovery"):
            chip = style(Gtk.Button(), "posture")
            words = box(True, 2)
            caption = label(name)
            value = label("Checking…", role="value")
            for item in (caption, value):
                item.set_xalign(.5)
                item.set_line_wrap(True)
            put(words, caption, value)
            chip.add(words)
            chip.connect("clicked", lambda _, n=name: self.open_posture(n))
            chip.get_accessible().set_name(name + " · Checking")
            strip.pack_start(chip, True, True, 0)
            self.posture[name] = chip, value
        put(page, strip)

        panel, frame = card(True, 0, 0)
        summary = self.activity_row = box(gap=12, pad=11)
        self.scan_progress_box = box(True, 6, pad=11)
        self.scan_progress_box.set_no_show_all(True)
        self.scan_progress_label = label("Preparing scan…", role="smallhead", wrap=True)
        self.scan_progress = Gtk.ProgressBar()
        self.scan_progress.set_show_text(True)
        put(self.scan_progress_box, self.scan_progress_label, self.scan_progress)
        self.scan_progress_label.show()
        self.scan_progress.show()
        self.scan_report = box(gap=12, pad=11)
        self.scan_report.set_no_show_all(True)
        self.scan_badge = label(role="tag")
        self.scan_badge.set_valign(Gtk.Align.START)
        self.scan_count = label(role="smallhead", wrap=True)
        self.scan_hint = label(wrap=True, role="muted")
        findings = box(True, 4)
        put(findings, self.scan_count, self.scan_hint)
        put(self.scan_report, self.scan_badge)
        self.scan_report.pack_start(findings, True, True, 0)
        self.scan_badge.show()
        findings.show_all()
        put(frame, alloy.caption("ACTIVITY"), self.scan_progress_box, self.scan_report, summary)
        copy = box(True, 5)
        self.attention = label("Recent activity", role="smallhead", wrap=True)
        self.summary = label(wrap=True, role="muted")
        put(copy, self.attention, self.summary)
        summary.pack_start(copy, True, True, 0)
        self.offline_link = button("Offline report", lambda *_: self.show_page("Offline scan"))
        self.offline_link.set_no_show_all(True)
        self.offline_link.get_child().set_line_wrap(True)
        review = button("View activity", self.show_results)
        review.set_valign(Gtk.Align.CENTER)
        put(summary, review)
        put(page, panel, self.offline_link)

    def show_signal(self, state):
        symbol, description, icon = SIGNALS[state]
        for widget in (self.signal, self.lamp):
            for role in SIGNALS:
                set_class(widget, role, role == state)
            widget.get_accessible().set_name(description)
        self.signal.set_text(symbol + "  " + description.upper())
        self.lamp.set_text(symbol)
        self.lamp.set_tooltip_text(description + " · " + self.title_line.get_text())
        self.state_icon.set_from_icon_name(icon, Gtk.IconSize.DIALOG)
        for role in ("calm", "caution", "critical"):
            set_class(self.hero, role, role == {"attention": "caution", "critical": "critical"}.get(state, "calm"))

    def _open_context_shortcut(self, *_):
        target = getattr(self, "_context_target", "Advanced") or "Advanced"
        self.show_page(target)
        if target == "Advanced" and hasattr(self, "coverage"):
            self.coverage.set_expanded(True)

    def open_posture(self, name):
        if name == "Network":
            self.show_page("Network")
        elif name == "Recovery":
            self.show_page("Offline scan")
        elif name == "Bash":
            self.show_page("Protection")
            self.options["bash_inspector"].grab_focus()
            self.settings_views["Protection"].get_vadjustment().set_value(0)
        elif name == "Files" and self.watch.get_visible():
            self.watch.grab_focus()
            if not self.job:
                self.result.set_text(self.posture[name][0].get_tooltip_text())
        else:
            self.show_page("Advanced")
            self.coverage.set_expanded(True)
            self.coverage.grab_focus()
            self.settings_views["Advanced"].get_vadjustment().set_value(0)
            if not self.job:
                self.result.set_text(self.posture[name][0].get_tooltip_text())

    def chip(self, name, value, help_text, role=None):
        button, readout = self.posture[name]
        status_tag(readout, value, role)
        button.set_tooltip_text(help_text)
        button.get_accessible().set_name(f"{name} · {value}")
        button.get_accessible().set_description(help_text)

    def network_readout(self, data):
        """Keep the Overview and Advanced readouts consistent with Network."""
        net = data.get("unified") if data.get("active") else None
        if (self.network_mode in ("safe", "unavailable") or (isinstance(net, dict) and net.get("partial"))
                or core_alerts.defense_gap(net, "wall")):
            return "Check", "caution"
        if isinstance(net, dict) and self.network_mode in ("lsm", "cgroup", "firewall"):
            if self.network_profile == "off":
                return "No profile", None
            if self.network_profile == "shadow":
                return "Preview", "caution"
            if net.get("pending"):
                return "Temporary", "caution"
            if self.network_profile in self.network_choices:
                return self.network_choices[self.network_profile][0], "safe"
        return ("No report" if self.nav["Network"].get_visible() else "Optional"), None

    def update_posture(self, data, boot):
        live = data["active"] and data.get("phase") == "Monitoring" and not data.get("report_incomplete")
        if not data["active"]:
            self.chip("Files", "Manual", "Only files you choose are scanned. Check Overview for scan options.")
        elif not live:
            self.chip("Files", "Check", "Background checks haven’t reported that they’re ready.", "caution")
        elif not data.get("folders"):
            self.chip("Files", "No report", "The monitor hasn’t reported any watched folders.", "caution")
        elif data.get("on_demand") or not data.get("engine") or data.get("coverage_errors") or data.get("xdg_changed"):
            self.chip("Files", "Limited", "Some background checks are limited. Review the monitored folders.", "caution")
        else:
            self.chip("Files", "Watching", "Watching selected folders only. See the folders in Advanced.", "safe")
        if not self.saved_settings:
            self.chip("Bash", "Check", preferences.MISMATCH, "caution")
        elif not self.saved_settings["bash_inspector"]:
            self.chip("Bash", "Off", "Clipboard checks are opt-in. Turn them on in Protection.")
        elif self.gnome_active or self.inspector:
            limited = bool(self.inspector and self.inspector.window)
            self.chip("Bash", "In app" if limited else "Active", self.inspector_info(),
                      "caution" if limited else "safe")
        else:
            self.chip("Bash", "Enabled", "Enabled in Protection. Copy ls -la to check that the drawer opens.")
        value, role = self.network_readout(data)
        self.chip("Network", value, self.network_detail.get_text(), role)
        if not live or not data.get("engine"):
            self.chip("Threat list", "Unknown", "No live scanner report. Check the threat list before relying on a scan.")
        elif current_definitions(data.get("db_time")):
            self.chip("Threat list", "Current", "The reported list is within the 72-hour age limit.", "safe")
        else:
            self.chip("Threat list", "Check date", "The list is stale or its date is invalid. Check FreshClam.", "caution")
        valid = data.get("audit", {}).get("valid")
        if valid is False or boot == "alert":
            self.chip("Integrity", "Failed", "Activity history or the startup check failed. Review the recovery steps.", "danger")
        elif live and valid is True and boot != "pending":
            self.chip("Integrity", "Verified", "The monitor verified activity history. See Advanced for boot guard status.", "safe")
        else:
            self.chip("Integrity", "Unknown", "No current verification of activity history. See Advanced for details.")
        if "Recovery" in self.posture:
            rescue = data.get("rescue_status")
            if isinstance(rescue, tuple) and len(rescue) == 3:
                self.chip("Recovery", rescue[0], rescue[2], rescue[1])
            elif HOME_ONLY:
                self.chip("Recovery", "N/A", "Offline host boot scans are unavailable in the SteamOS sandbox.")
            else:
                self.chip("Recovery", "Check", "Open Offline scan to check Debian Live Rescue readiness.")

    def guide(self):
        page = box(True, 14)
        self.stack.add_named(scroll(page), "Quick guide")
        put(page, label("Quick guide", role="heading"))
        for title, advice, action, handler in (
            ("Where do I start?", "Quick scan checks Downloads, Desktop and ~/.local/bin where available. "
             "It reads folder locations from ~/.config/user-dirs.dirs and defaults to ~/Downloads and ~/Desktop. "
             "A custom XDG_CONFIG_HOME does not redirect this lookup. "
             "It skips folders mapped to your whole home or the filesystem root. "
             "Use Scan a folder for Documents or another location. Large or locked files can be checked only in part. "
             "A home scan can trigger file traps. Review monitor alerts even if no files are flagged.",
             "Choose a scan", lambda *_: self.show_page("Overview")),
            ("I got a warning. What now?", "Leave unfamiliar files closed. Select the warning in Activity to see why it appeared. "
             "Quarantine moves an eligible file aside. Restore… puts it back. Only mark a warning safe if you’ve verified it.",
             "View activity", self.show_results),
            ("How do I get help?", "Select a warning, then Investigate to see related events. Save .txt… creates a report and "
             "separate instructions on this computer. Read both before sharing them with someone you trust.",
             "Investigate", lambda *_: self.show_page("Investigate")),
            ("Is the scanner working?", "A test checks the scanner using harmless examples. It won’t scan your folders. "
             "No scan can rule out every threat. Keep your system updated and back up important files.",
             "Test scanner", lambda *_: self.start("self-test")),
        ):
            panel, body = card(True, 7)
            control = button(action, handler)
            control.set_halign(Gtk.Align.START)
            put(body, label(title, role="smallhead"), label(advice, wrap=True), control)
            put(page, panel)
            if action == "Test scanner":
                self.actions.append(control)

    def update_alert_count(self, pending, urgent, show_safe, attention_only):
        self.needs_attention.set_label(f"Needs attention ({pending:,})")
        self.alert_count.set_visible(bool(pending))
        self.alert_count.set_text(str(pending) if pending < 100 else "99+")
        alloy.tone(self.alert_count, "danger" if urgent else "caution")
        noun = "alert" if pending == 1 else "alerts"
        self.nav["Activity"].get_accessible().set_name(f"Activity · {pending:,} {noun}" if pending else "Activity")
        self.activity_scope.set_text(
            "Reversing a safe decision allows future warnings again." if show_safe else
            "Latest 250 unsilenced alerts. Some files may already be quarantined." if attention_only else
            "Recent scans and separate monitor alerts.")

    def show_results(self, *_):
        had_incomplete = bool(self.scan_attention)
        self.scan_attention = False
        self.record_filter = None
        self.all_activity.set_active(True)
        if had_incomplete:
            self.limits.set_active(True)
        self.review_scan.hide()
        self.show_page("Activity")

    def show_attention(self, *_):
        self.needs_attention.set_active(True)
        self.show_page("Activity")

    def change_filter(self, control):
        if isinstance(control, Gtk.RadioButton) and not control.get_active():
            return
        self.limits.set_visible(self.all_activity.get_active())
        self.rows.clear()
        self.records = self.visible_records = self.record_filter = None
        self.advice.set_text("Loading activity…")
        self.refresh()

    def _apply_activity_filter(self, *_):
        rows = self.records
        if rows is None:
            return
        query = (self.activity_search.get_text().strip().lower()
                 if hasattr(self, "activity_search") else "")
        previous = self.selected()
        filtered = []
        for row in rows:
            _at, kind, path, reason, _sha, _ident, decision = row
            if query:
                rule = decision.get("rule_id") or ""
                title = finding(kind, rule)[0]
                haystack = f"{path} {rule} {reason} {title}".lower()
                if query not in haystack:
                    continue
            filtered.append(row)
        self.visible_records = filtered
        self.rows.clear()
        index = 0
        for n, (at, kind, path, reason, _sha, ident, decision) in enumerate(filtered):
            if previous and previous[5] == ident:
                index = n
            quarantined = bool(decision.get("quarantined"))
            badge_level = "quarantined" if quarantined else kind
            badge_title = "Quarantined" if quarantined else finding(kind, decision.get("rule_id"))[0]
            self.rows.append(
                [table_time(events.format_time(at)), badge_title,
                 safe(Path(path).name or path) + "   ·   " + safe(reason), badge_level]
            )
        show_safe = self.safe_list.get_active()
        attention_only = self.needs_attention.get_active()
        if filtered:
            self.table.get_selection().select_path(index)
        else:
            self.select(None)
            if query:
                self.advice.set_text("No matching entries")
                self.detail.set_text("No activity rows match your filter. Clear the search box to view all entries.")
            else:
                self.advice.set_text("No saved decisions" if show_safe else "Nothing to review here")
                self.detail.set_text(
                    "Warnings you mark safe will appear here."
                    if show_safe
                    else "No unresolved matches or review alerts. All activity includes quarantined items and errors."
                    if attention_only
                    else "Warnings and scan problems appear here. Go to Overview to start a scan."
                )

    def activity_page(self):
        page = box(True, 12)
        self.stack.add_named(page, "Activity")
        top = box()
        self.activity = label("Activity", role="heading")
        top.pack_start(self.activity, True, True, 0)
        self.needs_attention = Gtk.RadioButton.new_with_label_from_widget(None, "Needs attention")
        self.all_activity = Gtk.RadioButton.new_with_label_from_widget(self.needs_attention, "All activity")
        self.safe_list = Gtk.RadioButton.new_with_label_from_widget(self.needs_attention, "Safe list")
        self.all_activity.set_active(True)
        self.limits = Gtk.CheckButton.new_with_label("Include partial scans")
        self.limits.set_active(False)
        tabs = box(gap=0, role="linked")
        for b in (self.needs_attention, self.all_activity, self.safe_list):
            b.set_mode(False)
            b.connect("toggled", self.change_filter)
            put(tabs, b)
        self.needs_attention.set_tooltip_text("Signature matches and review alerts in saved history that are not silenced or resolved.")
        self.limits.connect("toggled", self.change_filter)
        put(top, tabs)
        put(page, top)
        scope = box(gap=8)
        self.activity_scope = label("Includes earlier scans and separate monitor alerts.", role="muted", wrap=True)
        self.activity_search = Gtk.SearchEntry()
        self.activity_search.set_placeholder_text("Filter by path, rule, or reason…")
        self.activity_search.set_width_chars(24)
        self.activity_search.get_accessible().set_name("Filter activity by path, rule, or reason")
        self.activity_search.connect("search-changed", self._apply_activity_filter)
        scope.pack_start(self.activity_scope, True, True, 0)
        put(scope, self.activity_search, self.limits)
        put(page, scope)
        self.rows = Gtk.ListStore(str, str, str, str)
        self.table = Gtk.TreeView(model=self.rows)
        self.table.set_headers_visible(True)
        self.table.get_accessible().set_name("Activity. Press Enter to investigate this finding.")
        self.table.connect("row-activated", self.open_case)
        for idx, heading in enumerate(("Local time", "Type", "Finding")):
            if idx == 1:
                self.table.append_column(severity_column(idx, 3))
                continue
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 9)
            cell.set_property("xpad", 8)
            if idx == 2:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(heading, cell, text=idx)
            column.set_expand(idx == 2)
            self.table.append_column(column)
        self.table.get_selection().connect("changed", self.select)
        split = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
        history = scroll(self.table)
        history.set_min_content_height(106)
        split.pack1(history, True, False)
        split.set_position(163)
        page.pack_start(split, True, True, 0)
        panel, inside = card(True, 7, 11)
        title = box(gap=9)
        self.severity = label(role="tag")
        self.source = label(role="field", wrap=True)
        put(title, self.severity, self.source)
        self.copy_path = style(button("Copy path", self.copy_finding_path), "link")
        self.copy_path.set_no_show_all(True)
        title.pack_end(self.copy_path, False, False, 0)
        self.finding_header = title
        self.finding_header.set_no_show_all(True)
        for child in (self.severity, self.source):
            child.show()
        explanation = box(True, 5)
        self.finding_path = label(wrap=True, role="muted")
        self.finding_path.set_selectable(True)
        self.finding_path.set_no_show_all(True)
        self.advice = label(wrap=True, role="smallhead")
        self.detail = label(wrap=True)
        self.detail.set_selectable(True)
        self.question = label(wrap=True, role="muted")
        self.question.set_no_show_all(True)
        self.allow = button("Mark safe…", self.decide)
        self.dismiss_btn = button("Dismiss", self.dismiss_selected)
        self.dismiss_btn.set_tooltip_text("Hide this entry from Activity without marking future occurrences safe. Audit history stays intact.")
        self.dismiss_btn.set_sensitive(False)
        self.isolate = style(button("Quarantine…", self.quarantine), "safe")
        self.isolate.set_tooltip_text("Move the file aside and remove permission to run it. Restore it from Activity. "
                                      "A running program can keep running.")
        self.isolate.get_accessible().set_description(self.isolate.get_tooltip_text())
        self.allow.set_sensitive(False)
        self.isolate.set_sensitive(False)
        buttons = box()
        self.inspect = button("Investigate", self.open_case)
        self.inspect.set_tooltip_text("View the timeline and export this finding. Ctrl+I")
        self.inspect.set_sensitive(False)
        put(buttons, self.inspect, self.isolate, self.allow, self.dismiss_btn)
        buttons.pack_end(button("Restore…", self.restore), False, False, 0)
        self.more = Gtk.Expander(label="Technical details")
        self.technical = label(wrap=True, role="muted")
        self.technical.set_selectable(True)
        self.more.add(self.technical)
        self.more.set_no_show_all(True)
        self.technical.show()
        put(explanation, self.finding_path, self.detail, self.question, self.advice, self.more)
        self.explanation = scroll(explanation)
        self.explanation.set_overlay_scrolling(False)
        self.explanation.set_min_content_height(88)
        self.explanation.get_accessible().set_name("Finding evidence and next steps")
        put(inside, title)
        inside.pack_start(self.explanation, True, True, 0)
        put(inside, buttons)
        split.pack2(panel, True, False)

    def copy_finding_path(self, *_):
        row = self.selected()
        if row and os.path.isabs(row[2]):
            path = safe(row[2])
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(path, -1)
            self.result.set_text("Copied the displayed path." if path == row[2] else
                                 "Copied the displayed path with hidden characters escaped.")

    def open_case(self, *_):
        row = self.selected()
        if row:
            self.show_page("Investigate", row[5])

    def review_page(self):
        self.review = self.review_text = self.review_id = None
        self.review_loading = self.exporting = False
        page = box(True, 12)
        self.stack.add_named(page, "Investigate")
        header = box()
        header.pack_start(label("Investigate", role="heading"), True, True, 0)
        self.refresh_report = button("Refresh", lambda *_: self.load_review(self.review_id))
        self.export_report = button("Save .txt…", self.save_report, True)
        self.export_report.set_tooltip_text("Save a private report and a separate AI instruction file.")
        self.export_report.set_sensitive(False)
        put(header, self.refresh_report, self.export_report)
        put(page, header)

        put(page, label("Redacted timeline and private report export. Paths and hashes are hidden.",
                        wrap=True, role="muted"))
        tile, about = card(True, 5, 10, "review")
        self.review_tile = tile
        self.review_status = label(wrap=True, role="smallhead")
        self.review_scope = label(wrap=True, role="muted")
        put(about, self.review_status, self.review_scope)
        put(page, tile)
        self.review_rows = Gtk.ListStore(str, str, str, str)
        self.case_table = Gtk.TreeView(model=self.review_rows)
        self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        self.case_table.connect("query-tooltip", self.utc_tooltip)
        self.case_table.set_has_tooltip(True)
        for idx, title in enumerate(("ID", "Local time", "Type", "Observation")):
            if idx == 2:
                self.case_table.append_column(severity_column(idx, idx))
                continue
            cell = Gtk.CellRendererText()
            cell.set_property("ypad", 8)
            cell.set_property("xpad", 9)
            if idx == 3:
                cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, cell, text=idx)
            column.set_expand(idx == 3)
            self.case_table.append_column(column)
        self.case_table.get_selection().connect("changed", self.choose_case)
        self.case_table.connect("row-activated", self.case_timeline)
        page.pack_start(scroll(self.case_table), True, True, 0)

        panel, detail = card(True, 7, 11)
        self.review_origin = label(wrap=True, role="field")
        self.review_why = label(wrap=True)
        self.review_why.set_selectable(True)
        self.review_advice = label("Select a finding to review its context.", wrap=True)
        self.review_advice.set_selectable(True)
        actions = box()
        self.all_cases = button("All groups", lambda *_: self.load_review(None))
        self.timeline = button("View timeline", self.case_timeline)
        put(actions, self.all_cases, self.timeline)
        redacted = box(True, 5)
        put(redacted, self.review_origin, self.review_why, self.review_advice)
        self.review_detail = scroll(redacted)
        self.review_detail.set_min_content_height(115)
        self.review_detail.set_overlay_scrolling(False)
        put(detail, self.review_detail, actions)
        put(page, panel)
        self.all_cases.set_sensitive(False)
        self.timeline.set_sensitive(False)

    def utc_tooltip(self, table, x, y, keyboard, tooltip):
        if keyboard:
            index = self.case_index()
        else:
            hit = table.get_path_at_pos(*table.convert_widget_to_bin_window_coords(x, y))
            index = hit[0].get_indices()[0] if hit else None
        if index is None or not self.review or index >= len(self.case_rows):
            return False
        tooltip.set_text(self.case_rows[index]["at"].replace("T", " ").replace("Z", " UTC"))
        return True

    def load_review(self, ident):
        if self.exporting or self.review_loading:
            self.result.set_text("Wait for the current report to finish, then select a finding.")
            return
        self.review_loading = True
        self.review_id = ident
        self.review = self.review_text = None
        self.review_rows.clear()
        self.export_report.set_sensitive(False)
        self.timeline.set_sensitive(False)
        self.refresh_report.set_sensitive(False)
        self.all_cases.set_sensitive(False)
        self.review_status.set_text("Checking the journal and protection status…")
        self.review_scope.set_text("This view hides paths and file hashes.")
        self.review_origin.set_text("")
        self.review_why.set_text("")
        self.review_advice.set_text("")

        def read():
            try:
                tool = "hearthav_investigate" if ident else "hearthav_triage"
                view = audit.invoke(tool, {"id": ident} if ident else {})
                status = investigation.coverage()
                text = investigation.render(view, status)
                GLib.idle_add(self.display_review, view, status, text, None, None)
            except audit.AuditError as exc:
                GLib.idle_add(self.display_review, None, None, None, exc.code, safe(str(exc)))
            except Exception as exc:
                GLib.idle_add(self.display_review, None, None, None, "error", safe(str(exc)))

        try:
            threading.Thread(target=read, daemon=True).start()
        except (OSError, RuntimeError):
            self.review_loading = False
            self.refresh_report.set_sensitive(True)
            self.all_cases.set_sensitive(bool(self.review_id))
            self.review_status.set_text("Could not start report load.")
            self.review_scope.set_text("Too many background tasks are running. Try Refresh in a moment.")

    def display_review(self, view, status, text, error_code=None, error_msg=None):
        self.review_loading = False
        if self.closed:
            return False
        self.refresh_report.set_sensitive(True)
        self.all_cases.set_sensitive(bool(self.review_id))
        if not view:
            if error_code == "no_history":
                self.review_status.set_text("No activity history yet.")
                self.review_scope.set_text("No activity history yet — run a scan first.")
            elif error_code == "not_found":
                self.review_status.set_text("This event is no longer in local history.")
                self.review_scope.set_text("The event may have expired. Return to All groups to inspect current history.")
            else:
                self.review_status.set_text("This report is unavailable.")
                self.review_scope.set_text(
                    error_msg or "Check local history permissions or return to All groups."
                )
            return False
        self.review, self.review_text = view, text
        self.export_report.set_sensitive(True)
        if self.review_id:
            rows = view["timeline"]
            title = f"Timeline for #{self.review_id}   ·   Showing {len(rows)} of {view['candidate_count']}"
            self.case_table.get_accessible().set_name("Event timeline in local time. Press Enter to change the focus.")
        else:
            rows = [g["focus"] for g in view["groups"]]
            title = f"Review queue   ·   Showing {len(rows)} of {view['group_count']}"
            self.case_table.get_accessible().set_name("Review queue. Press Enter to inspect the selected event.")
        guard_ok = status.get("guard") in ("ready", "not_applicable")
        inventory_ok = status.get("inventory") in ("passed", "not_applicable")
        risk = ("Check coverage" if status["heartbeat"] != "recent" or status.get("definitions") != "within_age_limit"
                or status.get("watch_errors") or status.get("browser_gaps") or status.get("intrusion_trap_gap")
                or status.get("browser_pass_completed") is False or not guard_ok or not inventory_ok
                or status.get("shield") in ("stale", "degraded") else "Local history consistent")
        if status["heartbeat"] != "recent":
            risk = "Monitor " + status["heartbeat"]
        if view["unconfirmed_pauses"]:
            risk = "Check pause outcome"
        if not view["integrity"]["valid"]:
            risk = "History verification failed"
        set_class(self.review_tile, "critical", not view["integrity"]["valid"])
        set_class(self.review_tile, "caution", view["integrity"]["valid"] and risk != "Local history consistent")
        self.review_status.set_text(title + "   ·   " + risk)
        guard_label = "Desktop mode" if status.get("guard") == "not_applicable" else status.get("guard", "unknown")
        inv_label = "Desktop mode" if status.get("inventory") == "not_applicable" else status.get("inventory", "unknown")
        self.review_status.set_tooltip_text(
            f"Monitor {status['heartbeat']}   ·   Guard {guard_label}   ·   Inventory {inv_label}"
        )
        suffix = "   ·   Older findings omitted" if view["older_omitted"] or view["history_gap"] else ""
        self.review_scope.set_text(
            f"{local_time(view['as_of'])} local   ·   Findings checked  {view['examined']}   ·   "
            f"{view['coverage_gaps']} with coverage gaps   ·   {view['approved_rows']} approved" + suffix
        )
        self.case_rows = rows
        focus = 0
        for i, item in enumerate(rows):
            if item["id"] == self.review_id:
                focus = i
            text = item["observation"]
            if item["coverage_gap"] and item["level"] in ("match", "review"):
                text = "Incomplete check   ·   " + text
            if item["approval_id"]:
                text = "Approved   ·   " + text
            self.review_rows.append([f"#{item['id']}", table_time(local_time(item["at"])),
                                     item["level"].capitalize(), text])
        if rows:
            self.case_table.get_selection().select_path(focus)
            self.case_table.scroll_to_cell(Gtk.TreePath.new_from_indices([focus]), None, True, 0.5, 0)
        else:
            self.review_advice.set_text("There’s nothing to investigate here. Check Activity for recent warnings.")
        if not self.job and self.stack.get_visible_child_name() == "Investigate":
            self.result.set_text("Save a private report and AI instructions. No data is sent from HearthAV.")
        return False

    def case_index(self):
        model, it = self.case_table.get_selection().get_selected()
        if it is not None:
            return model.get_path(it).get_indices()[0]

    def choose_case(self, *_):
        index = self.case_index()
        self.timeline.set_sensitive(False)
        if index is None or not self.review:
            return
        item = self.case_rows[index]
        self.timeline.set_sensitive(item["id"] != self.review_id and not self.exporting)
        if self.review_id:
            guidance = investigation.advice(item)
            context = {
                "focus": "Timeline focus",
                "same_sha256": "Same file hash",
                "same_subject_and_pid_within_5s": "Same subject and PID within five seconds",
                "same_subject_only": "Same subject only",
                "time_only": "Close in time only",
            }[item["link"]]
        else:
            group = self.review["groups"][index]
            guidance = group["guidance"]
            by = "hash" if item["content"] else "subject"
            context = ("Single finding" if group["rows"] == 1 else
                       f"{group['rows']} grouped by {by}   ·   Rules  {group['rules']}")
        action = next((a for a in reversed(self.review["actions"]) if a["id"] == item["id"]), None)
        place = item["location_hint"]
        location = LOCATIONS.get(place, place.replace("_", " ").capitalize())
        detail = f"#{item['id']}   ·   {context}   ·   {location}"
        if action:
            detail += "   ·   " + action["action"].replace("_", " ")
        if any(pause["id"] == item["id"] for pause in self.review["unconfirmed_pauses"]):
            guidance = "Pause requested without a later resume or skip in this view. Check current status independently."
        self.review_origin.set_text(evidence_source(item["level"], item["rule_id"]) + "   ·   " + detail)
        self.review_why.set_text(item["observation"])
        self.review_advice.set_text(review_guidance(guidance, self.managed))
        self.review_detail.get_vadjustment().set_value(0)

    def case_timeline(self, *_):
        index = self.case_index()
        if index is not None and self.case_rows[index]["id"] != self.review_id:
            self.load_review(self.case_rows[index]["id"])

    def save_report(self, *_):
        if self.exporting or not self.review_text:
            return
        text = self.review_text
        scope = f"the timeline for #{self.review_id}" if self.review_id else "the review queue"
        if not self.confirm(
            "Save two private text files?",
            f"This saves {scope} and separate AI instructions. Paths, hashes and raw messages are hidden. "
            "Times, activity and security status are sensitive. Review both files before sharing.",
            "Save files",
        ):
            return
        self.exporting = True
        for w in (self.export_report, self.refresh_report, self.timeline, self.all_cases):
            w.set_sensitive(False)

        def write():
            try:
                paths = investigation.write_pair(text)
            except Exception:
                paths = None
            GLib.idle_add(self.saved_report, paths)

        try:
            threading.Thread(target=write, daemon=False).start()
        except (OSError, RuntimeError):
            self.saved_report(None)

    def saved_report(self, paths):
        self.exporting = False
        if self.closed:
            return False
        self.export_report.set_sensitive(True)
        self.refresh_report.set_sensitive(True)
        self.all_cases.set_sensitive(bool(self.review_id))
        self.choose_case()
        if not paths:
            self.result.set_text("Report save failed. Check the permissions and space in your private state folder.")
            return False
        voices.play("report-saved")
        folder = str(Path(paths["report"]).parent)
        self.result.set_text("Saved a local report and AI instructions. Review them before sharing.")
        dialog = themed_dialog(Gtk.Dialog(title="Reports saved", transient_for=self, modal=True))
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        body = box(True, 12, pad=20)
        path = Gtk.Entry(text=folder, editable=False)
        path.get_accessible().set_name("Private report folder")
        put(body, label("Two text files saved", role="smallhead"),
            label(investigation.REPORT + "\n" + investigation.GUIDE),
            label("Copy this folder path. In Files, press Ctrl+L and paste the path.", wrap=True), path)
        dialog.get_content_area().add(body)
        dialog.show_all()
        path.grab_focus()
        path.select_region(0, -1)
        dialog.run()
        dialog.destroy()
        return False

    def network_page(self):
        page = box(True, 14)
        self.stack.add_named(scroll(page), "Network")
        put(page, label("Network", role="heading"))
        panel, body = card(True, 8, 20, "hero")
        self.network_title = label("Checking firewall status…", role="heading", wrap=True)
        self.network_detail = label(wrap=True, role="muted")
        put(body, self.network_title, self.network_detail)
        put(page, panel)
        self.zone_warning, warning = card(True, 5, 14, "review")
        style(self.zone_warning, "caution")
        self.zone_instructions = label(wrap=True)
        put(warning, label("An online task needs attention", role="smallhead"), self.zone_instructions)
        self.zone_warning.set_no_show_all(True)
        warning.show_all()
        put(page, self.zone_warning)
        self.network_busy = self.network_ready = False
        self.network_feedback = False
        self.network_profile = None
        self.network_mode = None
        self.network_choices = {
            "balanced": ("Balanced", "Block unexpected incoming connections. Apps can go online unless a rule blocks them."),
            "public": ("Public Wi-Fi", "Use tighter limits on repeated remote login attempts when you travel."),
            "shadow": ("Preview for 24 hours", "HearthAV’s firewall stops blocking during the preview. "
                       "Other firewalls keep their settings. Some connections may be missing from the count."),
            "server": ("Server", "Allow more remote login attempts. Set up rules for the services you want to share."),
            "strict": ("Strict", "Block outgoing connections unless a rule allows them. Some apps may go offline."),
            "lockdown": ("Lockdown", "Restrict both incoming and outgoing connections. Check your access rules first."),
        }
        panel, body = card(True, 10)
        self.network_choice = Gtk.ComboBoxText()
        for key, (title, _) in self.network_choices.items():
            self.network_choice.append(key, title)
        self.network_choice.get_accessible().set_name("Firewall profile")
        self.network_explain = label(wrap=True, role="muted")
        self.network_choice.connect("changed", lambda w: self.network_explain.set_text(
            self.network_choices[w.get_active_id()][1]))
        self.network_choice.set_active_id("balanced")
        self.network_try = button("Try for 30 seconds", self.network_change, True)
        self.network_end = button("End preview", lambda *_: self.network_command(["end-preview"]), True)
        self.network_end.set_no_show_all(True)
        row = box()
        row.pack_start(self.network_choice, True, True, 0)
        put(row, self.network_try)
        self.profile_row = row
        self.network_note = label(wrap=True, role="muted")
        header = box()
        self.network_heading = label("Choose a firewall profile", role="smallhead")
        header.pack_start(self.network_heading, True, True, 0)
        put(header, self.network_end)
        put(body, header, row, self.network_explain, self.network_note)
        self.network_controls = panel
        panel.set_no_show_all(True)
        body.show_all()
        put(page, panel)
        panel, body = card(True, 8)
        head = box()
        self.network_activity = label("Blocked connections", role="smallhead")
        head.pack_start(self.network_activity, True, True, 0)
        self.manage_apps = button("Manage apps", self.network_apps)
        self.manage_apps.set_no_show_all(True)
        put(head, self.manage_apps, button("View activity", lambda *_: self.show_page("Activity")))
        self.network_help = label(role="muted", wrap=True)
        put(body, head, self.network_help)
        put(page, panel)
        advanced = Gtk.Expander(label="Advanced · Firewall rules")
        editor = box(True, 8, pad=10)
        self.policy_text = Gtk.TextView(monospace=True)
        self.policy_text.get_accessible().set_name("Draft firewall policy in TOML")
        self.policy_text.get_buffer().set_text('profile = "balanced"\n')
        self.policy_text.set_size_request(-1, 130)
        self.policy_result = label(wrap=True, role="muted")
        self.policy_result.set_selectable(True)
        self.policy_checked = self.policy_revision = None
        self.policy_try = button("Try rules", self.policy_apply)
        self.policy_load_button = button("Load current rules", self.policy_load)
        self.policy_try.set_sensitive(False)
        self.policy_text.get_buffer().connect("changed", self.policy_changed)
        self.policy_text.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.policy_result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        actions = box(gap=6)
        put(actions, self.policy_load_button, button("Edit table", self.policy_table),
            button("Check rules", self.network_preview), self.policy_try)
        vpn = box(gap=10)
        self.vpn_button = button("Add VPN rule…", self.policy_vpn)
        put(vpn, self.vpn_button, label("Allow a VPN server or its DNS in Strict or Lockdown.", role="muted", wrap=True))
        put(editor, label("Load current rules before making live changes. Checking a draft keeps your connections unchanged.", wrap=True),
            actions, vpn, self.policy_text, self.policy_result)
        advanced.add(editor)
        put(page, advanced)
        self.network_advanced = advanced
        editor.show_all()
        self.network_tool = Path("/usr/bin/hearth-ctl")

    def network_status(self, data):
        net = data.get("unified") if data.get("active") else {}
        if not isinstance(net, dict):
            net = {}
        mode, profile = net.get("mode"), net.get("profile")
        installed = self.network_tool.is_file()
        preview = profile == "shadow"
        self.zone_warning.set_visible(mode == "lsm" and net.get("zones_unavailable") is True)
        self.nav["Network"].set_visible(installed or bool(net) or data.get("managed") is not None)
        self.network_activity.set_text("Preview results" if preview else "Connection activity")
        self.network_help.set_text(
            "The count is an estimate. Some connections, including UDP traffic, may be missed. "
            "Check that your usual apps work when you try a blocking profile."
            if preview else "Check which program was running before allowing a connection. If you’re unsure, keep it blocked.")
        title = "Network protection is optional"
        detail = "The HearthAV firewall tools aren’t installed. You can still scan files and review activity."
        managed = data.get("managed") is not None
        self.zone_instructions.set_text("Leave the task on hold. " + (
            "Ask your administrator to check it before starting it again." if managed else
            "Check it in Activity or ask someone you trust before restarting it.") + " Other apps can keep running.")
        if mode == "unavailable" or (not mode and (installed or data.get("unified"))):
            title = "Firewall status unavailable"
            detail = "Previously applied rules may still be active. " + (
                "Ask your administrator to check the protection service." if managed else
                "Check Advanced or ask someone you trust to help verify the service.")
        elif mode == "safe":
            title, detail = "Safe mode", "Kernel monitoring is off for recovery. Basic firewall rules may still apply."
        elif profile == "off":
            title = "No active profile reported"
            detail = ("Choose a profile below to try network protection." if net.get("control")
                      else "Firewall management is disabled. Previously applied rules may still be active.")
        elif isinstance(profile, str) and profile in self.network_choices:
            title = "Firewall · " + self.network_choices[profile][0]
            detail = ("HearthAV’s firewall is observing connections without blocking them."
                      if preview else "Network rules are active for everyone using this computer.")
            if net.get("pending"):
                title = "Temporary settings"
                detail = (detail + " " if preview else "") + "These changes will be undone unless an administrator confirms them."
        count = net.get("preview_count")
        if type(count) is int and 0 <= count < 1 << 64 and (preview or count):
            noun = "alert" if count == 1 else "alerts"
            detail += f" Preview recorded {count:,} connection {noun} for this account."
        if mode == "cgroup":
            detail += " Kernel file blocking and some checks on existing connections are unavailable."
        elif mode == "firewall":
            detail += " Kernel monitoring is off. File scans work independently."
        if "wall" in net:
            detail += " HearthWall · " + core_alerts.defense_summary(net, "wall") + "."
            wall = net["wall"]
            if isinstance(wall, dict) and wall.get("active") is True:
                counts = [wall.get(k) for k in ("reviews", "throttled", "blocked", "isolated")]
                if all(type(n) is int and 0 <= n < 1 << 64 for n in counts):
                    reviews, throttled, blocked, isolated = counts
                    detail += (f" Since service start for this account, {reviews:,} reviews, "
                               f"{throttled:,} traffic limits, {blocked:,} blocks and {isolated:,} task isolations.")
        if net.get("partial") is True:
            detail += " Home folder monitoring is incomplete."
        factors = net.get("factors")
        if isinstance(factors, list) and len(factors) == 3 and all(type(k) is str and k in core_alerts.FACTORS for k in factors):
            self.evidence.set_text("What stood out in the latest high-priority alert  ·  "
                                   + ", ".join(core_alerts.FACTORS[k] for k in factors))
            self.evidence.show()
        else:
            self.evidence.hide()
        if managed:
            detail += " Your administrator manages these rules. Changes need a separate policy review."
        self.network_title.set_text(title)
        self.network_detail.set_text(detail)
        if mode in ("lsm", "cgroup", "firewall") and profile != self.network_profile:
            self.network_choice.set_active_id(profile if isinstance(profile, str) and profile in self.network_choices else "balanced")
            self.network_feedback = False
        self.network_mode = mode
        self.network_profile = profile
        self.manage_apps.set_visible(installed and not managed and mode == "lsm")
        self.network_controls.set_visible(installed and not managed and mode in ("lsm", "cgroup", "firewall"))
        self.network_advanced.set_visible(installed and not managed)
        self.network_ready = not managed and net.get("control") is True and not net.get("pending")
        editable = self.network_ready and not self.network_busy and profile != "shadow"
        self.network_choice.set_sensitive(editable)
        self.network_heading.set_text("Return to previous settings" if preview else "Choose a firewall profile")
        self.profile_row.set_visible(not preview)
        self.network_try.set_visible(not preview)
        self.network_choice.set_visible(not preview)
        self.network_explain.set_visible(not preview)
        self.network_try.set_sensitive(editable)
        self.apps_ready = installed and not managed and mode == "lsm" and not net.get("pending")
        self.manage_apps.set_sensitive(self.apps_ready and not self.network_busy)
        self.policy_load_button.set_sensitive(editable)
        self.vpn_button.set_sensitive(editable and bool(self.policy_revision))
        self.policy_try.set_sensitive(editable and bool(self.policy_revision) and self.policy_checked is not None)
        self.network_end.set_visible(profile == "shadow")
        self.network_end.set_sensitive(self.network_ready and not self.network_busy)
        if not self.network_busy and not self.network_feedback:
            if net.get("pending"):
                note = "Waiting for confirmation."
            elif preview:
                note = "End the preview to restore your previous settings. Administrator approval is required."
            elif self.network_ready:
                note = "Administrator approval is required. Test your connection before keeping any change."
            else:
                note = "Firewall changes require administrator setup."
            self.network_note.set_text(note)

    def network_read(self, args, finished, text=None, admin=False):
        """Read-only queries and local policy parsing, always off the GTK thread."""
        program = self.network_tool
        def worker():
            command = [program, *args]
            if admin:
                command = ["/usr/bin/pkexec", "--disable-internal-agent", *command]
            try:
                result = subprocess.check_output(command, input=text, text=True, timeout=60 if admin else 5,
                                                 stderr=subprocess.DEVNULL, cwd="/", env=_clean_env())
            except (OSError, subprocess.SubprocessError, UnicodeError):
                result = None
            GLib.idle_add(lambda: False if self.closed else finished(result))
        try:
            threading.Thread(target=worker, daemon=True).start()
        except (OSError, RuntimeError):
            GLib.idle_add(lambda: False if self.closed else finished(None))

    def network_question(self, title, explanation, action):
        dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=title))
        dialog.format_secondary_text(explanation)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button(action, Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        accepted = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return accepted

    def network_apps(self, *_):
        self.network_note.set_text("Checking managed apps…")
        self.network_read(["apps"], self.network_apps_ready)

    def network_apps_ready(self, raw):
        try:
            apps = json.loads(raw or "null")
            if type(apps) is not list or len(apps) > 32:
                raise ValueError()
            for row in apps:
                if (type(row) is not list or len(row) != 9 or type(row[0]) is not str
                        or not re.fullmatch("[0-9a-f]{64}", row[0]) or type(row[1]) is not str
                        or not re.fullmatch("[a-z0-9-]{1,32}", row[1]) or type(row[2]) is not int
                        or not 1 <= row[2] <= 65535 or not all(type(flag) is bool for flag in row[3:])):
                    raise ValueError()
        except (ValueError, TypeError, RecursionError):
            self.network_note.set_text("Could not check app permissions. Try again when monitoring is available.")
            return
        if not apps:
            self.network_note.set_text("No managed apps. An administrator can assign a separate group and destination to an app.")
            return
        self.network_note.set_text("Each permission applies only to the assigned destination.")
        dialog = themed_dialog(Gtk.Dialog(title="Managed apps", transient_for=self, modal=True))
        dialog.set_default_size(575, 310)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        pane = box(True, 12, pad=18)
        put(pane, label("A permission covers the app and its helpers in the same group. "
                        "It applies only in Strict mode. Block rules still take priority.", wrap=True, role="muted"))
        choice = []
        def choose(button, name, action, token, detail):
            choice.append((name, action, token, button.get_label(), detail))
            dialog.response(Gtk.ResponseType.OK)
        for token, name, port, auto, paused, permanent, retry, governed, unavailable in apps:
            card_box, body = card(True, 8)
            state = ("Paused" if paused else "Saved permission" if permanent else
                     "One retry available" if retry else "No exception")
            if governed:
                state += " · A firewall rule takes priority for this destination"
            elif unavailable:
                state += " · Permissions are unavailable for now"
            if auto:
                state += " · Pauses on a major alert"
            put(body, label(f"{name}  ·  TCP {port}", role="smallhead"), label(state, role="muted", wrap=True))
            row = box(gap=6)
            actions = []
            if self.network_profile == "strict" and not (paused or permanent or governed or unavailable):
                actions.extend([("Allow once", "once", "Allow one connection attempt in the next minute. Retry in the app."),
                                ("Always allow", "always", "Save this permission until you remove it or the app registration changes.")])
            if permanent or retry:
                actions.append(("Remove permission", "block", "Future requests will follow the usual firewall rules."))
            actions.append(("Resume", "resume", "Let this group run and use its current network permissions.") if paused
                           else ("Pause", "pause", "Pause this group and close its network connections. Unsaved transfers may be lost."))
            for title, action, detail in actions:
                item = Gtk.Button.new_with_label(title)
                item.connect("clicked", choose, name, action, token, detail)
                put(row, item)
            put(body, row)
            put(pane, card_box)
        dialog.get_content_area().pack_start(scroll(pane), True, True, 0)
        dialog.show_all()
        dialog.run()
        dialog.destroy()
        if choice:
            name, action, token, title, detail = choice[0]
            if self.network_question(f"{title} for {name}?", detail+" Administrator approval is required.", title):
                self.network_command(["app", action, token])

    def policy_draft(self):
        buf = self.policy_text.get_buffer()
        return buf.get_text(*buf.get_bounds(), False)

    def policy_changed(self, *_):
        self.policy_checked = None
        self.policy_try.set_sensitive(False)
        self.policy_result.set_text("Check the draft before trying it.")

    def policy_load(self, *_):
        before = self.policy_draft()
        if not self.network_question("Load the current rules?", "This replaces your draft with the shared firewall settings. "
                                     "The rules may contain private network addresses.", "Load rules"):
            return
        self.policy_result.set_text("Waiting for administrator approval…")
        def done(reply):
            revision, _, doc = (reply or "").partition("\n")
            if self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed while loading. It has been kept.")
            elif not re.fullmatch("[0-9a-f]{64}", revision) or not doc or len(doc.encode()) > 60000:
                self.policy_result.set_text("Rules could not be loaded. Your draft is unchanged.")
            else:
                self.policy_revision = revision
                self.vpn_button.set_sensitive(self.network_ready and not self.network_busy)
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("Current rules loaded. Signed feeds are kept separately.")
        self.network_read(["settings"], done, admin=True)

    def policy_vpn(self, *_):
        """Build an exact, local draft. Applying still needs a separate review and approval."""
        before, revision = self.policy_draft(), self.policy_revision
        if not revision or not self.network_ready or self.network_busy or self.network_profile == "shadow":
            return
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        dialog = themed_dialog(Gtk.Dialog(title="Add VPN rule", transient_for=self, modal=True, destroy_with_parent=True))
        dialog.set_default_size(470, -1)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Add to draft", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        body = box(True, 10, pad=16)
        put(body, label("Use the server details from your VPN provider. Never enter a password or key.", wrap=True))
        service = Gtk.ComboBoxText()
        for key, title in (("wireguard", "WireGuard"), ("openvpn-udp", "OpenVPN · UDP"),
                           ("openvpn-tcp", "OpenVPN · TCP"), ("dns", "VPN DNS · TCP and UDP")):
            service.append(key, title)
        address, port = Gtk.Entry(), Gtk.Entry()
        address.set_placeholder_text("IPv4 or IPv6 address")
        address.set_max_length(128)
        port.set_input_purpose(Gtk.InputPurpose.DIGITS)
        port.set_width_chars(7)
        port.set_max_width_chars(8)
        note = label(wrap=True, role="muted")
        for field in (address, port, service):
            field.connect("changed", lambda *_: note.set_text(""))
        fields = Gtk.Grid(column_spacing=14, row_spacing=6)
        for index, (title, field) in enumerate((("Service", service), ("Server IP address", address), ("Port", port))):
            caption = label(title)
            caption.set_mnemonic_widget(field)
            field.get_accessible().set_name(title)
            fields.attach(caption, 0, index, 1, 1)
            fields.attach(field, 1, index, 1, 1)
        address.set_hexpand(True)
        port.set_halign(Gtk.Align.START)
        def change(widget):
            kind = widget.get_active_id()
            port.set_sensitive(kind != "dns")
            port.set_text("53" if kind == "dns" else "")
            port.set_placeholder_text("Port")
        service.connect("changed", change)
        service.set_active_id("wireguard")
        put(body, fields, label("If applied, all apps on this computer can use the selected address and port. "
            "This rule can take priority over a threat list. Only add a server you trust.", wrap=True), note)
        dialog.get_content_area().pack_start(body, True, True, 0)

        def done(doc):
            if not dialog.get_visible():
                return
            if self.policy_revision != revision or self.policy_draft() != before:
                self.policy_result.set_text("Your draft changed. The VPN rule was not added.")
            elif not doc or len(doc.encode()) > 60000:
                note.set_text("Check the draft for a conflicting block or a rule limit. Nothing was changed.")
                fields.set_sensitive(True)
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                return
            else:
                self.policy_text.get_buffer().set_text(doc)
                self.policy_result.set_text("VPN settings are in the draft. Connect your VPN, then check and try the rules.")
            dialog.destroy()

        def submit(widget, response):
            if response != Gtk.ResponseType.OK:
                dialog.destroy()
                return
            if not fields.get_sensitive():
                return
            try:
                ip = ipaddress.ip_address(address.get_text().strip())
                if (ip.is_multicast or ip.is_loopback or ip.is_unspecified or "%" in str(ip)
                        or getattr(ip, "ipv4_mapped", None) or str(ip) == "255.255.255.255"):
                    raise ValueError()
            except ValueError:
                note.set_text("Enter one server IP address, without a name, port or network range.")
                address.grab_focus()
                return
            value = port.get_text().strip()
            if not re.fullmatch("[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                note.set_text("Enter the port from your VPN settings, from 1 to 65535.")
                port.grab_focus()
                return
            fields.set_sensitive(False)
            dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
            note.set_text("Checking your draft…")
            self.network_read(["vpn-draft"], done, json.dumps([before, service.get_active_id(), str(ip), int(value)]))

        dialog.connect("response", submit)
        dialog.show_all()
        address.grab_focus()

    def policy_table(self, *_):
        before = self.policy_draft()
        if len(before.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def ready(raw):
            if self.policy_draft() != before:
                return
            try:
                rows = json.loads(raw or "null")
                if type(rows) is not list or len(rows) > 512:
                    raise ValueError()
                model = Gtk.ListStore(str, str, str, str, str)
                keys = ("direction", "action", "protocol", "port", "cidr")
                for rule in rows:
                    if type(rule) is not dict or set(rule) != set(keys):
                        raise ValueError()
                    model.append([str(rule[k] or "") for k in keys])
            except (ValueError, TypeError, RecursionError):
                self.policy_result.set_text("Check the draft syntax before opening the rule table.")
                return
            dialog = themed_dialog(Gtk.Dialog(title="Edit service rules", transient_for=self, modal=True))
            dialog.set_default_size(680, 390)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            dialog.add_button("Update draft", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            body = box(True, 10, pad=14)
            put(body, label("The first matching rule wins. Double-click a cell to edit. Leave the port or network blank to match any.", wrap=True))
            grid = Gtk.TreeView(model=model)
            grid.set_reorderable(True)
            for index, (title, options) in enumerate([("Direction", ("in","out")), ("Action", ("allow","deny")),
                    ("Protocol", ("tcp","udp")), ("Port", ()), ("Network", ())]):
                if options:
                    values = Gtk.ListStore(str)
                    for value in options:
                        values.append([value])
                    cell = Gtk.CellRendererCombo(model=values, text_column=0, has_entry=False, editable=True)
                else:
                    cell = Gtk.CellRendererText(editable=True)
                cell.connect("edited", lambda _, path, text, i=index: model.set_value(model.get_iter(path), i, text.strip()))
                column = Gtk.TreeViewColumn(title, cell, text=index)
                column.set_expand(True)
                grid.append_column(column)
            view = Gtk.ScrolledWindow()
            view.add(grid)
            body.pack_start(view, True, True, 0)
            def add(*_):
                if len(model) < 512:
                    it = model.append(["out","deny","tcp","",""])
                    grid.set_cursor(model.get_path(it), grid.get_column(3), True)
            def remove(*_):
                _, it = grid.get_selection().get_selected()
                if it is not None:
                    model.remove(it)
            actions = box()
            put(actions, button("Add rule", add), button("Remove selected", remove),
                label("Drag to reorder", role="muted"))
            put(body, actions)
            error = label(wrap=True)
            put(body, error)
            dialog.get_content_area().pack_start(body, True, True, 0)
            dialog.show_all()
            def checked(value):
                if not dialog.get_visible():
                    return
                dialog.set_response_sensitive(Gtk.ResponseType.OK, True)
                if not value or len(value.encode()) > 60000:
                    error.set_text("Check the port numbers and networks. Every rule needs at least one of them.")
                else:
                    if self.policy_draft() == before:
                        self.policy_text.get_buffer().set_text(value)
                    dialog.response(Gtk.ResponseType.CLOSE)
            while dialog.run() == Gtk.ResponseType.OK:
                result = []
                try:
                    for row in model:
                        if row[3] and not re.fullmatch("[0-9]{1,5}", row[3]):
                            raise ValueError()
                        result.append(dict(zip(keys, (row[0], row[1], row[2], int(row[3]) if row[3] else None, row[4] or None))))
                except ValueError:
                    error.set_text("Enter a port from 1 to 65535, or leave it blank.")
                    continue
                dialog.set_response_sensitive(Gtk.ResponseType.OK, False)
                self.network_read(["render-rules"], checked, json.dumps([before, result]))
            dialog.destroy()
        self.network_read(["rules"], ready, before)

    def policy_apply(self, *_):
        doc = self.policy_draft()
        if not self.network_ready or not self.policy_revision or self.policy_checked != doc:
            return
        if self.network_question("Try these rules for 30 seconds?", "This replaces the shared manual rules for everyone. "
                                 "Some apps may lose network access. Keep a local console available.", "Try rules"):
            self.network_command(["edit", self.policy_revision, "--confirm", "30s"], doc)

    def network_preview(self, *_):
        text = self.policy_draft()
        if len(text.encode()) > 60000:
            self.policy_result.set_text("This draft is too large. Keep it under 60 KB.")
            return
        def checked(reply):
            if self.policy_draft() != text:
                return
            self.policy_checked = text if reply else None
            self.policy_try.set_sensitive(bool(reply and self.policy_revision and self.network_ready and not self.network_busy))
            self.policy_result.set_text(reply or "Check the profile, network addresses and port numbers, then try again.")
        self.network_read(["diff", "-"], checked, text)

    def network_change(self, *_):
        profile = self.network_choice.get_active_id()
        if profile == "shadow" and self.network_mode != "lsm":
            self.network_note.set_text("Preview needs full kernel monitoring. Your current settings are unchanged.")
            return
        title, detail = self.network_choices[profile]
        prompt = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                   text=f"Try {title} on this computer?"))
        advice = ("If you use a VPN, connect it and check its server and DNS rules first."
                  if profile in ("strict", "lockdown") else "Test your connection before keeping the change.")
        prompt.format_secondary_text(detail + "\n\nThis affects everyone using the computer. " + advice)
        prompt.add_button("Cancel", Gtk.ResponseType.CANCEL)
        prompt.add_button("Try settings", Gtk.ResponseType.OK)
        prompt.set_default_response(Gtk.ResponseType.CANCEL)
        accept = prompt.run() == Gtk.ResponseType.OK
        prompt.destroy()
        if accept:
            self.network_command(["profile", profile, "--confirm", "30s"])

    def network_command(self, args, text=None):
        ready = self.apps_ready if args[0] == "app" else self.network_ready
        if self.network_busy or not ready:
            return
        self.network_busy = True
        self.vpn_button.set_sensitive(False)
        self.network_action = args[1] if args[0] == "app" else ""
        self.policy_try.set_sensitive(False)
        self.manage_apps.set_sensitive(False)
        self.network_try.set_sensitive(False)
        self.network_end.set_sensitive(False)
        self.network_note.set_text("Waiting for administrator approval…")
        def worker():
            try:
                out = subprocess.check_output(["/usr/bin/pkexec", "--disable-internal-agent", self.network_tool, *args],
                                              input=text, text=True, stderr=subprocess.DEVNULL, timeout=60,
                                              cwd="/", env=_clean_env()).strip()
            except (OSError, subprocess.SubprocessError):
                out = ""
            GLib.idle_add(self.network_reply, out)
        try:
            threading.Thread(target=worker, daemon=True).start()
        except (OSError, RuntimeError):
            self.network_busy = False
            self.network_note.set_text("Couldn’t start the network change. Try again in a moment.")
            self.refresh()

    def network_reply(self, reply):
        if self.closed:
            return False
        self.network_busy = False
        prefix, _, token = reply.partition(" ")
        if prefix == "pending" and len(token) == 64 and all(c in "0123456789abcdef" for c in token):
            dialog = themed_dialog(Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION,
                                       text="Can you still connect?"))
            dialog.add_button("Undo changes", Gtk.ResponseType.CANCEL)
            dialog.add_button("Keep settings", Gtk.ResponseType.OK)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            # Match the daemon's suspend-aware clock. The daemon owns the deadline.
            deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + 29
            def countdown():
                seconds = max(0, int(deadline-time.clock_gettime(time.CLOCK_BOOTTIME)))
                dialog.format_secondary_text(f"Try a site or app you use. If you use a VPN, check a private site too. "
                    f"Settings revert in about {seconds} seconds unless you confirm.")
                if not seconds:
                    dialog.response(Gtk.ResponseType.CLOSE)
                return True
            countdown()
            timer = GLib.timeout_add(500, countdown)
            response = dialog.run()
            GLib.source_remove(timer)
            dialog.destroy()
            if response in (Gtk.ResponseType.OK, Gtk.ResponseType.CANCEL) and time.clock_gettime(time.CLOCK_BOOTTIME) < deadline:
                self.network_ready = True
                self.network_command(["confirm" if response == Gtk.ResponseType.OK else "rollback", token])
                return False
        self.network_feedback = True
        if reply == "confirmed":
            self.policy_revision = None
        app_result = {"once": "You have one minute to retry the connection in the app.",
                      "always": "Permission saved. You can remove it under Manage apps.",
                      "block": "Permission removed. Existing connections may stay open.",
                      "pause": "App paused. Use Manage apps to resume it.",
                      "resume": "App resumed."}.get(getattr(self, "network_action", ""))
        if app_result and reply != "updated":
            self.network_note.set_text("The change wasn’t confirmed. Reopen Manage apps to check its current permissions.")
            self.refresh()
            return False
        self.network_note.set_text({"updated": app_result or "Permission updated.",
            "confirmed": "Settings saved.", "restored": "Previous settings restored."}.get(
            reply, "Change not confirmed. Check the firewall status. Temporary changes expire after 30 seconds."))
        self.refresh()
        return False

    def audio_controls(self):
        panel, body = card(True, 10, 14)
        line = box()
        choices = box(gap=8)
        banks, levels, cues = Gtk.ComboBoxText(), Gtk.ComboBoxText(), Gtk.ComboBoxText()
        for key, name in voices.BANKS.items():
            banks.append(key, name)
        banks.set_active_id(voices.selected())
        banks.get_accessible().set_name("Notification sounds")
        for key, name in voices.LEVELS.items():
            levels.append(key, name)
        levels.set_active_id(voices.selected_level())
        levels.get_accessible().set_name("Sound alert level")
        for key, name in voices.CUES.items():
            cues.append(key, name)
        cues.set_active(0)
        cues.get_accessible().set_name("Event to preview")
        for selector in (banks, levels, cues):
            cell = selector.get_cells()[0]
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("width-chars", 12)
            choices.pack_start(selector, True, True, 0)
        instructions = "Sound changes are saved immediately. Visual alerts stay on."
        detail = label(instructions, wrap=True, role="muted")
        index = style(label(role="edition"), "badge")
        family = label(role="tag")
        line.pack_start(label("Notification sounds", role="smallhead"), True, True, 0)
        put(line, family, index)
        scope = alloy.Scope()

        def reset():
            scope.stop()
            test.set_label("▶  Play")
            test.get_accessible().set_name("Play sound preview")

        def preview(*_):
            if scope.handle:
                reset()
                detail.set_text("Preview stopped.")
                return

            def feedback(ok):
                reset()
                detail.set_text("Played " + cues.get_active_text() + "." if ok else
                                "No audio output. Check your sound service or install paplay, pw-play or aplay.")

            detail.set_text("Playing " + cues.get_active_text() + "…")
            test.set_label("■  Stop")
            test.get_accessible().set_name("Stop sound preview")
            scope.play(feedback)

        test = button("▶  Play", preview, True)
        test.set_size_request(92, -1)
        put(choices, test)

        def update(widget=None):
            detail.set_text("Preview stopped." if scope.handle else instructions)
            reset()
            if widget is banks:
                try:
                    voices.choose(banks.get_active_id())
                    detail.set_text("Sound preference saved. Alerts stay visible.")
                except (ValueError, OSError) as exc:
                    detail.set_text("Sound preference could not be saved. " + safe(exc))
                    with banks.handler_block(changed):
                        banks.set_active_id(voices.selected())
            elif widget is levels:
                try:
                    voices.choose_level(levels.get_active_id())
                    detail.set_text("Sound level saved. Visual alerts stay on.")
                except (ValueError, OSError) as exc:
                    detail.set_text("Sound level could not be saved. " + safe(exc))
                    with levels.handler_block(level_changed):
                        levels.set_active_id(voices.selected_level())
            enabled = banks.get_active_id() != "off"
            levels.set_sensitive(enabled)
            test.set_sensitive(enabled)
            cues.set_sensitive(enabled)
            cues.set_tooltip_text(cues.get_active_text())
            banks.set_tooltip_text(banks.get_active_text())
            levels.set_tooltip_text(levels.get_active_text())
            index.set_text(f"{cues.get_active()+1:02d} / {len(voices.CUES)}")
            title, tone = voices.family(cues.get_active_id())
            family.set_text(title)
            alloy.tone(family, tone)
            scope.load(banks.get_active_id(), cues.get_active_id())

        changed = banks.connect("changed", update)
        level_changed = levels.connect("changed", update)
        cues.connect("changed", update)
        scope.view.connect("unmap", lambda *_: reset())
        scope.view.connect("map", lambda *_: update())
        put(body, line, scope.view, choices, detail)
        return panel

    def settings_page(self, name, settings):
        page = box(True, 12)
        holder = box(True, 10)
        self.stack.add_named(holder, name)
        top = box()
        top.pack_start(label(name, role="heading"), True, True, 0)
        put(holder, top)
        editable = not (HOME_ONLY and name == "Advanced")
        if editable:
            defaults = button("Use defaults", self.use_defaults)
            defaults.set_sensitive(self.saved_settings is not None)
            defaults.set_tooltip_text("Preview defaults for this page." if HOME_ONLY else
                                      "Preview defaults for both Protection and Advanced. Sound is unchanged.")
            put(top, defaults)
            banner = box(gap=8, role="pending")
            note = label(wrap=True, role="smallhead")
            banner.pack_start(note, True, True, 0)
            discard = button("Discard", self.discard_settings)
            save = button("Save settings", self.save_settings, True)
            put(banner, discard, save)
            banner.show_all()
            banner.set_no_show_all(True)
            self.dirty_bars[name] = banner, note, defaults, discard, save
            put(holder, banner)
        self.settings_views[name] = scroll(page)
        holder.pack_start(self.settings_views[name], True, True, 0)
        values = self.saved_settings or preferences.DEFAULTS
        if self.saved_settings is None:
            put(page, label(preferences.MISMATCH, wrap=True))
        if not HOME_ONLY:
            put(page, label("Protection and Advanced share Save, Discard and Use defaults. Sound changes are saved immediately.",
                            role="muted", wrap=True))
        if name == "Advanced":
            grid = Gtk.Grid(column_homogeneous=True, column_spacing=9, row_spacing=9, margin_top=9)
            self.coverage_tags = {}

            def tile(key, heading, extra=None):
                i = len(self.coverage_tags)
                panel, body = card(True, 5, 11)
                tag = label("No report", role="tag")
                tag.set_halign(Gtk.Align.START)
                self.coverage_tags[key] = tag
                text = label(wrap=True, role="muted")
                text.set_selectable(True)
                put(body, label(heading, role="smallhead", wrap=True), tag, text)
                if extra is not None:
                    put(body, extra)
                grid.attach(panel, i % 2, i // 2, 1, 1)
                return text

            self.engine_info = tile("engine", "Engine and threat list")
            self.audit_info = tile("integrity", "Activity integrity")
            self.scope = tile("folders", "Monitored locations")
            self.shield_info = tile("kernel", "Kernel and Downloads barrier")
            self.traps_info = tile("traps", "Intrusion traps")
            self.model_info = tile("learning", "Behavioral baseline")
            self.probes = tile("apps", "App monitoring")
            self.evidence = label(wrap=True, role="muted")
            self.kernel_summary = tile("network", "Network and policy", self.evidence)
            self.defense_details = {"wall": tile("wall", "HearthWall connections"),
                                    "gate": tile("gate", "HearthGate launches")}
            status = self.coverage = Gtk.Expander(label="Technical details and coverage")
            status.add(grid)
            put(page, status)
        if not editable:
            return
        for key, title, desc in settings:
            if not (SYSTEM_APP or GUIDED_APP) and key in ("auto_quarantine", "pause_process"):
                continue
            if key == "auto_quarantine":
                put(
                    page,
                    label("Automatic response", role="smallhead"),
                    label(
                        "The monitor starts a second scanner for eligible downloads. If memory is low or the scans "
                        "disagree, the file stays in place. Check Activity for the result." if GUIDED_APP else
                        "Optional for confirmed signatures in Downloads. Automatic quarantine keeps a second scanner ready when memory permits. It can use about 1 GiB of extra RAM. Check Advanced for its status.",
                        wrap=True,
                        role="muted",
                    ),
                )
            tile, row = card(False, 14, 14)
            if key in ("inspect_maps", "pause_process"):
                tile.set_margin_start(30)
            copy = box(True, 3)
            put(copy, label(title, role="smallhead"), label(desc, role="muted", wrap=True))
            if key == "watch_processes":
                self.process_hint = label("Turn on Watch running apps to enable the options below.",
                                          role="caution", wrap=True)
                self.process_hint.set_no_show_all(True)
                put(copy, self.process_hint)
            row.pack_start(copy, True, True, 0)
            if key in preferences.CHOICES:
                w = Gtk.ComboBoxText()
                for value in CHOICE_LABELS.get(key, preferences.CHOICES[key]):
                    w.append_text(str(value))
                w.set_active(preferences.CHOICES[key].index(values[key]))
            else:
                w = Gtk.Switch(active=values[key])
            w.set_valign(Gtk.Align.CENTER)
            w.get_accessible().set_name(title)
            w.get_accessible().set_description(desc)
            w.set_sensitive(self.saved_settings is not None)
            if key == "bash_inspector":
                if not bash_inspector.available():
                    info = ("Build the HearthShell helpers to enable inspection."
                            if os.uname().machine == "x86_64" else "Requires a 64-bit Intel or AMD computer.")
                    w.set_sensitive(bool(self.saved_settings and values[key]))
                else:
                    if bash_inspector.wayland():
                        import bash_wayland
                        self.data_control = bash_wayland.available()
                        desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
                        self.gnome_setup = (not self.data_control and "gnome" in desktops
                                            and bash_inspector.session_watcher())
                    info = self.inspector_info()
                self.inspector_status = label(info, role="muted", wrap=True)
                put(copy, self.inspector_status)
                w.get_accessible().set_description(desc + " " + info)
                if self.gnome_setup:
                    import bash_gnome
                    self.gnome_active = None  # Wait for the initial presence check.
                    self.gnome_install = button("Install GNOME extension", self.install_extension)
                    self.gnome_install.set_halign(Gtk.Align.START)
                    self.gnome_install.set_no_show_all(True)
                    if bash_gnome.installed():
                        self.gnome_install.set_label("Update GNOME extension")
                    self.gnome_install.set_visible(True)
                    put(copy, self.gnome_install)
                    self.gnome_watch = Gio.bus_watch_name(
                        Gio.BusType.SESSION, bash_gnome.BUS, Gio.BusNameWatcherFlags.NONE,
                        lambda *_: self.gnome_changed(True), lambda *_: self.gnome_changed(False))
            self.options[key] = w
            self.setting_pages[key] = name
            put(row, w)
            put(page, tile)
            if key == "bash_inspector":
                put(page, self.audio_controls())
                if not HOME_ONLY:
                    put(page, label("Run setup again to change whether file checks start at sign-in."
                                    if not SYSTEM_APP else "File check settings apply within about ten seconds.",
                                    wrap=True))

    def inspector_info(self):
        if self.gnome_active:
            return "GNOME background checks are active. You can close this window."
        if bash_inspector.wayland() and not self.data_control:
            fallback = "For now, return here after copying or press Ctrl+K."
            if self.gnome_setup:
                import bash_gnome
                if bash_gnome.installed():
                    return ("Sign out and back in after an update. Check that HearthAV Bash inspector is on "
                            "in GNOME Extensions. Use Update GNOME extension to reinstall the current version. "
                            + fallback)
                return ("For background checks, install the extension, sign out and back in, "
                        "then enable HearthAV Bash inspector in GNOME Extensions. " + fallback)
            return "This Wayland session doesn’t offer background clipboard access. " + fallback
        if bash_inspector.session_watcher():
            return "Checks copies across apps from sign-in, even with this window closed."
        return "Checks copies across apps while HearthAV is open. Press Ctrl+K for a manual check."

    def install_extension(self, *_):
        import bash_gnome

        def install():
            result = bash_gnome.install()
            GLib.idle_add(self.update_extension)
            return result

        self.background(install)

    def update_extension(self):
        import bash_gnome
        if not self.closed:
            self.gnome_install.set_label("Update GNOME extension" if bash_gnome.installed() else "Install GNOME extension")
            self.gnome_install.set_visible(not self.gnome_active)
            info = self.inspector_info()
            self.inspector_status.set_text(info)
            self.options["bash_inspector"].get_accessible().set_description(BASH_INSPECTOR[2] + " " + info)
        return False

    def gnome_changed(self, active):
        if self.closed or active == self.gnome_active:
            return
        self.gnome_active = active
        self.update_extension()
        if active and self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.sync_inspector()

    def sync_inspector(self):
        if self.closed:
            return False
        enabled = self.saved_settings and self.saved_settings["bash_inspector"] and bash_inspector.available()
        if enabled and not self.inspector and self.gnome_active is False:
            if bash_inspector.session_watcher() and (not bash_inspector.wayland() or self.data_control):
                try:
                    bash_inspector.launch()
                except GLib.Error:
                    self.result.set_text("Couldn’t start the Bash inspector. Reopen HearthAV to retry.")
            else:
                if self.data_control:
                    import bash_wayland
                    try:
                        self.inspector = bash_inspector.create(background=bash_wayland.Clipboard(),
                                                               lost=self.background_lost)
                    except OSError:
                        self.background_lost()
                        return False
                else:
                    self.inspector = bash_inspector.create(self.overlay if bash_inspector.wayland() else None)
                bash_inspector.watch_consent(self.inspector, self.inspector_stopped, self.log)
        elif not enabled and self.inspector:
            self.inspector.disable()
            self.inspector_stopped()
        return False

    def background_lost(self):
        if self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
            self.inspector = None
        self.data_control = False
        self.inspector_status.set_text(self.inspector_info())
        self.sync_inspector()

    def inspector_stopped(self):
        self.inspector.drawer.destroy()
        self.inspector = None
        self.options["bash_inspector"].set_active(False)

    def draft(self):
        return {key: preferences.CHOICES[key][control.get_active()] if key in preferences.CHOICES
                else control.get_active() for key, control in self.options.items()}

    def settings_changed(self, source=None, *_):
        if self.updating_settings:
            return
        parent = self.options.get("watch_processes")
        if parent is not None:
            enabled = parent.get_active()
            self.process_hint.set_visible(not enabled)
            for key in ("inspect_maps", "pause_process", "immune_heal"):
                child = self.options.get(key)
                if child is None:
                    continue
                avail = hearth_immune.available() if key == "immune_heal" else True
                child.set_sensitive(enabled and avail and self.saved_settings is not None)
                child.set_tooltip_text(None if enabled else self.process_hint.get_text())
                if source is parent:
                    # A round trip before Save should leave the original choices intact.
                    if not enabled:
                        self.process_draft[key] = child.get_active()
                        child.set_active(False)
                    elif key in self.process_draft:
                        child.set_active(self.process_draft.pop(key))
        draft = self.draft()
        changes = [key for key, value in draft.items() if self.saved_settings and self.saved_settings[key] != value]
        self.dirty = len(changes)
        counts = {name: sum(self.setting_pages[k] == name for k in changes) for name in self.dirty_bars}
        status = f"{self.dirty} unsaved change" + ("s" if self.dirty != 1 else "")
        if len(counts) > 1:
            status += "  ·  " + "  ·  ".join(f"{n} on {name}" for name, n in counts.items())
        for name, (bar, note, defaults, discard, save) in self.dirty_bars.items():
            bar.set_visible(bool(changes) or self.saving_settings)
            note.set_text("Saving settings…" if self.saving_settings else status)
            for action in (defaults, discard, save):
                action.set_sensitive(self.saved_settings is not None and not self.saving_settings)
            self.unsaved_marks[name].set_visible(bool(counts[name]))
            self.nav[name].get_accessible().set_name(name + (" · unsaved changes" if counts[name] else ""))

    def set_draft(self, values):
        self.updating_settings = True
        self.process_draft.clear()
        try:
            for key, w in self.options.items():
                value = values[key]
                w.set_active(preferences.CHOICES[key].index(value) if key in preferences.CHOICES else value)
        finally:
            self.updating_settings = False
        self.settings_changed()

    def use_defaults(self, *_):
        values = preferences.DEFAULTS
        if GUIDED_APP:
            eligible = response_root() is not None
            values = values | preferences.ENHANCED | dict(bash_inspector=bash_inspector.available(),
                                                         auto_quarantine=eligible, pause_process=eligible,
                                                         immune_heal=hearth_immune.available())
        self.set_draft(values)
        self.result.set_text("Review the defaults before saving. Sound is unchanged." if self.dirty else
                             "These settings already use the defaults.")

    def discard_settings(self, *_):
        if self.saved_settings is not None:
            self.set_draft(self.saved_settings)
            self.result.set_text("Unsaved settings discarded. Sound preferences are unchanged.")

    def settings_saved(self, values):
        self.saving_settings = False
        if self.closed:
            return False
        if values is not None:
            self.saved_settings = values
            self.process_draft.clear()
            self.sync_inspector()
        self.settings_changed()
        return False

    def save_settings(self, *_):
        if self.saved_settings is None:
            self.result.set_text(preferences.MISMATCH)
            return
        if self.busy or self.saving_settings:
            self.result.set_text("Wait for the current task to finish before saving.")
            return
        changes = self.draft()
        folder = None
        if changes.get("pause_process") and not changes["watch_processes"]:
            self.result.set_text("Turn on Watch running apps before you allow HearthAV to pause them.")
            return
        if changes.get("immune_heal") and not changes["watch_processes"]:
            self.result.set_text("Turn on Watch running apps before enabling active immune healing.")
            return
        if changes.get("pause_process") or changes.get("auto_quarantine"):
            folder = response_root()
            if folder is None:
                self.result.set_text("Automatic response requires an eligible Downloads folder.")
                return
            if not self.confirm(
                "Allow automatic responses?",
                ("Move matching downloads to quarantine. Restore them from Activity. "
                 if changes.get("auto_quarantine") else "") +
                ("Briefly pause up to 16 matching processes." if changes.get("pause_process") else ""),
                "Save settings", path=folder, subject="Folder",
                reason="Two scans must confirm the same signature. A match can still be a false positive.",
            ):
                return

        enabling_immune = bool(changes.get("immune_heal")) and not bool(self.saved_settings.get("immune_heal"))

        def save():
            values = None
            try:
                immune_note = ""
                if enabling_immune:
                    if not hearth_immune.available():
                        return "HearthImmune native core is unavailable. Settings were not saved."
                    try:
                        hearth_immune.initialize_baseline(state_dir=events.STATE / "immune")
                    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                        return "Couldn’t initialize HearthImmune baseline. Settings were not saved. " + safe(exc)
                    immune_note = " HearthImmune baseline initialized."
                values = preferences.save(changes, self.log, expected=self.saved_settings, approved_root=folder)
                if HERE == Path.home()/".local/share/hearthav-desktop":
                    try:
                        bash_inspector.preview_startup(HERE, values["bash_inspector"])
                    except (ValueError, OSError):
                        return ("Settings saved." + immune_note
                                + " Couldn’t update Bash inspector startup at sign-in.")
                return ("Settings saved." + immune_note
                        + " Bash inspector " + ("on." if values["bash_inspector"] else "off."))
            finally:
                GLib.idle_add(self.settings_saved, values)

        self.saving_settings = True
        self.settings_changed()
        self.background(save)

    def background(self, fn, *, complete=None):
        if self.busy:
            self.result.set_text("Wait for the current task to finish, then try again.")
            return
        self.busy = True
        alloy.activity(self.spinner, True)

        def finish(value=None, error=None):
            self.busy = False
            if not self.closed:
                if not self.job:
                    alloy.activity(self.spinner, False)
                if error:
                    self.result.set_text(error)
                elif complete is not None:
                    complete(value)
                else:
                    self.result.set_text(value)
                self.refresh()
            return False

        def work():
            try:
                value = fn()
            except Exception as exc:
                GLib.idle_add(finish, None, "Operation failed. " + safe(exc))
            else:
                GLib.idle_add(finish, value)

        try:
            threading.Thread(target=work, daemon=False).start()
        except (OSError, RuntimeError):
            self.saving_settings = False
            self.settings_changed()
            finish(error="Couldn’t start the task. Wait for other tasks to finish, then try again.")

    def refresh(self, *_):
        if self.closed or self.loading:
            return True
        self.loading = True
        flags = self.safe_list.get_active(), self.limits.get_active()
        attention_only = self.needs_attention.get_active()
        # Building all 250 decision records takes hundreds of SQL calls. Skip that
        # work while the table is hidden, after populating the initial snapshot.
        load_rows = self.records is None or self.stack.get_visible_child_name() == "Activity"

        def work():
            if self.closed:
                return
            try:
                import web_reputation
                d = events.display_status()
                d["managed"] = guard.managed_status(d)
                d["web_summary"] = web_reputation.summary(managed=d["managed"] is not None)
                d["rescue_status"] = probe_rescue_status()
                if self.closed:
                    return
                match_since = d.get("started", 0) if d.get("counts", {}).get("match") else None
                d["attention_counts"], history, latest, hit = _read_dashboard_log(
                    self.log,
                    limit=250,
                    flags=flags,
                    load_rows=load_rows,
                    attention_only=attention_only,
                    match_since=match_since,
                )
                health = guard.health() if HERE == Path("/usr/lib/hearthav") else None
                state = guard.readiness(health) if health is not None else "portable"
                d["verifier_status"] = audit.verifier_status(d, health) if health is not None else None
                d["volume_policy"] = audit.downloads_policy()
                d["input_gate"] = (health or {}).get("interpreter_gate", {})
                shield = guard.shield_status() if HERE == Path("/usr/lib/hearthav") else None
                if not self.closed:
                    GLib.idle_add(self.apply_status, flags, history, latest, d, state, hit, shield, attention_only)
            except sqlite3.ProgrammingError:
                if not self.closed:
                    GLib.idle_add(self.refresh_failed, "Activity database closed unexpectedly.")
            except Exception as exc:
                if not self.closed:
                    GLib.idle_add(self.refresh_failed, safe(exc))

        try:
            threading.Thread(target=work, daemon=True).start()
        except (OSError, RuntimeError):
            self.loading = False
        return True

    def refresh_failed(self, msg):
        self.loading = False
        if not self.closed:
            self.network_status({"active": False, "unified": {"mode": "unavailable"}})
            self.network_shortcut.hide()
            self.watch.set_visible(self.watcher is not None)
            self.metrics.hide()
            self.sub.set_text("HearthAV couldn’t check whether it’s watching for changes.")
            self.hero_hint.set_text("Check Activity for errors before relying on the scanner.")
            self.sidebar.set_text("Status unavailable")
            self.kernel_summary.set_text(core_alerts.coverage_summary({}))
            for tag in self.coverage_tags.values():
                status_tag(tag, "No report")
            for field in (self.scope, self.engine_info, self.shield_info, self.traps_info, self.model_info,
                          self.audit_info, self.probes, *self.defense_details.values()):
                field.set_text("No current report.")
            self.title_line.set_text("Status unavailable")
            self.show_signal("attention")
            self.alert_shortcut.hide()
            self.checklist.hide()
            self.hero_hint.show()
            self.alert_count.hide()
            for name in self.posture:
                self.chip(name, "Unknown", "HearthAV could not refresh the status.", "caution")
            self.result.set_text(msg)
        return False

    def coverage_status(self, data, boot, shield, major):
        """Use the live report, not a saved preference, to claim a check is active."""
        running = data["active"] and data.get("phase") == "Monitoring" and not data.get("report_incomplete")
        engine = running and data.get("engine")
        checks = data.get("protections", {})
        valid = data.get("audit", {}).get("valid")
        for tag in self.coverage_tags.values():
            status_tag(tag, "No report")

        def tag(name, value, role=None):
            status_tag(self.coverage_tags[name], value, role)

        if engine:
            if current_definitions(data.get("db_time")):
                tag("engine", "Current", "safe")
            else:
                tag("engine", "Check date", "caution")
        elif running and data.get("on_demand"):
            tag("engine", "On demand", "caution")
        if valid is False or boot == "alert":
            tag("integrity", "Failed", "danger")
        elif boot == "pending":
            tag("integrity", "Starting", "caution")
        elif valid is True and running:
            tag("integrity", "Verified", "safe")
        if running:
            if data.get("coverage_errors") or data.get("xdg_changed") or data.get("browser", {}).get("gaps"):
                tag("folders", "Check coverage", "caution")
            elif data.get("folders"):
                tag("folders", "Watching", "safe")
            models = data.get("baseline", {})
            if data.get("learning_paused"):
                tag("learning", "Paused", "caution")
            elif not checks.get("learn"):
                tag("learning", "Off")
            elif models:
                ready = all(m["ready"] for m in models.values())
                tag("learning", "Ready" if ready else "Learning", "safe" if ready else None)
            if checks.get("watch_processes"):
                tag("apps", "Watching", "safe")
            else:
                tag("apps", "Off")
        if major:
            tag("traps", "Alert", "danger")
        elif guard.intrusion_trap_gap(data):
            tag("traps", "Incomplete", "caution")
        elif running and guard.intrusion_trap_gap(data) is False:
            tag("traps", "Active", "safe")
        barrier = (shield or {}).get("state")
        if (barrier in ("stale", "degraded") or data.get("volume_policy") == "unavailable"
                or data.get("kernel_alerts") == "unavailable" or data.get("kernel_denials") == "unavailable"
                or data.get("input_gate", {}).get("state") in ("degraded", "unconfirmed")):
            tag("kernel", "Check coverage", "caution")
        elif barrier == "active":
            tag("kernel", "Barrier active", "safe")
        elif data.get("volume_policy") == "ready":
            tag("kernel", "Noexec mount", "safe")
        elif barrier == "off":
            tag("kernel", "Barrier off")
        tag("network", *self.network_readout(data))
        net = data.get("unified") if data.get("active") and not data.get("report_incomplete") else None
        for key, detail in self.defense_details.items():
            detail.set_text(core_alerts.defense_detail(net, key))
            if isinstance(net, dict) and isinstance(net.get(key), dict):
                if core_alerts.defense_gap(net, key):
                    tag(key, "Check coverage", "caution")
                else:
                    tag(key, core_alerts.defense_summary(net, key))

    def apply_status(self, flags, rows, latest, d, boot, hit, shield=None, attention_only=False):
        self.loading = False
        if self.closed:
            return False
        if (flags != (self.safe_list.get_active(), self.limits.get_active()) or
                attention_only != (self.needs_attention.get_active() is True) or
                (rows is None and self.stack.get_visible_child_name() == "Activity")):
            self.refresh()
            return False
        show_safe = flags[0]
        if (not show_safe and not attention_only and rows is not None
                and self.stack.get_visible_child_name() == "Activity"):
            self.scan_attention = False
            self.review_scan.hide()
        self.managed = d.get("managed") is not None
        open_counts = d.get("attention_counts", {})
        urgent = open_counts.get("match", 0)
        pending = urgent + open_counts.get("review", 0)
        self.update_alert_count(pending, urgent, show_safe, attention_only)
        self.allow.set_label("Undo safe…" if show_safe else "Mark safe…")
        self.network_status(d)
        self.update_posture(d, boot)
        self.kernel_summary.set_text(core_alerts.coverage_summary(d))
        counts = d.get("counts", {})
        title = "Background checks are off" if SYSTEM_APP else "Manual scans only"
        advice = ("Ask your administrator to check the background service." if self.managed else
                  "Check the background service in Advanced or ask someone you trust for help." if SYSTEM_APP else
                  "Start watching to check for changes while this window stays open.")
        scope = "Choose a scan to check your files now."
        if HOME_ONLY:
            scope = "Choose a file or folder in your home folder. This checks files only."
            advice = "System folders, games on other drives and background checks are outside this scan."
        if self.watcher:
            title = "Stopping background checks…" if self.stopping else "Starting background checks…"
            advice = "You can still run a scan."
        quiet = False
        context_action = None
        trap_gap = guard.intrusion_trap_gap(d)
        folders_changed = d["active"] and d.get("xdg_changed")
        if d["active"]:
            scope = "HearthAV is checking common folders for changes."
            advice = ("Closing this window stops background checks." if self.watcher else
                      "The background service runs separately from this window.")
            if d.get("report_incomplete"):
                title = "Monitor report incomplete"
                scope = "HearthAV can’t confirm which checks are running."
                advice = "Check Activity before relying on background checks."
                context_action = ("Open Activity", "Activity")
            elif d.get("phase") in ("Scanner stopped", "Stopped"):
                title = "Background checks have stopped"
                scope = "New and changed files are not being checked."
                advice = "Check Activity and restart background checks."
                context_action = ("Open Activity", "Activity")
            elif d.get("phase") != "Monitoring":
                title = "Getting ready to scan…"
                scope = "Waiting for the background scanner to start."
            elif d.get("on_demand") and not hit:
                title = "Limited background scanning"
                scope = "Only flagged or incomplete files get a full background scan."
                advice = "Choose Quick scan or select a folder to check for known threats."
            elif not d.get("engine"):
                title = "Getting ready to scan…"
                scope = "Loading the list of known threats. This can take a moment."
            elif not current_definitions(d.get("db_time")):
                title = "Threat list needs an update"
                advice = "Check your internet connection and the FreshClam updater before relying on scans."
                context_action = ("Check threat list", "Advanced")
            elif d.get("config_error"):
                title = "Settings need review"
                advice = "Saved preferences couldn’t be verified, so HearthAV reverted to alert-only defaults."
                context_action = ("Open Protection", "Protection")
            elif d.get("profile_error"):
                title = "Baseline needs review"
                advice = "The local behavioral baseline couldn’t be verified. File scanning continues normally."
                context_action = ("Open Advanced", "Advanced")
            elif d.get("coverage_errors"):
                err_n = d["coverage_errors"]
                title = f"Folder watch limit ({err_n} error{'s' if err_n != 1 else ''})"
                advice = "Some folders couldn’t be watched (check inotify limits or folder permissions in Advanced)."
                context_action = ("Check folders", "Advanced")
            elif d.get("browser", {}).get("state") == "partial" or d.get("browser", {}).get("gaps"):
                title = "Browser extension check incomplete"
                advice = "Some browser extension files couldn’t be inspected. File scanning continues."
                context_action = ("Open Advanced", "Advanced")
            elif trap_gap:
                title = "Intrusion trap coverage incomplete"
                advice = "File scanning continues. Check Activity and open Advanced for details."
                context_action = ("Check traps", "Advanced")
            elif folders_changed:
                title = "Folder locations changed"
                scope = "Background checks still use the earlier folder list shown in Advanced."
                advice = "Scan new folders manually. Review the change before restarting the monitor."
                context_action = ("Check folders", "Advanced")
            elif not d.get("folders"):
                title = "Check folder coverage"
                scope = "The monitor hasn’t reported any watched folders."
                advice = "Scan important folders manually and review coverage in Advanced."
                context_action = ("Check folders", "Advanced")
            else:
                title = (
                    "Checking files in the background"
                    if d.get("pending") or d.get("enumerating")
                    else "Background checks are on"
                )
                quiet = True
        volume = d.get("volume_policy")
        gate = d.get("input_gate", {})
        if (volume == "unavailable" or d.get("kernel_alerts") == "unavailable"
                or d.get("kernel_denials") == "unavailable"
                or (shield and shield["state"] in ("stale", "degraded"))
                or gate.get("state") in ("degraded", "unconfirmed")):
            reasons = []
            if volume == "unavailable":
                reasons.append("Downloads mount")
            if shield and shield["state"] in ("stale", "degraded"):
                reasons.append("Fanotify barrier")
            if gate.get("state") in ("degraded", "unconfirmed"):
                reasons.append("Interpreter gate")
            if d.get("kernel_alerts") == "unavailable" or d.get("kernel_denials") == "unavailable":
                reasons.append("Kernel telemetry")
            title = (", ".join(reasons) + " unavailable") if reasons else "Some system checks are unavailable"
            quiet = False
            advice = ("Check Advanced and ask your administrator for help." if self.managed else
                      "Open Advanced for details or ask someone you trust for help.")
            context_action = ("Open Advanced", "Advanced")
        net = d.get("unified", {})
        network_hint = None
        if d["active"] and isinstance(net, dict) and (
                net.get("mode") in ("unavailable", "safe") or net.get("partial") is True):
            title, quiet = "Some system checks are unavailable", False
            network_hint = "Open Network to see which checks are running."
            if net.get("mode") == "unavailable":
                network_hint = "No service report for this account. " + (
                    "Ask your administrator to check enrollment." if self.managed else "Open Network for details.")
        elif d["active"] and any(core_alerts.defense_gap(net, k) for k in ("wall", "gate")):
            affected = [name for k, name in (("wall", "HearthWall"), ("gate", "HearthGate"))
                        if core_alerts.defense_gap(net, k)]
            title, quiet = "Some system checks are unavailable", False
            network_hint = "Check " + " and ".join(affected) + " in Advanced under Technical details and coverage."
        elif quiet and self.zone_warning.get_visible():
            title, quiet = "An online task is on hold", False
            network_hint = "Monitoring continues. Check the task before starting it again."
        elif quiet and self.network_profile == "shadow":
            title, quiet = "Firewall preview is on", False
            network_hint = "HearthAV’s firewall isn’t blocking connections. You can end the preview at any time."
        if d.get("managed") == "unavailable":
            title, quiet = "Managed protection unavailable", False
            network_hint = "Keep unfamiliar files closed. Ask your administrator to check protection and recovery."
        if (quiet or not d["active"]) and pending and not network_hint:
            quiet = False
            title = "Review saved alerts" if urgent else "Activity needs review"
            advice = "Keep flagged files closed. Review the warnings in Activity."
        elif self.scan_attention and (quiet or title == "Manual scans only"):
            title, quiet = "Check your last scan", False
            advice = "Open Activity to review warnings and see which checks were incomplete."
        if d["active"] and hit:
            title, quiet = "Review an urgent alert", False
            scope = "Check the warning in Activity immediately."
            advice = "Review all related activity and keep flagged files closed."
            if hit == "clamav.match":
                title = "Review a signature match"
                scope = "A file matched a signature. Keep it closed."
                advice = "Open Activity to review all warnings and quarantine the file if needed."
            network_hint = None
        self._last_status_data = d
        decoy = d.get("deception")
        ack_fn = getattr(self, "_deception_acknowledged", None)
        decoy_ack = callable(ack_fn) and ack_fn(d, decoy) is True
        decoy_major = isinstance(decoy, dict) and decoy.get("major_alert") is True and not decoy_ack
        major = d["active"] and (hit == "deception.major" or decoy_major)
        if major:
            title, quiet = "Critical · Intrusion traps triggered", False
            scope = "Multiple trap signals suggest unexpected activity. Scans, startup services, or backups can also trigger file traps."
            network_hint = None
        if d.get("audit", {}).get("valid") is False:
            title, quiet = "Critical · Can’t verify activity", False
            scope = "Your saved history may have changed."
            advice = "Ask for help before trusting past decisions or changing settings."
            network_hint = None
        if boot == "alert":
            title, quiet = "Critical · Protection check failed", False
            scope = "HearthAV could not verify its own protection."
            network_hint = None
        elif boot == "pending" and not hit and not major and d.get("audit", {}).get("valid") is not False:
            title, quiet = "Checking startup services", False
            advice = "Wait for these checks to finish before relying on protection."
            network_hint = None
        crisis = major or d.get("audit", {}).get("valid") is False or boot == "alert"
        critical = crisis or (d["active"] and hit) or urgent
        manual = title == "Manual scans only"
        self.title_line.set_text(title)
        self.show_signal("critical" if critical else "idle" if manual else "active" if quiet else "attention")
        self.sub.set_text(scope)
        self.hero_hint.set_text(advice)
        self.hero_hint.set_visible(not crisis)
        self.checklist.set_visible(bool(crisis))
        if crisis:
            self.first_step.set_text("Disconnect Wi-Fi or unplug Ethernet now." if major else
                                     "Keep new files closed. Avoid relying on scans." if boot == "alert" else
                                     "Keep flagged files closed. Verify past safe decisions independently.")
            self.crisis_review.set_label("Review trap alerts in Activity" if major else "Check recent activity")
            self.crisis_recovery.set_label("Prepare an offline scan…")
            self.crisis_dismiss_row.set_visible(bool(major))
            if major:
                self.crisis_dismiss_row.show_all()
        self.alert_shortcut.set_visible(bool((pending or hit) and not crisis and not network_hint))
        self.watch.set_visible(self.watcher is not None or
                               (not SYSTEM_APP and not HOME_ONLY and not d.get("managed")
                                and not Path("/usr/lib/hearthav").exists() and not d["active"]
                                and d.get("audit", {}).get("valid") is not False))
        watching = (self.watcher and not self.stopping and d.get("active")
                    and d.get("pid") == self.watcher.pid and d.get("phase") == "Monitoring")
        if watching and not self.watch_ready and quiet:
            self.watch_ready = True
            voices.play("activate")
        if watching and self.result.get_text().startswith("Starting checks."):
            self.result.set_text("Keep this window open to watch for changes.")
        self.watch.set_sensitive(not self.stopping)
        self.watch.set_label("Stop watching" if self.watcher else "Start watching")
        p = d.get("protections", {})
        response = (
            "Automatic response enabled"
            if (SYSTEM_APP or GUIDED_APP) and (p.get("auto_quarantine") or p.get("pause_process"))
            else "Alerts only"
        )
        self.network_shortcut.set_visible(network_hint is not None)
        if network_hint:
            self.hero_hint.set_text(network_hint)
        if hasattr(self, "context_shortcut"):
            show_ctx = bool(context_action and not crisis and not network_hint and not (pending or hit))
            self.context_shortcut.set_visible(show_ctx)
            if show_ctx:
                self.context_shortcut.set_label(context_action[0])
                self._context_target = context_action[1]
        mode = "Energy saver" if d.get("power", {}).get("economy") else "Normal power"
        if volume in ("ready", "unavailable") or (shield and shield["state"] != "off"):
            if volume in ("ready", "unavailable"):
                policy = "Noexec mount" if volume == "ready" else "Check mount"
            else:
                policy = "Downloads barrier" if shield["state"] == "active" else "Check barrier"
            response = policy if response == "Alerts only" else policy + "\nAuto response"
        self.sidebar.set_text((response + "\n" + mode) if d["active"] else
                              "Background checks off" if SYSTEM_APP else "Manual scans")
        if d.get("report_incomplete"):
            self.sidebar.set_text("Status unavailable")
        self.metrics.set_visible(bool(d["active"] and not d.get("report_incomplete")))
        apps = "Watching apps" if p.get("watch_processes") and d.get("phase") == "Monitoring" else "App checks off"
        self.metrics.set_text(f"{counts.get('checked', 0):,} files checked"
                              f"  ·  {d.get('pending', 0):,} waiting\n{apps}")
        self.activity_row.set_visible(bool(latest) or not self.scan_report.get_visible())
        if latest:
            at, kind, path, reason, _ = latest[0][:5]
            rule = latest[0][6].get("rule_id") if len(latest[0]) == 7 else None
            title, hint = finding(kind, rule)
            self.attention.set_text("Latest activity   ·   " + title)
            self.summary.set_text(f"{events.format_time(at)}   ·   {safe(Path(path).name)[:64]}\n"
                                  + hint)
            self.summary.set_tooltip_text(safe(reason))
        else:
            self.attention.set_text("No recent warnings")
            self.summary.set_text("Warnings and unfinished checks will appear here.")
            self.summary.set_tooltip_text(None)
        browser = d.get("browser", {})
        self.coverage_status(d, boot, shield, major)
        self.engine_info.set_text(
            (f"ClamAV {safe(d['engine'])}   ·   {d['signatures']:,} signatures\nThreat list dated "
             f"{events.format_time(d['db_time'])}" if d.get("engine") and d["active"] else
             "No running engine report. Check for threat list updates before scanning.")
            + f"\n{counts.get('limit',0)} scan limits    ·    {counts.get('error',0)} errors"
            + ("\nCheck the date, internet connection and FreshClam updater."
               if d.get("engine") and not current_definitions(d.get("db_time")) else ""))
        self.scope.set_text(
            ("Folder locations changed. These are the earlier targets.\n" if folders_changed else "")
            + "File check targets    "
            + (", ".join(safe(path) for path in d.get("folders", [])) or "No report")
            + "\nBulk-change targets    "
            + (", ".join(safe(path) for path in d.get("bulk", [])) or "No report")
            + f"\n{d.get('startup',0)} startup entries"
            + f"\nBrowser extensions    {safe(browser.get('state', 'unknown'))}    ·    "
            + f"{browser.get('files',0)} files    ·    {browser.get('gaps',0)} coverage gaps"
            + ("\n"+d["web_summary"] if d.get("web_summary") else "")
            + ("\nLearning paused while activity reports are incomplete." if d.get("learning_paused") else "")
            + (f"\n{counts['unknown']:,} incomplete inspections. Review Activity before opening these files."
               if counts.get("unknown") else "")
        )
        models = d.get("baseline", {})
        descriptions = []
        for kind, item in models.items():
            detail = "Ready" if item["ready"] else "Learning"
            factors = (item.get("last") or {}).get("factors", [])
            descriptions.append(
                f"{kind.capitalize()} profile    {detail}    ·    {item['samples']:,} samples"
                + ("    ·    Recent factors    " + ", ".join(factors) if factors else "")
            )
        self.model_info.set_text(
            "\n".join(descriptions) if p.get("learn") else "Learning off or unavailable"
        )
        verified = d.get("audit", {}).get("valid")
        history = "verified" if verified is True else "failed" if verified is False else "unconfirmed"
        guard_state = "not installed" if boot == "portable" else boot
        self.audit_info.set_text(
            f"Activity history    {history}\nBoot guard    {guard_state}"
            + ("\nAsk your administrator to check protection before relying on it." if self.managed and
               (boot == "alert" or verified is False) else "")
            + ("\nGuard log for administrators\njournalctl -u hearthav-guard.service" if SYSTEM_APP else ""))
        probes = d.get("mappings", {})
        self.probes.set_text(
            f"Process observations    {probes.get('inspected', 0)} mapping checks    ·    "
            f"{probes.get('tcp_checks', 0)} TCP checks    ·    {probes.get('tcp_correlated', 0)} correlations\n"
            f"Incomplete checks    {probes.get('fd_partial', 0)} descriptor lists    ·    "
            f"{probes.get('tcp_partial', 0)} TCP tables"
            if d["active"] and p.get("watch_processes") and p.get("inspect_maps")
            else "Process mapping and connection coverage off or unavailable"
        )
        lines = []
        if volume in ("ready", "unavailable"):
            lines.append("Downloads noexec mount in this session    " + volume)
        if gate and (gate["state"] != "off" or volume == "ready"):
            lines.append(f"Interpreter gate    {gate['state']}    ·    {gate.get('denied', 0)} denials    ·    "
                         f"{gate.get('unknown', 0)} unknown openers    ·    {gate.get('overflow', 0)} overflows")
        if shield and shield["state"] != "off":
            lines.append(
                f"Fanotify barrier    {shield['state'].capitalize()}    ·    {shield['directories']} directories    ·    "
                f"{shield['blocked']} executions blocked    ·    {shield['system_changes']} system changes    ·    "
                f"{shield['overflows']} queue overflows    ·    {shield['watches']} watches    ·    "
                f"{shield['gaps']} coverage gaps"
            )
        if not lines:
            lines.append("Fanotify barrier    " + ("Off" if shield else "Requires a managed installation"))
        if d["active"] and d.get("kernel_alerts") in ("connected", "unavailable"):
            lines.append("Kernel behavior alerts    " + d["kernel_alerts"].capitalize())
        if d["active"] and d.get("kernel_denials") in ("connected", "unavailable"):
            lines.append("Kernel denial counters    " + d["kernel_denials"].capitalize())
        self.traps_info.set_text("The monitor has not reported current trap coverage.")
        if d["active"] and isinstance(decoy, dict) and (decoy.get("active") or trap_gap or major):
            state = "MAJOR ALERT" if major else "Incomplete" if trap_gap else "Active"
            lines.append(f"Intrusion traps    {state}")
            self.traps_info.set_text(
                f"{decoy.get('managed_decoys', 0)} decoys    ·    "
                f"{decoy.get('armed_cold_files', 0)} dormant files    ·    "
                f"{decoy.get('active_listeners', 0)} local listeners"
            )
        if d.get("verifier_status") and p.get("auto_quarantine"):
            lines.append("Independent quarantine scanner    " + (
                "Warm" if d["active"] and d["verifier_status"] == "warm" else
                "Readiness unconfirmed. A new check can take several seconds."))
        self.shield_info.set_text("\n".join(lines))
        selection_filter = flags, attention_only
        if rows is not None and (rows != self.records or self.record_filter != selection_filter):
            self.record_filter = selection_filter
            self.records = rows
            self._apply_activity_filter()
        return False

    def selected(self):
        model, it = self.table.get_selection().get_selected()
        if it is not None:
            pool = getattr(self, "visible_records", None)
            if pool is None:
                pool = self.records
            idx = model.get_path(it).get_indices()[0]
            if pool and 0 <= idx < len(pool):
                return pool[idx]

    def select(self, selection):
        self.isolate.set_sensitive(False)
        self.isolate.set_label("Quarantine…")
        self.allow.set_sensitive(False)
        if hasattr(self, "dismiss_btn"):
            self.dismiss_btn.set_sensitive(False)
        row = self.selected()
        self.inspect.set_sensitive(bool(row))
        self.more.set_expanded(False)
        self.more.set_visible(bool(row))
        self.finding_header.set_visible(bool(row))
        self.finding_path.set_visible(bool(row))
        self.question.set_visible(bool(row))
        self.explanation.get_vadjustment().set_value(0)
        if row:
            at, kind, path, reason, sha, ident, decision = row
            marked = decision["marked_safe"]
            quarantined = bool(decision.get("quarantined"))
            rule = decision.get("rule_id")
            self.isolate.set_sensitive(not marked and not quarantined and bool(sha) and kind in ("match", "review"))
            self.isolate.set_label("✓ Quarantined" if quarantined else "Quarantine…")
            self.allow.set_sensitive(bool(decision["scope"]) and not quarantined)
            self.allow.set_label("Undo safe…" if marked else "Mark safe…")
            if hasattr(self, "dismiss_btn"):
                self.dismiss_btn.set_sensitive(not marked)
            info = decision.get("effect", "Incomplete scans and errors cannot be marked safe.")
            hint = "Resume warnings for this decision." if marked else info
            self.allow.set_tooltip_text(hint)
            self.allow.get_accessible().set_description(hint)
            if marked:
                info = (
                    f"Marked via {decision['actor'].upper()} on {events.format_time(decision['marked_at'])}"
                    f"   ·   Silenced repeats  {decision['suppressed_observations']}\n" + info
                )
            elif quarantined:
                info = "Moved to quarantine. Use Restore… in Activity if you later verify this file is safe.\n" + info
            title, guidance = finding(kind, rule)
            if quarantined:
                symbol, role, _, _ = SEVERITY["quarantined"]
                self.severity.set_text(f"{symbol}  Quarantined")
                alloy.tone(self.severity, role)
            else:
                symbol, role, _, _ = SEVERITY.get(kind, SEVERITY["error"])
                self.severity.set_text(f"{symbol}  {title}")
                alloy.tone(self.severity, role)
            self.source.set_text(evidence_source(kind, rule))
            self.copy_path.set_visible(os.path.isabs(path))
            self.finding_path.set_text(safe(path))
            self.question.set_text(intent_question(kind, rule))
            if kind in ("match", "review") and incomplete([(kind, reason)]):
                guidance = audit.PARTIAL_FILE_ADVICE + " " + guidance
            self.advice.set_text(
                "Choose Undo safe to get warnings again." if marked else
                "This file is safely isolated in quarantine. Click Restore… if you trust it, or Dismiss to hide this entry."
                if quarantined else guidance
            )
            self.detail.set_text(safe(reason))
            rule_tag = f"   ·   {rule}" if rule else ""
            self.technical.set_text(f"#{ident}{rule_tag}\n" + ("SHA-256  " + sha + "\n" if sha else "") + info)
        else:
            self.detail.set_text("")
            self.advice.set_text("Select a finding to see its evidence and next steps.")

    def decide(self, *_):
        row = self.selected()
        if not row:
            return
        _, kind, path, reason, sha, ident, decision = row
        if not decision["scope"]:
            return
        mark = not decision["marked_safe"]
        title = f"Mark detection #{ident} safe?" if mark else f"Undo safe decision #{ident}?"
        effect = (
            decision["effect"] if mark else "This finding will return to activity and can alert again."
        )
        if mark and kind == "match":
            if decision.get("rule_id") == "clamav.match":
                effect += " ClamAV matched a signature. Verify the file independently before proceeding."
            elif decision.get("rule_id") == "deception.major":
                effect += " Verify what triggered the intrusion traps. A clean file scan cannot explain this alert."
            else:
                effect += " Verify the cause of this urgent alert independently before proceeding."
        if not self.confirm(title, effect, "Mark safe" if mark else "Undo safe", path=path, reason=reason,
                            subject="File" if os.path.isabs(path) else "Source", sha=sha,
                            tone="caution" if mark else "primary"):
            return

        def change():
            self.log.decide(ident, decision["review_token"], mark)
            if mark and decision.get("rule_id") == "deception.major":
                self._write_deception_ack()
            return f"Moved #{ident} to Safe list." if mark else f"Decision reversed for #{ident}."

        self.background(change)

    @staticmethod
    def _deception_ack_path():
        return events.STATE / "deception.ack"

    def _read_deception_ack(self):
        path = self._deception_ack_path()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                        or (st.st_mode & 0o077) or st.st_nlink != 1 or st.st_size > 1024):
                    return None
                raw = os.read(fd, 1025)
            finally:
                os.close(fd)
            if len(raw) > 1024:
                return None
            data = json.loads(raw.decode("ascii"))
            if (isinstance(data, dict)
                    and type(data.get("pid")) is int and data["pid"] > 0
                    and type(data.get("major_count")) is int and data["major_count"] >= 1):
                return data
        except (OSError, ValueError):
            pass
        return None

    def _deception_acknowledged(self, status_data, decoy):
        if not isinstance(status_data, dict) or not isinstance(decoy, dict):
            return False
        if status_data.get("audit", {}).get("valid") is False:
            return False
        ack = self._read_deception_ack()
        if not ack:
            return False
        pid = status_data.get("pid")
        count = decoy.get("major_count")
        if type(pid) is not int or pid <= 0 or type(count) is not int or count < 1:
            return False
        # Matches the current monitor session and no new major_count has occurred since dismissal.
        return ack["pid"] == pid and count <= ack["major_count"]

    def _write_deception_ack(self):
        data = getattr(self, "_last_status_data", None) or {}
        decoy = data.get("deception") if isinstance(data, dict) else {}
        pid = data.get("pid")
        count = decoy.get("major_count", 1) if isinstance(decoy, dict) else 1
        if type(pid) is not int or pid <= 0:
            return
        if type(count) is not int or count < 1:
            count = 1
        path = self._deception_ack_path()
        tmp_path = None
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=path.parent, prefix=".deception.ack.", delete=False
            ) as tmp:
                tmp_path = Path(tmp.name)
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(json.dumps({"pid": pid, "major_count": count, "at": int(time.time())}).encode("ascii"))
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, path)
            tmp_path = None
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def dismiss_selected(self, *_):
        row = self.selected()
        if not row:
            return
        _at, kind, path, reason, sha, ident, decision = row
        if decision.get("marked_safe"):
            return
        quarantined = bool(decision.get("quarantined"))
        if kind in ("match", "review") and not quarantined:
            if not self.confirm(
                f"Dismiss alert #{ident}?",
                "This hides this entry from Activity and Overview without marking future occurrences safe. "
                "The audit record stays preserved.",
                "Dismiss",
                path=path,
                reason=reason,
                subject="File" if os.path.isabs(path) else "Source",
                sha=sha,
                tone="caution",
            ):
                return

        def do_dismiss():
            self.log.dismiss(ident, actor="gui")
            if decision.get("rule_id") == "deception.major":
                self._write_deception_ack()
            return f"Dismissed #{ident} from Activity."

        self.background(do_dismiss)

    def dismiss_major_alert(self, *_):
        if not self.confirm(
            "Dismiss this intrusion trap alert?",
            "Only dismiss this alert if you confirmed it was caused by normal startup, "
            "desktop indexing, or backups. Any new trap trigger will still alert immediately.",
            "Dismiss alert",
            tone="caution",
        ):
            return

        def clear_all():
            dismissed = 0
            if hasattr(self.log, "open_events_for_rule") and hasattr(self.log, "dismiss"):
                ids = self.log.open_events_for_rule("deception.major")
                for ident in ids:
                    try:
                        self.log.dismiss(ident, actor="gui")
                        dismissed += 1
                    except (OSError, ValueError, RuntimeError, sqlite3.Error):
                        pass
            else:
                for _at, kind, _path, _reason, _sha, ident, decision in list(getattr(self, "records", None) or ()):
                    if (kind == "match" and decision.get("rule_id") == "deception.major"
                            and not decision.get("marked_safe") and decision.get("scope")):
                        try:
                            self.log.decide(ident, decision["review_token"], True)
                            dismissed += 1
                        except (OSError, ValueError, RuntimeError, sqlite3.Error):
                            pass
            self._write_deception_ack()
            return ("Dismissed intrusion trap alert." if dismissed == 0 else
                    f"Dismissed {dismissed} intrusion trap alert(s).")

        self.background(clear_all)

    def confirm(self, title, message, action, *, path=None, subject="File", reason=None, sha=None, tone="primary"):
        dialog = themed_dialog(Gtk.Dialog(title="HearthAV", transient_for=self, modal=True))
        width = min(540, self.get_allocated_width())
        dialog.set_default_size(width, -1)
        body = box(True, 14, pad=18)
        put(body, label(title, role="heading", wrap=True))
        if path is None:
            put(body, label(safe(message), wrap=True))
        else:
            fields = Gtk.Grid(column_spacing=14, row_spacing=12)
            for i, (key, value) in enumerate(((subject, path), ("Reason", reason), ("Effect", message))):
                name = label(key, role="field")
                name.set_valign(Gtk.Align.START)
                text = label(safe(value), wrap=True)
                text.set_hexpand(True)
                text.set_selectable(True)
                text.get_accessible().set_name(key + " · " + text.get_text())
                fields.attach(name, 0, i, 1, 1)
                fields.attach(text, 1, i, 1, 1)
            put(body, fields)
            if sha:
                hash_detail = Gtk.Expander(label="SHA-256")
                digest = label(safe(sha), role="mono", wrap=True)
                digest.set_line_wrap_mode(Pango.WrapMode.CHAR)
                digest.set_selectable(True)
                hash_detail.add(digest)
                put(body, hash_detail)
        view = scroll(body)
        dialog.get_content_area().pack_start(view, True, True, 0)
        # Measure wrapped content at the actual dialog width, with room for a
        # scrollbar. GTK otherwise requests the height for the narrowest column.
        def fit(*_):
            height = body.get_preferred_height_for_width(width - 24).natural_height
            view.set_min_content_height(min(height, max(160, self.get_allocated_height() - 180)))
        body.show_all()
        fit()
        if path is not None and sha:
            hash_detail.connect("notify::expanded", fit)
        cancel = dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        style(dialog.add_button(action, Gtk.ResponseType.OK), tone)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        dialog.show_all()
        cancel.grab_focus()
        ok = dialog.run() == Gtk.ResponseType.OK
        dialog.destroy()
        return ok

    def quarantine(self, *_):
        row = self.selected()
        if row is None:
            return
        _, kind, path, reason, sha, ident, decision = row
        if not sha or decision["marked_safe"] or decision.get("quarantined") or kind not in ("match", "review"):
            return
        if self.confirm(
            "Move this file to quarantine?",
            "HearthAV will move the file to a private folder and turn off its "
            "permission to run. This can’t stop a program already running. Use Restore… to move it back.",
            "Quarantine", path=path, reason=reason, sha=sha, tone="safe",
        ):
            def move():
                vault.isolate(Path(path), sha, event_id=ident)
                if hasattr(self.log, "mark_quarantined_matches"):
                    self.log.mark_quarantined_matches(Path(path), sha, event_id=ident, actor="gui")
                voices.play("quarantined")
                return "File moved to quarantine. Choose Restore… in Activity to get it back."
            self.background(move)

    def restore(self, *_):
        def inventory():
            notices = set()
            entries = list(vault.items(notices=notices))
            history = {}
            if entries:
                try:
                    history = self.log.quarantine_history(entries)
                except (OSError, ValueError, RuntimeError, sqlite3.Error):
                    notices.add("Original warning history is unavailable.")
                entries.sort(key=lambda pair: history.get(pair[0], ("", ""))[0], reverse=True)
            return entries, history, " ".join(sorted(notices))

        self.background(inventory, complete=self.restore_dialog)

    def restore_dialog(self, inventory):
        entries, history, message = inventory
        if not entries:
            self.result.set_text(message or "Quarantine is empty.")
            self.result.set_tooltip_text(message or None)
            return
        unknown = ("Unknown", "Not recorded")
        try:
            dialog = themed_dialog(Gtk.Dialog(title="Quarantined files", transient_for=self, modal=True))
            dialog.set_default_size(min(self.get_allocated_width(), 790), 360)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            review = style(dialog.add_button("Review…", Gtk.ResponseType.OK), "primary")
            review.set_sensitive(False)
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            body = dialog.get_content_area()
            body.set_border_width(18)
            body.set_spacing(12)
            if message:
                body.add(label(message, wrap=True, role="caution"))
            rows = Gtk.ListStore(str, str, str)
            for key, info in entries:
                rows.append((safe(info["path"]), *history.get(key, unknown)))
            choice = Gtk.TreeView(model=rows)
            choice.get_accessible().set_name("Select a quarantined file to review before restoring.")
            choice.set_has_tooltip(True)

            def tooltip(table, x, y, keyboard, tip):
                if keyboard:
                    path = table.get_cursor()[0]
                else:
                    hit = table.get_path_at_pos(*table.convert_widget_to_bin_window_coords(x, y))
                    path = hit[0] if hit else None
                if path is None:
                    return False
                item = rows[path]
                tip.set_text(item[0] + "\n" + item[2])
                return True

            choice.connect("query-tooltip", tooltip)
            for i, heading in enumerate(("File", "Quarantined", "Original warning")):
                cell = Gtk.CellRendererText(xpad=8, ypad=8)
                if i != 1:
                    cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE if i == 0 else Pango.EllipsizeMode.END)
                column = Gtk.TreeViewColumn(heading, cell, text=i)
                column.set_expand(i != 1)
                if i == 0:
                    column.set_min_width(180)
                column.set_resizable(True)
                choice.append_column(column)
            selected = choice.get_selection()
            selected.connect("changed", lambda s: review.set_sensitive(s.count_selected_rows() == 1))
            choice.connect("row-activated", lambda *_: dialog.response(Gtk.ResponseType.OK))
            body.pack_start(scroll(choice), True, True, 0)
            dialog.show_all()
            ok = dialog.run() == Gtk.ResponseType.OK
            if ok:
                model, it = selected.get_selected()
                ok = it is not None
                if ok:
                    key, info = entries[model.get_path(it).get_indices()[0]]
            dialog.destroy()
            if ok and self.confirm(
                "Restore this file and its permissions?",
                "Move the file back to its original path and restore its permissions. "
                "It may be able to run again. Only restore it if you trust it.",
                "Restore", path=info["path"], reason=history.get(key, unknown)[1],
                sha=info["sha"], tone="caution",
            ):
                def move():
                    path = vault.restore(key)
                    voices.play("restored-file")
                    return "Restored  " + safe(path)
                self.background(move)
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self.result.set_text("Restore failed. " + safe(exc))

    def pick(self, folder):
        action = Gtk.FileChooserAction.SELECT_FOLDER if folder else Gtk.FileChooserAction.OPEN
        dialog = Gtk.FileChooserDialog(
            title="Choose a folder to scan" if folder else "Choose a file to scan", transient_for=self, action=action
        )
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Scan", Gtk.ResponseType.OK)
        target = dialog.get_filename() if dialog.run() == Gtk.ResponseType.OK else None
        dialog.destroy()
        if target and HOME_ONLY and not Path(target).is_relative_to(Path.home()):
            self.result.set_text("On SteamOS, choose a file or folder inside your home folder.")
        elif target:
            self.start("scan", target)

    def _drain_watcher_stderr(self, proc):
        """Capture bounded diagnostic output from the foreground monitor."""
        lines = []
        total = 0
        try:
            with proc.stderr:
                for line in proc.stderr:
                    text = safe(line.strip())
                    if not text:
                        continue
                    total += len(text)
                    lines.append(text)
                    if total > 4096:
                        break
        except OSError:
            pass
        if lines:
            self.watcher_error = lines[-1][:220]

    def _start_user_service(self):
        """Restart the installed per-user systemd monitor when present."""
        env = _clean_env(include_home=True)
        try:
            subprocess.run(["/usr/bin/systemctl", "--user", "reset-failed", "hearthav-desktop.service"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           cwd="/", env=env, timeout=10, check=False)
            res = subprocess.run(["/usr/bin/systemctl", "--user", "start", "hearthav-desktop.service"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, errors="replace", cwd="/", env=env, timeout=15, check=False)
            ok = res.returncode == 0
            detail = safe((res.stderr or res.stdout or "").strip())[:200]
        except (OSError, subprocess.SubprocessError) as exc:
            ok, detail = False, safe(exc)
        GLib.idle_add(self._user_service_started, ok, detail)

    def _user_service_started(self, ok, detail):
        self.watcher_starting_service = False
        if self.closed:
            return False
        if ok:
            self.result.set_text("Starting background protection service…")
            self.refresh()
        else:
            self._launch_foreground_watcher(fallback_note=detail)
        return False

    def _launch_foreground_watcher(self, fallback_note=""):
        self.watcher_error = ""
        cmd = [str(HERE / "hearthav"), "monitor"]
        if not os.access(HERE / "hearthav", os.X_OK):
            cmd = ["/usr/bin/python3", "-IB", str(HERE / "hearthav"), "monitor"]
        try:
            self.watcher = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, text=True, errors="replace",
                cwd="/", env=_clean_env(include_home=True),
            )
        except OSError as exc:
            self.watch.set_sensitive(True)
            self.result.set_text("Couldn’t start background checks. " + safe(exc))
            return
        try:
            threading.Thread(target=self._drain_watcher_stderr, args=(self.watcher,), daemon=True).start()
        except (OSError, RuntimeError):
            with self.watcher.stderr:
                pass
        self.watch.set_sensitive(True)
        self.watch.set_label("Stop watching")
        self.result.set_text("Starting checks. Keep this window open to watch for changes.")
        GLib.timeout_add(500, self.check_watcher)
        self.refresh()

    def toggle_watch(self, *_):
        if self.watcher:
            self.stopping = True
            self.watcher.terminate()
            self.watch.set_sensitive(False)
            self.result.set_text("Stopping background checks…")
            return
        if self.watcher_starting_service or SYSTEM_APP or HOME_ONLY or Path("/usr/lib/hearthav").exists():
            return
        unit = Path.home() / ".config/systemd/user/hearthav-desktop.service"
        if GUIDED_APP and unit.is_file() and Path("/usr/bin/systemctl").is_file():
            self.watcher_starting_service = True
            self.watch.set_sensitive(False)
            self.result.set_text("Starting background protection service…")
            try:
                threading.Thread(target=self._start_user_service, daemon=True).start()
            except (OSError, RuntimeError):
                self.watcher_starting_service = False
                self.watch.set_sensitive(True)
                self.result.set_text("Couldn’t start background protection service. Try again in a moment.")
            return
        self._launch_foreground_watcher()

    def check_watcher(self):
        if self.closed:
            return False
        if self.watcher is None:
            return False
        if self.watcher.poll() is None:
            return True
        detail = self.watcher_error.removeprefix("HearthAV · ").strip()
        already_active = (not self.stopping) and ("already active" in detail.lower())
        if self.stopping:
            self.result.set_text("Background checks stopped.")
        elif already_active:
            self.result.set_text("Background checks are already active.")
        elif detail:
            self.result.set_text("Background checks stopped: " + detail)
        else:
            self.result.set_text("Background checks stopped unexpectedly. Check Activity and try Test scanner in Quick guide.")
        if not already_active and (self.watch_ready or not self.stopping):
            voices.play("deactivate" if self.stopping else "protection-lost")
        self.watch_ready = False
        self.watcher = None
        self.watcher_error = ""
        self.stopping = False
        self.refresh()
        return False

    def start(self, *args):
        if self.job or self.busy or self.offline_busy:
            self.result.set_text("Please wait for the current task to finish.")
            return
        # Have a reader before launching the child. A delayed reader for
        # a failed launch must never pick up a later job from self.job.
        job = None

        def read_started_job():
            ready.wait()
            if job is not None:
                self.read(job)

        try:
            ready = threading.Event()
            threading.Thread(target=read_started_job, daemon=True).start()
        except (OSError, RuntimeError):
            self.result.set_text("Couldn’t prepare the scanner. Wait for other tasks to finish, then try again.")
            return
        try:
            job = self.job = subprocess.Popen(
                [str(HERE / "hearthav"), *args],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                cwd="/", env=_clean_env(include_home=True),
            )
        except OSError as exc:
            self.result.set_text("Couldn’t start the scanner. " + safe(exc))
            return
        finally:
            ready.set()
        self.testing = args[0] == "self-test"
        self.home_scan = args[0] == "scan" and covers_home(args[1:])
        if not self.testing:
            voices.play("scan-start")
        alloy.activity(self.spinner, True)
        self.review_scan.hide()
        self.scan_report.hide()
        self.activity_row.show()
        self.scan_attention = False
        initial_msg = ("Testing the scanner with harmless files…" if self.testing else
                       "Scanning your home can trigger file traps. Check Activity for separate alerts." if self.home_scan else
                       "Getting the scanner ready. The first scan may take a minute…")
        self.result.set_text(initial_msg)
        self.update_scan_progress(5 if not self.testing else 20, "Running scanner self-test…" if self.testing else "Loading threat list…")
        for action in self.actions:
            action.set_sensitive(False)
        self.cancel.set_label("Stop test" if self.testing else "Stop scan")
        self.cancel.show()

    def update_scan_progress(self, percent, detail=""):
        if self.closed:
            return False
        self.scan_progress_box.show()
        self.footer_progress.show()
        if detail:
            self.scan_progress_label.set_text(detail)
        if percent is None:
            for bar in (self.scan_progress, self.footer_progress):
                bar.set_text("Scanning…")
                alloy.activity(bar, True)
        else:
            clamped = max(0, min(100, int(percent)))
            for bar in (self.scan_progress, self.footer_progress):
                alloy.activity(bar, False)
                bar.set_fraction(clamped / 100.0)
                bar.set_text(f"{clamped}%")
        return False

    def read(self, job):
        last = ""
        warning_seen = gap_seen = False
        code = 2
        try:
            with job.stdout:
                for line in job.stdout:
                    # A worker or history failure can leave a diagnostic instead
                    # of a summary. Keep evidence flags without collecting paths.
                    if line.startswith(("[MATCH] ", "[REVIEW] ")):
                        warning_seen = True
                    elif line.startswith(("[ERROR] ", "[LIMIT] ")):
                        gap_seen = True
                    text = safe(line.strip())[:240]
                    if not text:
                        continue
                    if text.startswith("Progress: "):
                        body = text[len("Progress: "):]
                        match = re.match(r"([0-9]{1,3})%\s*·\s*(.*)", body)
                        if match:
                            pct, detail = int(match.group(1)), match.group(2)
                            GLib.idle_add(self.update_scan_progress, pct, detail)
                            GLib.idle_add(self.result.set_text, f"{pct}% · {detail}")
                        else:
                            detail = body.removeprefix("… · ").strip()
                            GLib.idle_add(self.update_scan_progress, None, detail)
                            GLib.idle_add(self.result.set_text, detail)
                        continue
                    last = text
                    if last.startswith("Checked ") and last.endswith("…"):
                        GLib.idle_add(self.update_scan_progress, None, last)
                        GLib.idle_add(self.result.set_text, last)
        except Exception as exc:
            if not last:
                last = safe(exc)[:240]
            gap_seen = True
        finally:
            try:
                code = job.wait()
            except Exception as exc:
                if not last:
                    last = safe(exc)[:240]
                code = 2
            GLib.idle_add(self.done, code, last, warning_seen, gap_seen)

    def done(self, code, last, warning_seen=False, gap_seen=False):
        if self.closed:
            return False
        self.job = None
        self.cancel.hide()
        for bar in (self.scan_progress, self.footer_progress):
            alloy.activity(bar, False)
        self.scan_progress_box.hide()
        self.footer_progress.hide()
        if not self.busy:
            alloy.activity(self.spinner, False)
        for action in self.actions:
            action.set_sensitive(True)
        self.result.set_tooltip_text(last)
        show_results = False
        fact, details = scan_facts(last)
        hit = bool(re.search(r"Threats:\s*[1-9][0-9]*|[1-9][0-9]* signature hits", last))
        warning = warning_seen or hit or bool(re.search(r"Needs review:\s*[1-9][0-9]*|[1-9][0-9]* heuristic flags", last))
        sampled = bool(re.search(r"Sampled \(size/archive budget\):\s*[1-9][0-9]*", last))
        self.scan_report.hide()
        if code < 0:
            message = "Test stopped." if self.testing else "Scan stopped. Some files may still need checking."
        elif code == 2 and last == "HearthAV · " + LOW_SCAN_MEMORY:
            message = LOW_SCAN_MEMORY
        elif self.testing:
            message = ("Test passed. The scanner recognized the harmless examples." if code == 0 else
                       "Scanner test failed. Check for updates and run setup again before relying on scans.")
        elif code == 0:
            message = (fact + ". " if fact else "")
            if sampled:
                message += "No threats found (some large files or archives were sampled within size limits)."
            elif self.home_scan:
                show_results = True
                message += "No new file warnings. Home scans can trigger traps. Check separate alerts."
            else:
                message += "No threats found for the files checked. Keep your system and backups up to date."
        elif code == 1:
            show_results = True
            message = "Something needs review. Keep flagged files closed and check Activity."
        elif last == "No regular files inspected.":
            message = "No files checked. Choose a file or folder that contains files you can read."
        elif code == 2 and last.startswith("Checked "):
            show_results = True
            if warning:
                message = "Warnings found and scan incomplete. Keep flagged files closed and check Activity."
            elif last.startswith("Checked 0 files "):
                message = "No files checked. Scan incomplete. Check Activity for details before trying again."
            else:
                message = "Scan incomplete. Check Activity for files that couldn’t be fully checked."
        else:
            message = "Couldn’t finish the scan. " + last
        if code and not self.testing and not show_results and (warning_seen or gap_seen):
            show_results = True
            if warning_seen:
                message += " Warnings found. Keep flagged files closed."
            message += " Check Activity for saved findings."
        if not self.testing and code in (0, 1, 2) and fact:
            if code == 0:
                title, tone = "No threats found", "safe"
                if sampled:
                    hint = "Large files or deep archives were sampled within normal size limits. Keep your system and backups up to date."
                elif self.home_scan:
                    hint = "Home scans can trigger traps. Review separate alerts in Activity."
                else:
                    hint = "Only selected files were checked. Keep your system and backups up to date."
                if not sampled:
                    details.append("No new warnings")
            else:
                title, tone = ("Scan incomplete" if code == 2 else "Review scan"), ("danger" if hit else "caution")
                hint = ("Keep flagged files closed. Review the findings in Activity." if warning or code == 1 else
                        "Check the reasons in Activity, then retry the missed checks.")
                if code == 2 and warning:
                    hint += " Retry any missed checks."
            status_tag(self.scan_badge, title, tone)
            self.scan_count.set_text("  ·  ".join([fact, *details]))
            self.scan_hint.set_text(hint)
            self.scan_report.show()
        if code < 0:
            cue = "scan-stopped"
        elif self.testing:
            cue = "test-failed" if code else "setup-ready"
        elif not code:
            cue = "scan-finished"
        elif hit:
            cue = "match"
        else:
            cue = "review" if code == 1 else "incomplete"
        if not (SYSTEM_APP and show_results and cue in ("match", "review")):
            voices.play(cue)
        self.scan_attention = bool(code and show_results)
        self.review_scan.set_visible(show_results)
        self.result.set_text(message)
        self.refresh()
        return False

    def cancel_scan(self, *_):
        if self.job and self.job.poll() is None:
            self.job.terminate()

    def before_close(self, *_):
        if self.offline_busy:
            self.result.set_text("Wait for offline preparation to finish before closing.")
            return True
        if self.saving_settings:
            self.result.set_text("Wait for settings to finish saving before closing.")
            return True
        if self.dirty and not self.confirm(
                "Discard unsaved settings?", "Closing will discard your changes. Sound preferences are already saved.",
                "Discard changes", tone="caution"):
            return True
        if self.job or self.watcher:
            return not self.confirm("Stop checks and close HearthAV?",
                                    "Closing this window stops the checks you started here. "
                                    "You can start them again from Overview.", "Stop and close")
        return False

    def shutdown(self, *_):
        if self.gnome_watch:
            Gio.bus_unwatch_name(self.gnome_watch)
        if self.inspector:
            self.inspector.disable()
            self.inspector.drawer.destroy()
        self.cancel_scan()
        if self.watcher:
            self.watcher.terminate()
        GLib.source_remove(self.timer)
        self.closed = True
        try:
            self.log.close()
        except (OSError, sqlite3.Error):
            pass
        if Gtk.main_level():
            Gtk.main_quit()


def run(*, activity=False):
    GLib.set_prgname("hearthav")
    window = Window()
    # Gtk.Stack ignores a selection while the requested child is hidden.
    window.show_all()
    if activity:
        window.show_page("Activity")
    Gtk.main()
