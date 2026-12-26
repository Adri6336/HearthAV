# SPDX-License-Identifier: GPL-2.0-only
"""GTK widget constructors, formatting helpers, and display metadata for HearthAV desktop."""
import datetime
import inspect
import json
import os
import re
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, Pango
import audit
import events
import investigation
import preferences
from scanner import HERE, DESKTOP_INSTALL

import alloy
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
     "Enables live behavioral containment (M1/M2), pre-write shadow backups, and persistence baseline recovery on major intrusion alerts, "
     "plus 'hearthav immune' thaw, verification and undo. Escalates severe incidents to Offline scan."),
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
    if kind == "review" and rule == "fusion.yara":
        return "Fast file review", audit.kernel_guidance(rule)
    if rule in investigation.RULE_GUIDANCE:
        return investigation.RULE_GUIDANCE[rule]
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
                "HearthProbe finding" if rule.startswith("probe.") else
                "File heuristic" if rule.startswith(("file.", "script.", "embedded.", "archive.")) else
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
    if rule.startswith("probe."):
        return "HearthProbe analysis"
    if rule.startswith(("file.", "script.", "embedded.", "archive.", "developer.")):
        return "File heuristic"
    if rule.startswith("browser."):
        return "Browser check"
    if kind == "change":
        return "Startup change"
    return "Local observation"


def intent_question(kind, rule):
    if kind in ("limit", "error"):
        return "Can you check the source or retry with a readable copy?"
    rule = rule or ""
    if rule.startswith("deception."):
        return "Did you start a home scan or backup at this time?"
    if rule.startswith("immune."):
        return "Did you expect this recovery or persistence change?"
    if rule in ("probe.agent_hijack", "developer.agent_hijack", "developer.agent_command"):
        return "Did you inspect this AI instruction file before opening the project?"
    if rule in ("probe.supply_chain", "developer.install_hook"):
        return "Do you trust this package or build repository before running its hooks?"
    if rule == "probe.persistence":
        return "Did you intentionally authorize a startup or persistence entry?"
    if rule in ("probe.ebpf_implant", "probe.rootkit"):
        return "Was this kernel or system library component installed from a trusted package?"
    if kind == "change" or rule.startswith(("browser.", "startup.")):
        return "Did you install or update this yourself?"
    if rule.startswith(("process.", "sensor.", "fw.", "protect.", "journal.", "activity.")):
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
