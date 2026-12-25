# SPDX-License-Identifier: GPL-2.0-only
"""GTK-free dashboard status selection from sanitized monitor, service and guard snapshots."""
from dataclasses import dataclass
from pathlib import Path

import core_alerts
import guard
from scanner import current_definitions


@dataclass(frozen=True)
class DashboardStatus:
    """Immutable view model for the desktop Overview banner, crisis checklist and sidebar."""

    title: str
    scope: str
    advice: str
    hero_hint: str
    network_hint: str | None
    severity: str
    quiet: bool
    manual: bool
    managed: bool
    pending: int
    urgent: int
    context_action: tuple[str, str] | None
    show_context_shortcut: bool
    show_alert_shortcut: bool
    show_network_shortcut: bool
    crisis: bool
    major_trap: bool
    audit_invalid: bool
    boot_alert: bool
    first_step: str
    crisis_review_label: str
    crisis_recovery_label: str
    show_crisis_dismiss: bool
    watch_visible: bool
    watching: bool
    sidebar_text: str


def select_dashboard_status(
    data: dict,
    boot: str,
    hit,
    shield: dict | None = None,
    *,
    system_app: bool = False,
    guided_app: bool = False,
    home_only: bool = False,
    has_watcher: bool = False,
    stopping: bool = False,
    watcher_pid: int | None = None,
    zone_warning_visible: bool = False,
    network_profile: str | None = None,
    scan_attention: bool = False,
    decoy_acknowledged: bool = False,
    definitions_current: bool | None = None,
    system_install_present: bool | None = None,
) -> DashboardStatus:
    """Select headline, scope, advice, severity and crisis flags from explicit observed facts.

    Never reads raw activity rows, launches GTK, or touches mutable user state.
    """
    managed = data.get("managed") is not None
    open_counts = data.get("attention_counts", {})
    urgent = open_counts.get("match", 0)
    pending = urgent + open_counts.get("review", 0)
    active = bool(data.get("active"))
    defs_current = current_definitions(data.get("db_time")) if definitions_current is None else bool(definitions_current)

    title = "Background checks are off" if system_app else "Manual scans only"
    advice = (
        "Ask your administrator to check the background service." if managed else
        "Check the background service in Advanced or ask someone you trust for help." if system_app else
        "Start watching to check for changes while this window stays open."
    )
    scope = "Choose a scan to check your files now."
    if home_only:
        scope = "Choose a file or folder in your home folder. This checks files only."
        advice = "System folders, games on other drives and background checks are outside this scan."
    if has_watcher:
        title = "Stopping background checks…" if stopping else "Starting background checks…"
        advice = "You can still run a scan."
    quiet = False
    context_action = None
    trap_gap = guard.intrusion_trap_gap(data)
    folders_changed = active and bool(data.get("xdg_changed"))

    if active:
        scope = "HearthAV is checking common folders for changes."
        advice = (
            "Closing this window stops background checks." if has_watcher else
            "The background service runs separately from this window."
        )
        if data.get("report_incomplete"):
            title = "Monitor report incomplete"
            scope = "HearthAV can’t confirm which checks are running."
            advice = "Check Activity before relying on background checks."
            context_action = ("Open Activity", "Activity")
        elif data.get("phase") in ("Scanner stopped", "Stopped"):
            title = "Background checks have stopped"
            scope = "New and changed files are not being checked."
            advice = "Check Activity and restart background checks."
            context_action = ("Open Activity", "Activity")
        elif data.get("phase") != "Monitoring":
            title = "Getting ready to scan…"
            scope = "Waiting for the background scanner to start."
        elif data.get("on_demand") and not hit:
            title = "Limited background scanning"
            scope = "Only flagged or incomplete files get a full background scan."
            advice = "Choose Quick scan or select a folder to check for known threats."
        elif not data.get("engine"):
            title = "Getting ready to scan…"
            scope = "Loading the list of known threats. This can take a moment."
        elif not defs_current:
            title = "Threat list needs an update"
            advice = "Check your internet connection and the FreshClam updater before relying on scans."
            context_action = ("Check threat list", "Advanced")
        elif data.get("config_error"):
            title = "Settings need review"
            advice = "Saved preferences couldn’t be verified, so HearthAV reverted to alert-only defaults."
            context_action = ("Open Protection", "Protection")
        elif data.get("profile_error"):
            title = "Baseline needs review"
            advice = "The local behavioral baseline couldn’t be verified. File scanning continues normally."
            context_action = ("Open Advanced", "Advanced")
        elif data.get("coverage_errors"):
            err_n = data["coverage_errors"]
            title = f"Folder watch limit ({err_n} error{'s' if err_n != 1 else ''})"
            advice = "Some folders couldn’t be watched (check inotify limits or folder permissions in Advanced)."
            context_action = ("Check folders", "Advanced")
        elif data.get("browser", {}).get("state") == "partial" or data.get("browser", {}).get("gaps"):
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
        elif not data.get("folders"):
            title = "Check folder coverage"
            scope = "The monitor hasn’t reported any watched folders."
            advice = "Scan important folders manually and review coverage in Advanced."
            context_action = ("Check folders", "Advanced")
        else:
            title = (
                "Checking files in the background"
                if data.get("pending") or data.get("enumerating")
                else "Background checks are on"
            )
            quiet = True

    volume = data.get("volume_policy")
    gate = data.get("input_gate", {})
    if (
        volume == "unavailable"
        or data.get("kernel_alerts") == "unavailable"
        or data.get("kernel_denials") == "unavailable"
        or (shield and shield["state"] in ("stale", "degraded"))
        or gate.get("state") in ("degraded", "unconfirmed")
    ):
        reasons = []
        if volume == "unavailable":
            reasons.append("Downloads mount")
        if shield and shield["state"] in ("stale", "degraded"):
            reasons.append("Fanotify barrier")
        if gate.get("state") in ("degraded", "unconfirmed"):
            reasons.append("Interpreter gate")
        if data.get("kernel_alerts") == "unavailable" or data.get("kernel_denials") == "unavailable":
            reasons.append("Kernel telemetry")
        title = (", ".join(reasons) + " unavailable") if reasons else "Some system checks are unavailable"
        quiet = False
        advice = (
            "Check Advanced and ask your administrator for help." if managed else
            "Open Advanced for details or ask someone you trust for help."
        )
        context_action = ("Open Advanced", "Advanced")

    net = data.get("unified", {})
    network_hint = None
    if active and isinstance(net, dict) and (
        net.get("mode") in ("unavailable", "safe") or net.get("partial") is True
    ):
        title, quiet = "Some system checks are unavailable", False
        network_hint = "Open Network to see which checks are running."
        if net.get("mode") == "unavailable":
            network_hint = "No service report for this account. " + (
                "Ask your administrator to check enrollment." if managed else "Open Network for details."
            )
    elif active and any(core_alerts.defense_gap(net, k) for k in ("wall", "gate")):
        affected = [
            name for k, name in (("wall", "HearthWall"), ("gate", "HearthGate"))
            if core_alerts.defense_gap(net, k)
        ]
        title, quiet = "Some system checks are unavailable", False
        network_hint = "Check " + " and ".join(affected) + " in Advanced under Technical details and coverage."
    elif quiet and zone_warning_visible:
        title, quiet = "An online task is on hold", False
        network_hint = "Monitoring continues. Check the task before starting it again."
    elif quiet and network_profile == "shadow":
        title, quiet = "Firewall preview is on", False
        network_hint = "HearthAV’s firewall isn’t blocking connections. You can end the preview at any time."
    if data.get("managed") == "unavailable":
        title, quiet = "Managed protection unavailable", False
        network_hint = "Keep unfamiliar files closed. Ask your administrator to check protection and recovery."

    if (quiet or not active) and pending and not network_hint:
        quiet = False
        title = "Review saved alerts" if urgent else "Activity needs review"
        advice = "Keep flagged files closed. Review the warnings in Activity."
    elif scan_attention and (quiet or title == "Manual scans only"):
        title, quiet = "Check your last scan", False
        advice = "Open Activity to review warnings and see which checks were incomplete."

    if active and hit:
        title, quiet = "Review an urgent alert", False
        scope = "Check the warning in Activity immediately."
        advice = "Review all related activity and keep flagged files closed."
        if hit == "clamav.match":
            title = "Review a signature match"
            scope = "A file matched a signature. Keep it closed."
            advice = "Open Activity to review all warnings and quarantine the file if needed."
        network_hint = None

    decoy = data.get("deception")
    decoy_major = isinstance(decoy, dict) and decoy.get("major_alert") is True and not decoy_acknowledged
    major = active and (hit == "deception.major" or decoy_major)
    if major:
        title, quiet = "Critical · Intrusion traps triggered", False
        scope = (
            "Multiple trap signals suggest unexpected activity. Scans, startup services, "
            "or backups can also trigger file traps."
        )
        network_hint = None
    audit_invalid = data.get("audit", {}).get("valid") is False
    if audit_invalid:
        title, quiet = "Critical · Can’t verify activity", False
        scope = "Your saved history may have changed."
        advice = "Ask for help before trusting past decisions or changing settings."
        network_hint = None
    boot_alert = boot == "alert"
    if boot_alert:
        title, quiet = "Critical · Protection check failed", False
        scope = "HearthAV could not verify its own protection."
        network_hint = None
    elif boot == "pending" and not hit and not major and not audit_invalid:
        title, quiet = "Checking startup services", False
        advice = "Wait for these checks to finish before relying on protection."
        network_hint = None

    crisis = major or audit_invalid or boot_alert
    critical = crisis or bool(active and hit) or bool(urgent)
    manual = title == "Manual scans only"
    severity = "critical" if critical else "idle" if manual else "active" if quiet else "attention"

    first_step = ""
    if crisis:
        first_step = (
            "Disconnect Wi-Fi or unplug Ethernet now." if major else
            "Keep new files closed. Avoid relying on scans." if boot_alert else
            "Keep flagged files closed. Verify past safe decisions independently."
        )
    crisis_review_label = "Review trap alerts in Activity" if major else "Check recent activity"
    crisis_recovery_label = "Prepare an offline scan…"
    show_crisis_dismiss = bool(crisis and major)

    show_alert_shortcut = bool((pending or hit) and not crisis and not network_hint)
    show_network_shortcut = network_hint is not None
    show_context_shortcut = bool(context_action and not crisis and not network_hint and not (pending or hit))
    hero_hint = network_hint if network_hint else advice

    sys_present = Path("/usr/lib/hearthav").exists() if system_install_present is None else bool(system_install_present)
    watch_visible = bool(
        has_watcher or (
            not system_app and not home_only and not data.get("managed")
            and not sys_present and not active and not audit_invalid
        )
    )
    watching = bool(
        has_watcher and not stopping and active
        and watcher_pid is not None and data.get("pid") == watcher_pid
        and data.get("phase") == "Monitoring"
    )

    p = data.get("protections", {})
    response = (
        "Automatic response enabled"
        if (system_app or guided_app) and (p.get("auto_quarantine") or p.get("pause_process"))
        else "Alerts only"
    )
    mode = "Energy saver" if data.get("power", {}).get("economy") else "Normal power"
    if volume in ("ready", "unavailable") or (shield and shield["state"] != "off"):
        if volume in ("ready", "unavailable"):
            policy = "Noexec mount" if volume == "ready" else "Check mount"
        else:
            policy = "Downloads barrier" if shield["state"] == "active" else "Check barrier"
        response = policy if response == "Alerts only" else policy + "\nAuto response"
    sidebar_text = (
        "Status unavailable" if data.get("report_incomplete") else
        (response + "\n" + mode) if active else
        "Background checks off" if system_app else "Manual scans"
    )

    return DashboardStatus(
        title=title,
        scope=scope,
        advice=advice,
        hero_hint=hero_hint,
        network_hint=network_hint,
        severity=severity,
        quiet=quiet,
        manual=manual,
        managed=managed,
        pending=pending,
        urgent=urgent,
        context_action=context_action,
        show_context_shortcut=show_context_shortcut,
        show_alert_shortcut=show_alert_shortcut,
        show_network_shortcut=show_network_shortcut,
        crisis=crisis,
        major_trap=major,
        audit_invalid=audit_invalid,
        boot_alert=boot_alert,
        first_step=first_step,
        crisis_review_label=crisis_review_label,
        crisis_recovery_label=crisis_recovery_label,
        show_crisis_dismiss=show_crisis_dismiss,
        watch_visible=watch_visible,
        watching=watching,
        sidebar_text=sidebar_text,
    )
