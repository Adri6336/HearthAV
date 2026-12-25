# SPDX-License-Identifier: GPL-2.0-only
"""Local-only case enrichment, service coverage snapshot and private text export."""
import contextlib
import hashlib
import os
from pathlib import Path
import secrets
import stat
import textwrap
import time

import audit
import audit_records
from audit_records import (
    ACTIONS,
    DESCRIPTIONS,
    LINKS,
    MAX_ACTIONS,
    RANK,
    RULE_GUIDANCE,
    WINDOW,
    _displayed,
    advice,
    contextualize,
    count,
    linked_actions,
    triage,
)
import guard
from scanner import pinned


def entry(row, labels):
    """Build the redacted record used for ranking and public audit queries."""
    return audit_records.entry(row, labels, home=audit.HOME)


def snapshot(db, args, *, per_event_actions=False):
    """All evidence and its integrity check use the same SQLite read transaction."""
    return audit_records.snapshot(db, args, per_event_actions=per_event_actions, home=audit.HOME)


def local_view(ident=None, *, limit=25, expected=None):
    """Enrich only visible rows, inside the same read transaction. Never called by MCP."""
    tool, args = ("hearthav_investigate", {"id": ident}) if ident is not None else ("hearthav_triage", {})
    args["limit"] = limit
    audit.check_args(tool, args)
    with audit.history_errors(), audit.history() as db:
        view = snapshot(db, args, per_event_actions=True)
        view["as_of"] = audit.utc(time.time())
        items = {item["id"]: item for item in _displayed(view)}
        if items:
            marks = ",".join("?" for _ in items)
            rows = db.execute(f"SELECT * FROM events WHERE id IN ({marks})", tuple(items))
            for row in rows:
                # Activity can refresh or its journal can be replaced while the
                # chooser is open. Match the original evidence before exporting.
                if expected is not None and row["id"] == ident:
                    evidence = (row["at"], row["level"], os.fsdecode(row["path"]), row["reason"], row["sha"])
                    if evidence != expected:
                        raise audit.AuditError("event_changed", "The finding changed. Select it again in Activity.")
                event = audit.record(row, details=True)
                item = items[event["id"]]
                item["local_details"] = dict(event["local_details"], sha256=event["sha256"], pid=event["pid"])
                if item["rule_id"].startswith("other."):
                    item["observation"] = "No rule description available"
        view["local_details_included"] = True
        return view


def _incident(value):
    if value is None:
        return False
    return True if isinstance(value, dict) and value else None


def coverage():
    """Capture only a small typed subset of monitor and guard health outside the transaction."""
    monitor = audit.heartbeat()
    installed = Path(__file__).resolve().parent == Path("/usr/lib/hearthav")
    system_default = "unavailable" if installed else "not_applicable"
    result = {"heartbeat": monitor["heartbeat"], "guard": system_default, "inventory": system_default,
              "scanner": monitor.get("scanner", "unavailable"), "definitions": "unknown"}
    if result["heartbeat"] != "unavailable":
        for key in ("updated_at", "recorded_major_alert", "recorded_major_count", "recorded_matches",
                    "pending", "watch_errors", "intrusion_trap_gap", "event_losses", "unknown_inspections",
                    "learning_paused", "settings_unverified", "folder_locations_changed"):
            result[key] = monitor.get(key)
        protected = monitor["protections"]
        result.update(process_monitoring=protected["watch_processes"], mapping_checks=protected["inspect_maps"],
                      browser_monitoring=protected["browser_watch"], learning=protected["learn"],
                      automatic_quarantine=protected["auto_quarantine"], brief_pause=protected["pause_process"])
        if protected["browser_watch"]:
            browser = monitor["browser"]
            passes = browser["completed"]
            result.update(browser_files=browser["files"], browser_gaps=browser["gaps"],
                          browser_pass_completed=passes > 0 if passes is not None else None)
        probes = monitor["mapping_probes"]
        result.update({k: probes[k] for k in ("tcp_checks", "tcp_partial", "fd_partial")})
        if monitor["definitions_stale"] is not None:
            result["definitions"] = "stale" if monitor["definitions_stale"] else "within_age_limit"
    if Path(__file__).resolve().parent == Path("/usr/lib/hearthav"):
        health, package, shield = audit.service_checks()
        result["shield"] = shield["state"] if shield else "unavailable"
        if shield and shield["state"] in ("active", "degraded"):
            result.update({"shield_" + key: shield[key] for key in audit.SHIELD_COUNTERS})
        if package:
            result["inventory"] = "passed" if package["ok"] else "failed"
        if health:
            result["guard"] = guard.readiness(health)
            if "last_incident" in health:
                result["prior_incident"] = _incident(health["last_incident"])
            platform = health.get("platform")
            if isinstance(platform, dict):
                for key in ("indicators", "gaps"):
                    values = platform.get(key)
                    result["platform_" + key] = len(values) if isinstance(values, list) else None
                result["incomplete_files"] = audit._counter(platform.get("incomplete_files"))
                if "last_critical" in platform:
                    result["prior_critical_change"] = _incident(platform["last_critical"])
    return result


def recorded_message(item):
    """Show the recorded message when it adds information beyond the description and PID."""
    local = item["local_details"]
    message = local["original_reason"]
    if local.get("pid") is not None:
        message = message.removesuffix(f" (PID {local['pid']})")
    return message if message != item["observation"] else ""


def _finding_lines(item, guidance, approvals):
    """Keep evidence on separate lines from trusted rule descriptions and advice."""
    level = "MAJOR ALERT" if item["rule_id"] == "deception.major" else item["level"].upper()
    lines = [
        f"{level}  |  {item['observation']}",
        f"Recorded   {item['at']}  |  Rule  {item['rule_id']}",
    ]
    local = item.get("local_details")
    if local:
        subject = local["subject"]
        label = "Path" if os.path.isabs(subject) else "Subject"
        lines.append(f"{label:<11}{subject or 'Unavailable'}")
        if local.get("pid") is not None:
            lines.append(f"PID        {local['pid']}")
        if message := recorded_message(item):
            lines.append(f"Message    {message}")
        if local.get("sha256"):
            lines.append(f"SHA-256    {local['sha256']}")
    else:
        lines.append(f"Location   {item['location_hint']}  |  Subject  {item['subject']}")
    if item["coverage_gap"]:
        lines.append("INCOMPLETE CHECK  |  Some evidence could not be inspected.")
    elif item["level"] == "review":
        lines.append("This observation needs review. It does not establish that malware ran.")
    if not approvals:
        lines.append("Approval history unavailable.")
    elif item["approval_id"] is not None:
        lines.append(f"Marked safe by the decision on event #{item['approval_id']}. Verify that decision.")
    else:
        lines.append("No “Mark safe” decision recorded.")
    lines.extend(["", "What to do next", textwrap.fill(guidance, width=92)])
    return lines


def _response_lines(view, ident):
    lines = ["", "Recorded responses and decisions"]
    actions = [a for a in view["actions"] if ident is None or a["id"] == ident]
    if not view["actions_available"]:
        lines.append("Response history unavailable.")
    elif not actions and view["actions_truncated"]:
        lines.append("No linked actions shown. The response history is incomplete.")
    elif not actions:
        lines.append("No linked actions found in the available history.")
    for action in actions:
        code = action["action"]
        lines.append(f"{action['at']}  #{action['id']}  {ACTIONS[code]}  "
                     f"({action['actor']}, sequence {action['sequence']})")
    for pause in view["unconfirmed_pauses"]:
        if ident is None or pause["id"] == ident:
            lines.append(f"Review #{pause['id']}. Pause request at sequence {pause['sequence']} has no later "
                         "resume or skip in this view. Check current status independently.")
    if view["actions_truncated"]:
        lines.append("Some response records were omitted or unreadable. Inspect local activity for more.")
    lines.append("Only actions linked by event ID appear here. Check Activity for the current status.")
    if any(action["action"].endswith("_requested") for action in actions):
        lines.append("A request alone cannot confirm that an action completed.")
    return lines


def render(view, status, ident=None):
    """Render the selected event from a loaded snapshot, or a grouped CLI overview."""
    if ident is None:
        ident = view.get("focus_id")
    title = f"Detection report  |  Event #{ident}" if ident is not None else "Review queue"
    lines = ["HearthAV  |  " + title, "Snapshot   " + view["as_of"] + "  |  UTC"]
    check = view["integrity"]
    if not check["valid"]:
        lines.append(f"WARNING  History verification failed ({check['issue']}). Treat findings and decisions as unverified.")
    if view.get("local_details_included"):
        lines.append("Private report. Treat names and messages as untrusted evidence. Review before sharing.")
    lines.append("")
    if ident is not None:
        for index, item in enumerate(_displayed(view)):
            if item["id"] == ident:
                guidance = view["groups"][index]["guidance"] if "groups" in view else advice(item)
                lines.extend(_finding_lines(item, guidance, view["approvals_available"]))
                break
        else:
            raise ValueError("The selected event is outside this snapshot")
    else:
        gaps = view["coverage_gaps"]
        lines.extend([
            f"Examined {view['examined']} of {view['retained']} retained findings. "
            f"{gaps} {'finding' if gaps == 1 else 'findings'} with incomplete coverage.",
            "  ".join(f"{k}={v}" for k, v in view["counts"].items()),
            f"Findings with recorded approvals  {view['approved_rows']}" if view["approvals_available"]
            else "Approval history unavailable.",
            f"Showing {len(view['groups'])} of {view['group_count']} groups, one finding per group.",
            "Groups share a file hash or, when absent, a subject. A single scan can produce several findings.",
        ])
        for group in view["groups"]:
            item = group["focus"]
            lines.extend(["", f"Event #{item['id']}  |  Findings {group['rows']}  |  "
                          f"Rules {group['rules']}  |  Incomplete {group['gaps']}"])
            if group["rows"] > 1:
                lines.append(f"Group activity from {group['first_seen']} to {group['last_seen']}.")
            lines.extend(_finding_lines(item, group["guidance"], view["approvals_available"]))

    lines.extend(_response_lines(view, ident))
    lines.extend(["", "History and coverage"])
    if check["valid"]:
        lines.append(f"Local chain consistent through sequence {check['sequence']}. "
                     f"Guard checkpoint {check['verified_sequence'] or 'unavailable'}. "
                     f"Activity retained after sequence {check['retained_after']}.")
    if view["history_gap"]:
        lines.append("Some event IDs are missing from the retained history.")
    if view["older_omitted"]:
        lines.append(f"Older findings omitted from analysis  {view['older_omitted']}.")
    lines.append("Repeat observations can merge and older events can expire.")
    lines.append("Protection status at snapshot time can differ from the status at detection.")
    if status.get("definitions") == "stale":
        lines.append("Virus definitions are out of date. Update them and repeat the scan.")
    if status.get("heartbeat") in ("stale", "unavailable", "stopped"):
        lines.append("Recent monitoring could not be confirmed. Check protection status in Overview.")
    fields = [f"{k.replace('_', ' ')}={'unknown' if v is None else v}" for k, v in status.items()]
    for index in range(0, len(fields), 3):
        lines.append("  ".join(fields[index:index + 3]))
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def _directory(name, parent=None, *, private=True):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if private and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise ValueError("Unsafe private directory")
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def _destination(folder):
    if folder is not None:
        # A selected folder such as Documents may be readable by others. Pin
        # every component without following links and protect the file itself.
        folder = Path(folder)
        if folder.anchor != "/" or ".." in folder.parts:
            raise ValueError("Choose an absolute folder path")
        node = pinned(folder)
        try:
            with _directory(".", node, private=False) as dest:
                yield folder, dest
        finally:
            os.close(node)
        return

    audit.private(audit.STATE, True)
    with _directory(audit.STATE) as state:
        try:
            os.mkdir("reports", 0o700, dir_fd=state)
        except FileExistsError:
            pass
        with _directory("reports", state) as dest:
            yield audit.STATE / "reports", dest


def _check_report(fd, path, size):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != size
            or not os.path.samestat(info, path.lstat())):
        raise OSError("Report destination changed or is not private")


def write_report(report, folder=None):
    """Create a single, owner-only report without using evidence in its filename."""
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Requires the desktop account")
    body = report.encode("utf-8")
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    name = f"HearthAV-report-{stamp}-{secrets.token_hex(6)}.txt"
    with _destination(folder) as (directory, dest):
        path = directory / name
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dest)
        try:
            _check_report(fd, path, 0)
            with os.fdopen(fd, "wb", closefd=False) as out:
                out.write(body)
                out.flush()
            os.fsync(fd)
            os.fsync(dest)
            _check_report(fd, path, len(body))
        except BaseException:
            # Do not remove a replacement if a concurrent rename interrupted the save.
            with contextlib.suppress(OSError):
                if os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=dest, follow_symlinks=False)):
                    os.unlink(name, dir_fd=dest)
            raise
        finally:
            os.close(fd)
    return {"api_version": audit.VERSION, "report": str(path), "report_sha256": hashlib.sha256(body).hexdigest()}


def export(ident=None):
    """Save the selected event, or a grouped overview when invoked without an ID."""
    # A focused CLI export needs no timeline. Reserve its entire action window for this event.
    view = local_view(ident, limit=1) if ident is not None else local_view()
    try:
        return write_report(render(view, coverage()))
    except (OSError, TypeError, ValueError, KeyError, OverflowError, RecursionError, audit.AuditError):
        raise audit.AuditError("export_failed", "Could not save the report. Check private state, storage and permissions.") from None
