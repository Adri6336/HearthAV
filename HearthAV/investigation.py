# SPDX-License-Identifier: GPL-2.0-only
"""Read-only case review plus a local-only, explicitly requested text export."""
from collections import Counter, defaultdict
import contextlib
import hashlib
import heapq
import json
import os
from pathlib import Path
import secrets
import stat
import textwrap
import time

import alert_rules
import audit
import guard
import ledger
from scanner import pinned

WINDOW = 6000
MAX_ACTIONS = 40
ACTIONS = {
    "mark_safe": "Marked safe",
    "undo_safe": "Safe decision reversed",
    "dismissed": "Removed from active alerts",
    "quarantined": "File moved to quarantine",
    "response_requested": "Automatic response requested",
    "response_rate_limited": "Automatic response rate limit reached",
    "response_skipped": "Automatic response skipped",
    "pause_requested": "Process pause requested",
    "pause_resumed": "Process resumed",
    "pause_unconfirmed": "Could not confirm process resume",
    "pause_skipped": "Process pause skipped",
    "response_quarantined": "Automatic quarantine completed",
    "response_expired": "Automatic response expired",
}
LINKS = ("focus", "same_sha256", "same_subject_and_pid_within_5s", "same_subject_only", "time_only")
RANK = {"match": 0, "review": 2, "change": 3, "error": 4, "limit": 5}


DESCRIPTIONS = alert_rules.DESCRIPTIONS.copy()
DESCRIPTIONS.update({
    "clamav.match": "ClamAV signature match",
    "clamav.review": "ClamAV heuristic review",
    "clamav.limit": "ClamAV inspection limit",
    "clamav.error": "ClamAV error",
    "activity.bulk": "Many documents changed in ten seconds",
    "coverage.worker": "Scan interrupted during worker restart",
    "coverage.startup": "Startup inspection incomplete",
    "coverage.engine": "ClamAV scan incomplete",
})


RULE_GUIDANCE = {
    "clamav.match": (
        "Signature match",
        "Keep the file closed. Check Activity to see whether it is in quarantine. If it is still "
        "in its original location, use Quarantine to isolate it. Compare the recorded SHA-256 "
        "with the publisher's checksum when available. A match alone cannot tell you whether the file ran.",
    ),
    "clamav.review": (
        "ClamAV review",
        "Check the signature name and confirm where you got the file. Some tools have legitimate uses "
        "but can also make unwanted changes. Keep the file closed until you verify its purpose.",
    ),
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
        "Keep it closed and verify its name and source before deciding whether to quarantine it.",
    ),
    "file.memory_execution": (
        "In-memory execution pattern",
        "This binary contains indicators used to execute code directly from memory without writing to disk. "
        "Verify the software publisher and source. Quarantine it if unexpected.",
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
        "Check that you recognize the cloud tool and expect it to use those credentials.",
    ),
    "script.download_shell": (
        "Download-to-shell script",
        "This file contains a pattern for sending downloaded content directly to a shell. "
        "Installers and README examples can do this, but so do droppers. Verify the source URL before trusting it.",
    ),
    "script.decode_execute": (
        "Encoded code execution",
        "The script contains patterns for decoding text and executing it dynamically. "
        "Review where the script came from and keep it closed unless you recognize the tool.",
    ),
    "script.remote_startup": (
        "Remote access & startup script",
        "This script combines remote access indicators with changes to startup or login settings. "
        "Keep it closed unless you intentionally installed a remote administration tool.",
    ),
    "script.reverse_shell": (
        "Interactive remote shell",
        "The script contains a reverse-shell pattern that could open a remote command session. "
        "Keep it closed and quarantine it unless it is an authorized security test you created.",
    ),
    "script.loader": (
        "Unusual script loader",
        "The script references loading code from temporary directories or remote locations. "
        "Check the publisher before running it.",
    ),
    "developer.python_startup": (
        "Python startup hook",
        "A Python startup file (.pth or sitecustomize) runs automatically every time Python starts and shows high-risk behavior. "
        "Inspect the file in a plain text editor and remove it if you did not install it.",
    ),
    "developer.install_hook": (
        "Package install hook",
        "The package installation hook references downloading or decoding data. "
        "Check the package name and publisher before installing or running it.",
    ),
    "developer.agent_command": (
        "AI agent command",
        "An AI coding-agent configuration specifies a temporary or encoded shell command. "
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
        "New compilers, games, or installers can trigger this. Verify the publisher and source before marking the file safe.",
    ),
    "adaptive.process": (
        "Unusual app behavior",
        "A running program behaved differently from your normal local baseline. "
        "Recent updates or new developer tools can cause this. Verify that you expected the program to run.",
    ),
    "startup.added": (
        "Startup entry added",
        "A new program was configured to start automatically at sign-in. "
        "Confirm that you installed or enabled this app and recognize its startup entry.",
    ),
    "startup.changed": (
        "Startup entry changed",
        "An existing sign-in startup entry was modified. "
        "App updates can legitimately edit launchers. Verify the change matches a recent update.",
    ),
    "startup.removed": (
        "Startup entry removed",
        "A startup entry was removed. Confirm this matches an uninstall or setting change you made.",
    ),
    "browser.extension_change": (
        "Browser extension updated",
        "Files inside a browser extension were added or changed. "
        "Check your browser for an automatic update and review the extension’s permissions.",
    ),
    "browser.native_messaging": (
        "Browser native bridge",
        "A browser native messaging registration was added or changed, allowing an extension to talk to a local app. "
        "Verify which app registered this bridge and check its permissions before trusting it.",
    ),
    "browser.permissions": (
        "Broad extension permissions",
        "This browser extension requests both broad website access and sensitive browser capabilities. "
        "Review the extension in your browser settings and remove it if you do not trust its publisher.",
    ),
    "coverage.size": (
        "Large file sampled",
        "This file exceeds 256 MiB, so HearthAV inspected bounded windows instead of reading the entire file. "
        "Verify the source before using the file.",
    ),
    "coverage.script_sampling": (
        "Large script sampled",
        "This script exceeds 4 MiB, so static checks inspected eight spaced windows including both ends. "
        "Check the source and arrange a full review before running it.",
    ),
    "coverage.binary_sampling": (
        "Large binary sampled",
        "This binary exceeds 8 MiB, so static checks inspected eight spaced windows including both ends. "
        "Check the source and compare the file with a trusted copy before using it.",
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


def count(value):
    if type(value) is not int or not 0 <= value <= audit.MAX_ID:
        raise ValueError("Invalid counter")
    return value


def entry(row, labels):
    """Build the redacted record used for ranking and public audit queries."""
    number, at, level = count(row["id"]), count(row["at"]), row["level"]
    if not number or level not in audit.LEVELS or not isinstance(row["path"], bytes):
        raise ValueError("Invalid finding")
    reason = row["reason"]
    if not isinstance(reason, str):
        raise ValueError("Invalid reason")
    kind, rule, _, pid = audit.classify(level, reason, rule_id=row["rule_id"])
    # ClamAV signature names can include arbitrary text. Collapse them by verdict.
    if rule.startswith("clamav."):
        rule = "clamav." + level
    subject = row["path"]
    raw = row["sha"]
    sha = raw.lower() if raw and audit.HASH.fullmatch(raw) else None
    paths, files = labels
    item = {
        "id": number, "at": audit.utc(at), "level": level, "kind": kind, "rule_id": rule,
        "location_hint": audit.location(subject),
        "observation": DESCRIPTIONS.get(rule, "Inspect this finding locally in Activity"),
        "subject": paths.setdefault(subject, "S" + str(1 + len(paths))),
        "content": files.setdefault(sha, "F" + str(1 + len(files))) if sha else None,
        "coverage_gap": level in ("error", "limit") or " / incomplete: " in reason,
        "approval_id": count(row["approved"]) if row["approved"] is not None else None,
    }
    return item, at, pid


def advice(item):
    guidance = audit.kernel_guidance(item["rule_id"])
    if guidance:
        return guidance
    if item["rule_id"] in RULE_GUIDANCE:
        guidance = RULE_GUIDANCE[item["rule_id"]][1]
        if item["coverage_gap"] and item["level"] in ("match", "review"):
            guidance = audit.PARTIAL_FILE_ADVICE + " " + guidance
        return guidance
    if item["kind"] == "bulk_activity" or item["rule_id"] in (
            "script.recursive_encryption", "embedded.recursive_encryption"):
        return ("Confirm whether a sync or bulk edit was expected. If documents keep changing "
                "unexpectedly, isolate the device from the network and protect offline backups.")
    if item["kind"] == "browser":
        return ("Compare installed extensions and permissions with expected updates. "
                "Verify the publisher and any access to local applications before trusting a change.")
    if item["rule_id"] == "coverage.folders":
        return ("Compare the monitored folders with your desktop settings. Restart the monitor after "
                "reviewing any change. Check the separate Downloads barrier if enabled.")
    if item["rule_id"] == "coverage.preferences":
        return ("The monitor reverted to alert-only defaults. Review local settings, the Downloads folder "
                "and the activity log before restoring automatic actions.")
    if item["rule_id"] == "coverage.shield":
        return ("Check Advanced for missed events or directory changes. An administrator can "
                "review the kernel policy journal and restart the barrier to refresh its folder list.")
    if item["kind"] == "kernel_policy":
        if item["rule_id"] == "shield.blocked":
            return ("The kernel denied an execution attempt in Downloads. Check the source locally. "
                    "The denial alone cannot show whether the file was malicious or ran elsewhere.")
        return ("Confirm recent administrator changes against trusted records. Investigate unexplained "
                "changes on independent recovery media.")
    if item["rule_id"] in ("process.remote_credentials", "process.credential_client", "process.credential_then_tcp"):
        return ("Check which application had access and whether the action was authorized. "
                "A connection or a command argument alone cannot establish that credentials left the device. " + audit.ACCOUNT_RECOVERY)
    if item["kind"] == "process":
        return ("Check expected activity at this time. The observed process may have exited. "
                "Matching an executable or a recycled process ID cannot establish identity.")
    if item["rule_id"] in ("developer.token_transfer", "script.credentials_transfer",
                            "script.credential_archive", "file.secret_stores", "embedded.credential_transfer"):
        return ("Verify the publisher and inspect recent account sessions from a trusted device. "
                "A text pattern alone cannot prove that credentials were transmitted. " + audit.ACCOUNT_RECOVERY)
    return audit.level_guidance(item)


def linked_actions(db, ids, *, per_event=False):
    """Link only explicit event IDs. The guard can delay activity retention."""
    if not ids:
        return [], False
    first, last = db.execute(
        "SELECT (SELECT min(seq) FROM activity), (SELECT max(seq) FROM activity)").fetchone()
    if last is None:
        return [], False
    floor = last - (ledger.MAX_BACKLOG + 100)
    more = first <= floor
    actions = []
    counts = Counter()
    marks = ",".join("?" for _ in ACTIONS)
    # Let SQLite discard unrelated detections. The sequence range also bounds
    # work on a journal that has already failed its independent chain check.
    rows = db.execute(
        f"SELECT seq,at,action,actor,data FROM activity WHERE seq>? AND action IN ({marks}) "
        "AND actor IN ('gui','cli','mcp','automatic') ORDER BY seq DESC",
        (floor, *ACTIONS))
    for seq, at, action, actor, raw in rows:
        try:
            if not isinstance(raw, str) or len(raw) > ledger.MAX_BODY:
                raise ValueError("Invalid activity")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Invalid activity")
            if action == "quarantined" and "event_id" not in data:
                # Vault entries can be independent of any detection.
                continue
            event_id = count(data.get("event_id"))
            if event_id not in ids:
                continue
            # Each selectable desktop row can become its own report. An
            # unrelated busy event must not push its responses out of view.
            if per_event and counts[event_id] >= MAX_ACTIONS:
                more = True
                continue
            if not per_event and len(actions) == MAX_ACTIONS:
                more = True
                break
            actions.append({"sequence": count(seq), "at": audit.utc(count(at)), "id": event_id,
                            "action": action, "actor": actor})
            counts[event_id] += 1
        except (ValueError, TypeError, OSError, OverflowError, RecursionError):
            # Missing context never makes the chain valid or suppresses a finding.
            more = True
    return list(reversed(actions)), more


def triage(records, valid, limit):
    groups = defaultdict(list)
    for item, _, _ in records:
        key = item["content"] or item["subject"]
        groups[key].append(item)

    def priority(item):
        # Never de-prioritize a detection on the basis of a failed integrity check.
        approved = valid and item["approval_id"] is not None
        urgent = item["kind"] in ("bulk_activity", "kernel_policy") or item["rule_id"] in (
            "deception.major", "deception.canary_mutation", "deception.active_trap",
            "deception.credential_read", "deception.cold_sweep", "deception.meta_recon",
            "immune.escalated_m5", "immune.persist_drift",
            "fusion.major", "fw.tamper", "agent.denied", "fw.feed",
            "sensor.credential_egress", "sensor.credential_local_dns", "sensor.document_burst",
            "process.remote_credentials", "process.credential_then_tcp", "script.recursive_encryption",
            "embedded.recursive_encryption", "coverage.shield", "coverage.preferences"
        )
        rank = RANK[item["level"]]
        if item["rule_id"] == "deception.major":
            rank = -1
        elif urgent:
            rank = min(1, rank)
        return approved, rank, -item["id"]

    # Rank the representatives first. A small page needs no advice strings,
    # time ranges or per-group sets for the thousands of omitted groups.
    leads = (group[0] if len(group) == 1 else min(group, key=priority) for group in groups.values())
    choices = []
    for lead in heapq.nsmallest(limit, leads, key=priority):
        key = lead["content"] or lead["subject"]
        group = groups[key]
        gaps = sum(r["coverage_gap"] for r in group)
        guidance = advice(lead)
        if gaps and not lead["coverage_gap"]:
            guidance += " Other findings in this group report incomplete coverage. Review the timeline."
        choices.append({
            "focus": lead,
            "basis": "same_sha256" if key.startswith("F") else "same_subject_only",
            "rows": len(group),
            "subjects": len({r["subject"] for r in group}),
            "rules": len({r["rule_id"] for r in group}),
            "gaps": gaps,
            "approved_rows": sum(r["approval_id"] is not None for r in group),
            "first_seen": min(r["at"] for r in group),
            "last_seen": max(r["at"] for r in group),
            "guidance": guidance,
        })
    return {"groups": choices, "group_count": len(groups), "truncated": len(groups) > limit}


def contextualize(records, ident, seconds, limit):
    target, when, pid = next(r for r in records if r[0]["id"] == ident)
    contacts = []
    for item, at, other_pid in records:
        age = abs(at - when)
        if item["id"] == ident:
            basis = 0
        elif item["content"] and item["content"] == target["content"]:
            basis = 1
        elif item["subject"] == target["subject"]:
            basis = 2 if pid and pid == other_pid and age <= 5 else 3
        elif age <= seconds:
            basis = 4
        else:
            continue
        contacts.append((basis, age, item))
    selected = heapq.nsmallest(limit, contacts, key=lambda c: (c[0], c[1], -c[2]["id"]))
    timeline = [dict(item, link=LINKS[basis]) for basis, _, item in selected]
    timeline.sort(key=lambda r: (r["at"], r["id"]))
    return {
        "focus_id": ident, "guidance": advice(target), "seconds": seconds,
        "timeline": timeline, "candidate_count": len(contacts), "truncated": len(contacts) > limit,
    }


def snapshot(db, args, *, per_event_actions=False):
    """All evidence and its integrity check use the same SQLite read transaction."""
    anchor = args.get("id")
    limit = args.get("limit", 25)
    check = ledger.verify(db)
    valid = check.get("valid") is True
    integrity = {"valid": valid}
    if valid:
        integrity.update({k: count(check[k]) for k in ("sequence", "retained_after", "verified_sequence")})
    else:
        # ledger.verify emits fixed issue codes, never the problematic raw data.
        integrity["issue"] = check["issue"]
    rule = "e.rule_id" if ledger.has_rule_ids(db) else "NULL"
    approvals = audit.has_approvals(db)
    actions = {"seq", "at", "action", "actor", "data"} <= audit.columns(db, "activity")
    approved = "a.event_id" if approvals else "NULL"
    sql = (f"SELECT e.id,e.at,e.level,e.path,e.reason,e.sha,{rule} AS rule_id,{approved} AS approved "
           "FROM events AS e ")
    if approvals:
        sql += "LEFT JOIN approvals AS a ON a.key=e.safety_key "
    labels = {}, {}
    records = [entry(row, labels) for row in db.execute(sql + "ORDER BY e.id DESC LIMIT ?", (WINDOW,))]
    if anchor and not any(r[0]["id"] == anchor for r in records):
        row = db.execute(sql + "WHERE e.id=?", (anchor,)).fetchone()
        if not row:
            raise audit.AuditError("not_found", "Event not found. It may have expired.")
        records.append(entry(row, labels))
    retained, first, last = db.execute("SELECT count(*),min(id),max(id) FROM events").fetchone()
    if retained:
        count(first)
        count(last)
    counts = Counter(r[0]["level"] for r in records)
    view = {
        "integrity": integrity,
        "retained": retained, "examined": len(records), "older_omitted": retained - len(records),
        "history_gap": bool(first and (first != 1 or last != retained)),
        "approvals_available": approvals, "actions_available": actions,
        "approved_rows": sum(r[0]["approval_id"] is not None for r in records) if approvals else None,
        "coverage_gaps": sum(r[0]["coverage_gap"] for r in records),
        "counts": {k: counts[k] for k in audit.LEVELS},
        "interpretation": (
            "Counts include any available approvals. S and F labels apply only within this reply. S means the "
            "same subject label, F the same recorded file digest. Proximity alone cannot show causation. "
            "Check the integrity and omissions before relying on a report."
        ),
    }
    if anchor:
        view.update(contextualize(records, anchor, args.get("seconds", 120), limit))
    else:
        view.update(triage(records, valid, limit))
        if not approvals:
            for group in view["groups"]:
                group["approved_rows"] = None
    view["results_truncated"] = view["truncated"]
    view["window_truncated"] = view["older_omitted"] > 0
    view["truncated"] = view["results_truncated"] or view["window_truncated"]
    ids = {row["id"] for row in _displayed(view)}
    view["actions"], view["actions_truncated"] = (
        linked_actions(db, ids, per_event=per_event_actions) if actions else ([], False))
    # A request may still be in progress. Point out an unmatched request without
    # inferring process state. A backup timer can resume without a ledger record.
    pending = {}
    for item in view["actions"]:
        if item["action"] == "pause_requested":
            pending[item["id"]] = item["sequence"]
        elif item["action"] in ("pause_resumed", "pause_skipped"):
            pending.pop(item["id"], None)
    view["unconfirmed_pauses"] = [{"id": key, "sequence": seq} for key, seq in pending.items()]
    return view


def _displayed(view):
    if "timeline" in view:
        return view["timeline"]
    return [group["focus"] for group in view["groups"]]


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
