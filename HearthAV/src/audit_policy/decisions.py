# SPDX-License-Identifier: GPL-2.0-only
"""One local, reversible decision per exact finding. No caller-supplied exclusion patterns."""
import hashlib
import hmac
import core_alerts
import inspection
import ledger
import json
import re
import time

LEGACY = {
    "Downloads content directly into a shell": "Contains a download-to-shell pattern, possibly in an example",
    "Combines remote access with startup or login changes":
        "References remote access and changes to startup or login settings",
}
SCOPES = {
    "file": "Silence only this path, SHA-256 and detection rule. Any change to them alerts again.",
    "process": "Silence this rule for the same executable version and observed arguments, even with a new PID.",
    "startup": "Silence only this exact startup entry transition at this path.",
    "browser": "Silence this browser extension alert only for the same extension ID and exact permissions digest.",
    "event": "Hide this historical event only. There is no reliable fingerprint for future occurrences.",
}
DIGEST = re.compile(r"[0-9a-fA-F]{64}")
PID = re.compile(r" \(PID [0-9]{1,10}\)$")
EXT_ID = re.compile(r"[A-Za-z0-9._@+-]{1,128}")
RULE_ID = re.compile(r"[a-z0-9_.-]{1,80}")
# Opt in individual advisory IDs. New, unclassified and pre-ID findings require
# local review, as do all protection denials, integrity alerts and fw.tamper.
MCP_ADVISORIES = frozenset({
    "activity.bulk", "activity.bulk_changes", "activity.destructive_rush", "activity.extension_rush",
    "activity.slow_changes", "adaptive.file", "adaptive.process", "agent.denied", "agent.dns_denied",
    "agent.isolated", "app.paused", "archive.private_stores", "browser.extension_change",
    "browser.native_messaging", "browser.permissions", "clamav.pua", "clamav.review",
    "developer.agent_command", "developer.agent_hijack", "developer.install_hook",
    "developer.python_startup", "developer.token_transfer", "embedded.credential_transfer",
    "embedded.recursive_encryption", "file.cloud_imds", "file.direction_override",
    "file.disguised_executable", "file.double_extension", "file.executable_segments", "file.launcher",
    "file.memory_execution", "file.packed_binary", "file.secret_stores", "fusion.eql", "fusion.major",
    "fusion.sigma", "fusion.slow_drift", "fusion.yara", "fw.feed", "fw.feed_expired", "fw.network_refresh",
    "fw.network_review", "fw.network_rollback", "fw.rollback", "fw.shadow_complete", "fw.uncategorized",
    "journal.auth_failed", "journal.kernel_critical", "journal.privileged_session", "journal.ssh_session",
    "journal.ssh_unattributed", "journal.timer_started", "process.anonymous", "process.credential_client",
    "process.credential_then_tcp", "process.deleted_mapping", "process.download_script",
    "process.downloads", "process.mapping_origin", "process.mapping_then_tcp", "process.piped_interpreter",
    "process.piped_transfer", "process.remote_credentials", "process.remote_launch",
    "process.remote_origin", "process.remote_stdio", "process.removed", "process.suspicious_module",
    "process.temp", "process.temp_script", "process.temporary_mapping", "script.credential_archive",
    "script.credentials_transfer", "script.decode_execute", "script.download_shell", "script.embedded",
    "script.loader", "script.obscured", "script.recursive_encryption", "script.recursive_rewrite",
    "script.remote_code", "script.remote_startup", "script.reverse_shell", "sensor.credential_egress",
    "sensor.credential_local_dns", "sensor.document_burst", "sensor.kernel_activity",
    "sensor.memory_execution", "sensor.persistence_write", "sensor.process_interference", "startup.added",
    "startup.changed", "startup.removed", "coverage.learning_expired", "coverage.sensor_history",
    "coverage.unified_history", "coverage.zone_ready",
})


def mcp_restricted(level, rule_id):
    return level not in ("review", "change") or rule_id not in MCP_ADVISORIES


def fingerprint(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def _parse_context(context):
    if isinstance(context, dict):
        return context
    if isinstance(context, str) and context.startswith("{") and len(context) <= 1024:
        try:
            obj = json.loads(context)
            if isinstance(obj, dict):
                return obj
        except (ValueError, RecursionError):
            pass
    return None


def _browser_permissions_identity(context):
    """Extract strictly validated (extension_id, permissions_digest) if present."""
    obj = _parse_context(context)
    if obj is not None:
        ext_id = obj.get("extension_id")
        perm = obj.get("permissions_digest")
        if (isinstance(ext_id, str) and EXT_ID.fullmatch(ext_id)
                and isinstance(perm, str) and DIGEST.fullmatch(perm)):
            return ext_id, perm.lower()
        return None
    if isinstance(context, str) and ":" in context and len(context) <= 200:
        ext_id, _, perm = context.rpartition(":")
        if EXT_ID.fullmatch(ext_id) and DIGEST.fullmatch(perm):
            return ext_id, perm.lower()
    return None


def _process_exe_identity(context, rule_id):
    """Extract strictly validated (exe_sha256, rule_id, args_digest) if present."""
    obj = _parse_context(context)
    if obj is not None:
        exe_sha = obj.get("exe_sha256")
        ctx_rule = obj.get("rule_id")
        args_digest = obj.get("args_digest", "")
        if (isinstance(exe_sha, str) and DIGEST.fullmatch(exe_sha)
                and isinstance(ctx_rule, str) and RULE_ID.fullmatch(ctx_rule)
                and (rule_id is None or ctx_rule == rule_id)):
            if args_digest and not (isinstance(args_digest, str) and DIGEST.fullmatch(args_digest)):
                return None
            return exe_sha.lower(), ctx_rule, args_digest.lower() if args_digest else ""
        return None
    if isinstance(context, str) and context.startswith("exe:") and len(context) <= 200:
        parts = context.split(":", 2)
        if len(parts) == 3 and DIGEST.fullmatch(parts[1]) and RULE_ID.fullmatch(parts[2]):
            if rule_id is None or parts[2] == rule_id:
                return parts[1].lower(), parts[2], ""
    return None


def key(level, name, reason, sha, context="", *, rule_id=None):
    """Repeatable identities only. Unfingerprinted observations get a single-event key on insertion."""
    if level not in ("match", "review", "change") or " / incomplete: " in reason:
        return None
    ctx_str = context if isinstance(context, str) else ""
    is_browser_perm = (
        level == "review"
        and (rule_id == "browser.permissions"
             or (rule_id is None
                 and reason == "Browser extension combines broad site access with sensitive capabilities"))
    )
    browser_id = _browser_permissions_identity(context) if is_browser_perm else None
    proc_exe_id = _process_exe_identity(context, rule_id) if level == "review" and browser_id is None else None
    effective_rule = rule_id
    if level == "change" and DIGEST.fullmatch(ctx_str):
        scope, evidence = "startup", ctx_str
    elif level == "review" and PID.search(reason) and DIGEST.fullmatch(ctx_str):
        reason = PID.sub("", reason)
        scope, evidence = "process", ctx_str
    elif browser_id is not None:
        ext_id, perm_digest = browser_id
        fields = [level, "browser.permissions", ext_id, perm_digest]
        if rule_id is not None:
            fields.append(rule_id)
        return "browser:" + fingerprint(*fields)
    elif proc_exe_id is not None:
        exe_sha, ctx_rule, args_digest = proc_exe_id
        reason = PID.sub("", reason)
        scope = "process"
        ev_parts = ["exe_rule", exe_sha, ctx_rule]
        if args_digest:
            ev_parts.append(args_digest)
        evidence = fingerprint(*ev_parts)
        effective_rule = ctx_rule
    elif level in ("match", "review") and DIGEST.fullmatch(sha or ""):
        scope, evidence = "file", sha.lower()
    else:
        return None
    # Keep existing scanner fingerprints. Distinguish source IDs even when
    # two producers supply identical text, paths and evidence.
    label = LEGACY.get(reason, reason)
    # Preserve scoped decisions across wording-only file review changes.
    if scope == "file" and level == "review":
        if effective_rule in (None, "fusion.yara") and reason == core_alerts.UNIFIED["fusion.yara"]:
            label = core_alerts.EARLIER_FAST_REVIEW
        elif reason in inspection.EARLIER_PROBE_LABELS and effective_rule in (None, inspection.SIGNALS[reason]):
            label = inspection.EARLIER_PROBE_LABELS[reason]
    fields = [level, name.hex(), label, evidence]
    if effective_rule is not None:
        fields.append(effective_rule)
    return scope + ":" + fingerprint(*fields)


def event_key(event_id, level, reason):
    if level in ("match", "review", "change") and " / incomplete: " not in reason:
        return "event:" + str(event_id)
    return None


def initialize(db):
    # Caller holds a write transaction so that concurrent GUI and monitor starts serialize.
    columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
    if "safety_key" not in columns:
        db.execute("ALTER TABLE events ADD COLUMN safety_key TEXT")
    if "rule_id" not in columns:
        # Never infer authority for a historical event from its display text.
        db.execute("ALTER TABLE events ADD COLUMN rule_id TEXT")
    db.execute("""CREATE TABLE IF NOT EXISTS approvals(
        key TEXT PRIMARY KEY, event_id INTEGER UNIQUE NOT NULL REFERENCES events(id),
        marked INTEGER NOT NULL, actor TEXT NOT NULL, repeats INTEGER NOT NULL DEFAULT 0,
        last_seen INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS decision_history(
        seq INTEGER PRIMARY KEY, key TEXT NOT NULL, event_id INTEGER NOT NULL, at INTEGER NOT NULL,
        action TEXT NOT NULL, actor TEXT NOT NULL, repeats INTEGER NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS decision_keys ON decision_history(key,seq)")
    old = db.execute("""SELECT id,level,path,reason,sha FROM events WHERE safety_key IS NULL
        AND level IN ('match','review','change') AND instr(reason,' / incomplete: ')=0""").fetchall()
    for ident, level, name, reason, sha in old:
        value = key(level, name, reason, sha) or event_key(ident, level, reason)
        db.execute("UPDATE events SET safety_key=? WHERE id=?", (value, ident))


def _build_state(ident, value, level, rule_id, decision, revision, event_row=None):
    if not value:
        return {"scope": None, "marked_safe": False, "mcp_mark_eligible": False}
    scope = value.partition(":")[0]
    binding = value
    if scope == "event":
        binding = fingerprint(value, event_row[0], event_row[1], event_row[2].hex(), event_row[3])
    token = (fingerprint("v1", ident, binding, revision) if rule_id is None else
             fingerprint("v2", ident, binding, rule_id, revision))
    result = {"scope": scope, "marked_safe": bool(decision),
              "mcp_mark_eligible": not mcp_restricted(level, rule_id),
              "review_token": token,
              "effect": SCOPES[scope]}
    if decision:
        result.update(marked_from_id=decision[0], marked_at=decision[1], actor=decision[2],
                      suppressed_observations=decision[3], last_suppressed_at=decision[4])
    return result


def state(db, ident, value, level, rule_id):
    if not value:
        return {"scope": None, "marked_safe": False, "mcp_mark_eligible": False}
    decision = db.execute("SELECT event_id,marked,actor,repeats,last_seen FROM approvals WHERE key=?",
                          (value,)).fetchone()
    revision = db.execute("SELECT coalesce(max(seq),0) FROM decision_history WHERE key=?", (value,)).fetchone()[0]
    event_row = None
    if value.partition(":")[0] == "event":
        event_row = db.execute("SELECT at,level,path,reason FROM events WHERE id=?", (ident,)).fetchone()
    return _build_state(ident, value, level, rule_id, decision, revision, event_row)


def states_batch(db, items):
    """Resolve decision states for many event rows in two bulk SQL queries.

    Each item is (ident, value, level, rule_id, at, path_bytes, reason).
    """
    keys = list({item[1] for item in items if item[1]})
    approvals_by_key = {}
    revisions_by_key = {}
    for start in range(0, len(keys), 400):
        chunk = keys[start:start + 400]
        marks = ",".join("?" for _ in chunk)
        for row in db.execute(
            f"SELECT key,event_id,marked,actor,repeats,last_seen FROM approvals WHERE key IN ({marks})",
            chunk,
        ):
            approvals_by_key[row[0]] = row[1:]
        for row in db.execute(
            f"SELECT key,coalesce(max(seq),0) FROM decision_history WHERE key IN ({marks}) GROUP BY key",
            chunk,
        ):
            revisions_by_key[row[0]] = row[1]
    return [
        _build_state(
            ident, value, level, rule_id,
            approvals_by_key.get(value) if value else None,
            revisions_by_key.get(value, 0) if value else 0,
            (at, level, path_bytes, reason),
        )
        for ident, value, level, rule_id, at, path_bytes, reason in items
    ]


def change(db, ident, token, mark, actor, *, history_current=None, authority=None):
    if actor not in ("gui", "cli", "mcp") or type(ident) is not int or type(mark) is not bool:
        raise ValueError("Invalid decision.")
    with db:
        if not ledger.begin_verified(db)["valid"] or (history_current and not history_current()):
            raise ValueError("Audit integrity check failed. Review activity before changing approvals.")
        rule = "rule_id" if ledger.has_rule_ids(db) else "NULL"
        row = db.execute(f"SELECT safety_key,level,{rule} FROM events WHERE id=?", (ident,)).fetchone()
        if row is None:
            raise ValueError("Event no longer available.")
        value, level, rule_id = row
        if not value:
            raise ValueError("Coverage errors and incomplete scans cannot be marked safe.")
        current = state(db, ident, value, level, rule_id)
        if (not isinstance(token, str) or not DIGEST.fullmatch(token)
                or not hmac.compare_digest(current["review_token"], token)):
            raise ValueError("Stale or incorrect review token. Read the event again.")
        if actor == "mcp" and mark and not current["mcp_mark_eligible"]:
            raise ValueError(
                "MCP cannot mark this finding safe. Review it in the local desktop or CLI."
            )
        if current["marked_safe"] != mark:
            now = int(time.time())
            if mark:
                db.execute("INSERT INTO approvals(key,event_id,marked,actor) VALUES(?,?,?,?)",
                           (value, ident, now, actor))
            else:
                db.execute("DELETE FROM approvals WHERE key=?", (value,))
            db.execute("""INSERT INTO decision_history(key,event_id,at,action,actor,repeats)
                          VALUES(?,?,?,?,?,?)""",
                       (value, ident, now, "mark_safe" if mark else "undo_safe", actor,
                        current.get("suppressed_observations", 0)))
            extra = {"authority": str(authority)[:32]} if isinstance(authority, str) and authority else {}
            ledger.add(db, "mark_safe" if mark else "undo_safe", actor, event_id=ident,
                       finding=ledger.digest(value), **extra)
        result = state(db, ident, value, level, rule_id)
        if history_current and not history_current():
            raise ValueError("Activity integrity changed. Reopen the history before changing approvals.")
        return result


def trail(db, value):
    if not value:
        return []
    rows = db.execute("""SELECT event_id,at,action,actor,repeats FROM decision_history
                         WHERE key=? ORDER BY seq DESC LIMIT 20""", (value,))
    return [dict(event_id=r[0], at=r[1], action=r[2], actor=r[3], suppressed_observations=r[4])
            for r in rows]
