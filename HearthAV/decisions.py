# SPDX-License-Identifier: GPL-2.0-only
"""One local, reversible decision per exact finding. No caller-supplied exclusion patterns."""
import hashlib
import hmac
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
    "event": "Hide this historical event only. There is no reliable fingerprint for future occurrences.",
}
DIGEST = re.compile(r"[0-9a-fA-F]{64}")
PID = re.compile(r" \(PID [0-9]{1,10}\)$")
MCP_RESTRICTED_TERMS = (
    "integrity",
    "self_defense",
    "self-defense",
    "change hearthav protection",
    "firewall rules changed outside hearthav",
    "kernel policy",
    "kernel monitoring",
    "protected system configuration",
    "tamper",
)


def mcp_restricted(level, reason):
    """Confirmed signature matches and integrity/self-defense alerts cannot be unilaterally suppressed by MCP."""
    if level == "match":
        return True
    low = (reason or "").lower()
    return any(term in low for term in MCP_RESTRICTED_TERMS)


def human_approval_token(review_token, secret):
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("Invalid approval secret.")
    return hmac.new(
        bytes(secret),
        b"hearthav-human-approve-v1:" + review_token.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def fingerprint(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def key(level, name, reason, sha, context=""):
    """Repeatable identities only. Unfingerprinted observations get a single-event key on insertion."""
    if level not in ("match", "review", "change") or " / incomplete: " in reason:
        return None
    if level == "change" and DIGEST.fullmatch(context):
        scope, evidence = "startup", context
    elif level == "review" and PID.search(reason) and DIGEST.fullmatch(context):
        reason = PID.sub("", reason)
        scope, evidence = "process", context
    elif level in ("match", "review") and DIGEST.fullmatch(sha or ""):
        scope, evidence = "file", sha.lower()
    else:
        return None
    return scope + ":" + fingerprint(level, name.hex(), LEGACY.get(reason, reason), evidence)


def event_key(event_id, level, reason):
    if level in ("match", "review", "change") and " / incomplete: " not in reason:
        return "event:" + str(event_id)
    return None


def initialize(db):
    # Caller holds a write transaction so that concurrent GUI and monitor starts serialize.
    columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
    if "safety_key" not in columns:
        db.execute("ALTER TABLE events ADD COLUMN safety_key TEXT")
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


def state(db, ident, value):
    if not value:
        return {"scope": None, "marked_safe": False}
    decision = db.execute("SELECT event_id,marked,actor,repeats,last_seen FROM approvals WHERE key=?",
                          (value,)).fetchone()
    revision = db.execute("SELECT coalesce(max(seq),0) FROM decision_history WHERE key=?", (value,)).fetchone()[0]
    scope = value.partition(":")[0]
    binding = value
    if scope == "event":
        row = db.execute("SELECT at,level,path,reason FROM events WHERE id=?", (ident,)).fetchone()
        binding = fingerprint(value, row[0], row[1], row[2].hex(), row[3])
    result = {"scope": scope, "marked_safe": bool(decision),
              "review_token": fingerprint("v1", ident, binding, revision),
              "effect": SCOPES[scope]}
    if decision:
        result.update(marked_from_id=decision[0], marked_at=decision[1], actor=decision[2],
                      suppressed_observations=decision[3], last_suppressed_at=decision[4])
    return result


def change(db, ident, token, mark, actor, *, approval_token=None, approval_secret=None):
    if actor not in ("gui", "cli", "mcp") or type(ident) is not int or type(mark) is not bool:
        raise ValueError("Invalid decision.")
    with db:
        if not ledger.begin_verified(db)["valid"]:
            raise ValueError("Audit integrity check failed. Review activity before changing approvals.")
        row = db.execute("SELECT safety_key,level,reason FROM events WHERE id=?", (ident,)).fetchone()
        if row is None:
            raise ValueError("Event no longer available.")
        value, level, reason = row[0], row[1], row[2]
        if not value:
            raise ValueError("Coverage errors and incomplete scans cannot be marked safe.")
        current = state(db, ident, value)
        if (not isinstance(token, str) or not DIGEST.fullmatch(token)
                or not hmac.compare_digest(current["review_token"], token)):
            raise ValueError("Stale or incorrect review token. Read the event again.")
        if actor == "mcp" and mark and mcp_restricted(level, reason):
            approved = False
            if (isinstance(approval_secret, (bytes, bytearray)) and len(approval_secret) >= 16
                    and isinstance(approval_token, str) and DIGEST.fullmatch(approval_token)):
                expected = human_approval_token(current["review_token"], approval_secret)
                approved = hmac.compare_digest(expected, approval_token.lower())
            if not approved:
                raise ValueError(
                    "MCP cannot mark confirmed signature, integrity, or self-defense alerts safe "
                    "without out-of-band human confirmation."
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
            ledger.add(db, "mark_safe" if mark else "undo_safe", actor, event_id=ident,
                       finding=ledger.digest(value))
        return state(db, ident, value)


def trail(db, value):
    if not value:
        return []
    rows = db.execute("""SELECT event_id,at,action,actor,repeats FROM decision_history
                         WHERE key=? ORDER BY seq DESC LIMIT 20""", (value,))
    return [dict(event_id=r[0], at=r[1], action=r[2], actor=r[3], suppressed_observations=r[4])
            for r in rows]
