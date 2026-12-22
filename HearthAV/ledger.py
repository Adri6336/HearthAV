# SPDX-License-Identifier: GPL-2.0-only
"""Transactional activity records. A hash chain makes accidental edits detectable.
It does not authenticate an account against another process running as that account.
"""
import hashlib
import guard
import json
import re
import sqlite3
import time

ZERO = "0"*64
RETENTION = 20000
MAX_BODY = 8192
# Allow a burst or an unavailable guard to delay pruning. Bound worst-case
# verification and storage even if an installation never sees its guard again.
MAX_BACKLOG = 80000
POLICY_CHANGES = {"mark_safe", "undo_safe", "quarantine_prepared", "quarantine_cancelled", "quarantined", "restored",
                  "preferences_saved", "preferences_migrated", "dismissed", "event_pruned"}


# Reuse the encoding configuration, never a digest or a verification result.
_CANONICAL = json.JSONEncoder(sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def digest(data):
    return hashlib.sha256(_CANONICAL.encode(data).encode()).hexdigest()


def preference_binding(db):
    """Read-only 4.0 journals do not yet have this table."""
    entry = db.execute("SELECT type FROM main.sqlite_schema WHERE name='preference_binding' COLLATE NOCASE").fetchone()
    if not entry:
        return None
    if entry[0] != "table":
        raise ValueError("Unexpected preference binding schema")
    rows = db.execute("SELECT digest,nonce FROM main.preference_binding WHERE id=1 LIMIT 2").fetchall()
    if not rows:
        return None
    if (len(rows) != 1 or not re.fullmatch("[0-9a-f]{64}", rows[0][0])
            or not re.fullmatch("[0-9a-f]{32}", rows[0][1])):
        raise ValueError("Invalid preference binding")
    return list(rows[0])


def has_rule_ids(db):
    # The audit CLI can open a pre-upgrade journal before the monitor starts.
    return any(row[1] == "rule_id" for row in db.execute("PRAGMA table_info(events)"))


def detection_digest(ident, at, level, name, reason, sha, key, rule_id):
    fields = [ident, at, level, name.hex(), reason, sha, key]
    if rule_id is not None:
        fields.append(rule_id)
    return digest(fields)


def _dismissed_rows(db):
    """Read-only 4.0 journals may not yet have dismissed_events."""
    entry = db.execute(
        "SELECT type FROM main.sqlite_schema WHERE name='dismissed_events' COLLATE NOCASE"
    ).fetchone()
    if not entry:
        return []
    if entry[0] != "table":
        raise ValueError("Unexpected dismissed_events schema")
    return [
        list(r)
        for r in db.execute(
            "SELECT event_id,at,action,actor FROM main.dismissed_events ORDER BY event_id"
        )
    ]


def policy(db):
    rule = "e.rule_id" if has_rule_ids(db) else "NULL"
    rows = db.execute(f"""SELECT a.key,a.event_id,a.marked,a.actor,e.safety_key,e.at,e.level,hex(e.path),e.reason,e.sha,{rule}
        FROM approvals a LEFT JOIN events e ON e.id=a.event_id ORDER BY a.key""")
    proofs = db.execute("SELECT item,binding FROM vault_proofs ORDER BY item")
    # Preserve the exact digest of approvals recorded before rule IDs existed.
    state = [[list(r[:-1] if r[-1] is None else r) for r in rows], [list(r) for r in proofs]]
    # The nonce keeps the small settings space out of reach of activity exports.
    binding = preference_binding(db)
    if binding:
        state.append(binding)
    dismissed = _dismissed_rows(db)
    if dismissed:
        state.append({"dismissed": dismissed})
    return digest(state)


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS activity(
        seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL,
        data TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS activity_meta(
        id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER, head TEXT, baseline INTEGER,
        anchor TEXT, policy TEXT)""")
    db.execute("CREATE TABLE IF NOT EXISTS vault_proofs(item TEXT PRIMARY KEY,binding TEXT NOT NULL)")
    db.execute("""CREATE TABLE IF NOT EXISTS preference_binding(
        id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL, nonce TEXT NOT NULL)""")
    if not db.execute("SELECT 1 FROM activity_meta").fetchone():
        if db.execute("SELECT 1 FROM activity LIMIT 1").fetchone() or preference_binding(db):
            raise ValueError("Audit head missing")
        db.execute("INSERT INTO activity_meta VALUES(1,0,?,0,?,?)", (ZERO,ZERO,policy(db)))
        add(db, "history_baseline", "system", rows=db.execute("SELECT count(*) FROM events").fetchone()[0],
            approvals=db.execute("SELECT count(*) FROM approvals").fetchone()[0])


def valid_policy(db):
    row = db.execute("SELECT policy FROM activity_meta WHERE id=1").fetchone()
    return bool(row and row[0] == policy(db))


def checkpoint_issue(db, pin):
    if pin is None:
        return None
    seq = pin["sequence"]
    first, anchor = db.execute("SELECT baseline,anchor FROM activity_meta WHERE id=1").fetchone()
    if seq < first:
        return "checkpoint_gap"
    pinned = (anchor,) if seq == first else db.execute(
        "SELECT hash FROM activity WHERE seq=?", (seq,)).fetchone()
    return None if pinned and pinned[0] == pin["head"] else "checkpoint_mismatch"


def can_suppress(db):
    """Recheck the independent pin even between full periodic chain verifications."""
    try:
        return checkpoint_issue(db, guard.local_anchor()) is None and valid_policy(db)
    except (TypeError, ValueError, KeyError, sqlite3.Error):
        return False


def add(db, action, actor, **fields):
    if not db.in_transaction:
        raise RuntimeError("Audit write outside transaction")
    now = int(time.time())
    seq, head, baseline, _, signature = db.execute(
        "SELECT sequence,head,baseline,anchor,policy FROM activity_meta WHERE id=1").fetchone()
    if action in ("preferences_saved", "preferences_migrated"):
        db.execute("""INSERT OR REPLACE INTO preference_binding VALUES(1,?,lower(hex(randomblob(16))))""",
                   (fields["preferences"],))
    if action in POLICY_CHANGES:
        signature = policy(db)
    seq += 1
    fields["policy"] = signature
    body = json.dumps(fields, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    if len(body) > MAX_BODY:
        raise ValueError("Activity record too large")
    token = digest([seq, now, action, actor, body, head])
    db.execute("INSERT INTO activity VALUES(?,?,?,?,?,?,?)", (seq,now,action,actor,body,head,token))
    db.execute("UPDATE activity_meta SET sequence=?,head=?,policy=? WHERE id=1", (seq, token, signature))
    if seq > RETENTION and seq % 100 == 0:
        cut = seq-RETENTION
        try:
            pin = guard.local_anchor()
        except ValueError:
            # A restarting guard may still have a durable pin at the baseline.
            cut = baseline
        else:
            if pin is not None:
                cut = min(cut, pin["sequence"])
        cut = max(cut, seq-MAX_BACKLOG)
        if cut <= baseline:
            return
        anchor = db.execute("SELECT hash FROM activity WHERE seq=?", (cut,)).fetchone()
        if anchor:
            db.execute("UPDATE activity_meta SET baseline=?,anchor=? WHERE id=1", (cut,anchor[0]))
            db.execute("DELETE FROM activity WHERE seq<=?", (cut,))


def begin_verified(db):
    """Enter a writer transaction with a verified snapshot, normally hashing as a reader.

    The caller serializes this connection and owns the final commit/rollback.
    Never cache verification across operations. data_version on this same
    connection changes when another writer commits between the two snapshots.
    """
    db.execute("BEGIN")
    version = db.execute("PRAGMA data_version").fetchone()[0]
    check = verify(db)
    db.commit()
    db.execute("BEGIN IMMEDIATE")
    if version != db.execute("PRAGMA data_version").fetchone()[0]:
        return verify(db)
    return check


def verify(db):
    try:
        last, head, first, link, signature = db.execute(
            "SELECT sequence,head,baseline,anchor,policy FROM activity_meta WHERE id=1").fetchone()
        if first == 0 and link != ZERO:
            return {"valid": False, "issue": "invalid_anchor"}
        if first < 0 or not 0 < last - first < MAX_BACKLOG + 100:
            return {"valid": False, "issue": "head_mismatch"}
        expected = first
        last_policy = None
        evidence = {}
        det_seq = {}
        res_seq = {}
        for seq, at, action, actor, body, previous, token in db.execute(
                "SELECT * FROM activity ORDER BY seq LIMIT ?", (MAX_BACKLOG + 100,)):
            expected += 1
            if (seq != expected or link != previous or len(body) > MAX_BODY or
                    token != digest([seq,at,action,actor,body,previous])):
                return {"valid": False, "issue": "chain_break", "at_sequence": expected}
            link = token
            fields = json.loads(body)
            if last_policy is not None and fields["policy"] != last_policy and action not in POLICY_CHANGES:
                return {"valid": False, "issue": "policy_mismatch", "at_sequence": seq}
            last_policy = fields["policy"]
            if action == "detection":
                evidence[fields["event_id"]] = fields["evidence"]
                det_seq[fields["event_id"]] = seq
            elif action == "event_pruned":
                evidence.pop(fields["event_id"], None)
                det_seq.pop(fields["event_id"], None)
            elif action in ("dismissed", "quarantined", "response_quarantined"):
                eid = fields.get("event_id")
                if type(eid) is int and eid > 0:
                    res_seq[eid] = seq
        rule = "rule_id" if has_rule_ids(db) else "NULL"
        event_at = {}
        for row in db.execute(f"SELECT id,at,level,path,reason,sha,safety_key,{rule} FROM events"):
            ident = row[0]
            event_at[ident] = row[1]
            if ident in evidence and detection_digest(*row) != evidence.pop(ident):
                return {"valid": False, "issue": "evidence_mismatch", "event_id": ident}
        if evidence:
            return {"valid": False, "issue": "evidence_missing", "event_id": min(evidence)}
        if last != expected or head != link or last_policy != signature:
            return {"valid": False, "issue": "head_mismatch"}
        if not valid_policy(db):
            return {"valid": False, "issue": "approval_mismatch"}
        now_limit = int(time.time()) + 300
        for d_eid, d_at, _d_action, _d_actor in _dismissed_rows(db):
            if d_eid not in event_at:
                return {"valid": False, "issue": "dismissed_orphan", "event_id": d_eid}
            if type(d_at) is not int or d_at < event_at[d_eid] or d_at > now_limit:
                return {"valid": False, "issue": "dismissed_future", "event_id": d_eid}
            if d_eid in det_seq and res_seq.get(d_eid, -1) <= det_seq[d_eid]:
                return {"valid": False, "issue": "dismissed_order", "event_id": d_eid}
        try:
            pin = guard.local_anchor()
        except ValueError:
            return {"valid": False, "issue": "checkpoint_unavailable"}
        issue = checkpoint_issue(db, pin)
        if issue:
            return {"valid": False, "issue": issue}
        return {"valid": True, "sequence": last, "head": head, "retained_after": first,
                "verified_sequence": pin["sequence"] if pin else 0, "verified_head": pin["head"] if pin else ZERO}
    except (AttributeError, TypeError, ValueError, KeyError, sqlite3.Error, RecursionError):
        return {"valid": False, "issue": "unreadable"}


def page(db, after, size):
    out = []
    for seq, at, action, actor, body, previous, token in db.execute(
            "SELECT * FROM activity WHERE seq>? ORDER BY seq LIMIT ?", (after, size+1)):
        data = json.loads(body)
        # Do not relay arbitrary strings from the local database.
        clean = {k:v for k,v in data.items() if k != "preferences" and re.fullmatch("[a-z_]{1,32}", k) and (
            type(v) is int or (isinstance(v,str) and re.fullmatch("[a-f0-9]{64}",v)))}
        if not (re.fullmatch("[a-z_]{1,40}", action) and re.fullmatch("[a-z_]{1,16}", actor)
                and re.fullmatch("[a-f0-9]{64}", token)):
            raise ValueError("Invalid audit row")
        out.append(dict(sequence=seq, at=at, action=action, actor=actor, data=clean, hash=token))
    status = verify(db)
    if status.get("valid") and after > status["sequence"]:
        raise ValueError("Activity cursor ahead of log")
    return dict(activity=out[:size], has_more=len(out)>size, integrity=status,
                history_gap=after < status.get("retained_after",0),
                next_after_id=out[min(size,len(out))-1]["sequence"] if out else after)
