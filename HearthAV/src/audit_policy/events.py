# SPDX-License-Identifier: GPL-2.0-only
"""Local user-only event history. Keep content and command lines out of the log."""
from contextlib import suppress
import hmac
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from scanner import STATE, safe
import scanner as _scanner
import authority_gate as _authority_gate
import decisions
import ledger
import guard
import preferences_store
import scan_preflight
import state_fs
import stat

preferences_store.bind_scanner(_scanner)


def safe_state_path(path, home=None):
    """Allow a symlinked parent above HOME (e.g. /home -> /var/home) while rejecting
    symlinks at STATE itself or anywhere inside HOME down to STATE."""
    path = Path(path)
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
        return False
    if home is None:
        import scanner
        home = scanner.HOME
    home = Path(home)
    if path.is_relative_to(home):
        hst = home.lstat()
        if not stat.S_ISDIR(hst.st_mode) or hst.st_uid != os.getuid():
            return False
        rel = path.relative_to(home)
        current = home
        for part in rel.parts:
            current = current / part
            lst = current.lstat()
            if stat.S_ISLNK(lst.st_mode) or lst.st_uid != os.getuid():
                return False
        return path.resolve() == home.resolve() / rel
    if path.resolve() != path:
        for ancestor in path.parents:
            lst = ancestor.lstat()
            if stat.S_ISLNK(lst.st_mode) and lst.st_uid != 0:
                return False
    return True


def _private_file(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and st.st_nlink == 1 and not st.st_mode & 0o077)


def history_checker(state):
    """Capture the private directory and history identities before opening SQLite."""
    folder = state.lstat()
    path = state / "history.sqlite"
    history = path.lstat()

    def current():
        try:
            parent = state.lstat()
            if (not os.path.samestat(parent, folder) or not stat.S_ISDIR(parent.st_mode)
                    or parent.st_uid != os.getuid() or parent.st_mode & 0o077):
                return False
            info = path.lstat()
            return os.path.samestat(info, history) and _private_file(info)
        except OSError:
            return False

    return current


def prepare():
    import scanner
    try:
        state_fs._mkdir_private_chain(STATE, scanner.HOME)
    except OSError as exc:
        raise RuntimeError("unsafe state directory") from exc
    if not safe_state_path(STATE) or not stat.S_ISDIR(STATE.lstat().st_mode):
        raise RuntimeError("unsafe state directory")
    folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        initial = os.fstat(folder)
        if initial.st_uid != os.getuid():
            raise RuntimeError("unsafe state directory")
        if stat.S_IMODE(initial.st_mode) != 0o700:
            os.fchmod(folder, 0o700)
        current = os.fstat(folder)
        if (stat.S_IMODE(current.st_mode) != 0o700 or current.st_uid != os.getuid()
                or not os.path.samestat(current, STATE.lstat())):
            raise RuntimeError("unsafe state directory")
        for name in ("history.sqlite", "history.sqlite-wal", "history.sqlite-shm",
                     "history.sqlite-journal", "monitor.lock", "startup.json", "status.json",
                     "deception.json", "deception.key"):
            try:
                st = os.stat(name, dir_fd=folder, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not _private_file(st):
                raise RuntimeError("unsafe state file")
        # Check actual permissions even on a newly created history.
        fd = os.open("history.sqlite", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
        try:
            history = os.fstat(fd)
            if not _private_file(history) or not os.path.samestat(history, (STATE / "history.sqlite").lstat()):
                raise RuntimeError("unsafe state file")
        finally:
            os.close(fd)
    finally:
        os.close(folder)


def save(name, obj, *, durable=False):
    """Publish private state. Only persistent settings need both syncs."""
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as tmp:
        try:
            original = os.fstat(tmp.fileno())
            if not _private_file(original):
                raise RuntimeError("unsafe state file")
            if name == "status.json":
                # One write per bounded heartbeat, with the same JSON encoding.
                tmp.write(json.dumps(obj, ensure_ascii=True))
            else:
                json.dump(obj, tmp, ensure_ascii=True)
            tmp.flush()
            if durable:
                os.fsync(tmp.fileno())
            candidate = os.lstat(tmp.name)
            if not _private_file(candidate) or not os.path.samestat(original, candidate):
                raise RuntimeError("state file changed before publication")
            os.replace(tmp.name, STATE / name)
        except BaseException:
            # A different writer may have replaced the temporary name.
            with suppress(OSError):
                if os.path.samestat(os.fstat(tmp.fileno()), os.lstat(tmp.name)):
                    os.unlink(tmp.name)
            raise
    if durable:
        folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(folder)
            published = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if not _private_file(published) or not os.path.samestat(original, published):
                raise RuntimeError("state file changed during publication")
        finally:
            os.close(folder)


def load(name, default=None, *, private_limit=None):
    try:
        if private_limit is not None:
            return json.loads(guard.read_file(STATE / name, private_limit, os.getuid(), 0o600))
        with (STATE / name).open() as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def format_time(t):
    if type(t) in (int, float) and 0 <= t < 2**63:
        try:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        except (ValueError, OSError, OverflowError):
            pass
    return "Unknown"


def monitor_status():
    """Read just the local heartbeat without querying the unified service."""
    return scan_preflight.monitor_status(STATE)


def status():
    state = monitor_status()
    if state["active"] and (state.get("unified") or Path("/usr/bin/hearth-ctl").is_file()):
        import core_alerts
        state["unified"] = core_alerts.current_status()
    return state


def _count(value):
    return type(value) is int and 0 <= value < 2**63


def _display_fields(data):
    """Check only values consumed by the status views. No authority for file actions."""
    phase = data.get("phase")
    if phase not in ("Monitoring", "Loading signatures", "Scanner stopped", "Stopped"):
        return False
    for key in ("counts", "audit", "browser", "mappings", "protections", "power", "baseline", "deception"):
        if not isinstance(data.get(key, {}), dict):
            return False
    required = ("watches", "pending", "startup", "checked_processes", "coverage_errors")
    if any(not _count(data.get(k, 0)) for k in required):
        return False
    if phase == "Monitoring":
        if (not all(key in data for key in required) or "counts" not in data
                or type(data.get("audit", {}).get("valid")) is not bool
                or (not data.get("engine") and data.get("on_demand") is not True)):
            return False
    if data.get("engine"):
        if (not isinstance(data["engine"], str) or not data["engine"].isprintable()
                or not all(_count(data.get(k)) and data[k] > 0 for k in ("database", "signatures"))
                or not _count(data.get("landlock")) or "db_time" not in data):
            return False
    if data.get("protections") and type(data.get("power", {}).get("economy")) is not bool:
        return False
    if "started" in data and (type(data["started"]) not in (int, float) or not 0 <= data["started"] < 2**63):
        return False
    if not all(_count(n) for n in data.get("counts", {}).values()):
        return False
    if not all(_count(data.get("browser", {}).get(k, 0)) for k in ("files", "gaps")):
        return False
    if not all(_count(data.get("deception", {}).get(k, 0)) for k in (
            "managed_decoys", "armed_cold_files", "zombie_credentials", "active_listeners")):
        return False
    for key in ("folders", "bulk"):
        paths = data.get(key, [])
        if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
            return False
    for kind, item in data.get("baseline", {}).items():
        if (kind not in ("file", "process") or not isinstance(item, dict)
                or type(item.get("ready")) is not bool or not _count(item.get("samples"))):
            return False
        last = item.get("last") or {}
        factors = last.get("factors", []) if isinstance(last, dict) else None
        if not isinstance(factors, list) or not all(isinstance(text, str) and text.isprintable() for text in factors):
            return False
    return True


def display_status():
    data = status()
    active = data.get("active") is True
    if active and _display_fields(data):
        return data
    # Retain explicit warnings without inferring current coverage from a
    # stopped, partial or inconsistent snapshot.
    view = {"active": active}
    if isinstance(data.get("audit"), dict) and data["audit"].get("valid") is False:
        view["audit"] = {"valid": False}
    if active:
        view.update(phase="Monitor report incomplete", report_incomplete=True)
        traps = data.get("deception")
        if isinstance(traps, dict):
            view["deception"] = {k: True for k in ("major_alert", "coverage_incomplete") if traps.get(k) is True}
        counts = data.get("counts")
        if isinstance(counts, dict) and _count(counts.get("match")) and counts["match"]:
            view["counts"] = {"match": counts["match"]}
    return view


def _recorded_rule(level, reason, rule_id):
    if rule_id is not None:
        return rule_id
    # Text-only scanner adapters are classified once, at ingestion.
    from alert_rules import classify
    return classify(level, reason)[1]


def append_event(db, now, level, name, reason, sha, value, *, rule_id=None):
    """Append normalized, unsuppressed evidence in the caller's writer transaction."""
    rule_id = _recorded_rule(level, reason, rule_id)
    row = db.execute("""INSERT INTO events(at,level,path,reason,sha,safety_key,rule_id)
                        VALUES (?,?,?,?,?,?,?)""", (now, level, name, reason, sha, value, rule_id))
    ident = row.lastrowid
    if not value:
        value = decisions.event_key(ident, level, reason)
        db.execute("UPDATE events SET safety_key=? WHERE id=?", (value, ident))
    ledger.add(db, "detection", "scanner", event_id=ident,
               evidence=ledger.detection_digest(ident, now, level, name, reason, sha, value, rule_id))
    if ident % 100 == 0:
        deleted = db.execute("""DELETE FROM events WHERE (id <= ? OR at < ?)
            AND id NOT IN (SELECT event_id FROM approvals) RETURNING id""",
            (ident-5000, now-90*86400)).fetchall()
        for (event_id,) in deleted:
            ledger.add(db, "event_pruned", "system", event_id=event_id)
    return ident


_ROUTINE_CHANGE_RULES = frozenset({
    "browser.extension_change",
    "fw.network_refresh",
    "fw.shadow_complete",
    "journal.timer_started",
    "journal.privileged_session",
    "journal.ssh_session",
    "coverage.learning_expired",
    "coverage.zone_ready",
    "coverage.sensor_history",
    "coverage.policy_history",
    "coverage.unified_history",
})

_TRANSIENT_ERROR_RULES = frozenset({
    "coverage.changed",
    "coverage.static_read",
    "coverage.static_rules",
    "coverage.probe_error",
    "coverage.file_profile",
    "coverage.digest",
    "coverage.identity",
    "coverage.deep_review",
    "coverage.archive_directory",
    "coverage.engine_partial",
    "coverage.fast_scan",
    "coverage.browser",
    "coverage.startup",
    "coverage.worker",
    "coverage.audit_loss",
    "coverage.journal_loss",
    "coverage.invalid_frame",
    "coverage.udp_reporting",
    "clamav.error",
})

_NOTICE_SPEC = {
    "deception.major": ("Major intrusion alert", "intrusion"),
    "match": ("Possible threat", "match"),
    "review": ("Activity needs review", "review"),
    "error": ("A check couldn’t finish", "incomplete"),
    "change": ("Startup settings changed", "advisory"),
    "change.startup": ("Startup settings changed", "advisory"),
    "change.browser": ("Browser extension updated", "advisory"),
    "change.firewall": ("Firewall status changed", "advisory"),
    "change.activity": ("System activity logged", "advisory"),
}


def notice_title(level, rule_id=None):
    """Map an event's level and rule_id to an accurate fixed desktop notice title."""
    if rule_id == "deception.major":
        return "Major intrusion alert"
    if level == "match":
        return "Possible threat"
    if level == "review":
        return "Activity needs review"
    if level == "error":
        return "A check couldn’t finish"
    if level == "change":
        rule = rule_id or ""
        if rule.startswith("startup."):
            return "Startup settings changed"
        if rule.startswith("browser."):
            return "Browser policy changed" if rule == "browser.policy_change" else "Browser extension updated"
        if rule.startswith("fw."):
            return "Firewall status changed"
        return "System activity logged"
    return "New security activity"


def _notice_class(level, path, rule_id):
    """Return the fixed desktop notice class for high-signal events, or None to log quietly."""
    if rule_id == "deception.major":
        return "deception.major"
    if level == "match":
        return "match"
    if level == "review":
        return "review"
    if level == "change":
        rule = rule_id or ""
        if rule in _ROUTINE_CHANGE_RULES:
            return None
        if rule.startswith("startup."):
            return "change.startup"
        if rule in ("browser.native_messaging", "browser.policy_change"):
            return "change.browser"
        if rule.startswith("fw."):
            return "change.firewall"
        return "change.activity"
    if level == "error":
        rule = rule_id or ""
        if rule in _TRANSIENT_ERROR_RULES:
            return None
        if rule == "other.error" and str(path).startswith("/"):
            return None
        return "error"
    return None


class Log:
    def __init__(self, desktop=False, *, background=False):
        prepare()
        self.desktop = desktop
        self.background = background
        self.lock = threading.Lock()
        self.last = {}
        self.failed = {}
        self.voiced = {}
        self.delivering = {}
        self.trust_approvals = True
        self._matches_history = history_checker(STATE)
        self.db = sqlite3.connect(STATE / "history.sqlite", timeout=15, check_same_thread=False)
        try:
            self.db.execute("PRAGMA busy_timeout=15000")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA journal_mode=WAL")
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute("""CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, at INTEGER, level TEXT, path BLOB, reason TEXT, sha TEXT)""")
                self.db.execute("CREATE INDEX IF NOT EXISTS by_time ON events(at)")
                # Resolve the exact path before examining a day of repeat candidates.
                self.db.execute("CREATE INDEX IF NOT EXISTS by_path_time ON events(path,at)")
                self.db.execute("""CREATE TABLE IF NOT EXISTS dismissed_events (
                    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
                    at INTEGER NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL)""")
                decisions.initialize(self.db)
                ledger.initialize(self.db)
                self.db.execute("CREATE INDEX IF NOT EXISTS by_activity_action ON activity(action)")
            self.integrity()
        except BaseException:
            # The constructor cannot hand a partially opened connection to
            # its caller. Release it even if the exception is retained.
            with suppress(sqlite3.Error):
                self.db.close()
            raise

    def record(self, action, actor, **fields):
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            ledger.add(self.db, action, actor, **fields)

    def integrity(self):
        with self.lock, self.db:
            self.db.execute("BEGIN")
            return self.verify_snapshot()

    def begin_verified(self):
        return self._check_identity(ledger.begin_verified(self.db))

    def verify_snapshot(self):
        """The caller holds the log lock and uses this transaction for dependent reads."""
        if not self.db.in_transaction:
            raise RuntimeError("Activity verification outside transaction")
        return self._check_identity(ledger.verify(self.db))

    def history_current(self):
        """Recheck identity and privacy. The caller verifies journal contents separately."""
        original = self._matches_history()
        if not original:
            # Only another full verification may restore trust in approvals.
            self.trust_approvals = False
        return original

    def require_current_history(self):
        if not self.history_current():
            raise ValueError("Activity integrity changed. Check the activity log.")

    def _check_identity(self, check):
        if not self.history_current():
            return {"valid": False, "issue": "history_replaced"}
        self.trust_approvals = check["valid"]
        return check

    def _can_suppress(self):
        # Checking the guard pin and recomputing the policy can take time.
        return (self.trust_approvals and self.history_current()
                and ledger.can_suppress(self.db) and self.history_current())

    def emit(self, level, path, reason, sha="", *, context="", rule_id=None):
        """Return False only for a recorded, exact suppression. Keep repeat counts privately."""
        now = int(time.time())
        name = os.fsencode(str(path))
        reason = safe(reason)[:1000]
        value = decisions.key(level, name, reason, sha, context, rule_id=rule_id)
        rule_id = _recorded_rule(level, reason, rule_id)
        with self.lock:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if (value and self.trust_approvals and self.db.execute(
                        "SELECT 1 FROM approvals WHERE key=?", (value,)).fetchone() and self._can_suppress()):
                    matched = self.db.execute("""UPDATE approvals SET repeats=repeats+1,last_seen=?
                                                WHERE key=?""", (now, value))
                    if matched.rowcount:
                        ledger.add(self.db, "suppressed", "scanner", finding=ledger.digest(value))
                        return False
                # An event-only decision never hides a later observation via deduplication.
                # For runtime alerts (empty sha, PID suffix, or process/sensor/deception/memory rule),
                # keep PID distinct and cap the dedup window at 60s so one alert cannot blind the ledger.
                is_runtime = (
                    (level != "change" and not sha)
                    or decisions.PID.search(reason) is not None
                    or bool(rule_id and rule_id.startswith(("process.", "sensor.", "deception.", "memory.")))
                )
                window = 60 if is_runtime else (3600 if level == "change" else 86400)
                base_reason = reason if is_runtime else decisions.PID.sub("", reason)
                candidates = self.db.execute("""SELECT reason FROM events e WHERE at > ? AND level=?
                    AND path=? AND sha=? AND rule_id=? AND
                    ((? IS NULL AND (safety_key IS NULL OR safety_key LIKE 'event:%')) OR safety_key=?)
                    AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=e.safety_key)
                    AND NOT EXISTS (SELECT 1 FROM dismissed_events d WHERE d.event_id=e.id AND d.at>=e.at AND d.at<=?)""",
                    (now-window, level, name, sha, rule_id, value, value, now + 60)).fetchall()
                duplicate = any((row[0] if is_runtime else decisions.PID.sub("", row[0])) == base_reason
                                for row in candidates)
                if not duplicate:
                    append_event(self.db, now, level, name, reason, sha, value, rule_id=rule_id)
            # Major traps and file matches have distinct safety instructions.
            notice = _notice_class(level, path, rule_id)
            if not self.desktop or notice is None or notice in self.delivering:
                return True
            clock = time.monotonic()
            interval = 3600 if duplicate else 45
            if notice in self.failed:
                # Retry only on a new, unsuppressed observation. A failed
                # attempt cannot stand in for a successful notification.
                if clock - self.failed[notice] < 5:
                    return True
            # Never let a previous manual scan silence the live scanner's first warning.
            elif notice in self.last and clock - self.last[notice] < interval:
                return True
            audio = notice not in self.voiced or clock - self.voiced[notice] >= interval
            if audio:
                self.voiced[notice] = clock
            if self.background:
                # At most one short-lived sender per fixed notice class.
                # A slow review must not hold up the observer or a match.
                sender = threading.Thread(target=self._deliver, args=(notice, audio), daemon=True,
                                          name="hearth-notice")
                self.delivering[notice] = sender
                try:
                    sender.start()
                except RuntimeError:
                    pass  # Try once on the calling thread, outside the log lock.
                else:
                    return True
            self.delivering[notice] = None
        self._deliver(notice, audio)
        return True

    def drain_notices(self):
        # Producers stop first. Every child has its own three-second timeout.
        with self.lock:
            senders = tuple(self.delivering.values())
        for sender in senders:
            if sender is not None:
                sender.join()

    def _deliver(self, notice, audio):
        sent = False
        try:
            self._send(notice, audio)
            sent = True
        except (OSError, subprocess.SubprocessError):
            pass
        finally:
            with self.lock:
                self.delivering.pop(notice, None)
                if sent:
                    self.last[notice] = time.monotonic()
                    self.failed.pop(notice, None)
                else:
                    self.failed[notice] = time.monotonic()

    @staticmethod
    def _send(notice, audio):
        import notify
        title, cue = _NOTICE_SPEC.get(notice, ("New security activity", "advisory"))
        critical = notice in ("match", "deception.major")
        options = ["-u", "critical", "-t", "0"] if critical else ["-u", "normal"]
        icon = "dialog-error" if notice == "deception.major" else "security-high"
        if audio:
            with suppress(ImportError, OSError, RuntimeError):
                import voices
                voices.play(cue)
        if (notify.MANAGED or notify.PREVIEW) and (notify.review_notice_active(title) or notify.review_notice(title)):
            return
        body = notify.notice_body(title)
        subprocess.run(["/usr/bin/notify-send", "-a", "HearthAV", *options, "-i", icon, "HearthAV — " + title, body],
                       check=True, timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _resolved_map(self):
        """Return {event_id: action} for causally verified dismissed or quarantined events."""
        resolved = {}
        now_limit = int(time.time()) + 60
        det_seq = {}
        res_seq = {}
        quar_actions = {}
        with suppress(sqlite3.Error):
            for seq, action, raw in self.db.execute(
                "SELECT seq, action, data FROM activity "
                "WHERE action IN ('detection','dismissed','quarantined','response_quarantined') "
                "ORDER BY seq"
            ):
                try:
                    fields = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if not isinstance(fields, dict):
                    continue
                eid = fields.get("event_id")
                if type(eid) is not int or eid <= 0:
                    continue
                if action == "detection":
                    det_seq[eid] = seq
                else:
                    res_seq[eid] = seq
                    if action in ("quarantined", "response_quarantined"):
                        quar_actions[eid] = action
        with suppress(sqlite3.Error):
            for event_id, action in self.db.execute(
                """SELECT d.event_id, d.action
                   FROM dismissed_events d
                   JOIN events e ON e.id = d.event_id
                   WHERE d.at >= e.at AND d.at <= ?""",
                (now_limit,),
            ):
                if event_id in det_seq and res_seq.get(event_id, -1) <= det_seq[event_id]:
                    continue
                resolved[event_id] = action
        for eid, action in quar_actions.items():
            if eid in det_seq and res_seq.get(eid, -1) <= det_seq[eid]:
                continue
            # Preserve quarantine status over a generic dismissal for UI clarity.
            if resolved.get(eid) not in ("quarantined", "response_quarantined"):
                resolved[eid] = action
        return resolved

    def mark_resolved(self, ident, action="dismissed", *, actor="gui"):
        """Mark an event resolved (dismissed or quarantined) without altering approvals or deleting evidence."""
        if type(ident) is not int or ident <= 0:
            raise ValueError("Invalid event ID.")
        if action not in ("dismissed", "quarantined", "response_quarantined"):
            raise ValueError("Invalid resolution action.")
        if actor not in ("gui", "cli", "automatic"):
            raise ValueError("Invalid actor.")
        with self.lock, self.db:
            if not self.begin_verified()["valid"]:
                raise ValueError("Activity integrity changed. Check the activity log.")
            row = self.db.execute("SELECT at FROM events WHERE id=?", (ident,)).fetchone()
            if row is None:
                raise ValueError("Event no longer available.")
            now = max(int(time.time()), int(row[0] or 0))
            self.db.execute(
                "INSERT OR REPLACE INTO dismissed_events(event_id,at,action,actor) VALUES(?,?,?,?)",
                (ident, now, action, actor),
            )
            ledger.add(self.db, "dismissed", actor, event_id=ident)
            self.require_current_history()
        return True

    def dismiss(self, ident, *, actor="gui"):
        """Dismiss a finding from active alerts while preserving the audit history."""
        return self.mark_resolved(ident, action="dismissed", actor=actor)

    def dismiss_events(self, idents, *, actor="gui"):
        """Atomically dismiss multiple events and hash-chain the dismissal state in the ledger."""
        if actor not in ("gui", "cli", "automatic"):
            raise ValueError("Invalid actor.")
        cleaned = sorted({i for i in idents if type(i) is int and i > 0})
        if not cleaned:
            return 0
        with self.lock, self.db:
            if not self.begin_verified()["valid"]:
                raise ValueError("Activity integrity changed. Check the activity log.")
            now = int(time.time())
            dismissed_ids = []
            for ident in cleaned:
                row = self.db.execute("SELECT at FROM events WHERE id=?", (ident,)).fetchone()
                if row is None:
                    continue
                at_val = max(now, int(row[0] or 0))
                self.db.execute(
                    "INSERT OR REPLACE INTO dismissed_events(event_id,at,action,actor) VALUES(?,?,?,?)",
                    (ident, at_val, "dismissed", actor),
                )
                dismissed_ids.append(ident)
            for ident in dismissed_ids:
                ledger.add(self.db, "dismissed", actor, event_id=ident)
            if dismissed_ids:
                self.require_current_history()
            return len(dismissed_ids)

    def mark_quarantined_matches(self, path, sha, *, event_id=None, actor="gui"):
        """Mark the quarantined event and matching open rows for the same (path, sha) as quarantined."""
        if actor not in ("gui", "cli", "automatic"):
            raise ValueError("Invalid actor.")
        name = os.fsencode(str(path))
        now = int(time.time())
        ids = set()
        if type(event_id) is int and event_id > 0:
            ids.add(event_id)
        with self.lock, self.db:
            if not self.begin_verified()["valid"]:
                return 0
            if sha:
                for (eid,) in self.db.execute(
                    "SELECT id FROM events WHERE level IN ('match','review') AND path=? AND sha=?",
                    (name, sha),
                ):
                    ids.add(eid)
            updated_ids = []
            for eid in sorted(ids):
                row = self.db.execute("SELECT at FROM events WHERE id=?", (eid,)).fetchone()
                if row is not None:
                    at_val = max(now, int(row[0] or 0))
                    self.db.execute(
                        "INSERT OR REPLACE INTO dismissed_events(event_id,at,action,actor) VALUES(?,?,?,?)",
                        (eid, at_val, "quarantined", actor),
                    )
                    updated_ids.append(eid)
            for eid in updated_ids:
                ledger.add(self.db, "dismissed", actor, event_id=eid)
            if updated_ids:
                self.require_current_history()
            return len(updated_ids)

    def open_events_for_rule(self, rule_id):
        """Return all unresolved, unapproved event IDs matching a fixed rule ID."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            resolved = {} if ignore else self._resolved_map()
            ids = []
            for ident, level, reason, stored_rule in self.db.execute(
                """SELECT id,level,reason,rule_id FROM events
                   WHERE (rule_id=? OR rule_id IS NULL)
                   AND (? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))
                   ORDER BY id DESC""",
                (rule_id, ignore),
            ):
                if ident in resolved:
                    continue
                if stored_rule == rule_id or (stored_rule is None and _recorded_rule(level, reason, None) == rule_id):
                    ids.append(ident)
            return ids

    def _attention_counts_tx(self, ignore, resolved):
        counts = {}
        for ident, level in self.db.execute("""SELECT id, level FROM events
            WHERE level IN ('match','review')
            AND (? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))""", (ignore,)):
            if ident not in resolved:
                counts[level] = counts.get(level, 0) + 1
        return counts

    def attention_counts(self):
        """Count retained unresolved alerts with the same approval rules as the Activity table."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            resolved = {} if ignore else self._resolved_map()
            return self._attention_counts_tx(ignore, resolved)

    def quarantine_history(self, entries):
        """Join only recorded associations. A later file can reuse a previous path."""
        by_item = {ledger.digest(key): (key, info) for key, info in entries}
        history = {}
        with self.lock, self.db:
            self.db.execute("BEGIN")
            if not self.verify_snapshot()["valid"]:
                return {}
            for at, data in self.db.execute("SELECT at,data FROM activity WHERE action='quarantined'"):
                fields = json.loads(data)
                pair = by_item.get(fields.get("item"))
                if not pair or fields.get("binding") != ledger.digest(list(pair)):
                    continue
                key, info = pair
                warning = self.db.execute("""SELECT reason FROM events WHERE id=? AND path=? AND sha=?
                    AND level IN ('review','match')""",
                    (fields.get("event_id"), os.fsencode(info["path"]), info["sha"])).fetchone()
                history[key] = (format_time(at), safe(warning[0]) if warning else "Not recorded")
        return history

    def _recent_tx(self, count, include_limits, raw_paths, *, safe_only, with_ids, attention_only,
                   ignore, resolved):
        query = "SELECT at,level,path,reason,sha,id,safety_key,rule_id FROM events WHERE "
        if safe_only:
            query += "id IN (SELECT event_id FROM approvals)"
        else:
            query += "(? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))"
            if attention_only:
                query += " AND level IN ('match','review')"
        if not include_limits:
            query += " AND level != 'limit'"
        query += " ORDER BY id DESC"
        if safe_only:
            query += " LIMIT ?"
            params = (count,)
        else:
            params = (ignore,)
        selected = []
        for row in self.db.execute(query, params):
            ident = row[5]
            if not safe_only and not ignore:
                res_act = resolved.get(ident)
                if attention_only and res_act is not None:
                    continue
                if not attention_only and res_act == "dismissed":
                    continue
            selected.append(row)
            if len(selected) >= count:
                break
        states = (
            decisions.states_batch(
                self.db,
                [(ident, key, level, rule_id, at, name, reason)
                 for at, level, name, reason, _sha, ident, key, rule_id in selected],
            )
            if with_ids else ()
        )
        rows = []
        for idx, (at, level, name, reason, sha, ident, _key, rule_id) in enumerate(selected):
            path = os.fsdecode(name) if raw_paths else safe(os.fsdecode(name))
            item = (at, level, path, reason, sha)
            if with_ids:
                details = states[idx]
                # Text-only rows may have a display rule. Their decision
                # tokens and eligibility must still use the stored ID.
                details["rule_id"] = _recorded_rule(level, reason, rule_id)
                res_action = resolved.get(ident)
                details["quarantined"] = res_action in ("quarantined", "response_quarantined")
                if res_action:
                    details["resolved"] = res_action
                item += (ident, details)
            rows.append(item)
        return rows

    def recent(self, count=30, include_limits=True, raw_paths=False, *, safe_only=False, with_ids=False,
               attention_only=False):
        # The policy check and the rows it can hide must share a reader snapshot.
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            resolved = {} if (ignore or safe_only) else self._resolved_map()
            return self._recent_tx(
                count, include_limits, raw_paths, safe_only=safe_only,
                with_ids=with_ids, attention_only=attention_only,
                ignore=ignore, resolved=resolved,
            )

    def _open_match_rule_tx(self, since, ignore, resolved):
        for ident, reason, rule_id in self.db.execute("""SELECT id,reason,rule_id FROM events
            WHERE level='match' AND at>=?
            AND (? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))
            ORDER BY at DESC,id DESC""", (int(since), ignore)):
            if ident in resolved:
                continue
            return _recorded_rule("match", reason, rule_id) or "other.match"
        return None

    def open_matches(self, since):
        return self.open_match_rule(since) is not None

    def open_match_rule(self, since):
        """Return the newest open urgent rule, excluding approved, quarantined, or dismissed alerts."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            resolved = {} if ignore else self._resolved_map()
            return self._open_match_rule_tx(since, ignore, resolved)

    def dashboard_snapshot(self, limit=250, *, include_limits=True, raw_paths=True, safe_only=False,
                           attention_only=False, load_recent=True, since=0, check_open_match=True):
        """Fetch dashboard counts, recent rows, latest event, and open match in one read transaction."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            resolved = {} if ignore else self._resolved_map()
            counts = self._attention_counts_tx(ignore, resolved)
            recent_rows = (
                self._recent_tx(
                    limit, include_limits, raw_paths, safe_only=safe_only,
                    with_ids=True, attention_only=attention_only,
                    ignore=ignore, resolved={} if safe_only else resolved,
                )
                if load_recent else None
            )
            latest_rows = self._recent_tx(
                1, True, False, safe_only=False, with_ids=True, attention_only=False,
                ignore=ignore, resolved=resolved,
            )
            open_match = self._open_match_rule_tx(since, ignore, resolved) if check_open_match else None
            return {
                "counts": counts,
                "recent": recent_rows,
                "latest": latest_rows,
                "open_match": open_match,
            }

    def _precheck_decision(self, ident, token):
        with self.db:
            self.db.execute("BEGIN")
            if not self.history_current() or not ledger.verify(self.db)["valid"]:
                raise ValueError("Audit integrity check failed. Review activity before changing approvals.")
            rule = "rule_id" if ledger.has_rule_ids(self.db) else "NULL"
            row = self.db.execute(f"SELECT safety_key,level,{rule} FROM events WHERE id=?", (ident,)).fetchone()
            if row is None:
                raise ValueError("Event no longer available.")
            value, level, rule_id = row
            if not value:
                raise ValueError("Coverage errors and incomplete scans cannot be marked safe.")
            cur = decisions.state(self.db, ident, value, level, rule_id)
            if (not isinstance(token, str) or not decisions.DIGEST.fullmatch(token)
                    or not hmac.compare_digest(cur["review_token"], token)):
                raise ValueError("Stale or incorrect review token. Read the event again.")

    def _authorize_gui_decision(self, ident, token, mark, gate, touch_proof, prompt_signer, authority_verifier):
        with self.lock:
            self._precheck_decision(ident, token)
        action = "hearthav_mark_safe" if mark else "hearthav_undo_safe"
        digest = _authority_gate.target_digest("gui", action, ident, token, mark)
        if authority_verifier is not None:
            res = authority_verifier(action, {"id": ident, "review_token": token}, digest)
            if isinstance(res, _authority_gate.GateResult):
                ok, method, reason = res.ok, res.method, res.reason
            elif isinstance(res, bool):
                ok, method, reason = res, ("verified" if res else "denied"), ("authorized" if res else "denied")
            else:
                ok, method, reason = False, "denied", "invalid_verifier_result"
        else:
            res = gate.authorize(
                "gui",
                action,
                digest,
                proof=touch_proof,
                prompt_signer=prompt_signer,
                allow_polkit_fallback=False,
            )
            ok, method, reason = res.ok, res.method, res.reason
        if not ok:
            raise ValueError(f"Out-of-band physical touch is required for {action} ({reason}).")
        return method

    def decide(
        self,
        ident,
        token,
        mark,
        *,
        authority_gate=None,
        touch_proof=None,
        prompt_signer=None,
        authority_verifier=None,
    ):
        if type(ident) is not int or type(mark) is not bool:
            raise ValueError("Invalid decision.")
        gate = authority_gate if authority_gate is not None else _authority_gate.AuthorityGate(STATE)
        authority = None
        if gate.has_enrolled_file() or touch_proof is not None or authority_verifier is not None:
            authority = self._authorize_gui_decision(
                ident, token, mark, gate, touch_proof, prompt_signer, authority_verifier
            )
        with self.lock:
            return decisions.change(
                self.db,
                ident,
                token,
                mark,
                "gui",
                history_current=self.history_current,
                authority=authority,
            )

    def close(self):
        # Delivery threads need this same lock to finish. Join them first,
        # then serialize SQLite closure with any final history operation.
        self.drain_notices()
        with self.lock:
            self.db.close()


preferences_store.register_log_factory(lambda: Log())
