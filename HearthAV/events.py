# SPDX-License-Identifier: GPL-2.0-only
"""Local user-only event history. Keep content and command lines out of the log."""
from contextlib import suppress
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from scanner import STATE, safe
import decisions
import ledger
import guard
import stat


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
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not safe_state_path(STATE) or not stat.S_ISDIR(STATE.lstat().st_mode):
        raise RuntimeError("unsafe state directory")
    folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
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
        fd = os.open("history.sqlite", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=folder)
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
        folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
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
    try:
        state = load("status.json", {}, private_limit=65536)
    except (ValueError, OSError, RecursionError):
        return {"active": False}
    if not isinstance(state, dict):
        return {"active": False}
    pid = state.get("pid")
    if not guard.monitor_pid(pid, allow_stopped=True):
        return {"active": False}
    state["active"] = bool(pid) and guard.fresh(state, "updated", 30, time.time())
    if state["active"]:
        try:
            os.kill(state["pid"], 0)
        except OSError:
            state["active"] = False
    return state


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
        self.db = sqlite3.connect(STATE / "history.sqlite", timeout=5, check_same_thread=False)
        try:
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
                decisions.initialize(self.db)
                ledger.initialize(self.db)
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
                duplicate = self.db.execute("""SELECT 1 FROM events e WHERE at > ? AND level=?
                    AND path=? AND reason=? AND sha=? AND rule_id=? AND
                    ((? IS NULL AND (safety_key IS NULL OR safety_key LIKE 'event:%')) OR safety_key=?)
                    AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=e.safety_key) LIMIT 1""",
                    (now-86400, level, name, reason, sha, rule_id, value, value)).fetchone()
                if not duplicate or level == "change":
                    append_event(self.db, now, level, name, reason, sha, value, rule_id=rule_id)
            # Major traps and file matches have distinct safety instructions.
            notice = "deception.major" if rule_id == "deception.major" else level
            if (not self.desktop or level not in ("match", "review", "change", "error")
                    or notice in self.delivering):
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
        if notice == "deception.major":
            title = "Major intrusion alert"
            cue = "intrusion"
        else:
            title = {"match": "Possible threat", "review": "Activity needs review",
                     "change": "Startup settings changed", "error": "A check couldn’t finish"}[notice]
            cue = {"match": "match", "review": "review", "error": "incomplete", "change": "advisory"}[notice]
        critical = notice in ("match", "deception.major")
        options = ["-u", "critical", "-t", "0"] if critical else ["-u", "normal"]
        icon = "dialog-error" if notice == "deception.major" else "security-high"
        if audio:
            with suppress(ImportError, OSError, RuntimeError):
                import voices
                voices.play(cue)
        if (notify.MANAGED or notify.PREVIEW) and notify.review_notice(title):
            return
        body = notify.notice_body(title)
        subprocess.run(["/usr/bin/notify-send", "-a", "HearthAV", *options, "-i", icon, "HearthAV — " + title, body],
                       check=True, timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def attention_counts(self):
        """Count retained alerts with the same approval rules as the Activity table."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            return dict(self.db.execute("""SELECT level, count(*) FROM events
                WHERE level IN ('match','review')
                AND (? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))
                GROUP BY level""", (not self._can_suppress(),)))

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

    def recent(self, count=30, include_limits=True, raw_paths=False, *, safe_only=False, with_ids=False,
               attention_only=False):
        query = "SELECT at,level,path,reason,sha,id,safety_key,rule_id FROM events WHERE "
        if safe_only:
            query += "id IN (SELECT event_id FROM approvals)"
        else:
            query += "(? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))"
            if attention_only:
                query += " AND level IN ('match','review')"
        if not include_limits:
            query += " AND level != 'limit'"
        query += " ORDER BY id DESC LIMIT ?"
        # The policy check and the rows it can hide must share a reader snapshot.
        with self.lock, self.db:
            self.db.execute("BEGIN")
            params = (count,) if safe_only else (not self._can_suppress(), count)
            rows = []
            for at, level, name, reason, sha, ident, key, rule_id in self.db.execute(query, params):
                path = os.fsdecode(name) if raw_paths else safe(os.fsdecode(name))
                item = (at, level, path, reason, sha)
                if with_ids:
                    details = decisions.state(self.db, ident, key, level, rule_id)
                    # Text-only rows may have a display rule. Their decision
                    # tokens and eligibility must still use the stored ID.
                    details["rule_id"] = _recorded_rule(level, reason, rule_id)
                    item += (ident, details)
                rows.append(item)
            return rows

    def open_matches(self, since):
        return self.open_match_rule(since) is not None

    def open_match_rule(self, since):
        """Return the newest open urgent rule, including non-file alerts."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            ignore = not self._can_suppress()
            row = self.db.execute("""SELECT reason,rule_id FROM events WHERE level='match' AND at>=?
                AND (? OR NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key))
                ORDER BY at DESC,id DESC LIMIT 1""", (int(since), ignore)).fetchone()
            if row is None:
                return None
            return _recorded_rule("match", *row) or "other.match"

    def decide(self, ident, token, mark):
        with self.lock:
            return decisions.change(self.db, ident, token, mark, "gui", history_current=self.history_current)

    def close(self):
        # Delivery threads need this same lock to finish. Join them first,
        # then serialize SQLite closure with any final history operation.
        self.drain_notices()
        with self.lock:
            self.db.close()
