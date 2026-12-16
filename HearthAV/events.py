# SPDX-License-Identifier: GPL-2.0-only
"""Local user-only event history. Keep content and command lines out of the log."""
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


def prepare():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_uid != os.getuid():
        raise RuntimeError("unsafe state directory")
    STATE.chmod(0o700)


def save(name, obj):
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as tmp:
        json.dump(obj, tmp, ensure_ascii=True)
    os.replace(tmp.name, STATE / name)


def load(name, default=None):
    try:
        with (STATE / name).open() as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def format_time(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def status():
    state = load("status.json", {})
    state["active"] = bool(state.get("pid")) and 0 <= time.time()-state.get("updated", 0) < 30
    if state["active"]:
        try:
            os.kill(state["pid"], 0)
        except OSError:
            state["active"] = False
    return state


class Log:
    def __init__(self, desktop=False):
        prepare()
        self.desktop = desktop
        self.lock = threading.Lock()
        self.last = {}
        self.db = sqlite3.connect(STATE / "history.sqlite", timeout=5, check_same_thread=False)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA trusted_schema=OFF")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("""CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, at INTEGER, level TEXT, path BLOB, reason TEXT, sha TEXT)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS by_time ON events(at)")
            decisions.initialize(self.db)

    def emit(self, level, path, reason, sha="", *, context=""):
        """Return False only for a recorded, exact suppression. Keep repeat counts privately."""
        now = int(time.time())
        name = os.fsencode(str(path))
        reason = safe(reason)[:1000]
        value = decisions.key(level, name, reason, sha, context)
        with self.lock:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if value:
                    matched = self.db.execute("""UPDATE approvals SET repeats=repeats+1,last_seen=?
                                                WHERE key=?""", (now, value))
                    if matched.rowcount:
                        return False
                # An event-only decision never hides a later observation via deduplication.
                duplicate = self.db.execute("""SELECT 1 FROM events e WHERE at > ? AND level=?
                    AND path=? AND reason=? AND sha=? AND
                    ((? IS NULL AND (safety_key IS NULL OR safety_key LIKE 'event:%')) OR safety_key=?)
                    AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=e.safety_key) LIMIT 1""",
                    (now-86400, level, name, reason, sha, value, value)).fetchone()
                if not duplicate or level == "change":
                    row = self.db.execute("""INSERT INTO events(at,level,path,reason,sha,safety_key)
                                             VALUES (?,?,?,?,?,?)""", (now, level, name, reason, sha, value))
                    ident = row.lastrowid
                    if not value:
                        self.db.execute("UPDATE events SET safety_key=? WHERE id=?",
                                        (decisions.event_key(ident, level, reason), ident))
                    if ident % 100 == 0:
                        self.db.execute("""DELETE FROM events WHERE (id <= ? OR at < ?)
                            AND id NOT IN (SELECT event_id FROM approvals)""",
                            (ident-5000, now-90*86400))
            if (not self.desktop or level == "limit" or
                    now-self.last.get(level, 0) < 45 or not Path("/usr/bin/notify-send").exists()):
                return True
            # Never let a previous manual scan silence the live scanner's first warning.
            if duplicate and level in self.last and now-self.last[level] < 3600:
                return True
            self.last[level] = now
        title = {"match": "ClamAV detection", "review": "Suspicious activity",
                 "change": "Startup settings changed", "error": "Check scan coverage"}[level]
        try:
            subprocess.run(["/usr/bin/notify-send", "-a", "HearthAV", "-u",
                            "critical" if level == "match" else "normal", "-i", "security-high",
                            "HearthAV — " + title, "Open HearthAV to review the local alert history."],
                           timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return True

    def recent(self, count=30, include_limits=True, raw_paths=False, *, safe_only=False, with_ids=False):
        query = "SELECT at,level,path,reason,sha,id,safety_key FROM events WHERE "
        if safe_only:
            query += "id IN (SELECT event_id FROM approvals)"
        else:
            query += "NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key)"
        if not include_limits:
            query += " AND level != 'limit'"
        query += " ORDER BY id DESC LIMIT ?"
        with self.lock:
            rows = []
            for at, level, name, reason, sha, ident, key in self.db.execute(query, (count,)):
                path = os.fsdecode(name) if raw_paths else safe(os.fsdecode(name))
                item = (at, level, path, reason, sha)
                if with_ids:
                    item += (ident, decisions.state(self.db, ident, key))
                rows.append(item)
            return rows

    def open_matches(self, since):
        with self.lock:
            return self.db.execute("""SELECT 1 FROM events WHERE level='match' AND at>=?
                AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=events.safety_key) LIMIT 1""",
                (int(since),)).fetchone() is not None

    def decide(self, ident, token, mark):
        with self.lock:
            return decisions.change(self.db, ident, token, mark, "gui")

    def close(self):
        self.db.close()
