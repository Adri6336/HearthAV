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
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, at INTEGER, level TEXT, path BLOB, reason TEXT, sha TEXT)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS by_time ON events(at)")

    def emit(self, level, path, reason, sha=""):
        now = int(time.time())
        name = os.fsencode(str(path))
        reason = safe(reason)[:1000]
        with self.lock:
            with self.db:
                # Repeated sightings of the same path and evidence share one daily row.
                duplicate = self.db.execute("""SELECT 1 FROM events WHERE at > ? AND level=?
                    AND path=? AND reason=? AND sha=? LIMIT 1""",
                    (now-86400, level, name, reason, sha)).fetchone()
                if not duplicate or level == "change":
                    row = self.db.execute("INSERT INTO events(at, level, path, reason, sha) VALUES (?,?,?,?,?)",
                                          (now, level, name, reason, sha))
                    if row.lastrowid % 100 == 0:
                        self.db.execute("DELETE FROM events WHERE id <= ? OR at < ?",
                                        (row.lastrowid-5000, now-90*86400))
            if (not self.desktop or level == "limit" or
                    now-self.last.get(level, 0) < 45 or not Path("/usr/bin/notify-send").exists()):
                return
            # Never let a previous manual scan silence the live scanner's first warning.
            if duplicate and level in self.last and now-self.last[level] < 3600:
                return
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

    def recent(self, count=30, include_limits=True, raw_paths=False):
        query = "SELECT at,level,path,reason,sha FROM events "
        if not include_limits:
            query += "WHERE level != 'limit' "
        query += "ORDER BY id DESC LIMIT ?"
        with self.lock:
            return [(at, level, os.fsdecode(name) if raw_paths else safe(os.fsdecode(name)), reason, sha)
                    for at, level, name, reason, sha in self.db.execute(query, (count,))]

    def close(self):
        self.db.close()
