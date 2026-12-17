#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Optional same-account containment for a freshly confirmed download.

The boot monitor remains read-only over downloads. A desktop job independently
rechecks evidence. No arbitrary process control, deletion or permanent stop.
"""
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import events
import guard
import ledger
import preferences
import scanner
import vault

TTL = 180
LIMIT = 8
PAUSE = 5
DIGEST = re.compile("[a-f0-9]{64}")
RULE = re.compile(r"ClamAV · (?!Heuristics\.|PUA\.)[A-Za-z0-9_.:-]{1,180}")
ARCHIVES = {
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".xz",
    ".rar",
    ".iso",
    ".img",
    ".vmdk",
    ".qcow2",
    ".deb",
    ".rpm",
    ".zst",
}


def eligible(path, sha, reason):
    return (
        type(sha) is str
        and DIGEST.fullmatch(sha)
        and RULE.fullmatch(reason)
        and path.is_absolute()
        and ".." not in path.parts
        and scanner.response_root() in path.parents
        and path.suffix.lower() not in ARCHIVES
    )


def request(log, path, sha, reason, options):
    """Called only for an unsuppressed live strong signature, after a stable scan."""
    if not eligible(path, sha, reason):
        return 0
    now = int(time.time())
    with log.lock, log.db as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """CREATE TABLE IF NOT EXISTS responses (
            event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
            created INTEGER, policy TEXT, claimed INTEGER NOT NULL DEFAULT 0)"""
        )
        db.execute("DELETE FROM responses WHERE created < ?", (now - 86400,))
        row = db.execute(
            """SELECT id FROM events WHERE level='match' AND path=? AND sha=? AND reason=?
                         AND at BETWEEN ? AND ? AND NOT EXISTS
                         (SELECT 1 FROM approvals WHERE key=events.safety_key)
                         ORDER BY id DESC LIMIT 1""",
            (os.fsencode(path), sha, reason, now - TTL, now),
        ).fetchone()
        if not row or not preferences.allows_response(db, options, path):
            return 0
        if (
            db.execute("SELECT count(*) FROM responses WHERE created>=?", (now - TTL,)).fetchone()[0]
            >= LIMIT
        ):
            ledger.add(db, "response_rate_limited", "automatic", event_id=row[0])
            return 0
        inserted = db.execute(
            "INSERT OR IGNORE INTO responses(event_id,created,policy) VALUES(?,?,?)",
            (row[0], now, ledger.digest(options)),
        ).rowcount
        if inserted:
            ledger.add(db, "response_requested", "automatic", event_id=row[0])
            return row[0]
        return 0


def evidence(db, ident, options):
    now = int(time.time())
    row = db.execute(
        """SELECT e.path,e.sha,e.reason FROM responses r JOIN events e ON e.id=r.event_id
        WHERE e.id=? AND e.level='match' AND r.policy=? AND r.created BETWEEN ? AND ?
        AND e.at BETWEEN ? AND ? AND NOT EXISTS(SELECT 1 FROM approvals WHERE key=e.safety_key)""",
        (ident, ledger.digest(options), now - TTL, now, now - TTL, now),
    ).fetchone()
    if not row:
        raise ValueError("No current, unapproved signature match")
    path, sha, reason = Path(os.fsdecode(row[0])), row[1], row[2]
    if not eligible(path, sha, reason):
        raise ValueError("Not eligible for a response")
    return path, sha, reason


def binding(path, sha):
    with scanner.regular(path) as fd:
        st = os.fstat(fd)
        if (
            st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_mode & 0o7022
            or not 0 < st.st_size <= scanner.LIMIT
            or scanner.digest(fd, st.st_size) != sha
            or scanner.stamp(st) != scanner.stamp(os.fstat(fd))
            or scanner.stamp(st) != scanner.stamp(path.lstat())
        ):
            raise ValueError("Unstable or shared download")
        return st, os.pread(fd, 4, 0) == b"\x7fELF"


def same_image(proc, path, identity):
    if (
        proc.stat().st_uid != os.getuid()
        or os.readlink(proc / "exe") != str(path)
        or scanner.stamp((proc / "exe").stat()) != scanner.stamp(identity)
    ):
        return False
    details = (proc / "status").read_bytes().splitlines()
    ids = next((row.split()[1:] for row in details if row.startswith(b"Uid:")), [])
    return ids == [str(os.getuid()).encode()] * 4 and any(
        row.startswith(b"TracerPid:") and row.split()[1:] == [b"0"] for row in details
    )


def timed_pause(pidfd, proc, path, identity, seconds=PAUSE):
    """Pin the PID. An independent timeout also resumes on a responder crash."""
    if not same_image(proc, path, identity):
        return False
    state = (proc / "stat").read_bytes().rsplit(b") ", 1)[-1].split()[0]
    if state not in (b"R", b"S"):
        return False
    # The single-threaded desktop job forks only a timer holding the pidfd.
    read, write = os.pipe()
    try:
        child = os.fork()
        if child == 0:
            try:
                import select

                os.close(write)
                if not select.select([read], [], [], seconds + 1)[0] or os.read(read, 1) != b"1":
                    signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            finally:
                os._exit(0)
        os.close(read)
        read = -1
        try:
            if not same_image(proc, path, identity):
                return False
            signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
            try:
                if not same_image(proc, path, identity):
                    return False
                time.sleep(seconds)
                return True
            finally:
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
        finally:
            try:
                os.write(write, b"1")
            except BrokenPipeError:
                pass
            os.waitpid(child, 0)
    finally:
        if read != -1:
            os.close(read)
        os.close(write)


def pause_one(path, identity):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return False
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal() or int(proc.name) in (1, os.getpid(), os.getppid()):
            continue
        try:
            if not same_image(proc, path, identity):
                continue
            fd = os.pidfd_open(int(proc.name))
            try:
                return timed_pause(fd, proc, path, identity)
            finally:
                os.close(fd)
        except (OSError, IndexError):
            continue
    return False


def confirm(db, ident, options, expected):
    if (
        not preferences.allows_response(db, options, expected[0])
        or guard.readiness(guard.health()) != "ready"
        or evidence(db, ident, options) != expected
    ):
        raise ValueError("State changed while verifying")


def handle(log, engine, ident):
    options = preferences.read(log)
    if not (options["pause_process"] or options["auto_quarantine"]):
        raise ValueError("Response disabled")
    original = evidence(log.db, ident, options)
    path, sha, reason = original
    if not -3600 <= time.time() - engine.info["db_time"] < scanner.STALE:
        raise ValueError("Stale definitions")
    hits, actual, tag = scanner.inspect_file(path, engine)
    if (
        not tag
        or actual != sha
        or ("match", reason) not in hits
        or any(level in ("error", "limit") for level, _ in hits)
    ):
        raise ValueError("Independent scan did not confirm this exact signature")
    identity, native = binding(path, sha)
    if scanner.stamp(identity) != tag:
        raise ValueError("Changed after scan")
    with log.lock, log.db as db:
        db.execute("BEGIN IMMEDIATE")
        confirm(db, ident, options, original)
        if options["pause_process"] and native:
            ledger.add(db, "pause_requested", "automatic", event_id=ident)
    if options["pause_process"] and native:
        paused = pause_one(path, identity)
        log.record("pause_resumed" if paused else "pause_skipped", "automatic", event_id=ident)
    if options["auto_quarantine"]:
        # Recheck the decision inside the vault transaction, so an approval can cancel the move.
        vault.isolate(
            path, sha, actor="automatic", authorize=lambda db: confirm(db, ident, options, original)
        )
        log.record("response_quarantined", "automatic", event_id=ident)
    elif not native:
        log.record("pause_skipped", "automatic", event_id=ident)


def claim(log, remaining):
    with log.db as db:
        db.execute("BEGIN IMMEDIATE")
        if not log.verify_snapshot()["valid"] or guard.readiness(guard.health()) != "ready":
            raise ValueError("Unverified response queue")
        now = int(time.time())
        ids = [r[0] for r in db.execute(
            """SELECT event_id FROM responses WHERE claimed=0
               AND created BETWEEN ? AND ? ORDER BY event_id LIMIT ?""",
            (now - TTL, now, remaining),
        )]
        db.executemany("UPDATE responses SET claimed=1 WHERE event_id=?", [(i,) for i in ids])
        return ids


def run():
    log = events.Log()
    try:
        remaining = LIMIT
        ids = claim(log, remaining)
        failed = False
        if ids:
            with scanner.Engine() as engine:
                while ids:
                    for ident in ids:
                        try:
                            handle(log, engine, ident)
                        except (ValueError, OSError, RuntimeError, sqlite3.Error, RecursionError):
                            failed = True
                            log.record("response_skipped", "automatic", event_id=ident)
                    # Include new requests received during signature load or a
                    # previous recheck, without keeping another resident engine.
                    remaining -= len(ids)
                    ids = claim(log, remaining) if remaining else []
        return 2 if failed else 0
    finally:
        log.close()


if __name__ == "__main__":
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit(2)
    os.umask(0o077)
    try:
        sys.exit(run())
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        sys.exit(2)
