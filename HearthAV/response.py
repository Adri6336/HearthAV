#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Optional same-account containment for a freshly confirmed download.

Monitors remain read-only over downloads. A separate same-account job
rechecks evidence, from the managed timer, relay or guided desktop monitor.
No arbitrary process control, deletion or permanent stop.
"""
from contextlib import closing, contextmanager, ExitStack
import errno
import fcntl
import grp
import json
import pwd
import os
from pathlib import Path
import re
import select
import signal
import sqlite3
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import decisions
import events
import guard
import ledger
import notify
import preferences
import resume
import scanner
import vault

# Only the installed per-user desktop can use its own live monitor as the
# authority. A source checkout, Steam container or managed system cannot.
DESKTOP = scanner.DESKTOP_INSTALL and notify.PREVIEW and not notify.MANAGED
TTL = 180
LIMIT = 8
PAUSE = 5
RECHECK = 15
START_BYTES = 2 * 1024**3
RESERVE_BYTES = 512 * 1024**2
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


def setup_pending():
    """Setup holds the new marker until installation and settings are committed."""
    try:
        with scanner.regular(scanner.HERE / ".desktop-install") as marker:
            fcntl.flock(marker, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        return False
    return False


def _desktop_status():
    """Require this verifier's own live parent and a verified private status."""
    if not DESKTOP or guard.managed_generation() or os.getppid() <= 1 or setup_pending():
        raise ValueError("Unrecognized desktop monitor")
    status = events.monitor_status()
    audit = status.get("audit")
    if (not status.get("active") or status.get("pid") != os.getppid()
            or status.get("phase") != "Monitoring" or not status.get("engine")
            or status.get("on_demand") or status.get("config_error") or status.get("xdg_changed")
            or not isinstance(audit, dict) or audit.get("valid") is not True
            or not scanner.current_definitions(status.get("db_time"))):
        raise ValueError("Desktop scanner is not ready for automatic responses")
    return status


def _ready():
    if DESKTOP:
        _desktop_status()
        return True
    return guard.readiness(guard.health()) == "ready"


def _desktop_binding(pid, ident, sha, tag, database):
    return ledger.digest([guard.RELEASE, pid, ident, sha, tag, database,
                          scanner.stamp((scanner.HERE / ".desktop-install").lstat())])


class DesktopVerifier:
    """One short-lived, independent scanner at a time, only after a match."""
    def __init__(self):
        self.child = None
        self.launched = 0
        self.deadline = 0

    def tick(self, request, log):
        if self.child is not None:
            result = self.child.poll()
            if result is None:
                if time.monotonic() > self.deadline:
                    self.child.terminate()
                return
            self.child = None
            if result:
                log.emit("limit", "Automatic response",
                         "Couldn’t confirm a response. Keep the download closed and check Activity.")
        if not DESKTOP or request <= self.launched:
            return
        self.launched = request
        if headroom() < START_BYTES:
            log.emit("limit", "Automatic response",
                     "Not enough free memory for a second scan. Keep the download closed and check Activity.")
            return
        try:
            self.child = subprocess.Popen(
                ["/usr/bin/python3", "-IBS", str(scanner.HERE / "response.py")], cwd="/",
                env={"HOME": str(scanner.HOME), "PATH": "/usr/bin:/bin"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.deadline = time.monotonic() + TTL + 30
        except OSError:
            log.emit("error", "Automatic response", "Couldn’t start the independent download check.")

    def close(self):
        if self.child is None:
            return
        try:
            self.child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            self.child.terminate()
            try:
                self.child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
        self.child = None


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


def _different_file(db, ident, sha, tag):
    """Check a consumed request against the verified journal within one rate window."""
    for (data,) in db.execute(
        """SELECT data FROM activity WHERE action='response_requested' AND actor='automatic'
           ORDER BY seq DESC LIMIT ?""", (LIMIT,)
    ):
        record = json.loads(data)
        if record.get("event_id") == ident:
            previous = record.get("file_identity")
            # The device/inode pair survives a restore. A metadata-only change
            # or a legacy request without this field cannot trigger another pause.
            return (isinstance(previous, str) and DIGEST.fullmatch(previous) is not None
                    and previous != ledger.digest([ident, sha, *tag[:2]]))
    return False


def request(log, path, sha, reason, options, *, scan_tag=None, scan_db=None):
    """Called only for an unsuppressed live strong signature, after a stable scan."""
    if not eligible(path, sha, reason):
        return 0
    if scan_tag is not None and scanner.stamp(path.lstat()) != scan_tag:
        return 0
    generation = guard.managed_generation()
    if (generation or DESKTOP) and (not scan_tag or not scan_db or scanner.database_stamp() != scan_db):
        raise ValueError("Missing or changed scan evidence")
    now = int(time.time())
    name = os.fsencode(path)
    key = decisions.key("match", name, reason, sha)
    with log.lock, log.db as db:
        if not log.begin_verified()["valid"]:
            return 0
        db.execute(
            """CREATE TABLE IF NOT EXISTS responses (
            event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
            created INTEGER, policy TEXT, claimed INTEGER NOT NULL DEFAULT 0)"""
        )
        db.execute("DELETE FROM responses WHERE created < ?", (now - 86400,))
        row = db.execute(
            """SELECT e.id,e.at,r.claimed FROM events e LEFT JOIN responses r ON r.event_id=e.id
               WHERE e.level='match' AND e.path=? AND e.sha=? AND e.reason=? AND e.safety_key=?
               AND e.at BETWEEN ? AND ? AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=e.safety_key)
               ORDER BY e.id DESC LIMIT 1""",
            (name, sha, reason, key, now - 86400, now),
        ).fetchone()
        if not row or not preferences.verified_response(db, options, path):
            return 0
        ident, observed, claimed = row
        # The alert history coalesces identical detections for a day. A fresh
        # live scan can renew expired evidence, or a consumed request for a
        # different file. Never extend an old event or duplicate pending work.
        renew = observed < now - TTL
        if not renew and claimed is not None:
            if not claimed or scan_tag is None or not _different_file(db, ident, sha, scan_tag):
                return 0
            renew = True
        # A coalesced match may precede a different request the relay
        # already processed. Allocate a fresh event above its cursor in
        # this transaction, only on the same evidence as other renewals.
        if not renew and db.execute("SELECT 1 FROM responses WHERE event_id>? LIMIT 1", (ident,)).fetchone():
            renew = True
        if renew and scan_tag is None:
            return 0
        if (
            db.execute("SELECT count(*) FROM responses WHERE created>=?", (now - TTL,)).fetchone()[0]
            >= LIMIT
        ):
            ledger.add(db, "response_rate_limited", "automatic", event_id=ident)
            if generation or DESKTOP:
                events.append_event(db, now, "limit", name,
                                    "Automatic verification rate limit reached. Leave closed and rescan.", "", None)
            return 0
        if renew:
            ident = events.append_event(db, now, "match", name, reason, sha, key)
        inserted = db.execute(
            "INSERT OR IGNORE INTO responses(event_id,created,policy) VALUES(?,?,?)",
            (ident, now, ledger.digest(options)),
        ).rowcount
        if inserted:
            fields = {}
            if scan_tag is not None:
                fields["file_identity"] = ledger.digest([ident, sha, *scan_tag[:2]])
            if DESKTOP:
                fields["desktop_scan"] = _desktop_binding(os.getpid(), ident, sha, scan_tag, scan_db)
            if generation:
                fields["scan_binding"] = ledger.digest([generation, ident, sha, scan_tag, scan_db])
            ledger.add(db, "response_requested", "automatic", event_id=ident, **fields)
            log.require_current_history()
            return ident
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


def private_group(fd, st):
    """Allow the account's own user-private group, never a shared group or ACL."""
    try:
        owner = pwd.getpwuid(st.st_uid)
        group = grp.getgrgid(st.st_gid)
        if (owner.pw_gid != st.st_gid or group.gr_name != owner.pw_name
                or set(group.gr_mem) - {owner.pw_name}
                or any(p.pw_uid != st.st_uid and p.pw_gid == st.st_gid for p in pwd.getpwall())):
            return False
        try:
            os.getxattr(fd, "system.posix_acl_access")
        except OSError as exc:
            return exc.errno == errno.ENODATA
    except (OSError, KeyError):
        pass
    return False


def binding(path, sha):
    with scanner.regular(path) as fd:
        st = os.fstat(fd)
        if (
            st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_mode & 0o7002
            or (st.st_mode & 0o020 and not private_group(fd, st))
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


def eligible_image(proc, path, identity):
    state = (proc / "stat").read_bytes().rsplit(b") ", 1)[-1].split()[0]
    return state in (b"R", b"S") and same_image(proc, path, identity)


class ResumeError(OSError):
    pass


@contextmanager
def watchdog(pidfds):
    """A clean interpreter owns only the rescue pipe and the selected pidfds."""
    helper = str(Path(__file__).resolve().with_name("resume.py"))
    with subprocess.Popen(["/usr/bin/python3", "-IBS", helper, *map(str, pidfds)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          pass_fds=pidfds, close_fds=True, bufsize=0, cwd="/", env={}) as child:
        try:
            if not select.select([child.stdout], [], [], 2)[0] or child.stdout.read(1) != b"R":
                raise OSError("Pause watchdog unavailable")
            yield child.stdin
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=resume.RESCUE_SECONDS + 1)
            except subprocess.TimeoutExpired:
                child.kill()
                raise ResumeError("Pause watchdog did not exit") from None


@contextmanager
def pause_matching(path, identity, seconds=PAUSE):
    """Share one pause window across independently rechecked, pinned processes."""
    with ExitStack() as stack:
        targets = []
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            for proc in Path("/proc").iterdir():
                if not proc.name.isdecimal() or int(proc.name) in (1, os.getpid(), os.getppid()):
                    continue
                try:
                    if not same_image(proc, path, identity) or not eligible_image(proc, path, identity):
                        continue
                    fd = os.pidfd_open(int(proc.name))
                    stack.callback(os.close, fd)
                    targets.append((proc, fd))
                    if len(targets) >= resume.MAX_IMAGES:
                        break
                except (OSError, IndexError):
                    continue
        if not targets:
            yield 0
            return
        try:
            control = stack.enter_context(watchdog(tuple(fd for _, fd in targets)))
        except OSError:
            yield 0
            return
        stopped = []
        deadline = time.monotonic() + 0.5
        try:
            for index, (proc, fd) in enumerate(targets):
                try:
                    if not eligible_image(proc, path, identity):
                        continue
                    if time.monotonic() >= deadline or control.write(bytes([index])) != 1:
                        break
                    if time.monotonic() >= deadline:
                        break
                    signal.pidfd_send_signal(fd, signal.SIGSTOP)
                    stopped.append(fd)
                    if not same_image(proc, path, identity):
                        signal.pidfd_send_signal(fd, signal.SIGCONT)
                        stopped.pop()
                except (OSError, IndexError):
                    continue
            until = time.monotonic() + seconds
            yield len(stopped)
            if stopped:
                time.sleep(max(0., until - time.monotonic()))
        finally:
            # The only user choice is a brief pause. Resume even on a
            # successful quarantine. Let the watchdog retry on any failure.
            resumed = True
            for fd in stopped:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                except OSError:
                    resumed = False
            if not resumed:
                raise ResumeError("Could not confirm process resume")
            try:
                control.write(resume.DONE)
            except BrokenPipeError:
                pass


def confirm_scan(db, ident, sha, tag, engine):
    """A fresh check may not transfer a request to a replacement with the same bytes."""
    generation = guard.managed_generation()
    for (data,) in db.execute(
        """SELECT data FROM activity WHERE action='response_requested' AND actor='automatic'
           ORDER BY seq DESC LIMIT ?""", (LIMIT,)
    ):
        record = json.loads(data)
        if record.get("event_id") != ident:
            continue
        if "file_identity" in record and record["file_identity"] != ledger.digest([ident, sha, *tag[:2]]):
            raise ValueError("Replaced download")
        if DESKTOP or "desktop_scan" in record:
            status = _desktop_status()
            if (engine.db != scanner.database_stamp() or engine.info["database"] != status.get("database")
                    or record.get("desktop_scan") != _desktop_binding(os.getppid(), ident, sha, tag, engine.db)):
                raise ValueError("Desktop monitor, definitions or scanned file changed")
        if generation is not None or "scan_binding" in record:
            if (not generation or not guard.managed_lease(generation)
                    or engine.db != scanner.database_stamp()
                    or record.get("scan_binding") != ledger.digest([generation, ident, sha, tag, engine.db])):
                raise ValueError("Policy, definitions or scanned file changed")
        return
    raise ValueError("No verified scan request")


def confirm(db, ident, options, expected):
    """Caller holds a verified writer transaction."""
    if (
        not preferences.verified_response(db, options, expected[0])
        or not _ready()
        or evidence(db, ident, options) != expected
    ):
        raise ValueError("State changed while verifying")


def _monitor_ready(health, status):
    """A recent heartbeat can retain the previous engine during a reload."""
    return (status.get("phase") == "Monitoring" and status.get("engine")
            and not status.get("xdg_changed") and guard.readiness(health) == "ready"
            and not notify.issues(health, status, int(time.time())))


class OnDemand(ExitStack):
    """One cold job. Select the verifier before doing anything to a file."""
    def __init__(self):
        super().__init__()
        self.daily = self.daily_factory = self.full = None
        self.manifest = None

    def _installed(self):
        check = guard.verify()
        health = guard.health()
        status = notify.load(scanner.STATE / "status.json")
        if (not check["ok"] or not check.get("manifest") or
                self.manifest is not None and check["manifest"] != self.manifest or
                not _monitor_ready(health, status)):
            raise ValueError("Unverified on-demand response")
        self.manifest = check["manifest"]
        return status

    def _current(self):
        status = self._installed()
        engine = self.daily or self.full
        if (engine.info["database"] != status.get("database") or
                engine.db != scanner.database_stamp() or engine.proc.poll() is not None or
                engine.sock.fileno() < 0):
            raise ValueError("Independent verifier or definitions changed")
        if self.daily:
            self.daily.current()

    def inspect(self, original, options):
        path, sha, reason = original
        if notify.MANAGED:
            if self.daily is not None:
                # Never use an engine switch to bypass a stale worker, guard
                # or package check between files in the same claimed batch.
                self._current()
            else:
                self._installed()
        if (self.full is None and notify.MANAGED and guard.managed_generation() is None
                and options["auto_quarantine"] and not options["pause_process"]):
            factory = None
            if scanner.daily_candidate(sha, reason):
                factory = scanner.DailyEngine
            elif scanner.daily_pattern_candidate(sha, reason):
                factory = scanner.DailyPatternEngine
            if self.daily is not None and factory is not self.daily_factory:
                self.close()
                self.daily = self.daily_factory = None
                self._installed()
            candidate = None
            try:
                if self.daily is None and factory is not None:
                    self.daily = self.enter_context(factory())
                    self.daily_factory = factory
                # Bind each request separately, even when the engine is reused.
                if self.daily and self.daily.supports(sha, reason):
                    hits, actual, tag = scanner.inspect_file(path, self.daily)
                    if (tag and actual == sha and ("match", reason) in hits
                            and not scanner.incomplete(hits)):
                        candidate = hits, actual, tag
            except (ValueError, OSError, RuntimeError):
                # A narrow verifier cannot establish cleanliness or authorize
                # on a partial result. Re-run the ordinary full check below.
                pass
            if candidate:
                self._current()
                return self.daily, candidate, self._current
        if self.full is None:
            self.close()
            self.daily = self.daily_factory = None
            if notify.MANAGED:
                self._installed()
            self.full = self.enter_context(scanner.Engine())
        if notify.MANAGED:
            self._current()
        return self.full, scanner.inspect_file(path, self.full), self._current if notify.MANAGED else None


def handle(log, engine, ident, *, current=None):
    options = preferences.read(log)
    if not (options["pause_process"] or options["auto_quarantine"]):
        raise ValueError("Response disabled")
    if current:
        if not options["auto_quarantine"]:
            raise ValueError("Automatic quarantine disabled")
        current()
    original = evidence(log.db, ident, options)
    path, sha, reason = original
    if isinstance(engine, OnDemand):
        engine, (hits, actual, tag), current = engine.inspect(original, options)
    else:
        hits, actual, tag = scanner.inspect_file(path, engine)
    if not scanner.current_definitions(engine.info.get("db_time")):
        raise ValueError("Stale definitions")
    if (
        not tag
        or actual != sha
        or ("match", reason) not in hits
        or scanner.incomplete(hits)
    ):
        raise ValueError("Independent scan did not confirm this exact signature")
    identity, native = binding(path, sha)
    if scanner.stamp(identity) != tag:
        raise ValueError("Changed after scan")

    def authorize(db):
        confirm(db, ident, options, original)
        confirm_scan(db, ident, sha, tag, engine)
        if current:
            current()
        if not scanner.current_definitions(engine.info.get("db_time")):
            raise ValueError("Stale definitions")
        # A vault transaction has its own connection. It must still be
        # acting on the same private history that supplied the request.
        log.require_current_history()

    pause = options["pause_process"] and native
    with log.lock, log.db as db:
        if not log.begin_verified()["valid"]:
            raise ValueError("Unverified response")
        authorize(db)
        # The directory lock serializes verifiers. Consume this ID only after
        # scanning, before the first possible action. A dead verifier cannot
        # strand the rest of its batch or force a duplicate pause.
        if not db.execute("UPDATE responses SET claimed=1 WHERE event_id=? AND claimed=0", (ident,)).rowcount:
            raise ValueError("Response already consumed")
        if pause:
            ledger.add(db, "pause_requested", "automatic", event_id=ident)
        log.require_current_history()

    paused = 0
    resume_failed = False
    try:
        with ExitStack() as active:
            def start_pause():
                nonlocal paused
                log.require_current_history()
                paused = active.enter_context(pause_matching(path, identity))

            if options["auto_quarantine"]:
                # Complete hashing and durable preparation before the pause.
                # Hold the pause through the rename and final audit commit.
                vault.isolate(path, sha, actor="automatic", authorize=authorize, verified_stamp=tag,
                              before_move=start_pause if pause else None, event_id=ident)
            elif pause:
                start_pause()
    except ResumeError:
        resume_failed = bool(paused)
        raise
    finally:
        if options["pause_process"]:
            if resume_failed:
                outcome = "pause_unconfirmed"
            elif not paused:
                outcome = "pause_skipped"
            else:
                outcome = "pause_resumed"
            log.record(outcome, "automatic", event_id=ident, processes=paused)
    if options["auto_quarantine"]:
        log.record("response_quarantined", "automatic", event_id=ident)
    if DESKTOP and (options["auto_quarantine"] or paused):
        detail = "Two independent scans matched. "
        if options["auto_quarantine"]:
            detail += "Moved to quarantine. Review before using Restore in Activity. "
        if paused:
            detail += f"Paused and resumed {paused} matching " + ("app." if paused == 1 else "apps.")
        log.emit("change", path, detail.strip())


def pending(log, remaining):
    with log.db as db:
        db.execute("BEGIN")
        if not log.verify_snapshot()["valid"] or not _ready():
            raise ValueError("Unverified response queue")
        now = int(time.time())
        ids = [r[0] for r in db.execute(
            """SELECT event_id FROM responses WHERE claimed=0
               AND created BETWEEN ? AND ? ORDER BY event_id LIMIT ?""",
            (now - TTL, now, remaining),
        )]
        return ids


def drain(log, engine, ids, current=None):
    remaining = LIMIT
    failed = False
    while ids:
        for ident in ids:
            try:
                handle(log, engine, ident, current=current)
            except (ValueError, OSError, RuntimeError, sqlite3.Error, RecursionError):
                failed = True
                with log.db as db:
                    if not log.begin_verified()["valid"]:
                        raise ValueError("Unverified response queue")
                    db.execute("UPDATE responses SET claimed=1 WHERE event_id=?", (ident,))
                    ledger.add(db, "response_skipped", "automatic", event_id=ident)
                    if DESKTOP or guard.managed_generation():
                        item = db.execute("SELECT path FROM events WHERE id=?", (ident,)).fetchone()
                        if item:
                            events.append_event(db, int(time.time()), "limit", item[0],
                                                "Response unconfirmed. Check the vault and rescan before use.",
                                                "", None)
        remaining -= len(ids)
        if not remaining:
            break
        if current:
            current()
        # Pick up requests arriving during initialization or an earlier recheck.
        ids = pending(log, remaining)
    return 2 if failed else 0


@contextmanager
def exclusive():
    """One independent engine per private state directory, warm or on demand."""
    fd = os.open(scanner.STATE, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def run():
    if DESKTOP:
        _desktop_status()
    with closing(events.Log()) as log, exclusive():
        ids = pending(log, LIMIT)
        if ids:
            with OnDemand() as engine:
                return drain(log, engine, ids)
        return 0


def managed_run():
    """A timer can drain opt-in responses while no desktop relay exists."""
    generation = guard.managed_generation()
    if not notify.MANAGED or not generation:
        raise ValueError("Managed enrollment required")
    launcher = guard.reader_launcher()
    if not launcher:
        raise ValueError("Missing managed scanner launcher")
    if os.readlink("/proc/self/exe") != launcher:
        # Use the installed reader and the existing independent response route.
        guard.verify_reader(launcher)
        os.execve(launcher, [launcher, "respond", "--managed"], {"PATH": "/usr/bin:/bin", "HOME": str(scanner.HOME)})
    with ExitStack() as stack:
        busy = False
        try:
            stack.enter_context(exclusive())
        except BlockingIOError:
            # A warm desktop verifier can legitimately own the lock for
            # hours. Check for missed deadlines without racing it for claims.
            busy = True
        log = stack.enter_context(closing(events.Log()))
        if not log.db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='responses'").fetchone():
            return 0
        if not log.db.execute("SELECT 1 FROM responses WHERE claimed=0 LIMIT 1").fetchone():
            return 0
        with log.db as db:
            if not log.begin_verified()["valid"]:
                raise ValueError("Unverified response queue")
            now = int(time.time())
            if busy:
                expired = db.execute("SELECT 1 FROM responses WHERE claimed=0 AND created<? LIMIT 1",
                                     (now - TTL,)).fetchone()
                return 2 if expired else 0
            for ident, name in db.execute(
                """SELECT event_id,path FROM responses JOIN events ON events.id=event_id
                   WHERE claimed=0 AND created<? ORDER BY event_id LIMIT ?""", (now - TTL, LIMIT)
            ).fetchall():
                db.execute("UPDATE responses SET claimed=1 WHERE event_id=?", (ident,))
                ledger.add(db, "response_expired", "automatic", event_id=ident)
                events.append_event(db, now, "limit", name,
                                    "Verification expired. Leave this file closed and rescan it.", "", None)
        # The first successful timer run is part of boot admission. Fresh
        # requests must remain pending until the independent lease exists.
        if not guard.managed_lease(generation):
            return 0
        with OnDemand() as engine:
            return drain(log, engine, pending(log, LIMIT))


def headroom():
    """Available physical RAM capped by each visible cgroup v2 ancestor."""
    return _memory_headroom(manual=False) or 0


def manual_headroom():
    """Estimate room for a second full scan. Unknown is distinct from zero."""
    return _memory_headroom(manual=True)


def _memory_headroom(*, manual):
    try:
        fields = next(row.split() for row in Path("/proc/meminfo").read_text().splitlines()
                      if row.startswith("MemAvailable:"))
        if len(fields) != 3 or fields[2] != "kB":
            return None
        free = int(fields[1]) * 1024
        if free < 0:
            return None
        group = next((row[3:] for row in Path("/proc/self/cgroup").read_text().splitlines()
                      if row.startswith("0::")), None)
        root = Path("/sys/fs/cgroup")
        if group is None or not (root / "cgroup.controllers").is_file():
            # Cgroup v1 / OpenRC / containers without v2 controllers still report
            # physical MemAvailable; fall back to physical free RAM instead of 0.
            return free
        relative = Path(group).relative_to("/")
        if ".." in relative.parts or len(relative.parts) > 64:
            return None
        level = root / relative
        while True:
            # A machine-wide v2 root has no memory.max. A namespace root can.
            if (level / "memory.max").is_file():
                used = int((level / "memory.current").read_text())
                if used < 0:
                    return None
                for name in (("memory.max",) if manual else ("memory.high", "memory.max")):
                    limit = (level / name).read_text().strip()
                    if limit != "max":
                        remaining = int(limit) - used
                        if manual and remaining < free:
                            # A soft throttle or a large file cache alone should
                            # not prevent a requested scan. Exclude tmpfs/shmem.
                            stats = dict(line.split() for line in (level / "memory.stat").read_text().splitlines())
                            cache = int(stats["file"]) - int(stats["shmem"])
                            remaining += min(used, max(0, cache))
                        free = min(free, remaining)
            elif level != root:
                # A service below a slice without delegated accounting may
                # only have limits at its ancestors; keep walking up if subtree_control
                # is unreadable or does not delegate memory to this child.
                try:
                    sub = (level.parent / "cgroup.subtree_control").read_text().split()
                except OSError:
                    sub = ()
                if "memory" in sub and (level / "memory.current").is_file():
                    return None
            if level == root:
                return max(0, free)
            level = level.parent
    except (OSError, ValueError, KeyError, StopIteration):
        return None


def warm_status(ready):
    events.save("responder.json", dict(ready=ready, pid=os.getpid(), updated=int(time.time()), **guard.heartbeat()))


class DefinitionsChanged(ValueError):
    """Reload promptly on an update, without tight retries on other failures."""


def warm(read_fd, write_fd):
    """Private one-byte wakeups. The queue alone supplies candidates for verification."""
    poll = select.poll()
    poll.register(read_fd, select.POLLIN)
    engine = None
    manifest = None

    def current(minimum=RESERVE_BYTES):
        nonlocal manifest
        if any(mask & (select.POLLERR | select.POLLHUP | select.POLLNVAL)
               for _, mask in poll.poll(0)):
            raise ValueError("Desktop relay disconnected")
        if headroom() < minimum:
            raise ValueError("Low available memory")
        health = guard.health()
        status = notify.load(scanner.STATE / "status.json")
        protections = status.get("protections")
        if (not _monitor_ready(health, status) or not isinstance(protections, dict)
                or protections.get("auto_quarantine") is not True):
            raise ValueError("Independent response unavailable")
        check = guard.verify()
        if not check["ok"] or not check.get("manifest") or manifest is not None and check["manifest"] != manifest:
            raise ValueError("Managed installation changed")
        manifest = check["manifest"]
        if engine is not None:
            if scanner.database_stamp() != engine.db:
                raise DefinitionsChanged("Independent definitions changed")
            if engine.info["database"] != status.get("database"):
                raise ValueError("Independent and monitor definition versions differ")
            if not scanner.current_definitions(engine.info.get("db_time")):
                raise ValueError("Expired definitions")
            if engine.sock.fileno() < 0 or engine.proc.poll() is not None:
                raise ValueError("Independent engine exited")

    def loading():
        current()
        if not preferences.read(log)["auto_quarantine"]:
            raise ValueError("Automatic quarantine disabled")

    with closing(events.Log()) as log, exclusive():
        try:
            warm_status(False)
            current(START_BYTES)
            if not preferences.read(log)["auto_quarantine"]:
                return 2
            with scanner.Engine(startup_check=loading) as engine:
                while True:
                    current()
                    if not preferences.read(log)["auto_quarantine"]:
                        return 0
                    warm_status(True)
                    if not poll.poll(RECHECK * 1000):
                        continue
                    command = os.read(read_fd, 1)
                    if not command:
                        return 0
                    if command != b"R":
                        return 2
                    current()
                    if not preferences.read(log)["auto_quarantine"]:
                        return 0
                    result = drain(log, engine, pending(log, LIMIT), current)
                    os.write(write_fd, b"0" if result else b"1")
        finally:
            warm_status(False)


if __name__ == "__main__":
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit(2)
    os.umask(0o077)
    try:
        if sys.argv[1:] == ["--managed"]:
            sys.exit(managed_run())
        if len(sys.argv) == 1:
            sys.exit(run())
        if (sys.argv[1:] == ["--warm"] and Path(__file__).resolve() == Path("/usr/lib/hearthav/response.py")
                and all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1))):
            sys.exit(warm(0, 1))
        sys.exit(2)
    except DefinitionsChanged:
        sys.exit(notify.RELOAD)
    except (OSError, RuntimeError, ValueError, sqlite3.Error, RecursionError):
        sys.exit(2)
