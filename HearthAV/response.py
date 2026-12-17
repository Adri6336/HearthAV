#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Optional same-account containment for a freshly confirmed download.

The boot monitor remains read-only over downloads. A desktop job independently
rechecks evidence. No arbitrary process control, deletion or permanent stop.
"""
from contextlib import closing, contextmanager, ExitStack
import fcntl
import os
from pathlib import Path
import re
import select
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
import notify
import preferences
import scanner
import vault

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


def resume_watch(read, pidfd, seconds):
    # Do not start the rescue deadline while the parent is still checking
    # the executable. EOF before arming means it never sent a stop.
    if os.read(read, 1) != b"A":
        return
    if not select.select([read], [], [], seconds + 1)[0] or os.read(read, 1) != b"1":
        signal.pidfd_send_signal(pidfd, signal.SIGCONT)


def timed_pause(pidfd, proc, path, identity, seconds=PAUSE, *, during=None):
    """Pin the PID. An independent timeout also resumes on a responder crash."""
    def eligible_now():
        return (same_image(proc, path, identity)
                and (proc / "stat").read_bytes().rsplit(b") ", 1)[-1].split()[0] in (b"R", b"S"))

    if not eligible_now():
        return False
    # The single-threaded desktop job forks only a timer holding the pidfd.
    read, write = os.pipe()
    try:
        child = os.fork()
        if child == 0:
            try:
                os.close(write)
                resume_watch(read, pidfd, seconds)
            finally:
                os._exit(0)
        os.close(read)
        read = -1
        resume_needed = False
        try:
            deadline = time.monotonic() + 0.5
            if not eligible_now() or time.monotonic() >= deadline:
                return False
            # Abandon a delayed signal rather than pausing without a live
            # watchdog. Allow the timer a full second beyond the normal pause.
            if os.write(write, b"A") != 1 or time.monotonic() >= deadline:
                return False
            signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
            resume_needed = True
            try:
                stopped = time.monotonic()
                if stopped >= deadline or not same_image(proc, path, identity):
                    return False
                if during is not None:
                    during()
                time.sleep(max(0., stopped + seconds - time.monotonic()))
                return True
            finally:
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                resume_needed = False
        finally:
            try:
                # A failed direct resume leaves the watchdog armed.
                os.write(write, b"0" if resume_needed else b"1")
            except BrokenPipeError:
                pass
            os.waitpid(child, 0)
    finally:
        if read != -1:
            os.close(read)
        os.close(write)


def pause_one(path, identity, *, during=None):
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
                return timed_pause(fd, proc, path, identity, during=during)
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
                guard.readiness(health) != "ready" or notify.issues(health, status, int(time.time())) or
                status.get("xdg_changed") or not status.get("engine")):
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
        if (self.full is None and notify.MANAGED and options["auto_quarantine"]
                and not options["pause_process"]):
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
                            and not any(level in ("error", "limit") for level, _ in hits)):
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
    if not -3600 <= time.time() - engine.info["db_time"] < scanner.STALE:
        raise ValueError("Stale definitions")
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

    def authorize(db):
        confirm(db, ident, options, original)
        if current:
            current()

    moved = False

    def quarantine():
        nonlocal moved
        # Recheck policy inside the vault transaction, even during a pause.
        vault.isolate(path, sha, actor="automatic", authorize=authorize, verified_stamp=tag)
        moved = True
        log.record("response_quarantined", "automatic", event_id=ident)

    with log.lock, log.db as db:
        db.execute("BEGIN IMMEDIATE")
        authorize(db)
        if options["pause_process"] and native:
            ledger.add(db, "pause_requested", "automatic", event_id=ident)
    if options["pause_process"] and native:
        failures = []

        def during():
            # Preserve the resume outcome even on a failed move. Do not pass
            # a vault I/O error to the loop looking for a live process.
            try:
                quarantine()
            except (ValueError, OSError, RuntimeError, sqlite3.Error, RecursionError) as exc:
                failures.append(exc)

        paused = pause_one(path, identity, during=during if options["auto_quarantine"] else None)
        log.record("pause_resumed" if paused else "pause_skipped", "automatic", event_id=ident)
        if failures:
            raise failures[0]
    if options["auto_quarantine"] and not moved:
        quarantine()
    elif not options["auto_quarantine"] and not native:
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


def drain(log, engine, ids, current=None):
    remaining = LIMIT
    failed = False
    while ids:
        for ident in ids:
            try:
                handle(log, engine, ident, current=current)
            except (ValueError, OSError, RuntimeError, sqlite3.Error, RecursionError):
                failed = True
                log.record("response_skipped", "automatic", event_id=ident)
        remaining -= len(ids)
        if not remaining:
            break
        if current:
            current()
        # Pick up requests arriving during initialization or an earlier recheck.
        ids = claim(log, remaining)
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
    with closing(events.Log()) as log, exclusive():
        ids = claim(log, LIMIT)
        if ids:
            with OnDemand() as engine:
                return drain(log, engine, ids)
        return 0


def headroom():
    """Available physical RAM capped by each visible cgroup v2 ancestor."""
    try:
        fields = next(row.split() for row in Path("/proc/meminfo").read_text().splitlines()
                      if row.startswith("MemAvailable:"))
        if len(fields) != 3 or fields[2] != "kB":
            return 0
        free = int(fields[1]) * 1024
        group = next(row[3:] for row in Path("/proc/self/cgroup").read_text().splitlines()
                     if row.startswith("0::"))
        relative = Path(group).relative_to("/")
        if ".." in relative.parts or len(relative.parts) > 64:
            return 0
        root = Path("/sys/fs/cgroup")
        if not (root / "cgroup.controllers").is_file():
            return 0
        level = root / relative
        while True:
            # A machine-wide v2 root has no memory.max. A namespace root can.
            if (level / "memory.max").is_file():
                used = int((level / "memory.current").read_text())
                for name in ("memory.high", "memory.max"):
                    limit = (level / name).read_text().strip()
                    if limit != "max":
                        free = min(free, int(limit) - used)
            elif level != root:
                # A service below a slice without delegated accounting may
                # only have limits at its ancestors. Reject unreadable limits.
                if "memory" in (level.parent / "cgroup.subtree_control").read_text().split():
                    return 0
            if level == root:
                return max(0, free)
            level = level.parent
    except (OSError, ValueError, StopIteration):
        return 0


def warm_status(ready):
    events.save("responder.json", dict(ready=ready, pid=os.getpid(), updated=int(time.time())))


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
        if (guard.readiness(health) != "ready" or not status.get("engine")
                or status.get("xdg_changed") or not isinstance(protections, dict)
                or protections.get("auto_quarantine") is not True
                or notify.issues(health, status, int(time.time()))):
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
            if not -3600 <= time.time() - engine.info["db_time"] < scanner.STALE:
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
                    result = drain(log, engine, claim(log, LIMIT), current)
                    os.write(write_fd, b"0" if result else b"1")
        finally:
            warm_status(False)


if __name__ == "__main__":
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit(2)
    os.umask(0o077)
    try:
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
