#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Desktop relay. Independent of scanner modules and its decision API."""
import ctypes
import json
import select
import struct
import sys
from pathlib import Path
_HERE = Path(__file__).resolve().parent
_APP_ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
if __name__ == "__main__":
    sys.path.insert(0, str(_HERE))
    if (_APP_ROOT / "src").is_dir():
        for _sub in sorted((_APP_ROOT / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))
import guard
import voices
import os
import sqlite3
import stat
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager, suppress

STATE = Path.home()/".local/state/hearthav"
GUARD = Path("/run/hearthav-guard/health.json")
CURSOR = STATE/"relay.json"
INTERVAL = 900
ADVISORY_COOLDOWN = 180
FALLBACK = 10
MIN_INTERVAL = 0.5
LOADING = "Loading signatures"
MOVED_TO, DELETE_SELF, MOVE_SELF = 0x80, 0x400, 0x800
ONLYDIR, DONT_FOLLOW = 0x01000000, 0x02000000
EVENT = struct.Struct("iIII")
HERE = _APP_ROOT
MANAGED = Path(__file__).resolve() == Path("/usr/lib/hearthav/notify.py")
PREVIEW = Path(__file__).resolve() == Path.home()/".local/share/hearthav-desktop/notify.py"
# These fixed messages are also the entire vocabulary of the desktop helper.
# No paths, event IDs, untrusted text or executable arguments cross this boundary.
RETAINED = "Review retained and new activity after updating HearthAV."
CHECK_FIRST = "Keep new downloads closed. Open HearthAV to see what changed before relying on scans."
ACTIVITY = "Open Activity in HearthAV to see what happened."
NOTICES = {
    "Review activity": (False, "Open Activity to check the latest warning."),
    "Activity needs review": (False, ACTIVITY),
    "Startup settings changed": (False, ACTIVITY),
    "Browser extension updated": (False, ACTIVITY),
    "Firewall status changed": (False, ACTIVITY),
    "System activity logged": (False, ACTIVITY),
    "A check couldn’t finish": (False, ACTIVITY),
    "New security activity": (False, ACTIVITY),
    "Possible threat": (True, "Keep the file closed. Open Activity to review the warning."),
    "Major intrusion alert": (True, ""),  # Shared with immediate desktop alerts.
    "Protection or integrity check failed": (True, CHECK_FIRST),
    "Scanner heartbeat missing": (True, CHECK_FIRST),
    "Activity verification failed": (True, "Keep unfamiliar files closed. Check protection before trusting saved decisions."),
    "Preferences could not be verified": (True, "Keep new downloads closed. HearthAV is using alert-only defaults. Review settings and Activity."),
    "Downloads folder outside the kernel policy": (True, CHECK_FIRST),
    "Scanning engine unavailable": (True, CHECK_FIRST),
    "Check signature updates": (True, "Keep new downloads closed. Check your internet connection and threat list in Advanced."),
    "Earlier protection failure": (True, CHECK_FIRST),
    "Intrusion trap coverage incomplete": (False, "Check Activity and the intrusion trap report in Advanced. File scanning is separate."),
    "Review system integrity": (True, "Keep new downloads closed. Check for unexpected changes to startup, firmware or system files."),
    "Review kernel indicators": (False, "Check whether you recently installed drivers or updated Linux. See Advanced for details."),
    "Sensitive system configuration changed": (True, "Keep unfamiliar files closed. Check whether a recent system update explains the change."),
    "System startup configuration changed": (False, "Check whether you expected this change. Open HearthAV for help."),
    "Earlier automatic response incomplete": (True, "Keep flagged files closed. Check current Activity and quarantine separately from this earlier history."),
    "Automatic response incomplete": (True, "Keep flagged files closed. Check Activity and quarantine before opening them."),
    "Detection history unavailable": (True, "Keep unfamiliar files closed. Check that protection is working before relying on past findings."),
}


def notice_body(title):
    if title == "Major intrusion alert":
        from trap_alerts import MAJOR_NOTICE
        return MAJOR_NOTICE
    return NOTICES[title][1]


libc = ctypes.CDLL(None, use_errno=True)
libc.inotify_init1.argtypes = (ctypes.c_int,)
libc.inotify_init1.restype = ctypes.c_int
libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
libc.inotify_add_watch.restype = ctypes.c_int


def load(path):
    try:
        # Pin the inode before opening it for I/O. These are private files
        # published by replacement, with a single link and stable metadata.
        obj = json.loads(guard.read_file(path, 65536, os.getuid(), 0o600))
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def fixed_notice(title, retained=False):
    critical = NOTICES[title][0]
    if retained:
        return send(critical, title, notice_body(title) + " " + RETAINED, retained=True)
    return send(critical, title, notice_body(title))


def send(critical, title, message, *, retained=False):
    if critical:
        print("<2>"+title, flush=True)
    cue = {"Major intrusion alert": "intrusion", "Possible threat": "match",
           "Automatic response incomplete": "incomplete", "New security activity": "review",
           "Response review finished": None, "Earlier response review finished": None,
           "Earlier automatic response incomplete": "incomplete"}.get(
               title, "protection-lost" if critical else "advisory")
    if cue:
        with suppress(OSError, RuntimeError):
            voices.play(cue)
    if (MANAGED or PREVIEW) and title in NOTICES and (review_notice_active(title) or review_notice(title, retained)):
        return True
    options = ["-u", "critical", "-t", "0", "-i", "dialog-error"] if critical else ["-i", "security-high"]
    try:
        subprocess.run(["/usr/bin/notify-send", "-a", "HearthAV", *options, "HearthAV — "+title, message],
                       check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def number(obj, key):
    value = obj.get(key) if isinstance(obj, dict) else None
    return int(value) if type(value) in (int, float) and 0 < value < 2**63 else 0


def uptime(status, now):
    start = status.get("started_monotonic")
    if type(start) in (int, float) and 0 <= start <= time.monotonic():
        return time.monotonic() - start
    return now - number(status, "started")


def issues(health, status, now):
    if health.get("healthy") is not True or not guard.fresh(health, "checked_at", 90, now):
        return "Protection or integrity check failed"
    if not guard.monitor_pid(status.get("pid")) or not guard.fresh(status, "updated", 45, now):
        return "Scanner heartbeat missing"
    if not isinstance(status.get("audit"), dict) or status["audit"].get("valid") is not True:
        return "Activity verification failed"
    if status.get("config_error"):
        return "Preferences could not be verified"
    if guard.LSM and health.get("downloads_gate", {}).get("state") == "active" and status.get("lsm_scope") is not True:
        return "Downloads folder outside the kernel policy"
    if status.get("phase") == LOADING:
        # A reload can retain the previous engine's metadata. It cannot
        # authorize responses, approvals, or a recovery notification.
        since = status.get("loading_since")
        age = (time.monotonic() - since if type(since) in (int, float) and 0 <= since < 2**63
               else uptime(status, now))
        if 0 <= age < 150:
            return LOADING
    if status.get("phase") != "Monitoring" or (not status.get("engine") and status.get("on_demand") is not True):
        return "Scanning engine unavailable"
    db_time = number(status, "db_time")
    if status.get("engine") and (not db_time or not -3600 <= now-db_time < 72*3600):
        return "Check signature updates"
    return ""


def alarms(cursor, health, status, now):
    current = issues(health, status, now)
    # Defer only the expected startup warning. Independent incidents and
    # system changes still need delivery. Neither state can authorize actions.
    deferred = current == LOADING or (
        current == "Activity verification failed" and health.get("unit_checks_pending") is True
        and isinstance(status.get("audit"), dict)
        and status["audit"].get("issue") == "checkpoint_unavailable"
        and 0 <= uptime(status, now) < 25)
    if deferred:
        current = ""
    incident = number(health.get("last_incident"), "time")
    delivered = number(cursor, "incident")
    unseen = incident > delivered
    if current or unseen:
        title = current or "Earlier protection failure"
        if unseen or cursor.get("title") != title or not 0 <= now-number(cursor, "alert") < INTERVAL:
            if fixed_notice(title):
                cursor.update(incident=max(incident, delivered), title=title, alert=now)
    elif not deferred and guard.intrusion_trap_gap(status):
        # Advisory only. This does not change the authority to verify or act on a file.
        if ("trap_alert" not in cursor or not 0 <= now-number(cursor, "trap_alert") < INTERVAL):
            if fixed_notice("Intrusion trap coverage incomplete"):
                cursor["trap_alert"] = now
    elif not deferred:
        cursor.pop("trap_alert", None)
        previous = cursor.pop("title", None)
        if previous and status.get("engine") and guard.readiness(health) == "ready":
            if previous == "Check signature updates":
                voices.play("updated")
            elif previous in ("Scanner heartbeat missing", "Protection or integrity check failed"):
                voices.play("resumed")
    platform = health.get("platform")
    if isinstance(platform, dict):
        critical = number(platform.get("last_critical"), "time")
        event = number(platform.get("last_event"), "time")
        if critical > number(cursor, "platform_critical"):
            if fixed_notice("Review system integrity"):
                cursor.update(platform_critical=critical,
                              platform_event=max(critical, number(cursor, "platform_event")))
        elif event > number(cursor, "platform_event"):
            if fixed_notice("Review kernel indicators"):
                cursor["platform_event"] = event
    sensitive = number(health, "last_sensitive_change")
    if sensitive > number(cursor, "sensitive"):
        if fixed_notice("Sensitive system configuration changed"):
            cursor.update(sensitive=sensitive, change=max(sensitive, number(cursor, "change")))
        else:
            return
    changed = number(health, "last_change")
    if changed > number(cursor, "change") and fixed_notice("System startup configuration changed"):
        cursor["change"] = changed


review_jobs = {}


def review_notice_active(title):
    """Return True if an interactive notification for this fixed title is still visible."""
    previous = review_jobs.get(title)
    if previous is None:
        return False
    if previous.poll() is None:
        return True
    review_jobs.pop(title, None)
    return False


def review_notice(title="Review activity", retained=False):
    """Bound listeners by fixed notice class. A pending advisory cannot block a critical action."""
    if title not in NOTICES:
        return False
    previous = review_jobs.get(title)
    if previous is not None and previous.poll() is None:
        return False
    script = str(HERE/"notify.py") if PREVIEW else "/usr/lib/hearthav/notify.py"
    command = ["/usr/bin/python3", "-IB", script, "--review", title]
    if retained:
        command.append("--retained")
    try:
        child = subprocess.Popen(command,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 close_fds=True, cwd="/")
    except OSError:
        return False
    with child.stdout:
        try:
            if select.select([child.stdout], [], [], 2)[0] and os.read(child.stdout.fileno(), 1) == b"1":
                review_jobs[title] = child
                return True
        except OSError:
            pass
    child.kill()
    child.wait()
    return False


def review_action(title="Review activity", retained=False):
    """A desktop-only listener. A click may open Activity and has no other authority."""
    from gi.repository import Gio, GLib
    if title not in NOTICES:
        return False
    critical = NOTICES[title][0]
    name = "org.freedesktop.Notifications"
    proxy = Gio.DBusProxy.new_for_bus_sync(Gio.BusType.SESSION, Gio.DBusProxyFlags.DO_NOT_LOAD_PROPERTIES,
                                            None, name, "/org/freedesktop/Notifications", name, None)
    loop = GLib.MainLoop()
    selected = None
    ident = None

    allowed_actions = ("review", "guide") if critical else ("review",)

    def signal(proxy, sender, event, args):
        nonlocal selected
        if not sender or sender != proxy.get_name_owner() or ident is None:
            return
        if event == "ActionInvoked" and args.get_type_string() == "(us)":
            target, action = args.unpack()
            if target == ident and action in allowed_actions:
                selected = action
                loop.quit()
        elif event == "NotificationClosed" and args.get_type_string() == "(uu)" and args.unpack()[0] == ident:
            loop.quit()

    proxy.connect("g-signal", signal)
    hints = {"urgency": GLib.Variant("y", 2)} if critical else {}
    icon = "dialog-error" if critical else "security-high"
    message = notice_body(title) + (" " + RETAINED if retained else "")
    actions = (["review", "View activity", "guide", "Open recovery guide"]
               if critical else ["review", "View activity"])
    request = GLib.Variant("(susssasa{sv}i)", ("HearthAV", 0, icon, "HearthAV — " + title,
        message, actions, hints, 0 if critical else 30000))
    reply = proxy.call_sync("Notify", request, Gio.DBusCallFlags.NONE, 1200, None)
    if reply.get_type_string() != "(u)" or not reply.unpack()[0]:
        return False
    ident = reply.unpack()[0]
    owner = proxy.get_name_owner()
    if not owner:
        return False
    proxy.connect("notify::g-name-owner", lambda *_: loop.quit() if proxy.get_name_owner() != owner else None)
    os.write(1, b"1")
    if not critical:
        GLib.timeout_add_seconds(35, loop.quit)
    loop.run()
    if selected == "guide":
        # If the guide cannot open, route the user to the same fixed Activity view.
        with suppress(ImportError, RuntimeError, ValueError, GLib.Error):
            if not recovery_guide(title):
                return True
    if selected:
        app = str(HERE/"hearthav") if PREVIEW else "/usr/bin/hearthav"
        os.execl(app, "hearthav", "gui", "--activity")
    return True


def recovery_guide(title):
    """Display local instructions only. Never read history or act on a file."""
    import alloy
    from gi.repository import Gtk, Pango
    ready, _ = Gtk.init_check()
    if not ready:
        raise RuntimeError("No graphical session")
    dialog = Gtk.Dialog(title="HearthAV · Recovery guide")
    dialog.set_name("hearth")
    alloy.style(dialog, "dialog")
    css = Gtk.CssProvider()
    css.load_from_data(alloy.STYLE)
    Gtk.StyleContext.add_provider_for_screen(dialog.get_screen(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    body = dialog.get_content_area()
    body.set_border_width(22)
    body.set_spacing(14)
    body.add(alloy.style(Gtk.Label(label=title, xalign=0), "smallhead"))
    major = title == "Major intrusion alert"
    steps = (
        "Disconnect Wi-Fi or unplug Ethernet now. Keep flagged files closed." if major else
        "Keep unfamiliar files closed while you check this warning.",
        "Check Activity for other warnings. A backup, scan or indexer can also trigger file traps." if major else
        "Check Activity and Overview for the cause. If protection is unavailable, check Advanced before scanning.",
        "Run a full scan and an offline scan from trusted recovery media." if major else
        "If you suspect a compromise, disconnect from the network. Open Offline scan for recovery instructions."
    )
    for index, step in enumerate(steps, 1):
        row = Gtk.Box(spacing=12)
        marker = alloy.style(Gtk.Label(label=str(index), valign=Gtk.Align.START), "tag")
        row.add(marker)
        text = Gtk.Label(label=step, xalign=0, wrap=True)
        text.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        text.set_max_width_chars(44)
        row.add(text)
        body.add(row)
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    alloy.style(dialog.add_button("View activity", Gtk.ResponseType.ACCEPT), "primary")
    dialog.show_all()
    try:
        return dialog.run() == Gtk.ResponseType.ACCEPT
    finally:
        dialog.destroy()
        Gtk.StyleContext.remove_provider_for_screen(dialog.get_screen(), css)


def finding_categories(db, after, verified):
    """Summarize one unread range in SQLite. Never copy paths or arbitrary labels to the desktop."""
    from trap_alerts import SIGNALS
    cols = {r[1] for r in db.execute("PRAGMA table_info(events)")}
    approved = ""
    if verified and "safety_key" in cols:
        approvals = {r[1] for r in db.execute("PRAGMA table_info(approvals)")}
        if {"key", "event_id"} <= approvals:
            approved = " AND NOT EXISTS (SELECT 1 FROM approvals WHERE key=e.safety_key)"
    valid_dismissed = set()
    if verified and "at" in cols:
        dismissed = {r[1] for r in db.execute("PRAGMA table_info(dismissed_events)")}
        if {"event_id", "at"} <= dismissed:
            now_limit = int(time.time()) + 60
            det_seq = {}
            res_seq = {}
            act_cols = {r[1] for r in db.execute("PRAGMA table_info(activity)")}
            if {"seq", "action", "data"} <= act_cols:
                for seq, action, raw in db.execute(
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
            for (eid,) in db.execute(
                """SELECT d.event_id FROM dismissed_events d
                   JOIN events e ON e.id = d.event_id
                   WHERE e.id > ? AND d.at >= e.at AND d.at <= ?""",
                (after, now_limit),
            ):
                if eid in det_seq and res_seq.get(eid, -1) <= det_seq[eid]:
                    continue
                valid_dismissed.add(eid)
    # Upgraded records retain a NULL rule. Only exact known messages stand in
    # for a missing ID. An explicit ID always wins, including unfamiliar IDs.
    rule = "e.rule_id" if "rule_id" in cols else "NULL"
    labels = tuple(text for text, ident in SIGNALS.items() if ident == "deception.major")
    legacy = ""
    if "reason" in cols:
        marks = ",".join("?" for _ in labels)
        legacy = f" OR ({rule} IS NULL AND level='match' AND e.reason IN ({marks}))"
    else:
        labels = ()
    # At most four fixed strings can reach Python, even for a long backlog.
    if valid_dismissed:
        rows = db.execute(f"""SELECT e.id, CASE
                           WHEN {rule}='deception.major'{legacy} THEN 'major'
                           WHEN level='match' THEN 'match'
                           WHEN level='review' THEN 'review'
                           ELSE 'other' END
                       FROM events e WHERE id>? AND level!='limit'{approved}""", (*labels, after))
        return {row[1] for row in rows if row[0] not in valid_dismissed}
    rows = db.execute(f"""SELECT DISTINCT CASE
                       WHEN {rule}='deception.major'{legacy} THEN 'major'
                       WHEN level='match' THEN 'match'
                       WHEN level='review' THEN 'review'
                       ELSE 'other' END
                   FROM events e WHERE id>? AND level!='limit'{approved}""", (*labels, after))
    return {row[0] for row in rows}


def private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("Expected a private history file")
    return info


def history_identity():
    folder = STATE.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.getuid() or folder.st_mode & 0o077:
        raise ValueError("Expected a private history directory")
    info = private_file(STATE / "history.sqlite")
    # SQLite appends and checkpoints modify timestamps on an existing history.
    # The file identity scopes progress only. It never establishes trust.
    return [info.st_dev, info.st_ino]


@contextmanager
def history_snapshot():
    dbpath = STATE / "history.sqlite"
    identity = history_identity()
    for suffix in ("-wal", "-shm", "-journal"):
        with suppress(FileNotFoundError):
            private_file(dbpath.with_name(dbpath.name + suffix))
    with closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        yield db, identity
        if identity != history_identity():
            raise ValueError("History changed during read")


def findings(cursor, *, verified=True):
    previous = number(cursor, "event_id")
    migrating = previous and "event_history" not in cursor
    with history_snapshot() as (db, identity):
        last = db.execute("SELECT coalesce(max(id),0) FROM events").fetchone()[0]
        after = previous if identity == cursor.get("event_history") else 0
        if after > last:
            raise ValueError()
        if last == after and previous == after:
            return
        categories = finding_categories(db, after, verified)
    if not categories:
        cursor.update(event_id=last, event_history=identity)
        return
    critical = "match" in categories or "major" in categories
    now = int(time.time())
    if not critical and not migrating:
        last_advisory = number(cursor, "advisory_at")
        if last_advisory and 0 <= now - last_advisory < ADVISORY_COOLDOWN:
            cursor.update(event_id=last, event_history=identity)
            return
    # An old numeric cursor cannot identify its database. Coalesce retained
    # unresolved records into one labeled notice at the highest severity.
    title = "Major intrusion alert" if "major" in categories else "Possible threat" if critical else "New security activity"
    if fixed_notice(title, bool(migrating)):
        updates = dict(event_id=last, event_history=identity)
        if not critical:
            updates["advisory_at"] = now
        cursor.update(updates)


job = None
job_history = None
job_deadline = 0
ON_DEMAND = False
RESPONDER = ["/usr/bin/python3", "-I", "-B", "-S", "/usr/lib/hearthav/response.py"]
RELOAD = 3
LOGIN_GRACE = 10
ACK_TIMEOUT = 90
STOP_GRACE = 3


def launch(*, warm=False):
    launcher = guard.reader_launcher() if MANAGED else None
    if launcher:
        guard.verify_reader(launcher)
    command = [launcher, "respond"] if launcher else RESPONDER
    return subprocess.Popen(
        [*command, "--warm"] if warm else command,
        stdin=subprocess.PIPE if warm else subprocess.DEVNULL,
        stdout=subprocess.PIPE if warm else subprocess.DEVNULL,
        bufsize=0, close_fds=True, cwd="/",
        env={"HOME":str(Path.home()), "PATH":"/usr/bin:/bin"})


def completion(success, earlier=False):
    if earlier:
        if success:
            send(False, "Earlier response review finished",
                 "This outcome concerns an earlier history. Check current Activity and quarantine separately.")
        else:
            fixed_notice("Earlier automatic response incomplete")
    elif success:
        send(False, "Response review finished", "Check activity and quarantine in HearthAV.")
    else:
        fixed_notice("Automatic response incomplete")


class WarmRelay:
    """Own one independent process. No request data crosses either private pipe."""
    def __init__(self):
        self.worker = None
        self.worker_history = None
        self.opted_in = False
        self.waiting = self.retry_at = 0
        self.deadline = self.stopping = None
        self.idle_check = 0
        self.terminated = False

    def retire(self, worker, clock):
        """Allow orderly shutdown, then signal only our own unreaped child."""
        worker.stdin.close()
        if self.stopping is None:
            self.stopping = clock + STOP_GRACE
        elif clock >= self.stopping:
            if self.terminated:
                worker.kill()
            else:
                worker.terminate()
                self.terminated = True
            self.stopping = clock + STOP_GRACE

    def check(self, cursor, health, status, now):
        """Return queue ownership and any (success, earlier history) outcome."""
        protections = status.get("protections")
        enabled = bool(MANAGED and isinstance(protections, dict)
                       and protections.get("auto_quarantine") is True and status.get("engine")
                       and not status.get("xdg_changed")
                       and not issues(health, status, now) and guard.readiness(health) == "ready")
        self.opted_in = enabled
        enabled = enabled and not ON_DEMAND
        finished = None
        worker = self.worker
        clock = time.monotonic()
        if worker is not None:
            # The warm verifier keeps its original SQLite connection open.
            # Retire it before issuing a wakeup for another history.
            same_history = bool(status) and self.worker_history == cursor.get("response_history")
            if self.waiting:
                try:
                    ack = os.read(worker.stdout.fileno(), 1)
                except BlockingIOError:
                    ack = None
                except OSError:
                    ack = b""
                if ack in (b"0", b"1"):
                    if same_history:
                        cursor["response_id"] = self.waiting
                    finished = (ack == b"1", not same_history)
                    self.waiting = 0
                    self.deadline = None
                    self.idle_check = clock + 30
                elif ack is not None or clock >= self.deadline:
                    worker.stdin.close()
            exited = worker.poll()
            if exited is not None:
                worker.stdin.close()
                worker.stdout.close()
                self.worker = None
                self.deadline = self.stopping = None
                self.terminated = False
                self.retry_at = now if not enabled or exited == RELOAD else now + 60
                if self.waiting:
                    self.waiting = 0
                    finished = (False, not same_history)
                # An unacknowledged ID remains eligible for a cold check.
                worker = None
            elif not enabled or not same_history or worker.stdin.closed:
                self.retire(worker, clock)
            elif not self.waiting and clock >= self.idle_check:
                report = load(STATE / "responder.json")
                if (report.get("pid") != worker.pid or report.get("ready") is not True
                        or not guard.fresh(report, "updated", 45, now)):
                    self.retire(worker, clock)
                self.idle_check = clock + 30
            if worker and (worker.stdin.closed or self.waiting):
                return True, finished
        if not enabled:
            return False, finished
        request = number(status, "request_id")
        pending = request > number(cursor, "response_id")
        if worker is None:
            # Use the original one-shot job if a request is already waiting.
            if pending or now < self.retry_at:
                return False, finished
            self.retry_at = now + 60
            if guard.verify()["ok"]:
                try:
                    self.worker = launch(warm=True)
                    self.worker_history = cursor.get("response_history")
                    self.idle_check = clock + 130  # Full engine startup timeout plus one relay poll.
                    os.set_blocking(self.worker.stdin.fileno(), False)
                    os.set_blocking(self.worker.stdout.fileno(), False)
                except (OSError, ValueError):
                    if self.worker is not None:
                        self.worker.stdin.close()
            return True, finished
        if pending:
            if not guard.verify()["ok"]:
                worker.stdin.close()
            else:
                try:
                    os.write(worker.stdin.fileno(), b"R")
                    self.waiting = request
                    self.deadline = clock + ACK_TIMEOUT
                except OSError:
                    worker.stdin.close()
        return True, finished


warm_relay = WarmRelay()


def response_status(cursor, health, status, now):
    """Scope queue progress separately from the success of desktop delivery."""
    request = number(status, "request_id")
    protections = status.get("protections")
    if not isinstance(protections, dict):
        protections = {}
    auto = protections.get("auto_quarantine") is True
    legacy = number(cursor, "response_id") and "response_history" not in cursor
    if not request and not legacy and job is None and warm_relay.worker is None and not (MANAGED and auto):
        return status
    previous = cursor.get("response_history", cursor.get("event_history"))
    try:
        identity = history_identity()
    except (OSError, ValueError):
        # Never open a missing database by launching a verifier. A running
        # worker must retire without advancing an unverifiable queue.
        return {}
    # An unbound numeric offset is ambiguous. Keep it on upgrade. A known
    # replacement must independently demonstrate a current pending request.
    if previous is not None and previous != identity and not legacy:
        cursor.pop("response_id", None)
    cursor["response_history"] = identity
    if request <= number(cursor, "response_id"):
        return status
    if ((auto or protections.get("pause_process") is True) and status.get("engine")
            and not status.get("xdg_changed") and not issues(health, status, now)
            and guard.readiness(health) == "ready"):
        try:
            with history_snapshot() as (db, current):
                # An indexed hint only. The verifier still checks freshness,
                # consent, journal, scan evidence and the claim itself.
                if current == identity and db.execute(
                        """SELECT 1 FROM responses r JOIN events e ON e.id=r.event_id
                           WHERE r.event_id=? AND r.claimed=0 AND e.level='match'""", (request,)).fetchone():
                    return status
        except (sqlite3.Error, OSError, TypeError, ValueError):
            pass
    return dict(status, request_id=0)


def respond(cursor, health, status, now):
    global job, job_history, job_deadline
    previous = None
    if job is not None:
        if job.poll() is None:
            if time.monotonic() >= job_deadline:
                job.kill()
                job_deadline = time.monotonic() + STOP_GRACE
            return
        previous = (job.returncode == 0, not status or job_history != cursor.get("response_history"))
        job = job_history = None
    try:
        owned, finished = warm_relay.check(cursor, health, status, now)
        if finished is not None:
            previous = finished
        request = number(status,"request_id")
        if (owned or not request or request <= number(cursor,"response_id") or issues(health,status,now)
                or guard.readiness(health)!="ready" or not guard.verify()["ok"]):
            return
        job = launch()
        job_history = cursor.get("response_history")
        job_deadline = time.monotonic() + 210  # Request TTL plus the pause rescue window.
        cursor["response_id"] = request
    finally:
        # A slow desktop notification must not hold up a queued wakeup.
        if previous is not None:
            completion(*previous)


def tick():
    now = int(time.time())
    saved = load(CURSOR)
    cursor = dict(saved)
    health, status = guard.health(), load(STATE/"status.json")
    respond(cursor, health, response_status(cursor, health, status, now), now)
    alarms(cursor, health, status, now)
    try:
        findings(cursor, verified=not issues(health, status, now))
        cursor.pop("unreadable", None)
    except (sqlite3.Error, OSError, TypeError, ValueError):
        if not 0 <= now-number(cursor, "unreadable") < INTERVAL:
            if fixed_notice("Detection history unavailable"):
                cursor["unreadable"] = now
    if cursor != saved:
        with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as f:
            original = os.fstat(f.fileno())
            try:
                json.dump(cursor, f)
                f.close()
                if not os.path.samestat(original, os.lstat(f.name)):
                    raise OSError("Relay cursor changed before publication")
                os.replace(f.name, CURSOR)
            except BaseException:
                # Remove only our unpublished cursor. Preserve the previous
                # progress and retry delivery after the next healthy poll.
                with suppress(OSError):
                    if os.path.samestat(original, os.lstat(f.name)):
                        os.unlink(f.name)
                raise


def status_watch():
    """Watch the directory because each monitor publication replaces the inode."""
    try:
        info = STATE.lstat()
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        return None
    return directory_watch(STATE)


def directory_watch(parent):
    """Watch only replacement hints. Each reader independently validates its fixed status path."""
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        return None
    mask = MOVED_TO | MOVE_SELF | DELETE_SELF | ONLYDIR | DONT_FOLLOW
    if libc.inotify_add_watch(fd, os.fsencode(parent), mask) < 0:
        os.close(fd)
        return None
    return fd


def status_events(events):
    """Return whether to read the fixed status path and whether to retire this watch."""
    pos = 0
    changed = False
    while pos < len(events):
        _, mask, _, length = EVENT.unpack_from(events, pos)
        pos += EVENT.size
        # All non-rename events on this watch imply watch loss or overflow.
        # Never open a name from an event. Even a matching name is only a hint.
        if not mask & MOVED_TO:
            return True, True
        if events[pos:pos+length].rstrip(b"\0") == b"status.json":
            changed = True
        pos += length
    return changed, False


def status_changed(events):
    return status_events(events)[0]


def wait_status(fd):
    """Coalesce bursts. Unrelated renames cannot push back the guard check."""
    if fd is None:
        time.sleep(FALLBACK)
        return
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    worker = warm_relay.worker
    # The independent verifier only needs a wakeup. Keep a smaller
    # coalescing window for that path without periodic idle polling.
    interval = MIN_INTERVAL
    if worker is not None:
        interval = min(0.1, interval)
    elif warm_relay.opted_in:
        # A cold verifier still needs its own startup time after the wakeup.
        interval = min(0.025, interval)
    if worker is not None:
        poll.register(worker.stdout, select.POLLIN)
    start = time.monotonic()
    # A second detection can arrive as a one-shot job exits. Revisit the
    # queue promptly even if the last status change preceded that exit.
    deadline = start + (0.1 if job is not None else FALLBACK)
    for timeout in (warm_relay.stopping, warm_relay.deadline if warm_relay.stopping is None else None):
        if timeout is not None:
            deadline = min(deadline, timeout)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            ready = poll.poll(left * 1000)
            if not ready:
                return
            if any(source != fd for source, _ in ready):
                # Acknowledgement, EOF or exit. Recheck the worker and the
                # latest request together, still bounding relay wakeups.
                time.sleep(max(0, start + interval - time.monotonic()))
                return
            # Drain the relay's own cursor rename immediately. Deferring the
            # read can cost a second interval when a review follows it.
            before = time.monotonic()
            events = os.read(fd, 65536)
            changed, lost = status_events(events) if events else (True, True)
            # Bound both full checks and unrelated wakeups under sustained load.
            earliest = (start if changed else before) + interval
            delay = min(earliest, deadline) - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if changed:
                return lost
    except OSError:
        time.sleep(max(0, deadline - time.monotonic()))
        return True


def login_grace():
    """Overlap verified, idle preloading with the desktop's startup grace."""
    if not MANAGED or ON_DEMAND:
        time.sleep(LOGIN_GRACE)
        return
    deadline = time.monotonic() + LOGIN_GRACE
    # The monitor may first publish the saved opt-in during this interval.
    # Only call check with no worker. It can start an idle verifier, never
    # send a wakeup here. Pending requests retain their on-demand fallback.
    for _ in range(LOGIN_GRACE):
        if warm_relay.worker is not None or job is not None:
            break
        status = load(STATE / "status.json")
        cursor = dict(load(CURSOR))
        if number(status, "request_id") > number(cursor, "response_id"):
            break
        now = int(time.time())
        health = guard.health()
        status = response_status(cursor, health, status, now)
        if number(status, "request_id") > number(cursor, "response_id"):
            break
        warm_relay.check(cursor, health, status, now)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        if warm_relay.worker is not None or now < warm_relay.retry_at:
            break
        time.sleep(min(1, remaining))
    time.sleep(max(0, deadline - time.monotonic()))


def relay():
    login_grace()
    fd = None
    try:
        while True:
            # Arm before reading current state and rearm only on watch loss.
            if fd is None:
                fd = status_watch()
            try:
                tick()
            except OSError:
                print("<2>Unable to persist the desktop alert cursor", flush=True)
                time.sleep(FALLBACK)
            else:
                if wait_status(fd) and fd is not None:
                    os.close(fd)
                    fd = None
    finally:
        if fd is not None:
            os.close(fd)


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Desktop account required")
    if (MANAGED or PREVIEW) and sys.argv[1:2] == ["--review"] and sys.argv[3:] in ([], ["--retained"]):
        os.umask(0o077)
        title = sys.argv[2] if len(sys.argv) > 2 else "Review activity"
        raise SystemExit(0 if review_action(title, "--retained" in sys.argv[3:]) else 1)
    if sys.argv[1:] not in ([], ["--on-demand"]):
        raise SystemExit("Usage: notify.py [--on-demand]")
    ON_DEMAND = bool(sys.argv[1:])
    os.umask(0o077)
    relay()
