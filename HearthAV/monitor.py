# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged session monitor. Live file events take priority over scheduled scans."""
from collections import Counter, OrderedDict, deque
import fcntl
import os
from pathlib import Path
import json
import select
import signal
import socket
import sqlite3
import queue
import stat
import threading
import time

import behavior as bh
import adaptive
import browser
import guard
import preferences
import response
import events
from scanner import (STATE, STALE, SAMPLE, LIMIT, Engine, rules, regular, digest, database_stamp, desktop_dirs, inspect_file,
                     safe, stamp, walk, xdg_dirs)


class Queue:
    def __init__(self):
        self.cv = threading.Condition()
        self.live = OrderedDict()
        self.backlog = OrderedDict()
        self.large = OrderedDict()
        self.stop = False
        self.busy = False
        self.dropped = 0

    def submit(self, path, live=False, size=0):
        with self.cv:
            if not live and path in self.live:
                return
            self.backlog.pop(path, None)
            self.large.pop(path, None)
            if live:
                if len(self.live) >= 25000 and path not in self.live:
                    self.dropped += 1
                    return
                self.live[path] = None
            elif 1024 * 1024 <= size <= LIMIT:
                self.large[path] = None
            else:
                self.backlog[path] = None
            self.cv.notify()

    def next(self):
        with self.cv:
            self.busy = False
            self.cv.wait_for(lambda: self.stop or self.live or self.backlog or self.large, timeout=2)
            if self.stop or not (self.live or self.backlog or self.large):
                return None
            self.busy = True
            return (self.live or self.backlog or self.large).popitem(last=False)[0]

    def take_drops(self):
        with self.cv:
            count, self.dropped = self.dropped, 0
            return count

    def load(self):
        with self.cv:
            backlog = len(self.backlog) + len(self.large)
            return backlog, backlog + len(self.live) + int(self.busy)

    def finish(self):
        with self.cv:
            self.stop = True
            self.cv.notify_all()


class EarlyReview(threading.Thread):
    """Give new scripts a first pass even while ClamAV is inside a large archive."""
    def __init__(self, emit):
        super().__init__(daemon=True)
        self.pending = queue.Queue(maxsize=2048)
        self.emit = emit
        self.stop = False

    def submit(self, path):
        try:
            self.pending.put_nowait(path)
        except queue.Full:
            # The same file is already queued for normal analysis.
            pass

    def run(self):
        while not self.stop:
            try:
                path = self.pending.get(timeout=1)
            except queue.Empty:
                continue
            try:
                with regular(path) as fd:
                    info = os.fstat(fd)
                    flags = rules(path, os.pread(fd, SAMPLE, 0), info.st_mode)
                    if not flags:
                        continue
                    sha = digest(fd, info.st_size) if info.st_size <= LIMIT else ""
                    if stamp(os.fstat(fd)) == stamp(info) == stamp(path.lstat()):
                        for reason in flags:
                            self.emit("review", path, reason, sha)
            except (ValueError, OSError):
                continue


class Scans(threading.Thread):
    def __init__(self, tasks, emit):
        super().__init__(daemon=True)
        self.tasks, self.emit = tasks, emit
        self.lock = threading.RLock()
        self.counts = Counter()
        self.cache = OrderedDict()
        self.info = {}
        self.phase = "Loading signatures"
        self.last_progress = time.monotonic()
        self.generation = 0
        self.fatal = ""
        self.profile = None
        self.settings = preferences.DEFAULTS
        self.economy = False
        self.responder = None
        self.request_id = 0

    def observe(self, path, data, st, clean):
        p = self.settings
        if not p["learn"] or self.profile is None:
            return None
        key = (st.st_dev, st.st_ino, st.st_ctime_ns)
        features = adaptive.file_features(path, data, st)
        if self.profile.score("file", key, features, clean and not any(features[5:]),
                              p["sensitivity"]):
            return adaptive.ALERT
        return None

    def summary(self):
        with self.lock:
            return dict(self.counts), dict(self.info), self.generation

    def invalidate(self):
        with self.lock:
            self.cache.clear()

    def cached(self, path, identity):
        with self.lock:
            return self.cache.get(path) == identity

    def count(self, category):
        with self.lock:
            self.counts[category] += 1

    def check(self, path, engine):
        try:
            if self.profile is None:
                outcomes, sha, tag = inspect_file(path, engine)
            else:
                outcomes, sha, tag = inspect_file(path, engine, self.observe, deep=self.settings["deep_review"])
        except FileNotFoundError:
            with self.lock:
                self.cache.pop(path, None)
                self.counts["vanished"] += 1
            return
        except (ValueError, OSError) as exc:
            outcomes, sha, tag = [("error", str(exc))], "", None
        with self.lock:
            self.counts["checked"] += 1
            if tag and not any(level == "error" for level, _ in outcomes):
                self.cache[path] = tag
                if len(self.cache) > 150000:
                    self.cache.popitem(last=False)
            else:
                self.cache.pop(path, None)
        for level, message in outcomes:
            if self.emit(level, path, message, sha) is not False:
                self.count(level)
                p = self.settings
                if (level=="match" and tag and sha and self.responder and
                        (p["auto_quarantine"] or p["pause_process"]) and
                        -3600 <= time.time()-engine.info.get("db_time",0) < STALE):
                    try:
                        request = response.request(self.responder, path, sha, message, p)
                        if request:
                            self.request_id = request
                    except (ValueError, OSError, RuntimeError, sqlite3.Error):
                        self.emit("error", path, "Could not request an automatic response.")

    def run(self):
        try:
            previous_db = None
            while not self.tasks.stop:
                self.last_progress = time.monotonic()
                self.phase = "Loading signatures"
                with Engine() as engine:
                    with self.lock:
                        self.info = dict(engine.info)
                        if engine.db != previous_db:
                            self.cache.clear()
                            self.generation += 1
                            previous_db = engine.db
                    self.phase = "Monitoring"
                    db_check = time.monotonic() + 300
                    while not self.tasks.stop:
                        self.last_progress = time.monotonic()
                        if time.monotonic() >= db_check:
                            if database_stamp() != engine.db:
                                break
                            db_check = time.monotonic() + 300
                        path = self.tasks.next()
                        if path is not None:
                            try:
                                self.check(path, engine)
                                if self.economy:
                                    with self.tasks.cv:
                                        if not self.tasks.live and not self.tasks.stop:
                                            self.tasks.cv.wait(.025)
                            except RuntimeError as exc:
                                # A single file must not trap the service in a restart loop.
                                self.count("error")
                                self.emit("error", path, f"Scan incomplete. Reloading worker. {exc}")
                                with self.lock:
                                    self.cache.pop(path, None)
                                break
        except Exception as exc:
            self.phase = "Scanner stopped"
            self.fatal = safe(exc)
            self.emit("error", "ClamAV", self.fatal)


def heartbeat(check, engine):
    address = os.environ.get("NOTIFY_SOCKET")
    if os.environ.get("HEARTHAV_BOOT") != "1" or not address:
        return
    if address.startswith("@"):
        address = "\0"+address[1:]
    zero = "0"*64
    verified = check if check.get("valid") else {}
    fields = (int(time.monotonic()), engine.get("database", 0), verified.get("sequence", 0),
              verified.get("head", zero), verified.get("verified_sequence", 0), verified.get("verified_head", zero))
    message = "WATCHDOG=1\nSTATUS=HAV1 "+" ".join(map(str, fields))
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        channel.sendto(message.encode("ascii"), address)


class Monitor:
    def __init__(self, log, roots=None, bulk=None, startup=bh.STARTUP, processes=True):
        self.log = log
        self.roots = desktop_dirs() if roots is None else roots
        self.bulk = xdg_dirs("Documents", "Pictures") if bulk is None else bulk
        self.watches = bh.Watches()
        self.tasks = Queue()
        self.worker = Scans(self.tasks, log.emit)
        if os.environ.get("HEARTHAV_BOOT") == "1":
            self.worker.responder = log
        self.quick = EarlyReview(log.emit)
        self.startup = bh.Startup(log.emit, self.tasks.submit, startup)
        self.processes = bh.Processes(log.emit, xdg_dirs("Downloads")) if processes else None
        self.burst = bh.Changes(log.emit)
        self.watch_profile = roots is None and startup is bh.STARTUP
        self.browser = browser.Browser(log.emit, self.tasks.submit)
        self.shield = {}
        self.shield_misses = 0
        self.sweeps = deque()
        self.stop = False
        self.last_reconcile = 0
        self.coverage_errors = 0
        self.last_full = 0
        self.process_count = 0
        self.reset_at = None
        self.started = time.time()
        self.integrity = {"valid": None}
        self.settings = preferences.DEFAULTS.copy()
        self.power = preferences.schedule(self.settings, False)
        self.config_error = self.profile_error = False
        self.profile = adaptive.Baseline()
        self.worker.profile = self.profile

    def configure(self):
        try:
            self.settings = preferences.read()
            self.config_error = False
        except (OSError, ValueError, RecursionError):
            self.settings = preferences.DEFAULTS.copy()
            if not self.config_error:
                self.log.emit("error", "Preferences", "Invalid preferences. Using alert-only defaults.")
            self.config_error = True
        p = self.settings
        self.power = preferences.schedule(p, preferences.battery())
        self.worker.settings = p
        self.worker.economy = self.power["economy"]
        self.burst.threshold = p["burst_count"]
        self.startup.developer = p["developer_watch"] and self.startup.roots == bh.STARTUP
        if self.processes:
            self.processes.batch = self.power["mappings"] if p["inspect_maps"] else 0
            self.processes.baseline = self.profile if p["learn"] else None
            self.processes.sensitivity = p["sensitivity"]
            self.processes.rescan = self.tasks.submit if p["deep_review"] else None

    def check_shield(self):
        if os.environ.get("HEARTHAV_BOOT") != "1":
            return
        sample = guard.shield_status()
        if sample["state"] == "stale":
            self.shield_misses += 1
            if self.shield_misses < 3:
                return
        else:
            self.shield_misses = 0
        for key, reason in (("blocked", "Direct execution from Downloads denied by kernel policy"),
                            ("system_changes", "Protected system configuration event observed")):
            if sample[key] and sample[key] != self.shield.get(key):
                self.log.emit("change", "Downloads policy" if key == "blocked" else "System configuration", reason)
        if sample["state"] in ("degraded", "stale") and sample["state"] != self.shield.get("state"):
            self.log.emit("error", "Kernel policy", "Kernel protection coverage incomplete")
        self.shield = sample

    def checkpoint_model(self):
        try:
            self.profile.checkpoint(self.settings["learn"] and not self.profile_error)
        except OSError:
            self.profile_error = True
            self.log.emit("error", "Baseline", "Could not save the local baseline.")

    def problem(self, path, reason):
        self.coverage_errors += 1
        if self.coverage_errors <= 20:
            self.log.emit("error", path, reason)

    def sweep(self, roots, bulk, live=False):
        for root in roots:
            for path, info in walk(root, self.problem, self.watches.add, optional=True):
                if live or not self.worker.cached(path, stamp(info)):
                    self.tasks.submit(path, live, info.st_size)
                    if live:
                        self.quick.submit(path)
                yield True
        for root in bulk:
            for _ in walk(root, self.problem, self.watches.add, optional=True, dirs_only=True):
                yield True

    def handle(self):
        now = time.monotonic()
        for path, mask in self.watches.read():
            if path is None:
                self.problem("inotify", "Event overflow. Rebuilding watches and rechecking files.")
                self.reset_at = now
                continue
            if mask & (bh.MOVE_SELF | bh.DELETE_SELF):
                # Unlinked directories remove their own watch. A renamed directory
                # may have left the tree. Coalesce rebuilds during bulk moves.
                if mask & bh.MOVE_SELF and self.reset_at is None:
                    self.reset_at = now + 45
                continue
            content = any(path.is_relative_to(root) for root in self.roots)
            if mask & bh.ISDIR:
                if mask & (bh.CREATE | bh.MOVED_TO):
                    if len(self.sweeps) < 256:
                        self.sweeps.appendleft(self.sweep([path] if content else [],
                                                          [] if content else [path], True))
                    elif self.reset_at is None:
                        self.problem(path, "Large directory burst. Rechecking coverage.")
                        self.reset_at = now + 3
                continue
            if mask & (bh.CLOSE_WRITE | bh.DELETE | bh.MOVED_FROM | bh.MOVED_TO):
                self.burst.record(path, now, mask)
            if content and mask & (bh.CLOSE_WRITE | bh.MOVED_TO | bh.ATTRIB | bh.CREATE):
                try:
                    st = path.lstat()
                    if stat.S_ISREG(st.st_mode) and (not mask & bh.CREATE or st.st_size):
                        self.tasks.submit(path, True)
                        self.quick.submit(path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    self.problem(path, exc.strerror)

    def publish(self):
        _, remaining = self.tasks.load()
        counts, info, _ = self.worker.summary()
        data = dict(pid=os.getpid() if not self.stop else 0, started=self.started,
                    updated=time.time(), phase=self.worker.phase if not self.stop else "Stopped",
                    folders=[str(p) for p in self.roots], bulk=[str(p) for p in self.bulk],
                    audit=self.integrity, watches=len(self.watches.paths), pending=remaining, enumerating=bool(self.sweeps),
                    checked_processes=self.process_count, startup=len(self.startup.checked),
                    mappings=dict(self.processes.stats) if self.processes else {},
                    counts=counts, last_walk=self.last_reconcile,
                    last_drained=self.last_full, coverage_errors=self.coverage_errors,
                    baseline=self.profile.summary(), power=self.power, browser=self.browser.status, shield=self.shield,
                    request_id=self.worker.request_id, protections=self.settings, config_error=self.config_error,
                    profile_error=self.profile_error, **info)
        events.save("status.json", data)

    def run(self):
        self.log.record("monitor_started", "monitor", pid=os.getpid())
        try:
            self.profile = adaptive.Baseline(preferences.private_json(adaptive.MODEL, 65536))
            self.worker.profile = self.profile
        except FileNotFoundError:
            pass
        except (ValueError, OSError, RecursionError, TypeError):
            self.log.emit("error", "Baseline", "Invalid local baseline. Review or reset it.")
            self.profile_error = True
        self.configure()
        self.worker.start()
        self.quick.start()
        startup_at = process_at = sweep_at = publish_at = freshness_at = 0
        generation = 0
        checkpoint_at = config_at = 0
        profile_at = time.monotonic()+60
        previous_head = None
        full_at = time.monotonic() + 86400
        drained = False
        try:
            while not self.stop:
                now = time.monotonic()
                if not self.worker.is_alive() or not self.quick.is_alive():
                    raise RuntimeError(self.worker.fatal or "scan worker exited")
                if time.monotonic() - self.worker.last_progress > 180:
                    self.log.emit("error", "ClamAV", "Scan worker stalled. Restarting the monitor.")
                    raise RuntimeError("scan worker stalled")
                if self.tasks.take_drops():
                    self.problem("inotify", "Live queue filled. Scheduling a new walk.")
                    self.reset_at = now
                if self.reset_at is not None and now >= self.reset_at:
                    self.watches.close()
                    self.watches = bh.Watches()
                    self.sweeps.clear()
                    self.reset_at, sweep_at = None, 0
                if now >= config_at:
                    self.configure()
                    config_at = now + 10
                if now >= profile_at:
                    self.checkpoint_model()
                    profile_at = now + (180 if self.power["economy"] else 60)
                if now >= checkpoint_at:
                    check = self.log.integrity()
                    if previous_head != check:
                        print(("<5>" if check["valid"] else "<2>") +
                              json.dumps(dict(event="activity_checkpoint", **check)), flush=True)
                        previous_head = check
                    self.integrity = check
                    checkpoint_at = now + 10
                if now >= startup_at:
                    self.startup.check()
                    startup_at = now + (30 if self.power["economy"] else 15)
                if now >= process_at and self.processes and self.settings["watch_processes"]:
                    self.process_count = self.processes.check()
                    process_at = now + self.power["interval"]
                _, info, current_generation = self.worker.summary()
                if now >= freshness_at and info:
                    if time.time()-info["db_time"] > STALE:
                        self.log.emit("error", "FreshClam", "Definitions are over 72 hours old. Check clamav-freshclam.")
                    freshness_at = now + 1800
                if current_generation != generation:
                    generation = current_generation
                    self.log.record("engine_loaded", "monitor", database=info["database"],
                                    signatures=info["signatures"])
                    if generation > 1:
                        self.startup.checked.clear()
                        self.browser.reset()
                        sweep_at = startup_at = freshness_at = 0
                        self.sweeps.clear()
                if now >= full_at:
                    self.worker.invalidate()
                    self.startup.checked.clear()
                    self.browser.reset()
                    full_at, sweep_at, startup_at = now + 86400, 0, 0
                if now >= sweep_at and not self.sweeps:
                    self.coverage_errors = 0
                    self.sweeps.append(self.sweep(self.roots, self.bulk))
                    sweep_at = now + self.power["sweep"]
                    drained = False
                self.handle()
                self.browser.step(self.watch_profile and self.settings["browser_watch"], now, self.power["economy"])
                walking = self.sweeps and self.tasks.load()[0] < 50000
                if walking:
                    for _ in range(self.power["batch"]):
                        if next(self.sweeps[0], False) is False:
                            self.sweeps.popleft()
                            if not self.sweeps:
                                self.last_reconcile = time.time()
                            break
                if not (self.sweeps or self.tasks.load()[1] or drained):
                    if info:
                        self.last_full = time.time()
                        self.log.record("queue_drained", "monitor", watch_errors=self.coverage_errors,
                                        **self.worker.summary()[0])
                        drained = True
                if now >= publish_at:
                    self.check_shield()
                    self.publish()
                    heartbeat(self.integrity, info)
                    publish_at = now + 2
                select.select([self.watches.fd], [], [], self.power["idle"] if walking else .4)
        finally:
            self.stop = True
            self.tasks.finish()
            self.quick.stop = True
            self.watches.close()
            self.quick.join(timeout=1.2)
            self.worker.join(timeout=3)
            self.checkpoint_model()
            self.log.record("monitor_stopped", "monitor")
            self.publish()


def serve():
    events.prepare()
    with os.fdopen(os.open(STATE / "monitor.lock", os.O_APPEND | os.O_CREAT | os.O_WRONLY |
                            os.O_NOFOLLOW, 0o600), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("A HearthAV monitor is already active")
        log = events.Log(desktop=os.getenv("HEARTHAV_BOOT") != "1")
        guard = Monitor(log)
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: setattr(guard, "stop", True))
        guard.run()
