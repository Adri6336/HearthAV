# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged session monitor. Live file events take priority over scheduled scans."""
from collections import Counter, OrderedDict, deque
from contextlib import contextmanager, ExitStack, suppress
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import json
import pwd
import re
import select
import signal
import socket
import subprocess
import struct
import sqlite3
import stat
import threading
import time

import behavior as bh
import adaptive
import browser
import core_alerts
import deception
import guard
import hearth_mesh
import hearthprobe
import inspection
from monitor_cache import ProbeCache, settled_stamp
import notify
import preferences
import response
import events
import self_identity
from scanner import (DESKTOP_INSTALL, HOME, STATE, SAMPLE, LIMIT, Engine, FileInspection, rules, regular, digest,
                     database_stamp, desktop_dirs, RequeueLarge, ScanInterrupted, inspect_file, incomplete,
                     current_definitions, pinned, response_root, safe, stamp, walk, xdg_dirs)

# Sample fixed database metadata between files, using the queue's existing
# wakeups. Do not open a second signature worker while the first is running.
DEFINITION_POLL_SECONDS = 15
LIVE_WAIT_SECONDS = .25
LIVE_HEADROOM = 1024**3
_BULK_PRUNE_DIRS = frozenset({".git", "node_modules", "target", "__pycache__", ".venv", ".tox"})
_INOTIFY_BUDGET_RATIO = 0.75
_INOTIFY_FALLBACK_MAX = 65536
_ENOSPC_BASE_BACKOFF = 5.0
_ENOSPC_MAX_BACKOFF = 300.0


def _inotify_watch_budget():
    """Cap HearthAV watch count at 75% of the kernel max_user_watches limit."""
    limit = _INOTIFY_FALLBACK_MAX
    try:
        raw = Path("/proc/sys/fs/inotify/max_user_watches").read_text(encoding="ascii").strip()
        if raw.isdigit() and int(raw) > 0:
            limit = int(raw)
    except OSError:
        pass
    return max(1024, int(limit * _INOTIFY_BUDGET_RATIO))


def _walk_bulk_dirs(root, error, watch):
    """Walk bulk watch-only directories iteratively, pruning VCS and build/cache trees."""
    root = Path(os.path.abspath(root))
    active_skip_roots = frozenset(
        sr for sr in self_identity.hearthav_skip_roots()
        if root != sr and not root.is_relative_to(sr)
    )
    pending = [root]
    while pending:
        path = pending.pop()
        if path.is_relative_to(STATE):
            continue
        if path != root and (path in active_skip_roots or path.name in _BULK_PRUNE_DIRS):
            continue
        try:
            node = pinned(path)
            try:
                st = os.fstat(node)
                if not stat.S_ISDIR(st.st_mode):
                    if path == root:
                        error(path, "skipped symbolic link or special file")
                    continue
                ref = f"/proc/self/fd/{node}"
                watch(path, ref)
                yield path, st
                with os.scandir(ref) as it:
                    for item in it:
                        if item.name in _BULK_PRUNE_DIRS:
                            continue
                        child = path / item.name
                        if child != root and child in active_skip_roots:
                            continue
                        try:
                            if not item.is_dir(follow_symlinks=False):
                                continue
                            pending.append(child)
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            error(child, exc.strerror)
            finally:
                os.close(node)
        except FileNotFoundError:
            continue
        except OSError as exc:
            error(path, exc.strerror)


def _home_is_readonly(home_root: Path) -> bool:
    """Detect ProtectHome=read-only or read-only filesystem mounts on home_root."""
    try:
        return bool(os.statvfs(home_root).f_flag & getattr(os, "ST_RDONLY", 1))
    except OSError as exc:
        return exc.errno == errno.EROFS


def _bind_immune_observer(mon, active):
    procs = getattr(mon, "processes", None)
    if procs is None:
        return
    if hasattr(procs, "bind_writer_activity"):
        shadow = getattr(getattr(mon, "immune", None), "shadow", None) if active else None
        procs.bind_writer_activity(
            getattr(mon, "burst", None) if active else None, getattr(shadow, "baseline_matches_path", None),
            getattr(shadow, "baseline_measure", None),
        )
    if active:
        procs.immune_observer = mon._observe_immune_telemetry
        procs.immune_context = mon._immune_telemetry_context
        # A writable handle can remain idle. Bind clean copies only to a
        # verified incident's scoped paths.
        procs.immune_pre_write_observer = None
        procs.immune_protected_roots = tuple(getattr(getattr(mon, "immune", None), "protected_roots", ()) or ())
    else:
        procs.immune_observer = procs.immune_context = procs.immune_pre_write_observer = None
        procs.immune_protected_roots = ()
        levels = getattr(mon, "_immune_ml_levels", None)
        if isinstance(levels, dict):
            levels.clear()


def literal_downloads():
    """The kernel policy covers only the canonical account Downloads tree."""
    try:
        expected = Path.home() / "Downloads"
        return (response_root() == expected and expected.resolve(strict=True) == expected
                and expected.is_dir() and expected.stat().st_uid == os.getuid())
    except (OSError, RuntimeError, ValueError):
        return False


class ReviewWake:
    """Coalesce committed findings without blocking a producer or waking on every file."""
    INTERVAL = .25

    def __init__(self):
        self.lock = threading.Lock()
        self.fd = None
        self.pending = False
        self.next_at = 0.

    def start(self):
        with self.lock:
            if self.fd is None:
                try:
                    self.fd = os.eventfd(int(self.pending), os.EFD_NONBLOCK | os.EFD_CLOEXEC)
                except (AttributeError, OSError):
                    # The pending flag still works on the regular monitor loop.
                    pass

    def close(self):
        with self.lock:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None

    def set(self):
        with self.lock:
            if self.pending:
                return
            self.pending = True
            if self.fd is not None:
                os.eventfd_write(self.fd, 1)

    def take(self, now):
        with self.lock:
            if not self.pending or now < self.next_at:
                return False
            if self.fd is not None:
                os.eventfd_read(self.fd)
            self.pending = False
            self.next_at = now + self.INTERVAL
            return True

    def wait(self, watch, timeout, shield=None, extra_fds=()):
        fds = [watch]
        with self.lock:
            if self.pending:
                # A signaled descriptor must not spin during the cooldown.
                timeout = min(timeout, max(0., self.next_at - time.monotonic()))
            elif self.fd is not None:
                fds.append(self.fd)
        if shield is not None and shield.fd is not None:
            if shield.pending:
                timeout = min(timeout, max(0., shield.next_at - time.monotonic()))
            else:
                fds.append(shield.fd)
        for fd in extra_fds:
            if fd is not None and fd not in fds:
                fds.append(fd)
        readable = select.select(fds, [], [], timeout)[0]
        if shield is not None and shield.fd in readable:
            shield.pending = True


class ShieldWake:
    """Watch the active shield's atomic counter publications, never its targets."""
    def __init__(self):
        self.fd = None
        self.pending = False
        self.next_at = self.retry_at = 0.

    def arm(self, now):
        if self.fd is not None or now < self.retry_at:
            return False
        self.retry_at = now + 10
        try:
            name = pwd.getpwuid(os.getuid()).pw_name
            if guard.INSTANCE.fullmatch("hearthav-monitor@" + name + ".service"):
                self.fd = notify.directory_watch(Path("/run/hearthav-shield-" + name))
        except (OSError, KeyError):
            return False
        if self.fd is not None:
            self.retry_at = 0.
        return self.fd is not None

    def close(self):
        self.pending = False
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def take(self, now):
        if not self.pending or now < self.next_at:
            return False
        self.pending = False
        self.next_at = now + .25
        try:
            data = os.read(self.fd, 65536)
            changed, lost = notify.status_events(data) if data else (True, True)
        except OSError:
            changed, lost = True, True
        if lost:
            self.close()
        return changed


class Queue:
    def __init__(self):
        lock = threading.RLock()
        self.cv = threading.Condition(lock)
        self.live_ready = threading.Condition(lock)
        self.live = OrderedDict()
        self.small = OrderedDict()
        self.backlog = OrderedDict()
        self.large = OrderedDict()
        self.stop = False
        self.cancel = None
        self.busy = False
        self.current = self.swept = None
        self.assisting = self.assist_swept = None
        self.ready_at = 0.
        self.dropped = 0

    def submit(self, path, live=False, size=0, *, sweep_tag=None):
        """Return False only when the requested live check could not be queued."""
        with self.cv:
            if not live and path in self.live:
                return
            if path == self.current or path == self.assisting:
                # Remember at most one overlap. An explicit request, live
                # event or earlier queued retry must keep its own check.
                tag = sweep_tag if not live and path not in self.backlog and path not in self.large else None
                if path == self.current:
                    self.swept = tag
                else:
                    self.assist_swept = tag
            # A claimed live file may need its slot back if it grew.
            reserved = self.assisting is not None and self.assisting not in self.live
            if live and len(self.live) + reserved >= 25000 and path not in self.live and path != self.assisting:
                # Report the lost event, but keep any existing scheduled
                # check in its original lane until promotion is possible.
                self.dropped += 1
                return False
            self.backlog.pop(path, None)
            self.large.pop(path, None)
            if live:
                self.live[path] = None
                # An index into the bounded live queue, never a second job.
                if 0 < size <= SAMPLE:
                    self.small[path] = None
                    self.live_ready.notify()
                else:
                    self.small.pop(path, None)
            elif 1024 * 1024 <= size <= LIMIT:
                self.large[path] = None
            else:
                self.backlog[path] = None
            self.cv.notify()

    @staticmethod
    def _first(queue, exclude):
        # Only one path can be owned by the other worker.
        return next((p for p in queue if p != exclude), None)

    def _next_queue(self):
        for queue in (self.live, self.backlog, self.large):
            if queue and (self.assisting is None or len(queue) > 1 or self.assisting not in queue):
                return queue
        return None

    def next(self):
        with self.cv:
            self.busy = False
            self.current = self.swept = None
            self.cv.wait_for(lambda: self.stop or self._next_queue() is not None, timeout=2)
            queue = self._next_queue()
            if self.stop or queue is None:
                return None
            self.busy = True
            self.current = self._first(queue, self.assisting)
            del queue[self.current]
            self.small.pop(self.current, None)
            self.ready_at = time.monotonic() + LIVE_WAIT_SECONDS
            if self.small:
                self.live_ready.notify()
            return self.current

    def _candidate(self):
        if self.busy and self.assisting is None:
            return self._first(self.small, self.current)

    def wait_live(self, done):
        with self.live_ready:
            while not self.stop and not done.is_set():
                timeout = None
                if self._candidate() is not None:
                    timeout = self.ready_at - time.monotonic()
                    if timeout <= 0:
                        return True
                self.live_ready.wait(timeout)
        return False

    def claim_live(self, done):
        # Recheck after reading memory pressure outside the queue lock.
        with self.cv:
            path = self._candidate()
            if path is None or self.stop or done.is_set() or time.monotonic() < self.ready_at:
                return None
            del self.small[path]
            del self.live[path]
            self.assisting = path
            return path

    def release_live(self, *, defer=False):
        with self.cv:
            if defer and self.assisting not in self.live:
                # No newer event. Restore this job to the primary queue
                # without a size hint, even at the live admission limit.
                self.backlog.pop(self.assisting, None)
                self.large.pop(self.assisting, None)
                self.live[self.assisting] = None
                self.live.move_to_end(self.assisting, last=False)
            self.assisting = self.assist_swept = None
            self.cv.notify()

    def release_main(self):
        with self.cv:
            self.busy = False
            self.current = self.swept = None

    def complete_sweep(self, path, tag):
        # Equivalent to the sweep observing this result in the cache.
        # Missing an overlap is safe. Recheck under the queue lock before
        # retiring work and never remove a live event.
        if self.swept is not None or self.assist_swept is not None:
            with self.cv:
                if tag is not None and path == self.current and tag == self.swept:
                    self.swept = None
                elif tag is not None and path == self.assisting and tag == self.assist_swept:
                    self.assist_swept = None
                else:
                    return
                self.backlog.pop(path, None)
                self.large.pop(path, None)

    def take_drops(self):
        with self.cv:
            count, self.dropped = self.dropped, 0
            return count

    def load(self):
        with self.cv:
            backlog = len(self.backlog) + len(self.large)
            return backlog, backlog + len(self.live) + int(self.busy) + int(self.assisting is not None)

    @contextmanager
    def serving(self, engine):
        with self.cv:
            self.cancel = engine.cancel
        try:
            yield
        finally:
            with self.cv:
                self.cancel = None

    def finish(self):
        with self.cv:
            self.stop = True
            if self.cancel is not None:
                self.cancel()
            self.cv.notify_all()
            self.live_ready.notify_all()


class FastWorker:
    """One long-lived worker per enrolled monitor. Only bounded read-only files are sent."""
    PROGRAM = Path("/usr/lib/hearthav-core/hearth-scan-worker")

    def __init__(self):
        self.client = self.proc = None
        self.retry = 0.

    def close(self):
        if self.client:
            self.client.close()
            self.client = None
        if self.proc:
            self_identity.unregister_child(self.proc.pid)
            self.proc.kill()
            self.proc.wait()
            self.proc = None

    def check(self, fd):
        if time.monotonic() < self.retry:
            return None
        try:
            cold_start = self.proc is None
            if cold_start:
                info = self.PROGRAM.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("Unsafe scan worker")
                self.client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with child:
                    self.proc = subprocess.Popen([self.PROGRAM], stdin=child, stdout=subprocess.DEVNULL,
                                                 stderr=subprocess.DEVNULL, env={"RAYON_NUM_THREADS": "1"})
                self_identity.register_child(self.proc.pid)
                # First request compiles YARA-X WASM + hearth-probe DFAs.
                self.client.settimeout(8.0)
            else:
                self.client.settimeout(4.0)
            self.client.sendmsg([b"scan"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))])
            verdict = self.client.recv(32)
            if verdict == b"incomplete":
                # Per-file fallback, independent of transport health.
                return None
            if verdict not in (b"review", b"no-match"):
                raise ValueError("Invalid worker reply")
            return verdict == b"review"
        except (OSError, ValueError):
            self.close()
            self.retry = time.monotonic() + 60
            raise


class EarlyReview(threading.Thread):
    """Give new scripts a first pass even while ClamAV is inside a large archive."""
    HASH_LIMIT = 8 * 1024**2

    def __init__(self, emit, new_path=None, probe_cache=None):
        super().__init__(daemon=True)
        self.pending = OrderedDict()
        self.cv = threading.Condition()
        self.dropped = 0
        self.urgent = threading.Event()
        self.emit = emit
        self.new_path = new_path
        self.probe_cache = probe_cache
        self.fast = None
        self.fast_enabled = False
        self.stop = False

    def submit(self, path):
        with self.cv:
            if len(self.pending) >= 2048 and path not in self.pending:
                # The same path is already queued for normal analysis.
                self.dropped += 1
                return
            self.pending[path] = None
            self.cv.notify()

    def finish(self):
        with self.cv:
            self.stop = True
            self.cv.notify_all()

    def inspect(self, path):
        with self_identity.suppress_self_read(path), regular(path) as fd:
            info = os.fstat(fd)
            data = os.pread(fd, SAMPLE, 0)
            if len(data) != min(SAMPLE, info.st_size):
                return
            try:
                flags = list(rules(path, data, info.st_mode))
            except Exception:
                self.emit("error", path, inspection.RULES_FAILED)
                flags = []
            verdict = None
            if (self.fast_enabled and self.fast and 0 < info.st_size <= 16*1024**2):
                try:
                    verdict = self.fast.check(fd)
                    if verdict:
                        flags.append(core_alerts.UNIFIED["fusion.yara"])
                except (ValueError, OSError):
                    self.emit("error", "HearthAV", core_alerts.UNIFIED["coverage.fast_scan"])
            if verdict is None and not flags and info.st_size <= SAMPLE:
                try:
                    if self.probe_cache is None:
                        flags.extend(hearthprobe.inspect_bytes(path, data, info.st_size))
                    else:
                        # Cache the same coverage limits a fresh descriptor scan would report.
                        limits = []
                        probe_hits = hearthprobe.inspect_fd(path, fd, info, data, data, limits=limits)
                        flags.extend(probe_hits)
                        if not hearthprobe.has_archive_header(data) and stamp(os.fstat(fd)) == stamp(info):
                            self.probe_cache.put(path, stamp(info), probe_hits, limits, data=data)
                except Exception:
                    # The main queue still performs its own scan and records failures.
                    self.emit("error", path, inspection.PROBE_FAILED)
            if info.st_size <= SAMPLE and inspection.ARCHIVE_STORES not in flags:
                try:
                    stores = inspection.archive_stores(fd, info.st_size, data)
                except Exception:
                    self.emit("error", path, inspection.ARCHIVE_PARTIAL)
                else:
                    if stores:
                        flags = [reason for reason in flags if reason != inspection.ARCHIVE_NAMES]
                        flags.append(inspection.ARCHIVE_STORES)
            if not flags:
                return
            # Request observation only, even while waiting for evidence.
            self.urgent.set()
            if info.st_size <= SAMPLE:
                sha = hashlib.sha256(data).hexdigest()
            elif info.st_size > LIMIT:
                sha = ""
            elif info.st_size > self.HASH_LIMIT and self.new_path and self.new_path(path):
                # One event-only preview. Never present a prefix hash as a
                # file identity. The normal queue retains the full inspection.
                sha, flags = "", flags[:1]
            else:
                sha = digest(fd, info.st_size)
            if stamp(os.fstat(fd)) == stamp(info) == stamp(path.lstat()):
                for reason in flags:
                    self.emit("review", path, reason, sha)

    def run(self):
        while not self.stop:
            with self.cv:
                self.cv.wait_for(lambda: self.stop or self.pending, timeout=1)
                if self.stop or not self.pending:
                    continue
                path = self.pending.popitem(last=False)[0]
            try:
                self.inspect(path)
            except (ValueError, OSError):
                continue


def require_full_scan():
    try:
        return guard.managed_generation() is not None
    except (OSError, ValueError):
        # An unreadable enrollment must never select the reduced trial.
        return True


def use_fast_background():
    """Administrator-selected guest trial only. Never change how an explicit scan works."""
    if os.environ.get("HEARTHAV_BOOT") != "1" or require_full_scan() or not FastWorker.PROGRAM.is_file():
        return False
    try:
        guard.trusted_parent(Path("/"), "etc/hearthd/scan", 0)
        return guard.read_file(Path("/etc/hearthd/scan"), 64, 0, 0o644) == b"on-demand\n"
    except (ValueError, OSError):
        return False


class OnDemand:
    """YARA first. Fall back to signatures if the fast pass could not finish."""
    def __init__(self):
        self.fast = FastWorker()
        self.heavy = None
        self.db = database_stamp()
        self.info = {"on_demand": True, "database": 0, "signatures": 0}
        self.used = 0.
        self.cancelled = False

    def cancel(self):
        self.cancelled = True
        client, heavy = self.fast.client, self.heavy
        if client is not None:
            with suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)
        if heavy is not None:
            heavy.cancel()

    def check_stop(self):
        if self.cancelled:
            raise RuntimeError("Monitor stopping")

    def inspect(self, fd, size, findings):
        self.check_stop()
        verdict = None
        if size <= 16*1024**2:
            try:
                verdict = self.fast.check(fd)
            except (ValueError, OSError):
                findings.append(("error", core_alerts.UNIFIED["coverage.fast_scan"]))
        if verdict is True:
            findings.append(("review", core_alerts.UNIFIED["fusion.yara"]))
        # Recheck enrollment even if the monitor started before activation.
        if verdict is False and not findings and not require_full_scan():
            findings.append(("limit", inspection.FAST_ONLY))
            return
        if self.heavy is None:
            self.check_stop()
            self.heavy = Engine(startup_check=self.check_stop)
            self.info.update(self.heavy.info)
        self.check_stop()
        outcome = self.heavy.scan(fd)
        self.used = time.monotonic()
        if outcome:
            findings.append(outcome)

    def idle(self):
        if self.heavy and time.monotonic()-self.used >= 60:
            self.heavy.close()
            self.heavy = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.fast.close()
        if self.heavy:
            self.heavy.close()


class StartupCancelled(Exception):
    """An orderly stop was requested before the signature engine was ready."""


def should_cache_inspection(view: FileInspection, *, revision_matches: bool) -> bool:
    """Decide whether a file's stamp may enter the monitor skip cache."""
    return bool(view.stamp) and revision_matches and not view.has_error


def should_complete_sweep(view: FileInspection, *, has_responder: bool) -> bool:
    """Decide whether a cached scan also satisfies sweep-completion criteria."""
    return not view.incomplete and not (has_responder and view.findings)


def should_request_response(
    view: FileInspection,
    level: str,
    *,
    settings: dict,
    has_responder: bool,
    definitions_current: bool,
) -> bool:
    """Decide whether one unsuppressed live observation merits requesting independent verification.

    Never grants authority to pause or move a file; response.request and the
    separate verifier recheck consent, file identity and verified history.
    """
    return bool(
        level == "match"
        and not view.incomplete
        and view.stamp
        and view.sha
        and has_responder
        and (settings.get("auto_quarantine") or settings.get("pause_process"))
        and definitions_current
    )


class Scans(threading.Thread):
    def __init__(self, tasks, emit, wake=None, probe_cache=None, *, report_rule_ids=False):
        super().__init__(daemon=True)
        self.tasks, self.emit = tasks, emit
        self._report_rule_ids = report_rule_ids
        self.wake = wake
        self.probe_cache = probe_cache
        self.lock = threading.RLock()
        self.counts = Counter()
        self.cache = OrderedDict()
        self.cache_revision = 0
        self.info = {}
        self.phase = notify.LOADING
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
        if self.profile.score("file", key, features, clean,
                              p["sensitivity"]):
            return adaptive.ALERT
        return None

    def summary(self):
        with self.lock:
            return dict(self.counts), dict(self.info), self.generation

    def invalidate(self):
        with self.lock:
            self.cache.clear()
            self.cache_revision += 1
        if self.probe_cache is not None:
            self.probe_cache.clear()

    def configure(self, settings, economy):
        with self.lock:
            if any(self.settings[key] != settings[key] for key in
                   ("learn", "sensitivity", "deep_review", "auto_quarantine", "pause_process")):
                # Revisit affected paths on the next scheduled sweep, without
                # forcing extra walks when a user changes unrelated preferences.
                self.invalidate()
            self.settings = settings
            self.economy = economy

    def cached(self, path, identity):
        with self.lock:
            return self.cache.get(path) == identity

    def _emit_rule_kw(self, level, message):
        if not self._report_rule_ids:
            return {}
        if level == "match":
            return {"rule_id": "scan.match"}
        return {"rule_id": "adaptive.file"} if message == adaptive.ALERT else {}

    def count(self, category):
        with self.lock:
            self.counts[category] += 1

    def check(self, path, engine):
        scan_started = time.time()
        self.last_progress = time.monotonic()
        with self.lock:
            revision = self.cache_revision
            deep = self.settings["deep_review"]
        try:
            with self_identity.suppress_self_read(path):
                on_demand = isinstance(engine, OnDemand)
                observer = self.observe if self.profile is not None else None
                outcomes, sha, tag = inspect_file(
                    path, engine, observer, deep=deep, triage=engine.inspect if on_demand else None,
                    probe_cache=self.probe_cache,
                )
                if on_demand:
                    with self.lock:
                        self.info = dict(engine.info)
        except ScanInterrupted as exc:
            for level, reason in exc.findings:
                if self.emit(level, path, reason, "") is not False:
                    self.count(level)
            raise  # The scan loop drops the cache entry and reloads the worker.
        except FileNotFoundError:
            with self.lock:
                self.cache.pop(path, None)
                self.counts["vanished"] += 1
            return
        except (ValueError, OSError) as exc:
            outcomes, sha, tag = [("error", str(exc))], "", None
            category = "unchecked"
        else:
            # As in the manual scan, a returned inspection can still be partial.
            category = "checked"
        view = FileInspection.from_raw(outcomes, sha, tag)
        with self.lock:
            self.counts[category] += 1
            if view.incomplete:
                self.counts["unknown"] += 1
            if (should_cache_inspection(view, revision_matches=revision == self.cache_revision)
                    and settled_stamp(view.stamp, scan_started)):
                self.cache[path] = view.stamp
                if len(self.cache) > 150000:
                    self.cache.popitem(last=False)
                if self.tasks is not None and should_complete_sweep(view, has_responder=bool(self.responder)):
                    self.tasks.complete_sweep(path, view.stamp)
            else:
                self.cache.pop(path, None)
        for level, message in view.findings:
            rkw = self._emit_rule_kw(level, message)
            if self.emit(level, path, message, view.sha, **rkw) is not False:
                self.count(level)
                p = self.settings
                wants_response = bool(
                    level == "match"
                    and self.responder
                    and (p["auto_quarantine"] or p["pause_process"])
                )
                if should_request_response(
                    view,
                    level,
                    settings=p,
                    has_responder=bool(self.responder),
                    definitions_current=current_definitions(engine.info.get("db_time")) if wants_response else False,
                ):
                    try:
                        request = response.request(self.responder, path, view.sha, message, p, scan_tag=view.stamp,
                                                   scan_db=getattr(engine, "db", None))
                        if request:
                            with self.lock:
                                self.request_id = max(self.request_id, request)
                    except (ValueError, OSError, RuntimeError, sqlite3.Error):
                        self.emit("error", path, "Could not request an automatic response.")
                # Publish the match and its optional response ID together.
                if level == "match" and self.wake:
                    self.wake()

    def check_startup(self):
        self.last_progress = time.monotonic()
        if self.tasks.stop:
            raise StartupCancelled

    def _retiring(self):
        # A helper may finish a previous claim while the primary retires.
        # Retain its evidence, but do not advertise a current engine meanwhile.
        if not self.tasks.stop and self.phase == "Monitoring":
            self.phase = notify.LOADING
            if self.wake:
                with suppress(OSError):
                    self.wake()

    def scan_failed(self, path, exc):
        # A single file must not trap the service in a restart loop.
        self._retiring()
        with self.lock:
            self.counts["error"] += 1
            self.counts["unknown"] += 1
            self.counts["interrupted"] += 1
            self.cache.pop(path, None)
        if self.tasks.stop:
            self.emit("error", path, "Scan incomplete. Monitor stopped during the check.")
        else:
            self.emit("error", path, f"Scan incomplete. Reloading worker. {exc}")

    def assist(self, engine, done):
        poll_at = time.monotonic() + DEFINITION_POLL_SECONDS
        while self.tasks.wait_live(done):
            now = time.monotonic()
            if now >= poll_at:
                if database_stamp() != engine.db:
                    return
                poll_at = now + DEFINITION_POLL_SECONDS
            if response.headroom() < LIVE_HEADROOM:
                # The primary remains free to take this job in the meantime.
                done.wait(1)
                continue
            path = self.tasks.claim_live(done)
            if path is None:
                continue
            defer = False
            try:
                self.check(path, engine.priority)
            except RequeueLarge:
                defer = True
            except RuntimeError as exc:
                self.scan_failed(path, exc)
                return
            finally:
                self.tasks.release_live(defer=defer)

    @contextmanager
    def live_checks(self, engine):
        """One optional helper, always joined before closing or replacing its engine."""
        done = threading.Event()
        failures = []

        def run():
            try:
                self.assist(engine, done)
            except BaseException as exc:
                failures.append(exc)
            finally:
                if not done.is_set():
                    self._retiring()
                done.set()

        helper = None
        if engine.info.get("live_channel") is True:
            helper = threading.Thread(target=run, daemon=True, name="hearth-live")
            try:
                helper.start()
            except RuntimeError:
                # No job was claimed. Continue on the already confined primary.
                helper = None
                engine.priority.sock.close()
                engine.priority = None
                engine.info["live_channel"] = False
        try:
            yield done
        finally:
            self._retiring()
            if helper is not None:
                with self.tasks.live_ready:
                    done.set()
                    self.tasks.live_ready.notify_all()
                helper.join()
        if failures:
            raise RuntimeError(f"Live scan worker stopped. {failures[0]}") from failures[0]

    def run(self):
        try:
            previous_db = None
            while not self.tasks.stop:
                self.last_progress = time.monotonic()
                self.phase = notify.LOADING
                if self.profile is not None:
                    # Do not train on process samples while a new worker starts.
                    self.profile.pause(True)
                context = OnDemand() if use_fast_background() else Engine(
                    startup_check=self.check_startup, live=response.headroom() >= 2 * LIVE_HEADROOM)
                with context as engine, self.tasks.serving(engine), self.live_checks(engine) as ending:
                    with self.lock:
                        self.info = dict(engine.info)
                        if engine.db != previous_db:
                            self.invalidate()
                            self.generation += 1
                            previous_db = engine.db
                    self.phase = "Monitoring"
                    db_check = time.monotonic() + DEFINITION_POLL_SECONDS
                    while not self.tasks.stop and not ending.is_set():
                        self.last_progress = time.monotonic()
                        if self.last_progress >= db_check:
                            if database_stamp() != engine.db:
                                break
                            db_check = self.last_progress + DEFINITION_POLL_SECONDS
                        # A worker can exit between scans. A live polling thread
                        # alone must not keep advertising a running engine.
                        if getattr(engine, "proc", None) is not None and engine.proc.poll() is not None:
                            raise RuntimeError("Signature engine exited")
                        if isinstance(engine, OnDemand):
                            if require_full_scan():
                                # The trial's quick-only cache cannot survive enrollment.
                                previous_db = None
                                break
                            engine.idle()
                        path = self.tasks.next()
                        if path is not None:
                            try:
                                self.check(path, engine)
                                if self.economy:
                                    with self.tasks.cv:
                                        if not self.tasks.live and not self.tasks.stop:
                                            self.tasks.cv.wait(.025)
                            except RuntimeError as exc:
                                self.scan_failed(path, exc)
                                break
                            finally:
                                self.tasks.release_main()
        except StartupCancelled:
            return
        except Exception as exc:
            self.phase = "Scanner stopped"
            self.fatal = safe(exc)
            self.emit("error", "ClamAV", self.fatal)


def heartbeat(check, engine, generation=None, state=None):
    address = os.environ.get("NOTIFY_SOCKET")
    if os.environ.get("HEARTHAV_BOOT") != "1" or not address:
        return
    if address.startswith("@"):
        address = "\0"+address[1:]
    zero = "0"*64
    verified = check if check.get("valid") else {}
    fields = (int(time.monotonic()), engine.get("database", 0), verified.get("sequence", 0),
              verified.get("head", zero), verified.get("verified_sequence", 0), verified.get("verified_head", zero))
    protocol = "HAV1"
    if generation is not None:
        protocol = "HAV2"
        fields += (os.getpid(), engine.get("db_time", 0), generation, state)
    message = "WATCHDOG=1\nSTATUS="+protocol+" "+" ".join(map(str, fields))
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        channel.sendto(message.encode("ascii"), address)


class Monitor:
    def __init__(self, log, roots=None, bulk=None, startup=bh.STARTUP, processes=True, deception_enabled=None):
        self.log = log
        self.roots = desktop_dirs() if roots is None else roots
        self.bulk = xdg_dirs("Documents", "Pictures") if bulk is None else bulk
        self.tasks = Queue()
        self.reviews = ReviewWake()
        self.probe_cache = ProbeCache()
        self.worker = Scans(self.tasks, self.emit, self.reviews.set, probe_cache=self.probe_cache, report_rule_ids=True)
        self.verifier = response.DesktopVerifier() if response.DESKTOP else None
        if not self.verifier and os.environ.get("HEARTHAV_BOOT") == "1":
            self.worker.responder = log
        self.quick = EarlyReview(self.emit, self.new_path, probe_cache=self.probe_cache)
        self.startup = bh.Startup(self.emit, self.tasks.submit, startup, report_rule_ids=True)
        self.processes = bh.Processes(self.emit, xdg_dirs("Downloads"), report_identity=True) if processes else None
        self.burst = bh.Changes(self.emit, report_rule_ids=True)
        self.watch_profile = roots is None and startup is bh.STARTUP
        self.deception = None
        self.deception_enabled = self.watch_profile if deception_enabled is None else deception_enabled
        self.immune = None
        self.mesh = hearth_mesh.HearthMeshEngine(mode="adaptive")
        self.mesh_wake = hearth_mesh.MeshPushWake()
        self.deep_probe_worker = hearth_mesh.DeepProbeWorker(on_result=lambda pid, tgt, key, v: hearth_mesh.handle_deep_probe_result(self, pid, tgt, key, v))
        self.submit_deep_probe = self.deep_probe_worker.submit
        self.on_deep_probe_result = lambda pid, tgt, v: hearth_mesh.handle_deep_probe_result(self, pid, tgt, (0, 0), v)
        self._mesh_ckpt_path = events.STATE / "hearth_mesh_v2.ckpt"
        self._mesh_ckpt_key = hearth_mesh.load_or_create_checkpoint_key(events.STATE)
        self._mesh_ckpt_saved_s = 0.0
        self.immune_readonly_home = False
        self._immune_readonly_reported = False
        self._immune_ml_levels = {}
        self.browser = browser.Browser(self.emit, self.tasks.submit, report_rule_ids=True)
        self.shield = {}
        self.shield_misses = 0
        self.shield_wake = ShieldWake()
        self.unified = core_alerts.Unified()
        self.kernel_alerts = core_alerts.Alerts()
        self.kernel_denials = core_alerts.Denials()
        self.sweeps = deque()
        self.stop = False
        self.last_reconcile = 0
        self.coverage_errors = self._walk_errors = 0
        self.last_full = 0
        self.process_count = 0
        self.process_at = self.extra_at = 0
        self.last_scheduled_process = None
        self.xdg_changed = False
        self.lsm_scope = None
        self.reset_at = None
        self.started = time.time()
        self.started_monotonic = time.monotonic()
        self._published_state = None
        self._published_at = -1e9
        self.integrity = {"valid": None}
        self.settings = preferences.DEFAULTS.copy()
        self.settings_stamp = None
        self.settings_probe_at = self.settings_verify_at = 0.
        self.power = preferences.schedule(self.settings, False)
        self.config_error = self.profile_error = False
        self.profile = adaptive.Baseline()
        self.worker.profile = self.profile
        self.learning_lock = threading.Lock()
        self.resume_after = 0.
        self.early_drops = 0
        self.event_losses = 0
        self.managed_gap = False
        self.managed_identity = None
        self.recheck_until = 0.
        self.loss_marker = (0, 0)
        self.watch_checked = False
        self.required_watches = {}
        self.root_paths = frozenset((*self.roots, *self.bulk))
        self.root_watches = {}
        self.root_check_at = 0.
        self.watch_budget = _inotify_watch_budget()
        self._enospc_backoff = self._enospc_until = 0.0
        self._watch_budget_warned = self._walk_limited = False
        # Allocate the owned descriptor after reading the previous session.
        self.watches = bh.Watches()

    def lost_evidence(self):
        # Called by worker and main threads. Require a quiet interval and
        # recovered monitors before admitting fresh training observations.
        with self.learning_lock:
            self.resume_after = time.monotonic() + 60
            self.profile.pause(True)

    def start_traps(self):
        # Only the running monitor provisions files or owns live sockets.
        if self.deception_enabled:
            try:
                self.deception = deception.DeceptionManager(self.emit, sensitivity=self.settings["sensitivity"])
            except (OSError, ValueError):
                self.emit("error", "HearthAV", "Intrusion trap monitoring unavailable.")

    def trap_status(self):
        if self.deception is not None:
            return self.deception.public_summary() if hasattr(self.deception, "public_summary") else self.deception.summary()
        return {"active": False, "coverage_incomplete": True} if self.deception_enabled else {}

    def refresh_learning(self, info, *, periodic=True):
        if periodic:
            try:
                generation = guard.managed_generation()
                self.managed_identity = generation
                self.managed_gap = bool(generation and (
                    not guard.managed_lease(generation)
                    or self.unified.status.get("file_policy") is not True))
            except (ValueError, OSError):
                self.managed_identity = "0"*64
                self.managed_gap = True
        if self.quick.dropped != self.early_drops:
            self.early_drops = self.quick.dropped
            self.lost_evidence()
        marker = (self.event_losses, self.early_drops)
        if marker != self.loss_marker:
            self.loss_marker = marker
            self.recheck_until = time.monotonic()+35
        elif (self.recheck_until and time.monotonic() >= self.recheck_until
              and self.watch_checked and self.reset_at is None and not self.sweeps
              and not self.tasks.load()[1] and not self.quick.pending and not self.startup.retry):
            self.recheck_until = 0.
        data = self.unified.status
        unhealthy = (self.config_error or self.profile_error or self.integrity.get("valid") is not True
                      or self.deception_enabled and (self.deception is None or self.deception.coverage_incomplete)
                      or self.managed_gap or self.coverage_errors or self.reset_at is not None or self.xdg_changed
                      or self.startup.retry or self.tasks.dropped or self.recheck_until
                      or self.lsm_scope is False or self.shield.get("state") in ("stale", "degraded")
                      or self.browser.status.get("gaps") or self.browser.status.get("state") == "partial"
                      or self.kernel_alerts.state == "unavailable" or self.kernel_denials.state == "unavailable"
                      or data.get("mode") in ("unavailable", "safe") or data.get("partial")
                      or info.get("on_demand") or not self.engine_running(info)
                      or not current_definitions(info.get("db_time")))
        with self.learning_lock:
            recovering = self.resume_after and (time.monotonic() < self.resume_after
                                                or self.sweeps or self.tasks.load()[1])
            if not recovering:
                self.resume_after = 0.
            hearth_mesh.sync_learning_state(self.mesh, bool(unhealthy or recovering))
            self.profile.pause(bool(unhealthy or recovering or self.mesh.learning_frozen))

    def emit(self, level, *args, observed_process=None, **kwargs):
        rule = kwargs.get("rule_id")
        major = level == "match" and rule == "deception.major"
        if level == "error" or major:
            self.lost_evidence()
        recorded = self.log.emit(level, *args, **kwargs)
        if recorded is not False and level == "review":
            self.reviews.set()
        if recorded is False:
            return recorded
        # One trap may publish both a detailed review and a major alert.
        # Count the evidence once. The direct route also binds document
        # recovery candidates, so it owns the response to that alert.
        if (level == "review" and (rule or "").startswith("deception.")
                and getattr(getattr(self, "deception", None), "major_pending", False) is True):
            return recorded
        hearth_mesh.dispatch_monitor_signal(
            self, level, args[0] if args else "", args[1] if len(args) > 1 else "",
            rule, context=kwargs.get("context"), allow_response=not major, observed_process=observed_process,
        )
        if major and self.immune is not None:
            with hearth_mesh.get_monitor_immune_lock(self):
                self._dispatch_immune_major()
        return recorded

    def _refresh_immune_esys(self):
        reflex = getattr(self.immune, "reflex", None)
        esys = getattr(self.immune, "esys_guard", None) or getattr(reflex, "esys_guard", None)
        if esys is not None and hasattr(esys, "extra_protected_pids"):
            esys.extra_protected_pids = frozenset(self_identity.hearthav_sibling_pids())

    def _immune_telemetry_context(self):
        now = time.monotonic()
        burst = getattr(self, "burst", None)
        ren_rate, ent_shift = burst.immune_activity(now) if burst is not None and hasattr(burst, "immune_activity") else (0.0, 0.0)
        attr_pid = hearth_mesh.recent_attributed_proc(getattr(self, "deception", None), now)
        recent_startup = (now - getattr(getattr(self, "startup", None), "last_change_at", -1e9)) <= 30.0
        return ren_rate, ent_shift, attr_pid, recent_startup

    def _on_immune_thawed(self, incident_id, _lineage_id, _false_positive):
        levels = getattr(self, "_immune_ml_levels", None)
        if isinstance(levels, dict):
            for key in [k for k, v in levels.items() if v[1] == incident_id]:
                levels.pop(key, None)
        if getattr(self, "reviews", None) is not None:
            self.reviews.set()

    def _preserve_bulk_dir_clean(self, bulk_dir):
        if self.immune is None or getattr(self, "immune_readonly_home", False):
            return
        shadow = getattr(self.immune, "shadow", None)
        if shadow is None or not hasattr(shadow, "preserve_clean_directory"):
            return
        reflex = getattr(self.immune, "reflex", None)
        sentinel = getattr(self.immune, "ml_sentinel", None)
        burst, now = getattr(self, "burst", None), time.monotonic()
        if ((reflex is not None and hasattr(reflex, "has_active_containment") and reflex.has_active_containment())
                or (sentinel is not None and sentinel.telemetry_summary().get("frozen"))
                or (burst is not None and burst.immune_activity(now)[0] > 0.0)):
            return
        procs = getattr(self, "processes", None)

        def pending(path):
            return ((burst is not None and burst.recent_document(path, now))
                    or (procs is not None and procs.observed_writer(path)))

        shadow.preserve_clean_directory(bulk_dir, allowed_suffixes=bh.DOCUMENTS, max_files=16, skip_path=pending)

    def _sync_immune(self):
        enabled = bool(self.settings.get("immune_heal") and self.settings.get("watch_processes"))
        log = getattr(self, "log", None)
        if not enabled:
            hearth_mesh.immune_close(self)
            _bind_immune_observer(self, False)
            self.immune_readonly_home = self._immune_readonly_reported = False
            return
        home_root = HOME
        readonly_home = _home_is_readonly(home_root) and not hearth_mesh.scoped_heal_writable(home_root, events.STATE, statvfs_fn=os.statvfs)
        self.immune_readonly_home = readonly_home
        immune_mode = "freeze_only" if readonly_home else "graduated"
        if readonly_home and not getattr(self, "_immune_readonly_reported", False):
            self._immune_readonly_reported = True
            if log is not None:
                log.emit("error", "HearthImmune",
                         "Home directory is read-only under service confinement; active immune healing is limited to process containment.",
                         rule_id="immune.readonly_home")
        elif not readonly_home:
            self._immune_readonly_reported = False
        prefs = {"watch_processes": True, "immune_heal": True, "immune_mode": immune_mode}
        if hearth_mesh.immune_set_prefs(self, prefs):
            _bind_immune_observer(self, True)
            return
        try:
            import hearth_immune
            if not hearth_immune.available():
                _bind_immune_observer(self, False)
                return
            protected = [p for p in self.bulk if p.exists()] or [home_root / "Documents"]
            eng = hearth_immune.ImmuneEngine(
                state_dir=events.STATE / "immune", home_root=home_root, sys_root=Path("/"),
                protected_roots=protected, preferences=prefs,
            )
            if hasattr(eng, "prepare_live_session"):
                ready = eng.prepare_live_session(
                    on_thaw=getattr(self, "_on_immune_thawed", None),
                    readonly_home=readonly_home, document_suffixes=bh.DOCUMENTS,
                )
                if not ready and log is not None:
                    log.emit("error", "HearthImmune",
                             "HearthImmune baseline could not be verified; persistence healing will fail closed.",
                             rule_id="immune.baseline_error")
            hearth_mesh.immune_set(self, eng)
            _bind_immune_observer(self, True)
        except (OSError, ImportError, ValueError, RuntimeError) as exc:
            hearth_mesh.immune_set(self, None)
            _bind_immune_observer(self, False)
            if isinstance(exc, OSError) and exc.errno == errno.EROFS:
                self.immune_readonly_home = True
                if not getattr(self, "_immune_readonly_reported", False) and log is not None:
                    self._immune_readonly_reported = True
                    log.emit("error", "HearthImmune",
                             "Home directory is read-only under service confinement; active immune healing cannot initialize state.",
                             rule_id="immune.readonly_home")
            elif log is not None:
                log.emit("error", "HearthImmune", "HearthImmune initialization failed.", rule_id="immune.error")

    def _emit_immune_receipt(self, receipt, subject, pid, hearth_immune):
        status = getattr(receipt, "status", None)
        incident = getattr(receipt, "incident_id", None)
        valid = isinstance(incident, str) and re.fullmatch(r"(?:live|mesh|ml)-[0-9]{1,10}-[0-9]{1,20}-[0-9]{1,20}", incident)
        ref = f" Incident {incident}." if valid else ""
        if status == hearth_immune.HealStatus.ESCALATED_M5:
            self.log.emit("error", "HearthImmune", f"HearthImmune escalated incident to offline recovery (M5).{ref}", rule_id="immune.escalated_m5")
        elif status == hearth_immune.HealStatus.HEALED_VERIFIED:
            self.log.emit("change", "HearthImmune", f"HearthImmune completed containment and recovery checks.{ref}", rule_id="immune.healed")
        elif status == hearth_immune.HealStatus.EVICTION_UNCONFIRMED:
            self.log.emit("error", subject, "HearthImmune could not confirm termination. The app may have "
                          f"exited or may still be paused. No repair ran.{ref} (PID {pid})",
                          rule_id="immune.eviction_unconfirmed")
        elif status in (hearth_immune.HealStatus.FROZEN_M2, hearth_immune.HealStatus.CIRCUIT_BREAKER_HELD_M2):
            self.log.emit("review", subject, f"HearthImmune paused a high-risk process in reversible stasis (M2).{ref} (PID {pid})", rule_id="immune.ml_frozen")
        elif status == hearth_immune.HealStatus.THROTTLED_M1:
            self.log.emit("review", subject, f"HearthImmune throttled a suspicious process (M1).{ref} (PID {pid})", rule_id="immune.ml_throttled")

    def _observe_immune_telemetry(self, identity, lineage_id, vector16, dt_seconds, clean):
        if self.immune is None or not hasattr(self.immune, "assess_telemetry"):
            return
        pid_str, started, exe = identity
        pid = int(pid_str) if pid_str.isdigit() else 0
        if pid <= 1 or pid == os.getpid() or self_identity.is_hearthav_process(pid):
            return
        levels = self._immune_ml_levels
        try:
            import hearth_immune
            with hearth_mesh.get_monitor_immune_lock(self):
                if self.immune is None or not bh.same_process(identity):
                    return
                start = int(started)
                mesh = getattr(self, "mesh", None)
                # A cached verdict can veto learning. Only the original event
                # has the evidence to request more than reversible containment.
                cached = bool(mesh and mesh.is_pid_corroborated(pid, start))
                learn = self.settings.get("learn") and not self.profile.paused and not (mesh and mesh.learning_frozen)
                prev_lvl, incident = levels.get(identity, (0, ""))
                # M2 must retire this same incident's M1 damper before freezing.
                incident = incident or f"ml-{pid}-{start}-{time.monotonic_ns()}"
                _ass, rep = self.immune.assess_telemetry(
                    lineage_id, vector16, dt_seconds, pids=(pid,), expected_start_ticks=start,
                    corroborated=False, canary_tripped=False, allow_adapt=bool(learn and not cached),
                    is_benign_hint=bool(clean and not cached), incident_id=incident, min_dispatch_level=prev_lvl + 1,
                )
            lvl = int(getattr(rep, "final_response", 0)) if rep is not None else 0
            if lvl <= prev_lvl:
                return
            if identity not in levels and len(levels) >= 512:
                levels.pop(next(iter(levels), None), None)
            levels[identity] = (lvl, incident)
            self._emit_immune_receipt(rep, exe, pid, hearth_immune)
            if getattr(self, "reviews", None) is not None:
                self.reviews.set()
        except (ImportError, OSError, ValueError, RuntimeError):
            self.log.emit("error", "HearthImmune", "HearthImmune active response failed.", rule_id="immune.response_error")

    def _dispatch_immune_major(self):
        hearth_mesh.dispatch_trap_immune_response(self)

    def new_path(self, path):
        # A previous review may have an exact approval. In that case obtain
        # the full hash and let Log.emit verify the decision as usual.
        with self.log.lock:
            return self.log.db.execute(
                "SELECT 1 FROM events WHERE level='review' AND path=? LIMIT 1",
                (os.fsencode(path),)).fetchone() is None

    def refresh_preferences(self, now):
        """A metadata change can only request the usual verified settings snapshot."""
        periodic = now >= self.settings_verify_at
        if not periodic and now < self.settings_probe_at:
            return False
        try:
            current = stamp((preferences.STATE / preferences.NAME).lstat())
        except OSError:
            current = None
        changed = current != self.settings_stamp
        # Use existing loop wakeups. Bound extra ledger checks under rapid
        # replacement, without postponing the regular integrity check.
        delay = 1 if changed and not periodic else .25
        self.settings_probe_at = max(self.settings_probe_at, now + delay)
        if not periodic and not changed:
            return False
        if periodic:
            self.settings_verify_at = now + 10
        # Capture before configure, so a concurrent save remains observable.
        self.settings_stamp = current
        self.configure(periodic=(periodic and not changed))
        return True

    def configure(self, *, periodic=False):
        previous_verified = self.integrity["valid"]
        try:
            if periodic:
                self.integrity, settings = preferences.snapshot(self.log, periodic=True)
            else:
                self.integrity, settings = preferences.snapshot(self.log)
        except (OSError, ValueError, RecursionError, sqlite3.Error):
            self.integrity, settings = {"valid": False, "issue": "unreadable"}, None
        if settings is None:
            self.settings = preferences.DEFAULTS.copy()
            # The guard independently reports broken history and startup checkpoint gaps.
            if self.integrity["valid"] and (not self.config_error or not previous_verified):
                self.log.emit("error", "Preferences", "Preferences could not be verified. Using alert-only defaults.")
        else:
            self.settings = settings
        self.config_error = settings is None
        p = self.settings
        discharging = p["energy"] == "adaptive" and preferences.battery()
        self.power = preferences.schedule(p, discharging)
        self.worker.configure(p, self.power["economy"])
        self.burst.threshold = p["burst_count"]
        self.startup.developer = p["developer_watch"] and self.startup.roots == bh.STARTUP
        if self.deception is not None: self.deception.set_sensitivity(p["sensitivity"])
        default_sink = hearth_mesh.configure_monitor_mesh(self.mesh, p, verifier=bool(self.verifier), economy=bool(self.power["economy"]))
        if getattr(self, "wall_cue_sink", None) is None: self.wall_cue_sink = default_sink
        self._sync_immune()
        if self.watch_profile:
            if guard.LSM:
                covered = literal_downloads()
                if not covered and self.lsm_scope is not False:
                    self.log.emit("error", "Kernel policy", "The Downloads folder is outside the supported kernel policy.")
                self.lsm_scope = covered
            changed = desktop_dirs() != self.roots or xdg_dirs("Documents", "Pictures") != self.bulk
            if changed and not self.xdg_changed:
                self.log.emit("error", "Desktop folders", "Desktop folder locations changed. Check monitor coverage.")
            self.xdg_changed = changed
        if self.processes:
            if not p["watch_processes"]:
                self.process_count = self.process_at = 0
            elif self.last_scheduled_process is not None:
                # Resume faster checks from the last scheduled sample.
                # Keep any earlier deadline and leave extra passes independent.
                self.process_at = min(self.process_at, self.last_scheduled_process + self.power["interval"])
            if not p["watch_processes"] or not p["inspect_maps"]:
                self.processes.pending.clear()
            self.processes.batch = self.power["mappings"] if p["inspect_maps"] else 0
            self.processes.baseline = self.profile if p["learn"] else None
            self.processes.sensitivity = p["sensitivity"]
            self.processes.rescan = self.tasks.submit if p["deep_review"] else None

    def sample_processes(self, now):
        if self.processes:
            self.processes.rapid(now, self.settings["watch_processes"] and
                                 self.settings["deep_review"] and not self.power["economy"])
        if not self.processes or not self.settings["watch_processes"]:
            self.quick.urgent.clear()
            return
        scheduled = now >= self.process_at
        extra = (self.quick.urgent.is_set() and now >= self.extra_at
                 and self.settings["deep_review"] and not self.power["economy"])
        if not scheduled and not extra:
            return
        self.quick.urgent.clear()
        if scheduled:
            self.last_scheduled_process = now
            self.process_at = now + self.power["interval"]
        else:
            # A file storm must neither starve periodic sampling nor cause a busy loop.
            self.extra_at = now + 10
        if self.immune is not None:
            self._refresh_immune_esys()
        self.process_count = self.processes.check()
        if self._immune_ml_levels:
            live = self.processes.seen
            self._immune_ml_levels = {k: v for k, v in self._immune_ml_levels.items() if k in live}
        if self.deception is not None:
            self.deception.inspect_process_recon(now, economy=self.power["economy"])

    def check_shield(self, *, periodic=True):
        if os.environ.get("HEARTHAV_BOOT") != "1":
            return "off"
        sample = guard.shield_status()
        if sample["state"] == "stale":
            if not periodic:
                return "stale"
            self.shield_misses += 1
            if self.shield_misses < 3:
                return "stale"
        else:
            self.shield_misses = 0
        for key, rule in (("blocked", "shield.blocked"), ("system_changes", "shield.configuration")):
            if sample[key] and sample[key] != self.shield.get(key):
                self.log.emit("change", "Downloads policy" if key == "blocked" else "System configuration",
                              core_alerts.SHIELD[rule], rule_id=rule)
        if sample["state"] in ("degraded", "stale") and sample["state"] != self.shield.get("state"):
            self.log.emit("error", "Kernel policy", "Kernel protection coverage incomplete")
        self.shield = sample
        return sample["state"]

    def refresh_shield(self, now, periodic):
        if not self.shield_wake.take(now) and not periodic:
            return
        previous = self.shield
        state = self.check_shield(periodic=periodic)
        if state in ("active", "degraded") and self.shield_wake.arm(now):
            # Close the race between the validated read and watch registration.
            state = self.check_shield(periodic=False)
        if state not in ("active", "degraded"):
            self.shield_wake.close()
        if not periodic and self.shield != previous:
            self.reviews.set()

    def checkpoint_model(self):
        try:
            self.profile.checkpoint(self.settings["learn"] and not self.profile_error)
        except (OSError, ValueError):
            self.profile_error = True
            self.log.emit("error", "Baseline", "Could not save the local baseline.")
        if self.immune is not None and hasattr(self.immune, "checkpoint_ml"):
            with suppress(OSError, ValueError):
                self.immune.checkpoint_ml()

    def problem(self, path, reason, *, quota=False):
        # Count quota pressure once per walk. Only alert once per outage.
        if quota and self._walk_limited:
            return
        self.watch_checked = False
        self.lost_evidence()
        self._walk_errors += 1
        self.coverage_errors = self._walk_errors
        if quota:
            self._walk_limited = True
            if self._watch_budget_warned:
                return
            self._watch_budget_warned = True
        if self.coverage_errors <= 20:
            self.log.emit("error", path, reason)

    def watch_directory(self, path, ref):
        is_root = path in self.root_paths
        if not is_root and (len(self.watches.paths) >= self.watch_budget or time.monotonic() < self._enospc_until):
            self.problem(path, "Inotify watch budget reached. Some subdirectories are not watched.", quota=True)
            return
        try:
            wd = self.watches.add(path, ref)
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                # A watch failure must not abort enumeration of readable files.
                self.problem(path, exc.strerror or "Could not watch this folder.")
                return
            delay = max(_ENOSPC_BASE_BACKOFF, self._enospc_backoff * 2.0)
            self._enospc_backoff = min(_ENOSPC_MAX_BACKOFF, delay)
            self._enospc_until = time.monotonic() + self._enospc_backoff
            self.problem(path, "Inotify watch limit reached (ENOSPC). Retrying watch registration later.", quota=True)
            return
        if is_root:
            self.root_watches[path] = wd

    def recheck_roots(self, now):
        """Notice newly available folders without watching the entire home directory."""
        if now < self.root_check_at or self.reset_at is not None or self.sweeps:
            return
        self.root_check_at = now + 15
        available = set()
        for path in self.root_paths:
            if self.watches.paths.get(self.root_watches.get(path)) == path:
                continue
            try:
                fd = pinned(path)
                try:
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        available.add(path)
                finally:
                    os.close(fd)
            except OSError:
                # Optional roots may be absent. The regular walk reports I/O errors.
                continue
        if available:
            self.watch_checked = False
            self.lost_evidence()
            self.sweeps.append(self.sweep([p for p in self.roots if p in available],
                                          [p for p in self.bulk if p in available]))

    def sweep(self, roots, bulk, live=False):
        for root in roots:
            for path, info in walk(root, self.problem, self.watch_directory, optional=True):
                identity = None if live else stamp(info)
                if live or not self.worker.cached(path, identity):
                    self.tasks.submit(path, live, info.st_size, sweep_tag=identity)
                    if live:
                        self.quick.submit(path)
                yield True
        for root in bulk:
            for bulk_dir, _ in _walk_bulk_dirs(root, self.problem, self.watch_directory):
                self._preserve_bulk_dir_clean(bulk_dir)
                yield True

    def handle(self):
        now = time.monotonic()
        gap = False
        for path, mask in self.watches.read():
            if path is None:
                self.event_losses += 1
                self.problem("inotify", "Event overflow. Rebuilding watches and rechecking files.")
                self.reset_at = now
                gap = True
                continue
            if mask & (bh.MOVE_SELF | bh.DELETE_SELF):
                # Unlinked directories remove their own watch. A renamed directory
                # may have left the tree. Coalesce rebuilds during bulk moves.
                if path in self.root_paths:
                    self.problem(path, "Watched folder moved or disappeared. Rechecking coverage.")
                    if self.reset_at is None or self.reset_at > now + 3:
                        self.reset_at = now + 3
                    gap = True
                elif mask & bh.MOVE_SELF and self.reset_at is None:
                    self.reset_at = now + 45
                continue
            content = any(path.is_relative_to(root) for root in self.roots)
            if mask & bh.ISDIR:
                if mask & (bh.CREATE | bh.MOVED_TO):
                    if not content and (path.name in _BULK_PRUNE_DIRS or any(p in _BULK_PRUNE_DIRS for p in path.parts)):
                        continue
                    if len(self.sweeps) < 256:
                        self.sweeps.appendleft(self.sweep([path] if content else [],
                                                          [] if content else [path], True))
                    elif self.reset_at is None:
                        self.problem(path, "Large directory burst. Rechecking coverage.")
                        self.reset_at = now + 3
                        gap = True
                continue
            if mask & (bh.CLOSE_WRITE | bh.DELETE | bh.MOVED_FROM | bh.MOVED_TO | bh.CREATE):
                self.burst.record(path, now, mask)
            if content and mask & (bh.CLOSE_WRITE | bh.MOVED_TO | bh.ATTRIB | bh.CREATE):
                try:
                    st = path.lstat()
                    if stat.S_ISREG(st.st_mode) and (not mask & bh.CREATE or st.st_size):
                        self.tasks.submit(path, True, st.st_size)
                        self.quick.submit(path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    self.problem(path, exc.strerror)
        self.burst.settle(time.monotonic(), reset=gap,
                          queued=getattr(self.watches, "drained", True) is False)

    def stalled(self):
        return time.monotonic() - self.worker.last_progress > 180

    def engine_running(self, info):
        """An earlier engine report can still be visible during a reload."""
        return bool(not self.stop and self.worker.phase == "Monitoring" and not self.worker.fatal
                    and self.worker.is_alive() and self.quick.is_alive() and not self.stalled()
                    and info.get("engine") and info.get("signatures") and info.get("database"))

    def roots_watched(self):
        home = Path.home()
        required = {home/"Downloads", home/"Desktop", home/"Documents"}
        if any(self.watches.paths.get(self.required_watches.get(path)) != path for path in required):
            self.required_watches = {path: wd for wd, path in self.watches.paths.items() if path in required}
        return self.required_watches.keys() == required

    def scanner_state(self, info):
        """Report live coverage without requiring the lease that this report gates."""
        if info.get("on_demand"):
            return "on_demand"
        if not self.engine_running(info):
            return "engine"
        if not current_definitions(info.get("db_time")):
            return "definitions"
        if self.config_error or self.profile_error or self.integrity.get("valid") is not True:
            return "settings"
        if (self.recheck_until or self.tasks.dropped or self.startup.retry or self.quick.dropped != self.early_drops
                or self.event_losses != self.loss_marker[0]):
            return "queue"
        if (self.coverage_errors or self.reset_at is not None or self.xdg_changed or self.lsm_scope is False
                or not self.watch_profile or not self.watch_checked or not self.roots_watched()):
            return "watch"
        if self.settings["browser_watch"] and (self.browser.status.get("state") != "observed"
                                               or self.browser.status.get("gaps")):
            return "browser"
        data = self.unified.status
        if (self.shield.get("state") in ("stale", "degraded") or self.kernel_alerts.state == "unavailable"
                or self.kernel_denials.state == "unavailable" or data.get("file_policy") is not True
                or data.get("mode") != "lsm" or data.get("partial") is not False or data.get("zones_unavailable")
                or data.get("control") is not True or data.get("pending") is not False
                or data.get("profile") not in ("strict", "lockdown")):
            return "kernel"
        return "ready"

    def _immune_status_snapshot(self):
        snap = {"active": self.immune is not None, "readonly_home": self.immune_readonly_home}
        if self.immune is not None:
            sentinel = getattr(self.immune, "ml_sentinel", None)
            if sentinel is not None and hasattr(sentinel, "telemetry_summary"):
                snap["ml_sentinel"] = sentinel.telemetry_summary()
            if getattr(self.immune, "ml_checkpoint_error", False):
                snap["ml_checkpoint_error"] = True
        return snap

    @staticmethod
    def _status_state_key(data):
        key = hearth_mesh.strip_volatile_status({k: v for k, v in data.items() if k not in ("updated", "monotonic")})
        imm = key.get("immune")
        if isinstance(imm, dict) and isinstance(imm.get("ml_sentinel"), dict):
            ml = {k: v for k, v in imm["ml_sentinel"].items()
                  if k not in ("total_ticks", "skipped_ticks", "wakeup_skip_pct")}
            key["immune"] = {**imm, "ml_sentinel": ml}
        return key

    def _build_status(self):
        _, remaining = self.tasks.load()
        counts, info, _ = self.worker.summary()
        return dict(pid=os.getpid() if not self.stop else 0, started=self.started,
                    updated=time.time(), started_monotonic=self.started_monotonic, **guard.heartbeat(),
                    phase=self.worker.phase if not self.stop else "Stopped",
                    loading_since=self.worker.last_progress if self.worker.phase == notify.LOADING else None,
                    folders=[str(p) for p in self.roots], bulk=[str(p) for p in self.bulk],
                    audit=self.integrity, watches=len(self.watches.paths), pending=remaining, enumerating=bool(self.sweeps),
                    checked_processes=self.process_count, startup=len(self.startup.checked),
                    mappings=dict(self.processes.stats) if self.processes else {},
                    unified=self.unified.status, kernel_alerts=self.kernel_alerts.state,
                    kernel_denials=self.kernel_denials.state,
                    counts=counts, last_walk=self.last_reconcile, early_review_drops=self.quick.dropped,
                    last_drained=self.last_full, coverage_errors=self.coverage_errors,
                    event_losses=self.event_losses,
                    scanner_state=self.scanner_state(info) if self.managed_identity else None,
                    learning_paused=self.settings["learn"] and self.profile.paused,
                    baseline=self.profile.summary(), power=self.power, browser=self.browser.status, shield=self.shield,
                    deception=self.trap_status(), immune=self._immune_status_snapshot(),
                    mesh=hearth_mesh.status_snapshot(self.mesh),
                    request_id=self.worker.request_id, protections=self.settings, config_error=self.config_error,
                    profile_error=self.profile_error, xdg_changed=self.xdg_changed, lsm_scope=self.lsm_scope, **info)

    def publish(self):
        data = self._build_status()
        events.save("status.json", data)
        self._published_state = self._status_state_key(data)
        self._published_at = time.monotonic()

    def publish_periodic(self, now, min_interval=10.0):
        data = self._build_status()
        state_key = self._status_state_key(data)
        if (
            not self.stop
            and self._published_state == state_key
            and (now - self._published_at) < min_interval
        ):
            return False
        self.publish()
        self._published_at = now
        return True

    def idle_wait_seconds(self, now, *, walking, next_deadlines):
        if walking: return self.power["idle"]
        if bool(self.processes and self.settings["watch_processes"] and self.settings["deep_review"] and not self.power["economy"]): return 0.4
        cap = 30.0 if (self.power["economy"] and getattr(self, "mesh_wake", None) is not None and self.mesh_wake.fileno() is not None) else 2.0
        upcoming = [t for t in next_deadlines if t and t > now]
        pending = self.burst.replacements.next_check
        if pending is not None:
            upcoming.append(max(pending, now + 0.05))
        return cap if not upcoming else max(0.05, min(cap, min(upcoming) - now))

    def run(self, *, install_stop_handlers=False):
        recorded = initialized = False
        try:
            if install_stop_handlers:
                for sig in (signal.SIGINT, signal.SIGTERM):
                    signal.signal(sig, lambda *_: setattr(self, "stop", True))
            self.log.record("monitor_started", "monitor", pid=os.getpid())
            recorded = True
            try:
                self.profile = adaptive.Baseline.from_disk(preferences.private_json(adaptive.MODEL, 65536))
                self.worker.profile = self.profile
            except FileNotFoundError:
                pass
            except (ValueError, OSError, RecursionError, TypeError):
                self.log.emit("error", "Baseline", "Invalid local baseline. Review or reset it.")
                self.profile_error = True
            hearth_mesh.load_monitor_checkpoint(self.mesh, self._mesh_ckpt_path, self._mesh_ckpt_key)
            self.refresh_preferences(time.monotonic())
            self.profile.pause(True)
            for start in (self.reviews.start, self.worker.start, self.quick.start):
                if self.stop:
                    break
                start()
            else:
                initialized = True
            startup_at = sweep_at = publish_at = freshness_at = 0
            generation = published_request = 0
            profile_at = time.monotonic()+60
            previous_head = None
            full_at = time.monotonic() + 86400
            drained = False
            if not self.stop:
                self.start_traps()
            while not self.stop:
                now = time.monotonic()
                if not self.worker.is_alive() or not self.quick.is_alive():
                    raise RuntimeError(self.worker.fatal or "scan worker exited")
                if self.stalled():
                    self.log.emit("error", "ClamAV", "Scan worker stalled. Restarting the monitor.")
                    raise RuntimeError("scan worker stalled")
                if drops := self.tasks.take_drops():
                    self.event_losses += drops
                    self.problem("inotify", "Live queue filled. Scheduling a new walk.")
                    self.reset_at = now
                if self.reset_at is not None and now >= self.reset_at:
                    self.burst.settle(now, reset=True)
                    self.watch_checked = False
                    self.required_watches.clear()
                    self.root_watches.clear()
                    self.watches.close()
                    self.watches = bh.Watches()
                    self.sweeps.clear()
                    self.reset_at, sweep_at = None, 0
                # New installations start scanning before setup finishes.
                # Re-read the verified choices and revisit earlier matches
                # once the installer releases this copy of the app.
                installing = DESKTOP_INSTALL and response.setup_pending()
                arm = self.verifier and self.worker.responder is None and not installing
                if arm:
                    self.settings_verify_at = 0
                configured = self.refresh_preferences(now)
                if arm:
                    self.worker.responder = self.log
                    self.worker.invalidate()
                    sweep_at = 0
                if now >= profile_at:
                    self.checkpoint_model()
                    _, self._mesh_ckpt_saved_s = hearth_mesh.maybe_save_checkpoint(
                        self.mesh, self._mesh_ckpt_path, self._mesh_ckpt_key,
                        last_saved_s=self._mesh_ckpt_saved_s, now_s=now)
                    profile_at = now + (180 if self.power["economy"] else 60)
                if previous_head != self.integrity:
                    print(("<5>" if self.integrity["valid"] else "<2>") +
                          json.dumps(dict(event="activity_checkpoint", **self.integrity)), flush=True)
                    previous_head = self.integrity
                if now >= startup_at and not installing:
                    self.startup.check()
                    startup_at = now + (30 if self.power["economy"] else 15)
                _, info, current_generation = self.worker.summary()
                if now >= freshness_at and info.get("db_time"):
                    if not current_definitions(info["db_time"]):
                        self.log.emit("error", "FreshClam", inspection.DEFINITIONS_INVALID)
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
                    # Continue publishing unresolved gaps until a complete clean walk.
                    self.watch_budget = _inotify_watch_budget()
                    self._walk_errors, self._walk_limited = 0, False
                    self.sweeps.append(self.sweep(self.roots, self.bulk))
                    sweep_at = now + self.power["sweep"]
                    drained = False
                self.handle()
                self.recheck_roots(now)
                if not installing:
                    self.sample_processes(now)
                if self.deception is not None:
                    self.deception.poll(now)
                if self.immune is not None and hasattr(self.immune, "poll_control"):
                    self.immune.poll_control()
                self.browser.step(self.watch_profile and self.settings["browser_watch"], now, self.power["economy"])
                walking = self.sweeps and self.tasks.load()[0] < 50000
                if walking:
                    for _ in range(self.power["batch"]):
                        if next(self.sweeps[0], False) is False:
                            self.sweeps.popleft()
                            if not self.sweeps:
                                self.last_reconcile = time.time()
                                self.watch_checked = not self._walk_errors and self.reset_at is None
                                if self.watch_checked:
                                    self.coverage_errors = 0
                                    self._enospc_backoff = self._enospc_until = 0.0
                                    self._watch_budget_warned = False
                            break
                if not (self.sweeps or self.tasks.load()[1] or drained):
                    if info:
                        self.last_full = time.time()
                        self.log.record("queue_drained", "monitor", watch_errors=self.coverage_errors,
                                        **self.worker.summary()[0])
                        drained = True
                request = self.worker.request_id
                periodic = now >= publish_at
                boot = os.environ.get("HEARTHAV_BOOT") == "1"
                if periodic and not installing and (boot or (DESKTOP_INSTALL and
                        (self.unified.generation or Path("/etc/hearthd/desktop.json").is_file()))):
                    self.unified.poll(self.emit, expected=DESKTOP_INSTALL or bool(self.managed_identity))
                    self.quick.fast_enabled = not info.get("on_demand") and self.unified.status.get("mode") in ("lsm", "cgroup")
                    if (self.quick.fast_enabled and self.quick.fast is None
                            and FastWorker.PROGRAM.exists()):
                        self.quick.fast = FastWorker()
                if periodic and boot:
                    self.kernel_alerts.poll(self.emit)
                    self.kernel_denials.poll(self.emit)
                if self.mesh_wake is not None and self.mesh_wake.fileno() is not None:
                    for cued_pid in self.mesh_wake.drain():
                        if self.processes is not None and hasattr(self.processes, "inspect_cued_now"):
                            self.processes.inspect_cued_now(cued_pid)
                self.refresh_shield(time.monotonic(), periodic)
                self.refresh_learning(info, periodic=periodic)
                reviewed = self.reviews.take(time.monotonic())
                if reviewed or configured or request != published_request:
                    published_request = request
                    self.publish()
                    self._published_at = now
                elif periodic:
                    published_request = request
                    self.publish_periodic(now, min_interval=10.0)
                if self.verifier and request:
                    self.verifier.tick(request, self.log)
                if periodic:
                    # Retry a failed enumeration or a removed root promptly.
                    # Cap the retry rate while the underlying problem persists.
                    if (self.managed_identity and not self.sweeps
                            and (not self.watch_checked or not self.roots_watched())):
                        sweep_at = min(sweep_at, now+30)
                    heartbeat(self.integrity, info, self.managed_identity,
                              self.scanner_state(info) if self.managed_identity else None)
                    publish_at = now + (30.0 if (self.power["economy"] and self.mesh_wake.fileno() is not None) else 2)
                extra_fds = list(self.deception.select_fds()) if self.deception is not None else []
                if self.mesh_wake is not None and self.mesh_wake.fileno() is not None: extra_fds.append(self.mesh_wake.fileno())
                if self.immune is not None and hasattr(self.immune, "control_fd"):
                    ctl_fd = self.immune.control_fd()
                    if ctl_fd is not None: extra_fds.append(ctl_fd)
                deadlines = (publish_at, startup_at, sweep_at, profile_at, self.settings_verify_at,
                             self.process_at if self.settings["watch_processes"] else 0)
                wait_for = self.idle_wait_seconds(time.monotonic(), walking=bool(walking), next_deadlines=deadlines)
                self.reviews.wait(self.watches.fd, wait_for, self.shield_wake, extra_fds)
        except BaseException as primary:
            try:
                self._finish(recorded, initialized)
            except Exception as secondary:
                raise primary from secondary
            raise
        self._finish(recorded, initialized)

    def _finish(self, recorded, initialized):
        self.stop = True
        # Run in reverse order. Stop producers first. Even a failed journal
        # write must leave a writable status channel reporting the stop.
        with ExitStack() as cleanup:
            cleanup.callback(self.publish)
            if self.verifier:
                cleanup.callback(self.verifier.close)
            if recorded:
                cleanup.callback(self._record_stop)
            if initialized:
                cleanup.callback(self.checkpoint_model)
                cleanup.callback(lambda: hearth_mesh.maybe_save_checkpoint(self.mesh, self._mesh_ckpt_path, self._mesh_ckpt_key, force=True))
            cleanup.callback(self.deep_probe_worker.close)
            cleanup.callback(self.mesh_wake.close)
            if self.worker.ident is not None:
                cleanup.callback(self.worker.join, timeout=3)
            if self.quick.ident is not None:
                cleanup.callback(self._join_early_review)
            cleanup.callback(self.shield_wake.close)
            cleanup.callback(self.reviews.close)
            cleanup.callback(self.watches.close)
            cleanup.callback(self.quick.finish)
            cleanup.callback(self.tasks.finish)
            if self.deception is not None:
                self.deception.close()
            hearth_mesh.immune_close(self)

    def _record_stop(self):
        # Snapshot after bounded joins. A late worker may still log evidence.
        _, pending = self.tasks.load()
        counts = self.worker.summary()[0]
        counts.setdefault("checked", 0)
        self.log.record("monitor_stopped", "monitor", pending=pending, enumerating=int(bool(self.sweeps)),
                        watch_errors=self.coverage_errors, **counts)

    def _join_early_review(self):
        self.quick.join(timeout=2.2)
        if self.quick.fast and not self.quick.is_alive():
            self.quick.fast.close()


def serve():
    launcher = guard.reader_launcher()
    if (Path(__file__).resolve() == Path("/usr/lib/hearthav/monitor.py") and launcher
            and os.readlink("/proc/self/exe") != launcher):
        raise RuntimeError("Use the installed HearthAV launcher for this monitor.")
    events.prepare()
    with os.fdopen(os.open(STATE / "monitor.lock", os.O_APPEND | os.O_CREAT | os.O_WRONLY |
                            os.O_NOFOLLOW, 0o600), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("A HearthAV monitor is already active")
        log = events.Log(desktop=os.getenv("HEARTHAV_BOOT") != "1", background=True)
        monitor = None
        try:
            monitor = Monitor(log)
            monitor.run(install_stop_handlers=True)
        finally:
            if monitor is not None and (monitor.worker.is_alive() or monitor.quick.is_alive()):
                # A bounded join expired. An in-flight check may still log evidence.
                log.drain_notices()
            else:
                log.close()
