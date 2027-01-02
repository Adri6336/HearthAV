# SPDX-License-Identifier: GPL-2.0-only
"""Defensive observations only. No process intervention or collection of raw arguments."""
from collections import Counter, OrderedDict, namedtuple
import ctypes
import hashlib
import adaptive
import inspection
import ipaddress
from itertools import islice
import sys
import os
from pathlib import Path
import stat
import struct
import time

from scanner import HOME, STARTUP, DOC, SECRETS, digest, regular, rules, stamp, walk
from events import save, load
from decisions import fingerprint
from document_changes import (DocumentReplacements, SlowDripStructuralTracker, analyze_structural_damage,
                              evaluate_writer_shift, max_profile_entropy, read_file_profile, routine_rename_damaged)
import mem_inspector
from mem_inspector_rules import is_tmp_build_candidate, is_verified_tmp_build_path, to_immune_threat_delta
import browser_runtime_rules as _brr
import self_identity


DOCUMENTS = DOC | {".odt", ".ods", ".pptx", ".rtf", ".zip", ".svg", ".psd", ".raw", ".heic", ".md", ".xlsx", ".odg",
                   ".odp", ".epub", ".tex", ".sql", ".db", ".sqlite", ".sqlite3", ".py", ".js", ".ts", ".rs", ".go",
                   ".c", ".cpp", ".java", ".kdbx", ".json", ".yaml", ".yml", ".toml", ".env", ".pem", ".key",
                   ".tar", ".7z", ".mp4", ".mov", ".mkv"}
ROUTINE = {".tmp", ".temp", ".bak", ".backup", ".old", ".part", ".partial", ".swp",
           ".crdownload", ".gpg", ".age", ".sig", ".asc", ".gz", ".xz", ".zst", ".bz2"}
CRYPTO_ROUTINE = {".gpg", ".age"}
WRITER_WINDOW = 15.0


def _target_token(path):
    """Compare exact filesystem spellings without keeping per-process path lists."""
    return hashlib.sha256(os.fsencode(path)).digest()


def _document_target(target):
    """Only document names and their tracked added suffixes can appear in Changes."""
    stem, suffix = os.path.splitext(target)
    suffix = suffix.lower()
    if suffix in DOCUMENTS:
        return True
    if not suffix or (suffix in ROUTINE and suffix not in CRYPTO_ROUTINE):
        return False
    return os.path.splitext(stem)[1].lower() in DOCUMENTS


def _activity_scores(added, removed, crypto, recent, slow, entropy):
    """Scale one consistent set of observations, either aggregate or writer-specific."""
    fast_score = min(1.0, (added + removed + 0.5 * crypto) / 6.0)
    burst_score = min(1.0, max(0, recent - 2) / 12.0)
    slow_score = min(0.65, max(0, slow - 5) / 40.0)
    rate = max(fast_score, burst_score, slow_score)
    if rate <= 0.0:
        return 0.0, 0.0
    if entropy > 0.72:
        shift = min(1.0, (entropy - 0.65) / 0.30)
    else:
        shift = 0.0
    return round(rate, 5), round(shift, 5)


class Changes:
    """Watch early file name and destructive bursts separately from the 10 s counter."""
    def __init__(self, emit, *, report_rule_ids=False):
        self.emit = emit
        self._report_rule_ids = report_rule_ids
        self.threshold = 30
        self.recent = OrderedDict()
        self.last = -100
        self.fast = OrderedDict()
        self.replacements = DocumentReplacements()
        self.added_suffixes = Counter()
        self.crypto_suffixes = Counter()
        self.removed_suffixes = Counter()
        self.last_fast = {}
        self.slow_window = 120
        self.slow_threshold = 45
        self.slow = OrderedDict()
        self.last_slow = -200
        self._last_entropy_at = -100.0
        self._last_pair_sample = -100.0
        self._last_entropy = 0.0
        self._last_entropy_ts = -100.0
        self._last_entropy_token = None
        self._last_profile = None
        self._prior_profiles = OrderedDict()
        self._last_path_sample = OrderedDict()
        self._recent_removed = OrderedDict()
        self._slow_drip = SlowDripStructuralTracker()
        self._writer_index = None
        self._writer_reset_at = -1.0
        self._pending_versions = {}
        self._queued_events = False

    def _emit_doc(self, path, reason, rule_id):
        if self._report_rule_ids:
            self.emit("review", path, reason, rule_id=rule_id)
        else:
            self.emit("review", path, reason)

    def warn(self, reason, path, now, rule_id="document.replacements"):
        if now - self.last_fast.get(reason, -100) > 60:
            self._emit_doc(path.parent, reason, rule_id)
            self.last_fast[reason] = now

    def settle(self, now, *, reset=False, queued=False):
        """Finish a watch batch before reviewing replacements, including on idle ticks."""
        if reset or queued or self._queued_events:
            # Inotify supplies no creation time. A backlog may predate any
            # handle sampled before the last batch was drained.
            self._writer_reset_at = now
            self._pending_versions.clear()
        self._queued_events = queued
        if reset:
            self.replacements.clear()
            self._writer_index = None
            return
        if queued:
            return
        path = self.replacements.review_path(now)
        if path is None:
            return
        # A simultaneous rush or bulk warning already asked for review.
        last = max(self.last, self.last_slow, *self.last_fast.values())
        if now - last > self.replacements.WINDOW_SECONDS:
            self.warn(inspection.DOCUMENT_REPLACEMENTS, path, now)

    def expire_fast(self):
        _, (_, suffix, counts) = self.fast.popitem(last=False)
        counts[suffix] -= 1
        if not counts[suffix]:
            del counts[suffix]

    def remember(self, path, now, suffix, counts):
        # Added suffixes exclude document types. A given path can only
        # belong to one of these counters during its lifetime.
        if path not in self.fast:
            counts[suffix] += 1
        self.fast[path] = (now, suffix, counts)
        self.fast.move_to_end(path)
        if len(self.fast) > 128:
            self.expire_fast()

    @staticmethod
    def remember_document(history, path, now, window, capacity):
        # Retain the latest timestamp for each distinct path. Repeated saves
        # must not evict other documents from the same time window.
        while history and not 0 <= now - next(iter(history.values())) <= window:
            history.popitem(last=False)
        history[path] = now
        history.move_to_end(path)
        if len(history) > capacity:
            history.popitem(last=False)

    def record(self, path, now, mask=0):
        self._writer_index = None
        suffix = path.suffix.lower()
        if mask & CREATE and not mask & (CLOSE_WRITE | MOVED_TO | MOVED_FROM | DELETE):
            # A long-running save restores the original name before close.
            # Creation alone cannot establish a write or a recovery target.
            if suffix in DOCUMENTS:
                self.replacements.cancel(path)
                if self._pending_versions:
                    self.take_version(_target_token(path))
            return
        if mask & (MOVED_TO | CLOSE_WRITE | MOVED_FROM | DELETE):
            while self.fast and now - next(iter(self.fast.values()))[0] > 2:
                self.expire_fast()
            if (suffix and suffix not in DOCUMENTS and suffix not in ROUTINE
                    and (mask & (MOVED_TO | CLOSE_WRITE) or self.replacements.pending or self.replacements.pairs)):
                original = path.with_suffix("")
                if original.suffix.lower() in DOCUMENTS:
                    self._extra_suffix(original, path, suffix, now, mask)
            elif (mask & (MOVED_TO | CLOSE_WRITE) and suffix in CRYPTO_ROUTINE
                    and path.with_suffix("").suffix.lower() in DOCUMENTS):
                self.remember(path, now, suffix, self.crypto_suffixes)
                if self.crypto_suffixes[suffix] >= 8:
                    self.warn(inspection.EXTENSION_RUSH, path, now, "document.extension_rush")
            elif mask & (MOVED_FROM | DELETE) and suffix in DOCUMENTS:
                self.replacements.observe(path, None, now, deleted=bool(mask & DELETE))
                self._recent_removed[path] = now
                self._recent_removed.move_to_end(path)
                while self._recent_removed and not 0 <= now - next(iter(self._recent_removed.values())) <= 3.0:
                    self._recent_removed.popitem(last=False)
                self.remember(path, now, suffix, self.removed_suffixes)
                if len(self.removed_suffixes) >= 2 and sum(self.removed_suffixes.values()) >= 8:
                    self.warn(inspection.DESTRUCTIVE_RUSH, path, now, "document.destructive_rush")
            elif (mask & (MOVED_TO | CLOSE_WRITE) and suffix in ROUTINE and suffix not in CRYPTO_ROUTINE):
                self._maybe_routine_damage(path, suffix, now)
            elif suffix in DOCUMENTS:
                self.replacements.cancel(path)
        if suffix not in DOCUMENTS:
            return
        if self._pending_versions:
            self._observe_version(path, now, mask)
        self.remember_document(self.recent, path, now, 10, 300)
        if now-self.last > 60 and len(self.recent) >= self.threshold:
            self._emit_doc(path.parent,
                           f"At least {self.threshold} documents changed, moved or disappeared in 10 seconds. "
                           "Check for unexpected bulk changes.", "document.bulk_change")
            self.last = now
        if not mask or mask & (MOVED_TO | CLOSE_WRITE | MOVED_FROM | DELETE):
            self.remember_document(self.slow, path, now, self.slow_window, 512)
            if now - self.last_slow > self.slow_window and len(self.slow) >= self.slow_threshold:
                self._emit_doc(path.parent, inspection.SLOW_RANSOMWARE, "document.slow_ransomware")
                self.last_slow = now
        if mask & (MOVED_TO | CLOSE_WRITE) and self._should_sample_write(path, now):
            self._sample_write_entropy(path, now)

    def _should_sample_write(self, path, now):
        if (len(self.recent) >= 3 or len(self.fast) >= 2) and now - self._last_entropy_at >= 1.5:
            return True
        return path in self._prior_profiles and now - self._last_path_sample.get(path, -100.0) >= 2.0

    def _maybe_routine_damage(self, path, suffix, now):
        orig = path.with_suffix("")
        removed_at = self._recent_removed.get(orig)
        if removed_at is None or not 0 <= now - removed_at <= 3.0:
            return
        if routine_rename_damaged(orig, path, suffix, regular, self_identity.suppress_self_read):
            if self._slow_drip.record(orig, now):
                self.warn(inspection.SLOW_RANSOMWARE, path, now, "document.structural_damage")

    def _extra_suffix(self, original, path, suffix, now, mask):
        if mask & (MOVED_TO | CLOSE_WRITE):
            self.remember(path, now, suffix, self.added_suffixes)
            if self.added_suffixes[suffix] >= 4:
                self.warn(inspection.EXTENSION_RUSH, path, now, "document.extension_rush")
            if not suffix[1:].isdecimal():
                self.replacements.observe(original, path.suffix, now, deleted_or_written=bool(mask & CLOSE_WRITE))
        else:
            self.replacements.cancel(original, path.suffix)

    def _sample_write_entropy(self, path, now):
        """Bounded <= 12 KiB multi-offset format-physics & entropy sample."""
        self._last_entropy_at = now
        self._last_path_sample[path] = now
        self._last_path_sample.move_to_end(path)
        if len(self._last_path_sample) > 128:
            self._last_path_sample.popitem(last=False)
        profile = read_file_profile(path, regular, self_identity.suppress_self_read)
        self._last_profile = profile
        if profile is not None:
            self._last_entropy = max_profile_entropy(profile)
            prior = self._prior_profiles.get(path)
            dmg = analyze_structural_damage(prior, profile) if prior is not None else 0.0
            if dmg >= 0.80:
                if self._slow_drip.record(path, now, score=dmg):
                    self.warn(inspection.SLOW_RANSOMWARE, path, now, "document.structural_damage")
            elif profile[0] is True:
                self._prior_profiles[path] = profile
                self._prior_profiles.move_to_end(path)
                if len(self._prior_profiles) > 128:
                    self._prior_profiles.popitem(last=False)
        else:
            self._last_entropy = self._read_entropy(path)
        self._last_entropy_ts = now
        self._last_entropy_token = _target_token(path)

    @staticmethod
    def _read_entropy(path):
        try:
            with self_identity.suppress_self_read(path), regular(path) as fd:
                sample = os.pread(fd, 4096, 0)
            if len(sample) >= 64:
                return adaptive.entropy(sample)
        except (OSError, ValueError):
            pass
        return 0.0

    def immune_activity(self, now):
        """Return normalized (rename_unlink_rate, write_entropy_shift) in [0, 1] for active bursts."""
        while self.fast and now - next(iter(self.fast.values()))[0] > 2:
            self.expire_fast()
        added = sum(self.added_suffixes.values())
        removed = sum(self.removed_suffixes.values())
        crypto = sum(self.crypto_suffixes.values())
        recent_cnt = sum(1 for ts in self.recent.values() if 0 <= now - ts <= 10.0)
        slow_cnt = sum(1 for ts in self.slow.values() if 0 <= now - ts <= self.slow_window)
        entropy = self._last_entropy if 0.0 <= now - self._last_entropy_ts <= WRITER_WINDOW else 0.0
        rate, shift = _activity_scores(added, removed, crypto, recent_cnt, slow_cnt, entropy)
        if self._slow_drip.count(now) >= self._slow_drip.MIN_EVENTS:
            return max(rate, 0.5), max(shift, 0.85)
        return rate, shift

    def _shift_for_writer(self, sample, paired, ready, measure, now):
        """Require content evidence in addition to the name or write count."""
        if len(paired) >= 3 and now - self._last_pair_sample >= 1.5:
            self._last_pair_sample = now
            value = min(self._read_entropy(self._writer_index[key]) for key in (min(paired), max(paired)))
            return value if value > 0.72 else 0.0
        return evaluate_writer_shift(sample, self._last_profile, self._last_entropy, ready, measure, DOCUMENTS, adaptive.entropy)

    def writer_activity(self, now, since, targets, ready=(), measure=None):
        """Recount just the changes to paths previously seen open for writing.

        A close event can arrive after the handle disappears. Require the handle
        observation to precede the change and never borrow a different file's
        entropy, suffix or count. The result is circumstantial evidence only.
        """
        if not targets or since <= self._writer_reset_at or not 0.0 < now - since <= WRITER_WINDOW:
            return 0.0, 0.0
        # Share one bounded lookup across the processes in this sampling pass.
        if self._writer_index is None:
            self._writer_index = {_target_token(p): p for p in self.slow.keys() | self.fast.keys()}
        added = removed = crypto = recent = slow = 0
        sample, paired = None, set()
        for key in targets:
            path = self._writer_index.get(key)
            if path is None:
                continue
            fast = self.fast.get(path)
            if fast and since < fast[0] <= now and now - fast[0] <= 2.0:
                added += fast[2] is self.added_suffixes
                crypto += fast[2] is self.crypto_suffixes
                removed += fast[2] is self.removed_suffixes
                if fast[2] is self.added_suffixes and self.replacements.paired_after(
                        path, since, now, require_deleted=True):
                    paired.add(key)
            at = self.recent.get(path, since)
            recent += since < at <= now and now - at <= 10.0
            slow += since < self.slow.get(path, since) <= now
            if key == self._last_entropy_token and since < self._last_entropy_ts <= now:
                sample = key, path
        entropy = self._shift_for_writer(sample, paired, ready, measure, now)
        return _activity_scores(added, removed, crypto, recent, slow, entropy)

    def writer_changes(self, now):
        """Report fresh times for scheduling only. Never read contents or assign an actor."""
        if self._writer_index is None:
            self._writer_index = {_target_token(p): p for p in self.slow.keys() | self.fast.keys()}
        latest = {}
        for token, path in self._writer_index.items():
            at = self.slow.get(path)
            if at is not None and self._writer_reset_at < at and 0 <= now - at <= WRITER_WINDOW:
                latest[token] = at
            fast = self.fast.get(path)
            if fast and self._writer_reset_at < fast[0] and 0 <= now - fast[0] <= 2:
                latest[token] = max(latest.get(token, 0), fast[0])
        return latest

    def expect_version(self, token):
        """Track one event only while a sampled handle has a matching clean copy."""
        self._pending_versions[token] = None

    def take_version(self, token):
        return self._pending_versions.pop(token, None)

    def _observe_version(self, path, now, mask):
        """Save only metadata at the observed close or deletion. Refuse ambiguous sequences."""
        token = _target_token(path)
        if token not in self._pending_versions:
            return
        if self.take_version(token) is not None:
            return
        kind = mask & (CLOSE_WRITE | MOVED_TO | MOVED_FROM | DELETE)
        if kind not in (CLOSE_WRITE, DELETE):
            return
        try:
            current = os.lstat(path)
        except FileNotFoundError:
            if kind == DELETE:
                self._pending_versions[token] = (now, None)
        except OSError:
            return
        else:
            if kind == CLOSE_WRITE and stat.S_ISREG(current.st_mode) and current.st_nlink == 1:
                self._pending_versions[token] = (now, current)

    def writer_paths(self, now, since, versions):
        """A newer notification on the same name voids earlier evidence, even after a close."""
        if not versions or since <= self._writer_reset_at or not 0 < now - since <= WRITER_WINDOW:
            return {}
        return {
            path: event[1] for path, at in self.slow.items()
            if since < at <= now and (event := versions.get(_target_token(path))) and at == event[0]
        }

    def recent_document(self, path, now):
        """Even a single save needs time to settle before a clean copy can replace its predecessor."""
        changed = self.slow.get(path)
        return changed is not None and now - changed <= WRITER_WINDOW


def developer_paths():
    from scanner import pinned
    for name in _brr.AI_IDE_CONFIG_PATHS:
        yield HOME / name
    for version in range(10, 17):
        directory = HOME / f".local/lib/python3.{version}/site-packages"
        try:
            fd = pinned(directory)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    continue
                with os.scandir(f"/proc/self/fd/{fd}") as it:
                    for n, entry in enumerate(it):
                        if n >= 4096:
                            break
                        if entry.name.endswith(".pth") or entry.name in ("sitecustomize.py", "usercustomize.py"):
                            yield directory / entry.name
            finally:
                os.close(fd)
        except OSError:
            continue


def _startup_snapshot():
    """Read existing ASCII or UTF-8 path spellings in the current filesystem codec."""
    previous = load("startup.json")
    if previous is None or sys.getfilesystemencoding() not in ("ascii", "utf-8"):
        return previous

    def native(name):
        # Either a UTF-8 character or its surrogate-escaped bytes can be
        # present in JSON after a locale switch. Keep the byte name exact.
        return name if name.isascii() else os.fsdecode(name.encode("utf-8", "surrogateescape"))

    entries = {}
    for name, entry in previous.items():
        key = native(name)
        if key in entries:
            raise ValueError("Ambiguous names in startup history")
        if isinstance(entry, list) and len(entry) == 2 and entry[0] == "link":
            entry = ["link", native(entry[1])]
        entries[key] = entry
    return entries


class Startup:
    def __init__(self, emit, submit, roots=STARTUP, *, report_rule_ids=False):
        self.emit, self.submit, self.roots = emit, submit, roots
        self._report_rule_ids = report_rule_ids
        self.developer = False
        self.previous = _startup_snapshot()
        self.checked = {}
        self.retry = set()
        self.last_change_at = -1e9

    def _emit_startup_change(self, key, action, context):
        msg = action + " a startup or login entry. Verify this was expected."
        if self._report_rule_ids:
            self.emit("change", key, msg, context=context, rule_id="startup.change")
        else:
            self.emit("change", key, msg, context=context)

    def _queue_regular(self, path, key, mode, unchanged, retry):
        """Retry rejected entries from the current walk without repeating the digest."""
        if not stat.S_ISREG(mode) or (unchanged and key not in self.retry):
            return
        if self.submit(path, True) is False:
            retry.add(key)

    def check(self):
        snapshot = {}
        checked = {}
        retry = set()
        problems = []

        def problem(path, reason):
            # Unprivileged monitors cannot read root-only 0600/0700 system files
            # under /etc (e.g. /etc/cron.d or systemd units). Do not flood users
            # with "Startup check incomplete" errors for expected root ACLs.
            if os.geteuid() != 0 and str(path).startswith("/etc/"):
                text = str(reason).lower()
                if "permission denied" in text or "operation not permitted" in text:
                    return
            problems.append(path)
            self.emit("error", path, "Startup check incomplete. " + str(reason))

        roots = [*self.roots, *developer_paths()] if self.developer else self.roots
        for root in roots:
            for path, st in walk(root, problem, optional=True, links=True):
                key = str(path)
                if len(snapshot) >= 10000:
                    problem(root, "10,000 entry limit")
                    break
                tag = stamp(st)
                try:
                    unchanged = self.checked.get(key) == tag
                    if unchanged:
                        snapshot[key] = self.previous[key]
                    elif stat.S_ISLNK(st.st_mode):
                        snapshot[key] = ["link", os.readlink(path)]
                    elif st.st_size > 4 * 1024**2:
                        snapshot[key] = ["large", *tag]
                    else:
                        with self_identity.suppress_self_read(st), regular(path) as fd:
                            snapshot[key] = ["file", digest(fd, st.st_size), st.st_mode]
                    self._queue_regular(path, key, st.st_mode, unchanged, retry)
                    checked[key] = tag
                except (OSError, ValueError) as exc:
                    if (isinstance(exc, PermissionError) and os.geteuid() != 0
                            and str(path).startswith("/etc/")):
                        continue
                    problem(path, str(exc))
        if self.previous is not None:
            for key in snapshot.keys() | self.previous.keys():
                if key not in snapshot and any(p == Path(key) or p in Path(key).parents for p in problems):
                    snapshot[key] = self.previous[key]
                    continue
                if snapshot.get(key) != self.previous.get(key):
                    self.last_change_at = time.monotonic()
                    action = "Removed" if key not in snapshot else "Added" if key not in self.previous else "Changed"
                    context = fingerprint(self.previous.get(key), snapshot.get(key))
                    self._emit_startup_change(key, action, context)
        if snapshot != self.previous:
            save("startup.json", snapshot)
        self.previous, self.checked, self.retry = snapshot, checked, retry


TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
_RO_FUSE_MOUNT_CACHE = [0.0, ()]
_TMP_STAT_DEV_CACHE = [None]
_SPOOFED_TMP_MOUNT_ROOTS = set()


def _verified_ro_fuse_tmp_mount(path, *, allow_missing_synthetic=False):
    """Verify /tmp/.mount_* lives on a separate read-only FUSE mount (RC-16/RC-19 anti-spoofing)."""
    if not path.startswith("/tmp/.mount_") or path.endswith(" (deleted)"):
        return False
    parts = path.split("/")
    mount_root = "/tmp/" + parts[2] if len(parts) >= 3 and parts[2].startswith(".mount_") else ""
    if mount_root and mount_root in _SPOOFED_TMP_MOUNT_ROOTS:
        return False
    st = None
    for probe in (path, mount_root):
        if not probe:
            continue
        try:
            st = os.stat(probe)
            break
        except OSError:
            continue
    if st is None:
        return bool(allow_missing_synthetic)
    st_dev = getattr(st, "st_dev", None)
    if st_dev is None:
        # Synthetic mocked stat objects lack st_dev (impossible on real os.stat_result).
        return not isinstance(st, os.stat_result)
    if _TMP_STAT_DEV_CACHE[0] is None:
        try:
            _TMP_STAT_DEV_CACHE[0] = getattr(os.stat("/tmp"), "st_dev", -1)
        except OSError:
            _TMP_STAT_DEV_CACHE[0] = -1
    if _TMP_STAT_DEV_CACHE[0] != -1 and st_dev == _TMP_STAT_DEV_CACHE[0]:
        if mount_root:
            if len(_SPOOFED_TMP_MOUNT_ROOTS) >= 128:
                _SPOOFED_TMP_MOUNT_ROOTS.clear()
            _SPOOFED_TMP_MOUNT_ROOTS.add(mount_root)
        return False
    now = time.monotonic()
    if now - _RO_FUSE_MOUNT_CACHE[0] >= 5.0:
        mps = []
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    sep = line.find(" - ")
                    if sep < 0:
                        continue
                    left = line[:sep].split()
                    right = line[sep + 3 :].split()
                    if len(left) >= 6 and right:
                        mp = left[4].replace("\\040", " ")
                        opts = set(left[5].split(","))
                        if mp.startswith("/tmp/.mount_") and right[0].startswith("fuse") and ("ro" in opts):
                            mps.append(mp)
        except OSError:
            pass
        _RO_FUSE_MOUNT_CACHE[0], _RO_FUSE_MOUNT_CACHE[1] = now, tuple(mps)
    return any(path == mp or path.startswith(mp + "/") for mp in _RO_FUSE_MOUNT_CACHE[1])


def _proc_ancestry_exes(proc_base):
    """Read immediate parent resolved /proc/<ppid>/exe; never trust comm or distant ancestors."""
    if not proc_base:
        return ()
    try:
        with open(proc_base + "/status", "rb") as fh:
            ppid = 0
            for line in fh.read(1024).splitlines():
                if line.startswith(b"PPid:"):
                    val = line.split(None, 1)[1].strip()
                    ppid = int(val) if val.isdigit() else 0
                    break
        if ppid <= 1:
            return ()
        return (os.readlink(f"/proc/{ppid}/exe"),)
    except (OSError, IndexError, ValueError):
        return ()


def _verified_tmp_build(path, *, allow_missing_synthetic=False, mapping=False, proc_base=None):
    """Gate /tmp build prefixes on canonical path, owner UID, and trusted parent exe."""
    if not is_tmp_build_candidate(path, mapping=mapping):
        return False
    if ".." in path or os.path.normpath(path) != path:
        return False
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return bool(allow_missing_synthetic and proc_base is None)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    if allow_missing_synthetic and proc_base is None:
        return st.st_uid in (os.getuid(), 0)
    return is_verified_tmp_build_path(
        path, owner_uid=st.st_uid, expected_uid=os.getuid(),
        parent_exes=_proc_ancestry_exes(proc_base), mapping=mapping,
    )


def _suspicious_temp(path, *, allow_missing_synthetic=False, proc_base=None):
    if not path.startswith(TEMP_DIRS):
        return False
    if _verified_tmp_build(path, allow_missing_synthetic=allow_missing_synthetic, proc_base=proc_base):
        return False
    if path.startswith("/tmp/.mount_"):
        return not _verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=allow_missing_synthetic)
    return True
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "perl", "ruby",
          "nodejs", "php", "pwsh", "lua", "deno", "bun", "tclsh"}
TRANSFERS = {"curl", "wget"}
UPLOAD = (b"--data", b"--form", b"--upload-file", b"--post-file", b"--body-file", b"--json",
          b"-F", b"-T", b"-d")


def process_rules(exe, args, downloads, *, cwd=None, stdin_target=None, strict_mount=False, proc_base=None):
    reasons = []
    path = exe.removesuffix(" (deleted)")
    if _suspicious_temp(exe, allow_missing_synthetic=not strict_mount, proc_base=proc_base):
        reasons.append("Program running from a temporary directory")
    if path.startswith("/memfd:"):
        reasons.append("Program running from an anonymous memory file")
    if exe != path and path.startswith(str(HOME) + "/"):
        reasons.append("Program still running after its executable was removed from your home folder")
    if any(Path(path).is_relative_to(root) for root in downloads):
        reasons.append("Program running directly from Downloads")
    program = os.path.basename(path)
    if program in TRANSFERS:
        if any(SECRETS.search(a.lower()) for a in args[1:]):
            reasons.append(inspection.CREDENTIAL_CLIENT)
        elif (any(a.startswith(UPLOAD) for a in args[1:])
              and stdin_target and stdin_target.startswith(("pipe:[", "/memfd:"))):
            reasons.append(inspection.PIPED_TRANSFER)
    if program in SHELLS or program.startswith("python3."):
        for i, arg in enumerate(args[1:17], 1):
            if arg in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") and i + 1 < len(args):
                reasons.extend(rules(Path("command"), args[i+1][:32768], 0, command=True))
                break
            if arg in (b"-m", b"--module"):
                if i + 1 < len(args):
                    mod = args[i + 1].lower()
                    if mod in (b"http.server", b"simplehttpserver", b"pty"):
                        reasons.append(inspection.SUSPICIOUS_MODULE)
                    elif mod == b"base64" and any(a in (b"-d", b"--decode") for a in args[i+2:i+8]):
                        reasons.append(inspection.SUSPICIOUS_MODULE)
                break
            if arg == b"-":
                if stdin_target and stdin_target.startswith("/memfd:"):
                    reasons.append(inspection.PIPED_INTERPRETER)
                elif any(SECRETS.search(a.lower()) for a in args[i+1:i+17]):
                    reasons.append(inspection.PIPED_INTERPRETER)
                break
            if not arg or arg.startswith(b"-"):
                continue
            script = os.fsdecode(arg)
            if not script.startswith("/"):
                if not cwd or not os.path.isabs(cwd) or cwd.endswith(" (deleted)"):
                    break
                script = os.path.join(cwd, script)
            # Lexical hint only. Never dereference a path supplied by argv.
            script = os.path.normpath(script)
            if any(Path(script).is_relative_to(root) for root in downloads):
                reasons.append(inspection.DOWNLOAD_SCRIPT)
            elif _suspicious_temp(script):
                reasons.append("Interpreter started with a script in a temporary directory")
            break
    reasons.extend(_brr.inspect_browser_launch_flags(program, args))
    return reasons


def process_context(proc, exe, seen_args):
    """Distinguish launches without retaining command lines or trusting all uses of an interpreter."""
    try:
        with open(proc + "/cmdline", "rb") as f:
            command = f.read(32769)
        if not command or len(command) > 32768 or not command.endswith(b"\0"):
            return ""
        if seen_args and command.split(b"\0") != seen_args:
            return ""
        # Do not grant repeating trust to script paths, deleted images or anonymous code.
        if exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
            return ""
        if seen_args and not any(x in (b"-c", b"-lc", b"-ec", b"-e", b"--eval") for x in seen_args[1:5]):
            return ""
        st = os.stat(proc + "/exe")
        if os.readlink(proc + "/exe") != exe or not stat.S_ISREG(st.st_mode):
            return ""
        return fingerprint(stamp(st), command.hex())
    except OSError:
        return ""


MAP_LIMIT = 512 * 1024
MAP_BATCH = 18
TEMP_MAPPING = "Executable file mapping from a temporary directory"
DELETED_MAPPING = "Executable mapping from a deleted file under the home directory"


class ExecutableAreas:
    """Summarize one bounded maps sample. Keep no virtual addresses."""
    __slots__ = ("count", "wx", "anonymous", "files")

    def __init__(self, data):
        self.count = 0
        self.wx = self.anonymous = False
        self.files = []
        execute, write = ord("x"), ord("w")
        for line in data.splitlines():
            if execute not in line:
                continue
            fields = line.split(None, 5)
            if len(fields) < 5 or execute not in fields[1]:
                continue
            if len(fields) == 6 and fields[4] != b"0":
                self.files.append(fields[5])
            # Keep the existing independent prefix bound on model features.
            if execute in line[:48]:
                self.count += 1
                self.wx |= write in fields[1]
                self.anonymous |= len(fields) == 5


def mapping_rules(data, exe, *, strict_mount=False, proc_base=None):
    """Observe file-backed executable areas only. No process memory, argv or library path is logged."""
    areas = data if isinstance(data, ExecutableAreas) else ExecutableAreas(data)
    reasons = set()
    for name in areas.files:
        path = os.fsdecode(name)
        if not path.startswith("/") or path == exe or path.startswith("/memfd:"):
            continue
        if path.startswith(TEMP_DIRS) and not _verified_tmp_build(
            path, allow_missing_synthetic=not strict_mount, mapping=True, proc_base=proc_base
        ):
            if not (
                path.startswith("/tmp/.mount_")
                and _verified_ro_fuse_tmp_mount(path, allow_missing_synthetic=not strict_mount)
            ):
                reasons.add(TEMP_MAPPING)
        elif path.startswith(str(HOME)+"/") and path.endswith(" (deleted)"):
            reasons.add(DELETED_MAPPING)
    return reasons


TCP_LIMIT = 512 * 1024
FD_LIMIT = 48
FD_PRIORITY_SCAN_LIMIT = 256
FD_ENUM_LIMIT = 1024
CONTEXT_LIMIT = 256
CONTEXT_SECONDS = 30
CREDENTIAL_THEN_TCP = "Credential-related descriptor followed by a non-loopback TCP connection within 30 seconds"
MAPPING_THEN_TCP = "Unusual executable mapping followed by a non-loopback TCP connection within 30 seconds"
Previous = namedtuple("Previous", "read written code wx sample")


def io_counters(base):
    """Return complete byte counters or report this observation as unavailable."""
    with open(base + "/io", "rb") as f:
        data = f.read(2049)
    if len(data) > 2048 or not data.endswith(b"\n"):
        raise ValueError("Incomplete process I/O")
    counters = {}
    for row in data.splitlines():
        name, _, value = row.partition(b": ")
        if name in (b"rchar", b"wchar"):
            if name in counters or not value.isdigit() or len(value) > 20 or int(value) >= 2**64:
                raise ValueError("Invalid process I/O")
            counters[name] = int(value)
    if len(counters) != 2:
        raise ValueError("Missing process I/O")
    return counters[b"rchar"], counters[b"wchar"]


def remote_tcp(data, uid):
    """Yield only socket inode numbers for live, non-loopback TCP peers of this UID."""
    for row in data.splitlines():
        fields = row.split(None, 10)
        if (len(fields) < 10 or fields[3] not in (b"01", b"02") or fields[7] != uid
                or not fields[9].isdigit() or fields[9] == b"0"):
            continue
        try:
            addr, port = fields[2].split(b":")
            if len(addr) not in (8, 32) or not 0 < int(port, 16) <= 65535:
                continue
            raw = bytes.fromhex(addr.decode("ascii"))
            if sys.byteorder == "little":
                raw = b"".join(raw[i:i+4][::-1] for i in range(0, len(raw), 4))
            peer = ipaddress.ip_address(raw)
            if peer.version == 6 and peer.ipv4_mapped:
                peer = peer.ipv4_mapped
            if not (peer.is_loopback or peer.is_unspecified):
                yield fields[9].decode("ascii")
        except (ValueError, UnicodeError):
            continue


def tcp_snapshot(stats):
    # No external connections or DNS lookups. Drop the addresses after each row.
    uid = str(os.getuid()).encode("ascii")
    inodes = set()
    stats["tcp_checks"] += 1
    for table in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(table, "rb") as f:
                data = f.read(TCP_LIMIT + 1)
            if len(data) > TCP_LIMIT:
                stats["tcp_partial"] += 1
                data = data[:TCP_LIMIT].rpartition(b"\n")[0]
            inodes.update(remote_tcp(data, uid))
        except OSError:
            if "tcp" in table:
                stats["tcp_partial"] += 1
    return inodes


def fd_observations(base, stats, sample=0, *, documents=None, priority_limit=0):
    """Read descriptor metadata only. Return ephemeral socket IDs and a credential flag."""
    sockets, credential = {}, False
    with os.scandir(base + "/fd") as fds:
        entries = list(islice(fds, FD_ENUM_LIMIT))
    if len(entries) > FD_LIMIT:
        stats["fd_partial"] += 1
        fixed = [fd for fd in entries if fd.name in ("0", "1")]
        rest = [fd for fd in entries if fd.name not in ("0", "1")]
        limit = max(FD_LIMIT, min(len(entries), priority_limit)) if priority_limit > FD_LIMIT else FD_LIMIT
        count = limit - len(fixed)
        first = (sample * count) % len(rest) if rest else 0
        entries = fixed + [rest[(first + i) % len(rest)] for i in range(min(count, len(rest)))]
        if len(entries) < limit:
            stats["fd_read_errors"] = stats.get("fd_read_errors", 0) + 1
    home_prefix = str(HOME) + "/"
    for fd in entries:
        try:
            target = os.readlink(fd.path)
        except OSError:
            stats["fd_partial"] += 1
            stats["fd_read_errors"] = stats.get("fd_read_errors", 0) + 1
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            sockets[fd.path] = target[8:-1]
        elif target.startswith(home_prefix) and SECRETS.search(os.fsencode(target).lower()):
            credential = True
        if documents is not None and target.startswith("/") and _document_target(target):
            documents.append((fd, target))
    return sockets, credential


_ORIG_FD_OBS = fd_observations


def _possible_writers(documents):
    """Use only the descriptors already selected by the rotation. A gap can veto, never grant."""
    for fd, target in documents:
        try:
            mode = fd.stat(follow_symlinks=False).st_mode
        except OSError:
            yield target
            continue
        if not stat.S_ISLNK(mode) or mode & stat.S_IWUSR:
            yield target


def still_connected(sockets, active):
    for fd, ino in sockets.items():
        if ino in active:
            try:
                if os.readlink(fd) == "socket:[" + ino + "]":
                    return True
            except OSError:
                continue
    return False


def remote_stdio(base, sockets, active):
    """A socket is much more informative when it occupies both descriptors."""
    stdin, stdout = base + "/fd/0", base + "/fd/1"
    ino = sockets.get(stdin)
    if not ino or sockets.get(stdout) != ino or ino not in active:
        return False
    try:
        return os.readlink(stdin) == os.readlink(stdout) == "socket:[" + ino + "]"
    except OSError:
        return False


_EXE_HASH_LIMIT = 64 * 1024 * 1024
_EXE_SHA_CACHE = OrderedDict()
_EXE_SHA_CACHE_MAX = 256


def _process_exe_sha256(base, exe):
    """Compute bounded SHA-256 of /proc/<pid>/exe for regular non-deleted non-memfd binaries."""
    if not exe or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
        return ""
    try:
        fd = os.open(base + "/exe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= _EXE_HASH_LIMIT:
            return ""
        if os.readlink(base + "/exe") != exe:
            return ""
        key = stamp(st)
        cached = _EXE_SHA_CACHE.get(key)
        if cached is not None:
            _EXE_SHA_CACHE.move_to_end(key)
            return cached
        hasher = hashlib.sha256()
        total = 0
        with self_identity.suppress_self_read(st):
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _EXE_HASH_LIMIT:
                    return ""
                hasher.update(chunk)
        if total != st.st_size or stamp(os.fstat(fd)) != key:
            return ""
        digest_hex = hasher.hexdigest()
        _EXE_SHA_CACHE[key] = digest_hex
        while len(_EXE_SHA_CACHE) > _EXE_SHA_CACHE_MAX:
            _EXE_SHA_CACHE.popitem(last=False)
        return digest_hex
    except OSError:
        return ""
    finally:
        os.close(fd)


def _process_exe_context(base, exe, rule_id):
    exe_sha = _process_exe_sha256(base, exe) if rule_id else ""
    if not exe_sha:
        return ""
    try:
        raw_cmd = Path(base, "cmdline").read_bytes()[:4096]
    except OSError:
        raw_cmd = b""
    return {"exe_sha256": exe_sha, "rule_id": rule_id, "args_digest": hashlib.sha256(raw_cmd).hexdigest()}


def risky_origin(exe, downloads, *, strict_mount=False, proc_base=None):
    return (_suspicious_temp(exe, allow_missing_synthetic=not strict_mount, proc_base=proc_base) or exe.startswith("/memfd:")
            or (exe.endswith(" (deleted)") and exe.startswith(str(HOME) + "/"))
            or any(Path(exe).is_relative_to(d) for d in downloads))


def interpreter(exe):
    program = os.path.basename(exe)
    return program in SHELLS or program in TRANSFERS or program.startswith("python3.")


RAPID_INTERVAL = 0.25
RAPID_PIDS = 24
RAPID_REVIEWS = 4
RAPID_SECONDS = 0.008


def allocation_cursor():
    """A namespace-local hint. Never infer existence, ownership or execution from it."""
    if os.readlink("/proc/self") != str(os.getpid()):
        raise ValueError("Mismatched procfs PID namespace")
    with open("/proc/sys/kernel/ns_last_pid", "rb") as f:
        data = f.read(16)
    if len(data) == 16 or not data.strip().isdigit() or not 0 < int(data) < 2**31:
        raise ValueError("Invalid PID cursor")
    return int(data)


def process_identity(base, pid):
    exe = os.readlink(base + "/exe")
    # Field 22 is the start time. A process can also exec in place.
    with open(base + "/stat", "rb") as f:
        start = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
    return pid, start, exe


def same_process(identity, base=None):
    """Reconfirm the sampled process and owner before using delayed evidence."""
    pid, start, _ = identity
    if (not isinstance(pid, str) or len(pid) > 10 or not pid.isdecimal() or not 1 < int(pid) < 2**31
            or not isinstance(start, bytes) or len(start) > 20 or not start.isdigit() or not 0 < int(start) < 2**64):
        return False
    base = base or "/proc/" + pid
    try:
        return process_identity(base, pid) == identity and os.stat(base).st_uid == os.getuid()
    except (OSError, IndexError):
        return False


def _piped_stdin(base):
    try:
        target = os.readlink(base + "/fd/0")
    except OSError:
        return False
    return target.startswith(("pipe:[", "/memfd:"))


def _open_asar_tamper(base, exe):
    if not _brr.is_browser_runtime_exe(exe):
        return ""
    try:
        with os.scandir(base + "/fd") as fds:
            paths = [fd.path for fd in islice(fds, FD_LIMIT)]
    except OSError:
        return ""
    for p in paths:
        try:
            t = os.readlink(p)
            st = os.lstat(t) if _brr.is_system_electron_asar(t) else None
        except OSError:
            continue
        if st and _brr.is_suspicious_asar_path_and_mode(t, st.st_uid, st.st_mode):
            return _brr.ELECTRON_ASAR_TAMPER
    return ""


def launch_evidence(base, identity, downloads):
    pid, _, exe = identity
    args = []
    if interpreter(exe) or _brr.is_browser_runtime_exe(exe):
        with open(base + "/cmdline", "rb") as f:
            args = f.read(32768).split(b"\0")
    cwd = stdin_target = None
    if args and interpreter(exe):
        try:
            cwd = os.readlink(base + "/cwd")
        except OSError:
            pass
        try:
            stdin_target = os.readlink(base + "/fd/0")
        except OSError:
            pass
    reasons = process_rules(exe, args, downloads, cwd=cwd, stdin_target=stdin_target,
                            strict_mount=True, proc_base=base)
    asar_hit = _open_asar_tamper(base, exe)
    if asar_hit:
        reasons.append(asar_hit)
    if reasons:
        context = process_context(base, exe, args)
        if process_identity(base, pid) == identity and os.stat(base).st_uid == os.getuid():
            return reasons, context
    return [], ""


_PROCESS_RULE_IDS = {
    inspection.STDIO_TCP: "process.remote_stdio", inspection.CREDENTIAL_TCP: "process.remote_credentials",
    inspection.ORIGIN_TCP: "process.remote_origin", inspection.LAUNCH_TCP: "process.remote_launch",
    inspection.PIPED_INTERPRETER: "process.piped_interpreter", CREDENTIAL_THEN_TCP: "process.credential_then_tcp",
    MAPPING_THEN_TCP: "process.mapping_then_tcp", TEMP_MAPPING: "process.temporary_mapping",
    DELETED_MAPPING: "process.deleted_mapping", adaptive.LIVE: "adaptive.process",
    _brr.BROWSER_DEBUG_FLAG: "browser.debug_flag", _brr.BROWSER_LOAD_EXT_FLAG: "browser.load_extension_flag",
    _brr.BROWSER_DISABLE_WEBSEC_FLAG: "browser.disable_web_security",
    _brr.BROWSER_TEMP_PROFILE_FLAG: "browser.temp_profile",
    _brr.ELECTRON_ASAR_TAMPER: "browser.electron_asar_tamper",
}

_IMMUNE_DELTA_INDEX = {
    "download": 0, "volatile": 1, "deleted": 2, "executable_maps": 3,
    "writable_code": 4, "private_code": 5, "mapped_temp": 6, "read_delta": 7,
    "write_delta": 8, "sockets": 9, "threads": 10, "new_code": 11,
    "rename_unlink_rate": 12, "write_entropy_shift": 13, "persist_surface_touch": 14, "cred_or_decoy_touch": 15,
}
_PERSIST_BASENAMES = frozenset({
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".bash_logout", ".zshenv", "authorized_keys",
    "sitecustomize.py", "usercustomize.py", "crontab", "ld.so.preload", "rc.local",
})
_PERSIST_SUBPATHS = (
    "/.config/autostart/", "/.config/systemd/user/", "/.local/share/applications/", "/.cursor/rules/",
    "/.config/Cursor/User/settings.json", "/.claude/hooks/", "/.claude/CLAUDE.md", "/.config/git/config",
    "/.ssh/config", "/.bashrc.d/", "/etc/cron", "/etc/systemd/", "/etc/profile.d/", "/etc/xdg/autostart/",
    "/var/spool/cron/",
)
_SYSTEM_BIN_ROOTS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")


def _user_writable_elf(exe):
    return bool(exe and exe.startswith("/") and not exe.startswith(_SYSTEM_BIN_ROOTS) and not exe.startswith("/memfd:"))


def _is_persistence_target(path_str):
    """Return True if path_str points at a Linux startup or persistence surface."""
    if not path_str or not path_str.startswith("/"):
        return False
    base = os.path.basename(path_str)
    if base in _PERSIST_BASENAMES or base.endswith(".pth"):
        return True
    if base == "user.js" and "/.mozilla/firefox/" in path_str:
        return True
    return _brr.is_ai_ide_config_target(path_str) or any(marker in path_str for marker in _PERSIST_SUBPATHS)


def _writable_target(entry):
    """Read only Linux procfs link metadata. Reject changes around the access-mode check."""
    before = entry.stat(follow_symlinks=False)
    if not stat.S_ISLNK(before.st_mode) or not before.st_mode & stat.S_IWUSR:
        return None
    target = os.readlink(entry.path)
    if not target.startswith("/") or target.endswith(" (deleted)"):
        return None
    after = os.lstat(entry.path)
    if not os.path.samestat(before, after) or before.st_mode != after.st_mode or os.readlink(entry.path) != target:
        raise OSError("Descriptor changed during observation")
    return target


def _proc_write_snapshot(base):
    """Collect at most FD_LIMIT writable paths, distinguishing absence from sampling gaps."""
    targets = {}
    complete = True
    try:
        with os.scandir(base + "/fd") as fds:
            for index, entry in enumerate(fds):
                if index >= FD_LIMIT:
                    complete = False
                    break
                try:
                    target = _writable_target(entry)
                except OSError:
                    complete = False
                    continue
                if target is not None:
                    targets[target] = None
    except OSError:
        complete = False
    return tuple(targets), complete


def _protected_paths(targets, protected_roots, limit=16):
    """Restrict pre-write snapshots to configured protected roots."""
    if not protected_roots:
        return ()
    prefixes = tuple(str(Path(r).resolve()).rstrip("/") + "/" for r in protected_roots)
    return tuple(islice((Path(t) for t in targets if t.startswith(prefixes)), limit))


def _proc_protected_write_paths(base, protected_roots, limit=16):
    """Return bounded protected-root paths currently open for writing by `base` (/proc/<pid>)."""
    if not protected_roots:
        return ()
    targets, _ = _proc_write_snapshot(base)
    return _protected_paths(targets, protected_roots, limit)


def _matches_trap(identity, attribution):
    """Only a valid PID and positive start tick can link a trap to this process."""
    if not isinstance(attribution, tuple) or len(attribution) != 2:
        return False
    pid, start = attribution
    if type(pid) is not int or type(start) is not int or not 1 < pid < 2**31 or not 0 < start < 2**64:
        return False
    return identity[0] == str(pid) and identity[1] in (str(start), str(start).encode("ascii"))


def _safe_lineage_id(identity):
    """Build a collision-free lineage key whose trailing PID/start suffix normalizes cleanly."""
    pid, started, exe = identity
    clean_exe = exe.removesuffix(" (deleted)")
    base = os.path.basename(clean_exe) or "proc"
    safe_base = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "._-") else "_" for ch in base)[:48] or "proc"
    start_s = started.decode("ascii", errors="ignore") if isinstance(started, (bytes, bytearray)) else str(started)
    start_digits = "".join(ch for ch in start_s if ch.isdigit())[:12] or "0"
    return f"{safe_base}-pid-{pid}-{start_digits}"


class Processes:
    def _emit_process_review(self, base, exe, pid, reason, rule_id, *, identity=None):
        # Logging and fusion can each take time. The monitor can reconfirm the
        # original observation without putting transient identity in an approval.
        def observed_process():
            if identity[0] == pid and identity[2] == exe and same_process(identity):
                return int(identity[0]), int(identity[1]), identity[2]
            return None

        extra = {}
        if self._report_identity and identity is not None:
            extra["observed_process"] = observed_process
        ctx = _process_exe_context(base, exe, rule_id)
        if ctx:
            extra["context"] = ctx
        self.emit("review", exe, reason + f" (PID {pid})", rule_id=rule_id, **extra)

    def __init__(self, emit, downloads, *, report_identity=False):
        self.emit = emit
        self._report_identity = report_identity
        self.downloads = downloads
        self.seen = set()
        self.mapped = {}
        self.cursor = 0
        self.batch = MAP_BATCH
        self.baseline = self.rescan = None
        self.sensitivity = "balanced"
        self.previous_io = {}
        self.pending = OrderedDict()
        self.cued_pids = OrderedDict()
        self.rapid_pid = None
        self.rapid_at = 0
        self.rapid_reported = OrderedDict()
        self.last_rescan = 0.
        self.stats = {"inspected": 0, "unavailable": 0, "partial": 0,
                      "tcp_checks": 0, "tcp_partial": 0, "fd_partial": 0, "tcp_correlated": 0,
                      "followups": 0, "credential_then_tcp": 0, "mapping_then_tcp": 0,
                      "rapid_checks": 0, "rapid_probed": 0, "rapid_alerts": 0, "rapid_partial": 0,
                      "mem_inspected": 0, "mem_skipped_quiescent": 0, "mem_findings": 0}
        self.mem_inspector = mem_inspector.LiveMemoryInspector()
        self.mem_alerts = {}
        self.immune_observer = None
        self.immune_context = None
        self.immune_pre_write_observer = None
        self.immune_protected_roots = ()
        self.immune_baseline_ready = None
        self.immune_baseline_measure = None
        self._writer_activity = None
        self._writer_source = self._writer_changes = None
        self._write_windows = OrderedDict()
        self._recovery_targets = {}
        self._completed_writes = OrderedDict()
        self._writer_claims = {}
        self.last_immune_ts = {}
        self._pending_immune_obs = {}
        self.tcp = None
        self.tcp_incomplete = False
        self.network_alerts = {}
        self.flagged_launches = set()

    def rapid_launch(self, pid):
        # Pin the proc directory across all reads. Numeric candidates can be
        # individual threads, so require a same-user thread-group leader.
        fd = os.open("/proc/" + pid, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                return None
            base = f"/proc/self/fd/{fd}"
            with open(base + "/status", "rb") as f:
                lines = f.read(1024).splitlines()
            leader = [b"Tgid:", pid.encode("ascii")]
            if not any(line.split() == leader for line in lines):
                return None
            identity = process_identity(base, pid)
            if identity in self.seen or identity in self.rapid_reported:
                return None
            if self_identity.is_hearthav_process(Path(base)):
                return None
            reasons, context = launch_evidence(base, identity, self.downloads)
            self.stats["rapid_probed"] += 1
            if reasons:
                return identity, reasons, context
        finally:
            os.close(fd)
        return None

    def rapid(self, now, enabled):
        """Check new PID candidates between ordinary passes. Never enumerate /proc here."""
        if not enabled:
            self.rapid_pid = None
            self.rapid_at = 0
            self.rapid_reported.clear()
            return
        if now < self.rapid_at:
            return
        self.rapid_at = now + RAPID_INTERVAL
        self.stats["rapid_checks"] += 1
        try:
            previous, self.rapid_pid = self.rapid_pid, allocation_cursor()
        except (OSError, ValueError):
            self.rapid_at = now + 10
            self.rapid_pid = None
            self.stats["rapid_partial"] += 1
            return
        newest = self.rapid_pid
        if previous is None or newest == previous:
            return
        partial = newest < previous or newest - previous > RAPID_PIDS
        lower = max(1, newest - RAPID_PIDS, previous if newest > previous else 1)
        remaining = RAPID_REVIEWS
        deadline = time.monotonic() + RAPID_SECONDS
        for number in range(newest, lower, -1):
            if not remaining or time.monotonic() >= deadline:
                partial = True
                break
            if number == os.getpid():
                continue
            try:
                observation = self.rapid_launch(str(number))
            except (OSError, IndexError):
                # Allocation gaps, other users and already-exited candidates are routine.
                continue
            if observation is None:
                continue
            identity, reasons, context = observation
            partial |= len(reasons) > remaining
            selected = reasons[:remaining]
            for reason in selected:
                if self.emit("review", identity[2], reason + f" (PID {number})", context=context, **({"rule_id": _PROCESS_RULE_IDS[reason]} if reason in _PROCESS_RULE_IDS else {})) is not False:
                    self.stats["rapid_alerts"] += 1
            remaining -= len(selected)
            self.rapid_reported[identity] = context, selected
            if len(self.rapid_reported) > 256:
                self.rapid_reported.popitem(last=False)
        self.stats["rapid_partial"] += int(partial)

    def cue_pid(self, pid, now=None):
        """Queue a single-PID targeted follow-up check for HearthMesh VoI cueing."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1 or pid == os.getpid():
            return False
        at = time.clock_gettime(time.CLOCK_BOOTTIME) if now is None else float(now)
        self.cued_pids[pid] = at
        self.cued_pids.move_to_end(pid)
        while len(self.cued_pids) > CONTEXT_LIMIT:
            self.cued_pids.popitem(last=False)
        return True

    def inspect_cued_now(self, pid):
        """Run immediate single-PID mapping + live memory inspection for push-woken cues."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1 or pid == os.getpid():
            return False
        base = f"/proc/{pid}"
        try:
            if os.stat(base).st_uid != os.getuid():
                return False
            identity = process_identity(base, str(pid))
            with open(base + "/maps", "rb") as f:
                chunk = f.read(MAP_LIMIT + 1)
            with open(base + "/stat", "rb") as f:
                now_start = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
            if identity[1] != now_start or os.readlink(base + "/exe") != identity[2]:
                return False
        except (OSError, IndexError):
            return False
        self.cued_pids.pop(pid, None)
        partial = len(chunk) > MAP_LIMIT or not chunk.endswith(b"\n")
        if partial:
            self.stats["partial"] += 1
            chunk = chunk[:MAP_LIMIT].rpartition(b"\n")[0]
        self.stats["inspected"] += 1
        areas = ExecutableAreas(chunk)
        hits = mapping_rules(areas, identity[2], strict_mount=True, proc_base=base)
        try:
            self.dynamic(identity, areas, hits, partial)
        except (IndexError, OSError, ValueError):
            self.missing_observation(identity)
        previous = self.mapped.get(identity, set())
        for reason in sorted(hits - previous):
            self._emit_process_review(base, identity[2], identity[0], reason, _PROCESS_RULE_IDS.get(reason), identity=identity)
        self.mapped[identity] = hits | previous if partial else hits
        mem_delta = self._inspect_live_memory(identity, base, identity[2], identity[0])
        if self.immune_observer is not None:
            self._dispatch_immune_observation(identity, base, identity[2], identity[0], areas, hits, mem_delta)
        return True

    def recent(self, identity, now):
        # Independent lifetimes. A repeated mapping cannot renew a credential observation.
        return {rule: at for rule, at in self.pending.get(identity, {}).items()
                if 0 <= now - at <= CONTEXT_SECONDS}

    def correlate(self, identity, credential, mapping, connected, now):
        """Combine validated observations in memory. A cue alone buys another look."""
        cues = self.recent(identity, now)
        self.pending.pop(identity, None)
        if connected:
            return next((rule for rule in (CREDENTIAL_THEN_TCP, MAPPING_THEN_TCP) if rule in cues), None)
        if credential:
            cues[CREDENTIAL_THEN_TCP] = now
        if mapping:
            cues[MAPPING_THEN_TCP] = now
        if cues:
            self.pending[identity] = cues
            if len(self.pending) > CONTEXT_LIMIT:
                self.pending.popitem(last=False)
        return None

    def _sample_descriptors(self, base, sample):
        """Retain temporary links only while another observation may need a veto."""
        gaps = self.stats["fd_partial"]
        errs = self.stats.get("fd_read_errors", 0)
        documents = []
        kw = {"documents": documents} if (self._writer_claims or self._completed_writes) else {}
        if fd_observations is _ORIG_FD_OBS:
            fds, credential = fd_observations(base, self.stats, sample, priority_limit=FD_PRIORITY_SCAN_LIMIT, **kw)
            fd_hard_err = self.stats.get("fd_read_errors", 0) != errs
        else:
            fds, credential = fd_observations(base, self.stats, sample, **kw)
            fd_hard_err = self.stats["fd_partial"] != gaps
        return fds, credential, self.stats["fd_partial"] != gaps, fd_hard_err, documents

    def _veto_overlaps(self, documents, identity, partial):
        # Even a healthy peer can close the file before its next FD check.
        # Only the original holder can retain its existing exclusive claim.
        if documents:
            previous = None if partial else self._write_windows.get(identity)
            self._veto_writer_targets(_possible_writers(documents), own=previous[1] if previous else ())

    def dynamic(self, identity, data, hits, partial=False):
        # Same-user observations. No retention of addresses, socket endpoints or arguments.
        pid, started, exe = identity
        base = "/proc/"+pid
        areas = data if isinstance(data, ExecutableAreas) else ExecutableAreas(data)
        wx = areas.wx
        volatile = _suspicious_temp(exe, allow_missing_synthetic=False, proc_base=base) or exe.startswith("/memfd:")
        downloaded = any(Path(exe).is_relative_to(d) for d in self.downloads)
        maps_partial = partial
        read = written = None
        if self.baseline is not None or self.immune_observer is not None:
            try:
                read, written = io_counters(base)
            except (OSError, ValueError):
                # Missing counters must not hide independent descriptor
                # evidence, and zero is itself a valid counter value.
                self.stats["unavailable"] += 1
                partial = True
        prev = self.previous_io.get(identity, Previous(read, written, None, False, 0))
        fds, credential, fd_gap, fd_hard_err, documents = self._sample_descriptors(base, prev.sample)
        hard_partial = partial | fd_hard_err
        partial |= fd_gap
        sockets = len(fds)
        suspicious = (bool(hits) or volatile or downloaded
                      or (exe.endswith(" (deleted)") and exe.startswith(str(HOME) + "/")))
        flagged = identity in self.flagged_launches
        stdio = base + "/fd/0" in fds and base + "/fd/1" in fds
        interpreted = interpreter(exe)
        piped = interpreted and _piped_stdin(base)
        connected = shared = False
        credential = credential and (suspicious or flagged or interpreted or _user_writable_elf(exe))
        if sockets and (suspicious or flagged or credential or piped or identity in self.pending or (stdio and interpreted)):
            if self.tcp is None:
                tcp_gaps = self.stats["tcp_partial"]
                self.tcp = tcp_snapshot(self.stats)
                self.tcp_incomplete = self.stats["tcp_partial"] != tcp_gaps
            partial |= self.tcp_incomplete
            hard_partial |= self.tcp_incomplete
            shared = stdio and interpreted and remote_stdio(base, fds, self.tcp)
            connected = shared or still_connected(fds, self.tcp)
        with open(base+"/stat","rb") as f:
            status = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)
        if status[19] != started or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
            self.missing_observation(identity)
            return
        self._veto_overlaps(documents, identity, partial)
        connection = self.correlate(identity, credential, bool(hits), connected,
                                    time.clock_gettime(time.CLOCK_BOOTTIME))
        if connected:
            # Prefer direct evidence, then the more specific credential sequence.
            if shared:
                connection = inspection.STDIO_TCP
            elif credential:
                connection = inspection.CREDENTIAL_TCP
            elif connection != CREDENTIAL_THEN_TCP:
                if suspicious:
                    connection = inspection.ORIGIN_TCP
                elif flagged:
                    connection = inspection.LAUNCH_TCP
                elif piped:
                    connection = inspection.PIPED_INTERPRETER
        elif piped and credential and not connection:
            connection = inspection.PIPED_INTERPRETER
        if connection:
            self.stats["tcp_correlated"] += 1
            alerts = self.network_alerts.setdefault(identity, set())
            if connection not in alerts:
                self._emit_process_review(base, exe, pid, connection, _PROCESS_RULE_IDS.get(connection), identity=identity)
                alerts.add(connection)
                if connection == CREDENTIAL_THEN_TCP:
                    self.stats["credential_then_tcp"] += 1
                elif connection == MAPPING_THEN_TCP:
                    self.stats["mapping_then_tcp"] += 1
        # A cut list cannot establish that an earlier mapping disappeared.
        self.previous_io[identity] = Previous(read, written, prev.code if maps_partial else areas.count,
                                              wx or (maps_partial and prev.wx), prev.sample + 1)
        risky = wx and (volatile or downloaded or hits)
        if risky and not prev.wx:
            self._emit_process_review(
                base, exe, pid,
                "New writable executable mapping and unusual executable origin",
                "process.mapping_origin", identity=identity,
            )
        if (self.baseline is None and self.immune_observer is None) or hard_partial:
            return
        if not status[17].isdigit() or not 0 < int(status[17]) < 2**31:
            self.stats["unavailable"] += 1
            return
        if prev.read is None:
            # Re-establish a reference after an I/O gap before measuring deltas.
            return
        if read < prev.read or written < prev.written:
            self.stats["unavailable"] += 1
            return
        vector = [float(downloaded), float(volatile), float(exe.endswith(" (deleted)")),
                  adaptive.scale(areas.count, 9), float(wx), float(areas.anonymous),
                  float(bool(hits)), adaptive.scale(read-prev.read), adaptive.scale(written-prev.written),
                  adaptive.scale(sockets,6), adaptive.scale(int(status[17]),8),
                  float(prev.code is not None and areas.count > prev.code)]
        clean = not (partial or hits or volatile or downloaded or flagged or connection
                     or identity in self.pending or vector[2] or wx or vector[5] or vector[11] or piped)
        if self.baseline is not None and self.baseline.score("process", identity, vector, clean, self.sensitivity):
            self._emit_process_review(base, exe, pid, adaptive.LIVE, "adaptive.process", identity=identity)
            now = time.monotonic()
            if self.rescan and now-self.last_rescan >= 60 and Path(exe).is_relative_to(HOME):
                self.last_rescan = now
                self.rescan(Path(exe), True)
        if self.immune_observer is not None:
            now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            prev_ts = self.last_immune_ts.get(identity)
            dt_sec = 3.0 if prev_ts is None else max(0.05, min(600.0, now_boot - prev_ts))
            self.last_immune_ts[identity] = now_boot
            self._pending_immune_obs[identity] = (
                vector,
                dt_sec,
                clean and not credential,
                credential,
                written - prev.written,
                fd_gap,
            )

    def missing_observation(self, identity):
        self.stats["unavailable"] += 1
        self._drop_write_window(identity)
        if identity in self.previous_io:
            # Retain descriptor rotation and prior positive observations,
            # but a later byte delta must not span an unobserved pass.
            prev = self.previous_io[identity]
            self.previous_io[identity] = prev._replace(read=None, written=None)

    def _writer_followup(self, scheduled):
        """Revisit one earlier handle sample only after a matching change."""
        if not self._write_windows or self._writer_changes is None:
            return None
        now = time.monotonic()
        changes = self._writer_changes(now)
        if not changes:
            return None
        for identity, (at, tokens) in self._write_windows.items():
            if identity in scheduled or not 0 < now - at <= WRITER_WINDOW:
                continue
            if any(at < changes.get(token, at) <= now for token in self._exclusive_targets(tokens)):
                return identity
        return None

    def _mapping_batch(self, current):
        """Keep at least half the inspection budget for ordinary round-robin work."""
        pids = sorted(current, key=lambda item: int(item[0]))
        if not pids or self.batch <= 0:
            return []
        first = next((i for i, entry in enumerate(pids) if int(entry[0]) > self.cursor), 0)
        # First sample HearthMesh-cued and newly observed, higher-risk origins.
        cued = [p for p in pids if p[0].isdigit() and int(p[0]) in self.cued_pids]
        urgent = cued + [p for p in pids if p not in cued and p not in self.seen and (
            p in self.flagged_launches or risky_origin(p[2], self.downloads, proc_base=f"/proc/{p[0]}"))]
        urgent = urgent[:self.batch // 2]
        for p in urgent:
            if p[0].isdigit():
                self.cued_pids.pop(int(p[0]), None)
        # Revisit primed processes while the evidence is still fresh. Limit
        # these probes to spare priority slots and keep normal rotation intact.
        room = min(self.batch // 4, self.batch // 2 - len(urgent))
        followups = [p for p in self.pending if p not in urgent][:room]
        for p in followups:
            self.pending.move_to_end(p)
        if len(urgent) + len(followups) < self.batch // 2:
            writer = self._writer_followup(urgent + followups)
            if writer is not None:
                followups.append(writer)
        self.stats["followups"] += len(followups)
        urgent.extend(followups)
        rotation = [p for p in pids[first:]+pids[:first] if p not in urgent][:self.batch-len(urgent)]
        if rotation:
            self.cursor = int(rotation[-1][0])
        # Let peers in this pass veto a prior claim before the writer is
        # scored. This does not change which processes use the budget.
        return sorted(urgent + rotation, key=self._write_windows.__contains__)

    def inspect_mappings(self, current):
        self.tcp = None
        self.tcp_incomplete = False
        self.network_alerts = {k:v for k,v in self.network_alerts.items() if k in current}
        self.mem_alerts = {k: v for k, v in self.mem_alerts.items() if k in current}
        self.mem_inspector.prune_exited({int(k[0]) for k in current if k[0].isdigit()})
        self.flagged_launches.intersection_update(current)
        self.previous_io = {k:v for k,v in self.previous_io.items() if k in current}
        self.last_immune_ts = {k: v for k, v in self.last_immune_ts.items() if k in current}
        self._prune_immune_observations(current)
        self.mapped = {key: value for key, value in self.mapped.items() if key in current}
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        for key in list(self.pending):
            if self.batch <= 0 or key not in current or not self.recent(key, now):
                del self.pending[key]
        for pid_num, queued_at in list(self.cued_pids.items()):
            if not (0 <= now - queued_at <= CONTEXT_SECONDS):
                del self.cued_pids[pid_num]
        observations = []
        for identity in self._mapping_batch(current):
            pid, start, exe = identity
            base = "/proc/"+pid
            try:
                with open(base+"/maps", "rb") as f:
                    chunk = f.read(MAP_LIMIT+1)
                with open(base+"/stat", "rb") as f:
                    now = f.read(4096).rsplit(b") ", 1)[-1].split(None, 20)[19]
                if start != now or os.readlink(base+"/exe") != exe or os.stat(base).st_uid != os.getuid():
                    self.missing_observation(identity)
                    continue
            except (OSError, IndexError):
                self.missing_observation(identity)
                continue
            partial = len(chunk) > MAP_LIMIT or not chunk.endswith(b"\n")
            if partial:
                self.stats["partial"] += 1
                chunk = chunk[:MAP_LIMIT].rpartition(b"\n")[0]
            self.stats["inspected"] += 1
            areas = ExecutableAreas(chunk)
            hits = mapping_rules(areas, exe, strict_mount=True, proc_base=base)
            try:
                self.dynamic(identity, areas, hits, partial)
            except (IndexError,OSError,ValueError):
                self.missing_observation(identity)
            previous = self.mapped.get(identity, set())
            for reason in sorted(hits - previous):
                self._emit_process_review(base, exe, pid, reason, _PROCESS_RULE_IDS.get(reason), identity=identity)
            self.mapped[identity] = hits | previous if partial else hits
            mem_delta = self._inspect_live_memory(identity, base, exe, pid)
            if self.immune_observer is not None:
                observations.append((identity, base, exe, pid, areas, hits, mem_delta))
        # Resolve observed overlaps for the entire batch before scoring it.
        for observation in observations:
            if self.immune_observer is not None:
                self._dispatch_immune_observation(*observation)
        self.tcp = None

    def recovery_paths(self, changes, pid, start_ticks, now):
        """Require completed writes, a current actor and no intervening writable holder."""
        if changes is None or self._writer_source is not changes:
            return {}
        for identity, (at, versions) in self._completed_writes.items():
            if _matches_trap(identity, (pid, start_ticks)) and same_process(identity):
                closed = {t: v for t, v in versions.items() if t not in self._writer_claims}
                return changes.writer_paths(now, at, closed)
        return {}

    def _clear_recovery(self):
        if self._writer_source is not None:
            for tokens in self._recovery_targets.values():
                for token in tokens:
                    self._writer_source.take_version(token)
        self._recovery_targets.clear()
        self._completed_writes.clear()

    def bind_writer_activity(self, changes, baseline_ready=None, baseline_measure=None):
        """Drop all prior evidence on disable or a change of event source."""
        callback = getattr(changes, "writer_activity", None)
        if self._writer_activity != callback:
            self._clear_recovery()
            self._write_windows.clear()
            self._writer_claims.clear()
            self._writer_activity = callback
            self._writer_source = changes
            self._writer_changes = getattr(changes, "writer_changes", None)
        if self.immune_baseline_ready != baseline_ready or self.immune_baseline_measure != baseline_measure:
            self._clear_recovery()
            self.immune_baseline_ready = baseline_ready
            self.immune_baseline_measure = baseline_measure

    def _prune_immune_observations(self, current):
        self._pending_immune_obs.clear()
        if self._write_windows or self._completed_writes:
            now = time.monotonic()
            for identity, (at, _) in tuple(self._completed_writes.items()):
                if identity not in current or not 0 <= now - at <= WRITER_WINDOW:
                    self._completed_writes.pop(identity, None)
            for identity, (at, _) in tuple(self._write_windows.items()):
                if identity not in current or not 0 <= now - at <= WRITER_WINDOW:
                    self._drop_write_window(identity, keep_completed=True)

    def _exclusive_targets(self, tokens):
        """Exclude a shared file for every overlapping interval, even the last to finish."""
        return frozenset(t for t in tokens if self._writer_claims.get(t) == (1, False))

    def observed_writer(self, path):
        """Skip refreshing a shadow while any sampled writer still holds this target."""
        return bool(self._writer_claims and _target_token(path) in self._writer_claims)

    def _writer_tokens(self, targets, track):
        """Partial evidence can rule out exclusivity but cannot establish ownership."""
        if track:
            return {_target_token(t): t for t in targets if _document_target(t)}
        self._veto_writer_targets(targets)
        return {}

    def _veto_writer_targets(self, targets, *, own=()):
        if not self._writer_claims and not self._completed_writes:
            return
        tokens = {_target_token(target) for target in targets}
        self._cancel_completed(tokens)
        for token in tokens:
            claim = self._writer_claims.get(token)
            if claim and token not in own:
                self._writer_claims[token] = (claim[0], True)
                self._writer_source.take_version(token)

    def _cancel_completed(self, tokens):
        """A new writer may be buffering edits invisible to the last file stamp."""
        if not self._completed_writes or not tokens:
            return
        for identity, (_, versions) in tuple(self._completed_writes.items()):
            for token in versions.keys() & tokens:
                del versions[token]
            if not versions:
                del self._completed_writes[identity]

    def _drop_write_window(self, identity, *, keep_completed=False):
        if not keep_completed:
            self._completed_writes.pop(identity, None)
        for token in self._recovery_targets.pop(identity, ()):
            self._writer_source.take_version(token)
        window = self._write_windows.pop(identity, None)
        if window is None:
            return
        for token in window[1]:
            count, _ = self._writer_claims[token]
            if count == 1:
                del self._writer_claims[token]
            else:
                self._writer_claims[token] = (count - 1, True)

    def _remember_write_window(self, identity, now, tokens):
        """Remember backup agreement separately so missing copies never suppress detection."""
        self._cancel_completed(tokens.keys())
        ready = set()
        check = self.immune_baseline_ready
        if check is not None:
            for token, target in tokens.items():
                try:
                    if token not in self._writer_claims and check(Path(target)) is True:
                        ready.add(token)
                        self._writer_source.expect_version(token)
                except (OSError, ValueError, RuntimeError):
                    continue
        if ready:
            self._recovery_targets[identity] = frozenset(ready)
        for token in tokens:
            count, _ = self._writer_claims.get(token, (0, False))
            self._writer_claims[token] = (count + 1, count > 0)
        self._write_windows[identity] = (now, frozenset(tokens))
        if len(self._write_windows) > CONTEXT_LIMIT:
            self._drop_write_window(next(iter(self._write_windows)), keep_completed=True)

    def _complete_writes(self, identity, since, now, tokens, versions):
        """Keep one completed window of post-close metadata per observed identity."""
        if not versions or not 0 < now - since <= WRITER_WINDOW:
            return
        closed = {t: v for t, v in versions.items() if t not in tokens and v[0] <= now}
        if closed:
            self._completed_writes[identity] = (since, closed)
            if len(self._completed_writes) > CONTEXT_LIMIT:
                self._completed_writes.popitem(last=False)

    def _file_signals(self, identity, base, dt_sec, wrote, burst):
        """Join one interval of process writes to later events on those same targets.

        The write counter also includes pipes and unrelated files. An inotify
        event has no PID. Require an earlier complete writable-handle sample,
        fresh process identity and a positive byte delta before joining them.
        A valid empty sample can complete an interval after a file is closed.
        """
        previous = self._write_windows.get(identity) if wrote else None
        versions = {}
        if previous:
            previous = (previous[0], self._exclusive_targets(previous[1]),
                        self._recovery_targets.get(identity, ()), self.immune_baseline_measure)
            for token in previous[1].intersection(previous[2]):
                event = self._writer_source.take_version(token)
                if event and event[0] > previous[0]:
                    versions[token] = event
        self._drop_write_window(identity, keep_completed=True)
        preserve = self.immune_pre_write_observer is not None and self.immune_protected_roots
        if not (wrote or preserve or self._writer_activity):
            return (), True, 0.0, 0.0, 0.0
        targets, complete = _proc_write_snapshot(base)
        protected = _protected_paths(targets, self.immune_protected_roots) if preserve else ()
        persistence = 0.85 if wrote and any(map(_is_persistence_target, targets)) else 0.0
        track = complete and dt_sec is not None and self._writer_activity is not None
        tokens = self._writer_tokens(targets, track)
        if not (protected or persistence or tokens or previous):
            return (), complete, 0.0, 0.0, 0.0
        if not same_process(identity, base):
            self._completed_writes.pop(identity, None)
            return (), False, 0.0, 0.0, 0.0
        rate = entropy = 0.0
        if track:
            now = time.monotonic()
            if tokens:
                self._remember_write_window(identity, now, tokens)
            if previous and 0 < dt_sec <= WRITER_WINDOW:
                if burst:
                    rate, entropy = self._writer_activity(now, *previous)
                self._complete_writes(identity, previous[0], now, tokens, versions)
        return protected, complete, rate, entropy, persistence

    def _dispatch_immune_observation(self, identity, base, exe, pid, areas, hits, mem_delta):
        """Assemble the 16-channel continuous-time telemetry vector and invoke immune_observer."""
        obs = self._pending_immune_obs.pop(identity, None)
        if obs is None:
            self._drop_write_window(identity)
            if not mem_delta:
                return
        if obs is not None:
            vec12, dt_sec, clean, credential, write_bytes = obs[:5]
            obs_fd_gap = obs[5] if len(obs) > 5 else False
        else:
            downloaded = any(Path(exe).is_relative_to(d) for d in self.downloads)
            volatile = _suspicious_temp(exe, allow_missing_synthetic=False, proc_base=base) or exe.startswith("/memfd:")
            vec12 = [
                float(downloaded), float(volatile), float(exe.endswith(" (deleted)")),
                adaptive.scale(areas.count, 9), float(areas.wx), float(areas.anonymous),
                float(bool(hits)), 0.0, 0.0, 0.0, 0.0, 0.0,
            ]
            now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            prev_ts = self.last_immune_ts.get(identity)
            dt_sec = 3.0 if prev_ts is None else max(0.05, min(600.0, now_boot - prev_ts))
            self.last_immune_ts[identity] = now_boot
            clean, credential, write_bytes, obs_fd_gap = False, False, 0, False

        rename_rate = entropy_shift = 0.0
        attributed_pid = None
        recent_startup = False
        if self.immune_context is not None:
            try:
                rename_rate, entropy_shift, attributed_pid, recent_startup = self.immune_context()
            except Exception:
                rename_rate = entropy_shift = 0.0
                attributed_pid = None
                recent_startup = False
                clean = False

        pid_int = int(pid) if pid.isdigit() else -1
        burst = rename_rate > 0.0 or entropy_shift > 0.0
        if obs_fd_gap:
            protected, complete, ren_ch, ent_ch, persist_ch = (), False, 0.0, 0.0, 0.0
        else:
            protected, complete, ren_ch, ent_ch, persist_ch = self._file_signals(
                identity, base, dt_sec if obs is not None else None, write_bytes > 0, burst
            )
        cred_ch = 0.80 if credential else 0.0
        if _matches_trap(identity, attributed_pid):
            cred_ch = max(cred_ch, 0.90)

        vec16 = [*vec12, ren_ch, ent_ch, persist_ch, cred_ch]
        for key, val in (mem_delta or {}).items():
            idx = _IMMUNE_DELTA_INDEX.get(key)
            if idx is not None and val > vec16[idx]:
                vec16[idx] = float(val)
        # A system-wide change can disqualify a learning sample without
        # implicating every nearby writer in a process response.
        is_clean = bool(clean and complete and not (mem_delta or burst or recent_startup or persist_ch or cred_ch))
        lineage = _safe_lineage_id(identity)
        if self.immune_pre_write_observer is not None and pid_int > 1:
            for write_path in protected:
                self.immune_pre_write_observer(write_path, lineage, pid_int)
        self.immune_observer(identity, lineage, vec16, dt_sec, is_clean)

    def _inspect_live_memory(self, identity, base, exe, pid):
        """Run battery-optimized 3-tier live memory inspection on the sampled process."""
        if not pid.isdigit():
            return {}
        try:
            rep = self.mem_inspector.inspect_pid(int(pid))
        except OSError:
            return {}
        if rep.mem_read_mode == "gone":
            return {}
        self.stats["mem_inspected"] += 1
        if rep.skipped_quiescent:
            self.stats["mem_skipped_quiescent"] += 1
            return {}
        if not rep.findings:
            return {}
        seen_mem = self.mem_alerts.setdefault(identity, set())
        for finding in rep.findings:
            if finding.rule_id in seen_mem:
                continue
            seen_mem.add(finding.rule_id)
            self.stats["mem_findings"] += 1
            self._emit_process_review(base, exe, pid, finding.summary, finding.rule_id, identity=identity)
        return to_immune_threat_delta(rep)

    def check(self):
        current = set()
        uid, pid = os.getuid(), os.getpid()
        for item in os.scandir("/proc"):
            if not item.name.isdecimal():
                continue
            try:
                proc_pid = int(item.name)
                if proc_pid == pid or item.stat().st_uid != uid:
                    continue
                identity = process_identity(item.path, item.name)
                if identity in self.seen:
                    current.add(identity)
                    continue
                if self_identity.is_hearthav_process(proc_pid):
                    continue
                current.add(identity)
                # Preserve priority for mapping checks. Re-evaluate the full launch
                # and skip only evidence already reported in this sampling period.
                prior_context, prior = self.rapid_reported.get(identity, (None, ()))
                if prior:
                    self.flagged_launches.add(identity)
                reasons, context = launch_evidence(item.path, identity, self.downloads)
                if reasons:
                    self.flagged_launches.add(identity)
                for reason in reasons:
                    if context != prior_context or reason not in prior:
                        kw = {"rule_id": _PROCESS_RULE_IDS[reason]} if reason in _PROCESS_RULE_IDS else {}
                        self.emit("review", identity[2], reason + f" (PID {item.name})", context=context, **kw)
            except (OSError, IndexError):
                continue
        self.inspect_mappings(current)
        self.rapid_reported.clear()
        self.seen = current
        return len(current)


# Events are advisory. A separate periodic walk corrects missed events and moves.
ATTRIB, CLOSE_WRITE, MOVED_FROM, MOVED_TO = 4, 8, 64, 128
CREATE, DELETE, DELETE_SELF, MOVE_SELF = 256, 512, 1024, 2048
OVERFLOW, IGNORED, ONLYDIR, ISDIR = 16384, 32768, 0x01000000, 0x40000000
# A close after unlink belongs to the old inode. Preserve the delete and
# subsequent saves under that name, without attributing the stale close.
EXCL_UNLINK = 0x04000000
MASK = ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE | DELETE_SELF | MOVE_SELF | ONLYDIR | EXCL_UNLINK
HEADER = struct.Struct("iIII")
libc = ctypes.CDLL(None, use_errno=True)
libc.inotify_init1.argtypes = (ctypes.c_int,)
libc.inotify_init1.restype = ctypes.c_int
libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
libc.inotify_add_watch.restype = ctypes.c_int


class Watches:
    def __init__(self):
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        self.paths = {}
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    def add(self, path, ref):
        wd = libc.inotify_add_watch(self.fd, os.fsencode(ref), MASK)
        if wd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        self.paths[wd] = path
        return wd

    def read(self):
        self.drained = False
        for _ in range(8):
            try:
                buf = os.read(self.fd, 131072)
            except BlockingIOError:
                self.drained = True
                return
            pos = 0
            while pos < len(buf):
                wd, mask, cookie, length = HEADER.unpack_from(buf, pos)
                pos += HEADER.size
                name = os.fsdecode(buf[pos:pos+length].partition(b"\0")[0])
                pos += length
                if mask & OVERFLOW:
                    yield None, mask
                elif mask & IGNORED:
                    self.paths.pop(wd, None)
                elif wd in self.paths:
                    yield self.paths[wd] / name, mask

    def close(self):
        # A failed replacement can leave this watcher on the shutdown path.
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)
