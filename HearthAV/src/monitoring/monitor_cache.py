# SPDX-License-Identifier: GPL-2.0-only
"""Cache policy for live filesystem observations and early static reviews."""
from collections import OrderedDict
import hashlib
import os
import threading
import time

_PROBE_CACHE_TTL = 30.0
_PROBE_CACHE_MAX = 512


def settled_stamp(tag, scan_started):
    """Keep the next sweep for a file that could still change in the same clock tick.

    The scanner stamp contains device, inode, size, mtime_ns, ctime_ns and
    mode. Compare change time to the start of observation, even for a long
    scan. Future timestamps and very recent changes cannot retire more work.
    This one-second margin does not establish content equality.
    """
    if not isinstance(tag, tuple) or len(tag) < 5 or type(tag[4]) is not int:
        return False
    return 0 < tag[4] <= (scan_started - 1.0) * 1_000_000_000


class ProbeCache:
    """Only share complete, identical early-review inputs with the monitor scanner."""

    def __init__(self, *, max_entries=_PROBE_CACHE_MAX, ttl=_PROBE_CACHE_TTL):
        self._lock = threading.Lock()
        self._entries = OrderedDict()
        self._max_entries = max_entries
        self._ttl = ttl

    def put(self, path, file_stamp, reasons, limits=(), *, data):
        key = (os.fsencode(path), file_stamp)
        now = time.monotonic()
        val = (now, hashlib.sha256(data).digest(), tuple(reasons), tuple(limits))
        with self._lock:
            self._entries[key] = val
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def get(self, path, file_stamp, *, data):
        key = (os.fsencode(path), file_stamp)
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return None
            ts, digest, reasons, limits = item
            if not 0.0 <= (now - ts) <= self._ttl:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
        # Hash outside the lock and only on a metadata hit. A concurrent
        # replacement cannot change the immutable tuple checked here.
        if hashlib.sha256(data).digest() != digest:
            return None
        return reasons, limits

    def clear(self):
        with self._lock:
            self._entries.clear()
