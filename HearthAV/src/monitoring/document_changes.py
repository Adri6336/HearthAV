# SPDX-License-Identifier: GPL-2.0-only
"""Correlate observed document removals with new names, without reading files."""
from collections import OrderedDict
from dataclasses import dataclass, replace
import re


_NUMBER = re.compile(r"\d+")


@dataclass(frozen=True, slots=True)
class _Observation:
    """One pending event or a completed pair, ordered by its entry time."""

    at: float
    suffix: str | None
    direct: bool
    deleted: bool
    started: float


class DocumentReplacements:
    """Count displaced names, allowing either half of a replacement to arrive first.

    These observations cannot establish who wrote a file, what its contents are,
    or even that two events describe the same inode. The review decision is
    separate from checking the timing of a writer's independent observations.
    Keys include the directory and the exact, case-sensitive document name.
    """

    PAIR_SECONDS = 3.0
    SETTLE_SECONDS = 2.0
    WINDOW_SECONDS = 30.0
    MIN_PAIRS = 5
    MAX_PENDING = 128
    MAX_PAIRS = 64

    def __init__(self):
        # None denotes an original name leaving. A suffix denotes a new arrival.
        self.pending = OrderedDict()
        self.pairs = OrderedDict()
        self.next_check = None

    def clear(self):
        """Forget partial evidence across a watch reset or lost event batch."""
        self.pending.clear()
        self.pairs.clear()
        self.next_check = None

    @staticmethod
    def _expire(history, now, window):
        while history and not 0 <= now - next(iter(history.values())).at <= window:
            history.popitem(last=False)

    def observe(self, original, suffix, now, *, deleted_or_written=False, deleted=False):
        """Join a removal and an extra suffix once, independent of event order."""
        self._expire(self.pending, now, self.PAIR_SECONDS)
        self._expire(self.pairs, now, self.WINDOW_SECONDS)
        if original in self.pairs:
            return
        deleted = deleted and suffix is None
        direct = deleted or deleted_or_written
        previous = self.pending.get(original)
        if previous is None:
            self.pending[original] = _Observation(now, suffix, direct, deleted, now)
            if len(self.pending) > self.MAX_PENDING:
                self.pending.popitem(last=False)
            return
        if (previous.suffix is None) == (suffix is None):
            # Repeated notifications for the same half cannot move its clock
            # past a process sample or transfer evidence between side names.
            if previous.suffix == suffix and ((direct and not previous.direct) or
                                               (deleted and not previous.deleted)):
                self.pending[original] = replace(previous, direct=True, deleted=deleted or previous.deleted)
            return
        del self.pending[original]
        extra = suffix if suffix is not None else previous.suffix
        self.pairs[original] = _Observation(now, extra, direct or previous.direct,
                                            deleted or previous.deleted, previous.at)
        if len(self.pairs) > self.MAX_PAIRS:
            self.pairs.popitem(last=False)
        if len(self.pairs) >= self.MIN_PAIRS and self.next_check is None:
            self.next_check = now + self.SETTLE_SECONDS

    def paired_after(self, output, since, now, *, require_deleted=False):
        """Both observations must follow the independent observation of a writer."""
        pair = self.pairs.get(output.with_suffix(""))
        return bool(pair and since < pair.started <= pair.at <= now
                    and now - pair.at <= self.WINDOW_SECONDS and pair.suffix == output.suffix
                    and (not require_deleted or pair.deleted))

    def cancel(self, original, suffix=None):
        """Drop a restored original or a withdrawn matching side file."""
        for history in (self.pending, self.pairs):
            if original in history and (suffix is None or history[original].suffix == suffix):
                del history[original]

    def review_path(self, now):
        """Return one affected path only after distinct changes survive a quiet interval."""
        self._expire(self.pending, now, self.PAIR_SECONDS)
        self._expire(self.pairs, now, self.WINDOW_SECONDS)
        if self.next_check is None or now < self.next_check:
            return None
        self.next_check = None
        folders, types, suffixes, direct = set(), set(), set(), set()
        for count, (path, pair) in enumerate(self.pairs.items(), 1):
            # Use the same absolute deadline for scheduling and comparison.
            # Subtracting the start can round below the limit at the deadline.
            ready = pair.at + self.SETTLE_SECONDS
            if now < ready:
                self.next_check = ready
                break
            folders.add(path.parent)
            types.add(path.suffix.lower())
            # A batch rename may append counters, revision numbers or
            # dates. Do not count different numbers as different formats.
            pattern = _NUMBER.sub("#", pair.suffix.lower())
            suffixes.add(pattern)
            # Repeated saves under one label cannot promote a separate batch
            # of ordinary renames. Require two distinct direct patterns.
            if pair.direct:
                direct.add(pattern)
            if (count >= self.MIN_PAIRS and (len(direct) >= 2 or len(suffixes) >= 4)
                    and (len(folders) >= 2 or len(types) >= 2)):
                self.clear()
                return path
        return None
