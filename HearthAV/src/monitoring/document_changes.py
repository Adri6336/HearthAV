# SPDX-License-Identifier: GPL-2.0-only
"""Correlate observed document removals with new names and structural format physics."""
from collections import OrderedDict
from dataclasses import dataclass, replace
import hashlib
import math
import os
import re
import struct


_NUMBER = re.compile(r"\d+")
_SAMPLE_BLOCK = 1536
_TAIL_CHECK_BYTES = 4096
_SAMPLE_SEED = os.urandom(16)
_PDF_STARTXREF_RE = re.compile(rb"startxref\s+(\d+)")
_ZIP_TRAILER_EXTS = frozenset({
    ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".odg", ".epub",
})
_PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB\x60\x82"
_FORMAT_MAGICS = {
    ".pdf": (b"%PDF-",),
    ".docx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".xlsx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".pptx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".odt": (b"PK\x03\x04", b"PK\x05\x06"),
    ".ods": (b"PK\x03\x04", b"PK\x05\x06"),
    ".odp": (b"PK\x03\x04", b"PK\x05\x06"),
    ".odg": (b"PK\x03\x04", b"PK\x05\x06"),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".epub": (b"PK\x03\x04", b"PK\x05\x06"),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".sqlite": (b"SQLite format 3\x00",),
    ".sqlite3": (b"SQLite format 3\x00",),
    ".db": (b"SQLite format 3\x00",),
    ".kdbx": (b"\x03\xd9\xa2\x9a",),
    ".rtf": (b"{\\rtf",),
}
_TEXT_EXTS = frozenset({
    ".txt", ".md", ".csv", ".py", ".rs", ".js", ".ts", ".json",
    ".yaml", ".yml", ".toml", ".sql", ".xml", ".html", ".css",
    ".go", ".c", ".cpp", ".java",
})


def _shannon_norm(data: bytes) -> float:
    """Normalized Shannon entropy in [0.0, 1.0] for raw bytes."""
    n = len(data)
    if n < 16:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent / 8.0


def _histogram(data: bytes) -> tuple[float, ...]:
    n = len(data)
    if n == 0:
        return ()
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    inv = 1.0 / n
    return tuple(c * inv for c in counts)


def js_divergence_bytes(a: bytes, b: bytes) -> float:
    """Normalized Jensen-Shannon divergence in [0.0, 1.0] between two byte windows."""
    if len(a) < 16 or len(b) < 16:
        return 0.0
    pa = _histogram(a)
    pb = _histogram(b)
    div = 0.0
    for x, y in zip(pa, pb):
        if x or y:
            m = 0.5 * (x + y)
            if x:
                div += 0.5 * x * math.log2(x / m)
            if y:
                div += 0.5 * y * math.log2(y / m)
    return min(1.0, max(0.0, div))


def is_valid_format_sample(suffix: str, head: bytes) -> bool | None:
    """Return True/False if `head` matches expected format physics, or None if unknown."""
    sfx = suffix.lower()
    if len(head) < 16:
        return None
    magics = _FORMAT_MAGICS.get(sfx)
    if magics is not None:
        return any(head.startswith(m) for m in magics)
    if sfx not in _TEXT_EXTS:
        return None
    if b"\x00" in head:
        return False
    # Trim up to 3 trailing UTF-8 continuation bytes at the 4 KiB read boundary.
    probe = head
    for trim in range(4):
        try:
            text = (probe[:-trim] if trim else probe).decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return False
    if not text:
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _jitter_fractions(inode: int, size: int, *, seed: bytes | None = None) -> tuple[float, float]:
    """Derive 2 deterministic per-process jitter offsets inside [0.05, 0.95]."""
    key = _SAMPLE_SEED if seed is None else seed
    digest = hashlib.blake2b(f"{inode}:{size}".encode("ascii"), key=key[:64], digest_size=8).digest()
    a = int.from_bytes(digest[:4], "little") / 0xFFFFFFFF
    b = int.from_bytes(digest[4:], "little") / 0xFFFFFFFF
    f1 = 0.05 + 0.90 * a
    f2 = 0.05 + 0.90 * b
    return f1, f2


def _read_exact_at(offset: int, length: int, *, fd: int | None = None, raw_data: bytes | None = None) -> bytes:
    if offset < 0 or length < 0:
        return b""
    if fd is not None:
        try:
            data = os.pread(fd, length, offset)
        except OSError:
            return b""
        return data if len(data) == length else b""
    if raw_data is not None:
        data = raw_data[offset:offset + length]
        return data if len(data) == length else b""
    return b""


def _verify_zip64_trailer(
    tail: bytes, idx: int, file_size: int | None, *, fd: int | None = None, raw_data: bytes | None = None,
) -> bool:
    """Validate ZIP64 EOCD Locator (PK\\x06\\x07), ZIP64 EOCD (PK\\x06\\x06), and CDH magic (PK\\x01\\x02)."""
    if file_size is None:
        return False
    if idx >= 20:
        loc = tail[idx - 20:idx]
    else:
        loc = _read_exact_at(file_size - (len(tail) - idx) - 20, 20, fd=fd, raw_data=raw_data)
    if len(loc) != 20 or loc[:4] != b"PK\x06\x07":
        return False
    (eocd64_off,) = struct.unpack_from("<Q", loc, 8)
    if not (0 < eocd64_off <= file_size - 56):
        return False
    eocd64 = _read_exact_at(eocd64_off, 56, fd=fd, raw_data=raw_data)
    if len(eocd64) != 56 or eocd64[:4] != b"PK\x06\x06":
        return False
    _disk_cnt, cd_count64, cd_size64, cd_off64 = struct.unpack_from("<QQQQ", eocd64, 24)
    if cd_count64 < 1 or cd_size64 < 46 or cd_off64 + cd_size64 > file_size:
        return False
    return _read_exact_at(cd_off64, 4, fd=fd, raw_data=raw_data) == b"PK\x01\x02"


def check_container_trailer_integrity(
    suffix: str,
    tail: bytes,
    file_size: int | None = None,
    *,
    fd: int | None = None,
    raw_data: bytes | None = None,
) -> bool | None:
    """Verify container end-of-file structure (ZIP EOCD+CDH, PDF startxref, PNG IEND, JPEG EOI)."""
    sfx = suffix.lower()
    if len(tail) < 16:
        return None
    if sfx in _ZIP_TRAILER_EXTS:
        idx = tail.rfind(b"PK\x05\x06")
        if idx < 0 or len(tail) - idx < 22:
            return False
        _d, _cd_d, _dc, cd_count, cd_size, cd_off, comment_len = struct.unpack_from("<HHHHIIH", tail, idx + 4)
        if len(tail) - idx < 22 + comment_len or cd_count < 1 or cd_size < 46:
            return False
        if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
            return _verify_zip64_trailer(tail, idx, file_size, fd=fd, raw_data=raw_data)
        if file_size is not None and (cd_off + cd_size) > file_size:
            return False
        if fd is not None or raw_data is not None:
            return _read_exact_at(cd_off, 4, fd=fd, raw_data=raw_data) == b"PK\x01\x02"
        return True
    if sfx == ".pdf":
        sx_idx = tail.rfind(b"startxref")
        if sx_idx < 0:
            return False
        m = _PDF_STARTXREF_RE.search(tail[sx_idx:])
        if m is None or b"%%EOF" not in tail[sx_idx + m.end():]:
            return False
        xref_off = int(m.group(1))
        if xref_off <= 0 or (file_size is not None and xref_off >= file_size):
            return False
        return True
    if sfx == ".png":
        return _PNG_IEND in tail[-16:]
    if sfx in (".jpg", ".jpeg"):
        return b"\xff\xd9" in tail[-4:]
    return None


def read_multioffset_sample(
    fd: int, size: int | None = None, *, seed: bytes | None = None,
) -> tuple[bytes, bytes, bytes, bytes, bytes, int, tuple[int, bytes, int, bytes]]:
    """Bounded <= 10.5 KiB pread sample: 5 fixed + 2 seeded jitter offsets (1536 B each)."""
    st = os.fstat(fd)
    file_size = st.st_size if size is None else int(size)
    head = os.pread(fd, _SAMPLE_BLOCK, 0)
    if file_size <= _SAMPLE_BLOCK:
        return head, b"", b"", b"", b"", file_size, (0, b"", 0, b"")
    if file_size <= 2 * _SAMPLE_BLOCK:
        tail = os.pread(fd, _SAMPLE_BLOCK, max(0, file_size - _SAMPLE_BLOCK))
        return head, b"", b"", b"", tail, file_size, (0, b"", 0, b"")
    max_off = max(0, file_size - _SAMPLE_BLOCK)
    q1 = os.pread(fd, _SAMPLE_BLOCK, max(0, int(max_off * 0.25)))
    mid = os.pread(fd, _SAMPLE_BLOCK, max(0, int(max_off * 0.50)))
    q3 = os.pread(fd, _SAMPLE_BLOCK, max(0, int(max_off * 0.75)))
    tail = os.pread(fd, _SAMPLE_BLOCK, max_off)
    f1, f2 = _jitter_fractions(st.st_ino, file_size, seed=seed)
    j1_off, j2_off = int(max_off * f1), int(max_off * f2)
    j1 = os.pread(fd, _SAMPLE_BLOCK, j1_off)
    j2 = os.pread(fd, _SAMPLE_BLOCK, j2_off)
    return head, q1, mid, q3, tail, file_size, (j1_off, j1, j2_off, j2)


def format_profile_from_sample(
    suffix: str,
    head: bytes,
    mid: bytes = b"",
    tail: bytes = b"",
    *,
    q1: bytes = b"",
    q3: bytes = b"",
    file_size: int | None = None,
    fd: int | None = None,
    raw_data: bytes | None = None,
    jitter: tuple[int, bytes, int, bytes] = (0, b"", 0, b""),
) -> tuple:
    """Summarize a bounded <= 10.5 KiB 7-offset sample including container trailer validity."""
    trailer_ok = check_container_trailer_integrity(suffix, tail, file_size, fd=fd, raw_data=raw_data)
    j1_off, j1, j2_off, j2 = jitter
    return (
        is_valid_format_sample(suffix, head),
        _shannon_norm(head),
        _shannon_norm(mid),
        _shannon_norm(tail),
        head,
        mid,
        tail,
        trailer_ok,
        (_shannon_norm(q1), _shannon_norm(q3), q1, q3),
        (j1_off, _shannon_norm(j1), j1, j2_off, _shannon_norm(j2), j2),
    )


def format_profile_from_bytes(
    suffix: str, data: bytes, *, inode: int = 0, seed: bytes | None = None,
) -> tuple:
    """Build a 7-offset format profile from an in-memory clean copy buffer."""
    n = len(data)
    head = data[:_SAMPLE_BLOCK]
    if n <= _SAMPLE_BLOCK:
        return format_profile_from_sample(suffix, head, file_size=n, raw_data=data)
    if n <= 2 * _SAMPLE_BLOCK:
        return format_profile_from_sample(
            suffix, head, b"", data[max(0, n - _SAMPLE_BLOCK):], file_size=n, raw_data=data,
        )
    max_off = max(0, n - _SAMPLE_BLOCK)
    q1_off = int(max_off * 0.25)
    mid_off = int(max_off * 0.50)
    q3_off = int(max_off * 0.75)
    f1, f2 = _jitter_fractions(inode, n, seed=seed)
    j1_off, j2_off = int(max_off * f1), int(max_off * f2)
    return format_profile_from_sample(
        suffix,
        head,
        data[mid_off:mid_off + _SAMPLE_BLOCK],
        data[max_off:max_off + _SAMPLE_BLOCK],
        q1=data[q1_off:q1_off + _SAMPLE_BLOCK],
        q3=data[q3_off:q3_off + _SAMPLE_BLOCK],
        file_size=n,
        raw_data=data,
        jitter=(j1_off, data[j1_off:j1_off + _SAMPLE_BLOCK], j2_off, data[j2_off:j2_off + _SAMPLE_BLOCK]),
    )


def max_profile_entropy(profile: tuple) -> float:
    q1e, q3e = profile[8][0], profile[8][1]
    j1e, j2e = (profile[9][1], profile[9][4]) if len(profile) > 9 else (0.0, 0.0)
    return max(profile[1], profile[2], profile[3], q1e, q3e, j1e, j2e)


def _segment_damaged(b_seg: bytes, a_seg: bytes, b_ent: float, a_ent: float) -> float:
    if len(b_seg) >= 64 and len(a_seg) >= 64:
        if a_ent > 0.72 and a_ent >= b_ent + 0.20:
            return round(max(0.85, a_ent), 5)
        if a_ent >= b_ent + 0.12 and js_divergence_bytes(b_seg, a_seg) >= 0.45:
            return round(max(0.85, a_ent), 5)
    return 0.0


def analyze_structural_damage(before: tuple | None, after: tuple | None) -> float:
    """Return structural-damage shift in [0.0, 1.0], or 0.0 when format physics remain intact."""
    if not before or not after:
        return 0.0
    b_valid, b_he, b_me, b_te, b_h, b_m, b_t = before[:7]
    a_valid, a_he, a_me, a_te, a_h, a_m, a_t = after[:7]
    b_tr = before[7] if len(before) > 7 else None
    a_tr = after[7] if len(after) > 7 else None
    b_q1e, b_q3e, b_q1, b_q3 = before[8] if len(before) > 8 else (0.0, 0.0, b"", b"")
    a_q1e, a_q3e, a_q1, a_q3 = after[8] if len(after) > 8 else (0.0, 0.0, b"", b"")
    max_after_ent = max_profile_entropy(after) if len(after) > 8 else max(a_he, a_me, a_te)
    if b_valid is True and a_valid is False:
        return round(max(0.85, max_after_ent), 5)
    if b_tr is True and a_tr is False:
        return round(max(0.80, max_after_ent), 5)
    pairs = [
        (b_q1, a_q1, b_q1e, a_q1e),
        (b_m, a_m, b_me, a_me),
        (b_q3, a_q3, b_q3e, a_q3e),
        (b_t, a_t, b_te, a_te),
    ]
    if len(before) > 9 and len(after) > 9:
        bj1o, bj1e, bj1, bj2o, bj2e, bj2 = before[9]
        aj1o, aj1e, aj1, aj2o, aj2e, aj2 = after[9]
        if bj1o == aj1o:
            pairs.append((bj1, aj1, bj1e, aj1e))
        if bj2o == aj2o:
            pairs.append((bj2, aj2, bj2e, aj2e))
    for pair in pairs:
        score = _segment_damaged(*pair)
        if score:
            return score
    if len(b_h) >= 64 and len(a_h) >= 64 and a_he > 0.72 and a_he >= b_he + 0.20:
        return round(a_he, 5)
    return 0.0


class SlowDripStructuralTracker:
    """Track slow-and-low structural destruction over a 60-minute window."""

    WINDOW_SECONDS = 3600.0
    MIN_EVENTS = 3
    EXTREME_SCORE = 0.90
    MIN_EXTREME_EVENTS = 2
    MAX_ITEMS = 128

    def __init__(self) -> None:
        self.events = OrderedDict()
        self.scores: dict[object, float] = {}

    def _expire(self, now: float) -> None:
        while self.events and not 0.0 <= now - next(iter(self.events.values())) <= self.WINDOW_SECONDS:
            old_key, _ = self.events.popitem(last=False)
            self.scores.pop(old_key, None)

    def record(self, key: object, now: float, *, score: float = 0.85) -> bool:
        """Record one structurally damaged document; return True once threshold reached."""
        self._expire(now)
        self.events[key] = now
        self.scores[key] = max(self.scores.get(key, 0.0), float(score))
        self.events.move_to_end(key)
        if len(self.events) > self.MAX_ITEMS:
            old_key, _ = self.events.popitem(last=False)
            self.scores.pop(old_key, None)
        if len(self.events) >= self.MIN_EVENTS:
            return True
        extreme = sum(1 for v in self.scores.values() if v >= self.EXTREME_SCORE)
        return extreme >= self.MIN_EXTREME_EVENTS

    def count(self, now: float) -> int:
        self._expire(now)
        return len(self.events)


_ARCHIVE_BACKUP_MAGICS = (b"\x1f\x8b", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"BZh")


def read_file_profile(path, regular_opener, suppress_ctx):
    """Bounded <= 10.5 KiB 7-offset format-physics sample for a document path."""
    try:
        with suppress_ctx(path), regular_opener(path) as fd:
            head, q1, mid, q3, tail, file_size, jitter = read_multioffset_sample(fd)
            if len(head) >= 64:
                return format_profile_from_sample(
                    path.suffix, head, mid, tail, q1=q1, q3=q3, file_size=file_size, fd=fd, jitter=jitter,
                )
    except (OSError, ValueError):
        pass
    return None


def routine_rename_damaged(original, side_path, suffix, regular_opener, suppress_ctx):
    """Return True when a ROUTINE-suffix side file destroyed format magic or container trailer."""
    if suffix in (".sig", ".asc"):
        return False
    try:
        with suppress_ctx(side_path), regular_opener(side_path) as fd:
            file_size = os.fstat(fd).st_size
            head = os.pread(fd, _SAMPLE_BLOCK, 0)
            tail = os.pread(fd, _TAIL_CHECK_BYTES, max(0, file_size - _TAIL_CHECK_BYTES)) if file_size > 0 else b""
            if suffix in (".gz", ".xz", ".zst", ".bz2"):
                return not head.startswith(_ARCHIVE_BACKUP_MAGICS)
            if is_valid_format_sample(original.suffix, head) is False:
                return True
            return check_container_trailer_integrity(original.suffix, tail, file_size, fd=fd) is False
    except (OSError, ValueError):
        return False


def evaluate_writer_shift(sample, profile, last_entropy, ready, measure, documents, entropy_fn=_shannon_norm):
    """Compare an in-place write sample against its authenticated clean baseline copy."""
    if sample is None:
        return 0.0
    key, path = sample
    if key not in ready or measure is None or path.suffix.lower() not in documents:
        return 0.0
    try:
        if profile is not None:
            before = measure(path, lambda h: (entropy_fn(h), is_valid_format_sample(path.suffix, h)))
        else:
            before = measure(path, entropy_fn)
    except (OSError, ValueError, RuntimeError):
        return 0.0
    if isinstance(before, tuple) and len(before) == 2:
        b_ent, b_valid = before
        if profile is not None and b_valid is True and profile[0] is False:
            return max(0.85, last_entropy)
        before = b_ent
    if last_entropy > 0.72 and type(before) in (int, float) and 0 <= before <= last_entropy - 0.20:
        return last_entropy
    return 0.0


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
