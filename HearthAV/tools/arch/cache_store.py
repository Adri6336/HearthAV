# SPDX-License-Identifier: GPL-2.0-only
"""Fail-closed incremental analysis cache for static architecture extractors.

Entries are keyed by ``(entry_key, byte_size, sha256_bytes, analyzer_version,
context_hash)`` so same-mtime/same-size tampering cannot produce stale cache hits.
Cache files are opened with ``O_NOFOLLOW``, verified to be regular files under
32 MiB, schema-validated strictly, and written atomically via ``mkstemp`` +
``fsync`` + ``replace``. Any anomaly drops the cache and recomputes fresh.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any

CACHE_SCHEMA_VERSION = 1
MAX_CACHE_BYTES = 32 * 1024 * 1024
MAX_CACHE_JSON_DEPTH = 32
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Check the descriptor type after opening. A FIFO must not stall us before fstat.
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


_JSON_STR_RE = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"')
_NON_BRACE_BYTES = bytes(b for b in range(256) if b not in (91, 93, 123, 125))
_HEX64_FULLMATCH = _HEX64_RE.fullmatch


def _json_depth_exceeds(raw: bytes, max_depth: int = MAX_CACHE_JSON_DEPTH) -> bool:
    """Reject JSON nesting bombs accurately (string-aware, C-speed prefilter) before json.loads."""
    braces = _JSON_STR_RE.sub(b"", raw).translate(None, _NON_BRACE_BYTES)
    depth = 0
    for b in braces:
        if b in (91, 123):
            depth += 1
            if depth > max_depth:
                return True
        elif depth > 0:
            depth -= 1
    return False


def default_cache_path(hearth_root: Path) -> Path:
    """Return the default incremental cache location under ``HearthAV/tools/``."""
    return hearth_root / "tools" / ".arch_cache.json"


def read_and_hash(path: Path) -> tuple[bytes, int, str]:
    """Read a regular file safely (no symlink follow) and return ``(raw, size, sha256_hex)``."""
    fd = os.open(path, _READ_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if st.st_size <= 4 * 1024 * 1024:
            raw = os.read(fd, st.st_size + 1)
            # A short read can leave more bytes available even on a regular file.
            if len(raw) != st.st_size:
                chunks = [raw]
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                raw = b"".join(chunks)
        else:
            chunks = []
            while True:
                chunk = os.read(fd, 262144)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
    finally:
        os.close(fd)
    return raw, len(raw), hashlib.sha256(raw).hexdigest()


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and bool(_HEX64_FULLMATCH(value))


def _validate_cache_payload(payload: Any, expected_version: str) -> dict[str, dict[str, Any]] | None:
    """Strictly validate the deserialized cache JSON schema."""
    if not isinstance(payload, dict):
        return None
    if payload.get("schema_version") != CACHE_SCHEMA_VERSION:
        return None
    if payload.get("analyzer_version") != expected_version:
        return None
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        return None
    validated: dict[str, dict[str, Any]] = {}
    for key, rec in entries.items():
        if not isinstance(key, str) or not isinstance(rec, dict):
            return None
        size = rec.get("size")
        digest = rec.get("sha256")
        ctx = rec.get("ctx", "")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return None
        if not (isinstance(digest, str) and len(digest) == 64 and _HEX64_FULLMATCH(digest)):
            return None
        if not isinstance(ctx, str):
            return None
        if "data" not in rec:
            return None
        if len(rec) == 4 and "ctx" in rec:
            validated[key] = rec
        else:
            validated[key] = {"size": size, "sha256": digest, "ctx": ctx, "data": rec["data"]}
    return validated


def _read_bounded_regular(path: Path, max_bytes: int) -> bytes | None:
    """Open ``path`` with ``O_NOFOLLOW``, verify regular file & size bound, and read all bytes."""
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        raw = os.read(fd, min(st.st_size, max_bytes) + 1)
        total = len(raw)
        if total > max_bytes:
            return None
        if total >= st.st_size:
            return raw
        chunks: list[bytes] = [raw]
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


SourceTree = tuple[tuple[Path, tuple[str, ...]], ...]


def source_directories(root: Path, cache: CacheStore | None = None) -> SourceTree:
    """Share only the source walk within one check. Markdown and contracts use other scopes."""
    if cache and cache.enabled and root in cache._source_trees:
        return cache._source_trees[root]
    root_str = str(root)
    rows = []
    for folder, dirs, files in os.walk(root):
        is_top = folder == root_str
        skip_target = is_top or os.path.isfile(os.path.join(folder, "Cargo.toml"))
        dirs[:] = [
            d for d in dirs
            if d != "__pycache__" and not (is_top and d == "docs") and not (skip_target and d == "target")
        ]
        if files:
            rows.append((Path(folder), tuple(files)))
    tree = tuple(rows)
    if cache and cache.enabled:
        cache._source_trees[root] = tree
    return tree


class CacheStore:
    """Content-addressed incremental cache with fail-closed validation."""

    def __init__(self, path: Path | None, analyzer_version: str, enabled: bool = True) -> None:
        self.path = path
        self.analyzer_version = analyzer_version
        self.enabled = bool(enabled and path is not None)
        self.entries: dict[str, dict[str, Any]] = {}
        self.dirty = False
        self.dropped = False
        self.hits = 0
        self.misses = 0
        self._hash_memo: dict[str, tuple[int, str]] = {}
        self._source_trees: dict[Path, SourceTree] = {}
        self._tree_scan: dict[tuple[Path, Path], tuple[list[str], list[Path]]] = {}
        if self.enabled and self.path is not None:
            self._load()

    def hash_file(self, path: Path) -> tuple[int, str]:
        """Compute ``(byte_size, sha256_hex)`` once per file per process (never persisted)."""
        pkey = str(path)
        cached = self._hash_memo.get(pkey)
        if cached is not None:
            return cached
        _, size, digest = read_and_hash(path)
        self._hash_memo[pkey] = (size, digest)
        return size, digest

    def read_and_hash(self, path: Path) -> tuple[bytes, int, str]:
        """Read a regular file safely and record its SHA-256 in the per-run memo."""
        raw, size, digest = read_and_hash(path)
        self._hash_memo[str(path)] = (size, digest)
        return raw, size, digest

    def lookup_file(self, key: str, path: Path, ctx: str = "") -> tuple[Any | None, int, str]:
        """Return ``(cached_data_or_None, byte_size, sha256_hex)`` using per-run hash memo."""
        size, digest = self.hash_file(path)
        return self.get(key, size, digest, ctx), size, digest

    def _load(self) -> None:
        assert self.path is not None
        if not os.path.lexists(self.path):
            return
        raw = _read_bounded_regular(self.path, MAX_CACHE_BYTES)
        if raw is None:
            self.dropped = True
            return
        if _json_depth_exceeds(raw, MAX_CACHE_JSON_DEPTH):
            self.dropped = True
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self.dropped = True
            return
        validated = _validate_cache_payload(payload, self.analyzer_version)
        if validated is None:
            self.dropped = True
            return
        self.entries = validated

    def get(self, key: str, size: int, sha256: str, ctx: str = "") -> Any | None:
        """Return cached entry only on exact match of size, SHA-256, and context hash."""
        if not self.enabled:
            self.misses += 1
            return None
        rec = self.entries.get(key)
        if rec is None:
            self.misses += 1
            return None
        if rec["size"] == size and rec["sha256"] == sha256 and rec["ctx"] == ctx:
            self.hits += 1
            return rec["data"]
        self.misses += 1
        return None

    def put(self, key: str, size: int, sha256: str, data: Any, ctx: str = "") -> None:
        """Store an extracted payload keyed by its content hash and context."""
        if not self.enabled:
            return
        self.entries[key] = {"size": int(size), "sha256": sha256, "ctx": ctx, "data": data}
        self.dirty = True

    def prune_prefix(self, prefix: str, active_keys: set[str]) -> None:
        """Remove stale cache entries starting with ``prefix`` not in ``active_keys``."""
        if not self.enabled:
            return
        stale = [k for k in self.entries if k.startswith(prefix) and k not in active_keys]
        if stale:
            for k in stale:
                del self.entries[k]
            self.dirty = True

    def save(self) -> bool:
        """Atomically persist cache if enabled and modified. Returns True if written."""
        if not self.enabled or not self.dirty or self.path is None:
            return False
        payload = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "analyzer_version": self.analyzer_version,
            "entries": self.entries,
        }
        encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(encoded) > MAX_CACHE_BYTES:
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Refuse to replace a symlink target with cache data silently? No, os.replace replaces symlink itself atomically.
        fd, tmp_name = tempfile.mkstemp(prefix=".arch_cache.", suffix=".tmp", dir=str(self.path.parent))
        try:
            view = memoryview(encoded)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write to cache temp file")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_name, self.path)
            self.dirty = False
            return True
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            return False
