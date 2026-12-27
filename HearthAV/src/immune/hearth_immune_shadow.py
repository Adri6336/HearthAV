"""HearthImmune Dual-Backend CoW / Ext4 Pre-Write Shadow Micro-Journal."""
from __future__ import annotations

import hashlib
import os
import secrets
import stat
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

try:
    from .hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_PREFER_FICLONE,
        HI_COPY_REJECT_HARDLINK,
        HI_COPY_REQUIRE_FICLONE,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIError,
        RestoreProof,
        RollbackReport,
        ShadowBackend,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
        verify_proof_binding,
    )
except ImportError:
    from hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_PREFER_FICLONE,
        HI_COPY_REJECT_HARDLINK,
        HI_COPY_REQUIRE_FICLONE,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIError,
        RestoreProof,
        RollbackReport,
        ShadowBackend,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
        verify_proof_binding,
    )


@dataclass
class _ShadowEntry:
    entry_id: str
    target_path: str
    lineage_id: str
    pid: int
    shadow_path: str | None  # None if file did not exist before this write or capture failed
    sha256: str | None
    size: int
    mode: int
    existed_before: bool
    is_protected_origin: bool
    created_at: float
    backend_used: int = 0
    capture_failed: bool = False


@dataclass
class _FileHistory:
    target_path: str
    # Chronological list of (lineage_id, timestamp, entry_id)
    writes: list[tuple[str, float, str]] = field(default_factory=list)


@dataclass
class _CleanBaselineEntry:
    entry_id: str
    target_path: str
    shadow_path: str
    sha256: str
    size: int
    mode: int
    dev: int
    ino: int
    mtime_ns: int
    backend_used: int
    captured_at: float


class ShadowJournal:
    """Dual-backend Btrfs/XFS reflink + Ext4 copy_file_range pre-write micro-journal."""

    def __init__(
        self,
        shadow_dir: Path,
        vault_dir: Path,
        protected_roots: Sequence[Path],
        backend: ShadowBackend = ShadowBackend.AUTO,
        max_total_bytes: int = 64 * 1024 * 1024,
        max_lineage_ratio: float = 0.15,
        max_lineage_files: int = 256,
        protected_tier_ratio: float = 0.80,
        max_metadata_entries: int = 4096,
        core: HICore | None = None,
    ) -> None:
        self._core = core or get_core()
        self.shadow_dir = ensure_private_dir(Path(shadow_dir))
        self.vault_dir = ensure_private_dir(Path(vault_dir))
        self.undo_dir = ensure_private_dir(self.vault_dir / "undo")
        self.proofs_dir = ensure_private_dir(self.vault_dir / "proofs")
        self.conflicts_dir = ensure_private_dir(self.vault_dir / "conflicts")

        self.protected_roots: tuple[Path, ...] = tuple(
            Path(r).resolve() for r in protected_roots
        )
        self.max_total_bytes = max(4096, int(max_total_bytes))
        self.max_lineage_ratio = min(1.0, max(0.01, float(max_lineage_ratio)))
        self.max_lineage_bytes = max(4096, int(self.max_total_bytes * self.max_lineage_ratio))
        self.max_lineage_files = max(1, int(max_lineage_files))
        self.protected_tier_ratio = min(0.95, max(0.50, float(protected_tier_ratio)))
        self.protected_cap_bytes = int(self.max_total_bytes * self.protected_tier_ratio)
        self.ephemeral_cap_bytes = max(1, self.max_total_bytes - self.protected_cap_bytes)
        self.max_metadata_entries = max(64, int(max_metadata_entries))

        self._purge_orphaned_shadows()

        self.requested_backend = backend
        self.backend = self._detect_backend(backend)

        self._lock = threading.RLock()
        self._protected_origin_paths: set[str] = set()
        self._clean_baselines: OrderedDict[str, _CleanBaselineEntry] = OrderedDict()
        self._clean_inflight: set[str] = set()
        self._entries: dict[str, _ShadowEntry] = {}
        self._protected_tier: OrderedDict[str, int] = OrderedDict()
        self._ephemeral_tier: OrderedDict[str, int] = OrderedDict()
        self._metadata_lru: OrderedDict[str, None] = OrderedDict()
        self._protected_bytes = 0
        self._ephemeral_bytes = 0
        self._inflight: set[tuple[str, str]] = set()

        # Track per-lineage usage and per-path write history (bounded via LRU)
        self._lineage_bytes: dict[str, int] = {}
        self._lineage_files: dict[str, int] = {}
        self._lineage_created_paths: dict[str, OrderedDict[str, None]] = {}
        self._lineage_created_total = 0
        self._histories: OrderedDict[str, _FileHistory] = OrderedDict()
        self._path_lineage_entry: dict[tuple[str, str], str] = {}

        # Cross-lineage artifact handoff graph (W2-2), bounded via LRU
        self._artifact_producers: OrderedDict[str, set[str]] = OrderedDict()
        self._evicted_ephemeral_count = 0
        self._evicted_protected_count = 0

    def _purge_orphaned_shadows(self) -> int:
        """Safely unlink stale orphaned *.shadow files left on disk from prior runs."""
        purged = 0
        try:
            entries = list(os.scandir(self.shadow_dir))
        except OSError:
            return 0
        for ent in entries:
            if not ent.name.endswith(".shadow"):
                continue
            p = Path(ent.path)
            try:
                st = os.lstat(p)
                if stat.S_ISDIR(st.st_mode):
                    continue
                self._core.unlink_nosymlink(p, allow_symlink=True)
                purged += 1
            except (HIError, OSError):
                continue
        return purged

    def _detect_backend(self, requested: ShadowBackend) -> ShadowBackend:
        if requested in (ShadowBackend.COW_REFLINK, ShadowBackend.EXT4_MICRO_JOURNAL):
            return requested
        probe_src = self.shadow_dir / f".probe_src_{secrets.token_hex(6)}"
        probe_dst = self.shadow_dir / f".probe_dst_{secrets.token_hex(6)}"
        try:
            self._core.atomic_replace_file(probe_src, b"hearth-immune-probe", mode=0o600)
            self._core.copy_file_safe(
                probe_src,
                probe_dst,
                dst_mode=0o600,
                flags=HI_COPY_REQUIRE_FICLONE,
            )
            return ShadowBackend.COW_REFLINK
        except HIError:
            return ShadowBackend.EXT4_MICRO_JOURNAL
        finally:
            for p in (probe_src, probe_dst):
                try:
                    self._core.unlink_nosymlink(p, allow_symlink=True)
                except HIError:
                    pass

    def _canonical_path(self, target_path: Path) -> str:
        # Resolve parent only so a final symlink is NOT silently followed
        p = Path(target_path)
        try:
            parent_res = p.parent.resolve()
            return str(parent_res / p.name)
        except OSError:
            return os.path.abspath(str(p))

    def _is_under_protected_root(self, target_str: str) -> bool:
        if not self.protected_roots:
            return True
        tp = Path(target_str)
        for root in self.protected_roots:
            try:
                tp.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def snapshot_existing_baseline(
        self,
        root: Path,
        *,
        capture_files: bool = False,
        max_files: int = 256,
        max_file_bytes: int = 4 * 1024 * 1024,
    ) -> int:
        """Marks existing regular files under root as protected-origin before monitoring.

        When `capture_files=True`, also proactively preserves bounded clean pre-write
        shadow copies into the protected tier so rollback succeeds even against rapid
        `O_TRUNC` / unlink ransomware attacks.
        """
        root_p = Path(root).resolve()
        count = 0
        captured_files = 0
        to_capture: list[Path] = []
        if not root_p.is_dir() or root_p.is_symlink():
            return 0
        with self._lock:
            for dirpath, dirnames, filenames in os.walk(root_p, followlinks=False):
                # Do not descend into symlinked directories
                dirnames[:] = [
                    d for d in dirnames if not Path(dirpath, d).is_symlink()
                ]
                for fn in filenames:
                    full = Path(dirpath) / fn
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        self._protected_origin_paths.add(self._canonical_path(full))
                        count += 1
                        if (
                            capture_files
                            and len(to_capture) < max_files
                            and 0 < st.st_size <= max_file_bytes
                            and st.st_nlink == 1
                        ):
                            to_capture.append(full)
        if capture_files:
            for fp in to_capture:
                if captured_files >= max_files:
                    break
                if self.preserve_clean_file(fp, max_file_bytes=max_file_bytes):
                    captured_files += 1
        return count

    def _is_shadow_path_referenced(self, shadow_path: str) -> bool:
        if any(e.shadow_path == shadow_path for e in self._entries.values()):
            return True
        return any(b.shadow_path == shadow_path for b in self._clean_baselines.values())

    def _unlink_if_unreferenced(self, shadow_path: str | None) -> None:
        if shadow_path and not self._is_shadow_path_referenced(shadow_path):
            try:
                self._core.unlink_nosymlink(shadow_path, allow_symlink=True)
            except HIError:
                pass

    def _delete_shadow_file(self, entry: _ShadowEntry) -> None:
        self._unlink_if_unreferenced(entry.shadow_path)

    def preserve_clean_file(
        self,
        target_path: Path,
        *,
        max_file_bytes: int = 4 * 1024 * 1024,
    ) -> bool:
        """Proactively capture a clean pre-write shadow copy into the Protected Tier."""
        tpath = Path(target_path)
        norm = self._canonical_path(tpath)
        if not self._is_under_protected_root(norm):
            return False
        size_cap = min(int(max_file_bytes), self.protected_cap_bytes, HI_MAX_FILE_BYTES)
        entry_id = secrets.token_hex(16)
        dst_path = self.shadow_dir / f"{entry_id}.shadow"

        with self._lock:
            if norm in self._clean_inflight:
                return False
            try:
                lst = os.lstat(tpath)
                if not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1:
                    return False
                fid = self._core.stat_nosymlink(tpath)
                if not stat.S_ISREG(fid.mode) or fid.nlink != 1:
                    return False
            except (HIError, OSError):
                return False
            file_size = int(fid.size)
            file_mode = stat.S_IMODE(fid.mode)
            if file_size <= 0 or file_size > size_cap:
                return False
            self._protected_origin_paths.add(norm)
            prev = self._clean_baselines.get(norm)
            if (
                prev is not None
                and prev.dev == lst.st_dev
                and prev.ino == lst.st_ino
                and prev.mtime_ns == lst.st_mtime_ns
                and prev.size == file_size
                and Path(prev.shadow_path).is_file()
            ):
                self._clean_baselines.move_to_end(norm)
                return True
            prev_sz = prev.size if prev is not None else 0
            extra_needed = max(0, file_size - prev_sz)
            if not self._make_room_protected(extra_needed):
                return False
            reserved = extra_needed
            self._protected_bytes += reserved
            self._clean_inflight.add(norm)
            copy_flags = HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK
            if self.backend == ShadowBackend.COW_REFLINK:
                copy_flags |= HI_COPY_PREFER_FICLONE

        shadow_file: str | None = None
        sha_hex: str | None = None
        actual_size = 0
        backend_used = 0
        captured = False
        try:
            cres = self._core.copy_file_safe(
                tpath,
                dst_path,
                dst_mode=0o400,
                max_bytes=size_cap,
                flags=copy_flags,
            )
            shadow_file = str(dst_path)
            sha_hex = cres.sha256_hex.decode("ascii")
            actual_size = int(cres.bytes_copied)
            backend_used = int(cres.backend_used)
            captured = True
        except HIError:
            captured = False

        with self._lock:
            self._clean_inflight.discard(norm)
            if not captured or shadow_file is None or sha_hex is None:
                self._protected_bytes = max(0, self._protected_bytes - reserved)
                self._unlink_if_unreferenced(str(dst_path))
                return False
            old = self._clean_baselines.get(norm)
            old_sz = self._protected_tier.pop(old.entry_id, old.size) if old is not None else 0
            self._protected_bytes = max(0, self._protected_bytes - reserved - old_sz + actual_size)
            self._protected_tier[entry_id] = actual_size
            self._clean_baselines[norm] = _CleanBaselineEntry(
                entry_id=entry_id,
                target_path=norm,
                shadow_path=shadow_file,
                sha256=sha_hex,
                size=actual_size,
                mode=file_mode,
                dev=lst.st_dev,
                ino=lst.st_ino,
                mtime_ns=lst.st_mtime_ns,
                backend_used=backend_used,
                captured_at=time.time(),
            )
            self._clean_baselines.move_to_end(norm)
            if old is not None:
                self._unlink_if_unreferenced(old.shadow_path)
            return True

    def bind_baseline_for_lineage(self, target_path: Path, lineage_id: str, pid: int) -> bool:
        """Bind an already-captured clean pre-write shadow to `lineage_id` without reading disk.

        Never reads `target_path` from disk (honoring V2-054 against post-write capture).
        """
        norm = self._canonical_path(Path(target_path))
        with self._lock:
            if norm not in self._clean_baselines:
                return False
        captured, _pressure = self.record_pre_write(target_path, lineage_id, pid, is_new_file=False)
        return captured

    def bind_baseline_paths(
        self, candidates: Iterable[Any], lineage_id: str, pid: int
    ) -> tuple[Path, ...]:
        """Bind every candidate `Path` with a pre-captured clean shadow to `lineage_id`."""
        bound: list[Path] = []
        for p in candidates:
            if isinstance(p, Path) and self.bind_baseline_for_lineage(p, lineage_id, pid) is True:
                bound.append(p)
        return tuple(bound)

    def preserve_clean_directory(
        self,
        directory: Path,
        *,
        allowed_suffixes: frozenset[str] | set[str],
        max_files: int = 16,
        max_file_bytes: int = 4 * 1024 * 1024,
    ) -> int:
        """Bounded calm-sweep preservation of clean regular documents inside `directory`."""
        captured = 0
        try:
            with os.scandir(directory) as it:
                for entry in it:
                    if captured >= max_files:
                        break
                    child = Path(directory) / entry.name
                    if child.suffix.lower() not in allowed_suffixes:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= max_file_bytes:
                            continue
                    except OSError:
                        continue
                    if self.preserve_clean_file(child, max_file_bytes=max_file_bytes):
                        captured += 1
        except OSError:
            pass
        return captured

    def _evict_entry_metadata(self, eid: str) -> None:
        """Remove a single non-protected entry and clean empty history references (caller holds _lock)."""
        self._metadata_lru.pop(eid, None)
        sz = self._ephemeral_tier.pop(eid, None)
        if sz is not None:
            self._ephemeral_bytes = max(0, self._ephemeral_bytes - sz)
        ent = self._entries.pop(eid, None)
        if ent is not None:
            self._delete_shadow_file(ent)
            if self._path_lineage_entry.get((ent.target_path, ent.lineage_id)) == eid:
                self._path_lineage_entry.pop((ent.target_path, ent.lineage_id), None)
            hist = self._histories.get(ent.target_path)
            if hist is not None:
                hist.writes = [w for w in hist.writes if w[2] != eid]
                if not hist.writes:
                    self._histories.pop(ent.target_path, None)

    def _prune_metadata_bounds(self) -> None:
        """Enforce bounded LRU caps on in-memory metadata tables (caller holds _lock)."""
        cap = self.max_metadata_entries
        while len(self._entries) > cap and self._metadata_lru:
            old_eid, _ = self._metadata_lru.popitem(last=False)
            self._evict_entry_metadata(old_eid)
            self._evicted_ephemeral_count += 1

        while len(self._artifact_producers) > cap:
            self._artifact_producers.popitem(last=False)

        while self._lineage_created_total > cap and self._lineage_created_paths:
            # Evict oldest created path from the largest lineage bucket
            victim_lin = max(
                self._lineage_created_paths,
                key=lambda k: len(self._lineage_created_paths[k]),
            )
            bucket = self._lineage_created_paths[victim_lin]
            if bucket:
                bucket.popitem(last=False)
                self._lineage_created_total = max(0, self._lineage_created_total - 1)
            if not bucket:
                self._lineage_created_paths.pop(victim_lin, None)

    def _evict_ephemeral_to_fit(self, needed_bytes: int) -> bool:
        """Evict ONLY ephemeral entries FIFO. Never touches protected-tier entries."""
        while self._ephemeral_tier and (
            self._ephemeral_bytes + needed_bytes > self.ephemeral_cap_bytes
            or self._protected_bytes + self._ephemeral_bytes + needed_bytes > self.max_total_bytes
        ):
            eid, sz = self._ephemeral_tier.popitem(last=False)
            self._ephemeral_bytes = max(0, self._ephemeral_bytes - sz)
            self._metadata_lru.pop(eid, None)
            ent = self._entries.pop(eid, None)
            if ent is not None:
                self._delete_shadow_file(ent)
                self._path_lineage_entry.pop((ent.target_path, ent.lineage_id), None)
            self._evicted_ephemeral_count += 1

        return (
            self._ephemeral_bytes + needed_bytes <= self.ephemeral_cap_bytes
            and self._protected_bytes + self._ephemeral_bytes + needed_bytes <= self.max_total_bytes
        )

    def _make_room_protected(self, needed_bytes: int) -> bool:
        """Make room for a protected-origin file by evicting ephemeral first."""
        while self._ephemeral_tier and (
            self._protected_bytes + self._ephemeral_bytes + needed_bytes > self.max_total_bytes
        ):
            eid, sz = self._ephemeral_tier.popitem(last=False)
            self._ephemeral_bytes = max(0, self._ephemeral_bytes - sz)
            self._metadata_lru.pop(eid, None)
            ent = self._entries.pop(eid, None)
            if ent is not None:
                self._delete_shadow_file(ent)
                self._path_lineage_entry.pop((ent.target_path, ent.lineage_id), None)
            self._evicted_ephemeral_count += 1

        return (
            self._protected_bytes + needed_bytes <= self.protected_cap_bytes
            and self._protected_bytes + self._ephemeral_bytes + needed_bytes <= self.max_total_bytes
        )

    def record_pre_write(
        self,
        target_path: Path,
        lineage_id: str,
        pid: int,
        is_new_file: bool = False,
    ) -> tuple[bool, bool]:
        """Captures clean pre-write shadow copy on first write by lineage.
        Returns (captured, shadow_pressure_triggered).
        """
        tpath = Path(target_path)
        norm = self._canonical_path(tpath)
        if not self._is_under_protected_root(norm):
            return False, False

        # Phase 1 (under lock): inspect metadata, check quota, reserve space
        do_copy = False
        reserved_bytes = 0
        copy_flags = 0
        dst_path: Path | None = None
        entry_id = secrets.token_hex(16)
        existed = False
        file_size = 0
        file_mode = 0o600
        is_protected = False
        pressure = False

        with self._lock:
            # Record that this lineage wrote this artifact for W2-2 cross-lineage tracking
            prods = self._artifact_producers.get(norm)
            if prods is None:
                prods = set()
                self._artifact_producers[norm] = prods
            else:
                self._artifact_producers.move_to_end(norm)
            prods.add(lineage_id)

            # Check if we already captured pre-write (or are currently capturing) for (path, lineage_id)
            existing_eid = self._path_lineage_entry.get((norm, lineage_id))
            if existing_eid is not None or (norm, lineage_id) in self._inflight:
                if (
                    self._lineage_bytes.get(lineage_id, 0) >= int(self.max_lineage_bytes * 0.80)
                    or self._lineage_files.get(lineage_id, 0) >= int(self.max_lineage_files * 0.80)
                ):
                    pressure = True
                return False, pressure

            # Reuse proactively captured clean baseline shadow in O(1) without touching disk
            # (protects against O_TRUNC / unlink / already-started overwrites!).
            clean_base = None if is_new_file else self._clean_baselines.get(norm)
            if clean_base is not None:
                cur_lbytes = self._lineage_bytes.get(lineage_id, 0) + max(clean_base.size, 1)
                cur_lfiles = self._lineage_files.get(lineage_id, 0) + 1
                self._lineage_bytes[lineage_id] = cur_lbytes
                self._lineage_files[lineage_id] = cur_lfiles
                if (
                    cur_lbytes >= int(self.max_lineage_bytes * 0.80)
                    or cur_lfiles >= int(self.max_lineage_files * 0.80)
                ):
                    pressure = True
                entry = _ShadowEntry(
                    entry_id=entry_id,
                    target_path=norm,
                    lineage_id=lineage_id,
                    pid=int(pid),
                    shadow_path=clean_base.shadow_path,
                    sha256=clean_base.sha256,
                    size=clean_base.size,
                    mode=clean_base.mode,
                    existed_before=True,
                    is_protected_origin=True,
                    created_at=time.time(),
                    backend_used=clean_base.backend_used,
                    capture_failed=False,
                )
                self._entries[entry_id] = entry
                self._path_lineage_entry[(norm, lineage_id)] = entry_id
                hist = self._histories.get(norm)
                if hist is None:
                    hist = _FileHistory(target_path=norm)
                    self._histories[norm] = hist
                else:
                    self._histories.move_to_end(norm)
                hist.writes.append((lineage_id, entry.created_at, entry_id))
                self._prune_metadata_bounds()
                return True, pressure

            # Inspect target via libhi_core.so (rejects symlinks!)
            if not is_new_file:
                try:
                    fid = self._core.stat_nosymlink(tpath)
                    if stat.S_ISREG(fid.mode):
                        existed = True
                        file_size = int(fid.size)
                        file_mode = stat.S_IMODE(fid.mode)
                    else:
                        return False, False
                except HIError:
                    existed = False

            # Determine tier: pre-existing established files go to Protected Tier!
            created_bucket = self._lineage_created_paths.get(lineage_id)
            created_by_same = created_bucket is not None and norm in created_bucket
            is_protected = (
                existed
                and not is_new_file
                and not created_by_same
                and (norm in self._protected_origin_paths or not self._protected_origin_paths)
            )
            if not existed:
                if created_bucket is None:
                    created_bucket = OrderedDict()
                    self._lineage_created_paths[lineage_id] = created_bucket
                if norm not in created_bucket:
                    created_bucket[norm] = None
                    self._lineage_created_total += 1
                else:
                    created_bucket.move_to_end(norm)

            # Update per-lineage counters BEFORE quota checks so flooding triggers pressure
            cur_lbytes = self._lineage_bytes.get(lineage_id, 0) + max(file_size, 1)
            cur_lfiles = self._lineage_files.get(lineage_id, 0) + 1
            self._lineage_bytes[lineage_id] = cur_lbytes
            self._lineage_files[lineage_id] = cur_lfiles

            if (
                cur_lbytes >= int(self.max_lineage_bytes * 0.80)
                or cur_lfiles >= int(self.max_lineage_files * 0.80)
            ):
                pressure = True

            if existed:
                # Enforce dual-tier quotas
                if is_protected:
                    has_room = self._make_room_protected(file_size)
                    if not has_room:
                        pressure = True
                else:
                    # Ephemeral tier: never exceed ephemeral cap, never evict protected!
                    if cur_lbytes > self.max_lineage_bytes or cur_lfiles > self.max_lineage_files:
                        has_room = False
                        pressure = True
                    else:
                        has_room = self._evict_ephemeral_to_fit(file_size)
                        if not has_room:
                            pressure = True

                if has_room:
                    do_copy = True
                    reserved_bytes = file_size
                    if is_protected:
                        self._protected_bytes += reserved_bytes
                    else:
                        self._ephemeral_bytes += reserved_bytes
                    self._inflight.add((norm, lineage_id))
                    dst_path = self.shadow_dir / f"{entry_id}.shadow"
                    # Durability fsync on protected tier; avoid blocking ephemeral bursts
                    copy_flags = HI_COPY_FSYNC if is_protected else 0
                    if self.backend == ShadowBackend.COW_REFLINK:
                        copy_flags |= HI_COPY_PREFER_FICLONE

        # Phase 2 (unlocked): perform disk/reflink copy I/O without holding self._lock
        shadow_file: str | None = None
        sha_hex: str | None = None
        actual_size = 0
        backend_used = 0
        captured = False

        if do_copy and dst_path is not None:
            try:
                cres = self._core.copy_file_safe(
                    tpath,
                    dst_path,
                    dst_mode=0o400,
                    max_bytes=min(self.max_total_bytes, HI_MAX_FILE_BYTES),
                    flags=copy_flags,
                )
                shadow_file = str(dst_path)
                sha_hex = cres.sha256_hex.decode("ascii")
                actual_size = int(cres.bytes_copied)
                backend_used = int(cres.backend_used)
                captured = True
            except HIError:
                captured = False
        elif not existed:
            # Newly created file: metadata-only entry (0 bytes shadow cost)
            captured = True

        # Phase 3 (under lock): reconcile reservation and commit entry/history
        with self._lock:
            if do_copy:
                self._inflight.discard((norm, lineage_id))
                if captured and shadow_file is not None:
                    delta = actual_size - reserved_bytes
                    if is_protected:
                        self._protected_bytes = max(0, self._protected_bytes + delta)
                        self._protected_tier[entry_id] = actual_size
                    else:
                        self._ephemeral_bytes = max(0, self._ephemeral_bytes + delta)
                        self._ephemeral_tier[entry_id] = actual_size
                else:
                    if is_protected:
                        self._protected_bytes = max(0, self._protected_bytes - reserved_bytes)
                    else:
                        self._ephemeral_bytes = max(0, self._ephemeral_bytes - reserved_bytes)

            # ALWAYS record writes to existing files even if capture failed,
            # so rollback_lineage() fails closed instead of silently reporting clean!
            if captured or existed:
                entry = _ShadowEntry(
                    entry_id=entry_id,
                    target_path=norm,
                    lineage_id=lineage_id,
                    pid=int(pid),
                    shadow_path=shadow_file,
                    sha256=sha_hex,
                    size=actual_size if shadow_file else 0,
                    mode=file_mode,
                    existed_before=existed,
                    is_protected_origin=is_protected,
                    created_at=time.time(),
                    backend_used=backend_used,
                    capture_failed=(existed and not captured),
                )
                self._entries[entry_id] = entry
                self._path_lineage_entry[(norm, lineage_id)] = entry_id
                hist = self._histories.get(norm)
                if hist is None:
                    hist = _FileHistory(target_path=norm)
                    self._histories[norm] = hist
                else:
                    self._histories.move_to_end(norm)
                hist.writes.append((lineage_id, entry.created_at, entry_id))
                if not is_protected:
                    self._metadata_lru[entry_id] = None

            self._prune_metadata_bounds()
            return captured, pressure

    def record_artifact_handoff(self, source_lineage: str, artifact_path: Path) -> None:
        """Tracks cross-lineage artifact creation (W2-2 defense)."""
        norm = self._canonical_path(Path(artifact_path))
        with self._lock:
            prods = self._artifact_producers.get(norm)
            if prods is None:
                prods = set()
                self._artifact_producers[norm] = prods
            else:
                self._artifact_producers.move_to_end(norm)
            prods.add(source_lineage)
            self._prune_metadata_bounds()

    def resolve_tainted_lineages(
        self,
        root_lineages: Iterable[str],
        writer_reads: dict[str, set[Path]] | None = None,
    ) -> set[str]:
        """Computes transitive taint closure across dropped/shared artifacts."""
        tainted: set[str] = {str(l) for l in root_lineages if l}
        if not writer_reads:
            return tainted

        with self._lock:
            # Normalize reader paths once
            norm_reads: dict[str, set[str]] = {
                str(lin): {self._canonical_path(Path(p)) for p in paths}
                for lin, paths in writer_reads.items()
            }
            changed = True
            while changed:
                changed = False
                for reader_lineage, read_paths in norm_reads.items():
                    if reader_lineage in tainted:
                        continue
                    for rp in read_paths:
                        producers = self._artifact_producers.get(rp, set())
                        if producers & tainted:
                            tainted.add(reader_lineage)
                            changed = True
                            break
        return tainted

    def _write_proof(
        self,
        proof: RestoreProof,
        ledger: AuditLedgerProtocol | None,
    ) -> None:
        proof_path = self.proofs_dir / f"{proof.proof_id}.json"
        payload = canonical_json(proof_to_dict(proof)).encode("ascii")
        self._core.atomic_replace_file(
            proof_path,
            payload,
            mode=0o600,
            flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        )
        if ledger is not None:
            ledger.record_proof(proof, actor="immune")

    def rollback_lineage(
        self,
        incident_id: str,
        tainted_lineages: set[str],
        ledger: AuditLedgerProtocol | None = None,
    ) -> RollbackReport:
        t0 = time.perf_counter()
        restored: list[str] = []
        skipped_untainted: list[str] = []
        conflicts: list[str] = []
        failed: dict[str, str] = {}
        proofs: list[RestoreProof] = []

        with self._lock:
            histories_copy = list(self._histories.items())

        for norm_path, hist in histories_copy:
            target = Path(norm_path)
            # Find the earliest tainted write in chronological order
            first_taint_idx: int | None = None
            for idx, (lin, _ts, _eid) in enumerate(hist.writes):
                if lin in tainted_lineages:
                    first_taint_idx = idx
                    break

            if first_taint_idx is None:
                skipped_untainted.append(norm_path)
                continue

            # Detect post-taint benign writes (conflict preservation)
            has_post_taint_benign = any(
                lin not in tainted_lineages for lin, _ts, _eid in hist.writes[first_taint_idx + 1 :]
            )

            _, _, first_eid = hist.writes[first_taint_idx]
            with self._lock:
                entry = self._entries.get(first_eid)

            if entry is None:
                failed[norm_path] = "shadow_entry_evicted"
                continue

            # Pre-flight: check target via libhi_core.so (rejects symlinks!)
            pre_heal_sha: str | None = None
            target_exists = False
            try:
                tfid = self._core.stat_nosymlink(target)
                if not stat.S_ISREG(tfid.mode):
                    failed[norm_path] = "HI_ERR_CORRUPT: target not regular file"
                    continue
                if tfid.nlink > 1:
                    failed[norm_path] = "HI_ERR_TOCTOU: hardlinked target rejected"
                    continue
                target_exists = True
            except HIError as exc:
                if exc.code.name == "NOENT":
                    target_exists = False
                else:
                    failed[norm_path] = str(exc)
                    continue

            proof_id = secrets.token_hex(16)
            undo_vault_path: str | None = None

            # Copy post-attack state into 0700 undo vault (0400) BEFORE any mutation
            if target_exists:
                undo_dst = self.undo_dir / f"{proof_id}.undo"
                try:
                    ures = self._core.copy_file_safe(
                        target,
                        undo_dst,
                        dst_mode=0o400,
                        flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
                    )
                    pre_heal_sha = ures.sha256_hex.decode("ascii")
                    undo_vault_path = str(undo_dst)
                except HIError as exc:
                    failed[norm_path] = f"undo_copy_failed: {exc}"
                    continue

                if has_post_taint_benign:
                    conflict_dst = self.conflicts_dir / f"{proof_id}_{target.name}"
                    try:
                        self._core.copy_file_safe(
                            target, conflict_dst, dst_mode=0o400, flags=HI_COPY_FSYNC
                        )
                    except HIError:
                        pass
                    conflicts.append(norm_path)

            if not entry.existed_before:
                # Attacker created a brand-new file -> safely unlink with RestoreProof
                proof = RestoreProof(
                    proof_id=proof_id,
                    incident_id=incident_id,
                    created_at=int(time.time()),
                    operation="shadow_rollback",
                    target_path=norm_path,
                    pre_heal_sha256=pre_heal_sha,
                    restored_sha256=None,
                    undo_vault_path=undo_vault_path,
                    mode=entry.mode,
                    binding_sha256=compute_proof_binding(
                        proof_id=proof_id,
                        incident_id=incident_id,
                        created_at=int(time.time()),
                        operation="shadow_rollback",
                        target_path=norm_path,
                        pre_heal_sha256=pre_heal_sha,
                        restored_sha256=None,
                        undo_vault_path=undo_vault_path,
                        mode=entry.mode,
                    ),
                )
                # Ensure exact timestamp consistency in binding
                ts_now = proof.created_at
                proof = RestoreProof(
                    proof_id=proof_id,
                    incident_id=incident_id,
                    created_at=ts_now,
                    operation="shadow_rollback",
                    target_path=norm_path,
                    pre_heal_sha256=pre_heal_sha,
                    restored_sha256=None,
                    undo_vault_path=undo_vault_path,
                    mode=entry.mode,
                    binding_sha256=compute_proof_binding(
                        proof_id=proof_id,
                        incident_id=incident_id,
                        created_at=ts_now,
                        operation="shadow_rollback",
                        target_path=norm_path,
                        pre_heal_sha256=pre_heal_sha,
                        restored_sha256=None,
                        undo_vault_path=undo_vault_path,
                        mode=entry.mode,
                    ),
                )
                try:
                    self._write_proof(proof, ledger)
                    if target_exists:
                        self._core.unlink_nosymlink(target, allow_symlink=False)
                    proofs.append(proof)
                    restored.append(norm_path)
                except HIError as exc:
                    failed[norm_path] = f"unlink_failed: {exc}"
                continue

            # Verify shadow integrity BEFORE restoring (W2-3(b) vault sabotage defense!)
            if entry.capture_failed or not entry.shadow_path or not entry.sha256:
                failed[norm_path] = "shadow_capture_quota_or_io_failed"
                continue
            try:
                sfd = self._core.open_nosymlink(entry.shadow_path, os.O_RDONLY | os.O_NONBLOCK)
                sf = None
                try:
                    sf = os.fdopen(sfd, "rb")
                    clean_bytes = sf.read(HI_MAX_FILE_BYTES + 1)
                finally:
                    if sf is not None:
                        sf.close()
                    else:
                        try:
                            os.close(sfd)
                        except OSError:
                            pass
            except (HIError, OSError) as exc:
                failed[norm_path] = f"shadow_unreadable: {exc}"
                continue

            actual_sha = hashlib.sha256(clean_bytes).hexdigest()
            if actual_sha != entry.sha256:
                failed[norm_path] = "shadow_vault_tampered_sha256_mismatch"
                continue

            ts_now = int(time.time())
            proof = RestoreProof(
                proof_id=proof_id,
                incident_id=incident_id,
                created_at=ts_now,
                operation="shadow_rollback",
                target_path=norm_path,
                pre_heal_sha256=pre_heal_sha,
                restored_sha256=actual_sha,
                undo_vault_path=undo_vault_path,
                mode=entry.mode,
                binding_sha256=compute_proof_binding(
                    proof_id=proof_id,
                    incident_id=incident_id,
                    created_at=ts_now,
                    operation="shadow_rollback",
                    target_path=norm_path,
                    pre_heal_sha256=pre_heal_sha,
                    restored_sha256=actual_sha,
                    undo_vault_path=undo_vault_path,
                    mode=entry.mode,
                ),
            )

            try:
                # Commit proof BEFORE mutating target (Invariant I4)
                self._write_proof(proof, ledger)
                written_sha = self._core.atomic_replace_file(
                    target,
                    clean_bytes,
                    mode=entry.mode,
                    flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
                )
                if written_sha != entry.sha256:
                    failed[norm_path] = "post_restore_hash_mismatch"
                    continue
                proofs.append(proof)
                restored.append(norm_path)
            except HIError as exc:
                failed[norm_path] = str(exc)

        return RollbackReport(
            incident_id=incident_id,
            backend=self.backend,
            restored_files=tuple(restored),
            skipped_untainted_files=tuple(skipped_untainted),
            conflict_files=tuple(conflicts),
            failed_files=failed,
            proofs=tuple(proofs),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def undo_proof(
        self, proof: RestoreProof, ledger: AuditLedgerProtocol | None = None
    ) -> bool:
        """1-click Undo reverting a shadow rollback using its SHA-256 RestoreProof."""
        if not verify_proof_binding(proof):
            return False
        target = Path(proof.target_path)

        if proof.pre_heal_sha256 is None:
            # Target did not exist before heal -> unlink
            try:
                if target.exists() or target.is_symlink():
                    self._core.unlink_nosymlink(target, allow_symlink=False)
                if ledger is not None:
                    ledger.add(
                        "immune_undone",
                        "user",
                        incident_id=proof.incident_id,
                        proof_id=proof.proof_id,
                        target_path=proof.target_path,
                    )
                return True
            except HIError:
                return False

        if not proof.undo_vault_path:
            return False

        try:
            ufd = self._core.open_nosymlink(proof.undo_vault_path, os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(ufd, "rb") as uf:
                prev_bytes = uf.read(HI_MAX_FILE_BYTES + 1)
        except (HIError, OSError):
            return False

        if hashlib.sha256(prev_bytes).hexdigest() != proof.pre_heal_sha256:
            return False

        try:
            written_sha = self._core.atomic_replace_file(
                target,
                prev_bytes,
                mode=proof.mode,
                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )
            if written_sha != proof.pre_heal_sha256:
                return False
            if ledger is not None:
                ledger.add(
                    "immune_undone",
                    "user",
                    incident_id=proof.incident_id,
                    proof_id=proof.proof_id,
                    target_path=proof.target_path,
                    verified_sha256=written_sha,
                )
            return True
        except HIError:
            return False

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": self.backend.value,
                "max_total_bytes": self.max_total_bytes,
                "protected_cap_bytes": self.protected_cap_bytes,
                "ephemeral_cap_bytes": self.ephemeral_cap_bytes,
                "protected_bytes": self._protected_bytes,
                "ephemeral_bytes": self._ephemeral_bytes,
                "protected_entries": len(self._protected_tier),
                "clean_baseline_entries": len(self._clean_baselines),
                "ephemeral_entries": len(self._ephemeral_tier),
                "total_entries": len(self._entries),
                "evicted_ephemeral_count": self._evicted_ephemeral_count,
                "evicted_protected_count": self._evicted_protected_count,
                "tracked_lineages": len(self._lineage_files),
            }
