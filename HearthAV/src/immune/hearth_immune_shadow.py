"""HearthImmune Dual-Backend CoW / Ext4 Pre-Write Shadow Micro-Journal."""
from __future__ import annotations

import fcntl
import hashlib
import os
import secrets
import stat
import threading
import time
import weakref
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

try:
    from . import hearth_immune_restore as restore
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
    )
except ImportError:
    import hearth_immune_restore as restore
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
    )


_LIVE_FILE_LIMIT = 4 * 1024 * 1024
_LIVE_EVIDENCE_LIMIT = 32 * 1024 * 1024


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
    bound_at_incident: bool = False
    incident_version: os.stat_result | None = None
    incident_sha256: str | None = None


@dataclass
class _FileHistory:
    target_path: str
    # One row per capture, ordered by the first observation of each writer.
    # Repeated saves advance the last position without allocating more copies.
    writes: dict[str, tuple[str, int, int]] = field(default_factory=dict)
    sequence: int = 0
    discarded_through: int = 0

    def observe(self, entry_id: str, lineage_id: str) -> None:
        self.sequence += 1
        prior = self.writes.get(entry_id)
        first = prior[1] if prior else self.sequence
        self.writes[entry_id] = (lineage_id, first, self.sequence)

    def discard(self, entry_id: str) -> None:
        # An older retained shadow must not replace a later save just because
        # pressure removed the row identifying its writer.
        row = self.writes.pop(entry_id, None)
        if row:
            self.discarded_through = max(self.discarded_through, row[2])

    def first_tainted(self, tainted: set[str]) -> str | None:
        return next((eid for eid, (writer, _, _) in self.writes.items() if writer in tainted), None)

    def later_writer(self, entry_id: str, tainted: set[str]) -> bool:
        first = self.writes[entry_id][1]
        return self.discarded_through > first or any(
            last > first and writer not in tainted for writer, _, last in self.writes.values()
        )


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
    ctime_ns: int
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
        manage_storage: bool = True,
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

        self.requested_backend = backend
        # Status, setup and recovery clients use only existing proofs. They
        # must never enumerate, purge or probe a running monitor's shadows.
        self._release_storage = self._claim_storage() if manage_storage else None
        self.backend = self._detect_backend(backend) if manage_storage else backend

        self._lock = threading.RLock()
        self._protected_origin_paths: set[str] = set()
        self._clean_baselines: OrderedDict[str, _CleanBaselineEntry] = OrderedDict()
        self._clean_inflight: set[str] = set()
        self._sweep_offsets: OrderedDict[tuple[int, int], int] = OrderedDict()
        self._entries: dict[str, _ShadowEntry] = {}
        self._protected_tier: OrderedDict[str, int] = OrderedDict()
        self._retired_baselines: dict[str, str] = {}
        self._ephemeral_tier: OrderedDict[str, int] = OrderedDict()
        self._metadata_lru: OrderedDict[str, None] = OrderedDict()
        self._protected_bytes = 0
        self._staging_bytes = 0
        self._ephemeral_bytes = 0
        self._inflight: set[tuple[str, str]] = set()

        # Track per-lineage usage and per-path write history (bounded via LRU)
        self._lineage_bytes: dict[str, int] = {}
        self._lineage_files: dict[str, int] = {}
        self._lineage_created_paths: dict[str, OrderedDict[str, None]] = {}
        self._lineage_created_total = 0
        self._histories: OrderedDict[str, _FileHistory] = OrderedDict()
        self._path_lineage_entry: dict[tuple[str, str], str] = {}
        self._baseline_bindings: dict[str, list[str]] = {}

        # Cross-lineage artifact handoff graph (W2-2), bounded via LRU
        self._artifact_producers: OrderedDict[str, set[str]] = OrderedDict()
        self._evicted_ephemeral_count = 0
        self._evicted_protected_count = 0

    def _claim_storage(self):
        """Require exclusive startup cleanup and hold a shared lease while live."""
        fd = self._core.open_nosymlink(self.shadow_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                self._purge_orphaned_shadows(fd)
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return weakref.finalize(self, os.close, fd)
        except BaseException:
            os.close(fd)
            raise

    @contextmanager
    def exclusive_refresh(self) -> Iterator[None]:
        """Keep a refresh from invalidating a live monitor's pinned baseline."""
        # Use an independent open description so a refresh cannot upgrade a
        # monitor's shared lease. This client never owns startup cleanup.
        fd = self._core.open_nosymlink(self.shadow_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def close(self) -> None:
        """Release the directory lease after the journal stops making captures."""
        if self._release_storage is not None:
            self._release_storage()

    def _purge_orphaned_shadows(self, directory_fd: int) -> int:
        """Remove stale copies only during a bounded, exclusive directory pass."""
        purged = 0
        try:
            with os.scandir(directory_fd) as entries:
                for index, ent in enumerate(entries):
                    if index >= 2 * self.max_metadata_entries + 4096:
                        break
                    if ent.name.endswith(".shadow"):
                        try:
                            self._core.unlink_nosymlink(ent.name, root_fd=directory_fd, allow_symlink=True)
                            purged += 1
                        except OSError:
                            continue
        except OSError:
            pass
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

    def _baseline_candidates(self, root: Path, suffixes: frozenset[str] | set[str] | None):
        """Limit names, depth and open descriptors in the synchronous startup walk."""
        budget = self.max_metadata_entries
        pending = [(root, 0)]
        while pending and budget > 0:
            directory, depth = pending.pop()
            try:
                fd = self._core.open_nosymlink(directory, os.O_RDONLY | os.O_DIRECTORY)
            except OSError:
                continue
            try:
                with os.scandir(fd) as entries:
                    for ent in entries:
                        if budget <= 0:
                            return
                        budget -= 1
                        try:
                            if depth < 16 and ent.is_dir(follow_symlinks=False):
                                pending.append((directory / ent.name, depth + 1))
                                continue
                            if suffixes is not None and Path(ent.name).suffix.lower() not in suffixes:
                                continue
                            st = ent.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            yield directory / ent.name, st
            except OSError:
                continue
            finally:
                os.close(fd)

    def snapshot_existing_baseline(
        self,
        root: Path,
        *,
        capture_files: bool = False,
        max_files: int = 256,
        max_file_bytes: int = 4 * 1024 * 1024,
        allowed_suffixes: frozenset[str] | set[str] | None = None,
    ) -> int:
        """Marks existing regular files under root as protected-origin before monitoring.

        When `capture_files=True`, also proactively preserves bounded clean pre-write
        shadow copies into the protected tier so rollback succeeds even against rapid
        `O_TRUNC` / unlink ransomware attacks.
        """
        root_p = Path(root).absolute()
        count = 0
        to_capture: list[Path] = []
        if (self._release_storage is None or not self._release_storage.alive
                or not self._is_under_protected_root(str(root_p)) or ".." in root_p.parts):
            return 0
        for full, st in self._baseline_candidates(root_p, allowed_suffixes):
            with self._lock:
                if len(self._protected_origin_paths) < self.max_metadata_entries:
                    self._protected_origin_paths.add(str(full))
            count += 1
            if (capture_files and len(to_capture) < max_files
                    and 0 < st.st_size <= max_file_bytes and st.st_nlink == 1):
                to_capture.append(full)
        for fp in to_capture:
            self.preserve_clean_file(fp, max_file_bytes=max_file_bytes)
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
                return
            retired = self._retired_baselines.pop(shadow_path, None)
            if retired is not None:
                self._protected_bytes -= self._protected_tier.pop(retired)

    def _delete_shadow_file(self, entry: _ShadowEntry) -> None:
        self._unlink_if_unreferenced(entry.shadow_path)

    @staticmethod
    def _matches_baseline(clean: _CleanBaselineEntry, st: os.stat_result) -> bool:
        return (
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and (clean.dev, clean.ino, clean.size, clean.mtime_ns, clean.ctime_ns)
            == (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            and clean.mode == stat.S_IMODE(st.st_mode)
        )

    def baseline_matches_path(self, path: Path) -> bool:
        """Check at handle sampling time that an earlier save hasn't superseded our copy."""
        with self._lock:
            clean = self._clean_baselines.get(str(path))
            if clean is None:
                return False
            try:
                return self._matches_baseline(clean, os.lstat(path))
            except OSError:
                return False

    def baseline_measure(self, path: Path, measure: Callable[[bytes], float]) -> float | None:
        """Measure a single authenticated prior sample without exporting document bytes."""
        with self._lock:
            clean = self._clean_baselines.get(str(path))
            if clean is None or not 64 <= clean.size <= _LIVE_FILE_LIMIT:
                return None
            try:
                data = self._read_shadow(clean)
            except OSError:
                return None
            if len(data) != clean.size or hashlib.sha256(data).hexdigest() != clean.sha256:
                return None
            return measure(data[:4096])

    def preserve_clean_file(
        self,
        target_path: Path,
        *,
        max_file_bytes: int = 4 * 1024 * 1024,
    ) -> bool:
        """Proactively capture a clean pre-write shadow copy into the Protected Tier."""
        if self._release_storage is None or not self._release_storage.alive:
            return False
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
                fid = self._core.stat_nosymlink(tpath)
                if not stat.S_ISREG(fid.mode) or fid.nlink != 1:
                    return False
                if os.geteuid() != 0 and fid.uid != os.getuid():
                    return False
            except (HIError, OSError):
                return False
            file_size = int(fid.size)
            file_mode = stat.S_IMODE(fid.mode)
            if file_size <= 0 or file_size > size_cap:
                return False
            if len(self._protected_origin_paths) < self.max_metadata_entries:
                self._protected_origin_paths.add(norm)
            prev = self._clean_baselines.get(norm)
            if prev and prev.ino == fid.ino and prev.dev == fid.dev and prev.size == fid.size and prev.mtime_ns == (fid.mtime_sec * 1_000_000_000 + fid.mtime_nsec) and prev.ctime_ns == (fid.ctime_sec * 1_000_000_000 + fid.ctime_nsec) and Path(prev.shadow_path).is_file():
                self._clean_baselines.move_to_end(norm)
                return True
            # An unreferenced copy is reusable protected capacity, but
            # both copies occupy disk until publication. Recheck for aliases
            # acquired while the new copy was being made.
            reusable = prev.size if prev and not self._has_alias(prev) else 0
            if not reusable and len(self._protected_tier) + len(self._clean_inflight) >= self.max_metadata_entries:
                return False
            reserved = max(0, file_size - reusable)
            if not self._make_room_protected(reserved) or (
                self._protected_bytes + self._staging_bytes + self._ephemeral_bytes + file_size > self.max_total_bytes
            ):
                return False
            staging = file_size - reserved
            self._staging_bytes += staging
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
                max_bytes=file_size,
                flags=copy_flags,
            )
            shadow_file = str(dst_path)
            sha_hex = cres.sha256_hex.decode("ascii")
            actual_size = int(cres.bytes_copied)
            backend_used = int(cres.backend_used)
            src_id = cres.src_id
            src_mtime_ns = src_id.mtime_sec * 1_000_000_000 + src_id.mtime_nsec
            src_ctime_ns = src_id.ctime_sec * 1_000_000_000 + src_id.ctime_nsec
            after_fid = self._core.stat_nosymlink(tpath)
            captured = (
                actual_size == file_size
                and src_id.dev == fid.dev
                and src_id.ino == fid.ino
                and src_id.size == fid.size
                and after_fid.dev == src_id.dev
                and after_fid.ino == src_id.ino
                and after_fid.ctime_sec == src_id.ctime_sec
                and after_fid.ctime_nsec == src_id.ctime_nsec
            )
        except OSError:
            captured = False

        with self._lock:
            self._clean_inflight.discard(norm)
            self._staging_bytes -= staging
            if captured and staging and self._has_alias(prev):
                captured = self._make_room_protected(staging) and len(self._protected_tier) < self.max_metadata_entries
            if not captured or shadow_file is None or sha_hex is None:
                self._protected_bytes = max(0, self._protected_bytes - reserved)
                self._unlink_if_unreferenced(str(dst_path))
                return False
            old = self._clean_baselines.get(norm)
            self._protected_bytes += actual_size - reserved
            self._protected_tier[entry_id] = actual_size
            self._clean_baselines[norm] = _CleanBaselineEntry(
                entry_id=entry_id,
                target_path=norm,
                shadow_path=shadow_file,
                sha256=sha_hex,
                size=actual_size,
                mode=file_mode,
                dev=int(src_id.dev),
                ino=int(src_id.ino),
                mtime_ns=int(src_mtime_ns),
                ctime_ns=int(src_ctime_ns),
                backend_used=backend_used,
                captured_at=time.time(),
            )
            self._clean_baselines.move_to_end(norm)
            if old is not None:
                self._retired_baselines[old.shadow_path] = old.entry_id
                self._unlink_if_unreferenced(old.shadow_path)
            return True

    def _has_alias(self, baseline: _CleanBaselineEntry) -> bool:
        return any(entry.shadow_path == baseline.shadow_path for entry in self._entries.values())

    def _observe_write(self, norm: str, lineage_id: str, entry_id: str) -> None:
        """Order observations while holding the journal lock, before any unlocked copy."""
        self._path_lineage_entry[(norm, lineage_id)] = entry_id
        hist = self._histories.get(norm)
        if hist is None:
            hist = self._histories[norm] = _FileHistory(target_path=norm)
        else:
            self._histories.move_to_end(norm)
        hist.observe(entry_id, lineage_id)

    def _link_clean_baseline(self, norm, clean_base, entry_id, lineage_id, pid):
        """Attach an existing shadow without reopening the document. Caller holds the lock."""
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
        self._observe_write(norm, lineage_id, entry_id)

    @staticmethod
    def _same_observation(observed: os.stat_result | None, current: os.stat_result | None) -> bool:
        """Include subsecond timestamps and ownership, ignoring unrelated access-time changes."""
        if observed is None or current is None:
            return observed is current
        if not isinstance(observed, os.stat_result):
            return False
        return (
            os.path.samestat(observed, current)
            and observed.st_size == current.st_size and observed.st_mode == current.st_mode
            and observed.st_nlink == current.st_nlink
            and observed.st_uid == current.st_uid and observed.st_gid == current.st_gid
            and observed.st_ctime_ns == current.st_ctime_ns and observed.st_mtime_ns == current.st_mtime_ns
        )

    def _confirmed_change(
        self, clean: _CleanBaselineEntry, target: Path, current: os.stat_result | None,
    ) -> str | None:
        """A writable close or a metadata change alone cannot corroborate a loss."""
        if clean.size > _LIVE_FILE_LIMIT or (current and current.st_size > _LIVE_FILE_LIMIT):
            raise OSError("incident sample exceeds limit")
        if hashlib.sha256(self._read_shadow(clean)).hexdigest() != clean.sha256:
            raise OSError("unverified earlier copy")
        if current is None:
            restore.checked_target(self._core, target, None)
            return None
        digest, sampled = self._core.sha256_path(target, max_bytes=max(1, current.st_size))
        if (digest == clean.sha256 or not restore.matches_version(sampled, current)
                or not self._same_observation(current, os.lstat(target))):
            raise OSError("no stable document change")
        return digest

    def bind_baseline_for_lineage(self, target_path: Path, lineage_id: str, pid: int, *, observed=...) -> bool:
        """Bind only a pre-existing baseline to this incident, never sample after a change."""
        norm = self._canonical_path(target_path)
        if str(target_path) != norm or not self._is_under_protected_root(norm):
            return False
        with self._lock:
            clean = self._clean_baselines.get(norm)
            key = (norm, lineage_id)
            if clean is None or key in self._path_lineage_entry or key in self._inflight:
                return False
            try:
                current = os.lstat(norm)
            except FileNotFoundError:
                current = None
            except OSError:
                return False
            if observed is not ... and not self._same_observation(observed, current):
                return False
            # A pathname may now refer to a different editor's atomic
            # save. Only a missing name or the sampled inode is eligible.
            if current and (
                (current.st_dev, current.st_ino) != (clean.dev, clean.ino)
                or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                or stat.S_IMODE(current.st_mode) != clean.mode
            ):
                return False
            try:
                digest = self._confirmed_change(clean, target_path, current) if observed is not ... else None
            except OSError:
                return False
            if len(self._baseline_bindings) >= self.max_metadata_entries and lineage_id not in self._baseline_bindings:
                return False
            entries = self._baseline_bindings.setdefault(lineage_id, [])
            if len(entries) >= min(64, self.max_lineage_files):
                return False
            entry_id = secrets.token_hex(16)
            self._link_clean_baseline(norm, clean, entry_id, lineage_id, pid)
            self._entries[entry_id].bound_at_incident = True
            self._entries[entry_id].incident_version = current
            self._entries[entry_id].incident_sha256 = digest
            entries.append(entry_id)
            return True

    def release_baseline_bindings(self, lineage_id: str) -> None:
        """Drop temporary incident aliases. Durable restore proofs and undo data stay intact."""
        with self._lock:
            for entry_id in self._baseline_bindings.pop(lineage_id, ()):
                self._evict_entry_metadata(entry_id)

    def _version_still_current(self, target: Path, version: os.stat_result | None) -> bool:
        try:
            return self._same_observation(version, os.lstat(target))
        except FileNotFoundError:
            return version is None
        except OSError:
            return False

    def bind_baseline_paths(
        self, candidates: dict[Path, os.stat_result | None], lineage_id: str, pid: int
    ) -> tuple[Path, ...]:
        """Bind only paths still at their observed post-write version or observed absence."""
        if not isinstance(candidates, dict):
            return ()
        bound: list[Path] = []
        remaining = _LIVE_EVIDENCE_LIMIT
        for p, version in candidates.items():
            if not isinstance(p, Path) or (version is not None and not isinstance(version, os.stat_result)):
                continue
            with self._lock:
                clean = self._clean_baselines.get(str(p))
                if clean is None:
                    continue
                cost = clean.size + (version.st_size if version is not None else 0)
                if cost > remaining:
                    continue
                remaining -= cost
                if self.bind_baseline_for_lineage(p, lineage_id, pid, observed=version):
                    bound.append(p)
        # The first document can change while other copies are being read.
        if not all(self._version_still_current(p, candidates[p]) for p in bound):
            self.release_baseline_bindings(lineage_id)
            return ()
        return tuple(bound)

    def preserve_clean_directory(
        self,
        directory: Path,
        *,
        allowed_suffixes: frozenset[str] | set[str],
        max_files: int = 16,
        max_file_bytes: int = 4 * 1024 * 1024,
        skip_path: Callable[[Path], bool] | None = None,
    ) -> int:
        """Rotate the bounded maintenance allowance across a directory's observed entries.

        Resume by ordinal only within the metadata budget. Reordering can delay
        a visit. No offset can establish file identity or authorize a restore.
        """
        directory = Path(directory).absolute()
        if (max_files <= 0 or self._release_storage is None or not self._release_storage.alive
                or not self._is_under_protected_root(str(directory)) or ".." in directory.parts):
            return 0
        captured = attempts = 0
        try:
            fd = self._core.open_nosymlink(directory, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            return 0
        try:
            st = os.fstat(fd)
            key = (st.st_dev, st.st_ino)
            with self._lock:
                start = self._sweep_offsets.pop(key, 0)
            with os.scandir(fd) as it:
                for index, entry in enumerate(it):
                    if index >= self.max_metadata_entries:
                        break
                    if index < start:
                        continue
                    if attempts >= max_files:
                        with self._lock:
                            self._sweep_offsets[key] = index
                            if len(self._sweep_offsets) > self.max_metadata_entries:
                                self._sweep_offsets.popitem(last=False)
                        break
                    child = directory / entry.name
                    if child.suffix.lower() not in allowed_suffixes or (skip_path and skip_path(child)):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= max_file_bytes:
                            continue
                    except OSError:
                        continue
                    attempts += 1
                    if self.preserve_clean_file(child, max_file_bytes=max_file_bytes):
                        captured += 1
        except OSError:
            pass
        finally:
            os.close(fd)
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
                hist.discard(eid)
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

    def _drop_ephemeral_entry(self, eid: str, sz: int) -> None:
        self._ephemeral_bytes = max(0, self._ephemeral_bytes - sz)
        self._metadata_lru.pop(eid, None)
        ent = self._entries.pop(eid, None)
        if ent is not None:
            self._delete_shadow_file(ent)
            if self._path_lineage_entry.get((ent.target_path, ent.lineage_id)) == eid:
                self._path_lineage_entry.pop((ent.target_path, ent.lineage_id), None)
            hist = self._histories.get(ent.target_path)
            if hist is not None:
                hist.discard(eid)
                if not hist.writes:
                    self._histories.pop(ent.target_path, None)
        self._evicted_ephemeral_count += 1

    def _evict_ephemeral_to_fit(self, needed_bytes: int) -> bool:
        """Evict ONLY ephemeral entries FIFO. Never touches protected-tier entries."""
        while self._ephemeral_tier and (
            self._ephemeral_bytes + needed_bytes > self.ephemeral_cap_bytes
            or self._protected_bytes + self._staging_bytes + self._ephemeral_bytes + needed_bytes > self.max_total_bytes
        ):
            eid, sz = self._ephemeral_tier.popitem(last=False)
            self._drop_ephemeral_entry(eid, sz)

        return (
            self._ephemeral_bytes + needed_bytes <= self.ephemeral_cap_bytes
            and self._protected_bytes + self._staging_bytes + self._ephemeral_bytes + needed_bytes <= self.max_total_bytes
        )

    def _make_room_protected(self, needed_bytes: int) -> bool:
        """Make room for a protected-origin file by evicting ephemeral first."""
        while self._ephemeral_tier and (
            self._protected_bytes + self._staging_bytes + self._ephemeral_bytes + needed_bytes > self.max_total_bytes
        ):
            eid, sz = self._ephemeral_tier.popitem(last=False)
            self._drop_ephemeral_entry(eid, sz)

        return (
            self._protected_bytes + needed_bytes <= self.protected_cap_bytes
            and self._protected_bytes + self._staging_bytes + self._ephemeral_bytes + needed_bytes <= self.max_total_bytes
        )

    def _note_producer(self, norm: str, lineage_id: str) -> None:
        self._artifact_producers.setdefault(norm, set()).add(lineage_id)
        self._artifact_producers.move_to_end(norm)

    def _near_limit(self, lineage: str) -> bool:
        return (
            self._lineage_bytes.get(lineage, 0) >= int(self.max_lineage_bytes * 0.80)
            or self._lineage_files.get(lineage, 0) >= int(self.max_lineage_files * 0.80)
        )

    def _account_write(self, lineage: str, size: int) -> bool:
        """Account before checking limits, so rejected copies still count towards pressure."""
        self._lineage_bytes[lineage] = self._lineage_bytes.get(lineage, 0) + max(size, 1)
        self._lineage_files[lineage] = self._lineage_files.get(lineage, 0) + 1
        return self._near_limit(lineage)

    def _capture_tier(self, norm: str, lineage: str, existed: bool) -> bool:
        """Keep prior documents in the protected tier and remember explicit creations."""
        created = self._lineage_created_paths.get(lineage)
        if existed:
            return (
                (not created or norm not in created)
                and (not self._protected_origin_paths or norm in self._protected_origin_paths)
            )
        if created is None:
            created = self._lineage_created_paths[lineage] = OrderedDict()
        if norm not in created:
            created[norm] = None
            self._lineage_created_total += 1
        else:
            created.move_to_end(norm)
        return False

    def _reserve_copy(self, lineage: str, size: int, protected: bool) -> bool:
        if protected:
            return (len(self._protected_tier) + len(self._inflight) < self.max_metadata_entries
                    and self._make_room_protected(size))
        if self._lineage_bytes[lineage] > self.max_lineage_bytes or self._lineage_files[lineage] > self.max_lineage_files:
            return False
        return self._evict_ephemeral_to_fit(size)

    def _settle_copy(
        self, entry_id: str, protected: bool, reserved: int, actual: int | None,
    ) -> None:
        """Release unused space and charge only published files. Caller holds the lock."""
        delta = (actual or 0) - reserved
        if protected:
            self._protected_bytes += delta
            tier = self._protected_tier
        else:
            self._ephemeral_bytes += delta
            tier = self._ephemeral_tier
        if actual is not None:
            tier[entry_id] = actual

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
        if self._release_storage is None or not self._release_storage.alive:
            return False, False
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
            self._note_producer(norm, lineage_id)

            # Keep the first shadow, even when this writer returns after
            # another writer or while its original copy is still in progress.
            existing_eid = self._path_lineage_entry.get((norm, lineage_id))
            if existing_eid is not None:
                self._observe_write(norm, lineage_id, existing_eid)
                return False, self._near_limit(lineage_id)

            # Link a clean capture without reopening a file that may already be changing.
            clean_base = None if is_new_file else self._clean_baselines.get(norm)
            if clean_base is not None:
                pressure = self._account_write(lineage_id, clean_base.size)
                self._link_clean_baseline(norm, clean_base, entry_id, lineage_id, pid)
                self._metadata_lru[entry_id] = None
                self._prune_metadata_bounds()
                return entry_id in self._entries, pressure

            # Inspect target via libhi_core.so (rejects symlinks!)
            if not is_new_file:
                try:
                    fid = self._core.stat_nosymlink(tpath)
                    if stat.S_ISREG(fid.mode) and fid.nlink == 1 and (os.geteuid() == 0 or fid.uid == os.getuid()):
                        existed = True
                        file_size = int(fid.size)
                        file_mode = stat.S_IMODE(fid.mode)
                    else:
                        return False, False
                except HIError:
                    # An unavailable file does not prove that this writer
                    # created it. Only an explicit creation allows unlink.
                    return False, False

            is_protected = self._capture_tier(norm, lineage_id, existed)
            pressure = self._account_write(lineage_id, file_size)
            if existed:
                has_room = self._reserve_copy(lineage_id, file_size, is_protected)
                pressure = pressure or not has_room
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
                    copy_flags = HI_COPY_REJECT_HARDLINK | (HI_COPY_FSYNC if is_protected else 0)
                    if self.backend == ShadowBackend.COW_REFLINK:
                        copy_flags |= HI_COPY_PREFER_FICLONE
            self._observe_write(norm, lineage_id, entry_id)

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
                    max_bytes=min(max(file_size, 1), HI_MAX_FILE_BYTES),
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
                self._settle_copy(entry_id, is_protected, reserved_bytes, actual_size if captured else None)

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
                if not is_protected or not captured:
                    self._metadata_lru[entry_id] = None

            self._prune_metadata_bounds()
            return captured, pressure

    def record_artifact_handoff(self, source_lineage: str, artifact_path: Path) -> None:
        """Tracks cross-lineage artifact creation (W2-2 defense)."""
        norm = self._canonical_path(Path(artifact_path))
        with self._lock:
            self._note_producer(norm, source_lineage)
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

    def _read_shadow(self, entry: _ShadowEntry | _CleanBaselineEntry) -> bytes:
        """Read only a bounded, private, regular shadow file."""
        fd = self._core.open_nosymlink(entry.shadow_path, os.O_RDONLY | os.O_NONBLOCK)
        source = None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > HI_MAX_FILE_BYTES
                    or st.st_size != entry.size
                    or st.st_uid != os.getuid() or st.st_mode & 0o077):
                raise OSError("unsafe recovery copy")
            source = os.fdopen(fd, "rb")
            return source.read(st.st_size + 1)
        finally:
            if source is None:
                os.close(fd)
            else:
                source.close()

    def _restore_shadow(
        self, target: Path, entry: _ShadowEntry, incident_id: str, proof_id: str,
        pre_heal_sha: str | None, undo_vault_path: str | None, original,
        ledger: AuditLedgerProtocol | None,
    ) -> RestoreProof:
        """Write a recovery proof, recheck the saved copy, then restore the document."""
        if entry.capture_failed or not entry.shadow_path or not entry.sha256:
            raise OSError("shadow_capture_quota_or_io_failed")
        clean_bytes = self._read_shadow(entry)
        if hashlib.sha256(clean_bytes).hexdigest() != entry.sha256:
            raise OSError("shadow_vault_tampered_sha256_mismatch")
        fields = dict(
            proof_id=proof_id, incident_id=incident_id, created_at=int(time.time()),
            operation="shadow_rollback", target_path=str(target),
            pre_heal_sha256=pre_heal_sha, restored_sha256=entry.sha256,
            undo_vault_path=undo_vault_path, mode=entry.mode,
        )
        proof = RestoreProof(binding_sha256=compute_proof_binding(**fields), **fields)
        self._write_proof(proof, ledger)
        version = restore.checked_target(self._core, target, pre_heal_sha, expected=original)
        written = restore.replace_version(self._core, target, clean_bytes, entry.mode, version)
        if written != entry.sha256:
            raise OSError("post_restore_hash_mismatch")
        if ledger is not None:
            ledger.mark_applied(proof)
        return proof

    def _capture_undo(self, target: Path, undo_dst: Path, expected: str | None) -> str | None:
        """Keep the undo copy only when it still corresponds to the incident."""
        result = self._core.copy_file_safe(
            target, undo_dst, dst_mode=0o400, flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
        )
        digest = result.sha256_hex.decode("ascii")
        if expected is None or digest == expected:
            return digest
        try:
            version = restore.checked_target(self._core, undo_dst, digest)
            self._core.unlink_nosymlink(undo_dst, expected_id=version)
        except OSError:
            pass
        return None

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
            histories = [(name, hist.first_tainted(tainted_lineages)) for name, hist in self._histories.items()]

        for norm_path, entry_id in histories:
            target = Path(norm_path)
            if entry_id is None:
                skipped_untainted.append(norm_path)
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
                if os.geteuid() != 0 and tfid.uid != os.getuid():
                    failed[norm_path] = "HI_ERR_PERM: target not owned by caller"
                    continue
                target_exists = True
            except HIError as exc:
                if exc.code.name == "NOENT":
                    target_exists = False
                else:
                    failed[norm_path] = str(exc)
                    continue
            # Other documents may have taken time to recover. Recheck the
            # writer order after sampling this path and before any mutation.
            with self._lock:
                entry = self._entries.get(entry_id)
                history = self._histories.get(norm_path)
                if entry is None or history is None or entry_id not in history.writes:
                    failed[norm_path] = "shadow_entry_evicted"
                    continue
                if history.later_writer(entry_id, tainted_lineages):
                    conflicts.append(norm_path)
                    failed[norm_path] = "later_writer_conflict"
                    continue
            if entry.bound_at_incident and (
                target_exists != (entry.incident_version is not None)
                or (target_exists and not restore.matches_version(tfid, entry.incident_version))
            ):
                conflicts.append(norm_path)
                failed[norm_path] = "changed_after_attribution"
                continue

            proof_id = secrets.token_hex(16)
            undo_vault_path: str | None = None

            # Copy post-attack state into 0700 undo vault (0400) BEFORE any mutation
            if target_exists:
                undo_dst = self.undo_dir / f"{proof_id}.undo"
                try:
                    pre_heal_sha = self._capture_undo(target, undo_dst, entry.incident_sha256)
                    if pre_heal_sha is None:
                        conflicts.append(norm_path)
                        failed[norm_path] = "changed_after_attribution"
                        continue
                    undo_vault_path = str(undo_dst)
                except HIError as exc:
                    failed[norm_path] = f"undo_copy_failed: {exc}"
                    continue

            if not entry.existed_before:
                if not target_exists:
                    continue
                fields = dict(
                    proof_id=proof_id, incident_id=incident_id, created_at=int(time.time()),
                    operation="shadow_rollback", target_path=norm_path,
                    pre_heal_sha256=pre_heal_sha, restored_sha256=None,
                    undo_vault_path=undo_vault_path, mode=entry.mode,
                )
                proof = RestoreProof(binding_sha256=compute_proof_binding(**fields), **fields)
                try:
                    restore.check_absent_restore(self._core, target)
                    self._write_proof(proof, ledger)
                    version = restore.checked_target(self._core, target, pre_heal_sha, expected=tfid)
                    self._core.unlink_nosymlink(target, expected_id=version)
                    if ledger is not None:
                        ledger.mark_applied(proof)
                    proofs.append(proof)
                    restored.append(norm_path)
                except OSError as exc:
                    failed[norm_path] = f"unlink_failed: {exc}"
                continue

            try:
                proof = self._restore_shadow(
                    target, entry, incident_id, proof_id, pre_heal_sha, undo_vault_path,
                    tfid if target_exists else None, ledger,
                )
                proofs.append(proof)
                restored.append(norm_path)
            except OSError as exc:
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
        """Undo only an unchanged result from this journal's recovery vault."""
        if proof.operation != "shadow_rollback" or not self._is_under_protected_root(proof.target_path):
            return False
        return restore.undo_proof(self._core, self.undo_dir, proof, ledger)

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
