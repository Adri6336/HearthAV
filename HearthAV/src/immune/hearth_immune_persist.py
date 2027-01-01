"""HearthImmune 16-Vector Canonical Linux Persistence Surface Manager & Surgical Reverter."""
from __future__ import annotations

import base64
from contextlib import ExitStack
import difflib
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

try:
    from . import hearth_immune_restore as restore
    from .hearth_immune_inventory import (
        MAX_ENUM_FILES, MAX_WALK_DEPTH, Inventory, InventoryIncomplete, Roots, mount_records, read_link,
    )
    from .hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_REJECT_HARDLINK,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIErr,
        HIError,
        PersistHealReport,
        PersistenceVector,
        RestoreProof,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
    )
except ImportError:
    import hearth_immune_restore as restore
    from hearth_immune_inventory import (
        MAX_ENUM_FILES, MAX_WALK_DEPTH, Inventory, InventoryIncomplete, Roots, mount_records, read_link,
    )
    from hi_bindings import (
        HI_COPY_FSYNC,
        HI_COPY_REJECT_HARDLINK,
        HI_MAX_FILE_BYTES,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        AuditLedgerProtocol,
        HICore,
        HIErr,
        HIError,
        PersistHealReport,
        PersistenceVector,
        RestoreProof,
        canonical_json,
        compute_proof_binding,
        ensure_private_dir,
        get_core,
        proof_to_dict,
    )

_FS_IMMUTABLE_FL = 0x00000010
_FS_APPEND_FL = 0x00000020
_MAX_BASELINE_FILE_BYTES = 256 * 1024  # 256 KiB per config file
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # 16 MiB cap for baseline manifest JSON
_MAX_ATTESTATION_BYTES = 64 * 1024
_MAX_BASELINE_DIR_ENTRIES = 64
_MAX_UNLOCKED_DIRECTORIES = 16
_STAT_FASTPATH_MIN_AGE_NS = 50_000_000  # 50 ms guard against coarse kernel tick races

# Vectors that represent shared user/system config files suitable for hunk-level 3-way merge
_MERGEABLE_VECTORS: frozenset[PersistenceVector] = frozenset(
    {
        PersistenceVector.SHELL_PROFILE,
        PersistenceVector.SSH_AUTH_KEYS,
        PersistenceVector.SSH_CONFIG,
        PersistenceVector.PYTHON_PTH,
        PersistenceVector.GIT_HOOKS_DEV,
        PersistenceVector.CRON_AT,
        PersistenceVector.LD_PRELOAD,
        PersistenceVector.PAM_NSS,
    }
)

# Structural persistence / suspicious line patterns used as fallback when no pre-taint snapshot exists
_MALICIOUS_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?:proxycommand[ \t]+\S[^\n]{0,1024}"
        r"|proxycommand=[ \t]*\S[^\n]{0,1024}"
        r"|localcommand|match[ \t]+exec)"
    ),
    re.compile(r"(?i)(ld_preload|pam_exec\.so|dpkg::post-invoke|apt::update::post-invoke)"),
    re.compile(r"(?i)(run\+=|core\.hookspath|core\.fsmonitor)"),
    re.compile(r"(?i)(curl|wget|nc\s+-e|ncat|bash\s+-i|/dev/tcp/|/dev/shm/|/tmp/[.\w-]+)"),
    re.compile(r"(?i)(base64\s+-d|eval\s+\$\(|python3?\s+-c\s+['\"]import)"),
    re.compile(r"(?i)(hearth_synth|synth_implant|redteam|evil|backdoor|malware|rogue|attacker)"),
    re.compile(r"(?i)^\s*import\s+os\s*;[^\n]{0,1024}(?:system|popen|exec)"),
    re.compile(r"(?i)command\s*=\s*\""),  # SSH authorized_keys forced command=
)


def _line_looks_malicious(line: str, extra_markers: Sequence[str] = ()) -> bool:
    for marker in extra_markers:
        if marker and marker in line:
            return True
    stripped = line.strip()
    if not stripped:
        return False
    for pat in _MALICIOUS_LINE_PATTERNS:
        if pat.search(stripped):
            return True
    return False


class PersistenceHealer:
    """Monitors, diffs, and surgically heals all 16 canonical Linux persistence vectors."""

    def __init__(
        self,
        home_root: Path,
        sys_root: Path,
        baseline_dir: Path,
        vault_dir: Path,
        repo_roots: Sequence[Path] = (),
        mountinfo_path: Path = Path("/proc/self/mountinfo"),
        core: HICore | None = None,
        sign_key: bytes | None = None,
    ) -> None:
        self._core = core or get_core()
        self.home_root = Path(home_root).resolve()
        self.sys_root = Path(sys_root).resolve()
        self.baseline_dir = ensure_private_dir(Path(baseline_dir))
        self.vault_dir = ensure_private_dir(Path(vault_dir))
        self.undo_dir = ensure_private_dir(self.vault_dir / "undo")
        self.proofs_dir = ensure_private_dir(self.vault_dir / "proofs")
        self.repo_roots: tuple[Path, ...] = tuple(Path(r).resolve() for r in repo_roots)
        self.mountinfo_path = Path(mountinfo_path)

        self._lock = threading.RLock()
        self._manifest_path = self.baseline_dir / "baseline_manifest.json"
        self._sig_path = self.baseline_dir / "baseline_manifest.json.sig"
        self._anchor_path = self.vault_dir / "baseline_anchor.json"
        self._sign_key: bytes | None = bytes(sign_key) if sign_key is not None else None
        self._expected_digest: str | None = None
        self._expected_raw_digest: str | None = None
        self._expected_raw_size: int | None = None
        self._baseline_loaded: bool = False
        self._inventory_error: str | None = None
        self._baseline_files: dict[str, dict[str, Any]] = {}
        self._baseline_mounts: set[str] = set()
        # (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, st_mode) clean-state cache
        self._stat_cache: dict[str, tuple[int, int, int, int, int, int]] = {}

        # Pre-taint snapshots & benign edit attribution for 3-way surgical merge
        self._pre_taint_snapshots: dict[str, str] = {}
        self._benign_added_lines: dict[str, list[str]] = {}
        self._benign_created_files: set[str] = set()

    @property
    def baseline_loaded(self) -> bool:
        """True only after capture_baseline() or verified load_baseline() succeeds."""
        with self._lock:
            return self._baseline_loaded

    # ------------------------------------------------------------------
    # Canonical 16-Vector Enumeration (strictly symlink-safe, no follow)
    # ------------------------------------------------------------------
    def _vector_roots(self) -> Roots:
        return Inventory(self._core).roots(self.home_root, self.sys_root, self.repo_roots)

    def is_system_path(self, path: str | Path) -> bool:
        """Classify an inventory path by its most specific home or system root."""
        target = Path(path)
        return target.is_relative_to(self.sys_root) and (
            not target.is_relative_to(self.home_root) or self.sys_root.is_relative_to(self.home_root)
        )

    def _canonical_path(self, p: Path) -> str:
        # All scan roots are absolute. Do not turn an alias into permission to
        # modify a different path by resolving a symlink in its parent chain.
        return os.path.abspath(p)

    def _inventory(self) -> tuple[Inventory, Roots]:
        # Optional names may be absent. An unavailable home or system tree
        # cannot establish that all of its persistence locations are empty.
        try:
            for path in (self.home_root, self.sys_root):
                fd = self._core.open_nosymlink(path, os.O_PATH | os.O_DIRECTORY)
                os.close(fd)
        except OSError as exc:
            raise InventoryIncomplete("INVENTORY_ROOT_UNAVAILABLE") from exc
        inventory = Inventory(self._core, max_files=MAX_ENUM_FILES)
        roots = inventory.roots(self.home_root, self.sys_root, self.repo_roots)
        inventory.collect(self.home_root, roots)
        return inventory, roots

    @staticmethod
    def _stat_sig(st: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            st.st_dev,
            st.st_ino,
            st.st_size,
            st.st_mtime_ns,
            st.st_ctime_ns,
            stat.S_IMODE(st.st_mode),
        )

    def _walk_dir_safe(
        self,
        root_dir: Path,
        vec: PersistenceVector,
        found: dict[str, PersistenceVector],
        *,
        recursive: bool,
        max_depth: int = MAX_WALK_DEPTH,
        max_files: int = MAX_ENUM_FILES,
    ) -> None:
        """Rescan a newly accessible directory without exposing partial results."""
        inventory = Inventory(self._core, max_depth=max_depth, max_files=max_files)
        inventory.files.update(found)
        inventory.walk(root_dir, vec, os.lstat(root_dir), recursive=recursive)
        found.update(inventory.files)

    @staticmethod
    def _mount_sig(mount_point: str, fstype: str, mount_root: str) -> str:
        # The v1 manifest uses tab separators. Keep its original kernel
        # spelling of tabs, newlines and backslashes inside each field.
        return "\t".join(
            field.replace("\\", "\\134").replace("\t", "\\011").replace("\n", "\\012")
            for field in (mount_point, fstype, mount_root)
        )

    def _scan_bind_mounts(
        self, *, roots: Roots | None = None, mountinfo_path: Path | None = None
    ) -> list[str]:
        """Check a bounded mount table for changes overlapping monitored paths."""
        home = str(self.home_root)
        system = str(self.sys_root)
        bases = (home, system, *(str(r) for r in self.repo_roots))
        prefixes = tuple(base + "/" for base in bases if base != "/")
        targets: set[str] = set()
        for paths in (roots if roots is not None else self._vector_roots()).values():
            for path in paths:
                targets.add(str(path))
                parent = str(path.parent)
                if parent not in ("/", home, system) and parent.startswith(prefixes):
                    targets.add(parent)

        flagged: dict[str, None] = {}
        for point, fs, source_root, source in mount_records(mountinfo_path or self.mountinfo_path):
            if point == "/" or self._mount_sig(point, fs, source_root) in self._baseline_mounts:
                continue
            suspicious = (
                fs in ("tmpfs", "ramfs", "overlay")
                or source_root.startswith(("/tmp", "/dev/shm", "/var/tmp"))
                or source.startswith(("/tmp", "/dev/shm", "/var/tmp"))
            )
            if point in (home, system) and suspicious:
                flagged[point] = None
            elif any(
                point == t or point.startswith(t + "/")
                or (point.startswith(prefixes) and t.startswith(point + "/"))
                for t in targets
            ):
                flagged[point] = None
        return list(flagged)

    def _safe_read_bytes(
        self, path: Path, max_bytes: int = _MAX_BASELINE_FILE_BYTES,
        *, private: bool = False, expected: os.stat_result | None = None,
    ) -> tuple[bytes | None, str | None]:
        """Read one regular file, rejecting changed identities and unsafe state."""
        try:
            fd = self._core.open_nosymlink(path, os.O_RDONLY | os.O_NONBLOCK)
        except HIError as exc:
            return None, "permission_denied" if exc.code == HIErr.PERM else "open_failed"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, "not_regular_file"
            if private and (st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077):
                return None, "unsafe_private_state"
            if expected is not None and self._stat_sig(st) != self._stat_sig(expected):
                return None, "file_changed"
            if st.st_size > max_bytes:
                return None, "exceeds_baseline_limit"
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(max_bytes + 1)
            if len(data) != st.st_size or self._stat_sig(os.fstat(fd)) != self._stat_sig(st):
                return None, "file_changed"
            return data, None
        except OSError:
            return None, "read_failed"
        finally:
            os.close(fd)

    def _hash_large_file(self, path: Path, expected: os.stat_result) -> str:
        """Hash an oversized regular file without retaining a copy in the manifest."""
        fd = self._core.open_nosymlink(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if self._stat_sig(os.fstat(fd)) != self._stat_sig(expected):
                raise InventoryIncomplete("INVENTORY_CHANGED")
            digest, size = self._core.sha256_fd(fd, expected.st_size)
            if size != expected.st_size or self._stat_sig(os.fstat(fd)) != self._stat_sig(expected):
                raise InventoryIncomplete("INVENTORY_CHANGED")
            return digest
        finally:
            os.close(fd)

    @staticmethod
    def _digest(raw_bytes: bytes, key: bytes | None) -> str:
        if key is not None:
            return hmac.new(key, raw_bytes, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw_bytes).hexdigest()

    def _capture_entry(
        self, path: Path, vector: PersistenceVector, st: os.stat_result
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "vector": vector.value, "is_symlink": stat.S_ISLNK(st.st_mode),
            "uid": st.st_uid, "ino": st.st_ino, "mode": stat.S_IMODE(st.st_mode),
            "sha256": None, "content": None,
        }
        if entry["is_symlink"]:
            target = read_link(self._core, path, st)
            entry["symlink_target"] = target
            entry["sha256"] = hashlib.sha256(os.fsencode(target)).hexdigest()
            return entry
        if stat.S_ISDIR(st.st_mode):
            # Permission-restricted system directories are tracked as opaque.
            entry.update(is_dir=True, unreadable_baseline=True)
            return entry
        if not stat.S_ISREG(st.st_mode):
            raise InventoryIncomplete("INVENTORY_CHANGED")

        entry["size"] = st.st_size
        if st.st_size > _MAX_BASELINE_FILE_BYTES:
            entry["oversized"] = True
            if st.st_size > HI_MAX_FILE_BYTES:
                entry["unreadable_baseline"] = True
                return entry
            try:
                entry["sha256"] = self._hash_large_file(path, st)
            except HIError as exc:
                if exc.code != HIErr.PERM:
                    raise
                entry["unreadable_baseline"] = True
            return entry

        data, error = self._safe_read_bytes(path, expected=st)
        if error == "permission_denied":
            entry["unreadable_baseline"] = True
            return entry
        if data is None:
            raise InventoryIncomplete()
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        try:
            entry["content"] = data.decode("utf-8")
        except UnicodeDecodeError:
            entry["content_b64"] = base64.b64encode(data).decode("ascii")
        return entry

    def _capture_files(self, inventory: Inventory) -> tuple[dict[str, dict[str, Any]], dict]:
        entries: dict[str, dict[str, Any]] = {}
        cache = {}
        observed_ns = time.time_ns()
        remaining = _MAX_MANIFEST_BYTES
        hash_budget = HI_MAX_FILE_BYTES
        for name, vector in sorted(inventory.files.items()):
            path = Path(name)
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode) != (path in inventory.opaque):
                raise InventoryIncomplete("INVENTORY_CHANGED")
            if stat.S_ISREG(st.st_mode) and st.st_size <= HI_MAX_FILE_BYTES:
                hash_budget -= st.st_size
                if hash_budget < 0:
                    raise InventoryIncomplete("INVENTORY_HASH_LIMIT")
            entry = self._capture_entry(path, vector, st)
            if path in inventory.excluded_links:
                if not entry["is_symlink"]:
                    raise InventoryIncomplete("INVENTORY_CHANGED")
                entry["excluded_link"] = True
            # Bound retained content as it is collected, including JSON escaping.
            remaining -= len(canonical_json(name)) + len(canonical_json(entry)) + 1
            if remaining < 0:
                raise InventoryIncomplete("MANIFEST_SIZE_LIMIT")
            entries[name] = entry
            if (entry["is_symlink"] or entry.get("unreadable_baseline")
                    or observed_ns - st.st_ctime_ns < _STAT_FASTPATH_MIN_AGE_NS):
                continue
            try:
                if not self._core.get_file_flags(path) & (_FS_IMMUTABLE_FL | _FS_APPEND_FL):
                    cache[name] = self._stat_sig(st)
            except HIError:
                pass
        return entries, cache

    def _publish_baseline(
        self, body: dict[str, Any], key: bytes | None,
    ) -> tuple[dict[str, Any], str, int]:
        """Finish all size and serialization checks before replacing any state."""
        digest = self._digest(canonical_json(body).encode("ascii"), key)
        manifest = dict(body, manifest_digest=digest)
        payload = canonical_json(manifest).encode("ascii")
        if len(payload) > _MAX_MANIFEST_BYTES:
            raise InventoryIncomplete("MANIFEST_SIZE_LIMIT")
        raw_digest = self._digest(payload, key)
        sig = {
            "schema_version": 1,
            "raw_file_digest": raw_digest,
            "raw_file_size": len(payload),
            "manifest_digest": digest,
            "hmac_enabled": key is not None,
        }
        anchor = canonical_json(dict(sig, label=body["label"])).encode("ascii")
        if len(anchor) > _MAX_ATTESTATION_BYTES:
            raise InventoryIncomplete("MANIFEST_SIZE_LIMIT")
        for path, data in (
            (self._manifest_path, payload),
            (self._sig_path, canonical_json(sig).encode("ascii")),
            (self._anchor_path, anchor),
        ):
            self._core.atomic_replace_file(
                path, data, mode=0o600, flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
            )
        return manifest, raw_digest, len(payload)

    def _activate_baseline(self, manifest: dict[str, Any], raw_digest: str, raw_size: int) -> None:
        self._expected_digest = manifest["manifest_digest"]
        self._expected_raw_digest = raw_digest
        self._expected_raw_size = raw_size
        self._baseline_files = {name: dict(info) for name, info in manifest["files"].items()}
        self._baseline_mounts = set(manifest["baseline_mounts"])
        self._stat_cache.clear()
        self._pre_taint_snapshots.clear()
        self._benign_added_lines.clear()
        self._benign_created_files.clear()
        self._inventory_error = None
        self._baseline_loaded = True

    def enroll_baseline(self, *, refresh: bool = False) -> tuple[dict[str, Any], bool]:
        """Allow first enrollment only when all three state files are genuinely absent."""
        with self._lock:
            if self._sign_key is None:
                raise InventoryIncomplete("BASELINE_KEY_UNAVAILABLE")
            if not refresh:
                for path in (self._manifest_path, self._sig_path, self._anchor_path):
                    try:
                        os.lstat(path)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise InventoryIncomplete("BASELINE_STATE_UNAVAILABLE") from exc
                    snapshot = self._verified_snapshot()
                    if snapshot is None or not self._complete(snapshot[0]):
                        raise InventoryIncomplete("BASELINE_VERIFICATION_FAILED")
                    return snapshot[0], False
            return self.capture_baseline(), True

    def capture_baseline(
        self, label: str = "clean", sign_key: bytes | None = None
    ) -> dict[str, Any]:
        """Publish only a complete inventory that can be loaded under the same limits."""
        with self._lock:
            try:
                self._check_baseline_dir()
            except (OSError, ValueError) as exc:
                raise InventoryIncomplete("INVENTORY_STATE_DIRECTORY") from exc
            inventory, _ = self._inventory()
            try:
                entries, cache = self._capture_files(inventory)
            except OSError as exc:
                raise InventoryIncomplete() from exc
            mounts = {
                self._mount_sig(point, fs, root)
                for point, fs, root, _ in mount_records(self.mountinfo_path)
            }
            body = {
                "schema_version": 1,
                "inventory_complete": True,
                "label": label,
                "captured_at": int(time.time()),
                "home_root": str(self.home_root),
                "sys_root": str(self.sys_root),
                "baseline_mounts": sorted(mounts),
                "files": entries,
            }
            key = self._sign_key if sign_key is None else bytes(sign_key)
            manifest, digest, size = self._publish_baseline(body, key)
            self._sign_key = key
            self._activate_baseline(manifest, digest, size)
            self._stat_cache = cache
            return manifest

    def _check_baseline_dir(self) -> None:
        with os.scandir(self.baseline_dir) as entries:
            for count, item in enumerate(entries, start=1):
                if count > _MAX_BASELINE_DIR_ENTRIES:
                    raise ValueError("baseline directory limit")
                if item.name.endswith(".json") and item.name != self._manifest_path.name:
                    raise ValueError("unexpected baseline file")

    @staticmethod
    def _json_object(raw: bytes) -> dict[str, Any]:
        obj = json.loads(raw.decode("ascii"))
        if not isinstance(obj, dict):
            raise ValueError("invalid baseline object")
        return obj

    def _check_attestation(self, path: Path, digest: str, size: int) -> str:
        raw, _ = self._safe_read_bytes(path, max_bytes=_MAX_ATTESTATION_BYTES, private=True)
        obj = self._json_object(raw or b"")
        stored = obj.get("raw_file_digest")
        semantic = obj.get("manifest_digest")
        if (
            obj.get("schema_version") != 1
            or obj.get("hmac_enabled") is not (self._sign_key is not None)
            or type(obj.get("raw_file_size")) is not int
            or obj["raw_file_size"] != size
            or not isinstance(stored, str)
            or not hmac.compare_digest(stored, digest)
            or not isinstance(semantic, str)
        ):
            raise ValueError("invalid baseline attestation")
        return semantic

    @staticmethod
    def _valid_entry(path: str, info: Any) -> bool:
        if not isinstance(info, dict) or not path.startswith("/") or "\x00" in path:
            return False
        PersistenceVector(info.get("vector"))
        return (
            type(info.get("is_symlink")) is bool
            and all(type(info.get(field)) is int for field in ("uid", "ino", "mode"))
            and all(info.get(field) is None or isinstance(info[field], str)
                    for field in ("content", "content_b64", "sha256", "symlink_target"))
        )

    def _valid_scope(self, manifest: dict[str, Any]) -> bool:
        files = manifest.get("files")
        mounts = manifest.get("baseline_mounts")
        return (
            manifest.get("schema_version") == 1
            and manifest.get("home_root") == str(self.home_root)
            and manifest.get("sys_root") == str(self.sys_root)
            and isinstance(files, dict)
            and all(self._valid_entry(name, info) for name, info in files.items())
            and isinstance(mounts, list)
            and all(isinstance(m, str) for m in mounts)
        )

    def _verified_snapshot(self) -> tuple[dict[str, Any], str, int] | None:
        """Return the exact decoded bytes checked against both attestations."""
        try:
            self._check_baseline_dir()
            data, _ = self._safe_read_bytes(
                self._manifest_path, max_bytes=_MAX_MANIFEST_BYTES, private=True,
            )
            if not data:
                return None
            digest = self._digest(data, self._sign_key)
            if self._expected_raw_digest is not None and not hmac.compare_digest(
                self._expected_raw_digest, digest
            ):
                return None
            if self._expected_raw_size is not None and self._expected_raw_size != len(data):
                return None
            anchor = self._check_attestation(self._anchor_path, digest, len(data))
            signature = self._check_attestation(self._sig_path, digest, len(data))

            manifest = self._json_object(data)
            if not self._valid_scope(manifest):
                return None
            stored = manifest.pop("manifest_digest", None)
            computed = self._digest(canonical_json(manifest).encode("ascii"), self._sign_key)
            if not isinstance(stored, str) or not hmac.compare_digest(stored, computed):
                return None
            if anchor != stored or signature != stored:
                return None
            if self._expected_digest is not None and self._expected_digest != stored:
                return None
            manifest["manifest_digest"] = stored
            return manifest, digest, len(data)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            return None

    @staticmethod
    def _complete(manifest: dict[str, Any]) -> bool:
        # Legacy writers could silently stop exactly at (or beyond) the file cap.
        count = len(manifest["files"])
        return count <= MAX_ENUM_FILES and manifest.get("inventory_complete", count < MAX_ENUM_FILES) is True

    def verify_baseline_integrity(self) -> bool:
        """Verify integrity and reject an ambiguous legacy cutoff."""
        with self._lock:
            snapshot = self._verified_snapshot()
            return snapshot is not None and self._complete(snapshot[0])

    def _any_baseline_artifact(self) -> bool:
        return any(os.path.lexists(p) for p in (self._manifest_path, self._sig_path, self._anchor_path))

    def load_baseline(self) -> bool:
        """Verify once, then install the checked snapshot without reopening its path."""
        with self._lock:
            self._baseline_loaded = False
            self._inventory_error = None
            if not self._any_baseline_artifact():
                return False
            snapshot = self._verified_snapshot()
            if snapshot is None:
                self._expected_raw_digest = "tampered"
                return False
            if not self._complete(snapshot[0]):
                self._inventory_error = "INVENTORY_BASELINE_LIMIT"
                return False
            self._activate_baseline(*snapshot)
            return True

    # ------------------------------------------------------------------
    # Pre-Taint & Benign Edit Attribution Hooks
    # ------------------------------------------------------------------
    def record_pre_taint_snapshot(self, target_path: Path) -> bool:
        """Captures pre-taint copy of a persistence file right before a tracked lineage mutates it."""
        p = Path(target_path)
        norm = self._canonical_path(p)
        with self._lock:
            if norm in self._pre_taint_snapshots:
                return True
            data, err = self._safe_read_bytes(p)
            if data is None or err is not None:
                return False
            try:
                self._pre_taint_snapshots[norm] = data.decode("utf-8")
                return True
            except UnicodeDecodeError:
                return False

    def record_benign_edit(
        self, target_path: Path, added_lines: Sequence[str] | None = None
    ) -> None:
        """Records untainted lineage benign changes for 3-way merge attribution."""
        norm = self._canonical_path(Path(target_path))
        with self._lock:
            if added_lines is None:
                # Benign created/updated whole file outside attack
                if norm not in self._baseline_files:
                    self._benign_created_files.add(norm)
                else:
                    data, err = self._safe_read_bytes(Path(target_path))
                    if data is not None and err is None:
                        try:
                            cur_lines = data.decode("utf-8").splitlines()
                            base_content = self._baseline_files[norm].get("content") or ""
                            base_set = set(base_content.splitlines())
                            diff_lines = [ln for ln in cur_lines if ln not in base_set]
                            self._benign_added_lines.setdefault(norm, []).extend(diff_lines)
                        except UnicodeDecodeError:
                            pass
            else:
                bucket = self._benign_added_lines.setdefault(norm, [])
                for ln in added_lines:
                    clean_ln = ln.rstrip("\r\n")
                    if clean_ln not in bucket:
                        bucket.append(clean_ln)

    # ------------------------------------------------------------------
    # Diff Scanner across all 16 vectors
    # ------------------------------------------------------------------
    def _baseline_issue(self) -> dict[str, Any] | None:
        if self._inventory_error:
            return self._unavailable("inventory_incomplete", self._inventory_error)
        if self._baseline_loaded:
            if self.verify_baseline_integrity():
                return None
            return self._unavailable("baseline_poisoned")
        if self._expected_raw_digest == "tampered" or (
            self._any_baseline_artifact() and not self.verify_baseline_integrity()
        ):
            return self._unavailable("baseline_poisoned")
        return self._unavailable("baseline_not_loaded")

    def _unavailable(self, kind: str, error: str | None = None) -> dict[str, Any]:
        return {
            "path": str(self._manifest_path),
            "vector": PersistenceVector.IMMUTABLE_CLOAK.value,
            "kind": kind,
            "error": error or kind.upper(),
        }

    def scan_diffs(self, *, full_verify: bool = False) -> list[dict[str, Any]]:
        """Compare against verified state. A partial inventory is never a change list."""
        return self._checked_diffs(full_verify=full_verify)

    def _checked_diffs(
        self, *, full_verify: bool = False, tainted: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            issue = self._baseline_issue()
            diffs = [issue] if issue else []
            roots = None
            try:
                if not issue:
                    inventory, roots = self._inventory()
                    diffs = self._compare_files(inventory, full_verify, tainted)
                for point in self._scan_bind_mounts(roots=roots):
                    diffs.append({
                        "path": point, "vector": PersistenceVector.IMMUTABLE_CLOAK.value,
                        "kind": "bind_mount_cloak",
                    })
            except (InventoryIncomplete, OSError) as exc:
                code = exc.code if isinstance(exc, InventoryIncomplete) else "INVENTORY_READ_ERROR"
                incomplete = self._unavailable("inventory_incomplete", code)
                return [issue, incomplete] if issue else [incomplete]
            return diffs

    def _check_visibility(self, inventory: Inventory) -> None:
        excluded = {Path(k) for k, v in self._baseline_files.items() if v.get("excluded_link")}
        if excluded != inventory.excluded_links:
            raise InventoryIncomplete("INVENTORY_VISIBILITY_CHANGED")
        for name, info in self._baseline_files.items():
            # Files hidden at enrollment cannot subsequently be called new.
            if info.get("is_dir") and Path(name) not in inventory.opaque:
                raise InventoryIncomplete("INVENTORY_VISIBILITY_CHANGED")
            if name not in inventory.files:
                if inventory.opaque and any(p in inventory.opaque for p in Path(name).parents):
                    continue
                if not inventory.absent(Path(name)):
                    raise InventoryIncomplete("INVENTORY_VISIBILITY_CHANGED")

    def _compare_files(
        self, inventory: Inventory, full_verify: bool, tainted: set[str] | None,
    ) -> list[dict[str, Any]]:
        self._check_visibility(inventory)
        diffs: list[dict[str, Any]] = []
        now_ns = time.time_ns()
        hash_budget = HI_MAX_FILE_BYTES
        for name, vector in sorted(inventory.files.items()):
            explicit = tainted and name in tainted
            if name in self._benign_created_files and not explicit:
                continue
            path = Path(name)
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode) != (path in inventory.opaque):
                raise InventoryIncomplete("INVENTORY_CHANGED")
            info = self._baseline_files.get(name)
            if info is None and stat.S_ISREG(st.st_mode):
                hash_budget -= st.st_size
                if hash_budget < 0:
                    raise InventoryIncomplete("INVENTORY_HASH_LIMIT")
            if info is None or not stat.S_ISREG(st.st_mode) or info.get("unreadable_baseline"):
                change = self._compare_metadata(path, st, info)
            else:
                sig = self._stat_sig(st)
                cached = not full_verify and self._stat_cache.get(name) == sig
                if cached and now_ns - st.st_ctime_ns >= _STAT_FASTPATH_MIN_AGE_NS:
                    change = None
                else:
                    hash_budget -= st.st_size
                    if hash_budget < 0:
                        raise InventoryIncomplete("INVENTORY_HASH_LIMIT")
                    change = self._compare_regular_file(path, st, info)
                    if change is None and now_ns - st.st_ctime_ns >= _STAT_FASTPATH_MIN_AGE_NS:
                        self._stat_cache[name] = sig
                    else:
                        self._stat_cache.pop(name, None)
            if change:
                if path in inventory.excluded_links:
                    raise InventoryIncomplete("INVENTORY_VISIBILITY_CHANGED")
                diffs.append({"path": name, "vector": vector.value, "stamp": self._stat_sig(st), **change})
        return diffs

    def _immutable(self, path: Path) -> bool:
        try:
            return bool(self._core.get_file_flags(path) & (_FS_IMMUTABLE_FL | _FS_APPEND_FL))
        except HIError as exc:
            if exc.code not in (HIErr.NOSUPP, HIErr.PERM):
                raise
            return False

    def _compare_metadata(
        self, path: Path, st: os.stat_result, info: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        link = stat.S_ISLNK(st.st_mode)
        directory = stat.S_ISDIR(st.st_mode)
        if info and info.get("unreadable_baseline"):
            same = (
                st.st_uid == info.get("uid") and st.st_ino == info.get("ino")
                and stat.S_IMODE(st.st_mode) == info.get("mode")
            )
            if same and directory and info.get("is_dir"):
                return None
            if same and stat.S_ISREG(st.st_mode) and st.st_size == info.get("size"):
                return None
            raise InventoryIncomplete("INVENTORY_VISIBILITY_CHANGED")
        if directory:
            if st.st_uid != os.getuid() or st.st_mode & 0o500 == 0o500:
                raise InventoryIncomplete("INVENTORY_DIRECTORY_DENIED")
            return {
                "kind": "unreadable_trap", "is_dir": True, "is_symlink": False, "immutable": False,
                "stamp": self._stat_sig(st),
            }
        if not link and not stat.S_ISREG(st.st_mode):
            raise InventoryIncomplete("INVENTORY_CHANGED")
        if info is None:
            return {"kind": "rogue_new", "is_symlink": link, "immutable": not link and self._immutable(path)}
        if link and info.get("is_symlink") and read_link(self._core, path, st) == info.get("symlink_target"):
            return None
        return {"kind": "symlink_replaced", "is_symlink": link, "immutable": False}

    def _compare_regular_file(
        self, path: Path, st: os.stat_result, info: dict[str, Any],
    ) -> dict[str, Any] | None:
        if info.get("is_symlink"):
            return {"kind": "symlink_replaced", "is_symlink": False, "immutable": False}
        immutable = self._immutable(path)
        data = None
        if st.st_size > _MAX_BASELINE_FILE_BYTES or info.get("oversized"):
            digest = self._hash_large_file(path, st)
        else:
            data, error = self._safe_read_bytes(path, expected=st)
            if data is None:
                if error == "permission_denied" and st.st_uid == os.getuid() and not st.st_mode & 0o400:
                    return {"kind": "unreadable_trap", "error": error, "immutable": immutable}
                raise InventoryIncomplete()
            digest = hashlib.sha256(data).hexdigest()
        if not immutable:
            if digest == info.get("sha256"):
                return None
            benign = self._benign_added_lines.get(str(path))
            if benign and data is not None:
                try:
                    if self._only_benign_diffs(info.get("content") or "", data.decode("utf-8"), benign):
                        return None
                except UnicodeDecodeError:
                    pass
        change = {
            "kind": "modified", "baseline_sha256": info.get("sha256"),
            "current_sha256": digest, "immutable": immutable,
        }
        if info.get("oversized"):
            change["oversized"] = True
        return change

    def _only_benign_diffs(
        self, base_text: str, cur_text: str, benign_lines: Sequence[str]
    ) -> bool:
        benign_set = {ln.rstrip("\r\n") for ln in benign_lines}
        base_lines = base_text.splitlines()
        cur_lines = cur_text.splitlines()
        sm = difflib.SequenceMatcher(None, base_lines, cur_lines)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            if tag == "insert":
                if not all(ln.rstrip("\r\n") in benign_set for ln in cur_lines[j1:j2]):
                    return False
            else:
                return False
        return True

    # ------------------------------------------------------------------
    # Permission Trap & Immutable Flag Clearing Helpers (W2-5)
    # ------------------------------------------------------------------
    def _checked_repair_target(
        self, target: Path, diff: dict[str, Any],
    ) -> tuple[os.stat_result, bool]:
        """Require a writable directory and a current, single-link inventory entry."""
        before = os.lstat(target)
        if self._stat_sig(before) != diff["stamp"] or before.st_nlink != 1:
            raise HIError(HIErr.TOCTOU, "configuration changed or hardlinked")
        restore.check_repair_parent(
            self._core, target, require_staging=diff["kind"] == "rogue_new" and stat.S_ISREG(before.st_mode),
        )
        # Do not change permissions, timestamps or flags on a new artifact
        # before backing it up. The exact copy must match the selected file.
        if diff["kind"] == "rogue_new":
            return before, False
        if not stat.S_ISREG(before.st_mode) or diff["kind"] == "symlink_replaced":
            raise HIError(HIErr.SYMLINK, "baseline configuration type changed")

        # A repair can recover a known unreadable file.
        # Atomic replacement needs no write access to the original inode.
        cleared = False
        if diff["kind"] == "unreadable_trap" and before.st_uid == os.getuid():
            self._core.chmod_nosymlink(target, (before.st_mode | 0o400) & 0o777)
        if diff.get("immutable"):
            old_flags = self._core.clear_immutable(target)
            cleared = bool(old_flags & (_FS_IMMUTABLE_FL | _FS_APPEND_FL))
        current = os.lstat(target)
        if (not os.path.samestat(current, before) or current.st_nlink != 1
                or current.st_uid != before.st_uid or current.st_size != before.st_size
                or current.st_mtime_ns != before.st_mtime_ns):
            raise HIError(HIErr.TOCTOU, "configuration changed during permission check")
        return current, cleared

    # ------------------------------------------------------------------
    # 3-Way Hunk-Level Surgical Diff-Reversion Engine
    # ------------------------------------------------------------------
    def _surgical_merge_text(
        self,
        *,
        norm_path: str,
        vector: PersistenceVector,
        baseline_text: str,
        current_text: str,
        pre_taint_text: str | None,
        benign_lines: Sequence[str],
        tainted_markers: Sequence[str],
    ) -> tuple[str, int, int]:
        """Returns (healed_text, benign_hunks_preserved, malicious_hunks_removed)."""
        ends_nl = current_text.endswith("\n") or baseline_text.endswith("\n")
        benign_set = {ln.rstrip("\r\n") for ln in benign_lines}

        # Path 1: Exact 3-way merge using pre_taint_text (captured right before attacker wrote!)
        if pre_taint_text is not None:
            pre_lines = pre_taint_text.splitlines()
            cur_lines = current_text.splitlines()
            base_lines = baseline_text.splitlines()

            # Count benign hunks already present in pre_taint relative to baseline
            benign_preserved = 0
            sm_pre = difflib.SequenceMatcher(None, base_lines, pre_lines)
            for tag, _i1, _i2, j1, j2 in sm_pre.get_opcodes():
                if tag in ("insert", "replace") and j2 > j1:
                    benign_preserved += 1

            # Diff pre_taint -> current: strip tainted hunks, keep any concurrent benign lines
            out_lines: list[str] = []
            malicious_removed = 0
            sm = difflib.SequenceMatcher(None, pre_lines, cur_lines)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag == "equal":
                    out_lines.extend(pre_lines[i1:i2])
                elif tag == "delete":
                    # Attacker deleted clean pre-taint lines -> restore them
                    out_lines.extend(pre_lines[i1:i2])
                    malicious_removed += 1
                elif tag == "insert":
                    kept_any = False
                    removed_any = False
                    for ln in cur_lines[j1:j2]:
                        if ln.rstrip("\r\n") in benign_set and not _line_looks_malicious(ln, tainted_markers):
                            out_lines.append(ln)
                            kept_any = True
                        else:
                            removed_any = True
                    if kept_any:
                        benign_preserved += 1
                    if removed_any:
                        malicious_removed += 1
                elif tag == "replace":
                    # Restore pre-taint lines, plus keep any explicitly benign added lines
                    out_lines.extend(pre_lines[i1:i2])
                    kept_any = False
                    for ln in cur_lines[j1:j2]:
                        if ln.rstrip("\r\n") in benign_set and not _line_looks_malicious(ln, tainted_markers):
                            out_lines.append(ln)
                            kept_any = True
                    if kept_any:
                        benign_preserved += 1
                    malicious_removed += 1

            healed = "\n".join(out_lines) + ("\n" if ends_nl and out_lines else "")
            return healed, benign_preserved, malicious_removed

        # Path 2: Baseline vs Current with benign attribution + structural classification
        base_lines = baseline_text.splitlines()
        cur_lines = current_text.splitlines()
        out_lines = []
        benign_preserved = 0
        malicious_removed = 0

        sm = difflib.SequenceMatcher(None, base_lines, cur_lines)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                out_lines.extend(base_lines[i1:i2])
            elif tag == "delete":
                out_lines.extend(base_lines[i1:i2])
                malicious_removed += 1
            elif tag in ("insert", "replace"):
                if tag == "replace":
                    out_lines.extend(base_lines[i1:i2])
                kept_any = False
                removed_any = False
                for ln in cur_lines[j1:j2]:
                    stripped = ln.rstrip("\r\n")
                    if stripped in benign_set and not _line_looks_malicious(ln, tainted_markers):
                        out_lines.append(ln)
                        kept_any = True
                    elif _line_looks_malicious(ln, tainted_markers):
                        removed_any = True
                    elif benign_set:
                        # Benign lines were explicitly attributed; unknown additions during
                        # an incident are treated as attacker injections
                        removed_any = True
                    elif vector in (
                        PersistenceVector.SSH_AUTH_KEYS,
                        PersistenceVector.LD_PRELOAD,
                        PersistenceVector.PAM_NSS,
                        PersistenceVector.CRON_AT,
                    ):
                        # High-sensitivity surfaces: unknown unattributed additions are stripped
                        removed_any = True
                    else:
                        # Unattributed non-baseline lines on shared config files are stripped
                        # even when tainted_markers are provided, preventing attacker implants
                        # from slipping through as unattributed edits.
                        removed_any = True
                if kept_any:
                    benign_preserved += 1
                if removed_any or tag == "replace":
                    malicious_removed += 1

        healed = "\n".join(out_lines) + ("\n" if ends_nl and out_lines else "")
        return healed, benign_preserved, malicious_removed

    def _commit_proof(
        self, proof: RestoreProof, ledger: AuditLedgerProtocol | None
    ) -> None:
        proof_path = self.proofs_dir / f"{proof.proof_id}.json"
        self._core.atomic_replace_file(
            proof_path,
            canonical_json(proof_to_dict(proof)).encode("ascii"),
            mode=0o600,
            flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        )
        if ledger is not None:
            ledger.record_proof(proof, actor="immune")

    def _prepare_repair(self, tainted_paths: Iterable[Path] | None) -> list[dict[str, Any]]:
        """Check the whole inventory, then restrict an incident to exact changed files."""
        tainted: set[str] = set()
        for i, path in enumerate(tainted_paths or ()):
            if i >= MAX_ENUM_FILES:
                return [self._unavailable("inventory_incomplete", "INVENTORY_FILE_LIMIT")]
            target = Path(path)
            if not target.is_absolute() or ".." in target.parts:
                return [self._unavailable("inventory_incomplete", "INVENTORY_INVALID_TARGET")]
            tainted.add(str(target))
        diffs = self._checked_diffs(full_verify=True, tainted=tainted)
        if tainted_paths is not None:
            # Empty means there is no file attribution. Never expand an incident
            # into all later configuration edits or unlock directories to look for more.
            return [d for d in diffs if self._blocks_repair(d) or d.get("is_dir") or d["path"] in tainted]
        directories = [d for d in diffs if d.get("is_dir")]
        if not directories or any(self._blocks_repair(d) for d in diffs):
            return diffs

        if len(directories) > _MAX_UNLOCKED_DIRECTORIES:
            return [self._unavailable("inventory_incomplete", "INVENTORY_DIRECTORY_LIMIT")]

        # Like hi_chmod_nosymlink, pin each directory with O_PATH. Keep the
        # descriptors through one bounded retry so rollback cannot follow a rename.
        saved: list[tuple[int, int]] = []
        complete = False
        with ExitStack() as stack:
            try:
                for diff in directories:
                    fd = self._core.open_nosymlink(diff["path"], os.O_PATH | os.O_DIRECTORY)
                    stack.callback(os.close, fd)
                    st = os.fstat(fd)
                    if self._stat_sig(st) != diff["stamp"] or st.st_uid != os.getuid() or st.st_mode & 0o7000:
                        raise InventoryIncomplete("INVENTORY_CHANGED")
                    mode = stat.S_IMODE(st.st_mode)
                    os.chmod(f"/proc/self/fd/{fd}", mode | 0o700)
                    saved.append((fd, mode))
                diffs = self._checked_diffs(full_verify=True, tainted=tainted)
                complete = not any(self._blocks_repair(d) or d.get("is_dir") for d in diffs)
            except (InventoryIncomplete, OSError):
                diffs = [self._unavailable("inventory_incomplete", "INVENTORY_DIRECTORY_DENIED")]
            finally:
                if not complete and not self._restore_directory_modes(saved):
                    diffs.insert(0, self._unavailable("inventory_incomplete", "INVENTORY_MODE_RESTORE_FAILED"))
        return diffs

    @staticmethod
    def _restore_directory_modes(saved: list[tuple[int, int]]) -> bool:
        restored = True
        for fd, mode in reversed(saved):
            try:
                st = os.fstat(fd)
                if st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == (mode | 0o700):
                    os.chmod(f"/proc/self/fd/{fd}", mode)
            except OSError:
                restored = False
        return restored

    @staticmethod
    def _blocks_repair(diff: dict[str, Any]) -> bool:
        return diff["kind"] in (
            "inventory_incomplete", "bind_mount_cloak", "baseline_not_loaded", "baseline_poisoned",
        )

    def _quarantine_new(
        self, incident_id: str, target: Path, info: os.stat_result, ledger: AuditLedgerProtocol | None,
    ) -> RestoreProof:
        """Preserve an undo copy before removing a confirmed new artifact."""
        proof_id = secrets.token_hex(16)
        link = stat.S_ISLNK(info.st_mode)
        if link:
            identity = restore.link_identity(info)
            data = os.fsencode(read_link(self._core, target, info))
            digest = hashlib.sha256(data).hexdigest()
            undo_path = self.undo_dir / f"{proof_id}.symlink"
            self._core.atomic_replace_file(undo_path, data, mode=0o400)
        elif stat.S_ISREG(info.st_mode):
            undo_path = self.undo_dir / f"{proof_id}.rogue"
            copied = self._core.copy_file_safe(
                target, undo_path, dst_mode=0o400, flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
            )
            identity = copied.src_id
            if not restore.matches_version(identity, info):
                raise HIError(HIErr.TOCTOU, "persistence target changed before backup")
            digest = copied.sha256_hex.decode("ascii")
        else:
            raise HIError(HIErr.CORRUPT, "non_regular_rogue_artifact")

        fields = dict(
            proof_id=proof_id, incident_id=incident_id, created_at=int(time.time()),
            operation="persist_quarantine", target_path=str(target), pre_heal_sha256=digest,
            restored_sha256=None, undo_vault_path=str(undo_path), mode=stat.S_IMODE(info.st_mode),
        )
        proof = RestoreProof(binding_sha256=compute_proof_binding(**fields), **fields)
        self._commit_proof(proof, ledger)
        if link:
            if not restore.matches_version(identity, os.lstat(target)):
                raise HIError(HIErr.TOCTOU, "persistence link changed during backup")
        else:
            identity = restore.checked_target(self._core, target, digest, expected=identity)
        self._core.unlink_nosymlink(target, allow_symlink=link, expected_id=identity)
        if ledger is not None:
            ledger.mark_applied(proof)
        return proof

    def _revert_config(
        self, incident_id: str, target: Path, info: os.stat_result, current: bytes,
        healed: bytes, mode: int, ledger: AuditLedgerProtocol | None,
    ) -> RestoreProof:
        proof_id = secrets.token_hex(16)
        undo_dst = self.undo_dir / f"{proof_id}.preheal"
        copied = self._core.copy_file_safe(
            target, undo_dst, dst_mode=0o400, flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
        )
        digest = copied.sha256_hex.decode("ascii")
        if digest != hashlib.sha256(current).hexdigest():
            raise HIError(HIErr.TOCTOU, "configuration changed during backup")
        fields = dict(
            proof_id=proof_id, incident_id=incident_id, created_at=int(time.time()),
            operation="persist_revert", target_path=str(target), pre_heal_sha256=digest,
            restored_sha256=hashlib.sha256(healed).hexdigest(), undo_vault_path=str(undo_dst), mode=mode,
        )
        proof = RestoreProof(binding_sha256=compute_proof_binding(**fields), **fields)
        self._commit_proof(proof, ledger)
        expected = restore.checked_target(self._core, target, digest)
        if not restore.matches_version(expected, info):
            raise HIError(HIErr.TOCTOU, "configuration changed after backup")
        written = restore.replace_version(self._core, target, healed, mode, expected)
        if written != proof.restored_sha256:
            raise HIError(HIErr.CORRUPT, "post_replace_hash_mismatch")
        if ledger is not None:
            ledger.mark_applied(proof)
        return proof

    def _record_preserved_benign(
        self,
        fpath_str: str,
        base_text: str,
        healed_text: str,
        pre_taint: str | None,
        benign_lns: Sequence[str],
    ) -> None:
        """Record only explicitly attributed or pre-taint non-baseline lines (never unattributed lines)."""
        if pre_taint is None and not benign_lns:
            return
        allowed = {ln.rstrip("\r\n") for ln in benign_lns}
        if pre_taint is not None:
            allowed.update(ln.rstrip("\r\n") for ln in pre_taint.splitlines())
        base_set = set(base_text.splitlines())
        preserved = [
            ln for ln in healed_text.splitlines()
            if ln not in base_set and ln.rstrip("\r\n") in allowed
        ]
        if not preserved:
            return
        with self._lock:
            bucket = self._benign_added_lines.setdefault(fpath_str, [])
            for ln in preserved:
                if ln not in bucket:
                    bucket.append(ln)

    # ------------------------------------------------------------------
    # Surgical Heal Execution
    # ------------------------------------------------------------------
    def heal(
        self,
        incident_id: str,
        tainted_paths: Iterable[Path] | None = None,
        tainted_markers: Iterable[str] | None = None,
        ledger: AuditLedgerProtocol | None = None,
    ) -> PersistHealReport:
        """Repair an explicit set of files. Only a direct call with None requests the full baseline."""
        t0 = time.perf_counter()
        removed_rogue: list[str] = []
        hunk_reverted: list[str] = []
        benign_preserved_total = 0
        malicious_removed_total = 0
        immutable_cleared_list: list[str] = []
        bind_mounts_flagged: list[str] = []
        failed_targets: dict[str, str] = {}
        proofs: list[RestoreProof] = []
        markers = tuple(str(m) for m in (tainted_markers or ()) if m)

        with self._lock:
            diffs = self._prepare_repair(tainted_paths)
        blocked = [d for d in diffs if self._blocks_repair(d) or d.get("is_dir")]
        if blocked:
            for item in blocked:
                if item["kind"] == "bind_mount_cloak":
                    bind_mounts_flagged.append(item["path"])
                else:
                    failed_targets.setdefault(item["path"], item.get("error", "INVENTORY_DIRECTORY_DENIED"))
            return PersistHealReport(
                incident_id=incident_id, vectors_scanned=0,
                removed_rogue_files=(), hunk_reverted_files=(),
                benign_hunks_preserved=0, malicious_hunks_removed=0,
                immutable_flags_cleared=(), bind_mounts_flagged=tuple(bind_mounts_flagged),
                failed_targets=failed_targets, proofs=(),
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        for diff in diffs:
            fpath_str = diff["path"]
            kind = diff["kind"]
            vec = PersistenceVector(diff["vector"])
            target = Path(fpath_str)
            try:
                tst, imm_cleared = self._checked_repair_target(target, diff)
            except OSError as exc:
                failed_targets[fpath_str] = str(exc)
                continue
            if imm_cleared:
                immutable_cleared_list.append(fpath_str)

            if kind == "rogue_new":
                try:
                    proofs.append(self._quarantine_new(incident_id, target, tst, ledger))
                    removed_rogue.append(fpath_str)
                    malicious_removed_total += 1
                except (InventoryIncomplete, OSError) as exc:
                    failed_targets[fpath_str] = f"quarantine_failed: {exc}"
                continue

            # Modified baseline file -> 3-way hunk-level surgical diff-revert
            binfo = self._baseline_files.get(fpath_str)
            if binfo is None:
                failed_targets[fpath_str] = "missing_baseline_entry"
                continue

            cur_bytes, rerr = self._safe_read_bytes(target, expected=tst)
            if cur_bytes is not None and diff.get("current_sha256") is not None:
                if hashlib.sha256(cur_bytes).hexdigest() != diff["current_sha256"]:
                    failed_targets[fpath_str] = "INVENTORY_CHANGED"
                    continue
            if cur_bytes is None:
                failed_targets[fpath_str] = f"read_failed: {rerr}"
                continue

            base_text = binfo.get("content")
            base_b64 = binfo.get("content_b64")
            orig_mode = int(binfo.get("mode", stat.S_IMODE(tst.st_mode)))

            if base_text is not None and vec in _MERGEABLE_VECTORS:
                try:
                    cur_text = cur_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    cur_text = cur_bytes.decode("utf-8", errors="replace")

                with self._lock:
                    pre_taint = self._pre_taint_snapshots.get(fpath_str)
                    benign_lns = list(self._benign_added_lines.get(fpath_str, ()))

                healed_text, b_pres, m_rem = self._surgical_merge_text(
                    norm_path=fpath_str,
                    vector=vec,
                    baseline_text=base_text,
                    current_text=cur_text,
                    pre_taint_text=pre_taint,
                    benign_lines=benign_lns,
                    tainted_markers=markers,
                )
                healed_bytes = healed_text.encode("utf-8")
                benign_preserved_total += b_pres
                malicious_removed_total += m_rem

                # Persist only explicitly attributed or pre-taint lines for post-heal scan_diffs
                if b_pres > 0:
                    self._record_preserved_benign(fpath_str, base_text, healed_text, pre_taint, benign_lns)
            elif base_text is not None:
                healed_bytes = base_text.encode("utf-8")
                malicious_removed_total += 1
            elif isinstance(base_b64, str):
                try:
                    healed_bytes = base64.b64decode(base_b64.encode("ascii"), validate=True)
                    malicious_removed_total += 1
                except ValueError:
                    failed_targets[fpath_str] = "binary_baseline_corrupt"
                    continue
            elif binfo.get("oversized"):
                failed_targets[fpath_str] = "oversized_baseline_manual_review_required"
                continue
            else:
                failed_targets[fpath_str] = "binary_baseline_content_unavailable"
                continue

            try:
                proof = self._revert_config(
                    incident_id, target, tst, cur_bytes, healed_bytes, orig_mode, ledger,
                )
                proofs.append(proof)
                hunk_reverted.append(fpath_str)
            except OSError as exc:
                failed_targets[fpath_str] = str(exc)

        return PersistHealReport(
            incident_id=incident_id,
            vectors_scanned=16,
            removed_rogue_files=tuple(removed_rogue),
            hunk_reverted_files=tuple(hunk_reverted),
            benign_hunks_preserved=benign_preserved_total,
            malicious_hunks_removed=malicious_removed_total,
            immutable_flags_cleared=tuple(immutable_cleared_list),
            bind_mounts_flagged=tuple(bind_mounts_flagged),
            failed_targets=failed_targets,
            proofs=tuple(proofs),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def undo_proof(
        self, proof: RestoreProof, ledger: AuditLedgerProtocol | None = None
    ) -> bool:
        """Undo only while the result of the persistence action is still current."""
        if proof.operation not in ("persist_quarantine", "persist_revert"):
            return False
        return restore.undo_proof(self._core, self.undo_dir, proof, ledger)
