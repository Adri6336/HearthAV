"""Strict typed ctypes ABI wrapper for libhi_core.so (HI-ABI-001) and shared types."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import stat
import threading
from dataclasses import dataclass
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Iterable, Protocol, Sequence

# ---------------------------------------------------------------------------
# ABI Constants
# ---------------------------------------------------------------------------
HI_ABI_VERSION = 1
HI_MAX_PATH = 4096
HI_SHA256_BYTES = 32
HI_SHA256_HEX_LEN = 65
HI_MAX_PIDS = 4096
HI_MAX_FILE_BYTES = 256 * 1024 * 1024  # 256 MiB

HI_COPY_PREFER_FICLONE = 0x01
HI_COPY_REQUIRE_FICLONE = 0x02
HI_COPY_FSYNC = 0x04
HI_COPY_REJECT_HARDLINK = 0x08

HI_REPLACE_REJECT_HARDLINK = 0x01
HI_REPLACE_CHECK_STAMP = 0x02
HI_REPLACE_FSYNC_DIR = 0x04

HI_KILL_STOP_ONLY = 0x01


class HIErr(IntEnum):
    OK = 0
    EINVAL = -1
    ESYS_PROTECTED = -2
    SYMLINK = -3
    TOCTOU = -4
    NOENT = -5
    PERM = -6
    IO = -7
    QUOTA = -8
    NOMEM = -9
    NOSUPP = -10
    CORRUPT = -11
    EXISTS = -12
    BUSY = -13
    BOUNDARY = -14


class HIError(OSError):
    """Base exception for libhi_core.so error returns."""

    def __init__(self, code: int, message: str = "") -> None:
        try:
            self.code = HIErr(code)
            self.code_name = f"HI_ERR_{self.code.name}" if code < 0 else "HI_OK"
        except ValueError:
            self.code = HIErr.IO
            self.code_name = f"HI_ERR_UNKNOWN({code})"
        detail = f"{self.code_name} ({code})"
        if message:
            detail = f"{detail}: {message}"
        super().__init__(detail)


class HIEsysProtectedError(HIError):
    pass


class HISymlinkError(HIError):
    pass


class HIToctouError(HIError):
    pass


class HIBoundaryError(HIError):
    pass


class HIPermissionError(HIError):
    pass


class HIQuotaError(HIError):
    pass


class HINoEntError(HIError):
    pass


class HINoSuppError(HIError):
    pass


class HICorruptError(HIError):
    pass


class HIExistsError(HIError):
    pass


_ERR_CLASS_MAP: dict[int, type[HIError]] = {
    int(HIErr.ESYS_PROTECTED): HIEsysProtectedError,
    int(HIErr.SYMLINK): HISymlinkError,
    int(HIErr.TOCTOU): HIToctouError,
    int(HIErr.BOUNDARY): HIBoundaryError,
    int(HIErr.PERM): HIPermissionError,
    int(HIErr.QUOTA): HIQuotaError,
    int(HIErr.NOENT): HINoEntError,
    int(HIErr.NOSUPP): HINoSuppError,
    int(HIErr.CORRUPT): HICorruptError,
    int(HIErr.EXISTS): HIExistsError,
}


def raise_for_code(code: int, context: str = "") -> None:
    if code >= 0:
        return
    cls = _ERR_CLASS_MAP.get(code, HIError)
    raise cls(code, context)


# ---------------------------------------------------------------------------
# ctypes Structure Definitions (exact ABI layout matching hi_core.h)
# ---------------------------------------------------------------------------
class HIFileId(ctypes.Structure):
    _fields_ = [
        ("dev", ctypes.c_uint64),
        ("ino", ctypes.c_uint64),
        ("size", ctypes.c_uint64),
        ("ctime_sec", ctypes.c_int64),
        ("ctime_nsec", ctypes.c_int64),
        ("mtime_sec", ctypes.c_int64),
        ("mtime_nsec", ctypes.c_int64),
        ("mode", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("nlink", ctypes.c_uint32),
    ]


if ctypes.sizeof(HIFileId) != 72:
    raise ImportError("HIFileId ABI size mismatch (expected 72 bytes)")


class HICopyResult(ctypes.Structure):
    _fields_ = [
        ("bytes_copied", ctypes.c_uint64),
        ("backend_used", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("sha256_hex", ctypes.c_char * HI_SHA256_HEX_LEN),
        ("src_id", HIFileId),
    ]


if ctypes.sizeof(HICopyResult) != 160:
    raise ImportError("HICopyResult ABI size mismatch (expected 160 bytes)")


class HIKillResult(ctypes.Structure):
    _fields_ = [
        ("stopped_count", ctypes.c_uint32),
        ("killed_count", ctypes.c_uint32),
        ("skipped_esys_count", ctypes.c_uint32),
        ("survivor_count", ctypes.c_uint32),
        ("rounds_used", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


if ctypes.sizeof(HIKillResult) != 24:
    raise ImportError("HIKillResult ABI size mismatch (expected 24 bytes)")


# ---------------------------------------------------------------------------
# Shared HI-ABI-001 Enums & Dataclasses
# ---------------------------------------------------------------------------
class TrustLevel(IntEnum):
    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3
    L4 = 4


class ResponseLevel(IntEnum):
    M0 = 0
    M1 = 1
    M2 = 2
    M3 = 3
    M4 = 4
    M5 = 5


class ShadowBackend(str, Enum):
    AUTO = "auto"
    COW_REFLINK = "cow_reflink"
    EXT4_MICRO_JOURNAL = "ext4_micro_journal"


class VerifyVerdict(str, Enum):
    VERIFIED_CLEAN = "verified_clean"
    RESIDUAL_DETECTED = "residual_detected"
    ESCALATE_M5 = "escalate_m5"


class HealStatus(str, Enum):
    ALLOWED_M0 = "allowed_m0"
    THROTTLED_M1 = "throttled_m1"
    FROZEN_M2 = "frozen_m2"
    THAWED_BENIGN = "thawed_benign"
    CIRCUIT_BREAKER_HELD_M2 = "circuit_breaker_held_m2"
    EVICTION_UNCONFIRMED = "eviction_unconfirmed"
    HEALED_VERIFIED = "healed_verified"
    ESCALATED_M5 = "escalated_m5"


class PersistenceVector(str, Enum):
    XDG_AUTOSTART = "V01_xdg_autostart"
    SYSTEMD_USER = "V02_systemd_user"
    DBUS_USER = "V03_dbus_user"
    SHELL_PROFILE = "V04_shell_profile"
    SSH_AUTH_KEYS = "V05_ssh_authorized_keys"
    SSH_CONFIG = "V06_ssh_config"
    PYTHON_PTH = "V07_python_pth"
    GIT_HOOKS_DEV = "V08_git_hooks_dev"
    BROWSER_NMH = "V09_browser_nmh"
    CRON_AT = "V10_cron_at"
    SYSTEMD_SYSTEM = "V11_systemd_system"
    LD_PRELOAD = "V12_ld_preload"
    PAM_NSS = "V13_pam_nss"
    UDEV_RULES = "V14_udev_rules"
    PKG_HOOKS = "V15_pkg_hooks"
    IMMUTABLE_CLOAK = "V16_immutable_cloak"


@dataclass(frozen=True)
class ThreatSignal:
    incident_id: str
    lineage_id: str
    pids: tuple[int, ...]
    score: float
    corroborated: bool
    detector_sources: tuple[str, ...]
    trust_hint: TrustLevel = TrustLevel.L0
    cgroup_path: Path | None = None
    tainted_paths: tuple[Path, ...] = ()
    associated_lineages: tuple[str, ...] = ()
    canary_tripped: bool = False
    binary_sha256: str | None = None
    # Local live samples name one process lifetime. Library clients may
    # supply seed groups, whose start times the engine snapshots on entry.
    expected_start_ticks: int | None = None


@dataclass(frozen=True)
class EvidenceSnapshot:
    incident_id: str
    captured_at: float
    pids: tuple[int, ...]
    exe_paths: dict[int, str]
    exe_sha256: dict[int, str]
    cmdlines: dict[int, str]
    fileless_pids: tuple[int, ...]
    io_uring_pids: tuple[int, ...]
    captured_elf_vault_paths: dict[int, str]


@dataclass(frozen=True)
class ContainmentRecord:
    incident_id: str
    response_level: ResponseLevel
    backend: str
    latency_ms: float
    affected_pids: tuple[int, ...]
    skipped_esys_pids: tuple[int, ...]
    evidence: EvidenceSnapshot | None = None
    cgroup_path: str | None = None


@dataclass(frozen=True)
class RestoreProof:
    proof_id: str
    incident_id: str
    created_at: int
    operation: str
    target_path: str
    pre_heal_sha256: str | None
    restored_sha256: str | None
    undo_vault_path: str | None
    mode: int
    binding_sha256: str


class AuditLedgerProtocol(Protocol):
    """Minimal audit ledger contract consumed by persistence and shadow modules."""

    def add(self, action: str, actor: str, **fields: Any) -> str: ...

    def record_proof(self, proof: RestoreProof, actor: str = "immune") -> None: ...

    def mark_applied(self, proof: RestoreProof) -> None: ...

    def claim_undo(self, proof: RestoreProof) -> None: ...


@dataclass(frozen=True)
class RollbackReport:
    incident_id: str
    backend: ShadowBackend
    restored_files: tuple[str, ...]
    skipped_untainted_files: tuple[str, ...]
    conflict_files: tuple[str, ...]
    failed_files: dict[str, str]
    proofs: tuple[RestoreProof, ...]
    elapsed_ms: float


@dataclass(frozen=True)
class PersistHealReport:
    incident_id: str
    vectors_scanned: int
    removed_rogue_files: tuple[str, ...]
    hunk_reverted_files: tuple[str, ...]
    benign_hunks_preserved: int
    malicious_hunks_removed: int
    immutable_flags_cleared: tuple[str, ...]
    bind_mounts_flagged: tuple[str, ...]
    failed_targets: dict[str, str]
    proofs: tuple[RestoreProof, ...]
    elapsed_ms: float


@dataclass(frozen=True)
class VerifyFinding:
    code: str
    severity: TrustLevel
    detail: str
    artifact: str | None = None


@dataclass(frozen=True)
class VerificationReport:
    incident_id: str
    verdict: VerifyVerdict
    effective_trust_level: TrustLevel
    cgroup_empty: bool
    survivor_pids: tuple[int, ...]
    persistence_residuals: tuple[str, ...]
    findings: tuple[VerifyFinding, ...]
    elapsed_ms: float


@dataclass(frozen=True)
class UndoReceipt:
    incident_id: str
    proof_ids: tuple[str, ...]
    restored_count: int
    verified_sha256_matches: int
    failed: dict[str, str]


@dataclass(frozen=True)
class HealIncidentReport:
    incident_id: str
    status: HealStatus
    trust_level: TrustLevel
    final_response: ResponseLevel
    containment: ContainmentRecord | None
    rollback: RollbackReport | None
    persist_heal: PersistHealReport | None
    verification: VerificationReport | None
    proof_ids: tuple[str, ...]
    m5_manifest_path: str | None = None
    total_elapsed_ms: float = 0.0


# ---------------------------------------------------------------------------
# Canonical JSON, Proof Binding, and Private Vault Helpers
# ---------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_proof_binding(
    *,
    proof_id: str,
    incident_id: str,
    created_at: int,
    operation: str,
    target_path: str,
    pre_heal_sha256: str | None,
    restored_sha256: str | None,
    undo_vault_path: str | None,
    mode: int,
) -> str:
    body = {
        "schema_version": 1,
        "proof_id": proof_id,
        "incident_id": incident_id,
        "created_at": int(created_at),
        "operation": operation,
        "target_path": target_path,
        "pre_heal_sha256": pre_heal_sha256,
        "restored_sha256": restored_sha256,
        "undo_vault_path": undo_vault_path,
        "mode": int(mode),
    }
    return sha256_bytes(canonical_json(body).encode("ascii"))


def proof_to_dict(proof: RestoreProof) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "proof_id": proof.proof_id,
        "incident_id": proof.incident_id,
        "created_at": int(proof.created_at),
        "operation": proof.operation,
        "target_path": proof.target_path,
        "pre_heal_sha256": proof.pre_heal_sha256,
        "restored_sha256": proof.restored_sha256,
        "undo_vault_path": proof.undo_vault_path,
        "mode": int(proof.mode),
        "binding_sha256": proof.binding_sha256,
    }


def verify_proof_binding(proof: RestoreProof) -> bool:
    expected = compute_proof_binding(
        proof_id=proof.proof_id,
        incident_id=proof.incident_id,
        created_at=proof.created_at,
        operation=proof.operation,
        target_path=proof.target_path,
        pre_heal_sha256=proof.pre_heal_sha256,
        restored_sha256=proof.restored_sha256,
        undo_vault_path=proof.undo_vault_path,
        mode=proof.mode,
    )
    return expected == proof.binding_sha256


def ensure_private_dir(path: Path) -> Path:
    """Create a 0700 directory safely without following symlinks or path-based chmod."""
    path = Path(path)
    if path.is_symlink():
        raise HISymlinkError(HIErr.SYMLINK, f"Refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise HISymlinkError(HIErr.SYMLINK, f"Unsafe or non-directory path: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise HIPermissionError(HIErr.PERM, f"Directory not owned by caller: {path}")
        if stat.S_IMODE(st.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


# ---------------------------------------------------------------------------
# Strict ctypes Wrapper around libhi_core.so
# ---------------------------------------------------------------------------
def _encode_path(path: str | os.PathLike[str], name: str = "path") -> bytes:
    raw = os.fsencode(path)
    if not raw or len(raw) >= HI_MAX_PATH or b"\x00" in raw:
        raise HIError(HIErr.EINVAL, f"Invalid {name}: length={len(raw)}")
    return raw


def _default_hi_core_path(here: Path | None = None) -> Path:
    base = (Path(__file__).resolve().parent if here is None else here)
    direct = base / "libhi_core.so"
    if direct.is_file() and not direct.is_symlink():
        return direct
    for root in (base, base.parent.parent if base.parent.name == "src" else base):
        cand = root / "prebuilt" / "libhi_core.so"
        if cand.is_file() and not cand.is_symlink():
            return cand
    return direct


def _open_verified_shared_lib(lib_path: Path) -> ctypes.CDLL:
    """Verify libhi_core.so ownership/mode/non-symlink invariants and dlopen via /proc/self/fd."""
    if not lib_path.is_absolute() or ".." in lib_path.parts:
        raise HIBoundaryError(HIErr.BOUNDARY, f"libhi_core.so path must be absolute: {lib_path}")
    is_root = os.geteuid() == 0
    trusted_uids = (0,) if is_root else (0, os.getuid())
    cur = Path("/")
    for part in lib_path.parts[1:-1]:
        cur = cur / part
        try:
            dst = os.lstat(cur)
        except OSError as exc:
            raise HIError(HIErr.NOENT, f"Missing library ancestor {cur}") from exc
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            raise HISymlinkError(HIErr.SYMLINK, f"Unsafe library ancestor {cur}")
        if is_root:
            if dst.st_uid != 0 or ((dst.st_mode & 0o022) != 0 and not (dst.st_mode & stat.S_ISVTX)):
                raise HIPermissionError(HIErr.PERM, f"Writable library ancestor {cur}")
        else:
            if (dst.st_mode & 0o002) != 0 and not (dst.st_mode & stat.S_ISVTX):
                raise HIPermissionError(HIErr.PERM, f"World-writable library ancestor {cur}")
            if (dst.st_mode & 0o020) != 0 and not (dst.st_mode & stat.S_ISVTX):
                # Allow Linux user-private-group (0775 self:self) under unprivileged checkouts only.
                if dst.st_uid != os.getuid() or dst.st_gid != os.getegid():
                    raise HIPermissionError(HIErr.PERM, f"Group-writable library ancestor {cur}")
    try:
        fd = os.open(lib_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise HISymlinkError(HIErr.SYMLINK, f"Refusing unsafe libhi_core.so: {lib_path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise HISymlinkError(HIErr.SYMLINK, f"libhi_core.so must be single-link regular file: {lib_path}")
        if st.st_uid not in trusted_uids or (st.st_mode & 0o022) != 0:
            raise HIPermissionError(HIErr.PERM, f"Unsafe libhi_core.so owner/mode: {lib_path}")
        return ctypes.CDLL(f"/proc/self/fd/{fd}", use_errno=True)
    finally:
        os.close(fd)


class HICore:
    """Thread-safe typed wrapper around libhi_core.so."""

    def __init__(self, lib_path: Path | None = None) -> None:
        if lib_path is None:
            lib_path = _default_hi_core_path()
        self.lib_path = Path(lib_path)
        self._lib = _open_verified_shared_lib(self.lib_path)
        self._bind_signatures()
        ver = self._lib.hi_abi_version()
        if ver != HI_ABI_VERSION:
            raise HIError(
                HIErr.CORRUPT,
                f"ABI version mismatch: expected {HI_ABI_VERSION}, got {ver}",
            )

    def _bind_signatures(self) -> None:
        lib = self._lib

        lib.hi_abi_version.argtypes = []
        lib.hi_abi_version.restype = ctypes.c_uint32

        lib.hi_err_str.argtypes = [ctypes.c_int32]
        lib.hi_err_str.restype = ctypes.c_char_p

        lib.hi_open_nosymlink.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.c_int32, ctypes.c_uint32
        ]
        lib.hi_open_nosymlink.restype = ctypes.c_int32

        lib.hi_stat_nosymlink.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(HIFileId)
        ]
        lib.hi_stat_nosymlink.restype = ctypes.c_int32

        lib.hi_sha256_fd.argtypes = [
            ctypes.c_int32, ctypes.c_uint64, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint64)
        ]
        lib.hi_sha256_fd.restype = ctypes.c_int32

        lib.hi_sha256_path.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.c_uint64,
            ctypes.c_char_p, ctypes.POINTER(HIFileId)
        ]
        lib.hi_sha256_path.restype = ctypes.c_int32

        lib.hi_copy_file_safe.argtypes = [
            ctypes.c_int32, ctypes.c_char_p,
            ctypes.c_int32, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32,
            ctypes.POINTER(HICopyResult),
        ]
        lib.hi_copy_file_safe.restype = ctypes.c_int32

        lib.hi_atomic_replace_file.argtypes = [
            ctypes.c_int32, ctypes.c_char_p,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_uint32,
            ctypes.POINTER(HIFileId), ctypes.c_char_p,
        ]
        lib.hi_atomic_replace_file.restype = ctypes.c_int32

        lib.hi_unlink_nosymlink.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.c_int32, ctypes.POINTER(HIFileId)
        ]
        lib.hi_unlink_nosymlink.restype = ctypes.c_int32

        lib.hi_chmod_nosymlink.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.c_uint32
        ]
        lib.hi_chmod_nosymlink.restype = ctypes.c_int32

        lib.hi_get_file_flags.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)
        ]
        lib.hi_get_file_flags.restype = ctypes.c_int32

        lib.hi_clear_immutable.argtypes = [
            ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)
        ]
        lib.hi_clear_immutable.restype = ctypes.c_int32

        lib.hi_is_esys_pid.argtypes = [ctypes.c_int32, ctypes.c_char_p]
        lib.hi_is_esys_pid.restype = ctypes.c_int32

        lib.hi_pidfd_signal.argtypes = [
            ctypes.c_int32, ctypes.c_int32, ctypes.c_uint64, ctypes.c_char_p
        ]
        lib.hi_pidfd_signal.restype = ctypes.c_int32

        lib.hi_kill_group_antirespawn.argtypes = [
            ctypes.POINTER(ctypes.c_int32), ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_char_p, ctypes.POINTER(HIKillResult),
        ]
        lib.hi_kill_group_antirespawn.restype = ctypes.c_int32

        lib.hi_cgroup_is_protected.argtypes = [ctypes.c_char_p]
        lib.hi_cgroup_is_protected.restype = ctypes.c_int32

        lib.hi_cgroup_throttle.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64]
        lib.hi_cgroup_throttle.restype = ctypes.c_int32

        lib.hi_cgroup_freeze.argtypes = [ctypes.c_char_p, ctypes.c_int32]
        lib.hi_cgroup_freeze.restype = ctypes.c_int32

        lib.hi_cgroup_kill.argtypes = [ctypes.c_char_p]
        lib.hi_cgroup_kill.restype = ctypes.c_int32

        lib.hi_cgroup_populated.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_int32)]
        lib.hi_cgroup_populated.restype = ctypes.c_int32

        lib.hi_cgroup_is_empty.argtypes = [ctypes.c_char_p]
        lib.hi_cgroup_is_empty.restype = ctypes.c_int32

    # --- Public Pythonic methods ---
    def abi_version(self) -> int:
        return int(self._lib.hi_abi_version())

    def err_str(self, code: int) -> str:
        raw = self._lib.hi_err_str(int(code))
        return raw.decode("ascii", errors="replace") if raw else "HI_ERR_UNKNOWN"

    def open_nosymlink(
        self,
        path: str | os.PathLike[str],
        flags: int = os.O_RDONLY | os.O_NONBLOCK,
        mode: int = 0,
        root_fd: int = -1,
    ) -> int:
        bpath = _encode_path(path)
        if not (0 <= mode <= 0o7777):
            raise HIError(HIErr.EINVAL, f"Invalid mode: {mode:#o}")
        rc = int(self._lib.hi_open_nosymlink(int(root_fd), bpath, int(flags), int(mode)))
        raise_for_code(rc, f"open_nosymlink({path})")
        return rc

    def stat_nosymlink(
        self, path: str | os.PathLike[str], root_fd: int = -1
    ) -> HIFileId:
        bpath = _encode_path(path)
        fid = HIFileId()
        rc = int(self._lib.hi_stat_nosymlink(int(root_fd), bpath, ctypes.byref(fid)))
        raise_for_code(rc, f"stat_nosymlink({path})")
        return fid

    def sha256_fd(self, fd: int, max_bytes: int = HI_MAX_FILE_BYTES) -> tuple[str, int]:
        if fd < 0 or max_bytes < 0 or max_bytes > HI_MAX_FILE_BYTES:
            raise HIError(HIErr.EINVAL, "Invalid fd or max_bytes")
        hex_buf = ctypes.create_string_buffer(HI_SHA256_HEX_LEN)
        out_bytes = ctypes.c_uint64(0)
        rc = int(
            self._lib.hi_sha256_fd(
                int(fd), int(max_bytes), hex_buf, ctypes.byref(out_bytes)
            )
        )
        raise_for_code(rc, f"sha256_fd({fd})")
        return hex_buf.value.decode("ascii"), int(out_bytes.value)

    def sha256_path(
        self,
        path: str | os.PathLike[str],
        max_bytes: int = HI_MAX_FILE_BYTES,
        root_fd: int = -1,
    ) -> tuple[str, HIFileId]:
        bpath = _encode_path(path)
        if max_bytes < 0 or max_bytes > HI_MAX_FILE_BYTES:
            raise HIError(HIErr.EINVAL, "Invalid max_bytes")
        hex_buf = ctypes.create_string_buffer(HI_SHA256_HEX_LEN)
        fid = HIFileId()
        rc = int(
            self._lib.hi_sha256_path(
                int(root_fd), bpath, int(max_bytes), hex_buf, ctypes.byref(fid)
            )
        )
        raise_for_code(rc, f"sha256_path({path})")
        return hex_buf.value.decode("ascii"), fid

    def copy_file_safe(
        self,
        src_path: str | os.PathLike[str],
        dst_path: str | os.PathLike[str],
        *,
        src_root_fd: int = -1,
        dst_root_fd: int = -1,
        dst_mode: int = 0o400,
        max_bytes: int = HI_MAX_FILE_BYTES,
        flags: int = HI_COPY_PREFER_FICLONE | HI_COPY_FSYNC,
    ) -> HICopyResult:
        bsrc = _encode_path(src_path, "src_path")
        bdst = _encode_path(dst_path, "dst_path")
        if not (0 <= dst_mode <= 0o7777):
            raise HIError(HIErr.EINVAL, f"Invalid dst_mode: {dst_mode:#o}")
        if max_bytes < 0 or max_bytes > HI_MAX_FILE_BYTES:
            raise HIError(HIErr.EINVAL, f"Invalid max_bytes: {max_bytes}")
        res = HICopyResult()
        rc = int(
            self._lib.hi_copy_file_safe(
                int(src_root_fd),
                bsrc,
                int(dst_root_fd),
                bdst,
                int(dst_mode),
                int(max_bytes),
                int(flags),
                ctypes.byref(res),
            )
        )
        raise_for_code(rc, f"copy_file_safe({src_path} -> {dst_path})")
        return res

    def atomic_replace_file(
        self,
        target_path: str | os.PathLike[str],
        data: bytes,
        *,
        root_fd: int = -1,
        mode: int = 0o600,
        flags: int = HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
        expected_id: HIFileId | None = None,
    ) -> str:
        btarget = _encode_path(target_path, "target_path")
        if not isinstance(data, (bytes, bytearray)):
            raise HIError(HIErr.EINVAL, "data must be bytes")
        if len(data) > HI_MAX_FILE_BYTES:
            raise HIError(HIErr.QUOTA, f"data exceeds HI_MAX_FILE_BYTES: {len(data)}")
        if not (0 <= mode <= 0o7777):
            raise HIError(HIErr.EINVAL, f"Invalid mode: {mode:#o}")
        raw = bytes(data)
        buf = ctypes.create_string_buffer(raw, len(raw)) if raw else None
        buf_ptr = ctypes.cast(buf, ctypes.c_void_p) if buf is not None else ctypes.c_void_p(0)
        exp_ptr = ctypes.byref(expected_id) if expected_id is not None else None
        out_sha = ctypes.create_string_buffer(HI_SHA256_HEX_LEN)
        rc = int(
            self._lib.hi_atomic_replace_file(
                int(root_fd),
                btarget,
                buf_ptr,
                len(raw),
                int(mode),
                int(flags),
                exp_ptr,
                out_sha,
            )
        )
        raise_for_code(rc, f"atomic_replace_file({target_path})")
        return out_sha.value.decode("ascii")

    def unlink_nosymlink(
        self,
        target_path: str | os.PathLike[str],
        *,
        root_fd: int = -1,
        allow_symlink: bool = False,
        expected_id: HIFileId | None = None,
    ) -> None:
        btarget = _encode_path(target_path, "target_path")
        exp_ptr = ctypes.byref(expected_id) if expected_id is not None else None
        rc = int(
            self._lib.hi_unlink_nosymlink(
                int(root_fd), btarget, 1 if allow_symlink else 0, exp_ptr
            )
        )
        raise_for_code(rc, f"unlink_nosymlink({target_path})")

    def chmod_nosymlink(
        self,
        target_path: str | os.PathLike[str],
        mode: int,
        *,
        root_fd: int = -1,
    ) -> None:
        btarget = _encode_path(target_path, "target_path")
        if not (0 <= mode <= 0o7777):
            raise HIError(HIErr.EINVAL, f"Invalid mode: {mode:#o}")
        rc = int(self._lib.hi_chmod_nosymlink(int(root_fd), btarget, int(mode)))
        raise_for_code(rc, f"chmod_nosymlink({target_path})")

    def get_file_flags(
        self, path: str | os.PathLike[str], root_fd: int = -1
    ) -> int:
        bpath = _encode_path(path)
        out = ctypes.c_uint32(0)
        rc = int(self._lib.hi_get_file_flags(int(root_fd), bpath, ctypes.byref(out)))
        raise_for_code(rc, f"get_file_flags({path})")
        return int(out.value)

    def clear_immutable(
        self, path: str | os.PathLike[str], root_fd: int = -1
    ) -> int:
        bpath = _encode_path(path)
        prev = ctypes.c_uint32(0)
        rc = int(self._lib.hi_clear_immutable(int(root_fd), bpath, ctypes.byref(prev)))
        raise_for_code(rc, f"clear_immutable({path})")
        return int(prev.value)

    def is_esys_pid(
        self, pid: int, proc_root: str | os.PathLike[str] = "/proc"
    ) -> bool:
        bproc = _encode_path(proc_root, "proc_root")
        rc = int(self._lib.hi_is_esys_pid(int(pid), bproc))
        if rc == int(HIErr.NOENT):
            return False
        raise_for_code(rc, f"is_esys_pid({pid})")
        return rc == 1

    def pidfd_signal(
        self,
        pid: int,
        sig: int,
        expected_starttime_ticks: int = 0,
        proc_root: str | os.PathLike[str] = "/proc",
    ) -> None:
        if not (0 < pid <= 0x7FFFFFFF) or not (0 <= sig <= 64):
            raise HIError(HIErr.EINVAL, f"Invalid pid={pid} or sig={sig}")
        if not (0 <= expected_starttime_ticks < (1 << 64)):
            raise HIError(HIErr.EINVAL, f"Invalid expected_starttime_ticks={expected_starttime_ticks}")
        bproc = _encode_path(proc_root, "proc_root")
        rc = int(
            self._lib.hi_pidfd_signal(
                int(pid), int(sig), int(expected_starttime_ticks), bproc
            )
        )
        raise_for_code(rc, f"pidfd_signal(pid={pid}, sig={sig})")

    def kill_group_antirespawn(
        self,
        seed_pids: Sequence[int],
        *,
        stop_only: bool = False,
        max_rounds: int = 64,
        proc_root: str | os.PathLike[str] = "/proc",
    ) -> HIKillResult:
        if not seed_pids or len(seed_pids) > HI_MAX_PIDS:
            raise HIError(HIErr.EINVAL, f"Invalid seed_pids count: {len(seed_pids)}")
        if any(type(p) is bool or not (0 < int(p) <= 0x7FFFFFFF) for p in seed_pids):
            raise HIError(HIErr.EINVAL, "seed_pids entries must be in 1..2147483647")
        if not (0 <= int(max_rounds) <= 512):
            raise HIError(HIErr.EINVAL, f"Invalid max_rounds: {max_rounds}")
        bproc = _encode_path(proc_root, "proc_root")
        arr = (ctypes.c_int32 * len(seed_pids))(*(int(p) for p in seed_pids))
        res = HIKillResult()
        flags = HI_KILL_STOP_ONLY if stop_only else 0
        rc = int(
            self._lib.hi_kill_group_antirespawn(
                arr, len(seed_pids), int(flags), int(max_rounds), bproc, ctypes.byref(res)
            )
        )
        raise_for_code(rc, "kill_group_antirespawn")
        return res

    def cgroup_is_protected(self, cgroup_dir: str | os.PathLike[str]) -> bool:
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        rc = int(self._lib.hi_cgroup_is_protected(bcg))
        raise_for_code(rc, f"cgroup_is_protected({cgroup_dir})")
        return rc == 1

    def cgroup_throttle(
        self,
        cgroup_dir: str | os.PathLike[str],
        cpu_quota_us: int,
        cpu_period_us: int = 100000,
    ) -> None:
        if not (0 <= int(cpu_quota_us) < (1 << 64)) or not (0 < int(cpu_period_us) < (1 << 64)):
            raise HIError(HIErr.EINVAL, "cpu_quota_us/cpu_period_us out of uint64 range")
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        rc = int(
            self._lib.hi_cgroup_throttle(bcg, int(cpu_quota_us), int(cpu_period_us))
        )
        raise_for_code(rc, f"cgroup_throttle({cgroup_dir})")

    def cgroup_freeze(
        self, cgroup_dir: str | os.PathLike[str], freeze: bool
    ) -> None:
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        rc = int(self._lib.hi_cgroup_freeze(bcg, 1 if freeze else 0))
        raise_for_code(rc, f"cgroup_freeze({cgroup_dir}, {freeze})")

    def cgroup_kill(self, cgroup_dir: str | os.PathLike[str]) -> None:
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        rc = int(self._lib.hi_cgroup_kill(bcg))
        raise_for_code(rc, f"cgroup_kill({cgroup_dir})")

    def cgroup_populated(self, cgroup_dir: str | os.PathLike[str]) -> bool:
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        out = ctypes.c_int32(-1)
        rc = int(self._lib.hi_cgroup_populated(bcg, ctypes.byref(out)))
        raise_for_code(rc, f"cgroup_populated({cgroup_dir})")
        return out.value != 0

    def cgroup_is_empty(self, cgroup_dir: str | os.PathLike[str]) -> bool:
        bcg = _encode_path(cgroup_dir, "cgroup_dir")
        rc = int(self._lib.hi_cgroup_is_empty(bcg))
        raise_for_code(rc, f"cgroup_is_empty({cgroup_dir})")
        return rc == 1


_DEFAULT_CORE: HICore | None = None
_DEFAULT_CORE_LOCK = threading.Lock()


def get_core(lib_path: Path | None = None) -> HICore:
    global _DEFAULT_CORE
    if lib_path is not None:
        return HICore(lib_path)
    with _DEFAULT_CORE_LOCK:
        if _DEFAULT_CORE is None:
            _DEFAULT_CORE = HICore()
        return _DEFAULT_CORE
