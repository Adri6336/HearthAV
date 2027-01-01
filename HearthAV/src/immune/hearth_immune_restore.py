# SPDX-License-Identifier: GPL-2.0-only
"""Conditional restoration of document and startup files from the private undo vault."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
from typing import Iterator

try:
    from .hi_bindings import (
        HI_MAX_FILE_BYTES, HI_REPLACE_CHECK_STAMP, HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK, AuditLedgerProtocol, HICore, HIErr, HIError,
        HIFileId, HINoEntError, RestoreProof, verify_proof_binding,
    )
except ImportError:
    from hi_bindings import (
        HI_MAX_FILE_BYTES, HI_REPLACE_CHECK_STAMP, HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK, AuditLedgerProtocol, HICore, HIErr, HIError,
        HIFileId, HINoEntError, RestoreProof, verify_proof_binding,
    )


_FLAGS = HI_REPLACE_CHECK_STAMP | HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR
_SUFFIXES = {
    "shadow_rollback": (".undo",),
    "persist_quarantine": (".rogue", ".symlink"),
    "persist_revert": (".preheal",),
}


def link_identity(st: os.stat_result) -> HIFileId:
    """Build the native unlink guard for the link itself, without following it."""
    if not stat.S_ISLNK(st.st_mode) or st.st_nlink != 1:
        raise HIError(HIErr.TOCTOU, "unexpected link identity")
    ctime, ctime_ns = divmod(st.st_ctime_ns, 1_000_000_000)
    mtime, mtime_ns = divmod(st.st_mtime_ns, 1_000_000_000)
    return HIFileId(
        dev=st.st_dev, ino=st.st_ino, size=st.st_size, mode=st.st_mode,
        uid=st.st_uid, gid=st.st_gid, nlink=st.st_nlink,
        ctime_sec=ctime, ctime_nsec=ctime_ns, mtime_sec=mtime, mtime_nsec=mtime_ns,
    )


def matches_version(identity: HIFileId, st: os.stat_result) -> bool:
    """Compare a native file identity with a pinned descriptor or no-follow stat."""
    return (
        (identity.dev, identity.ino, identity.mode, identity.size, identity.nlink)
        == (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_nlink)
        and (identity.uid, identity.gid) == (st.st_uid, st.st_gid)
        and (identity.ctime_sec, identity.ctime_nsec) == divmod(st.st_ctime_ns, 1_000_000_000)
        and (identity.mtime_sec, identity.mtime_nsec) == divmod(st.st_mtime_ns, 1_000_000_000)
    )


def checked_target(
    core: HICore, target: Path, digest: str | None, *, mode: int | None = None,
    expected: HIFileId | None = None,
) -> HIFileId:
    """Prove absence or recheck the exact bytes and identity expected by this operation."""
    try:
        current = core.stat_nosymlink(target)
    except HINoEntError:
        if digest is None and expected is None:
            # Absence requires a no-replace publication, even if a concurrent
            # save happens after this check and while the copy is staged.
            return HIFileId()
        raise
    if digest is None or not stat.S_ISREG(current.mode) or current.nlink != 1:
        raise HIError(HIErr.TOCTOU, "unexpected recovery target")
    if mode is not None and (stat.S_IMODE(current.mode) & 0o777) != (mode & 0o777):
        raise HIError(HIErr.TOCTOU, "recovery target permissions changed")
    actual, hashed = core.sha256_path(target)
    st = os.lstat(target)
    if (actual != digest or not matches_version(current, st) or not matches_version(hashed, st)
            or (expected is not None and not matches_version(expected, st))):
        raise HIError(HIErr.TOCTOU, "recovery target changed")
    return hashed


@contextmanager
def _writable_parent(core: HICore, target: Path) -> Iterator[int]:
    """Pin a writable parent directory without widening its permissions."""
    parent = core.open_nosymlink(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if (os.fstatvfs(parent).f_flag & os.ST_RDONLY or not os.fstat(parent).st_mode & 0o222
                or not os.access(".", os.W_OK | os.X_OK, dir_fd=parent, effective_ids=True)):
            raise HIError(HIErr.PERM, "read-only recovery directory")
        yield parent
    finally:
        os.close(parent)


@contextmanager
def _recovery_stage(parent: int) -> Iterator[int]:
    """Check anonymous files and the descriptor path required to publish them."""
    if not hasattr(os, "O_TMPFILE"):
        raise HIError(HIErr.NOSUPP, "unnamed recovery files unavailable")
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=parent)
    try:
        if not os.path.samestat(os.fstat(fd), os.stat(f"/proc/self/fd/{fd}")):
            raise HIError(HIErr.TOCTOU, "recovery descriptor changed")
        yield fd
    finally:
        os.close(fd)


def check_repair_parent(core: HICore, target: Path, *, require_staging: bool = False) -> None:
    """Check directory permissions and, before removing a regular file, undo support."""
    with _writable_parent(core, target) as parent:
        if require_staging:
            with _recovery_stage(parent):
                return


def check_absent_restore(core: HICore, target: Path) -> None:
    """A mount without anonymous staging must keep the original regular file."""
    check_repair_parent(core, target, require_staging=True)


def _publish_absent(core: HICore, target: Path, data: bytes, mode: int) -> str:
    """Stage privately and publish with linkat, which never replaces an existing name."""
    if len(data) > HI_MAX_FILE_BYTES or not 0 <= mode <= 0o7777:
        raise HIError(HIErr.EINVAL, "invalid recovery copy")
    with _writable_parent(core, target) as parent, _recovery_stage(parent) as fd:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise HIError(HIErr.IO, "short recovery write")
            view = view[n:]
        os.fchmod(fd, mode & 0o777)
        os.fsync(fd)
        digest, size = core.sha256_fd(fd)
        if size != len(data) or digest != hashlib.sha256(data).hexdigest():
            raise HIError(HIErr.CORRUPT, "staged recovery copy changed")
        try:
            os.link(f"/proc/self/fd/{fd}", target.name, dst_dir_fd=parent, follow_symlinks=True)
        except FileExistsError as exc:
            raise HIError(HIErr.TOCTOU, "recovery name already exists") from exc
        os.fsync(parent)
        return digest


def replace_version(
    core: HICore, target: Path, data: bytes, mode: int, identity: HIFileId,
) -> str:
    """Never truncate in place when a mount or read-only parent prevents atomic replacement."""
    if identity.ino == 0:
        return _publish_absent(core, target, data, mode)
    return core.atomic_replace_file(target, data, mode=mode, flags=_FLAGS, expected_id=identity)


def _undo_bytes(core: HICore, root: Path, proof: RestoreProof) -> tuple[bytes, str]:
    path = Path(proof.undo_vault_path or "")
    suffix = path.suffix
    if (suffix not in _SUFFIXES.get(proof.operation, ()) or path.parent != root
            or path.name != proof.proof_id + suffix):
        raise HIError(HIErr.CORRUPT, "invalid undo copy name")
    fd = core.open_nosymlink(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > HI_MAX_FILE_BYTES
                or st.st_uid != os.getuid() or st.st_mode & 0o077):
            raise HIError(HIErr.CORRUPT, "unsafe undo copy")
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(st.st_size + 1)
    finally:
        os.close(fd)
    if len(data) != st.st_size or hashlib.sha256(data).hexdigest() != proof.pre_heal_sha256:
        raise HIError(HIErr.CORRUPT, "changed undo copy")
    return data, suffix


def _undo_one(
    core: HICore, root: Path, proof: RestoreProof, ledger: AuditLedgerProtocol | None,
) -> bool:
    target = Path(proof.target_path)
    if not target.is_absolute() or ".." in target.parts:
        return False
    if proof.pre_heal_sha256 is None:
        # A rollback recreated a previously absent document. Never unlink
        # a file that the user edited after the recovery.
        if proof.operation != "shadow_rollback" or not proof.restored_sha256:
            return False
        version = checked_target(core, target, proof.restored_sha256, mode=proof.mode)
        if ledger is not None:
            check_repair_parent(core, target)
            ledger.claim_undo(proof)
        core.unlink_nosymlink(target, expected_id=version)
        return True
    data, suffix = _undo_bytes(core, root, proof)
    version = checked_target(core, target, proof.restored_sha256, mode=proof.mode)
    if suffix == ".symlink":
        if proof.restored_sha256 is not None:
            return False
        with _writable_parent(core, target) as parent:
            # symlinkat fails on any existing name, including a dangling link.
            if ledger is not None:
                ledger.claim_undo(proof)
            os.symlink(os.fsdecode(data), target.name, dir_fd=parent)
            os.fsync(parent)
        return True
    if ledger is not None:
        # A changed mount can prevent undo. Leave the reservation available
        # for a later attempt if publication is already known to be impossible.
        check_repair_parent(core, target, require_staging=version.ino == 0)
        ledger.claim_undo(proof)
    digest = replace_version(core, target, data, proof.mode, version)
    return digest == proof.pre_heal_sha256


def undo_proof(
    core: HICore, root: Path, proof: RestoreProof, ledger: AuditLedgerProtocol | None,
) -> bool:
    """Consume an undo copy only while the recorded recovery result is still current."""
    try:
        if not verify_proof_binding(proof) or not _undo_one(core, root, proof, ledger):
            return False
        if ledger is not None:
            ledger.add(
                "immune_undone", "user", incident_id=proof.incident_id, proof_id=proof.proof_id,
                target_path=proof.target_path, verified_sha256=proof.pre_heal_sha256,
            )
        return True
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return False
