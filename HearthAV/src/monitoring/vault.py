# SPDX-License-Identifier: GPL-2.0-only
"""Explicit, hash-bound isolation of a single file on the same filesystem."""
from contextlib import closing, contextmanager, ExitStack, suppress
import ctypes
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
import events
import intake_policy
import guard
import ledger
import mountpolicy
import scanner
from preservation import mount, PIN, NEW, opened, user as _require_user

from scanner import HOME, STATE, HERE, LIMIT, digest, pinned, regular, stamp

VAULT = STATE / "quarantine"
# Keep exclusive creation, with read access on this descriptor to verify
# incomplete writes before considering the private record for cleanup.
NEW_RECORD = (NEW & ~os.O_WRONLY) | os.O_RDWR
MISSING_PROOF = ("Missing quarantine proof. Keep the file closed. "
                 "Check the original location, quarantine and Activity.")


def _same_mount(fd, ident):
    if mount(fd) != ident:
        raise ValueError("Quarantine requires the original file and vault on the same mount")


class _UnconfirmedMove(RuntimeError):
    """The no-overwrite rename succeeded. Never discard the prepared proof."""


def _moved_as_expected(before, after, mode):
    # Rename and chmod change ctime. Neither should change file contents,
    # ownership, link count or the requested file mode.
    return (os.path.samestat(before, after) and stat.S_ISREG(after.st_mode)
            and stat.S_IMODE(after.st_mode) == mode and after.st_nlink == 1
            and after.st_uid == before.st_uid and after.st_gid == before.st_gid
            and after.st_size == before.st_size and after.st_mtime_ns == before.st_mtime_ns)


def _verify_move(path, fd, before, mode, ident):
    """Recheck the published path after syncing both parents, before journal success."""
    node = pinned(path)
    try:
        _same_mount(node, ident)
        observed = os.fstat(node)
        if not _moved_as_expected(before, observed, mode) or stamp(observed) != stamp(os.fstat(fd)):
            raise _UnconfirmedMove("File changed during the move. Check both locations and quarantine.")
    finally:
        os.close(node)


_SYS_RENAMEAT2 = {
    "x86_64": 316,
    "aarch64": 276,
    "riscv64": 276,
    "ppc64le": 357,
}


def _renameat2():
    """A replacing rename is never a fallback for an unavailable no-overwrite move."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is not None:
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        return rename
    nr = _SYS_RENAMEAT2.get(os.uname().machine)
    syscall = getattr(libc, "syscall", None)
    if nr is None or syscall is None:
        raise OSError(errno.ENOSYS, "Quarantine and restore require renameat2 support.")
    syscall.argtypes = [
        ctypes.c_long,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    syscall.restype = ctypes.c_long
    return lambda olddirfd, oldpath, newdirfd, newpath, flags: int(
        syscall(nr, olddirfd, oldpath, newdirfd, newpath, flags)
    )


@contextmanager
def move_once(source, destination, identity, ident, *, managed, destination_fd=None):
    """Pin both parents through a no-overwrite rename, file update and directory sync."""
    left = pinned(source.parent)
    try:
        right = pinned(destination.parent) if destination_fd is None else os.dup(destination_fd)
        try:
            if managed and mountpolicy.verify() != ident:
                raise ValueError(mountpolicy.UNSAFE)
            _same_mount(left, ident)
            _same_mount(right, ident)
            if not stat.S_ISDIR(os.fstat(left).st_mode) or not stat.S_ISDIR(os.fstat(right).st_mode):
                raise ValueError("unsafe directory")
            if (os.readlink(f"/proc/self/fd/{left}") != str(source.parent)
                    or os.readlink(f"/proc/self/fd/{right}") != str(destination.parent)):
                raise ValueError("quarantine directory changed")
            rename = _renameat2()
            src_name, dest_name = os.fsencode(source.name), os.fsencode(destination.name)
            # Acquire syncable descriptors before the rename. A parent that
            # cannot be opened for reading must fail while the file is in place.
            flags = os.O_RDONLY | os.O_DIRECTORY
            with opened(".", flags, left) as origin, opened(".", flags, right) as target:
                # Linux renameat2 cannot atomically require a particular source inode.
                src = os.stat(src_name, dir_fd=left, follow_symlinks=False)
                if stamp(src) != stamp(identity):
                    raise ValueError("source changed")
                if rename(left, src_name, right, dest_name, 1):
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err))
                try:
                    dest = os.stat(dest_name, dir_fd=right, follow_symlinks=False)
                except OSError as exc:
                    raise _UnconfirmedMove("File moved but could not be verified. Review both locations.") from exc
                if not _moved_as_expected(identity, dest, stat.S_IMODE(identity.st_mode)):
                    raise _UnconfirmedMove("File changed during the move. Check both locations and quarantine.")
                yield dest, left
                os.fsync(target)
                os.fsync(origin)
        finally:
            os.close(right)
    finally:
        os.close(left)


def _apply_mode(fd, mode):
    os.fchmod(fd, mode)
    if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
        raise PermissionError("The filesystem did not apply the requested permissions.")
    os.fsync(fd)


def home_path(path, *, restoring=False):
    path = Path(os.path.abspath(path))
    if path.is_relative_to(mountpolicy.BASE):
        if (mountpolicy.downloads() in path.parents
                and (restoring or scanner.response_root() == mountpolicy.downloads())):
            return path
        raise ValueError(mountpolicy.UNSAFE)
    if HOME not in path.parents or STATE in path.parents or HERE in path.parents:
        raise ValueError("choose a file in your home outside HearthAV or the verified Downloads folder")
    return path


@contextmanager
def audited(key, actor, operation):
    if actor not in ("gui", "cli", "automatic") or not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid quarantine request")
    item = ledger.digest(key)
    with closing(events.Log()) as log:
        log.record(operation+"_requested", actor, item=item)
        try:
            yield log, item
        except Exception as original:
            try:
                log.record(operation+"_failed", actor, item=item)
            except Exception as logging_error:
                # A second journal failure must not hide a partial-move warning.
                raise original from logging_error
            raise


@contextmanager
def transaction(log):
    with log.db as db:
        if not log.begin_verified()["valid"]:
            raise ValueError("Audit integrity failed. Check the activity log.")
        yield db
        log.require_current_history()


def _sync_dir(fd):
    with opened(".", os.O_RDONLY | os.O_DIRECTORY, fd) as directory:
        os.fsync(directory)


def _same_record(node, record):
    """The directory's timestamps change as the payload moves, its identity must not."""
    directory, metadata = record
    current = os.fstat(node)
    if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.getuid()
            or stat.S_IMODE(current.st_mode) != 0o700 or not os.path.samestat(current, directory)):
        return False
    stored = os.stat("info.json", dir_fd=node, follow_symlinks=False)
    return (stat.S_ISREG(stored.st_mode) and stored.st_uid == os.getuid() and stored.st_nlink == 1
            and stat.S_IMODE(stored.st_mode) in (0o400, 0o600) and stamp(stored) == stamp(metadata))


def _verify_record(box, record):
    node = pinned(box)
    try:
        if not _same_record(node, record):
            raise ValueError("Quarantine record changed or no longer private.")
    finally:
        os.close(node)


def _partial_record(output, directory, info):
    """Identify only the bytes our descriptor published before a write failed."""
    expected = json.dumps(info).encode("ascii")
    with suppress(OSError):
        current = os.fstat(output)
        size = current.st_size
        if (size <= len(expected) and os.lseek(output, 0, os.SEEK_CUR) == size
                and os.pread(output, size, 0) == expected[:size]):
            return directory, current
    return None


def _empty_record(root, key, node, record):
    if not os.path.samestat(os.fstat(node), os.stat(key, dir_fd=root, follow_symlinks=False)):
        return False
    try:
        os.stat("payload", dir_fd=node, follow_symlinks=False)
        return False
    except FileNotFoundError:
        pass
    return record is None or _same_record(node, record)


def _cancel_preparation(log, actor, item, pending, root, key, node, record):
    """Commit cancellation before discarding the only copy of a prepared record."""
    log.require_current_history()
    with transaction(log) as db:
        if record is None or not _empty_record(root, key, node, record):
            raise ValueError("Quarantine record changed during cancellation.")
        removed = db.execute("DELETE FROM vault_proofs WHERE item=? AND binding=?", (item, pending))
        if removed.rowcount != 1:
            raise ValueError("Quarantine proof changed during cancellation.")
        ledger.add(db, "quarantine_cancelled", actor, item=item)
        if not _empty_record(root, key, node, record):
            raise ValueError("Quarantine record changed during cancellation.")


def _discard_empty(root, key, node, record):
    """Only retire our pinned record after verifying that no payload remains."""
    if not _empty_record(root, key, node, record):
        return False
    if record is not None:
        os.unlink("info.json", dir_fd=node)
    os.rmdir(key, dir_fd=root)
    _sync_dir(root)
    return True


def isolate(path, expected, actor="gui", *, authorize=None, verified_stamp=None, before_move=None, origin=None,
            event_id=None):
    _require_user()
    if actor == "automatic" and (verified_stamp is None or authorize is None):
        raise ValueError("Missing independent verification or automatic authorization")
    key = secrets.token_hex(16)
    with audited(key, actor, "quarantine") as (log, item):
        return _isolate(path, expected, key, verified_stamp, log, item, actor, authorize, before_move, origin, event_id)


def _isolate(path, expected, key, verified_stamp, log, item, actor, authorize, before_move, origin, event_id):
    path = home_path(path)
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("provide the exact SHA-256 from a recent scan")
    managed = mountpolicy.downloads() in path.parents
    folder = mountpolicy.quarantine() if managed else VAULT
    profile = mountpolicy.verify() if managed else None
    with regular(path) as fd:
        ident = mount(fd)
        if managed and ident != profile:
            raise ValueError(mountpolicy.UNSAFE)
        before = os.fstat(fd)
        if verified_stamp is not None and stamp(before) != verified_stamp:
            raise ValueError("Download identity changed after independent verification")
        if (before.st_uid != os.getuid() or before.st_nlink != 1 or
                before.st_size > LIMIT or before.st_mode & 0o7000):
            raise ValueError("requires one ordinary, unshared file you own, up to 256 MiB")
        if digest(fd, before.st_size) != expected or stamp(before) != stamp(os.fstat(fd)):
            raise ValueError("hash mismatch or file changed. Rescan first.")
        if before_move is not None:
            # Refuse before requesting a pause if this runtime lacks the API.
            _renameat2()
        box = folder / key
        if not managed:
            folder.mkdir(mode=0o700, exist_ok=True)
        info = dict(path=str(path), mode=before.st_mode & 0o777, sha=expected)
        policy = guard.managed_generation()
        if policy is not None:
            info["generation"] = policy
        if origin is not None:
            if origin not in intake_policy.ORIGINS or policy is None:
                raise ValueError("A managed policy is required for staging.")
            info["origin"] = origin
        root = pinned(folder)
        try:
            _same_mount(root, ident)
            st = os.fstat(root)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError("unsafe quarantine folder")
            os.mkdir(key, 0o700, dir_fd=root)
            with opened(key, PIN, root) as node:
                _same_mount(node, ident)
                box_info = os.fstat(node)
                if (not stat.S_ISDIR(box_info.st_mode) or box_info.st_uid != os.getuid()
                        or stat.S_IMODE(box_info.st_mode) != 0o700):
                    raise ValueError("unsafe quarantine record directory")
                prepared = moved = False
                record = None
                binding = ledger.digest([key, info])
                pending = ledger.digest(["prepared", key, info, before.st_ino])
                try:
                    with opened("info.json", NEW_RECORD, node) as output:
                        if not _same_record(node, (box_info, os.fstat(output))):
                            raise ValueError("Quarantine record changed or no longer private.")
                        try:
                            with os.fdopen(output, "w", encoding="ascii", closefd=False) as stream:
                                json.dump(info, stream)
                        except OSError:
                            record = _partial_record(output, box_info, info)
                            raise
                        record = box_info, os.fstat(output)
                        os.fsync(output)
                    _sync_dir(node)
                    _sync_dir(root)
                    if not managed:
                        # This may be the first isolation, which created VAULT.
                        with opened("..", os.O_RDONLY | os.O_DIRECTORY, root) as state:
                            os.fsync(state)
                    _verify_record(box, record)
                    # Commit a restore proof *before* any rename. A crash or a
                    # failed final audit commit cannot strand an unbound payload.
                    with transaction(log) as db:
                        db.execute("INSERT INTO vault_proofs VALUES(?,?)", (item, pending))
                        ledger.add(db, "quarantine_prepared", actor, item=item, binding=pending)
                    prepared = True
                    with transaction(log) as db:
                        proof = db.execute("SELECT binding FROM vault_proofs WHERE item=?", (item,)).fetchone()
                        if not proof or proof[0] != pending or _metadata(box, profile)[0] != info:
                            raise ValueError("Quarantine record changed")
                        if authorize is not None:
                            authorize(db)
                        if stamp(os.fstat(fd)) != stamp(before) or stamp(path.lstat()) != stamp(before):
                            raise ValueError("Download identity changed after independent verification")
                        if policy != guard.managed_generation():
                            raise ValueError("Managed policy changed before quarantine.")
                        if before_move is not None:
                            log.require_current_history()
                            before_move()
                        log.require_current_history()
                        with move_once(path, box / "payload", before, ident,
                                       managed=managed, destination_fd=node):
                            moved = True
                            _apply_mode(fd, 0o400)
                        _verify_move(box / "payload", fd, before, 0o400, ident)
                        _verify_record(box, record)
                        db.execute("UPDATE vault_proofs SET binding=? WHERE item=?", (binding, item))
                        # Optional display context only. Never use it to authorize a move or restore.
                        source = {"event_id": event_id} if type(event_id) is int and event_id > 0 else {}
                        ledger.add(db, "quarantined", actor, item=item, binding=binding, **source)
                        if origin is not None:
                            ledger.add(db, "intake_held", actor, item=item, origin=origin)
                except Exception as exc:
                    # Never undo an isolation on a logging error or remove
                    # metadata for a payload that might already have moved.
                    if moved or isinstance(exc, _UnconfirmedMove):
                        if isinstance(exc, OSError):
                            raise OSError("File moved to quarantine but permissions or storage could "
                                          "not be confirmed. Leave it closed and review the item.") from exc
                        raise RuntimeError("File moved to quarantine but verification or logging did not finish. "
                                           "Leave it closed and check both locations and permissions.") from exc
                    # If cancellation fails, preserve both the preparation and
                    # its metadata. Never replace the original failure with it.
                    if prepared:
                        try:
                            _cancel_preparation(log, actor, item, pending, root, key, node, record)
                        except Exception as failure:
                            if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
                                raise OSError(exc.errno, "Insufficient space. Quarantine stopped before the move. "
                                              "Keep the file closed. Check storage and local history, "
                                              "then rescan.") from failure
                            raise exc from failure
                    with suppress(OSError):
                        _discard_empty(root, key, node, record)
                    raise
        finally:
            os.close(root)
        return key


def proof(log, item):
    with transaction(log) as db:
        row = db.execute("SELECT binding FROM vault_proofs WHERE item=?", (item,)).fetchone()
        if not row:
            raise ValueError(MISSING_PROOF)
        return row[0]


def restore(key, actor="gui"):
    _require_user()
    if actor == "automatic":
        raise ValueError("Automatic restore is not allowed")
    with audited(key, actor, "restore") as (log, item):
        binding = proof(log, item)
        # Never hold the journal's writer lock across loading signatures or
        # parsing content. A stalled worker must not stall the live monitor.
        with held(key, binding) as (info, dest, box, fd, before, ident, profile):
            policy = guard.managed_generation()
            decision = None
            if policy is not None or "generation" in info:
                decision = intake_policy.assess(key, info, fd, before, policy)
            moved = False
            managed = profile is not None
            payload = box / "payload"
            try:
                with transaction(log) as db:
                    row = db.execute("SELECT binding FROM vault_proofs WHERE item=?", (item,)).fetchone()
                    current, _, record = _metadata(box, profile)
                    if (not row or row[0] != binding or current != info
                            or guard.managed_generation() != policy):
                        raise ValueError("Quarantine proof or policy changed. Restore cancelled.")
                    if decision:
                        decision.authorize()
                    log.require_current_history()
                    with move_once(payload, dest, before, ident, managed=managed) as (renamed, node):
                        moved = True
                        try:
                            _apply_mode(fd, info["mode"])
                        except OSError:
                            # Retract only an unchanged, still read-only file.
                            # Recheck both paths and never replace another file.
                            if (stat.S_IMODE(renamed.st_mode) == 0o400
                                    and stamp(renamed) == stamp(os.fstat(fd))):
                                with move_once(dest, payload, renamed, ident, managed=managed, destination_fd=node):
                                    os.fsync(fd)
                                _verify_move(payload, fd, renamed, 0o400, ident)
                                moved = False
                            raise
                    _verify_move(dest, fd, before, info["mode"], ident)
                    _verify_record(box, record)
                    db.execute("DELETE FROM vault_proofs WHERE item=?", (item,))
                    ledger.add(db, "restored", actor, item=item, binding=binding)
            except Exception as exc:
                if moved:
                    raise RuntimeError("The file left quarantine but restore did not finish. "
                                       "Leave it closed and check both locations and permissions.") from exc
                raise
        # Retain metadata until the restore is committed. Never follow links.
        with suppress(OSError):
            root = pinned(box.parent)
            try:
                with opened(key, PIN, root) as node:
                    _discard_empty(root, key, node, record)
            finally:
                os.close(root)
        return dest


def _locations():
    yield VAULT, None
    # A user can revert their XDG setting before restoring a previously
    # isolated item. The volume itself must still pass every check.
    try:
        ident = mountpolicy.verify()
    except (OSError, ValueError):
        return
    yield mountpolicy.quarantine(), ident


def _metadata(box, profile):
    with regular(box / "info.json") as fd:
        if profile is not None:
            _same_mount(fd, profile)
        metadata = os.fstat(fd)
        if metadata.st_size > 65536:
            raise ValueError("Oversized quarantine record")
        record = box.lstat(), metadata
        raw = os.pread(fd, 65536, 0)
        _verify_record(box, record)
        if len(raw) != metadata.st_size:
            raise ValueError("Incomplete quarantine record")
        try:
            info = json.loads(raw)
        except RecursionError:
            raise ValueError("Invalid quarantine record") from None
    if (not isinstance(info, dict) or type(info.get("path")) is not str
            or type(info.get("sha")) is not str or not re.fullmatch("[0-9a-f]{64}", info["sha"])
            or type(info.get("mode")) is not int or not 0 <= info["mode"] <= 0o777
            or ("generation" in info and (type(info["generation"]) is not str
                                          or not re.fullmatch("[0-9a-f]{64}", info["generation"])))
            or ("origin" in info and (info["origin"] not in intake_policy.ORIGINS or "generation" not in info))):
        raise ValueError("Invalid quarantine record")
    dest = home_path(info["path"], restoring=True)
    if (mountpolicy.downloads() in dest.parents) != (profile is not None):
        raise ValueError("Wrong vault for recorded path")
    return info, dest, record


@contextmanager
def held(key, proof):
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid quarantine ID")
    for folder, profile in _locations():
        box = folder / key
        try:
            info, dest, _ = _metadata(box, profile)
        except FileNotFoundError:
            continue
        break
    else:
        raise ValueError("Quarantine item unavailable. Check the original mount and ID.")
    if not proof:
        raise ValueError(MISSING_PROOF)
    with ExitStack() as stack:
        try:
            fd = stack.enter_context(regular(box / "payload"))
        except FileNotFoundError as exc:
            # A preparation or interrupted restore can leave only its record.
            raise FileNotFoundError(errno.ENOENT, "File unavailable in quarantine. Keep it closed. "
                                    "Check the original location and local activity.") from exc
        ident = mount(fd)
        if profile is not None and profile != ident:
            raise ValueError(mountpolicy.UNSAFE)
        before = os.fstat(fd)
        # An interruption between rename and chmod leaves the original mode.
        # Only a committed preparation for this inode can admit it.
        pending = ledger.digest(["prepared", key, info, before.st_ino]) == proof
        if not pending and ledger.digest([key, info]) != proof:
            raise ValueError("Missing or changed quarantine record. Leave isolated for manual review.")
        allowed = (0o400, info["mode"]) if pending else (0o400,)
        if (before.st_uid != os.getuid() or before.st_nlink != 1 or before.st_size > LIMIT or
                stat.S_IMODE(before.st_mode) not in allowed or digest(fd, before.st_size) != info["sha"]
                or stamp(before) != stamp(os.fstat(fd))):
            raise ValueError("quarantined item changed. Restore cancelled.")
        yield info, dest, box, fd, before, ident, profile


def items(*, notices=None):
    """List payloads. An optional set coalesces observations without replaying any move."""
    for folder, profile in _locations():
        try:
            root = pinned(folder)
        except FileNotFoundError:
            continue
        try:
            if not stat.S_ISDIR(os.fstat(root).st_mode):
                raise ValueError("unsafe quarantine folder")
            if profile is not None:
                _same_mount(root, profile)
            with os.scandir(f"/proc/self/fd/{root}") as entries:
                keys = sorted(row.name for row in entries if re.fullmatch("[0-9a-f]{32}", row.name)
                              and row.is_dir(follow_symlinks=False))
            for key in keys:
                with opened(key, PIN, root) as node:
                    try:
                        st = os.stat("payload", dir_fd=node, follow_symlinks=False)
                    except FileNotFoundError:
                        # Also possible during a normal move or after a committed restore.
                        if notices is not None:
                            notices.add("A quarantine entry has no file to restore. Keep files closed. "
                                        "Check original locations, permissions and Activity.")
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError("unsafe quarantined item")
                    if notices is not None and stat.S_IMODE(st.st_mode) != 0o400:
                        notices.add("A file in quarantine has unexpected permissions. "
                                    "Keep files closed and check Activity.")
                info, _, _ = _metadata(folder / key, profile)
                yield key, info
        finally:
            os.close(root)
