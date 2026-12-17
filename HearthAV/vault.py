# SPDX-License-Identifier: GPL-2.0-only
"""Explicit, hash-bound isolation of a single file on the same filesystem."""
import ctypes
import json
import os
from pathlib import Path
import re
import secrets
import stat
import events
import ledger
import mountpolicy
import scanner
from preservation import mount, PIN, NEW, opened

from scanner import HOME, STATE, HERE, LIMIT, digest, pinned, regular, stamp

VAULT = STATE / "quarantine"


def _same_mount(fd, ident):
    if mount(fd) != ident:
        raise ValueError("Quarantine requires the original file and vault on the same mount")


def move_once(source, destination, identity, ident, *, managed, destination_fd=None):
    """Atomic rename, confined to open parent directories; never replace a destination."""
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
            libc = ctypes.CDLL(None, use_errno=True)
            rename = libc.renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            src_name, dest_name = os.fsencode(source.name), os.fsencode(destination.name)
            # Finish symbol lookup and encoding before the final check. Linux
            # renameat2 cannot atomically require a particular source inode.
            src = os.stat(src_name, dir_fd=left, follow_symlinks=False)
            if stamp(src) != stamp(identity):
                raise ValueError("source changed")
            if rename(left, src_name, right, dest_name, 1):
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            dest = os.stat(destination.name, dir_fd=right, follow_symlinks=False)
            if not os.path.samestat(dest, identity):
                raise ValueError("file changed during move. Review both locations.")
        finally:
            os.close(right)
    finally:
        os.close(left)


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


def isolate(path, expected, actor="gui", *, authorize=None, verified_stamp=None):
    if actor == "automatic" and verified_stamp is None:
        raise ValueError("Missing independently verified download identity")
    key = secrets.token_hex(16)
    return audited(key, actor, "quarantine",
                   lambda proof: _isolate(path, expected, key, verified_stamp), authorize)


def audited(key, actor, operation, perform, authorize=None):
    if actor == "automatic" and (operation != "quarantine" or authorize is None):
        raise ValueError("Missing automatic authorization")
    if actor not in ("gui", "cli", "automatic") or not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid quarantine request")
    item = ledger.digest(key)
    log = events.Log()
    try:
        log.record(operation+"_requested", actor, item=item)
        try:
            with log.db:
                log.db.execute("BEGIN IMMEDIATE")
                if not ledger.verify(log.db)["valid"]:
                    raise ValueError("Audit integrity failed. Check the activity log.")
                row = log.db.execute("SELECT binding FROM vault_proofs WHERE item=?", (item,)).fetchone()
                if authorize is not None:
                    authorize(log.db)
                result, binding = perform(row[0] if row else None)
                if operation == "quarantine":
                    log.db.execute("INSERT INTO vault_proofs VALUES(?,?)", (item, binding))
                    action = "quarantined"
                else:
                    log.db.execute("DELETE FROM vault_proofs WHERE item=?", (item,))
                    action = "restored"
                ledger.add(log.db, action, actor, item=item, binding=binding)
                return result
        except Exception:
            log.record(operation+"_failed", actor, item=item)
            raise
    finally:
        log.close()


def _isolate(path, expected, key, verified_stamp):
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
        box = folder / key
        if not managed:
            folder.mkdir(mode=0o700, exist_ok=True)
        info = dict(path=str(path), mode=before.st_mode & 0o777, sha=expected)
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
                with os.fdopen(os.open("info.json", NEW, 0o600, dir_fd=node), "w") as f:
                    json.dump(info, f)
                move_once(path, box / "payload", before, ident, managed=managed, destination_fd=node)
        finally:
            os.close(root)
        # Keep owner read access for verification. Strip all execute bits.
        os.fchmod(fd, 0o400)
        return key, ledger.digest([key, info])


def restore(key, actor="gui"):
    return audited(key, actor, "restore", lambda proof: _restore(key, proof))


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
        if os.fstat(fd).st_size > 65536:
            raise ValueError("Oversized quarantine record")
        info = json.loads(os.pread(fd, 65536, 0))
    if (not isinstance(info, dict) or type(info.get("path")) is not str
            or type(info.get("sha")) is not str or not re.fullmatch("[0-9a-f]{64}", info["sha"])
            or type(info.get("mode")) is not int or not 0 <= info["mode"] <= 0o777):
        raise ValueError("Invalid quarantine record")
    dest = home_path(info["path"], restoring=True)
    if (mountpolicy.downloads() in dest.parents) != (profile is not None):
        raise ValueError("Wrong vault for recorded path")
    return info, dest


def _restore(key, proof):
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid quarantine ID")
    for folder, profile in _locations():
        box = folder / key
        try:
            info, dest = _metadata(box, profile)
        except FileNotFoundError:
            continue
        break
    else:
        raise ValueError("Quarantine item unavailable. Check the original mount and ID.")
    if not proof or ledger.digest([key, info]) != proof:
        raise ValueError("Missing or changed quarantine record. Leave isolated for manual review.")
    with regular(box / "payload") as fd:
        ident = mount(fd)
        if profile is not None and profile != ident:
            raise ValueError(mountpolicy.UNSAFE)
        before = os.fstat(fd)
        if (before.st_uid != os.getuid() or before.st_nlink != 1 or before.st_size > LIMIT or
                stat.S_IMODE(before.st_mode) != 0o400 or digest(fd, before.st_size) != info["sha"]
                or stamp(before) != stamp(os.fstat(fd))):
            raise ValueError("quarantined item changed. Restore cancelled.")
        move_once(box / "payload", dest, before, ident, managed=profile is not None)
        os.fchmod(fd, int(info["mode"]) & 0o777)
    return dest, proof


def items():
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
                        continue  # Retained metadata after a successful restore.
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError("unsafe quarantined item")
                info, _ = _metadata(folder / key, profile)
                yield key, info
        finally:
            os.close(root)
