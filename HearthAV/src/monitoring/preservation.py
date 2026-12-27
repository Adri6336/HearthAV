# SPDX-License-Identifier: GPL-2.0-only
"""Create, verify or recover a detached Documents snapshot into a fresh review directory."""
from contextlib import contextmanager, suppress
import datetime
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat

import self_identity

MAX_ENTRIES = 50000
MAX_DEPTH = 40
MAX_PATH = 2048
MAX_FILE = 1024**3
MAX_TOTAL = 16 * 1024**3
MAX_MANIFEST = 32 * 1024**2
MAX_GAPS = 24
MANIFEST = "manifest.jsonl"
FORMAT = "hearthav.documents.v1"
DIR = os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDONLY
NEW = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY | os.O_CLOEXEC
PIN = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW


def require(condition, message):
    if not condition:
        raise ValueError(message)


def account_home():
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def user():
    uid = os.getuid()
    require(uid and uid == os.geteuid() and os.getgid() == os.getegid(),
            "Use an ordinary desktop account without sudo")
    return uid


def mount(fd):
    # st_dev alone cannot see bind mounts on the same filesystem.
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        match = re.search(rb"(?m)^mnt_id:\s*([0-9]+)$", stream.read(4096))
    require(match is not None, "Cannot verify mount identity")
    return match[1]


def private(info, mode):
    require(info.st_uid == user() and stat.S_IMODE(info.st_mode) == mode,
            f"Expected your own private directory or file with mode {mode:04o}")


@contextmanager
def opened(name, flags, parent=None):
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def trusted_parent(st):
    return st.st_uid in (0, user()) and (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX)


@contextmanager
def directory(path, *, destination=False):
    require(path.anchor == "/" and len(path.parts) > 1 and ".." not in path.parts,
            "Choose an absolute directory path without parent traversal")
    fd = os.open("/", DIR)
    try:
        for name in path.parts[1:]:
            st = os.fstat(fd)
            require(trusted_parent(st), "Unsafe directory ancestor")
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        require(st.st_uid == user(), "Directory must belong to your account")
        if destination:
            private(st, 0o700)
        yield fd
    finally:
        os.close(fd)


def separate(target, home, source):
    fs = os.fstatvfs(target)
    fsid = getattr(fs, "f_fsid", 0)
    require(not fs.f_flag & os.ST_RDONLY, "Backup target is read-only")
    require(os.fstat(target).st_dev not in (os.fstat(home).st_dev, os.fstat(source).st_dev) and
            (not fsid or all(os.fstatvfs(fd).f_fsid != fsid for fd in (home, source))),
            "Choose an existing private directory on a different filesystem from the source")


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_uid, st.st_nlink,
            st.st_ctime_ns, st.st_mtime_ns)


def unchanged(parent, name, fd, before):
    try:
        return stamp(before) == stamp(os.fstat(fd)) == stamp(
            os.stat(name, dir_fd=parent, follow_symlinks=False))
    except OSError:
        return False


@contextmanager
def readable(parent, name, is_dir):
    # Inspect a pinned inode before opening it for reading. Avoid opening even a
    # transient replacement device or FIFO made by a concurrent writer.
    with opened(name, PIN, parent) as pin:
        info = os.fstat(pin)
        require(mount(pin) == mount(parent), "Nested mount")
        require(info.st_uid == user(), "Different owner")
        require(stat.S_ISDIR(info.st_mode) if is_dir else
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Link, special file or unexpected type")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
        with opened(f"/proc/self/fd/{pin}", flags | (os.O_DIRECTORY if is_dir else 0)) as fd:
            require(stamp(os.fstat(fd)) == stamp(info), "Changed while opening")
            yield fd, info


@contextmanager
def fresh_dir(parent, name):
    os.mkdir(name, 0o700, dir_fd=parent)
    with opened(name, DIR, parent) as child:
        private(os.fstat(child), 0o700)
        require(mount(child) == mount(parent), "Unexpected target mount")
        with os.scandir(child) as listing:
            require(next(listing, None) is None, "New directory was replaced")
        yield child
        finished = os.fstat(child)
        private(finished, 0o700)
        os.fsync(child)
        os.fsync(parent)
        require(unchanged(parent, name, child, finished), "Target directory changed")


def write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        require(n > 0, "Short write")
        view = view[n:]


def transfer(fd, size, output=None):
    h = hashlib.sha256()
    while size:
        data = os.read(fd, min(size, 1024**2))
        require(data, "Short read, snapshot incomplete")
        if output is not None:
            write_all(output, data)
        h.update(data)
        size -= len(data)
    require(not os.read(fd, 1), "File grew during inspection")
    return h.hexdigest()


def encode(item):
    return (json.dumps(item, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


class Inventory:
    def __init__(self, *, skip_decoys=False):
        self.entries = self.files = self.total = self.gaps = self.metadata = 0
        self.notes = []
        self.rows = {}
        self.decoy_records = self_identity.managed_decoy_records() if skip_decoys else {}

    def gap(self, path, reason):
        self.gaps += 1
        if len(self.notes) < MAX_GAPS:
            self.notes.append({"path": path, "reason": reason})

    def record(self, key, **fields):
        row = encode({"path": key, **fields})
        self.metadata += len(row)
        require(key not in self.rows and self.metadata <= MAX_MANIFEST, "Inventory size or name conflict")
        self.rows[key] = row

    def walk(self, root, output=None, prefix="", depth=0):
        start = os.fstat(root)
        with os.scandir(root) as entries:
            for entry in entries:
                self.entries += 1
                if self.entries > MAX_ENTRIES:
                    self.gap(prefix, "Entry limit reached")
                    return
                key = prefix + entry.name
                if depth >= MAX_DEPTH or len(os.fsencode(key)) > MAX_PATH:
                    self.gap(key, "Depth or path limit")
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    if not is_dir and self.decoy_records:
                        lst = entry.stat(follow_symlinks=False)
                        if self_identity.is_managed_decoy_stat(lst, self.decoy_records, path=Path(key)):
                            continue
                    with readable(root, entry.name, is_dir) as (src, st):
                        if output is None:
                            private(st, 0o700 if is_dir else 0o600)
                        if is_dir:
                            if output is None:
                                self.record(key, type="directory")
                                self.walk(src, None, key + "/", depth+1)
                            else:
                                with fresh_dir(output, entry.name) as child:
                                    self.record(key, type="directory")
                                    self.walk(src, child, key + "/", depth+1)
                        else:
                            if st.st_size > MAX_FILE or self.total + st.st_size > MAX_TOTAL:
                                self.gap(key, "Size limit")
                                continue
                            if output is not None:
                                free = os.fstatvfs(output)
                                if free.f_bavail * free.f_frsize < st.st_size + self.metadata + 2*1024**2:
                                    self.gap(key, "Insufficient space")
                                    continue
                            if output is None:
                                digest = transfer(src, st.st_size)
                            else:
                                with opened(entry.name, NEW, output) as dst:
                                    try:
                                        private(os.fstat(dst), 0o600)
                                        digest = transfer(src, st.st_size, dst)
                                        os.fsync(dst)
                                    except (OSError, ValueError):
                                        with suppress(OSError):
                                            os.unlink(entry.name, dir_fd=output)
                                        raise
                            self.total += st.st_size
                            self.files += 1
                            self.record(key, type="file", bytes=st.st_size, sha256=digest)
                        if not unchanged(root, entry.name, src, st):
                            self.gap(key, "Changed while reading")
                except (OSError, ValueError) as exc:
                    reason = f"I/O error {exc.errno}" if isinstance(exc, OSError) else str(exc)
                    self.gap(key, reason)
                if self.entries > MAX_ENTRIES:
                    return
        if stamp(os.fstat(root)) != stamp(start):
            self.gap(prefix, "Directory changed while reading")

    def header(self):
        return dict(format=FORMAT, files=self.files, bytes=self.total, gaps=self.gaps, first_gaps=self.notes)

    def lines(self, header):
        yield encode(header)
        for key in sorted(self.rows):
            yield self.rows[key]


def check(snapshot, expected):
    """Rebuild the inventory from disk. Never open a path supplied by the manifest."""
    require(re.fullmatch("[0-9a-f]{64}", expected), "Supply the independently saved manifest SHA-256")
    root = os.fstat(snapshot)
    private(root, 0o700)
    initial = stamp(root)
    with os.scandir(snapshot) as entries:
        names = set()
        for item in entries:
            require(item.name in (MANIFEST, "Documents"), "Unexpected item in snapshot")
            names.add(item.name)
        require(len(names) == 2, "Missing snapshot files")
    with readable(snapshot, MANIFEST, False) as (fd, st):
        private(st, 0o600)
        require(st.st_size <= MAX_MANIFEST and transfer(fd, st.st_size) == expected,
                "Manifest differs from the saved SHA-256")
        head = os.pread(fd, min(st.st_size, 512*1024), 0).partition(b"\n")[0]
        header = json.loads(head)
        require(isinstance(header, dict) and set(header) == {"format", "gaps", "files", "bytes", "first_gaps"}
                and header["format"] == FORMAT
                and all(type(header[k]) is int and header[k] >= 0 for k in ("gaps", "files", "bytes"))
                and isinstance(header["first_gaps"], list)
                and len(header["first_gaps"]) == min(MAX_GAPS, header["gaps"])
                and all(isinstance(e, dict) and set(e) == {"path", "reason"} and
                        all(type(v) is str for v in e.values()) for e in header["first_gaps"]),
                "Invalid manifest header")
        with readable(snapshot, "Documents", True) as (docs, info):
            private(info, 0o700)
            inv = Inventory()
            inv.walk(docs)
            require(not inv.gaps and unchanged(snapshot, "Documents", docs, info),
                    "Snapshot has missing, unreadable, unsafe or changing data")
        require(header.get("files") == inv.files and header.get("bytes") == inv.total,
                "Snapshot counts differ")
        h = hashlib.sha256()
        for line in inv.lines(header):
            h.update(line)
        require(h.hexdigest() == expected and unchanged(snapshot, MANIFEST, fd, st) and
                initial == stamp(os.fstat(snapshot)),
                "Snapshot data differs from recorded inventory")
        return dict(header, verified=True, manifest_sha256=expected,
                    complete=bool(inv.files and header["gaps"] == 0))


def write_manifest(snap, inv):
    header = inv.header()
    require(len(encode(header)) + inv.metadata <= MAX_MANIFEST, "Manifest size limit reached")
    h = hashlib.sha256()
    with opened(MANIFEST, NEW, snap) as f:
        private(os.fstat(f), 0o600)
        for line in inv.lines(header):
            write_all(f, line)
            h.update(line)
        os.fsync(f)
    return h.hexdigest()


def create(destination):
    user()
    home = account_home()
    from scan_files import documents_target
    source = documents_target(home)
    require(not destination.is_relative_to(source), "Keep the destination outside Documents")
    name = "HearthAV-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(8)
    with self_identity.scan_lease(), directory(home) as base, directory(source) as docs, directory(destination, destination=True) as out:
        separate(out, base, docs)
        original = os.fstat(docs)
        with fresh_dir(out, name) as snap:
            inv = Inventory(skip_decoys=True)
            with fresh_dir(snap, "Documents") as target:
                inv.walk(docs, target)
            with directory(source) as current:
                if (stamp(os.fstat(current)) != stamp(original) or stamp(os.fstat(docs)) != stamp(original)
                        or documents_target(home) != source):
                    inv.gap("Documents", "Source root changed")
            if not inv.files:
                inv.gap("Documents", "No regular files copied")
            result = check(snap, write_manifest(snap, inv))
        with directory(destination, destination=True) as current:
            require(os.path.samestat(os.fstat(current), os.fstat(out)), "Destination was replaced")
        return dict(result, snapshot=str(destination/name))


def verify(path, expected):
    user()
    with directory(path, destination=True) as snap:
        result = check(snap, expected)
        with directory(path, destination=True) as current:
            require(os.path.samestat(os.fstat(current), os.fstat(snap)), "Snapshot path was replaced")
        return dict(result, snapshot=str(path))


def recover_copy(path, expected, destination):
    """Never merge files into a live tree or trust paths from the removable medium's manifest."""
    user()
    require(not destination.is_relative_to(path), "Keep review copies outside the snapshot")
    name = "HearthAV-Review-" + secrets.token_hex(16)
    with directory(path, destination=True) as snap, directory(destination, destination=True) as out:
        require(check(snap, expected)["complete"], "Choose a complete verified backup")
        with readable(snap, "Documents", True) as (docs, before):
            separate(out, snap, docs)
            with fresh_dir(out, name) as review:
                inv = Inventory()
                with fresh_dir(review, "Documents") as target:
                    inv.walk(docs, target)
                require(not inv.gaps and unchanged(snap, "Documents", docs, before),
                        "Recovery incomplete or source changed")
                require(write_manifest(review, inv) == expected, "Recovery differs from the saved inventory")
                # Read back every output inode against the independently saved digest.
                result = check(review, expected)
        with directory(destination, destination=True) as current:
            require(os.path.samestat(os.fstat(current), os.fstat(out)), "Review destination was replaced")
        return dict(result, snapshot=str(path), review=str(destination/name))


def cli(argv):
    import argparse

    parser = argparse.ArgumentParser(prog="hearthav preserve", description=__doc__)
    parser.add_argument("directory", type=Path, help="private external destination or existing snapshot")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--verify", metavar="MANIFEST_SHA256", help="check a snapshot against a separately saved hash")
    action.add_argument("--recover-copy", nargs=2, metavar=("MANIFEST_SHA256", "PRIVATE_DIRECTORY"),
                        help="verify a complete snapshot, copy it into a fresh review folder and verify again")
    args = parser.parse_args(argv)
    try:
        if args.recover_copy:
            digest, dest = args.recover_copy
            result = recover_copy(args.directory, digest, Path(dest))
            result["advice"] = "Disconnect the backup. Scan recovered files before opening them on a trusted device."
        else:
            result = verify(args.directory, args.verify) if args.verify is not None else create(args.directory)
            result["advice"] = "Keep the digest separately. Safely unmount and disconnect the backup."
    except (OSError, ValueError, RecursionError) as exc:
        result = dict(verified=False, complete=False, error=str(exc),
                      advice="Treat any new copy as incomplete. Preserve older offline backups.")
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0 if result["complete"] else 2
