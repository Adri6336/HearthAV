#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded ENOSPC acceptance control for the dedicated disposable KVM guest.

Requires an independently provisioned, empty private tmpfs. No mounts, native
scanner, system services or real content. See hearth-storage-guest.md.
"""
import argparse
from contextlib import closing, contextmanager, ExitStack, nullcontext, redirect_stderr, redirect_stdout
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import sqlite3
import stat
import struct
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path("/mnt/hearth-space")
HOME = ROOT / "home"
STATE = HOME / ".local/state/hearthav"
CAPACITIES = (12 * 1024**2, 16 * 1024**2)
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FLAGS = os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID


class Invalid(Exception):
    """Only fixed diagnostic codes may be returned to the operator."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def report(stage, **data):
    print(json.dumps(dict(stage=stage, **data), sort_keys=True, separators=(",", ":")), flush=True)


def bounded(name, limit=65536):
    with open(name, "rb") as f:
        data = f.read(limit + 1)
    require(len(data) <= limit and data.endswith(b"\n"), "incomplete_kernel_metadata")
    return data


def guest(source):
    uid, gid = os.getuid(), os.getgid()
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
            "use_isolated_python_IBS")
    require(uid and gid and os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3
            and 0 not in os.getgroups(), "ordinary_account_required")
    require(os.uname().nodename == "hearth-rescueqa" and os.uname().machine == "x86_64",
            "dedicated_guest_required")
    caps = re.findall(rb"^Cap(?:Prm|Eff|Amb):\s*([0-9a-fA-F]+)$", bounded("/proc/self/status"), re.M)
    require(len(caps) == 3 and all(int(c, 16) == 0 for c in caps), "capabilities_present")
    vm = subprocess.run(["/usr/bin/systemd-detect-virt", "--vm"], capture_output=True,
                        env={"PATH": "/usr/bin:/bin"}, timeout=3)
    require(vm.returncode == 0 and vm.stdout.strip() == b"kvm", "kvm_required")
    require(source.is_absolute() and source.resolve(strict=True) == source
            and source != Path("/usr/lib/hearthav") and not source.is_relative_to(ROOT)
            and not (source / ".desktop-install").exists(), "portable_source_required")
    for name in (".", "hearthav", "scanner.py", "events.py", "vault.py", "hearthprobe.py"):
        st = (source / name).lstat()
        require((stat.S_ISDIR if name == "." else stat.S_ISREG)(st.st_mode)
                and st.st_uid in (0, uid) and not st.st_mode & 0o002, "wrong_source")


def mount_id(fd):
    value = re.findall(rb"^mnt_id:\s*([0-9]+)$", bounded(f"/proc/self/fdinfo/{fd}", 4096), re.M)
    require(len(value) == 1, "mount_id_missing")
    return value[0]


def topology(data, ident, device):
    target = os.fsencode(ROOT)
    found = False
    for row in data.splitlines():
        left, _, right = row.partition(b" - ")
        fields = left.split()
        require(len(fields) >= 6 and right, "invalid_mount_table")
        number, parent, dev, root, point, options = fields[:6]
        if number == ident:
            require(not found and dev == device and root == b"/" and point == target
                    and right.startswith(b"tmpfs ") and
                    {b"rw", b"nosuid", b"nodev", b"noexec"} <= set(options.split(b",")),
                    "wrong_tmpfs")
            found = True
        else:
            require(dev != device and parent != ident and point != target
                    and not point.startswith(target + b"/"), "shared_or_nested_mount")
    require(found, "mount_not_found")


def capacity(fs):
    size = fs.f_blocks * fs.f_frsize
    require(fs.f_flag & FLAGS == FLAGS and not fs.f_flag & os.ST_RDONLY
            and size in CAPACITIES and 0 <= fs.f_bavail == fs.f_bfree <= fs.f_blocks,
            "unexpected_capacity_or_flags")
    return size


def confine(fd):
    """Landlock ABI 3+ on the x86-64 guest. Deny program execution and outside writes."""
    libc = ctypes.CDLL(None)
    abi = libc.syscall(444, None, 0, 1)  # landlock_create_ruleset, VERSION
    require(abi >= 3, "landlock_required")
    # Handle execute, write, all removal and creation types, refer and truncate.
    handled = (1 << 0) | (1 << 1) | sum(1 << i for i in range(4, 15))
    # Only allow regular writes, removals, mkdir, regular creation, refer and truncate.
    allowed = sum(1 << i for i in (1, 4, 5, 7, 8, 13, 14))
    rules = libc.syscall(444, struct.pack("=Q", handled), 8, 0)
    require(rules >= 0, "landlock_create")
    try:
        require(libc.syscall(445, rules, 1, struct.pack("=Qi", allowed, fd), 0) == 0,
                "landlock_path_rule")
        require(libc.prctl(38, 1, 0, 0, 0) == 0, "no_new_privileges")
        require(libc.syscall(446, rules, 0) == 0, "landlock_apply")
    finally:
        os.close(rules)
    return abi


class Volume:
    def __init__(self, fd):
        self.fd = fd
        self.info = os.fstat(fd)
        self.ident = mount_id(fd)
        self.limit = capacity(os.fstatvfs(fd))
        self.used = []
        self.check()
        with os.scandir(fd) as entries:
            require(next(entries, None) is None, "mount_not_empty")
        fs = os.fstatvfs(fd)
        require(fs.f_bavail == fs.f_blocks, "mount_in_use")

    def check(self):
        parent = ROOT.parent.lstat()
        st = ROOT.lstat()
        require(ROOT.resolve(strict=True) == ROOT and stat.S_ISDIR(parent.st_mode)
                and parent.st_uid == 0 and not parent.st_mode & 0o022
                and parent.st_dev != st.st_dev and os.path.samestat(st, self.info)
                and stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700
                and (st.st_uid, st.st_gid) == (os.getuid(), os.getgid()), "private_mount_required")
        require(mount_id(self.fd) == self.ident and capacity(os.fstatvfs(self.fd)) == self.limit,
                "changed_mount")
        device = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}".encode()
        topology(bounded("/proc/self/mountinfo", 1024**2), self.ident, device)

    def private(self, fd, *, unnamed=False):
        info = os.fstat(fd)
        directory = stat.S_ISDIR(info.st_mode)
        require(info.st_dev == self.info.st_dev and mount_id(fd) == self.ident
                and info.st_uid == os.getuid() and
                ((directory and not unnamed and stat.S_IMODE(info.st_mode) == 0o700)
                 or (stat.S_ISREG(info.st_mode) and info.st_nlink == int(not unnamed)
                     and stat.S_IMODE(info.st_mode) in (0o400, 0o600))), "nonprivate_trial_object")
        return info

    def tree(self):
        self.check()
        pending, count = [self.fd], 0
        with ExitStack() as stack:
            while pending:
                parent = pending.pop()
                with os.scandir(parent) as entries:
                    for entry in entries:
                        count += 1
                        require(count <= 32, "unexpected_objects")
                        fd = os.open(entry.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                        try:
                            if stat.S_ISDIR(self.private(fd).st_mode):
                                child = os.open(".", DIRECTORY, dir_fd=fd)
                                stack.callback(os.close, child)
                                pending.append(child)
                        finally:
                            os.close(fd)

    @contextmanager
    def full(self, stage):
        self.tree()
        require((stage, len(self.used)) in (("detection", 0), ("metadata", 1)), "reservation_budget")
        flags = os.O_TMPFILE | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC
        file = os.open(".", flags, 0o600, dir_fd=self.fd)
        try:
            require(self.private(file, unnamed=True).st_size == 0, "unnamed_file_required")
            fs = os.fstatvfs(file)
            size = fs.f_bavail * fs.f_frsize
            require(0 < size <= self.limit == capacity(fs), "reservation_out_of_bounds")
            os.posix_fallocate(file, 0, size)
            require(os.fstatvfs(file).f_bfree == 0, "space_remaining")
            try:
                os.pwrite(file, b"x", size)
            except OSError as exc:
                require(exc.errno == errno.ENOSPC, "wrong_probe_error")
            else:
                raise Invalid("enospc_not_observed")
            self.used.append(size)
            yield
        finally:
            os.close(file)
            require(os.fstatvfs(self.fd).f_bavail > 0, "reservation_not_released")


MATCH = "Synthetic storage control"
FIRST = "Earlier synthetic observation"


def snapshot():
    import events
    with closing(events.Log()) as log:
        require(log.integrity()["valid"] and not log.db.in_transaction, "history_integrity")
        rows = log.db.execute("SELECT id,at,level,path,reason,sha FROM events ORDER BY id").fetchall()
        chain = log.db.execute("SELECT action,hash FROM activity ORDER BY seq").fetchall()
        require(not log.db.execute("SELECT 1 FROM vault_proofs").fetchone(), "orphan_proof")
        return rows, chain


class Trial:
    def __init__(self, volume, source):
        self.volume = volume
        self.program = str(source / "hearthav")
        self.clean = HOME / "garden.txt"
        self.marked = HOME / "library.txt"
        self.notes = {self.clean: b"The garden opens on Monday.\n", self.marked: b"Library hours on Tuesday.\n"}
        self.sha = hashlib.sha256(self.notes[self.marked]).hexdigest()
        self.tags = {}
        for path, data in self.notes.items():
            with path.open("xb") as output:
                output.write(data)
                output.flush()
                self.tags[path] = volume.private(output.fileno())
        self.intact()

    def verify(self, path, fd, mode=0o600):
        data = self.notes[path]
        st = self.volume.private(fd)
        require(os.path.samestat(st, self.tags[path]) and stat.S_IMODE(st.st_mode) == mode
                and os.pread(fd, len(data) + 1, 0) == data, "fixture_changed")

    def intact(self):
        self.volume.tree()
        for path in self.notes:
            with path.open("rb") as f:
                self.verify(path, f.fileno())

    def cli(self, paths, expected):
        import scanner
        seen = []

        def signature(fd):
            require(len(seen) < len(paths), "extra_inspection")
            path = paths[len(seen)]
            self.verify(path, fd)
            seen.append(path)
            if path == self.marked:
                return "match", MATCH

        engine = SimpleNamespace(info={"db_time": int(time.time())}, scan=signature)
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(scanner, "Engine", lambda: nullcontext(engine)), \
                patch.object(sys, "argv", [self.program, "scan", *map(str, paths)]), \
                patch.object(sys, "path", sys.path.copy()), redirect_stdout(output), redirect_stderr(errors):
            try:
                runpy.run_path(self.program, run_name="__main__")
            except SystemExit as exc:
                require(exc.code == expected, "unexpected_cli_exit")
            else:
                raise Invalid("missing_cli_exit")
        require(seen == paths, "inspection_count")
        self.intact()
        out, err = output.getvalue(), errors.getvalue()
        if self.marked in paths:
            require("[MATCH]" in out and MATCH in out and self.sha in out, "missing_positive")
        if expected == 2:
            require("Manual scan incomplete" in err and "local history" in err and "rescan" in err
                    and "signature hits" not in out and "[ERROR]" not in out, "ambiguous_interruption")
        else:
            require(not err and f"· {expected} signature hits · 0 heuristic flags · 0 limits · 0 errors" in out,
                    "wrong_scan_summary")

    def scan_trial(self):
        import events
        self.cli([self.clean], 0)
        with closing(events.Log()) as log:
            log.emit("review", self.marked, FIRST)
        prefix, chain = snapshot()
        require(len(prefix) == 1 and prefix[0][4] == FIRST, "missing_prior_event")
        emit = events.Log.emit
        observed = []

        def save(log, level, path, reason, sha):
            require((level, path, reason, sha) == ("match", self.marked, MATCH, self.sha), "wrong_notice")
            # Flush the already committed scan start. A recycled WAL frame
            # could otherwise satisfy an event write on a full filesystem.
            result = log.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            require(result == (0, 0, 0), "wal_not_ready")
            with self.volume.full("detection"):
                try:
                    return emit(log, level, path, reason, sha)
                except sqlite3.Error as exc:
                    code = getattr(exc, "sqlite_errorcode", None)
                    if code is None and str(exc) == "database or disk is full":
                        code = 13  # Python 3.10 lacks sqlite_errorcode.
                    require(code == 13 and not log.db.in_transaction, "sqlite_full_not_confirmed")
                    observed.append(code)
                    raise

        paths = [self.clean, self.marked]
        with patch.object(events.Log, "emit", save):
            self.cli(paths, 2)
        rows, after = snapshot()
        require(observed == [13] and rows == prefix and after[:len(chain)] == chain,
                "history_prefix_not_preserved")
        require([action for action, _ in after[len(chain):]] == ["scan_started", "scan_interrupted"],
                "interruption_not_recorded")
        self.cli(paths, 1)
        rows, retry = snapshot()
        require(len(rows) == 2 and rows[:1] == prefix and
                rows[1][2:] == ("match", os.fsencode(self.marked), MATCH, self.sha)
                and retry[:len(after)] == after and retry[-1][0] == "scan_completed", "scan_retry")
        report("manual", sqlite_full=True, enospc=True, reserved_bytes=self.volume.used[0],
               exits=[0, 2, 1], match_visible=True, earlier_rows=1, retry_rows=len(rows))
        return rows, retry

    def vault_trial(self, rows, chain):
        import vault
        original = vault.opened
        observed = []

        @contextmanager
        def opening(name, flags, parent=None):
            with original(name, flags, parent) as fd:
                if name != "info.json":
                    yield fd
                    return
                path = Path(os.readlink(f"/proc/self/fd/{fd}"))
                require(path.parent.parent == vault.VAULT and re.fullmatch("[0-9a-f]{32}", path.parent.name)
                        and path.name == name and self.volume.private(fd).st_size == 0,
                        "unexpected_metadata_target")
                with self.volume.full("metadata"):
                    try:
                        yield fd
                    except OSError as exc:
                        require(exc.errno == errno.ENOSPC, "metadata_not_full")
                        observed.append(exc.errno)
                        raise

        with patch.object(vault, "opened", opening):
            try:
                vault.isolate(self.marked, self.sha, actor="cli")
            except OSError as exc:
                require(exc.errno == errno.ENOSPC and observed == [errno.ENOSPC], "wrong_isolation_failure")
            else:
                raise Invalid("unexpected_isolation")
        self.intact()
        earlier, after = snapshot()
        require(earlier == rows and after[:len(chain)] == chain and not any(vault.VAULT.iterdir())
                and [a for a, _ in after[len(chain):]] == ["quarantine_requested", "quarantine_failed"],
                "incomplete_isolation_cleanup")
        key = vault.isolate(self.marked, self.sha, actor="cli")
        self.volume.tree()
        require(not self.marked.exists() and [item for item, _ in vault.items()] == [key], "isolation_retry")
        with (vault.VAULT / key / "payload").open("rb") as payload:
            self.verify(self.marked, payload.fileno(), 0o400)
        require(vault.restore(key, actor="cli") == self.marked, "wrong_restore_path")
        self.intact()
        earlier, retry = snapshot()
        require(earlier == rows and retry[:len(after)] == after and retry[-1][0] == "restored"
                and not any(vault.VAULT.iterdir()), "restore_retry")
        report("quarantine", enospc=True, reserved_bytes=self.volume.used[1],
               restored=True, intact_inputs=2, history_valid=True)


def restrict_external(event, args):
    """After VM identification, the Python workload needs only local files."""
    if event.startswith(("socket.", "subprocess.")) or event in ("os.system", "os.exec", "os.posix_spawn", "os.kill"):
        raise Invalid("unexpected_external_operation")
    if event == "sqlite3.connect":
        require(args and os.fsencode(args[0]) == os.fsencode(STATE / "history.sqlite"), "unexpected_history_path")


def trial(source):
    guest(source)
    sys.addaudithook(restrict_external)
    fd = os.open(ROOT, DIRECTORY)
    try:
        volume = Volume(fd)
        abi = confine(fd)
        os.umask(0o077)
        os.mkdir("home", mode=0o700, dir_fd=fd)
        volume.tree()
        os.environ.clear()
        os.environ.update(HOME=str(HOME), TMPDIR=str(HOME), SQLITE_TMPDIR=str(HOME), PATH="/usr/bin:/bin")
        os.chdir(HOME)
        sys.path.insert(0, str(source))
        import events
        import guard
        import scanner
        import vault
        require(scanner.HERE == source and scanner.HOME == vault.HOME == HOME
                and scanner.STATE == events.STATE == vault.STATE == STATE
                and vault.VAULT == STATE / "quarantine", "wrong_application_paths")
        report("ready", capacity_bytes=volume.limit, landlock_abi=abi, sqlite=sqlite3.sqlite_version,
               python=".".join(map(str, sys.version_info[:3])))
        with patch.object(guard, "local_anchor", lambda: None), patch.object(guard, "managed_generation", lambda: None), \
                patch.object(vault, "_locations", lambda: [(vault.VAULT, None)]):
            test = Trial(volume, source)
            test.vault_trial(*test.scan_trial())
            volume.tree()
            require(len(volume.used) == 2, "missing_control")
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    try:
        trial(args.source)
    except Invalid as exc:
        report("incomplete", reason=str(exc))
    except Exception as exc:
        report("incomplete", reason=type(exc).__name__, errno=getattr(exc, "errno", None))
    else:
        report("complete", accepted=True)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
