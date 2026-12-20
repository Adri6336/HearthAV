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
