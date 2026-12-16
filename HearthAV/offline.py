#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone offline comparison. Run from trusted recovery media, outside the inspected OS."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

# Never load any module, configuration or program from the volume being examined.
ROOTS = ("boot", "usr/lib/modules", "usr/lib/firmware", "usr/lib/systemd", "usr/lib/hearthav",
         "usr/lib/x86_64-linux-gnu/security", "usr/bin", "usr/sbin", "etc/kernel", "etc/kernelstub",
         "etc/modprobe.d", "etc/modules-load.d", "etc/initramfs-tools", "etc/systemd", "etc/pam.d",
         "etc/udev/rules.d", "etc/ld.so.conf.d", "etc/sudoers.d", "etc/cron.d", "etc/dkms")
FILES = ("etc/passwd", "etc/group", "etc/sudoers", "etc/fstab", "etc/ld.so.preload",
         "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "usr/lib/x86_64-linux-gnu/libc.so.6")
MAX_MANIFEST = 24*1024**2
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=True)+"\n").encode()


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def open_volume(path):
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError("Use a separate, absolute, read-only mount path")
    fd = os.open("/", DIR)
    try:
        for name in path.parts[1:]:
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        if not os.fstatvfs(fd).f_flag & os.ST_RDONLY or os.fstat(fd).st_dev == os.stat("/").st_dev:
            raise ValueError("Refusing a writable volume or the running root filesystem")
        return os.dup(fd)
    finally:
        os.close(fd)


class Survey:
    def __init__(self):
        self.entries = {}
        self.gaps = set()
        self.remaining = 16*1024**3
        self.names = 0
        self.bytes = 0

    def record(self, key, value):
        self.bytes += len(encode(key))+68
        if self.bytes > MAX_MANIFEST-1024**2:
            raise ValueError("Manifest size budget exceeded")
        self.entries[key] = sha(encode(value))

    def visit(self, parent, name, key, device, *, selected=False):
        self.names += 1
        if self.names > 90000:
            raise ValueError("Entry count budget exceeded")
        if (key.count("/") > 32 or len(os.fsencode(key)) > 1024):
            self.gaps.add("path_limit")
            return
        if key in ("root/boot/efi", "esp/loader/random-seed"):
            return
        try:
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if st.st_dev != device:
                self.gaps.add(key)
                return
            meta = [st.st_mode, st.st_uid, st.st_gid]
            if stat.S_ISLNK(st.st_mode):
                self.record(key, meta+["link", os.readlink(name, dir_fd=parent)])
                if selected:
                    self.gaps.add(key)
                return
            if stat.S_ISDIR(st.st_mode):
                self.record(key, meta+["dir"])
                child = os.open(name, DIR, dir_fd=parent)
                try:
                    with os.scandir(child) as it:
                        for item in it:
                            self.visit(child, item.name, key+"/"+item.name, device)
                finally:
                    os.close(child)
                return
            if not stat.S_ISREG(st.st_mode) or st.st_size > min(self.remaining, 512*1024**2):
                self.gaps.add(key)
                self.record(key, meta+["unread", st.st_size, st.st_mtime_ns])
                return
            self.remaining -= st.st_size
            pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                if not os.path.samestat(os.fstat(pin), st):
                    raise OSError("Unstable file")
                digest = hashlib.sha256()
                caps = ""
                with open(f"/proc/self/fd/{pin}", "rb") as f:
                    left = st.st_size
                    while left:
                        block = f.read(min(left, 256*1024))
                        if not block:
                            raise OSError("Short read")
                        left -= len(block)
                        digest.update(block)
                    if key.startswith("root/"):
                        try:
                            caps = sha(os.getxattr(f.fileno(), "security.capability"))
                        except OSError as e:
                            if e.errno != errno.ENODATA:
                                self.gaps.add(key)
                    if os.fstat(f.fileno()).st_ctime_ns != st.st_ctime_ns:
                        raise OSError("Unstable file")
                self.record(key, meta+[digest.hexdigest(), caps])
            finally:
                os.close(pin)
        except FileNotFoundError:
            if not selected:
                self.gaps.add(key)
        except OSError:
            self.gaps.add(key)
            if "st" in locals():
                self.record(key, ["unavailable",st.st_mode,st.st_size,st.st_uid,st.st_gid,st.st_mtime_ns])

    def select(self, fd, relative):
        current = os.dup(fd)
        parts = relative.split("/")
        device = os.fstat(fd).st_dev
        try:
            for part in parts[:-1]:
                other = os.open(part, DIR, dir_fd=current)
                os.close(current)
                current = other
                if os.fstat(current).st_dev != device:
                    raise OSError("Unexpected filesystem")
            self.visit(current, parts[-1], "root/"+relative, device, selected=True)
        except OSError:
            self.gaps.add("root/"+relative)
        finally:
            os.close(current)

    def scan(self, system, esp):
        for path in ROOTS + FILES:
            self.select(system, path)
        with os.scandir(esp) as it:
            for item in it:
                self.visit(esp, item.name, "esp/"+item.name, os.fstat(esp).st_dev)
        for required in ("root/boot/", "root/usr/bin/", "root/usr/lib/modules/", "esp/efi/"):
            if not any(k.lower().startswith(required) for k in self.entries):
                self.gaps.add(required+"missing")
        if len(self.gaps) > 1024:
            raise ValueError("Excessive unreadable entries")
        result = dict(format="hearthav-offline-v1", entries=self.entries, gaps=sorted(self.gaps))
        if len(encode(result)) > MAX_MANIFEST:
            raise ValueError("Manifest size budget exceeded")
        return result


def baseline(blob, expected):
    if len(blob) > MAX_MANIFEST or sha(blob) != expected:
        raise ValueError("The manifest does not match the independently saved SHA-256")
    doc = json.loads(blob)
    if (not isinstance(doc, dict) or doc.get("format") != "hearthav-offline-v1"
            or not isinstance(doc.get("entries"), dict) or not doc["entries"]
            or not isinstance(doc.get("gaps"), list)
            or not all(isinstance(k,str) for k in doc["gaps"])
            or not all(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) for v in doc["entries"].values())):
        raise ValueError("Invalid baseline")
    return doc


def compare(before, after):
    old, new = before["entries"], after["entries"]
    delta = [dict(path=k, before=old.get(k), after=new.get(k))
             for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)]
    gaps = sorted(set(before["gaps"]) | set(after["gaps"]))
    result = dict(changes=len(delta), first_changes=delta[:128], incomplete=bool(gaps),
                  baseline_gaps=before["gaps"], current_gaps=after["gaps"], entries=len(new))
    return result, 1 if delta else 2 if gaps else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("collect","check"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--esp", type=Path, required=True)
    parser.add_argument("--sha256", help="Digest kept independently of the baseline read on standard input")
    args = parser.parse_args()
    if os.geteuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("Use an ordinary account on the trusted recovery system")
    if (args.action == "check") != bool(args.sha256):
        parser.error("Supply --sha256 only for check")
    if args.action == "check":
        before = baseline(sys.stdin.buffer.read(MAX_MANIFEST+1), args.sha256)
    root = open_volume(args.root)
    try:
        esp = open_volume(args.esp)
        try:
            if os.fstat(esp).st_dev == os.fstat(root).st_dev:
                raise ValueError("Use a separate EFI volume")
            current = Survey().scan(root, esp)
        finally:
            os.close(esp)
    finally:
        os.close(root)
    if args.action == "collect":
        raw = encode(current)
        print("Baseline SHA-256", sha(raw), "entries", len(current["entries"]),
              "gaps", len(current["gaps"]), file=sys.stderr)
        sys.stdout.buffer.write(raw)
        return 2 if current["gaps"] else 0
    output, result = compare(before, current)
    sys.stdout.buffer.write(encode(output))
    return result


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RecursionError, OSError) as exc:
        print("Offline check failed", ascii(str(exc))[:240], file=sys.stderr)
        sys.exit(2)
