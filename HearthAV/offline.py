#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone offline comparison. Run from trusted recovery media, outside the inspected OS."""
import argparse
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import subprocess

# Never load any module, configuration or program from the volume being examined.
ROOTS = (
    "boot", "usr/lib/modules", "usr/lib/firmware", "usr/lib/systemd", "usr/lib/hearthav",
    "usr/lib/x86_64-linux-gnu/security", "usr/lib/aarch64-linux-gnu/security",
    "usr/lib/riscv64-linux-gnu/security", "usr/lib/powerpc64le-linux-gnu/security",
    "usr/lib64/security", "usr/lib/security", "lib64/security", "lib/security",
    "usr/bin", "usr/sbin", "etc/kernel", "etc/kernelstub",
    "etc/modprobe.d", "etc/modules-load.d", "etc/initramfs-tools", "etc/systemd", "etc/pam.d",
    "etc/udev/rules.d", "etc/ld.so.conf.d", "etc/sudoers.d", "etc/cron.d", "etc/dkms",
)
FILES = (
    "etc/passwd", "etc/group", "etc/sudoers", "etc/fstab", "etc/ld.so.preload",
    "etc/freshclam.conf", "etc/clamav/freshclam.conf",
    "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "usr/lib/x86_64-linux-gnu/libc.so.6",
    "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "usr/lib/aarch64-linux-gnu/libc.so.6",
    "usr/lib/riscv64-linux-gnu/ld-linux-riscv64-lp64d.so.1", "usr/lib/riscv64-linux-gnu/libc.so.6",
    "usr/lib/powerpc64le-linux-gnu/ld64.so.2", "usr/lib/powerpc64le-linux-gnu/libc.so.6",
    "usr/lib64/ld-linux-x86-64.so.2", "usr/lib64/ld-linux-aarch64.so.1", "usr/lib64/libc.so.6",
    "usr/lib/ld-linux-x86-64.so.2", "usr/lib/ld-linux-aarch64.so.1", "usr/lib/libc.so.6",
    "lib64/ld-linux-x86-64.so.2", "lib64/ld-linux-aarch64.so.1", "lib64/libc.so.6",
    "lib/ld-linux-x86-64.so.2", "lib/ld-linux-aarch64.so.1", "lib/libc.so.6",
    "lib/ld-musl-x86_64.so.1", "lib/ld-musl-aarch64.so.1",
    "lib/ld-musl-riscv64.so.1", "lib/ld-musl-powerpc64le.so.1",
    "usr/lib/ld-musl-x86_64.so.1", "usr/lib/ld-musl-aarch64.so.1",
    "usr/lib/ld-musl-riscv64.so.1", "usr/lib/ld-musl-powerpc64le.so.1",
    "usr/lib/sudo/sudoers.so", "usr/lib64/sudo/sudoers.so", "usr/libexec/sudo/sudoers.so",
    "usr/lib/polkit-1/polkitd", "usr/libexec/polkit-1/polkitd",
)
_MERGED_LIB_TARGETS = {
    "lib": ("usr/lib", "/usr/lib"),
    "lib64": ("usr/lib64", "/usr/lib64", "usr/lib", "/usr/lib"),
}
MAX_MANIFEST = 24*1024**2
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW


BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def has_bidi(text):
    """Detect Unicode bidirectional override/control characters (O-09)."""
    return any(ch in BIDI_CONTROLS for ch in text)


def safe_text(text):
    """Ensure strict RFC 8259 UTF-8 JSON compatibility without losing non-UTF-8 POSIX bytes (O-09)."""
    try:
        text.encode("utf-8", "strict")
        return text
    except UnicodeEncodeError:
        try:
            raw = text.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            raw = text.encode("utf-16", "surrogatepass")
        return "nonutf8+b64:" + base64.b64encode(raw).decode("ascii")


def _sanitize_json(obj):
    if isinstance(obj, str):
        return safe_text(obj)
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            nk = safe_text(k) if isinstance(k, str) else k
            if nk in cleaned:
                raise ValueError("Normalized JSON key collision")
            cleaned[nk] = _sanitize_json(v)
        return cleaned
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json(v) for v in obj]
    return obj


def encode(obj):
    raw = (json.dumps(_sanitize_json(obj), sort_keys=True, separators=(",",":"), ensure_ascii=True)+"\n").encode("ascii")
    return raw.replace(b"\x7f", b"\\u007f")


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


# The independent reader never receives a filename, a manifest or a scan command.
# Keep PROTECTED aligned with hearthav-offline-reader output validation.
PROTECTED = re.compile(r"etc/(?:sudoers|sudoers\.d/README)|boot/(?:vmlinuz|System\.map)-[0-9][A-Za-z0-9._+~-]{0,127}")
# Additional single-component /etc/sudoers.d/* drop-ins handled explicitly in Survey (O-03).
SUDOERS_DROPIN = re.compile(r"etc/sudoers\.d/[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
HASH = re.compile(r"[0-9a-f]{64}")
def _default_reader():
    here = Path(__file__).resolve().parent
    direct = here / "hearthav-offline-reader"
    if direct.is_file():
        return direct
    for base in (here, here.parent.parent if here.parent.name == "src" else here):
        cand = base / "prebuilt" / "hearthav-offline-reader"
        if cand.is_file():
            return cand
    return direct


READER = _default_reader()


def trusted_reader(path, excluded):
    for directory in path.parents:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError("Use a root-owned recovery directory with protected parents")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1 or
            info.st_mode & 0o6022 or not info.st_mode & 0o001 or info.st_dev in excluded):
        raise ValueError("Reader must be a trusted root-owned executable outside both inspected volumes")


def parse_reader(blob, root, boot=None):
    if len(blob) > 16384 or not blob.endswith(b"\n"):
        raise ValueError("Invalid recovery helper output")
    header, *lines = blob.decode("ascii").splitlines()
    if boot is not None:
        if not lines or header != f"BOOT {boot.st_dev} {boot.st_ino}":
            raise ValueError("Unexpected boot volume")
        header, *lines = lines
    if len(lines) > 32 or header != f"HAVR1 {root.st_dev} {root.st_ino} 65534 {len(lines)}":
        raise ValueError("Unexpected recovery target, privilege state or response count")
    records = {}
    for line in lines:
        fields = line.split(" ")
        if (len(fields) != 13 or not PROTECTED.fullmatch(fields[0]) or fields[0] in records
                or not HASH.fullmatch(fields[-2]) or fields[-1] != "-" and not HASH.fullmatch(fields[-1])):
            raise ValueError("Invalid or duplicate protected record")
        dev, ino, mode, uid, gid, size, ms, mn, cs, cn = map(int,fields[1:11])
        target = boot if boot is not None and fields[0].startswith("boot/") else root
        if (dev != target.st_dev or not stat.S_ISREG(mode) or uid or mode & 0o022 or
                not 0 < size <= 512*1024**2 or not 0 <= mn < 10**9 or not 0 <= cn < 10**9):
            raise ValueError("Unsafe protected record")
        ident = (dev, ino, mode, uid, gid, size, ms*10**9+mn, cs*10**9+cn)
        records[fields[0]] = (ident, fields[-2], "" if fields[-1]=="-" else fields[-1])
    return records


def protected_files(path, system, esp, boot_path=None, boot=None):
    info = os.fstat(system)
    excluded = {info.st_dev, os.fstat(esp).st_dev}
    extra = os.fstat(boot) if boot is not None else None
    if extra:
        excluded.add(extra.st_dev)
    trusted_reader(READER, excluded)
    # sudo reads the password from the recovery terminal, never the baseline stream.
    # -k with a command bypasses cached auth and does not refresh the sudo timestamp.
    args = ["/usr/bin/sudo", "-k", "--", str(READER), str(path)]
    if extra:
        args.append(str(boot_path))
    result = subprocess.run(args,
                            cwd="/", env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180)
    if result.returncode:
        raise ValueError("Protected inspection failed. No ordinary-mode fallback was used")
    return parse_reader(result.stdout, info, extra)


def check_identity(info, record):
    actual = (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_size,
              info.st_mtime_ns,info.st_ctime_ns)
    if (actual != record[0] or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode)
            or info.st_uid or info.st_mode & 0o022):
        raise ValueError("Protected file identity changed during verification")


class Survey:
    def __init__(self, protected=None):
        self.protected = None if protected is None else dict(protected)
        self.verified = {}
        self.entries = {}
        self._raw_keys = {}
        self.gaps = set()
        self.remaining = 16*1024**3
        self.names = 0
        self.bytes = 0

    def record(self, key, value):
        safe_key = safe_text(key)
        prev_raw = self._raw_keys.get(safe_key)
        if prev_raw is not None and prev_raw != key:
            raise ValueError("Normalized entry key collision")
        self._raw_keys[safe_key] = key
        self.bytes += len(encode(safe_key))+68
        if self.bytes > MAX_MANIFEST-1024**2:
            raise ValueError("Manifest size budget exceeded")
        self.entries[safe_key] = sha(encode(value))

    def visit(self, parent, name, key, device, *, selected=False):
        self.names += 1
        if self.names > 90000:
            raise ValueError("Entry count budget exceeded")
        if (key.count("/") > 32 or len(os.fsencode(key)) > 1024):
            self.gaps.add("path_limit")
            return
        # Match FAT32 ESP loader/random-seed case-insensitively (O-02).
        if key == "root/boot/efi" or key.lower() == "esp/loader/random-seed":
            return
        safe_key = safe_text(key)
        if has_bidi(key):
            self.gaps.add("bidi:" + safe_key)
        try:
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            relative = key.removeprefix("root/")
            is_sudoers_dropin = key.startswith("root/") and bool(SUDOERS_DROPIN.fullmatch(relative))
            in_sudoers_d = key.startswith("root/etc/sudoers.d/")
            if self.protected is not None and (
                PROTECTED.fullmatch(relative)
                or (is_sudoers_dropin and relative in self.protected)
            ):
                result = self.protected.pop(relative, None)
                if result is None or st.st_dev != device:
                    raise ValueError("Protected target missing from reader output")
                check_identity(st,result)
                if st.st_size > self.remaining:
                    raise ValueError("Insufficient protected survey budget")
                self.remaining -= st.st_size
                _, digest, caps = result
                self.record(key,[st.st_mode,st.st_uid,st.st_gid,digest,caps])
                self.verified[safe_key] = dict(bytes=st.st_size,sha256=digest)
                return
            if st.st_dev != device:
                self.gaps.add(safe_key)
                return
            meta = [st.st_mode, st.st_uid, st.st_gid]
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(name, dir_fd=parent)
                if has_bidi(target):
                    self.gaps.add("bidi:" + safe_key)
                self.record(key, meta+["link", safe_text(target)])
                if selected or in_sudoers_d:
                    self.gaps.add(safe_key)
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
                self.gaps.add(safe_key)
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
                                self.gaps.add(safe_key)
                    if os.fstat(f.fileno()).st_ctime_ns != st.st_ctime_ns:
                        raise OSError("Unstable file")
                self.record(key, meta+[digest.hexdigest(), caps])
            finally:
                os.close(pin)
        except FileNotFoundError:
            if not selected:
                self.gaps.add(safe_key)
        except OSError:
            self.gaps.add(safe_key)
            if "st" in locals():
                self.record(key, ["unavailable",st.st_mode,st.st_size,st.st_uid,st.st_gid,st.st_mtime_ns])

    def select(self, fd, relative):
        current = os.dup(fd)
        parts = relative.split("/")
        device = os.fstat(fd).st_dev
        try:
            for depth, part in enumerate(parts[:-1]):
                try:
                    other = os.open(part, DIR, dir_fd=current)
                except FileNotFoundError:
                    return
                except OSError as exc:
                    if depth == 0 and part in _MERGED_LIB_TARGETS and exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        try:
                            target = os.readlink(part, dir_fd=current)
                        except OSError:
                            target = None
                        if target in _MERGED_LIB_TARGETS[part]:
                            return
                    raise
                os.close(current)
                current = other
                if os.fstat(current).st_dev != device:
                    raise OSError("Unexpected filesystem")
            self.visit(current, parts[-1], "root/"+relative, device, selected=True)
        except OSError:
            self.gaps.add(safe_text("root/"+relative))
        finally:
            os.close(current)

    def scan(self, system, esp, boot=None):
        for path in ROOTS + FILES:
            if path == "boot" and boot is not None:
                st = os.fstat(boot)
                self.record("root/boot", [st.st_mode, st.st_uid, st.st_gid, "dir"])
                with os.scandir(boot) as entries:
                    for entry in entries:
                        self.visit(boot, entry.name, "root/boot/"+entry.name, st.st_dev)
            else:
                self.select(system, path)
        with os.scandir(esp) as it:
            for item in it:
                self.visit(esp, item.name, "esp/"+item.name, os.fstat(esp).st_dev)
        for required in ("root/boot/", "root/usr/bin/", "root/usr/lib/modules/", "esp/efi/"):
            if not any(k.lower().startswith(required) for k in self.entries):
                self.gaps.add(required+"missing")
        if self.protected is not None:
            if self.protected:
                raise ValueError("Protected files disappeared or were inaccessible to the survey")
            for key in ("root/etc/sudoers","root/etc/sudoers.d/README"):
                if key not in self.verified:
                    self.gaps.add(key)
            for prefix in ("root/boot/vmlinuz-", "root/boot/System.map-"):
                if not any(k.startswith(prefix) for k in self.verified):
                    self.gaps.add(prefix+"missing")
        if len(self.gaps) > 1024:
            raise ValueError("Excessive unreadable entries")
        result = dict(format="hearthav-offline-v1", entries=self.entries, gaps=sorted(self.gaps))
        if self.protected is not None:
            result["protected_files"] = self.verified
        if boot is not None:
            result["separate_boot"] = True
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
    if "protected_files" in doc:
        details = doc["protected_files"]
        if not isinstance(details,dict) or len(details)>32:
            raise ValueError("Invalid protected file inventory")
        for key, item in details.items():
            if (not key.startswith("root/") or not PROTECTED.fullmatch(key[5:]) or
                    key not in doc["entries"] or key in doc["gaps"] or not isinstance(item,dict)
                    or type(item.get("bytes")) is not int or not 0 < item["bytes"] <= 512*1024**2
                    or not isinstance(item.get("sha256"),str) or not HASH.fullmatch(item["sha256"])):
                raise ValueError("Invalid protected file digest")
    return doc


def compare(before, after):
    old, new = before["entries"], after["entries"]
    before_full, after_full = before.get("protected_files",{}), after.get("protected_files",{})
    # A previous metadata-only fingerprint cannot be compared to a content hash.
    gained = set(before["gaps"]) & set(after_full)
    delta = [dict(path=k, before=old.get(k), after=new.get(k))
             for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k) and k not in gained]
    gaps = sorted(set(before["gaps"]) | set(after["gaps"]))
    result = dict(changes=len(delta), first_changes=delta[:128], incomplete=bool(gaps),
                  baseline_gaps=before["gaps"], current_gaps=after["gaps"], entries=len(new))
    if "protected_files" in after:
        result.update(protected_files=after_full, newly_verified=sorted(gained),
                      protected_content_changes=sorted(k for k in before_full.keys() & after_full.keys()
                                                       if before_full[k]["sha256"] != after_full[k]["sha256"]))
    return result, 1 if delta else 2 if gaps else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("collect","check"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--esp", type=Path, required=True)
    parser.add_argument("--boot", type=Path, help="Separate read-only Linux boot volume, distinct from EFI")
    parser.add_argument("--protected", action="store_true",
                        help="Use the restricted sudo reader on a separate read-only recovery target")
    parser.add_argument("--sha256", help="Digest kept independently of the baseline read on standard input")
    args = parser.parse_args()
    if os.geteuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("Use an ordinary account on the trusted recovery system")
    if (args.action == "check") != bool(args.sha256):
        parser.error("Supply --sha256 only for check")
    if args.action == "check":
        before = baseline(sys.stdin.buffer.read(MAX_MANIFEST+1), args.sha256)
        if "protected_files" in before and not args.protected:
            raise ValueError("A protected baseline requires --protected")
        if before.get("separate_boot", False) is not bool(args.boot):
            raise ValueError("Use the same separate --boot layout as the reference")
    root = open_volume(args.root)
    try:
        esp = open_volume(args.esp)
        try:
            if os.fstat(esp).st_dev == os.fstat(root).st_dev:
                raise ValueError("Use a separate EFI volume")
            boot = open_volume(args.boot) if args.boot else None
            try:
                if boot is not None and os.fstat(boot).st_dev in {os.fstat(root).st_dev, os.fstat(esp).st_dev}:
                    raise ValueError("Use distinct root, boot and EFI volumes")
                extra = protected_files(args.root,root,esp,args.boot,boot) if args.protected else None
                current = Survey(extra).scan(root, esp, boot)
            finally:
                if boot is not None:
                    os.close(boot)
        finally:
            os.close(esp)
    finally:
        os.close(root)
    if args.action == "collect":
        if args.protected:
            print("Fully hashed protected files", len(current["protected_files"]), file=sys.stderr)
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
    except (ValueError, RecursionError, OSError, subprocess.SubprocessError) as exc:
        print("Offline check failed", ascii(str(exc))[:240], file=sys.stderr)
        sys.exit(2)
