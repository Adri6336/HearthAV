#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Scan offline ext4 volumes from a trusted recovery system. Run as an ordinary user."""
import argparse
import base64
import contextlib
import ctypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
_APP_ROOT = HERE.parents[1] if HERE.parent.name == "src" and (HERE.parents[1] / "hearthav").is_file() else HERE
_MAX_SHIPPING_MANIFEST_BYTES = 262144


def _load_shipping_manifest(search_paths=None):
    """Load and SHA-256-verify shipping_manifest.json via O_NOFOLLOW and bounded read."""
    for path in (search_paths if search_paths is not None else (
        Path(__file__).with_name("shipping_manifest.json"), _APP_ROOT / "src" / "audit_policy" / "shipping_manifest.json")):
        if not os.path.lexists(path): continue
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= _MAX_SHIPPING_MANIFEST_BYTES:
                raise ValueError(f"Invalid shipping manifest file: {path}")
            buf = bytearray()
            while (chunk := os.read(fd, _MAX_SHIPPING_MANIFEST_BYTES - len(buf) + 1)):
                buf.extend(chunk)
                if len(buf) > _MAX_SHIPPING_MANIFEST_BYTES: raise ValueError(f"Shipping manifest too large: {path}")
        finally:
            os.close(fd)
        depth, in_s, esc = 0, False, False
        for b in buf:
            if in_s: in_s, esc = (False if b == 34 and not esc else True), (b == 92 and not esc)
            elif b == 34: in_s = True
            elif b in (91, 123):
                depth += 1
                if depth > 32: raise ValueError("Shipping manifest JSON nesting depth exceeded")
            elif b in (93, 125) and depth > 0: depth -= 1
        try:
            data = json.loads(buf.decode("utf-8"), parse_constant=lambda t: (_ for _ in ()).throw(ValueError(t)))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ValueError(f"Invalid shipping manifest JSON: {exc}") from exc
        if not isinstance(data, dict): raise ValueError("Shipping manifest must be a JSON object")
        expected_sha = data.get("sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64: raise ValueError("Shipping manifest missing valid sha256")
        payload = {k: v for k, v in data.items() if k != "sha256"}
        digest = hashlib.sha256(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")).hexdigest()
        if digest != expected_sha: raise ValueError("Shipping manifest SHA-256 integrity mismatch")
        return data
    raise ValueError("Missing shipping_manifest.json")


RUNTIME = tuple(_load_shipping_manifest()["offline_runtime_py"])
SCRIPT = HERE / "recovery.py"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/"}
PYTHON = ["/usr/bin/python3", "-I", "-B", "-S", str(SCRIPT)]
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
PIN = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_FILE = 256 * 1024**2
MAX_DETAILS = 256
MAX_PACKET = 32768
MAX_ENTRIES = 20000000
MAX_BYTES = 16 * 1024**4
HASH = re.compile(r"[0-9a-f]{64}")
PROTECTED = re.compile(r"root/etc/(?:sudoers|sudoers\.d/README)|"
                       r"(?:root/)?boot/(?:System\.map|vmlinuz)-[0-9][A-Za-z0-9._+~-]{0,127}")
SOURCE = re.compile(r"/dev/(?:(?:sd|vd|xvd)[a-z]+[1-9][0-9]*|(?:nvme[0-9]+n|mmcblk)[0-9]+p[1-9][0-9]*|loop[0-9]+(?:p[1-9][0-9]*)?)")
LV = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,62}/[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,62}")
REQUIRED = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
CRITICAL_PREFIXES = (
    "esp/", "boot/", "root/boot/", "root/etc/systemd/", "root/etc/ld.so",
    "root/etc/pam.d/", "root/etc/sudoers", "root/etc/cron", "root/etc/modules",
    "root/etc/modprobe.d/", "root/etc/udev/", "root/etc/ssh/",
    "root/usr/lib/modules/", "root/usr/lib/systemd/", "root/usr/bin/",
    "root/usr/sbin/", "root/usr/lib/hearthav/",
)
NOISY_MARKERS = (
    "over 256 mib", "exceeds 256 mib", "archive", "partially", "partial",
    "size limit", "entry limit", "depth limit",
)
CRITICAL_GAPS = (
    "Unexpected submount", "Empty protected file", "Missing protected digest",
    "No regular files seen", "No non-empty regular files", "Database age exceeds",
    "Skipped Timeshift snapshot",
)
TIMESHIFT_SNAPSHOT_KEYS = frozenset({
    "root/run/timeshift",
    *(f"root/{base}/{sub}" for base in ("timeshift", "timeshift-btrfs") for sub in (
        "snapshots", "snapshots-boot", "snapshots-daily", "snapshots-hourly",
        "snapshots-monthly", "snapshots-ondemand", "snapshots-weekly",
    )),
})


def is_timeshift_snapshot_key(key, st):
    """Skip only canonical root-owned Timeshift snapshot directories on offline root volumes."""
    return (key in TIMESHIFT_SNAPSHOT_KEYS and stat.S_ISDIR(st.st_mode)
            and st.st_uid == 0 and not (st.st_mode & 0o022))
CANCELLED = False
SESSION_ERRORS = (ValueError, OSError, subprocess.SubprocessError, RecursionError, KeyboardInterrupt)


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def notify(message):
    print(message, file=sys.stderr, flush=True)


def cancel(*_):
    # Delay interruption until a mapping, mount or inspection has a cleanup handler.
    global CANCELLED
    CANCELLED = True


def checkpoint():
    if CANCELLED:
        raise ValueError("Cancelled")


def trusted(path, *, executable=False, readonly=False, mount_tool=False):
    for parent in path.parents:
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022,
                "Expected protected, root-owned tool directories")
    st = path.lstat()
    # Standard distro mount/umount may be setuid root. Only invoke them after elevation.
    allow_setuid = (mount_tool and not readonly and os.geteuid() == 0 and
                    path in {Path(d) / n for d in ("/usr/bin", "/bin") for n in ("mount", "umount")})
    forbidden = 0o2022 if allow_setuid else 0o6022
    require(stat.S_ISREG(st.st_mode) and not st.st_uid and not st.st_mode & forbidden and
            (not executable or st.st_mode & 0o001), "Unsafe tool ownership or mode")
    if readonly:
        require(os.statvfs(path).f_flag & os.ST_RDONLY and st.st_nlink == 1,
                "Use verified, read-only recovery media")


def media():
    for name in (*RUNTIME, "hearth-engine"):
        trusted(HERE / name, executable=name == "hearth-engine", readonly=True)


def tool(name):
    # initramfs-tools may supply BusyBox applets without util-linux mount flags.
    if HERE == Path("/usr/lib/hearthav-premount") and name in ("mount", "umount", "dmsetup"):
        path = HERE / name
        trusted(path, executable=True, readonly=True)
        return str(path)
    for base in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        path = Path(base) / name
        if path.exists():
            real = path.resolve(strict=True)
            trusted(real, executable=True, mount_tool=name in ("mount", "umount"))
            return str(path)
    raise ValueError("Missing recovery OS dependency " + name)


def isolated_lvm():
    # Device-mapper events reach the recovery OS even from a private mount namespace.
    # Check configured values, not defaults. Never alter the OS policy or an existing VG.
    locations = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
    if not any(os.path.lexists(Path(d) / n) for d in locations for n in ("lvm", "pvscan")):
        return "absent"
    message = ("LVM autoactivation must be disabled on the disposable recovery OS first. "
               "See RECOVERY.md. No target was unlocked.")
    try:
        value = run("lvm", "config", "--typeconfig", "current", "--mergedconfig",
                    "activation/auto_activation_volume_list", capture=True)
    except (ValueError, OSError, subprocess.SubprocessError):
        raise ValueError(message) from None
    require(re.fullmatch(r"\s*auto_activation_volume_list\s*=\s*\[\s*\]\s*", value), message)
    return "autoactivation_disabled"


def _read_unlock_status(status_file):
    """Read the atomic 0600 exit-code file written by unlock_ui.py, or None if not written."""
    try:
        fd = os.open(status_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077 or st.st_nlink != 1 or not 0 < st.st_size <= 16):
            return None
        raw = stream.read(17).decode("ascii", errors="strict").strip()
        if raw in ("0", "1", "2"):
            return int(raw)
        return None


def _rescue_unlock_graphical(cryptsetup_path, args, display_name=None):
    """Show the HearthAV-styled GTK unlock screen on an isolated Xorg display (:1 / VT2)."""
    dialog = HERE / "unlock_ui.py"
    xinit = Path("/usr/bin/xinit")
    xorg = Path("/usr/bin/Xorg")
    if not xorg.is_file():
        xorg = Path("/usr/lib/xorg/Xorg")
    xauth = Path("/usr/bin/xauth")
    if not (dialog.is_file() and xinit.is_file() and xorg.is_file() and xauth.is_file()):
        return None
    if len(args) < 2 or args[0] != "open":
        return None
    device, mapper_name = args[-2], args[-1]
    label = (display_name
             if display_name and re.fullmatch(r"[A-Za-z0-9_./:+ -]{1,128}", display_name)
             else device)
    try:
        with tempfile.TemporaryDirectory(prefix="hearthav-unlock-", dir="/run") as work_dir:
            work = Path(work_dir)
            os.chmod(work, 0o700)
            auth_file = work / "Xauthority"
            status_file = work / "status"
            cookie = secrets.token_hex(16)
            fd = os.open(auth_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            subprocess.run([str(xauth), "-f", str(auth_file), "source", "-"],
                           input=f"add :1 . {cookie}\n".encode("ascii"),
                           env=ENV, cwd="/", stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=10)
            with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
                subprocess.run([tool("chvt"), "2"], env=ENV, cwd="/", stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            env = dict(ENV, XAUTHORITY=str(auth_file), LC_ALL="C.UTF-8", NO_AT_BRIDGE="1")
            # Intentionally launch unlock_ui.py directly on bare Xorg :1 without a root WM
            # (avoiding WM menu/keybinding escape). unlock_ui.py queries monitor geometry
            # explicitly and grabs keyboard focus on map-event.
            subprocess.run(
                [str(xinit), "/usr/bin/python3", "-IB", str(dialog),
                 "--status-file", str(status_file),
                 cryptsetup_path, device, mapper_name, label,
                 "--", str(xorg), ":1", "vt2", "-keeptty", "-noreset", "-nolisten", "tcp",
                 "-auth", str(auth_file), "-s", "0", "-dpms"],
                env=env, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True, timeout=300,
            )
            # xinit swallows the client exit code (often returning 0 even on cancel/error or
            # failing before the dialog starts). Trust ONLY the atomic status file written by unlock_ui.py.
            return _read_unlock_status(status_file)
    except (OSError, subprocess.SubprocessError):
        return None


def run(name, *args, interactive=False, capture=False, display_name=None):
    """Pass the controlling TTY directly to cryptsetup, or use the isolated HearthAV Rescue dialog."""
    if interactive and HERE == Path("/usr/lib/hearthav-rescue"):
        require(name == "cryptsetup" and not capture, "Only disk unlock uses the recovery console")
        # Xorg :0 (user hearth) owns VT1. Run our HearthAV-styled unlock dialog on an
        # isolated root-only Xorg :1 on VT2, falling back to a centered HearthAV VT2 console.
        try:
            rc = _rescue_unlock_graphical(tool(name), args, display_name=display_name)
            if rc == 0:
                return
            if rc == 1:
                raise ValueError("Disk unlock was cancelled.")
            if rc == 2:
                raise ValueError("Disk passphrase did not match after 3 attempts.")
            if rc is not None:
                raise ValueError("Could not unlock the selected volume.")
            with contextlib.suppress(OSError):
                with open("/dev/tty2", "wb", buffering=0) as console:
                    console.write(
                        b"\033[2J\033[H\n\n"
                        b"      \033[1;37;48;5;237m  HEARTHAV   /   Ar Lorg D\xc3\xb3chais                  DISK UNLOCK  \033[0m\n"
                        b"      \033[38;5;166m  =============================================================  \033[0m\n\n"
                        b"      Read-only LUKS unlock  /  US keyboard  /  Input stays hidden.\n"
                        b"      Enter your disk passphrase below and press Enter.\n\n"
                    )
            proc = subprocess.run([tool("openvt"), "-c", "2", "-s", "-w", "--", tool(name), *args],
                                  env=ENV, cwd="/", stdin=subprocess.DEVNULL, close_fds=True)
            require(proc.returncode == 0, "Could not unlock the selected volume.")
        finally:
            with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
                subprocess.run([tool("chvt"), "1"], env=ENV, check=True, timeout=10)
        return
    with contextlib.ExitStack() as scope:
        tty = scope.enter_context(open("/dev/tty", "r+b", buffering=0)) if interactive else subprocess.DEVNULL
        if interactive:
            require(tty.isatty() and name == "cryptsetup" and not capture, "A trusted local TTY is required")
        with tempfile.TemporaryFile(dir="/run") if capture else contextlib.nullcontext(tty) as out:
            proc = subprocess.run([tool(name), *args], cwd="/", env=ENV, stdin=tty, stdout=out,
                                  stderr=tty, timeout=300 if interactive else 60, close_fds=True)
            require(proc.returncode == 0, name + " failed during " + args[0])
            if capture:
                require(out.tell() <= 65536, "Unexpected LVM report size")
                out.seek(0)
                return out.read(65537).decode("ascii", errors="strict")


def devno(dev):
    return f"{os.major(dev)}:{os.minor(dev)}"


def sysblock(dev):
    return Path("/sys/dev/block") / devno(dev)


def source(path):
    require(SOURCE.fullmatch(path), "Expected a direct partition or loop device path")
    st = os.lstat(path)
    require(stat.S_ISBLK(st.st_mode) and not st.st_uid, "Expected a root-owned block device")
    dev = st.st_rdev
    node = sysblock(dev)
    require(node.resolve(strict=True).name == Path(path).name, "Device name or identity changed")
    require((node / "partition").exists() or re.fullmatch(r"/dev/loop[0-9]+", path)
            and not any(node.glob("*/partition")), "Use a partition, not a partitioned whole disk")
    require(not any((node / "holders").iterdir()), "Device already in use by another mapping")
    with open("/proc/self/mountinfo", "rb") as mounts:
        require(not any(row.split()[2] == devno(dev).encode() for row in mounts),
                "Refusing an already mounted device")
    # The kernel's exclusive-open check also covers swap and mounts in other namespaces.
    fd = os.open(path, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(os.fstat(fd).st_rdev == dev, "Device changed")
    finally:
        os.close(fd)
    return dev, st.st_ino, st.st_ctime_ns


def mapper(name):
    return "/dev/mapper/" + name


def checked_mapping(name, parent):
    path = mapper(name)
    st = os.stat(path)
    node = sysblock(st.st_rdev)
    require(stat.S_ISBLK(st.st_mode) and not st.st_uid and
            (node / "dm/name").read_text().strip() == name and
            (node / "ro").read_text().strip() == "1" and
            [x.resolve() for x in (node / "slaves").iterdir()] == [sysblock(parent).resolve()],
            "Unexpected mapped device, parent or access mode")
    return st.st_rdev


def active(name):
    if os.path.lexists(mapper(name)):
        return True
    # A timeout can leave a kernel mapping without a udev-created link.
    for path in Path("/sys/block").glob("dm-*/dm/name"):
        try:
            if path.read_text().strip() == name:
                return True
        except FileNotFoundError:
            continue
    return False


def remove(name, encrypted=False):
    # Names are cryptographically random, claimed exclusively by this run, never reused.
    try:
        if not active(name):
            return
        if encrypted:
            run("cryptsetup", "close", name)
        else:
            run("dmsetup", "remove", "--retry", name)
        for _ in range(10):
            if not active(name):
                return
            time.sleep(0.1)
        raise ValueError("Recovery mapping still present")
    except (ValueError, OSError, subprocess.SubprocessError):
        notify("CRITICAL: mapping may still be open " + name +
               ". Close other recovery tools and shut down the recovery OS.")
        raise


def new_mapping(scope, dev, *, offset=0, length=None, encrypted=None, display_name=None):
    checkpoint()
    name = "hearthav-" + secrets.token_hex(12)
    require(not os.path.lexists(mapper(name)), "Mapping collision")
    total = int((sysblock(dev) / "size").read_text())
    if length is None:
        length = total
    require(0 <= offset < total and 0 < length <= total - offset, "Invalid sector range")
    # Cleanup also covers an interrupted command which created the mapping before failing.
    scope.callback(remove, name, encrypted is not None)
    if encrypted:
        notify("Unlocking the selected LUKS volume read-only. Enter the disk passphrase at the cryptsetup prompt.")
        extra = {"display_name": display_name} if display_name else {}
        run("cryptsetup", "open", "--type", "luks", "--readonly", "--disable-external-tokens",
            "--tries", "3", "--timeout", "60", encrypted, name, interactive=True, **extra)
    else:
        run("dmsetup", "create", name, "--readonly", "--table",
            f"0 {length} linear {devno(dev)} {offset}")
    mapped = checked_mapping(name, dev)
    if encrypted is None:
        require(int((sysblock(mapped) / "size").read_text()) == length, "Unexpected mapped size")
    return mapper(name), mapped


def sectors(value):
    require(re.fullmatch(r"[0-9]{1,18}(?:\.0+)?", value), "Unsupported LVM sector field")
    return int(value.partition(".")[0])


def linear_lv(pv_report, lv_report, devices, wanted):
    """Accept just a single contiguous linear LV, validated against this one PV."""
    pvs = [[s.strip() for s in x.split("|")] for x in pv_report.strip().splitlines()]
    require(len(pvs) == 1 and len(pvs[0]) == 5, "Expected one physical volume")
    pv, vg, count, start, extent = pvs[0]
    require(pv in devices and count == "1" and vg == wanted.split("/")[0],
            "Unexpected LVM group, device or volume count")
    rows = [[s.strip() for s in x.split("|")] for x in lv_report.strip().splitlines()]
    selected = [r for r in rows if len(r) == 7 and r[0] + "/" + r[1] == wanted]
    require(len(selected) == 1, "Expected a single segment in the selected logical volume")
    _, _, kind, begin, size, full, physical = selected[0]
    origin = re.fullmatch(r"(/dev/[a-zA-Z0-9_/-]+)\(([0-9]{1,18})\)", physical)
    size, extent, start = sectors(size), sectors(extent), sectors(start)
    require(origin and origin[1] in devices and kind == "linear" and sectors(begin) == 0
            and start > 0 and extent > 0 and size > 0 and size == sectors(full)
            and size % extent == 0, "Only single-PV contiguous linear LVs are supported")
    return start + int(origin[2]) * extent, size


def discover_linear_lvs(pv_report, lv_report, devices):
    """Discover single-PV contiguous linear Linux root LV candidates in priority order."""
    pvs = [[s.strip() for s in x.split("|")] for x in pv_report.strip().splitlines() if x.strip()]
    require(len(pvs) == 1 and len(pvs[0]) == 5, "Expected one physical volume")
    pv, vg, count, start_s, extent_s = pvs[0]
    require(pv in devices and count == "1", "Unexpected LVM group, device or volume count")
    start, extent = sectors(start_s), sectors(extent_s)
    require(start > 0 and extent > 0, "Only single-PV contiguous linear LVs are supported")

    grouped = {}
    for line in lv_report.strip().splitlines():
        if not line.strip():
            continue
        row = [s.strip() for s in line.split("|")]
        if len(row) != 7 or row[0] != vg:
            continue
        grouped.setdefault(row[1], []).append(row)

    candidates = []
    for lv_name, segs in grouped.items():
        full_name = vg + "/" + lv_name
        if not LV.fullmatch(full_name) or len(segs) != 1:
            continue
        lower_lv = lv_name.lower()
        if lower_lv == "swap" or lower_lv.startswith(("swap_", "swap-")):
            continue
        _, _, kind, begin_s, size_s, full_s, physical = segs[0]
        origin = re.fullmatch(r"(/dev/[a-zA-Z0-9_/-]+)\(([0-9]{1,18})\)", physical)
        try:
            begin, size, full = sectors(begin_s), sectors(size_s), sectors(full_s)
        except ValueError:
            continue
        if not (origin and origin[1] in devices and kind == "linear" and begin == 0
                and size > 0 and size == full and size % extent == 0):
            continue
        offset = start + int(origin[2]) * extent
        if full_name == "data/root":
            rank = 0
        elif full_name == "ubuntu-vg/ubuntu-lv":
            rank = 1
        elif lower_lv == "root":
            rank = 2
        elif lower_lv in ("ubuntu-lv", "root-lv", "lv_root", "lv-root", "system"):
            rank = 3
        elif lower_lv not in ("home", "var", "tmp", "boot"):
            rank = 4
        else:
            rank = 5
        candidates.append((rank, -size, full_name, offset, size))
    candidates.sort()
    require(bool(candidates),
            "Could not auto-detect a single-PV linear Linux root logical volume. "
            "Expand Advanced to specify group/volume.")
    return [(name, offset, size) for _, _, name, offset, size in candidates]


def _lvm_reports(path):
    aliases = (path, os.path.realpath(path))
    require(re.fullmatch(r"/dev/mapper/hearthav-[0-9a-f]{24}", path) and
            re.fullmatch(r"/dev/dm-[0-9]+", aliases[1]), "Invalid decrypted device")
    allowed = ', '.join(f'"a|^{p}$|"' for p in aliases) + ', "r|.*|"'
    config = 'devices { filter = [' + allowed + '] global_filter = [' + allowed + '] }'
    flags = ("--readonly", "--noheadings", "--separator", "|", "--units", "s",
             "--nosuffix", "--config", config)
    pv = run("lvm", "pvs", *flags, "-o", "pv_name,vg_name,pv_count,pe_start,vg_extent_size",
             path, capture=True)
    lv = run("lvm", "lvs", "--segments", *flags, "-o",
             "vg_name,lv_name,segtype,seg_start,seg_size,lv_size,devices", capture=True)
    return aliases, pv, lv


def lvm(scope, path, dev, wanted):
    # No vgchange/lvchange, no names from the disk used as commands, no persistent writes.
    aliases, pv, lv = _lvm_reports(path)
    offset, length = linear_lv(pv, lv, aliases, wanted)
    return new_mapping(scope, dev, offset=offset, length=length)


def lvm_auto(scope, path, dev, probe_fn=None):
    """Auto-discover and map a single-PV linear root logical volume read-only."""
    aliases, pv, lv = _lvm_reports(path)
    candidates = discover_linear_lvs(pv, lv, aliases)
    if probe_fn is None or len(candidates) == 1:
        _, offset, length = candidates[0]
        return new_mapping(scope, dev, offset=offset, length=length)
    for _, offset, length in candidates:
        with contextlib.ExitStack() as trial:
            mapped, mapped_dev = new_mapping(trial, dev, offset=offset, length=length)
            try:
                if probe_fn(mapped) in ("ext4", "btrfs", "xfs"):
                    scope.enter_context(trial.pop_all())
                    return mapped, mapped_dev
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
    _, offset, length = candidates[0]
    return new_mapping(scope, dev, offset=offset, length=length)


def unmount(target):
    for attempt in range(3):
        try:
            run("umount", "--internal-only", "--no-mtab", str(target))
            return
        except (OSError, ValueError, subprocess.SubprocessError):
            if attempt == 2:
                notify("CRITICAL: recovery unmount failed. Shut down the recovery OS.")
                raise
            time.sleep(0.5)


@contextlib.contextmanager
def _empty_on_exit(folder):
    """Never traverse a mount point during cleanup or hide a failed release."""
    try:
        yield folder
    except BaseException:
        with contextlib.suppress(OSError):
            folder.rmdir()
        raise
    else:
        folder.rmdir()


def scan_folder(scope, parent):
    folder = Path(tempfile.mkdtemp(prefix="hearthav-", dir=parent))
    return scope.enter_context(_empty_on_exit(folder))


_FS_SUPER_MAGICS = {
    "ext4": 0xEF53,
    "btrfs": 0x9123683E,
    "xfs": 0x58465342,
    "vfat": 0x4D44,
}


class _StatFs(ctypes.Structure):
    _fields_ = [("f_type", ctypes.c_long), ("_rest", ctypes.c_byte * 256)]


def _fstatfs_magic(fd):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(_StatFs))
    libc.fstatfs.restype = ctypes.c_int
    buf = _StatFs()
    if libc.fstatfs(fd, ctypes.byref(buf)) != 0:
        return None
    return buf.f_type & 0xFFFFFFFF


def _verify_mount_root(st, fs, magic):
    expected_magic = _FS_SUPER_MAGICS.get(fs)
    if expected_magic is None or magic != expected_magic:
        return False
    if fs == "vfat":
        return True
    if fs == "ext4":
        return st.st_ino == 2
    if fs == "btrfs":
        return st.st_ino == 256
    if fs == "xfs":
        return st.st_ino > 0
    return False


def mount(scope, key, path, dev, folder, *, fs_type=None):
    checkpoint()
    require(not any((sysblock(dev) / "holders").iterdir()), "A recovery service claimed the device")
    target = folder / key
    target.mkdir(mode=0o700)
    scope.enter_context(_empty_on_exit(target))
    if key == "esp":
        fs, options = "vfat", "ro,nosuid,nodev,noexec"
    else:
        fs = fs_type or "ext4"
        require(fs in ("ext4", "btrfs", "xfs"), f"Unsupported recovery filesystem: {fs}")
        ro_opt = "noload" if fs == "ext4" else "rescue=nologreplay" if fs == "btrfs" else "norecovery"
        options = f"ro,{ro_opt},nosuid,nodev,noexec"
    try:
        run("mount", "--internal-only", "--no-mtab", "-t", fs, "-o", options, path, str(target))
    except BaseException:
        # A late error may follow a successful mount. Release it before the dm mapping.
        if os.path.ismount(target):
            unmount(target)
        raise
    scope.callback(unmount, target)
    root = os.open(target, DIR)
    scope.callback(os.close, root)
    st = os.fstat(root)
    magic = _fstatfs_magic(root)
    dev_ok = (st.st_dev == dev)
    if not dev_ok and fs == "btrfs" and os.major(st.st_dev) == 0:
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if "-" in parts:
                sep = parts.index("-")
                if sep > 4 and len(parts) > sep + 2 and parts[4] == str(target) and parts[sep + 1] == "btrfs" and parts[sep + 2] == path:
                    dev_ok = True
                    break
    require(dev_ok and _verify_mount_root(st, fs, magic) and
            os.fstatvfs(root).f_flag & REQUIRED == REQUIRED, "Unsafe recovery mount")
    return root


def safe_text(text):
    """Ensure strict RFC 8259 UTF-8 JSON compatibility without lone surrogates (V-09)."""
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


def encode(value):
    raw = json.dumps(_sanitize_json(value), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return raw.replace(b"\x7f", b"\\u007f")


def worker():
    """Only this unprivileged process and its sandboxed child interpret file contents."""
    require(os.getresuid() == (65534,)*3 and os.getresgid() == (65534,)*3 and not os.getgroups(),
            "Unexpected worker identity")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(4, 0, 0, 0, 0) == 0,
            "Failed to apply no_new_privs or disable dumpability")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = min([3072 * 1024**2] + [v for v in (soft, hard) if v != resource.RLIM_INFINITY])
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    sys.path.insert(0, str(HERE))
    import scanner  # Only trusted recovery modules. Never imported in the elevated helper.
    # Boot guests can be CPU-emulated and have no warm filesystem cache.
    boot = HERE in (Path("/usr/lib/hearthav-premount"), Path("/usr/lib/hearthav-rescue"))
    options = {"startup_timeout": 540} if boot else {}
    with socket.socket(fileno=0) as channel, scanner.Engine(**options) as engine:
        if boot:
            engine.sock.settimeout(205)  # Offline ClamAV budget plus IPC and cleanup.
        channel.sendall(encode(engine.info))
        while True:
            name, fds, flags, _ = socket.recv_fds(channel, 4096, 1)
            if not name and not fds:
                return 0
            require(len(fds) == 1 and name and not flags, "Malformed scan request")
            fd = fds[0]
            retire = False
            try:
                os.set_inheritable(fd, False)
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode), "Invalid file type received")
                key = os.fsdecode(name)
                try:
                    findings = scanner.inspect_static(Path(key), fd, st, offline=boot)
                except OSError:
                    findings = [("error", "Static inspection read failed")]
                if 0 < st.st_size <= MAX_FILE:
                    try:
                        scanner.append_offline_signature(findings, engine.scan(fd))
                    except (OSError, RuntimeError):
                        # A late reply cannot be associated with a later file.
                        # Deliver earlier static evidence before retiring.
                        findings.append(("error", "Signature worker interrupted. Scan incomplete."))
                        retire = True
                digest = ""
                if st.st_size <= MAX_FILE and (
                        PROTECTED.fullmatch(key) or any(k in ("match", "review") for k, _ in findings)):
                    try:
                        digest = scanner.digest(fd, st.st_size)
                    except OSError:
                        findings.append(("error", "File digest read failed"))
            except OSError:
                digest, findings = "", [("error", "File read failed")]
            finally:
                os.close(fd)
            # A transport failure is not a second verdict for this file.
            channel.sendall(encode([digest, findings]))
            if retire:
                return 2


def packet(channel):
    raw = channel.recv(MAX_PACKET + 1)
    require(0 < len(raw) <= MAX_PACKET,
            "Worker failed. Check recovery media, libraries, sandbox support and ClamAV definitions")
    return json.loads(raw.decode("ascii"))


def greeting(info):
    keys = {"engine", "signatures", "database", "db_time", "landlock"}
    require(isinstance(info, dict) and set(info) == keys and
            all(type(info[k]) is int and 0 < info[k] < 2**63 for k in keys - {"engine"}) and
            info["landlock"] >= 1 and isinstance(info["engine"], str) and
            re.fullmatch(r"[A-Za-z0-9.+_~-]{1,64}", info["engine"]), "Invalid scanner startup")
    return info


def result(doc):
    require(isinstance(doc, list) and len(doc) == 2 and isinstance(doc[0], str)
            and (not doc[0] or HASH.fullmatch(doc[0])) and isinstance(doc[1], list)
            and len(doc[1]) <= 64, "Invalid worker response")
    for item in doc[1]:
        require(isinstance(item, list) and len(item) == 2 and
                item[0] in ("match", "review", "error", "limit") and
                isinstance(item[1], str) and 0 < len(item[1]) <= 1024, "Invalid indicator")
    return doc


def inspect(channel, fd, key, *, pulse=None):
    try:
        socket.send_fds(channel, [os.fsencode(key)], [fd])
        if pulse is not None:
            # Large archives may take seconds. Keep the console responsive while
            # preserving the original per-file deadline and one reply per file.
            deadline = time.monotonic() + channel.gettimeout()
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError()
                if select.select([channel], [], [], min(left, 0.5))[0]:
                    break
                pulse()
        return result(packet(channel))
    except OSError:
        raise ValueError("Recovery worker failed or timed out") from None


@contextlib.contextmanager
def worker_channel():
    """Launch without waiting so offline workers can load signatures concurrently."""
    channel, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with channel, child:
        with subprocess.Popen([*PYTHON, "--worker"], stdin=child, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, cwd="/", env=ENV, start_new_session=True,
                              close_fds=True, user=65534, group=65534, extra_groups=[]) as proc:
            child.close()
            try:
                yield channel
            except BaseException:
                # Do not wait for hung parsers or a partially started database.
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                raise
            finally:
                channel.close()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    raise ValueError("Recovery worker failed to stop") from None
            require(proc.returncode == 0, "Recovery worker closed unexpectedly")


@contextlib.contextmanager
def analyzer(pulse=None):
    with worker_channel() as channel:
        channel.settimeout(180)
        if pulse is not None:
            deadline = time.monotonic() + 560
            while not select.select([channel], [], [], 1)[0]:
                pulse()
                require(time.monotonic() < deadline, "Scanner startup timed out")
        info = greeting(packet(channel))
        channel.settimeout(120)
        yield info, channel


def _finding_priority(group, key, reason):
    """Severity-prioritized rank so noisy archive/size floods cannot evict critical findings (V-08)."""
    lowered_key = key.lower()
    lowered_reason = reason.lower()
    is_critical_path = bool(PROTECTED.fullmatch(key)) or lowered_key.startswith(CRITICAL_PREFIXES)
    if group == "matches":
        return 3 if is_critical_path else 2
    if group == "reviews":
        if is_critical_path:
            return 3
        if any(marker in lowered_reason for marker in NOISY_MARKERS):
            return 1
        return 2
    if key == "definitions" or any(reason.startswith(prefix) for prefix in CRITICAL_GAPS):
        return 3
    if any(marker in lowered_reason for marker in NOISY_MARKERS):
        return 1
    return 3 if is_critical_path else 2


class Walk:
    """Pin every entry before opening. Never dereference target links or cross devices."""
    def __init__(self, scan, progress=None, *, skip_timeshift_snapshots=True):
        self.scan = scan
        self.progress = progress
        self.skip_timeshift_snapshots = bool(skip_timeshift_snapshots)
        self.d = dict(regular=0, empty=0, bytes=0, submitted=0, directories=0, special=0,
                      symlinks=0, entries=0, matches=0, reviews=0, gaps=0,
                      first_matches=[], first_reviews=[], first_gaps=[], protected_files={})
        self._priorities = {group: [] for group in ("matches", "reviews", "gaps")}
        self.skipped_snapshots = 0
        self.skipped_snapshot_paths = []
        self.total_inodes = 0
        self.total_bytes = 0
        self.last = time.monotonic()

    def set_volume_budget(self, root_fd):
        """Sample allocated inode and byte counts via fstatvfs(2) in O(1) for progress percentage."""
        try:
            vfs = os.fstatvfs(root_fd)
            used_inodes = max(0, vfs.f_files - vfs.f_ffree)
            used_bytes = max(0, (vfs.f_blocks - vfs.f_bfree) * vfs.f_frsize)
            self.total_inodes = used_inodes
            self.total_bytes = used_bytes
        except OSError:
            self.total_inodes = 0
            self.total_bytes = 0

    def percent(self):
        """Return bounded scan progress percentage (0-99 while walking)."""
        ratios = []
        if self.total_inodes > 0:
            ratios.append(min(1.0, self.d["entries"] / self.total_inodes))
        if self.total_bytes > 0:
            ratios.append(min(1.0, self.d["bytes"] / self.total_bytes))
        if not ratios:
            return None
        # Blend inode and byte progress so neither millions of tiny files nor a few huge files stall the bar.
        combined = sum(ratios) / len(ratios)
        return min(99, max(0, int(combined * 100)))

    def track_definitions(self, info, workers):
        """Check age at both ends of inspection. Keep the elevated helper independent of scanner."""
        created = info["db_time"]  # Positive integer validated by greeting().

        def check_age():
            if -3600 <= time.time() - created < 72 * 3600:
                return True
            self.record("gaps", "definitions", "Database is at least 72 hours old or clock is incorrect")
            return False

        # Preserve an initial warning even if the clock changes. Recheck a
        # fresh database at worker teardown, including an interrupted scan.
        if check_age():
            workers.callback(check_age)

    def record(self, group, key, reason, digest="", st=None):
        self.d[group] += 1
        detail = self.d["first_" + group]
        prios = self._priorities[group]
        prio = _finding_priority(group, key, reason)
        if len(detail) >= MAX_DETAILS:
            min_prio = min(prios)
            if prio <= min_prio:
                return
            evict_idx = len(prios) - 1 - prios[::-1].index(min_prio)
            detail.pop(evict_idx)
            prios.pop(evict_idx)
        item = dict(path=safe_text(key), reason=safe_text(reason), sha256=digest or None)
        if st:
            item.update(uid=st.st_uid, gid=st.st_gid, size=st.st_size,
                        mode=oct(st.st_mode & 0o7777), mtime_ns=st.st_mtime_ns)
        detail.append(item)
        prios.append(prio)

    def visit(self, entry, key, st):
        self.d["regular"] += 1
        if st.st_size == 0:
            self.d["empty"] += 1
            if PROTECTED.fullmatch(key):
                self.record("gaps", key, "Empty protected file")
            return
        self.d["bytes"] += st.st_size
        if self.d["bytes"] > MAX_BYTES:
            raise ValueError("Logical size budget exceeded")
        fd = os.open(f"/proc/self/fd/{entry}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not os.path.samestat(st, os.fstat(fd)):
                raise OSError("Identity mismatch")
            self.submit(fd, key, st)
        finally:
            os.close(fd)

    def submit(self, fd, key, st):
        self.complete(fd, key, st, *self.scan(fd, key))

    def complete(self, fd, key, st, digest, findings):
        now = os.fstat(fd)
        if (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (
                st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            raise OSError("File changed")
        self.d["submitted"] += 1
        if PROTECTED.fullmatch(key):
            if digest and len(self.d["protected_files"]) < 128:
                self.d["protected_files"][safe_text(key)] = dict(
                    bytes=st.st_size, sha256=digest,
                    uid=st.st_uid, gid=st.st_gid,
                    mode=oct(st.st_mode & 0o7777))
            else:
                self.record("gaps", key, "Missing protected digest or protected record limit")
        if st.st_size > MAX_FILE and not any(kind == "limit" for kind, _ in findings):
            self.record("gaps", key, "Over 256 MiB, no ClamAV inspection", st=st)
        for kind, reason in findings:
            group = {"match": "matches", "review": "reviews"}.get(kind, "gaps")
            self.record(group, key, reason, digest, st)
            if kind in ("match", "review") and " / incomplete: " in reason:
                self.record("gaps", key, "Incomplete scanner verdict", digest, st)

    def walk(self, parent, prefix, dev, depth=0):
        self.d["directories"] += 1
        with os.scandir(parent) as it:
            for item in it:
                checkpoint()
                self.d["entries"] += 1
                if self.d["entries"] > MAX_ENTRIES:
                    raise ValueError("Entry budget exceeded")
                if self.progress and time.monotonic() - self.last > 0.5:
                    self.progress(self.d)
                    self.last = time.monotonic()
                elif not self.progress and time.monotonic() - self.last > 15:
                    notify(f"Inspected {self.d['submitted']} files. {self.d['gaps']} coverage notes.")
                    self.last = time.monotonic()
                key = prefix + "/" + item.name
                if len(os.fsencode(key)) > 4095 or depth >= 128:
                    self.record("gaps", key, "Path or depth limit")
                    continue
                try:
                    pin = os.open(item.name, PIN, dir_fd=parent)
                    try:
                        st = os.fstat(pin)
                        if st.st_dev != dev:
                            self.record("gaps", key, "Unexpected submount")
                        elif stat.S_ISLNK(st.st_mode):
                            self.d["symlinks"] += 1
                        elif stat.S_ISDIR(st.st_mode):
                            if self.skip_timeshift_snapshots and is_timeshift_snapshot_key(key, st):
                                self.skipped_snapshots += 1
                                if len(self.skipped_snapshot_paths) < MAX_DETAILS:
                                    self.skipped_snapshot_paths.append(safe_text(key))
                                self.record(
                                    "gaps",
                                    key,
                                    "Skipped Timeshift snapshot directory (uninspected; pass --include-timeshift-snapshots for full coverage)",
                                    st=st,
                                )
                                continue
                            directory = os.open(".", DIR, dir_fd=pin)
                            try:
                                self.walk(directory, key, dev, depth+1)
                            finally:
                                os.close(directory)
                        elif stat.S_ISREG(st.st_mode):
                            self.visit(pin, key, st)
                        else:
                            self.d["special"] += 1
                    finally:
                        os.close(pin)
                except OSError as exc:
                    self.record("gaps", key, f"Entry access failed (errno {exc.errno})")


def inputs(args):
    devices = {"root": args.luks or args.device}
    for key in ("boot", "esp"):
        if getattr(args, key):
            devices[key] = getattr(args, key)
    require(all(SOURCE.fullmatch(name) for name in devices.values()), "Use /dev partition or loop paths")
    require(len(set(devices.values())) == len(devices), "Repeated device")
    require(args.lv is None or args.luks and LV.fullmatch(args.lv), "Use --lv VG/LV with --luks only")
    return devices


def _can_retain(stats):
    """A fatal stop cannot turn an unfinished first reply into scan evidence."""
    if stats is None:
        return False
    d = stats.d
    return (d["submitted"] > 0 and d["submitted"] + d["empty"] <= d["regular"]
            and all(len(d["first_" + group]) == min(d[group], MAX_DETAILS)
                    for group in ("matches", "reviews", "gaps")))


def session(args, *, retain_partial=False):
    """Preserve direct callers' failure semantics. Only the CLI requests partial results."""
    devices = inputs(args)
    policy = isolated_lvm()
    request = {key: source(path) for key, path in devices.items()}
    require(len({dev[0] for dev in request.values()}) == len(request), "Duplicate underlying block device")
    tool("dmsetup")
    if args.luks:
        tool("cryptsetup")
    if args.lv:
        tool("lvm")
    started = timestamp()
    notify("Checking the offline scanner and loading the recovery OS signature database.")
    stats = None
    interruption = {}
    try:
        with contextlib.ExitStack() as workers:
            info, channel = workers.enter_context(analyzer())
            stats = Walk(
                lambda fd, key: inspect(channel, fd, key),
                skip_timeshift_snapshots=not getattr(args, "include_timeshift_snapshots", False),
            )
            stats.track_definitions(info, workers)
            with contextlib.ExitStack() as scope:
                folder = scan_folder(scope, "/run")
                volumes = {}
                require(isolated_lvm() == policy, "Recovery policy changed during startup")
                for key, raw in request.items():
                    require(source(devices[key]) == raw, "Device changed after scanner startup")
                    path, dev = new_mapping(scope, raw[0])
                    if key == "root" and args.luks:
                        path, dev = new_mapping(scope, dev, encrypted=path, display_name=devices[key])
                        if args.lv:
                            path, dev = lvm(scope, path, dev, args.lv)
                    volumes[key] = mount(scope, key, path, dev, folder)
                # Release worker-held descriptors before unmount even on timeout or cancellation.
                scope.enter_context(workers.pop_all())
                for key, fd in volumes.items():
                    checkpoint()
                    notify("Scanning " + key + " read-only")
                    before = stats.d["submitted"]
                    stats.walk(fd, key, os.fstat(fd).st_dev)
                    if before == stats.d["submitted"]:
                        stats.record("gaps", key, "No non-empty regular files inspected")
        checkpoint()
    except SESSION_ERRORS as exc:
        # Only the CLI requests a partial document. Run every teardown
        # callback first, including the final definition age check.
        if not retain_partial or not _can_retain(stats):
            raise
        stopped = isinstance(exc, KeyboardInterrupt) or (isinstance(exc, ValueError) and str(exc) == "Cancelled")
        message = "Offline scan cancelled." if stopped else "Offline scan failed."
        notify(message if stopped else message + " " + ascii(str(exc))[:300])
        stats.record("gaps", "scan", message)
        interruption = dict(status="cancelled" if stopped else "failed", partial=True,
                            message=message + " Only earlier inspection results are available.")
    return dict(format="hearthav-recovery-v1", started_utc=started, finished_utc=timestamp(),
                devices=devices, luks=bool(args.luks), logical_volume=args.lv, scanner=info,
                lvm_policy=policy,
                scope="Regular files on listed volumes only. Paths and content indicators are untrusted.",
                skipped_snapshots=stats.skipped_snapshots,
                skipped_snapshot_paths=list(stats.skipped_snapshot_paths),
                incomplete=bool(interruption or stats.d["gaps"] or stats.skipped_snapshots),
                **interruption, **stats.d)


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    source_args = parser.add_mutually_exclusive_group(required=True)
    source_args.add_argument("--luks", metavar="PARTITION", help="LUKS source, native passphrase prompt")
    source_args.add_argument("--device", metavar="PARTITION", help="Unencrypted ext4 source")
    parser.add_argument("--lv", metavar="VG/LV", help="One contiguous linear volume in LUKS")
    parser.add_argument("--boot", metavar="PARTITION", help="Separate ext4 boot device")
    parser.add_argument("--esp", metavar="PARTITION", help="Separate FAT EFI system device")
    parser.add_argument("--include-timeshift-snapshots", action="store_true",
                        help="Inspect canonical Timeshift snapshot directories instead of skipping them")
    args = parser.parse_args(argv)
    inputs(args)
    return args


def main(argv):
    if argv == ["--worker"]:
        return worker()
    inside = argv[:1] == ["--inside"]
    args = parse(argv[1:] if inside else argv)
    media()
    if not inside:
        require(os.getuid() == os.geteuid() != 0, "Launch from a normal recovery account")
        require(sys.stdin.isatty(), "Use a trusted local recovery terminal")
        notify("Recovery administrator authentication may be requested before disk authentication.")
        command = ["/usr/bin/sudo", "-k", "--", "/usr/bin/unshare", "--mount", "--net",
                   "--propagation", "private", "--", *PYTHON, "--inside", *argv]
        with subprocess.Popen(command, env=ENV, cwd="/", close_fds=True) as proc:
            # sudo forwards signals to its command. Let the helper finish releasing the target.
            def forward(sig, _frame):
                if sig != signal.SIGINT and proc.poll() is None:
                    with contextlib.suppress(PermissionError):
                        proc.send_signal(sig)

            for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, forward)
            status = proc.wait()
        return {0: 0, 3: 1}.get(status, 2)
    require(os.getresuid() == (0,)*3 and sys.flags.isolated and sys.flags.no_site and
            bool(re.fullmatch(r"[1-9][0-9]*", os.environ.get("SUDO_UID", ""))),
            "Use the ordinary recovery launcher")
    for namespace in ("mnt", "net"):
        require(os.stat("/proc/self/ns/" + namespace).st_ino != os.stat("/proc/1/ns/" + namespace).st_ino,
                "Private recovery namespaces required")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, cancel)
    return write_report(session(args, retain_partial=True), sys.stdout.buffer)


def write_report(report, output):
    """Only announce a digest after delivering one entire document."""
    raw = encode(report) + b"\n"
    pending = memoryview(raw)
    while pending:
        sent = output.write(pending)
        require(type(sent) is int and 0 < sent <= len(pending), "Recovery report write failed")
        pending = pending[sent:]
    output.flush()
    partial = report.get("partial") is True
    if not partial:
        checkpoint()  # Do not announce success after a stop during output.
    title = "Partial offline report." if partial else "Scanned"
    notify(f"{title} {report['submitted']} non-empty files. Matches {report['matches']}, "
           f"reviews {report['reviews']}, coverage notes {report['gaps']}.")
    notify("Report SHA-256 " + hashlib.sha256(raw).hexdigest())
    if partial:
        return 2
    # Distinguish detections from sudo or unshare returning 1 on administrative failure.
    return 3 if report["matches"] or report["reviews"] else 2 if report["incomplete"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except SESSION_ERRORS as exc:
        notify("Offline scan failed. Discard partial output. " + ascii(str(exc))[:300])
        sys.exit(2)
