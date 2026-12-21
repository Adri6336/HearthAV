# SPDX-License-Identifier: GPL-2.0-only
"""One isolated administrator transaction for the desktop edition of the unified core.

The builder pins the binary payload here. The privileged process runs in / with
Python -IBS, reads only those bytes from stdin and never imports the desktop.
"""
from contextlib import ExitStack, suppress
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile

SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
BIN = Path("/usr/lib/hearthav-core")
CONFIG = Path("/etc/hearthd")
STATE = Path("/var/lib/hearthd")
RECEIPT = CONFIG/"desktop.json"
SERVICE = "hearthd.service"
GATE = "hearth-gate.service"
WALL_MODES = ("off", "shadow", "autonomous")
GATE_MODES = ("off", "shadow", "enforce")
SYSTEM = Path("/usr/lib/systemd/system")
USERS = Path("/usr/lib/sysusers.d/hearthd.conf")
PROGRAMS = (BIN/"hearthd", BIN/"hearth-recovery", BIN/"hearth-scan-worker", Path("/usr/bin/hearth-ctl"))
FILES = (*PROGRAMS, SYSTEM/SERVICE, SYSTEM/"hearth-recovery.service", SYSTEM/GATE, USERS)
SETTINGS = (CONFIG/"kernel", CONFIG/"enroll", CONFIG/"firewall", CONFIG/"wall", CONFIG/"gate")
PINS = ()  # filled by build-setup.py
SPACE_EXIT = os.EX_CANTCREAT


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(stream, pins):
    if len(pins) != len(FILES):
        raise ValueError("Missing unified core")
    result = {}
    for path, (size, expected) in zip(FILES, pins):
        if not 0 < size <= 48*1024*1024:
            raise ValueError("Invalid core file size")
        data = stream.read(size)
        if len(data) != size or digest(data) != expected:
            raise ValueError("Damaged core file")
        result[path] = data
    if stream.read(1):
        raise ValueError("Unexpected core data")
    return result


def layout(uid):
    """An older receipt covers the entire previous edition in its original order."""
    if not os.path.lexists(RECEIPT):
        return ()
    info = RECEIPT.lstat()
    problem = "This core belongs to another installation or its receipt is damaged. Ask its administrator."
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
            or info.st_mode & 0o022 or info.st_size > 4096):
        raise ValueError(problem)
    try:
        data = json.loads(RECEIPT.read_bytes())
    except (ValueError, RecursionError):
        raise ValueError(problem) from None
    if (not isinstance(data, dict) or set(data) != {"desktop_uid", "sha256"}
            or type(data["desktop_uid"]) is not int or data["desktop_uid"] != uid):
        raise ValueError(problem)
    hashes = data["sha256"]
    paths = (*FILES, *SETTINGS)
    legacy = tuple(p for p in paths if p not in (SYSTEM/GATE, CONFIG/"wall", CONFIG/"gate"))
    if (not isinstance(hashes, list) or len(hashes) not in (len(paths), len(legacy))
            or any(not isinstance(value, str) or len(value) != 64
                   or any(ch not in "0123456789abcdef" for ch in value) for value in hashes)):
        raise ValueError(problem)
    return legacy if len(hashes) == len(legacy) else paths


def owned(uid):
    return bool(layout(uid))


def inventory(uid):
    previous = {}
    installed = layout(uid)
    for folder in (BIN, CONFIG):
        if os.path.lexists(folder):
            if not installed or set(folder.iterdir()) != {p for p in (*installed, RECEIPT) if p.parent == folder}:
                raise ValueError("Unexpected core directory")
    for path in (*FILES, *SETTINGS, RECEIPT):
        for parent in path.parents:
            if parent in (CONFIG, BIN) and not installed:
                continue
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
                raise ValueError("Unsafe system folder")
        if not installed or path != RECEIPT and path not in installed:
            if os.path.lexists(path):
                raise ValueError("Existing system component")
            continue
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > 48*1024*1024):
            raise ValueError("Unsafe core file")
        previous[path] = path.read_bytes()
    if installed and receipt(previous, uid, installed) != previous[RECEIPT]:
        raise ValueError("Core files have been changed by another administrator")
    return previous


def receipt(data, uid, paths=None):
    hashes = [digest(data[p]) for p in (paths or (*FILES, *SETTINGS))]
    return json.dumps({"desktop_uid": uid, "sha256": hashes}, sort_keys=True).encode()


def command(*argv, check=True):
    return subprocess.run(argv, check=check, timeout=180, stdin=subprocess.DEVNULL)


def system(*argv, check=True):
    return command("/usr/bin/systemctl", *argv, check=check)


def _nft_path():
    return shutil.which("nft", path=SYSTEM_PATH)


def firewall_handle(previous=None):
    # Only use a CLI covered by the verified current edition's receipt.
    # nft 1.0.2 can omit the table comment in JSON. The engine checks the
    # kernel marker and handle in a single dump even after daemon shutdown.
    firewall_was_enabled = bool(previous and previous.get(CONFIG/"firewall") == b"enabled\n")
    if previous and SYSTEM/GATE in previous:
        cli = Path("/usr/bin/hearth-ctl")
        if cli not in previous:
            raise ValueError("Missing verified firewall client")
        try:
            reply = subprocess.check_output([str(cli), "firewall-handle"], timeout=10)
        except (FileNotFoundError, subprocess.CalledProcessError):
            if not firewall_was_enabled and previous.get(CONFIG/"firewall") == b"disabled\n":
                return None
            raise
        if reply == b"absent\n":
            return None
        number = reply.removesuffix(b"\n")
        if (not 1 <= len(number) <= 20 or not number.isdigit() or number.startswith(b"0")
                or reply != number+b"\n" or int(number) >= 1 << 64):
            raise ValueError("Unrecognized firewall handle")
        return number.decode("ascii")
    # Fresh install or a legacy client. Refuse any unmarked table.
    nft = _nft_path() or "/usr/sbin/nft"
    try:
        result = subprocess.check_output([nft, "-j", "-a", "list", "tables"], timeout=10)
    except FileNotFoundError:
        if firewall_was_enabled:
            raise ValueError("Missing nftables command for existing HearthAV firewall") from None
        return None
    except subprocess.CalledProcessError:
        if firewall_was_enabled:
            raise
        # Fresh install or uninstall without an active HearthAV firewall checkpoint
        # (e.g., CONFIG_NF_TABLES=n where no inet avfw table can exist).
        return None
    for item in json.loads(result)["nftables"]:
        table = item.get("table", {})
        if table.get("family") == "inet" and table.get("name") == "avfw":
            handle = table.get("handle")
            if (table.get("comment") != "HearthAV unified firewall v1"
                    or type(handle) is not int or not 0 < handle < 1 << 64):
                raise ValueError("Unrecognized firewall table")
            return str(handle)
    return None


def activate(enabled, active):
    if enabled:
        system("enable", SERVICE)
    if active:
        if system("is-failed", "--quiet", SERVICE, check=False).returncode == 0:
            system("reset-failed", SERVICE)
        system("start", SERVICE)
        system("is-active", "--quiet", SERVICE)
        policy = CONFIG/"gate"
        if policy in SETTINGS and policy.is_file() and policy.stat().st_size:
            system("start", GATE)
            system("is-active", "--quiet", GATE)


def discard_staged(ready):
    """Clean only the temporary names not already consumed by a rename."""
    with ExitStack() as pending:
        for tmp in ready.values():
            if tmp is not None:
                pending.callback(tmp.unlink, missing_ok=True)


def stage(files, cleanup):
    """Reserve and check all bytes on the destination filesystems before switching."""
    ready = {}
    cleanup.callback(discard_staged, ready)
    for path, data in files.items():
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            ready[path] = Path(tmp.name)
            if tmp.write(data) != len(data):
                raise OSError(errno.EIO, "Incomplete core write")
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o755 if path in PROGRAMS else 0o644)
            os.fsync(tmp.fileno())
            tmp.seek(0)
            if tmp.read(len(data) + 1) != data:
                raise OSError(errno.EIO, "Core staging check failed")
    return ready


def publish_ready(files, *, enabled=True, active=True):
    if files:
        for path, tmp in files.items():
            os.replace(tmp, path)
            files[path] = None  # Published. Cleanup must no longer touch the temporary name.
        restorecon = shutil.which("restorecon", path=SYSTEM_PATH)
        if restorecon:
            command(restorecon, BIN, CONFIG, *files)
        # Under enforcing SELinux (Fedora/RHEL), /usr/lib/hearthav-core defaults
        # to lib_t, which can block systemd (init_t) from executing binaries.
        # Label binaries under BIN as bin_t after restorecon when SELinux is present.
        if Path("/sys/fs/selinux/enforce").is_file():
            chcon = shutil.which("chcon", path=SYSTEM_PATH)
            core_bins = [path for path in files if path in PROGRAMS and path.parent == BIN]
            if chcon and core_bins:
                command(chcon, "-t", "bin_t", *core_bins, check=False)
        command("/usr/bin/systemd-sysusers", USERS)
    else:
        for path in (*FILES, *SETTINGS, RECEIPT):
            path.unlink(missing_ok=True)
        for folder in (BIN, CONFIG):
            if folder.exists():
                folder.rmdir()
    system("daemon-reload")
    if files:
        activate(enabled, active)


def publish(files, *, enabled=True, active=True):
    """Removal needs no spare allocation. Only its rollback may need to restage."""
    with ExitStack() as cleanup:
        if files:
            for folder in (BIN, CONFIG):
                folder.mkdir(mode=0o755, exist_ok=True)
        publish_ready(stage(files, cleanup), enabled=enabled, active=active)


def archive_state():
    # Retain evidence, but never reactivate old firewall settings on reinstall.
    if os.path.lexists(STATE):
        backup = Path(tempfile.mkdtemp(prefix="hearthav-removed-", dir=STATE.parent))
        STATE.rename(backup/"hearthd")


def desktop_account(uid):
    if not 1000 <= uid <= 59999:
        return False
    try:
        account = pwd.getpwuid(uid)
    except KeyError:
        return False
    return account.pw_dir == f"/home/{account.pw_name}"


def defense_settings(uid, wall, gate):
    if not 1000 <= uid < 60000 or wall not in WALL_MODES or gate not in GATE_MODES:
        raise ValueError("Unknown protection mode")
    policy = b""
    if gate != "off":
        user = pwd.getpwuid(uid)
        if (user.pw_dir != f"/home/{user.pw_name}" or "/" in user.pw_name or user.pw_name in ("", ".", "..")
                or not user.pw_name.isprintable() or user.pw_name.strip() != user.pw_name):
            raise ValueError("Unsupported HearthGate account")
        policy = f"{uid} {gate} {user.pw_dir}/Downloads\n".encode()
    return {CONFIG/"wall": (wall+"\n").encode(), CONFIG/"gate": policy}


def defense_modes(uid):
    paths = layout(uid)
    if CONFIG/"wall" not in paths:
        return "off", "off"
    def read(path):
        # This also runs in the unprivileged update preview, before inventory().
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            m = os.fstat(stream.fileno())
            if (not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_mode & 0o022 or m.st_nlink != 1
                    or m.st_size > 4096):
                raise ValueError("Untrusted defense configuration")
            return stream.read(4097)
    wall = read(CONFIG/"wall")
    gate = read(CONFIG/"gate")
    for w in WALL_MODES:
        if wall == (w+"\n").encode():
            for g in GATE_MODES:
                if defense_settings(uid, w, g)[CONFIG/"gate"] == gate:
                    return w, g
    raise ValueError("This core has custom protection settings. Ask its administrator.")


def change(action, uid, wall="off", gate="off"):
    if action not in ("install", "remove") or not desktop_account(uid):
        raise ValueError("Unsupported desktop account")
    for unit in (SERVICE, "hearth-recovery.service", GATE):
        for base in (Path("/etc/systemd/system"), Path("/run/systemd/system")):
            if os.path.lexists(base/unit) or os.path.lexists(base/(unit+".d")):
                raise ValueError("Existing service override")
    previous = inventory(uid)
    identities = set()
    for name, description in (("hearthd", "HearthAV protection service"),
                              ("hearth-gate", "HearthAV execution scanner")):
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            continue
        if (not 0 < account.pw_uid < 1000 or account.pw_dir != "/nonexistent"
                or account.pw_shell != "/usr/sbin/nologin" or account.pw_gecos != description
                or account.pw_uid in identities):
            raise ValueError("Existing account is not the HearthAV service")
        identities.add(account.pw_uid)
    if not previous:
        if (action == "remove" or os.path.lexists(STATE) or os.path.lexists("/run/hearthd")
                or firewall_handle() or os.path.lexists("/usr/lib/hearthav")):
            raise ValueError("Another installation or firewall exists")
    files = {}
    if action == "install":
        files = decode(sys.stdin.buffer, PINS)
        modes = Path("/sys/kernel/security/lsm").read_text().strip().split(",")
        files[CONFIG/"kernel"] = b"lsm\n" if "bpf" in modes else b"cgroup\n"
        files[CONFIG/"enroll"] = f"{uid}\n".encode()
        # The default enforcing Fedora policy denies socket inventory to
        # the service. Keep that policy intact. Never discard a previous policy.
        enforce = Path("/sys/fs/selinux/enforce")
        restricted = enforce.exists() and enforce.read_text().strip() == "1"
        nft_missing = _nft_path() is None
        files[CONFIG/"firewall"] = b"disabled\n" if (restricted or nft_missing) else b"enabled\n"
        additions = defense_settings(uid, wall, gate)
        if wall != "off" and ("bpf" not in modes or wall == "autonomous" and restricted):
            raise ValueError("This kernel or firewall cannot provide the requested HearthWall mode")
        files.update((path, value) for path, value in additions.items() if path in SETTINGS)
        if previous.get(CONFIG/"firewall") == b"enabled\n" and restricted and firewall_handle(previous):
            raise ValueError("Review existing HearthAV firewall rules before changing policy")
        files[RECEIPT] = receipt(files, uid)
        if files == previous and not system("is-active", "--quiet", SERVICE, check=False).returncode:
            activate(True, True)
            return
    if not files:
        return switch(files, previous, publish)

    # Space can run out at any file or during writeback. Keep the service
    # running and the previous paths intact until both sets are on disk.
    created = []
    try:
        with ExitStack() as cleanup:
            if not previous:
                for folder in (BIN, CONFIG):
                    folder.mkdir(mode=0o755)
                    created.append(folder)
            replacement = stage(files, cleanup)
            rollback = stage(previous, cleanup)
            switch(replacement, rollback, publish_ready)
    except BaseException:
        for folder in reversed(created):
            # Never traverse the folder or remove an independent entry.
            with suppress(OSError):
                folder.rmdir()
        raise


def switch(files, previous, apply):
    enabled = active = False
    if previous:
        enabled = system("is-enabled", "--quiet", SERVICE, check=False).returncode == 0
        active = system("is-active", "--quiet", SERVICE, check=False).returncode == 0
        try:
            system("disable", "--now", SERVICE)
            if SYSTEM/GATE in previous:
                system("stop", GATE)
            system("stop", "hearth-recovery.service")
        except BaseException:
            # The previous files are still in place. Undo just the service changes.
            activate(enabled, active)
            raise
    try:
        handle = firewall_handle(previous) if not files else None
        apply(files)
        if not files:
            if handle:
                nft = _nft_path()
                if not nft:
                    raise ValueError("Missing nftables command to remove HearthAV firewall table")
                command(nft, "delete", "table", "inet", "handle", handle)
            archive_state()
    except BaseException:
        # Even check=False can raise on a timeout or a missing executable.
        # Attempt both stops and always reach file restoration.
        for args in (("disable", "--now", SERVICE), ("stop", "hearth-recovery.service")):
            with suppress(OSError, subprocess.SubprocessError):
                system(*args, check=False)
        if previous:
            # Rollback to an older receipt must also remove each newly
            # published component whose name was absent in that generation.
            for path, tmp in files.items():
                if tmp is None and path not in previous:
                    path.unlink(missing_ok=True)
            apply(previous, enabled=enabled, active=active)
        else:
            # Fresh install. Only undo the renames we actually completed.
            # The outer context still owns the remaining files and directories.
            for path, tmp in files.items():
                if tmp is None:
                    path.unlink(missing_ok=True)
            system("daemon-reload")
            archive_state()
        raise


if __name__ == "__main__":
    os.chdir("/")
    os.umask(0o022)
    uid = int(os.environ.get("PKEXEC_UID", os.environ.get("SUDO_UID", "-1")))
    if os.getuid() or uid != int(sys.argv[2]):
        sys.exit("Start HearthAV setup from the account to protect.")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C")
    try:
        lock = os.open("/run/hearthav-desktop.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        change(sys.argv[1], uid, *sys.argv[3:])
    except OSError as exc:
        if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        sys.exit(SPACE_EXIT)
