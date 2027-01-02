# SPDX-License-Identifier: GPL-2.0-only
"""One isolated administrator transaction for the desktop edition of the unified core.

The builder pins the binary payload here. The privileged process runs in / with
Python -IBS, reads pinned bytes and fixed one-byte decisions from stdin and
never imports the desktop.
"""
from contextlib import ExitStack, contextmanager, suppress
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
BIN = Path("/usr/lib/hearthav-core")
CONFIG = Path("/etc/hearthd")
STATE = Path("/var/lib/hearthd")
RECEIPT = CONFIG/"desktop.json"
PACKAGE_INDEX = CONFIG/"package.index"
SERVICE = "hearthd.service"
GATE = "hearth-gate.service"
WALL_MODES = ("off", "shadow", "autonomous")
GATE_MODES = ("off", "shadow", "enforce")
QUIET_SHIELD_WALL = "autonomous"
QUIET_SHIELD_GATE = "enforce"
QUIET_SHIELD_SYSCTL = Path("/etc/sysctl.d/90-hearthav-quiet-shield.conf")
AUTHORITY_POLKIT_POLICY = Path("/usr/share/polkit-1/actions/org.hearthav.authority.policy")
CONTROL_POLKIT_POLICY = Path("/usr/share/polkit-1/actions/org.hearthav.control.policy")
_QUIET_SHIELD_SYSCTL_DEFAULT = (
    b"# SPDX-License-Identifier: GPL-2.0-only\n"
    b"# Managed by HearthAV Quiet Shield\n"
    b"# HearthAV Quiet Shield (Phase 1) \xe2\x80\x94 Desktop-safe kernel hardening\n"
    b"#\n"
    b"# NOTE: kernel.unprivileged_userns_clone is intentionally NOT set to 0 here so\n"
    b"# desktop browsers (Firefox/Chromium), Flatpak, Steam, and rootless Podman keep\n"
    b"# working cleanly; user-namespace mount abuse is gated by HearthAV's eBPF LSM\n"
    b"# gate (gate.bpf.c) instead.\n"
    b"kernel.io_uring_disabled = 1\n"
    b"kernel.yama.ptrace_scope = 1\n"
    b"vm.memfd_noexec = 1\n"
    b"kernel.kptr_restrict = 2\n"
    b"kernel.perf_event_paranoid = 3\n"
    b"kernel.dmesg_restrict = 1\n"
    b"kernel.unprivileged_bpf_disabled = 1\n"
)
_AUTHORITY_POLKIT_POLICY_DEFAULT = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b"<!DOCTYPE policyconfig PUBLIC\n"
    b' "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"\n'
    b' "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">\n'
    b"<!-- SPDX-License-Identifier: GPL-2.0-only -->\n"
    b"<policyconfig>\n"
    b"  <vendor>HearthAV</vendor>\n"
    b"  <vendor_url>https://github.com/Adri6336/HearthAV</vendor_url>\n"
    b"\n"
    b'  <action id="org.hearthav.authority.decision">\n'
    b"    <description>Authorize a HearthAV audit safe-decision change</description>\n"
    b"    <message>Local confirmation is required to mark or unmark a HearthAV finding as safe.</message>\n"
    b"    <icon_name>security-high</icon_name>\n"
    b"    <defaults>\n"
    b"      <allow_any>no</allow_any>\n"
    b"      <allow_inactive>no</allow_inactive>\n"
    b"      <allow_active>auth_self</allow_active>\n"
    b"    </defaults>\n"
    b"  </action>\n"
    b"\n"
    b'  <action id="org.hearthav.authority.immune">\n'
    b"    <description>Authorize a HearthImmune containment or circuit-breaker action</description>\n"
    b"    <message>Local confirmation is required to thaw, undo, or reset HearthImmune containment.</message>\n"
    b"    <icon_name>security-high</icon_name>\n"
    b"    <defaults>\n"
    b"      <allow_any>no</allow_any>\n"
    b"      <allow_inactive>no</allow_inactive>\n"
    b"      <allow_active>auth_self</allow_active>\n"
    b"    </defaults>\n"
    b"  </action>\n"
    b"\n"
    b'  <action id="org.hearthav.authority.unlock">\n'
    b"    <description>Authorize a HearthAV unified core unlock window</description>\n"
    b"    <message>Administrator confirmation is required to unlock HearthAV unified core protections.</message>\n"
    b"    <icon_name>security-high</icon_name>\n"
    b"    <defaults>\n"
    b"      <allow_any>no</allow_any>\n"
    b"      <allow_inactive>no</allow_inactive>\n"
    b"      <allow_active>auth_admin</allow_active>\n"
    b"    </defaults>\n"
    b"  </action>\n"
    b"</policyconfig>\n"
)
_CONTROL_POLKIT_POLICY_DEFAULT = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b"<!DOCTYPE policyconfig PUBLIC\n"
    b' "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"\n'
    b' "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">\n'
    b"<!-- SPDX-License-Identifier: GPL-2.0-only -->\n"
    b"<policyconfig>\n"
    b"  <vendor>HearthAV</vendor>\n"
    b"  <vendor_url>https://github.com/Adri6336/HearthAV</vendor_url>\n"
    b"\n"
    b'  <action id="org.hearthav.control">\n'
    b"    <description>Manage HearthAV firewall and kernel protection settings</description>\n"
    b"    <message>Authentication is required to inspect or modify HearthAV system protection settings.</message>\n"
    b"    <icon_name>security-high</icon_name>\n"
    b"    <defaults>\n"
    b"      <allow_any>no</allow_any>\n"
    b"      <allow_inactive>no</allow_inactive>\n"
    b"      <allow_active>auth_admin</allow_active>\n"
    b"    </defaults>\n"
    b'    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/hearth-ctl</annotate>\n'
    b'    <annotate key="org.freedesktop.policykit.exec.allow_gui">false</annotate>\n'
    b"  </action>\n"
    b"</policyconfig>\n"
)
SYSTEM = Path("/usr/lib/systemd/system")
USERS = Path("/usr/lib/sysusers.d/hearthd.conf")
PROGRAMS = (BIN/"hearthd", BIN/"hearth-recovery", BIN/"hearth-scan-worker", Path("/usr/bin/hearth-ctl"))
FILES = (*PROGRAMS, SYSTEM/SERVICE, SYSTEM/"hearth-recovery.service", SYSTEM/GATE, USERS)
SETTINGS = (CONFIG/"kernel", CONFIG/"enroll", CONFIG/"firewall", CONFIG/"wall", CONFIG/"gate")
PINS = ()  # filled by build-setup.py
CORE_ARCH = "x86_64"  # filled by build-setup.py
SPACE_EXIT = os.EX_CANTCREAT
CONFLICT_EXIT = os.EX_TEMPFAIL
ROLLBACK_EXIT = os.EX_SOFTWARE
MAX_INDEX_ENTRIES = 16384
MAX_INDEX_BYTES = 4 * 1024 * 1024
_SAFE_INDEX_PATH = re.compile(r"^/[A-Za-z0-9_+./-]+$")
_SKIP_INDEX_DIRS = frozenset({
    "modules", "firmware", "locale", "locales", "doc", "man", "info",
    "icons", "themes", "fonts", "zoneinfo", "terminfo", "__pycache__",
    "i18n", "help", "mime", "pixmaps", "sounds", "backgrounds",
})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(stream, pins, *, terminator=b""):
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
    if stream.read(1) != terminator:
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


def _detect_package_manager():
    for manager, binary in (("dpkg", "/usr/bin/dpkg-query"),
                            ("rpm", "/usr/bin/rpm"),
                            ("pacman", "/usr/bin/pacman")):
        if Path(binary).is_file():
            return manager
    return "dpkg"


def _is_elf_file(path, owner_uid=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid or (st.st_mode & 0o022):
            return False
        return os.read(fd, 4) == b"\x7fELF"
    except OSError:
        return False
    finally:
        os.close(fd)


def _format_index_row(path_str, st, owner_uid=0):
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid
            or (st.st_mode & 0o022) or not (st.st_mode & 0o111)
            or (st.st_dev >> 32) != 0):
        return None
    if not _SAFE_INDEX_PATH.fullmatch(path_str) or "/../" in path_str or path_str.endswith("/.."):
        return None
    leaf = path_str.rsplit("/", 1)[-1]
    if not leaf or leaf.startswith(".") or len(leaf) > 255:
        return None
    major = (st.st_dev >> 8) & 4095
    minor = (st.st_dev & 255) | ((st.st_dev >> 12) & 0xfff00)
    kdev = (major << 20) | minor
    row = f"{kdev} {st.st_ino} {st.st_ctime_ns} {st.st_size} {path_str}"
    if len(row) > 384:
        return None
    return row


def build_package_index(roots=None, owner_uid=0):
    """Build /etc/hearthd/package.index for HearthWall / hearth-fusion role resolution.

    Indexes root-owned non-writable executables in /usr/bin and /usr/sbin first,
    then root-owned ELF executables under /usr/libexec, /usr/lib, /usr/share, /opt.
    """
    manager = _detect_package_manager()
    header = f"ownership-v1 {manager}\n"
    rows = []
    seen = set()
    total_bytes = len(header)

    def add_entry(path_str, st, *, require_elf=False):
        nonlocal total_bytes
        if len(rows) >= MAX_INDEX_ENTRIES or path_str in seen:
            return False
        if require_elf and not _is_elf_file(path_str, owner_uid=owner_uid):
            return True
        row = _format_index_row(path_str, st, owner_uid=owner_uid)
        if not row:
            return True
        if total_bytes + len(row) + 1 > MAX_INDEX_BYTES:
            return False
        seen.add(path_str)
        rows.append(row)
        total_bytes += len(row) + 1
        return len(rows) < MAX_INDEX_ENTRIES

    def dir_trusted(folder):
        try:
            st = os.lstat(folder)
            return stat.S_ISDIR(st.st_mode) and st.st_uid == owner_uid and not (st.st_mode & 0o022)
        except OSError:
            return False

    flat_roots = ("/usr/bin", "/usr/sbin") if roots is None else roots[0]
    if roots is None:
        deep_list = ["/usr/libexec", "/usr/lib"]
        if not os.path.islink("/usr/lib64") and dir_trusted("/usr/lib64"):
            deep_list.append("/usr/lib64")
        deep_list.extend(("/usr/share", "/opt"))
        deep_roots = tuple(deep_list)
    else:
        deep_roots = roots[1]

    for base in flat_roots:
        if not dir_trusted(base):
            continue
        try:
            with os.scandir(base) as it:
                for entry in sorted(it, key=lambda e: e.name):
                    if entry.name.startswith("."):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not add_entry(f"{base}/{entry.name}", st, require_elf=False):
                        break
        except OSError:
            continue

    def walk_elf_tree(root_dir, max_depth=4):
        if not dir_trusted(root_dir):
            return
        stack = [(root_dir, 0)]
        while stack and len(rows) < MAX_INDEX_ENTRIES:
            current, depth = stack.pop()
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            subdirs = []
            for entry in entries:
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                full = f"{current}/{name}"
                if stat.S_ISDIR(st.st_mode):
                    if depth < max_depth and st.st_uid == owner_uid and not (st.st_mode & 0o022) and name not in _SKIP_INDEX_DIRS:
                        subdirs.append((full, depth + 1))
                elif stat.S_ISREG(st.st_mode) and (st.st_mode & 0o111) and st.st_uid == owner_uid and not (st.st_mode & 0o022):
                    if name.endswith(".so") or ".so." in name:
                        continue
                    if not add_entry(full, st, require_elf=True):
                        return
            for sub in reversed(subdirs):
                stack.append(sub)

    for base in deep_roots:
        if len(rows) >= MAX_INDEX_ENTRIES:
            break
        walk_elf_tree(base)

    if not rows:
        return None
    return (header + "\n".join(rows) + "\n").encode("ascii")


def package_index_path():
    return CONFIG / "package.index"


def inventory(uid, *, staged=()):
    previous = {}
    installed = layout(uid)
    pkg_index = package_index_path()
    for folder in (BIN, CONFIG):
        if os.path.lexists(folder):
            allowed = {p for p in (*installed, RECEIPT) if p.parent == folder}
            allowed.update(p for p in staged if p.parent == folder)
            if installed and folder == CONFIG and os.path.lexists(pkg_index):
                allowed.add(pkg_index)
            if not installed or set(folder.iterdir()) != allowed:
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
    if installed and os.path.lexists(pkg_index):
        info = pkg_index.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > MAX_INDEX_BYTES):
            raise ValueError("Unsafe core file")
        previous[pkg_index] = pkg_index.read_bytes()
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


# Only known program names from core/bpf may appear in a setup log.
_BPF_PROGRAMS = frozenset("""
    on_clone on_connect on_exec on_exit_group on_file_truncate on_fork on_inode_rename on_inode_unlink
    on_old_setattr on_open on_path_rename on_path_truncate on_path_unlink on_sendmsg on_setattr on_syscall
    hearth_exec hearth_file_truncate hearth_link hearth_mmap hearth_move_mount hearth_mprotect hearth_open
    hearth_ptrace hearth_rename hearth_rmdir hearth_sb_mount hearth_truncate hearth_unlink
    guard_bpf3 guard_bpf4 guard_create guard_file_truncate guard_link guard_map guard_mkdir3 guard_mknod4
    guard_open guard_removexattr2 guard_removexattr3 guard_rename guard_rmdir guard_setattr2 guard_setattr3
    guard_setxattr5 guard_setxattr6 guard_signal guard_symlink guard_trace guard_truncate guard_unlink
    wall_connect wall_create wall_egress wall_ingress wall_mmap wall_mprotect wall_receive wall_send
    wall_setuid wall_sockops wall_xdp check_bind check_connect check_send audit_progs audit_tasks audit_task_starts
    close_tcp close_udp cg_bind4 cg_bind6 cg_connect4 cg_connect6 cg_sendmsg4 cg_sendmsg6
    dns_connect4 dns_connect6 dns_peer4 dns_peer6 dns_recvmsg4 dns_recvmsg6
    dns_sendmsg4 dns_sendmsg6 hw_verify_task udp_packet udp_session udp_verdict
""".split())


def _startup_probe(*argv):
    # Keep both probes together below the units' two-second restart delay.
    try:
        return subprocess.check_output(argv, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=0.75).decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def _startup_details(unit):
    """Read the failed invocation before rollback stops or replaces its unit."""
    state = _startup_probe("/usr/bin/systemctl", "show", "--no-pager",
                           "--property=InvocationID,Result,ExecMainStatus", unit)
    fields = dict(line.split("=", 1) for line in state.splitlines() if "=" in line)
    result = fields.get("Result")
    if result in ("success", "exit-code", "signal", "core-dump", "timeout", "resources", "watchdog",
                  "start-limit-hit", "oom-kill", "protocol", "exec-condition"):
        yield "Result=" + result
    status = fields.get("ExecMainStatus", "")
    if re.fullmatch(r"[0-9]{1,3}", status) and int(status) <= 255:
        yield "ExecMainStatus=" + status
    invocation = fields.get("InvocationID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation) or invocation == "0"*32:
        return

    # The load error can precede thousands of verifier trace lines. Filter
    # before limiting matches. JSON mode also elides oversized fields.
    records = _startup_probe("/usr/bin/journalctl", "--boot", "--quiet", "--no-pager",
                             "--reverse", "--lines=48", "--output=json", "--output-fields=MESSAGE",
                             "--grep=(?i)^error:|BPF program (load failed|is too large)|failed to load"
                             "|invalid (access to memory|read from stack)|failed to find valid kernel BTF",
                             "_SYSTEMD_UNIT=" + unit, "_SYSTEMD_INVOCATION_ID=" + invocation)
    # Never echo journal text, even from this specific invocation.
    messages = []
    for line in records.splitlines():
        with suppress(ValueError, RecursionError):
            entry = json.loads(line)
            if isinstance(entry, dict) and isinstance(entry.get("MESSAGE"), str):
                messages.append(entry["MESSAGE"])
    for message in messages:
        failure = re.search(r"libbpf: prog '([a-z0-9_]{1,32})': "
                            r"(?:BPF program load failed|failed to load): -([A-Z0-9]{1,20})\b", message)
        if failure:
            program, code = failure.groups()
            if program in _BPF_PROGRAMS:
                yield "program=" + program
            if code.isdigit():
                code = errno.errorcode.get(int(code))
            if code in errno.errorcode.values():
                yield code
            yield ("BPF program exceeds the kernel size or verifier complexity limit"
                   if code == "E2BIG" else "BPF program load failed")
            return
    journal = "\n".join(messages).lower()
    for reason in ("legacy loader is active", "missing service identity", "untrusted configuration",
                   "untrusted runtime directory", "no active provider", "unsupported BPF hook",
                   "unsupported truncate hooks", "open, mmap and socket hooks not all observed",
                   "daemon identity check failed", "missing kernel map",
                   "systemd did not retain the kernel generation", "systemd descriptor barrier timed out",
                   "kernel rejected the atomic avfw update", "BPF program is too large",
                   "invalid access to memory", "invalid read from stack", "BPF program load failed",
                   "failed to find valid kernel BTF", "failed to load BPF object",
                   "operation not permitted", "permission denied", "no space left on device"):
        if reason.lower() in journal:
            yield reason
            break
    codes = re.findall(r"(?:os error |code: |failed to load: -)([0-9]{1,3})\b", journal)
    if codes and (name := errno.errorcode.get(int(codes[0]))):
        yield name


def _start_service(unit):
    try:
        system("start", unit)
        system("is-active", "--quiet", unit)
    except subprocess.SubprocessError:
        with suppress(OSError, ValueError):
            details = ", ".join(_startup_details(unit))
            suffix = f" ({details})" if details else ""
            print(f"Error: {unit} failed to start{suffix}. "
                  f"Inspect locally with sudo journalctl -b -u {unit} -n 50 --no-pager",
                  file=sys.stderr, flush=True)
        raise


def activate(enabled, active, *, gate_active=None):
    if enabled:
        system("enable", SERVICE)
    if active:
        if system("is-failed", "--quiet", SERVICE, check=False).returncode == 0:
            system("reset-failed", SERVICE)
        _start_service(SERVICE)
        # hearthd Wants=hearth-gate. A previously stopped Gate must stay
        # stopped even when systemd starts it as a dependency of hearthd.
        if gate_active is False:
            system("stop", GATE)
        elif gate_active is None:
            policy = CONFIG/"gate"
            gate_active = policy in SETTINGS and policy.is_file() and policy.stat().st_size
    if gate_active:
        _start_service(GATE)


def _delete_firewall(handle):
    if handle:
        nft = _nft_path()
        if not nft:
            raise ValueError("Missing nftables command to remove HearthAV firewall table")
        command(nft, "delete", "table", "inet", "handle", handle)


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
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".hearthav-", delete=False) as tmp:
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


def _fsync_dir(folder):
    """Pillai et al. (USENIX OSDI 2014): fsync parent directory after atomic rename."""
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = os.open(folder, flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def _read_regular_nofollow(path, max_bytes=32768):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > max_bytes:
            raise ValueError("Unsafe destination file")
        data = b""
        while len(data) <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > max_bytes:
            raise ValueError("Oversized destination file")
        return data
    finally:
        os.close(fd)


def quiet_shield_sysctl_bytes():
    """Return canonical bytes for 90-hearthav-quiet-shield.conf (embedded constant when root)."""
    if os.geteuid() == 0:
        return _QUIET_SHIELD_SYSCTL_DEFAULT
    file_path = globals().get("__file__")
    if file_path:
        with suppress(OSError, IndexError):
            src = Path(file_path).resolve().parents[2] / "system" / "90-hearthav-quiet-shield.conf"
            if src.is_file() and not src.is_symlink():
                data = _read_regular_nofollow(src, 8192)
                if 0 < len(data) <= 8192:
                    return data
    return _QUIET_SHIELD_SYSCTL_DEFAULT


_MANAGED_SYSCTL_HEADERS = (
    b"# Managed by HearthAV Quiet Shield",
    b"# HearthAV Quiet Shield (Phase 1)",
)


def _is_managed_quiet_shield_sysctl(raw):
    """True only when an existing sysctl drop-in carries HearthAV's Quiet Shield managed header."""
    if not isinstance(raw, (bytes, bytearray)):
        return False
    first_lines = raw.splitlines()[:3]
    return any(line.startswith(_MANAGED_SYSCTL_HEADERS) for line in first_lines)


def install_quiet_shield_sysctl(*, target=None, apply=True):
    """Atomically install desktop-safe Quiet Shield sysctl drop-in without overwriting unmanaged custom files."""
    dest = QUIET_SHIELD_SYSCTL if target is None else Path(target)
    is_default = dest == Path("/etc/sysctl.d/90-hearthav-quiet-shield.conf")
    if is_default and os.geteuid() != 0:
        return None
    parent = dest.parent
    if not parent.exists() or parent.is_symlink():
        return None
    pinfo = parent.lstat()
    if (not stat.S_ISDIR(pinfo.st_mode)
            or (is_default and pinfo.st_uid != 0)
            or (pinfo.st_mode & 0o022)):
        raise ValueError("Unsafe sysctl.d directory")
    previous = None
    if os.path.lexists(dest):
        dinfo = dest.lstat()
        if not stat.S_ISREG(dinfo.st_mode) or dinfo.st_nlink != 1:
            raise ValueError("Unsafe existing Quiet Shield sysctl file")
        previous = _read_regular_nofollow(dest, 8192)
        if not _is_managed_quiet_shield_sysctl(previous):
            # Preserve administrator-customized non-managed drop-ins (RC-18).
            return previous
    data = quiet_shield_sysctl_bytes()
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=".90-hearthav-quiet-shield.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
        _fsync_dir(parent)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise
    if apply and os.geteuid() == 0:
        sysctl = shutil.which("sysctl", path=SYSTEM_PATH)
        if sysctl:
            command(sysctl, "-p", str(dest), check=False)
    return previous


def remove_quiet_shield_sysctl(*, target=None):
    """Safely remove the Quiet Shield sysctl drop-in only if present as a HearthAV-managed regular file."""
    dest = QUIET_SHIELD_SYSCTL if target is None else Path(target)
    if dest == Path("/etc/sysctl.d/90-hearthav-quiet-shield.conf") and os.geteuid() != 0:
        return False
    if not os.path.lexists(dest):
        return False
    dinfo = dest.lstat()
    if not stat.S_ISREG(dinfo.st_mode) or dinfo.st_nlink != 1:
        return False
    try:
        raw = _read_regular_nofollow(dest, 8192)
    except (OSError, ValueError):
        return False
    if not _is_managed_quiet_shield_sysctl(raw):
        return False
    dest.unlink()
    _fsync_dir(dest.parent)
    return True


def _polkit_policy_bytes(filename, marker, default_bytes):
    """Return canonical bytes for a HearthAV Polkit policy (embedded constant when root)."""
    if os.geteuid() == 0:
        return default_bytes
    file_path = globals().get("__file__")
    if file_path:
        with suppress(OSError, IndexError):
            resolved = Path(file_path).resolve()
            candidates = [
                resolved.parent / "system" / filename,
                resolved.parent / filename,
            ]
            if len(resolved.parents) > 2:
                candidates.insert(0, resolved.parents[2] / "system" / filename)
            for candidate in candidates:
                if candidate.is_file() and not candidate.is_symlink():
                    data = _read_regular_nofollow(candidate, 32768)
                    if 0 < len(data) <= 32768 and marker in data:
                        return data
    return default_bytes


def _install_polkit_policy(default_dest, data, prefix, *, target=None):
    """Atomically install a root-owned HearthAV Polkit policy file."""
    dest = default_dest if target is None else Path(target)
    is_default = dest == default_dest
    if is_default and os.geteuid() != 0:
        return False
    if data is None:
        return False
    parent = dest.parent
    if not parent.exists() or parent.is_symlink():
        return False
    pinfo = parent.lstat()
    if (not stat.S_ISDIR(pinfo.st_mode)
            or (is_default and pinfo.st_uid != 0)
            or (pinfo.st_mode & 0o022)):
        raise ValueError("Unsafe polkit-1/actions directory")
    if os.path.lexists(dest):
        dinfo = dest.lstat()
        if not stat.S_ISREG(dinfo.st_mode) or dinfo.st_nlink != 1:
            raise ValueError(f"Unsafe existing {default_dest.name}")
        existing = _read_regular_nofollow(dest, 32768)
        if existing == data and (not is_default or (dinfo.st_uid == 0 and stat.S_IMODE(dinfo.st_mode) == 0o644)):
            return True
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=prefix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
        _fsync_dir(parent)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise
    return True


def _remove_polkit_policy(default_dest, marker, *, target=None):
    """Safely remove a HearthAV Polkit policy only if present as a regular file containing marker."""
    dest = default_dest if target is None else Path(target)
    if dest == default_dest and os.geteuid() != 0:
        return False
    if not os.path.lexists(dest):
        return False
    dinfo = dest.lstat()
    if not stat.S_ISREG(dinfo.st_mode) or dinfo.st_nlink != 1:
        return False
    try:
        raw = _read_regular_nofollow(dest, 32768)
    except (OSError, ValueError):
        return False
    if marker not in raw:
        return False
    dest.unlink()
    _fsync_dir(dest.parent)
    return True


def _authority_polkit_policy_bytes():
    """Return canonical bytes for org.hearthav.authority.policy (source file or embedded fallback)."""
    return _polkit_policy_bytes(
        "org.hearthav.authority.policy", b"org.hearthav.authority.", _AUTHORITY_POLKIT_POLICY_DEFAULT,
    )


def install_authority_polkit_policy(*, target=None):
    """Atomically install HearthAV's non-cached Silent Silicon Polkit authority policy."""
    return _install_polkit_policy(
        AUTHORITY_POLKIT_POLICY, _authority_polkit_policy_bytes(), ".org.hearthav.authority.", target=target,
    )


def remove_authority_polkit_policy(*, target=None):
    """Safely remove org.hearthav.authority.policy if installed as a regular HearthAV policy file."""
    return _remove_polkit_policy(AUTHORITY_POLKIT_POLICY, b"org.hearthav.authority.", target=target)


def _control_polkit_policy_bytes():
    """Return canonical bytes for org.hearthav.control.policy (source file or embedded fallback)."""
    return _polkit_policy_bytes(
        "org.hearthav.control.policy", b'action id="org.hearthav.control"', _CONTROL_POLKIT_POLICY_DEFAULT,
    )


def install_control_polkit_policy(*, target=None):
    """Atomically install HearthAV's Polkit control policy for /usr/bin/hearth-ctl."""
    return _install_polkit_policy(
        CONTROL_POLKIT_POLICY, _control_polkit_policy_bytes(), ".org.hearthav.control.", target=target,
    )


def remove_control_polkit_policy(*, target=None):
    """Safely remove org.hearthav.control.policy if installed as a regular HearthAV policy file."""
    return _remove_polkit_policy(CONTROL_POLKIT_POLICY, b'action id="org.hearthav.control"', target=target)


def activate_default_firewall(
    files=None,
    *,
    state_dir=None,
    control_socket=None,
    cli=None,
    enforce_live_root=True,
):
    """Apply and confirm the desktop-safe 'balanced' profile on first firewall activation.

    Preserves any existing confirmed firewall checkpoint and respects hearth-netlink's
    live SSH/DNS/route lockout guards (never failing installation if preflight declines).
    """
    if enforce_live_root and (
        os.geteuid() != 0
        or CONFIG != Path("/etc/hearthd")
        or STATE != Path("/var/lib/hearthd")
        or Path("/usr/bin/hearth-ctl") not in PROGRAMS
    ):
        return False
    if files is not None:
        if files.get(CONFIG / "firewall") != b"enabled\n":
            return False
    else:
        try:
            fd = os.open(CONFIG / "firewall", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                if os.read(fd, 32) != b"enabled\n":
                    return False
            finally:
                os.close(fd)
        except OSError:
            return False
    if os.path.lexists(CONFIG / "managed"):
        return False
    target_state = STATE if state_dir is None else Path(state_dir)
    if os.path.lexists(target_state / "fw-confirmed.toml") or os.path.lexists(target_state / "fw-candidate.toml"):
        return False
    cli_path = Path("/usr/bin/hearth-ctl") if cli is None else Path(cli)
    if not cli_path.is_file():
        return False
    sock = Path("/run/hearthd/control") if control_socket is None else Path(control_socket)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        with suppress(OSError):
            if stat.S_ISSOCK(sock.lstat().st_mode):
                break
        time.sleep(0.05)
    else:
        return False
    try:
        trial = subprocess.run(
            [str(cli_path), "profile", "balanced", "--confirm", "30s"],
            cwd="/", stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        print("Note: default Balanced firewall profile was not auto-activated; choose a profile in HearthAV -> Network.",
              file=sys.stderr, flush=True)
        return False
    match = re.fullmatch(r"pending ([0-9a-f]{64})", trial.stdout.strip()) if trial.returncode == 0 else None
    if not match:
        print("Note: default Balanced firewall profile was not auto-activated; choose a profile in HearthAV -> Network.",
              file=sys.stderr, flush=True)
        return False
    token = match.group(1)
    try:
        confirmed = subprocess.run(
            [str(cli_path), "confirm", token],
            cwd="/", stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        confirmed = None
    if confirmed is not None and confirmed.returncode == 0 and confirmed.stdout.strip() == "confirmed":
        print("Activated default HearthAV firewall profile: balanced.", file=sys.stderr, flush=True)
        return True
    with suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            [str(cli_path), "rollback", token],
            cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15, check=False,
        )
    print("Note: default Balanced firewall profile could not be confirmed; choose a profile in HearthAV -> Network.",
          file=sys.stderr, flush=True)
    return False


def publish_ready(files, *, enabled=True, active=True, gate_active=None, quiet_shield_sysctl=False):
    selinux_present = Path("/sys/fs/selinux/enforce").is_file()
    semanage = shutil.which("semanage", path=SYSTEM_PATH) if selinux_present else None
    bin_pattern = f"{BIN}(/.*)?"
    if files:
        synced_dirs = set()
        for path, tmp in files.items():
            os.replace(tmp, path)
            files[path] = None  # Published. Cleanup must no longer touch the temporary name.
            synced_dirs.add(path.parent)
        for folder in synced_dirs:
            _fsync_dir(folder)
        # Under enforcing SELinux (Fedora/RHEL), /usr/lib/hearthav-core defaults
        # to lib_t, which can block systemd (init_t) from executing binaries.
        # Register a persistent fcontext rule before restorecon so relabels preserve bin_t.
        fcontext_set = False
        if selinux_present and semanage:
            res = command(semanage, "fcontext", "-a", "-t", "bin_t", bin_pattern, check=False)
            if res.returncode != 0:
                res = command(semanage, "fcontext", "-m", "-t", "bin_t", bin_pattern, check=False)
            fcontext_set = res.returncode == 0
        restorecon = shutil.which("restorecon", path=SYSTEM_PATH)
        if restorecon:
            if fcontext_set:
                command(restorecon, "-RF", BIN, CONFIG, *files)
            else:
                command(restorecon, BIN, CONFIG, *files)
        if selinux_present and not fcontext_set:
            chcon = shutil.which("chcon", path=SYSTEM_PATH)
            core_bins = [path for path in files if path in PROGRAMS and path.parent == BIN]
            if chcon and core_bins:
                command(chcon, "-t", "bin_t", *core_bins, check=False)
        command("/usr/bin/systemd-sysusers", USERS)
        install_authority_polkit_policy()
        install_control_polkit_policy()
        if quiet_shield_sysctl:
            install_quiet_shield_sysctl(apply=True)
    else:
        for path in (*FILES, *SETTINGS, RECEIPT, package_index_path()):
            path.unlink(missing_ok=True)
        remove_authority_polkit_policy()
        remove_control_polkit_policy()
        remove_quiet_shield_sysctl()
        for folder in (BIN, CONFIG):
            if folder.exists():
                folder.rmdir()
        if selinux_present and semanage:
            command(semanage, "fcontext", "-d", bin_pattern, check=False)
    system("daemon-reload")
    if files:
        activate(enabled, active, gate_active=gate_active)
        if active:
            activate_default_firewall()


def publish(files, *, enabled=True, active=True, gate_active=None, quiet_shield_sysctl=False):
    """Removal needs no spare allocation. Only its rollback may need to restage."""
    with ExitStack() as cleanup:
        if files:
            for folder in (BIN, CONFIG):
                folder.mkdir(mode=0o755, exist_ok=True)
        publish_ready(stage(files, cleanup), enabled=enabled, active=active, gate_active=gate_active,
                      quiet_shield_sysctl=quiet_shield_sysctl)


def archive_state():
    # Retain evidence, but never reactivate old firewall settings on reinstall.
    if os.path.lexists(STATE):
        backup = Path(tempfile.mkdtemp(prefix="hearthav-removed-", dir=STATE.parent))
        STATE.rename(backup/"hearthd")


def desktop_account(uid):
    if not 1000 <= uid < 65534:
        return False
    try:
        account = pwd.getpwuid(uid)
    except KeyError:
        return False
    return account.pw_dir == f"/home/{account.pw_name}"


def defense_settings(uid, wall, gate):
    if not 1000 <= uid < 65534 or wall not in WALL_MODES or gate not in GATE_MODES:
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


def _wait_for(pipe, events, seconds):
    poll = select.poll()
    poll.register(pipe, events)
    if not poll.poll(seconds * 1000):
        raise TimeoutError("Timed out waiting for unified core setup.")


class _CoreTransaction:
    """Desktop end of a single authorization. Closing stdin aborts the change."""
    def __init__(self, args):
        self.proc = subprocess.Popen([*args, "--transaction"], cwd="/", stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, bufsize=0)

    def send(self, data):
        data = memoryview(data)
        while data:
            _wait_for(self.proc.stdin, select.POLLOUT, 600)
            count = os.write(self.proc.stdin.fileno(), data)
            data = data[count:]

    def expect(self, reply):
        _wait_for(self.proc.stdout, select.POLLIN, 600)
        if self.proc.stdout.read(1) != reply:
            raise ValueError("The unified core helper stopped unexpectedly.")

    def start(self):
        try:
            self.send(b"S")
            self.expect(b"S")
        except BaseException:
            self.rollback()
            raise

    def commit(self):
        try:
            self.send(b"C")
            self.expect(b"C")
        finally:
            self._finish()

    def rollback(self):
        if not self.proc.stdin.closed:
            self._finish()

    def _finish(self):
        self.proc.stdin.close()
        try:
            code = self.proc.wait(timeout=600)
        except subprocess.TimeoutExpired:
            raise ValueError("Unified core cleanup is taking too long. Check hearthd and hearth-gate "
                             "before retrying.") from None
        finally:
            self.proc.stdout.close()
        if code == SPACE_EXIT:
            raise ValueError("The unified core ran out of disk space or reached its quota. "
                             "Check available space, then run setup again.")
        if code == CONFLICT_EXIT:
            raise ValueError("Unified core files changed during setup. Automatic rollback stopped "
                             "to preserve those changes. Ask an administrator to review the service.")
        if code == ROLLBACK_EXIT:
            raise ValueError("The unified core could not be fully restored. Ask an administrator "
                             "to check the core files, hearthd and hearth-gate before retrying.")
        if code:
            raise ValueError("Unified core setup failed. Check administrator approval and the "
                             "hearthd service before retrying.")


def begin_transaction(args, source_path):
    """Keep the lock and verified rollback files until desktop setup finishes."""
    tx = _CoreTransaction(args)
    try:
        os.set_blocking(tx.proc.stdin.fileno(), False)
        with source_path.open("rb") as source:
            while data := source.read(1024 * 1024):
                tx.send(data)
        tx.send(b"P")
        tx.expect(b"P")
        return tx
    except BaseException:
        tx.rollback()
        raise


class _Aborted(Exception):
    """The desktop closed its pipe before committing."""


class _Conflict(ValueError):
    """Another administrator changed a protected path during the transaction."""


class _RollbackError(ValueError):
    """At least one restoration action failed."""


@contextmanager
def _restoring(original):
    failures = []
    try:
        yield failures
    except Exception as exc:
        raise _RollbackError(f"{original}. Could not restore the unified core: {exc}") from exc
    if failures:
        raise _RollbackError(f"{original}. Could not stop {', '.join(failures)} during rollback") from original


class _Control:
    """Defer signals to safe boundaries, including during rollback renames."""
    def __init__(self, output):
        self.output = output
        self.cancelled = False

    def cancel(self, *_):
        self.cancelled = True

    def decision(self, step, expected):
        self.output.write(step)
        poll = select.poll()
        poll.register(sys.stdin.buffer, select.POLLIN)
        for _ in range(3600):
            if self.cancelled:
                raise _Aborted
            if poll.poll(1000):
                response = sys.stdin.buffer.read(1)
                if self.cancelled or not response:
                    raise _Aborted
                if response != expected:
                    raise ValueError("Unexpected core setup command")
                return
        raise TimeoutError("Timed out waiting for desktop setup.")


def _check_overrides():
    for unit in (SERVICE, "hearth-recovery.service", GATE):
        for base in (Path("/etc/systemd/system"), Path("/run/systemd/system")):
            if os.path.lexists(base/unit) or os.path.lexists(base/(unit+".d")):
                raise ValueError("Existing service override")


def _verify_current(uid, expected, rollback, original):
    try:
        _check_overrides()
        if inventory(uid, staged=rollback.values()) != expected:
            raise ValueError("Unexpected core inventory")
        for path, backup in rollback.items():
            fd = os.open(backup, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                data = original[path]
                mode = 0o755 if path in PROGRAMS else 0o644
                if (not stat.S_ISREG(info.st_mode) or info.st_uid or stat.S_IMODE(info.st_mode) != mode
                        or info.st_nlink != 1 or info.st_size != len(data)
                        or stream.read(len(data) + 1) != data):
                    raise ValueError("Unexpected core backup")
    except (ValueError, OSError) as exc:
        raise _Conflict("Unified core files changed during setup. Check them before retrying.") from exc


def _start(files):
    pkg_path = package_index_path()
    pkg_index = build_package_index()
    if pkg_index is not None:
        with ExitStack() as cleanup:
            staged_idx = stage({pkg_path: pkg_index}, cleanup)
            os.replace(staged_idx[pkg_path], pkg_path)
            _fsync_dir(pkg_path.parent)
            staged_idx[pkg_path] = None
            files[pkg_path] = pkg_index
        restorecon = shutil.which("restorecon", path=SYSTEM_PATH)
        if restorecon:
            command(restorecon, pkg_path, check=False)
    activate(True, True)
    activate_default_firewall(files)


def change(action, uid, wall="off", gate="off", *, start=True, control=None, quiet_shield_sysctl=False):
    if action not in ("install", "remove", "start") or not desktop_account(uid):
        raise ValueError("Unsupported desktop account")
    if control is not None and action == "start":
        raise ValueError("Unexpected core transaction")
    _check_overrides()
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
    if action == "start":
        if not previous:
            raise ValueError("Unified core is not installed")
        _start(previous)
        return
    if not previous:
        if (action == "remove" or os.path.lexists(STATE) or os.path.lexists("/run/hearthd")
                or firewall_handle() or os.path.lexists("/usr/lib/hearthav")):
            raise ValueError("Another installation or firewall exists")
    files = {}
    if action == "install":
        files = decode(sys.stdin.buffer, PINS, terminator=b"P" if control is not None else b"")
        modes = Path("/sys/kernel/security/lsm").read_text().strip().split(",")
        # Enable eBPF LSM self-protection (guarded mode: protected_disk + protected_bpf_objs)
        # automatically whenever BPF LSM is active on desktop installs (HearthSetup v1 P3).
        files[CONFIG/"kernel"] = b"guarded\n" if "bpf" in modes else b"cgroup\n"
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
        pkg_path = package_index_path()
        pkg_index = build_package_index()
        if pkg_index is not None:
            files[pkg_path] = pkg_index
        if control is not None:
            start = False
        if start and files == previous and not system("is-active", "--quiet", SERVICE, check=False).returncode:
            activate(True, True)
            activate_default_firewall(files)
            return
    if not files:
        if control is not None and sys.stdin.buffer.read(1) != b"P":
            raise ValueError("Missing core transaction header")

        def confirm_removal():
            # Hold the original files and firewall in place until the desktop
            # can commit. Aborting only requires restoring the service state.
            try:
                control.decision(b"P", b"C")
            finally:
                _verify_current(uid, previous, {}, previous)

        return switch(files, previous, publish, before_remove=confirm_removal if control is not None else None)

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
            activating = False

            def apply_staged(target_files, *, enabled=True, active=None, gate_active=None):
                nonlocal activating
                publish_ready(target_files, enabled=enabled, active=(start if active is None else active),
                              gate_active=gate_active, quiet_shield_sysctl=quiet_shield_sysctl)
                if control is None or target_files is not replacement:
                    return
                # A missing initial index leaves any existing one in place.
                if pkg_path in previous:
                    files.setdefault(pkg_path, previous[pkg_path])
                try:
                    control.decision(b"P", b"S")
                    _verify_current(uid, files, rollback, previous)
                    activating = True
                    _start(files)
                    control.decision(b"S", b"C")
                finally:
                    if pkg_path in files:
                        replacement[pkg_path] = None
                    _verify_current(uid, files, rollback, previous)

            def undo_fresh_firewall():
                # No firewall was present at the initial inventory. Only the
                # receipt-verified current CLI can identify a table to remove.
                if activating:
                    _delete_firewall(firewall_handle(files))

            switch(replacement, rollback, apply_staged, undo_fresh=undo_fresh_firewall)
    except BaseException:
        for folder in reversed(created):
            # Never traverse the folder or remove an independent entry.
            with suppress(OSError):
                folder.rmdir()
        raise


def switch(files, previous, apply, *, before_remove=None, undo_fresh=None):
    restore = {}
    if previous:
        restore["enabled"] = system("is-enabled", "--quiet", SERVICE, check=False).returncode == 0
        restore["active"] = system("is-active", "--quiet", SERVICE, check=False).returncode == 0
        if SYSTEM/GATE in previous:
            restore["gate_active"] = system("is-active", "--quiet", GATE, check=False).returncode == 0
        try:
            system("disable", "--now", SERVICE)
            if SYSTEM/GATE in previous:
                system("stop", GATE)
            system("stop", "hearth-recovery.service")
            if before_remove is not None:
                before_remove()
        except _Conflict:
            raise
        except BaseException as exc:
            # The previous files are still in place. Undo just the service changes.
            with _restoring(exc):
                activate(**restore)
            raise
    try:
        handle = firewall_handle(previous) if not files else None
        apply(files)
        if not files:
            _delete_firewall(handle)
            archive_state()
    except _Conflict:
        # Do not overwrite a later administrator change with either generation.
        raise
    except BaseException as exc:
        with _restoring(exc) as failures, ExitStack() as cleanup:
            # Even check=False can raise on a timeout or a missing executable.
            # Attempt every stop and always reach file restoration.
            stops = [("disable", "--now", SERVICE), ("stop", "hearth-recovery.service")]
            if SYSTEM/GATE in files:
                stops.insert(1, ("stop", GATE))
            for args in stops:
                try:
                    unit = SYSTEM/args[-1]
                    if system(*args, check=False).returncode and unit in files and files[unit] is None:
                        failures.append(args[-1])
                except (OSError, subprocess.SubprocessError):
                    failures.append(args[-1])
            if previous:
                cleanup.callback(apply, previous, **restore)
            else:
                cleanup.callback(remove_authority_polkit_policy)
                cleanup.callback(remove_control_polkit_policy)
                cleanup.callback(remove_quiet_shield_sysctl)
                cleanup.callback(archive_state)
                cleanup.callback(system, "daemon-reload")
            # Remove only completed renames that did not exist in the old
            # generation. Attempt restoration even if one unlink fails.
            for path, tmp in files.items():
                if tmp is None and path not in previous:
                    cleanup.callback(path.unlink, missing_ok=True)
            if not previous and undo_fresh is not None:
                undo_fresh()
        raise


def _serve(action, uid, *args, quiet_shield_sysctl=False):
    # Only protocol replies use stdout. Child utilities retain their normal
    # diagnostics without sharing the control pipe.
    with os.fdopen(os.dup(1), "wb", buffering=0) as output:
        os.dup2(2, 1)
        control = _Control(output)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, control.cancel)
        try:
            change(action, uid, *args, control=control, quiet_shield_sysctl=quiet_shield_sysctl)
        except _Aborted:
            return  # EOF or signal before commit. switch() has rolled back.
        output.write(b"C")


_RUN0_SYSTEM_SLICE_RE = re.compile(
    r"^0::/system\.slice/run-(?:p[1-9][0-9]*-i[0-9]+|r[0-9a-f]{32})\.service$",
    re.MULTILINE,
)
_LEASE_KEY_PATH = Path("/var/lib/hearthav-installer-seal/lease.key")
_LEASE_NONCE_STORE = Path("/run/hearthav-lease-nonces")
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_BOOT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MAX_LEASE_TTL_NS = 120 * 1_000_000_000
_MAX_ACTIVE_NONCES = 4096


def _read_current_boot_id(boot_id_path=_BOOT_ID_PATH):
    """Read and validate /proc/sys/kernel/random/boot_id (RC-60 cross-reboot replay defense)."""
    open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        bfd = os.open(boot_id_path, open_ro)
        try:
            bid = os.read(bfd, 64).decode("ascii", errors="strict").strip().lower()
        finally:
            os.close(bfd)
    except (OSError, UnicodeError):
        return None
    return bid if _BOOT_ID_RE.fullmatch(bid) else None


def _validate_maintenance_lease_privileged(
    lease_path,
    action,
    uid,
    *,
    key_path=_LEASE_KEY_PATH,
    nonce_store=_LEASE_NONCE_STORE,
    boot_id_path=_BOOT_ID_PATH,
):
    """Verify a root-keyed boot_id-bound CLOCK_BOOTTIME maintenance lease ('mac' schema) under flock."""
    open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    current_boot_id = _read_current_boot_id(boot_id_path)
    if current_boot_id is None:
        return False
    try:
        kfd = os.open(key_path, open_ro)
        try:
            kst = os.fstat(kfd)
            if (
                not stat.S_ISREG(kst.st_mode)
                or kst.st_uid != 0
                or (kst.st_mode & 0o077) != 0
                or not (16 <= kst.st_size <= 4096)
            ):
                return False
            key = os.read(kfd, kst.st_size + 1)
        finally:
            os.close(kfd)
        lfd = os.open(lease_path, open_ro)
        try:
            lst = os.fstat(lfd)
            if (
                not stat.S_ISREG(lst.st_mode)
                or lst.st_uid not in (0, uid)
                or (lst.st_mode & 0o077) != 0
                or not (0 < lst.st_size <= 8192)
            ):
                return False
            raw = os.read(lfd, lst.st_size + 1)
        finally:
            os.close(lfd)
        lease = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(lease, dict):
        return False
    expected_actions = {"remove": ("uninstall", "purge", "update"), "install": ("update",)}.get(action, (action,))
    l_uid = lease.get("uid")
    l_action = lease.get("action")
    l_boot_id = lease.get("boot_id")
    if l_action not in expected_actions or type(l_uid) is not int or l_uid != uid:
        return False
    if (
        not isinstance(l_boot_id, str)
        or not _BOOT_ID_RE.fullmatch(l_boot_id)
        or not hmac.compare_digest(l_boot_id.encode("ascii"), current_boot_id.encode("ascii"))
    ):
        return False
    issued = lease.get("issued_boot_ns")
    expires = lease.get("expires_boot_ns")
    nonce = lease.get("nonce")
    sig = lease.get("mac")
    if (
        type(issued) is not int
        or type(expires) is not int
        or not isinstance(nonce, str)
        or not re.fullmatch(r"[0-9a-f]{32}", nonce)
        or not isinstance(sig, str)
        or not re.fullmatch(r"[0-9a-f]{64}", sig)
        or issued < 0
        or expires <= issued
        or expires - issued > _MAX_LEASE_TTL_NS
    ):
        return False
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if now_ns < issued or now_ns >= expires:
        return False
    canonical = json.dumps(
        {
            "uid": l_uid,
            "action": l_action,
            "boot_id": l_boot_id,
            "issued_boot_ns": issued,
            "expires_boot_ns": expires,
            "nonce": nonce,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    expected_sig = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.encode("ascii"), expected_sig.encode("ascii")):
        return False
    store = Path(nonce_store)
    lock_path = store.with_name(store.name + ".lock")
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC, 0o600)
    except OSError:
        return False
    try:
        lkst = os.fstat(lock_fd)
        if not stat.S_ISREG(lkst.st_mode) or lkst.st_uid != 0 or (lkst.st_mode & 0o077) != 0:
            return False
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        active = {}
        try:
            nfd = os.open(store, open_ro)
            try:
                nst = os.fstat(nfd)
                if not stat.S_ISREG(nst.st_mode) or nst.st_uid != 0 or (nst.st_mode & 0o077) != 0 or nst.st_size > 512 * 1024:
                    return False
                for ln in os.read(nfd, nst.st_size + 1).decode("ascii", errors="strict").splitlines():
                    tok = ln.strip()
                    if not tok:
                        continue
                    parts = tok.split()
                    if len(parts) == 2 and parts[0].isascii() and parts[0].isdigit() and re.fullmatch(r"[0-9a-f]{32}", parts[1]):
                        exp_ns = int(parts[0])
                        if exp_ns > now_ns:
                            active[parts[1]] = max(active.get(parts[1], 0), exp_ns)
                    elif len(parts) == 1 and re.fullmatch(r"[0-9a-f]{32}", parts[0]):
                        active[parts[0]] = max(active.get(parts[0], 0), now_ns + _MAX_LEASE_TTL_NS)
            finally:
                os.close(nfd)
        except FileNotFoundError:
            pass
        except (OSError, UnicodeError):
            return False
        if nonce in active or len(active) >= _MAX_ACTIVE_NONCES:
            return False
        active[nonce] = expires
        ordered = sorted(active.items(), key=lambda kv: (kv[1], kv[0]))
        payload = "".join(f"{exp} {nc}\n" for nc, exp in ordered).encode("ascii")
        fd_tmp, tmp_name = tempfile.mkstemp(dir=str(store.parent), prefix=".hearthav-nonces.")
        try:
            with os.fdopen(fd_tmp, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fchmod(fh.fileno(), 0o600)
                os.fsync(fh.fileno())
            os.replace(tmp_name, store)
        except OSError:
            with suppress(OSError):
                os.unlink(tmp_name)
            return False
        return True
    except OSError:
        return False
    finally:
        with suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _invoking_uid(env=None):
    """Resolve invoking non-root caller UID across pkexec, sudo, doas, and systemd run0."""
    source = os.environ if env is None else env
    for key in ("PKEXEC_UID", "SUDO_UID"):
        if key in source:
            raw = source.get(key)
            s = str(raw).strip() if raw is not None else ""
            if s.isascii() and s.isdigit():
                val = int(s)
                if 0 < val < 4294967295:
                    return val
            # Fail closed when PKEXEC_UID or SUDO_UID is explicitly present ("0" or invalid):
            # never fall through to DOAS_USER or run0!
            return -1
    # OpenDoas sets DOAS_USER (never DOAS_UID); resolve strictly via local passwd database.
    if "DOAS_USER" in source:
        doas_user = source.get("DOAS_USER")
        if isinstance(doas_user, str) and doas_user and doas_user != "root":
            try:
                acc = pwd.getpwnam(doas_user)
                if 0 < acc.pw_uid < 4294967295:
                    return acc.pw_uid
            except KeyError:
                return -1
        return -1
    # systemd run0: accept HEARTH_RUN0_UID only when verified against /proc/self/loginuid
    # (when set) OR a genuine root-privileged system-slice run0 transient service unit
    # (never trust bare ppid==1 double-fork or unprivileged user.slice systemd-run!).
    run0_raw = source.get("HEARTH_RUN0_UID")
    if isinstance(run0_raw, str):
        s = run0_raw.strip()
        if not (s.isascii() and s.isdigit()):
            return -1
        val = int(s)
        if not (0 < val < 4294967295):
            return -1
        loginuid = None
        try:
            lr = Path("/proc/self/loginuid").read_text(encoding="ascii").strip()
            if lr.isascii() and lr.isdigit():
                loginuid = int(lr)
        except OSError:
            pass
        if loginuid is not None and 0 < loginuid < 4294967295:
            return val if val == loginuid else -1
        inv_id = str(source.get("INVOCATION_ID") or "")
        exec_pid = str(source.get("SYSTEMD_EXEC_PID") or "")
        if (
            os.geteuid() == 0
            and re.fullmatch(r"[0-9a-f]{32}", inv_id)
            and exec_pid.isascii()
            and exec_pid.isdigit()
            and int(exec_pid) > 0
        ):
            try:
                cg = Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="ignore")
                if _RUN0_SYSTEM_SLICE_RE.search(cg):
                    return val
            except OSError:
                pass
    return -1


def _is_monotonic_protection_upgrade(
    uid,
    cli_args,
    *,
    lsm_path=Path("/sys/kernel/security/lsm"),
    kernel_cfg=CONFIG / "kernel",
):
    """True only when (wall, gate, kernel) is non-decreasing on every axis and strictly higher on >= 1 axis (RC-59)."""
    if len(cli_args) < 2:
        return False
    new_wall, new_gate = cli_args[0], cli_args[1]
    if new_wall not in WALL_MODES or new_gate not in GATE_MODES:
        return False
    try:
        old_wall, old_gate = defense_modes(uid)
        live_lsms = lsm_path.read_text(encoding="ascii").strip().split(",")
        kfd = os.open(kernel_cfg, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            kst = os.fstat(kfd)
            if (
                not stat.S_ISREG(kst.st_mode)
                or kst.st_uid not in (0, os.geteuid())
                or (kst.st_mode & 0o022) != 0
                or not (0 < kst.st_size <= 64)
            ):
                return False
            old_kernel = os.read(kfd, 65).decode("ascii", errors="strict").strip()
        finally:
            os.close(kfd)
    except (OSError, ValueError, UnicodeError):
        return False
    k_rank = {"firewall": 0, "cgroup": 1, "lsm": 2, "guarded": 2}
    if old_kernel not in k_rank:
        return False
    new_kernel = "guarded" if "bpf" in live_lsms else "cgroup"
    w_rank = {m: i for i, m in enumerate(WALL_MODES)}
    g_rank = {m: i for i, m in enumerate(GATE_MODES)}
    old_vec = (w_rank[old_wall], g_rank[old_gate], k_rank[old_kernel])
    new_vec = (w_rank[new_wall], g_rank[new_gate], k_rank[new_kernel])
    if any(n < o for n, o in zip(new_vec, old_vec)):
        return False
    return any(n > o for n, o in zip(new_vec, old_vec))


def _is_interactive_pkexec_parent(uid, pkexec_uid_raw, *, ppid=None):
    """True only when direct parent process is root-owned /usr/bin/pkexec matching invoking uid."""
    s = (pkexec_uid_raw or "").strip()
    if not (s.isascii() and s.isdigit() and int(s) == uid):
        return False
    parent = os.getppid() if ppid is None else ppid
    if not isinstance(parent, int) or parent <= 1:
        return False
    try:
        exe = os.readlink(f"/proc/{parent}/exe")
        if exe not in ("/usr/bin/pkexec", "/usr/libexec/pkexec", "/bin/pkexec"):
            return False
        st = os.lstat(exe)
        return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0
    except OSError:
        return False


if __name__ == "__main__":
    os.chdir("/")
    os.umask(0o022)
    uid = _invoking_uid()
    if os.getuid() or uid != int(sys.argv[2]):
        sys.exit("Start HearthAV setup from the account to protect.")
    lease_env = os.environ.get("HEARTH_MAINTENANCE_LEASE", "").strip()
    pkexec_verified = _is_interactive_pkexec_parent(uid, os.environ.get("PKEXEC_UID", ""))
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C")
    raw_extra = list(sys.argv[3:])
    lease_arg = ""
    cli_args = []
    start_now = True
    transactional = False
    want_qs_sysctl = False
    idx = 0
    while idx < len(raw_extra):
        tok = raw_extra[idx]
        if tok == "--no-start":
            start_now = False
        elif tok == "--transaction":
            transactional = True
        elif tok == "--quiet-shield-sysctl":
            want_qs_sysctl = True
        elif tok == "--lease":
            if idx + 1 >= len(raw_extra):
                sys.exit("Missing path after --lease.")
            lease_arg = raw_extra[idx + 1].strip()
            idx += 1
        elif tok.startswith("--lease="):
            lease_arg = tok.split("=", 1)[1].strip()
        else:
            cli_args.append(tok)
        idx += 1
    lease_path_str = lease_arg or lease_env
    try:
        lock = os.open("/run/hearthav-desktop.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        action = sys.argv[1]
        requires_lease = os.path.lexists(_LEASE_KEY_PATH) and (
            action == "remove" or (action == "install" and os.path.lexists(RECEIPT))
        )
        if lease_path_str:
            if not _validate_maintenance_lease_privileged(Path(lease_path_str), action, uid):
                sys.exit("Invalid, expired, or replayed maintenance lease.")
        elif requires_lease:
            monotonic_ok = action == "install" and start_now and not transactional and _is_monotonic_protection_upgrade(uid, cli_args)
            if not (monotonic_ok or pkexec_verified):
                sys.exit("Maintenance lease required while root installer seal is armed.")
        if transactional:
            _serve(action, uid, *cli_args, quiet_shield_sysctl=want_qs_sysctl)
        else:
            change(action, uid, *cli_args, start=start_now, quiet_shield_sysctl=want_qs_sysctl)
    except _Conflict:
        sys.exit(CONFLICT_EXIT)
    except _RollbackError:
        sys.exit(ROLLBACK_EXIT)
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            sys.exit(SPACE_EXIT)
        sys.exit(f"Unified core setup failed: {exc}")
    except (ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Unified core setup failed: {exc}")
