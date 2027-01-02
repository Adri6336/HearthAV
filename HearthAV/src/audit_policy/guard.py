#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integrity checker. No imports from the monitored application."""
from collections import deque
from contextlib import contextmanager, ExitStack
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import pwd
import stat
import subprocess
import sys
import tempfile
import time

RELEASE = "4.1.0~rc2~dev6.4.5"
SYSUSERS = "usr/lib/sysusers.d/hearthav.conf"
LIB = "usr/lib/hearthav"
MANIFEST = "usr/share/hearthav/integrity.json"
RUNTIME = Path("/run/hearthav-guard/health.json")
PERSIST = Path("/var/lib/hearthav-guard/checkpoint.json")
WANTS = Path("/etc/systemd/system/multi-user.target.wants")
CORE_LIB = "usr/lib/hearthav-core"
CORE_DOC = "usr/share/doc/hearthav-core"
CORE_MANIFEST = CORE_DOC+"/SHA256SUMS"
CORE_TRANSITION = "run/hearthav-core-transition"
PKG_TRANSITION = "run/hearthav-pkg-transition"
UPGRADE_KEY = "etc/hearthd/upgrade.pub"
CORE_COMMANDS = {CORE_LIB+"/hearth-sensor", CORE_LIB+"/hearth-gate", "usr/bin/hearth-sandbox"}
CORE_FILES = CORE_COMMANDS | {CORE_LIB+"/core.py", CORE_LIB+"/correlation.py", CORE_DOC+"/README", CORE_DOC+"/copyright",
    *(f"usr/lib/systemd/system/hearthav-{role}@.service" for role in ("sensor", "protect", "job"))}
UNIFIED_COMMANDS = {"usr/bin/hearth-sandbox", "usr/bin/hearth-ctl", *(CORE_LIB+"/"+n for n in
    ("hearthd", "hearth-recovery", "hearth-feedd", "hearth-scan-worker", "hearth-desk", "hearthboot-guardian"))}
CONTROL_POLICY = "usr/share/polkit-1/actions/org.hearthav.control.policy"
UNIFIED_FILES = UNIFIED_COMMANDS | {CORE_DOC+"/README", CORE_DOC+"/copyright", "usr/lib/sysusers.d/hearthd.conf", CONTROL_POLICY,
    *("usr/lib/systemd/system/"+n for n in ("hearthav-job@.service", "hearthd.service", "hearth-recovery.service",
    "hearth-gate.service", "hearth-feedd.service", "hearth-feedd.timer", "hearth-agent.slice",
    "hearth-journal.socket", "hearth-journal@.service", "hearth-online@.service"))}
GATE_UNIT = "usr/lib/systemd/system/hearth-gate.service"
# The signed dev6.1 unified package predates the optional companion. Only
# its exact previous service may use the shorter inventory during upgrades.
PRE_GATE_UNIT_SHA = "e9434c08e6e5dd18c24ecf22e9867123fe56c958501590854d3971faf0f457b8"
CORE_ROLES = {"sensor": ("sensor", "all", "Kernel event stream connected"),
              "protect": ("guard", "main", "Core file and executable mapping policy active")}
USER_UID_MIN = 1000
USER_UID_MAX = 65533
CORE_UID = re.compile(r"(?:[1-9]\d{3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-3])", re.ASCII)
_HERE = Path(__file__).resolve().parent
_APP_ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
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
        finally: os.close(fd)
        depth, in_s, esc = 0, False, False
        for b in buf:
            if in_s: in_s, esc = (False if b == 34 and not esc else True), (b == 92 and not esc)
            elif b == 34: in_s = True
            elif b in (91, 123):
                depth += 1
                if depth > 32: raise ValueError("Shipping manifest JSON depth exceeded")
            elif b in (93, 125) and depth > 0: depth -= 1
        try: data = json.loads(buf.decode("utf-8"), parse_constant=lambda t: (_ for _ in ()).throw(ValueError(t)))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc: raise ValueError(f"Invalid shipping manifest JSON: {exc}") from exc
        expected = data.get("sha256") if isinstance(data, dict) else None
        if not isinstance(expected, str) or len(expected) != 64: raise ValueError("Shipping manifest missing valid sha256")
        payload = {k: v for k, v in data.items() if k != "sha256"}
        digest = hashlib.sha256(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")).hexdigest()
        if digest != expected: raise ValueError("Shipping manifest SHA-256 integrity mismatch")
        return data
    raise ValueError("Missing shipping_manifest.json")


_SHIPPING_MANIFEST = _load_shipping_manifest()
SOURCES = {f"{LIB}/{name}": name for name in _SHIPPING_MANIFEST["desktop_py"]}
SOURCES[f"{LIB}/shipping_manifest.json"] = "shipping_manifest.json"
SOURCES[LIB+"/hearth-engine"] = "prebuilt/hearth-engine"
SOURCES[LIB+"/hearth-shield"] = "prebuilt/hearth-shield"
SOURCES[LIB+"/alloy.svg"] = "system/alloy.svg"
SOURCES.update({f"{LIB}/scene-{s}.jpg": f"system/scene-{s}.jpg" for s in ("classic", "aero", "y2k", "desk98", "tangerine", "hifi", "xp")})
SOURCES[LIB+"/voices.zip"] = "system/voices.zip"
SOURCES.update({f"{LIB}/voices-{v}.zip": f"system/voices-{v}.zip" for v in ("dew", "flash", "dial", "jelly", "disc", "daybreak")})
for asset in ("bash-extension.js", "90-hearthav-quiet-shield.conf", "org.hearthav.authority.policy", "org.hearthav.control.policy"):
    SOURCES[f"{LIB}/{asset}"] = f"system/{asset}"
SOURCES["usr/share/polkit-1/actions/org.hearthav.authority.policy"] = "system/org.hearthav.authority.policy"
FIREFOX = "usr/share/hearthav/firefox"
SOURCES.update({f"{FIREFOX}/{a}": f"system/firefox/{a}" for a in ("manifest.json", "background.js", "blocked.html", "hearth-web", "hearthav.web.json")})
SOURCES.update({f"usr/lib/systemd/system/{u}": f"system/{u}" for u in ("hearthav-verify@.timer", "hearthav-verify@.service", "hearth-managed.service", "hearth-managed-early.service", "hearth-managed-recovery.target")})
LSM_LIB = "usr/lib/hearthav-lsm"
LSM_FLAG = "hearth-lsm.enabled"
LSM_MARKER = b"1\n"
DESK = "/" + LSM_LIB + "/hearth-desk"
UNIFIED_DESK = "/" + CORE_LIB + "/hearth-desk"
# The opt-in build stages this flag alongside guard.py. Removing or adding
# the flag after packaging causes an inventory mismatch on verification.
LSM = os.path.lexists(Path(__file__).with_name(LSM_FLAG)) or os.path.lexists(_APP_ROOT / LSM_FLAG)
SESSION_PROFILE = "hearthav-session.profile"
SESSION = os.path.lexists(Path(__file__).with_name(SESSION_PROFILE)) or os.path.lexists(_APP_ROOT / SESSION_PROFILE)
SESSION_DIR = "usr/lib/hearthav-session"
SESSION_COMMAND = "usr/bin/hearthav-session"
SESSION_PYTHON = SESSION_DIR+"/bin/python3"
EXEC_GATE = "hearthav-exec-gate.service"
EXEC_UNIT = "usr/lib/systemd/system/"+EXEC_GATE
SYSTEM = os.path.lexists(Path(__file__).with_name("hearth-exec-gate")) or os.path.lexists(_APP_ROOT / "hearth-exec-gate")
SITE_SO = "_hearthav_policy.so"
SITE_FILE = "usr/lib/python3/dist-packages/hearthav-policy.pth"
SYSTEM_PYTHON = os.path.lexists(Path(__file__).with_name(SITE_SO)) or os.path.lexists(_APP_ROOT / SITE_SO)
OPTIONAL = ("shield", "input") + (("lsm",) if LSM else ())
OPTIONAL_PROPERTIES = "Type,User,Group,NotifyAccess,WatchdogUSec"
SOURCES.update({f"usr/lib/systemd/system/hearthav-{r}@.service": f"system/hearthav-{r}@.service" for r in OPTIONAL})
SOURCES.update({
    SYSUSERS: "system/hearthav.conf", "usr/share/doc/hearthav/copyright": "LICENSE",
    "usr/lib/systemd/system/hearthav-guard.service": "system/hearthav-guard.service",
    "usr/lib/systemd/system/hearthav-monitor@.service": "system/hearthav-monitor@.service",
    "usr/lib/systemd/user/hearthav-notify.service": "system/hearthav-notify.service",
    "usr/lib/systemd/user/hearthav-bash-inspector.service": "system/hearthav-bash-inspector.service",
    "usr/share/icons/hicolor/scalable/apps/hearthav.svg": "system/hearthav.svg",
    "usr/share/applications/hearthav.desktop": "system/hearthav.desktop",
})
LINKS = {"usr/bin/hearthav": "../lib/hearthav/hearthav",
         **{f"usr/lib/systemd/user/graphical-session.target.wants/{n}": f"../{n}"
            for n in ("hearthav-bash-inspector.service", "hearthav-notify.service")}}
EXEC = {LIB+"/hearthav", LIB+"/hearth-engine", LIB+"/hearth-shield"}
SHELL_MODULES, IMMUNE_MODULES = tuple(_SHIPPING_MANIFEST["shell_modules"]), tuple(_SHIPPING_MANIFEST["immune_modules"])
SHELL_NATIVE = ("libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so", "hs_sandbox_launcher")
IMMUNE_NATIVE = ("libhi_core.so",)
SOURCES.update({f"{LIB}/{m}.py": m+".py" for m in (*SHELL_MODULES, *IMMUNE_MODULES)})
SOURCES[LIB+"/hs_atlas.bin"] = "prebuilt/hs_atlas.bin"
if os.uname().machine in ("x86_64", "aarch64", "ppc64le", "riscv64"):
    for helper in (*SHELL_NATIVE, *IMMUNE_NATIVE):
        SOURCES[LIB+"/"+helper] = "prebuilt/"+helper
        EXEC.add(LIB+"/"+helper)
BYTECODE = {}
if SYSTEM:
    SOURCES[EXEC_UNIT] = "confinement/exec-gate/"+EXEC_GATE
    SOURCES[LIB+"/hearth-exec-gate"] = "hearth-exec-gate"
    EXEC.add(LIB+"/hearth-exec-gate")
if SYSTEM_PYTHON:
    SOURCES[LIB+"/"+SITE_SO] = SITE_SO
    SOURCES[SITE_FILE] = "confinement/python-policy/hearthav-policy.pth"
_PY_TAG = sys.implementation.cache_tag or f"cpython-{sys.version_info.major}{sys.version_info.minor}"
_PY_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"
if SESSION:
    SOURCES.update({LIB+"/"+SESSION_PROFILE: SESSION_PROFILE,
                    SESSION_COMMAND: "confinement/apparmor/hearthav-session", SESSION_PYTHON: "hearth-python3"})
    EXEC.update({SESSION_COMMAND, SESSION_PYTHON})
    LINKS[f"{SESSION_DIR}/bin/python{_PY_VERSION}"] = "python3"
if LSM or SESSION or SYSTEM_PYTHON:
    # Version-pinned editions cache scanner and immune imports. The isolated
    # shell worker preloads authenticated sources with bytecode writes disabled.
    for module in ("scanner", "scan_files", "scan_preflight", "inspection", "mountpolicy", "events", "decisions",
                   "ledger", "preservation", "intake_policy", "vault", "notify", "preferences_store", "preferences",
                   *IMMUNE_MODULES):
        BYTECODE[f"{LIB}/__pycache__/{module}.{_PY_TAG}.pyc"] = f"{LIB}/{module}.py"
    SOURCES.update({cache: SOURCES[src] for cache, src in BYTECODE.items()})
if LSM:
    SOURCES[LIB+"/"+LSM_FLAG] = LSM_FLAG
    for helper in ("hearth-desk", "hearth-gate"):
        relative = LSM_LIB+"/"+helper
        SOURCES[relative] = helper
        EXEC.add(relative)
ORIGINAL_WATCH = ("etc/ld.so.preload", "etc/crontab", "etc/cron.d", "etc/xdg/autostart", "etc/profile.d",
         "etc/systemd/system", "etc/systemd/user", "etc/pam.d", "etc/ssh/sshd_config",
         "etc/ssh/sshd_config.d", "etc/sudoers", "etc/sudoers.d", "etc/polkit-1/rules.d")
BOOT_CONFIG = ("etc/initramfs-tools", "etc/kernel", "etc/kernelstub", "etc/default/grub",
               "etc/grub.d", "etc/dkms", "etc/sysctl.conf", "etc/sysctl.d", "etc/security/limits.d",
               "etc/systemd/system.conf.d", "etc/rc.local", "etc/sudo.conf",
               "etc/crypttab", "etc/fstab", "etc/ld.so.conf", "etc/environment",
               "etc/binfmt.d", "etc/depmod.d", "etc/modules", "etc/udev/udev.conf")
WATCH = ORIGINAL_WATCH + BOOT_CONFIG + ("etc/modules-load.d", "etc/modprobe.d", "etc/udev/rules.d", "etc/ld.so.conf.d",
         "etc/systemd/system-generators", "etc/systemd/user-generators", "etc/apt/apt.conf.d",
         "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly",
         "etc/NetworkManager/dispatcher.d", "etc/dbus-1/system.d", "etc/clamav", "etc/freshclam.conf")
SENSITIVE = BOOT_CONFIG + ("etc/ld.so.preload", "etc/pam.d", "etc/sudoers", "etc/sudoers.d",
             "etc/systemd/system-generators", "etc/systemd/user-generators", "etc/modprobe.d",
             "etc/modules-load.d", "etc/udev/rules.d", "etc/clamav/freshclam.conf", "etc/freshclam.conf",
             "etc/NetworkManager/dispatcher.d")
INSTANCE = re.compile(r"hearthav-monitor@[a-z_][a-z0-9_-]{0,30}\.service")
MAX_ACCOUNTS = 64
MANAGED = Path("/etc/hearthd/managed")
READY = Path("/run/hearth-managed/ready")
MAX = 4*1024**2


def reader_launcher():
    """Fixed entry points only. A damaged enrollment must not select general Python."""
    if os.path.lexists(MANAGED) or os.path.lexists(WANTS/"hearth-managed.service"):
        return UNIFIED_DESK
    return DESK if LSM else None


def verify_reader(launcher):
    if not verify()["ok"]:
        raise ValueError("Installed desktop verification failed")
    if launcher == UNIFIED_DESK:
        core = verify_core()
        if not core.get("unified") or core["failures"]:
            raise ValueError("Managed scanner launcher unavailable. Check the installed core.")
    elif launcher != DESK or not LSM:
        raise ValueError("Unexpected scanner launcher")


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def personal_group(gid):
    """Ubuntu commonly creates 0775 directories under a user's private group."""
    try:
        user = pwd.getpwuid(os.getuid())
        group = grp.getgrgid(gid)
        return (user.pw_gid == gid and user.pw_name == group.gr_name
                and set(group.gr_mem) <= {user.pw_name}
                and not any(p.pw_gid == gid and p.pw_uid != user.pw_uid for p in pwd.getpwall()))
    except KeyError:
        return False


def check_folder(path):
    """Reject shared or linked paths before replacing per-user installation files."""
    if ".." in path.parts or not path.is_relative_to(Path.home()):
        raise ValueError("Setup needs a folder inside your home directory.")
    for folder in [*reversed(path.relative_to(Path.home()).parents), path.relative_to(Path.home())]:
        target = Path.home() / folder
        if not os.path.lexists(target):
            break
        info = target.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o002
                or info.st_mode & 0o020 and not personal_group(info.st_gid)):
            raise ValueError(f"Setup needs a folder only you can change. Check permissions for {target}.")


def read_file(path, limit, owner=None, mode=None):
    # Pin without activating devices or waiting on FIFOs, then inspect this exact inode.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("invalid type or size")
        if owner is not None and (st.st_uid != owner or st.st_nlink != 1 or
                                  stat.S_IMODE(st.st_mode) != mode):
            raise ValueError("owner, link count or permissions")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            data = stream.read(limit+1)
        after = path.lstat()
        if (len(data) != st.st_size or not os.path.samestat(st, after)
                or st.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("unstable file")
        return data
    finally:
        os.close(fd)


def trusted_parent(root, relative, owner):
    parent = root
    for part in Path(relative).parts[:-1]:
        parent /= part
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError("unsafe parent")


def verify(root=Path("/"), owner=0):
    """Only tests pass a different tree or uid. There is no CLI/environment override."""
    failures = []
    try:
        trusted_parent(root, MANIFEST, owner)
        raw = read_file(root/MANIFEST, 65536, owner, 0o644)
        manifest = json.loads(raw)
        if (owner == 0 and (root/MANIFEST).lstat().st_gid != 0) or set(manifest) != {"version","sha256","links"}:
            raise ValueError("manifest metadata")
        expected = manifest["sha256"]
        if (manifest["version"] != RELEASE or not isinstance(expected, dict)
                or set(expected) != set(SOURCES) or manifest["links"] != LINKS
                or (LSM and expected.get(LIB+"/"+LSM_FLAG) != sha(LSM_MARKER))):
            raise ValueError("unexpected inventory")
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        return {"ok": False, "manifest": None, "failures": [{"path": MANIFEST, "cause": "manifest_invalid"}]}
    for relative in sorted(set(SOURCES) | set(LINKS)):
        try:
            trusted_parent(root, relative, owner)
            path = root/relative
            info = path.lstat()
            if owner == 0 and info.st_gid != 0:
                raise ValueError("group")
            if relative in LINKS:
                if not stat.S_ISLNK(info.st_mode) or info.st_uid != owner or os.readlink(path) != LINKS[relative]:
                    raise ValueError("link")
            else:
                actual = sha(read_file(path, MAX, owner, 0o755 if relative in EXEC else 0o644))
                if actual != expected[relative]:
                    failures.append(dict(path=relative, cause="content", actual=actual))
        except FileNotFoundError:
            failures.append(dict(path=relative, cause="missing"))
        except (ValueError, OSError):
            failures.append(dict(path=relative, cause="metadata_or_access"))
    directories = [LIB, "usr/share/hearthav", FIREFOX]
    if BYTECODE:
        directories.append(LIB+"/__pycache__")
    if LSM or os.path.lexists(root/LSM_LIB):
        directories.append(LSM_LIB)
    if SESSION:
        directories.extend([SESSION_DIR, SESSION_DIR+"/bin"])
    elif os.path.lexists(root/SESSION_COMMAND) or os.path.lexists(root/SESSION_DIR):
        failures.append(dict(path=SESSION_DIR, cause="unexpected_entries"))
    if not LSM and os.path.lexists(root/"usr/lib/systemd/system/hearthav-lsm@.service"):
        failures.append(dict(path="usr/lib/systemd/system/hearthav-lsm@.service", cause="unexpected_entries"))
    for path in (EXEC_UNIT, SITE_FILE):
        if path not in SOURCES and os.path.lexists(root/path):
            failures.append(dict(path=path, cause="unexpected_entries"))
    for directory in directories:
        try:
            trusted_parent(root, directory+"/x", owner)
            inventory = {str(path.relative_to(root)) for path in (root/directory).iterdir()}
            if directory == "usr/share/hearthav":
                inventory.discard(FIREFOX)
            if directory == LIB and BYTECODE:
                inventory.discard(LIB+"/__pycache__")
            if directory == SESSION_DIR and SESSION:
                inventory.discard(SESSION_DIR+"/bin")
            if inventory - set(SOURCES) - set(LINKS) - {MANIFEST}:
                failures.append(dict(path=directory, cause="unexpected_entries"))
        except (ValueError, OSError):
            failures.append(dict(path=directory, cause="directory_access"))
    return dict(ok=not failures, manifest=sha(raw), failures=failures)


def verify_core(root=Path("/"), owner=0):
    """Independent optional inventory. Never execute a command or follow a name from SHA256SUMS."""
    failures = []
    try:
        present = False
        for name in CORE_FILES | UNIFIED_FILES | {CORE_MANIFEST, CORE_DOC, CORE_LIB}:
            try:
                (root/name).lstat()
                present = True
                break
            except FileNotFoundError:
                continue
        if not present:
            return {"manifest": None, "failures": []}
        trusted_parent(root, CORE_MANIFEST, owner)
        raw = read_file(root/CORE_MANIFEST, 4096, owner, 0o644)
        expected = {}
        for line in raw.decode("ascii").splitlines():
            digest, sep, name = line.partition("  ")
            if (not sep or not re.fullmatch("[a-f0-9]{64}", digest)
                    or name not in CORE_FILES | UNIFIED_FILES or name in expected):
                raise ValueError("invalid inventory entry")
            expected[name] = digest
        inventory = UNIFIED_FILES if CORE_LIB+"/hearthd" in expected else CORE_FILES
        if (inventory == UNIFIED_FILES and GATE_UNIT not in expected
                and expected.get("usr/lib/systemd/system/hearthd.service") == PRE_GATE_UNIT_SHA):
            inventory = UNIFIED_FILES - {GATE_UNIT, CORE_LIB+"/hearthboot-guardian", CONTROL_POLICY}
        elif inventory == UNIFIED_FILES and expected.keys() == UNIFIED_FILES - {CONTROL_POLICY}:
            inventory = UNIFIED_FILES - {CONTROL_POLICY}
        if expected.keys() != inventory:
            raise ValueError("incomplete inventory")
    except (ValueError, OSError):
        return {"manifest": None, "failures": [dict(path=CORE_MANIFEST, cause="manifest_invalid")]}
    for relative in sorted((CORE_FILES | UNIFIED_FILES) - inventory):
        if os.path.lexists(root/relative):
            failures.append(dict(path=relative, cause="unexpected_entries"))
    for relative in sorted(inventory):
        try:
            trusted_parent(root, relative, owner)
            mode = 0o755 if relative in CORE_COMMANDS | UNIFIED_COMMANDS else 0o644
            limit = 48*1024**2 if relative in UNIFIED_COMMANDS else MAX
            if sha(read_file(root/relative, limit, owner, mode)) != expected[relative]:
                failures.append(dict(path=relative, cause="content"))
        except FileNotFoundError:
            failures.append(dict(path=relative, cause="missing"))
        except (ValueError, OSError):
            failures.append(dict(path=relative, cause="metadata_or_access"))
    try:
        trusted_parent(root, CORE_LIB+"/x", owner)
        if any(CORE_LIB+"/"+path.name not in inventory for path in (root/CORE_LIB).iterdir()):
            failures.append(dict(path=CORE_LIB, cause="unexpected_entries"))
    except (ValueError, OSError):
        failures.append(dict(path=CORE_LIB, cause="directory_access"))
    return {"manifest": sha(raw), "failures": failures, "unified": CORE_LIB+"/hearthd" in inventory}


def unified_proof(pin, raw):
    """Recompute the commitment chain across the previous independently pinned head."""
    if not 72 <= len(raw) <= 40+32*8192 or len(raw) % 32 != 8:
        raise ValueError("Bad proof length")
    seq = int.from_bytes(raw[:8], "little")
    head = raw[8:40]
    if seq >= 2**63-8192 or (seq == 0 and any(head)) or (pin and seq > pin["sequence"]):
        raise ValueError("Unverifiable proof baseline")
    for offset in range(40, len(raw), 32):
        if pin and seq == pin["sequence"] and head.hex() != pin["head"]:
            raise ValueError("Divergent history")
        head = hashlib.sha256(bytes([1])+head+raw[offset:offset+32]).digest()
        seq += 1
    if pin and (seq < pin["sequence"] or seq == pin["sequence"] and head.hex() != pin["head"]):
        raise ValueError("Rolled back history")
    return {"sequence": seq, "head": head.hex()}


def unified_anchor(pin):
    path = Path("/run/hearthd/checkpoint")
    if not pin and not os.path.lexists(path):
        if not os.path.lexists(WANTS/"hearthd.service"):
            return None
    uid = pwd.getpwnam("hearthd").pw_uid
    parent = path.parent.lstat()
    if not uid or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != uid or parent.st_mode & 0o022:
        raise ValueError("Untrusted proof directory")
    return unified_proof(pin, read_file(path, 40+32*8192, uid, 0o644))


def signed_transition(record, key, before, after, boot, now):
    """Independently verify the exact boot-bound Ed25519 approval with OpenSSL."""
    try:
        if (not re.fullmatch(rb"[0-9a-f]{64}\n?", key) or
                not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) or
                not re.fullmatch(r"[0-9a-f]{64}", before or "")
                or not re.fullmatch(r"(?:[0-9a-f]{64}|absent)", after or "")
                or before == after):
            return False
        prefix = f"hearth-upgrade-v1 {boot} {before} {after} ".encode("ascii")
        match = re.fullmatch(re.escape(prefix)+rb"(0|[1-9][0-9]{0,17}) ([1-9][0-9]{0,17})\n([0-9a-f]{128})\n", record)
        if not match:
            return False
        start, stop = (int(match[i]) for i in (1, 2))
        if not start <= now < stop <= start+120:
            return False
        public = bytes.fromhex(key.decode("ascii").strip())
        if public in (bytes(32), b"\x01"+bytes(31)):
            return False
        der = bytes.fromhex("302a300506032b6570032100") + public
        # The helper sees only the pinned public key, message and signature.
        with ExitStack() as stack:
            files = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(3)]
            for f, data in zip(files, (der, record[:match.start(3)], bytes.fromhex(match[3].decode("ascii")))):
                f.write(data)
                f.seek(0)
            inputs = [f.fileno() for f in files]
            pub, body, signature = (f"/proc/self/fd/{fd}" for fd in inputs)
            result = subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                 "-inkey", pub, "-in", body, "-sigfile", signature],
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "OPENSSL_CONF": "/dev/null"},
                pass_fds=inputs, cwd="/", timeout=3, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _verify_upgrade_key(record, before, after, root, owner):
    """Verify Ed25519 approval when upgrade.pub exists; return None only if absent."""
    try:
        (root/UPGRADE_KEY).lstat()
    except FileNotFoundError:
        return None
    trusted_parent(root, UPGRADE_KEY, owner)
    key = read_file(root/UPGRADE_KEY, 65, owner, 0o644)
    boot = virtual(root/"proc/sys/kernel/random/boot_id", 64).decode("ascii").strip()
    return signed_transition(record, key, before, after, boot, time.clock_gettime(time.CLOCK_BOOTTIME))


def approved_transition(before, after, root, owner, require_signed=False):
    """An administrator can authorize one exact digest change or removal.

    Keep this out of the package. The package's own checksums cannot vouch
    for a new baseline. Never accept a wildcard, symlink or writable record.
    """
    try:
        trusted_parent(root, CORE_TRANSITION, owner)
        record = read_file(root/CORE_TRANSITION, 512, owner, 0o644)
        signed = _verify_upgrade_key(record, before, after or "absent", root, owner)
        if signed is not None:
            return signed
        if require_signed or os.path.lexists(root/CORE_LIB/"hearthd"):
            return False
        # Legacy inventory and removal records only.
        pair = f"{before} {after or 'absent'}".encode("ascii")
        if record == pair+b"\n":
            return True  # original exact two-digest protocol
        match = re.fullmatch(re.escape(pair)+rb" ([0-9]{1,18}) ([0-9]{1,18})\n", record)
        if not match:
            return False
        begin, end = map(int, match.groups())
        return begin <= time.clock_gettime(time.CLOCK_BOOTTIME) < end <= begin+120
    except (OSError, ValueError):
        return False


def approved_package_transition(before, after, root=Path("/"), owner=0):
    """Allow an administrator-authorized same-version rebuild transition.

    Requires Ed25519 signature via signed_transition() when upgrade.pub is present;
    otherwise allows a bounded 120-second boot-monotonic record for non-core installs.
    """
    try:
        if (not re.fullmatch(r"[0-9a-f]{64}", before or "")
                or not re.fullmatch(r"[0-9a-f]{64}", after or "") or before == after):
            return False
        trusted_parent(root, PKG_TRANSITION, owner)
        record = read_file(root/PKG_TRANSITION, 512, owner, 0o644)
        signed = _verify_upgrade_key(record, before, after, root, owner)
        if signed is not None:
            return signed
        if os.path.lexists(root/CORE_LIB/"hearthd"):
            return False
        pair = f"{before} {after}".encode("ascii")
        match = re.fullmatch(re.escape(pair)+rb" ([0-9]{1,18}) ([0-9]{1,18})\n", record)
        if not match:
            return False
        begin, end = map(int, match.groups())
        return begin <= time.clock_gettime(time.CLOCK_BOOTTIME) < end <= begin+120
    except (OSError, ValueError):
        return False


def inspect_packages(previous, root=Path("/"), owner=0):
    # Keep the desktop pre-start check independent. A broken optional
    # package should raise a guard alarm while its monitor can still run.
    inspection = verify(root, owner)
    core = verify_core(root, owner)
    observed = core["manifest"]
    pinned = previous.get("core_manifest")
    last = previous.get("core_observed", pinned)
    # Preserve the enrolled inventory type even if both the key and the
    # entire package disappear. Older, unknown pins require signed approval
    # until rechecked against the unchanged inventory.
    unified = previous.get("core_unified", pinned is not None)
    if pinned and pinned == observed and not core["failures"]:
        unified = core.get("unified", True)
    if last != observed:
        report(4, "core_inventory_changed", before=last, after=observed)
    if core["failures"]:
        inspection["ok"] = False
        inspection["failures"].extend(core["failures"])
    manifest_approved = False
    if (inspection["ok"] and not previous.get("corrupt")
            and previous.get("version") == RELEASE and previous.get("manifest")
            and inspection["manifest"] != previous["manifest"]
            and approved_package_transition(previous["manifest"], inspection["manifest"], root, owner)):
        manifest_approved = True
        report(5, "package_manifest_enrolled", before=previous["manifest"], after=inspection["manifest"])
    # A partial installation must never become a trusted first observation.
    if inspection["ok"] and not previous.get("corrupt") and observed != pinned:
        if pinned is None or approved_transition(pinned, observed, root, owner, unified):
            report(5, "core_manifest_enrolled", before=pinned, after=observed)
            pinned = observed
            unified = core.get("unified", False)
    inspection.update(core_manifest=pinned, core_unified=unified, core_observed=observed,
                      core_drift=pinned is not None and observed != pinned,
                      manifest_approved=manifest_approved)
    return inspection


@contextmanager
def _survey_directory(root, relative):
    """Pin the directory one component at a time, starting at the supplied root."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags | os.O_PATH)
    try:
        for part in relative.parts:
            child = os.open(part, flags | os.O_PATH, dir_fd=fd)
            os.close(fd)
            fd = child
        yield Path(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


RESTRICTED_WATCH = frozenset({"etc/sudoers", "etc/sudoers.d", "etc/polkit-1/rules.d"})


def _restricted_service_uids():
    uids = {0}
    try:
        uids.add(pwd.getpwnam("polkitd").pw_uid)
    except KeyError:
        pass
    return uids


def _is_expected_restricted_watch(name, st):
    """Distinguish expected root-only/polkitd 0600/0700 files when unprivileged."""
    if os.geteuid() == 0 or st is None or stat.S_ISLNK(st.st_mode):
        return False
    if name not in RESTRICTED_WATCH and not any(name.startswith(prefix + "/") for prefix in RESTRICTED_WATCH):
        return False
    if st.st_mode & 0o006:
        return False
    if name == "etc/polkit-1/rules.d" or name.startswith("etc/polkit-1/rules.d/"):
        return st.st_uid in _restricted_service_uids()
    return st.st_uid == 0


def _survey(root, name, gaps, restricted):
    """Yield one entry per turn. Keep at most one open iterator per watched root."""
    folders = deque()

    def visit(relative, path):
        try:
            st = path.lstat()
            if stat.S_ISDIR(st.st_mode):
                folders.append((relative, st))
            return st
        except FileNotFoundError:
            return None
        except OSError:
            gaps.append(relative)
            return None

    target = Path(name)
    try:
        with _survey_directory(root, target.parent) as parent:
            path = parent / target.name
            yield name, path, visit(name, path)
    except FileNotFoundError:
        return
    except OSError:
        gaps.append(name)
        return
    while folders:
        folder, folder_st = folders.popleft()
        try:
            with _survey_directory(root, Path(folder)) as parent, os.scandir(parent) as it:
                for entry in it:
                    child = folder+"/"+entry.name
                    path = parent / entry.name
                    yield child, path, visit(child, path)
        except PermissionError:
            if _is_expected_restricted_watch(folder, folder_st):
                restricted.append(folder)
            else:
                gaps.append(folder)
        except OSError:
            gaps.append(folder)


def snapshot(root=Path("/")):
    """Inspect all top-level targets first, with a fair-share quota before global overflow."""
    entries, gaps, restricted = {}, [], []
    budget = 32*1024**2
    quota = max(1, 4096 // max(1, len(WATCH)))
    with ExitStack() as stack:
        queue, overflow, counts = deque(), deque(), {}
        for name in WATCH:
            survey = _survey(root, name, gaps, restricted)
            stack.callback(survey.close)
            queue.append((name, survey))
            counts[name] = 0
        examined = 0
        while queue or overflow:
            if not queue:
                queue, overflow, quota = overflow, queue, None
            root_name, survey = queue.popleft()
            if quota is not None and counts[root_name] >= quota:
                overflow.append((root_name, survey))
                continue
            try:
                name, path, st = next(survey)
            except StopIteration:
                continue
            counts[root_name] += 1
            queue.append((root_name, survey))
            examined += 1
            if examined > 4096:
                gaps.append("entry_limit")
                break
            if st is None:
                continue
            meta = [st.st_uid, st.st_gid, st.st_mode]
            try:
                if stat.S_ISLNK(st.st_mode):
                    meta += ["link", os.readlink(path)]
                elif stat.S_ISREG(st.st_mode) and st.st_size <= min(2**20, budget):
                    budget -= st.st_size
                    meta.append(sha(read_file(path, st.st_size)))
                elif not stat.S_ISDIR(st.st_mode):
                    meta += ["metadata", st.st_size, st.st_mtime_ns]
                    gaps.append(name)
            except PermissionError:
                if stat.S_ISREG(st.st_mode) and _is_expected_restricted_watch(name, st):
                    restricted.append(name)
                    meta += ["restricted", st.st_size, st.st_mtime_ns, st.st_ctime_ns]
                else:
                    gaps.append(name)
                    meta += [st.st_size, st.st_mtime_ns]
            except (ValueError, OSError):
                gaps.append(name)
                meta += [st.st_size, st.st_mtime_ns]
            entries[name] = sha(canonical(meta).encode())
    return {"entries": entries, "gaps": sorted(set(gaps)),
            "restricted": sorted(set(restricted)), "roots": list(WATCH)}


def definitions(directory=Path("/var/lib/clamav")):
    problems = []
    for base in ("daily", "main", "bytecode"):
        stamps = []
        for ext in ("cvd", "cld"):
            try:
                info = (directory/f"{base}.{ext}").lstat()
                if stat.S_ISREG(info.st_mode) and info.st_size > 0:
                    stamps.append(info.st_mtime)
            except OSError:
                continue
        if not stamps:
            problems.append(base+"_database_missing")
        elif base == "daily" and not -3600 <= time.time() - max(stamps) < 72*3600:
            problems.append("daily_database_age")
    return problems


def valid_anchor(pin):
    return (isinstance(pin, dict) and set(pin) == {"sequence","database","instance","head"}
            and all(isinstance(pin[k], str) and re.fullmatch("[a-f0-9]{64}", pin[k])
                    for k in ("instance","head"))
            and type(pin["sequence"]) is int and 0 < pin["sequence"] < 2**63
            and type(pin["database"]) is int and 0 <= pin["database"] < 10**12)


def desktop_accounts(passwd):
    """Same local, canonical accounts used by the kernel loader and monitor template."""
    accounts = {}
    names, ids = set(), set()
    for row in passwd.splitlines():
        fields = row.split(":")
        if len(fields) != 7 or not fields[2].isascii() or not fields[2].isdecimal():
            raise ValueError("Repair the local account database")
        name, _, number, _, _, home, shell = fields
        uid = int(number)
        if number != str(uid) or uid in ids or name in names or not name:
            raise ValueError("Resolve duplicate or ambiguous local accounts")
        ids.add(uid)
        names.add(name)
        if (uid == 0 and name == "root") or shell in (
                "/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin", "/bin/sync"):
            continue
        if (not CORE_UID.fullmatch(number) or not INSTANCE.fullmatch(f"hearthav-monitor@{name}.service")
                or home != "/home/"+name):
            raise ValueError(f"Interactive UID {uid} needs a supported ID, account name and local /home directory")
        accounts[uid] = name
    if not 1 <= len(accounts) <= MAX_ACCOUNTS:
        raise ValueError("Expected 1 to 64 interactive local accounts")
    return dict(sorted(accounts.items()))


def managed_generation():
    try:
        MANAGED.lstat()
    except FileNotFoundError:
        # A missing marker on an enrolled boot is a failure, never a downgrade.
        if os.path.lexists(WANTS/"hearth-managed.service"):
            raise ValueError("Managed enrollment missing")
        return None
    trusted_parent(Path("/"), "etc/hearthd/managed", 0)
    raw = read_file(MANAGED, 65, 0, 0o644)
    if not re.fullmatch(rb"[a-f0-9]{64}\n", raw):
        raise ValueError("Invalid managed generation")
    return raw[:-1].decode("ascii")


def managed_roster():
    if managed_generation() is None:
        return None
    accounts = desktop_accounts(read_file(Path("/etc/passwd"), MAX, 0, 0o644).decode())
    config = MANAGED.parent
    if (read_file(config/"enroll", 4096, 0, 0o644).decode() != " ".join(map(str, accounts))+"\n"
            or read_file(config/"roster", 4096, 0, 0o644).decode() != canonical(accounts)+"\n"):
        raise ValueError("Local accounts changed. Review the managed roster before admission")
    return accounts


def managed_lease(generation):
    try:
        trusted_parent(Path("/"), "run/hearth-managed/ready", 0)
        return (isinstance(generation, str) and bool(re.fullmatch(r"[0-9a-f]{64}", generation))
                and read_file(READY, 65, 0, 0o644) == (generation+"\n").encode()
                and 0 <= time.time() - READY.lstat().st_mtime < 30)
    except (OSError, ValueError):
        return False


def intrusion_trap_gap(status):
    """A live report may lack this optional capability. Never use it to grant admission."""
    traps = status.get("deception")
    if isinstance(traps, dict):
        gap = traps.get("coverage_incomplete")
        if gap is True or (gap is False and traps.get("active") is True):
            return gap
    return None


def managed_status(status):
    """Join a short independent lease to the caller's live kernel view. Display only."""
    try:
        generation = managed_generation()
        if generation is None:
            return None
        data = status.get("unified")
        if (not isinstance(data, dict) or status.get("active") is not True
                or status.get("on_demand") or not status.get("engine")
                or not -3600 <= time.time() - status.get("db_time", 0) < 72*3600
                or status.get("scanner_state") != "ready"
                or any(status.get(k) for k in ("coverage_errors", "xdg_changed", "profile_error", "config_error"))
                or status.get("audit", {}).get("valid") is not True
                or status.get("browser", {}).get("state") == "partial"
                or status.get("browser", {}).get("gaps") or data.get("zones_unavailable")
                or data.get("mode") != "lsm" or data.get("file_policy") is not True
                or data.get("control") is not True or data.get("partial") is not False
                or any(not isinstance(data[k], dict) or (data[k].get("configured") is not False and
                       (data[k].get("active") is not True or data[k].get("healthy") is not True))
                       for k in ("wall", "gate") if k in data)
                or data.get("profile") not in ("strict", "lockdown") or data.get("pending") is not False
                or readiness(health()) != "ready" or os.getuid() not in managed_roster()
                or not managed_lease(generation)):
            return "unavailable"
        return "ready"
    except (AttributeError, OSError, OverflowError, ValueError, TypeError):
        return "unavailable"


def valid_anchors(pins):
    return (isinstance(pins, dict) and len(pins) <= MAX_ACCOUNTS
            and all(valid_anchor(pin) and key == pin["instance"] for key, pin in pins.items()))


def monitor_anchors(previous, observations, services, trusted, now, managed):
    """Never discard an old checkpoint on account removal or partial startup."""
    pins = previous.get("audit_anchors", {}).copy()
    legacy = previous.get("audit_anchor")
    if legacy:
        pins[legacy["instance"]] = legacy
    if not managed and (len(observations) > 1 or len(pins) > 1):
        services.append("multiple_boot_monitors")
        return pins
    incoming = {sha(unit.encode()) for unit in observations}
    if observations and not pins.keys() <= incoming:
        services.append("monitor_identity_changed")
        return pins
    candidates = {}
    for unit, status in observations.items():
        key = sha(unit.encode())
        candidate, issue = evaluate(pins.get(key), unit, status, now, managed=managed)
        if issue:
            services.append(issue)
        else:
            candidates[key] = candidate
    if trusted and not services and observations and valid_anchors(candidates):
        return candidates
    return pins


def local_anchor():
    """Only the installed scanner for the enrolled user consumes the independent checkpoint."""
    if Path(__file__).resolve().parent != Path("/usr/lib/hearthav"):
        return None
    data = health()
    if "audit_anchor" not in data or "checkpoint_invalid" in data.get("problems", []):
        raise ValueError("Guard checkpoint unavailable")
    unit = "hearthav-monitor@"+pwd.getpwuid(os.getuid()).pw_name+".service"
    pin = data["audit_anchor"]
    if "audit_anchors" in data:
        if not valid_anchors(data["audit_anchors"]):
            raise ValueError("Invalid guard checkpoints")
        pin = data["audit_anchors"].get(sha(unit.encode()))
        if pin is None and data["audit_anchors"] and managed_generation() is None:
            raise ValueError("Unexpected guard checkpoint")
    if pin is not None and (not valid_anchor(pin) or pin["instance"] != sha(unit.encode())):
        raise ValueError("Unexpected guard checkpoint")
    return pin


# HAV1 contains the activity anchor only. Managed admission also requires
# the live main PID, loaded database timestamp, generation and bounded state.
ANCHOR_FIELDS = (r"([0-9]{1,14}) ([0-9]{1,12}) ([0-9]{1,19}) ([a-f0-9]{64}) "
                 r"([0-9]{1,19}) ([a-f0-9]{64})")
MANAGED_FIELDS = re.compile(r"HAV2 "+ANCHOR_FIELDS+r" ([1-9][0-9]{0,9}) ([0-9]{1,12}) "
                            r"([a-f0-9]{64}) (ready|engine|definitions|on_demand|queue|watch|settings|browser|kernel)")


def evaluate(previous, unit, status, now, *, managed=False):
    """Only accept bounded, systemd-attributed monitor status. Never replace a disputed anchor."""
    old = previous or {}
    scope = sha(unit.encode())
    if previous is not None and not valid_anchor(previous):
        return previous, "checkpoint_invalid"
    if old and old["instance"] != scope:
        return previous, "monitor_identity_changed"
    match = MANAGED_FIELDS.fullmatch(status)
    if not match and not managed:
        match = re.fullmatch("HAV1 "+ANCHOR_FIELDS, status)
    if not match:
        return previous, "monitor_status_missing"
    tick, db, seq, head, base, proof = match.groups()[:6]
    if not 0 <= now-int(tick) <= 35:
        return previous, "monitor_stalled"
    if int(db) and int(db) < old.get("database", 0):
        return previous, "definitions_rollback"
    if not int(seq):
        return previous, "activity_integrity"
    if old and (int(seq) < old["sequence"] or
                (int(seq) == old["sequence"] and head != old["head"])):
        return previous, "activity_rollback"
    if old and int(seq) > old["sequence"]:
        if int(base) != old["sequence"] or proof != old["head"]:
            return previous, "checkpoint_unconfirmed"
    if managed:
        _, db_time, _, state = match.groups()[6:]
        if not int(db) or not -3600 <= time.time() - int(db_time) < 72*3600:
            return previous, "monitor_definitions_unavailable"
        if state != "ready":
            return previous, "monitor_"+state+"_incomplete"
    candidate = dict(instance=scope, sequence=int(seq), head=head, database=int(db) or old.get("database",0))
    return (candidate, None) if valid_anchor(candidate) else (previous, "monitor_status_invalid")


# Process-local observations only. A running oneshot may borrow evidence of
# its immediately preceding successful completion in this timer invocation.
_VERIFIED_TIMERS = {}
MANAGED_PROPERTIES = (
    "Id,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,"
    "NeedDaemonReload,Type,User,Result,MainPID,StatusText,NotifyAccess,WatchdogUSec,"
    "InvocationID,Unit,LastTriggerUSecMonotonic,ActiveEnterTimestampMonotonic,"
    "InactiveEnterTimestampMonotonic,InactiveExitTimestampMonotonic,"
    "ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,ExecMainStatus,ExecMainCode")


def _lifecycle_units(names):
    result = subprocess.run(["/usr/bin/systemctl", "--system", "--no-pager", "--full", "show", "--all",
                             "-p", MANAGED_PROPERTIES, *names],
                            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, timeout=6, check=True)
    snapshots = {}
    for block in result.stdout.strip().split("\n\n"):
        props = {}
        for line in block.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key in props:
                raise ValueError("Malformed unit state")
            props[key] = value
        unit = props["Id"]
        if unit not in names or unit in snapshots:
            raise ValueError("Unexpected unit")
        template = re.sub(r"@[^.]+\.", "@.", unit)
        if (props["LoadState"] != "loaded" or props.get("DropInPaths") or props["NeedDaemonReload"] != "no"
                or props["FragmentPath"] not in ("/lib/systemd/system/"+template,
                                                 "/usr/lib/systemd/system/"+template)):
            raise ValueError("Untrusted managed unit")
        snapshots[unit] = props
    if snapshots.keys() != names:
        raise ValueError("Incomplete unit inventory")
    return snapshots


def _timestamp(props, name):
    value = props[name+"TimestampMonotonic"]
    if not re.fullmatch(r"[0-9]{1,20}", value):
        raise ValueError("Invalid unit timestamp")
    return int(value)


def _verifier_sample(timer, service, name, generation, now):
    """Require a completed timer run in this boot, never just Result=success's default."""
    key = "hearthav-verify@"+name+".service"
    if (timer["Unit"] != key or timer["UnitFileState"] != "enabled" or timer["ActiveState"] != "active"
            or timer["SubState"] not in ("waiting", "running") or timer["Result"] != "success"
            or timer["LastTriggerUSecMonotonic"] in ("", "0", "infinity")
            or not re.fullmatch(r"[0-9a-f]{32}", timer["InvocationID"]) or timer["InvocationID"] == "0"*32
            or service["Type"] != "oneshot" or service["User"] != name or service["Result"] != "success"):
        return None
    active = _timestamp(timer, "ActiveEnter")
    ended = _timestamp(service, "InactiveEnter")
    if not 0 < active <= ended <= now:
        return None
    stamp = (generation, timer["InvocationID"], ended)
    if service["ActiveState"] == "inactive" and service["SubState"] == "dead":
        start = _timestamp(service, "ExecMainStart")
        end = _timestamp(service, "ExecMainExit")
        if (active <= start <= end <= ended and now-end <= 75_000_000
                and service["ExecMainCode"] == "1" and service["ExecMainStatus"] == "0"):
            return stamp
    elif (service["ActiveState"] == "activating" and service["SubState"] in ("start-pre", "start")
          and _VERIFIED_TIMERS.get(key) == stamp):
        # Allow a new check to run within the unit's 240-second start limit.
        start = _timestamp(service, "InactiveExit")
        if ended <= start <= now and start-ended <= 75_000_000 and now-start <= 240_000_000:
            return stamp
    return None


def managed_service_issues(accounts, generation):
    """Batch PID 1 observations for both the unprivileged guard and the admission watchdog."""
    verified, issues = {}, set()
    try:
        if (not 1 <= len(accounts) <= MAX_ACCOUNTS or len(set(accounts.values())) != len(accounts)
                or not re.fullmatch(r"[0-9a-f]{64}", generation)):
            raise ValueError("Invalid managed enrollment")
        names = set()
        for name in accounts.values():
            monitor = f"hearthav-monitor@{name}.service"
            if not INSTANCE.fullmatch(monitor):
                raise ValueError("Invalid managed scanner")
            names.update((monitor, f"hearthav-verify@{name}.timer", f"hearthav-verify@{name}.service"))
        snapshots = _lifecycle_units(names)
        now = time.monotonic_ns() // 1000
        for name in accounts.values():
            unit = f"hearthav-monitor@{name}.service"
            props = snapshots[unit]
            status = props["StatusText"]
            fields = MANAGED_FIELDS.fullmatch(status)
            _, issue = evaluate(None, unit, status, now/1_000_000, managed=True)
            if issue:
                issues.add(issue)
            elif (props["User"] != name or props["Type"] != "simple" or props["UnitFileState"] != "enabled"
                  or props["ActiveState"] != "active" or props["SubState"] != "running"
                  or props["NotifyAccess"] != "main" or props["WatchdogUSec"] in ("", "0", "infinity")
                  or props["MainPID"] != fields[7] or fields[9] != generation
                  or not 0 < _timestamp(props, "ExecMainStart") <= now
                  or _timestamp(props, "ExecMainStart") // 1_000_000 > int(fields[1])):
                issues.add("monitor_identity_or_state")
            service = f"hearthav-verify@{name}.service"
            timer = f"hearthav-verify@{name}.timer"
            stamp = _verifier_sample(snapshots[timer], snapshots[service], name, generation, now)
            if stamp:
                verified[service] = stamp
            else:
                issues.add("managed_verifier_unconfirmed")
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        verified.clear()
        issues.add("managed_lifecycle_unavailable")
    _VERIFIED_TIMERS.clear()
    _VERIFIED_TIMERS.update(verified)
    return sorted(issues)


def during_shutdown(issues, prior):
    """Distinguish an orderly PID 1 shutdown from a monitor failure.

    Retain earlier failures and all integrity or configuration evidence.
    Never treat a failed query as evidence that shutdown is in progress.
    """
    inactive = {role+"_inactive" for role in ("monitor", "updates", "exec_gate", *OPTIONAL, *CORE_ROLES)} - set(prior)
    if not inactive.intersection(issues):
        return issues
    try:
        result = subprocess.run(["/usr/bin/systemctl","--system","--no-pager","is-system-running"],
            env={"PATH":"/usr/bin:/bin","LANG":"C"}, cwd="/", stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2)
        if result.stdout.strip() == "stopping":
            return [issue for issue in issues if issue not in inactive]
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return issues


def optional_units(monitor):
    return {role: monitor.replace("monitor@", role+"@", 1) for role in OPTIONAL}


def optional_issues(role, props):
    issues = []
    if props.get("User") != "hearthav-shield" or props.get("Group") != "hearthav-shield":
        issues.append(role+"_identity")
    if (props.get("Type") != "notify" or props.get("NotifyAccess") != "main"
            or props.get("WatchdogUSec") in (None, "", "0", "infinity")):
        issues.append(role+"_watchdog_disabled")
    return issues


def input_status(properties):
    # Advisory only. One inaccessible opener does not disable quarantine.
    status = properties.get("StatusText", "")
    match = re.fullmatch(r"Interpreter gate denied=(\d{1,20}) unknown=(\d{1,10}) overflow=(\d{1,20})",
                         status, re.ASCII)
    if not match or properties.get("ActiveState") != "active" or optional_issues("input", properties):
        return {"state": "unconfirmed"}
    denied, unknown, overflow = map(int, match.groups())
    return dict(state="degraded" if unknown or overflow else "active",
                denied=denied, unknown=unknown, overflow=overflow)


def execution_status(properties):
    match = re.fullmatch(r"denied=(\d{1,20}) allowed=(\d{1,20}) unknown=(\d{1,20}) overflow=(\d{1,20})",
                         properties.get("StatusText", ""), re.ASCII)
    if not match or properties.get("ActiveState") != "active" or optional_issues("exec_gate", properties):
        return {"state": "unconfirmed"}
    denied, allowed, unknown, overflow = map(int, match.groups())
    return dict(state="degraded" if unknown or overflow else "active",
                denied=denied, allowed=allowed, unknown=unknown, overflow=overflow)


def learning_override(dropins, root=Path("/"), owner=0):
    """Allow only the documented local credential. No arbitrary unit overrides."""
    relative = "etc/systemd/system/hearthd.service.d/learning.conf"
    expected = b"[Service]\nLoadCredential=learning.key:/etc/hearthd-secrets/learning.key\n"
    if dropins != "/"+relative:
        return False
    try:
        trusted_parent(root, relative, owner)
        return read_file(root/relative, len(expected), owner, 0o644) == expected
    except (OSError, ValueError):
        return False


def grant_override(unit, source, root=Path("/"), owner=0):
    """Accept only the documented, readable per-instance ExecStart replacement."""
    directory = f"/etc/systemd/system/{unit}.d/"
    if not source.startswith(directory) or not re.fullmatch(r"[A-Za-z0-9_.-]+\.conf", source[len(directory):]):
        return False
    try:
        relative = source[1:]
        trusted_parent(root, relative, owner)
        data = read_file(root/relative, 4096, owner, 0o644).decode("ascii")
        lines = [s.strip() for s in data.split("\n") if s.strip() and not s.lstrip().startswith("#")]
        if len(lines) != 3 or lines[:2] != ["[Service]", "ExecStart="] or "\\" in data:
            return False
        command = lines[2].split(" ")
        uid = unit.split("@")[1].split(".")[0]
        if (command[:2] != ["ExecStart=/usr/lib/hearthav-core/hearth-gate", "--core"]
                or not 5 <= len(command) <= 35 or len(command) % 2 == 0 or command[2] not in ("%i", uid)):
            return False
        return all(scope in ("--ssh", "--gnupg", "--cloud", "--browser", "--documents",
                             "--developer", "--startup")
                   and re.fullmatch(r"/[A-Za-z0-9_./+-]+", path) and ".." not in Path(path).parts
                   for scope, path in zip(command[3::2], command[4::2]))
    except (OSError, ValueError):
        return False


def core_units(enabled, runtime):
    # Also inspect manually started services for as long as their runtime
    # directories exist. Only explicitly enabled instances must stay up.
    names, issues = {}, []
    for role in CORE_ROLES:
        prefix = f"hearthav-{role}@"
        for name in enabled:
            if not name.startswith(prefix):
                continue
            if name.endswith(".service") and CORE_UID.fullmatch(name[len(prefix):-8]):
                names[name] = role
            else:
                issues.append(role+"_orphan")
    try:
        with os.scandir(runtime) as paths:
            for i, entry in enumerate(paths):
                if i >= 4096:
                    issues.append("runtime_inventory_limit")
                    break
                match = re.fullmatch(r"hearthav-(sensor|protect)-([0-9]{4,5})", entry.name)
                if match and CORE_UID.fullmatch(match[2]):
                    names[f"hearthav-{match[1]}@{match[2]}.service"] = match[1]
    except OSError:
        issues.append("runtime_inventory_unavailable")
    return sorted(names.items()), issues


FRESHCLAM_UNITS = ("clamav-freshclam.service", "clamav-freshclam-once.timer", "freshclam.service", "freshclam.timer")
UPDATE_ENABLED_STATES = frozenset(("enabled", "enabled-runtime", "alias", "generated"))
UPDATE_STATIC_STATES = frozenset(("static", "indirect"))


def _has_unit_override(template, props, dropins=None):
    if dropins is None:
        dropins = props.get("DropInPaths")
    return (props.get("FragmentPath") not in ("/lib/systemd/system/"+template, "/usr/lib/systemd/system/"+template)
            or bool(dropins) or props.get("NeedDaemonReload") == "yes")


def _show_unit(unit):
    check = subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--full", "show",
         "-p", "LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,"
               "NeedDaemonReload,StatusText,DynamicUser," + OPTIONAL_PROPERTIES, unit],
        env={"PATH": "/usr/bin:/bin", "LANG": "C"}, cwd="/", stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=4, check=True)
    return dict(line.split("=", 1) for line in check.stdout.splitlines() if "=" in line)


def _update_unit_gaps():
    """Inspect FreshClam daemon/timer units across Debian/Ubuntu, Fedora/Arch, and openSUSE."""
    any_active = any_enabled = ready = override = False
    for candidate in FRESHCLAM_UNITS:
        props = _show_unit(candidate)
        if props.get("LoadState", "") not in ("", "loaded"):
            continue
        if _has_unit_override(candidate, props):
            override = True
        active = (props.get("ActiveState") in ("active", "activating", "reloading")
                  and props.get("SubState") != "auto-restart")
        file_state = props.get("UnitFileState", "")
        enabled = file_state in UPDATE_ENABLED_STATES or (active and file_state in UPDATE_STATIC_STATES)
        ready = ready or (active and enabled)
        any_active = any_active or active
        any_enabled = any_enabled or enabled
    issues = ["updates_override"] if override else []
    if not ready:
        if not any_active:
            issues.append("updates_inactive")
        if not any_enabled or (any_active and any_enabled):
            issues.append("updates_not_enabled")
    return issues


def units(observations=None, *, inputs=None, lsm=None, execution=None, runtime=Path("/run")):
    """Query the effective system units from PID 1. Never run a command found in a unit."""
    names = [("hearthav-guard.service", "guard"), ("clamav-freshclam.service", "updates")]
    gaps = []
    try:
        enabled = {p.name for p in WANTS.iterdir() if p.name.startswith("hearthav-") or p.name == "hearthd.service"}
    except FileNotFoundError:
        enabled = set()
    except OSError:
        enabled = set()
        gaps.append("unit_inventory_unavailable")
    monitors = sorted(name for name in enabled if INSTANCE.fullmatch(name))
    if not monitors:
        gaps.append("no_boot_scanner")
    if inputs is not None:
        inputs["state"] = "off"
    if lsm is not None:
        lsm["state"] = "off"
    if execution is not None:
        execution["state"] = "unconfirmed" if EXEC_GATE in enabled else "off"
    if EXEC_GATE in enabled:
        if SYSTEM:
            names.append((EXEC_GATE, "exec_gate"))
        else:
            gaps.append("exec_gate_orphan")
    names.extend((monitor, "monitor") for monitor in monitors)
    expected = {unit: role for monitor in monitors for role, unit in optional_units(monitor).items()}
    names.extend((unit, role) for unit, role in expected.items() if unit in enabled)
    if "hearthd.service" in enabled:
        names.append(("hearthd.service", "unified"))
    core, issues = core_units(enabled, runtime)
    names.extend(core)
    gaps.extend(issues)
    for role in OPTIONAL:
        if any(name.startswith(f"hearthav-{role}@") and name not in expected for name in enabled):
            gaps.append(role+"_orphan")
    try:
        roster = managed_roster()
    except (OSError, ValueError):
        gaps.append("managed_roster_unavailable")
        roster = None
    if roster:
        wanted = {f"hearthav-monitor@{name}.service" for name in roster.values()}
        if (set(monitors) != wanted or "hearthd.service" not in enabled or
                any(n.startswith("hearthav-monitor@") and n not in wanted for n in enabled)):
            gaps.append("managed_roster_mismatch")
    limit = 18 if not roster else 4+MAX_ACCOUNTS*(1+len(OPTIONAL))
    for unit, role in names[:limit]:
        if role == "updates":
            try:
                gaps.extend(_update_unit_gaps())
            except (OSError, subprocess.SubprocessError, ValueError):
                gaps.append("updates_check_failed")
        if role == "lsm" and lsm is not None:
            lsm["state"] = "unconfirmed"
        if role == "input" and inputs is not None:
            inputs["state"] = "unconfirmed"
        try:
            props = _show_unit(unit)
            if role == "updates":
                if props.get("LoadState", "") in ("", "loaded") and _has_unit_override(unit, props):
                    gaps.append("updates_override")
                continue
            if (props.get("ActiveState") not in ("active", "activating", "reloading")
                    or props.get("SubState") == "auto-restart"):
                gaps.append(role+"_inactive")
            if (unit in enabled or role not in CORE_ROLES) and props.get("UnitFileState") != "enabled":
                gaps.append(role+"_not_enabled")
            if roster and role == "monitor":
                if (props.get("User") != unit.split("@")[1][:-8] or props.get("Type") != "simple"
                        or props.get("ActiveState") != "active"):
                    gaps.append("monitor_identity_or_state")
            if role == "monitor" and observations is not None and props.get("ActiveState") == "active":
                if props.get("NotifyAccess") != "main" or props.get("WatchdogUSec") in (None,"","0","infinity"):
                    gaps.append("monitor_watchdog_disabled")
                observations[unit] = props.get("StatusText", "")
            template = unit if role in ("guard", "exec_gate", "unified") else f"hearthav-{role}@.service"
            if role in OPTIONAL or role == "exec_gate":
                gaps.extend(optional_issues(role, props))
            if role == "lsm" and (props.get("StatusText") != "Downloads exec and interpreter hooks active"
                                  or props.get("ActiveState") != "active"):
                gaps.append("lsm_unconfirmed")
            dropins = props.get("DropInPaths")
            if role == "unified":
                if dropins and learning_override(dropins):
                    dropins = None
                if props.get("User") != "hearthd" or props.get("DynamicUser") != "no" or props.get("Type") != "notify":
                    gaps.append("unified_identity")
                if props.get("NotifyAccess") != "main" or props.get("WatchdogUSec") in (None, "", "0", "infinity"):
                    gaps.append("unified_watchdog_disabled")
            if role in CORE_ROLES:
                account, access, ready = CORE_ROLES[role]
                uid = unit.split("@")[1].split(".")[0]
                if props.get("User") != f"hearth-{account}-{uid}" or props.get("DynamicUser") != "yes":
                    gaps.append(role+"_identity")
                if (props.get("Type") != "notify" or props.get("NotifyAccess") != access
                        or props.get("WatchdogUSec") in (None, "", "0", "infinity")):
                    gaps.append(role+"_watchdog_disabled")
                if props.get("ActiveState") == "active" and props.get("StatusText") != ready:
                    gaps.append(role+"_unconfirmed")
                if role == "protect" and dropins and grant_override(unit, dropins):
                    dropins = None
            if _has_unit_override(template, props, dropins):
                gaps.append(role+"_override")
            if role == "exec_gate" and not any(issue.startswith("exec_gate_") for issue in gaps):
                status = execution_status(props)
                if execution is not None:
                    execution.update(status)
                if status["state"] == "unconfirmed":
                    gaps.append("exec_gate_unconfirmed")
            if (role == "lsm" and lsm is not None and len(monitors) == 1
                    and not any(issue.startswith("lsm_") for issue in gaps)):
                lsm["state"] = "active"
            if (role == "input" and inputs is not None and len(monitors) == 1 and
                    not any(issue.startswith("input_") for issue in gaps)):
                inputs.update(input_status(props))
        except (OSError, subprocess.SubprocessError, ValueError):
            gaps.append(role+"_check_failed")
    if len(names) > limit:
        gaps.append("unit_count_limit")
    return sorted(set(gaps))


def atomic(path, data, mode):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        tmp = f.name
        try:
            json.dump(data, f, ensure_ascii=True, sort_keys=True)
            f.flush(); os.fchmod(f.fileno(), mode); os.fsync(f.fileno())
        except BaseException:
            os.unlink(tmp); raise
    try: os.replace(tmp, path)
    except BaseException: os.unlink(tmp); raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try: os.fsync(directory)
    finally: os.close(directory)


def report(priority, action, **data):
    print("<"+str(priority)+">"+canonical({"event": action, **data}), flush=True)


def advance(previous, inspection, services, current, now):
    before = previous.get("snapshot")
    changes = []
    if before is not None:
        old, new = before["entries"], current["entries"]
        roots = before.get("roots", ORIGINAL_WATCH if previous.get("version") in ("2.0.0", "2.0.1") else WATCH)
        changes = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k)
                         and any(k == d or k.startswith(d+"/") for d in roots))
    problems = list(services)
    if not inspection["ok"]:
        problems.append("package_integrity")
    if (previous.get("version") == RELEASE and previous.get("manifest")
            and inspection["manifest"] != previous["manifest"]
            and not inspection.get("manifest_approved")):
        problems.append("manifest_drift")
    if inspection.get("core_drift"):
        problems.append("core_manifest_drift")
    if previous.get("corrupt"):
        problems.append("checkpoint_invalid")
    if current["gaps"]:
        problems.append("startup_coverage_gaps")
    latest = previous.get("last_incident")
    changed = previous.get("problems") != problems or previous.get("failures") != inspection["failures"]
    if problems and changed:
        latest = {"time": now, "issues": problems}
        report(2, "integrity_alarm", issues=problems, failures=inspection["failures"])
    elif changed and previous.get("problems"):
        report(5, "integrity_recovered")
    if before is None or current["gaps"] != before["gaps"]:
        report(5, "startup_coverage", entries=len(current["entries"]), gaps=current["gaps"][:64])
    if changes:
        for name in changes[:100]: report(4, "startup_changed", path=name, before=old.get(name), after=new.get(name))
        report(4, "startup_delta", count=len(changes), detailed=min(100, len(changes)))
    sensitive = [k for k in changes if any(k == d or k.startswith(d+"/") for d in SENSITIVE)]
    if sensitive: report(2, "sensitive_configuration_changed", count=len(sensitive), paths=sensitive[:32])
    state = dict(version=RELEASE, manifest=inspection["manifest"], problems=problems,
                 core_unified=inspection.get("core_unified", False),
                 core_manifest=inspection.get("core_manifest"), core_observed=inspection.get("core_observed"),
                 last_sensitive_change=now if sensitive else previous.get("last_sensitive_change"),
                 failures=inspection["failures"], last_incident=latest, snapshot=current,
                 last_change=now if changes else previous.get("last_change"))
    if previous.get("corrupt"): state["corrupt"] = True
    if previous.get("version") == RELEASE and previous.get("manifest") and not inspection.get("manifest_approved"):
        state["manifest"] = previous["manifest"]
    public = {k:v for k,v in state.items() if k not in ("snapshot","corrupt")}
    public.update(checked_at=now, startup_entries=len(current["entries"]),
                  startup_gaps=len(current["gaps"]), healthy=not problems)
    return state, public

EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_SECURITY = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
TAINTS = {0: "proprietary", 1: "forced_load", 3: "forced_unload", 11: "firmware_workaround",
          12: "out_of_tree", 13: "unsigned", 15: "live_patch"}
CRITICAL_FLAGS = {"forced_load", "forced_unload", "module_view_conflict", "unexpected_uid_zero", "malformed_passwd_line"}
OFFLINE_SCAN_REASONS = frozenset({"module_view_conflict", "privileged_files_changed", "firmware_state_changed"})
POLICIES = {"modules_disabled": "kernel/modules_disabled", "kexec_disabled": "kernel/kexec_load_disabled",
            "bpf_restricted": "kernel/unprivileged_bpf_disabled", "ptrace": "kernel/yama/ptrace_scope"}


def virtual(path, limit=4096):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError()
        data = src.read(limit+1)
        if len(data) > limit:
            raise ValueError()
        return data


def module_views(root):
    # Built-ins normally have no initstate. Ignore transitions in either view.
    listed, visible = set(), set()
    for line in virtual(root/"proc/modules", 2**20).splitlines():
        fields = line.split()
        if len(fields) < 6 or len(fields[0]) > 128:
            raise ValueError()
        if fields[4] == b"Live":
            listed.add(os.fsdecode(fields[0]))
    with os.scandir(root/"sys/module") as it:
        for i, entry in enumerate(it):
            if i >= 8192:
                raise ValueError()
            # The module tree can include global attributes, e.g. compression.
            if not entry.is_dir(follow_symlinks=False):
                continue
            try:
                if virtual(Path(entry.path)/"initstate", 32).strip() == b"live":
                    visible.add(entry.name)
            except FileNotFoundError:
                continue
    if not listed and not visible:
        raise ValueError()
    return listed, visible


def kernel_view(root):
    values, missing, flags, differences = {}, [], [], []
    try:
        left, right = module_views(root)
        values["module_counts"] = [len(left), len(right)]
        differences = sorted(sha(os.fsencode(name)) for name in left ^ right)[:256]
    except (OSError, ValueError):
        missing.append("module_views")
    try:
        taint = int(virtual(root/"proc/sys/kernel/tainted", 32))
        if not 0 <= taint < 2**64:
            raise ValueError()
        values["taint_mask"] = taint
        flags = sorted(name for bit, name in TAINTS.items() if taint & (1 << bit))
    except (OSError, ValueError):
        missing.append("kernel_taint")
    try: accounts = read_file(root/"etc/passwd", 2**20).splitlines()
    except (OSError, ValueError): missing.append("uid_zero_accounts")
    else:
        names, bad = [], False
        for line in accounts:
            if not line or line.lstrip().startswith(b"#"): continue
            parts = line.split(b":")
            try:
                if len(parts) < 3: raise ValueError()
                if int(parts[2]) == 0: names.append(parts[0])
            except ValueError: bad = True
        if sorted(names) != [b"root"]: flags.append("unexpected_uid_zero")
        if bad: flags.append("malformed_passwd_line")
        values["uid_zero_count"] = len(names)
    for key, path in POLICIES.items():
        try:
            value = int(virtual(root/"proc/sys"/path, 32))
            if not 0 <= value <= 3: raise ValueError()
            values[key] = value
        except (OSError, ValueError): missing.append(key)
    try:
        mode = virtual(root/"sys/kernel/security/lockdown").split(b"[",1)[-1].split(b"]",1)[0]
        values["lockdown"] = ["none","integrity","confidentiality"].index(mode.decode("ascii"))
    except (OSError, ValueError): missing.append("lockdown")
    return values, missing, flags, differences


def firmware_view(root):
    values, missing = {}, []
    for name in ("bios_vendor", "bios_version", "bios_date"):
        try:
            data = virtual(root/"sys/devices/virtual/dmi/id"/name).strip()
            if not data:
                raise ValueError()
            values[name] = sha(data)
        except (OSError, ValueError):
            missing.append(name)
    base = root/"sys/firmware/efi/efivars"
    for name in ("SecureBoot", "SetupMode", "BootOrder", "PK", "KEK", "db", "dbx"):
        guid = EFI_SECURITY if name in ("db","dbx") else EFI_GLOBAL
        try:
            data = virtual(base/(name+"-"+guid), 1024**2)
            if len(data) <= 4:
                raise ValueError()
            if name in ("SecureBoot","SetupMode"):
                if len(data) != 5 or data[4] > 1:
                    raise ValueError()
                values[name] = data[4]
            else:
                values[name] = sha(data)
        except (OSError, ValueError):
            missing.append(name)
    if "BootOrder" in values:
        try:
            order = virtual(base/("BootOrder-"+EFI_GLOBAL), 260)[4:]
            if len(order) % 2 or not order or sha(virtual(base/("BootOrder-"+EFI_GLOBAL), 260)) != values["BootOrder"]:
                raise ValueError()
            options = []
            for index in range(0,len(order),2):
                num = int.from_bytes(order[index:index+2],"little")
                option = virtual(base/(f"Boot{num:04X}-"+EFI_GLOBAL), 65536)
                if len(option) < 10:
                    raise ValueError()
                options.append(sha(option))
            values["BootOptions"] = sha(canonical(options).encode())
        except (OSError, ValueError):
            missing.append("BootOptions")
    return values, missing


# Only fixed system locations. Never run commands found in these locations.
MULTIARCH = getattr(sys.implementation, "_multiarch", "x86_64-linux-gnu")
_LIB_DIRS = tuple(dict.fromkeys((f"usr/lib/{MULTIARCH}", "usr/lib64", "usr/lib", "lib64", "lib")))
_CORE_LIBS = ("ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1", "ld-linux-riscv64-lp64d.so.1",
               "ld64.so.2", "libc.so.6", "security/pam_unix.so")
_MUSL_LOADERS = tuple(f"{d}/ld-musl-{a}.so.1" for d in ("lib", "usr/lib")
                      for a in ("x86_64", "aarch64", "riscv64", "powerpc64le"))
CORE = (
    "usr/bin/sudo", "usr/bin/su", "usr/bin/pkexec", "usr/bin/login", "usr/bin/passwd",
    "usr/bin/ssh", "usr/bin/ps", "usr/bin/ls", "usr/bin/bash", "usr/bin/python3",
    "usr/bin/systemctl", "usr/sbin/sshd", "usr/lib/systemd/systemd",
    *(f"{folder}/{lib}" for folder in _LIB_DIRS for lib in _CORE_LIBS),
    *_MUSL_LOADERS,
    "usr/lib/sudo/sudoers.so", "usr/lib64/sudo/sudoers.so", "usr/libexec/sudo/sudoers.so",
    "usr/lib/polkit-1/polkitd", "usr/libexec/polkit-1/polkitd",
    "usr/lib/systemd/boot/efi/systemd-bootx64.efi",
    "usr/lib/systemd/boot/efi/systemd-bootaa64.efi",
    "usr/lib/systemd/boot/efi/systemd-bootriscv64.efi",
    "etc/freshclam.conf", "etc/clamav/freshclam.conf",
)
_BOOT_PREFIXES = ("vmlinuz", "vmlinux", "Image", "initrd.img", "initrd-", "initramfs-", "config-", "System.map-")
_MERGED_LIB_TARGETS = {"lib": ("usr/lib", "/usr/lib"), "lib64": ("usr/lib64", "/usr/lib64", "usr/lib", "/usr/lib")}


def _is_merged_usr_lib(root, name, owner):
    head = name.partition("/")[0]
    allowed = _MERGED_LIB_TARGETS.get(head)
    if not allowed:
        return False
    try:
        link = root / head
        info = link.lstat()
        return stat.S_ISLNK(info.st_mode) and info.st_uid == owner and os.readlink(link) in allowed
    except OSError:
        return False


def _is_expected_restricted_system_file(name, st, owner):
    """Allow unprivileged guard to track root-only 0600 boot images via metadata."""
    return (os.geteuid() != 0 and owner == 0 and st.st_uid == 0
            and stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and not (st.st_mode & 0o006)
            and name.startswith("boot/"))


def system_files(root, cache, owner=0):
    records, gaps, fresh = {}, [], {}
    restricted_boot = False
    # Inspect both the interpreter used by the units and its selector.
    interpreter = f"usr/bin/python{sys.version_info.major}.{sys.version_info.minor}"
    names = [*CORE, interpreter]
    try:
        target = os.readlink(root/"usr/bin/python3")
        if target not in (Path(interpreter).name, "/"+interpreter):
            gaps.append("python_selector")
    except OSError:
        gaps.append("python_selector")
    try:
        directory = root/"boot"
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError()
        with os.scandir(directory) as it:
            for i, entry in enumerate(it):
                if i >= 512:
                    raise ValueError()
                if entry.name.startswith(_BOOT_PREFIXES):
                    names.append("boot/"+entry.name)
    except (OSError, ValueError):
        gaps.append("boot_inventory")
    budget = 1024**3
    for name in sorted(names):
        if _is_merged_usr_lib(root, name, owner):
            continue
        path = root/name
        try:
            trusted_parent(root, name, owner)
            st = path.lstat()
        except FileNotFoundError:
            if name in (interpreter, "usr/bin/python3"):
                gaps.append(name)
            continue
        except (OSError, ValueError):
            gaps.append(name)
            continue
        tag = (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_uid, st.st_gid,
               st.st_mtime_ns, st.st_ctime_ns)
        identity = [st.st_mode, st.st_size, st.st_uid, st.st_gid]
        try:
            if stat.S_ISLNK(st.st_mode):
                content = ["link", os.readlink(path)]
            elif not stat.S_ISREG(st.st_mode) or st.st_size > min(budget, 384*1024**2):
                raise ValueError()
            else:
                budget -= st.st_size
                if cache.get(name, ())[0:1] == (tag,):
                    content = cache[name][1]
                else:
                    h = hashlib.sha256()
                    fd = os.open(path, os.O_NOFOLLOW | os.O_PATH | os.O_CLOEXEC)
                    try:
                        if not os.path.samestat(st, os.fstat(fd)):
                            raise ValueError()
                        with open(f"/proc/self/fd/{fd}", "rb") as f:
                            remaining = st.st_size
                            while remaining:
                                block = f.read(min(remaining, 256*1024))
                                if not block:
                                    raise ValueError()
                                remaining -= len(block)
                                h.update(block)
                        after = path.lstat()
                        if not os.path.samestat(st, after) or st.st_ctime_ns != after.st_ctime_ns:
                            raise ValueError()
                        content = ["sha256", h.hexdigest()]
                    finally:
                        os.close(fd)
                fresh[name] = (tag, content)
        except PermissionError:
            if _is_expected_restricted_system_file(name, st, owner):
                content = ["restricted", st.st_mtime_ns, st.st_ctime_ns]
                restricted_boot = True
            else:
                gaps.append(name)
                content = ["metadata_only", st.st_mtime_ns, st.st_ctime_ns]
        except (OSError, ValueError):
            gaps.append(name)
            content = ["metadata_only", st.st_mtime_ns, st.st_ctime_ns]
        records[name] = sha(canonical(identity+[content]).encode())
    # Count files actually hashed or tracked as root-only restricted boot images,
    # not the interpreter, symlinks or unexpected unreadable entries.
    if not any(name.startswith("boot/") for name in fresh) and not restricted_boot:
        gaps.append("boot_inventory")
    cache.clear()
    cache.update(fresh)
    return records, sorted(set(gaps))


def platform_check(previous, now, inventory, root=Path("/")):
    old = previous or {}
    files, denied = inventory
    values, gaps, flags, mismatch = kernel_view(root)
    firmware, absent = firmware_view(root)
    values.update(firmware)
    if set(old.get("mismatch", [])) & set(mismatch):
        flags.append("module_view_conflict")
    if mismatch:
        gaps.append("module_view_disagreement")
    missing = sorted(gaps + absent + ["efi_files_offline_only"])
    prior = old.get("values", {})
    changed = sorted(k for k in set(prior) | set(values) if k not in ("module_counts", "taint_mask")
                     and prior.get(k) != values.get(k)) if old else []
    prior_files = old.get("files", {})
    paths = sorted(k for k in set(files) | set(prior_files)
                   if files.get(k) != prior_files.get(k)) if old else []
    reasons = set(flags) - set(old.get("flags", []))
    if paths:
        reasons.add("privileged_files_changed")
        for name in paths[:32]:
            report(4, "platform_file_changed", path=name, before=prior_files.get(name), after=files.get(name))
    if changed:
        if any(key in POLICIES or key == "lockdown" for key in changed):
            reasons.add("kernel_policy_changed")
        if "uid_zero_count" in changed:
            reasons.add("uid_zero_accounts_changed")
        if any(key not in POLICIES and key not in ("lockdown","uid_zero_count") for key in changed):
            reasons.add("firmware_state_changed")
    if old and (set(denied) - set(old.get("denied", [])) or
                set(missing) - set(old.get("gaps", [])) - {"module_view_disagreement"}):
        reasons.add("visibility_reduced")
    if not old or denied != old.get("denied") or missing != old.get("gaps"):
        report(5, "platform_coverage", gaps=missing, metadata_or_unavailable=denied[:32],
               incomplete_files=len(denied), inspected=len(files))
    last = old.get("last_event")
    critical = old.get("last_critical")
    if reasons:
        urgent = bool(reasons & (CRITICAL_FLAGS | {"privileged_files_changed", "kernel_policy_changed",
                                                  "firmware_state_changed", "visibility_reduced"}))
        last = dict(time=now, reasons=sorted(reasons), fields=changed, file_changes=len(paths))
        if urgent:
            critical = last
        report(2 if urgent else 4, "platform_change", **last)
    offline_recommended = bool(old.get("offline_scan_recommended") or (reasons & OFFLINE_SCAN_REASONS)
                               or (critical and set(critical.get("reasons", [])) & OFFLINE_SCAN_REASONS))
    saved = dict(values=values, files=files, flags=flags, mismatch=mismatch, denied=denied,
                 gaps=missing, last_event=last, last_critical=critical,
                 offline_scan_recommended=offline_recommended)
    public = dict(checked_at=now, values=values, indicators=flags, gaps=missing,
                  incomplete_files=len(denied), tracked_files=len(files),
                  last_event=last, last_critical=critical,
                  offline_scan_recommended=offline_recommended)
    return saved, public


def valid_platform(data):
    if not isinstance(data, dict) or not isinstance(data.get("values"), dict):
        return False
    if not isinstance(data.get("files"), dict) or len(data["files"]) > 600:
        return False
    for name in ("flags","denied","gaps","mismatch"):
        if not isinstance(data.get(name), list) or not all(isinstance(k,str) for k in data[name]):
            return False
    return all(data.get(k) is None or isinstance(data[k], dict) for k in ("last_event","last_critical"))


def _checkpoint(path):
    state = json.loads(read_file(path, 4*MAX, os.getuid(), 0o600))
    if isinstance(state, dict) and ("checksum" in state or state.get("version") == RELEASE):
        checksum = state.pop("checksum", None)
        if checksum != sha(canonical(state).encode()):
            raise ValueError("Damaged guard checkpoint")
    if (not isinstance(state, dict) or state.get("corrupt")
            or not isinstance(state.get("snapshot"), dict)
            or not isinstance(state["snapshot"].get("entries"), dict)
            or not isinstance(state["snapshot"].get("gaps"), list)
            or not isinstance(state["snapshot"].get("roots", []), list)
            or not all(isinstance(root, str) for root in state["snapshot"].get("roots", []))
            or any(state.get(k) is not None and (type(state[k]) is not str or
                   not re.fullmatch("[0-9a-f]{64}", state[k])) for k in ("core_manifest", "core_observed"))
            or ("core_unified" in state and type(state["core_unified"]) is not bool)
            or not valid_anchors(state.get("audit_anchors", {}))
            or state.get("audit_anchor") is not None and "audit_anchors" in state and (
                not valid_anchor(state["audit_anchor"]) or state["audit_anchors"] != {
                    state["audit_anchor"]["instance"]: state["audit_anchor"]})
            or state.get("audit_anchor") is not None and not valid_anchor(state["audit_anchor"])
            or state.get("unified_anchor") is not None and (
                not isinstance(state["unified_anchor"], dict) or set(state["unified_anchor"]) != {"sequence", "head"}
                or not valid_anchor(dict(state["unified_anchor"], database=0, instance="0"*64)))
            or "platform" in state and not valid_platform(state["platform"])
            or not isinstance(state.get("problems"), list)):
        raise ValueError("Invalid checkpoint")
    return state


def _prior_anchor_exists():
    if os.path.lexists(Path("/")/UPGRADE_KEY) or os.path.lexists(PERSIST.with_suffix(".enrolled")):
        return True
    try:
        return managed_generation() is not None
    except (OSError, ValueError):
        return True


def load_checkpoint(anchor_exists=None):
    mirror = PERSIST.with_suffix(".backup")
    missing = 0
    for path in (PERSIST, mirror):
        try:
            state = _checkpoint(path)
        except FileNotFoundError:
            missing += 1
            continue
        except (ValueError, RecursionError, OSError):
            continue
        if path == mirror:
            report(2, "checkpoint_recovered")
            state["last_incident"] = dict(time=int(time.time()), issues=["checkpoint_recovered"])
            save_checkpoint(state)
        return state
    # Never enroll a fresh baseline over evidence of a damaged, disputed, or previously anchored pin.
    if missing == 2:
        prior = _prior_anchor_exists() if anchor_exists is None else bool(anchor_exists)
        return {"corrupt": True} if prior else {}
    return {"corrupt": True}


def save_checkpoint(state):
    if not state.get("corrupt"):
        # Publish neither a new runtime pin nor a new primary without its durable copy.
        saved = dict(state, checksum=sha(canonical(state).encode()))
        atomic(PERSIST.with_suffix(".backup"), saved, 0o600)
        atomic(PERSIST, saved, 0o600)
        sentinel = PERSIST.with_suffix(".enrolled")
        if not os.path.lexists(sentinel):
            try:
                os.close(os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
            except OSError:
                pass


def watch():
    if os.geteuid() == 0 or os.environ.get("STATE_DIRECTORY") != str(PERSIST.parent):
        raise SystemExit("Use the packaged non-root integrity service")
    previous = load_checkpoint()
    report(5, "guard_start", version=RELEASE)
    count = 0
    file_cache = {}
    while True:
        inspection = inspect_packages(previous)
        if not count:
            report(5, "package_inspected", manifest=inspection["manifest"],
                   ok=inspection["ok"] and not inspection["core_drift"])
        if count % 4 == 0:
            current = snapshot()
            if count % 240 == 0:
                file_cache.clear()
            inventory = system_files(Path("/"), file_cache)
        now = int(time.time())
        # Allow the other units to finish their initial dependency jobs.
        observations = {}
        inputs = {"state": "unconfirmed"}
        lsm = {"state": "unconfirmed"}
        execution = {"state": "unconfirmed"}
        services = units(observations, inputs=inputs, lsm=lsm, execution=execution) + definitions() if count >= 2 else []
        services = during_shutdown(services, previous.get("problems", []))
        trusted = (inspection["ok"] and not inspection["core_drift"] and not previous.get("corrupt")
                   and (previous.get("version") != RELEASE
                        or previous.get("manifest") == inspection["manifest"]
                        or inspection.get("manifest_approved")))
        managed = os.path.lexists(MANAGED)
        if managed and count >= 2:
            try:
                accounts = managed_roster()
                if not accounts:
                    raise ValueError()
                services.extend(managed_service_issues(accounts, managed_generation()))
            except (OSError, ValueError):
                services.append("managed_roster_unavailable")
        pins = monitor_anchors(previous, observations, services, trusted, time.monotonic(), managed)
        anchor = next(iter(pins.values())) if len(pins) == 1 else None
        if count < 2:
            services = [x for x in previous.get("problems", []) if x not in
                        ("package_integrity", "checkpoint_invalid", "manifest_drift", "core_manifest_drift")]
        unified = previous.get("unified_anchor")
        if previous.get("core_manifest") and not inspection.get("core_manifest") and inspection["ok"]:
            unified = None
        if count >= 2 and inspection["ok"] and not inspection["core_drift"] and not previous.get("corrupt"):
            try:
                unified = unified_anchor(unified)
            except (OSError, KeyError, ValueError):
                services.append("unified_history_unverified")
        state, public = advance(previous, inspection, services, current, now)
        if unified:
            state["unified_anchor"] = public["unified_anchor"] = unified
        state["platform"], public["platform"] = platform_check(previous.get("platform"), now, inventory)
        public["offline_scan_recommended"] = public["platform"]["offline_scan_recommended"]
        if pins != previous.get("audit_anchors", {}):
            report(5, "activity_anchored", accounts=len(pins))
        state["audit_anchors"] = public["audit_anchors"] = pins
        state["audit_anchor"] = public["audit_anchor"] = anchor
        public["unit_checks_pending"] = count < 2
        public["interpreter_gate"] = inputs
        if LSM:
            public["downloads_gate"] = lsm
        if SYSTEM:
            public["execution_gate"] = execution
        if state != previous or not count:
            save_checkpoint(state)
        public.update(heartbeat())
        atomic(RUNTIME, public, 0o644)
        previous = state
        count += 1
        time.sleep(15)


def readiness(data):
    """Only report success once the first service and update checks have run."""
    if data.get("healthy") is not True:
        return "alert"
    return "ready" if data.get("unit_checks_pending") is False else "pending"


def shield_status():
    """Read only the enrolled account's fixed, private-writer status in /run."""
    keys = ("blocked", "system_changes", "overflows", "directories", "watches", "gaps")
    empty = dict.fromkeys(keys, 0)
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
        if not INSTANCE.fullmatch("hearthav-monitor@" + name + ".service"):
            return dict(empty, state="off")
        parent = Path("/run/hearthav-shield-" + name)
        if not os.path.lexists(parent) and not os.path.lexists(WANTS/f"hearthav-shield@{name}.service"):
            return dict(empty, state="off")
        owner = pwd.getpwnam("hearthav-shield").pw_uid
        st = parent.lstat()
        if (not 0 < owner < 1000 or not stat.S_ISDIR(st.st_mode) or st.st_uid != owner
                or st.st_mode & 0o022):
            raise ValueError()
        raw = json.loads(read_file(parent/"status.json", 1024, owner, 0o644))
        if (not isinstance(raw, dict) or set(raw) != set(keys) | {"monotonic"} or
                any(type(v) is not int or not 0 <= v < 2**64 for v in raw.values()) or
                not 0 <= time.monotonic() - raw.pop("monotonic") < 12):
            raise ValueError()
        incomplete = raw["gaps"] or raw["overflows"] or not raw["directories"] or not raw["watches"]
        return dict(raw, state="degraded" if incomplete else "active")
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return dict(empty, state="stale")


def heartbeat():
    # /run is volatile, but monitor and responder reports survive reboot.
    boot_id = virtual(Path("/proc/sys/kernel/random/boot_id"), 64).strip().decode("ascii")
    return dict(monotonic=time.monotonic(), boot_id=boot_id)


def monitor_pid(value, *, allow_stopped=False):
    """Validate report shape only. Zero denotes an orderly stop."""
    return type(value) is int and (1 < value < 2**31 or allow_stopped and value == 0)


def fresh(data, field, limit, now):
    if "monotonic" not in data and "boot_id" not in data:
        # Allow an in-place upgrade from reports using Unix timestamps.
        tick = data.get(field)
        return type(tick) in (int, float) and 0 < tick < 2**63 and 0 <= int(now)-int(tick) < limit
    tick = data.get("monotonic")
    try:
        current = heartbeat()
        return (type(tick) in (int, float) and 0 <= tick < 2**63 and data.get("boot_id") == current["boot_id"]
                and 0 <= current["monotonic"] - tick < limit)
    except (OSError, ValueError):
        return False


def health():
    try:
        owner = pwd.getpwnam("hearthav-verify").pw_uid
        parent = RUNTIME.parent.lstat()
        if (not owner or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner
                or parent.st_mode & 0o022):
            raise ValueError("Untrusted runtime directory")
        data = json.loads(read_file(RUNTIME, 65536, owner, 0o644))
        if not isinstance(data, dict) or not fresh(data, "checked_at", 90, time.time()):
            raise ValueError()
        return data
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return {"healthy": False, "problems": ["guard_missing_or_stale"]}


if __name__ == "__main__":
    if sys.argv[1:] == ["watch"]:
        watch()
    elif sys.argv[1:] == ["verify"]:
        outcome = verify()
        print(canonical(outcome))
        sys.exit(0 if outcome["ok"] else 2)
    else:
        raise SystemExit("Expected verify or watch")
