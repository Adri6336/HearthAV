#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Administrator-only evaluation enrollment and independent boot admission checks."""
import argparse
import ctypes
import errno
import fcntl
import ipaddress
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    _here = Path(__file__).resolve().parent
    sys.path.insert(0, str(_here))
    if _here.parent.name == "src" and (_here.parents[1] / "hearthav").is_file():
        for _sub in sorted((_here.parents[1] / "src").iterdir()):
            if _sub.is_dir():
                sys.path.insert(0, str(_sub))
import generation as gen
from generation import require
import guard

CONFIG = Path("/etc/hearthd")
CTL = "/usr/bin/hearth-ctl"
SYSTEMCTL = "/usr/bin/systemctl"
SCOPES = ("ssh", "gnupg", "cloud", "browser", "documents", "developer", "startup")
READERS = re.compile(r"(?:bash|dash|zsh|fish|ksh|node|nodejs|perl|python3(?:\.[0-9]{1,2})?"
                     r"|(?:ruby|php)(?:[0-9]{1,2}\.[0-9]{1,2})?)")
MAX_READERS = 8
ERRORS = (ValueError, OSError, KeyError, RecursionError, subprocess.SubprocessError)


def run(*args, timeout=10, **kwargs):
    return subprocess.run(args, env=gen.ENV, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True, **kwargs).stdout


def defense_policies(extra, accounts):
    """Validate the same bounded, static rosters used by the live daemon."""
    wall = extra.get("wall", "off\n")
    require(wall in ("off\n", "shadow\n", "autonomous\n", "strict\n"), "Invalid HearthWall mode")
    if "wall-neighbors" in extra:
        require(wall != "off\n", "Neighbor pins require HearthWall")
        seen = set()
        for line in extra["wall-neighbors"].splitlines():
            parts = line.split(" ")
            require(len(parts) == 3, "Expected a neighbor interface, address and MAC")
            name, ip, mac = parts
            require(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,14}", name) and name != "lo"
                    and "%" not in ip, "Invalid neighbor interface")
            addr = ipaddress.ip_address(ip)
            require(not (addr.is_loopback or addr.is_unspecified or addr.is_multicast
                         or getattr(addr, "ipv4_mapped", None) or str(addr) == "255.255.255.255")
                    and (name, addr) not in seen, "Invalid or duplicate neighbor address")
            require(re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", mac)
                    and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00", "Invalid neighbor MAC")
            seen.add((name, addr))
    if "gate" in extra:
        scopes, modes = set(), {}
        for line in extra["gate"].splitlines():
            parts = line.split(" ", 2)
            require(len(parts) == 3 and guard.CORE_UID.fullmatch(parts[0]), "Invalid HearthGate account")
            token, mode, path = parts
            uid = int(token)
            require(uid in accounts and path.startswith(f"/home/{accounts[uid]}/")
                    and mode in ("shadow", "enforce") and modes.setdefault(uid, mode) == mode,
                    "Use one HearthGate mode per enrolled account and only that account’s home")
            directories = path.split("/")[3:]
            require(1 <= len(directories) <= 12 and path == path.strip()
                    and all(p not in ("", ".", "..") and len(p) <= 255 for p in directories)
                    and path not in scopes and len(scopes) < 64, "Invalid or duplicate HearthGate directory")
            scopes.add(path)


def policy(raw, accounts):
    doc = gen.decode(raw, ("format", "kernel", "distribution", "firewall", "listeners", "readers",
                           "accounts", "configuration"))
    extra = doc["configuration"]
    require(type(extra) is dict and extra.keys() <= {"upgrade.pub", "zones", "apps", "journal", "feed",
                                                  "wall", "wall-neighbors", "gate"}
            and all(type(data) is str and data.endswith("\n") and data.isascii() and 1 < len(data) <= 4096
                    and all(ch == "\n" or 32 <= ord(ch) <= 126 for ch in data) for data in extra.values()),
            "Include only reviewed, bounded configuration files in the signed policy")
    defense_policies(extra, accounts)
    if "upgrade.pub" in extra:
        require(gen.digest(extra["upgrade.pub"][:-1]), "Invalid upgrade approval key")
    if "journal" in extra:
        require(extra["journal"] == "metadata\n", "Only journal metadata can be enrolled")
    if "feed" in extra:
        require(len(extra["feed"]) <= 2048, "Feed configuration too large")
    require(doc["format"] == "hearth-policy-v1" and gen.digest(doc["firewall"])
            and all(type(doc[k]) is str and 0 < len(doc[k]) < 128 for k in ("kernel", "distribution")),
            "Expected a versioned policy, supported platform and signed firewall settings digest")
    listeners = doc["listeners"]
    require(type(listeners) is list and len(listeners) <= 64 and all(
        type(x) is str and re.fullmatch(r"(tcp|udp)/[1-9][0-9]{0,4}", x)
        and int(x.split("/")[1]) <= 65535 for x in listeners) and len(set(listeners)) == len(listeners),
        "Explicitly enroll listening services by protocol and port")
    require(type(doc["accounts"]) is list and len(doc["accounts"]) == len(accounts),
            "All interactive accounts must have signed grants")
    seen = set()
    for account in doc["accounts"]:
        require(type(account) is dict and account.keys() == {"uid", "name", "grants"}
                and type(account["uid"]) is int and account["uid"] in accounts
                and account["name"] == accounts[account["uid"]] and account["uid"] not in seen,
                "An account changed or is missing. Review every local account")
        seen.add(account["uid"])
        grants = account["grants"]
        require(type(grants) is list and 1 <= len(grants) <= 16, "Each account needs 1 to 16 app grants")
        for item in grants:
            check_image_fields(item, reader=False)
        require(len({(g["scope"], g["path"]) for g in grants}) == len(grants), "Duplicate application grant")
    readers = doc["readers"]
    require(type(readers) is list and 1 <= len(readers) <= MAX_READERS,
            "Enroll up to eight supported interpreters including the system shell and CPython")
    for reader in readers:
        check_image_fields(reader, reader=True)
    scripts = {i["path"] for i in readers}
    require(len(scripts) == len(readers) and not any(
        g["path"] in scripts for a in doc["accounts"] for g in a["grants"]), "Conflicting interpreter grants")
    return doc


def check_image_fields(item, reader):
    keys = {"package", "path", "sha256"}
    if not reader:
        keys.add("scope")
    require(type(item) is dict and item.keys() == keys and gen.digest(item["sha256"])
            and type(item["package"]) is str and re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,100}", item["package"])
            and type(item["path"]) is str and re.fullmatch(r"/usr/(bin|lib|libexec)/[A-Za-z0-9_./+-]{1,200}", item["path"])
            and str(Path(item["path"])) == item["path"] and ".." not in Path(item["path"]).parts,
            "Use a canonical packaged native executable and its SHA-256")
    name = Path(item["path"]).name
    if reader:
        require(READERS.fullmatch(name) and len(item["path"]) <= 63, "Unsupported interpreter reader")
    else:
        require(item["scope"] in SCOPES and not READERS.fullmatch(name) and not name.startswith("python"),
                "Use a supported scope and dedicated application image")


def required_readers():
    """Discover canonical system images. An alias never becomes an extra permission."""
    paths = {Path("/bin/sh"), Path("/usr/bin/python3")}
    paths.update(p for p in Path("/usr/bin").iterdir() if READERS.fullmatch(p.name))
    for uid in local_accounts():
        shell = Path(pwd.getpwuid(uid).pw_shell or "/bin/sh")
        require(shell.parent in (Path("/bin"), Path("/usr/bin")), "Unsupported login shell location")
        paths.add(shell)
    images = set()
    for name in paths:
        try:
            path = name.resolve(strict=True)
        except (RuntimeError, OSError):
            raise ValueError("Cannot resolve a required interpreter or login shell") from None
        require(name.is_absolute() and READERS.fullmatch(path.name)
                and path.parts[:2] == ("/", "usr") and len(str(path)) <= 63,
                "Review the unsupported system interpreter or login shell "+str(name))
        images.add(str(path))
    return sorted(images)


def image_identity(item):
    path = Path(item["path"])
    guard.trusted_parent(Path("/"), str(path)[1:], 0)
    st = path.lstat()
    # An additional hard link to a denied reader (e.g. packaged Perl)
    # receives the same restriction. Grants remain single-link only.
    reader = "scope" not in item
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o6022
            and st.st_mode & 0o111 and (st.st_nlink == 1 or reader and st.st_nlink > 1),
            "Unsafe executable identity")
    with path.open("rb") as f:
        require(f.read(6) == b"\x7fELF\x02\x01", "A grant must name a native executable")
    require(gen.transfer(path, 512 << 20, denied_reader=reader) == item["sha256"],
            "Executable changed. Review the updated package")


def package_images(doc):
    """Batch ownership checks across accounts. A merged-/usr alias must resolve to this image."""
    entries = {}
    for item in doc["readers"]+[g for a in doc["accounts"] for g in a["grants"]]:
        identity = (item["package"], item["sha256"])
        path = item["path"]
        if path in entries:
            require(entries[path] == identity, "Conflicting package or digest for a shared application")
        else:
            image_identity(item)
            entries[path] = identity
    aliases = {}
    link = Path("/bin")
    if link.is_symlink() and link.lstat().st_uid == 0 and os.readlink(link) in ("usr/bin", "/usr/bin"):
        aliases = {path[4:]: path for path in entries if path.startswith("/usr/bin/")}
    result = subprocess.run(["/usr/bin/dpkg-query", "-S", *entries, *aliases],
                            cwd="/", env=gen.ENV, timeout=30, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    # dpkg-query exits 1 when only one spelling is recorded on merged-/usr.
    require(result.returncode in (0, 1), "Package inventory unavailable")
    seen = set()
    for line in result.stdout.decode("ascii").splitlines():
        owner, sep, path = line.partition(": ")
        expected = aliases.get(path, path)
        require(sep and expected in entries and expected not in seen
                and owner in (entries[expected][0], entries[expected][0]+":amd64"),
                "Application ownership differs from the signed policy")
        seen.add(expected)
    require(seen == entries.keys(), "No distribution package owns a required executable")


def configuration(doc, accounts, identity):
    files = {"kernel": b"guarded\n", "firewall": b"enabled\n", "managed": (identity+"\n").encode(),
             "roster": gen.encode(accounts), "enroll": (" ".join(map(str, accounts))+"\n").encode(),
             "readers": "".join(r["path"]+"\n" for r in doc["readers"]).encode()}
    files.update({name: text.encode("ascii") for name, text in doc["configuration"].items()})
    for account in doc["accounts"]:
        files["grants-"+str(account["uid"])] = "".join(
            g["scope"]+" "+g["path"]+"\n" for g in account["grants"]).encode()
    require(all(0 < len(content) <= 4096 for content in files.values()), "Oversized account policy")
    return files


def verify_config(files):
    guard.trusted_parent(Path("/"), "etc/hearthd/managed", 0)
    for name, data in files.items():
        require(guard.read_file(CONFIG/name, 4096, 0, 0o644) == data, "Managed configuration drift in "+name)
    require({p.name for p in CONFIG.iterdir()} <= files.keys() | {"managed", "releases"},
            "Remove the fast scan trial or review unsigned configuration before enrollment")
    if os.path.lexists(CONFIG/"releases"):
        guard.trusted_parent(Path("/"), "etc/hearthd/releases/approval", 0)


def unit_names(accounts):
    return [f"hearthav-monitor@{name}.service" for name in accounts.values()] + [
        f"hearthav-verify@{name}.timer" for name in accounts.values()]


def exposure(text):
    listeners = set()
    for row in text.splitlines():
        fields = row.split()
        require(len(fields) >= 6 and fields[0] in ("tcp", "udp"), "Unrecognized listener inventory")
        host, _, port = fields[4].rpartition(":")
        require(port.isdecimal() and 0 < int(port) <= 65535, "Unrecognized service port")
        if host != "*" and ipaddress.ip_address(host.split("%")[0].strip("[]")).is_loopback:
            continue
        listeners.add(fields[0]+"/"+port)
    return sorted(listeners)


def inventory():
    listeners = exposure(run("/usr/bin/ss", "-Hlnut").decode("ascii"))
    # Only locally cached distribution metadata. Never run an upgrade or fetch package lists.
    updates = run("/usr/bin/apt", "list", "--upgradable", timeout=30).decode().splitlines()
    records = [row for row in updates if "/" in row]
    dates = [p.stat().st_mtime for p in Path("/var/lib/apt/lists").glob("*Release") if p.is_file()]
    age = int(time.time()-max(dates)) if dates else None
    return dict(listeners=listeners, required_readers=required_readers(),
                cached_updates=len(records), metadata_age_seconds=age,
                metadata_stale=age is None or not 0 <= age < 7*86400)


def mounts(text, home):
    candidates = []
    for row in text.splitlines():
        left, _, right = row.partition(" - ")
        fields = left.split()
        require(len(fields) >= 6 and right, "Incomplete mount inventory")
        mount = Path(fields[4])
        if mount == home or mount in home.parents:
            candidates.append((len(mount.parts), fields[0], fields[2], right.split()[0]))
        elif home in mount.parents:
            raise ValueError("Resolve nested home mounts before enrollment")
    require(candidates and max(candidates)[3] in ("ext4", "xfs", "btrfs"),
            "Unlock a supported local home on ext4, XFS or Btrfs")
    return max(candidates)[1:]


# This code runs as the account, with no supplementary groups or imported user code.
# O_TMPFILE exercises real opens without reading a document or leaving a pathname.
PROBE = r'''
import errno, os, pathlib, stat, sys
home = pathlib.Path(sys.argv[1])
def directory(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise ValueError()
for path in (home, home/"Documents", home/"Downloads", home/"Desktop"):
    directory(path)
config = home/".config/user-dirs.dirs"
if os.path.lexists(config):
    directory(config.parent)
    st = config.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
        raise ValueError()
    fd = os.open(config, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
    with os.fdopen(fd) as stream:
        text = stream.read(16385)
    if len(text) > 16384:
        raise ValueError()
    for key, folder in (("DOWNLOAD","Downloads"), ("DOCUMENTS","Documents"), ("DESKTOP","Desktop")):
        rows = [s.strip() for s in text.splitlines() if s.strip().startswith("XDG_"+key+"_DIR")]
        if rows and rows != ['XDG_'+key+'_DIR="$HOME/'+folder+'"']:
            raise ValueError()
if sys.argv[2] == "prepare":
    path = home
    for part in (".local", "state", "hearthav"):
        path /= part
        path.mkdir(mode=0o700, exist_ok=True)
        directory(path)
    path.chmod(0o700)
if sys.argv[2] == "probe":
    for path in (home/"Downloads", home/"Desktop", home/"Documents"):
        if not os.access(path, os.W_OK | os.X_OK):
            raise PermissionError()
    flags = os.O_WRONLY | os.O_TMPFILE | os.O_NOFOLLOW
    # A private unnamed file cannot be replaced by another account process.
    # Reopening it for reading must be denied to the enrolled system Python.
    for folder in ("Downloads", "Desktop"):
        fd = os.open(home/folder, flags, 0o600)
        try:
            os.close(os.open("/proc/self/fd/"+str(fd), os.O_RDONLY))
        except PermissionError as exc:
            if exc.errno != errno.EPERM:
                raise
        else:
            raise ValueError()
        finally:
            os.close(fd)
    try:
        os.close(os.open(home/"Documents", flags, 0o600))
    except PermissionError as exc:
        if exc.errno != errno.EPERM:
            raise
    else:
        raise ValueError()
'''


def probe(uid, name, mode):
    account = pwd.getpwuid(uid)
    require(account.pw_name == name and account.pw_dir == "/home/"+name and pwd.getpwnam(name).pw_uid == uid,
            "Account lookup disagrees with the local roster")
    try:
        run("/usr/bin/python3", "-IBS", "-c", PROBE, account.pw_dir, mode,
            user=uid, group=account.pw_gid, extra_groups=[], umask=0o077, timeout=5)
    except subprocess.SubprocessError:
        raise ValueError(f"UID {uid} failed {mode}. Check local home ownership, standard Downloads and "
                         "Documents and Desktop paths, writable storage and interpreter policy") from None


def local_accounts():
    return guard.desktop_accounts(guard.read_file(Path("/etc/passwd"), guard.MAX, 0, 0o644).decode())


def compatibility(doc, accounts):
    require(platform.machine() == "x86_64" and platform.release() == doc["kernel"],
            "Boot the kernel reviewed for this generation")
    release = platform.freedesktop_os_release()
    require(release["ID"]+"-"+release["VERSION_ID"] == doc["distribution"],
            "Use the distribution and version covered by the signed grants")
    require("bpf" in guard.virtual(Path("/sys/kernel/security/lsm")).decode().strip().split(",")
            and Path("/sys/kernel/btf/vmlinux").is_file(), "Enable BPF LSM and a kernel with BTF")
    require(Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "A unified cgroup v2 hierarchy is required")
    props = run(SYSTEMCTL, "show", "hearthd.service", "-p",
                "FileDescriptorStoreMax,NeedDaemonReload,FragmentPath,LoadState").decode()
    values = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
    require(values.get("LoadState") == "loaded" and values.get("NeedDaemonReload") == "no"
            and values.get("FragmentPath") in ("/usr/lib/systemd/system/hearthd.service",
                                               "/lib/systemd/system/hearthd.service")
            and int(values.get("FileDescriptorStoreMax", "0")) >= 512,
            "Reload the packaged service on a systemd build with descriptor retention")
    require(Path("/dev/console").exists() and Path("/usr/lib/systemd/system/rescue.target").exists(),
            "Restore a local console and rescue target before enrollment")
    require(shutil.disk_usage(gen.STATE).free >= gen.RESERVE, "Free recovery space before activation")
    guard.trusted_parent(Path("/"), "home/account", 0)
    table = guard.virtual(Path("/proc/self/mountinfo"), 4 << 20).decode()
    for uid, name in accounts.items():
        mounts(table, Path("/home")/name)
        probe(uid, name, "check")
    package_images(doc)
    report = inventory()
    print(guard.canonical(report), flush=True)
    validate_readers(doc, report["required_readers"])
    require(set(report["listeners"]) <= set(doc["listeners"]), "Unexpected listening service. Review remote access")
    require(not guard.definitions(), "Restore current ClamAV databases before admission")


def validate_readers(doc, required):
    missing = set(required) - {r["path"] for r in doc["readers"]}
    require(not missing, "Add missing interpreter identities to the signed policy: "+", ".join(sorted(missing)))


def verify_installed(info):
    desktop, core = guard.verify(), guard.verify_core()
    require(desktop["ok"] and desktop["manifest"] == info["desktop"] and core.get("unified")
            and not core["failures"] and core["manifest"] == info["core"],
            "Restore both packages from the verified generation before proceeding")


def load(identity, *, full=True):
    require(gen.digest(identity), "Specify the exact staged generation digest")
    folder = gen.STATE/identity
    actual, info = gen.manifest(folder, gen.trust(), time.time(), full=full)
    require(actual == identity, "Staged manifest changed")
    accounts = local_accounts()
    raw = guard.read_file(folder/"policy.json", gen.PAYLOAD["policy.json"], 0, 0o600)
    require(guard.sha(raw) == info["files"]["policy.json"], "Policy changed")
    doc = policy(raw, accounts)
    return info, accounts, doc, configuration(doc, accounts, identity)


def check_services(accounts):
    # Validate loaded identities, sources and drop-ins, including inactive timer
    # services. One call for every account keeps the guard cycle bounded.
    names = {"hearth-managed.service": "", "hearth-managed-early.service": "hearthd"}
    for name in accounts.values():
        names[f"hearthav-verify@{name}.service"] = name
        names[f"hearthav-verify@{name}.timer"] = ""
    output = run(SYSTEMCTL, "show", "--all", "--no-pager", "-p",
                 "Id,LoadState,FragmentPath,DropInPaths,User,NeedDaemonReload,Result", *names).decode()
    seen = set()
    for block in output.strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        unit = props.get("Id", "")
        template = re.sub(r"@[^.]+\.", "@.", unit)
        require(unit in names and unit not in seen and props.get("LoadState") == "loaded"
                and props.get("User", "") == names[unit] and not props.get("DropInPaths")
                and props.get("NeedDaemonReload") == "no" and props.get("FragmentPath") in
                ("/lib/systemd/system/"+template, "/usr/lib/systemd/system/"+template),
                "Review the packaged watchdog and verifier units and any overrides")
        if unit.startswith("hearthav-verify@"):
            require(props.get("Result") == "success", "Inspect the latest verifier result for "+unit)
        seen.add(unit)
    require(seen == names.keys(), "Incomplete verifier unit inventory")
    for name in ("systemd-user-sessions.service", "display-manager.service",
                 "NetworkManager.service", "systemd-networkd.service", "hearthd.service"):
        wanted = "hearth-managed.service" if name in ("systemd-user-sessions.service", "display-manager.service") else "hearth-managed-early.service"
        link = guard.WANTS.parent/(name+".requires")/wanted
        require(link.is_symlink() and link.lstat().st_uid == 0
                and link.resolve(strict=True) == (Path("/usr/lib/systemd/system")/wanted).resolve(strict=True),
                "Restore the managed boot requirements for "+name)


def restart_identity():
    token = run(SYSTEMCTL, "show", "hearthd.service", "-p", "InvocationID", "--value").strip()
    require(re.fullmatch(b"[0-9a-f]{32}", token) and token != b"0"*32, "Missing daemon invocation")
    return token


def live(identity, accounts, doc, info, *, probes):
    health = guard.health()
    require(guard.readiness(health) == "ready" and health.get("manifest") == info["desktop"]
            and health.get("core_manifest") == info["core"] and health.get("core_unified") is True,
            "Wait for the independent guard, every scanner and current definitions")
    expected = {guard.sha(f"hearthav-monitor@{name}.service".encode()) for name in accounts.values()}
    pins = health.get("audit_anchors")
    require(guard.valid_anchors(pins) and pins.keys() == expected, "Missing independent account checkpoints")
    require(guard.managed_roster() == accounts, "Enrollment changed")
    issues = guard.managed_service_issues(accounts, identity)
    require(not issues, "Check scanner and verifier health: "+", ".join(issues))
    if "gate" in doc["configuration"]:
        require(run(SYSTEMCTL, "is-active", "hearth-gate.service") == b"active\n",
                "Check the enrolled execution scanner")
    timers = [u for u in unit_names(accounts) if u.endswith(".timer")]
    timer_states = run(SYSTEMCTL, "is-active", *timers).splitlines()
    require(timer_states == [b"active"]*len(timers), "Start the independent verification timer for every account")
    if probes:
        for uid, name in accounts.items():
            probe(uid, name, "probe")
    _, sep, settings = run(CTL, "settings").partition(b"\n")
    require(sep and guard.sha(settings) == doc["firewall"], "Review the confirmed firewall settings")
    require(run(CTL, "managed-ready", identity, *map(str, accounts)) == b"ready\n",
            "Kernel enforcement could not be confirmed")


def publish(identity):
    with tempfile.TemporaryDirectory(dir=guard.READY.parent) as tmp:
        request = Path(tmp)/"ready"
        gen.write_new(request, (identity+"\n").encode(), 0o644)
        os.replace(request, guard.READY)


def notify(message):
    address = os.environ["NOTIFY_SOCKET"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(message, "\0"+address[1:] if address.startswith("@") else address)


def watch():
    require(os.environ.get("RUNTIME_DIRECTORY") == str(guard.READY.parent), "Use the independent boot service")
    guard.READY.unlink(missing_ok=True)
    admitted = False
    until = time.monotonic()+160
    identity = guard.managed_generation()
    require(identity, "Missing signed enrollment")
    info, accounts, doc, files = load(identity)
    verify_installed(info)
    last_check = 0
    instance = None
    while True:
        try:
            require(guard.managed_generation() == identity and (gen.checkpoint() or {}).get("active") == identity,
                    "Recover the last committed release from the local console")
            require(info["issued"] <= time.time() < info["expires"], "Renew the signed release")
            verify_config(files)
            current = restart_identity()
            if instance and instance != current:
                guard.READY.unlink(missing_ok=True)
                print("Protection service restarted. Checking for gaps before resuming admission.", flush=True)
            deep = not last_check or (instance is not None and instance != current) or time.monotonic()-last_check > 300
            if deep:
                load(identity, full=False)
                compatibility(doc, accounts)
                check_services(accounts)
                last_check = time.monotonic()
            live(identity, accounts, doc, info, probes=not admitted or instance != current)
            require(current == restart_identity() and info["issued"] <= time.time() < info["expires"],
                    "Service or release changed during admission")
            instance = current
            publish(identity)
            if not admitted:
                notify(b"READY=1\nSTATUS=Verified account and kernel protection")
                admitted = True
            notify(b"WATCHDOG=1")
        except ERRORS:
            guard.READY.unlink(missing_ok=True)
            if admitted or time.monotonic() >= until:
                raise
            # Startup can outlast the first monitor or definition check.
        time.sleep(5)


_SYS_RENAMEAT2 = {
    "x86_64": 316,
    "aarch64": 276,
    "riscv64": 276,
    "ppc64le": 357,
}


def _resolve_renameat2():
    """Return a typed renameat2 wrapper, falling back to SYS_renameat2 on musl < 1.2.6."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        nr = _SYS_RENAMEAT2.get(os.uname().machine)
        if nr is None:
            raise OSError(errno.ENOSYS, "Atomic policy publication requires renameat2 support.") from None
        try:
            raw_syscall = libc.syscall
        except AttributeError:
            raise OSError(errno.ENOSYS, "Atomic policy publication requires renameat2 support.") from None
        raw_syscall.argtypes = (
            ctypes.c_long, ctypes.c_int, ctypes.c_char_p,
            ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
        )
        raw_syscall.restype = ctypes.c_long
        return lambda olddirfd, oldpath, newdirfd, newpath, flags: raw_syscall(
            nr, olddirfd, oldpath, newdirfd, newpath, flags
        )
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    return rename


def _policy_publisher(previous=None):
    """Select no-overwrite or exchange before staging, with no replacing fallback."""
    rename = _resolve_renameat2()
    flags = 1 if previous is None else 2  # RENAME_NOREPLACE or RENAME_EXCHANGE

    def publish(candidate):
        if previous is not None:
            guard.trusted_parent(Path("/"), "etc/hearthd/managed", 0)
            require(os.path.samestat(previous, CONFIG.lstat()), "Policy directory changed during recovery")
        if rename(-100, os.fsencode(candidate), -100, os.fsencode(CONFIG), flags):
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))

    return publish


def prepare(files, accounts):
    """Only initialize an empty guest. Never replace another controller or existing policy."""
    require(not os.path.lexists(CONFIG), "Review existing /etc/hearthd. Automatic overwrite refused")
    publish_policy = _policy_publisher()
    require(not run("/usr/sbin/nft", "list", "tables").strip(),
            "Review firewall ownership. Fresh preparation expects an empty guest ruleset")
    for uid, name in accounts.items():
        probe(uid, name, "prepare")
    with tempfile.TemporaryDirectory(dir=CONFIG.parent) as tmp:
        folder = Path(tmp)/"hearthd"
        folder.mkdir()
        for name, data in files.items():
            if name != "managed":
                gen.write_new(folder/name, data, 0o644)
        folder.chmod(0o755)
        gen.sync_dir(folder)
        publish_policy(folder)
        gen.sync_dir(CONFIG.parent)


def enroll(identity, accounts, files, doc):
    # Check the confirmed trial before changing the activation marker.
    verify_config({k: v for k, v in files.items() if k != "managed"})
    # A power loss can leave only the enabled barriers. Only a fresh
    # unmarked live trial is eligible to complete that interrupted step.
    existing = guard.managed_generation() if os.path.lexists(guard.MANAGED) else None
    if existing:
        require(existing == identity, "An existing enrollment needs a reviewed upgrade")
    else:
        require(run(CTL, "managed-trial", *map(str, accounts)) == b"ready\n",
                "The guarded trial must confirm all accounts and a restrictive firewall")
    for uid, name in accounts.items():
        probe(uid, name, "prepare")
    _, sep, settings = run(CTL, "settings").partition(b"\n")
    require(sep and guard.sha(settings) == doc["firewall"], "Confirm the signed firewall settings first")
    # Arm both barriers for the next boot before creating the marker. The
    # units fail closed if enrollment is interrupted before the checkpoint.
    run(SYSTEMCTL, "enable", "hearth-managed.service", "hearth-managed-early.service", timeout=30)
    if not existing:
        with tempfile.TemporaryDirectory(dir=CONFIG) as tmp:
            staged = Path(tmp)/"managed"
            gen.write_new(staged, files["managed"], 0o644)
            os.replace(staged, guard.MANAGED)
        gen.sync_dir(CONFIG)
    # On a later failure leave the marker in place. Never silently weaken an enrollment.
    run(SYSTEMCTL, "enable", "hearthd.service", "hearthav-guard.service", "clamav-freshclam.service",
        *unit_names(accounts), timeout=45)
    run(SYSTEMCTL, "restart", "hearthd.service", timeout=150)
    run(SYSTEMCTL, "start", "hearthav-guard.service", "clamav-freshclam.service", *unit_names(accounts), timeout=60)


def repair(files):
    """Console-only policy exchange. Preserve the old tree, including local evidence."""
    for unit in ("hearth-managed.service", "hearthd.service", "systemd-user-sessions.service"):
        state = run(SYSTEMCTL, "show", "-p", "ActiveState", "--value", unit).strip()
        require(state in (b"inactive", b"failed"), "Enter local rescue mode before policy recovery")
    require(not os.path.lexists(guard.READY), "Wait for the watchdog lease to be withdrawn")
    guard.trusted_parent(Path("/"), "etc/hearthd", 0)
    try:
        previous = CONFIG.lstat()
    except FileNotFoundError:
        previous = None
    else:
        guard.trusted_parent(Path("/"), "etc/hearthd/managed", 0)
    publish_policy = _policy_publisher(previous)
    # No automatic cleanup after the exchange. The old tree can contain
    # independent approvals and evidence needed for a subsequent repair.
    backup = Path(tempfile.mkdtemp(prefix=".hearth-recovery-", dir=CONFIG.parent))
    candidate = backup/"hearthd"
    candidate.mkdir()
    for name, data in files.items():
        gen.write_new(candidate/name, data, 0o644)
        require(guard.read_file(candidate/name, 4096) == data, "Damaged staged policy")
    candidate.chmod(0o755)
    gen.sync_dir(candidate)
    gen.sync_dir(backup)
    publish_policy(candidate)
    if previous is not None:
        gen.sync_dir(backup)
        print("Previous policy preserved in", backup)
    gen.sync_dir(CONFIG.parent)
    print("Restored signed policy. Keep ordinary sessions closed until live checks pass.")


def authorize(old, identity, info, permit):
    keys = gen.trust()
    require(gen.manifest(gen.STATE/identity, keys, time.time(), full=False) == (identity, info),
            "Release changed during verification")
    return gen.transition(old, identity, info, keys, time.time(), permit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("inventory")
    sub.add_parser("watch")
    sub.add_parser("check")
    sub.add_parser("recover", help="verify the last committed bundle without the daemon")
    sub.add_parser("stage").add_argument("bundle", type=Path)
    for action in ("preflight", "prepare", "enroll", "commit", "repair-policy"):
        p = sub.add_parser(action)
        p.add_argument("identity")
        if action in ("preflight", "commit", "repair-policy"):
            p.add_argument("--rollback", type=Path, help="separately signed authorization with adjacent .sig")
    args = parser.parse_args()
    require(os.geteuid() == os.getuid() == 0 and Path(__file__).resolve() == Path("/usr/lib/hearthav/managed.py"),
            "Use the verified system copy as the guest administrator")
    os.umask(0o077)
    if args.action == "inventory":
        print(guard.canonical(inventory()))
        return
    guard.trusted_parent(Path("/"), "var/lib/hearth-managed", 0)
    gen.STATE.mkdir(mode=0o700, exist_ok=True)
    guard.trusted_parent(Path("/"), "var/lib/hearth-managed/checkpoint", 0)
    if args.action == "watch":
        return watch()
    with (gen.STATE/"transaction.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "stage":
            identity, info = gen.stage(args.bundle, gen.STATE, gen.trust(), time.time())
            print("Verified staged generation", identity, "serial", info["serial"])
            return
        old = gen.checkpoint()
        identity = getattr(args, "identity", (old or {}).get("active"))
        if args.action == "recover":
            require(gen.digest(identity), "No committed release. Use trusted recovery media")
            folder = gen.STATE/identity
            require(gen.manifest(folder, gen.trust(), time.time())[0] == identity, "Damaged recovery generation")
            print("Verified offline recovery directory", folder)
            return
        info, accounts, doc, files = load(identity)
        permit = None
        if getattr(args, "rollback", None):
            permit = (guard.read_file(args.rollback, 1024), guard.read_file(Path(str(args.rollback)+".sig"), 64))
        gen.transition(old, identity, info, gen.trust(), time.time(), permit)
        compatibility(doc, accounts)
        if args.action == "preflight":
            return
        verify_installed(info)
        if args.action == "repair-policy":
            require(old, "Initial enrollment requires a verified trial")
            authorize(old, identity, info, permit)
            return repair(files)
        if args.action == "prepare":
            return prepare(files, accounts)
        if args.action == "enroll":
            return enroll(identity, accounts, files, doc)
        verify_config(files)
        check_services(accounts)
        current = restart_identity()
        live(identity, accounts, doc, info, probes=True)
        require(current == restart_identity(), "Repeat probes after service replacement")
        if args.action == "commit":
            # Recheck release trust, wall clock and any short-lived emergency permit after probes.
            gen.commit(authorize(old, identity, info, permit))
            run(SYSTEMCTL, "start", "hearth-managed.service", timeout=210)
        require(guard.managed_lease(identity), "Check the independent boot service and retry the generation")
        print("Verified generation", identity, "for", len(accounts), "accounts")


if __name__ == "__main__":
    try:
        main()
    except ERRORS as exc:
        raise SystemExit("Managed checks failed. Keep the local recovery console available. "+str(exc))
