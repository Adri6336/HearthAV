#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Single-account installation. Only OS utilities are ever invoked through sudo."""
import argparse
from dataclasses import dataclass
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time

if os.geteuid() == 0 or os.getuid() != os.geteuid():
    raise SystemExit("Run the installer under your normal desktop account, without sudo.")
if sys.version_info < (3, 10):
    raise SystemExit("The system installer needs Python 3.10 or newer.")
sys.dont_write_bytecode = True
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent if _HERE.name == "packaging" and (_HERE.parent / "hearthav").is_file() else _HERE
for _p in (_ROOT, _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
if (_ROOT / "src").is_dir():
    for _sub in sorted((_ROOT / "src").iterdir()):
        if _sub.is_dir() and str(_sub) not in sys.path:
            sys.path.insert(0, str(_sub))
import guard
import package
import voices
from freshclam_status import SYSTEMCTL, UPDATER, TIMER, ONCE, read_units

ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C"}
GUARD = "hearthav-guard.service"
IDENTITY = "hearthav-verify"
RELAY = "hearthav-notify.service"
INSPECTOR = "hearthav-bash-inspector.service"
LEGACY = "30728ba1ddc87956b170b7d5fe71c88a0b6863cdbadf72b81d95a5e10543761b"
COMMAND = "/usr/bin/hearthav"
GUIDED_RECEIPT = Path("/etc/hearthd/desktop.json")


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def account(user):
    name = user.pw_name
    home = Path(user.pw_dir)
    require(guard.USER_UID_MIN <= user.pw_uid <= guard.USER_UID_MAX and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", name)
            and home == Path("/home")/name, "Expected a regular desktop account with /home/username.")
    return home, f"hearthav-monitor@{name}.service"


def run(*args, check=True):
    result = subprocess.run(args, check=check, cwd="/", env=ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=30)
    return result.stdout.strip()


def session(*args, check=True):
    return subprocess.run([SYSTEMCTL, "--user", "--no-pager", *args], check=check,
                          cwd="/", timeout=60, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def admin(program, *args, data=None, discard=False):
    require(program in ("mktemp", "tee", "sha256sum", "dpkg", "unlink", "rmdir", "systemctl", "systemd-sysusers"),
            "Unexpected administrative command")
    command = ["/usr/bin/"+program, *args]
    print("Administrative action", " ".join(command), flush=True)
    result = subprocess.run(["/usr/bin/sudo", "-n", "--", *command], cwd="/", env=ENV, check=True,
                            input=data if data is not None else b"",
                            stdout=subprocess.DEVNULL if discard else subprocess.PIPE)
    return (result.stdout or b"").decode("ascii").strip()


def trusted_package(expected):
    require(isinstance(expected, str) and re.fullmatch("[0-9a-f]{64}", expected),
            "Supply --sha256 with a trusted package SHA-256 from the release.")
    blob = guard.read_file(package.PACKAGE, package.MAX_PACKAGE_BYTES)
    require(guard.sha(blob) == expected, "Checksum mismatch. No installation attempted.")
    package.validate(blob)
    return blob


def staged_install(blob):
    folder = admin("mktemp", "-d", "/run/hearthav-install.XXXXXXXXXX")
    require(re.fullmatch(r"/run/hearthav-install\.[a-zA-Z0-9]{10}", folder), "Unexpected staging directory.")
    dest = folder+"/hearthav.deb"
    try:
        admin("tee", dest, data=blob, discard=True)
        require(admin("sha256sum", "--", dest) == guard.sha(blob)+"  "+dest, "Staging checksum mismatch.")
        # Definition updates can delay the initial preflight by several minutes.
        check_gates_stopped()
        admin("dpkg", "--install", dest, discard=True)
    finally:
        try:
            admin("unlink", "--", dest)
        finally:
            admin("rmdir", "--", folder)


def dependencies():
    import portable

    info = portable.scanner_platform()
    if problem := portable.platform_problem(info, require_probe=False):
        raise ValueError(problem)
    # A restricted caller may differ from the boot service. Preserve its
    # own startup checks when only the ABI query was inconclusive.
    if info["landlock_abi"] is None:
        print(portable.UNCONFIRMED_ABI, file=sys.stderr)
    for advice in portable.runtime_advice(portable.runtime_snapshot()):
        print(advice, file=sys.stderr)
    require(run("/usr/bin/dpkg", "--print-architecture") == package.ARCH, "Requires a matching native package.")
    missing = []
    for name, version in package.DEPENDENCIES.items():
        actual = version_of(name)
        if not actual:
            missing.append(name)
        elif version:
            try:
                run("/usr/bin/dpkg", "--compare-versions", actual, "ge", version)
            except subprocess.CalledProcessError:
                missing.append(name+" >= "+version)
    require(not missing, "Install or update these APT packages first: "+", ".join(missing))
    require(not Path("/etc/cron.d/clamav-freshclam").exists(),
            "This installer expects the FreshClam systemd updater. Review the existing cron setup.")


def version_of(name):
    candidates = [part.strip() for part in name.split("|")]
    if len(candidates) == 1:
        alts = package.package_alternates(candidates[0])
        candidates = [candidates[0], *[alt for alt in alts if alt != candidates[0]]]
    for candidate in candidates:
        line = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", candidate, check=False)
        if line.startswith("installed "):
            return line[10:]
    return None


def directory(path, uid):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o022,
            "Expected a real owner-controlled directory without group or other write permission.")


def state_folder(home, uid, *, create=True):
    directory(home.parent, 0)
    directory(home, uid)
    path = home
    for part in (".local", "state", "hearthav"):
        path /= part
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        directory(path, uid)
    if create:
        path.chmod(0o700)
    return path


@dataclass(frozen=True)
class LegacyLayout:
    home: Path
    link: Path
    unit: Path
    desktop: Path
    target: str | None
    contents: tuple[bytes | None, ...]


def legacy_layout(home):
    guided = (GUIDED_RECEIPT, home/".local/share/hearthav-desktop",
              home/".config/systemd/user/hearthav-desktop.service",
              home/".local/share/applications/hearthav-desktop.desktop")
    require(not any(os.path.lexists(path) for path in guided),
            "A guided desktop installation is present. Review it before installing the system package.")
    link = home/".local/bin/hearthav"
    unit = home/".config/systemd/user/hearthav.service"
    desktop = home/".local/share/applications/hearthav.desktop"
    old = home/".local/lib/hearthav"
    for path in (unit, desktop, link):
        require(path.parent.resolve() == path.parent, "Review linked legacy directories before migrating.")
    target = None
    if link.is_symlink():
        target = os.readlink(link)
        require(target == COMMAND or (target == str(old/"hearthav") and (old/".hearthav-install").is_file()),
                "A different user launcher exists. Resolve the conflict before installation.")
    else:
        require(not os.path.lexists(link), "A different user command shadows the system command.")
    contents = []
    for path in (unit, desktop):
        content = None
        if os.path.lexists(path):
            content = guard.read_file(path, 8192)
            require((path == unit and guard.sha(content) == LEGACY) or
                    (path == desktop and b"Exec="+os.fsencode(link)+b" gui" in content.splitlines()),
                    "Unrecognized legacy service or launcher. Review it before installation.")
            require(not os.path.lexists(str(path)+".v1-disabled"), "Legacy backup path already exists.")
        contents.append(content)
    return LegacyLayout(home, link, unit, desktop, target, tuple(contents))


def migrate(layout):
    require(legacy_layout(layout.home) == layout, "The previous installation changed. Review it before migrating.")
    link, unit, desktop = layout.link, layout.unit, layout.desktop
    if unit.exists():
        session("disable", "--now", unit.name)
    for path in (unit, desktop):
        if path.exists():
            backup = str(path)+".v1-disabled"
            os.link(path, backup, follow_symlinks=False)
            path.unlink()
    if link.is_symlink() and os.readlink(link) != COMMAND:
        temp = link.with_name(".hearthav-migrate-"+os.urandom(12).hex())
        temp.symlink_to(COMMAND)
        os.replace(temp, link)
    session("daemon-reload")


def check_prefixes():
    for name in (*guard.SOURCES, *guard.LINKS, guard.MANIFEST):
        try:
            guard.trusted_parent(Path("/"), name, 0)
        except FileNotFoundError:
            continue  # The missing suffix is created by dpkg below the trusted prefix.


def guard_identity(*, allow_missing, identity=IDENTITY, description="HearthAV integrity service"):
    # Do not give the guard an existing interactive or otherwise privileged account.
    try:
        account = pwd.getpwnam(identity)
    except KeyError:
        account = None
    try:
        group = grp.getgrnam(identity)
    except KeyError:
        group = None
    if allow_missing and account is None and group is None:
        return
    require(account is not None and group is not None and
            0 < account.pw_uid < 1000 and 0 < account.pw_gid < 1000 and
            account.pw_gecos == description and account.pw_dir == "/nonexistent" and
            account.pw_shell == "/usr/sbin/nologin" and account.pw_gid == group.gr_gid and
            not group.gr_mem and set(os.getgrouplist(identity, account.pw_gid)) == {group.gr_gid},
            "Missing or conflicting service identity. Review the "+identity+" user and group.")


def check_gates_stopped():
    """Discover even transient or manually started gates from an older edition."""
    common = (SYSTEMCTL, "--system", "--no-pager", "--no-legend", "--full", "--plain")
    pattern = "hearthav-lsm@*.service"
    # systemd 249 exits 1 if no unit file matches a name filter. Enumerate
    # enabled files first so a failed query still stops maintenance.
    for line in run(*common, "--state=enabled,enabled-runtime", "list-unit-files").splitlines():
        fields = line.split()
        require(len(fields) >= 2 and fields[1] in ("enabled", "enabled-runtime"),
                "Could not determine which system units are enabled.")
        require(fields[0] != guard.EXEC_GATE and not fields[0].startswith("hearthav-lsm@"),
                "Disable and stop all HearthAV execution gate and LSM units before maintenance.")
    # Never use a returned name as a command argument. An unreadable manager
    # or ambiguous result must not be mistaken for a detached file-open gate.
    for line in run(*common, "--all", "list-units", guard.EXEC_GATE, pattern).splitlines():
        fields = line.split(None, 4)
        require(len(fields) >= 4 and (fields[0] == guard.EXEC_GATE or fields[0].startswith("hearthav-lsm@"))
                and fields[2] in ("inactive", "failed") and fields[3] in ("dead", "failed"),
                "Stop all HearthAV execution gate and LSM units and check their state before maintenance.")


def inventory(monitor, installed):
    require(guard.managed_generation() is None,
            "Use the signed managed recovery workflow for this computer. No services were changed.")
    check_prefixes()
    enabled = {p.name for p in guard.WANTS.iterdir() if p.name.startswith("hearthav-")}
    others = {name for name in enabled if name.startswith("hearthav-monitor@") and name != monitor}
    # The incoming package can be the standard build even when the installed
    # package includes the optional gate. Check both editions before removal.
    known = guard.optional_units(monitor)
    known["lsm"] = monitor.replace("monitor@", "lsm@", 1)
    known["exec_gate"] = guard.EXEC_GATE
    for role, optional in known.items():
        others.update(name for name in enabled if name.startswith(f"hearthav-{role}@") and name != optional)
        require(optional not in enabled and
                run(SYSTEMCTL, "is-active", optional, check=False) in ("inactive", "failed", "unknown"),
                "Disable and stop the optional "+optional+" before maintenance.")
    require(not others, "Another boot scanner is enabled. This installer manages one account per machine.")
    check_gates_stopped()
    for suffix in ("preinst", "postinst", "prerm", "postrm", "triggers", "config"):
        require(not os.path.lexists("/var/lib/dpkg/info/hearthav."+suffix),
                "Unexpected existing package scripts. Review with the system administrator.")
    guard_identity(allow_missing=True)
    guard_identity(allow_missing=True, identity="hearthav-shield", description="HearthAV execution policy")
    require(installed in (None, "2.0.0", "2.0.1", "2.1.0", "2.1.1", "2.2.0", "2.2.1",
                          "3.0.0", "4.0.0", "4.1.0~rc2~dev5.2", "4.1.0~rc2~dev6.0",
                          "4.1.0~rc2~dev6.1", "4.1.0~rc2~dev6.2", "4.1.0~rc2~dev6.3",
                          "4.1.0~rc2~dev6.4", "4.1.0~rc2~dev6.4.1", "4.1.0~rc2~dev6.4.2",
                          "4.1.0~rc2~dev6.4.3", "4.1.0~rc2~dev6.4.4", guard.RELEASE),
            "Different system package version. Review migration first.")
    if installed is None:
        for folder in ("/usr/lib/hearthav", "/usr/share/hearthav", "/"+guard.LSM_LIB, "/"+guard.SESSION_DIR):
            if os.path.lexists(folder):
                directory(Path(folder), 0)
                require(not any(Path(folder).iterdir()), "Unexpected files in the system installation directory.")
        for name in (*guard.SOURCES, *guard.LINKS, guard.MANIFEST, guard.SESSION_COMMAND,
                     guard.EXEC_UNIT, guard.SITE_FILE, "usr/lib/systemd/system/hearthav-lsm@.service"):
            require(not os.path.lexists("/"+name), "A system installation path already exists.")
        # DynamicUser leaves this root-owned reference behind on package removal.
        checkpoint = Path("/var/lib/hearthav-guard")
        if os.path.lexists(checkpoint):
            require(checkpoint.is_symlink() and checkpoint.lstat().st_uid == 0 and
                    os.readlink(checkpoint) in ("private/hearthav-guard", "/var/lib/private/hearthav-guard"),
                    "Unexpected guard state directory. Inspect before installing.")
        require(not os.path.lexists("/run/hearthav-guard"), "Existing guard runtime directory.")


def check_units(monitor, verified_files=None, *, updater=UPDATER):
    units = [(updater, updater)]
    optional = {}
    if monitor:
        units.extend(((GUARD, GUARD), (monitor, "hearthav-monitor@.service")))
        optional = {unit: role for role, unit in guard.optional_units(monitor).items()}
        units.extend((unit, f"hearthav-{role}@.service") for unit, role in optional.items())
        if guard.SYSTEM:
            optional[guard.EXEC_GATE] = "exec_gate"
            units.append((guard.EXEC_GATE, guard.EXEC_GATE))
    for name, fragment in units:
        output = run(SYSTEMCTL, "--system", "--no-pager", "show",
                     "-p", "LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,"
                     "NeedDaemonReload,"+guard.OPTIONAL_PROPERTIES, name)
        props = dict(row.split("=",1) for row in output.splitlines() if "=" in row)
        require(props.get("LoadState") == "loaded" and not props.get("DropInPaths")
                and props.get("NeedDaemonReload") == "no" and props.get("FragmentPath") in
                ("/lib/systemd/system/"+fragment, "/usr/lib/systemd/system/"+fragment),
                "Unexpected effective unit, override or mask. Inspect systemctl cat "+name)
        if name in optional:
            # systemd 249 reports the runtime watchdog as infinity before
            # first start. Only a disabled, stopped unit can use its verified
            # package setting instead. Never relax the runtime guard checks.
            if (props.get("WatchdogUSec") == "infinity" and props.get("UnitFileState") == "disabled"
                    and props.get("ActiveState") == "inactive" and props.get("SubState") == "dead"):
                data = guard.read_file(Path(props["FragmentPath"]), 65536, 0, 0o644)
                require(verified_files and data == verified_files.get("usr/lib/systemd/system/"+fragment),
                        "Unexpected service file. Inspect systemctl cat "+name)
                settings = re.findall(rb"^WatchdogSec=(.*)$", data, re.MULTILINE)
                require(len(settings) == 1 and re.fullmatch(rb"[1-9][0-9]*s", settings[0]),
                        "Expected a finite service watchdog. Inspect systemctl cat "+name)
                props["WatchdogUSec"] = settings[0].decode("ascii")
            require(not guard.optional_issues(optional[name], props),
                    "Unexpected service identity or readiness settings. Inspect systemctl cat "+name)


def check_update_schedule():
    # Accept either the FreshClam daemon alone OR Debian 13's timer-only schedule
    # (clamav-freshclam-once.timer) when the daemon is disabled/inactive.
    # Reject competing daemon + timer/oneshot schedules that fight over the log lock.
    units = read_units()
    daemon, timer, once = units[UPDATER], units[TIMER], units[ONCE]
    if daemon.available and not (timer.enabled or timer.active) and not (once.enabled or once.active):
        return "daemon"
    if (timer.available and timer.enabled and not daemon.enabled and not daemon.active
            and not once.enabled):
        return "timer"
    raise ValueError("This installation requires a single non-competing FreshClam updater "
                     "(daemon or clamav-freshclam-once.timer). Review other FreshClam update jobs before continuing.")


def prepare_definitions():
    """Use the distribution updater once. Never start a competing downloader."""
    mode = check_update_schedule()
    updater = TIMER if mode == "timer" else UPDATER
    if updater == UPDATER:
        check_units(None)
    else:
        check_units(None, updater=updater)
    admin("systemctl", "enable", "--now", updater)
    for attempt in range(121):
        problems = guard.definitions()
        if not problems:
            require(check_update_schedule() == mode, "FreshClam schedule changed during setup.")
            require(run(SYSTEMCTL, "is-active", updater) == "active", "FreshClam is inactive.")
            receipt("definitions_present")
            return
        if attempt % 6 == 0:
            require(run(SYSTEMCTL, "is-active", updater, check=False) == "active",
                    "FreshClam stopped. Check its journal before retrying.")
            print("Waiting for FreshClam", attempt*5, "seconds elapsed.", ", ".join(problems), flush=True)
        if attempt < 120:
            time.sleep(5)
    raise ValueError("FreshClam databases still missing or stale after ten minutes. "
                     "Inspect the updater journal. No HearthAV package was installed by this attempt.")


def check_trap_owner(monitor, installed):
    require(installed and run(SYSTEMCTL, "is-active", monitor, check=False) == "active",
            "Close the foreground HearthAV monitor before maintaining the system package.")


def restart_monitor(monitor, home):
    """Prepare traps without triggering the previous monitor's file watches."""
    import deception

    def prepare():
        # The boot monitor has read-only access to the rest of the home.
        try:
            deception.provision(home, state_folder(home, os.getuid(), create=False), boot_service=True)
        except deception.MonitorActive:
            raise
        except (OSError, ValueError):
            receipt("decoys_incomplete")

    try:
        prepare()
    except deception.MonitorActive:
        # At this point the installed unit and package have been verified.
        # Stop only this account's service, immediately before its restart.
        check_trap_owner(monitor, True)
        try:
            admin("systemctl", "stop", monitor)
            prepare()
        finally:
            admin("systemctl", "restart", GUARD, monitor)
    else:
        admin("systemctl", "restart", GUARD, monitor)


def quiesce_services(monitor, installed):
    """Stop active guard and monitor before dpkg unpacks to prevent mid-install alarms."""
    if installed is None:
        return []
    stopped = []
    for unit in (GUARD, monitor):
        state = run(SYSTEMCTL, "is-active", unit, check=False)
        if state in ("active", "activating", "reloading"):
            stopped.append(unit)
    if stopped:
        admin("systemctl", "stop", *stopped)
    return stopped


def read_prior_manifest(installed):
    """Read the installed package manifest digest before an authorized same-version rebuild."""
    if installed != guard.RELEASE:
        return None
    manifest_path = Path("/" + guard.MANIFEST)
    try:
        return guard.sha(guard.read_file(manifest_path, 65536, 0, 0o644))
    except (OSError, ValueError):
        return None


def authorize_rebuild_transition(before, after):
    """Publish a root-owned, time-bounded transition record for same-version rebuilds."""
    if not before or not after or before == after:
        return
    transition = "/" + guard.PKG_TRANSITION
    now = int(time.clock_gettime(time.CLOCK_BOOTTIME))
    record = f"{before} {after} {now} {now + 120}\n".encode("ascii")
    if os.path.lexists(transition):
        admin("unlink", "--", transition)
    old_umask = os.umask(0o022)
    try:
        admin("tee", transition, data=record, discard=True)
    finally:
        os.umask(old_umask)


def activate(monitor, layout, prior_manifest=None):
    files = package.files()[0]
    expected = guard.sha(files[guard.MANIFEST])
    check = guard.verify()
    require(check["ok"] and check["manifest"] == expected, "Installed file verification failed.")
    if prior_manifest and prior_manifest != expected:
        authorize_rebuild_transition(prior_manifest, expected)
    # Ubuntu 22.04's system bus can reject a transient UID during authentication.
    # Process only our verified root-owned sysusers file, never a caller-supplied path.
    admin("systemd-sysusers", "/"+guard.SYSUSERS)
    guard_identity(allow_missing=False)
    guard_identity(allow_missing=False, identity="hearthav-shield", description="HearthAV execution policy")
    receipt("guard_identity_checked")
    admin("systemctl", "daemon-reload")
    updater = UPDATER
    try:
        if run(SYSTEMCTL, "is-active", UPDATER) != "active":
            updater = TIMER if check_update_schedule() == "timer" else UPDATER
    except (OSError, subprocess.SubprocessError, ValueError):
        try:
            updater = TIMER if check_update_schedule() == "timer" else UPDATER
        except (OSError, subprocess.SubprocessError, ValueError):
            updater = UPDATER
    if updater == UPDATER:
        check_units(monitor, files)
    else:
        check_units(monitor, files, updater=updater)
    require(run(SYSTEMCTL, "is-active", updater) == "active", "FreshClam is inactive.")
    admin("systemctl", "enable", GUARD, monitor)
    migrate(layout)
    restart_monitor(monitor, layout.home)
    relay = session("show", "-p", "FragmentPath,DropInPaths", RELAY)
    user_unit = dict(line.split("=", 1) for line in relay.splitlines() if "=" in line)
    require(user_unit.get("FragmentPath") in ("/usr/lib/systemd/user/"+RELAY, "/lib/systemd/user/"+RELAY)
            and not user_unit.get("DropInPaths"),
            "Unexpected user relay configuration. Review systemctl --user cat "+RELAY)
    session("restart", RELAY)
    for name in (GUARD, monitor, updater):
        require(run(SYSTEMCTL, "is-enabled", name) == "enabled" and
                run(SYSTEMCTL, "is-active", name) == "active", "Service not active and enabled.")
    require(session("is-active", RELAY) == "active", "The desktop alert relay did not start.")


def remove(monitor, home):
    check_gates_stopped()
    session("stop", RELAY, INSPECTOR)
    admin("systemctl", "disable", "--now", monitor, GUARD)
    check_gates_stopped()
    admin("dpkg", "--remove", "hearthav", discard=True)
    admin("systemctl", "daemon-reload")
    session("daemon-reload")
    link = home/".local/bin/hearthav"
    if link.parent.resolve() == link.parent and link.is_symlink() and os.readlink(link) == COMMAND:
        link.unlink()
    try:
        import deception
        deception.cleanup(state_folder(home, os.getuid(), create=False))
    except (OSError, ValueError):
        print("Could not check the generated decoys. Review them before removing any files.", file=sys.stderr)
    print("HearthAV removed. User history, quarantine, guard account and checkpoint, and FreshClam were preserved.")


def receipt(event, **fields):
    line = guard.canonical(dict(event=event, version=guard.RELEASE, uid=os.getuid(), time=int(time.time()), **fields))
    print(line, flush=True)
    try:
        subprocess.run(["/usr/bin/logger", "-t", "hearthav-installer", "--", line],
                       env=ENV, cwd="/", timeout=5, check=True)
    except (OSError, subprocess.SubprocessError):
        print("Could not send installation receipt to the local journal.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["install", "remove"])
    parser.add_argument("--sha256")
    args = parser.parse_args()
    os.umask(0o077)
    user = pwd.getpwuid(os.getuid())
    home, monitor = account(user)
    require(Path.home() == home and Path("/run/systemd/system").is_dir(), "Expected a local systemd desktop.")
    session("is-active", "default.target")
    installed = version_of("hearthav")
    inventory(monitor, installed)
    if args.operation == "install":
        blob = trusted_package(args.sha256)
        if guard.SESSION:
            profile = package.files()[0][guard.LIB+"/"+guard.SESSION_PROFILE]
            require(package.session_account(profile) == user.pw_name,
                    "The optional profile must match the enrolled account.")
        dependencies()
        layout = legacy_layout(home)
        import deception
        state = state_folder(home, user.pw_uid)
        if deception.inventory_busy(state):
            check_trap_owner(monitor, installed)
        receipt("install_verified", package_sha256=guard.sha(blob))
        print("Installing system files and enabling the boot scanner, guard, FreshClam and desktop relay.")
    else:
        require(installed is not None and not args.sha256, "Expected a managed HearthAV installation.")
        receipt("remove_requested")
        print("Stopping HearthAV and removing the system package. Private security history stays in place.")
    subprocess.run(["/usr/bin/sudo", "-v"], check=True, cwd="/", env=ENV)
    try:
        if args.operation == "remove":
            remove(monitor, home)
            receipt("removed")
            return
        prepare_definitions()
        # FreshClam may outlive sudo's cached credentials. Revalidate at
        # this boundary, before staging anything or passing data to sudo -n.
        subprocess.run(["/usr/bin/sudo", "-v"], check=True, cwd="/", env=ENV)
        require(legacy_layout(home) == layout, "The previous installation changed. Review it before installing.")
        prior_manifest = read_prior_manifest(installed)
        stopped = quiesce_services(monitor, installed)
        try:
            staged_install(blob)
        except BaseException:
            if stopped:
                try:
                    admin("systemctl", "start", *stopped)
                except (OSError, subprocess.SubprocessError):
                    pass
            raise
        receipt("package_installed", package_sha256=guard.sha(blob))
        if prior_manifest is not None:
            activate(monitor, layout, prior_manifest=prior_manifest)
        else:
            activate(monitor, layout)
    finally:
        subprocess.run(["/usr/bin/sudo", "-k"], cwd="/", env=ENV, check=False)
    print("Checking startup and signature loading. This may take a few minutes.", flush=True)
    for _ in range(90):
        time.sleep(2)
        status = guard.health()
        if (status.get("healthy") and status.get("unit_checks_pending") is False and
                subprocess.run([COMMAND, "status"], cwd="/", env={**ENV, "HOME":str(home)},
                               stdout=subprocess.DEVNULL, timeout=15).returncode == 0):
            receipt("health_checked", manifest=status["manifest"])
            print("HearthAV is running. Inspect /usr/bin/hearthav audit security and review any alerts.")
            try:
                import setup_plan
                print("\n" + setup_plan.support_text(clickable=setup_plan.terminal_links_ok(sys.stdout)), flush=True)
            except ImportError:
                pass
            if installed is None:
                voices.play("install-ready")
            return
    raise ValueError("Health checks did not pass within three minutes. Inspect the guard and monitor journals.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        receipt("stopped", error_type=type(exc).__name__)
        print("Installation or removal stopped.", str(exc), file=sys.stderr)
        raise SystemExit("Check package and service status before relying on protection. See SECURITY.md.")
