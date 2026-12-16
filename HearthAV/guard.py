#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integrity checker. No imports from the monitored application."""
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

RELEASE = "2.1.1"
SYSUSERS = "usr/lib/sysusers.d/hearthav.conf"
LIB = "usr/lib/hearthav"
MANIFEST = "usr/share/hearthav/integrity.json"
RUNTIME = Path("/run/hearthav-guard/health.json")
PERSIST = Path("/var/lib/hearthav-guard/checkpoint.json")
WANTS = Path("/etc/systemd/system/multi-user.target.wants")
SOURCES = {f"{LIB}/{name}": name for name in (
    "guard.py", "notify.py", "hearthav", "hearth-engine", "decisions.py", "audit.py",
    "audit_mcp.py", "events.py", "behavior.py", "monitor.py", "scanner.py", "vault.py",
    "desktop.py", "ledger.py")}
SOURCES.update({
    SYSUSERS: "system/hearthav.conf",
    "usr/lib/systemd/system/hearthav-guard.service": "system/hearthav-guard.service",
    "usr/lib/systemd/system/hearthav-monitor@.service": "system/hearthav-monitor@.service",
    "usr/lib/systemd/user/hearthav-notify.service": "system/hearthav-notify.service",
    "usr/share/applications/hearthav.desktop": "system/hearthav.desktop",
    "usr/share/doc/hearthav/copyright": "LICENSE",
})
LINKS = {"usr/bin/hearthav": "../lib/hearthav/hearthav",
         "usr/lib/systemd/user/graphical-session.target.wants/hearthav-notify.service":
             "../hearthav-notify.service"}
EXEC = {LIB+"/hearthav", LIB+"/hearth-engine"}
ORIGINAL_WATCH = ("etc/ld.so.preload", "etc/crontab", "etc/cron.d", "etc/xdg/autostart", "etc/profile.d",
         "etc/systemd/system", "etc/systemd/user", "etc/pam.d", "etc/ssh/sshd_config",
         "etc/ssh/sshd_config.d", "etc/sudoers", "etc/sudoers.d", "etc/polkit-1/rules.d")
WATCH = ORIGINAL_WATCH + ("etc/modules-load.d", "etc/modprobe.d", "etc/udev/rules.d", "etc/ld.so.conf.d",
         "etc/systemd/system-generators", "etc/systemd/user-generators", "etc/apt/apt.conf.d",
         "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly",
         "etc/NetworkManager/dispatcher.d", "etc/dbus-1/system.d", "etc/clamav")
SENSITIVE = ("etc/ld.so.preload", "etc/pam.d", "etc/sudoers", "etc/sudoers.d",
             "etc/systemd/system-generators", "etc/systemd/user-generators", "etc/modprobe.d",
             "etc/modules-load.d", "etc/udev/rules.d", "etc/clamav/freshclam.conf",
             "etc/NetworkManager/dispatcher.d")
INSTANCE = re.compile(r"hearthav-monitor@[a-z_][a-z0-9_-]{0,30}\.service")
MAX = 4*1024**2


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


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
                or set(expected) != set(SOURCES) or manifest["links"] != LINKS):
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
    for directory in (LIB, "usr/share/hearthav"):
        try:
            trusted_parent(root, directory+"/x", owner)
            inventory = {str(path.relative_to(root)) for path in (root/directory).iterdir()}
            if inventory - set(SOURCES) - {MANIFEST}:
                failures.append(dict(path=directory, cause="unexpected_entries"))
        except (ValueError, OSError):
            failures.append(dict(path=directory, cause="directory_access"))
    return dict(ok=not failures, manifest=sha(raw), failures=failures)


def snapshot(root=Path("/")):
    """Bounded read-only survey of system startup settings. Never descend through a link."""
    queue = list(WATCH)
    entries = {}
    gaps = []
    budget = 32*1024**2
    while queue:
        name = queue.pop()
        if len(entries) >= 4096:
            gaps.append("entry_limit")
            break
        try:
            path = root/name
            if any(p.is_symlink() for p in path.parents if p != root):
                raise ValueError("symlink parent")
            st = path.lstat()
            meta = [st.st_uid, st.st_gid, st.st_mode]
            if stat.S_ISLNK(st.st_mode):
                meta += ["link", os.readlink(path)]
            elif stat.S_ISDIR(st.st_mode):
                with os.scandir(path) as it:
                    for entry in it:
                        if len(queue) + len(entries) >= 4096:
                            gaps.append("entry_limit")
                            break
                        queue.append(name+"/"+entry.name)
            elif stat.S_ISREG(st.st_mode) and st.st_size <= min(2**20, budget):
                budget -= st.st_size
                meta.append(sha(read_file(path, 2**20)))
            else:
                meta += ["metadata", st.st_size, st.st_mtime_ns]
                gaps.append(name)
            entries[name] = sha(canonical(meta).encode())
        except FileNotFoundError:
            continue
        except (ValueError, OSError):
            gaps.append(name)
            if name not in entries and not any(p.is_symlink() for p in path.parents if p != root):
                try:
                    denied = path.lstat()
                    entries[name] = sha(canonical([denied.st_uid, denied.st_gid, denied.st_mode,
                                                 denied.st_size, denied.st_mtime_ns]).encode())
                except OSError:
                    pass
    return {"entries": entries, "gaps": sorted(set(gaps)), "roots": list(WATCH)}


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


def local_anchor():
    """Only the installed scanner for the enrolled user consumes the independent checkpoint."""
    if Path(__file__).resolve().parent != Path("/usr/lib/hearthav"):
        return None
    data = health()
    if "audit_anchor" not in data or "checkpoint_invalid" in data.get("problems", []):
        raise ValueError("Guard checkpoint unavailable")
    pin = data["audit_anchor"]
    unit = "hearthav-monitor@"+pwd.getpwuid(os.getuid()).pw_name+".service"
    if pin is not None and (not valid_anchor(pin) or pin["instance"] != sha(unit.encode())):
        raise ValueError("Unexpected guard checkpoint")
    return pin


def evaluate(previous, unit, status, now):
    """Only accept bounded, systemd-attributed monitor status. Never replace a disputed anchor."""
    old = previous or {}
    scope = sha(unit.encode())
    if previous is not None and not valid_anchor(previous):
        return previous, "checkpoint_invalid"
    if old and old["instance"] != scope:
        return previous, "monitor_identity_changed"
    match = re.fullmatch(
        r"HAV1 ([0-9]{1,14}) ([0-9]{1,12}) ([0-9]{1,19}) ([a-f0-9]{64}) ([0-9]{1,19}) ([a-f0-9]{64})",
        status)
    if not match:
        return previous, "monitor_status_missing"
    tick, db, seq, head, base, proof = match.groups()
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
    candidate = dict(instance=scope, sequence=int(seq), head=head, database=int(db) or old.get("database",0))
    return (candidate, None) if valid_anchor(candidate) else (previous, "monitor_status_invalid")


def units(observations=None):
    """Query the effective system units from PID 1. Never run a command found in a unit."""
    names = ["hearthav-guard.service", "clamav-freshclam.service"]
    gaps = []
    try:
        names += sorted(p.name for p in WANTS.iterdir() if INSTANCE.fullmatch(p.name))
    except OSError:
        return ["unit_inventory_unavailable"]
    if len(names) == 2:
        gaps.append("no_boot_scanner")
    for unit in names[:18]:
        role = "guard" if unit == names[0] else "updates" if unit == names[1] else "monitor"
        try:
            check = subprocess.run(["/usr/bin/systemctl", "--system", "--no-pager", "--full", "show",
                                    "-p", "ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload,StatusText,NotifyAccess,WatchdogUSec",
                                    unit], env={"PATH": "/usr/bin:/bin", "LANG": "C"}, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, timeout=4, check=True)
            props = dict(line.split("=", 1) for line in check.stdout.splitlines() if "=" in line)
            if (props.get("ActiveState") not in ("active", "activating", "reloading")
                    or props.get("SubState") == "auto-restart"):
                gaps.append(role+"_inactive")
            if props.get("UnitFileState") != "enabled":
                gaps.append(role+"_not_enabled")
            if role == "monitor" and observations is not None and props.get("ActiveState") == "active":
                if props.get("NotifyAccess") != "main" or props.get("WatchdogUSec") in (None,"0","infinity"):
                    gaps.append("monitor_watchdog_disabled")
                observations[unit] = props.get("StatusText", "")
            if role != "updates":
                template = unit if role == "guard" else "hearthav-monitor@.service"
                if (props.get("FragmentPath") not in ("/lib/systemd/system/"+template,
                                                      "/usr/lib/systemd/system/"+template)
                        or props.get("DropInPaths") or props.get("NeedDaemonReload") == "yes"):
                    gaps.append(role+"_override")
        except (OSError, subprocess.SubprocessError, ValueError):
            gaps.append(role+"_check_failed")
    if len(names) > 18:
        gaps.append("unit_count_limit")
    return sorted(set(gaps))


def atomic(path, data, mode):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        json.dump(data, f, ensure_ascii=True, sort_keys=True)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    os.replace(f.name, path)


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
            and inspection["manifest"] != previous["manifest"]):
        problems.append("manifest_drift")
    if previous.get("corrupt"):
        problems.append("checkpoint_invalid")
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
        for name in changes[:100]:
            report(4, "startup_changed", path=name, before=old.get(name), after=new.get(name))
        report(4, "startup_delta", count=len(changes), detailed=min(100, len(changes)))
    sensitive = [k for k in changes if any(k == d or k.startswith(d+"/") for d in SENSITIVE)]
    if sensitive:
        report(2, "sensitive_configuration_changed", count=len(sensitive), paths=sensitive[:32])
    state = dict(version=RELEASE, manifest=inspection["manifest"], problems=problems,
                 last_sensitive_change=now if sensitive else previous.get("last_sensitive_change"),
                 failures=inspection["failures"], last_incident=latest, snapshot=current,
                 last_change=now if changes else previous.get("last_change"))
    if previous.get("corrupt"):
        state["corrupt"] = True
    if previous.get("version") == RELEASE and previous.get("manifest"):
        state["manifest"] = previous["manifest"]
    public = {k:v for k,v in state.items() if k not in ("snapshot","corrupt")}
    public.update(checked_at=now, startup_entries=len(current["entries"]),
                  startup_gaps=len(current["gaps"]), healthy=not problems)
    return state, public


def watch():
    if os.geteuid() == 0 or os.environ.get("STATE_DIRECTORY") != str(PERSIST.parent):
        raise SystemExit("Use the packaged non-root integrity service")
    try:
        previous = json.loads(read_file(PERSIST, 4*MAX))
        if (not isinstance(previous, dict) or not isinstance(previous.get("snapshot"), dict)
                or not isinstance(previous["snapshot"].get("entries"), dict)
                or not isinstance(previous["snapshot"].get("gaps"), list)
                or not isinstance(previous["snapshot"].get("roots", []), list)
                or not all(isinstance(root, str) for root in previous["snapshot"].get("roots", []))
                or previous.get("audit_anchor") is not None and not valid_anchor(previous["audit_anchor"])
                or not isinstance(previous.get("problems"), list)):
            raise ValueError()
    except FileNotFoundError:
        previous = {}
    except (ValueError, RecursionError, OSError):
        previous = {"corrupt": True}
    report(5, "guard_start", version=RELEASE)
    count = 0
    while True:
        inspection = verify()
        if not count:
            report(5, "package_inspected", manifest=inspection["manifest"], ok=inspection["ok"])
        if count % 4 == 0:
            current = snapshot()
        now = int(time.time())
        # Allow the other units to finish their initial dependency jobs.
        observations = {}
        services = units(observations) + definitions() if count >= 2 else []
        anchor = previous.get("audit_anchor")
        if len(observations) > 1:
            services.append("multiple_boot_monitors")
        elif observations:
            unit, status = next(iter(observations.items()))
            candidate, issue = evaluate(anchor, unit, status, time.monotonic())
            if issue:
                services.append(issue)
            elif inspection["ok"] and not services and not previous.get("corrupt") and (
                    previous.get("version") != RELEASE or previous.get("manifest") == inspection["manifest"]):
                anchor = candidate
        if count < 2:
            services = [x for x in previous.get("problems", []) if x not in
                        ("package_integrity", "checkpoint_invalid", "manifest_drift")]
        state, public = advance(previous, inspection, services, current, now)
        if anchor != previous.get("audit_anchor"):
            report(5, "activity_anchored", **anchor)
        state["audit_anchor"] = public["audit_anchor"] = anchor
        public["unit_checks_pending"] = count < 2
        if state != previous:
            atomic(PERSIST, state, 0o600)
        atomic(RUNTIME, public, 0o644)
        previous = state
        count += 1
        time.sleep(15)


def readiness(data):
    """Only report success once the first service and update checks have run."""
    if data.get("healthy") is not True:
        return "alert"
    return "ready" if data.get("unit_checks_pending") is False else "pending"


def health():
    try:
        data = json.loads(read_file(RUNTIME, 65536))
        if not isinstance(data, dict) or not 0 <= time.time()-data["checked_at"] < 90:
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
