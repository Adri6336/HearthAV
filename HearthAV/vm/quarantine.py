#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Run only as alex in the disposable HearthAV integration guest."""
from contextlib import closing
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import pwd
import stat
from statistics import median
import subprocess
import sys
from time import monotonic, sleep, time

HOME = Path("/home/alex")
MANAGED = Path("/srv/hearthav/1000")
LIB = Path("/usr/lib/hearthav")
DESK = Path("/usr/lib/hearthav-lsm/hearth-desk")
FIXTURE = Path("/usr/bin/hearth-fixture")
STATE = HOME / ".local/state/hearthav"
SAMPLES = 5
# Identical to scanner.test_engine(). This is data only, never executed.
DATA = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
SHA = sha256(DATA).hexdigest()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def output(stage, **fields):
    print("HEARTHAV_QUARANTINE", json.dumps(dict(stage=stage, **fields), sort_keys=True), flush=True)


def guest_only():
    require("hearth_vm_fixture" in Path("/proc/cmdline").read_text().split() and
            os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000 and
            pwd.getpwuid(1000).pw_name == "alex" and Path.home() == HOME and
            sys.flags.isolated and sys.flags.no_site, "Requires isolated test guest and python3 -IBS")
    if DESK.exists():
        require(Path(sys.executable) == FIXTURE and os.path.samefile("/proc/self/exe", FIXTURE),
                "The protected guest must run the workload using the dedicated test executable")
    if (LIB/"hearthav-session.profile").exists():
        label = Path("/proc/self/attr/apparmor/current").read_text().strip()
        require(os.path.samefile("/proc/self/exe", "/usr/lib/hearthav-session/bin/python3") and
                label == "hearthav-session-alex (enforce)", "Missing supervised test session")
        output("protected_session", profile=label, executable=sys.executable)
    for path in (HOME, STATE):
        require(path.resolve() == path and path.stat().st_uid == 1000 and
                stat.S_IMODE(path.stat().st_mode) == 0o700, "Unexpected guest home or state")
    require(all(not (STATE / name).exists() for name in
                ("preferences.json", "responder.json", "relay.json")), "Expected a fresh guest profile")


def command(pid):
    with Path(f"/proc/{pid}/cmdline").open("rb") as stream:
        raw = stream.read(4097)
    require(len(raw) <= 4096, "Unexpectedly long guest command")
    return raw.rstrip(b"\0").split(b"\0")


def is_response(argv):
    return (os.fsencode(LIB / "response.py") in argv or
            argv[:2] == [os.fsencode(DESK), b"respond"])


def check_response(pid, argv, *, warm):
    expected = ([os.fsencode(DESK), b"respond"] if DESK.exists() else
                [b"/usr/bin/python3", b"-I", b"-B", b"-S", os.fsencode(LIB / "response.py")])
    if warm:
        expected.append(b"--warm")
    require(argv == expected and Path(f"/proc/{pid}").stat().st_uid == os.getuid(),
            "Unexpected responder launcher, mode or account")


def downloads():
    import audit
    import scanner
    import vault
    root = scanner.response_root()
    require(root in (HOME / "Downloads", MANAGED / "Downloads") and root.resolve(strict=True) == root
            and root.stat().st_uid == 1000 and stat.S_IMODE(root.stat().st_mode) == 0o700
            and not any(root.iterdir()) and not list(vault.items()), "Expected empty private Downloads and vault")
    if root == MANAGED / "Downloads":
        require(audit.downloads_policy() == "ready", "Unverified managed mount")
    else:
        require(audit.downloads_policy() == "unconfigured" and
                audit.downloads_mount().get("mountpoint") is False, "Unexpected home Downloads mount")
    return root


def workers(pid):
    """Limit observation to the children of the two test scanner processes."""
    found = set()
    for task in Path(f"/proc/{pid}/task").iterdir():
        for child in (task / "children").read_text().split():
            proc = Path("/proc") / child
            if (proc / "comm").read_text().strip() == "hearth-engine":
                require(proc.stat().st_uid == 1000, "Unexpected engine owner")
                found.add(child)
    return found


def ready(relay=None, *, checkpoint=0, stopped=()):
    import audit
    import guard
    import notify
    start = report = monotonic()
    while monotonic() - start < (90 if checkpoint or stopped else 1000):
        require(relay is None or relay.poll() is None, "Desktop relay exited")
        health = guard.health()
        status = notify.load(STATE / "status.json")
        warm = notify.load(STATE / "responder.json")
        options = status.get("protections", {})
        issue = notify.issues(health, status, int(time()))
        if stopped:
            response_ready = (options.get("auto_quarantine") is False and warm.get("ready") is False
                              and all(not Path(f"/proc/{pid}").exists() for pid in stopped))
        else:
            response_ready = (options.get("auto_quarantine") is True and warm.get("ready") is True
                              and warm.get("pid") and 0 <= time() - warm.get("updated", 0) < 45)
        if (not issue and guard.readiness(health) == "ready" and status.get("engine") and
                guard.valid_anchor(health.get("audit_anchor")) and
                health["audit_anchor"]["sequence"] >= checkpoint and
                (relay is None or (response_ready and options.get("pause_process") is False))):
            require(guard.local_anchor() and guard.verify()["ok"], "Invalid installed guard or package")
            if relay is not None:
                require(audit.verifier_status(status, health) == ("off" if stopped else "warm"),
                        "Unexpected verifier status in security audit")
                if not stopped:
                    children = Path(f"/proc/{relay.pid}/task/{relay.pid}/children").read_text().split()
                    require(str(warm["pid"]) in children, "Warm responder is not a relay child")
                    check_response(warm["pid"], command(warm["pid"]), warm=True)
                if MANAGED / "Downloads" in map(Path, status["folders"]):
                    require(audit.downloads_policy() == "ready", "Unexpected volume status in security audit")
            return status, warm
        if monotonic() >= report:
            output("waiting", elapsed_s=round(monotonic() - start), issue=issue,
                   problems=health.get("problems"), phase=status.get("phase"),
                   warm=warm.get("ready"), opted_in=options.get("auto_quarantine"),
                   checkpoint=checkpoint)
            report = monotonic() + 30
        sleep(0.25)
    raise RuntimeError("Guest readiness deadline exceeded")


def observe(db, path, mode, *, data=DATA, rule=None):
    """Bound commit times between consecutive SQLite snapshots without holding a read transaction."""
    digest = sha256(data).hexdigest()
    seq = db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
    previous = monotonic()
    with path.open("xb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)
        file.flush()
        original = os.fstat(file.fileno())
        # Bracket close itself so a descheduled writer cannot make the
        # close-to-response target look faster than it was.
        closing_at = monotonic()
    published = monotonic()
    first = ident = None
    actions = []
    while monotonic() - published < 180:
        before = monotonic()
        rows = db.execute("SELECT seq,action,actor,data FROM activity WHERE seq>? ORDER BY seq",
                          (seq,)).fetchall()
        after = monotonic()
        for seq, action, actor, raw in rows:
            event = json.loads(raw).get("event_id")
            if action == "detection" and actor == "scanner" and not first:
                row = db.execute("SELECT reason,sha FROM events WHERE id=? AND level='match' AND path=?",
                                 (event, os.fsencode(path))).fetchone()
                if row:
                    matches = row[0] == rule if rule is not None else "eicar" in row[0].lower()
                    require(row[1] == digest and matches, "Wrong signature or digest")
                    first, ident = (previous, after), event
            if actor != "automatic":
                continue
            require(first and event in (None, ident), "Unexpected automatic operation")
            actions.append(action)
            if action in ("response_quarantined", "response_skipped"):
                expected = ["response_requested"]
                if mode == 0o600:
                    expected += ["quarantine_requested", "quarantined", "response_quarantined"]
                else:
                    expected += ["response_skipped"]
                require(actions == expected and event == ident, f"Unexpected actions {actions}")
                require(db.execute("SELECT claimed FROM responses WHERE event_id=?", (ident,)).fetchone()
                        == (1,), "Unclaimed request")
                # Each commit lies between the previous poll start and current poll end.
                low, high = max(0, previous - first[1]), after - first[0]
                return original, seq, dict(lower_ms=math.floor(low * 1000), upper_ms=math.ceil(high * 1000),
                                           close_upper_ms=math.ceil((after - closing_at) * 1000),
                                           close_to_observed_ms=round((after - published) * 1000, 2))
        previous = before
        sleep(0.004)
    raise RuntimeError(f"Response timeout, detection={bool(first)} actions={actions}")


def verify(log, path, original, count, *, data=DATA):
    import ledger
    import vault
    entries = dict(vault.items())
    require(len(entries) == count and log.integrity()["valid"], "Invalid vault count or activity chain")
    if stat.S_IMODE(original.st_mode) == 0o620:
        require(os.path.samestat(path.lstat(), original) and path.read_bytes() == data and
                stat.S_IMODE(path.lstat().st_mode) == 0o620, "Shared file changed")
        return
    require(not os.path.lexists(path), "Original file still present")
    key, = (key for key, info in entries.items() if info["path"] == str(path))
    info = entries[key]
    require(info == dict(path=str(path), mode=0o600, sha=sha256(data).hexdigest()), "Wrong vault metadata")
    require(log.db.execute("SELECT binding FROM vault_proofs WHERE item=?", (ledger.digest(key),))
            .fetchone() == (ledger.digest([key, info]),), "Missing vault proof")
    root = MANAGED / "Quarantine" if MANAGED in path.parents else STATE / "quarantine"
    box = root / key
    require(all(p.resolve() == p and p.stat().st_uid == 1000 and
                stat.S_IMODE(p.stat().st_mode) == 0o700 for p in (root, box)), "Unsafe vault permissions")
    item = box / "payload"
    st = item.lstat()
    require(os.path.samestat(st, original) and st.st_uid == 1000 and st.st_nlink == 1 and
            stat.S_IMODE(st.st_mode) == 0o400 and item.read_bytes() == data, "Unexpected vault payload")
    return key


def opt_out(log, relay, root, stopped, first):
    import ledger
    import notify
    import preferences
    import vault
    preferences.save({"auto_quarantine": False}, log, approved_root=root)
    ready(relay, stopped=stopped)
    require(not preferences.read(log)["auto_quarantine"], "Opt-out was not committed")
    output("unloaded")
    before = log.db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
    path = root / "alert-only.txt"
    with path.open("xb") as file:
        file.write(DATA)
        original = os.fstat(file.fileno())
    deadline = monotonic() + 60
    while monotonic() < deadline:
        row = log.db.execute("SELECT id,reason FROM events WHERE level='match' AND path=? AND sha=?",
                             (os.fsencode(path), SHA)).fetchone()
        if row and notify.load(STATE / "relay.json").get("event_id", 0) >= row[0]:
            require("eicar" in row[1].lower(), "Unexpected alert-only signature")
            break
        sleep(0.1)
    else:
        raise RuntimeError("Missing detection or relay acknowledgement after opt-out")

    key, dest, prior = first
    require(vault.restore(key, actor="cli") == dest and
            not log.db.execute("SELECT 1 FROM vault_proofs WHERE item=?", (ledger.digest(key),)).fetchone(),
            "Restore did not consume the expected proof")
    seq = log.db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
    ready(relay, checkpoint=seq, stopped=stopped)
    require(not log.db.execute("SELECT 1 FROM activity WHERE seq>? AND actor='automatic'", (before,)).fetchone()
            and not log.db.execute("SELECT 1 FROM responses WHERE event_id=?", (row[0],)).fetchone()
            and len(list(vault.items())) == SAMPLES - 1, "Automatic activity after opt-out")
    for item, identity in ((path, original), (dest, prior)):
        st = item.lstat()
        require(os.path.samestat(st, identity) and st.st_uid == 1000 and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) == 0o600 and item.read_bytes() == DATA, "Unexpected file after opt-out")


def main():
    guest_only()
    os.umask(0o077)
    sys.path.insert(0, str(LIB))
    import events
    import preferences
    root = downloads()
    status, _ = ready()
    require(str(root) in status["folders"], "Unmonitored guest")
    output("monitor", profile=str(root), launcher=DESK.name if DESK.exists() else "python3",
           engine=status["engine"], database=status["database"],
           signatures=status["signatures"], landlock=status["landlock"])
    with closing(events.Log()) as log:
        preferences.save({"auto_quarantine": True, "pause_process": False}, log, approved_root=root)
        start = monotonic()
        relay = subprocess.Popen(["/usr/bin/python3", "-IBS", str(LIB / "notify.py")], cwd="/",
                                 env={"PATH": "/usr/bin:/bin", "HOME": str(HOME)})
        try:
            monitor, warm = ready(relay)
            primary, secondary = workers(monitor["pid"]), workers(warm["pid"])
            require(len(primary) == len(secondary) == 1 and primary.isdisjoint(secondary),
                    "Expected two distinct native engines")
            output("ready", relay_start_ms=round((monotonic() - start) * 1000, 2))
            samples = []
            for index in range(SAMPLES + 1):
                shared = index == SAMPLES
                path = root / f"fixture-{index}.txt"
                original, seq, sample = observe(log.db, path, 0o620 if shared else 0o600)
                key = verify(log, path, original, min(index + 1, SAMPLES))
                if index == 0:
                    first = key, path, original
                require(primary == workers(monitor["pid"]) and secondary == workers(warm["pid"])
                        and relay.poll() is None, "Workers changed during trial")
                output("refused" if shared else "isolated", index=index, **sample)
                if not shared:
                    samples.append(sample)
            current, responder = ready(relay, checkpoint=seq)
            require(monitor["pid"] == current["pid"] and warm["pid"] == responder["pid"] and
                    secondary == workers(warm["pid"]), "Responder changed before opt-out")
            opt_out(log, relay, root, (warm["pid"], *secondary), first)
            require(log.integrity()["valid"], "Guard checkpoint invalid")
            output("pass", samples=SAMPLES, shared_refused=True, guard_anchored=True, restored=True,
                   unloaded=True, alert_after_opt_out=True,
                   median_lower_ms=median(s["lower_ms"] for s in samples),
                   median_upper_ms=median(s["upper_ms"] for s in samples),
                   slowest_upper_ms=max(s["upper_ms"] for s in samples))
        finally:
            relay.terminate()
            relay.wait(timeout=15)


if __name__ == "__main__":
    main()
