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


def check_full_engine(argv, *, live_channel):
    """The primary may serve a second queue. Both engines must load full definitions."""
    require(len(argv) == (4 if live_channel else 2) and argv[0] == os.fsencode(LIB/"hearth-engine")
            and argv[1].startswith(b"/tmp/hearthav-"), "Expected unfiltered full engine")
    if live_channel:
        require(argv[2] == b"--monitor" and argv[3].isdigit() and len(argv[3]) <= 10
                and 2 < int(argv[3]) < 1 << 31, "Invalid primary monitor channel")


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


def observe(db, path, mode, *, data=DATA, rule=None, expect_skipped_pause=False):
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
            details = json.loads(raw)
            event = details.get("event_id")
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
            if action == "pause_skipped":
                require(expect_skipped_pause and event == ident and details.get("processes") == 0,
                        "Unexpected process action on inert text")
            actions.append(action)
            if action in ("response_quarantined", "response_skipped"):
                expected = ["response_requested"]
                if mode == 0o600:
                    expected += ["quarantine_requested", "quarantine_prepared", "quarantined"]
                    if expect_skipped_pause:
                        expected.append("pause_skipped")
                    expected.append("response_quarantined")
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
    if stat.S_IMODE(original.st_mode) == 0o602:
        require(os.path.samestat(path.lstat(), original) and path.read_bytes() == data and
                stat.S_IMODE(path.lstat().st_mode) == 0o602, "Shared file changed")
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

    key, dest, prior, restored = first
    require(vault.restore(key, actor="cli") == dest and
            not log.db.execute("SELECT 1 FROM vault_proofs WHERE item=?", (ledger.digest(key),)).fetchone(),
            "Restore did not consume the expected proof")
    seq = log.db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
    ready(relay, checkpoint=seq, stopped=stopped)
    require(not log.db.execute("SELECT 1 FROM activity WHERE seq>? AND actor='automatic'", (before,)).fetchone()
            and not log.db.execute("SELECT 1 FROM responses WHERE event_id=?", (row[0],)).fetchone()
            and len(list(vault.items())) == SAMPLES - 1, "Automatic activity after opt-out")
    for item, identity, expected in ((path, original, DATA), (dest, prior, restored)):
        st = item.lstat()
        require(os.path.samestat(st, identity) and st.st_uid == 1000 and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) == 0o600 and item.read_bytes() == expected, "Unexpected file after opt-out")


def full_only():
    """These inert whitespace variants require a full verdict on the tested definitions."""
    import scanner
    from io import BytesIO
    import zipfile
    def packed(body, name="inert.txt"):
        out = BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr(zipfile.ZipInfo(name), body, compress_type=zipfile.ZIP_DEFLATED)
        return out.getvalue()

    rule = "ClamAV · Eicar-Signature"
    cases = [DATA+b"\n", DATA+b"\r\n", packed(DATA+b"\r"), packed(DATA+b" "),
             packed(packed(DATA+b"\t"), "inner.zip"), DATA+b"\n\n"]
    digests = {sha256(blob).hexdigest() for blob in cases}
    require(len(digests) == SAMPLES+1, "Expected distinct cases")
    hashes = scanner._daily_snapshot(b"daily.hsb")
    patterns = scanner._daily_snapshot(b"daily.ndb")
    require(hashes[:-1] == patterns[:-1], "Unstable definitions")
    for digest in digests:
        require(not scanner._exact_record(hashes[-1], digest, rule) and
                scanner._pattern_record(patterns[-1], digest, rule) is None,
                "Test now has a narrow verifier")
    return cases, rule


def archive_reviews(log, root):
    """Publish two new synthetic archives while auto-quarantine is enabled."""
    import audit
    import inspection
    entries = []
    for kind in ("control", "fixture"):
        staged = HOME / (kind+".zip")
        digest = subprocess.check_output(["/usr/bin/python3", "-IBS", "/archive.py", "--"+kind,
                                          str(staged)], text=True, timeout=10).strip()
        require(sha256(staged.read_bytes()).hexdigest() == digest, "Invalid guest fixture")
        # Give each new, synthetic ZIP a distinct digest independent of the
        # member names. The detector does not use this random comment.
        import zipfile
        with zipfile.ZipFile(staged, "a") as archive:
            archive.comment = os.urandom(16).hex().encode("ascii")
        payload = staged.read_bytes()
        digest = sha256(payload).hexdigest()
        path = root/staged.name
        start = monotonic()
        if MANAGED in root.parents:
            # HOME cannot rename onto a distinct mount, even a bind mount.
            # Publish on close as the other Downloads checks do. Preserve
            # the destination identity independently of the later review.
            with path.open("xb") as target:
                target.write(payload)
                target.flush()
                original = os.fstat(target.fileno())
        else:
            original = staged.stat()
            staged.rename(path)
        entries.append((path, original, digest))
    while True:
        events = log.db.execute("SELECT id,level,reason,sha FROM events WHERE path=? OR path=?",
                                tuple(os.fsencode(p) for p, _, _ in entries)).fetchall()
        if events:
            break
        require(monotonic()-start < 15, "Missing independent archive review")
        sleep(.005)
    elapsed = math.ceil((monotonic()-start)*1000)
    sleep(2)
    for index, (path, original, digest) in enumerate(entries):
        rows = log.db.execute("SELECT id,level,reason,sha FROM events WHERE path=?", (os.fsencode(path),)).fetchall()
        require(len(rows) == index, "Unexpected number of events for synthetic ZIP")
        if index:
            ident, level, reason, match = rows[0]
            require(level == "review" and reason == inspection.ARCHIVE_STORES and match == digest
                    and audit.SIGNALS[reason] == "archive.private_stores"
                    and log.db.execute("SELECT 1 FROM responses WHERE event_id=?", (ident,)).fetchone() is None,
                    "Review produced incorrect evidence or a response")
        require(os.path.samestat(path.lstat(), original) and sha256(path.read_bytes()).hexdigest() == digest,
                "Review must not alter the file")
    output("archive_review", observed_ms=elapsed, control_events=0, review_events=1, automatic_actions=0,
           sha256=entries[1][2])


def main():
    guest_only()
    os.umask(0o077)
    sys.path.insert(0, str(LIB))
    import events
    import preferences
    root = downloads()
    status, _ = ready()
    strict = sys.argv[1:] == ["--full-only"]
    require(strict or len(sys.argv) == 1, "Unexpected guest arguments")
    cases, rule = full_only() if strict else ([DATA]*(SAMPLES+1), None)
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
            for pid in primary | secondary:
                check_full_engine(command(pid), live_channel=pid in primary and monitor.get("live_channel") is True)
            if strict:
                sys.path.insert(0, "/")
                from cold import watching
                while not watching(relay):
                    require(relay.poll() is None and monotonic()-start < 120, "Relay watch missing")
                    sleep(.01)
            output("ready", relay_start_ms=round((monotonic() - start) * 1000, 2),
                   primary=sorted(primary), independent=sorted(secondary), full_only=strict, rule=rule,
                   live_channel=monitor.get("live_channel") is True)
            samples = []
            for index in range(SAMPLES + 1):
                shared = index == SAMPLES
                path = root / f"fixture-{index}.txt"
                data = cases[index]
                original, seq, sample = observe(log.db, path, 0o602 if shared else 0o600, data=data, rule=rule)
                key = verify(log, path, original, min(index + 1, SAMPLES), data=data)
                if index == 0:
                    first = key, path, original, data
                require(primary == workers(monitor["pid"]) and secondary == workers(warm["pid"])
                        and relay.poll() is None, "Workers changed during trial")
                output("refused" if shared else "isolated", index=index, sha256=sha256(data).hexdigest(), **sample)
                if not shared:
                    samples.append(sample)
            if strict:
                archive_reviews(log, root)
                seq = log.db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
            current, responder = ready(relay, checkpoint=seq)
            require(monitor["pid"] == current["pid"] and warm["pid"] == responder["pid"] and
                    secondary == workers(warm["pid"]), "Responder changed before opt-out")
            opt_out(log, relay, root, (warm["pid"], *secondary), first)
            require(log.integrity()["valid"], "Guard checkpoint invalid")
            output("pass", samples=SAMPLES, shared_refused=True, guard_anchored=True, restored=True,
                   unloaded=True, alert_after_opt_out=True,
                   median_lower_ms=median(s["lower_ms"] for s in samples),
                   median_upper_ms=median(s["upper_ms"] for s in samples),
                   slowest_close_ms=max(s["close_upper_ms"] for s in samples),
                   slowest_upper_ms=max(s["upper_ms"] for s in samples))
        finally:
            relay.terminate()
            relay.wait(timeout=15)


if __name__ == "__main__":
    main()
