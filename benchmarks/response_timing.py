#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in EICAR quarantine timing with independent native workers and a disposable home."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import stat
from statistics import median
import subprocess
import sys
import tempfile
from time import monotonic, sleep, time
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "HearthAV"
SAMPLES = 5
EXPECTED_ACTIVITY = ["response_requested", "quarantine_requested", "quarantine_prepared",
                     "quarantined", "response_quarantined"]
# Same harmless, non-executable bytes as scanner.test_engine().
DATA = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def measure(folder, headers, *, warm=False):
    home, work = folder / "home", folder / "src"
    home.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(HOME=str(home), TMPDIR=str(folder), PATH="/usr/bin:/bin", LANG="C.UTF-8")
    def _src(name):
        for rel in (name, f"packaging/{name}", f"native/scanner/{name}",
                    f"native/shield/{name}", f"native/immune/{name}",
                    f"native/hearthshell/{name}", f"prebuilt/{name}", f"src/audit_policy/{name}"):
            cand = SOURCE / rel
            if cand.is_file():
                return cand
        return SOURCE / name

    to_copy = [_src(n) for n in ("build.sh", "build-hearthshell.sh", "build-immune.sh", "engine.c", "hi_core.c", "hi_core.h", "hs_atlas.bin")]
    for hs_root in (SOURCE, SOURCE / "native/hearthshell"):
        if hs_root.is_dir():
            to_copy.extend(hs_root.glob("hs_*.c"))
            to_copy.extend(hs_root.glob("hs_*.h"))
    for py_root in (SOURCE, SOURCE / "packaging", *(sorted((SOURCE / "src").iterdir()) if (SOURCE / "src").is_dir() else ())):
        if py_root.is_dir():
            to_copy.extend(py_root.glob("*.py"))
    for path in to_copy:
        if path.is_file():
            shutil.copy(path, work / path.name)
    # The flat runtime guard verifies the same generated manifest as an install.
    shutil.copy(_src("shipping_manifest.json"), work / "shipping_manifest.json")
    subprocess.run(["/bin/sh", "./build.sh", *headers], cwd=work, check=True)
    sys.path.insert(0, str(work))
    if warm:
        for name in ("build-shield.sh", "shield.c", "manager_root.h", "hearthav", "LICENSE"):
            shutil.copy(_src(name), work / name)
        shutil.copytree(SOURCE / "system", work / "system")
        subprocess.run(["/bin/sh", "./build-shield.sh"], cwd=work, check=True)
        import package
        package.stage(folder / "stage")
    import events
    import guard
    import monitor
    import preferences
    import response
    import scanner
    import vault

    state = home / ".local/state/hearthav"
    require(scanner.HERE == work and scanner.HOME == vault.HOME == home and
            scanner.STATE == vault.STATE == events.STATE == preferences.STATE == state and
            vault.VAULT == state / "quarantine", "Temporary environment mismatch")
    path = home / "Downloads" / "fixture.txt"
    path.parent.mkdir(mode=0o700)
    require(scanner.response_root() == path.parent, "Unexpected response root")
    if warm:
        return warm_measure(folder, path.parent)
    data = DATA
    expected = sha256(data).hexdigest()
    with path.open("xb") as f:
        f.write(data)
    path.chmod(0o602)
    try:
        response.binding(path, expected)
    except ValueError:
        pass
    else:
        raise RuntimeError("World-writable input accepted")
    path.chmod(0o600)
    initial = path.lstat()

    # Exercise the normal status-file reader with a disposable stand-in for the
    # independent guard account. Never inspect or change an installed service.
    health = folder / "health.json"
    account = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=os.getuid()))
    times, scans = {}, []

    class TimedWorker(scanner.Engine):
        def __init__(self, **options):
            started = monotonic()
            super().__init__(**options)
            self.ready = monotonic()
            self.load = self.ready - started

        def scan(self, fd):
            require(os.path.samestat(initial, os.fstat(fd)), "Unexpected scan target")
            result = super().scan(fd)
            scans.append((self, result, monotonic()))
            return result

    with patch.object(guard, "RUNTIME", health), patch.object(guard, "pwd", account), \
         patch.object(scanner, "Engine", TimedWorker), \
         patch.object(response, "pause_matching", side_effect=AssertionError("Unexpected pause")), \
         closing(events.Log()) as log:
        options = preferences.save({"auto_quarantine": True, "pause_process": False}, log)
        require(options["auto_quarantine"] and not options["pause_process"], "Wrong temporary policy")

        def record(level, subject, reason, digest):
            if level == "match":
                times["confirmed"] = monotonic()
                require(subject == path and digest == expected and "eicar" in reason.lower(),
                        "Unexpected match")
            return log.emit(level, subject, reason, digest)

        worker = monitor.Scans(monitor.Queue(), record)
        worker.settings, worker.responder = options, log
        with scanner.Engine() as first:
            worker.check(path, first)
            times["queued"] = monotonic()
            require(worker.request_id > 0, "Expected a fresh, eligible EICAR request")
        times["closed"] = monotonic()
        require(first.proc.poll() is not None, "First worker still running")
        guard.atomic(health, dict(healthy=True, checked_at=time(), unit_checks_pending=False), 0o644)
        require(guard.readiness(guard.health()) == "ready", "Fixture guard health unavailable")
        handle = response.handle

        def timed_handle(*args, **kwargs):
            handle(*args, **kwargs)
            times["completed"] = monotonic()

        with patch.object(response, "handle", timed_handle), patch.object(response, "confirm", wraps=response.confirm) as checks:
            times["response"] = monotonic()
            require(response.run() == 0 and checks.call_count == 2, "Automatic response incomplete")
        require(len(scans) == 2 and scans[0][0] is not scans[1][0] and scans[0][1] == scans[1][1],
                "Missing independent signature confirmation")
        require(log.integrity()["valid"] and not path.exists(), "Unexpected state after response")
        actions = [r[0] for r in log.db.execute("SELECT action FROM activity WHERE actor='automatic' ORDER BY seq")]
        require(actions == EXPECTED_ACTIVITY, "Unexpected automatic activity")
        box, = vault.VAULT.iterdir()
        info = json.loads((box / "info.json").read_bytes())
        item = box / "payload"
        st = item.lstat()
        require(os.path.samestat(st, initial) and st.st_uid == os.getuid() and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) == 0o400 and item.read_bytes() == data and
                info == dict(path=str(path), mode=0o600, sha=expected), "Vault payload mismatch")
        require(all(stat.S_IMODE(p.lstat().st_mode) == 0o700 for p in (home, state, vault.VAULT, box)),
                "Unexpected directory mode")

    second, _, repeated = scans[1]
    confirmed, completed = times["confirmed"], times["completed"]
    spans = {
        "initial_load": first.load, "initial_check": confirmed - first.ready,
        "confirmed_to_queue": times["queued"] - confirmed,
        "first_shutdown": times["closed"] - times["queued"],
        "independent_load": second.load, "ready_to_rescan": repeated - second.ready,
        "rescan_to_completion": completed - repeated,
        "response_to_completion": completed - times["response"],
        "confirmed_to_completion": completed - confirmed,
    }
    return dict(engine=second.info, guard="fixture", worker_scans=len(scans), verified=True,
                elapsed_ms={key: round(span * 1000, 2) for key, span in spans.items()})


def warm_child():
    """Run the responder with its production pipe interface and real package inventory checks."""
    root = Path.cwd()
    require(root.parent == Path("/tmp") and root.name.startswith("hearthav-response-") and
            root.stat().st_uid == os.getuid() != 0 and stat.S_IMODE(root.stat().st_mode) == 0o700 and
            Path.home() == root / "home", "Expected disposable benchmark process")
    stage = root / "stage"
    sys.path.insert(0, str(stage / "usr/lib/hearthav"))
    import guard
    import response
    import scanner

    verify, handle = guard.verify, response.handle
    account = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=os.getuid()))
    report = dict(scans=[], completed=[])

    class Independent(scanner.Engine):
        def __init__(self, **options):
            super().__init__(**options)
            report.update(ready=monotonic(), pid=self.proc.pid, engine=self.info)

        def scan(self, fd):
            identity = os.fstat(fd)
            verdict = super().scan(fd)
            report["scans"].append((monotonic(), identity.st_dev, identity.st_ino, verdict))
            return verdict

    def timed_handle(*args, **kwargs):
        handle(*args, **kwargs)
        report["completed"].append(monotonic())

    with patch.object(guard, "RUNTIME", root / "health.json"), patch.object(guard, "pwd", account), \
         patch.object(guard, "verify", lambda: verify(stage, os.getuid())), \
         patch.object(scanner, "Engine", Independent), patch.object(response, "handle", timed_handle), \
         patch.object(response, "pause_matching", side_effect=AssertionError("Unexpected pause")), \
         patch.object(response, "confirm", wraps=response.confirm) as checks:
        require(response.warm(0, 1) == 0, "Warm responder failed")
        report.update(checks=checks.call_count)
        (root / "report.json").write_text(json.dumps(report))


def warm_measure(folder, downloads):
    import events
    import guard
    import monitor
    import preferences
    import response
    import scanner
    import vault

    findings = []
    expected = sha256(DATA).hexdigest()

    def record(level, subject, reason, digest):
        if level == "match":
            confirmed = monotonic()
            require(subject == path and digest == expected and "eicar" in reason.lower(),
                    "Unexpected signature or digest")
            findings.append((confirmed, identity.st_dev, identity.st_ino, ["match", reason]))
        return log.emit(level, subject, reason, digest)

    def heartbeat():
        now = int(time())
        guard.atomic(folder / "health.json", dict(healthy=True, checked_at=now,
                                                  unit_checks_pending=False), 0o644)
        events.save("status.json", dict(pid=os.getpid(), started=started, updated=now, audit={"valid": True},
                                        phase="Monitoring", protections=options, config_error=False, **first.info))

    def wait_ready(previous):
        deadline = monotonic() + 150
        while monotonic() < deadline:
            require(responder.poll() is None, "Independent responder exited before becoming ready")
            status = events.load("responder.json", {})
            if (status.get("ready") and status.get("pid") == responder.pid and
                    (scanner.STATE / "responder.json").stat().st_ino != previous):
                return
            if int(time()) - events.load("status.json")["updated"] >= 10:
                heartbeat()
            sleep(0.02)
        raise RuntimeError("Timeout waiting for warm response")

    with closing(events.Log()) as log, scanner.Engine() as first:
        require(response.headroom() >= response.START_BYTES, "Insufficient memory for two engines")
        started = int(time())
        options = preferences.save({"auto_quarantine": True, "pause_process": False}, log)
        worker = monitor.Scans(monitor.Queue(), record)
        worker.settings, worker.responder = options, log
        heartbeat()
        command = [sys.executable, "-IBS", "-c",
                   'import runpy,sys; runpy.run_path(sys.argv[1])["warm_child"]()', str(Path(__file__).resolve())]
        launch = monotonic()
        with subprocess.Popen(command, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              bufsize=0) as responder:
            wait_ready(None)
            previous = 0
            boxes = set()
            for index in range(SAMPLES):
                path = downloads / f"fixture-{index}.txt"
                with path.open("xb") as fixture:
                    fixture.write(DATA)
                identity = path.lstat()
                heartbeat()
                worker.check(path, first)
                require(worker.request_id > previous and len(findings) == index + 1, "Request missing")
                previous = worker.request_id
                stamp = (scanner.STATE / "responder.json").stat().st_ino
                responder.stdin.write(b"R")
                require(select.select([responder.stdout], [], [], 30)[0] and responder.stdout.read(1) == b"1",
                        "Expected successful warm response")
                wait_ready(stamp)
                box, = set(vault.VAULT.iterdir()) - boxes
                boxes.add(box)
                item = box / "payload"
                meta = json.loads((box / "info.json").read_bytes())
                st = item.lstat()
                require(os.path.samestat(identity, st) and not os.path.lexists(path) and
                        st.st_uid == os.getuid() and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o400 and
                        item.read_bytes() == DATA and meta == dict(path=str(path), mode=0o600, sha=expected) and
                        all(stat.S_IMODE(p.lstat().st_mode) == 0o700 for p in (box, vault.VAULT, scanner.STATE)),
                        "Unexpected quarantine state")
            responder.stdin.close()
            require(responder.wait(timeout=30) == 0, "Warm worker failed to shut down")
        report = json.loads((folder / "report.json").read_bytes())
        require(report["pid"] != first.proc.pid and first.proc.poll() is None and
                report["engine"] == first.info and report["checks"] == 2 * SAMPLES and
                len(report["scans"]) == len(report["completed"]) == SAMPLES, "Expected independent checks")
        actions = [row[0] for row in log.db.execute("SELECT action FROM activity WHERE actor='automatic' ORDER BY seq")]
        require(log.integrity()["valid"] and actions == EXPECTED_ACTIVITY * SAMPLES, "Invalid ledger")

    elapsed = []
    for first, second, done in zip(findings, report["scans"], report["completed"]):
        require(list(first[1:]) == second[1:] and first[0] < second[0] < done, "Invalid recheck")
        elapsed.append(round(1000 * (done - first[0]), 2))
    return dict(engine=report["engine"], guard="fixture", package="staged", verified=True,
                elapsed_ms=dict(launch_to_independent_ready=round(1000 * (report["ready"] - launch), 2),
                                confirmed_to_completion=elapsed, median=median(elapsed), maximum=max(elapsed)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="build in /tmp and quarantine the harmless fixture")
    parser.add_argument("--warm", action="store_true", help="keep both full signature engines resident")
    parser.add_argument("--headers", type=Path, help="local unpacked development headers for build.sh")
    args = parser.parse_args()
    if not args.run:
        parser.print_help()
    elif os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run as a regular desktop user")
    else:
        os.umask(0o077)
        headers = [str(args.headers.resolve(strict=True))] if args.headers else []
        with tempfile.TemporaryDirectory(prefix="hearthav-response-", dir="/tmp") as folder:
            result = measure(Path(folder), headers, warm=args.warm)
        print(json.dumps(result, sort_keys=True))
