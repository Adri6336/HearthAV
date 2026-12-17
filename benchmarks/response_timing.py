#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in EICAR quarantine timing using sequential native workers and a disposable home."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from time import monotonic, time
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "HearthAV"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def measure(folder, headers):
    home, work = folder / "home", folder / "src"
    home.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(HOME=str(home), TMPDIR=str(folder), PATH="/usr/bin:/bin", LANG="C.UTF-8")
    for path in [SOURCE / "build.sh", SOURCE / "engine.c", *SOURCE.glob("*.py")]:
        shutil.copy(path, work / path.name)
    subprocess.run(["/bin/sh", "./build.sh", *headers], cwd=work, check=True)
    sys.path.insert(0, str(work))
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
    # Same harmless, non-executable bytes as scanner.test_engine().
    data = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    expected = sha256(data).hexdigest()
    with path.open("xb") as f:
        f.write(data)
    path.chmod(0o620)
    try:
        response.binding(path, expected)
    except ValueError:
        pass
    else:
        raise RuntimeError("Group-writable input accepted")
    path.chmod(0o600)
    initial = path.lstat()

    # Exercise the normal status-file reader with a disposable stand-in for the
    # independent guard account. Never inspect or change an installed service.
    health = folder / "health.json"
    account = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=os.getuid()))
    times, scans = {}, []

    class TimedWorker(scanner.Engine):
        def __init__(self):
            started = monotonic()
            super().__init__()
            self.ready = monotonic()
            self.load = self.ready - started

        def scan(self, fd):
            require(os.path.samestat(initial, os.fstat(fd)), "Unexpected scan target")
            result = super().scan(fd)
            scans.append((self, result, monotonic()))
            return result

    with patch.object(guard, "RUNTIME", health), patch.object(guard, "pwd", account), \
         patch.object(scanner, "Engine", TimedWorker), \
         patch.object(response, "pause_one", side_effect=AssertionError("Unexpected pause")), \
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

        def timed_handle(*args):
            handle(*args)
            times["completed"] = monotonic()

        with patch.object(response, "handle", timed_handle), patch.object(response, "confirm", wraps=response.confirm) as checks:
            times["response"] = monotonic()
            require(response.run() == 0 and checks.call_count == 2, "Automatic response incomplete")
        require(len(scans) == 2 and scans[0][0] is not scans[1][0] and scans[0][1] == scans[1][1],
                "Missing independent signature confirmation")
        require(log.integrity()["valid"] and not path.exists(), "Unexpected state after response")
        actions = [r[0] for r in log.db.execute("SELECT action FROM activity WHERE actor='automatic' ORDER BY seq")]
        require(actions == ["response_requested", "quarantine_requested", "quarantined", "response_quarantined"],
                "Unexpected automatic activity")
        (key, info), = vault.items()
        box = vault.VAULT / key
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="build in /tmp and quarantine the harmless fixture")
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
            result = measure(Path(folder), headers)
        print(json.dumps(result, sort_keys=True))
