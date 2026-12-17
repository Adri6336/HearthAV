#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Time installed on-demand response in a disposable managed guest only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
from time import monotonic, sleep


def idle(q, primary):
    """Only the monitor engine may be present before writing a fixture."""
    q.require(not os.path.lexists(q.STATE / "responder.json"), "Unexpected warm responder status")
    engines = set()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            if proc.stat().st_uid != os.getuid():
                continue
            name = (proc / "comm").read_text().strip()
            if name == "hearth-engine":
                engines.add(proc.name)
            elif name.startswith("python"):
                with (proc / "cmdline").open("rb") as stream:
                    args = stream.read(4096).split(b"\0")
                q.require(os.fsencode(q.LIB / "response.py") not in args, "Responder already present")
        except (FileNotFoundError, ProcessLookupError):
            continue
    q.require(engines == primary, "Expected exactly the original monitor engine")


def watching(relay):
    # The packaged relay arms this watch after its ordinary login grace period.
    folder = Path(f"/proc/{relay.pid}/fdinfo")
    for fd in folder.iterdir():
        try:
            if "\ninotify wd:" in fd.read_text():
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def job(q, relay, stop):
    """Observe the actual one-shot process chain without instrumenting the package."""
    children = Path(f"/proc/{relay.pid}/task/{relay.pid}/children")
    while True:
        q.require(relay.poll() is None, "Desktop relay exited")
        for child in children.read_text().split():
            proc = Path("/proc") / child
            try:
                args = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
                response = os.fsencode(q.LIB / "response.py")
                if response not in args:
                    continue
                q.require(args[-1] == response and b"--warm" not in args and
                          proc.stat().st_uid == os.getuid(), "Expected unprivileged on-demand job")
                engines = q.workers(child)
                if engines:
                    q.require(len(engines) == 1, "Expected one independent engine")
                    engine = engines.pop()
                    worker_args = (Path("/proc") / engine / "cmdline").read_bytes().split(b"\0")
                    if os.fsencode(q.LIB / "hearth-engine") in worker_args:
                        return child, engine, b"--daily-hash" in worker_args
            except (FileNotFoundError, ProcessLookupError):
                continue
        if stop.wait(0.003):
            raise RuntimeError("Did not observe the independent verification process and engine")


def trial(q, log, relay, monitor, primary, path, mode, count, *, narrow=True):
    q.require(relay.poll() is None and q.workers(monitor) == primary, "Monitor or relay changed")
    idle(q, primary)
    stop = Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        seen = pool.submit(job, q, relay, stop)
        try:
            original, seq, timing = q.observe(log.db, path, mode)
        finally:
            stop.set()
        responder, engine, daily = seen.result()
    q.require(daily == narrow, "Unexpected verifier mode. Check available official definitions")
    q.require(engine not in primary and q.workers(monitor) == primary, "Reused monitor engine")
    q.verify(log, path, original, count)
    deadline = monotonic() + 40
    while any(Path(f"/proc/{pid}").exists() for pid in (responder, engine)):
        q.require(relay.poll() is None and monotonic() < deadline, "One-shot verifier did not exit")
        sleep(0.1)
    idle(q, primary)
    stage = "cold_isolated" if narrow else "full_control"
    q.output(stage if mode == 0o600 else "cold_refused", **timing)
    return seq, timing


def main():
    if (Path(__file__).resolve() != Path("/cold.py") or not sys.flags.isolated or not sys.flags.no_site
            or os.getuid() != 1000 or "hearth_vm_fixture" not in Path("/proc/cmdline").read_text().split()):
        raise SystemExit("Requires the disposable test guest and python3 -IBS")
    sys.path.insert(0, "/")
    import quarantine as q
    q.guest_only()
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--full-control", action="store_true")
    args = parser.parse_args()
    samples = args.samples
    sys.path.insert(0, str(q.LIB))
    import audit
    import events
    import notify
    import preferences
    import scanner
    import vault

    root = scanner.response_root()
    q.require(root == q.MANAGED / "Downloads" and root.resolve() == root and
              audit.downloads_policy() == "ready" and not any(root.iterdir()) and not list(vault.items()),
              "Expected empty verified managed Downloads and vault")
    initial, _ = q.ready()
    monitor = initial["pid"]
    primary = q.workers(monitor)
    q.require(str(root) in initial["folders"] and len(primary) == 1, "Missing managed monitor")
    idle(q, primary)
    with closing(events.Log()) as log:
        policy = preferences.save({"auto_quarantine": True, "pause_process": False}, log,
                                  approved_root=root)
        relay = subprocess.Popen(["/usr/bin/python3", "-IBS", str(q.LIB / "notify.py"), "--on-demand"],
                                 cwd="/", env={"PATH": "/usr/bin:/bin", "HOME": str(q.HOME)})
        try:
            deadline = monotonic() + 90
            while not watching(relay) or notify.load(q.STATE / "status.json").get("protections") != policy:
                q.require(relay.poll() is None and monotonic() < deadline, "Relay or monitor not ready")
                sleep(0.1)
            status, _ = q.ready()
            q.require(status["pid"] == monitor and status["protections"] == policy and
                      not status.get("request_id") and log.integrity()["valid"], "Unexpected initial state")
            q.output("cold_ready", engine=status["engine"], database=status["database"],
                     signatures=status["signatures"], landlock=status["landlock"])
            positive = []
            for index in range(samples):
                _, timing = trial(q, log, relay, monitor, primary, root / f"cold-{index}.txt",
                                  0o600, index + 1)
                positive.append(timing)
            seq, refusal = trial(q, log, relay, monitor, primary, root / "cold-shared.txt", 0o620, samples)
            full = None
            if args.full_control:
                # Process pause requires full verification. The fixture is a
                # non-executable text file, so no process receives a signal.
                policy = preferences.save({"pause_process": True}, log, approved_root=root)
                deadline = monotonic() + 30
                while notify.load(q.STATE / "status.json").get("protections") != policy:
                    q.require(monotonic() < deadline, "Monitor did not acknowledge the full control")
                    sleep(0.2)
                seq, full = trial(q, log, relay, monitor, primary, root / "full-control.txt",
                                  0o600, samples + 1, narrow=False)
            preferences.save({"auto_quarantine": False, "pause_process": False}, log, approved_root=root)
            checkpoint = log.db.execute("SELECT sequence FROM activity_meta WHERE id=1").fetchone()[0]
            final, _ = q.ready(checkpoint=checkpoint)
            q.require(checkpoint > seq and final["pid"] == monitor and relay.poll() is None and
                      log.integrity()["valid"] and not preferences.read(log)["auto_quarantine"],
                      "Missing checkpoint, opt-out or verified activity")
            idle(q, primary)
        finally:
            relay.terminate()
            relay.wait(timeout=15)
    worst = max(positive, key=lambda sample: sample["upper_ms"])
    print("COLD_RESULT", json.dumps(dict(**worst, samples=samples, positive=positive,
          refusal=refusal, full_control=full, shared_refused=True, guard_anchored=True, on_demand=True),
          sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
