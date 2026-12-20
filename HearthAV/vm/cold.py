#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Time installed on-demand response in a disposable managed guest only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
from time import monotonic, sleep


PATTERN = "Win.Test.ClamDropMonitoring-9973652-0"
HASH_MODE, PATTERN_MODE, FULL_MODE = "daily-hash", "daily-pattern", "full"


def variants(q, count, database):
    """Accept only this official inert test marker. No executable header or entry point."""
    import scanner
    ndb = scanner._daily_snapshot(b"daily.ndb")
    hsb = scanner._daily_snapshot(b"daily.hsb")
    q.require(ndb[:-1] == hsb[:-1] and ndb[1] == database, "Definitions changed during fixture setup")
    records = ndb[-1]
    prefix = PATTERN.encode("ascii") + b":1:*:"
    matches = [row for row in records.splitlines() if row.startswith(prefix)]
    q.require(len(matches) == 1 and len(matches[0]) == 2042 and
              sha256(matches[0]).hexdigest() == "d29c2e0de9e8358ecf194012f687eab888b40d01c828313894b330e7d4e1a53e",
              "Required official test entry is missing or changed")
    marker = bytes.fromhex(matches[0][len(prefix):].decode("ascii"))
    q.require(len(marker) == 1000 and
              sha256(marker).hexdigest() == "c5ca0dfeba4966f8069b66fe5d29a3338d7689a7ba4907e5257dd6571c2a3fc3",
              "Unexpected official test marker")
    # Two file-type bytes and a zero-filled prefix suffice for the test rule.
    # Vary the suffix while keeping size, type and the matched region fixed.
    files = [b"MZ" + bytes(254) + marker + b"variant %02d" % (i + 1) for i in range(count)]
    digests = {sha256(data).hexdigest().encode("ascii") for data in files}
    q.require(len(digests) == count and all(b"\n" + digest + b":" not in hsb[-1] for digest in digests),
              "Expected distinct fixtures without an exact daily SHA-256 entry")
    return files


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
            elif name.startswith("python") or name == q.DESK.name:
                q.require(not q.is_response(q.command(proc.name)), "Responder already present")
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
    observed = set()
    started = native = None
    modes = {(): FULL_MODE, (b"--daily-hash",): HASH_MODE, (b"--daily-pattern",): PATTERN_MODE}
    while True:
        q.require(relay.poll() is None, "Desktop relay exited")
        for child in children.read_text().split():
            try:
                args = q.command(child)
                if not q.is_response(args):
                    continue
                q.check_response(child, args, warm=False)
                if started is None:
                    started = monotonic()
                engines = q.workers(child)
                if engines:
                    q.require(len(engines) == 1, "Expected one independent engine")
                    engine = engines.pop()
                    argv = q.command(engine)
                    if len(argv) >= 2 and argv[0] == os.fsencode(q.LIB / "hearth-engine"):
                        flags = tuple(argv[2:])
                        q.require(flags in modes, "Unexpected verification command")
                        if native is None:
                            native = monotonic()
                        observed.add((child, engine, modes[flags]))
            except (FileNotFoundError, ProcessLookupError):
                continue
        # Continue through commit. Counting only the first process would
        # incorrectly label a fallback to full scanning as a fast verification.
        if stop.wait(0.01 if observed else 0.003):
            q.require(len(observed) == 1, "Expected one independent job and engine with no fallback")
            return observed.pop(), started, native


def trial(q, log, relay, monitor, primary, path, mode, count, *, data, rule, expected, used):
    q.require(relay.poll() is None and q.workers(monitor) == primary, "Monitor or relay changed")
    idle(q, primary)
    stop = Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        seen = pool.submit(job, q, relay, stop)
        try:
            original, seq, timing = q.observe(log.db, path, mode, data=data, rule=rule,
                                              expect_skipped_pause=expected == FULL_MODE)
        finally:
            stop.set()
        (responder, engine, actual), started, native = seen.result()
    q.require(actual == expected, f"Expected {expected} verifier, observed {actual}")
    q.require(not used.intersection((responder, engine)) and q.workers(monitor) == primary,
              "Reused responder or engine")
    used.update((responder, engine))
    q.verify(log, path, original, count, data=data)
    deadline = monotonic() + 40
    while any(Path(f"/proc/{pid}").exists() for pid in (responder, engine)):
        q.require(relay.poll() is None and monotonic() < deadline, "One-shot verifier did not exit")
        sleep(0.1)
    idle(q, primary)
    timing.update(verifier=actual, responder_to_engine_ms=round((native - started)*1000, 2))
    if rule is not None:
        timing.update(sha256=sha256(data).hexdigest())
    stage = "full_control" if actual == FULL_MODE else "cold_isolated"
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
    parser.add_argument("--samples", type=int, choices=range(1, 6))
    parser.add_argument("--pattern", action="store_true", help="require the official body-pattern test rule")
    parser.add_argument("--full-control", action="store_true")
    args = parser.parse_args()
    samples = args.samples or (5 if args.pattern else 1)
    if args.pattern and samples < 2:
        parser.error("The pattern comparison needs at least two distinct positive samples")
    sys.path.insert(0, str(q.LIB))
    import events
    import notify
    import preferences

    root = q.downloads()
    initial, _ = q.ready()
    monitor = initial["pid"]
    primary = q.workers(monitor)
    q.require(str(root) in initial["folders"] and len(primary) == 1, "Missing managed monitor")
    idle(q, primary)
    total = samples + 1 + int(args.full_control)
    payloads = variants(q, total, initial["database"]) if args.pattern else [q.DATA] * total
    rule = "ClamAV · " + PATTERN if args.pattern else None
    expected = PATTERN_MODE if args.pattern else HASH_MODE
    used = set(primary)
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
            q.output("cold_ready", profile=str(root), verifier=expected,
                     engine=status["engine"], database=status["database"],
                     signatures=status["signatures"], landlock=status["landlock"])
            positive = []
            for index in range(samples):
                _, timing = trial(q, log, relay, monitor, primary, root / f"cold-{index}.txt",
                                  0o600, index + 1, data=payloads[index], rule=rule, expected=expected, used=used)
                positive.append(timing)
            seq, refusal = trial(q, log, relay, monitor, primary, root / "cold-shared.txt", 0o602, samples,
                                 data=payloads[samples], rule=rule, expected=expected, used=used)
            full = None
            if args.full_control:
                # Process pause requires full verification. Neither inert
                # fixture is an ELF image, so no process receives a signal.
                policy = preferences.save({"pause_process": True}, log, approved_root=root)
                deadline = monotonic() + 30
                while notify.load(q.STATE / "status.json").get("protections") != policy:
                    q.require(monotonic() < deadline, "Monitor did not acknowledge the full control")
                    sleep(0.2)
                seq, full = trial(q, log, relay, monitor, primary, root / "full-control.txt",
                                  0o600, samples + 1, data=payloads[-1], rule=rule,
                                  expected=FULL_MODE, used=used)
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
          rule=rule, distinct_files=len(set(payloads)), fresh_jobs=total, profile=str(root),
          launcher=q.DESK.name if q.DESK.exists() else "python3",
          refusal=refusal, full_control=full, shared_refused=True, guard_anchored=True, on_demand=True),
          sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
