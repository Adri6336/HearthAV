#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Measure ordinary document notification requests on a disposable Fedora guest.

Use a dedicated user without a desktop or notification service. The receiver
and all scan files are private to that guest. No file paths or contents in
the result. Only this new experiment opts into a test notification service.
"""
import argparse
from collections import Counter
from contextlib import closing
from functools import partial
import hashlib
import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest_documents as docs


def observe(app, home, n, reads, ready, finished, *, delay):
    # Initialize the bus and GLib only after forking the monitored child.
    from guest_notice import Receiver, verify_guest
    run, bus = verify_guest(app)
    os.chdir(home)
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8", GSETTINGS_BACKEND="memory",
                      XDG_RUNTIME_DIR=str(run), DBUS_SESSION_BUS_ADDRESS="unix:path="+str(bus), HEARTHAV_BOOT="0")
    sys.path.insert(0, str(app))
    import scanner
    import events
    import deception
    import voices

    docs.require(scanner.HOME == home and events.STATE.is_relative_to(home)
                 and not scanner.DESKTOP_INSTALL, "state_location")
    options = dict(background=True) if "background" in inspect.signature(events.Log).parameters else {}
    requests = Counter()
    with Receiver(delay) as service, patch.object(voices, "play") as audio, \
            closing(events.Log(desktop=True, **options)) as log:
        service.start = time.monotonic()
        service.phase = "documents"

        def emit(level, path, reason, **kw):
            requests[docs.category(kw.get("rule_id"))] += 1
            return log.emit(level, path, reason, **kw)

        with closing(deception.DeceptionManager(emit, active_sockets=False)) as manager:
            manager.refresh_cold_pool(time.monotonic(), force=True)
            manager.poll()
            before = docs.status(manager)
            docs.require(before["armed_cold_files"] == min(n, 48), "unexpected_pool")
            docs.require(not (requests or before["total_signals"] or before.get("major_count")
                             or docs.history(log)[0] or service.calls), "nonempty_baseline")
            service.start = time.monotonic()
            ready.send_bytes(b"ready")
            docs.listen(manager, finished)
            observation_ms = round((time.monotonic() - service.start)*1000, 3)
            if options:
                log.drain_notices()
            after = docs.status(manager)
            stored, activity = docs.history(log)
            result = docs.summarize(n, reads, before, after, requests, stored, activity)
        delivered = Counter(t["kind"] for t in service.calls if "reply_ms" in t and t["accepted"])
        expected = Counter()
        if stored["major"]:
            expected["major"] = 1
        if stored["document"]:
            expected["review"] = 1
        if delivered != expected or not service.valid or len(service.calls) != sum(delivered.values()):
            result["issues"].append("delivery_mismatch")
        result.update(background=bool(options), notifications_observed=dict(delivered), audio_calls=audio.call_count,
                      observed_ms=observation_ms, verified=True,
                      urgent_at_ms=[t["at_ms"] for t in service.calls if t["urgent"]])
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--delay", type=int, choices=(0, 1400), required=True)
    parser.add_argument("--partition", choices=tuple(docs.SPLITS), required=True)
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    docs.guest()
    docs.require(os.uname().nodename == "hearth-storageqa" and args.app.is_absolute()
                 and args.app.resolve(strict=True) == args.app and args.app.is_relative_to(Path.home())
                 and args.app.stat().st_uid == os.getuid(), "guest_account_required")
    software = hashlib.sha256((args.app/"SHA256SUMS").read_bytes()).hexdigest()
    failed = False
    for task in docs.TASKS:
        with tempfile.TemporaryDirectory() as folder:
            result = docs.trial(args.app, Path(folder), args.partition, task, partial(observe, delay=args.delay))
        failed |= "invalid" in result or bool(result["issues"])
        print(json.dumps(dict(task=task, software=software, delay=args.delay, partition=args.partition,
                              **result), sort_keys=True), flush=True)
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
