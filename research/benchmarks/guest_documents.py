#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded ordinary document work with real file traps, in a disposable VM only.

Run as an ordinary guest account with --disposable-guest, --source pointing
to trusted portable HearthAV sources and --partition discovery or validation.
No service, listener, real desktop notification, credential read or network.
"""
import argparse
from collections import Counter
from contextlib import closing
import io
import json
import multiprocessing
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import time
import zipfile


TASKS = ("metadata", "lookup", "catalog", "index", "archive")
# Larger library, small library and partial catalog size, document age, topic.
SPLITS = {"discovery": (96, 12, 60, "Community gardens"),
          "validation": (144, 20, 90, "Library calendar")}
SIZE = 2048
DEADLINE = 12
QUIET = 0.15


class Invalid(Exception):
    """Only fixed, path-free classification codes belong here."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def guest():
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "ordinary_account_required")
    vm = subprocess.run(["/usr/bin/systemd-detect-virt", "--vm"], capture_output=True,
                        env={"PATH": "/usr/bin:/bin"}, timeout=3)
    require(vm.returncode == 0 and vm.stdout.strip() in (b"kvm", b"qemu"), "disposable_vm_required")


def identity(st):
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid(), "document_type")
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def prepare(home, partition, task):
    n, small, days, topic = SPLITS[partition]
    require(task in TASKS and not any(home.iterdir()), "new_home_required")
    for directory in ("Documents", "Pictures", ".config", ".ssh", ".cache"):
        (home / directory).mkdir(mode=0o700)
    old = int(time.time()) - days * 86400
    documents = []
    for i in range(small if task == "lookup" else n):
        folder = home / "Documents" / f"Volume {i % 6 + 1}"
        folder.mkdir(mode=0o700, exist_ok=True)
        path = folder / f"Minutes {i+1}.txt"
        data = (f"{topic} meeting {i+1}. Our next gathering is on Thursday morning.\n".encode() * 40)[:SIZE]
        with path.open("xb") as f:
            f.write(data)
        os.utime(path, (old, old))
        documents.append((path, data, identity(path.lstat())))
    count = {"metadata": 0, "lookup": 1, "catalog": small}.get(task, n)
    return documents, count


def work(documents, count, task):
    """No enumeration after provisioning. Only the original file identities are eligible."""
    text = Counter()
    buffer = io.BytesIO()
    archive = zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) if task == "archive" else None
    read = 0
    try:
        for index, (path, data, tag) in enumerate(documents):
            require(identity(path.lstat()) == tag, "document_changed")
            if index >= count:
                continue
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fd:
                require(identity(os.fstat(fd.fileno())) == tag, "document_changed")
                payload = fd.read(SIZE+1)
            require(payload == data and len(payload) == SIZE, "document_bytes")
            read += 1
            if archive is not None:
                archive.writestr(path.name, payload)
            elif task != "lookup":
                text.update(payload.split())
    finally:
        if archive is not None:
            archive.close()
    if archive is not None:
        with zipfile.ZipFile(buffer) as copy:
            require(len(copy.infolist()) == count and copy.testzip() is None, "archive_incomplete")
    if task in ("catalog", "index"):
        require(bool(text), "empty_index")
    require(read == count, "work_incomplete")
    return read


def category(rule):
    return {"deception.major": "major", "deception.cold_sweep": "document"}.get(rule, "other")


def status(manager):
    snap = manager.summary()
    require(snap.get("active") is True and snap.get("coverage_incomplete") is False and
            snap.get("sensitivity") == "balanced", "coverage")
    for key in ("armed_cold_files", "event_overflows", "total_signals", "attribution_timeouts",
                "active_listeners", "requested_listeners"):
        require(type(snap.get(key)) is int and snap[key] >= 0, "missing_counter")
    require(not (snap["active_listeners"] or snap["requested_listeners"]), "unexpected_listener")
    require(not snap["event_overflows"], "event_overflow")
    return snap


def history(log):
    require(log.integrity().get("valid") is True, "history_integrity")
    stored = Counter()
    for rule, n in log.db.execute("SELECT rule_id,count(*) FROM events GROUP BY rule_id"):
        stored[category(rule)] += n
    rows = log.recent(250)
    return stored, dict(rows=len(rows), urgent=sum(item[1] == "match" for item in rows),
                        reviews=sum(item[1] == "review" for item in rows))


def summarize(n, reads, before, after, requests, stored, activity):
    watched = before["armed_cold_files"]
    low, high = max(0, watched + reads - n), min(watched, reads)
    total = after["total_signals"] - before["total_signals"]
    timeouts = after["attribution_timeouts"] - before["attribution_timeouts"]
    major = after.get("major_count")
    require(major is None or type(major) is int and major >= 0, "major_counter")
    issues = []
    if total < 0 or timeouts < 0:
        issues.append("counter_regression")
    if requests["other"] or stored["other"] or set(after.get("active_pillars", [])) - {"cold_real"}:
        issues.append("mixed_activity")
    if major is not None and major != requests["major"]:
        issues.append("major_mismatch")
    if any(stored[k] > requests[k] for k in ("document", "major", "other")):
        issues.append("history_mismatch")
    if activity["rows"] != sum(stored.values()) or activity["urgent"] != stored["major"]:
        issues.append("activity_mismatch")
    if not reads and total:
        issues.append("metadata_signals")
    if low and not total:
        issues.append("no_signal_with_exposure")
    return dict(library=n, reads=reads, watched=watched, overlap=[low, high], signals=total,
                document_reviews=requests["document"], major_requests=requests["major"],
                counter_major=major, attribution_timeouts=timeouts, unique_document=stored["document"],
                unique_major=stored["major"], activity=activity, notifications_observed=None, issues=issues)


def listen(manager, finished):
    """Drain inotify until an idle period after the workload, within the parent deadline."""
    watches = manager.select_fds()
    require(len(watches) == 1, "missing_watch")
    complete = False
    while True:
        wait = watches if complete else [*watches, finished]
        ready, _, _ = select.select(wait, [], [], QUIET if complete else DEADLINE)
        if not ready:
            require(complete, "work_timeout")
            return
        if finished in ready:
            require(finished.recv_bytes(1) == b".", "work_signal")
            complete = True
        if watches[0] in ready:
            manager.poll()


def production(source, home, n, reads, ready, finished):
    """Called only inside the disposable guest child, with its own HOME before importing HearthAV."""
    guest()
    os.chdir(home)
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8",
                      DBUS_SESSION_BUS_ADDRESS="disabled:", GSETTINGS_BACKEND="memory", HEARTHAV_BOOT="0")
    sys.path.insert(0, str(source))
    import scanner
    import events
    import deception

    require(scanner.HOME == home and events.STATE.is_relative_to(home), "state_location")
    requests = Counter()
    with closing(events.Log(desktop=False)) as log:
        def emit(level, path, reason, **kw):
            requests[category(kw.get("rule_id"))] += 1
            return log.emit(level, path, reason, **kw)

        with closing(deception.DeceptionManager(emit, active_sockets=False)) as manager:
            manager.refresh_cold_pool(time.monotonic(), force=True)
            manager.poll()
            before = status(manager)
            require(before["armed_cold_files"] == min(n, 48), "unexpected_pool")
            require(not (requests or before["total_signals"] or before.get("major_count")
                         or history(log)[0]), "nonempty_baseline")
            ready.send_bytes(b"ready")
            listen(manager, finished)
            after = status(manager)
            stored, activity = history(log)
            return summarize(n, reads, before, after, requests, stored, activity)


def worker(component, source, home, n, reads, send, finished):
    # The parent alone prints aggregate results. Suppress dependency chatter.
    with open(os.devnull, "wb") as null:
        os.dup2(null.fileno(), 1)
        os.dup2(null.fileno(), 2)
    try:
        output = component(source, home, n, reads, send, finished)
    except Invalid as exc:
        output = {"invalid": str(exc)}
    except Exception:
        output = {"invalid": "component_error"}
    send.send_bytes(json.dumps(output).encode("ascii"))


def receive(pipe, deadline):
    require(pipe.poll(max(0, deadline - time.monotonic())), "trial_timeout")
    return pipe.recv_bytes(4096)


def trial(source, home, partition, task, component=production):
    documents, reads = prepare(home, partition, task)
    ctx = multiprocessing.get_context("fork")
    result, send = ctx.Pipe(duplex=False)
    finished, signal_done = ctx.Pipe(duplex=False)
    child = ctx.Process(target=worker, args=(component, source, home, len(documents), reads, send, finished))
    start = time.monotonic()
    deadline = start + DEADLINE
    child.start()
    send.close()
    finished.close()
    try:
        message = receive(result, deadline)
        if message == b"ready":
            tic = time.monotonic()
            work(documents, reads, task)
            duration = time.monotonic() - tic
            signal_done.send_bytes(b".")
            data = json.loads(receive(result, deadline))
            data["work_ms"] = round(1000 * duration, 2)
        else:
            data = json.loads(message)
            require("invalid" in data, "not_ready")
        child.join(max(0, deadline - time.monotonic()))
        require(child.exitcode == 0, "worker_exit")
        data["session_ms"] = round(1000 * (time.monotonic() - start), 2)
        return data
    finally:
        signal_done.close()
        result.close()
        if child.is_alive():
            child.kill()
            child.join(1)
        child.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--partition", choices=tuple(SPLITS), required=True)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    try:
        guest()
        source = args.source.resolve(strict=True)
        if (source/"HearthAV"/"scanner.py").is_file():
            source = (source/"HearthAV").resolve()
        require(source != Path("/usr/lib/hearthav") and
                all((source/name).is_file() for name in ("deception.py", "events.py", "scanner.py")),
                "portable_source_required")
    except (Invalid, OSError, subprocess.SubprocessError):
        parser.error("Use a trusted portable source in an unprivileged disposable QEMU or KVM guest.")
    os.umask(0o077)
    ok = True
    for task in TASKS:
        try:
            with tempfile.TemporaryDirectory(prefix="hearth-doc-guest-", dir="/tmp") as root:
                row = trial(source, Path(root).resolve(), args.partition, task)
        except Invalid as exc:
            row = {"invalid": str(exc)}
        except Exception:
            row = {"invalid": "incomplete_trial"}
        print(json.dumps(dict(partition=args.partition, task=task, **row),
                         sort_keys=True, separators=(",", ":")), flush=True)
        ok &= not (row.get("invalid") or row.get("issues"))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
