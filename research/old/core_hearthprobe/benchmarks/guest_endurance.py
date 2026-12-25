#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Run an installed alert-only monitor trial inside a disposable QEMU guest.

Copy HearthAV/vm/desktop_lifecycle.py alongside this script. Use the regular
guest account and the same home fixture as the desktop lifecycle test.
Run interactively with --disposable-guest. Stdout is path-free JSON Lines.
The interval uses a fixed monotonic clock so a slow scan cannot hide drift.
"""
import argparse
import collections
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desktop_lifecycle import (APP, HOME, MARKER, SERVICE, STATE, check_live_decoys,
                               require, run, status)

PRESERVE = HOME / "Documents/preserve.txt"
INBOX = HOME / "Downloads"
DB = (STATE / "history.sqlite").as_uri() + "?mode=ro"


def report(**data):
    print(json.dumps(data, sort_keys=True, separators=(",", ":")), flush=True)


def controlled_zip(name, content):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(zipfile.ZipInfo(name), content, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def unit_stats(name, user):
    scope = ["--user"] if user else []
    raw = run("systemctl", *scope, "show", "-p", "ControlGroup,NRestarts,ActiveState", name)
    info = dict(line.split("=", 1) for line in raw.splitlines())
    group = Path("/sys/fs/cgroup") / info["ControlGroup"].lstrip("/")
    require(group.name == name and info["ActiveState"] == "active", "Unit inactive")

    def field(file, key):
        return int(dict(row.split() for row in (group / file).read_text().splitlines())[key])

    return dict(restarts=int(info["NRestarts"]), cpu_us=field("cpu.stat", "usage_usec"),
                memory=int((group / "memory.current").read_text()),
                anon=field("memory.stat", "anon"), oom=field("memory.events", "oom_kill"))


class Heartbeats:
    def __init__(self, first):
        self.pid = first["pid"]
        self.sequence = first["audit"]["sequence"]
        self.problems = collections.Counter()
        self.samples = 0
        self.walks = 0
        self.last_walk = first["last_walk"]
        self.max_age = self.max_pending = 0
        self.phases = collections.Counter()
        self.last = first

    def sample(self):
        self.samples += 1
        try:
            d = json.loads((STATE / "status.json").read_bytes())
        except (OSError, ValueError):
            self.problems["no_report"] += 1
            return
        self.last = d
        age = time.time() - d["updated"]
        self.max_age = max(age, self.max_age)
        self.max_pending = max(d["pending"], self.max_pending)
        self.phases[d["phase"]] += 1
        if d["last_walk"] != self.last_walk:
            self.last_walk = d["last_walk"]
            self.walks += 1
        # Abort the fixture immediately if a response setting has changed.
        require(d["protections"]["pause_process"] is False and
                d["protections"]["auto_quarantine"] is False, "Expected alert-only mode")
        for key, ok in (
            ("heartbeat", -2 <= age <= 30),
            ("pid", d["pid"] == self.pid),
            ("audit", d["audit"]["valid"] is True and d["audit"]["sequence"] >= self.sequence),
            ("watches", d["watches"] >= 3),
            ("traps", d["deception"]["active"] and not d["deception"]["coverage_incomplete"]
             and d["deception"]["event_overflows"] == 0),
            ("definitions", -3600 <= time.time() - d.get("db_time", 0) < 72 * 3600),
            ("phase", d["phase"] == "Monitoring"),
        ):
            if not ok:
                self.problems[key] += 1
        self.sequence = max(d["audit"]["sequence"], self.sequence)
        for key in ("coverage_errors", "event_losses", "early_review_drops",
                    "config_error", "profile_error", "xdg_changed"):
            if d[key]:
                self.problems[key] += 1

    def until(self, deadline):
        self.sample()
        while time.monotonic() < deadline:
            time.sleep(max(0, min(15, deadline - time.monotonic())))
            self.sample()

    def summary(self):
        d = self.last
        return dict(samples=self.samples, faults=dict(self.problems), walks=self.walks,
                    max_age_s=round(self.max_age, 3), max_pending=self.max_pending,
                    phases=dict(self.phases), sequence=self.sequence, database=d.get("database"),
                    counts=d["counts"], learning_paused=d["learning_paused"])


def matches(db, path):
    return db.execute("SELECT level,sha,reason,rule_id FROM events WHERE path=? ORDER BY id",
                      (os.fsencode(path),)).fetchall()


def expose(index, seen):
    single = controlled_zip("control.txt", MARKER)
    kind, data = (("plain", MARKER), ("zip", single),
                  ("nested", controlled_zip("inner.zip", single)))[index % 3]
    suffix = ".txt" if kind == "plain" else ".zip"
    digest = hashlib.sha256(data).hexdigest()
    note_bytes = f"Ordinary guest meeting notes {index}.\n".encode("ascii")
    with tempfile.NamedTemporaryFile(dir=INBOX, suffix=".txt", delete=False) as note:
        note.write(note_bytes)
    note_path = Path(note.name)
    with tempfile.NamedTemporaryFile(dir=HOME if index % 2 else INBOX,
                                     suffix=suffix, delete=False) as control:
        control.write(data)
        path = Path(control.name)
        control.flush()
        start = time.monotonic()
    if index % 2:
        # A unique name in Downloads. Do not replace an existing file.
        destination = INBOX / path.name
        require(not os.path.lexists(destination), "Unexpected destination")
        start = time.monotonic()
        path = path.rename(destination)
    seen.append((path, note_path, digest))
    latency = None
    try:
        with contextlib.closing(sqlite3.connect(DB, uri=True, timeout=2)) as db:
            while time.monotonic() - start < 60:
                if any(level == "match" and rule == "clamav.match"
                       and sha == digest and "eicar" in reason.lower()
                       for level, sha, reason, rule in matches(db, path)):
                    latency = round((time.monotonic() - start) * 1000, 3)
                    break
                time.sleep(0.025)
            # Give the negative control time to reach the same queue.
            time.sleep(2)
            quiet = not matches(db, note_path)
        return dict(kind=kind, arrival="move" if index % 2 else "close",
                    latency_ms=latency, note_quiet=quiet,
                    preserved=path.read_bytes() == data and note_path.read_bytes() == note_bytes)
    finally:
        for item, owned in ((path, data), (note_path, note_bytes)):
            if item.exists() and item.read_bytes() == owned:
                item.unlink()


def classify(rows, digest):
    # The core and desktop produce independent evidence and can finish in either order.
    kinds = []
    for level, sha, reason, rule in rows:
        if sha != digest:
            return "unexpected"
        if level == "match" and rule == "clamav.match" and "eicar" in reason.lower():
            kinds.append("match")
        elif level == "review" and rule == "fusion.yara":
            kinds.append("review")
        else:
            return "unexpected"
    return {("match",): "signature_only", ("match", "review"): "signature_first",
            ("review", "match"): "review_first"}.get(tuple(kinds), "unexpected")


def verify_history(seen, initial):
    import ledger
    with contextlib.closing(sqlite3.connect(DB, uri=True, timeout=5)) as db:
        db.execute("BEGIN")
        chain = ledger.verify(db)
        unwanted = db.execute("SELECT COUNT(*) FROM activity WHERE seq>? AND "
                              "(action LIKE '%quarantin%' OR action LIKE '%paus%')",
                              (initial,)).fetchone()[0]
        order = collections.Counter()
        quiet = 0
        for path, note, digest in seen:
            order[classify(matches(db, path), digest)] += 1
            quiet += not matches(db, note)
        return dict(valid=chain["valid"], actions=unwanted, order=order, quiet=quiet,
                    exact=len(seen) - order["unexpected"],
                    sequence=chain.get("sequence"), issue=chain.get("issue"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--rounds", type=int, default=49)
    parser.add_argument("--interval", type=int, default=1215)
    parser.add_argument("--initial-quiet", type=int, default=300)
    args = parser.parse_args()
    require(1 <= args.rounds <= 500 and args.interval >= 5 and args.initial_quiet >= 0,
            "Invalid experiment duration")
    require(os.getuid() == os.geteuid() != 0 and run("systemd-detect-virt", "--vm") in ("kvm", "qemu"),
            "Requires an unprivileged test account in a disposable QEMU guest")
    require(INBOX.is_dir() and not INBOX.is_symlink() and
            PRESERVE.read_bytes() == b"test document for HearthAV lifecycle\n", "Guest fixture absent")
    sys.path.insert(0, str(APP))
    import core_alerts
    first = status()
    check_live_decoys(first)
    watch = Heartbeats(first)
    start = time.monotonic()
    seen = []
    passed = True
    report(begin=vars(args), engine=first["engine"], database=first["database"],
           signatures=first["signatures"], landlock=first["landlock"])
    for i in range(args.rounds):
        target = start + args.initial_quiet + args.interval * i
        watch.until(target)
        elapsed = time.monotonic() - start
        outcome = expose(i, seen)
        watch.sample()
        core = core_alerts.current_status()
        user = unit_stats(SERVICE, True)
        system = unit_stats("hearthd.service", False)
        ok = (outcome["latency_ms"] is not None and outcome["note_quiet"] and outcome["preserved"]
              and core.get("mode") in ("cgroup", "lsm") and core.get("profile") == "off"
              and not any(unit[k] for unit in (user, system) for k in ("restarts", "oom")))
        passed &= ok
        report(round=i + 1, elapsed_s=round(elapsed, 3), observed=outcome, ok=ok,
               desktop=user, system=system, core=core.get("mode"), heartbeat=watch.summary())
    check_live_decoys(watch.last)
    history = verify_history(seen, first["audit"]["sequence"])
    passed &= (not watch.problems and history["exact"] == history["quiet"] == args.rounds
               and history["valid"] and not history["actions"]
               and PRESERVE.read_bytes() == b"test document for HearthAV lifecycle\n")
    report(end=history, heartbeat=watch.summary(), passed=passed)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
