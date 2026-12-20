#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic local history workload. Never open an installed or personal journal."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

ROWS = 5000
ACTIVITIES = 20000
RUNS = 7
RULE = "file.launcher"
REASON = "Inert history benchmark"
SHA = "a" * 64


def require(condition):
    if not condition:
        raise RuntimeError("Journal fixture invariant failed")


def elapsed(operation):
    start = time.process_time_ns()
    operation()
    return round((time.process_time_ns() - start) / 1_000_000, 3)


def measure(source, home):
    os.environ["HOME"] = str(home)
    sys.path.insert(0, str(source))
    import decisions
    import events
    import ledger
    import scanner

    require(Path(events.__file__).resolve().parent == source and scanner.HOME == home
            and events.STATE == home / ".local/state/hearthav" and not events.STATE.exists())
    # These are log labels. No corresponding download is created, read or run.
    names = [f"/fixture/home/Downloads/document-{i:05d}.txt" for i in range(ROWS)]
    with closing(events.Log()) as log:
        db = log.db
        now = int(time.time())

        def insert():
            with db:
                db.execute("BEGIN IMMEDIATE")
                for name in names:
                    raw = os.fsencode(name)
                    key = decisions.key("review", raw, REASON, SHA, rule_id=RULE)
                    events.append_event(db, now, "review", raw, REASON, SHA, key, rule_id=RULE)

        insertion = elapsed(insert)
        with db:
            db.execute("BEGIN IMMEDIATE")
            for i in range(ACTIVITIES - ROWS - 1):
                ledger.add(db, "scan_started", "manual", files=i)

        def verify():
            check = log.integrity()
            require(check["valid"] and check["sequence"] == ACTIVITIES)
            require(db.execute("SELECT count(*) FROM events").fetchone() == (ROWS,))

        def repeat(start):
            for i in range(128):
                require(log.emit("review", names[(start + i * 137) % ROWS], REASON, SHA, rule_id=RULE))

        def append(start):
            for i in range(100):
                require(log.emit("review", f"/fixture/new-{start}-{i}.txt", REASON, SHA, rule_id=RULE))

        pages = db.execute("PRAGMA page_count").fetchone()[0]
        size = db.execute("PRAGMA page_size").fetchone()[0]
        verify()
        duplicates = [elapsed(lambda: repeat(i * 128)) for i in range(RUNS)]
        # A duplicate must not create either another event or another activity.
        checks = [elapsed(verify) for _ in range(RUNS)]
        novel = [elapsed(lambda: append(i)) for i in range(RUNS)]
        require(log.integrity()["valid"])
        require(db.execute("SELECT count(*) FROM events").fetchone() == (ROWS,))
        require(db.execute("SELECT max(id) FROM events").fetchone() == (ROWS + RUNS * 100,))
        return dict(events=ROWS, activities=ACTIVITIES, database_bytes=pages * size,
                    sqlite=sqlite3.sqlite_version, python=sys.version.split()[0],
                    cpu_ms=dict(initial_batch=insertion, repeat_128=duplicates,
                                full_verification=checks, append_100=novel))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2] / "HearthAV",
                        help="trusted HearthAV source directory")
    source = parser.parse_args().source.resolve(strict=True)
    require(os.getuid() == os.geteuid() != 0 and source != Path("/usr/lib/hearthav"))
    with tempfile.TemporaryDirectory(prefix="hearth-history-") as temp:
        print(json.dumps(measure(source, Path(temp)), sort_keys=True))


if __name__ == "__main__":
    main()
