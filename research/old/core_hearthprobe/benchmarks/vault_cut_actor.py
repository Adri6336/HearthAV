#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""In-guest component of vm_vault_cut.py. No host-side entry point."""
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import sys


def verify(ok, error):
    if not ok:
        raise RuntimeError(error)


def report(tag, **fields):
    print(tag, json.dumps(fields, sort_keys=True, separators=(",", ":")), flush=True)


def setup():
    verify(os.getuid() == os.geteuid() == 0 and os.getppid() == 1 and __debug__, "Guest init required")
    args = Path("/proc/cmdline").read_text().strip().split()
    verify("hearth_vault_test" in args and "root=/dev/vda" in args and "init=/init" in args,
           "Guest boot only")
    verify(Path("/sys/class/block/vdb/size").read_text().strip() == "131072", "Unexpected test size")
    verify(sorted(p.name for p in Path("/sys/class/net").iterdir()) == ["lo"], "Unexpected network")
    volume = Path("/fixture")
    verify(volume.is_mount() and (volume / ".disposable").read_bytes() == b"HearthAV file trial\n",
           "Use only a new fixture volume")
    options = {k: v for k, _, v in (arg.partition("=") for arg in args)}
    stage, policy, phase = (options[k] for k in ("boundary", "flush", "phase"))
    verify(re.fullmatch("[QR][1-9]", stage) and policy in ("natural", "sync")
           and phase in ("interrupt", "observe"), "Unknown trial")
    home = volume / "hearth-vault-restart-test"
    os.umask(0o077)
    if phase == "interrupt":
        home.mkdir(mode=0o700)
        os.chown(home, 1000, 1000)
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    verify(os.getuid() == os.geteuid() == home.lstat().st_uid == 1000 and
           stat.S_IMODE(home.lstat().st_mode) == 0o700, "Private ordinary home required")
    os.environ.clear()
    os.environ.update(HOME=str(home), TMPDIR=str(home), LANG="C.UTF-8", PATH="/bin:/usr/bin")
    os.chdir(home)
    sys.path.insert(0, "/qa")
    return home, stage, policy, phase


def interrupt(home, stage, policy, fixture):
    import events
    original = home / "note.txt"
    original.write_bytes(fixture.NOTE)
    original.chmod(fixture.ORIGINAL)
    saved = fixture.identity(original)
    (home / "identity.json").write_text(json.dumps([stage, policy, saved]))
    os.sync()
    settings = []
    initialize = events.Log.__init__

    def init(self, *args, **kwargs):
        initialize(self, *args, **kwargs)
        settings.append([self.db.execute("PRAGMA journal_mode").fetchone()[0],
                         self.db.execute("PRAGMA synchronous").fetchone()[0]])

    def stop(exit_code):
        verify(exit_code == fixture.EXIT and settings, "Invalid boundary")
        if policy == "sync":
            os.sync()
        report("VAULT_STOP", stage=stage, policy=policy, sqlite=sqlite3.sqlite_version,
               settings=settings, kernel=os.uname().release)
        # The VM controller terminates this guest without returning to the
        # fixture, unwinding its transaction or unmounting its filesystems.
        while True:
            signal.pause()

    events.Log.__init__ = init
    sys.stdin = io.StringIO(json.dumps(["interrupt", stage, saved]))
    os._exit = stop
    fixture.child()
    raise AssertionError("Expected a boundary signal")


def observe(home, stage, policy, fixture):
    import events
    import guard
    import ledger
    import scanner
    import vault
    guard.managed_generation = guard.local_anchor = lambda: None
    vault.HOME = scanner.HOME = home
    vault.STATE = scanner.STATE = events.STATE = home / ".local/state/hearthav"
    vault.VAULT = vault.STATE / "quarantine"
    vault._locations = lambda: [(vault.VAULT, None)]
    original = home / "note.txt"
    case, flavor, saved = json.loads((home / "identity.json").read_text())
    verify((case, flavor) == (stage, policy), "Different image")
    boxes = list(vault.VAULT.iterdir()) if vault.VAULT.is_dir() else []
    verify(len(boxes) <= 1, "Multiple records")
    box = boxes[0] if boxes else None
    inside = box is not None and (box / "payload").exists()
    verify(int(inside) + int(original.exists()) == 1, "Missing or duplicated document")
    path = box / "payload" if inside else original
    verify(fixture.identity(path) == saved, "Bytes, identity or ownership changed")
    location = "payload" if inside else "original"
    mode = stat.S_IMODE(path.stat().st_mode)
    metadata = False
    if box:
        for folder in (vault.STATE, vault.VAULT, box):
            st = folder.lstat()
            verify(stat.S_ISDIR(st.st_mode) and st.st_uid == 1000 and
                   stat.S_IMODE(st.st_mode) == 0o700, "Directory changed")
        record = box / "info.json"
        if record.is_file():
            info = json.loads(record.read_bytes())
            verify(stat.S_IMODE(record.stat().st_mode) == 0o600 and info == dict(
                path=str(original), mode=fixture.ORIGINAL, sha=hashlib.sha256(fixture.NOTE).hexdigest()),
                "Metadata changed")
            metadata = True
    verify((events.STATE / "history.sqlite").is_file(), "Missing Activity")
    with closing(events.Log()) as log, log.db:
        log.db.execute("BEGIN")
        actual = ledger.page(log.db, 0, 20)
        verify(actual["integrity"]["valid"] and not actual["has_more"], "Bad Activity")
        rows = [r for r in actual["activity"] if r["actor"] == "cli"]
        actions = [r["action"] for r in rows]
        proofs = log.db.execute("SELECT item,binding FROM vault_proofs").fetchall()
        log.require_current_history()
    location_expected, mode_expected, n = fixture.CASES[stage]
    verify(actions == fixture.ACTIONS[:n], "Unexpected durable Activity prefix")
    proof = "none"
    if n in (2, 3, 4):
        proof = "prepared" if n == 2 else "held"
        verify(box and metadata, "Proof without metadata")
        binding = rows[1 if n == 2 else 2]["data"]["binding"]
        verify(proofs == [(ledger.digest(box.name), binding)], "Proof mismatch")
        if inside:
            with vault.held(box.name, binding) as (record, dest, *rest):
                verify(record == info and dest == original, "File cannot be verified")
    else:
        verify(not proofs and not inside, "Unexpected proof or missing payload proof")
    state = (location, mode)
    exact = state == (location_expected, mode_expected)
    possible = {"Q5": ("original", fixture.ORIGINAL), "R3": ("payload", fixture.PRIVATE)}
    verify(exact or (policy == "natural" and state == possible.get(stage)), "Unexpected move state")
    notices = set()
    inventory = list(vault.items(notices=notices))
    verify(len(inventory) == int(inside), "Unexpected listing")
    manual = False
    if inside:
        # A separate, explicit restore request only after recording all
        # post-reboot observations, for this synthetic note and its proof.
        verify(vault.restore(box.name, actor="cli") == original, "Restore unavailable")
        verify(fixture.identity(original) == saved and stat.S_IMODE(original.stat().st_mode)
               == fixture.ORIGINAL, "Failed manual recovery")
        with closing(events.Log()) as log:
            verify(log.integrity()["valid"] and not log.db.execute("SELECT 1 FROM vault_proofs").fetchone(),
                   "Unconfirmed restored state")
        manual = True
    report("VAULT_CHECK", stage=stage, policy=policy, location=location, mode=f"{mode:04o}",
           metadata=metadata, records=len(boxes), exact=exact, last=actions[-1], proof=proof,
           notices=len(notices), manual=manual, kernel=os.uname().release)


if __name__ == "__main__":
    directory, boundary, flush, phase = setup()
    import test_vault_restart
    verify(boundary in test_vault_restart.CASES, "Bad boundary")
    (interrupt if phase == "interrupt" else observe)(directory, boundary, flush, test_vault_restart)
