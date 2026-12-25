#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Exit a private actor without cleanup. Inspect each fixture in a fresh interpreter.

Run with --matrix for one JSON observation per stage without any post-restart
moves. Append --notices to include the verified notice count. The unittest
controls also exercise distinct, explicit restore requests.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401


NOTE = b"Reminder for the reading group.\n"
ORIGINAL = 0o750
PRIVATE = 0o400
EXIT = 86
ACTIONS = ["quarantine_requested", "quarantine_prepared", "quarantined", "restore_requested", "restored"]
# Location, mode, number of committed manual activity rows.
CASES = {
    "Q1": ("original", ORIGINAL, 1),
    "Q2": ("original", ORIGINAL, 1),
    "Q3": ("original", ORIGINAL, 1),
    "Q4": ("original", ORIGINAL, 2),
    "Q5": ("payload", ORIGINAL, 2),
    "Q6": ("payload", PRIVATE, 2),
    "Q7": ("payload", PRIVATE, 2),
    "Q8": ("payload", PRIVATE, 2),
    "Q9": ("payload", PRIVATE, 3),
    "R1": ("payload", PRIVATE, 4),
    "R2": ("payload", PRIVATE, 4),
    "R3": ("original", PRIVATE, 4),
    "R4": ("original", ORIGINAL, 4),
    "R5": ("original", ORIGINAL, 4),
    "R6": ("original", ORIGINAL, 4),
    "R7": ("original", ORIGINAL, 5),
    "R8": ("original", ORIGINAL, 5),
}


def identity(path):
    st = path.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
    assert path.read_bytes() == NOTE
    return [st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns]


def arm(stage, vault, ledger):
    """Called only inside the actor, after any prerequisite quarantine."""
    def stop(*args, **kwargs):
        os._exit(EXIT)

    before = {"Q1": "_isolate", "R1": "proof", "R7": "_discard_empty"}
    staged = {"Q3": "quarantine_prepared", "Q8": "quarantined", "R6": "restored"}
    after = {"Q2": "_verify_record", "Q6": "_apply_mode", "Q7": "_verify_move", "Q9": "_isolate",
             "R4": "_apply_mode", "R5": "_verify_move", "R8": "_discard_empty"}
    if stage in before:
        setattr(vault, before[stage], stop)
    elif stage in staged:
        add = ledger.add

        def record(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == staged[stage]:
                assert db.in_transaction
                stop()

        ledger.add = record
    elif stage in after:
        operation = getattr(vault, after[stage])

        def finish(*args, **kwargs):
            operation(*args, **kwargs)
            stop()

        setattr(vault, after[stage], finish)
    else:
        assert stage in ("Q4", "Q5", "R2", "R3")
        rename = vault._renameat2()

        def move(*args):
            if stage in ("Q4", "R2"):
                stop()
            result = rename(*args)
            assert result == 0
            stop()

        vault._renameat2 = lambda: move


def observe(stage, original, saved, vault, ledger, events):
    location, mode, count = CASES[stage]
    boxes = list(vault.VAULT.iterdir()) if vault.VAULT.exists() else []
    assert len(boxes) == int(stage not in ("Q1", "R8"))
    box = boxes[0] if boxes else None
    if box:
        for directory in (vault.STATE, vault.VAULT, box):
            details = directory.lstat()
            assert stat.S_ISDIR(details.st_mode) and stat.S_IMODE(details.st_mode) == 0o700
            assert details.st_uid == os.getuid()
        metadata = box / "info.json"
        assert stat.S_IMODE(metadata.lstat().st_mode) == 0o600
        info = json.loads(metadata.read_bytes())
        assert info == {"path": str(original), "sha": hashlib.sha256(NOTE).hexdigest(), "mode": ORIGINAL}
    sources = {"original": original}
    if box:
        sources["payload"] = box / "payload"
    assert [name for name, path in sources.items() if path.exists()] == [location]
    remaining = sources[location]
    assert identity(remaining) == saved and stat.S_IMODE(remaining.stat().st_mode) == mode
    notices = set()
    inventory = list(vault.items(notices=notices))
    assert inventory == ([(box.name, info)] if location == "payload" else [])
    if box and location == "original":
        [notice] = notices
        assert "no file to restore" in notice
    elif location == "payload" and mode != PRIVATE:
        [notice] = notices
        assert "unexpected permissions" in notice
    else:
        assert not notices
    with closing(events.Log()) as log, log.db:
        log.db.execute("BEGIN")
        report = ledger.page(log.db, 0, 20)
        assert report["integrity"]["valid"] and not report["has_more"]
        rows = [row for row in report["activity"] if row["actor"] == "cli"]
        assert [row["action"] for row in rows] == ACTIONS[:count]
        proofs = log.db.execute("SELECT item,binding FROM vault_proofs").fetchall()
        log.require_current_history()
    proof = "none"
    if count in (2, 3, 4):
        proof = "prepared" if count == 2 else "held"
        binding = rows[1 if count == 2 else 2]["data"]["binding"]
        assert proofs == [(ledger.digest(box.name), binding)]
        if location == "payload":
            with vault.held(box.name, binding) as (held, dest, *rest):
                assert held == info and dest == original
    else:
        assert proofs == []
    assert len({row["data"]["item"] for row in rows}) == 1
    return dict(stage=stage, location=location, mode=f"{mode:04o}", last=rows[-1]["action"],
                proof=proof, records=len(boxes), listed=len(inventory), notices=len(notices))


def child():
    assert 0 < os.getuid() == os.geteuid()
    os.umask(0o077)
    home = Path.cwd()
    assert home == Path.home() and home.name.startswith("hearth-vault-restart-")
    assert home.stat().st_uid == os.getuid() and stat.S_IMODE(home.stat().st_mode) == 0o700
    job, stage, saved = json.load(sys.stdin)
    assert stage in CASES

    def unexpected(*args, **kwargs):
        raise AssertionError("Unexpected external operation")

    subprocess.Popen = socket.socket.connect = os.kill = os.execve = unexpected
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
    vault.intake_policy.assess = unexpected

    original = home / "note.txt"
    if job == "interrupt":
        assert identity(original) == saved and not vault.STATE.exists()
        sha = hashlib.sha256(NOTE).hexdigest()
        if stage.startswith("R"):
            key = vault.isolate(original, sha, actor="cli")
            arm(stage, vault, ledger)
            vault.restore(key, actor="cli")
        else:
            arm(stage, vault, ledger)
            vault.isolate(original, sha, actor="cli")
        raise AssertionError("Interruption boundary never reached")

    result = observe(stage, original, saved, vault, ledger, events)
    if job == "manual":
        assert result["location"] == "payload"
        [(key, _)] = vault.items()
        restored = vault.restore(key, actor="cli")
        assert restored == original
        assert identity(original) == saved and stat.S_IMODE(original.stat().st_mode) == ORIGINAL
        assert not list(vault.items())
        with closing(events.Log()) as log:
            assert log.integrity()["valid"]
            assert not log.db.execute("SELECT 1 FROM vault_proofs").fetchone()
            actions = log.db.execute("SELECT action FROM activity WHERE actor='cli' ORDER BY seq")
            assert [row[0] for row in actions] == ACTIONS[:CASES[stage][2]] + ["restore_requested", "restored"]
    else:
        assert job == "observe"
    print(json.dumps(result, sort_keys=True))


def trial(stage, *, manual=False):
    if not 0 < os.getuid() == os.geteuid():
        raise unittest.SkipTest("Use an ordinary unprivileged account")
    with tempfile.TemporaryDirectory(prefix="hearth-vault-restart-", dir=os.environ.get("TMPDIR") or None) as directory:
        home = Path(directory).resolve()
        note = home / "note.txt"
        note.write_bytes(NOTE)
        note.chmod(ORIGINAL)
        saved = identity(note)

        def invoke(job):
            code = "import sys; sys.path.insert(0,sys.argv[1]); import test_vault_restart as check; check.child()"
            result = subprocess.run([sys.executable, "-IBS", "-c", code, str(Path(__file__).resolve().parent)],
                                    cwd=home, env={"HOME": str(home), "LANG": "C.UTF-8", "TMPDIR": str(home)},
                                    input=json.dumps([job, stage, saved]), capture_output=True, text=True)
            if result.returncode != (EXIT if job == "interrupt" else 0):
                raise AssertionError(f"{stage} {job} exited {result.returncode}\n{result.stderr}")
            return result.stdout

        invoke("interrupt")
        return json.loads(invoke("manual" if manual else "observe"))


class Restart(unittest.TestCase):
    def test_committed_prefix_and_one_surviving_note(self):
        for stage in CASES:
            with self.subTest(stage=stage):
                self.assertEqual(trial(stage)["stage"], stage)

    def test_explicit_restore_with_a_prepared_or_final_proof(self):
        for stage in ("Q5", "Q8", "Q9", "R2"):
            with self.subTest(stage=stage):
                self.assertEqual(trial(stage, manual=True)["listed"], 1)


if __name__ == "__main__":
    if sys.argv[1:] in (["--matrix"], ["--matrix", "--notices"]):
        for stage in CASES:
            result = trial(stage)
            if "--notices" not in sys.argv:
                result.pop("notices")
            print(json.dumps(result, sort_keys=True), flush=True)
    else:
        unittest.main()
