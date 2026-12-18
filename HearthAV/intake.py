# SPDX-License-Identifier: GPL-2.0-only
"""Explicit file staging. Never execute, extract, or grant kernel permissions."""
import argparse
from contextlib import closing
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time

import events
import guard
import ledger
import scanner

ORIGINS = ("browser", "mail", "chat", "removable", "archive", "other")
WINDOW = 900


def _grant(token):
    """An administrator can authorize one exact item, briefly, outside the home."""
    path = guard.MANAGED.parent / "releases" / token
    try:
        guard.trusted_parent(Path("/"), path.relative_to("/"), 0)
        first = path.lstat()
        raw = guard.read_file(path, 16, 0, 0o644)
        if scanner.stamp(path.lstat()) != scanner.stamp(first):
            return False
    except FileNotFoundError:
        return False
    if not re.fullmatch(rb"[1-9][0-9]{0,11}\n", raw):
        return False
    # Bound *total* lifetime too. A far-future expiry must not become a valid
    # grant in its last 15 minutes. Replacement needs a new administrative act.
    now = time.time()
    created = first.st_ctime
    return created <= now < int(raw) <= created + WINDOW


def hold(path, origin):
    """User-requested move, protected by the same durable proofs as quarantine."""
    import vault

    if origin not in ORIGINS or not guard.managed_lease(guard.managed_generation()):
        raise ValueError("A managed policy and a source category are required for staging.")
    path = vault.home_path(path)
    with scanner.regular(path) as fd:
        before = os.fstat(fd)
        if not 0 < before.st_size <= scanner.LIMIT:
            raise ValueError("Cannot stage an empty file or a file over 256 MiB. Leave it closed.")
        sha = scanner.digest(fd, before.st_size)
        tag = scanner.stamp(before)
        if scanner.stamp(os.fstat(fd)) != tag:
            raise ValueError("File changed. Retry staging before opening it.")
    return vault.isolate(path, sha, actor="cli", verified_stamp=tag, origin=origin)


@dataclass(frozen=True)
class Decision:
    state: str
    generation: str
    database: tuple
    db_time: int
    token: str = ""

    def authorize(self):
        # Re-read all external authority in the final restore transaction.
        if self.state != "verified":
            raise ValueError("This file remains isolated. Review it with hearthav intake check.")
        if (self.generation != guard.managed_generation() or not guard.managed_lease(self.generation)
                or self.database != scanner.database_stamp()
                or not -3600 <= time.time() - self.db_time < scanner.STALE
                or (self.token and not _grant(self.token))):
            raise ValueError("The release decision changed. Leave this file isolated and retry verification.")


def assess(key, info, fd, before, policy):
    """Inspect the held descriptor using its original filename and execute bits."""
    if not policy:
        raise ValueError("Managed policy unavailable. Leave this file isolated and check enrollment.")
    if (not guard.managed_lease(policy) or not guard.verify()["ok"]
            or guard.readiness(guard.health()) != "ready"):
        raise ValueError("Installation verification unavailable. Leave this file isolated and check the guard.")
    path = Path(info["path"])
    # Restore the original mode for static analysis only. The payload stays read-only.
    original = os.stat_result((info["mode"], *before[1:]))
    findings = scanner.inspect_static(path, fd, original)
    with scanner.Engine() as worker:
        db_time = worker.info["db_time"]
        database = worker.db
        if before.st_size:
            outcome = worker.scan(fd)
            if outcome:
                findings.append(outcome)
        if (not before.st_size or worker.info["signatures"] <= 0
                or not -3600 <= time.time() - db_time < scanner.STALE
                or database != scanner.database_stamp() or guard.managed_generation() != policy
                or scanner.digest(fd, before.st_size) != info["sha"]
                or scanner.stamp(before) != scanner.stamp(os.fstat(fd))):
            raise ValueError("File or verification data unavailable or changed. Leave isolated and retry.")
        if scanner.incomplete(findings):
            return Decision("unknown", policy, database, db_time)
        if findings:
            state = "match" if any(level == "match" for level, _ in findings) else "review"
            return Decision(state, policy, database, db_time)
        # Negative signatures alone do not establish format support. Only
        # bounded UTF-8 text and ELF images enter the release workflow.
        length = min(before.st_size, scanner.TEXT_BUDGET)
        data = os.pread(fd, length, 0)
        if len(data) != length or scanner.stamp(before) != scanner.stamp(os.fstat(fd)):
            raise ValueError("File changed during verification.")
        if data.startswith(b"\x7fELF"):
            # Recognize the ELF envelope only. Loading or executing is never
            # part of verification. Malformed header lengths stay unknown.
            if (len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2)
                    or data[6] != 1 or (data[4] == 2 and len(data) < 64)):
                return Decision("unknown", policy, database, db_time)
        else:
            if (len(data) != before.st_size or data.startswith(b"MZ")
                    or path.suffix.lower() not in {".txt", ".sh", ".bash", ".py"}):
                return Decision("unknown", policy, database, db_time)
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                return Decision("unknown", policy, database, db_time)
            if any(not c.isprintable() and c not in "\n\r\t" for c in content):
                return Decision("unknown", policy, database, db_time)
            if (path.suffix.lower() == ".txt" and scanner.response_root() in path.parents
                    and not scanner._scriptlike(path, data, info["mode"])):
                return Decision("verified", policy, database, db_time)
        token = ledger.digest(["release-v1", os.getuid(), key, info, scanner.stamp(before),
                               policy, database, worker.info["database"], db_time])
        return Decision("verified" if _grant(token) else "pending", policy, database, db_time, token)


def cli(args):
    import vault

    parser = argparse.ArgumentParser(prog="hearthav intake", description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    stage = modes.add_parser("hold", help="move a file into the private vault before opening it")
    stage.add_argument("path", type=Path)
    stage.add_argument("--origin", choices=ORIGINS, required=True)
    for action, helptext in (("check", "request a fresh full inspection of a held file"),
                             ("preview", "show the first 4096 bytes as quoted text without opening an app")):
        modes.add_parser(action, help=helptext).add_argument("id")
    request = parser.parse_args(args)
    if request.action == "hold":
        key = hold(request.path, request.origin)
        print(f"File held. Inspect it with hearthav intake check {key}")
        return 0
    with closing(events.Log()) as log:
        proof = vault.proof(log, ledger.digest(request.id))
        with vault.held(request.id, proof) as (info, dest, box, fd, before, *_):
            if request.action == "preview":
                raw = os.pread(fd, min(before.st_size, 4096), 0)
                if scanner.stamp(os.fstat(fd)) != scanner.stamp(before):
                    raise ValueError("File changed. Preview cancelled.")
                print("Untrusted bytes, quoted for display")
                print(repr(raw))
                if before.st_size > len(raw):
                    print("Preview truncated.")
                return 0
            try:
                decision = assess(request.id, info, fd, before, guard.managed_generation())
                if scanner.stamp(before) != scanner.stamp((box / "payload").lstat()):
                    raise ValueError("File changed.")
                if decision.state == "verified":
                    decision.authorize()
            except (RuntimeError, OSError, ValueError):
                print("Verification could not finish. The file stays isolated. Check the guard and definitions, then retry.")
                return 2
            log.record("intake_checked", "cli", item=ledger.digest(request.id), result=decision.state)
            print("Source category (unverified)", scanner.safe(info.get("origin", "unknown")))
            print("Original path", scanner.safe(dest))
            print("SHA-256", info["sha"])
            if decision.state == "verified":
                print("Checks passed. The file stays isolated until you request a fresh check with hearthav restore.")
                return 0
            if decision.state == "pending":
                print("File held for administrator review. Release request", decision.token)
            elif decision.state == "unknown":
                print("Inspection incomplete. The file stays isolated. Use the quoted preview or ask for help.")
                return 2
            else:
                print("File held for review. Inspection result", decision.state)
            return 1
