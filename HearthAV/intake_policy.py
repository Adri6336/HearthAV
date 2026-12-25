# SPDX-License-Identifier: GPL-2.0-only
"""Managed intake origin vocabulary, held-file classification and release assessment."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time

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


def classify_findings(findings) -> str | None:
    """Classify inspection findings before format checks.

    Returns 'unknown' on incomplete coverage, 'match' or 'review' when findings
    exist, or None when complete inspection found no alerts.
    """
    view = findings if isinstance(findings, scanner.FileInspection) else scanner.FileInspection.from_raw(findings)
    if view.incomplete:
        return "unknown"
    if view.findings:
        return "match" if any(level == "match" for level, _ in view.findings) else "review"
    return None


def classify_format(path: Path, *, mode: int, size: int, data: bytes, response_root: Path | None) -> str:
    """Classify bounded clean file bytes into 'unknown', 'auto_verified' or 'needs_grant'.

    Negative signatures alone never establish format support. Only bounded UTF-8
    text and recognized ELF headers enter the release workflow.
    """
    if data.startswith(b"\x7fELF"):
        # Recognize the ELF envelope only. Loading or executing is never
        # part of verification. Malformed header lengths stay unknown.
        if (len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2)
                or data[6] != 1 or (data[4] == 2 and len(data) < 64)):
            return "unknown"
        return "needs_grant"
    if (len(data) != size or data.startswith(b"MZ")
            or path.suffix.lower() not in {".txt", ".sh", ".bash", ".py"}):
        return "unknown"
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return "unknown"
    if any(not c.isprintable() and c not in "\n\r\t" for c in content):
        return "unknown"
    if (path.suffix.lower() == ".txt" and response_root is not None
            and response_root in path.parents
            and not scanner._scriptlike(path, data, mode)):
        return "auto_verified"
    return "needs_grant"


def classify_held_content(
    findings,
    *,
    path: Path,
    mode: int,
    size: int,
    data: bytes,
    response_root: Path | None,
) -> str:
    """Combine finding and format classification without performing I/O or checking grants."""
    verdict = classify_findings(findings)
    if verdict is not None:
        return verdict
    return classify_format(path, mode=mode, size=size, data=data, response_root=response_root)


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
                or not scanner.current_definitions(self.db_time)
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
                or not scanner.current_definitions(db_time)
                or database != scanner.database_stamp() or guard.managed_generation() != policy
                or scanner.digest(fd, before.st_size) != info["sha"]
                or scanner.stamp(before) != scanner.stamp(os.fstat(fd))):
            raise ValueError("File or verification data unavailable or changed. Leave isolated and retry.")
        verdict = classify_findings(findings)
        if verdict is not None:
            return Decision(verdict, policy, database, db_time)
        length = min(before.st_size, scanner.TEXT_BUDGET)
        data = os.pread(fd, length, 0)
        if len(data) != length or scanner.stamp(before) != scanner.stamp(os.fstat(fd)):
            raise ValueError("File changed during verification.")
        kind = classify_format(
            path,
            mode=info["mode"],
            size=before.st_size,
            data=data,
            response_root=scanner.response_root(),
        )
        if kind == "unknown":
            return Decision("unknown", policy, database, db_time)
        if kind == "auto_verified":
            return Decision("verified", policy, database, db_time)
        token = ledger.digest(["release-v1", os.getuid(), key, info, scanner.stamp(before),
                               policy, database, worker.info["database"], db_time])
        return Decision("verified" if _grant(token) else "pending", policy, database, db_time, token)
