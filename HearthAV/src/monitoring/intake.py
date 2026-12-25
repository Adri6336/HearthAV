# SPDX-License-Identifier: GPL-2.0-only
"""Explicit file staging. Never execute, extract, or grant kernel permissions."""
import argparse
from contextlib import closing
import os
from pathlib import Path

import events
import guard
from intake_policy import (
    Decision,
    ORIGINS,
    WINDOW,
    _grant,
    assess,
    classify_findings,
    classify_format,
    classify_held_content,
)
import ledger
import scanner
import vault


def hold(path, origin):
    """User-requested move, protected by the same durable proofs as quarantine."""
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


def cli(args):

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
