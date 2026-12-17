#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Render one literal session profile to stdout. Never load or replace policy."""
from pathlib import Path
import re
import sys

TEMPLATE = Path(__file__).with_name("hearthav-session-alex")


def render(account):
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", account) or account in ("root", "nobody"):
        raise ValueError("Expected a simple ordinary local account name")
    source = TEMPLATE.read_bytes()
    if source.count(b"alex") != 3:
        raise ValueError("Unexpected session profile template")
    return source.replace(b"alex", account.encode("ascii"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: profile.py ACCOUNT")
    try:
        sys.stdout.buffer.write(render(sys.argv[1]))
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from None
