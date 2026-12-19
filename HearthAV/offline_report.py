# SPDX-License-Identifier: GPL-2.0-only
"""Data-only boundary between the early scanner, the host and the desktop."""
import json
import os
from pathlib import Path
import re
import stat
import unicodedata

STATE = Path("/var/lib/hearthav-offline")
MAX_REPORT = 32 * 1024**2
GROUPS = ("matches", "reviews", "gaps")
COUNTS = ("regular", "submitted", "bytes", "directories", "symlinks", "special", "empty", *GROUPS)
FORMAT = "hearthav-premount-v1"


def read(path, limit, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner
                or st.st_mode & 0o077 or st.st_size > limit):
            raise ValueError("Unsafe or oversized offline record")
        data = src.read(limit + 1)
        if len(data) != st.st_size:
            raise ValueError("Offline record changed during reading")
        return data


def check(ok):
    if not ok:
        raise ValueError("Invalid offline scan report")


def decode(raw, expected=None):
    check(len(raw) <= MAX_REPORT)
    doc = json.loads(raw)
    check(isinstance(doc, dict) and doc.get("format") == FORMAT and
          isinstance(doc.get("request"), str) and re.fullmatch("[a-f0-9]{32}", doc["request"]))
    check(expected is None or expected == doc["request"])
    check(doc.get("status") in ("complete", "failed", "cancelled", "skipped"))
    for key in ("device", "started_utc", "finished_utc", "message"):
        check(isinstance(doc.get(key), str) and len(doc[key]) <= 512)
    partial = doc.get("partial", False)
    check(type(partial) is bool)
    if partial:
        check(doc["status"] in ("cancelled", "failed"))
    elif doc["status"] != "complete":
        return doc
    for key in COUNTS:
        check(type(doc.get(key)) is int and 0 <= doc[key] < 2**63)
    check(doc["submitted"] <= doc["regular"] and doc.get("incomplete") is (partial or bool(doc["gaps"])))
    check(partial or doc["submitted"] > 0 or doc["gaps"] > 0)
    scanner = doc.get("scanner")
    check(isinstance(scanner, dict) and isinstance(scanner.get("engine"), str)
          and len(scanner["engine"]) <= 64)
    for key in ("db_time", "signatures", "database", "landlock"):
        check(type(scanner.get(key)) is int and 0 < scanner[key] < 2**63)
    for group in GROUPS:
        items = doc.get("first_" + group)
        check(isinstance(items, list) and len(items) == min(doc[group], 256))
        for item in items:
            check(isinstance(item, dict))
            for key in ("path", "reason"):
                check(isinstance(item.get(key), str) and len(item[key]) <= 8192)
    return doc


def text(value, limit=256):
    # Untrusted paths and detection strings never become GTK markup or terminal escapes.
    return "".join(c if not unicodedata.category(c).startswith("C") else "?"
                   for c in value[:limit]).replace("\u2028", " ").replace("\u2029", " ")


def verdict(doc):
    if doc["status"] != "complete":
        title = {"cancelled": "Scan stopped", "skipped": "Offline scan did not run",
                 "failed": "Offline scan failed"}[doc["status"]]
        if doc.get("partial"):
            title += " · possible threats found" if doc["matches"] else " · partial results"
        return title
    title = ("Possible threats found" if doc["matches"] else
             "Review recommended" if doc["reviews"] else
             "Incomplete coverage" if doc["gaps"] else "No warnings in the files checked")
    if (doc["matches"] or doc["reviews"]) and doc["gaps"]:
        title += " · incomplete coverage"
    return title
