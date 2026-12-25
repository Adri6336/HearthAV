# SPDX-License-Identifier: GPL-2.0-only
"""Data-only boundary between the early scanner, the host and the desktop."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import unicodedata

STATE = Path("/var/lib/hearthav-offline")
MAX_REPORT = 32 * 1024**2
GROUPS = ("matches", "reviews", "gaps")
REFERENCE_LIMIT = 1024
SOURCE_LIMIT = 512
COUNTS = ("regular", "submitted", "bytes", "directories", "symlinks", "special", "empty", *GROUPS)
FORMAT = "hearthav-premount-v1"
CORE_PROGRAMS = ("hearthd", "hearth-scan-worker")
CORE_DIR = "root/usr/lib/hearthav-core/"


def system_sources(index):
    runtime = "root/usr/lib/hearthav-offline/runtime/"
    rows = {runtime + name: [0, 0, *entry] for name, entry in index["runtime"].items()}
    for name, entry in index.get("core", {}).items():
        if name in CORE_PROGRAMS:
            rows[CORE_DIR + name] = [0, 0, *entry]
    return rows


def account_pin(request, home, uid, gid):
    """Bind a desktop install to one launch without putting the login name in /proc/cmdline."""
    if not (re.fullmatch(r"[0-9a-f]{32}", request) and
            re.fullmatch(r"/home/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", home) and uid >= 1000 and gid > 0):
        return None
    return hashlib.sha256(f"{request}:{home}:{uid}:{gid}".encode("ascii")).hexdigest()


class ReportChanged(ValueError):
    """An interrupted read does not establish that the saved report is invalid."""


def read(path, limit, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner
                or st.st_mode & 0o077 or st.st_size > limit):
            raise ValueError("Unsafe or oversized offline record")
        data = src.read(limit + 1)
        try:
            named = os.lstat(path)
        except FileNotFoundError as exc:
            raise ReportChanged("Offline record disappeared during reading") from exc
        if (len(data) != st.st_size or not os.path.samestat(st, named)
                or named.st_size != st.st_size or named.st_ctime_ns != st.st_ctime_ns
                or named.st_mtime_ns != st.st_mtime_ns or named.st_uid != owner
                or named.st_mode != st.st_mode or named.st_nlink != 1):
            raise ReportChanged("Offline record changed during reading")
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
    if "workers" in doc:
        check(type(doc["workers"]) is int and 1 <= doc["workers"] <= 6)
    accounted = doc["submitted"] + doc["empty"]
    check(accounted <= doc["regular"] and doc.get("incomplete") is (partial or bool(doc["gaps"])))
    if not doc["incomplete"]:
        check(doc["submitted"] > 0 and accounted == doc["regular"])
    scanner = doc.get("scanner")
    check(isinstance(scanner, dict) and isinstance(scanner.get("engine"), str)
          and re.fullmatch(r"[A-Za-z0-9.+_~-]{1,64}", scanner["engine"]))
    for key in ("db_time", "signatures", "database", "landlock"):
        check(type(scanner.get(key)) is int and 0 < scanner[key] < 2**63)
    check(scanner["landlock"] >= 3)
    groups = GROUPS
    if "reference" in doc or "first_reference" in doc:
        check(type(doc.get("reference")) is int and 0 <= doc["reference"] < 2**63)
        groups += ("reference",)
    if "sources" in doc or "first_sources" in doc:
        check(type(doc.get("sources")) is int and 0 <= doc["sources"] < 2**63)
        groups += ("sources",)
    for group in groups:
        items = doc.get("first_" + group)
        limit = REFERENCE_LIMIT if group == "reference" else SOURCE_LIMIT if group == "sources" else 256
        check(isinstance(items, list) and len(items) == min(doc[group], limit))
        for item in items:
            check(isinstance(item, dict))
            if group in ("reference", "sources"):
                check(isinstance(item.get("sha256"), str) and re.fullmatch("[a-f0-9]{64}", item["sha256"]))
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
            title += (" · possible threats found · partial" if doc["matches"] else
                      " · review recommended · partial" if doc["reviews"] else " · partial results")
        return title
    title = ("Possible threats found" if doc["matches"] else
             "Review recommended" if doc["reviews"] else
             "No files checked · incomplete coverage" if not doc["submitted"] else
             "Incomplete coverage" if doc["gaps"] else
             "Indicators in recognized files" if doc.get("sources") else
             "Only indicators also found in Pop!_OS" if doc.get("reference") else
             "No warnings in the files checked")
    if (doc["matches"] or doc["reviews"]) and doc["gaps"]:
        title += " · incomplete coverage"
    return title
