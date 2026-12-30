"""Canonical, label-free public C1 requests and raw adapter replies."""

import hashlib
import json

import h8
import h9

APIS = {"adapt": (h8.adapt, 1), "summarize": (h9.summarize, 1),
        "realize": (h9.realize, 2), "observe": (h9.observe, 1)}


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def request(line):
    """Reject metadata, duplicate keys, alternate encodings and extra arguments."""
    row = json.loads(line)
    if (type(row) is not dict or row.keys() != {"api", "args"}
            or type(row["api"]) is not str or row["api"] not in APIS
            or type(row["args"]) is not list or len(row["args"]) != APIS[row["api"]][1]
            or line != canonical(row)):
        raise ValueError("Expected one canonical, label-free public request")
    return row


def answer(row):
    """Pass only the declared positional inputs, never a case number or score."""
    return APIS[row["api"]][0](*row["args"])
