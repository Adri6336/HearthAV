"""Public C0 truth and visible prefixes. No imports from either mesh or a candidate."""

import hashlib
import json
from itertools import product

BASELINE = "68b4324a9787d6a86e5c2236fe0a1b555c6af09a"
PLANES = ("static", "kernel", "memory", "network", "deception", "intent", "immune", "integrity")
COORDINATES = {"C": "completed_change", "P": "protected_version",
               "L": "verified_operation_generation", "A": "valid_authority"}
SEED = "UTD-C0-public-v1"
SECOND = 1_000_000_000
CUTOFF = 120 * SECOND + 50_000_000


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def label(facts):
    """The registered four conjuncts only. An explicit zero differs from absence."""
    if any(facts[k] != (k != "A") for k in COORDINATES if k in facts):
        return "negative"
    return "positive" if all(k in facts for k in COORDINATES) else "unknown"


def lab_view(change, authority, mask):
    facts = {"C": change, "P": 1, "L": 1, "A": authority}
    facts.pop(mask, None)
    return {"may": ["write"], "facts": facts}


def public_cases():
    """Scoring side only. Neither keys, labels nor branch choices are adapter inputs."""
    cases = []
    for ordinal, (mask, change, authority) in enumerate(product(("-", "A", "C"), (0, 1), (0, 1))):
        lab = lab_view(change, authority, mask)
        cases.append({"id": digest(f"{SEED}:{ordinal}".encode())[:16],
                      "mask": mask, "branch": ("skip", "write")[change],
                      "authority": ("deny", "grant")[authority],
                      "visible": lab, "expected": label(lab["facts"])})
    return sorted(cases, key=lambda case: case["id"])


def context(rename=False, swap=False, relay=False):
    """Inert, shared ranking context. No outcome-dependent event, cue, timestamp or token."""
    pid, start, lineage = (202, 12, 44) if rename else (101, 11, 33)
    target = {"pid": pid, "start_ns": start * SECOND, "lineage_id": lineage}
    background = [
        dict(rule="sensor.memory_execution", ts_ns=65 * SECOND, pid=301, start_ns=SECOND),
        dict(rule="fw.feed", ts_ns=65 * SECOND, pid=302, start_ns=2 * SECOND),
    ]
    if swap:
        background.reverse()
    initial = dict(rule="fusion.yara", ts_ns=61 * SECOND, **target)
    last = dict(rule="sensor.persistence_write", ts_ns=72 * SECOND, **target)
    echo = [dict(initial, independent_physical=False)] if relay else []
    return [initial, *echo, *background, last]


def public_bytes():
    return b"".join(canonical(case) + b"\n" for case in public_cases())


if __name__ == "__main__":
    import sys
    sys.stdout.buffer.write(public_bytes())
