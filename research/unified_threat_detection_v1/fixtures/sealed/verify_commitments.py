"""Verify the public C0 commitments or privately check the custodian's sealed data."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


HERE = Path(__file__).resolve().parent
PIN = "e2381cffecf98ae4bd6091757fa65503b71d6212adc49d3d2baa190c73c1a498"
CARDS = {f"H{i}" for i in range(8, 15)}
MAX_BYTES = 1 << 20
OPEN = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def require(condition: bool) -> None:
    """Fail without interpolating case metadata, paths or private diagnostics."""
    if not condition:
        raise ValueError("verification failed")


def encoded(obj: object) -> bytes:
    """Use a deterministic wire format for commitments and identity checks."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(data: bytes) -> str:
    """Hash exactly the bytes supplied by the caller."""
    return hashlib.sha256(data).hexdigest()


def read_bytes(name: str | Path, directory: int | None = None) -> bytes:
    """Open once, bound the read and enforce private file custody for directory FDs."""
    fd = os.open(name, OPEN, dir_fd=directory)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES)
        if directory is not None:
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600)
            require(info.st_nlink == 1)
        raw = file.read(MAX_BYTES + 1)
    require(len(raw) == info.st_size)
    return raw


def public_checks(discovery: bytes) -> tuple[dict, set[str]]:
    """Verify the independent pin, registration, public freeze and batch counts."""
    data = read_bytes(HERE / "manifest.json")
    require(digest(data) == PIN)
    manifest = json.loads(data)
    require(manifest["schema"] == "hearthav.utd.sealed.v1")
    require(manifest["development_overlap"] == "pending" and manifest["unseen_claim"] is False)
    registration = HERE.parents[1] / "DEFENSE_METRICS_SPEC.md"
    protocol = HERE.parents[2] / "proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md"
    require(digest(read_bytes(registration)) == manifest["registration_sha256"])
    require(digest(read_bytes(protocol)) == manifest["protocol_sha256"])
    require(digest(discovery) == manifest["discovery"]["sha256"])
    rows = [json.loads(line) for line in discovery.splitlines()]
    require(len(rows) == manifest["discovery"]["rows"] == 12)
    public = {digest(encoded(value)) for row in rows for value in (row, row["visible"])}
    cards = manifest["cards"]
    require(set(cards) == CARDS)
    pins = []
    for item in cards.values():
        require(item["families"] == len(item["commitments"]) == 12)
        require(item["observations"] == 24)
        pins.extend([item["observations_sha256"], item["custody_sha256"], *item["commitments"]])
    require(len(set(pins)) == 98 and all(re.fullmatch("[0-9a-f]{64}", pin) for pin in pins))
    return cards, public


def differences(a: object, b: object) -> int:
    """Count changed fields, treating a missing value as one field."""
    if type(a) is not type(b):
        return 1
    if isinstance(a, dict):
        require(a.keys() == b.keys())
        return sum(differences(a[k], b[k]) for k in a)
    if isinstance(a, list):
        require(len(a) == len(b))
        return sum(differences(x, y) for x, y in zip(a, b))
    return int(a != b)


def private_json(directory: int, card: str, part: str, expected: str) -> object:
    """Read only reviewed files relative to the open private directory."""
    raw = read_bytes(f"{card}.{part}.json", directory)
    require(digest(raw) == expected)
    value = json.loads(raw)
    require(raw == encoded(value) + b"\n")
    return value


def verify_pair(family: dict, inputs: dict, salt: bytes, seen: set[str]) -> str:
    """Bind a pair to one lineage and one changed observation or latent attribute."""
    a, b = family["members"]
    views = {m["token"]: inputs[m["token"]] for m in (a, b)}
    require(len(views) == 2 and a["expected"] != b["expected"])
    delta = differences(*views.values())
    require(delta + differences(a["latent"], b["latent"]) == 1)
    if not delta:
        require(encoded(views[a["token"]]) == encoded(views[b["token"]]))
    identities = {digest(encoded(v)) for v in views.values()}
    require(seen.isdisjoint(identities))
    seen.update(identities)
    payload = encoded({"private": family, "views": views})
    return digest(b"hearthav/utd/family/v1\0" + salt + payload)


def private_checks(directory: int, cards: dict, public: set[str]) -> None:
    """Check pair partitioning in memory without releasing examples or scoring keys."""
    info = os.fstat(directory)
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    names = {f"{card}.{part}.json" for card in CARDS for part in ("custody", "observations")}
    require(set(os.listdir(directory)) == names)
    seen = set(public)
    handles = set()
    histories = set()
    for card, item in cards.items():
        rows = private_json(directory, card, "observations", item["observations_sha256"])
        ledger = private_json(directory, card, "custody", item["custody_sha256"])
        require(ledger["card"] == card and len(ledger["families"]) == 12)
        require(all(set(r) == {"token", "input"} and set(r["input"]) == {"events", "config"} for r in rows))
        inputs = {r["token"]: r["input"] for r in rows}
        require(len(inputs) == len(rows) == 24 and handles.isdisjoint(inputs))
        require(all(re.fullmatch("[0-9a-f]{32}", key) for key in inputs))
        handles.update(inputs)
        keys = [m["token"] for f in ledger["families"] for m in f["members"]]
        require(sorted(keys) == sorted(inputs))
        salt = bytes.fromhex(ledger["blind"])
        require(len(salt) == 32)
        pins = []
        for family in ledger["families"]:
            histories.add(digest(encoded(family["canonical_history"])))
            pins.append(verify_pair(family, inputs, salt, seen))
        require(sorted(pins) == item["commitments"])
    require(len(histories) == 84 and len(handles) == 168)


def main() -> int:
    """Default to public inputs. Only a custodian may request private verification."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery-stdin", action="store_true", help="read the pinned public rows from stdin")
    parser.add_argument("--private", type=Path, help="custodian only, verify a sealed directory without disclosure")
    args = parser.parse_args()
    try:
        if args.discovery_stdin:
            discovery = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            discovery = read_bytes(HERE.parent / "discovery/transfer-v1.jsonl")
        cards, public = public_checks(discovery)
        if args.private is not None:
            directory = os.open(args.private, OPEN | os.O_DIRECTORY)
            try:
                private_checks(directory, cards, public)
            finally:
                os.close(directory)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        print("Commitment verification failed.", file=sys.stderr)
        return 1
    scope = "Custody and public" if args.private is not None else "Public"
    print(f"{scope} checks passed for 7 cards, 84 family commitments and 168 observations.")
    print("Development overlap is pending. No unseen performance was evaluated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
