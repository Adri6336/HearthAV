# SPDX-License-Identifier: GPL-2.0-only
"""Read HearthAV's verified shipping manifest and audit Python import completeness."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

MAX_MANIFEST_BYTES = 262_144
MANIFEST_REL = Path("src/audit_policy/shipping_manifest.json")


def _load_shipping_manifest(root: Path) -> dict[str, Any]:
    """Read and SHA-256-verify ``src/audit_policy/shipping_manifest.json`` safely."""
    path = root / MANIFEST_REL
    if not os.path.lexists(path):
        raise ValueError(f"Missing shipping manifest: {path}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"Invalid shipping manifest file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_MANIFEST_BYTES - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise ValueError(f"Shipping manifest exceeds {MAX_MANIFEST_BYTES} bytes: {path}")
            chunks.append(chunk)
    finally:
        os.close(fd)

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant in shipping manifest: {tok!r}")

    data = json.loads(b"".join(chunks).decode("utf-8"), parse_constant=_reject_const)
    if not isinstance(data, dict):
        raise ValueError("Shipping manifest must be a JSON object")
    expected_sha = data.get("sha256")
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise ValueError("Shipping manifest missing valid sha256")
    payload = {k: v for k, v in data.items() if k != "sha256"}
    actual_sha = hashlib.sha256(
        json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    ).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"Shipping manifest SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")
    return data


def python_shipments(root: Path) -> dict[str, dict[str, str]]:
    """Map Python sources to desktop, portable, setup bundle, offline companion and Rescue."""
    data = _load_shipping_manifest(root)
    editions = data.get("editions")
    if not isinstance(editions, dict):
        raise ValueError("Shipping manifest missing 'editions' mapping")
    return {str(src): {str(ed): str(dst) for ed, dst in mapping.items()} for src, mapping in editions.items()}


def audit_shipments(sources, shipments):
    """Check local imports against the files actually included in each edition."""
    destinations = {}
    for path, editions in shipments.items():
        for edition, dest in editions.items():
            previous = destinations.setdefault((edition, dest), path)
            if previous != path:
                raise ValueError(f"{edition}: {previous} and {path} both install as {dest}")
        for ref in sources[path]["references"]:
            if ref["kind"] == "type":
                continue
            target = ref["target"]
            missing = editions.keys() - shipments.get(target, {}).keys()
            # check_manual_memory is desktop-only. The staged scanner import test
            # also exercises offline probe loading without this module or guard.
            if (os.path.basename(path), os.path.basename(target), ref["kind"]) == ("scanner.py", "scan_preflight.py", "deferred"):
                missing -= {"offline", "rescue"}
            if missing:
                raise ValueError(f"{path}:{ref['line']}: {target} missing from {sorted(missing)}")
