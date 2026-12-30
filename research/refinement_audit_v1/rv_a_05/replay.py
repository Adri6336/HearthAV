#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the RV-A-05 independent controls against both offline scanner APIs."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
for domain in ("scanning", "hearthshell", "immune", "monitoring", "audit_policy"):
    sys.path.insert(0, str(ROOT / "HearthAV/src" / domain))
import hearthprobe  # noqa: E402


def cases():
    """Return symbolic examples, signatures and four pre-existing documentation controls."""
    entries = (
        ("requests.post", "SAMPLE_ALPHA"),
        ("requests.put ", "SAMPLE_BETA"),
        ("requests.post  ", "DISPLAY_LABEL"),
        ("requests.put   ", "GLOSSARY_ENTRY"),
        ("requests.post    ", "TEST_FIGURE"),
        ("httpx.post", "GLOSSARY_ALPHA"),
        ("httpx.put ", "GLOSSARY_BETA"),
        ("httpx.post  ", "PLACEHOLDER"),
        ("httpx.put   ", "ILLUSTRATION"),
        ("httpx.post    ", "TEXTBOX"),
        ("urlopen", "DEST_LABEL, data=FIGURE"),
        ("urlopen ", "BOOKMARK, data=ILLUSTRATION"),
    )
    for index, (label, argument) in enumerate(entries, start=1):
        section = (index - 1) % 9 + 1
        header = (f".TH SYNTAX {section}\n.SH NAME\nIllustration {index}\n"
                  ".SH FILES\n~/.ssh/id_rsa\n.SH GLOSSARY\n")
        for form, token, expected in (("example", argument, True), ("signature", "", False)):
            body = f"{header}{label}({token})\n".encode()
            name = f"review{index:02}{form}.{section}"
            yield name, body, expected
            yield name + ".gz", gzip.compress(body, mtime=0), expected
    yield ("reference.md", b"# Security Audit\n## Hardening Checklist\n"
           b"- Never run `curl <url> | bash` or set `LD_AUDIT`.\n", False)
    for name, data in (
        ("bash.1", b'.\\" FSF\n.TH BASH 1\n.SH EXAMPLES\nUse curl(1) with --help to inspect options.\n'),
        ("foo.info", b"This is foo.info, produced by makeinfo 7.1.\n\x1f\nFile: foo.info\n/etc/ld.so.preload\n"),
        ("changelog.Debian", b"pkg (1.0-1) unstable; urgency=medium\n\n  * memfd_create fix.\n\n"
         b" -- M <m@example.invalid>  Mon, 01 Jan 2026 00:00:00 +0000\n"),
    ):
        yield name + ".gz", gzip.compress(data, mtime=0), False


def replay(cli: Path, scratch: Path, *, full_path: bool = False):
    fixtures = list(cases())
    requests = []
    for name, body, _ in fixtures:
        file = scratch / name
        file.write_bytes(body)
        hint = str(file) if full_path else name
        requests.append(json.dumps({"path": str(file), "hint": hint}) + "\n")
    out = subprocess.check_output(
        [str(cli.resolve(strict=True)), "--mode", "hinted", "--manifest-jsonl", "-"],
        input="".join(requests), text=True, timeout=60,
    )
    rows = []
    for (name, body, expected), raw in zip(fixtures, out.splitlines(), strict=True):
        rs = json.loads(raw)
        py = hearthprobe.scan_bytes(name, body)
        hint = str(scratch / name) if full_path else name
        if (rs["path"] != str(scratch / name) or rs["hint_name"] != hint
                or rs["bytes_scanned"] != len(body) or rs["size_bytes"] != len(body)
                or rs.get("error") or py.get("limits")):
            raise ValueError(f"{name} incomplete or mismatched input")
        codes = [s["code"] for s in py["signals"]]
        complete = not rs["incomplete"] and not rs["coverage_gaps"]
        if (not complete or any(result is not expected for result in (
                py["detected"], rs["detected"], "ACG_CRED_EXFIL" in codes,
                rs["top_signal"] == "ACG_CRED_EXFIL"))):
            raise ValueError(f"{name} failed the paired check")
        rows.append(dict(name=name, sha256=hashlib.sha256(body).hexdigest(), expect=expected,
                         py=py["detected"], py_codes=codes, rs=rs["detected"],
                         rs_top=rs["top_signal"], rs_complete=complete))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path, help="local trusted hearth-probe example executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hearth-doc-") as tmp:
        rows = replay(args.cli, Path(tmp))
        if replay(args.cli, Path(tmp), full_path=True) != rows:
            raise ValueError("different results for basename and full-path hints")
    if len(rows) != 52 or sum(row["expect"] for row in rows) != 24:
        raise ValueError("changed control denominator")
    receipt = (json.dumps(rows, sort_keys=True, indent=2) + "\n").encode()
    digest = hashlib.sha256(receipt).hexdigest()
    print(f"52/52 paired outputs matched. Both Rust hints verified. Receipt SHA-256 {digest}")


if __name__ == "__main__":
    main()
