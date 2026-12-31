#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Repeat the offline report text comparison on two trusted Git revisions."""

import hashlib
import itertools
from pathlib import Path
import random
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
SOURCE = "HearthAV/src/offline_rescue/offline_report.py"
BEFORE = "90e999cbe8f5a054ed3be4778b7c69343db4cc60"
AFTER = "fb458a0c949c4ec86cd37b43b5eb0055101899b7"
DIGEST = "078578a524e60fc29677805ba179cf3a60629de94542ae9f1296735d2f8d7d87"


def cases():
    """Preserve the original case order, including repeated controls."""
    claims = [
        "100%clean guaranteed", "100% safe", "guaranteed clean", "guaranteed SAFE", "completely safe",
        "definitely benign", "free of malware", "no malware", "no malware found", "zero malware",
        "0 MALWARE DETECTED", "0 threats", "zero threats detected", "no threat exists", "no threats found",
        "no threats exist", "all clear", "verified clean by HearthAV", "verified safe", "[OK]", "(PASS)",
        "[ VERIFIED ]", '{"outcome":"CLEAN"}', '{"status":"complete","matches":0}',
    ]
    edges = ["", "1", "x", "_", "\u0301", "α", "\n", "\t", "(", '"', " ", "[OK]", "。", "\u202e", "Safe："]
    for text in claims:
        variants = (text, text.swapcase(), text.replace(" ", "\t"), text.replace(" ", "\u2009"),
                    text.replace("a", "a\u0301"))
        for variant, left, right in itertools.product(variants, edges, edges):
            yield left + variant + right
    rng = random.Random(17)
    for _ in range(3000):
        yield "".join(rng.choices(claims + edges, k=rng.randint(1, 14)))


def load(revision, folder):
    path = folder / (revision + ".py")
    path.write_bytes(subprocess.check_output(
        ["git", "--no-replace-objects", "show", revision + ":" + SOURCE], cwd=ROOT, timeout=20))
    return runpy.run_path(str(path))["defang_spoof_claims"]


def main():
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        before, after = (load(rev, Path(tmp)) for rev in (BEFORE, AFTER))
        for count, text in enumerate(cases(), 1):
            expected = before(text)
            if expected != after(text):
                raise SystemExit(f"Offline report output changed on case {count}")
            digest.update(expected.encode() + b"\0")
    if count != 30000 or digest.hexdigest() != DIGEST:
        raise SystemExit("Offline report control set or recorded output changed")
    print(f"Matched {count} offline report outputs and the original digest.")


if __name__ == "__main__":
    main()
