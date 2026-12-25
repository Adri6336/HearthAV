#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble and validate the HearthShell v4 (Session 2) Moved-Goalpost Defense Corpus.

Imports all 5 static indicator modules (`ind01_efi`, `ind02_mir`, `ind03_plrd`,
`ind04_kcc`, `ind05_adss`), validates schema integrity, case-ID uniqueness, SHA-256
text deduplication, RFC 2606 / RFC 5737 synthetic address hygiene, and writes
`research_bash_inspector_v4/corpus/v4_defense_corpus.json`.

Security invariant: All corpus strings are strictly benign static evaluation fixtures
and are NEVER executed on the host or guest OS.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.indicators import (  # noqa: E402
    ind01_efi,
    ind02_mir,
    ind03_plrd,
    ind04_kcc,
    ind05_adss,
)
from corpus.schema_v4 import (  # noqa: E402
    INDICATOR_MIN_COUNTS,
    SCHEMA_VERSION_V4,
    TOTAL_MIN_CASES_V4,
    validate_v4_corpus,
)

INDICATOR_MODULES = (
    ind01_efi,
    ind02_mir,
    ind03_plrd,
    ind04_kcc,
    ind05_adss,
)

DEFAULT_OUTPUT = CORPUS_DIR / "v4_defense_corpus.json"


def assemble_v4_cases() -> list[dict[str, Any]]:
    """Collect all v4 indicator cases in deterministic order."""
    all_cases: list[dict[str, Any]] = []
    for mod in INDICATOR_MODULES:
        all_cases.extend(mod.get_cases())
    return all_cases


def build_v4_payload(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap validated cases with deterministic metadata and SHA-256 digest."""
    counts_by_ind = dict(Counter(c["indicator"] for c in cases))
    counts_by_dialect = dict(Counter(c["expect_dialect"] for c in cases))
    threat_count = sum(1 for c in cases if c["expect_threat"] is True)
    benign_count = len(cases) - threat_count
    mir_clusters = len({c["cluster_id"] for c in cases if c.get("cluster_id")})
    kcc_twins = sum(1 for c in cases if c.get("is_benign_twin") is True)
    kcc_chains = sum(
        1 for c in cases
        if c["indicator"] == "ind04_kcc_killchain_twins" and not c.get("is_benign_twin")
    )

    canonical = json.dumps(cases, sort_keys=True, ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION_V4,
        "total_cases": len(cases),
        "threat_cases": threat_count,
        "benign_cases": benign_count,
        "mir_clusters": mir_clusters,
        "kcc_kill_chains": kcc_chains,
        "kcc_benign_twins": kcc_twins,
        "counts_by_indicator": counts_by_ind,
        "counts_by_dialect": counts_by_dialect,
        "cases_sha256": digest,
        "cases": cases,
    }


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".v4-corpus-tmp-", dir=str(path.parent))
    try:
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(tmp_name).unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and validate the HearthShell v4 defense corpus.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Destination JSON path.")
    parser.add_argument("--check-only", action="store_true", help="Validate without writing output.")
    args = parser.parse_args()

    cases = assemble_v4_cases()
    report = validate_v4_corpus(cases)
    if not report["valid"]:
        print(f"V4 CORPUS VALIDATION FAILED ({len(report['errors'])} errors):", file=sys.stderr)
        for err in report["errors"][:30]:
            print(f"  - {err}", file=sys.stderr)
        return 1

    payload = build_v4_payload(cases)
    if not args.check_only:
        _atomic_write_json(args.output, payload)

    print(
        f"HearthShell v4 Defense Corpus — VALID ({payload['total_cases']} cases, min >= {TOTAL_MIN_CASES_V4})"
    )
    print(
        f"  Threats: {payload['threat_cases']} | Benign/Twins: {payload['benign_cases']} | "
        f"MIR clusters: {payload['mir_clusters']}x5 | KCC: {payload['kcc_kill_chains']} chains + {payload['kcc_benign_twins']} twins"
    )
    print(f"  SHA-256: {payload['cases_sha256']}")
    for ind, min_req in INDICATOR_MIN_COUNTS.items():
        cnt = payload["counts_by_indicator"].get(ind, 0)
        print(f"    {ind:<32} {cnt:>4}  (min >= {min_req})")
    if not args.check_only:
        print(f"  Wrote: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
