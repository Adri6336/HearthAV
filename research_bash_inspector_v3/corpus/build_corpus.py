#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble and validate the HearthShell Bash Inspector v3 master ground-truth corpus.

Imports all 10 modular category suites under `corpus/categories/`, verifies strict
schema compliance, case-ID uniqueness, SHA-256 text deduplication, per-category
minimum counts, and writes `research_bash_inspector_v3/corpus/master_corpus.json`.
All corpus strings are strictly static data fixtures and are never executed.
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

from corpus.categories import (  # noqa: E402
    cat01_complex_bash,
    cat02_non_cli_traps,
    cat03_mixed_text,
    cat04_broken_pastes,
    cat05_weird_formatting_spoofing,
    cat06_heavy_obfuscation,
    cat07_python_incorporated,
    cat08_powershell_linux,
    cat09_remote_tls_chains,
    cat10_linux_vocabulary,
)
from corpus.schema import (  # noqa: E402
    CATEGORY_MIN_COUNTS,
    SCHEMA_VERSION,
    TOTAL_MIN_CASES,
    validate_corpus,
)

CATEGORY_MODULES = (
    cat01_complex_bash,
    cat02_non_cli_traps,
    cat03_mixed_text,
    cat04_broken_pastes,
    cat05_weird_formatting_spoofing,
    cat06_heavy_obfuscation,
    cat07_python_incorporated,
    cat08_powershell_linux,
    cat09_remote_tls_chains,
    cat10_linux_vocabulary,
)

DEFAULT_OUTPUT = CORPUS_DIR / "master_corpus.json"


def assemble_cases() -> list[dict[str, Any]]:
    """Collect cases from all 10 category modules in deterministic order."""
    all_cases: list[dict[str, Any]] = []
    for mod in CATEGORY_MODULES:
        all_cases.extend(mod.get_cases())
    return all_cases


def build_master_payload(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap validated cases with deterministic counts and SHA-256 digest."""
    counts_by_cat = dict(Counter(c["category"] for c in cases))
    counts_by_dialect = dict(Counter(c["expect_dialect"] for c in cases))
    cli_count = sum(1 for c in cases if c["expect_is_cli"])
    non_cli_count = len(cases) - cli_count
    threat_count = sum(1 for c in cases if c["expect_threat"] is True)
    benign_cli_count = sum(1 for c in cases if c["expect_is_cli"] and c["expect_threat"] is False)
    vm_pki_count = sum(1 for c in cases if c.get("tls_vm_scenario") is not None)

    canonical_cases = json.dumps(cases, sort_keys=True, ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(canonical_cases).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "total_cases": len(cases),
        "cli_cases": cli_count,
        "non_cli_cases": non_cli_count,
        "threat_cli_cases": threat_count,
        "benign_cli_cases": benign_cli_count,
        "vm_pki_scenarios": vm_pki_count,
        "counts_by_category": counts_by_cat,
        "counts_by_dialect": counts_by_dialect,
        "cases_sha256": digest,
        "cases": cases,
    }


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".corpus-tmp-", dir=str(path.parent))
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
    parser = argparse.ArgumentParser(description="Build and validate the Bash Inspector v3 master corpus.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Destination JSON path.")
    parser.add_argument("--check-only", action="store_true", help="Validate without writing output file.")
    args = parser.parse_args()

    cases = assemble_cases()
    report = validate_corpus(cases)

    if not report["valid"]:
        print(f"CORPUS VALIDATION FAILED ({len(report['errors'])} errors):", file=sys.stderr)
        for err in report["errors"][:30]:
            print(f"  - {err}", file=sys.stderr)
        return 1

    payload = build_master_payload(cases)

    if not args.check_only:
        _atomic_write_json(args.output, payload)

    print(f"HearthShell Bash Inspector v3 Corpus — VALID ({payload['total_cases']} cases, min >= {TOTAL_MIN_CASES})")
    print(f"  CLI cases: {payload['cli_cases']} (threats={payload['threat_cli_cases']}, benign/caution={payload['benign_cli_cases']}) | Non-CLI traps: {payload['non_cli_cases']}")
    print(f"  Live-VM PKI scenarios: {payload['vm_pki_scenarios']} | SHA-256: {payload['cases_sha256'][:16]}...")
    for cat, min_req in CATEGORY_MIN_COUNTS.items():
        cnt = payload["counts_by_category"].get(cat, 0)
        print(f"    {cat:<32} {cnt:>4}  (min >= {min_req})")
    if not args.check_only:
        print(f"  Wrote: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
