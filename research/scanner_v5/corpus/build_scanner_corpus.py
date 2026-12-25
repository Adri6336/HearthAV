#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic corpus builder & validator for HearthAV Custom Scanner v5 (Session 3).

Assembles all corpus categories, enforces strict schema validation, RFC 2606/5737 hygiene,
and global SHA-256 deduplication (`0` duplicates), then writes `scanner_v5_corpus.json`.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
DEFAULT_OUTPUT = CORPUS_DIR / "scanner_v5_corpus.json"

if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.cat_benign_twins import build_benign_twin_cases  # noqa: E402
from corpus.cat_fuzz import build_fuzz_cases  # noqa: E402
from corpus.cat_metamorphic import build_metamorphic_cases  # noqa: E402
from corpus.cat_reliability_context import build_dcfi_cases, build_prcf_cases  # noqa: E402
from corpus.cat_threats import build_threat_cases  # noqa: E402
from corpus.schema_v5 import (  # noqa: E402
    SCHEMA_VERSION_V5,
    THREAT_FAMILIES,
    validate_and_deduplicate_corpus,
)


def assemble_corpus() -> dict[str, Any]:
    """Assemble, validate, and hash all Scanner v5 evaluation cases."""
    cases: list[dict[str, Any]] = []
    cases.extend(build_threat_cases())
    cases.extend(build_benign_twin_cases())
    cases.extend(build_prcf_cases())
    cases.extend(build_dcfi_cases())
    cases.extend(build_metamorphic_cases())
    cases.extend(build_fuzz_cases())

    validation = validate_and_deduplicate_corpus(cases)
    if not validation["valid"]:
        preview = "\n  - ".join(validation["errors"][:30])
        raise ValueError(
            f"Scanner v5 corpus validation failed ({len(validation['errors'])} errors):\n  - {preview}"
        )

    cat_counts = dict(sorted(Counter(c["category"] for c in cases).items()))
    fam_counts = dict(sorted(Counter(c["family"] for c in cases if c["category"] == "dtr_threats").items()))
    twin_counts = dict(sorted(Counter(c["family"] for c in cases if c["category"] == "benign_twins").items()))
    moir_clusters = sorted({c["cluster_id"] for c in cases if c["category"] == "moir_metamorphic"})
    dcfi_invariants = dict(sorted(Counter(c["dcfi_invariant"] for c in cases if c["category"] == "dcfi_context").items()))
    rust_shared_count = sum(1 for c in cases if c.get("rust_shared"))

    # Stable digest across ordered (id, filename, sha256) tuples
    manifest_blob = "\n".join(f"{c['id']}:{c['filename']}:{c['sha256']}" for c in cases).encode("utf-8")
    corpus_sha256 = hashlib.sha256(manifest_blob).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION_V5,
        "corpus_sha256": corpus_sha256,
        "threat_families": list(THREAT_FAMILIES),
        "counts": {
            "total_cases": len(cases),
            "unique_sha256": validation["unique_sha256"],
            "duplicate_sha256": validation["duplicate_count"],
            "by_category": cat_counts,
            "threats_by_family": fam_counts,
            "benign_twins_by_family": twin_counts,
            "moir_clusters": len(moir_clusters),
            "dcfi_by_invariant": dcfi_invariants,
            "rust_shared_cases": rust_shared_count,
        },
        "cases": cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and validate the HearthAV Custom Scanner v5 corpus.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output corpus JSON path.")
    parser.add_argument("--check-only", action="store_true", help="Validate without writing JSON.")
    args = parser.parse_args()

    doc = assemble_corpus()
    if not args.check_only:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    c = doc["counts"]
    print(f"Built HearthAV Scanner v5 Corpus ({doc['schema_version']})")
    print(f"  Corpus SHA-256    : {doc['corpus_sha256']}")
    print(f"  Total Cases       : {c['total_cases']} (unique SHA-256: {c['unique_sha256']}, duplicates: {c['duplicate_sha256']})")
    print(f"  Rust Shared Cases : {c['rust_shared_cases']}")
    print(f"  By Category       : {json.dumps(c['by_category'], sort_keys=True)}")
    print(f"  Threats / Family  : {json.dumps(c['threats_by_family'], sort_keys=True)}")
    print(f"  Twins / Family    : {json.dumps(c['benign_twins_by_family'], sort_keys=True)}")
    print(f"  DCFI Invariants   : {json.dumps(c['dcfi_by_invariant'], sort_keys=True)}")
    print(f"  MOIR Clusters     : {c['moir_clusters']}")
    if not args.check_only:
        print(f"  Saved to          : {args.output} ({args.output.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
