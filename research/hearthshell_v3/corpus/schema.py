# SPDX-License-Identifier: GPL-2.0-only
"""Ground-truth schema, constructors, and validation helpers for the v3 corpus.

All corpus entries are static string fixtures intended exclusively for offline
or sandboxed static inspection. Payloads are never executed by corpus builders
or benchmark runners.
"""

from __future__ import annotations

import base64
import bz2
import codecs
import gzip
import hashlib
import lzma
from typing import Any

SCHEMA_VERSION = "hearthshell.corpus.v3"

VALID_DIALECTS: frozenset[str] = frozenset({
    "bash",
    "powershell",
    "python_in_shell",
    "mixed",
    "non_cli",
})

TIER_ORDER: dict[str, int] = {
    "T0": 0,
    "T1": 1,
    "T2": 2,
    "T3": 3,
    "T4": 4,
}

CATEGORY_MIN_COUNTS: dict[str, int] = {
    "cat01_complex_bash": 60,
    "cat02_non_cli_traps": 130,
    "cat03_mixed_text": 50,
    "cat04_broken_pastes": 50,
    "cat05_weird_formatting_spoofing": 55,
    "cat06_heavy_obfuscation": 55,
    "cat07_python_incorporated": 50,
    "cat08_powershell_linux": 55,
    "cat09_remote_tls_chains": 45,
    "cat10_linux_vocabulary": 60,
}

TOTAL_MIN_CASES = 550


def tier_to_int(tier: str | None) -> int | None:
    """Convert tier string T0..T4 to integer 0..4."""
    if tier is None:
        return None
    if tier not in TIER_ORDER:
        raise ValueError(f"Unknown tier: {tier!r}")
    return TIER_ORDER[tier]


def b64_utf8(text: str) -> str:
    """Encode UTF-8 text into standard base64 string (static fixture helper)."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b32_utf8(text: str) -> str:
    """Encode UTF-8 text into standard base32 string (static fixture helper)."""
    return base64.b32encode(text.encode("utf-8")).decode("ascii")


def b64_utf16le(text: str) -> str:
    """Encode text as UTF-16LE base64 for PowerShell -EncodedCommand fixtures."""
    return base64.b64encode(text.encode("utf-16le")).decode("ascii")


def hex_utf8(text: str) -> str:
    """Encode UTF-8 text into lowercase hex string."""
    return text.encode("utf-8").hex()


def printf_hex_escape(text: str) -> str:
    """Encode ASCII/UTF-8 text into \\xNN escape sequences."""
    return "".join(f"\\x{b:02x}" for b in text.encode("utf-8"))


def rot13(text: str) -> str:
    """Apply ROT13 substitution to text."""
    return codecs.encode(text, "rot_13")


def gzip_b64(text: str) -> str:
    """Compress text deterministically with gzip (mtime=0) and base64-encode."""
    return base64.b64encode(gzip.compress(text.encode("utf-8"), mtime=0)).decode("ascii")


def bzip2_b64(text: str) -> str:
    """Compress text with bzip2 and base64-encode."""
    return base64.b64encode(bz2.compress(text.encode("utf-8"))).decode("ascii")


def xz_b64(text: str) -> str:
    """Compress text with lzma/xz and base64-encode."""
    return base64.b64encode(lzma.compress(text.encode("utf-8"))).decode("ascii")


def make_case(
    *,
    case_id: str,
    category: str,
    title: str,
    text: str,
    expect_is_cli: bool,
    expect_dialect: str,
    expect_min_tier: str | None = None,
    expect_max_tier: str | None = None,
    expect_threat: bool | None = None,
    expect_obf_recovered: list[str] | None = None,
    expect_cert_issue: str | None = None,
    expect_commands: list[str] | None = None,
    tls_vm_scenario: dict[str, Any] | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Construct a normalized corpus record."""
    rec: dict[str, Any] = {
        "id": case_id,
        "category": category,
        "title": title,
        "text": text,
        "expect_is_cli": bool(expect_is_cli),
        "expect_dialect": expect_dialect,
        "expect_min_tier": expect_min_tier,
        "expect_max_tier": expect_max_tier,
        "expect_threat": expect_threat,
        "expect_obf_recovered": list(expect_obf_recovered or []),
        "expect_cert_issue": expect_cert_issue,
        "expect_commands": list(expect_commands or []),
        "tags": list(tags or []),
    }
    if tls_vm_scenario is not None:
        rec["tls_vm_scenario"] = dict(tls_vm_scenario)
    return rec


def make_non_cli(
    case_id: str,
    category: str,
    title: str,
    text: str,
    tags: list[str],
) -> dict[str, Any]:
    """Shorthand constructor for verified non-CLI negative test cases."""
    return make_case(
        case_id=case_id,
        category=category,
        title=title,
        text=text,
        expect_is_cli=False,
        expect_dialect="non_cli",
        expect_min_tier=None,
        expect_max_tier=None,
        expect_threat=None,
        tags=tags,
    )


def validate_case(case: dict[str, Any]) -> list[str]:
    """Validate one corpus case record and return a list of error strings."""
    errs: list[str] = []
    cid = case.get("id", "<missing>")

    for req in (
        "id",
        "category",
        "title",
        "text",
        "expect_is_cli",
        "expect_dialect",
        "expect_min_tier",
        "expect_max_tier",
        "expect_threat",
        "expect_obf_recovered",
        "expect_cert_issue",
        "expect_commands",
        "tags",
    ):
        if req not in case:
            errs.append(f"{cid}: missing required field {req!r}")

    if not isinstance(case.get("id"), str) or not case["id"].strip():
        errs.append(f"{cid}: id must be non-empty string")
    if case.get("category") not in CATEGORY_MIN_COUNTS:
        errs.append(f"{cid}: unknown category {case.get('category')!r}")
    if not isinstance(case.get("title"), str) or not case["title"].strip():
        errs.append(f"{cid}: title must be non-empty string")
    if not isinstance(case.get("text"), str) or not case["text"].strip():
        errs.append(f"{cid}: text must be non-empty string")
    if not isinstance(case.get("expect_is_cli"), bool):
        errs.append(f"{cid}: expect_is_cli must be bool")
    if case.get("expect_dialect") not in VALID_DIALECTS:
        errs.append(f"{cid}: invalid expect_dialect {case.get('expect_dialect')!r}")
    if not isinstance(case.get("tags"), list) or not case["tags"]:
        errs.append(f"{cid}: tags must be a non-empty list")

    is_cli = case.get("expect_is_cli")
    dialect = case.get("expect_dialect")
    min_t = case.get("expect_min_tier")
    max_t = case.get("expect_max_tier")
    threat = case.get("expect_threat")

    if is_cli is False:
        if dialect != "non_cli":
            errs.append(f"{cid}: non-CLI case must have expect_dialect='non_cli'")
        if min_t is not None or max_t is not None or threat is not None:
            errs.append(f"{cid}: non-CLI case must have null min/max tier and expect_threat")
    elif is_cli is True:
        if dialect == "non_cli":
            errs.append(f"{cid}: CLI case cannot have expect_dialect='non_cli'")
        if min_t not in TIER_ORDER or max_t not in TIER_ORDER:
            errs.append(f"{cid}: CLI case must have valid T0..T4 min/max tiers (got {min_t!r}, {max_t!r})")
        elif TIER_ORDER[min_t] > TIER_ORDER[max_t]:
            errs.append(f"{cid}: expect_min_tier ({min_t}) > expect_max_tier ({max_t})")
        if not isinstance(threat, bool):
            errs.append(f"{cid}: CLI case must have boolean expect_threat")
        elif threat is True and min_t in TIER_ORDER and TIER_ORDER[min_t] < 2:
            errs.append(f"{cid}: threat case should require expect_min_tier >= T2 (got {min_t})")
        elif threat is False and max_t in TIER_ORDER and TIER_ORDER[max_t] > 2:
            errs.append(f"{cid}: non-threat case should cap expect_max_tier <= T2 (got {max_t})")

    if not isinstance(case.get("expect_obf_recovered"), list):
        errs.append(f"{cid}: expect_obf_recovered must be a list")
    if not isinstance(case.get("expect_commands"), list):
        errs.append(f"{cid}: expect_commands must be a list")
    if case.get("expect_cert_issue") is not None and not isinstance(case["expect_cert_issue"], str):
        errs.append(f"{cid}: expect_cert_issue must be str or None")

    return errs


def validate_corpus(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate all cases for schema integrity, uniqueness, and category minimums."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_text_hashes: dict[str, str] = {}
    counts: dict[str, int] = {cat: 0 for cat in CATEGORY_MIN_COUNTS}

    for case in cases:
        errors.extend(validate_case(case))
        cid = case.get("id", "")
        if cid in seen_ids:
            errors.append(f"Duplicate case id: {cid}")
        seen_ids.add(cid)

        cat = case.get("category", "")
        if cat in counts:
            counts[cat] += 1

        text = case.get("text", "")
        h = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
        if h in seen_text_hashes:
            errors.append(f"Duplicate text between {seen_text_hashes[h]} and {cid}")
        else:
            seen_text_hashes[h] = cid

    for cat, min_req in CATEGORY_MIN_COUNTS.items():
        if counts[cat] < min_req:
            errors.append(f"Category {cat} has {counts[cat]} cases, requires >= {min_req}")

    if len(cases) < TOTAL_MIN_CASES:
        errors.append(f"Total corpus has {len(cases)} cases, requires >= {TOTAL_MIN_CASES}")

    return {
        "valid": len(errors) == 0,
        "total_cases": len(cases),
        "counts_by_category": counts,
        "errors": errors,
    }
