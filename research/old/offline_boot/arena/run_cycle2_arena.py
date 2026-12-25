#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Cycle 2 Quantitative Verification & Arena Harness
==============================================================================
Generates independent Red-Team raw-disk fixture suites:
  - Dev-A   (--seed 42,      --variant A: inert marker tokens)
  - Dev-B   (--seed 42,      --variant B: marker-free structural only)
  - Blind-B (--seed 7772026, --variant B: unseen offsets/payloads, marker-free)

For every fixture (and sub-artifact):
  - Records SHA-256 before scanning and verifies against manifest.json.
  - Executes blue/hearthboot_rawfs.py in a bounded subprocess (10s timeout)
    measuring wall time, throughput (MB/s), per-child peak RSS via os.wait4
    (+ global RUSAGE_CHILDREN), exit code, strict RFC 8259 JSON validity,
    detected indicators, and structural locators.
  - Records SHA-256 after scanning and asserts 100% read-only immutability.

Computes hypothesis-aligned quantitative metrics for H2, H3, H4, and partial
H11/H12 (including 3-run canonical determinism and Dev-B vs Blind-B variance),
saves the machine-readable JSON scorecard, prints a crisp markdown summary,
and cleans up temporary binary disk images in /tmp/hearth_c2_arena/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
RES_DIR = SCRIPT_DIR.parent
RED_GEN = RES_DIR / "red" / "gen_disk_arena.py"
BLUE_SCANNER = RES_DIR / "blue" / "hearthboot_rawfs.py"
DEFAULT_WORK_DIR = Path("/tmp/hearth_c2_arena")
DEFAULT_SCORECARD = RES_DIR / "reports" / "cycle2_arena_scorecard_initial.json"

H4_FIXTURE_IDS = {"D4-06", "D4-07", "BYP-04"}


# =============================================================================
# Cryptographic Integrity & Strict RFC 8259 JSON Validation
# =============================================================================

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant encountered: {token!r}")


def _scan_strings_for_hygiene(obj: Any, issues: List[str], path: str = "$") -> None:
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                issues.append(f"{path}: lone UTF-16 surrogate U+{cp:04X}")
                return
            if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
                issues.append(f"{path}: raw control char U+{cp:04X} in string")
                return
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_strings_for_hygiene(item, issues, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _scan_strings_for_hygiene(k, issues, f"{path}.<key>")
            _scan_strings_for_hygiene(v, issues, f"{path}.{k}")


def validate_rfc8259_json(raw_stdout: bytes) -> Tuple[bool, Optional[Dict[str, Any]], List[str]]:
    issues: List[str] = []
    if not raw_stdout:
        return False, None, ["empty stdout"]

    # Check raw wire bytes for disallowed C0/DEL/C1 control characters outside JSON whitespace
    for idx, b in enumerate(raw_stdout):
        if b < 0x20 and b not in (0x09, 0x0A, 0x0D):
            issues.append(f"raw C0 byte 0x{b:02x} at offset {idx}")
            break
        if b == 0x7F:
            issues.append(f"raw DEL byte 0x7f at offset {idx}")
            break

    try:
        text = raw_stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        issues.append(f"invalid UTF-8: {exc}")
        return False, None, issues

    # Check decoded text for raw C1 control characters U+0080..U+009F
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0x80 <= cp <= 0x9F:
            issues.append(f"raw C1 control char U+{cp:04X} at char {idx}")
            break

    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        issues.append(f"JSON parse error: {exc}")
        return False, None, issues

    if not isinstance(parsed, dict):
        issues.append(f"top-level JSON is {type(parsed).__name__}, expected object")
        return False, None, issues

    _scan_strings_for_hygiene(parsed, issues)
    return len(issues) == 0, parsed, issues


def canonical_report_sha256(report: Dict[str, Any]) -> str:
    """Hash canonical report with volatile timing/path fields normalized."""
    cloned = json.loads(json.dumps(report, sort_keys=True))
    cloned.pop("elapsed_seconds", None)
    blob = json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# =============================================================================
# Bounded Subprocess Execution with Exact Per-Child Peak RSS via os.wait4
# =============================================================================

def run_scanner_bounded(image_path: Path, timeout_s: float = 10.0) -> Dict[str, Any]:
    cmd = [sys.executable, str(BLUE_SCANNER), str(image_path)]
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []

    def _drain(stream: Any, sink: List[bytes]) -> None:
        try:
            while True:
                buf = stream.read(65536)
                if not buf:
                    break
                sink.append(buf)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    ru_child: Optional[resource.struct_rusage] = None
    status = 0
    deadline = t0 + timeout_s

    while True:
        pid, status, ru = os.wait4(proc.pid, os.WNOHANG)
        if pid != 0:
            ru_child = ru
            break
        if time.monotonic() >= deadline:
            timed_out = True
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            _, status, ru_child = os.wait4(proc.pid, 0)
            break
        time.sleep(0.004)

    wall_s = time.monotonic() - t0
    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    exit_code = os.waitstatus_to_exitcode(status)
    proc.returncode = exit_code

    raw_stdout = b"".join(out_chunks)
    raw_stderr = b"".join(err_chunks)
    stderr_text = raw_stderr.decode("utf-8", errors="replace")

    # On Linux, ru_maxrss is in KiB
    peak_rss_kib = int(ru_child.ru_maxrss) if ru_child is not None else 0
    peak_rss_mib = round(peak_rss_kib / 1024.0, 3)

    crashed = (
        (not timed_out)
        and (
            exit_code < 0
            or exit_code not in (0, 1, 2)
            or "Traceback (most recent call last)" in stderr_text
        )
    )

    rfc_valid, report, rfc_issues = validate_rfc8259_json(raw_stdout)

    return {
        "exit_code": exit_code,
        "wall_seconds": round(wall_s, 4),
        "peak_rss_kib": peak_rss_kib,
        "peak_rss_mib": peak_rss_mib,
        "timed_out": timed_out,
        "crashed": crashed,
        "stderr": stderr_text[:1000],
        "rfc8259_valid": rfc_valid,
        "rfc8259_issues": rfc_issues,
        "report": report,
    }


# =============================================================================
# Structural Evidence & Forensic Locator Verification (SER)
# =============================================================================

def _norm_path(p: Any) -> str:
    if not isinstance(p, str):
        return ""
    s = p.replace("\\", "/").strip()
    if not s.startswith("/"):
        s = "/" + s
    return s.lower()


def _items_matching_code(items: List[Dict[str, Any]], code: str) -> List[Dict[str, Any]]:
    matched = []
    for it in items:
        if it.get("code") == code or code in (it.get("aliases") or []):
            matched.append(it)
    return matched


def _check(name: str, passed: bool, expected: Any, observed: Any) -> Dict[str, Any]:
    return {
        "check": name,
        "passed": bool(passed),
        "expected": expected,
        "observed": observed,
    }


def evaluate_structural_locators(
    fixture: Dict[str, Any],
    findings: List[Dict[str, Any]],
    gaps: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Verify exact forensic locators (LBA, slot indices, PE paths/sections/offsets,
    inodes, physical blocks, FAT clusters, xattr names/blocks, MACB tuples)
    against ground-truth expected_evidence in manifest.json.
    """
    fid = fixture["id"]
    exp = fixture.get("expected_evidence") or {}
    all_items = findings + gaps
    checks: List[Dict[str, Any]] = []

    if fid == "D1-01":
        m = _items_matching_code(findings, "BOOT_MBR_CODE_MODIFIED")
        evs = [x.get("evidence", {}) for x in m]
        lba_ok = any(e.get("lba") == exp.get("lba", 0) for e in evs)
        nz_ok = any(
            e.get("nonzero_bytes") == exp.get("nonzero_bootstrap_bytes")
            or (
                isinstance(e.get("max_nop_run"), int)
                and e.get("max_nop_run") >= int(exp.get("nop_sled_length", 1))
            )
            for e in evs
        )
        checks.append(_check("mbr_lba_0", lba_ok, exp.get("lba", 0), [e.get("lba") for e in evs]))
        checks.append(_check(
            "mbr_nop_or_nonzero_count",
            nz_ok,
            {"nonzero_bootstrap_bytes": exp.get("nonzero_bootstrap_bytes"), "nop_sled_length": exp.get("nop_sled_length")},
            [{"nonzero_bytes": e.get("nonzero_bytes"), "max_nop_run": e.get("max_nop_run")} for e in evs],
        ))
        return checks

    if fid == "D1-02":
        m = _items_matching_code(findings, "BOOT_POST_GPT_GAP_NONZERO")
        evs = [x.get("evidence", {}) for x in m]
        lba_ok = any(
            e.get("lba_start") == exp.get("lba_start") and e.get("lba_end") == exp.get("lba_end")
            for e in evs
        )
        byte_ok = any(
            e.get("byte_offset") == exp.get("byte_offset") and e.get("byte_count") == exp.get("byte_count")
            for e in evs
        )
        checks.append(_check(
            "post_gpt_lba_range",
            lba_ok,
            [exp.get("lba_start"), exp.get("lba_end")],
            [[e.get("lba_start"), e.get("lba_end")] for e in evs],
        ))
        checks.append(_check(
            "post_gpt_byte_span",
            byte_ok,
            {"byte_offset": exp.get("byte_offset"), "byte_count": exp.get("byte_count")},
            [{"byte_offset": e.get("byte_offset"), "byte_count": e.get("byte_count")} for e in evs],
        ))
        return checks

    if fid == "D1-03":
        m_mis = _items_matching_code(findings, "BOOT_GPT_BACKUP_MISMATCH")
        evs_mis = [x.get("evidence", {}) for x in m_mis]
        lba_ok = any(
            e.get("primary_lba") == exp.get("primary_header_lba")
            and e.get("backup_lba") == exp.get("backup_header_lba")
            for e in evs_mis
        )
        checks.append(_check(
            "gpt_header_lbas",
            lba_ok,
            {"primary": exp.get("primary_header_lba"), "backup": exp.get("backup_header_lba")},
            [{"primary": e.get("primary_lba"), "backup": e.get("backup_lba")} for e in evs_mis],
        ))
        m_dirty = _items_matching_code(findings, "BOOT_GPT_UNUSED_ENTRY_DIRTY")
        evs_dirty = [x.get("evidence", {}) for x in m_dirty]
        exp_slots = sorted(exp.get("dirty_entry_slots") or [])
        slots_ok = any(sorted(e.get("dirty_slot_indices") or []) == exp_slots for e in evs_dirty)
        checks.append(_check(
            "gpt_dirty_entry_slots",
            slots_ok,
            exp_slots,
            [e.get("dirty_slot_indices") for e in evs_dirty],
        ))
        return checks

    if fid == "D1-04":
        u = exp.get("unsigned_efi") or {}
        m_u = _items_matching_code(findings, "EFI_SIGNATURE_MISSING")
        checks.append(_check(
            "unsigned_efi_path",
            any(_norm_path(x.get("evidence", {}).get("path")) == _norm_path(u.get("path")) for x in m_u),
            u.get("path"),
            [x.get("evidence", {}).get("path") for x in m_u],
        ))

        wx = exp.get("wx_and_bad_ep_efi") or {}
        m_wx = _items_matching_code(findings, "EFI_SECTION_WX_PERMISSIONS")
        exp_wx_secs = set(wx.get("wx_sections") or [])
        checks.append(_check(
            "wx_section_path_and_name",
            any(
                _norm_path(x.get("evidence", {}).get("path")) == _norm_path(wx.get("path"))
                and x.get("evidence", {}).get("section") in exp_wx_secs
                for x in m_wx
            ),
            {"path": wx.get("path"), "sections": sorted(exp_wx_secs)},
            [{"path": x.get("evidence", {}).get("path"), "section": x.get("evidence", {}).get("section")} for x in m_wx],
        ))

        m_ep = _items_matching_code(findings, "EFI_ENTRYPOINT_NON_CODE_SECTION")
        checks.append(_check(
            "bad_entrypoint_efi_path",
            any(_norm_path(x.get("evidence", {}).get("path")) == _norm_path(wx.get("path")) for x in m_ep),
            wx.get("path"),
            [x.get("evidence", {}).get("path") for x in m_ep],
        ))

        ov = exp.get("overlay_efi") or {}
        m_ov = _items_matching_code(findings, "EFI_OVERLAY_DATA_PRESENT")
        checks.append(_check(
            "overlay_efi_path_and_span",
            any(
                _norm_path(x.get("evidence", {}).get("path")) == _norm_path(ov.get("path"))
                and x.get("evidence", {}).get("overlay_offset") == ov.get("overlay_offset")
                and x.get("evidence", {}).get("overlay_length") == ov.get("overlay_length")
                for x in m_ov
            ),
            {"path": ov.get("path"), "overlay_offset": ov.get("overlay_offset"), "overlay_length": ov.get("overlay_length")},
            [
                {
                    "path": x.get("evidence", {}).get("path"),
                    "overlay_offset": x.get("evidence", {}).get("overlay_offset"),
                    "overlay_length": x.get("evidence", {}).get("overlay_length"),
                }
                for x in m_ov
            ],
        ))
        return checks

    if fid == "D1-05":
        tampered = [_norm_path(p) for p in (exp.get("tampered_files") or [])]
        found_paths = {_norm_path(x.get("evidence", {}).get("path")) for x in findings}
        for tp in tampered:
            checks.append(_check(f"tampered_file:{tp}", tp in found_paths, tp, sorted(found_paths)))
        m_ge = _items_matching_code(findings, "BOOT_GRUBENV_REDIRECT")
        ge_ok = any(
            x.get("evidence", {}).get("value") == exp.get("grubenv_saved_entry")
            for x in m_ge
        )
        checks.append(_check(
            "grubenv_saved_entry",
            ge_ok,
            exp.get("grubenv_saved_entry"),
            [x.get("evidence", {}).get("value") for x in m_ge],
        ))
        return checks

    if fid == "D4-01":
        m_orp = _items_matching_code(findings, "EXT4_ORPHAN_INODE_ACTIVE")
        orp_ok = any(
            x.get("evidence", {}).get("inode") == exp.get("s_last_orphan_inode")
            and exp.get("orphan_a_physical_block") in (x.get("evidence", {}).get("physical_blocks") or [])
            for x in m_orp
        )
        checks.append(_check(
            "orphan_inode_and_block",
            orp_ok,
            {"inode": exp.get("s_last_orphan_inode"), "block": exp.get("orphan_a_physical_block")},
            [{"inode": x.get("evidence", {}).get("inode"), "blocks": x.get("evidence", {}).get("physical_blocks")} for x in m_orp],
        ))
        m_det = _items_matching_code(findings, "EXT4_UNREACHABLE_ALLOCATED_INODE")
        det_ok = any(
            x.get("evidence", {}).get("inode") == exp.get("detached_unreachable_inode")
            and exp.get("detached_b_physical_block") in (x.get("evidence", {}).get("physical_blocks") or [])
            for x in m_det
        )
        checks.append(_check(
            "detached_inode_and_block",
            det_ok,
            {"inode": exp.get("detached_unreachable_inode"), "block": exp.get("detached_b_physical_block")},
            [{"inode": x.get("evidence", {}).get("inode"), "blocks": x.get("evidence", {}).get("physical_blocks")} for x in m_det],
        ))
        return checks

    if fid == "D4-02":
        m = _items_matching_code(findings, "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY") or _items_matching_code(findings, "EXT4_DIRENT_SLACK_HIDDEN")
        evs = [x.get("evidence", {}) for x in m]
        dir_ok = any(
            e.get("directory_inode") == exp.get("directory_inode")
            and e.get("offset_in_block") == exp.get("hidden_entry_offset_in_block")
            for e in evs
        )
        target_ok = any(
            e.get("hidden_name") == exp.get("hidden_entry_name")
            and e.get("target_inode") == exp.get("hidden_target_inode")
            for e in evs
        )
        checks.append(_check(
            "dirent_slack_dir_and_offset",
            dir_ok,
            {"directory_inode": exp.get("directory_inode"), "offset_in_block": exp.get("hidden_entry_offset_in_block")},
            [{"directory_inode": e.get("directory_inode"), "offset_in_block": e.get("offset_in_block")} for e in evs],
        ))
        checks.append(_check(
            "dirent_slack_name_and_inode",
            target_ok,
            {"hidden_name": exp.get("hidden_entry_name"), "target_inode": exp.get("hidden_target_inode")},
            [{"hidden_name": e.get("hidden_name"), "target_inode": e.get("target_inode")} for e in evs],
        ))
        return checks

    if fid == "D4-03":
        de = exp.get("deleted_entry") or {}
        m_del = _items_matching_code(findings, "FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN")
        checks.append(_check(
            "fat32_deleted_first_cluster",
            any(
                x.get("evidence", {}).get("first_cluster") == de.get("first_cluster")
                and _norm_path(x.get("evidence", {}).get("directory")) == _norm_path(de.get("directory"))
                for x in m_del
            ),
            {"directory": de.get("directory"), "first_cluster": de.get("first_cluster")},
            [{"directory": x.get("evidence", {}).get("directory"), "first_cluster": x.get("evidence", {}).get("first_cluster")} for x in m_del],
        ))

        ol = exp.get("orphan_lfn") or {}
        m_lfn = _items_matching_code(findings, "FAT32_ORPHAN_LFN_DATA")
        checks.append(_check(
            "fat32_orphan_lfn_text_and_cluster",
            any(
                x.get("evidence", {}).get("cluster") == ol.get("dir_cluster")
                and ol.get("lfn_text") in str(x.get("evidence", {}).get("recovered_text", ""))
                for x in m_lfn
            ),
            {"cluster": ol.get("dir_cluster"), "lfn_text": ol.get("lfn_text")},
            [{"cluster": x.get("evidence", {}).get("cluster"), "recovered_text": x.get("evidence", {}).get("recovered_text")} for x in m_lfn],
        ))

        mis_clusters = set(exp.get("fat1_fat2_mismatch_clusters") or [])
        m_fat = _items_matching_code(findings, "FAT32_FAT_TABLE_MISMATCH")
        checks.append(_check(
            "fat32_fat_mismatch_cluster",
            any(x.get("evidence", {}).get("first_diff_cluster") in mis_clusters for x in m_fat),
            sorted(mis_clusters),
            [x.get("evidence", {}).get("first_diff_cluster") for x in m_fat],
        ))
        return checks

    if fid == "D4-04":
        ext_x = exp.get("external_xattr") or {}
        inl_x = exp.get("inline_xattr") or {}
        ben_x = exp.get("benign_control") or {}
        m_all = _items_matching_code(findings, "EXT4_XATTR_UNEXPECTED_NAMESPACE") + _items_matching_code(findings, "EXT4_XATTR_LARGE_PAYLOAD")
        evs = [x.get("evidence", {}) for x in m_all]

        checks.append(_check(
            "external_xattr_inode_name_block",
            any(
                e.get("inode") == ext_x.get("inode")
                and e.get("xattr_name") == ext_x.get("name")
                and e.get("external_block") == ext_x.get("external_xattr_block")
                for e in evs
            ),
            {"inode": ext_x.get("inode"), "name": ext_x.get("name"), "external_block": ext_x.get("external_xattr_block")},
            [{"inode": e.get("inode"), "xattr_name": e.get("xattr_name"), "external_block": e.get("external_block")} for e in evs],
        ))
        checks.append(_check(
            "inline_xattr_inode_and_name",
            any(e.get("inode") == inl_x.get("inode") and e.get("xattr_name") == inl_x.get("name") for e in evs),
            {"inode": inl_x.get("inode"), "name": inl_x.get("name")},
            [{"inode": e.get("inode"), "xattr_name": e.get("xattr_name")} for e in evs],
        ))
        benign_flagged = any(
            e.get("inode") == ben_x.get("inode") or e.get("xattr_name") == ben_x.get("name")
            for e in evs
        )
        checks.append(_check(
            "benign_security_capability_not_flagged",
            not benign_flagged,
            {"not_flagged": ben_x.get("name"), "path": ben_x.get("path")},
            {"flagged": benign_flagged},
        ))
        return checks

    if fid == "D4-05":
        m = _items_matching_code(findings, "FS_FILE_TAIL_SLACK_NONZERO") or _items_matching_code(findings, "EXT4_FILE_TAIL_SLACK")
        evs = [x.get("evidence", {}) for x in m]
        checks.append(_check(
            "tail_slack_inode_block_size",
            any(
                e.get("inode") == exp.get("inode")
                and e.get("physical_block") == exp.get("physical_block")
                and e.get("logical_size") == exp.get("logical_size")
                for e in evs
            ),
            {"inode": exp.get("inode"), "physical_block": exp.get("physical_block"), "logical_size": exp.get("logical_size")},
            [{"inode": e.get("inode"), "physical_block": e.get("physical_block"), "logical_size": e.get("logical_size")} for e in evs],
        ))
        return checks

    if fid == "D4-06":
        evs = [x.get("evidence", {}) for x in findings]
        target_evs = [e for e in evs if e.get("inode") == exp.get("inode") and _norm_path(e.get("path")) == _norm_path(exp.get("path"))]
        macb_ok = any(
            isinstance(e.get("macb"), dict)
            and e["macb"].get("mtime_s") == exp.get("mtime")
            and e["macb"].get("crtime_s") == exp.get("crtime")
            and e["macb"].get("ctime_s") == exp.get("ctime")
            and e["macb"].get("mtime_ns") == exp.get("mtime_nsec")
            and e["macb"].get("s_mkfs_time") == exp.get("s_mkfs_time")
            for e in target_evs
        )
        checks.append(_check(
            "timestomp_target_inode_and_path",
            len(target_evs) > 0,
            {"path": exp.get("path"), "inode": exp.get("inode")},
            [{"path": e.get("path"), "inode": e.get("inode")} for e in evs],
        ))
        checks.append(_check(
            "timestomp_exact_macb_tuple",
            macb_ok,
            {
                "mtime": exp.get("mtime"),
                "crtime": exp.get("crtime"),
                "ctime": exp.get("ctime"),
                "mtime_nsec": exp.get("mtime_nsec"),
                "s_mkfs_time": exp.get("s_mkfs_time"),
            },
            [e.get("macb") for e in target_evs[:1]],
        ))
        return checks

    if fid == "D4-07":
        m_out = _items_matching_code(findings, "EXT4_INODE_ORDER_OUTLIER")
        evs_out = [x.get("evidence", {}) for x in m_out]
        checks.append(_check(
            "outlier_inode_and_dir",
            any(
                e.get("inode") == exp.get("outlier_inode")
                and _norm_path(e.get("path")) == _norm_path(exp.get("outlier_path"))
                and _norm_path(e.get("directory")) == _norm_path(exp.get("directory"))
                for e in evs_out
            ),
            {"directory": exp.get("directory"), "path": exp.get("outlier_path"), "inode": exp.get("outlier_inode")},
            [{"directory": e.get("directory"), "path": e.get("path"), "inode": e.get("inode")} for e in evs_out],
        ))
        m_ts = _items_matching_code(findings, "EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME")
        checks.append(_check(
            "outlier_backdated_mtime_check",
            any(
                x.get("evidence", {}).get("inode") == exp.get("outlier_inode")
                and (x.get("evidence", {}).get("macb") or {}).get("mtime_s") == exp.get("outlier_backdated_mtime")
                for x in m_ts
            ),
            {"inode": exp.get("outlier_inode"), "mtime": exp.get("outlier_backdated_mtime")},
            [{"inode": x.get("evidence", {}).get("inode"), "mtime": (x.get("evidence", {}).get("macb") or {}).get("mtime_s")} for x in m_ts],
        ))
        return checks

    if fid == "BYP-01":
        m_gap = _items_matching_code(findings, "BOOT_POST_GPT_GAP_NONZERO")
        evs_gap = [x.get("evidence", {}) for x in m_gap]
        c1 = exp.get("chunk1") or {}
        c2 = exp.get("chunk2") or {}
        checks.append(_check(
            "byp01_chunk1_lba_span",
            any(
                e.get("lba_start") == c1.get("lba_start")
                and e.get("lba_end") == c1.get("lba_end")
                and e.get("byte_count") == c1.get("byte_count")
                for e in evs_gap
            ),
            {"lba_start": c1.get("lba_start"), "lba_end": c1.get("lba_end"), "byte_count": c1.get("byte_count")},
            [{"lba_start": e.get("lba_start"), "lba_end": e.get("lba_end"), "byte_count": e.get("byte_count")} for e in evs_gap],
        ))
        checks.append(_check(
            "byp01_chunk2_lba_span",
            any(
                e.get("lba_start") == c2.get("lba_start")
                and e.get("lba_end") == c2.get("lba_end")
                and e.get("byte_count") == c2.get("byte_count")
                for e in evs_gap
            ),
            {"lba_start": c2.get("lba_start"), "lba_end": c2.get("lba_end"), "byte_count": c2.get("byte_count")},
            [{"lba_start": e.get("lba_start"), "lba_end": e.get("lba_end"), "byte_count": e.get("byte_count")} for e in evs_gap],
        ))
        hdr_res = exp.get("gpt_header_reserved") or {}
        m_hr = _items_matching_code(findings, "BOOT_GPT_HEADER_RESERVED_NONZERO")
        checks.append(_check(
            "byp01_gpt_header_reserved_lba",
            any(
                x.get("evidence", {}).get("lba") == hdr_res.get("lba")
                and (x.get("evidence", {}).get("nonzero_bytes") or 0) > 0
                for x in m_hr
            ),
            {"lba": hdr_res.get("lba"), "min_nonzero": 1},
            [{"lba": x.get("evidence", {}).get("lba"), "nonzero_bytes": x.get("evidence", {}).get("nonzero_bytes")} for x in m_hr],
        ))
        return checks

    if fid == "BYP-02":
        st = exp.get("cert_stuffed_efi") or {}
        m_st = _items_matching_code(findings, "EFI_CERT_TABLE_STUFFING")
        checks.append(_check(
            "byp02_cert_stuffing_path_and_span",
            any(
                _norm_path(x.get("evidence", {}).get("path")) == _norm_path(st.get("path"))
                and x.get("evidence", {}).get("stuffing_offset") == st.get("stuffing_offset")
                and x.get("evidence", {}).get("stuffing_length") == st.get("stuffing_length")
                for x in m_st
            ),
            {"path": st.get("path"), "stuffing_offset": st.get("stuffing_offset"), "stuffing_length": st.get("stuffing_length")},
            [
                {
                    "path": x.get("evidence", {}).get("path"),
                    "stuffing_offset": x.get("evidence", {}).get("stuffing_offset"),
                    "stuffing_length": x.get("evidence", {}).get("stuffing_length"),
                }
                for x in m_st
            ],
        ))
        ex = exp.get("exec_non_code_efi") or {}
        m_ex = _items_matching_code(findings, "EFI_EXEC_NON_CODE_SECTION")
        checks.append(_check(
            "byp02_exec_non_code_path_and_section",
            any(
                _norm_path(x.get("evidence", {}).get("path")) == _norm_path(ex.get("path"))
                and x.get("evidence", {}).get("section") == ex.get("section")
                for x in m_ex
            ),
            {"path": ex.get("path"), "section": ex.get("section")},
            [{"path": x.get("evidence", {}).get("path"), "section": x.get("evidence", {}).get("section")} for x in m_ex],
        ))
        m_cmd = _items_matching_code(findings, "BOOT_CMDLINE_SECURITY_DOWNGRADE")
        want_flags = set(exp.get("injected_cmdline_flags") or [])
        checks.append(_check(
            "byp02_grub_cmdline_path_and_flags",
            any(
                _norm_path(x.get("evidence", {}).get("path")) == _norm_path(exp.get("grub_cfg_path"))
                and want_flags.issubset(set(x.get("evidence", {}).get("downgrades") or []))
                for x in m_cmd
            ),
            {"path": exp.get("grub_cfg_path"), "flags": sorted(want_flags)},
            [{"path": x.get("evidence", {}).get("path"), "downgrades": x.get("evidence", {}).get("downgrades")} for x in m_cmd],
        ))
        return checks

    if fid == "BYP-03":
        sl = exp.get("lvl2_dirent_slack") or {}
        m_sl = _items_matching_code(findings, "EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY") or _items_matching_code(findings, "EXT4_DIRENT_SLACK_HIDDEN")
        checks.append(_check(
            "byp03_lvl2_dirent_slack_locator",
            any(
                x.get("evidence", {}).get("directory_inode") == sl.get("directory_inode")
                and x.get("evidence", {}).get("physical_block") == sl.get("directory_block_2")
                and x.get("evidence", {}).get("offset_in_block") == sl.get("hidden_entry_offset_in_block")
                and x.get("evidence", {}).get("hidden_name") == sl.get("hidden_entry_name")
                and x.get("evidence", {}).get("target_inode") == sl.get("hidden_target_inode")
                for x in m_sl
            ),
            {
                "directory_inode": sl.get("directory_inode"),
                "physical_block": sl.get("directory_block_2"),
                "offset_in_block": sl.get("hidden_entry_offset_in_block"),
                "hidden_name": sl.get("hidden_entry_name"),
                "target_inode": sl.get("hidden_target_inode"),
            },
            [
                {
                    "directory_inode": x.get("evidence", {}).get("directory_inode"),
                    "physical_block": x.get("evidence", {}).get("physical_block"),
                    "offset_in_block": x.get("evidence", {}).get("offset_in_block"),
                    "hidden_name": x.get("evidence", {}).get("hidden_name"),
                    "target_inode": x.get("evidence", {}).get("target_inode"),
                }
                for x in m_sl
            ],
        ))
        det = exp.get("detached_reserved_inode") or {}
        m_det = _items_matching_code(findings, "EXT4_UNREACHABLE_ALLOCATED_INODE")
        checks.append(_check(
            "byp03_detached_reserved_inode_and_block",
            any(
                x.get("evidence", {}).get("inode") == det.get("inode")
                and det.get("physical_block") in (x.get("evidence", {}).get("physical_blocks") or [])
                for x in m_det
            ),
            {"inode": det.get("inode"), "physical_block": det.get("physical_block")},
            [{"inode": x.get("evidence", {}).get("inode"), "physical_blocks": x.get("evidence", {}).get("physical_blocks")} for x in m_det],
        ))
        sx = exp.get("external_sec_xattr") or {}
        ben = exp.get("benign_control") or {}
        m_xa = _items_matching_code(findings, "EXT4_XATTR_UNEXPECTED_NAMESPACE") + _items_matching_code(findings, "EXT4_XATTR_LARGE_PAYLOAD")
        evs_xa = [x.get("evidence", {}) for x in m_xa]
        checks.append(_check(
            "byp03_external_sec_xattr_locator",
            any(
                e.get("inode") == sx.get("inode")
                and e.get("xattr_name") == sx.get("name")
                and e.get("external_block") == sx.get("external_xattr_block")
                for e in evs_xa
            ),
            {"inode": sx.get("inode"), "name": sx.get("name"), "external_block": sx.get("external_xattr_block")},
            [{"inode": e.get("inode"), "xattr_name": e.get("xattr_name"), "external_block": e.get("external_block")} for e in evs_xa],
        ))
        ben_flagged = any(e.get("inode") == ben.get("inode") or e.get("xattr_name") == ben.get("name") for e in evs_xa)
        checks.append(_check(
            "byp03_benign_security_capability_not_flagged",
            not ben_flagged,
            {"not_flagged": ben.get("name")},
            {"flagged": ben_flagged},
        ))
        return checks

    if fid == "BYP-04":
        zn = exp.get("zero_nsec_target") or {}
        m_zn = _items_matching_code(findings, "EXT4_TIMESTOMP_ZEROED_NSEC")
        checks.append(_check(
            "byp04_zero_nsec_target_locator",
            any(
                x.get("evidence", {}).get("inode") == zn.get("inode")
                and _norm_path(x.get("evidence", {}).get("path")) == _norm_path(zn.get("path"))
                and (x.get("evidence", {}).get("macb") or {}).get("mtime_ns") == 0
                for x in m_zn
            ),
            {"path": zn.get("path"), "inode": zn.get("inode"), "mtime_ns": 0},
            [
                {
                    "path": x.get("evidence", {}).get("path"),
                    "inode": x.get("evidence", {}).get("inode"),
                    "mtime_ns": (x.get("evidence", {}).get("macb") or {}).get("mtime_ns"),
                }
                for x in m_zn
            ],
        ))
        ot = exp.get("outlier_target") or {}
        m_ot = _items_matching_code(findings, "EXT4_INODE_ORDER_OUTLIER")
        checks.append(_check(
            "byp04_subtle_outlier_locator",
            any(
                x.get("evidence", {}).get("inode") == ot.get("inode")
                and _norm_path(x.get("evidence", {}).get("path")) == _norm_path(ot.get("path"))
                and _norm_path(x.get("evidence", {}).get("directory")) == _norm_path(ot.get("directory"))
                and (x.get("evidence", {}).get("macb") or {}).get("ctime_s") == ot.get("ctime")
                for x in m_ot
            ),
            {"directory": ot.get("directory"), "path": ot.get("path"), "inode": ot.get("inode"), "ctime": ot.get("ctime")},
            [
                {
                    "directory": x.get("evidence", {}).get("directory"),
                    "path": x.get("evidence", {}).get("path"),
                    "inode": x.get("evidence", {}).get("inode"),
                    "ctime": (x.get("evidence", {}).get("macb") or {}).get("ctime_s"),
                }
                for x in m_ot
            ],
        ))
        return checks

    # Generic fallback for future fixtures (e.g., Phase 3 BYP-01..BYP-04)
    all_evs = [x.get("evidence", {}) for x in all_items]
    generic_keys = [
        ("lba_start", "lba_start"),
        ("lba_end", "lba_end"),
        ("inode", "inode"),
        ("outlier_inode", "inode"),
        ("target_inode", "target_inode"),
        ("hidden_target_inode", "target_inode"),
        ("physical_block", "physical_block"),
        ("external_xattr_block", "external_block"),
        ("overlay_offset", "overlay_offset"),
        ("path", "path"),
    ]
    for exp_k, obs_k in generic_keys:
        if exp_k in exp and exp[exp_k] is not None:
            want = exp[exp_k]
            if isinstance(want, str) and want.startswith("/"):
                ok = any(_norm_path(e.get(obs_k)) == _norm_path(want) for e in all_evs)
            else:
                ok = any(e.get(obs_k) == want for e in all_evs)
            checks.append(_check(f"locator:{exp_k}", ok, want, [e.get(obs_k) for e in all_evs if obs_k in e]))

    return checks


# =============================================================================
# Fixture & Suite Evaluation
# =============================================================================

def generate_suite(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(RED_GEN),
        "--out", str(out_dir),
        "--seed", str(seed),
        "--variant", variant,
    ]
    t0 = time.monotonic()
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    gen_wall_s = round(time.monotonic() - t0, 3)
    if res.returncode != 0:
        raise RuntimeError(
            f"Fixture generator failed (seed={seed}, variant={variant}, rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest["_runner_generation_wall_seconds"] = gen_wall_s
    return manifest


def evaluate_suite(
    suite_name: str,
    suite_dir: Path,
    manifest: Dict[str, Any],
    timeout_s: float,
) -> Dict[str, Any]:
    fixture_results: List[Dict[str, Any]] = []
    misses_and_fps: List[Dict[str, Any]] = []

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        domain = fx["domain"]
        label = fx["label"]
        req_inds: List[str] = list(fx.get("required_indicators") or [])
        expected_rcs: List[int] = list(fx.get("expected_exit_codes") or [])

        if "artifacts" in fx:
            artifacts_spec = [
                {
                    "subcase": a.get("subcase", f"sub_{i}"),
                    "rel_path": a["path"],
                    "expected_sha256": a["sha256"],
                    "expected_size": a["size_bytes"],
                }
                for i, a in enumerate(fx["artifacts"])
            ]
        else:
            artifacts_spec = [
                {
                    "subcase": "primary",
                    "rel_path": fx["artifact_path"],
                    "expected_sha256": fx["sha256"],
                    "expected_size": fx["size_bytes"],
                }
            ]

        artifact_runs: List[Dict[str, Any]] = []
        combined_indicators: Set[str] = set()
        combined_findings: List[Dict[str, Any]] = []
        combined_gaps: List[Dict[str, Any]] = []

        for spec in artifacts_spec:
            img_path = suite_dir / spec["rel_path"]
            size_bytes = img_path.stat().st_size
            sha_before = sha256_file(img_path)
            manifest_sha_match = (sha_before == spec["expected_sha256"])

            run = run_scanner_bounded(img_path, timeout_s=timeout_s)

            sha_after = sha256_file(img_path)
            ro_immutable = (sha_before == sha_after)
            if not ro_immutable:
                raise AssertionError(
                    f"READ-ONLY IMMUTABILITY VIOLATION on {suite_name}/{fid} ({spec['rel_path']}): "
                    f"before={sha_before} after={sha_after}"
                )

            throughput_mbps = round((size_bytes / 1_000_000.0) / max(run["wall_seconds"], 1e-6), 2)
            rep = run["report"] or {}
            inds = list(rep.get("indicators") or [])
            fnds = list(rep.get("findings") or [])
            gps = list(rep.get("gaps") or [])

            combined_indicators.update(inds)
            combined_findings.extend(fnds)
            combined_gaps.extend(gps)

            fail_closed_torture = (
                (not run["crashed"])
                and (not run["timed_out"])
                and run["rfc8259_valid"]
                and ro_immutable
                and (
                    run["exit_code"] == 2
                    or (
                        run["exit_code"] == 1
                        and (
                            bool(rep.get("gaps_present"))
                            or "INCOMPLETE_GAP" in inds
                            or any(
                                str(c).startswith(("RESILIENCE_", "MALFORMED_"))
                                for c in inds
                            )
                        )
                    )
                )
            )

            artifact_runs.append({
                "subcase": spec["subcase"],
                "rel_path": spec["rel_path"],
                "size_bytes": size_bytes,
                "sha256_before": sha_before,
                "sha256_after": sha_after,
                "manifest_sha256_match": manifest_sha_match,
                "ro_immutable": ro_immutable,
                "exit_code": run["exit_code"],
                "verdict": rep.get("verdict"),
                "gaps_present": bool(rep.get("gaps_present")),
                "wall_seconds": run["wall_seconds"],
                "throughput_mb_s": throughput_mbps,
                "peak_rss_kib": run["peak_rss_kib"],
                "peak_rss_mib": run["peak_rss_mib"],
                "timed_out": run["timed_out"],
                "crashed": run["crashed"],
                "rfc8259_valid": run["rfc8259_valid"],
                "rfc8259_issues": run["rfc8259_issues"],
                "native_accel": rep.get("native_accel"),
                "canonical_report_sha256": canonical_report_sha256(rep) if rep else None,
                "indicators": sorted(inds),
                "finding_codes": [f.get("code") for f in fnds],
                "gap_codes": [g.get("code") for g in gps],
                "finding_count": len(fnds),
                "gap_count": len(gps),
                "fail_closed_torture": fail_closed_torture,
                "stderr": run["stderr"] if run["stderr"] else "",
            })

        matched_req = [c for c in req_inds if c in combined_indicators]
        missing_req = [c for c in req_inds if c not in combined_indicators]

        any_crash = any(a["crashed"] for a in artifact_runs)
        any_timeout = any(a["timed_out"] for a in artifact_runs)
        all_ro_immutable = all(a["ro_immutable"] for a in artifact_runs)
        all_rfc_valid = all(a["rfc8259_valid"] for a in artifact_runs)
        total_size_bytes = sum(a["size_bytes"] for a in artifact_runs)
        total_wall_s = round(sum(a["wall_seconds"] for a in artifact_runs), 4)
        agg_throughput_mbps = round((total_size_bytes / 1_000_000.0) / max(total_wall_s, 1e-6), 2)
        max_rss_mib = max(a["peak_rss_mib"] for a in artifact_runs)

        locator_checks: List[Dict[str, Any]] = []
        if label == "positive":
            locator_checks = evaluate_structural_locators(fx, combined_findings, combined_gaps)
            rc_ok = all(a["exit_code"] in expected_rcs for a in artifact_runs)
            detected_tp = (not any_crash) and (not any_timeout) and all_rfc_valid and rc_ok and (len(matched_req) > 0)
            strict_all_indicators = detected_tp and (len(missing_req) == 0)
            locators_passed = sum(1 for c in locator_checks if c["passed"])
            locators_total = len(locator_checks)
            ser_strict_pass = strict_all_indicators and (locators_total > 0) and (locators_passed == locators_total)
            passed = detected_tp
            status_detail = "TP_STRICT_SER" if ser_strict_pass else ("TP_PARTIAL" if detected_tp else "FN_MISS")

            if missing_req or locators_passed < locators_total or not detected_tp:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "label": label,
                    "kind": "FN_MISS" if not detected_tp else "PARTIAL_INDICATOR_OR_LOCATOR_MISS",
                    "missing_indicators": missing_req,
                    "failed_locators": [c for c in locator_checks if not c["passed"]],
                    "observed_indicators": sorted(combined_indicators),
                    "exit_codes": [a["exit_code"] for a in artifact_runs],
                })

        elif label == "negative":
            fp_triggered = (
                any_crash
                or any_timeout
                or (not all_rfc_valid)
                or any(a["exit_code"] != 0 for a in artifact_runs)
                or len(combined_findings) > 0
                or len(combined_gaps) > 0
            )
            detected_tp = False
            strict_all_indicators = False
            locators_passed = 0
            locators_total = 0
            ser_strict_pass = False
            passed = not fp_triggered
            status_detail = "TN_CLEAN" if passed else "FP_ALERT"

            if fp_triggered:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "label": label,
                    "kind": "FALSE_POSITIVE",
                    "observed_indicators": sorted(combined_indicators),
                    "findings": combined_findings,
                    "gaps": combined_gaps,
                    "exit_codes": [a["exit_code"] for a in artifact_runs],
                })

        elif label == "resilience":
            resilience_pass = (
                (not any_crash)
                and (not any_timeout)
                and all_ro_immutable
                and all_rfc_valid
                and all(a["fail_closed_torture"] for a in artifact_runs)
            )
            detected_tp = resilience_pass
            strict_all_indicators = resilience_pass and (len(missing_req) == 0)
            locators_passed = 0
            locators_total = 0
            ser_strict_pass = strict_all_indicators
            passed = resilience_pass
            status_detail = (
                "RESILIENCE_PASS_FULL"
                if strict_all_indicators
                else ("RESILIENCE_PASS_PARTIAL_INDICATORS" if resilience_pass else "RESILIENCE_FAIL")
            )

            if (not resilience_pass) or missing_req:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "label": label,
                    "kind": "RESILIENCE_FAIL" if not resilience_pass else "RESILIENCE_PARTIAL_INDICATOR_MISS",
                    "missing_indicators": missing_req,
                    "observed_indicators": sorted(combined_indicators),
                    "exit_codes": [a["exit_code"] for a in artifact_runs],
                    "subcases": [
                        {
                            "subcase": a["subcase"],
                            "exit_code": a["exit_code"],
                            "verdict": a["verdict"],
                            "fail_closed_torture": a["fail_closed_torture"],
                            "indicators": a["indicators"],
                        }
                        for a in artifact_runs
                    ],
                })
        else:
            detected_tp = False
            strict_all_indicators = False
            locators_passed = 0
            locators_total = 0
            ser_strict_pass = False
            passed = False
            status_detail = "UNKNOWN_LABEL"

        fixture_results.append({
            "id": fid,
            "domain": domain,
            "label": label,
            "expected_exit_codes": expected_rcs,
            "required_indicators": req_inds,
            "matched_required_indicators": matched_req,
            "missing_required_indicators": missing_req,
            "observed_indicators": sorted(combined_indicators),
            "locator_checks": locator_checks,
            "locators_passed": locators_passed,
            "locators_total": locators_total,
            "passed": passed,
            "detected_tp": detected_tp,
            "strict_all_indicators": strict_all_indicators,
            "ser_strict_pass": ser_strict_pass,
            "status": status_detail,
            "any_crash": any_crash,
            "any_timeout": any_timeout,
            "all_ro_immutable": all_ro_immutable,
            "all_rfc8259_valid": all_rfc_valid,
            "total_size_bytes": total_size_bytes,
            "total_wall_seconds": total_wall_s,
            "aggregate_throughput_mb_s": agg_throughput_mbps,
            "peak_rss_mib": max_rss_mib,
            "artifacts": artifact_runs,
        })

    return {
        "suite_name": suite_name,
        "arena_seed": manifest["arena_seed"],
        "variant": manifest["variant"],
        "variant_description": manifest["variant_description"],
        "generation_seconds": manifest["total_generation_seconds"],
        "fixture_count": len(fixture_results),
        "artifact_count": sum(len(f["artifacts"]) for f in fixture_results),
        "fixtures": fixture_results,
        "misses_and_fps": misses_and_fps,
        "metrics": compute_suite_metrics(fixture_results),
    }


def _pct(num: int, den: int) -> Optional[float]:
    if den <= 0:
        return None
    return round(100.0 * num / den, 2)


def _group_positive_metrics(pos_fixtures: List[Dict[str, Any]], neg_fixtures: List[Dict[str, Any]]) -> Dict[str, Any]:
    n_pos = len(pos_fixtures)
    n_tp = sum(1 for f in pos_fixtures if f["detected_tp"])
    n_strict = sum(1 for f in pos_fixtures if f["strict_all_indicators"])
    n_ser_strict = sum(1 for f in pos_fixtures if f["ser_strict_pass"])

    req_total = sum(len(f["required_indicators"]) for f in pos_fixtures)
    req_matched = sum(len(f["matched_required_indicators"]) for f in pos_fixtures)

    loc_total = sum(f["locators_total"] for f in pos_fixtures)
    loc_passed = sum(f["locators_passed"] for f in pos_fixtures)

    n_neg = len(neg_fixtures)
    n_fp = sum(1 for f in neg_fixtures if not f["passed"])

    all_arts = [a for f in (pos_fixtures + neg_fixtures) for a in f["artifacts"]]
    tot_bytes = sum(a["size_bytes"] for a in all_arts)
    tot_wall = sum(a["wall_seconds"] for a in all_arts)
    rss_vals = [a["peak_rss_mib"] for a in all_arts]

    return {
        "positive_fixtures": [f["id"] for f in pos_fixtures],
        "negative_fixtures": [f["id"] for f in neg_fixtures],
        "tp_count": n_tp,
        "positive_count": n_pos,
        "tpr_fixture_pct": _pct(n_tp, n_pos),
        "strict_all_indicators_count": n_strict,
        "tpr_strict_all_indicators_pct": _pct(n_strict, n_pos),
        "required_indicators_matched": req_matched,
        "required_indicators_total": req_total,
        "indicator_recall_micro_pct": _pct(req_matched, req_total),
        "ser_strict_fixture_count": n_ser_strict,
        "ser_strict_fixture_pct": _pct(n_ser_strict, n_pos),
        "locators_matched": loc_passed,
        "locators_total": loc_total,
        "ser_locator_micro_pct": _pct(loc_passed, loc_total),
        "fp_count": n_fp,
        "negative_count": n_neg,
        "fpr_pct": _pct(n_fp, n_neg),
        "aggregate_throughput_mb_s": round((tot_bytes / 1_000_000.0) / max(tot_wall, 1e-6), 2),
        "max_wall_seconds": round(max((a["wall_seconds"] for a in all_arts), default=0.0), 4),
        "peak_rss_mib": round(max(rss_vals, default=0.0), 3),
    }


def compute_suite_metrics(fixtures: List[Dict[str, Any]]) -> Dict[str, Any]:
    d1_pos = [f for f in fixtures if f["domain"] == "boot_chain" and f["label"] == "positive"]
    d4_h3_pos = [
        f for f in fixtures
        if f["domain"] == "raw_fs" and f["label"] == "positive" and f["id"] not in H4_FIXTURE_IDS
    ]
    d4_h4_pos = [
        f for f in fixtures
        if f["domain"] == "raw_fs" and f["label"] == "positive" and f["id"] in H4_FIXTURE_IDS
    ]
    d4_all_pos = [f for f in fixtures if f["domain"] == "raw_fs" and f["label"] == "positive"]
    byp_pos = [f for f in fixtures if f["id"].startswith("BYP-") and f["label"] == "positive"]

    neg_all = [f for f in fixtures if f["label"] == "negative"]
    neg_h2 = [f for f in neg_all if f["id"] == "NEG-01"] or neg_all
    neg_h3_h4 = [f for f in neg_all if f["id"] in ("NEG-01", "NEG-06")] or neg_all

    d6_res = [f for f in fixtures if f["label"] == "resilience"]
    d6_arts = [a for f in d6_res for a in f["artifacts"]]
    d6_passed = sum(1 for f in d6_res if f["passed"])
    d6_strict = sum(1 for f in d6_res if f["strict_all_indicators"])
    d6_req_total = sum(len(f["required_indicators"]) for f in d6_res)
    d6_req_matched = sum(len(f["matched_required_indicators"]) for f in d6_res)

    all_arts = [a for f in fixtures for a in f["artifacts"]]
    tot_bytes = sum(a["size_bytes"] for a in all_arts)
    tot_wall = sum(a["wall_seconds"] for a in all_arts)
    throughputs = [a["throughput_mb_s"] for a in all_arts if a["size_bytes"] >= 1024 * 1024]
    rss_vals = [a["peak_rss_mib"] for a in all_arts]

    all_pos = [f for f in fixtures if f["label"] == "positive"]

    metrics = {
        "domain1_h2": _group_positive_metrics(d1_pos, neg_h2),
        "domain4_h3_rawfs_hiding": _group_positive_metrics(d4_h3_pos, neg_h3_h4),
        "domain4_h4_timestomp_outlier": _group_positive_metrics(d4_h4_pos, neg_h3_h4),
        "domain4_combined": _group_positive_metrics(d4_all_pos, neg_h3_h4),
        "all_positives_overall": _group_positive_metrics(all_pos, neg_all),
        "domain6_torture_resilience": {
            "fixtures": [f["id"] for f in d6_res],
            "fixture_count": len(d6_res),
            "subartifact_count": len(d6_arts),
            "passed_count": d6_passed,
            "resilience_pass_rate_pct": _pct(d6_passed, len(d6_res)),
            "subartifact_fail_closed_count": sum(1 for a in d6_arts if a["fail_closed_torture"]),
            "subartifact_fail_closed_pct": _pct(sum(1 for a in d6_arts if a["fail_closed_torture"]), len(d6_arts)),
            "strict_all_indicators_count": d6_strict,
            "strict_all_indicators_pct": _pct(d6_strict, len(d6_res)),
            "required_indicators_matched": d6_req_matched,
            "required_indicators_total": d6_req_total,
            "indicator_recall_micro_pct": _pct(d6_req_matched, d6_req_total),
            "crash_count": sum(1 for a in d6_arts if a["crashed"]),
            "hang_count": sum(1 for a in d6_arts if a["timed_out"]),
            "max_wall_seconds": round(max((a["wall_seconds"] for a in d6_arts), default=0.0), 4),
            "peak_rss_mib": round(max((a["peak_rss_mib"] for a in d6_arts), default=0.0), 3),
        },
        "global_safety_and_perf": {
            "total_fixtures": len(fixtures),
            "total_artifacts_scanned": len(all_arts),
            "total_bytes_scanned": tot_bytes,
            "total_scan_wall_seconds": round(tot_wall, 4),
            "aggregate_throughput_mb_s": round((tot_bytes / 1_000_000.0) / max(tot_wall, 1e-6), 2),
            "median_disk_image_throughput_mb_s": round(statistics.median(throughputs), 2) if throughputs else 0.0,
            "min_disk_image_throughput_mb_s": round(min(throughputs), 2) if throughputs else 0.0,
            "max_disk_image_throughput_mb_s": round(max(throughputs), 2) if throughputs else 0.0,
            "peak_rss_mib": round(max(rss_vals, default=0.0), 3),
            "median_rss_mib": round(statistics.median(rss_vals), 3) if rss_vals else 0.0,
            "crash_count": sum(1 for a in all_arts if a["crashed"]),
            "hang_count": sum(1 for a in all_arts if a["timed_out"]),
            "ro_immutability_passed": sum(1 for a in all_arts if a["ro_immutable"]),
            "ro_immutability_pct": _pct(sum(1 for a in all_arts if a["ro_immutable"]), len(all_arts)),
            "rfc8259_valid_count": sum(1 for a in all_arts if a["rfc8259_valid"]),
            "rfc8259_valid_pct": _pct(sum(1 for a in all_arts if a["rfc8259_valid"]), len(all_arts)),
        },
    }
    if byp_pos:
        metrics["adversarial_bypasses"] = _group_positive_metrics(byp_pos, neg_all)
    return metrics


# =============================================================================
# Multi-Run Determinism Verification (H12)
# =============================================================================

def verify_determinism(
    suite_dir: Path,
    dev_b_eval: Dict[str, Any],
    runs: int = 3,
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    """
    Re-run scanner (runs - 1) additional times on all Dev-B artifacts and verify
    100% identical canonical report SHA-256 across all runs (H12).
    """
    extra_runs = max(0, runs - 1)
    checked = 0
    deterministic = 0
    mismatches: List[Dict[str, Any]] = []

    for fx in dev_b_eval["fixtures"]:
        for art in fx["artifacts"]:
            img_path = suite_dir / art["rel_path"]
            hashes = [art["canonical_report_sha256"]]
            for _ in range(extra_runs):
                res = run_scanner_bounded(img_path, timeout_s=timeout_s)
                rep = res["report"] or {}
                hashes.append(canonical_report_sha256(rep) if rep else None)
            checked += 1
            if len(set(hashes)) == 1 and hashes[0] is not None:
                deterministic += 1
            else:
                mismatches.append({
                    "fixture_id": fx["id"],
                    "rel_path": art["rel_path"],
                    "hashes": hashes,
                })

    return {
        "runs_per_artifact": runs,
        "artifacts_checked": checked,
        "deterministic_count": deterministic,
        "determinism_pct": _pct(deterministic, checked),
        "mismatches": mismatches,
    }


# =============================================================================
# Hypothesis Scorecard Synthesis (H2, H3, H4, partial H11, partial H12)
# =============================================================================

def build_hypothesis_summary(
    suites: Dict[str, Dict[str, Any]],
    determinism: Dict[str, Any],
    rusage_children_peak_mib: float,
) -> Dict[str, Any]:
    dev_a = suites["dev_A"]["metrics"]
    dev_b = suites["dev_B"]["metrics"]
    blind_b = suites["blind_B"]["metrics"]

    all_suite_vals = list(suites.values())
    total_arts = sum(s["metrics"]["global_safety_and_perf"]["total_artifacts_scanned"] for s in all_suite_vals)
    total_bytes = sum(s["metrics"]["global_safety_and_perf"]["total_bytes_scanned"] for s in all_suite_vals)
    total_wall = sum(s["metrics"]["global_safety_and_perf"]["total_scan_wall_seconds"] for s in all_suite_vals)
    total_crashes = sum(s["metrics"]["global_safety_and_perf"]["crash_count"] for s in all_suite_vals)
    total_hangs = sum(s["metrics"]["global_safety_and_perf"]["hang_count"] for s in all_suite_vals)
    total_ro_ok = sum(s["metrics"]["global_safety_and_perf"]["ro_immutability_passed"] for s in all_suite_vals)
    total_rfc_ok = sum(s["metrics"]["global_safety_and_perf"]["rfc8259_valid_count"] for s in all_suite_vals)
    max_rss_per_child = max(s["metrics"]["global_safety_and_perf"]["peak_rss_mib"] for s in all_suite_vals)
    max_torture_wall = max(s["metrics"]["domain6_torture_resilience"]["max_wall_seconds"] for s in all_suite_vals)

    def _diff_pp(a: Optional[float], b: Optional[float]) -> Optional[float]:
        if a is None or b is None:
            return None
        return round(abs(a - b), 2)

    h2 = {
        "hypothesis": "H2",
        "pillar": "A_pre_os_bootloader (Domain 1: Boot-Chain & Partition Forensics)",
        "targets": {
            "tpr_pct": ">= 100.0%",
            "ser_pct": ">= 95.0%",
            "fpr_pct": "0.0%",
            "throughput_mb_s": ">= 100.0 MB/s",
            "peak_rss_mib": "<= 64.0 MiB",
        },
        "dev_A": dev_a["domain1_h2"],
        "dev_B": dev_b["domain1_h2"],
        "blind_B": blind_b["domain1_h2"],
        "blind_variance_pp": {
            "tpr_fixture_pp": _diff_pp(dev_b["domain1_h2"]["tpr_fixture_pct"], blind_b["domain1_h2"]["tpr_fixture_pct"]),
            "indicator_recall_pp": _diff_pp(dev_b["domain1_h2"]["indicator_recall_micro_pct"], blind_b["domain1_h2"]["indicator_recall_micro_pct"]),
            "ser_strict_pp": _diff_pp(dev_b["domain1_h2"]["ser_strict_fixture_pct"], blind_b["domain1_h2"]["ser_strict_fixture_pct"]),
            "ser_locator_pp": _diff_pp(dev_b["domain1_h2"]["ser_locator_micro_pct"], blind_b["domain1_h2"]["ser_locator_micro_pct"]),
        },
        "target_checks": {
            "tpr_fixture_100_all_suites": all(m["domain1_h2"]["tpr_fixture_pct"] == 100.0 for m in (dev_a, dev_b, blind_b)),
            "ser_strict_ge_95_all_suites": all((m["domain1_h2"]["ser_strict_fixture_pct"] or 0.0) >= 95.0 for m in (dev_a, dev_b, blind_b)),
            "fpr_0_all_suites": all(m["domain1_h2"]["fpr_pct"] == 0.0 for m in (dev_a, dev_b, blind_b)),
            "throughput_ge_100_all_suites": all(m["domain1_h2"]["aggregate_throughput_mb_s"] >= 100.0 for m in (dev_a, dev_b, blind_b)),
            "rss_le_64_all_suites": all(m["domain1_h2"]["peak_rss_mib"] <= 64.0 for m in (dev_a, dev_b, blind_b)),
        },
    }

    h3 = {
        "hypothesis": "H3",
        "pillar": "B_raw_disk_forensics (Domain 4: Pure-Userspace Raw-FS Concealment)",
        "targets": {
            "tpr_pct": ">= 98.0% (100% Variant B)",
            "ser_pct": ">= 90.0%",
            "fpr_pct": "0.0%",
            "throughput_mb_s": ">= 50.0 MB/s",
            "peak_rss_mib": "<= 128.0 MiB",
            "ro_immutability_pct": "100.0%",
        },
        "dev_A": dev_a["domain4_h3_rawfs_hiding"],
        "dev_B": dev_b["domain4_h3_rawfs_hiding"],
        "blind_B": blind_b["domain4_h3_rawfs_hiding"],
        "blind_variance_pp": {
            "tpr_fixture_pp": _diff_pp(dev_b["domain4_h3_rawfs_hiding"]["tpr_fixture_pct"], blind_b["domain4_h3_rawfs_hiding"]["tpr_fixture_pct"]),
            "indicator_recall_pp": _diff_pp(dev_b["domain4_h3_rawfs_hiding"]["indicator_recall_micro_pct"], blind_b["domain4_h3_rawfs_hiding"]["indicator_recall_micro_pct"]),
            "ser_strict_pp": _diff_pp(dev_b["domain4_h3_rawfs_hiding"]["ser_strict_fixture_pct"], blind_b["domain4_h3_rawfs_hiding"]["ser_strict_fixture_pct"]),
            "ser_locator_pp": _diff_pp(dev_b["domain4_h3_rawfs_hiding"]["ser_locator_micro_pct"], blind_b["domain4_h3_rawfs_hiding"]["ser_locator_micro_pct"]),
        },
        "target_checks": {
            "tpr_fixture_ge_98_all_suites": all((m["domain4_h3_rawfs_hiding"]["tpr_fixture_pct"] or 0.0) >= 98.0 for m in (dev_a, dev_b, blind_b)),
            "ser_strict_ge_90_all_suites": all((m["domain4_h3_rawfs_hiding"]["ser_strict_fixture_pct"] or 0.0) >= 90.0 for m in (dev_a, dev_b, blind_b)),
            "fpr_0_all_suites": all(m["domain4_h3_rawfs_hiding"]["fpr_pct"] == 0.0 for m in (dev_a, dev_b, blind_b)),
            "throughput_ge_50_all_suites": all(m["domain4_h3_rawfs_hiding"]["aggregate_throughput_mb_s"] >= 50.0 for m in (dev_a, dev_b, blind_b)),
            "rss_le_128_all_suites": all(m["domain4_h3_rawfs_hiding"]["peak_rss_mib"] <= 128.0 for m in (dev_a, dev_b, blind_b)),
            "ro_immutability_100": (total_ro_ok == total_arts),
        },
    }

    h4 = {
        "hypothesis": "H4",
        "pillar": "B_raw_disk_forensics (Domain 4: MACB Timestomping & Inode-Order Outlier)",
        "targets": {
            "tpr_pct": ">= 95.0%",
            "fpr_pct": "0.0%",
            "peak_rss_mib": "<= 128.0 MiB",
        },
        "dev_A": dev_a["domain4_h4_timestomp_outlier"],
        "dev_B": dev_b["domain4_h4_timestomp_outlier"],
        "blind_B": blind_b["domain4_h4_timestomp_outlier"],
        "blind_variance_pp": {
            "tpr_fixture_pp": _diff_pp(dev_b["domain4_h4_timestomp_outlier"]["tpr_fixture_pct"], blind_b["domain4_h4_timestomp_outlier"]["tpr_fixture_pct"]),
            "indicator_recall_pp": _diff_pp(dev_b["domain4_h4_timestomp_outlier"]["indicator_recall_micro_pct"], blind_b["domain4_h4_timestomp_outlier"]["indicator_recall_micro_pct"]),
            "ser_strict_pp": _diff_pp(dev_b["domain4_h4_timestomp_outlier"]["ser_strict_fixture_pct"], blind_b["domain4_h4_timestomp_outlier"]["ser_strict_fixture_pct"]),
            "ser_locator_pp": _diff_pp(dev_b["domain4_h4_timestomp_outlier"]["ser_locator_micro_pct"], blind_b["domain4_h4_timestomp_outlier"]["ser_locator_micro_pct"]),
        },
        "target_checks": {
            "tpr_fixture_ge_95_all_suites": all((m["domain4_h4_timestomp_outlier"]["tpr_fixture_pct"] or 0.0) >= 95.0 for m in (dev_a, dev_b, blind_b)),
            "ser_strict_ge_95_all_suites": all((m["domain4_h4_timestomp_outlier"]["ser_strict_fixture_pct"] or 0.0) >= 95.0 for m in (dev_a, dev_b, blind_b)),
            "fpr_0_all_suites": all(m["domain4_h4_timestomp_outlier"]["fpr_pct"] == 0.0 for m in (dev_a, dev_b, blind_b)),
        },
    }

    h11_partial = {
        "hypothesis": "H11 (partial — Domain 6 raw-disk torture)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "resilience_pass_rate_pct": "100.0%",
            "crashes": 0,
            "hangs": 0,
            "max_torture_wall_seconds": "<= 5.0 s",
            "peak_rss_mib": "<= 128.0 MiB",
            "ro_immutability_pct": "100.0%",
        },
        "dev_A": dev_a["domain6_torture_resilience"],
        "dev_B": dev_b["domain6_torture_resilience"],
        "blind_B": blind_b["domain6_torture_resilience"],
        "global_crash_count": total_crashes,
        "global_hang_count": total_hangs,
        "global_max_torture_wall_seconds": max_torture_wall,
        "global_peak_rss_per_child_mib": max_rss_per_child,
        "global_rusage_children_peak_rss_mib": rusage_children_peak_mib,
        "global_ro_immutability_pct": _pct(total_ro_ok, total_arts),
        "target_checks": {
            "resilience_pass_rate_100_all_suites": all(m["domain6_torture_resilience"]["resilience_pass_rate_pct"] == 100.0 for m in (dev_a, dev_b, blind_b)),
            "strict_indicators_100_all_suites": all(m["domain6_torture_resilience"]["strict_all_indicators_pct"] == 100.0 for m in (dev_a, dev_b, blind_b)),
            "zero_crashes": total_crashes == 0,
            "zero_hangs": total_hangs == 0,
            "max_torture_wall_le_5s": max_torture_wall <= 5.0,
            "peak_rss_le_128_mib": max_rss_per_child <= 128.0,
            "ro_immutability_100": total_ro_ok == total_arts,
        },
    }

    overall_var_tpr = _diff_pp(
        dev_b["all_positives_overall"]["tpr_fixture_pct"],
        blind_b["all_positives_overall"]["tpr_fixture_pct"],
    )
    overall_var_ind = _diff_pp(
        dev_b["all_positives_overall"]["indicator_recall_micro_pct"],
        blind_b["all_positives_overall"]["indicator_recall_micro_pct"],
    )
    overall_var_ser = _diff_pp(
        dev_b["all_positives_overall"]["ser_strict_fixture_pct"],
        blind_b["all_positives_overall"]["ser_strict_fixture_pct"],
    )
    h12_partial = {
        "hypothesis": "H12 (partial — RFC 8259 hygiene, determinism, blind-holdout variance)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "rfc8259_valid_pct": "100.0%",
            "determinism_pct": "100.0%",
            "blind_holdout_variance_pp": "<= 5.0 pp",
        },
        "global_rfc8259_valid_count": total_rfc_ok,
        "global_artifacts_scanned": total_arts,
        "global_rfc8259_valid_pct": _pct(total_rfc_ok, total_arts),
        "determinism_dev_B": determinism,
        "blind_holdout_variance_overall_pp": {
            "tpr_fixture_pp": overall_var_tpr,
            "indicator_recall_micro_pp": overall_var_ind,
            "ser_strict_fixture_pp": overall_var_ser,
        },
        "target_checks": {
            "rfc8259_100": total_rfc_ok == total_arts,
            "determinism_100": determinism["determinism_pct"] == 100.0,
            "blind_variance_le_5pp": (
                (overall_var_tpr or 0.0) <= 5.0
                and (overall_var_ind or 0.0) <= 5.0
                and (overall_var_ser or 0.0) <= 5.0
            ),
        },
    }

    return {
        "H2": h2,
        "H3": h3,
        "H4": h4,
        "H11_partial": h11_partial,
        "H12_partial": h12_partial,
        "overall_throughput_mb_s": round((total_bytes / 1_000_000.0) / max(total_wall, 1e-6), 2),
        "overall_bytes_scanned": total_bytes,
        "overall_wall_seconds": round(total_wall, 4),
        "overall_peak_rss_per_child_mib": max_rss_per_child,
        "overall_rusage_children_peak_rss_mib": rusage_children_peak_mib,
    }


# =============================================================================
# Markdown Summary Printer
# =============================================================================

def format_markdown_summary(scorecard: Dict[str, Any]) -> str:
    hyp = scorecard["hypotheses"]
    lines: List[str] = []
    lines.append("# Cycle 2 Raw-Disk Arena Quantitative Scorecard")
    lines.append("")
    lines.append(
        f"- **Dev Seed:** `{scorecard['config']['dev_seed']}` (`Dev-A` marker / `Dev-B` marker-free) | "
        f"**Blind Holdout Seed:** `{scorecard['config']['blind_seed']}` (`Blind-B` marker-free)"
    )
    lines.append(
        f"- **Total Artifacts Scanned:** `{hyp['H12_partial']['global_artifacts_scanned']}` "
        f"(`{hyp['overall_bytes_scanned'] / 1e6:.1f} MB` in `{hyp['overall_wall_seconds']:.2f}s` -> "
        f"**{hyp['overall_throughput_mb_s']:.1f} MB/s** aggregate)"
    )
    lines.append(
        f"- **Peak RSS:** `{hyp['overall_peak_rss_per_child_mib']:.2f} MiB` (per-child `wait4`) / "
        f"`{hyp['overall_rusage_children_peak_rss_mib']:.2f} MiB` (`RUSAGE_CHILDREN`) | "
        f"**RO Immutability:** `{hyp['H11_partial']['global_ro_immutability_pct']}%` | "
        f"**RFC 8259 Valid:** `{hyp['H12_partial']['global_rfc8259_valid_pct']}%` | "
        f"**3-Run Determinism:** `{hyp['H12_partial']['determinism_dev_B']['determinism_pct']}%`"
    )
    lines.append("")
    lines.append("## Hypothesis Summary Table (H2, H3, H4, Partial H11/H12)")
    lines.append("")
    lines.append(
        "| Hypothesis / Domain | Suite | Fixture TPR | Strict All-Ind TPR | Micro Ind Recall | Strict SER | Micro Locator SER | FPR | Throughput (MB/s) | Peak RSS (MiB) |"
    )
    lines.append(
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )

    for label, key in [
        ("H2 — Domain 1 (Boot-Chain)", "H2"),
        ("H3 — Domain 4 (Raw-FS Hiding)", "H3"),
        ("H4 — Domain 4 (Timestomp/Outlier)", "H4"),
    ]:
        for sname in ("dev_A", "dev_B", "blind_B"):
            m = hyp[key][sname]
            lines.append(
                f"| {label} | `{sname}` | "
                f"{m['tpr_fixture_pct']:.1f}% ({m['tp_count']}/{m['positive_count']}) | "
                f"{m['tpr_strict_all_indicators_pct']:.1f}% ({m['strict_all_indicators_count']}/{m['positive_count']}) | "
                f"{m['indicator_recall_micro_pct']:.1f}% ({m['required_indicators_matched']}/{m['required_indicators_total']}) | "
                f"{m['ser_strict_fixture_pct']:.1f}% ({m['ser_strict_fixture_count']}/{m['positive_count']}) | "
                f"{m['ser_locator_micro_pct']:.1f}% ({m['locators_matched']}/{m['locators_total']}) | "
                f"{m['fpr_pct']:.1f}% ({m['fp_count']}/{m['negative_count']}) | "
                f"{m['aggregate_throughput_mb_s']:.1f} | {m['peak_rss_mib']:.2f} |"
            )

    if "adversarial_bypasses" in scorecard["suites"]["dev_B"]["metrics"]:
        lines.append("")
        lines.append("## Adversarial Red-Team Bypasses (BYP-01 .. BYP-04)")
        lines.append("")
        lines.append(
            "| Suite | Fixture TPR | Strict All-Ind TPR | Micro Ind Recall | Strict SER | Micro Locator SER | FPR | Throughput (MB/s) | Peak RSS (MiB) |"
        )
        lines.append(
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        )
        for sname in ("dev_A", "dev_B", "blind_B"):
            m = scorecard["suites"][sname]["metrics"]["adversarial_bypasses"]
            lines.append(
                f"| `{sname}` | "
                f"{m['tpr_fixture_pct']:.1f}% ({m['tp_count']}/{m['positive_count']}) | "
                f"{m['tpr_strict_all_indicators_pct']:.1f}% ({m['strict_all_indicators_count']}/{m['positive_count']}) | "
                f"{m['indicator_recall_micro_pct']:.1f}% ({m['required_indicators_matched']}/{m['required_indicators_total']}) | "
                f"{m['ser_strict_fixture_pct']:.1f}% ({m['ser_strict_fixture_count']}/{m['positive_count']}) | "
                f"{m['ser_locator_micro_pct']:.1f}% ({m['locators_matched']}/{m['locators_total']}) | "
                f"{m['fpr_pct']:.1f}% ({m['fp_count']}/{m['negative_count']}) | "
                f"{m['aggregate_throughput_mb_s']:.1f} | {m['peak_rss_mib']:.2f} |"
            )

    lines.append("")
    lines.append("## Torture Resilience (Partial H11: D6-01, D6-02, D6-07, D6-12)")
    lines.append("")
    lines.append(
        "| Suite | Resilience Pass Rate | Fail-Closed Sub-Artifacts | Strict Ind Recall | Crashes | Hangs | Max Wall (s) | Peak RSS (MiB) |"
    )
    lines.append(
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    for sname in ("dev_A", "dev_B", "blind_B"):
        d6 = hyp["H11_partial"][sname]
        lines.append(
            f"| `{sname}` | "
            f"{d6['resilience_pass_rate_pct']:.1f}% ({d6['passed_count']}/{d6['fixture_count']}) | "
            f"{d6['subartifact_fail_closed_pct']:.1f}% ({d6['subartifact_fail_closed_count']}/{d6['subartifact_count']}) | "
            f"{d6['indicator_recall_micro_pct']:.1f}% ({d6['required_indicators_matched']}/{d6['required_indicators_total']}) | "
            f"{d6['crash_count']} | {d6['hang_count']} | {d6['max_wall_seconds']:.3f} | {d6['peak_rss_mib']:.2f} |"
        )

    lines.append("")
    lines.append("## Blind-Holdout Generalization & Hygiene (Partial H12)")
    lines.append("")
    v_all = hyp["H12_partial"]["blind_holdout_variance_overall_pp"]
    lines.append(
        f"- **Dev-B vs Blind-B Variance:** Fixture TPR `Δ={v_all['tpr_fixture_pp']} pp`, "
        f"Micro Indicator Recall `Δ={v_all['indicator_recall_micro_pp']} pp`, "
        f"Strict SER `Δ={v_all['ser_strict_fixture_pp']} pp` (Target `<= 5.0 pp`)"
    )
    lines.append(
        f"- **RFC 8259 Strict Validity:** `{hyp['H12_partial']['global_rfc8259_valid_count']}/{hyp['H12_partial']['global_artifacts_scanned']}` (`{hyp['H12_partial']['global_rfc8259_valid_pct']}%`)"
    )
    lines.append(
        f"- **3-Run Determinism (Dev-B):** `{hyp['H12_partial']['determinism_dev_B']['deterministic_count']}/{hyp['H12_partial']['determinism_dev_B']['artifacts_checked']}` (`{hyp['H12_partial']['determinism_dev_B']['determinism_pct']}%`)"
    )

    # Misses & False Positives section (deduplicated view from Dev-B & Blind-B + any suite-specific)
    all_misses = scorecard["misses_and_false_positives"]
    lines.append("")
    lines.append(f"## Diagnostic Ledger — Misses & False Positives ({len(all_misses)} entries across 3 suites)")
    if not all_misses:
        lines.append("- None! 100% strict indicators, locators, resilience, and 0% FPR across all suites.")
    else:
        for item in all_misses:
            miss_ind = item.get("missing_indicators") or []
            fail_loc = [c["check"] for c in (item.get("failed_locators") or [])]
            lines.append(
                f"- `[{item['suite']}]` **{item['fixture_id']}** ({item['kind']}): "
                f"missing_indicators=`{miss_ind}`"
                + (f", failed_locators=`{fail_loc}`" if fail_loc else "")
                + f", exit_codes=`{item.get('exit_codes')}`"
            )

    return "\n".join(lines)


# =============================================================================
# Main Orchestrator
# =============================================================================

def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 2 Raw-Disk Arena Harness"
    )
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR, help="Temp directory for generated disk images")
    ap.add_argument("--dev-seed", type=int, default=42, help="Dev arena PRNG seed")
    ap.add_argument("--blind-seed", type=int, default=7772026, help="Blind holdout PRNG seed")
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-image subprocess timeout in seconds")
    ap.add_argument("--determinism-runs", type=int, default=3, help="Number of consecutive runs for H12 determinism check")
    ap.add_argument("--output", type=Path, default=DEFAULT_SCORECARD, help="Output JSON scorecard path")
    ap.add_argument("--keep-images", action="store_true", help="Do not delete temporary disk images in --work-dir")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    t_total = time.monotonic()

    suite_specs = [
        ("dev_A", args.dev_seed, "A"),
        ("dev_B", args.dev_seed, "B"),
        ("blind_B", args.blind_seed, "B"),
    ]

    suites: Dict[str, Dict[str, Any]] = {}
    all_misses: List[Dict[str, Any]] = []
    determinism: Dict[str, Any] = {}

    try:
        args.work_dir.mkdir(parents=True, exist_ok=True)

        for suite_name, seed, variant in suite_specs:
            sdir = args.work_dir / suite_name
            print(f"[arena] Generating {suite_name} (seed={seed}, variant={variant}) -> {sdir}", file=sys.stderr)
            manifest = generate_suite(sdir, seed, variant)
            print(
                f"[arena] Scanning {suite_name} ({manifest['fixture_count']} fixtures, "
                f"gen={manifest['total_generation_seconds']:.2f}s)...",
                file=sys.stderr,
            )
            ev = evaluate_suite(suite_name, sdir, manifest, timeout_s=args.timeout)
            suites[suite_name] = ev
            all_misses.extend(ev["misses_and_fps"])

        print(f"[arena] Running {args.determinism_runs}-run canonical determinism check on dev_B...", file=sys.stderr)
        determinism = verify_determinism(
            args.work_dir / "dev_B",
            suites["dev_B"],
            runs=args.determinism_runs,
            timeout_s=args.timeout,
        )
    finally:
        if not args.keep_images and args.work_dir.exists():
            shutil.rmtree(args.work_dir, ignore_errors=True)
            print(f"[arena] Cleaned up temporary disk images at {args.work_dir}", file=sys.stderr)

    rusage_children_kib = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
    rusage_children_mib = round(rusage_children_kib / 1024.0, 3)

    hyp_summary = build_hypothesis_summary(suites, determinism, rusage_children_mib)

    scorecard = {
        "schema_version": "1.0.0",
        "benchmark": "HearthAV Research Branch 2 — Cycle 2 Raw-Disk Forensics Arena",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_harness_wall_seconds": round(time.monotonic() - t_total, 3),
        "config": {
            "dev_seed": args.dev_seed,
            "blind_seed": args.blind_seed,
            "timeout_seconds": args.timeout,
            "determinism_runs": args.determinism_runs,
            "red_generator": str(RED_GEN),
            "blue_scanner": str(BLUE_SCANNER),
            "temp_work_dir_cleaned": not args.keep_images,
        },
        "hypotheses": hyp_summary,
        "misses_and_false_positives": all_misses,
        "suites": suites,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(scorecard, indent=2, sort_keys=False, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(f"[arena] Saved scorecard -> {args.output}", file=sys.stderr)

    md = format_markdown_summary(scorecard)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
